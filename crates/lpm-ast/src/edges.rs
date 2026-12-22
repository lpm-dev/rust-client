//! 4-edge workspace boundary & impact collector backed by OXC and a
//! member-sharded binary cache (`LPMSIE01`).
//!
//! Captures every module reference in JS/TS source files without discarding
//! relative paths, `#imports`, `tsconfig.json` aliases, or re-exports:
//! 1. Bare specifiers (`import ... from "@acme/ui"`, `require(...)`, `import(...)`)
//! 2. Relative paths (`./foo`, `../../packages/ui/src/button`)
//! 3. Node `package.json` `#imports` subpath imports (`#internal/foo`)
//! 4. Re-exports (`export { x } from "..."`, `export * from "..."`, `export type ... from "..."`)

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(unix)]
use cap_fs_ext::OpenOptionsExt as _;
use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, OpenOptions};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, CallExpression, Expression, ImportExpression, TSImportEqualsDeclaration,
    TSImportType, TSModuleReference,
};
use oxc_ast_visit::Visit;
use oxc_ast_visit::walk::{
    walk_call_expression, walk_import_expression, walk_ts_import_equals_declaration,
    walk_ts_import_type,
};
use oxc_parser::Parser;
use oxc_span::SourceType;
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::scanner::{
    SOURCE_IMPORT_CACHE_MAX_BYTES, SOURCE_IMPORT_CACHE_MAX_ENTRIES,
    SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE, SOURCE_IMPORT_SCANNER_VERSION,
    SOURCE_SCAN_BATCH_MAX_BYTES, SOURCE_SCAN_BATCH_MAX_DIRS, SOURCE_SCAN_BATCH_MAX_FILES,
    SOURCE_SCAN_MAX_DEPTH, SOURCE_SCAN_MAX_ENTRIES, SOURCE_SCAN_MAX_FILE_BYTES,
    SOURCE_SCAN_MAX_FILES, SOURCE_SCAN_MAX_IMPORTS, SOURCE_SCAN_MAX_TOTAL_BYTES,
    SOURCE_SCAN_PARALLEL_THRESHOLD, SourceFileStamp, extract_package_name_str, is_source_file,
    needs_runtime_import_ast_walk, now_unix_nanos, read_regular_config_in_dir, scan_io_error,
    scan_limit_error, source_scan_pool, strip_jsonc_comments, strip_trailing_commas,
};

const EDGE_CACHE_MAGIC: &[u8; 8] = b"LPMSIE02";
const EDGE_CACHE_MAX_EXPORTS_PER_FILE: usize = 4_096;
const SUBPATH_IMPORT_MAX_DEPTH: usize = 16;
const SUBPATH_IMPORT_MAX_TARGETS_PER_KEY: usize = 256;
const TSCONFIG_EXTENDS_MAX_DEPTH: usize = 16;
const MAX_RETAINED_ALLOCATOR_BYTES: usize = 4 * 1024 * 1024;

/// Directories always skipped at any depth (package stores, VCS, internal state).
static ALWAYS_SKIP_DIRS: &[&str] = &["node_modules", ".lpm", ".git", ".svn", "__pycache__"];

/// Build/cache output directories skipped only at a package root (`depth == 0`)
/// so legitimate source subdirectories like `src/build/plan.ts` are scanned.
static ROOT_ONLY_SKIP_DIRS: &[&str] = &[
    "dist", "build", "coverage", ".next", ".nuxt", ".cache", ".turbo",
];

thread_local! {
    static EDGE_SCAN_ALLOCATOR: RefCell<Allocator> = RefCell::new(Allocator::default());
}

/// Run a multi-member parallel scan inside LPM's single bounded scanner thread
/// pool so member-level parallelism never nests with per-file parallelism.
pub fn run_in_scan_pool<R: Send>(op: impl FnOnce() -> R + Send) -> R {
    match source_scan_pool() {
        Some(pool) => pool.install(op),
        None => op(),
    }
}

#[derive(Debug, Clone)]
pub struct EdgeScanOptions<'a> {
    /// Workspace root path used to confine `tsconfig.json` `extends` resolution.
    pub workspace_root: Option<&'a Path>,
    /// Member directory relative to `workspace_root` (e.g. `"packages/core"` or `"."`).
    pub member_rel_dir: &'a str,
    /// Allow per-file parallel parsing inside this scan. Callers already
    /// parallelizing across members MUST pass `false` to prevent nested rayon
    /// work-stealing and FD exhaustion.
    pub allow_parallel: bool,
    /// When `true`, parse errors, per-file byte limits, and `#imports` cap
    /// overflows fail closed. When `false`, problematic files are recorded in
    /// `MemberEdgeScan.skipped_files` instead of aborting the scan.
    pub strict: bool,
    /// When `true`, descent stops at any non-root subdirectory containing a
    /// `package.json`. When `false` (governance mode), descent only stops at
    /// `excluded_member_subdirs` so dual-format `{"type":"module"}` subdirs
    /// cannot hide boundary violations.
    pub stop_at_nested_packages: bool,
    /// Member-relative POSIX directory paths of nested workspace members to
    /// skip while walking this directory (used for root scans and nested
    /// workspace members).
    pub excluded_member_subdirs: &'a [String],
    /// When `true`, record every symlink encountered inside the scanned member
    /// so boundary checks can detect symlink escapes.
    pub collect_symlinks: bool,
}

impl Default for EdgeScanOptions<'_> {
    fn default() -> Self {
        Self {
            workspace_root: None,
            member_rel_dir: ".",
            allow_parallel: true,
            strict: true,
            stop_at_nested_packages: true,
            excluded_member_subdirs: &[],
            collect_symlinks: false,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ModuleEdgeKind {
    StaticImport = 0,
    ReExport = 1,
    DynamicImport = 2,
    Require = 3,
    TypeImport = 4,
    TypeReExport = 5,
}

impl ModuleEdgeKind {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::StaticImport),
            1 => Some(Self::ReExport),
            2 => Some(Self::DynamicImport),
            3 => Some(Self::Require),
            4 => Some(Self::TypeImport),
            5 => Some(Self::TypeReExport),
            _ => None,
        }
    }

    pub fn is_reexport(self) -> bool {
        matches!(self, Self::ReExport | Self::TypeReExport)
    }

    pub fn is_type_only(self) -> bool {
        matches!(self, Self::TypeImport | Self::TypeReExport)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpecifierClass {
    Bare { package_name: String },
    Relative,
    SubpathImport,
    Absolute,
    Protocol,
    AliasOrOther,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ModuleEdge {
    /// Member-relative POSIX path of the importing file (e.g. `src/index.ts`).
    pub source_file: String,
    /// 1-based line number in `source_file`.
    pub line: usize,
    /// Raw specifier string written in source code.
    pub specifier: String,
    pub kind: ModuleEdgeKind,
    pub class: SpecifierClass,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScannedSourceFile {
    /// Member-relative POSIX path (e.g. `src/index.ts`).
    pub relative_path: String,
    pub edges: Vec<ModuleEdge>,
    pub exported_bindings: Vec<String>,
    pub has_star_reexport: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SkippedSourceFile {
    pub relative_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiscoveredSymlink {
    /// Member-relative POSIX path of the symlink entry.
    pub relative_path: String,
    /// Canonical path if the symlink target exists, or `None` if broken.
    pub canonical_target: Option<PathBuf>,
    /// Raw `read_link` target string for diagnostics.
    pub raw_target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TsconfigPathMapping {
    pub pattern: String,
    pub targets: Vec<String>,
    /// Workspace-relative (or member-relative when `workspace_root` is unset)
    /// base directory against which `targets` are resolved.
    pub base_dir: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberEdgeScan {
    pub files: Vec<ScannedSourceFile>,
    /// `Some(vec)` = candidate target strings; `None` = explicit `null`
    /// restriction blocking fallback to broader wildcard patterns.
    pub subpath_imports: HashMap<String, Option<Vec<String>>>,
    pub tsconfig_paths: Vec<TsconfigPathMapping>,
    /// `(base_dir_rel_to_workspace_or_member, base_url_rel_to_base_dir)`
    pub tsconfig_base_url: Option<(String, String)>,
    /// Raw `package.json` `"exports"` value read safely via `cap_std`.
    pub package_exports: Option<serde_json::Value>,
    /// Raw `package.json` fallback entrypoints (`source`, `main`, `module`, `types`, `typings`).
    pub package_entrypoints: Vec<String>,
    pub skipped_files: Vec<SkippedSourceFile>,
    pub symlinks: Vec<DiscoveredSymlink>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EdgeResolutionVia {
    Direct,
    SubpathImports,
    TsconfigPath,
    TsconfigBaseUrl,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "target_kind", rename_all = "snake_case")]
pub enum WorkspaceEdgeTarget {
    Package {
        package_name: String,
        subpath: Option<String>,
        via: EdgeResolutionVia,
    },
    WorkspacePath {
        workspace_rel_path: String,
        via: EdgeResolutionVia,
    },
    EscapesWorkspace {
        raw_specifier: String,
        via: EdgeResolutionVia,
    },
}

/// Classify a raw JS/TS module specifier without discarding relative,
/// `#imports`, or alias specifiers.
pub fn classify_specifier(specifier: &str) -> SpecifierClass {
    let bytes = specifier.as_bytes();
    let Some(&first) = bytes.first() else {
        return SpecifierClass::AliasOrOther;
    };
    if specifier == "."
        || specifier == ".."
        || specifier.starts_with("./")
        || specifier.starts_with("../")
        || specifier.starts_with(".\\")
        || specifier.starts_with("..\\")
    {
        return SpecifierClass::Relative;
    }
    if first == b'#' {
        return SpecifierClass::SubpathImport;
    }
    if first == b'/' {
        return SpecifierClass::Absolute;
    }
    let first_slash = memchr::memchr(b'/', bytes);
    if let Some(colon) = memchr::memchr(b':', bytes)
        && colon < first_slash.unwrap_or(usize::MAX)
    {
        return SpecifierClass::Protocol;
    }
    let clean = strip_query_and_fragment(specifier);
    if let Some(pkg) = extract_package_name_str(clean) {
        return SpecifierClass::Bare {
            package_name: pkg.to_owned(),
        };
    }
    SpecifierClass::AliasOrOther
}

/// Percent-decode ASCII percent-escapes (`%2e`, `%2f`, `%75`, etc.) in a path
/// segment so Node ESM URL-encoded traversals like `./%2e%2e/ui` normalize to
/// `../ui`.
fn percent_decode_path(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&b'%') {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    match String::from_utf8(out) {
        Ok(decoded) => Cow::Owned(decoded),
        Err(_) => Cow::Borrowed(input),
    }
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Normalize a relative specifier against a workspace-relative POSIX file path
/// (for example `packages/core/src/index.ts` + `../../ui/src/button` ->
/// `Some("packages/ui/src/button")`). Returns `None` if the relative traversal
/// escapes above the workspace root.
pub fn resolve_relative_posix_path(
    base_file_rel_to_workspace: &str,
    relative_specifier: &str,
) -> Option<String> {
    let clean_spec = strip_query_and_fragment(relative_specifier);
    let decoded = percent_decode_path(clean_spec);
    normalize_relative_segments(
        base_file_rel_to_workspace
            .rsplit_once('/')
            .map_or("", |(dir, _)| dir),
        decoded.as_ref(),
    )
}

fn resolve_relative_posix_path_raw(
    base_file_rel_to_workspace: &str,
    relative_specifier: &str,
) -> Option<String> {
    let decoded = percent_decode_path(relative_specifier);
    normalize_relative_segments(
        base_file_rel_to_workspace
            .rsplit_once('/')
            .map_or("", |(dir, _)| dir),
        decoded.as_ref(),
    )
}

fn normalize_relative_segments(base_dir: &str, rel_spec: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    for segment in base_dir.split('/') {
        if !segment.is_empty() && segment != "." {
            stack.push(segment);
        }
    }
    for segment in rel_spec.split(['/', '\\']) {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => stack.push(other),
        }
    }
    Some(stack.join("/"))
}

/// Resolve a relative specifier against a physical `canonical_workspace_root`,
/// catching bounce-back paths (`../../../../<repo-name>/apps/web/src/secret`)
/// that leave and re-enter the workspace root.
fn resolve_relative_with_bounce_back(
    canonical_workspace_root: &Path,
    base_dir_rel: &str,
    rel_spec: &str,
) -> Option<String> {
    let decoded = percent_decode_path(rel_spec);
    let mut joined = canonical_workspace_root.to_path_buf();
    for seg in base_dir_rel.split('/') {
        if !seg.is_empty() && seg != "." {
            joined.push(seg);
        }
    }
    for seg in decoded.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                joined.pop();
            }
            other => joined.push(other),
        }
    }
    let rel = joined.strip_prefix(canonical_workspace_root).ok()?;
    Some(to_posix_rel(rel))
}

/// Normalize a member-relative path against `base_rel_dir` (empty string or `"."`
/// for workspace root). Returns `None` if `rel_path` escapes above the workspace
/// root.
pub fn resolve_member_relative_to_workspace(base_rel_dir: &str, rel_path: &str) -> Option<String> {
    let clean = strip_query_and_fragment(rel_path);
    let decoded = percent_decode_path(clean);
    normalize_relative_segments(base_rel_dir, decoded.as_ref())
}

fn strip_query_and_fragment(spec: &str) -> &str {
    let search_start = usize::from(spec.starts_with('#'));
    let end = spec[search_start..]
        .find(['?', '#'])
        .map_or(spec.len(), |pos| search_start + pos);
    &spec[..end]
}

/// Resolve a `#imports` specifier against parsed `package.json` `"imports"`
/// entries, returning all candidate target strings across all condition
/// branches. Explicit `null` entries block fallback to broader wildcard rules.
pub fn resolve_subpath_import(
    specifier: &str,
    subpath_imports: &HashMap<String, Option<Vec<String>>>,
) -> Vec<String> {
    let clean = specifier.split('?').next().unwrap_or(specifier);
    if let Some(exact) = subpath_imports.get(clean) {
        return exact.clone().unwrap_or_default();
    }

    let mut best: Option<(&str, &str, &Option<Vec<String>>)> = None;
    for (pattern, targets) in subpath_imports {
        let Some((prefix, suffix)) = pattern.split_once('*') else {
            continue;
        };
        if suffix.contains('*') {
            continue;
        }
        if clean.len() < prefix.len() + suffix.len() {
            continue;
        }
        if !clean.starts_with(prefix) || !clean.ends_with(suffix) {
            continue;
        }
        let is_better = match best {
            None => true,
            Some((best_prefix, best_suffix, _)) => {
                (prefix.len(), suffix.len()) > (best_prefix.len(), best_suffix.len())
            }
        };
        if is_better {
            best = Some((prefix, suffix, targets));
        }
    }

    let Some((prefix, suffix, Some(targets))) = best else {
        return Vec::new();
    };
    let wildcard = &clean[prefix.len()..clean.len() - suffix.len()];
    targets
        .iter()
        .map(|target| target.replace('*', wildcard))
        .collect()
}

/// Resolve a specifier against `tsconfig.json` / `jsconfig.json` `paths` and
/// optional `baseUrl`, returning `(base_dir_rel, target_rel_to_base_dir, via)`.
pub fn resolve_tsconfig_alias(
    specifier: &str,
    paths: &[TsconfigPathMapping],
    base_url: Option<&(String, String)>,
) -> Vec<(String, String, EdgeResolutionVia)> {
    let clean = strip_query_and_fragment(specifier);
    let mut best: Option<(&str, &str, &TsconfigPathMapping)> = None;
    for mapping in paths {
        if let Some((prefix, suffix)) = mapping.pattern.split_once('*') {
            if suffix.contains('*') {
                continue;
            }
            if clean.len() < prefix.len() + suffix.len()
                || !clean.starts_with(prefix)
                || !clean.ends_with(suffix)
            {
                continue;
            }
            let is_better = match best {
                None => true,
                Some((best_prefix, best_suffix, _)) => {
                    (prefix.len(), suffix.len()) > (best_prefix.len(), best_suffix.len())
                }
            };
            if is_better {
                best = Some((prefix, suffix, mapping));
            }
        } else if mapping.pattern == clean {
            return mapping
                .targets
                .iter()
                .map(|target| {
                    (
                        mapping.base_dir.clone(),
                        target.clone(),
                        EdgeResolutionVia::TsconfigPath,
                    )
                })
                .collect();
        }
    }

    if let Some((prefix, suffix, mapping)) = best {
        let wildcard = &clean[prefix.len()..clean.len() - suffix.len()];
        return mapping
            .targets
            .iter()
            .map(|target| {
                (
                    mapping.base_dir.clone(),
                    target.replace('*', wildcard),
                    EdgeResolutionVia::TsconfigPath,
                )
            })
            .collect();
    }

    if let Some((cfg_base_dir, rel_base_url)) = base_url
        && !clean.is_empty()
        && !clean.starts_with('.')
        && !clean.starts_with('/')
    {
        return vec![(
            cfg_base_dir.clone(),
            join_base_url(Some(rel_base_url.as_str()), clean),
            EdgeResolutionVia::TsconfigBaseUrl,
        )];
    }

    Vec::new()
}

fn join_base_url(base_url: Option<&str>, target: &str) -> String {
    match base_url {
        Some(base) if !base.is_empty() && base != "." && base != "./" => {
            let trimmed_base = base.trim_end_matches('/');
            let trimmed_target = target.strip_prefix("./").unwrap_or(target);
            format!("{trimmed_base}/{trimmed_target}")
        }
        _ => target.to_owned(),
    }
}

/// Resolve a single `ModuleEdge` from a workspace member into concrete
/// workspace targets (package names, workspace-relative paths, or workspace
/// escapes).
pub fn resolve_edge_targets(
    member_rel_dir: &str,
    edge: &ModuleEdge,
    scan: &MemberEdgeScan,
) -> Vec<WorkspaceEdgeTarget> {
    resolve_edge_targets_with_root(member_rel_dir, edge, scan, None)
}

/// Resolve a single `ModuleEdge` with an optional `canonical_workspace_root`
/// so absolute paths, `file://` URLs, and relative bounce-backs re-entering the
/// workspace root resolve to `WorkspaceEdgeTarget::WorkspacePath`.
pub fn resolve_edge_targets_with_root(
    member_rel_dir: &str,
    edge: &ModuleEdge,
    scan: &MemberEdgeScan,
    canonical_workspace_root: Option<&Path>,
) -> Vec<WorkspaceEdgeTarget> {
    let source_workspace_rel = if member_rel_dir.is_empty() || member_rel_dir == "." {
        edge.source_file.clone()
    } else {
        format!(
            "{}/{}",
            member_rel_dir.trim_end_matches('/'),
            edge.source_file
        )
    };
    let source_dir_rel = source_workspace_rel
        .rsplit_once('/')
        .map_or("", |(dir, _)| dir);

    let mut out = Vec::new();
    match &edge.class {
        SpecifierClass::Relative => {
            // Try stripped+decoded path (ESM) AND raw decoded path (CJS where
            // `#` or `?` can be a literal directory character).
            let stripped = resolve_relative_posix_path(&source_workspace_rel, &edge.specifier);
            let raw = if edge.specifier.contains(['?', '#']) {
                resolve_relative_posix_path_raw(&source_workspace_rel, &edge.specifier)
            } else {
                None
            };
            let mut pushed_any = false;
            if let Some(path) = stripped {
                out.push(WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: path,
                    via: EdgeResolutionVia::Direct,
                });
                pushed_any = true;
            }
            if let Some(path) = raw {
                let candidate = WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: path,
                    via: EdgeResolutionVia::Direct,
                };
                if !out.contains(&candidate) {
                    out.push(candidate);
                }
                pushed_any = true;
            }
            if !pushed_any {
                if let Some(ws_root) = canonical_workspace_root
                    && let Some(bounced) = resolve_relative_with_bounce_back(
                        ws_root,
                        source_dir_rel,
                        strip_query_and_fragment(&edge.specifier),
                    )
                {
                    out.push(WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: bounced,
                        via: EdgeResolutionVia::Direct,
                    });
                } else {
                    out.push(WorkspaceEdgeTarget::EscapesWorkspace {
                        raw_specifier: edge.specifier.clone(),
                        via: EdgeResolutionVia::Direct,
                    });
                }
            }
        }
        SpecifierClass::SubpathImport => {
            let mut matched_subpath = false;
            for target in resolve_subpath_import(&edge.specifier, &scan.subpath_imports) {
                matched_subpath = true;
                push_resolved_subtarget(
                    member_rel_dir,
                    &target,
                    EdgeResolutionVia::SubpathImports,
                    canonical_workspace_root,
                    &mut out,
                );
            }
            // Also check tsconfig `paths` for `#` aliases when `package.json#imports`
            // did not resolve this specifier (e.g. `"paths": { "#core/*": [...] }`).
            if !matched_subpath {
                for (cfg_base_dir, target, via) in
                    resolve_tsconfig_alias(&edge.specifier, &scan.tsconfig_paths, None)
                {
                    push_resolved_subtarget(
                        &cfg_base_dir,
                        &target,
                        via,
                        canonical_workspace_root,
                        &mut out,
                    );
                }
            }
        }
        SpecifierClass::Bare { package_name } => {
            let tsconfig_hits = resolve_tsconfig_alias(
                &edge.specifier,
                &scan.tsconfig_paths,
                scan.tsconfig_base_url.as_ref(),
            );
            let shadowed_by_explicit_path = tsconfig_hits
                .iter()
                .any(|(_, _, via)| *via == EdgeResolutionVia::TsconfigPath);
            for (cfg_base_dir, target, via) in tsconfig_hits {
                push_resolved_subtarget(
                    &cfg_base_dir,
                    &target,
                    via,
                    canonical_workspace_root,
                    &mut out,
                );
            }
            // When `tsconfig.json` `paths` explicitly remaps a bare specifier
            // (e.g. `"@acme/ui": ["./src/mock-ui.ts"]`), do NOT also emit the
            // shadowed bare package target. `baseUrl` alone is non-shadowing, so
            // keep the bare package target alongside `TsconfigBaseUrl`.
            if !shadowed_by_explicit_path {
                let clean_spec = strip_query_and_fragment(&edge.specifier);
                let subpath = clean_spec
                    .strip_prefix(package_name.as_str())
                    .and_then(|rest| rest.strip_prefix('/'))
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                out.push(WorkspaceEdgeTarget::Package {
                    package_name: package_name.clone(),
                    subpath,
                    via: EdgeResolutionVia::Direct,
                });
            }
        }
        SpecifierClass::AliasOrOther => {
            for (cfg_base_dir, target, via) in resolve_tsconfig_alias(
                &edge.specifier,
                &scan.tsconfig_paths,
                scan.tsconfig_base_url.as_ref(),
            ) {
                push_resolved_subtarget(
                    &cfg_base_dir,
                    &target,
                    via,
                    canonical_workspace_root,
                    &mut out,
                );
            }
        }
        SpecifierClass::Absolute => {
            if let Some(ws_root) = canonical_workspace_root {
                let clean = strip_query_and_fragment(&edge.specifier);
                let decoded = percent_decode_path(clean);
                let abs_path = Path::new(decoded.as_ref());
                if let Ok(rel) = abs_path.strip_prefix(ws_root) {
                    out.push(WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: to_posix_rel(rel),
                        via: EdgeResolutionVia::Direct,
                    });
                } else if let Ok(canon) = abs_path.canonicalize()
                    && let Ok(rel) = canon.strip_prefix(ws_root)
                {
                    out.push(WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: to_posix_rel(rel),
                        via: EdgeResolutionVia::Direct,
                    });
                }
            }
        }
        SpecifierClass::Protocol => {
            if let Some(ws_root) = canonical_workspace_root
                && let Some(file_rest) = edge.specifier.strip_prefix("file://")
            {
                let clean = strip_query_and_fragment(file_rest);
                let path_part = clean.strip_prefix("localhost").unwrap_or(clean);
                let decoded = percent_decode_path(path_part);
                let abs_path = Path::new(decoded.as_ref());
                if let Ok(rel) = abs_path.strip_prefix(ws_root) {
                    out.push(WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: to_posix_rel(rel),
                        via: EdgeResolutionVia::Direct,
                    });
                } else if let Ok(canon) = abs_path.canonicalize()
                    && let Ok(rel) = canon.strip_prefix(ws_root)
                {
                    out.push(WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: to_posix_rel(rel),
                        via: EdgeResolutionVia::Direct,
                    });
                }
            }
        }
    }

    out
}

fn push_resolved_subtarget(
    base_rel_dir: &str,
    target: &str,
    via: EdgeResolutionVia,
    canonical_workspace_root: Option<&Path>,
    out: &mut Vec<WorkspaceEdgeTarget>,
) {
    match classify_specifier(target) {
        SpecifierClass::Relative => {
            match resolve_member_relative_to_workspace(base_rel_dir, target) {
                Some(path) => out.push(WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: path,
                    via,
                }),
                None => {
                    if let Some(ws_root) = canonical_workspace_root
                        && let Some(bounced) = resolve_relative_with_bounce_back(
                            ws_root,
                            base_rel_dir,
                            strip_query_and_fragment(target),
                        )
                    {
                        out.push(WorkspaceEdgeTarget::WorkspacePath {
                            workspace_rel_path: bounced,
                            via,
                        });
                    } else {
                        out.push(WorkspaceEdgeTarget::EscapesWorkspace {
                            raw_specifier: target.to_owned(),
                            via,
                        });
                    }
                }
            }
        }
        SpecifierClass::Bare { package_name } => {
            if matches!(
                via,
                EdgeResolutionVia::TsconfigPath | EdgeResolutionVia::TsconfigBaseUrl
            ) {
                match resolve_member_relative_to_workspace(base_rel_dir, target) {
                    Some(path) => out.push(WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: path,
                        via,
                    }),
                    None => out.push(WorkspaceEdgeTarget::EscapesWorkspace {
                        raw_specifier: target.to_owned(),
                        via,
                    }),
                }
            } else {
                let clean = strip_query_and_fragment(target);
                let subpath = clean
                    .strip_prefix(package_name.as_str())
                    .and_then(|rest| rest.strip_prefix('/'))
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                out.push(WorkspaceEdgeTarget::Package {
                    package_name,
                    subpath,
                    via,
                });
            }
        }
        SpecifierClass::AliasOrOther => {
            if matches!(
                via,
                EdgeResolutionVia::TsconfigPath | EdgeResolutionVia::TsconfigBaseUrl
            ) {
                match resolve_member_relative_to_workspace(base_rel_dir, target) {
                    Some(path) => out.push(WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: path,
                        via,
                    }),
                    None => out.push(WorkspaceEdgeTarget::EscapesWorkspace {
                        raw_specifier: target.to_owned(),
                        via,
                    }),
                }
            }
        }
        SpecifierClass::Absolute => {
            if let Some(ws_root) = canonical_workspace_root
                && let Ok(rel) = Path::new(strip_query_and_fragment(target)).strip_prefix(ws_root)
            {
                out.push(WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: to_posix_rel(rel),
                    via,
                });
            }
        }
        SpecifierClass::SubpathImport | SpecifierClass::Protocol => {}
    }
}

/// Scan all JS/TS source files inside a workspace member directory with default
/// strict options. Fails closed on parse errors, symlink escapes, or safety
/// budget overflows.
pub fn scan_member_edges_checked(member_dir: &Path) -> io::Result<MemberEdgeScan> {
    scan_member_edges_with_options(member_dir, &EdgeScanOptions::default())
}

/// Scan JS/TS source files inside a workspace member directory with configurable
/// parallelism, strictness, nested-package handling, and symlink recording.
pub fn scan_member_edges_with_options(
    member_dir: &Path,
    options: &EdgeScanOptions<'_>,
) -> io::Result<MemberEdgeScan> {
    let cache = MemberEdgeCache::open_for_member(member_dir);
    scan_member_edges_with_cache(member_dir, options, cache, now_unix_nanos())
}

// ─── Member-Sharded Edge Cache (`LPMSIE02`) ────────────────────────

#[derive(Debug, Clone)]
struct CachedRawEdge {
    line: u32,
    kind: ModuleEdgeKind,
    specifier: String,
}

#[derive(Debug, Clone)]
struct CachedEdgeFileEntry {
    stamp: SourceFileStamp,
    opened_bytes: u64,
    content_bytes: u64,
    has_star_reexport: bool,
    exported_bindings: Vec<String>,
    edges: Vec<CachedRawEdge>,
}

struct MemberEdgeCache {
    path: PathBuf,
    entries: HashMap<String, CachedEdgeFileEntry>,
    dirty: bool,
}

impl MemberEdgeCache {
    fn open_for_member(member_dir: &Path) -> Option<Self> {
        if let Ok(raw) = std::env::var("LPM_SOURCE_IMPORT_CACHE")
            && matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        {
            return None;
        }
        let root = lpm_common::LpmRoot::from_env().ok()?;
        let canonical =
            std::fs::canonicalize(member_dir).unwrap_or_else(|_| member_dir.to_path_buf());
        let mut hasher = Sha256::new();
        hasher.update(canonical.to_string_lossy().as_bytes());
        let key = hex::encode(hasher.finalize());
        let path = root
            .cache_root()
            .join("source-edges")
            .join(format!("{key}.bin"));
        Some(Self::load_at(path))
    }

    fn load_at(path: PathBuf) -> Self {
        let entries = lpm_common::read_file_capped(&path, SOURCE_IMPORT_CACHE_MAX_BYTES)
            .ok()
            .and_then(|bytes| decode_edge_cache(&bytes))
            .unwrap_or_default();
        Self {
            path,
            entries,
            dirty: false,
        }
    }

    fn save_if_dirty(&self) {
        if !self.dirty {
            return;
        }
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let encoded = encode_edge_cache(&self.entries, SOURCE_IMPORT_CACHE_MAX_BYTES as usize);
        let _ = lpm_common::write_file_atomic_with_options(
            &self.path,
            encoded,
            lpm_common::AtomicWriteOptions::new().owner_only(),
        );
    }
}

fn encode_edge_cache(entries: &HashMap<String, CachedEdgeFileEntry>, max_bytes: usize) -> Vec<u8> {
    let ver_bytes = SOURCE_IMPORT_SCANNER_VERSION.as_bytes();
    let ver_len = u16::try_from(ver_bytes.len()).unwrap_or(0);
    let header_len = EDGE_CACHE_MAGIC.len() + 2 + usize::from(ver_len) + 4;
    let mut out = Vec::with_capacity(
        entries
            .len()
            .saturating_mul(128)
            .saturating_add(header_len)
            .min(max_bytes),
    );
    out.extend_from_slice(EDGE_CACHE_MAGIC);
    out.extend_from_slice(&ver_len.to_le_bytes());
    out.extend_from_slice(&ver_bytes[..usize::from(ver_len)]);
    let count_offset = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());

    let mut written_count = 0u32;
    for (rel_path, entry) in entries.iter().take(SOURCE_IMPORT_CACHE_MAX_ENTRIES) {
        let Ok(path_len) = u32::try_from(rel_path.len()) else {
            continue;
        };
        let edge_count = entry
            .edges
            .len()
            .min(SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE);
        let export_count = entry
            .exported_bindings
            .len()
            .min(EDGE_CACHE_MAX_EXPORTS_PER_FILE);
        let (Ok(edge_count_u32), Ok(export_count_u32)) =
            (u32::try_from(edge_count), u32::try_from(export_count))
        else {
            continue;
        };
        let mut entry_bytes = 4usize
            .saturating_add(rel_path.len())
            .saturating_add(8 + 8 + 4 + 8 + 4 + 8 + 8 + 8 + 8 + 1 + 4 + 4);
        for binding in entry.exported_bindings.iter().take(export_count) {
            entry_bytes = entry_bytes.saturating_add(4).saturating_add(binding.len());
        }
        for edge in entry.edges.iter().take(edge_count) {
            entry_bytes = entry_bytes
                .saturating_add(4 + 1 + 4)
                .saturating_add(edge.specifier.len());
        }
        if out.len().saturating_add(entry_bytes) > max_bytes {
            break;
        }

        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(rel_path.as_bytes());
        out.extend_from_slice(&entry.stamp.size.to_le_bytes());
        out.extend_from_slice(&entry.stamp.mtime_secs.to_le_bytes());
        out.extend_from_slice(&entry.stamp.mtime_nanos.to_le_bytes());
        out.extend_from_slice(&entry.stamp.ctime_secs.to_le_bytes());
        out.extend_from_slice(&entry.stamp.ctime_nanos.to_le_bytes());
        out.extend_from_slice(&entry.stamp.dev.to_le_bytes());
        out.extend_from_slice(&entry.stamp.ino.to_le_bytes());
        out.extend_from_slice(&entry.opened_bytes.to_le_bytes());
        out.extend_from_slice(&entry.content_bytes.to_le_bytes());
        out.push(u8::from(entry.has_star_reexport));
        out.extend_from_slice(&export_count_u32.to_le_bytes());
        for binding in entry.exported_bindings.iter().take(export_count) {
            let len = u32::try_from(binding.len()).unwrap_or(0);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(binding.as_bytes());
        }
        out.extend_from_slice(&edge_count_u32.to_le_bytes());
        for edge in entry.edges.iter().take(edge_count) {
            out.extend_from_slice(&edge.line.to_le_bytes());
            out.push(edge.kind as u8);
            let spec_len = u32::try_from(edge.specifier.len()).unwrap_or(0);
            out.extend_from_slice(&spec_len.to_le_bytes());
            out.extend_from_slice(edge.specifier.as_bytes());
        }
        written_count += 1;
    }
    out[count_offset..count_offset + 4].copy_from_slice(&written_count.to_le_bytes());
    out
}

fn decode_edge_cache(bytes: &[u8]) -> Option<HashMap<String, CachedEdgeFileEntry>> {
    if bytes.len() < 14 || &bytes[..8] != EDGE_CACHE_MAGIC {
        return None;
    }
    let mut pos = 8usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let slice = bytes.get(*pos..end)?;
        *pos = end;
        Some(slice)
    };
    let read_u16 = |pos: &mut usize| -> Option<u16> {
        Some(u16::from_le_bytes(take(pos, 2)?.try_into().ok()?))
    };
    let read_u32 = |pos: &mut usize| -> Option<u32> {
        Some(u32::from_le_bytes(take(pos, 4)?.try_into().ok()?))
    };
    let read_u64 = |pos: &mut usize| -> Option<u64> {
        Some(u64::from_le_bytes(take(pos, 8)?.try_into().ok()?))
    };
    let read_i64 = |pos: &mut usize| -> Option<i64> {
        Some(i64::from_le_bytes(take(pos, 8)?.try_into().ok()?))
    };

    let ver_len = usize::from(read_u16(&mut pos)?);
    if take(&mut pos, ver_len)? != SOURCE_IMPORT_SCANNER_VERSION.as_bytes() {
        return None;
    }
    let count = usize::try_from(read_u32(&mut pos)?).ok()?;
    if count > SOURCE_IMPORT_CACHE_MAX_ENTRIES {
        return None;
    }
    let mut entries = HashMap::with_capacity(count);
    for _ in 0..count {
        let path_len = usize::try_from(read_u32(&mut pos)?).ok()?;
        let rel_path = std::str::from_utf8(take(&mut pos, path_len)?)
            .ok()?
            .to_owned();
        let stamp = SourceFileStamp {
            size: read_u64(&mut pos)?,
            mtime_secs: read_i64(&mut pos)?,
            mtime_nanos: read_u32(&mut pos)?,
            ctime_secs: read_i64(&mut pos)?,
            ctime_nanos: read_u32(&mut pos)?,
            dev: read_u64(&mut pos)?,
            ino: read_u64(&mut pos)?,
        };
        let opened_bytes = read_u64(&mut pos)?;
        let content_bytes = read_u64(&mut pos)?;
        if opened_bytes != stamp.size || content_bytes != stamp.size {
            return None;
        }
        let has_star_reexport = *take(&mut pos, 1)?.first()? != 0;
        let export_count = usize::try_from(read_u32(&mut pos)?).ok()?;
        if export_count > EDGE_CACHE_MAX_EXPORTS_PER_FILE {
            return None;
        }
        let mut exported_bindings = Vec::with_capacity(export_count);
        for _ in 0..export_count {
            let len = usize::try_from(read_u32(&mut pos)?).ok()?;
            let name = std::str::from_utf8(take(&mut pos, len)?).ok()?.to_owned();
            exported_bindings.push(name);
        }
        let edge_count = usize::try_from(read_u32(&mut pos)?).ok()?;
        if edge_count > SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE {
            return None;
        }
        let mut edges = Vec::with_capacity(edge_count);
        for _ in 0..edge_count {
            let line = read_u32(&mut pos)?;
            let kind = ModuleEdgeKind::from_byte(*take(&mut pos, 1)?.first()?)?;
            let spec_len = usize::try_from(read_u32(&mut pos)?).ok()?;
            let specifier = std::str::from_utf8(take(&mut pos, spec_len)?)
                .ok()?
                .to_owned();
            edges.push(CachedRawEdge {
                line,
                kind,
                specifier,
            });
        }
        entries.insert(
            rel_path,
            CachedEdgeFileEntry {
                stamp,
                opened_bytes,
                content_bytes,
                has_star_reexport,
                exported_bindings,
                edges,
            },
        );
    }
    if pos != bytes.len() {
        return None;
    }
    Some(entries)
}

// ─── Member Directory Walk & AST Parsing ───────────────────────────

struct PendingEdgeFile {
    dir: Arc<Dir>,
    file_name: OsString,
    relative_path: PathBuf,
    posix_rel: String,
    display_path: PathBuf,
}

enum PendingEdgeItem {
    Cold(PendingEdgeFile),
    Cached(ParsedEdgeFile),
}

struct ParsedEdgeFile {
    posix_rel: String,
    display_path: PathBuf,
    stamp: Option<SourceFileStamp>,
    opened_bytes: u64,
    content_bytes: u64,
    scanned: ScannedSourceFile,
    raw_edges: Vec<CachedRawEdge>,
    raw_overflowed: bool,
}

struct EdgeScanState<'a> {
    member_dir: &'a Path,
    options: &'a EdgeScanOptions<'a>,
    excluded_subdirs: HashSet<&'a str>,
    files_count: usize,
    total_bytes: u64,
    entries_count: usize,
    total_edges: usize,
    scanned_files: Vec<ScannedSourceFile>,
    skipped_files: Vec<SkippedSourceFile>,
    symlinks: Vec<DiscoveredSymlink>,
    pending: Vec<PendingEdgeItem>,
    pending_cold: usize,
    pending_dirs: usize,
    pending_bytes: u64,
    batch_generation: u64,
    parser_allocator: Allocator,
    cache: Option<&'a mut MemberEdgeCache>,
    visited_keys: Option<HashSet<String>>,
    now_nanos: i128,
}

fn scan_member_edges_with_cache(
    member_dir: &Path,
    options: &EdgeScanOptions<'_>,
    mut cache: Option<MemberEdgeCache>,
    now_nanos: i128,
) -> io::Result<MemberEdgeScan> {
    let project = Arc::new(
        Dir::open_ambient_dir(member_dir, cap_std::ambient_authority())
            .map_err(|source| scan_io_error("open member directory", member_dir, source))?,
    );

    let (subpath_imports, package_exports, package_entrypoints) =
        match read_regular_config_in_dir(&project, member_dir, "package.json")? {
            Some(content) => parse_package_json_edge_metadata(
                lpm_common::strip_utf8_bom_str(&content),
                options.strict,
            )?,
            None => (HashMap::new(), None, Vec::new()),
        };

    let (tsconfig_base_url, tsconfig_paths) = load_tsconfig_chain_for_member(
        &project,
        member_dir,
        options.workspace_root,
        options.member_rel_dir,
        options.strict,
    )?;

    let excluded_subdirs: HashSet<&str> = options
        .excluded_member_subdirs
        .iter()
        .map(String::as_str)
        .collect();
    let track_visited = cache.is_some();
    let mut state = EdgeScanState {
        member_dir,
        options,
        excluded_subdirs,
        files_count: 0,
        total_bytes: 0,
        entries_count: 0,
        total_edges: 0,
        scanned_files: Vec::new(),
        skipped_files: Vec::new(),
        symlinks: Vec::new(),
        pending: Vec::with_capacity(64),
        pending_cold: 0,
        pending_dirs: 0,
        pending_bytes: 0,
        batch_generation: 1,
        parser_allocator: Allocator::default(),
        cache: cache.as_mut(),
        visited_keys: track_visited.then(HashSet::new),
        now_nanos,
    };

    let scan_result = (|| -> io::Result<()> {
        walk_edge_dir(Arc::clone(&project), Path::new(""), true, 0, &mut state)?;
        flush_edge_batch(&mut state)?;
        Ok(())
    })();

    let mut scanned_files = std::mem::take(&mut state.scanned_files);
    let mut skipped_files = std::mem::take(&mut state.skipped_files);
    let mut symlinks = std::mem::take(&mut state.symlinks);
    let visited_keys = state.visited_keys.take();
    drop(state);

    match scan_result {
        Ok(()) => {
            if let (Some(cache), Some(visited)) = (cache.as_mut(), visited_keys.as_ref()) {
                let before = cache.entries.len();
                cache.entries.retain(|k, _| visited.contains(k));
                if cache.entries.len() != before {
                    cache.dirty = true;
                }
            }
            if let Some(cache) = cache {
                cache.save_if_dirty();
            }
            scanned_files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
            skipped_files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
            symlinks.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
            Ok(MemberEdgeScan {
                files: scanned_files,
                subpath_imports,
                tsconfig_paths,
                tsconfig_base_url,
                package_exports,
                package_entrypoints,
                skipped_files,
                symlinks,
            })
        }
        Err(err) => {
            if let Some(cache) = cache {
                cache.save_if_dirty();
            }
            Err(err)
        }
    }
}

fn should_skip_edge_dir(name_str: &str, depth: usize, strict_governance: bool) -> bool {
    if ALWAYS_SKIP_DIRS.contains(&name_str) {
        return true;
    }
    if depth == 0 && ROOT_ONLY_SKIP_DIRS.contains(&name_str) {
        return true;
    }
    // At member root (`depth == 0`), dot-directories like `.github` or `.vscode`
    // are skipped; inside source trees (`depth > 0`) in governance mode,
    // dot-directories like `src/.hidden/` are scanned so they cannot hide
    // boundary violations.
    if !strict_governance && name_str.starts_with('.') {
        return true;
    }
    if strict_governance && depth == 0 && name_str.starts_with('.') {
        return true;
    }
    false
}

fn walk_edge_dir(
    directory: Arc<Dir>,
    relative_dir: &Path,
    is_member_root: bool,
    depth: usize,
    state: &mut EdgeScanState<'_>,
) -> io::Result<()> {
    let display_dir = state.member_dir.join(relative_dir);
    let check_nested_package = !is_member_root && state.options.stop_at_nested_packages;
    if depth > SOURCE_SCAN_MAX_DEPTH {
        if check_nested_package && directory.symlink_metadata("package.json").is_ok() {
            return Ok(());
        }
        return Err(scan_limit_error(
            "directory depth",
            SOURCE_SCAN_MAX_DEPTH,
            &display_dir,
        ));
    }

    let entries = directory
        .entries()
        .map_err(|source| scan_io_error("read source directory", &display_dir, source))?;
    let mut dir_entries: Vec<(OsString, Option<cap_std::fs::FileType>)> = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|source| scan_io_error("read source directory entry", &display_dir, source))?;
        let file_name = entry.file_name();
        if check_nested_package {
            if file_name == "package.json" {
                return Ok(());
            }
            if file_name
                .to_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("package.json"))
                && directory.symlink_metadata("package.json").is_ok()
            {
                return Ok(());
            }
        }
        if state
            .entries_count
            .checked_add(dir_entries.len().saturating_add(1))
            .is_none_or(|total| total > SOURCE_SCAN_MAX_ENTRIES)
        {
            if check_nested_package && directory.symlink_metadata("package.json").is_ok() {
                return Ok(());
            }
            return Err(scan_limit_error(
                "directory entry count",
                SOURCE_SCAN_MAX_ENTRIES,
                &display_dir,
            ));
        }
        dir_entries.push((file_name, entry.file_type().ok()));
    }
    state.entries_count = state
        .entries_count
        .checked_add(dir_entries.len())
        .ok_or_else(|| {
            scan_limit_error(
                "directory entry count",
                SOURCE_SCAN_MAX_ENTRIES,
                &display_dir,
            )
        })?;
    dir_entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let strict_gov = !state.options.stop_at_nested_packages;
    let mut dir_batch_gen: Option<u64> = None;
    for (name, known_type) in dir_entries {
        let path = relative_dir.join(&name);
        if let Some(ft) = known_type {
            if ft.is_symlink() && !state.options.collect_symlinks {
                continue;
            }
            if ft.is_file() && !is_source_file(&path, true) {
                continue;
            }
            if ft.is_dir() {
                let name_str = name.to_string_lossy();
                if should_skip_edge_dir(&name_str, depth, strict_gov) {
                    continue;
                }
            }
        }
        let display_path = state.member_dir.join(&path);
        let metadata = directory
            .symlink_metadata(&name)
            .map_err(|source| scan_io_error("inspect source entry", &display_path, source))?;
        if metadata.is_symlink() {
            if state.options.collect_symlinks {
                let raw_target = std::fs::read_link(&display_path)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let canonical_target = std::fs::canonicalize(&display_path).ok();
                state.symlinks.push(DiscoveredSymlink {
                    relative_path: to_posix_rel(&path),
                    canonical_target,
                    raw_target,
                });
            }
            continue;
        }
        if metadata.is_dir() {
            let name_str = name.to_string_lossy();
            if should_skip_edge_dir(&name_str, depth, strict_gov) {
                continue;
            }
            if !state.excluded_subdirs.is_empty() {
                let posix_dir = to_posix_rel(&path);
                if state.excluded_subdirs.contains(posix_dir.as_str()) {
                    continue;
                }
            }
            let child = Arc::new(directory.open_dir_nofollow(&name).map_err(|source| {
                scan_io_error(
                    "open source directory without following links",
                    &display_path,
                    source,
                )
            })?);
            walk_edge_dir(child, &path, false, depth + 1, state)?;
        } else if metadata.is_file() && is_source_file(&path, true) {
            queue_edge_file(
                &directory,
                name,
                path,
                display_path,
                &metadata,
                &mut dir_batch_gen,
                state,
            )?;
        }
    }
    Ok(())
}

fn to_posix_rel(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn queue_edge_file(
    directory: &Arc<Dir>,
    file_name: OsString,
    relative_path: PathBuf,
    display_path: PathBuf,
    metadata: &cap_std::fs::Metadata,
    dir_batch_gen: &mut Option<u64>,
    state: &mut EdgeScanState<'_>,
) -> io::Result<()> {
    let posix_rel = to_posix_rel(&relative_path);
    let expected_bytes = metadata.len();
    if expected_bytes > SOURCE_SCAN_MAX_FILE_BYTES {
        if state.options.strict {
            return Err(scan_limit_error(
                "per-file byte",
                SOURCE_SCAN_MAX_FILE_BYTES,
                &display_path,
            ));
        }
        state.skipped_files.push(SkippedSourceFile {
            relative_path: posix_rel,
            reason: format!(
                "file exceeds {SOURCE_SCAN_MAX_FILE_BYTES}-byte scan limit ({expected_bytes} bytes)"
            ),
        });
        return Ok(());
    }
    // Enforce aggregate byte budget BEFORE queueing so cold or cached batches
    // never read or buffer past SOURCE_SCAN_MAX_TOTAL_BYTES.
    if state
        .total_bytes
        .checked_add(state.pending_bytes)
        .and_then(|bytes| bytes.checked_add(expected_bytes))
        .is_none_or(|bytes| bytes > SOURCE_SCAN_MAX_TOTAL_BYTES)
    {
        return Err(scan_limit_error(
            "aggregate byte",
            SOURCE_SCAN_MAX_TOTAL_BYTES,
            &display_path,
        ));
    }
    state.files_count = state
        .files_count
        .checked_add(1)
        .ok_or_else(|| scan_limit_error("file count", SOURCE_SCAN_MAX_FILES, &display_path))?;
    if state.files_count > SOURCE_SCAN_MAX_FILES {
        return Err(scan_limit_error(
            "file count",
            SOURCE_SCAN_MAX_FILES,
            &display_path,
        ));
    }

    if let Some(visited) = state.visited_keys.as_mut() {
        visited.insert(posix_rel.clone());
    }

    // Check cache key + size BEFORE querying `from_dir_entry` so Windows cold
    // scans never open an extra file handle per uncached file.
    if let Some(cache) = state.cache.as_deref()
        && let Some(cached) = cache.entries.get(&posix_rel)
        && cached.stamp.size == expected_bytes
        && let Some(stamp) = SourceFileStamp::from_dir_entry(directory, &file_name, metadata)
        && stamp.is_racily_clean_safe(state.now_nanos)
        && cached.stamp == stamp
    {
        let edges = cached
            .edges
            .iter()
            .map(|raw| ModuleEdge {
                source_file: posix_rel.clone(),
                line: raw.line as usize,
                specifier: raw.specifier.clone(),
                kind: raw.kind,
                class: classify_specifier(&raw.specifier),
            })
            .collect();
        let parsed = ParsedEdgeFile {
            posix_rel: posix_rel.clone(),
            display_path,
            stamp: Some(stamp),
            opened_bytes: cached.opened_bytes,
            content_bytes: cached.content_bytes,
            scanned: ScannedSourceFile {
                relative_path: posix_rel,
                edges,
                exported_bindings: cached.exported_bindings.clone(),
                has_star_reexport: cached.has_star_reexport,
            },
            raw_edges: Vec::new(),
            raw_overflowed: false,
        };
        if state.pending.is_empty() {
            return absorb_parsed_edge_file(parsed, state, false);
        }
        state.pending_bytes = state.pending_bytes.saturating_add(cached.opened_bytes);
        state.pending.push(PendingEdgeItem::Cached(parsed));
        if state.pending.len() >= SOURCE_SCAN_BATCH_MAX_FILES
            || state.pending_bytes >= SOURCE_SCAN_BATCH_MAX_BYTES
        {
            flush_edge_batch(state)?;
        }
        return Ok(());
    }

    if *dir_batch_gen != Some(state.batch_generation) {
        *dir_batch_gen = Some(state.batch_generation);
        state.pending_dirs += 1;
    }
    state.pending_cold += 1;
    state.pending_bytes = state.pending_bytes.saturating_add(expected_bytes);
    state.pending.push(PendingEdgeItem::Cold(PendingEdgeFile {
        dir: Arc::clone(directory),
        file_name,
        relative_path,
        posix_rel,
        display_path,
    }));

    if state.pending.len() >= SOURCE_SCAN_BATCH_MAX_FILES
        || state.pending_dirs >= SOURCE_SCAN_BATCH_MAX_DIRS
        || state.pending_bytes >= SOURCE_SCAN_BATCH_MAX_BYTES
    {
        flush_edge_batch(state)?;
    }
    Ok(())
}

fn flush_edge_batch(state: &mut EdgeScanState<'_>) -> io::Result<()> {
    if state.pending.is_empty() {
        return Ok(());
    }
    let batch = std::mem::take(&mut state.pending);
    let cold_count = state.pending_cold;
    state.pending_cold = 0;
    state.pending_dirs = 0;
    state.pending_bytes = 0;
    state.batch_generation = state.batch_generation.wrapping_add(1);
    let collect_raw = state.cache.is_some();
    let strict = state.options.strict;

    if state.options.allow_parallel
        && cold_count >= SOURCE_SCAN_PARALLEL_THRESHOLD
        && let Some(pool) = source_scan_pool()
    {
        let mut slots: Vec<Option<(io::Result<ParsedEdgeFile>, bool)>> =
            (0..batch.len()).map(|_| None).collect();
        let mut cold_jobs: Vec<(usize, PendingEdgeFile)> = Vec::with_capacity(cold_count);
        for (idx, item) in batch.into_iter().enumerate() {
            match item {
                PendingEdgeItem::Cold(file) => cold_jobs.push((idx, file)),
                PendingEdgeItem::Cached(parsed) => slots[idx] = Some((Ok(parsed), false)),
            }
        }
        let mut cold_results: Vec<(usize, String, io::Result<ParsedEdgeFile>)> =
            Vec::with_capacity(cold_jobs.len());
        pool.install(|| {
            cold_jobs
                .into_par_iter()
                .map(|(idx, file)| {
                    let posix_rel = file.posix_rel.clone();
                    let res = EDGE_SCAN_ALLOCATOR.with(|cell| {
                        let mut allocator = cell.borrow_mut();
                        let res = parse_pending_edge_file(file, collect_raw, &mut allocator);
                        if allocator.capacity() > MAX_RETAINED_ALLOCATOR_BYTES {
                            *allocator = Allocator::default();
                        }
                        res
                    });
                    (idx, posix_rel, res)
                })
                .collect_into_vec(&mut cold_results);
        });
        let mut skipped_by_idx: HashMap<usize, SkippedSourceFile> = HashMap::new();
        for (idx, posix_rel, res) in cold_results {
            match res {
                Ok(parsed) => slots[idx] = Some((Ok(parsed), true)),
                Err(err) if !strict => {
                    skipped_by_idx.insert(
                        idx,
                        SkippedSourceFile {
                            relative_path: posix_rel,
                            reason: err.to_string(),
                        },
                    );
                }
                Err(err) => slots[idx] = Some((Err(err), true)),
            }
        }
        for (idx, slot) in slots.into_iter().enumerate() {
            if let Some(skipped) = skipped_by_idx.remove(&idx) {
                state.skipped_files.push(skipped);
            } else if let Some((res, was_parsed)) = slot {
                absorb_parsed_edge_file(res?, state, was_parsed)?;
            }
        }
        return Ok(());
    }

    for item in batch {
        match item {
            PendingEdgeItem::Cold(file) => {
                let posix_rel = file.posix_rel.clone();
                let parsed =
                    parse_pending_edge_file(file, collect_raw, &mut state.parser_allocator);
                if state.parser_allocator.capacity() > MAX_RETAINED_ALLOCATOR_BYTES {
                    state.parser_allocator = Allocator::default();
                }
                match parsed {
                    Ok(parsed) => absorb_parsed_edge_file(parsed, state, true)?,
                    Err(err) if !strict => {
                        state.skipped_files.push(SkippedSourceFile {
                            relative_path: posix_rel,
                            reason: err.to_string(),
                        });
                    }
                    Err(err) => return Err(err),
                }
            }
            PendingEdgeItem::Cached(parsed) => {
                absorb_parsed_edge_file(parsed, state, false)?;
            }
        }
    }
    Ok(())
}

fn absorb_parsed_edge_file(
    parsed: ParsedEdgeFile,
    state: &mut EdgeScanState<'_>,
    was_parsed: bool,
) -> io::Result<()> {
    if state
        .total_bytes
        .checked_add(parsed.opened_bytes)
        .is_none_or(|bytes| bytes > SOURCE_SCAN_MAX_TOTAL_BYTES)
    {
        return Err(scan_limit_error(
            "aggregate byte",
            SOURCE_SCAN_MAX_TOTAL_BYTES,
            &parsed.display_path,
        ));
    }
    state.total_bytes = state
        .total_bytes
        .checked_add(parsed.content_bytes)
        .ok_or_else(|| {
            scan_limit_error(
                "aggregate byte",
                SOURCE_SCAN_MAX_TOTAL_BYTES,
                &parsed.display_path,
            )
        })?;
    if state.total_bytes > SOURCE_SCAN_MAX_TOTAL_BYTES {
        return Err(scan_limit_error(
            "aggregate byte",
            SOURCE_SCAN_MAX_TOTAL_BYTES,
            &parsed.display_path,
        ));
    }
    state.total_edges = state
        .total_edges
        .checked_add(parsed.scanned.edges.len())
        .ok_or_else(|| {
            scan_limit_error(
                "import finding",
                SOURCE_SCAN_MAX_IMPORTS,
                &parsed.display_path,
            )
        })?;
    if state.total_edges > SOURCE_SCAN_MAX_IMPORTS {
        return Err(scan_limit_error(
            "import finding",
            SOURCE_SCAN_MAX_IMPORTS,
            &parsed.display_path,
        ));
    }

    if was_parsed
        && let Some(cache) = state.cache.as_deref_mut()
        && let Some(stamp) = parsed.stamp
        && parsed.opened_bytes == parsed.content_bytes
        && parsed.opened_bytes == stamp.size
        && !parsed.raw_overflowed
        && stamp.is_racily_clean_safe(state.now_nanos)
        && parsed.raw_edges.len() <= SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE
        && parsed.scanned.exported_bindings.len() <= EDGE_CACHE_MAX_EXPORTS_PER_FILE
    {
        cache.entries.insert(
            parsed.posix_rel,
            CachedEdgeFileEntry {
                stamp,
                opened_bytes: parsed.opened_bytes,
                content_bytes: parsed.content_bytes,
                has_star_reexport: parsed.scanned.has_star_reexport,
                exported_bindings: parsed.scanned.exported_bindings.clone(),
                edges: parsed.raw_edges,
            },
        );
        cache.dirty = true;
    }

    state.scanned_files.push(parsed.scanned);
    Ok(())
}

fn parse_pending_edge_file(
    file: PendingEdgeFile,
    collect_raw: bool,
    allocator: &mut Allocator,
) -> io::Result<ParsedEdgeFile> {
    let PendingEdgeFile {
        dir,
        file_name,
        relative_path,
        posix_rel,
        display_path,
    } = file;

    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK);
    let opened = dir.open_with(&file_name, &options).map_err(|source| {
        scan_io_error(
            "open source file without following links",
            &display_path,
            source,
        )
    })?;
    let metadata = opened
        .metadata()
        .map_err(|source| scan_io_error("inspect opened source file", &display_path, source))?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "source path is not a safe regular file at {}",
                display_path.display()
            ),
        ));
    }
    let opened_bytes = metadata.len();
    if opened_bytes > SOURCE_SCAN_MAX_FILE_BYTES {
        return Err(scan_limit_error(
            "per-file byte",
            SOURCE_SCAN_MAX_FILE_BYTES,
            &display_path,
        ));
    }
    let std_file = opened.into_std();
    #[cfg(windows)]
    let stamp = lpm_common::windows_regular_file_stamp_from_open_file(&std_file)
        .and_then(SourceFileStamp::from_windows_stamp);
    #[cfg(not(windows))]
    let stamp = SourceFileStamp::from_cap_metadata(&metadata);
    let content = lpm_common::read_text_file_capped_from_open_file_with_known_size(
        std_file,
        &display_path,
        SOURCE_SCAN_MAX_FILE_BYTES,
        opened_bytes,
    )
    .map_err(|source| io::Error::new(io::ErrorKind::InvalidData, source))?;
    let content_bytes = u64::try_from(content.len()).unwrap_or(u64::MAX);

    let source_type = SourceType::from_path(&relative_path).map_err(|source| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "failed to determine source type for {}: {source}",
                display_path.display()
            ),
        )
    })?;

    let (scanned, raw_edges, raw_overflowed) = parse_edges_from_source(
        &content,
        source_type,
        &posix_rel,
        &display_path,
        collect_raw,
        allocator,
    )?;

    Ok(ParsedEdgeFile {
        posix_rel,
        display_path,
        stamp,
        opened_bytes,
        content_bytes,
        scanned,
        raw_edges,
        raw_overflowed,
    })
}

fn parse_edges_from_source(
    content: &str,
    source_type: SourceType,
    posix_rel: &str,
    display_path: &Path,
    collect_raw: bool,
    allocator: &mut Allocator,
) -> io::Result<(ScannedSourceFile, Vec<CachedRawEdge>, bool)> {
    allocator.reset();
    let parsed = Parser::new(allocator, content, source_type).parse();
    let parse_error = parsed.diagnostics.errors().next().map(|error| {
        format!(
            "failed to parse source file {}: {error}",
            display_path.display()
        )
    });
    if let Some(message) = parse_error {
        drop(parsed);
        allocator.reset();
        return Err(io::Error::new(io::ErrorKind::InvalidData, message));
    }

    let mut found: Vec<(u32, Cow<'_, str>, ModuleEdgeKind)> = Vec::with_capacity(
        parsed.module_record.requested_modules.len() + parsed.module_record.dynamic_imports.len(),
    );
    for (specifier, occurrences) in &parsed.module_record.requested_modules {
        let spec = specifier.as_str();
        for occurrence in occurrences {
            let kind = match (occurrence.is_import, occurrence.is_type) {
                (true, false) => ModuleEdgeKind::StaticImport,
                (true, true) => ModuleEdgeKind::TypeImport,
                (false, false) => ModuleEdgeKind::ReExport,
                (false, true) => ModuleEdgeKind::TypeReExport,
            };
            found.push((occurrence.statement_span.start, Cow::Borrowed(spec), kind));
        }
    }

    let content_bytes = content.as_bytes();
    if !parsed.module_record.dynamic_imports.is_empty()
        || needs_runtime_import_ast_walk(content_bytes)
    {
        let mut collector = AllEdgesRuntimeCollector { edges: &mut found };
        collector.visit_program(&parsed.program);
    }

    let mut exported_set: BTreeSet<String> = parsed
        .module_record
        .exported_bindings
        .keys()
        .map(|name| name.as_str().to_owned())
        .collect();
    for entry in parsed
        .module_record
        .local_export_entries
        .iter()
        .chain(parsed.module_record.indirect_export_entries.iter())
    {
        match &entry.export_name {
            oxc_syntax::module_record::ExportExportName::Name(name_span) => {
                exported_set.insert(name_span.name.as_str().to_owned());
            }
            oxc_syntax::module_record::ExportExportName::Default(_) => {
                exported_set.insert("default".to_owned());
            }
            oxc_syntax::module_record::ExportExportName::Null => {}
        }
    }
    let exported_bindings: Vec<String> = exported_set.into_iter().collect();
    let has_star_reexport = !parsed.module_record.star_export_entries.is_empty();

    found.sort_unstable_by_key(|(offset, _, _)| *offset);

    let mut line = 1usize;
    let mut cursor = 0usize;
    let mut edges = Vec::with_capacity(found.len());
    let mut raw_edges = if collect_raw {
        Vec::with_capacity(found.len().min(SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE))
    } else {
        Vec::new()
    };
    let mut raw_overflowed = false;

    for (offset, specifier, kind) in found {
        let end = (offset as usize).min(content_bytes.len());
        if end > cursor {
            line += memchr::memchr_iter(b'\n', &content_bytes[cursor..end]).count();
            cursor = end;
        }
        let spec_str = specifier.as_ref();
        if collect_raw && !raw_overflowed {
            if raw_edges.len() >= SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE {
                raw_overflowed = true;
                raw_edges.clear();
            } else if let Ok(line_u32) = u32::try_from(line) {
                raw_edges.push(CachedRawEdge {
                    line: line_u32,
                    kind,
                    specifier: spec_str.to_owned(),
                });
            }
        }
        if edges.len() >= SOURCE_SCAN_MAX_IMPORTS {
            drop(parsed);
            allocator.reset();
            return Err(scan_limit_error(
                "import finding",
                SOURCE_SCAN_MAX_IMPORTS,
                display_path,
            ));
        }
        let class = classify_specifier(spec_str);
        edges.push(ModuleEdge {
            source_file: posix_rel.to_owned(),
            line,
            specifier: specifier.into_owned(),
            kind,
            class,
        });
    }

    drop(parsed);
    allocator.reset();
    Ok((
        ScannedSourceFile {
            relative_path: posix_rel.to_owned(),
            edges,
            exported_bindings,
            has_star_reexport,
        },
        raw_edges,
        raw_overflowed,
    ))
}

fn static_string_from_expr<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    match expr {
        Expression::StringLiteral(lit) => lit.value.as_str(),
        Expression::TemplateLiteral(tpl) if tpl.expressions.is_empty() && tpl.quasis.len() == 1 => {
            tpl.quasis[0].value.cooked.as_ref().and_then(|s| s.as_str())
        }
        Expression::ParenthesizedExpression(paren) => static_string_from_expr(&paren.expression),
        _ => None,
    }
}

fn static_string_from_arg<'a>(arg: &'a Argument<'a>) -> Option<&'a str> {
    arg.as_expression().and_then(static_string_from_expr)
}

fn is_require_callee(callee: &Expression<'_>) -> bool {
    match callee {
        Expression::Identifier(ident) => ident.name.as_str() == "require",
        Expression::StaticMemberExpression(member) => {
            matches!(&member.object, Expression::Identifier(obj) if obj.name.as_str() == "module")
                && member.property.name.as_str() == "require"
        }
        _ => false,
    }
}

struct AllEdgesRuntimeCollector<'a, 'b> {
    edges: &'b mut Vec<(u32, Cow<'a, str>, ModuleEdgeKind)>,
}

impl<'a> Visit<'a> for AllEdgesRuntimeCollector<'_, '_> {
    fn visit_ts_import_type(&mut self, import: &TSImportType<'a>) {
        if let Some(source) = import.source.value.as_str() {
            self.edges.push((
                import.span.start,
                Cow::Owned(source.to_owned()),
                ModuleEdgeKind::TypeImport,
            ));
        }
        walk_ts_import_type(self, import);
    }

    fn visit_ts_import_equals_declaration(&mut self, import: &TSImportEqualsDeclaration<'a>) {
        if let TSModuleReference::ExternalModuleReference(reference) = &import.module_reference
            && let Some(source) = reference.expression.value.as_str()
        {
            let kind = if import.import_kind.is_type() {
                ModuleEdgeKind::TypeImport
            } else {
                ModuleEdgeKind::Require
            };
            self.edges
                .push((import.span.start, Cow::Owned(source.to_owned()), kind));
        }
        walk_ts_import_equals_declaration(self, import);
    }

    fn visit_call_expression(&mut self, expression: &CallExpression<'a>) {
        if let Some(specifier) = expression.common_js_require()
            && let Some(source) = specifier.value.as_str()
        {
            self.edges.push((
                expression.span.start,
                Cow::Owned(source.to_owned()),
                ModuleEdgeKind::Require,
            ));
        } else if is_require_callee(&expression.callee)
            && expression.arguments.len() == 1
            && let Some(source) = static_string_from_arg(&expression.arguments[0])
        {
            self.edges.push((
                expression.span.start,
                Cow::Owned(source.to_owned()),
                ModuleEdgeKind::Require,
            ));
        }
        walk_call_expression(self, expression);
    }

    fn visit_import_expression(&mut self, expression: &ImportExpression<'a>) {
        if let Some(source) = static_string_from_expr(&expression.source) {
            self.edges.push((
                expression.span.start,
                Cow::Owned(source.to_owned()),
                ModuleEdgeKind::DynamicImport,
            ));
        }
        walk_import_expression(self, expression);
    }
}

// ─── Config Readers (`package.json#imports` + `tsconfig.json`) ─────

type PackageEdgeMetadata = (
    HashMap<String, Option<Vec<String>>>,
    Option<serde_json::Value>,
    Vec<String>,
);

fn parse_package_json_edge_metadata(
    json_text: &str,
    strict: bool,
) -> io::Result<PackageEdgeMetadata> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(json_text) else {
        return Ok((HashMap::new(), None, Vec::new()));
    };
    let mut subpath_imports = HashMap::new();
    if let Some(imports) = value.get("imports").and_then(serde_json::Value::as_object) {
        for (key, target_value) in imports {
            if !key.starts_with('#') {
                continue;
            }
            if target_value.is_null() {
                subpath_imports.insert(key.clone(), None);
                continue;
            }
            let mut targets = Vec::new();
            let mut truncated = false;
            collect_subpath_targets(target_value, 0, &mut targets, &mut truncated);
            if strict && truncated {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "package.json `imports` entry `{key}` exceeded nesting depth ({SUBPATH_IMPORT_MAX_DEPTH}) or target count ({SUBPATH_IMPORT_MAX_TARGETS_PER_KEY}) cap"
                    ),
                ));
            }
            if !targets.is_empty() {
                subpath_imports.insert(key.clone(), Some(targets));
            }
        }
    }

    let package_exports = value.get("exports").cloned();
    let mut package_entrypoints = Vec::new();
    for field in ["source", "main", "module", "types", "typings"] {
        if let Some(s) = value.get(field).and_then(serde_json::Value::as_str)
            && !s.is_empty()
        {
            package_entrypoints.push(s.to_owned());
        }
    }

    Ok((subpath_imports, package_exports, package_entrypoints))
}

fn collect_subpath_targets(
    value: &serde_json::Value,
    depth: usize,
    out: &mut Vec<String>,
    truncated: &mut bool,
) {
    if depth > SUBPATH_IMPORT_MAX_DEPTH {
        *truncated = true;
        return;
    }
    if out.len() >= SUBPATH_IMPORT_MAX_TARGETS_PER_KEY {
        *truncated = true;
        return;
    }
    match value {
        serde_json::Value::String(s) => {
            if !s.is_empty() && !out.iter().any(|existing| existing == s) {
                out.push(s.clone());
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_subpath_targets(item, depth + 1, out, truncated);
                if *truncated {
                    break;
                }
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values() {
                collect_subpath_targets(val, depth + 1, out, truncated);
                if *truncated {
                    break;
                }
            }
        }
        _ => {}
    }
}

type TsconfigResolution = (Option<(String, String)>, Vec<TsconfigPathMapping>);

/// Load `compilerOptions.baseUrl` and `compilerOptions.paths` from the member's
/// `tsconfig.json` / `jsconfig.json`, recursively following relative `extends`
/// chains confined inside `workspace_root` (if provided). Each inherited `paths`
/// entry preserves the directory of the config file that declared it.
fn load_tsconfig_chain_for_member(
    project: &Dir,
    member_dir: &Path,
    workspace_root: Option<&Path>,
    member_rel_dir: &str,
    strict: bool,
) -> io::Result<TsconfigResolution> {
    let canonical_ws_root = workspace_root.and_then(|r| r.canonicalize().ok());
    for name in ["tsconfig.json", "jsconfig.json"] {
        let initial_content = match read_regular_config_in_dir(project, member_dir, name) {
            Ok(Some(content)) => content,
            Ok(None) => continue,
            Err(_) if !strict => continue,
            Err(err) => {
                // Allow a symlinked tsconfig inside the workspace when canonical
                // target stays confined inside `workspace_root`.
                if let Some(ws_root) = canonical_ws_root.as_deref()
                    && let Ok(canon) = member_dir.join(name).canonicalize()
                    && canon.starts_with(ws_root)
                    && let Ok(text) = lpm_common::read_text_file_capped(
                        &canon,
                        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                    )
                {
                    text
                } else {
                    return Err(err);
                }
            }
        };

        let mut base_url: Option<(String, String)> = None;
        let mut paths_by_pattern: HashMap<String, TsconfigPathMapping> = HashMap::new();
        let mut visited: HashSet<PathBuf> = HashSet::new();
        let start_file = member_dir
            .join(name)
            .canonicalize()
            .unwrap_or_else(|_| member_dir.join(name));
        visited.insert(start_file.clone());

        absorb_tsconfig_recursive(
            &initial_content,
            &start_file,
            member_rel_dir,
            canonical_ws_root.as_deref(),
            0,
            &mut visited,
            &mut base_url,
            &mut paths_by_pattern,
        );

        let mut paths: Vec<TsconfigPathMapping> = paths_by_pattern.into_values().collect();
        paths.sort_by(|a, b| a.pattern.cmp(&b.pattern));
        if base_url.is_some() || !paths.is_empty() {
            return Ok((base_url, paths));
        }
    }
    Ok((None, Vec::new()))
}

#[allow(clippy::too_many_arguments)]
fn absorb_tsconfig_recursive(
    content: &str,
    config_file_path: &Path,
    config_dir_rel: &str,
    canonical_ws_root: Option<&Path>,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    out_base_url: &mut Option<(String, String)>,
    out_paths: &mut HashMap<String, TsconfigPathMapping>,
) {
    if depth > TSCONFIG_EXTENDS_MAX_DEPTH {
        return;
    }
    let cleaned = strip_trailing_commas(&strip_jsonc_comments(lpm_common::strip_utf8_bom_str(
        content,
    )));
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&cleaned) else {
        return;
    };

    // Child config takes precedence over parent (`extends`): record child's
    // own `baseUrl` and `paths` first, then walk `extends` only for missing keys.
    if let Some(co) = value
        .get("compilerOptions")
        .and_then(serde_json::Value::as_object)
    {
        let local_base_url = co
            .get("baseUrl")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        if out_base_url.is_none()
            && let Some(ref bu) = local_base_url
        {
            *out_base_url = Some((config_dir_rel.to_owned(), bu.clone()));
        }
        if let Some(paths_obj) = co.get("paths").and_then(serde_json::Value::as_object) {
            let effective_base_dir = match local_base_url.as_deref() {
                Some(bu) => resolve_member_relative_to_workspace(config_dir_rel, bu)
                    .unwrap_or_else(|| config_dir_rel.to_owned()),
                None => config_dir_rel.to_owned(),
            };
            for (pattern, raw_targets) in paths_obj {
                if out_paths.contains_key(pattern) {
                    continue;
                }
                let Some(arr) = raw_targets.as_array() else {
                    continue;
                };
                let targets: Vec<String> = arr
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect();
                if !targets.is_empty() {
                    out_paths.insert(
                        pattern.clone(),
                        TsconfigPathMapping {
                            pattern: pattern.clone(),
                            targets,
                            base_dir: effective_base_dir.clone(),
                        },
                    );
                }
            }
        }
    }

    // Follow relative `extends` (string or array of strings; in TS 5.0+ array
    // order, later entries override earlier entries, so iterate in reverse when
    // filling in missing entries).
    let Some(extends_val) = value.get("extends") else {
        return;
    };
    let extends_list: Vec<&str> = match extends_val {
        serde_json::Value::String(s) => vec![s.as_str()],
        serde_json::Value::Array(arr) => arr
            .iter()
            .rev()
            .filter_map(serde_json::Value::as_str)
            .collect(),
        _ => Vec::new(),
    };
    let Some(parent_dir) = config_file_path.parent() else {
        return;
    };
    for ext in extends_list {
        if !(ext.starts_with("./") || ext.starts_with("../") || ext == "." || ext == "..") {
            continue;
        }
        let Some(ws_root) = canonical_ws_root else {
            continue;
        };
        let mut candidates = Vec::with_capacity(3);
        let direct = parent_dir.join(ext);
        candidates.push(direct.clone());
        if direct.extension().is_none() {
            candidates.push(parent_dir.join(format!("{ext}.json")));
        }
        candidates.push(direct.join("tsconfig.json"));

        for candidate in candidates {
            let Ok(canon) = candidate.canonicalize() else {
                continue;
            };
            if !canon.starts_with(ws_root) || !canon.is_file() {
                continue;
            }
            if !visited.insert(canon.clone()) {
                break;
            }
            let Ok(parent_text) =
                lpm_common::read_text_file_capped(&canon, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            else {
                break;
            };
            let parent_dir_rel = canon
                .parent()
                .and_then(|p| p.strip_prefix(ws_root).ok())
                .map(to_posix_rel)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| ".".to_string());
            absorb_tsconfig_recursive(
                &parent_text,
                &canon,
                &parent_dir_rel,
                canonical_ws_root,
                depth + 1,
                visited,
                out_base_url,
                out_paths,
            );
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_captures_all_four_edge_classes_reexports_defaults_and_templates() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r##"{
                "name": "@acme/core",
                "imports": {
                    "#internal/*": {
                        "import": "../../packages/ui/src/*.ts",
                        "default": "@acme/secret"
                    },
                    "#blocked/*": null,
                    "#*": "./src/*.ts"
                }
            }"##,
        )
        .unwrap();
        std::fs::write(
            root.join("src/index.ts"),
            r##"
import { Button } from "@acme/ui";
import { helper } from "../../../packages/admin/src/helper";
import { hidden } from "#internal/widget";
export { forwarded } from "@acme/shared";
export * from "./local";
const dyn = () => import("@acme/lazy");
const dynTpl = () => import(`@acme/tpl-lazy`);
const cjs = require("../sibling/legacy");
const cjsTpl = require(`../sibling/tpl-legacy`);
export type Foo = import("@acme/types").Foo;
export const answer = 42;
export default function main() {}
"##,
        )
        .unwrap();

        let scan = scan_member_edges_checked(root).unwrap();
        assert_eq!(scan.files.len(), 1);
        let file = &scan.files[0];
        assert_eq!(file.relative_path, "src/index.ts");
        assert!(file.has_star_reexport);
        assert!(file.exported_bindings.contains(&"answer".to_string()));
        assert!(file.exported_bindings.contains(&"forwarded".to_string()));
        assert!(file.exported_bindings.contains(&"default".to_string()));

        let by_spec: HashMap<&str, &ModuleEdge> = file
            .edges
            .iter()
            .map(|e| (e.specifier.as_str(), e))
            .collect();

        assert_eq!(by_spec["@acme/ui"].kind, ModuleEdgeKind::StaticImport);
        assert_eq!(
            by_spec["@acme/tpl-lazy"].kind,
            ModuleEdgeKind::DynamicImport
        );
        assert_eq!(
            by_spec["../sibling/tpl-legacy"].kind,
            ModuleEdgeKind::Require
        );
        assert_eq!(by_spec["@acme/shared"].kind, ModuleEdgeKind::ReExport);
        assert_eq!(by_spec["./local"].kind, ModuleEdgeKind::ReExport);

        // Explicit `null` entry blocks `#*` fallback.
        assert!(resolve_subpath_import("#blocked/secret", &scan.subpath_imports).is_empty());
        assert_eq!(
            resolve_subpath_import("#util", &scan.subpath_imports),
            vec!["./src/util.ts".to_string()]
        );

        let subpath_targets =
            resolve_edge_targets("packages/core", by_spec["#internal/widget"], &scan);
        assert!(
            subpath_targets.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/ui/src/widget.ts".to_string(),
                via: EdgeResolutionVia::SubpathImports,
            })
        );
        assert!(subpath_targets.contains(&WorkspaceEdgeTarget::Package {
            package_name: "@acme/secret".to_string(),
            subpath: None,
            via: EdgeResolutionVia::SubpathImports,
        }));
    }

    #[test]
    fn tsconfig_extends_baseurl_and_percent_encoded_relative_paths_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("tsconfig.base.json"),
            r##"{
                "compilerOptions": {
                    "baseUrl": ".",
                    "paths": {
                        "@core/*": ["packages/core/src/*"],
                        "#ui/*": ["packages/ui/src/*"]
                    }
                }
            }"##,
        )
        .unwrap();
        let web = root.join("apps/web");
        std::fs::create_dir_all(web.join("src")).unwrap();
        std::fs::write(
            web.join("tsconfig.json"),
            r#"{"extends":"../../tsconfig.base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            web.join("src/app.ts"),
            r##"
import { a } from "@core/math";
import { b } from "#ui/btn";
import { c } from "packages/shared/src/util";
import { d } from "./%2e%2e/%2e%2e/%2e%2e/packages/secret/src/x";
"##,
        )
        .unwrap();

        let opts = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "apps/web",
            ..EdgeScanOptions::default()
        };
        let scan = scan_member_edges_with_options(&web, &opts).unwrap();
        let file = &scan.files[0];
        let by_spec: HashMap<&str, &ModuleEdge> = file
            .edges
            .iter()
            .map(|e| (e.specifier.as_str(), e))
            .collect();

        assert_eq!(
            resolve_edge_targets("apps/web", by_spec["@core/math"], &scan),
            vec![WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/core/src/math".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }]
        );
        assert_eq!(
            resolve_edge_targets("apps/web", by_spec["#ui/btn"], &scan),
            vec![WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/ui/src/btn".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }]
        );
        assert!(
            resolve_edge_targets("apps/web", by_spec["packages/shared/src/util"], &scan).contains(
                &WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: "packages/shared/src/util".to_string(),
                    via: EdgeResolutionVia::TsconfigBaseUrl,
                }
            )
        );
        assert_eq!(
            resolve_edge_targets(
                "apps/web",
                by_spec["./%2e%2e/%2e%2e/%2e%2e/packages/secret/src/x"],
                &scan,
            ),
            vec![WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/secret/src/x".to_string(),
                via: EdgeResolutionVia::Direct,
            }]
        );
    }

    #[test]
    fn resolve_relative_posix_path_detects_workspace_root_escape() {
        assert_eq!(
            resolve_relative_posix_path("packages/core/src/a.ts", "../../ui/src/b"),
            Some("packages/ui/src/b".to_string())
        );
        assert_eq!(
            resolve_relative_posix_path("packages/core/src/a.ts", "../../../../outside"),
            None
        );
    }

    #[test]
    fn edge_cache_roundtrip_preserves_edges_and_exports() {
        let mut entries = HashMap::new();
        entries.insert(
            "src/index.ts".to_string(),
            CachedEdgeFileEntry {
                stamp: SourceFileStamp {
                    size: 128,
                    mtime_secs: 1_700_000_000,
                    mtime_nanos: 123,
                    ctime_secs: 1_700_000_000,
                    ctime_nanos: 456,
                    dev: 7,
                    ino: 99,
                },
                opened_bytes: 128,
                content_bytes: 128,
                has_star_reexport: true,
                exported_bindings: vec!["alpha".to_string(), "beta".to_string()],
                edges: vec![
                    CachedRawEdge {
                        line: 1,
                        kind: ModuleEdgeKind::StaticImport,
                        specifier: "@acme/ui".to_string(),
                    },
                    CachedRawEdge {
                        line: 2,
                        kind: ModuleEdgeKind::ReExport,
                        specifier: "./sub".to_string(),
                    },
                ],
            },
        );
        let encoded = encode_edge_cache(&entries, 1024 * 1024);
        let decoded = decode_edge_cache(&encoded).expect("valid cache must decode");
        assert_eq!(decoded.len(), 1);
        let file = &decoded["src/index.ts"];
        assert!(file.has_star_reexport);
        assert_eq!(file.exported_bindings, vec!["alpha", "beta"]);
        assert_eq!(file.edges.len(), 2);
        assert_eq!(file.edges[0].kind, ModuleEdgeKind::StaticImport);
        assert_eq!(file.edges[1].kind, ModuleEdgeKind::ReExport);
    }
}
