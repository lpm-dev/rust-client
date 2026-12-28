//! 4-edge workspace boundary & impact collector backed by OXC and a
//! member-sharded binary cache (`LPMSIE02`).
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
use std::panic::AssertUnwindSafe;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

#[cfg(unix)]
use cap_fs_ext::OpenOptionsExt as _;
use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, OpenOptions};
use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::{
    AccessorProperty, AccessorPropertyType, Argument, ArrowFunctionBody,
    AssignmentTargetPropertyIdentifier, AssignmentTargetPropertyProperty, BindingIdentifier,
    BindingProperty, CallExpression, ChainElement, Class, Directive, ExportAllDeclaration,
    ExportFromDeclaration, ExportNamedDeclaration, Expression, FormalParameters, Function,
    FunctionBody, IdentifierReference, ImportDeclaration, ImportExpression, JSXAttribute,
    JSXAttributeName, JSXElementName, JSXFragment, JSXMemberExpression, JSXMemberExpressionObject,
    JSXOpeningElement, JSXText, MethodDefinition, MethodDefinitionType, ObjectMethodProperty,
    ObjectProperty, PrivateFieldExpression, PropertyDefinition, PropertyDefinitionType,
    PropertyKey, RegExpLiteral, Statement, StaticBlock, StaticMemberExpression, StringLiteral,
    TSAsExpression, TSClassImplements, TSEnumDeclaration, TSEnumMember,
    TSExternalModuleDeclaration, TSGlobalDeclaration, TSImportEqualsDeclaration, TSImportType,
    TSInterfaceDeclaration, TSMethodSignature, TSModuleReference, TSNamespaceDeclaration,
    TSPropertySignature, TSSatisfiesExpression, TSType, TSTypeAliasDeclaration, TSTypeAnnotation,
    TSTypeAssertion, TSTypeName, TSTypeParameterDeclaration, TSTypeParameterInstantiation,
    TemplateElement, ThrowStatement, VariableDeclaration,
};
use oxc_ast_visit::Visit;
use oxc_ast_visit::walk::{
    walk_accessor_property, walk_arrow_function_body, walk_assignment_target_property_identifier,
    walk_assignment_target_property_property, walk_binding_property, walk_call_expression,
    walk_class, walk_expression, walk_formal_parameters, walk_function, walk_function_body,
    walk_import_expression, walk_jsx_attribute, walk_jsx_fragment, walk_jsx_member_expression,
    walk_jsx_opening_element, walk_method_definition, walk_object_method_property,
    walk_object_property, walk_property_definition, walk_statement, walk_static_block,
    walk_throw_statement, walk_ts_enum_declaration, walk_ts_external_module_declaration,
    walk_ts_global_declaration, walk_ts_import_equals_declaration, walk_ts_import_type,
    walk_ts_interface_declaration, walk_ts_method_signature, walk_ts_namespace_declaration,
    walk_ts_property_signature, walk_ts_type, walk_ts_type_alias_declaration, walk_ts_type_name,
    walk_ts_type_parameter_declaration, walk_ts_type_parameter_instantiation,
    walk_variable_declaration,
};
use oxc_parser::{ParseOptions, Parser};
use oxc_span::SourceType;
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::scanner::{
    OXC_UNWIND_BELOW_FLOOR, SOURCE_IMPORT_CACHE_MAX_BYTES, SOURCE_IMPORT_CACHE_MAX_ENTRIES,
    SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE, SOURCE_IMPORT_SCANNER_VERSION,
    SOURCE_SCAN_BATCH_MAX_BYTES, SOURCE_SCAN_BATCH_MAX_FILES, SOURCE_SCAN_MAX_DEPTH,
    SOURCE_SCAN_MAX_ENTRIES, SOURCE_SCAN_MAX_FILE_BYTES, SOURCE_SCAN_MAX_FILES,
    SOURCE_SCAN_MAX_IMPORTS, SOURCE_SCAN_MAX_TOTAL_BYTES, SOURCE_SCAN_PARALLEL_THRESHOLD,
    SourceFileStamp, VisitorStackExhausted, extract_package_name_str, is_source_file,
    needs_edge_runtime_import_ast_walk, now_unix_nanos, parse_speculation_budget,
    read_regular_config_bytes_in_dir, read_regular_config_in_dir, scan_io_error, scan_limit_error,
    source_scan_pool, stack_address, strip_jsonc_comments_checked, strip_trailing_commas,
    with_oxc_stack_floor,
};

const EDGE_CACHE_MAGIC: &[u8; 8] = b"LPMSIE02";
const EDGE_CACHE_MAX_EXPORTS_PER_FILE: usize = 4_096;
const SUBPATH_IMPORT_MAX_DEPTH: usize = 16;
const SUBPATH_IMPORT_MAX_TARGETS_PER_KEY: usize = 64;
const TSCONFIG_PATHS_MAX_KEYS: usize = 4_096;
const TSCONFIG_PATHS_MAX_TARGETS_PER_KEY: usize = 64;
const TSCONFIG_EXTENDS_MAX_DEPTH: usize = 16;
const TSCONFIG_EXTENDS_MAX_ENTRIES: usize = 32;
const TSCONFIG_EXTENDS_MAX_TOTAL_PROBES: usize = 256;
const MAX_RETAINED_ALLOCATOR_BYTES: usize = 4 * 1024 * 1024;
const MAX_EXPANDED_SPECIFIER_BYTES: usize = 4_096;
const EDGE_BATCH_MAX_DIRS: usize = 8;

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
/// pool so member-level parallelism and per-file parsing share one flat pool.
pub fn run_in_scan_pool<R: Send>(op: impl FnOnce() -> R + Send) -> R {
    match source_scan_pool() {
        Some(pool) if pool.current_thread_index().is_none() => pool.install(op),
        _ => op(),
    }
}

/// Returns `true` when `dir_name` is a root-level directory skipped during
/// governance member scans (e.g. `dist`, `build`, `coverage`, `.cache`, `.next`,
/// `.vscode`, `.github`) so callers can inspect intra-member imports targeting
/// files inside those directories on demand.
pub fn is_governance_skipped_root_dir(dir_name: &str) -> bool {
    ROOT_ONLY_SKIP_DIRS.contains(&dir_name) || GOVERNANCE_ROOT_SKIP_DOT_DIRS.contains(&dir_name)
}

/// Returns `true` when `member_sub` (a member-relative POSIX path such as
/// `"dist/index.js"`, `"src/.svn/bridge.js"`, or `"Dist/a.js"` on case-insensitive
/// filesystems) traverses ANY directory skipped by the governance edge walker.
/// Derived directly from the walker's own skip lists so they cannot drift.
pub fn is_governance_skipped_member_subpath(member_sub: &str, path_ci: bool) -> bool {
    let matches_any = |seg: &str, list: &[&str]| -> bool {
        if path_ci {
            list.iter().any(|entry| entry.eq_ignore_ascii_case(seg))
        } else {
            list.contains(&seg)
        }
    };
    let mut segs = member_sub.split('/').filter(|s| !s.is_empty() && *s != ".");
    let Some(first) = segs.next() else {
        return false;
    };
    if matches_any(first, ALWAYS_SKIP_DIRS)
        || matches_any(first, ROOT_ONLY_SKIP_DIRS)
        || matches_any(first, GOVERNANCE_ROOT_SKIP_DOT_DIRS)
    {
        return true;
    }
    segs.any(|seg| matches_any(seg, ALWAYS_SKIP_DIRS))
}

fn normalize_unc_to_standard(path_str: &str) -> String {
    let bytes = path_str.as_bytes();
    if bytes.len() >= 8
        && &bytes[..4] == b"\\\\?\\"
        && bytes[4..7].eq_ignore_ascii_case(b"UNC")
        && bytes[7] == b'\\'
    {
        format!("\\\\{}", &path_str[8..])
    } else {
        path_str.to_owned()
    }
}

fn normalize_unc_lexically(unc: &str) -> Option<String> {
    let std_unc = normalize_unc_to_standard(unc).replace('/', "\\");
    let rest = std_unc.strip_prefix("\\\\")?;
    let mut parts = rest.split('\\').filter(|s| !s.is_empty());
    let host = parts.next()?;
    let share = parts.next()?;
    if matches!(host, "?" | "." | "..") || matches!(share, "?" | "." | "..") {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in parts {
        match seg {
            "." => {}
            ".." => {
                // Never allow `..` to escape above `\\host\share`.
                segs.pop()?;
            }
            other => segs.push(other),
        }
    }
    let mut out = format!("\\\\{host}\\{share}");
    for seg in segs {
        out.push('\\');
        out.push_str(seg);
    }
    Some(out)
}

/// Returns `true` when `path_str` is a UNC path that lexically resolves inside
/// `allowed_unc_root` (rejecting any `..` traversal above `allowed_unc_root`).
pub fn is_unc_path_inside_allowed_root(path_str: &str, allowed_unc_root: Option<&Path>) -> bool {
    let Some(root) = allowed_unc_root else {
        return false;
    };
    let root_str = root.to_string_lossy();
    let Some(root_norm) = normalize_unc_lexically(&root_str) else {
        return false;
    };
    let Some(path_norm) = normalize_unc_lexically(path_str) else {
        return false;
    };
    let root_trimmed = root_norm.trim_end_matches('\\');
    path_norm.eq_ignore_ascii_case(root_trimmed)
        || (path_norm.len() > root_trimmed.len()
            && path_norm.as_bytes()[root_trimmed.len()] == b'\\'
            && path_norm[..root_trimmed.len()].eq_ignore_ascii_case(root_trimmed))
}

/// Safely canonicalize `path` hop-by-hop without following any symlink target
/// pointing to a Windows UNC/device path outside `allowed_unc_root` (while
/// supporting workspaces that themselves live on `\\wsl.localhost\...` or a
/// network share, normalizing approved `\\?\UNC\` verbatim prefixes to standard
/// `\\host\share\...` so `/` and `..` fold properly, and skipping bare Windows
/// drive-prefix `Component::Prefix` probes).
pub fn safe_canonicalize_unc_checked(
    path: &Path,
    allowed_unc_root: Option<&Path>,
) -> Option<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 64;
    let raw_str = path.to_string_lossy();
    let drive_stripped = strip_windows_drive_verbatim_prefix(&raw_str);
    let normalized_initial = normalize_unc_to_standard(drive_stripped);
    if is_unc_or_device_path(&normalized_initial)
        && !is_unc_path_inside_allowed_root(&normalized_initial, allowed_unc_root)
    {
        return None;
    }

    let mut current = PathBuf::from(normalized_initial);
    for _ in 0..MAX_SYMLINK_HOPS {
        let mut cursor = PathBuf::new();
        let mut expanded: Option<PathBuf> = None;
        let comps: Vec<Component<'_>> = current.components().collect();
        for (idx, comp) in comps.iter().enumerate() {
            if matches!(comp, Component::ParentDir) {
                if matches!(cursor.components().next_back(), Some(Component::Normal(_))) {
                    cursor.pop();
                } else if !cursor.has_root() {
                    cursor.push(comp.as_os_str());
                }
            } else if !matches!(comp, Component::CurDir) {
                cursor.push(comp.as_os_str());
            }
            // Never call `symlink_metadata()` on bare drive prefix (`C:`) or
            // root (`\` / `/`): on Windows `GetFileAttributesW("C:")` queries
            // the current directory on drive `C:`, not `C:\`.
            if matches!(
                comp,
                Component::Prefix(_)
                    | Component::RootDir
                    | Component::CurDir
                    | Component::ParentDir
            ) {
                continue;
            }
            let Ok(meta) = cursor.symlink_metadata() else {
                return None;
            };
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&cursor).ok()?;
                let target_str = target.to_string_lossy();
                let target_drive_stripped = strip_windows_drive_verbatim_prefix(&target_str);
                let target_norm = normalize_unc_to_standard(target_drive_stripped);
                if is_unc_or_device_path(&target_norm)
                    && !is_unc_path_inside_allowed_root(&target_norm, allowed_unc_root)
                {
                    return None;
                }
                let target_path = Path::new(&target_norm);
                let mut rebuilt = if target_path.is_absolute() {
                    target_path.to_path_buf()
                } else {
                    cursor
                        .parent()
                        .map_or_else(PathBuf::new, PathBuf::from)
                        .join(target_path)
                };
                for rest in &comps[idx + 1..] {
                    rebuilt.push(rest.as_os_str());
                }
                expanded = Some(rebuilt);
                break;
            }
        }
        match expanded {
            Some(next) => current = next,
            None => return current.canonicalize().ok(),
        }
    }
    None
}

/// Safely canonicalize `path` while verifying hop-by-hop that no symlink
/// component or target chain escapes onto an unapproved Windows UNC/device path
/// before invoking OS resolution, and that the resulting canonical path stays
/// confined inside `canonical_ws_root`.
pub fn safe_canonicalize_confined(path: &Path, canonical_ws_root: &Path) -> Option<PathBuf> {
    let canon = safe_canonicalize_unc_checked(path, Some(canonical_ws_root))?;
    canon.starts_with(canonical_ws_root).then_some(canon)
}

/// Expand `*` wildcards in `target` with `wildcard`, rejecting expansions that
/// would exceed `MAX_EXPANDED_SPECIFIER_BYTES` before allocating.
pub fn expand_wildcard_bounded(target: &str, wildcard: &str) -> Option<String> {
    let star_count = target.bytes().filter(|&b| b == b'*').count();
    if star_count == 0 {
        return (target.len() <= MAX_EXPANDED_SPECIFIER_BYTES).then(|| target.to_owned());
    }
    let expanded_len = target
        .len()
        .checked_sub(star_count)?
        .checked_add(star_count.checked_mul(wildcard.len())?)?;
    if expanded_len > MAX_EXPANDED_SPECIFIER_BYTES {
        return None;
    }
    let mut out = String::with_capacity(expanded_len);
    for (idx, part) in target.split('*').enumerate() {
        if idx > 0 {
            out.push_str(wildcard);
        }
        out.push_str(part);
    }
    Some(out)
}

/// Returns `true` when `raw` looks like a Windows UNC share, device path, or
/// protocol-relative network path (`//host/...`, `\\host\...`, `\\?\UNC\...`,
/// `\\.\...`) that must never be passed to filesystem syscalls.
pub fn is_unc_or_device_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with("//")
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("/\\")
        || trimmed.starts_with("\\/")
}

#[derive(Debug, Clone)]
pub struct EdgeScanOptions<'a> {
    /// Workspace root path used to confine `tsconfig.json` `extends` resolution.
    pub workspace_root: Option<&'a Path>,
    /// Member directory relative to `workspace_root` (e.g. `"packages/core"` or `"."`).
    pub member_rel_dir: &'a str,
    /// Allow per-file parallel reading and parsing inside this scan. When
    /// called inside `run_in_scan_pool`, per-file work fans out on the same
    /// flat scanner pool without nesting extra pools.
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
    /// Canonical path when the symlink target exists and stays inside the
    /// workspace root (or exists when no `workspace_root` is set), or `None`
    /// if broken, escaping, or exceeding the hop limit.
    pub canonical_target: Option<PathBuf>,
    /// Raw `read_link` target string for diagnostics.
    pub raw_target: String,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TsconfigBaseKind {
    #[default]
    WorkspaceRel,
    ExternalAbs,
    EscapesAlways,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TsconfigPathMapping {
    pub pattern: String,
    pub targets: Vec<String>,
    /// Workspace-relative (or member-relative when `workspace_root` is unset,
    /// or normalized external absolute directory when `base_dir_kind == ExternalAbs`)
    /// base directory against which `targets` are resolved.
    pub base_dir: String,
    #[serde(default)]
    pub base_dir_kind: TsconfigBaseKind,
}

mod serde_arc_vec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::sync::Arc;

    pub fn serialize<T: Serialize, S: Serializer>(
        value: &Arc<Vec<T>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        (**value).serialize(serializer)
    }

    pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Arc<Vec<T>>, D::Error> {
        Vec::<T>::deserialize(deserializer).map(Arc::new)
    }
}

/// Pre-indexed `tsconfig.json` `compilerOptions.paths` table for O(1) exact and
/// package-prefixed wildcard lookups, shared across members via `Arc`.
#[derive(Debug, Clone, Default)]
pub(crate) struct TsconfigPathIndex {
    exact: HashMap<String, Vec<usize>>,
    wildcard_by_prefix_pkg: HashMap<String, Vec<(String, String, usize)>>,
    general_wildcards: Vec<(String, String, usize)>,
}

impl PartialEq for TsconfigPathIndex {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}
impl Eq for TsconfigPathIndex {}

fn tsconfig_wildcard_bucket_key(prefix: &str) -> Option<&str> {
    if let Some(after_at) = prefix.strip_prefix('@') {
        let (scope, rest) = after_at.split_once('/')?;
        if let Some((pkg, _)) = rest.split_once('/')
            && !scope.is_empty()
            && !pkg.is_empty()
        {
            return Some(&prefix[..1 + scope.len() + 1 + pkg.len()]);
        }
        // Single-segment scoped alias (`@components/*`, `@/feature/*`) buckets
        // under `@components` or `@`.
        Some(&prefix[..1 + scope.len()])
    } else {
        let (first, _) = prefix.split_once('/')?;
        (!first.is_empty()).then_some(first)
    }
}

fn tsconfig_wildcard_lookup_buckets(clean: &str) -> [Option<&str>; 2] {
    let primary = tsconfig_wildcard_bucket_key(clean);
    let secondary = if let Some(after_at) = clean.strip_prefix('@')
        && let Some((scope, _)) = after_at.split_once('/')
    {
        let first_seg = &clean[..1 + scope.len()];
        if primary == Some(first_seg) {
            None
        } else {
            Some(first_seg)
        }
    } else {
        None
    };
    [primary, secondary]
}

impl TsconfigPathIndex {
    fn build(mappings: &[TsconfigPathMapping]) -> Self {
        let mut exact: HashMap<String, Vec<usize>> = HashMap::new();
        let mut wildcard_by_prefix_pkg: HashMap<String, Vec<(String, String, usize)>> =
            HashMap::new();
        let mut general_wildcards: Vec<(String, String, usize)> = Vec::new();
        for (idx, mapping) in mappings.iter().enumerate() {
            if let Some((prefix, suffix)) = mapping.pattern.split_once('*') {
                if suffix.contains('*') {
                    continue;
                }
                if let Some(bucket) = tsconfig_wildcard_bucket_key(prefix) {
                    wildcard_by_prefix_pkg
                        .entry(bucket.to_owned())
                        .or_default()
                        .push((prefix.to_owned(), suffix.to_owned(), idx));
                } else {
                    general_wildcards.push((prefix.to_owned(), suffix.to_owned(), idx));
                }
            } else {
                exact.entry(mapping.pattern.clone()).or_default().push(idx);
            }
        }
        Self {
            exact,
            wildcard_by_prefix_pkg,
            general_wildcards,
        }
    }
}

#[derive(Debug, Clone, Default, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberEdgeScan {
    pub files: Vec<ScannedSourceFile>,
    /// `Some(vec)` = candidate target strings; `None` = explicit `null`
    /// restriction blocking fallback to broader wildcard patterns.
    pub subpath_imports: HashMap<String, Option<Vec<String>>>,
    /// Nested `package.json#imports` maps discovered inside walked member
    /// subdirectories (keyed by member-relative POSIX directory, e.g. `src/n`).
    #[serde(default)]
    pub nested_subpath_imports: HashMap<String, HashMap<String, Option<Vec<String>>>>,
    /// Unreadable, symlinked, oversized, or malformed nested `package.json`
    /// files encountered inside walked subdirectories (keyed by member-relative
    /// POSIX directory).
    #[serde(default)]
    pub nested_package_errors: HashMap<String, String>,
    #[serde(with = "serde_arc_vec")]
    pub tsconfig_paths: Arc<Vec<TsconfigPathMapping>>,
    #[serde(skip)]
    pub(crate) tsconfig_path_index: Option<Arc<TsconfigPathIndex>>,
    /// `(base_dir_rel_to_workspace_or_member, base_url_rel_to_base_dir)`
    pub tsconfig_base_url: Option<(String, String)>,
    #[serde(default)]
    pub(crate) tsconfig_base_url_kind: TsconfigBaseKind,
    /// Symlink or case-variant ancestor boundaries `(lex_prefix, canon_prefix)`
    /// discovered while loading `tsconfig.json` files and walking targets
    /// matched by edges in `files` (`None` marks an outward symlink that
    /// escapes the workspace root). Applied purely in-memory at edge-resolution
    /// time after wildcard expansion and lexical `..` folding.
    #[serde(default)]
    pub(crate) tsconfig_anchor_rewrites: Vec<(String, Option<String>)>,
    /// O(max_rewrite_depth) lookup index for `tsconfig_anchor_rewrites`.
    #[serde(skip)]
    pub(crate) tsconfig_anchor_rewrite_map: Option<Arc<TsconfigAnchorRewriteIndex>>,
    /// Raw `package.json` `"exports"` value (only object, array, or string
    /// values that activate Node.js exports encapsulation) read safely via `cap_std`.
    pub package_exports: Option<serde_json::Value>,
    /// Raw `package.json` fallback entrypoints (`source`, `main`, `module`, `types`, `typings`).
    pub package_entrypoints: Vec<String>,
    pub skipped_files: Vec<SkippedSourceFile>,
    pub symlinks: Vec<DiscoveredSymlink>,
}

/// A resolved workspace edge target paired with the pre-rewrite normalized
/// lexical workspace-relative path whenever a `TsconfigPath` or
/// `TsconfigBaseUrl` target traversed a recorded symlink/case boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWorkspaceEdgeTarget {
    pub target: WorkspaceEdgeTarget,
    pub tsconfig_lexical_path: Option<String>,
}

impl PartialEq for MemberEdgeScan {
    fn eq(&self, other: &Self) -> bool {
        self.files == other.files
            && self.subpath_imports == other.subpath_imports
            && self.nested_subpath_imports == other.nested_subpath_imports
            && self.nested_package_errors == other.nested_package_errors
            && self.tsconfig_paths == other.tsconfig_paths
            && self.tsconfig_base_url == other.tsconfig_base_url
            && self.tsconfig_base_url_kind == other.tsconfig_base_url_kind
            && self.tsconfig_anchor_rewrites == other.tsconfig_anchor_rewrites
            && self.package_exports == other.package_exports
            && self.package_entrypoints == other.package_entrypoints
            && self.skipped_files == other.skipped_files
            && self.symlinks == other.symlinks
    }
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
    if first == b'/' || first == b'\\' {
        return SpecifierClass::Absolute;
    }
    // Windows drive-letter absolute paths (`C:/...` or `C:\...`) must classify
    // as `Absolute`, not `Protocol`.
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
    {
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
    normalize_relative_segments(
        base_file_rel_to_workspace
            .rsplit_once('/')
            .map_or("", |(dir, _)| dir),
        relative_specifier,
    )
}

fn join_posix_rel_on_path(base: &Path, posix_rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in posix_rel.split(['/', '\\']) {
        if !seg.is_empty() && seg != "." {
            out.push(seg);
        }
    }
    out
}

fn is_windows_drive_prefixed_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_forbidden_relative_segment(seg: &str) -> bool {
    (cfg!(windows) && is_windows_drive_prefixed_segment(seg))
        || matches!(
            Path::new(seg).components().next(),
            Some(Component::Prefix(_) | Component::RootDir)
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
            other => {
                if is_forbidden_relative_segment(other) {
                    return None;
                }
                stack.push(other);
            }
        }
    }
    Some(stack.join("/"))
}

/// Resolve a relative specifier against a physical `canonical_workspace_root`,
/// catching bounce-back paths (`../../../../<repo-name>/apps/web/src/secret`)
/// that leave and re-enter the workspace root.
pub fn resolve_relative_with_bounce_back(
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
            other => {
                if is_forbidden_relative_segment(other) {
                    return None;
                }
                joined.push(other);
            }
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

enum SubpathImportOutcome {
    Blocked,
    Matched(Vec<String>),
    Unmatched,
}

fn resolve_subpath_import_outcome(
    specifier: &str,
    subpath_imports: &HashMap<String, Option<Vec<String>>>,
) -> SubpathImportOutcome {
    let clean = strip_query_and_fragment(specifier);
    if let Some(exact) = subpath_imports.get(clean) {
        return match exact {
            Some(targets) => SubpathImportOutcome::Matched(targets.clone()),
            None => SubpathImportOutcome::Blocked,
        };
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

    match best {
        None => SubpathImportOutcome::Unmatched,
        Some((_, _, None)) => SubpathImportOutcome::Blocked,
        Some((prefix, suffix, Some(targets))) => {
            let wildcard = &clean[prefix.len()..clean.len() - suffix.len()];
            SubpathImportOutcome::Matched(
                targets
                    .iter()
                    .filter_map(|target| expand_wildcard_bounded(target, wildcard))
                    .collect(),
            )
        }
    }
}

/// Resolve a `#imports` specifier against parsed `package.json` `"imports"`
/// entries, returning all candidate target strings across all condition
/// branches. Explicit `null` entries block fallback to broader wildcard rules.
pub fn resolve_subpath_import(
    specifier: &str,
    subpath_imports: &HashMap<String, Option<Vec<String>>>,
) -> Vec<String> {
    match resolve_subpath_import_outcome(specifier, subpath_imports) {
        SubpathImportOutcome::Matched(targets) => targets,
        SubpathImportOutcome::Blocked | SubpathImportOutcome::Unmatched => Vec::new(),
    }
}

fn resolve_tsconfig_alias_with_index(
    specifier: &str,
    paths: &[TsconfigPathMapping],
    index: Option<&TsconfigPathIndex>,
    base_url: Option<&(String, String)>,
    base_url_kind: TsconfigBaseKind,
) -> Vec<(String, TsconfigBaseKind, String, EdgeResolutionVia)> {
    let Some(idx) = index else {
        return resolve_tsconfig_alias_inner(specifier, paths, base_url, base_url_kind);
    };
    let clean = strip_query_and_fragment(specifier);
    if let Some(indices) = idx.exact.get(clean) {
        let mut exact_out = Vec::new();
        for &i in indices {
            let Some(mapping) = paths.get(i) else {
                return resolve_tsconfig_alias_inner(specifier, paths, base_url, base_url_kind);
            };
            for target in &mapping.targets {
                if target.len() <= MAX_EXPANDED_SPECIFIER_BYTES {
                    exact_out.push((
                        mapping.base_dir.clone(),
                        mapping.base_dir_kind,
                        target.clone(),
                        EdgeResolutionVia::TsconfigPath,
                    ));
                }
            }
        }
        if !exact_out.is_empty() {
            return exact_out;
        }
    }

    let mut best_score: Option<(usize, usize)> = None;
    let mut best_matches: Vec<(usize, usize, usize)> = Vec::new();
    let mut consider = |prefix: &str, suffix: &str, m_idx: usize| {
        if clean.len() < prefix.len() + suffix.len()
            || !clean.starts_with(prefix)
            || !clean.ends_with(suffix)
        {
            return;
        }
        let score = (prefix.len(), suffix.len());
        match best_score {
            None => {
                best_score = Some(score);
                best_matches.push((prefix.len(), suffix.len(), m_idx));
            }
            Some(prev) if score > prev => {
                best_score = Some(score);
                best_matches.clear();
                best_matches.push((prefix.len(), suffix.len(), m_idx));
            }
            Some(prev) if score == prev => {
                best_matches.push((prefix.len(), suffix.len(), m_idx));
            }
            Some(_) => {}
        }
    };
    for bucket in tsconfig_wildcard_lookup_buckets(clean)
        .into_iter()
        .flatten()
    {
        if let Some(entries) = idx.wildcard_by_prefix_pkg.get(bucket) {
            for (prefix, suffix, m_idx) in entries {
                consider(prefix, suffix, *m_idx);
            }
        }
    }
    for (prefix, suffix, m_idx) in &idx.general_wildcards {
        consider(prefix, suffix, *m_idx);
    }
    if !best_matches.is_empty() {
        let mut out = Vec::new();
        for (prefix_len, suffix_len, m_idx) in best_matches {
            let Some(mapping) = paths.get(m_idx) else {
                return resolve_tsconfig_alias_inner(specifier, paths, base_url, base_url_kind);
            };
            let wildcard = &clean[prefix_len..clean.len() - suffix_len];
            for target in &mapping.targets {
                if let Some(expanded) = expand_wildcard_bounded(target, wildcard) {
                    out.push((
                        mapping.base_dir.clone(),
                        mapping.base_dir_kind,
                        expanded,
                        EdgeResolutionVia::TsconfigPath,
                    ));
                }
            }
        }
        return out;
    }

    if let Some((cfg_base_dir, rel_base_url)) = base_url
        && !clean.is_empty()
        && !clean.starts_with('.')
        && !clean.starts_with('/')
        && let Some(joined) = join_base_url_bounded(Some(rel_base_url.as_str()), clean)
    {
        return vec![(
            cfg_base_dir.clone(),
            base_url_kind,
            joined,
            EdgeResolutionVia::TsconfigBaseUrl,
        )];
    }
    Vec::new()
}

fn resolve_tsconfig_alias_inner(
    specifier: &str,
    paths: &[TsconfigPathMapping],
    base_url: Option<&(String, String)>,
    base_url_kind: TsconfigBaseKind,
) -> Vec<(String, TsconfigBaseKind, String, EdgeResolutionVia)> {
    let clean = strip_query_and_fragment(specifier);
    let mut exact_out: Vec<(String, TsconfigBaseKind, String, EdgeResolutionVia)> = Vec::new();
    let mut best_score: Option<(usize, usize)> = None;
    let mut best_matches: Vec<(&str, &str, &TsconfigPathMapping)> = Vec::new();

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
            let score = (prefix.len(), suffix.len());
            match best_score {
                None => {
                    best_score = Some(score);
                    best_matches.push((prefix, suffix, mapping));
                }
                Some(prev) if score > prev => {
                    best_score = Some(score);
                    best_matches.clear();
                    best_matches.push((prefix, suffix, mapping));
                }
                Some(prev) if score == prev => {
                    best_matches.push((prefix, suffix, mapping));
                }
                Some(_) => {}
            }
        } else if mapping.pattern == clean {
            for target in &mapping.targets {
                if target.len() <= MAX_EXPANDED_SPECIFIER_BYTES {
                    exact_out.push((
                        mapping.base_dir.clone(),
                        mapping.base_dir_kind,
                        target.clone(),
                        EdgeResolutionVia::TsconfigPath,
                    ));
                }
            }
        }
    }

    if !exact_out.is_empty() {
        return exact_out;
    }

    if !best_matches.is_empty() {
        let mut out = Vec::new();
        for (prefix, suffix, mapping) in best_matches {
            let wildcard = &clean[prefix.len()..clean.len() - suffix.len()];
            for target in &mapping.targets {
                if let Some(expanded) = expand_wildcard_bounded(target, wildcard) {
                    out.push((
                        mapping.base_dir.clone(),
                        mapping.base_dir_kind,
                        expanded,
                        EdgeResolutionVia::TsconfigPath,
                    ));
                }
            }
        }
        return out;
    }

    if let Some((cfg_base_dir, rel_base_url)) = base_url
        && !clean.is_empty()
        && !clean.starts_with('.')
        && !clean.starts_with('/')
        && let Some(joined) = join_base_url_bounded(Some(rel_base_url.as_str()), clean)
    {
        return vec![(
            cfg_base_dir.clone(),
            base_url_kind,
            joined,
            EdgeResolutionVia::TsconfigBaseUrl,
        )];
    }

    Vec::new()
}

/// Resolve a specifier against `tsconfig.json` / `jsconfig.json` `paths` and
/// optional `baseUrl`, returning `(base_dir_rel, target_rel_to_base_dir, via)`.
pub fn resolve_tsconfig_alias(
    specifier: &str,
    paths: &[TsconfigPathMapping],
    base_url: Option<&(String, String)>,
) -> Vec<(String, String, EdgeResolutionVia)> {
    resolve_tsconfig_alias_inner(specifier, paths, base_url, TsconfigBaseKind::WorkspaceRel)
        .into_iter()
        .map(|(base_dir, _, target, via)| (base_dir, target, via))
        .collect()
}

fn join_base_url_bounded(base_url: Option<&str>, target: &str) -> Option<String> {
    match base_url {
        Some(base) if !base.is_empty() && base != "." && base != "./" => {
            let trimmed_base = base.trim_end_matches('/');
            let trimmed_target = target.strip_prefix("./").unwrap_or(target);
            let joined_len = trimmed_base
                .len()
                .checked_add(1)?
                .checked_add(trimmed_target.len())?;
            if joined_len > MAX_EXPANDED_SPECIFIER_BYTES {
                return None;
            }
            let mut out = String::with_capacity(joined_len);
            out.push_str(trimmed_base);
            out.push('/');
            out.push_str(trimmed_target);
            Some(out)
        }
        _ => (target.len() <= MAX_EXPANDED_SPECIFIER_BYTES).then(|| target.to_owned()),
    }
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
    resolve_edge_targets_with_nested_overlay(
        member_rel_dir,
        edge,
        scan,
        canonical_workspace_root,
        None,
        None,
        false,
    )
}

/// Resolve a single `ModuleEdge` and preserve the exact pre-rewrite normalized
/// lexical workspace-relative path whenever a tsconfig symlink/case boundary
/// rewrote or escaped the target.
pub fn resolve_edge_targets_with_lexical_paths(
    member_rel_dir: &str,
    edge: &ModuleEdge,
    scan: &MemberEdgeScan,
    canonical_workspace_root: Option<&Path>,
) -> Vec<ResolvedWorkspaceEdgeTarget> {
    resolve_edge_targets_with_nested_overlay_and_lexical_paths(
        member_rel_dir,
        edge,
        scan,
        canonical_workspace_root,
        None,
        None,
        false,
    )
}

/// Parsed `package.json#imports` map (`#pattern` -> `Some(targets)` or `None` for explicit `null`).
pub type SubpathImportsMap = HashMap<String, Option<Vec<String>>>;

/// Overlay of dynamically discovered nested `package.json#imports` maps keyed by directory.
pub type NestedSubpathImportsOverlay = HashMap<String, Arc<SubpathImportsMap>>;

/// Resolve a single `ModuleEdge` with an optional overlay of additional nested
/// `package.json#imports` maps (such as skipped-directory manifests discovered
/// on demand) without cloning `MemberEdgeScan`, supporting O(1) case-insensitive
/// directory lookups on macOS and Windows via `regular_nested_norm_index`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_edge_targets_with_nested_overlay(
    member_rel_dir: &str,
    edge: &ModuleEdge,
    scan: &MemberEdgeScan,
    canonical_workspace_root: Option<&Path>,
    extra_nested_imports: Option<&NestedSubpathImportsOverlay>,
    regular_nested_norm_index: Option<&HashMap<String, String>>,
    case_insensitive_dirs: bool,
) -> Vec<WorkspaceEdgeTarget> {
    resolve_edge_targets_with_nested_overlay_and_lexical_paths(
        member_rel_dir,
        edge,
        scan,
        canonical_workspace_root,
        extra_nested_imports,
        regular_nested_norm_index,
        case_insensitive_dirs,
    )
    .into_iter()
    .map(|entry| entry.target)
    .collect()
}

#[allow(clippy::too_many_arguments)]
fn resolve_edge_targets_with_nested_overlay_and_lexical_paths(
    member_rel_dir: &str,
    edge: &ModuleEdge,
    scan: &MemberEdgeScan,
    canonical_workspace_root: Option<&Path>,
    extra_nested_imports: Option<&NestedSubpathImportsOverlay>,
    regular_nested_norm_index: Option<&HashMap<String, String>>,
    case_insensitive_dirs: bool,
) -> Vec<ResolvedWorkspaceEdgeTarget> {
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

    let mut out: Vec<ResolvedWorkspaceEdgeTarget> = Vec::new();
    let push_direct = |out: &mut Vec<ResolvedWorkspaceEdgeTarget>, target: WorkspaceEdgeTarget| {
        out.push(ResolvedWorkspaceEdgeTarget {
            target,
            tsconfig_lexical_path: None,
        });
    };
    match &edge.class {
        SpecifierClass::Relative => {
            // Try stripped+decoded path (ESM) AND raw decoded path (CJS where
            // `#` or `?` can be a literal directory character).
            let stripped = resolve_relative_posix_path(&source_workspace_rel, &edge.specifier);
            let raw = if edge.specifier.contains(['?', '#', '%']) {
                resolve_relative_posix_path_raw(&source_workspace_rel, &edge.specifier)
            } else {
                None
            };
            let mut pushed_any = false;
            if let Some(path) = stripped {
                push_direct(
                    &mut out,
                    WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: path,
                        via: EdgeResolutionVia::Direct,
                    },
                );
                pushed_any = true;
            }
            if let Some(path) = raw {
                let candidate = WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: path,
                    via: EdgeResolutionVia::Direct,
                };
                if !out.iter().any(|e| e.target == candidate) {
                    push_direct(&mut out, candidate);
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
                    push_direct(
                        &mut out,
                        WorkspaceEdgeTarget::WorkspacePath {
                            workspace_rel_path: bounced,
                            via: EdgeResolutionVia::Direct,
                        },
                    );
                } else {
                    push_direct(
                        &mut out,
                        WorkspaceEdgeTarget::EscapesWorkspace {
                            raw_specifier: edge.specifier.clone(),
                            via: EdgeResolutionVia::Direct,
                        },
                    );
                }
            }
        }
        SpecifierClass::SubpathImport => {
            // Emit `package.json#imports` targets from the nearest ancestor
            // `package.json` inside the member (falling back to the member root
            // `package.json`), AND always also emit any matching `tsconfig.json`
            // `paths` targets because TypeScript consults `compilerOptions.paths`
            // before `package.json#imports`.
            let has_extra = extra_nested_imports.is_some_and(|m| !m.is_empty());
            let (active_imports, active_base_dir): (
                &HashMap<String, Option<Vec<String>>>,
                Cow<'_, str>,
            ) = if scan.nested_subpath_imports.is_empty() && !has_extra {
                (&scan.subpath_imports, Cow::Borrowed(member_rel_dir))
            } else {
                let mut dir_cursor = edge.source_file.rsplit_once('/').map_or("", |(d, _)| d);
                let mut found_nested = None;
                while !dir_cursor.is_empty() {
                    let norm_cursor = if case_insensitive_dirs {
                        Some(dir_cursor.to_ascii_lowercase())
                    } else {
                        None
                    };
                    let overlay_hit = extra_nested_imports.and_then(|extra| {
                        extra
                            .get(dir_cursor)
                            .or_else(|| norm_cursor.as_deref().and_then(|norm| extra.get(norm)))
                    });
                    let base_hit = if overlay_hit.is_some() {
                        None
                    } else {
                        scan.nested_subpath_imports.get(dir_cursor).or_else(|| {
                            if case_insensitive_dirs {
                                if let Some(norm_idx) = regular_nested_norm_index {
                                    norm_cursor
                                        .as_deref()
                                        .and_then(|norm| norm_idx.get(norm))
                                        .and_then(|orig| scan.nested_subpath_imports.get(orig))
                                } else {
                                    scan.nested_subpath_imports
                                        .iter()
                                        .find(|(k, _)| k.eq_ignore_ascii_case(dir_cursor))
                                        .map(|(_, v)| v)
                                }
                            } else {
                                None
                            }
                        })
                    };
                    if let Some(map) = overlay_hit.map(Arc::as_ref).or(base_hit) {
                        let base = if member_rel_dir.is_empty() || member_rel_dir == "." {
                            Cow::Borrowed(dir_cursor)
                        } else {
                            Cow::Owned(format!(
                                "{}/{dir_cursor}",
                                member_rel_dir.trim_end_matches('/')
                            ))
                        };
                        found_nested = Some((map, base));
                        break;
                    }
                    dir_cursor = dir_cursor.rsplit_once('/').map_or("", |(d, _)| d);
                }
                found_nested.unwrap_or((&scan.subpath_imports, Cow::Borrowed(member_rel_dir)))
            };
            if let SubpathImportOutcome::Matched(targets) =
                resolve_subpath_import_outcome(&edge.specifier, active_imports)
            {
                for target in targets {
                    push_resolved_subtarget(
                        &active_base_dir,
                        TsconfigBaseKind::WorkspaceRel,
                        &target,
                        EdgeResolutionVia::SubpathImports,
                        canonical_workspace_root,
                        &[],
                        None,
                        &mut out,
                    );
                }
            }
            for (cfg_base_dir, base_kind, target, via) in resolve_tsconfig_alias_with_index(
                &edge.specifier,
                &scan.tsconfig_paths,
                scan.tsconfig_path_index.as_deref(),
                None,
                TsconfigBaseKind::WorkspaceRel,
            ) {
                push_resolved_subtarget(
                    &cfg_base_dir,
                    base_kind,
                    &target,
                    via,
                    canonical_workspace_root,
                    &scan.tsconfig_anchor_rewrites,
                    scan.tsconfig_anchor_rewrite_map.as_deref(),
                    &mut out,
                );
            }
        }
        SpecifierClass::Bare { package_name } => {
            let tsconfig_hits = resolve_tsconfig_alias_with_index(
                &edge.specifier,
                &scan.tsconfig_paths,
                scan.tsconfig_path_index.as_deref(),
                scan.tsconfig_base_url.as_ref(),
                scan.tsconfig_base_url_kind,
            );
            for (cfg_base_dir, base_kind, target, via) in tsconfig_hits {
                push_resolved_subtarget(
                    &cfg_base_dir,
                    base_kind,
                    &target,
                    via,
                    canonical_workspace_root,
                    &scan.tsconfig_anchor_rewrites,
                    scan.tsconfig_anchor_rewrite_map.as_deref(),
                    &mut out,
                );
            }
            // Always emit the bare `Package` target alongside any tsconfig
            // `paths`/`baseUrl` candidate: TypeScript falls back to
            // `node_modules` when mapped files do not exist, and Node.js
            // ignores `tsconfig.json` `paths` completely at runtime.
            let clean_spec = strip_query_and_fragment(&edge.specifier);
            let subpath = clean_spec
                .strip_prefix(package_name.as_str())
                .and_then(|rest| rest.strip_prefix('/'))
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            push_direct(
                &mut out,
                WorkspaceEdgeTarget::Package {
                    package_name: package_name.clone(),
                    subpath,
                    via: EdgeResolutionVia::Direct,
                },
            );
        }
        SpecifierClass::AliasOrOther => {
            for (cfg_base_dir, base_kind, target, via) in resolve_tsconfig_alias_with_index(
                &edge.specifier,
                &scan.tsconfig_paths,
                scan.tsconfig_path_index.as_deref(),
                scan.tsconfig_base_url.as_ref(),
                scan.tsconfig_base_url_kind,
            ) {
                push_resolved_subtarget(
                    &cfg_base_dir,
                    base_kind,
                    &target,
                    via,
                    canonical_workspace_root,
                    &scan.tsconfig_anchor_rewrites,
                    scan.tsconfig_anchor_rewrite_map.as_deref(),
                    &mut out,
                );
            }
        }
        SpecifierClass::Absolute => {
            if let Some(ws_root) = canonical_workspace_root {
                push_direct(
                    &mut out,
                    resolve_absolute_specifier_lexically(
                        &edge.specifier,
                        ws_root,
                        EdgeResolutionVia::Direct,
                    ),
                );
            }
        }
        SpecifierClass::Protocol => {
            if let Some(ws_root) = canonical_workspace_root
                && let Some(target) =
                    resolve_file_url_lexically(&edge.specifier, ws_root, EdgeResolutionVia::Direct)
            {
                push_direct(&mut out, target);
            }
        }
    }

    out
}

/// Lexically resolve an absolute filesystem path against
/// `canonical_workspace_root`, returning `Some(workspace_rel_posix)` when the
/// normalized path lies inside the workspace and `None` when it escapes or is
/// a UNC/device path. Makes zero filesystem syscalls.
pub fn resolve_absolute_path_in_workspace(
    abs_path: &str,
    canonical_workspace_root: &Path,
) -> Option<String> {
    match resolve_absolute_path_against_workspace(
        abs_path,
        abs_path,
        canonical_workspace_root,
        EdgeResolutionVia::Direct,
    ) {
        WorkspaceEdgeTarget::WorkspacePath {
            workspace_rel_path, ..
        } => Some(if workspace_rel_path.is_empty() {
            ".".to_string()
        } else {
            workspace_rel_path
        }),
        _ => None,
    }
}

/// Lexically normalize an absolute filesystem path, collapsing `.` and `..`
/// without making any filesystem syscalls (avoiding Windows UNC/SMB probes).
/// Strips Windows verbatim drive-letter prefixes (`\\?\C:\...`) BEFORE checking
/// `is_unc_or_device_path` so Windows `canonicalize()` roots work while
/// `\\?\UNC\...`, `\\?\GLOBALROOT\...`, and `\\.\...` remain rejected.
fn normalize_lexical_absolute_path(raw: &str) -> Option<PathBuf> {
    let stripped = strip_windows_drive_verbatim_prefix(raw.trim());
    if is_unc_or_device_path(stripped) {
        return None;
    }
    // Handle Windows drive-letter absolute paths (`C:\...` or `C:/...`)
    // platform-independently so both Windows verbatim roots and `file:///C:/...`
    // URLs normalize to matching path components on every host OS.
    let bytes = stripped.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        let drive = format!("{}:", (bytes[0] as char).to_ascii_uppercase());
        let mut segments: Vec<&str> = Vec::new();
        for seg in stripped[3..].split(['/', '\\']) {
            match seg {
                "" | "." => {}
                ".." => {
                    segments.pop();
                }
                other => segments.push(other),
            }
        }
        let mut out = PathBuf::from(drive);
        for seg in segments {
            out.push(seg);
        }
        return Some(out);
    }

    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in Path::new(stripped).components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => stack.push(comp),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                }
            }
            Component::Normal(_) => stack.push(comp),
        }
    }
    let mut out = PathBuf::new();
    for comp in stack {
        out.push(comp.as_os_str());
    }
    Some(out)
}

/// Strip a Windows verbatim drive-letter prefix (`\\?\C:\...` or `\\?\C:/...`)
/// while leaving UNC and device verbatim prefixes (`\\?\UNC\...`,
/// `\\?\GLOBALROOT\...`, `\\?\Pipe\...`) untouched so UNC checks still reject them.
pub fn strip_windows_drive_verbatim_prefix(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/')
        {
            return rest;
        }
    }
    s
}

fn resolve_absolute_specifier_lexically(
    raw_specifier: &str,
    ws_root: &Path,
    via: EdgeResolutionVia,
) -> WorkspaceEdgeTarget {
    // Strip a Windows verbatim drive prefix (`\\?\C:\...`) BEFORE stripping
    // `?query` so the `?` in `\\?\` is never treated as a query delimiter.
    let without_verbatim = strip_windows_drive_verbatim_prefix(raw_specifier.trim());
    let clean = strip_query_and_fragment(without_verbatim);
    let decoded = percent_decode_path(clean);
    resolve_absolute_path_against_workspace(decoded.as_ref(), raw_specifier, ws_root, via)
}

fn resolve_file_url_lexically(
    raw_specifier: &str,
    ws_root: &Path,
    via: EdgeResolutionVia,
) -> Option<WorkspaceEdgeTarget> {
    let path_part = if raw_specifier
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("file://"))
    {
        let rest = strip_query_and_fragment(&raw_specifier[7..]);
        // Accept only empty authority (`file:///...`) or `localhost` (`file://localhost/...`).
        // Any other authority (e.g. `file://attacker/share` or `file:////attacker/share`)
        // is rejected without touching the filesystem.
        if let Some(after_local) = rest
            .get(..9)
            .filter(|h| h.eq_ignore_ascii_case("localhost"))
            .and_then(|_| rest.get(9..))
            .filter(|tail| tail.starts_with('/'))
        {
            after_local
        } else if rest.starts_with('/') {
            rest
        } else {
            return Some(WorkspaceEdgeTarget::EscapesWorkspace {
                raw_specifier: raw_specifier.to_owned(),
                via,
            });
        }
    } else if raw_specifier
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("file:/"))
    {
        strip_query_and_fragment(&raw_specifier[5..])
    } else {
        return None;
    };
    if is_unc_or_device_path(path_part) {
        return Some(WorkspaceEdgeTarget::EscapesWorkspace {
            raw_specifier: raw_specifier.to_owned(),
            via,
        });
    }
    let decoded = percent_decode_path(path_part);
    let normalized_path = if decoded.len() >= 3
        && decoded.as_bytes()[0] == b'/'
        && decoded.as_bytes()[1].is_ascii_alphabetic()
        && decoded.as_bytes()[2] == b':'
    {
        &decoded[1..]
    } else {
        decoded.as_ref()
    };
    Some(resolve_absolute_path_against_workspace(
        normalized_path,
        raw_specifier,
        ws_root,
        via,
    ))
}

fn resolve_absolute_path_against_workspace(
    abs_str: &str,
    raw_specifier: &str,
    ws_root: &Path,
    via: EdgeResolutionVia,
) -> WorkspaceEdgeTarget {
    let Some(norm_abs) = normalize_lexical_absolute_path(abs_str) else {
        return WorkspaceEdgeTarget::EscapesWorkspace {
            raw_specifier: raw_specifier.to_owned(),
            via,
        };
    };
    let ws_str = ws_root.to_string_lossy();
    let Some(norm_ws) = normalize_lexical_absolute_path(&ws_str) else {
        return WorkspaceEdgeTarget::EscapesWorkspace {
            raw_specifier: raw_specifier.to_owned(),
            via,
        };
    };

    if let Ok(rel) = norm_abs.strip_prefix(&norm_ws) {
        return WorkspaceEdgeTarget::WorkspacePath {
            workspace_rel_path: to_posix_rel(rel),
            via,
        };
    }

    // macOS `/var/...` and `/tmp/...` lexical symlinks to `/private/...` when
    // `ws_root` is canonicalized — handled purely lexically with zero syscalls.
    if cfg!(target_os = "macos")
        && let Ok(ws_after_private) = norm_ws.strip_prefix("/private")
    {
        let unprefixed_ws = Path::new("/").join(ws_after_private);
        if let Ok(rel) = norm_abs.strip_prefix(&unprefixed_ws) {
            return WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: to_posix_rel(rel),
                via,
            };
        }
    }

    // Windows drive-letter / path case-insensitive prefix comparison.
    if cfg!(windows) {
        let abs_lower = norm_abs
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let ws_lower = norm_ws
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let ws_prefix = ws_lower.trim_end_matches('/');
        if abs_lower == ws_prefix {
            return WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: String::new(),
                via,
            };
        }
        if abs_lower.starts_with(ws_prefix)
            && abs_lower.as_bytes().get(ws_prefix.len()) == Some(&b'/')
        {
            let orig_posix = norm_abs.to_string_lossy().replace('\\', "/");
            let orig_ws_len = norm_ws
                .to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
                .len();
            if let Some(tail) = orig_posix.get(orig_ws_len + 1..) {
                return WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: tail.to_owned(),
                    via,
                };
            }
        }
    }

    WorkspaceEdgeTarget::EscapesWorkspace {
        raw_specifier: raw_specifier.to_owned(),
        via,
    }
}

fn is_absolute_fs_path(s: &str) -> bool {
    if s.starts_with('/') || s.starts_with('\\') {
        return true;
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
    {
        return true;
    }
    is_unc_or_device_path(strip_windows_drive_verbatim_prefix(s))
}

fn is_protocol_url(s: &str) -> bool {
    let trimmed = s.trim();
    if let Some((scheme, _)) = trimmed.split_once("://")
        && scheme.len() > 1
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return true;
    }
    trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("file:/"))
        || trimmed
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("data:") || p.eq_ignore_ascii_case("node:"))
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct TsconfigAnchorRewriteIndex {
    map: HashMap<String, Option<String>>,
    max_depth: usize,
}

impl TsconfigAnchorRewriteIndex {
    fn from_rewrites(rewrites: &[(String, Option<String>)]) -> Option<Arc<Self>> {
        if rewrites.is_empty() {
            return None;
        }
        let mut map: HashMap<String, Option<String>> = HashMap::with_capacity(rewrites.len());
        let mut max_depth = 0usize;
        for (lex, canon) in rewrites {
            if lex.is_empty() || lex == "." {
                continue;
            }
            let depth = lex.bytes().filter(|&b| b == b'/').count() + 1;
            max_depth = max_depth.max(depth);
            map.entry(lex.clone()).or_insert_with(|| canon.clone());
        }
        if map.is_empty() {
            return None;
        }
        Some(Arc::new(Self { map, max_depth }))
    }
}

/// Pure in-memory multi-hop rewrite of a lexically folded workspace-relative
/// path using symlink/case-variant ancestor boundaries recorded top-down
/// during tsconfig loading and matched-target scanning. Uses an
/// O(max_rewrite_depth) prefix lookup when `rewrite_index` is available,
/// performs zero filesystem syscalls at edge-resolution time, and returns:
/// - `Ok((mapped_path, Option<initial_lex>))` where `Some(initial_lex)` is set
///   only when at least one rewrite actually fired.
/// - `Err(initial_lex)` when the path hits a recorded outward symlink escape
///   marker or fails to reach a fixed point within `MAX_REWRITE_HOPS`.
fn map_tsconfig_resolved_path_indexed(
    mut ws_rel_path: String,
    anchor_rewrites: &[(String, Option<String>)],
    rewrite_index: Option<&TsconfigAnchorRewriteIndex>,
) -> Result<(String, Option<String>), String> {
    if anchor_rewrites.is_empty() && rewrite_index.is_none_or(|idx| idx.map.is_empty()) {
        return Ok((ws_rel_path, None));
    }
    const MAX_REWRITE_HOPS: usize = 16;
    let initial_lex = ws_rel_path.clone();
    let mut rewrote = false;
    for hop in 0..=MAX_REWRITE_HOPS {
        let matched_step: Option<(&Option<String>, Option<&str>)> =
            if let Some(index) = rewrite_index {
                let mut found = None;
                let mut cursor = ws_rel_path.as_str();
                if index.max_depth > 0 {
                    let mut slashes = 0usize;
                    for (byte_idx, b) in cursor.bytes().enumerate() {
                        if b == b'/' {
                            slashes += 1;
                            if slashes == index.max_depth {
                                cursor = &cursor[..byte_idx];
                                break;
                            }
                        }
                    }
                }
                loop {
                    if !cursor.is_empty()
                        && cursor != "."
                        && let Some(entry) = index.map.get(cursor)
                    {
                        let rest = (cursor.len() < ws_rel_path.len())
                            .then(|| &ws_rel_path[cursor.len() + 1..]);
                        found = Some((entry, rest));
                        break;
                    }
                    let Some((parent, _)) = cursor.rsplit_once('/') else {
                        break;
                    };
                    cursor = parent;
                }
                found
            } else {
                let mut found = None;
                for (sym_lex, sym_canon) in anchor_rewrites {
                    if sym_lex.is_empty() || sym_lex == "." {
                        continue;
                    }
                    if ws_rel_path == *sym_lex {
                        found = Some((sym_canon, None));
                        break;
                    }
                    if let Some(rest) = ws_rel_path
                        .strip_prefix(sym_lex.as_str())
                        .and_then(|s| s.strip_prefix('/'))
                    {
                        found = Some((sym_canon, Some(rest)));
                        break;
                    }
                }
                found
            };

        let Some((sym_canon, rest_opt)) = matched_step else {
            return Ok((ws_rel_path, rewrote.then_some(initial_lex)));
        };
        let Some(canon) = sym_canon else {
            return Err(initial_lex);
        };
        if hop == MAX_REWRITE_HOPS {
            return Err(initial_lex);
        }
        ws_rel_path = match rest_opt {
            None => {
                if canon == "." {
                    String::new()
                } else {
                    canon.clone()
                }
            }
            Some(rest) => {
                if canon.is_empty() || canon == "." {
                    rest.to_owned()
                } else {
                    format!("{canon}/{rest}")
                }
            }
        };
        rewrote = true;
    }
    Err(initial_lex)
}

#[cfg(all(test, unix))]
fn map_tsconfig_resolved_path(
    ws_rel_path: String,
    anchor_rewrites: &[(String, Option<String>)],
) -> Result<String, String> {
    map_tsconfig_resolved_path_indexed(ws_rel_path, anchor_rewrites, None).map(|(p, _)| p)
}

/// Resolve an absolute tsconfig filesystem path (`baseUrl` or `paths` target)
/// lexically against `ws_root` without stripping `#`/`?` or percent-decoding,
/// normalizing workspace root `"."` to `""`, then apply any recorded
/// symlink/case ancestor rewrites.
fn resolve_absolute_tsconfig_target(
    target: &str,
    ws_root: &Path,
    via: EdgeResolutionVia,
    anchor_rewrites: &[(String, Option<String>)],
    rewrite_map: Option<&TsconfigAnchorRewriteIndex>,
) -> ResolvedWorkspaceEdgeTarget {
    if let Some(ws_rel) = resolve_absolute_path_in_workspace(target, ws_root) {
        let normalized = if ws_rel == "." { String::new() } else { ws_rel };
        match map_tsconfig_resolved_path_indexed(normalized, anchor_rewrites, rewrite_map) {
            Ok((mapped, lex_opt)) => ResolvedWorkspaceEdgeTarget {
                target: WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: mapped,
                    via,
                },
                tsconfig_lexical_path: lex_opt,
            },
            Err(lex_path) => ResolvedWorkspaceEdgeTarget {
                target: WorkspaceEdgeTarget::EscapesWorkspace {
                    raw_specifier: lex_path.clone(),
                    via,
                },
                tsconfig_lexical_path: Some(lex_path),
            },
        }
    } else {
        ResolvedWorkspaceEdgeTarget {
            target: WorkspaceEdgeTarget::EscapesWorkspace {
                raw_specifier: target.to_owned(),
                via,
            },
            tsconfig_lexical_path: None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_resolved_subtarget(
    base_rel_dir: &str,
    base_dir_kind: TsconfigBaseKind,
    target: &str,
    via: EdgeResolutionVia,
    canonical_workspace_root: Option<&Path>,
    tsconfig_anchor_rewrites: &[(String, Option<String>)],
    tsconfig_anchor_rewrite_map: Option<&TsconfigAnchorRewriteIndex>,
    out: &mut Vec<ResolvedWorkspaceEdgeTarget>,
) {
    let is_tsconfig = matches!(
        via,
        EdgeResolutionVia::TsconfigPath | EdgeResolutionVia::TsconfigBaseUrl
    );
    let push_plain = |out: &mut Vec<ResolvedWorkspaceEdgeTarget>, t: WorkspaceEdgeTarget| {
        out.push(ResolvedWorkspaceEdgeTarget {
            target: t,
            tsconfig_lexical_path: None,
        });
    };
    let push_tsconfig_rel = |out: &mut Vec<ResolvedWorkspaceEdgeTarget>| {
        let emit_mapped = |out: &mut Vec<ResolvedWorkspaceEdgeTarget>, path: String| {
            match map_tsconfig_resolved_path_indexed(
                path,
                tsconfig_anchor_rewrites,
                tsconfig_anchor_rewrite_map,
            ) {
                Ok((mapped, lex_opt)) => out.push(ResolvedWorkspaceEdgeTarget {
                    target: WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: mapped,
                        via,
                    },
                    tsconfig_lexical_path: lex_opt,
                }),
                Err(lex_path) => out.push(ResolvedWorkspaceEdgeTarget {
                    target: WorkspaceEdgeTarget::EscapesWorkspace {
                        raw_specifier: lex_path.clone(),
                        via,
                    },
                    tsconfig_lexical_path: Some(lex_path),
                }),
            }
        };
        match base_dir_kind {
            TsconfigBaseKind::EscapesAlways => {
                push_plain(
                    out,
                    WorkspaceEdgeTarget::EscapesWorkspace {
                        raw_specifier: join_base_url(Some(base_rel_dir), target),
                        via,
                    },
                );
            }
            TsconfigBaseKind::ExternalAbs => {
                if let Some(ws_root) = canonical_workspace_root
                    && let Some(folded) = normalize_lexical_fs_join(Path::new(base_rel_dir), target)
                    && let Some(ws_rel) =
                        resolve_absolute_path_in_workspace(&folded.to_string_lossy(), ws_root)
                {
                    let norm = if ws_rel == "." { String::new() } else { ws_rel };
                    emit_mapped(out, norm);
                } else {
                    push_plain(
                        out,
                        WorkspaceEdgeTarget::EscapesWorkspace {
                            raw_specifier: join_base_url(Some(base_rel_dir), target),
                            via,
                        },
                    );
                }
            }
            TsconfigBaseKind::WorkspaceRel => {
                match normalize_relative_segments(base_rel_dir, target) {
                    Some(path) => emit_mapped(out, path),
                    None => {
                        if let Some(ws_root) = canonical_workspace_root
                            && let Some(folded) = normalize_lexical_fs_join(
                                &join_posix_rel_on_path(ws_root, base_rel_dir),
                                target,
                            )
                            && let Some(ws_rel) = resolve_absolute_path_in_workspace(
                                &folded.to_string_lossy(),
                                ws_root,
                            )
                        {
                            let norm = if ws_rel == "." { String::new() } else { ws_rel };
                            emit_mapped(out, norm);
                        } else {
                            push_plain(
                                out,
                                WorkspaceEdgeTarget::EscapesWorkspace {
                                    raw_specifier: target.to_owned(),
                                    via,
                                },
                            );
                        }
                    }
                }
            }
        }
    };

    match classify_specifier(target) {
        SpecifierClass::Relative => {
            if is_tsconfig {
                push_tsconfig_rel(out);
            } else {
                match resolve_member_relative_to_workspace(base_rel_dir, target) {
                    Some(path) => push_plain(
                        out,
                        WorkspaceEdgeTarget::WorkspacePath {
                            workspace_rel_path: path,
                            via,
                        },
                    ),
                    None => {
                        if let Some(ws_root) = canonical_workspace_root
                            && let Some(bounced) = resolve_relative_with_bounce_back(
                                ws_root,
                                base_rel_dir,
                                strip_query_and_fragment(target),
                            )
                        {
                            push_plain(
                                out,
                                WorkspaceEdgeTarget::WorkspacePath {
                                    workspace_rel_path: bounced,
                                    via,
                                },
                            );
                        } else {
                            push_plain(
                                out,
                                WorkspaceEdgeTarget::EscapesWorkspace {
                                    raw_specifier: target.to_owned(),
                                    via,
                                },
                            );
                        }
                    }
                }
            }
        }
        SpecifierClass::Bare { package_name } => {
            if is_tsconfig {
                push_tsconfig_rel(out);
            } else {
                let clean = strip_query_and_fragment(target);
                let subpath = clean
                    .strip_prefix(package_name.as_str())
                    .and_then(|rest| rest.strip_prefix('/'))
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                push_plain(
                    out,
                    WorkspaceEdgeTarget::Package {
                        package_name,
                        subpath,
                        via,
                    },
                );
            }
        }
        SpecifierClass::AliasOrOther | SpecifierClass::SubpathImport => {
            if is_tsconfig {
                push_tsconfig_rel(out);
            }
        }
        SpecifierClass::Absolute => {
            if let Some(ws_root) = canonical_workspace_root {
                if is_tsconfig {
                    out.push(resolve_absolute_tsconfig_target(
                        target,
                        ws_root,
                        via,
                        tsconfig_anchor_rewrites,
                        tsconfig_anchor_rewrite_map,
                    ));
                } else {
                    push_plain(
                        out,
                        resolve_absolute_specifier_lexically(target, ws_root, via),
                    );
                }
            } else if is_tsconfig {
                push_plain(
                    out,
                    WorkspaceEdgeTarget::EscapesWorkspace {
                        raw_specifier: target.to_owned(),
                        via,
                    },
                );
            }
        }
        SpecifierClass::Protocol => {
            if let Some(ws_root) = canonical_workspace_root
                && let Some(resolved) = resolve_file_url_lexically(target, ws_root, via)
            {
                if is_tsconfig
                    && let WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path,
                        via: v,
                    } = resolved
                {
                    match map_tsconfig_resolved_path_indexed(
                        workspace_rel_path,
                        tsconfig_anchor_rewrites,
                        tsconfig_anchor_rewrite_map,
                    ) {
                        Ok((mapped, lex_opt)) => out.push(ResolvedWorkspaceEdgeTarget {
                            target: WorkspaceEdgeTarget::WorkspacePath {
                                workspace_rel_path: mapped,
                                via: v,
                            },
                            tsconfig_lexical_path: lex_opt,
                        }),
                        Err(lex_path) => out.push(ResolvedWorkspaceEdgeTarget {
                            target: WorkspaceEdgeTarget::EscapesWorkspace {
                                raw_specifier: lex_path.clone(),
                                via: v,
                            },
                            tsconfig_lexical_path: Some(lex_path),
                        }),
                    }
                } else {
                    push_plain(out, resolved);
                }
            } else if is_tsconfig {
                push_plain(
                    out,
                    WorkspaceEdgeTarget::EscapesWorkspace {
                        raw_specifier: target.to_owned(),
                        via,
                    },
                );
            }
        }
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
    let cache = MemberEdgeCache::open_for_member(member_dir, options.stop_at_nested_packages);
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
    fn open_for_member(member_dir: &Path, stop_at_nested_packages: bool) -> Option<Self> {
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
        hasher.update(if stop_at_nested_packages {
            b"\0nested=stop".as_slice()
        } else {
            b"\0nested=descend".as_slice()
        });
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
    expected_bytes: u64,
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
    canonical_ws_root: Option<PathBuf>,
    excluded_subdirs: HashSet<&'a str>,
    files_count: usize,
    total_bytes: u64,
    entries_count: usize,
    total_edges: usize,
    scanned_files: Vec<ScannedSourceFile>,
    skipped_files: Vec<SkippedSourceFile>,
    symlinks: Vec<DiscoveredSymlink>,
    nested_subpath_imports: HashMap<String, HashMap<String, Option<Vec<String>>>>,
    nested_package_errors: HashMap<String, String>,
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

    let (
        tsconfig_base_url,
        tsconfig_base_url_kind,
        tsconfig_paths,
        tsconfig_path_index,
        mut tsconfig_anchor_walk,
        tsconfig_warnings,
    ) = load_tsconfig_chain_for_member(
        &project,
        member_dir,
        options.workspace_root,
        options.member_rel_dir,
        options.strict,
    )?;

    let canonical_ws_root = options.workspace_root.and_then(|r| r.canonicalize().ok());
    let excluded_subdirs: HashSet<&str> = options
        .excluded_member_subdirs
        .iter()
        .map(String::as_str)
        .collect();
    let track_visited = cache.is_some();
    let mut state = EdgeScanState {
        member_dir,
        options,
        canonical_ws_root: canonical_ws_root.clone(),
        excluded_subdirs,
        files_count: 0,
        total_bytes: 0,
        entries_count: 0,
        total_edges: 0,
        scanned_files: Vec::new(),
        skipped_files: tsconfig_warnings,
        symlinks: Vec::new(),
        nested_subpath_imports: HashMap::new(),
        nested_package_errors: HashMap::new(),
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
        walk_edge_dir(
            &project,
            &project,
            Path::new(""),
            Arc::clone(&project),
            Path::new(""),
            true,
            0,
            &mut state,
        )?;
        flush_edge_batch(&mut state)?;
        Ok(())
    })();

    let mut scanned_files = std::mem::take(&mut state.scanned_files);
    let mut skipped_files = std::mem::take(&mut state.skipped_files);
    let mut symlinks = std::mem::take(&mut state.symlinks);
    let nested_subpath_imports = std::mem::take(&mut state.nested_subpath_imports);
    let nested_package_errors = std::mem::take(&mut state.nested_package_errors);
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
            if let Some(ws_root) = canonical_ws_root.as_deref()
                && (!tsconfig_paths.is_empty() || tsconfig_base_url.is_some())
            {
                record_matched_tsconfig_target_rewrites(
                    &scanned_files,
                    &tsconfig_paths,
                    tsconfig_path_index.as_deref(),
                    tsconfig_base_url.as_ref(),
                    tsconfig_base_url_kind,
                    ws_root,
                    &mut tsconfig_anchor_walk,
                );
            }
            tsconfig_anchor_walk
                .anchor_rewrites
                .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.cmp(b)));
            tsconfig_anchor_walk.anchor_rewrites.dedup();
            let tsconfig_anchor_rewrite_map =
                TsconfigAnchorRewriteIndex::from_rewrites(&tsconfig_anchor_walk.anchor_rewrites);
            scanned_files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
            skipped_files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
            symlinks.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
            Ok(MemberEdgeScan {
                files: scanned_files,
                subpath_imports,
                nested_subpath_imports,
                nested_package_errors,
                tsconfig_paths,
                tsconfig_path_index,
                tsconfig_base_url,
                tsconfig_base_url_kind,
                tsconfig_anchor_rewrites: tsconfig_anchor_walk.anchor_rewrites,
                tsconfig_anchor_rewrite_map,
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

/// AST-extracted identifier profile for small JS/TS wiring files.
#[derive(Debug, Default)]
pub struct SmallWiringAstProfile {
    /// Multiset of executable runtime value identifier references (plus static
    /// member/private field names and non-identifier `"__throw:"` markers),
    /// excluding comments, imports, exports, TypeScript type annotations/clauses,
    /// ambient `declare` blocks, abstract/overload members, and function formal
    /// parameters.
    pub runtime_ids: HashMap<String, usize>,
    /// Subset of `runtime_ids` occurring strictly inside function, arrow,
    /// method, or static-block bodies so untouched top-level wiring or string
    /// literals cannot mask a hollowed executable body.
    pub function_body_ids: HashMap<String, usize>,
    /// Canonical keys for dynamic `import(...)` expressions (one key per call
    /// encoding specifier class + normalized subpath, e.g. `"rel:app/bootstrap"`
    /// or `"pkg:@acme/app/bootstrap"`, or `"dyn:"` for non-literal specifiers),
    /// kept separate from `runtime_ids` so dynamic imports cannot dilute
    /// ordinary runtime calls.
    pub dynamic_imports: HashMap<String, usize>,
    /// Subset of `dynamic_imports` occurring inside function, arrow, method, or
    /// static-block bodies.
    pub function_body_dynamic_imports: HashMap<String, usize>,
    /// Word tokens extracted from runtime string/template/regex literals inside
    /// function, arrow, method, or static-block bodies, kept separate from
    /// `function_body_ids` and `jsx_text_tokens` so verbose messages or JSX
    /// copy cannot dilute stripped executable calls or other literals.
    pub function_body_literal_tokens: HashMap<String, usize>,
    /// Total cooked bytes across runtime string/template/regex literals inside
    /// function, arrow, method, or static-block bodies.
    pub function_body_literal_bytes: usize,
    /// Word tokens extracted from trimmed JSX text nodes (kept separate from
    /// string/template/regex literals so static JSX copy cannot mask a hollowed
    /// string literal or `href`).
    pub jsx_text_tokens: HashMap<String, usize>,
    /// Total bytes across trimmed JSX text nodes.
    pub jsx_text_bytes: usize,
    /// Subset of `jsx_text_tokens` occurring inside function, arrow, method, or
    /// static-block bodies.
    pub function_body_jsx_text_tokens: HashMap<String, usize>,
    /// Total bytes across trimmed JSX text nodes inside function, arrow,
    /// method, or static-block bodies.
    pub function_body_jsx_text_bytes: usize,
    /// Top-level intrinsic and namespaced JSX element tag names (outside any
    /// function body), kept separate from component tags, attribute names, and
    /// function-body JSX so neither components, attributes, nor unused helper
    /// functions can mask removed intrinsic tags.
    pub jsx_tag_ids: HashMap<String, usize>,
    /// Intrinsic and namespaced JSX element tag names inside function, arrow,
    /// method, or static-block bodies.
    pub function_body_jsx_tag_ids: HashMap<String, usize>,
    /// Top-level plain component JSX element tag names (`IdentifierReference`
    /// and `ThisExpression`, outside any function body), kept separate from
    /// intrinsic tags, member-expression component tags, and `runtime_ids` so
    /// wrappers or prop identifiers cannot dilute component tag swaps.
    pub jsx_component_tag_ids: HashMap<String, usize>,
    /// Plain component JSX element tag names inside function, arrow, method, or
    /// static-block bodies.
    pub function_body_jsx_component_tag_ids: HashMap<String, usize>,
    /// Top-level member-expression JSX element tag names (e.g. `<UI.Form />`,
    /// `<this.Form />`), kept separate from intrinsic and plain component tags
    /// so layout or component wrappers cannot dilute member tag swaps.
    pub jsx_member_tag_ids: HashMap<String, usize>,
    /// Member-expression JSX element tag names inside function, arrow, method,
    /// or static-block bodies.
    pub function_body_jsx_member_tag_ids: HashMap<String, usize>,
    /// Top-level JSX attribute names (outside any function body).
    pub jsx_attr_ids: HashMap<String, usize>,
    /// JSX attribute names inside function, arrow, method, or static-block
    /// bodies.
    pub function_body_jsx_attr_ids: HashMap<String, usize>,
    /// `true` if a top-level function, arrow, method, or class static-block
    /// body is non-empty yet produced no runtime identifier, no dynamic import,
    /// no component/member JSX tag, and fewer than 16 tokenized literal/JSX
    /// bytes (e.g. `() => 30_000`, `() => [101, 202]`,
    /// `() => "================"`), forcing fail-closed rejection so structural
    /// binding names alone cannot pass hollowed bodies.
    pub has_unsignaled_function_body: bool,
    /// `true` if the file contains any runtime JSX element or fragment, so
    /// hollowing a JSX file into non-JSX fails closed.
    pub has_jsx: bool,
    /// `true` if the file contains a top-level runtime JSX element or fragment
    /// (outside any function body), so short top-level JSX attribute literals
    /// (e.g. `<a href="/pay/start" />`) are checked even when `literal_bytes < 16`.
    pub has_top_level_jsx: bool,
    /// Local value `export { a, b }` specifiers, tracked separately from
    /// `runtime_ids` so an export list cannot mask hollowed runtime calls and
    /// runtime calls cannot mask dropped exports.
    pub local_export_ids: HashMap<String, usize>,
    /// Local type-only `export type { A, B }` (and ambient `export { ... }`)
    /// specifiers, tracked separately from `type_decl_ids` so type export lists
    /// cannot mask removed type declarations.
    pub local_type_export_ids: HashMap<String, usize>,
    /// Non-ambient runtime structural symbols (top-level/class/enum binding
    /// names, static object/class property/method keys, and enum members),
    /// kept distinct from `type_decl_ids` and `binding_key_ids` so ambient
    /// `declare` declarations cannot substitute for runtime values and
    /// destructuring keys cannot inflate or mask top-level bindings.
    pub value_structural_ids: HashMap<String, usize>,
    /// Top-level destructuring and object-assignment property keys (e.g.
    /// `const { 'production-api-url': url } = cfg` or `({ url } = cfg)`),
    /// kept separate from `value_structural_ids` so bindings and keys cannot
    /// dilute each other.
    pub binding_key_ids: HashMap<String, usize>,
    /// Destructuring and object-assignment property keys inside function,
    /// arrow, method, or static-block bodies.
    pub function_body_binding_key_ids: HashMap<String, usize>,
    /// Type and ambient declaration symbols (interface, type-alias, ambient
    /// `declare` blocks, and abstract/overload class members, parameters, and
    /// generic references), checked conjunctively alongside runtime buckets.
    pub type_decl_ids: HashMap<String, usize>,
    /// Word tokens extracted from runtime string literals, cooked template
    /// chunks, and regex patterns so same-length placeholder substitution is
    /// caught alongside length reduction.
    pub literal_tokens: HashMap<String, usize>,
    /// Total cooked bytes across runtime string literals, template chunks, and
    /// regex patterns (excluding directives, static property/binding keys, JSX
    /// text, and module import/export specifiers).
    pub literal_bytes: usize,
}

fn strip_js_ts_ext(seg: &str) -> &str {
    [".tsx", ".mts", ".cts", ".jsx", ".mjs", ".cjs", ".ts", ".js"]
        .iter()
        .find_map(|ext| seg.strip_suffix(ext))
        .filter(|s| !s.is_empty())
        .unwrap_or(seg)
}

fn normalize_subpath_segments<'a>(
    segments: impl Iterator<Item = &'a str>,
    strip_leading_parents: bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in segments {
        if raw.is_empty() || raw == "." {
            continue;
        }
        if raw == ".." {
            if out.last().is_some_and(|s| s != "..") {
                out.pop();
            } else if !strip_leading_parents {
                out.push("..".to_owned());
            }
            continue;
        }
        out.push(raw.to_owned());
    }
    if let Some(last) = out.last_mut() {
        let stripped = strip_js_ts_ext(last);
        if stripped.len() != last.len() {
            *last = stripped.to_owned();
        }
    }
    if out.last().is_some_and(|s| s == "index") {
        out.pop();
    }
    out
}

fn canonical_dynamic_import_key(spec: &str) -> String {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return "abs:".to_owned();
    }
    if trimmed == "." || trimmed == ".." || trimmed.starts_with("./") || trimmed.starts_with("../")
    {
        let segs = normalize_subpath_segments(trimmed.split('/'), true);
        return format!("rel:{}", segs.join("/"));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('#') || trimmed.contains(':') {
        return format!("abs:{trimmed}");
    }
    let mut parts = trimmed.split('/').filter(|s| !s.is_empty());
    let Some(first) = parts.next() else {
        return format!("abs:{trimmed}");
    };
    let pkg = if first.starts_with('@') {
        match parts.next() {
            Some(second) => format!("{first}/{second}"),
            None => first.to_owned(),
        }
    } else {
        first.to_owned()
    };
    let sub = normalize_subpath_segments(parts, false);
    if sub.is_empty() {
        format!("pkg:{pkg}")
    } else {
        format!("pkg:{pkg}/{}", sub.join("/"))
    }
}

/// Extract a [`SmallWiringAstProfile`] from a JS/TS source buffer using OXC,
/// running both parsing and AST traversal inside `with_oxc_stack_floor` and
/// guarding every visited node against stack exhaustion.
///
/// Returns `None` if parsing fails or hits stack/speculation limits.
pub fn extract_small_wiring_ast_profile(
    source: &str,
    path_hint: &str,
) -> Option<SmallWiringAstProfile> {
    struct SmallWiringAstCollector {
        profile: SmallWiringAstProfile,
        fn_body_depth: usize,
        body_runtime_signals: usize,
        body_dynamic_import_signals: usize,
        body_tokenized_literal_bytes: usize,
        in_type_decl: usize,
        stack_floor: usize,
        stopped: bool,
    }

    impl SmallWiringAstCollector {
        #[inline]
        fn reached_floor(&mut self) -> bool {
            if self.stopped {
                return true;
            }
            if self.stack_floor != 0 && stack_address() < self.stack_floor {
                self.stopped = true;
            }
            self.stopped
        }

        #[inline]
        fn record_runtime(&mut self, name: &str) {
            if !matches!(name, "undefined" | "NaN" | "Infinity" | "Error") {
                *self.profile.runtime_ids.entry(name.to_owned()).or_default() += 1;
                if self.fn_body_depth > 0 {
                    self.body_runtime_signals += 1;
                    *self
                        .profile
                        .function_body_ids
                        .entry(name.to_owned())
                        .or_default() += 1;
                }
            }
        }

        #[inline]
        fn record_dynamic_import(&mut self, key: String) {
            if self.fn_body_depth > 0 {
                self.body_dynamic_import_signals += 1;
                *self
                    .profile
                    .function_body_dynamic_imports
                    .entry(key.clone())
                    .or_default() += 1;
            }
            *self.profile.dynamic_imports.entry(key).or_default() += 1;
        }

        #[inline]
        fn record_local_export(&mut self, name: &str) {
            if !name.is_empty() {
                *self
                    .profile
                    .local_export_ids
                    .entry(name.to_owned())
                    .or_default() += 1;
            }
        }

        #[inline]
        fn record_local_type_export(&mut self, name: &str) {
            if !name.is_empty() {
                *self
                    .profile
                    .local_type_export_ids
                    .entry(name.to_owned())
                    .or_default() += 1;
            }
        }

        #[inline]
        fn record_structural(&mut self, name: &str) {
            if !name.is_empty() {
                let map = if self.in_type_decl > 0 {
                    &mut self.profile.type_decl_ids
                } else {
                    &mut self.profile.value_structural_ids
                };
                *map.entry(name.to_owned()).or_default() += 1;
            }
        }

        #[inline]
        fn record_binding_key(&mut self, name: &str) {
            if !name.is_empty() {
                let map = if self.in_type_decl > 0 {
                    &mut self.profile.type_decl_ids
                } else if self.fn_body_depth > 0 {
                    &mut self.profile.function_body_binding_key_ids
                } else {
                    &mut self.profile.binding_key_ids
                };
                *map.entry(name.to_owned()).or_default() += 1;
            }
        }

        #[inline]
        fn record_literal_bytes_only(&mut self, len: usize) {
            self.profile.literal_bytes = self.profile.literal_bytes.saturating_add(len);
            if self.fn_body_depth > 0 {
                self.profile.function_body_literal_bytes =
                    self.profile.function_body_literal_bytes.saturating_add(len);
            }
        }

        #[inline]
        fn record_literal_text(&mut self, text: &str) {
            self.record_literal_bytes_only(text.len());
            for tok in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
                if tok.is_empty() {
                    continue;
                }
                *self
                    .profile
                    .literal_tokens
                    .entry(tok.to_owned())
                    .or_default() += 1;
                if self.fn_body_depth > 0 {
                    self.body_tokenized_literal_bytes =
                        self.body_tokenized_literal_bytes.saturating_add(tok.len());
                    *self
                        .profile
                        .function_body_literal_tokens
                        .entry(tok.to_owned())
                        .or_default() += 1;
                }
            }
        }

        #[inline]
        fn record_jsx_tag(&mut self, name: String) {
            let map = if self.fn_body_depth > 0 {
                &mut self.profile.function_body_jsx_tag_ids
            } else {
                &mut self.profile.jsx_tag_ids
            };
            *map.entry(name).or_default() += 1;
        }

        #[inline]
        fn record_jsx_component_tag(&mut self, name: String) {
            if self.fn_body_depth > 0 {
                self.body_runtime_signals += 1;
                *self
                    .profile
                    .function_body_jsx_component_tag_ids
                    .entry(name)
                    .or_default() += 1;
            } else {
                *self.profile.jsx_component_tag_ids.entry(name).or_default() += 1;
            }
        }

        #[inline]
        fn record_jsx_member_tag(&mut self, name: String) {
            if self.fn_body_depth > 0 {
                self.body_runtime_signals += 1;
                *self
                    .profile
                    .function_body_jsx_member_tag_ids
                    .entry(name)
                    .or_default() += 1;
            } else {
                *self.profile.jsx_member_tag_ids.entry(name).or_default() += 1;
            }
        }

        #[inline]
        fn record_jsx_attr(&mut self, name: String) {
            let map = if self.fn_body_depth > 0 {
                &mut self.profile.function_body_jsx_attr_ids
            } else {
                &mut self.profile.jsx_attr_ids
            };
            *map.entry(name).or_default() += 1;
        }

        #[inline]
        fn record_jsx_text(&mut self, text: &str) {
            self.profile.jsx_text_bytes = self.profile.jsx_text_bytes.saturating_add(text.len());
            if self.fn_body_depth > 0 {
                self.profile.function_body_jsx_text_bytes = self
                    .profile
                    .function_body_jsx_text_bytes
                    .saturating_add(text.len());
            }
            for tok in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
                if tok.is_empty() {
                    continue;
                }
                *self
                    .profile
                    .jsx_text_tokens
                    .entry(tok.to_owned())
                    .or_default() += 1;
                if self.fn_body_depth > 0 {
                    self.body_tokenized_literal_bytes =
                        self.body_tokenized_literal_bytes.saturating_add(tok.len());
                    *self
                        .profile
                        .function_body_jsx_text_tokens
                        .entry(tok.to_owned())
                        .or_default() += 1;
                }
            }
        }
    }

    impl<'a> Visit<'a> for SmallWiringAstCollector {
        fn enter_node(&mut self, _kind: AstKind<'a>) {
            if self.stack_floor != 0
                && stack_address() < self.stack_floor.saturating_sub(OXC_UNWIND_BELOW_FLOOR)
            {
                std::panic::resume_unwind(Box::new(VisitorStackExhausted));
            }
        }

        fn visit_directive(&mut self, _it: &Directive<'a>) {}
        fn visit_import_declaration(&mut self, _it: &ImportDeclaration<'a>) {}
        fn visit_export_all_declaration(&mut self, _it: &ExportAllDeclaration<'a>) {}
        fn visit_export_from_declaration(&mut self, _it: &ExportFromDeclaration<'a>) {}
        fn visit_export_named_declaration(&mut self, it: &ExportNamedDeclaration<'a>) {
            if self.reached_floor() {
                return;
            }
            for spec in &it.specifiers {
                if self.in_type_decl == 0
                    && it.export_kind.is_value()
                    && spec.export_kind.is_value()
                {
                    self.record_local_export(spec.local.name().as_str());
                } else {
                    self.record_local_type_export(spec.local.name().as_str());
                }
            }
        }
        fn visit_formal_parameters(&mut self, it: &FormalParameters<'a>) {
            if self.in_type_decl > 0 && !self.reached_floor() {
                walk_formal_parameters(self, it);
            }
        }
        fn visit_ts_class_implements(&mut self, _it: &TSClassImplements<'a>) {}
        fn visit_ts_import_equals_declaration(&mut self, _it: &TSImportEqualsDeclaration<'a>) {}
        fn visit_ts_external_module_declaration(&mut self, it: &TSExternalModuleDeclaration<'a>) {
            if self.reached_floor() {
                return;
            }
            self.in_type_decl += 1;
            walk_ts_external_module_declaration(self, it);
            self.in_type_decl -= 1;
        }
        fn visit_ts_global_declaration(&mut self, it: &TSGlobalDeclaration<'a>) {
            if self.reached_floor() {
                return;
            }
            self.in_type_decl += 1;
            walk_ts_global_declaration(self, it);
            self.in_type_decl -= 1;
        }
        fn visit_ts_type_annotation(&mut self, it: &TSTypeAnnotation<'a>) {
            if self.in_type_decl > 0 && !self.reached_floor() {
                self.visit_ts_type(&it.type_annotation);
            }
        }
        fn visit_ts_type_parameter_declaration(&mut self, it: &TSTypeParameterDeclaration<'a>) {
            if self.in_type_decl > 0 && !self.reached_floor() {
                walk_ts_type_parameter_declaration(self, it);
            }
        }
        fn visit_ts_type_parameter_instantiation(&mut self, it: &TSTypeParameterInstantiation<'a>) {
            if self.in_type_decl > 0 && !self.reached_floor() {
                walk_ts_type_parameter_instantiation(self, it);
            }
        }
        fn visit_ts_type(&mut self, it: &TSType<'a>) {
            if self.in_type_decl == 0 || self.reached_floor() {
                return;
            }
            walk_ts_type(self, it);
        }
        fn visit_ts_type_name(&mut self, it: &TSTypeName<'a>) {
            if self.in_type_decl == 0 || self.reached_floor() {
                return;
            }
            walk_ts_type_name(self, it);
        }
        fn visit_ts_interface_declaration(&mut self, it: &TSInterfaceDeclaration<'a>) {
            if self.reached_floor() {
                return;
            }
            self.in_type_decl += 1;
            walk_ts_interface_declaration(self, it);
            self.in_type_decl -= 1;
        }
        fn visit_ts_type_alias_declaration(&mut self, it: &TSTypeAliasDeclaration<'a>) {
            if self.reached_floor() {
                return;
            }
            self.in_type_decl += 1;
            walk_ts_type_alias_declaration(self, it);
            self.in_type_decl -= 1;
        }
        fn visit_ts_property_signature(&mut self, it: &TSPropertySignature<'a>) {
            if self.in_type_decl == 0 || self.reached_floor() {
                return;
            }
            match classify_static_property_key(&it.key) {
                StaticPropertyKey::Name(name) => {
                    self.record_structural(&name);
                    if let Some(ta) = &it.type_annotation {
                        self.visit_ts_type_annotation(ta);
                    }
                }
                StaticPropertyKey::NonUtf8 => {
                    if let Some(ta) = &it.type_annotation {
                        self.visit_ts_type_annotation(ta);
                    }
                }
                StaticPropertyKey::Dynamic => walk_ts_property_signature(self, it),
            }
        }
        fn visit_ts_method_signature(&mut self, it: &TSMethodSignature<'a>) {
            if self.in_type_decl == 0 || self.reached_floor() {
                return;
            }
            match classify_static_property_key(&it.key) {
                StaticPropertyKey::Name(name) => {
                    self.record_structural(&name);
                    if let Some(tp) = &it.type_parameters {
                        self.visit_ts_type_parameter_declaration(tp);
                    }
                    if let Some(this_param) = &it.this_param {
                        self.visit_ts_this_parameter(this_param);
                    }
                    self.visit_formal_parameters(&it.params);
                    if let Some(rt) = &it.return_type {
                        self.visit_ts_type_annotation(rt);
                    }
                }
                StaticPropertyKey::NonUtf8 => {
                    if let Some(tp) = &it.type_parameters {
                        self.visit_ts_type_parameter_declaration(tp);
                    }
                    if let Some(this_param) = &it.this_param {
                        self.visit_ts_this_parameter(this_param);
                    }
                    self.visit_formal_parameters(&it.params);
                    if let Some(rt) = &it.return_type {
                        self.visit_ts_type_annotation(rt);
                    }
                }
                StaticPropertyKey::Dynamic => walk_ts_method_signature(self, it),
            }
        }
        fn visit_variable_declaration(&mut self, it: &VariableDeclaration<'a>) {
            if self.reached_floor() {
                return;
            }
            if it.declare {
                self.in_type_decl += 1;
                walk_variable_declaration(self, it);
                self.in_type_decl -= 1;
                return;
            }
            walk_variable_declaration(self, it);
        }
        fn visit_function(&mut self, it: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
            if self.reached_floor() {
                return;
            }
            if it.declare || it.body.is_none() {
                self.in_type_decl += 1;
                walk_function(self, it, flags);
                self.in_type_decl -= 1;
                return;
            }
            walk_function(self, it, flags);
        }
        fn visit_class(&mut self, it: &Class<'a>) {
            if self.reached_floor() {
                return;
            }
            if it.declare {
                self.in_type_decl += 1;
                walk_class(self, it);
                self.in_type_decl -= 1;
                return;
            }
            walk_class(self, it);
        }
        fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
            if self.reached_floor() {
                return;
            }
            if matches!(it.r#type, MethodDefinitionType::TSAbstractMethodDefinition)
                || it.value.body.is_none()
            {
                self.in_type_decl += 1;
                if let StaticPropertyKey::Name(name) = classify_static_property_key(&it.key) {
                    self.record_structural(&name);
                }
                self.visit_function(&it.value, oxc_syntax::scope::ScopeFlags::empty());
                self.in_type_decl -= 1;
                return;
            }
            match classify_static_property_key(&it.key) {
                StaticPropertyKey::Name(name) => {
                    self.record_structural(&name);
                    for dec in &it.decorators {
                        self.visit_decorator(dec);
                    }
                    self.visit_function(&it.value, oxc_syntax::scope::ScopeFlags::empty());
                }
                StaticPropertyKey::NonUtf8 => {
                    for dec in &it.decorators {
                        self.visit_decorator(dec);
                    }
                    self.visit_function(&it.value, oxc_syntax::scope::ScopeFlags::empty());
                }
                StaticPropertyKey::Dynamic => walk_method_definition(self, it),
            }
        }
        fn visit_accessor_property(&mut self, it: &AccessorProperty<'a>) {
            if self.reached_floor() {
                return;
            }
            if matches!(it.r#type, AccessorPropertyType::TSAbstractAccessorProperty) {
                self.in_type_decl += 1;
                if let StaticPropertyKey::Name(name) = classify_static_property_key(&it.key) {
                    self.record_structural(&name);
                }
                if let Some(ta) = &it.type_annotation {
                    self.visit_ts_type_annotation(ta);
                }
                self.in_type_decl -= 1;
                return;
            }
            match classify_static_property_key(&it.key) {
                StaticPropertyKey::Name(name) => {
                    self.record_structural(&name);
                    for dec in &it.decorators {
                        self.visit_decorator(dec);
                    }
                    if let Some(ta) = &it.type_annotation {
                        self.visit_ts_type_annotation(ta);
                    }
                    if let Some(val) = &it.value {
                        self.visit_expression(val);
                    }
                }
                StaticPropertyKey::NonUtf8 => {
                    for dec in &it.decorators {
                        self.visit_decorator(dec);
                    }
                    if let Some(ta) = &it.type_annotation {
                        self.visit_ts_type_annotation(ta);
                    }
                    if let Some(val) = &it.value {
                        self.visit_expression(val);
                    }
                }
                StaticPropertyKey::Dynamic => walk_accessor_property(self, it),
            }
        }
        fn visit_ts_enum_declaration(&mut self, it: &TSEnumDeclaration<'a>) {
            if self.reached_floor() {
                return;
            }
            if it.declare {
                self.in_type_decl += 1;
                walk_ts_enum_declaration(self, it);
                self.in_type_decl -= 1;
                return;
            }
            walk_ts_enum_declaration(self, it);
        }
        fn visit_ts_enum_member(&mut self, it: &TSEnumMember<'a>) {
            if self.reached_floor() {
                return;
            }
            if let Some(name) = it.id.static_name().as_str() {
                self.record_structural(name);
            }
            if let Some(init) = &it.initializer {
                self.visit_expression(init);
            }
        }
        fn visit_ts_namespace_declaration(&mut self, it: &TSNamespaceDeclaration<'a>) {
            if self.reached_floor() {
                return;
            }
            if it.declare {
                self.in_type_decl += 1;
                walk_ts_namespace_declaration(self, it);
                self.in_type_decl -= 1;
                return;
            }
            walk_ts_namespace_declaration(self, it);
        }
        fn visit_function_body(&mut self, it: &FunctionBody<'a>) {
            if self.in_type_decl > 0 || self.reached_floor() || it.statements.is_empty() {
                return;
            }
            let is_top_level_body = self.fn_body_depth == 0;
            let before_rt = self.body_runtime_signals;
            let before_imp = self.body_dynamic_import_signals;
            let before_lit_tok_bytes = self.body_tokenized_literal_bytes;
            self.fn_body_depth += 1;
            walk_function_body(self, it);
            self.fn_body_depth -= 1;
            if is_top_level_body
                && self.body_runtime_signals == before_rt
                && self.body_dynamic_import_signals == before_imp
                && self
                    .body_tokenized_literal_bytes
                    .saturating_sub(before_lit_tok_bytes)
                    < 16
            {
                self.profile.has_unsignaled_function_body = true;
            }
        }
        fn visit_arrow_function_body(&mut self, it: &ArrowFunctionBody<'a>) {
            if self.in_type_decl > 0 || self.reached_floor() {
                return;
            }
            if matches!(it, ArrowFunctionBody::FunctionBody(_)) {
                walk_arrow_function_body(self, it);
                return;
            }
            let is_top_level_body = self.fn_body_depth == 0;
            let before_rt = self.body_runtime_signals;
            let before_imp = self.body_dynamic_import_signals;
            let before_lit_tok_bytes = self.body_tokenized_literal_bytes;
            self.fn_body_depth += 1;
            walk_arrow_function_body(self, it);
            self.fn_body_depth -= 1;
            if is_top_level_body
                && self.body_runtime_signals == before_rt
                && self.body_dynamic_import_signals == before_imp
                && self
                    .body_tokenized_literal_bytes
                    .saturating_sub(before_lit_tok_bytes)
                    < 16
            {
                self.profile.has_unsignaled_function_body = true;
            }
        }
        fn visit_static_block(&mut self, it: &StaticBlock<'a>) {
            if self.in_type_decl > 0 || self.reached_floor() || it.body.is_empty() {
                return;
            }
            let is_top_level_body = self.fn_body_depth == 0;
            let before_rt = self.body_runtime_signals;
            let before_imp = self.body_dynamic_import_signals;
            let before_lit_tok_bytes = self.body_tokenized_literal_bytes;
            self.fn_body_depth += 1;
            walk_static_block(self, it);
            self.fn_body_depth -= 1;
            if is_top_level_body
                && self.body_runtime_signals == before_rt
                && self.body_dynamic_import_signals == before_imp
                && self
                    .body_tokenized_literal_bytes
                    .saturating_sub(before_lit_tok_bytes)
                    < 16
            {
                self.profile.has_unsignaled_function_body = true;
            }
        }
        fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
            if self.reached_floor() {
                return;
            }
            if self.in_type_decl == 0 {
                if let Some(spec) = static_string_from_expr(&it.source) {
                    self.record_dynamic_import(canonical_dynamic_import_key(spec));
                    if let Some(options) = &it.options {
                        self.visit_expression(options);
                    }
                    return;
                }
                self.record_dynamic_import("dyn:".to_owned());
            }
            walk_import_expression(self, it);
        }
        fn visit_throw_statement(&mut self, it: &ThrowStatement<'a>) {
            if self.reached_floor() {
                return;
            }
            if self.in_type_decl == 0 {
                self.record_runtime("__throw:");
            }
            walk_throw_statement(self, it);
        }
        fn visit_ts_as_expression(&mut self, it: &TSAsExpression<'a>) {
            self.visit_expression(&it.expression);
        }
        fn visit_ts_satisfies_expression(&mut self, it: &TSSatisfiesExpression<'a>) {
            self.visit_expression(&it.expression);
        }
        fn visit_ts_type_assertion(&mut self, it: &TSTypeAssertion<'a>) {
            self.visit_expression(&it.expression);
        }
        fn visit_statement(&mut self, it: &Statement<'a>) {
            if self.reached_floor() {
                return;
            }
            walk_statement(self, it);
        }
        fn visit_expression(&mut self, it: &Expression<'a>) {
            if self.reached_floor() {
                return;
            }
            walk_expression(self, it);
        }
        fn visit_jsx_member_expression(&mut self, it: &JSXMemberExpression<'a>) {
            if self.reached_floor() {
                return;
            }
            walk_jsx_member_expression(self, it);
        }
        fn visit_jsx_opening_element(&mut self, it: &JSXOpeningElement<'a>) {
            if self.reached_floor() {
                return;
            }
            if self.in_type_decl == 0 {
                self.profile.has_jsx = true;
                if self.fn_body_depth == 0 {
                    self.profile.has_top_level_jsx = true;
                }
                match &it.name {
                    JSXElementName::Identifier(ident) => {
                        self.record_jsx_tag(ident.name.as_str().to_owned());
                    }
                    JSXElementName::NamespacedName(ns) => {
                        self.record_jsx_tag(format!(
                            "{}:{}",
                            ns.namespace.name.as_str(),
                            ns.name.name.as_str()
                        ));
                    }
                    JSXElementName::IdentifierReference(ident) => {
                        self.record_jsx_component_tag(ident.name.as_str().to_owned());
                    }
                    JSXElementName::MemberExpression(me) => {
                        self.record_jsx_member_tag(jsx_member_expr_path(me));
                    }
                    JSXElementName::ThisExpression(_) => {
                        self.record_jsx_component_tag("this".to_owned());
                    }
                }
            }
            walk_jsx_opening_element(self, it);
        }
        fn visit_jsx_attribute(&mut self, it: &JSXAttribute<'a>) {
            if self.reached_floor() {
                return;
            }
            if self.in_type_decl == 0 {
                match &it.name {
                    JSXAttributeName::Identifier(ident) => {
                        self.record_jsx_attr(ident.name.as_str().to_owned());
                    }
                    JSXAttributeName::NamespacedName(ns) => {
                        self.record_jsx_attr(format!(
                            "{}:{}",
                            ns.namespace.name.as_str(),
                            ns.name.name.as_str()
                        ));
                    }
                }
            }
            walk_jsx_attribute(self, it);
        }
        fn visit_jsx_fragment(&mut self, it: &JSXFragment<'a>) {
            if self.reached_floor() {
                return;
            }
            if self.in_type_decl == 0 {
                self.profile.has_jsx = true;
                if self.fn_body_depth == 0 {
                    self.profile.has_top_level_jsx = true;
                }
            }
            walk_jsx_fragment(self, it);
        }
        fn visit_jsx_text(&mut self, it: &JSXText<'a>) {
            if self.in_type_decl == 0 {
                let trimmed = it.value.as_str().trim();
                if !trimmed.is_empty() {
                    self.record_jsx_text(trimmed);
                }
            }
        }
        fn visit_binding_identifier(&mut self, it: &BindingIdentifier<'a>) {
            if self.in_type_decl > 0 || self.fn_body_depth == 0 {
                self.record_structural(it.name.as_str());
            }
        }
        fn visit_binding_property(&mut self, it: &BindingProperty<'a>) {
            if self.reached_floor() {
                return;
            }
            match classify_static_property_key(&it.key) {
                StaticPropertyKey::Name(name) => {
                    self.record_binding_key(&name);
                    self.visit_binding_pattern(&it.value);
                }
                StaticPropertyKey::NonUtf8 => {
                    self.visit_binding_pattern(&it.value);
                }
                StaticPropertyKey::Dynamic => walk_binding_property(self, it),
            }
        }
        fn visit_assignment_target_property_identifier(
            &mut self,
            it: &AssignmentTargetPropertyIdentifier<'a>,
        ) {
            if self.reached_floor() {
                return;
            }
            self.record_binding_key(it.binding.name.as_str());
            walk_assignment_target_property_identifier(self, it);
        }
        fn visit_assignment_target_property_property(
            &mut self,
            it: &AssignmentTargetPropertyProperty<'a>,
        ) {
            if self.reached_floor() {
                return;
            }
            match classify_static_property_key(&it.name) {
                StaticPropertyKey::Name(name) => {
                    self.record_binding_key(&name);
                    self.visit_assignment_target_maybe_default(&it.binding);
                }
                StaticPropertyKey::NonUtf8 => {
                    self.visit_assignment_target_maybe_default(&it.binding);
                }
                StaticPropertyKey::Dynamic => walk_assignment_target_property_property(self, it),
            }
        }
        fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
            if self.reached_floor() {
                return;
            }
            match classify_static_property_key(&it.key) {
                StaticPropertyKey::Name(name) => {
                    self.record_structural(&name);
                    self.visit_expression(&it.value);
                }
                StaticPropertyKey::NonUtf8 => {
                    self.visit_expression(&it.value);
                }
                StaticPropertyKey::Dynamic => walk_object_property(self, it),
            }
        }
        fn visit_object_method_property(&mut self, it: &ObjectMethodProperty<'a>) {
            if self.reached_floor() {
                return;
            }
            match classify_static_property_key(&it.key) {
                StaticPropertyKey::Name(name) => {
                    self.record_structural(&name);
                    self.visit_function(&it.value, oxc_syntax::scope::ScopeFlags::Function);
                }
                StaticPropertyKey::NonUtf8 => {
                    self.visit_function(&it.value, oxc_syntax::scope::ScopeFlags::Function);
                }
                StaticPropertyKey::Dynamic => walk_object_method_property(self, it),
            }
        }
        fn visit_property_definition(&mut self, it: &PropertyDefinition<'a>) {
            if self.reached_floor() {
                return;
            }
            if it.declare
                || matches!(
                    it.r#type,
                    PropertyDefinitionType::TSAbstractPropertyDefinition
                )
            {
                self.in_type_decl += 1;
                if let StaticPropertyKey::Name(name) = classify_static_property_key(&it.key) {
                    self.record_structural(&name);
                }
                if let Some(ta) = &it.type_annotation {
                    self.visit_ts_type_annotation(ta);
                }
                self.in_type_decl -= 1;
                return;
            }
            match classify_static_property_key(&it.key) {
                StaticPropertyKey::Name(name) => {
                    self.record_structural(&name);
                    for dec in &it.decorators {
                        self.visit_decorator(dec);
                    }
                    if let Some(ta) = &it.type_annotation {
                        self.visit_ts_type_annotation(ta);
                    }
                    if let Some(val) = &it.value {
                        self.visit_expression(val);
                    }
                }
                StaticPropertyKey::NonUtf8 => {
                    for dec in &it.decorators {
                        self.visit_decorator(dec);
                    }
                    if let Some(ta) = &it.type_annotation {
                        self.visit_ts_type_annotation(ta);
                    }
                    if let Some(val) = &it.value {
                        self.visit_expression(val);
                    }
                }
                StaticPropertyKey::Dynamic => walk_property_definition(self, it),
            }
        }
        fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
            if self.in_type_decl == 0 {
                if let Some(text) = it.value.as_str() {
                    self.record_literal_text(text);
                } else {
                    self.record_literal_bytes_only(it.value.len());
                }
            }
        }
        fn visit_template_element(&mut self, it: &TemplateElement<'a>) {
            if self.in_type_decl == 0 {
                match &it.value.cooked {
                    Some(cooked) => {
                        if let Some(text) = cooked.as_str() {
                            self.record_literal_text(text);
                        } else {
                            self.record_literal_bytes_only(cooked.len());
                        }
                    }
                    None => self.record_literal_text(it.value.raw.as_str()),
                }
            }
        }
        fn visit_reg_exp_literal(&mut self, it: &RegExpLiteral<'a>) {
            if self.in_type_decl == 0 {
                self.record_literal_text(it.regex.pattern.text.as_str());
            }
        }
        fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
            if self.in_type_decl > 0 {
                self.record_structural(it.name.as_str());
            } else {
                self.record_runtime(it.name.as_str());
            }
        }
        fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
            if self.reached_floor() {
                return;
            }
            self.visit_expression(&it.object);
            if self.in_type_decl > 0 {
                self.record_structural(it.property.name.as_str());
            } else {
                self.record_runtime(it.property.name.as_str());
            }
        }
        fn visit_private_field_expression(&mut self, it: &PrivateFieldExpression<'a>) {
            if self.reached_floor() {
                return;
            }
            self.visit_expression(&it.object);
            if self.in_type_decl == 0 {
                self.record_runtime(it.field.name.as_str());
            }
        }
    }

    let mut source_type = SourceType::from_path(path_hint).unwrap_or_else(|_| SourceType::tsx());
    if source_type.is_javascript() && !source_type.is_jsx() {
        source_type = source_type.with_jsx(true);
    }
    with_oxc_stack_floor(|stack_floor_opt| {
        let stack_floor = stack_floor_opt?;
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, source, source_type)
            .with_options(ParseOptions {
                stack_floor,
                speculation_budget: parse_speculation_budget(source),
                ..ParseOptions::default()
            })
            .parse();
        if parsed.speculation_budget_exhausted
            || parsed.stack_exhausted
            || parsed.diagnostics.errors().next().is_some()
        {
            return None;
        }
        let mut collector = SmallWiringAstCollector {
            profile: SmallWiringAstProfile::default(),
            fn_body_depth: 0,
            body_runtime_signals: 0,
            body_dynamic_import_signals: 0,
            body_tokenized_literal_bytes: 0,
            in_type_decl: 0,
            stack_floor,
            stopped: false,
        };
        let walk_res = std::panic::catch_unwind(AssertUnwindSafe(|| {
            collector.visit_program(&parsed.program);
        }));
        match walk_res {
            Ok(()) if !collector.stopped => Some(collector.profile),
            Ok(()) => None,
            Err(payload) => {
                if payload.is::<VisitorStackExhausted>() {
                    None
                } else {
                    std::panic::resume_unwind(payload);
                }
            }
        }
    })
}

/// Well-known tool/IDE/VCS dot-directories skipped at a member root in
/// governance mode while still scanning user dot-directories like `.internal/`.
static GOVERNANCE_ROOT_SKIP_DOT_DIRS: &[&str] = &[
    ".git",
    ".lpm",
    ".svn",
    ".hg",
    ".next",
    ".nuxt",
    ".cache",
    ".turbo",
    ".vscode",
    ".idea",
    ".github",
    ".gitlab",
    ".husky",
    ".yarn",
    ".pnpm-store",
    ".DS_Store",
];

fn should_skip_edge_dir(
    name_str: &str,
    depth: usize,
    strict_governance: bool,
    is_workspace_root_scan: bool,
) -> bool {
    if ALWAYS_SKIP_DIRS.contains(&name_str) {
        return true;
    }
    if depth == 0 && ROOT_ONLY_SKIP_DIRS.contains(&name_str) {
        return true;
    }
    if !strict_governance && is_workspace_root_scan && depth == 0 && name_str == "target" {
        return true;
    }
    if !strict_governance && name_str.starts_with('.') {
        return true;
    }
    if strict_governance && depth == 0 && GOVERNANCE_ROOT_SKIP_DOT_DIRS.contains(&name_str) {
        return true;
    }
    false
}

fn open_rel_dir_nofollow(root: &Dir, rel_path: &Path, display_dir: &Path) -> io::Result<Dir> {
    let mut comps = rel_path.components().filter_map(|c| match c {
        Component::Normal(s) => Some(s),
        _ => None,
    });
    let Some(first) = comps.next() else {
        return root
            .try_clone()
            .map_err(|source| scan_io_error("clone member directory handle", display_dir, source));
    };
    let mut current = root.open_dir_nofollow(first).map_err(|source| {
        scan_io_error(
            "open source directory without following links",
            display_dir,
            source,
        )
    })?;
    for seg in comps {
        current = current.open_dir_nofollow(seg).map_err(|source| {
            scan_io_error(
                "open source directory without following links",
                display_dir,
                source,
            )
        })?;
    }
    Ok(current)
}

#[allow(clippy::too_many_arguments)]
fn walk_edge_dir(
    project: &Arc<Dir>,
    anchor_dir: &Arc<Dir>,
    anchor_rel: &Path,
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
    let is_ws_root_scan = state.options.member_rel_dir == ".";
    if !is_member_root
        && strict_gov
        && dir_entries.iter().any(|(name, _)| {
            name == "package.json"
                || name
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("package.json"))
        })
    {
        let rel_dir_posix = to_posix_rel(relative_dir);
        match read_regular_config_bytes_in_dir(&directory, &display_dir, "package.json") {
            Ok(Some(raw_bytes)) => {
                let bytes = raw_bytes.len() as u64;
                if state
                    .total_bytes
                    .checked_add(state.pending_bytes)
                    .and_then(|b| b.checked_add(bytes))
                    .is_none_or(|b| b > SOURCE_SCAN_MAX_TOTAL_BYTES)
                {
                    return Err(scan_limit_error(
                        "aggregate byte",
                        SOURCE_SCAN_MAX_TOTAL_BYTES,
                        &display_dir.join("package.json"),
                    ));
                }
                state.total_bytes = state.total_bytes.saturating_add(bytes);
                match String::from_utf8(raw_bytes) {
                    Ok(content) => {
                        let stripped = lpm_common::strip_utf8_bom_str(&content);
                        // Always parse strictly for nested manifests so malformed JSON
                        // records an error instead of inserting an empty map that would
                        // shadow the member root's `#imports`.
                        match parse_package_json_edge_metadata(stripped, true) {
                            Ok((nested_imports, _, _)) => {
                                state
                                    .nested_subpath_imports
                                    .insert(rel_dir_posix, nested_imports);
                            }
                            Err(err) => {
                                state
                                    .nested_package_errors
                                    .insert(rel_dir_posix, err.to_string());
                            }
                        }
                    }
                    Err(err) => {
                        state
                            .nested_package_errors
                            .insert(rel_dir_posix, format!("invalid UTF-8: {err}"));
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                state
                    .nested_package_errors
                    .insert(rel_dir_posix, err.to_string());
            }
        }
    }
    let mut dir_batch_gen: Option<u64> = None;
    let mut child_subdirs: Vec<(OsString, PathBuf, PathBuf)> = Vec::new();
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
                if should_skip_edge_dir(&name_str, depth, strict_gov, is_ws_root_scan) {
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
                let canonical_target = match state.canonical_ws_root.as_deref() {
                    Some(canon_ws) => safe_canonicalize_confined(&display_path, canon_ws),
                    None if state.options.workspace_root.is_some() => None,
                    None => safe_canonicalize_unc_checked(&display_path, None),
                };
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
            if should_skip_edge_dir(&name_str, depth, strict_gov, is_ws_root_scan) {
                continue;
            }
            if !state.excluded_subdirs.is_empty() {
                let posix_dir = to_posix_rel(&path);
                if state.excluded_subdirs.contains(posix_dir.as_str()) {
                    continue;
                }
            }
            child_subdirs.push((name, path, display_path));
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
    if child_subdirs.is_empty() {
        return Ok(());
    }
    // Keep parent handles for shallow trees (`depth <= 5`) and periodic anchors
    // (`depth % 10 == 0`) so normal trees pay 1 open/dir and deeper fan-outs
    // reopen at most 10 hops from the nearest anchor while peak open FDs remain
    // O(1) per worker (<= 22 FDs even at depth 64).
    let keep_as_anchor = depth <= 5 || depth.is_multiple_of(10);
    if child_subdirs.len() == 1 {
        let (child_name, child_rel, child_display) = child_subdirs.pop().expect("single child");
        let child = Arc::new(directory.open_dir_nofollow(&child_name).map_err(|source| {
            scan_io_error(
                "open source directory without following links",
                &child_display,
                source,
            )
        })?);
        if keep_as_anchor && depth > 0 && depth.is_multiple_of(10) {
            walk_edge_dir(
                project,
                &directory,
                relative_dir,
                child,
                &child_rel,
                false,
                depth + 1,
                state,
            )?;
        } else {
            drop(directory);
            walk_edge_dir(
                project,
                anchor_dir,
                anchor_rel,
                child,
                &child_rel,
                false,
                depth + 1,
                state,
            )?;
        }
        return Ok(());
    }
    if keep_as_anchor {
        for (child_name, child_rel, child_display) in child_subdirs {
            let child = Arc::new(directory.open_dir_nofollow(&child_name).map_err(|source| {
                scan_io_error(
                    "open source directory without following links",
                    &child_display,
                    source,
                )
            })?);
            walk_edge_dir(
                project,
                &directory,
                relative_dir,
                child,
                &child_rel,
                false,
                depth + 1,
                state,
            )?;
        }
    } else {
        drop(directory);
        for (_, child_rel, child_display) in child_subdirs {
            let rel_from_anchor = child_rel.strip_prefix(anchor_rel).unwrap_or(&child_rel);
            let opener = if child_rel.starts_with(anchor_rel) {
                anchor_dir
            } else {
                project
            };
            let child = Arc::new(open_rel_dir_nofollow(
                opener,
                rel_from_anchor,
                &child_display,
            )?);
            walk_edge_dir(
                project,
                anchor_dir,
                anchor_rel,
                child,
                &child_rel,
                false,
                depth + 1,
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
    // Enforce aggregate byte budget BEFORE queueing so cold, cached, or
    // skipped batches never read past SOURCE_SCAN_MAX_TOTAL_BYTES.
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
        expected_bytes,
    }));

    if state.pending.len() >= SOURCE_SCAN_BATCH_MAX_FILES
        || state.pending_dirs >= EDGE_BATCH_MAX_DIRS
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
        && source_scan_pool().is_some()
    {
        type EdgeParseResult = Result<ParsedEdgeFile, (u64, PathBuf, io::Error)>;
        let mut slots: Vec<Option<(EdgeParseResult, bool)>> =
            (0..batch.len()).map(|_| None).collect();
        let mut cold_jobs: Vec<(usize, PendingEdgeFile)> = Vec::with_capacity(cold_count);
        for (idx, item) in batch.into_iter().enumerate() {
            match item {
                PendingEdgeItem::Cold(file) => cold_jobs.push((idx, file)),
                PendingEdgeItem::Cached(parsed) => slots[idx] = Some((Ok(parsed), false)),
            }
        }
        let mut cold_results: Vec<(usize, String, EdgeParseResult)> =
            Vec::with_capacity(cold_jobs.len());
        run_in_scan_pool(|| {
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
        let mut skipped_by_idx: HashMap<usize, (u64, PathBuf, SkippedSourceFile)> = HashMap::new();
        for (idx, posix_rel, res) in cold_results {
            match res {
                Ok(parsed) => slots[idx] = Some((Ok(parsed), true)),
                Err((charged, disp, err)) if !strict => {
                    skipped_by_idx.insert(
                        idx,
                        (
                            charged,
                            disp,
                            SkippedSourceFile {
                                relative_path: posix_rel,
                                reason: err.to_string(),
                            },
                        ),
                    );
                }
                Err(err_tuple) => slots[idx] = Some((Err(err_tuple), true)),
            }
        }
        for (idx, slot) in slots.into_iter().enumerate() {
            if let Some((charged, disp, skipped)) = skipped_by_idx.remove(&idx) {
                charge_total_bytes(state, charged, &disp)?;
                state.skipped_files.push(skipped);
            } else if let Some((res, was_parsed)) = slot {
                let parsed = res.map_err(|(_, _, err)| err)?;
                absorb_parsed_edge_file(parsed, state, was_parsed)?;
            }
        }
        return Ok(());
    }

    // Amortize any small-stack (musl main thread) `stacker::grow` switch once
    // per sequential batch rather than once per parsed file.
    with_oxc_stack_floor(|_| -> io::Result<()> {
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
                        Err((charged, disp, err)) if !strict => {
                            charge_total_bytes(state, charged, &disp)?;
                            state.skipped_files.push(SkippedSourceFile {
                                relative_path: posix_rel,
                                reason: err.to_string(),
                            });
                        }
                        Err((_, _, err)) => return Err(err),
                    }
                }
                PendingEdgeItem::Cached(parsed) => {
                    absorb_parsed_edge_file(parsed, state, false)?;
                }
            }
        }
        Ok(())
    })
}

fn charge_total_bytes(
    state: &mut EdgeScanState<'_>,
    bytes: u64,
    display_path: &Path,
) -> io::Result<()> {
    state.total_bytes = state.total_bytes.checked_add(bytes).ok_or_else(|| {
        scan_limit_error("aggregate byte", SOURCE_SCAN_MAX_TOTAL_BYTES, display_path)
    })?;
    if state.total_bytes > SOURCE_SCAN_MAX_TOTAL_BYTES {
        return Err(scan_limit_error(
            "aggregate byte",
            SOURCE_SCAN_MAX_TOTAL_BYTES,
            display_path,
        ));
    }
    Ok(())
}

fn absorb_parsed_edge_file(
    parsed: ParsedEdgeFile,
    state: &mut EdgeScanState<'_>,
    was_parsed: bool,
) -> io::Result<()> {
    let charged = parsed.opened_bytes.max(parsed.content_bytes);
    charge_total_bytes(state, charged, &parsed.display_path)?;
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

/// Parse a single regular (non-symlink) JS/TS file at `relative_file` inside
/// `member_dir` without walking or scanning any sibling files in its directory.
/// Returns `Ok(None)` when the path is invalid/non-relative, does not exist,
/// traverses a symlink, or is not a regular source file.
pub fn scan_single_file_edges_in_dir(
    member_dir: &Path,
    relative_file: &str,
) -> io::Result<Option<ScannedSourceFile>> {
    scan_single_file_edges_in_dir_with_max_bytes(
        member_dir,
        relative_file,
        SOURCE_SCAN_MAX_FILE_BYTES,
    )
}

/// Same as `scan_single_file_edges_in_dir`, with a caller-specified per-file
/// byte cap (for example, allowing larger compiled JS bundles inside `dist/`
/// under an aggregate bridge byte budget).
pub fn scan_single_file_edges_in_dir_with_max_bytes(
    member_dir: &Path,
    relative_file: &str,
    max_file_bytes: u64,
) -> io::Result<Option<ScannedSourceFile>> {
    if relative_file.is_empty()
        || relative_file.starts_with('/')
        || relative_file.contains('\\')
        || is_unc_or_device_path(relative_file)
    {
        return Ok(None);
    }
    let segments: Vec<&str> = relative_file
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segments.is_empty() || segments.contains(&"..") {
        return Ok(None);
    }
    let normalized_rel = segments.join("/");
    let rel_path = Path::new(&normalized_rel);
    if !is_source_file(rel_path, true) {
        return Ok(None);
    }
    let is_non_regular_or_missing = |err: &io::Error| -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ) || {
            #[cfg(unix)]
            {
                err.raw_os_error() == Some(libc::ELOOP)
            }
            #[cfg(not(unix))]
            {
                false
            }
        }
    };
    let mut dir = Dir::open_ambient_dir(member_dir, cap_std::ambient_authority())
        .map_err(|source| scan_io_error("open member directory", member_dir, source))?;
    let display_path = member_dir.join(&normalized_rel);
    for &seg in &segments[..segments.len() - 1] {
        // Verify segment is a real non-symlink directory before opening so
        // symlinks return `Ok(None)` consistently across all platforms.
        match dir.symlink_metadata(seg) {
            Ok(meta) if meta.is_dir() && !meta.is_symlink() => {}
            Ok(_) => return Ok(None),
            Err(err) if is_non_regular_or_missing(&err) => return Ok(None),
            Err(source) => {
                return Err(scan_io_error(
                    "inspect source directory segment",
                    &display_path,
                    source,
                ));
            }
        }
        dir = match dir.open_dir_nofollow(seg) {
            Ok(next) => next,
            Err(err) if is_non_regular_or_missing(&err) => return Ok(None),
            Err(source) => {
                return Err(scan_io_error(
                    "open source directory without following links",
                    &display_path,
                    source,
                ));
            }
        };
    }
    let leaf = segments[segments.len() - 1];
    match dir.symlink_metadata(leaf) {
        Ok(meta) if meta.is_file() && !meta.is_symlink() => {}
        Ok(_) => return Ok(None),
        Err(err) if is_non_regular_or_missing(&err) => return Ok(None),
        Err(source) => {
            return Err(scan_io_error("inspect source file", &display_path, source));
        }
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    open_opts.custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK);
    let opened = match dir.open_with(leaf, &open_opts) {
        Ok(f) => f,
        Err(err) if is_non_regular_or_missing(&err) => return Ok(None),
        Err(source) => {
            return Err(scan_io_error(
                "open source file without following links",
                &display_path,
                source,
            ));
        }
    };
    let metadata = opened
        .metadata()
        .map_err(|source| scan_io_error("inspect opened source file", &display_path, source))?;
    if !metadata.is_file() {
        return Ok(None);
    }
    let opened_bytes = metadata.len();
    if opened_bytes > max_file_bytes {
        return Err(scan_limit_error(
            "per-file byte",
            max_file_bytes,
            &display_path,
        ));
    }
    let content = lpm_common::read_text_file_capped_from_open_file_with_known_size(
        opened.into_std(),
        &display_path,
        max_file_bytes,
        opened_bytes,
    )
    .map_err(|source| io::Error::new(io::ErrorKind::InvalidData, source))?;
    let mut source_type = SourceType::from_path(rel_path).map_err(|source| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "failed to determine source type for {}: {source}",
                display_path.display()
            ),
        )
    })?;
    if source_type.is_javascript() {
        source_type = source_type.with_jsx(true);
    }
    let (scanned, _, _) = EDGE_SCAN_ALLOCATOR.with(|cell| {
        let mut allocator = cell.borrow_mut();
        let res = parse_edges_from_source(
            &content,
            source_type,
            &normalized_rel,
            &display_path,
            false,
            &mut allocator,
        );
        if allocator.capacity() > MAX_RETAINED_ALLOCATOR_BYTES {
            *allocator = Allocator::default();
        }
        res
    })?;
    Ok(Some(scanned))
}

fn parse_pending_edge_file(
    file: PendingEdgeFile,
    collect_raw: bool,
    allocator: &mut Allocator,
) -> Result<ParsedEdgeFile, (u64, PathBuf, io::Error)> {
    let PendingEdgeFile {
        dir,
        file_name,
        relative_path,
        posix_rel,
        display_path,
        expected_bytes,
    } = file;

    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK);
    let opened = dir.open_with(&file_name, &options).map_err(|source| {
        let err = scan_io_error(
            "open source file without following links",
            &display_path,
            source,
        );
        (0, display_path.clone(), err)
    })?;
    let metadata = opened.metadata().map_err(|source| {
        let err = scan_io_error("inspect opened source file", &display_path, source);
        (0, display_path.clone(), err)
    })?;
    if !metadata.is_file() {
        let err = io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "source path is not a safe regular file at {}",
                display_path.display()
            ),
        );
        return Err((0, display_path, err));
    }
    let opened_bytes = metadata.len();
    if opened_bytes > SOURCE_SCAN_MAX_FILE_BYTES {
        let err = scan_limit_error("per-file byte", SOURCE_SCAN_MAX_FILE_BYTES, &display_path);
        return Err((0, display_path, err));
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
    .map_err(|source| {
        let charged = opened_bytes.max(expected_bytes);
        (
            charged,
            display_path.clone(),
            io::Error::new(io::ErrorKind::InvalidData, source),
        )
    })?;
    let content_bytes = u64::try_from(content.len()).unwrap_or(u64::MAX);
    let charged = opened_bytes.max(content_bytes);

    let mut source_type = SourceType::from_path(&relative_path).map_err(|source| {
        let err = io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "failed to determine source type for {}: {source}",
                display_path.display()
            ),
        );
        (charged, display_path.clone(), err)
    })?;
    // Enable JSX for `.js`/`.mjs`/`.cjs` so React/Next.js/RN JavaScript files
    // containing JSX parse cleanly (keep `.ts` non-JSX to avoid `<T>x` clashes).
    if source_type.is_javascript() {
        source_type = source_type.with_jsx(true);
    }

    let (scanned, raw_edges, raw_overflowed) = parse_edges_from_source(
        &content,
        source_type,
        &posix_rel,
        &display_path,
        collect_raw,
        allocator,
    )
    .map_err(|err| (charged, display_path.clone(), err))?;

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
    with_oxc_stack_floor(|stack_floor_opt| {
        parse_edges_from_source_inner(
            content,
            source_type,
            posix_rel,
            display_path,
            collect_raw,
            allocator,
            stack_floor_opt,
        )
    })
}

fn parse_edges_from_source_inner(
    content: &str,
    source_type: SourceType,
    posix_rel: &str,
    display_path: &Path,
    collect_raw: bool,
    allocator: &mut Allocator,
    stack_floor_opt: Option<usize>,
) -> io::Result<(ScannedSourceFile, Vec<CachedRawEdge>, bool)> {
    allocator.reset();
    let Some(stack_floor) = stack_floor_opt else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "insufficient stack space to safely parse source file at {}",
                display_path.display()
            ),
        ));
    };
    let parsed = Parser::new(allocator, content, source_type)
        .with_options(ParseOptions {
            build_module_record: true,
            stack_floor,
            speculation_budget: parse_speculation_budget(content),
            ..ParseOptions::default()
        })
        .parse();
    if parsed.speculation_budget_exhausted {
        drop(parsed);
        allocator.reset();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "source file exceeds parser speculation budget at {}",
                display_path.display()
            ),
        ));
    }
    if parsed.stack_exhausted {
        drop(parsed);
        allocator.reset();
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "source file exceeds parser nesting depth at {}",
                display_path.display()
            ),
        ));
    }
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

    let module_record = parsed
        .module_record
        .as_ref()
        .expect("build_module_record is enabled for edge extraction");
    let mut found: Vec<(u32, Cow<'_, str>, ModuleEdgeKind)> = Vec::with_capacity(
        module_record.requested_modules.len() + module_record.dynamic_imports.len(),
    );
    for (specifier, occurrences) in &module_record.requested_modules {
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
    if !module_record.dynamic_imports.is_empty()
        || needs_edge_runtime_import_ast_walk(content_bytes)
    {
        let mut collector = AllEdgesRuntimeCollector {
            edges: &mut found,
            stack_floor,
            stopped: false,
        };
        let unwound = std::panic::catch_unwind(AssertUnwindSafe(|| {
            collector.visit_program(&parsed.program);
        }));
        let hit_depth_limit = match unwound {
            Ok(()) => collector.stopped,
            Err(payload) => {
                if payload.is::<VisitorStackExhausted>() {
                    true
                } else {
                    std::panic::resume_unwind(payload);
                }
            }
        };
        if hit_depth_limit {
            drop(parsed);
            allocator.reset();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "source file exceeds AST traversal depth at {}",
                    display_path.display()
                ),
            ));
        }
    }

    let mut exported_set: BTreeSet<String> = module_record
        .exported_bindings
        .keys()
        .map(|name| name.as_str().to_owned())
        .collect();
    for entry in module_record
        .local_export_entries
        .iter()
        .chain(module_record.indirect_export_entries.iter())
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
    let has_star_reexport = !module_record.star_export_entries.is_empty();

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

fn jsx_member_expr_path(mut me: &JSXMemberExpression<'_>) -> String {
    let mut parts: Vec<&str> = Vec::new();
    loop {
        parts.push(me.property.name.as_str());
        match &me.object {
            JSXMemberExpressionObject::MemberExpression(inner) => me = inner,
            JSXMemberExpressionObject::IdentifierReference(ident) => {
                parts.push(ident.name.as_str());
                break;
            }
            JSXMemberExpressionObject::ThisExpression(_) => {
                parts.push("this");
                break;
            }
        }
    }
    parts.reverse();
    parts.join(".")
}

enum StaticPropertyKey {
    Dynamic,
    NonUtf8,
    Name(String),
}

fn classify_static_property_key(key: &PropertyKey<'_>) -> StaticPropertyKey {
    if let Some(spn) = key.static_name() {
        return match spn.as_str() {
            Some(name) => StaticPropertyKey::Name(name.to_owned()),
            None => StaticPropertyKey::NonUtf8,
        };
    }
    let Some(expr) = key.as_expression() else {
        return StaticPropertyKey::Dynamic;
    };
    match unwrap_ts_and_parens(expr) {
        Expression::StringLiteral(lit) => match lit.value.as_str() {
            Some(s) => StaticPropertyKey::Name(s.to_owned()),
            None => StaticPropertyKey::NonUtf8,
        },
        Expression::TemplateLiteral(tpl) if tpl.expressions.is_empty() && tpl.quasis.len() == 1 => {
            match tpl.quasis[0].value.cooked.as_ref() {
                Some(cooked) => match cooked.as_str() {
                    Some(s) => StaticPropertyKey::Name(s.to_owned()),
                    None => StaticPropertyKey::NonUtf8,
                },
                None => StaticPropertyKey::Name(tpl.quasis[0].value.raw.as_str().to_owned()),
            }
        }
        Expression::NumericLiteral(num) => {
            StaticPropertyKey::Name(oxc_syntax::number::ToJsString::to_js_string(&num.value))
        }
        Expression::BigIntLiteral(bi) => StaticPropertyKey::Name(bi.value.as_str().to_owned()),
        Expression::BooleanLiteral(b) => {
            StaticPropertyKey::Name(if b.value { "true" } else { "false" }.to_owned())
        }
        Expression::NullLiteral(_) => StaticPropertyKey::Name("null".to_owned()),
        Expression::RegExpLiteral(re) => {
            StaticPropertyKey::Name(format!("/{}/{}", re.regex.pattern.text, re.regex.flags))
        }
        _ => StaticPropertyKey::Dynamic,
    }
}

fn unwrap_ts_and_parens<'a>(expr: &'a Expression<'a>) -> &'a Expression<'a> {
    expr.get_inner_expression()
}

fn static_string_from_expr<'a>(expr: &'a Expression<'a>) -> Option<&'a str> {
    match unwrap_ts_and_parens(expr) {
        Expression::StringLiteral(lit) => lit.value.as_str(),
        Expression::TemplateLiteral(tpl) if tpl.expressions.is_empty() && tpl.quasis.len() == 1 => {
            tpl.quasis[0].value.cooked.as_ref().and_then(|s| s.as_str())
        }
        _ => None,
    }
}

fn static_string_from_arg<'a>(arg: &'a Argument<'a>) -> Option<&'a str> {
    arg.as_expression().and_then(static_string_from_expr)
}

fn is_require_callee(callee: &Expression<'_>) -> bool {
    let mut expr = unwrap_ts_and_parens(callee);
    if let Expression::ChainExpression(chain) = expr {
        match &chain.expression {
            ChainElement::StaticMemberExpression(member) => {
                return matches!(
                    unwrap_ts_and_parens(&member.object),
                    Expression::Identifier(obj) if obj.name.as_str() == "module"
                ) && member.property.name.as_str() == "require";
            }
            ChainElement::ComputedMemberExpression(member) => {
                return matches!(
                    unwrap_ts_and_parens(&member.object),
                    Expression::Identifier(obj) if obj.name.as_str() == "module"
                ) && static_string_from_expr(&member.expression) == Some("require");
            }
            ChainElement::TSNonNullExpression(nn) => {
                expr = unwrap_ts_and_parens(&nn.expression);
            }
            _ => return false,
        }
    }
    match expr {
        Expression::Identifier(ident) => ident.name.as_str() == "require",
        Expression::StaticMemberExpression(member) => {
            matches!(
                unwrap_ts_and_parens(&member.object),
                Expression::Identifier(obj) if obj.name.as_str() == "module"
            ) && member.property.name.as_str() == "require"
        }
        Expression::ComputedMemberExpression(member) => {
            matches!(
                unwrap_ts_and_parens(&member.object),
                Expression::Identifier(obj) if obj.name.as_str() == "module"
            ) && static_string_from_expr(&member.expression) == Some("require")
        }
        _ => false,
    }
}

struct AllEdgesRuntimeCollector<'a, 'b> {
    edges: &'b mut Vec<(u32, Cow<'a, str>, ModuleEdgeKind)>,
    stack_floor: usize,
    stopped: bool,
}

impl AllEdgesRuntimeCollector<'_, '_> {
    #[inline]
    fn reached_floor(&mut self) -> bool {
        if self.stack_floor != 0 && stack_address() < self.stack_floor {
            self.stopped = true;
        }
        self.stopped
    }
}

impl<'a> Visit<'a> for AllEdgesRuntimeCollector<'_, '_> {
    fn enter_node(&mut self, _kind: AstKind<'a>) {
        if self.stack_floor != 0
            && stack_address() < self.stack_floor.saturating_sub(OXC_UNWIND_BELOW_FLOOR)
        {
            std::panic::resume_unwind(Box::new(VisitorStackExhausted));
        }
    }

    fn visit_expression(&mut self, expr: &Expression<'a>) {
        if self.reached_floor() {
            return;
        }
        walk_expression(self, expr);
    }

    fn visit_statement(&mut self, stmt: &Statement<'a>) {
        if self.reached_floor() {
            return;
        }
        walk_statement(self, stmt);
    }

    fn visit_ts_type(&mut self, ty: &TSType<'a>) {
        if self.reached_floor() {
            return;
        }
        walk_ts_type(self, ty);
    }

    fn visit_ts_type_name(&mut self, name: &TSTypeName<'a>) {
        if self.reached_floor() {
            return;
        }
        walk_ts_type_name(self, name);
    }

    fn visit_jsx_member_expression(&mut self, expr: &JSXMemberExpression<'a>) {
        if self.reached_floor() {
            return;
        }
        walk_jsx_member_expression(self, expr);
    }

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

/// Extract `package.json#imports` mappings from an already-parsed JSON object.
pub fn parse_subpath_imports_from_json_value(
    value: &serde_json::Value,
    strict: bool,
) -> io::Result<HashMap<String, Option<Vec<String>>>> {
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
            let mut saw_null = false;
            collect_subpath_targets(target_value, 0, &mut targets, &mut truncated, &mut saw_null);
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
            } else if saw_null {
                subpath_imports.insert(key.clone(), None);
            }
        }
    }
    Ok(subpath_imports)
}

fn parse_package_json_edge_metadata(
    json_text: &str,
    strict: bool,
) -> io::Result<PackageEdgeMetadata> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(json_text) else {
        if strict {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed package.json",
            ));
        }
        return Ok((HashMap::new(), None, Vec::new()));
    };
    let subpath_imports = parse_subpath_imports_from_json_value(&value, strict)?;

    let package_exports = value.get("exports").and_then(|v| {
        matches!(
            v,
            serde_json::Value::Object(_)
                | serde_json::Value::Array(_)
                | serde_json::Value::String(_)
        )
        .then(|| v.clone())
    });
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
    saw_null: &mut bool,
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
        serde_json::Value::Null => {
            *saw_null = true;
        }
        serde_json::Value::String(s) => {
            if !s.is_empty() && !out.iter().any(|existing| existing == s) {
                out.push(s.clone());
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_subpath_targets(item, depth + 1, out, truncated, saw_null);
                if *truncated {
                    break;
                }
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values() {
                collect_subpath_targets(val, depth + 1, out, truncated, saw_null);
                if *truncated {
                    break;
                }
            }
        }
        _ => {}
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
enum ExactRegularFilesCache {
    Counting(usize),
    Loaded(HashSet<OsString>),
    Bypass,
}

#[derive(Default)]
struct TsconfigAnchorWalkState {
    anchor_rewrites: Vec<(String, Option<String>)>,
    prefix_canon: HashMap<String, Option<PathBuf>>,
    /// Positive-only exact-filename cache of regular files (`FileType::is_file`)
    /// populated lazily on macOS/Windows once a directory crosses the leaf-probe
    /// threshold. A hit proves an exact-case regular file with zero syscalls;
    /// a miss always falls through to `symlink_metadata()` so Unicode case
    /// folding, NFD/NFC, Windows 8.3 names, symlinks, and directories are
    /// resolved natively by the OS.
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    exact_regular_files: HashMap<PathBuf, ExactRegularFilesCache>,
}

type TsconfigResolution = (
    Option<(String, String)>,
    TsconfigBaseKind,
    Arc<Vec<TsconfigPathMapping>>,
    Option<Arc<TsconfigPathIndex>>,
    TsconfigAnchorWalkState,
    Vec<SkippedSourceFile>,
);

struct ParsedTsconfigFile {
    base_url: Option<String>,
    paths: Option<Vec<(String, Vec<String>)>>,
    extends_list: Vec<String>,
    cap_warnings: Vec<String>,
    parse_error: Option<String>,
}

type TsconfigContentHash = [u8; 32];
type ParsedTsconfigCacheMap = HashMap<TsconfigContentHash, Arc<ParsedTsconfigFile>>;
type CompiledPathsCacheKey = (
    TsconfigContentHash,
    String,
    TsconfigBaseKind,
    Option<String>,
);
type CompiledPathsCacheMap = HashMap<CompiledPathsCacheKey, Arc<Vec<TsconfigPathMapping>>>;
type CompiledIndexCacheMap = HashMap<TsconfigContentHash, Arc<TsconfigPathIndex>>;

fn shared_parsed_tsconfig_cache() -> &'static std::sync::Mutex<ParsedTsconfigCacheMap> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<ParsedTsconfigCacheMap>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn shared_compiled_tsconfig_paths_cache() -> &'static std::sync::Mutex<CompiledPathsCacheMap> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<CompiledPathsCacheMap>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn shared_compiled_tsconfig_index_cache() -> &'static std::sync::Mutex<CompiledIndexCacheMap> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<CompiledIndexCacheMap>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn hash_tsconfig_content(content: &str) -> TsconfigContentHash {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hasher.finalize().into()
}

fn parse_tsconfig_file_content(content: &str) -> ParsedTsconfigFile {
    let comments_stripped =
        match strip_jsonc_comments_checked(lpm_common::strip_utf8_bom_str(content)) {
            Ok(s) => s,
            Err(err) => {
                return ParsedTsconfigFile {
                    base_url: None,
                    paths: None,
                    extends_list: Vec::new(),
                    cap_warnings: Vec::new(),
                    parse_error: Some(err.to_string()),
                };
            }
        };
    let cleaned = strip_trailing_commas(&comments_stripped);
    // TypeScript accepts empty and comment-only tsconfig files as `{}`.
    if cleaned.trim().is_empty() {
        return ParsedTsconfigFile {
            base_url: None,
            paths: None,
            extends_list: Vec::new(),
            cap_warnings: Vec::new(),
            parse_error: None,
        };
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&cleaned) else {
        return ParsedTsconfigFile {
            base_url: None,
            paths: None,
            extends_list: Vec::new(),
            cap_warnings: Vec::new(),
            parse_error: Some("failed to parse tsconfig JSON".to_string()),
        };
    };

    let mut base_url: Option<String> = None;
    let mut paths: Option<Vec<(String, Vec<String>)>> = None;
    let mut cap_warnings: Vec<String> = Vec::new();
    if let Some(co) = value
        .get("compilerOptions")
        .and_then(serde_json::Value::as_object)
    {
        if let Some(raw_bu) = co.get("baseUrl").and_then(serde_json::Value::as_str) {
            if raw_bu.len() > MAX_EXPANDED_SPECIFIER_BYTES {
                cap_warnings.push(format!(
                    "`compilerOptions.baseUrl` length {} exceeds cap of {MAX_EXPANDED_SPECIFIER_BYTES} bytes",
                    raw_bu.len()
                ));
            } else {
                base_url = Some(raw_bu.to_owned());
            }
        }
        if let Some(paths_obj) = co.get("paths").and_then(serde_json::Value::as_object) {
            if paths_obj.len() > TSCONFIG_PATHS_MAX_KEYS {
                cap_warnings.push(format!(
                    "`compilerOptions.paths` has {} entries (exceeds cap of {TSCONFIG_PATHS_MAX_KEYS})",
                    paths_obj.len()
                ));
            }
            let mut entries = Vec::with_capacity(paths_obj.len().min(TSCONFIG_PATHS_MAX_KEYS));
            let mut targets_truncated = false;
            for (pattern, raw_targets) in paths_obj.iter().take(TSCONFIG_PATHS_MAX_KEYS) {
                if let Some(arr) = raw_targets.as_array() {
                    if arr.len() > TSCONFIG_PATHS_MAX_TARGETS_PER_KEY {
                        targets_truncated = true;
                    }
                    let targets: Vec<String> = arr
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .take(TSCONFIG_PATHS_MAX_TARGETS_PER_KEY)
                        .map(str::to_owned)
                        .collect();
                    if !targets.is_empty() {
                        entries.push((pattern.clone(), targets));
                    }
                }
            }
            if targets_truncated {
                cap_warnings.push(format!(
                    "`compilerOptions.paths` entry exceeded per-key target cap of {TSCONFIG_PATHS_MAX_TARGETS_PER_KEY}"
                ));
            }
            paths = Some(entries);
        }
    }

    let mut extends_list: Vec<String> = Vec::new();
    let mut seen_ext: HashSet<&str> = HashSet::new();
    if let Some(extends_val) = value.get("extends") {
        match extends_val {
            serde_json::Value::String(s) => extends_list.push(s.clone()),
            serde_json::Value::Array(arr) => {
                for ext in arr.iter().rev().filter_map(serde_json::Value::as_str) {
                    if seen_ext.insert(ext) {
                        if extends_list.len() >= TSCONFIG_EXTENDS_MAX_ENTRIES {
                            cap_warnings.push(format!(
                                "`extends` array exceeded cap of {TSCONFIG_EXTENDS_MAX_ENTRIES} unique entries"
                            ));
                            break;
                        }
                        extends_list.push(ext.to_owned());
                    }
                }
            }
            _ => {}
        }
    }

    ParsedTsconfigFile {
        base_url,
        paths,
        extends_list,
        cap_warnings,
        parse_error: None,
    }
}

fn parse_or_get_cached_tsconfig(content: &str) -> (Arc<ParsedTsconfigFile>, TsconfigContentHash) {
    let hash = hash_tsconfig_content(content);
    if let Ok(cache) = shared_parsed_tsconfig_cache().lock()
        && let Some(hit) = cache.get(&hash)
    {
        return (Arc::clone(hit), hash);
    }
    let parsed = Arc::new(parse_tsconfig_file_content(content));
    if let Ok(mut cache) = shared_parsed_tsconfig_cache().lock() {
        if cache.len() > 2_048 {
            cache.clear();
        }
        cache.insert(hash, Arc::clone(&parsed));
    }
    (parsed, hash)
}

fn load_or_parse_cached_tsconfig(
    canon_path: &Path,
) -> io::Result<(Arc<ParsedTsconfigFile>, TsconfigContentHash)> {
    let text =
        lpm_common::read_text_file_capped(canon_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(parse_or_get_cached_tsconfig(&text))
}

struct RawTsconfigLayer {
    config_dir_rel: String,
    content_hash: TsconfigContentHash,
    parsed: Arc<ParsedTsconfigFile>,
}

/// Strip `ws_root` from an absolute symlink target WITHOUT lexically folding
/// any `..` segments in the remainder so symlinks are always dereferenced
/// before `..` is applied. Preserves raw OS bytes on Unix (including `\`,
/// trailing whitespace, and non-UTF-8 bytes), allows harmless `.` segments in
/// the matched root prefix, handles macOS `/var` -> `/private/var`, and
/// handles Windows verbatim/case-insensitive drive roots.
#[cfg(not(windows))]
fn strip_ws_root_preserving_raw_tail(
    target: &Path,
    ws_root: &Path,
) -> Option<Vec<std::ffi::OsString>> {
    fn strip_unix_prefix_raw(target: &Path, root: &Path) -> Option<Vec<std::ffi::OsString>> {
        if !target.is_absolute() || !root.is_absolute() {
            return None;
        }
        let root_segs: Vec<&std::ffi::OsStr> = root
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s),
                _ => None,
            })
            .collect();
        let mut comps = target.components();
        if !matches!(comps.next(), Some(Component::RootDir)) {
            return None;
        }
        let mut matched = 0usize;
        let mut tail = Vec::new();
        for comp in comps {
            if matched < root_segs.len() {
                match comp {
                    Component::RootDir | Component::CurDir => {}
                    Component::Normal(s) if s == root_segs[matched] => {
                        matched += 1;
                    }
                    _ => return None,
                }
            } else {
                match comp {
                    Component::Normal(s) => tail.push(s.to_os_string()),
                    Component::ParentDir => tail.push(std::ffi::OsString::from("..")),
                    Component::CurDir => {}
                    Component::RootDir | Component::Prefix(_) => return None,
                }
            }
        }
        (matched == root_segs.len()).then_some(tail)
    }

    if let Some(tail) = strip_unix_prefix_raw(target, ws_root) {
        return Some(tail);
    }
    if cfg!(target_os = "macos")
        && let Ok(rest) = ws_root.strip_prefix("/private")
        && let Some(Component::Normal(first)) = rest.components().next()
        && matches!(first.to_str(), Some("var" | "tmp" | "etc"))
    {
        let ws_unprefixed = Path::new("/").join(rest);
        if let Some(tail) = strip_unix_prefix_raw(target, &ws_unprefixed) {
            return Some(tail);
        }
    }
    None
}

#[cfg(windows)]
fn strip_ws_root_preserving_raw_tail(
    target: &Path,
    ws_root: &Path,
) -> Option<Vec<std::ffi::OsString>> {
    let raw_str = target.to_str()?;
    let ws_str = ws_root.to_str()?;
    let target_norm = normalize_unc_to_standard(strip_windows_drive_verbatim_prefix(raw_str));
    if is_unc_or_device_path(&target_norm)
        && !is_unc_path_inside_allowed_root(&target_norm, Some(ws_root))
    {
        return None;
    }
    let ws_norm = normalize_unc_to_standard(strip_windows_drive_verbatim_prefix(ws_str));
    let target_is_unc = is_unc_or_device_path(&target_norm);
    let ws_is_unc = is_unc_or_device_path(&ws_norm);
    if target_is_unc != ws_is_unc {
        return None;
    }
    if !target_is_unc && target_norm.starts_with(['/', '\\']) {
        return None;
    }
    let ws_segs: Vec<&str> = ws_norm
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if ws_segs.is_empty() {
        return None;
    }
    let mut matched = 0usize;
    let mut tail = Vec::new();
    for seg in target_norm.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if matched < ws_segs.len() {
            if seg == ".." || !seg.eq_ignore_ascii_case(ws_segs[matched]) {
                return None;
            }
            matched += 1;
        } else if seg == ".." {
            tail.push(std::ffi::OsString::from(".."));
        } else {
            if is_forbidden_relative_segment(seg) {
                return None;
            }
            tail.push(std::ffi::OsString::from(seg));
        }
    }
    (matched == ws_segs.len()).then_some(tail)
}

/// Returns `true` when `step_path` is a dangling symlink whose hop chain and
/// remaining unprobed tail stay strictly inside `ws_root` (no UNC/device
/// targets, no outward escapes, no cycles) and terminate at a missing
/// in-workspace path component (for example, an unbuilt
/// `packages/ui/dist -> ../../out/ui` symlink). Resolves components
/// left-to-right WITHOUT lexically collapsing `..` across unverified symlink
/// components.
fn is_dangling_in_workspace_symlink(step_path: &Path, ws_root: &Path) -> bool {
    const MAX_HOPS: usize = 32;
    const MAX_STEPS: usize = 256;
    let Ok(initial_rel) = step_path.strip_prefix(ws_root) else {
        return false;
    };
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let mut pending: std::collections::VecDeque<std::ffi::OsString> =
        std::collections::VecDeque::new();
    for comp in initial_rel.components() {
        match comp {
            Component::Normal(s) => pending.push_back(s.to_os_string()),
            Component::ParentDir => pending.push_back(std::ffi::OsString::from("..")),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    let mut hops = 0usize;
    let mut steps = 0usize;
    while let Some(seg) = pending.pop_front() {
        steps += 1;
        if steps > MAX_STEPS {
            return false;
        }
        if seg == "." || seg.is_empty() {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return false;
            }
            continue;
        }
        stack.push(seg);
        let mut probe = ws_root.to_path_buf();
        for s in &stack {
            probe.push(s);
        }
        match probe.symlink_metadata() {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if hops == 0 {
                    return false;
                }
                let missing_depth = stack.len();
                let mut remaining_depth = missing_depth;
                for rem in &pending {
                    if rem == "." || rem.is_empty() {
                        continue;
                    }
                    if rem == ".." {
                        if remaining_depth <= missing_depth {
                            return false;
                        }
                        remaining_depth -= 1;
                    } else {
                        #[cfg(windows)]
                        if rem.to_str().is_none_or(is_forbidden_relative_segment) {
                            return false;
                        }
                        remaining_depth += 1;
                    }
                }
                return true;
            }
            Err(_) => return false,
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_HOPS {
                    return false;
                }
                let Ok(target) = std::fs::read_link(&probe) else {
                    return false;
                };
                stack.pop();
                #[cfg(not(windows))]
                let target_raw_segs: Vec<std::ffi::OsString> = if target.is_absolute() {
                    let Some(segs) = strip_ws_root_preserving_raw_tail(&target, ws_root) else {
                        return false;
                    };
                    stack.clear();
                    segs
                } else {
                    let mut segs = Vec::new();
                    for comp in target.components() {
                        match comp {
                            Component::Normal(s) => segs.push(s.to_os_string()),
                            Component::ParentDir => segs.push(std::ffi::OsString::from("..")),
                            Component::CurDir => {}
                            Component::RootDir | Component::Prefix(_) => return false,
                        }
                    }
                    segs
                };
                #[cfg(windows)]
                let target_raw_segs: Vec<std::ffi::OsString> = {
                    let Some(target_str) = target.to_str() else {
                        return false;
                    };
                    let target_drive_stripped = strip_windows_drive_verbatim_prefix(target_str);
                    let target_norm = normalize_unc_to_standard(target_drive_stripped);
                    if is_unc_or_device_path(&target_norm)
                        && !is_unc_path_inside_allowed_root(&target_norm, Some(ws_root))
                    {
                        return false;
                    }
                    if is_absolute_fs_path(&target_norm) {
                        let Some(segs) =
                            strip_ws_root_preserving_raw_tail(Path::new(&target_norm), ws_root)
                        else {
                            return false;
                        };
                        stack.clear();
                        segs
                    } else {
                        let mut segs = Vec::new();
                        for part in target_norm.split(['/', '\\']) {
                            if part.is_empty() || part == "." {
                                continue;
                            }
                            if part == ".." {
                                segs.push(std::ffi::OsString::from(".."));
                                continue;
                            }
                            if is_forbidden_relative_segment(part) {
                                return false;
                            }
                            segs.push(std::ffi::OsString::from(part));
                        }
                        segs
                    }
                };
                for s in target_raw_segs.into_iter().rev() {
                    pending.push_front(s);
                }
            }
            Ok(meta) => {
                if !meta.is_dir() && !pending.is_empty() {
                    return false;
                }
            }
        }
    }
    false
}

/// O(depth) incremental top-down walk from `ws_root` to `cand_dir`, memoized
/// in `state.prefix_canon` so sibling configs and repeated alias targets cost
/// zero extra syscalls and missing ancestors short-circuit without allocating
/// per-target entries. Records every actual symlink or case-variant directory
/// boundary `(lex_prefix, Some(canon_prefix))` and marks outward escaping
/// symlinks as `(lex_prefix, None)` without ever touching paths outside
/// `ws_root`.
fn record_ancestor_rewrites_top_down_inner(
    cand_dir: &Path,
    known_canon: Option<&Path>,
    ws_root: &Path,
    leaf_is_file_stem: bool,
    state: &mut TsconfigAnchorWalkState,
) {
    let Ok(rel) = cand_dir.strip_prefix(ws_root) else {
        return;
    };
    let comps: Vec<&std::ffi::OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => Some(seg),
            _ => None,
        })
        .collect();
    if comps.is_empty() {
        return;
    }

    // Fast path: caller already proved `cand_dir` is canonical (zero symlinks
    // and zero case differences anywhere in its ancestor chain).
    if known_canon.is_some_and(|c| c == cand_dir) {
        let mut prefix = String::new();
        let mut cur_path = ws_root.to_path_buf();
        for seg in comps {
            let seg_str = seg.to_string_lossy();
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&seg_str);
            cur_path.push(seg);
            state
                .prefix_canon
                .entry(prefix.clone())
                .or_insert_with(|| Some(cur_path.clone()));
        }
        return;
    }

    let mut lex_prefix = String::new();
    let mut cur_canon = ws_root.to_path_buf();
    let mut prev_canon_posix = String::new();
    let last_idx = comps.len() - 1;
    for (idx, seg) in comps.into_iter().enumerate() {
        let seg_str = seg.to_string_lossy();
        if !lex_prefix.is_empty() {
            lex_prefix.push('/');
        }
        lex_prefix.push_str(&seg_str);

        if let Some(cached) = state.prefix_canon.get(&lex_prefix) {
            match cached {
                Some(canon_path) => {
                    cur_canon = canon_path.clone();
                    prev_canon_posix = canon_path
                        .strip_prefix(ws_root)
                        .map(to_posix_rel)
                        .unwrap_or_default();
                    continue;
                }
                None => break,
            }
        }

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if leaf_is_file_stem
            && idx == last_idx
            && let Some(ExactRegularFilesCache::Loaded(files)) =
                state.exact_regular_files.get(&cur_canon)
            && files.contains(seg)
        {
            break;
        }

        let step_path = cur_canon.join(seg);
        let Ok(meta) = step_path.symlink_metadata() else {
            // Skip caching missing file-stem leaves (e.g. extensionless
            // `@ui/button` when only `button.ts` exists) so `prefix_canon`
            // does not grow linearly with unique imported specifiers while
            // still letting OS `lstat` handle Unicode/NFD-NFC/8.3 natively.
            if !(leaf_is_file_stem && idx == last_idx) {
                state.prefix_canon.insert(lex_prefix.clone(), None);
            }
            break;
        };
        if meta.file_type().is_symlink() {
            if let Some(canon_target) = safe_canonicalize_confined(&step_path, ws_root)
                && let Ok(canon_rel) = canon_target.strip_prefix(ws_root)
            {
                let canon_posix = to_posix_rel(canon_rel);
                let expected_from_parent = if prev_canon_posix.is_empty() {
                    seg_str.as_ref().to_owned()
                } else {
                    format!("{prev_canon_posix}/{seg_str}")
                };
                if canon_posix != lex_prefix && canon_posix != expected_from_parent {
                    let stored = if canon_posix.is_empty() {
                        ".".to_string()
                    } else {
                        canon_posix.clone()
                    };
                    state
                        .anchor_rewrites
                        .push((lex_prefix.clone(), Some(stored)));
                }
                state
                    .prefix_canon
                    .insert(lex_prefix.clone(), Some(canon_target.clone()));
                cur_canon = canon_target;
                prev_canon_posix = canon_posix;
            } else if is_dangling_in_workspace_symlink(&step_path, ws_root) {
                // Dangling symlink whose target stays strictly inside `ws_root`
                // (e.g. an unbuilt `packages/ui/dist -> ../../out/ui`): preserve
                // the lexical path without recording an outward escape marker.
                state.prefix_canon.insert(lex_prefix.clone(), None);
                break;
            } else {
                // Existing symlink whose target escapes `ws_root` (or hits UNC):
                // record an explicit escape marker and stop without probing outside.
                state.anchor_rewrites.push((lex_prefix.clone(), None));
                state.prefix_canon.insert(lex_prefix.clone(), None);
                break;
            }
        } else {
            let is_leaf_regular_file = leaf_is_file_stem && idx == last_idx && !meta.is_dir();

            #[cfg(any(target_os = "macos", target_os = "windows"))]
            if is_leaf_regular_file {
                const EXACT_LEAF_CACHE_THRESHOLD: usize = 32;
                const MAX_EXACT_LEAF_CACHE_ENTRIES: usize = 8_192;
                let entry = state
                    .exact_regular_files
                    .entry(cur_canon.clone())
                    .or_insert(ExactRegularFilesCache::Counting(0));
                if let ExactRegularFilesCache::Counting(count) = entry {
                    *count += 1;
                    if *count >= EXACT_LEAF_CACHE_THRESHOLD {
                        *entry = match std::fs::read_dir(&cur_canon) {
                            Ok(rd) => {
                                let mut set = HashSet::new();
                                let mut ok = true;
                                let mut total = 0usize;
                                for item in rd {
                                    total += 1;
                                    if total > MAX_EXACT_LEAF_CACHE_ENTRIES {
                                        ok = false;
                                        break;
                                    }
                                    let Ok(de) = item else {
                                        ok = false;
                                        break;
                                    };
                                    let Ok(ft) = de.file_type() else {
                                        ok = false;
                                        break;
                                    };
                                    if ft.is_file() {
                                        set.insert(de.file_name());
                                    }
                                }
                                if ok {
                                    ExactRegularFilesCache::Loaded(set)
                                } else {
                                    ExactRegularFilesCache::Bypass
                                }
                            }
                            Err(_) => ExactRegularFilesCache::Bypass,
                        };
                    }
                }
                if let ExactRegularFilesCache::Loaded(files) = entry
                    && files.contains(seg)
                {
                    break;
                }
            }

            // Non-symlink child directly inside confined canonical `cur_canon`:
            // on case-sensitive Unix, `step_path` is already canonical (0 extra
            // syscalls); on macOS/Windows, resolve real on-disk casing with one
            // O(1) `canonicalize()` call.
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            let next_canon = step_path.canonicalize().unwrap_or(step_path);
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let next_canon = step_path;

            let Ok(canon_rel) = next_canon.strip_prefix(ws_root) else {
                break;
            };
            let canon_posix = to_posix_rel(canon_rel);
            let expected_from_parent = if prev_canon_posix.is_empty() {
                seg_str.as_ref().to_owned()
            } else {
                format!("{prev_canon_posix}/{seg_str}")
            };
            let recorded_rewrite = canon_posix != lex_prefix && canon_posix != expected_from_parent;
            if recorded_rewrite {
                let stored = if canon_posix.is_empty() {
                    ".".to_string()
                } else {
                    canon_posix.clone()
                };
                state
                    .anchor_rewrites
                    .push((lex_prefix.clone(), Some(stored)));
            }
            if !is_leaf_regular_file || recorded_rewrite {
                state
                    .prefix_canon
                    .insert(lex_prefix.clone(), Some(next_canon.clone()));
            }
            cur_canon = next_canon;
            prev_canon_posix = canon_posix;
        }
    }
}

fn record_ancestor_rewrites_top_down(
    cand_dir: &Path,
    known_canon: Option<&Path>,
    ws_root: &Path,
    state: &mut TsconfigAnchorWalkState,
) {
    record_ancestor_rewrites_top_down_inner(cand_dir, known_canon, ws_root, false, state);
}

/// Walk ONLY the workspace-relative target paths actually matched by source
/// edges in `scanned_files`, recording any symlink/case/escape boundaries into
/// `state`. This avoids walking hundreds or thousands of unused shared
/// `tsconfig.base.json` aliases per member while still catching symlinks
/// inside wildcard segments, absolute targets, and `file://` targets.
fn record_matched_tsconfig_target_rewrites(
    scanned_files: &[ScannedSourceFile],
    tsconfig_paths: &[TsconfigPathMapping],
    tsconfig_path_index: Option<&TsconfigPathIndex>,
    tsconfig_base_url: Option<&(String, String)>,
    tsconfig_base_url_kind: TsconfigBaseKind,
    ws_root: &Path,
    state: &mut TsconfigAnchorWalkState,
) {
    let mut seen_specifiers: HashSet<(&str, bool)> = HashSet::new();
    for file in scanned_files {
        for edge in &file.edges {
            let allow_base_url = match edge.class {
                SpecifierClass::Bare { .. } | SpecifierClass::AliasOrOther => true,
                SpecifierClass::SubpathImport => false,
                _ => continue,
            };
            if !seen_specifiers.insert((edge.specifier.as_str(), allow_base_url)) {
                continue;
            }
            let base_url = allow_base_url.then_some(tsconfig_base_url).flatten();
            let base_kind = if allow_base_url {
                tsconfig_base_url_kind
            } else {
                TsconfigBaseKind::WorkspaceRel
            };
            for (cfg_base_dir, target_base_kind, target, via) in resolve_tsconfig_alias_with_index(
                &edge.specifier,
                tsconfig_paths,
                tsconfig_path_index,
                base_url,
                base_kind,
            ) {
                let lex_rel: Option<String> = match classify_specifier(&target) {
                    SpecifierClass::Absolute => {
                        resolve_absolute_path_in_workspace(&target, ws_root)
                    }
                    SpecifierClass::Protocol => {
                        match resolve_file_url_lexically(&target, ws_root, via) {
                            Some(WorkspaceEdgeTarget::WorkspacePath {
                                workspace_rel_path, ..
                            }) => Some(workspace_rel_path),
                            _ => None,
                        }
                    }
                    SpecifierClass::Relative
                    | SpecifierClass::Bare { .. }
                    | SpecifierClass::AliasOrOther
                    | SpecifierClass::SubpathImport => match target_base_kind {
                        TsconfigBaseKind::EscapesAlways => None,
                        TsconfigBaseKind::ExternalAbs => normalize_lexical_fs_join(
                            Path::new(&cfg_base_dir),
                            &target,
                        )
                        .and_then(|folded| {
                            resolve_absolute_path_in_workspace(&folded.to_string_lossy(), ws_root)
                        }),
                        TsconfigBaseKind::WorkspaceRel => {
                            if let Some(rel) = normalize_relative_segments(&cfg_base_dir, &target) {
                                Some(rel)
                            } else {
                                normalize_lexical_fs_join(
                                    &join_posix_rel_on_path(ws_root, &cfg_base_dir),
                                    &target,
                                )
                                .and_then(|folded| {
                                    resolve_absolute_path_in_workspace(
                                        &folded.to_string_lossy(),
                                        ws_root,
                                    )
                                })
                            }
                        }
                    },
                };
                if let Some(rel) = lex_rel
                    && !rel.is_empty()
                    && rel != "."
                {
                    let dir_path = join_posix_rel_on_path(ws_root, &rel);
                    record_ancestor_rewrites_top_down_inner(&dir_path, None, ws_root, true, state);
                }
            }
        }
    }
}

struct TsconfigWalkCtx<'a> {
    canonical_ws_root: Option<&'a Path>,
    strict: bool,
    visited: HashSet<PathBuf>,
    pkg_tsconfig_cache: HashMap<PathBuf, Option<String>>,
    total_extends_probes: usize,
    warnings: Vec<SkippedSourceFile>,
    layers: Vec<RawTsconfigLayer>,
    anchor_walk: TsconfigAnchorWalkState,
}

/// Load `compilerOptions.baseUrl` and `compilerOptions.paths` from the member's
/// `tsconfig.json` / `jsconfig.json`, following `extends` chains confined inside
/// `workspace_root` with TypeScript's exact inheritance rules:
/// - Child `paths` replaces ancestor `paths` completely (no key-by-key merge).
/// - Child inherits ancestor `baseUrl` when omitted, and the effective `baseUrl`
///   applies to `paths` declared in any layer.
/// - `${configDir}` expands to the leaf config's directory.
fn load_tsconfig_chain_for_member(
    project: &Dir,
    member_dir: &Path,
    workspace_root: Option<&Path>,
    member_rel_dir: &str,
    strict: bool,
) -> io::Result<TsconfigResolution> {
    let canonical_ws_root = workspace_root.and_then(|r| r.canonicalize().ok());
    let member_anchor_dir: PathBuf = {
        let abs = if member_dir.is_relative() {
            std::env::current_dir()
                .map_or_else(|_| member_dir.to_path_buf(), |cwd| cwd.join(member_dir))
        } else {
            member_dir.to_path_buf()
        };
        if let Some(ws_root) = canonical_ws_root.as_deref() {
            if abs.starts_with(ws_root) {
                abs
            } else {
                let via_rel = if member_rel_dir.is_empty() || member_rel_dir == "." {
                    ws_root.to_path_buf()
                } else {
                    join_posix_rel_on_path(ws_root, member_rel_dir)
                };
                if via_rel
                    .canonicalize()
                    .ok()
                    .zip(abs.canonicalize().ok())
                    .is_some_and(|(a, b)| a == b)
                {
                    via_rel
                } else {
                    abs
                }
            }
        } else {
            abs
        }
    };
    for name in ["tsconfig.json", "jsconfig.json"] {
        let (initial_content, start_file, canon_for_visited, canon_verified) =
            match read_regular_config_in_dir(project, member_dir, name) {
                Ok(Some(content)) => {
                    let link_path = member_anchor_dir.join(name);
                    match link_path.canonicalize() {
                        Ok(canon) => (content, link_path, canon, true),
                        Err(_) => (content, link_path.clone(), link_path, false),
                    }
                }
                Ok(None) => continue,
                Err(err) => {
                    // Allow a symlinked tsconfig inside the workspace when every
                    // symlink hop is non-UNC and the canonical target stays
                    // confined inside `workspace_root`. TypeScript resolves
                    // relative `paths`, `baseUrl`, and `extends` from the
                    // symlink's directory (`member_rel_dir`), NOT the target's.
                    let link_path = member_anchor_dir.join(name);
                    if let Some(ws_root) = canonical_ws_root.as_deref()
                        && let Some(canon) = safe_canonicalize_confined(&link_path, ws_root)
                        && canon.is_file()
                        && let Ok(text) = lpm_common::read_text_file_capped(
                            &canon,
                            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                        )
                    {
                        (text, link_path, canon, true)
                    } else if !strict {
                        continue;
                    } else {
                        return Err(err);
                    }
                }
            };

        let mut ctx = TsconfigWalkCtx {
            canonical_ws_root: canonical_ws_root.as_deref(),
            strict,
            visited: HashSet::new(),
            pkg_tsconfig_cache: HashMap::new(),
            total_extends_probes: 0,
            warnings: Vec::new(),
            layers: Vec::new(),
            anchor_walk: TsconfigAnchorWalkState::default(),
        };
        ctx.visited.insert(canon_for_visited.clone());
        if let Some(ws_root) = canonical_ws_root.as_deref() {
            let known_member_canon = canon_verified
                .then(|| canon_for_visited.parent())
                .flatten()
                .filter(|p| *p == member_anchor_dir.as_path());
            record_ancestor_rewrites_top_down(
                &member_anchor_dir,
                known_member_canon,
                ws_root,
                &mut ctx.anchor_walk,
            );
        }
        let (initial_parsed, initial_hash) = parse_or_get_cached_tsconfig(&initial_content);

        collect_tsconfig_layers(
            initial_parsed,
            &start_file,
            &canon_for_visited,
            initial_hash,
            member_rel_dir,
            0,
            &mut ctx,
        )?;

        let substitute_config_dir = |raw: &str| -> String {
            if !raw.contains("${configDir}") {
                return raw.to_owned();
            }
            raw.replace("${configDir}", ".")
        };

        // Effective `baseUrl`: closest layer to child that defines `baseUrl`.
        // Keep lexical paths here; symlink/case mapping happens in-memory at
        // edge-resolution time after wildcard expansion and lexical `..` folding.
        let raw_effective_base_url: Option<(String, String)> =
            ctx.layers.iter().find_map(|layer| {
                let bu = layer.parsed.base_url.as_deref()?;
                if bu.contains("${configDir}") {
                    Some((member_rel_dir.to_owned(), substitute_config_dir(bu)))
                } else {
                    Some((layer.config_dir_rel.clone(), bu.to_owned()))
                }
            });

        let mut effective_base_url: Option<(String, String)> = None;
        let mut effective_base_url_kind = TsconfigBaseKind::WorkspaceRel;
        let effective_base_url_dir: Option<String> = raw_effective_base_url.map(|(dir, bu)| {
            if is_absolute_fs_path(&bu) {
                if is_unc_or_device_path(strip_windows_drive_verbatim_prefix(&bu)) {
                    effective_base_url_kind = TsconfigBaseKind::EscapesAlways;
                    effective_base_url = Some((dir, bu.clone()));
                    bu
                } else if let Some(ws_root) = canonical_ws_root.as_deref()
                    && let Some(ws_rel) = resolve_absolute_path_in_workspace(&bu, ws_root)
                {
                    let norm_dir = if ws_rel.is_empty() || ws_rel == "." {
                        ".".to_string()
                    } else {
                        record_ancestor_rewrites_top_down(
                            &join_posix_rel_on_path(ws_root, &ws_rel),
                            None,
                            ws_root,
                            &mut ctx.anchor_walk,
                        );
                        ws_rel
                    };
                    effective_base_url = Some((norm_dir.clone(), ".".to_string()));
                    norm_dir
                } else if let Some(norm_ext) = normalize_lexical_absolute_path(&bu) {
                    let ext_str = norm_ext.to_string_lossy().into_owned();
                    effective_base_url_kind = TsconfigBaseKind::ExternalAbs;
                    effective_base_url = Some((ext_str.clone(), ".".to_string()));
                    ext_str
                } else {
                    effective_base_url_kind = TsconfigBaseKind::EscapesAlways;
                    effective_base_url = Some((dir, bu.clone()));
                    bu
                }
            } else if is_protocol_url(&bu) {
                effective_base_url_kind = TsconfigBaseKind::EscapesAlways;
                effective_base_url = Some((dir, bu.clone()));
                bu
            } else if let Some(rel) = normalize_relative_segments(&dir, &bu) {
                let norm_dir = if rel.is_empty() {
                    ".".to_string()
                } else {
                    if let Some(ws_root) = canonical_ws_root.as_deref() {
                        record_ancestor_rewrites_top_down(
                            &join_posix_rel_on_path(ws_root, &rel),
                            None,
                            ws_root,
                            &mut ctx.anchor_walk,
                        );
                    }
                    rel
                };
                effective_base_url = Some((norm_dir.clone(), ".".to_string()));
                norm_dir
            } else if let Some(ws_root) = canonical_ws_root.as_deref()
                && let Some(folded) =
                    normalize_lexical_fs_join(&join_posix_rel_on_path(ws_root, &dir), &bu)
            {
                if let Some(bounced) =
                    resolve_absolute_path_in_workspace(&folded.to_string_lossy(), ws_root)
                {
                    let norm_dir = if bounced.is_empty() || bounced == "." {
                        ".".to_string()
                    } else {
                        record_ancestor_rewrites_top_down(
                            &join_posix_rel_on_path(ws_root, &bounced),
                            None,
                            ws_root,
                            &mut ctx.anchor_walk,
                        );
                        bounced
                    };
                    effective_base_url = Some((norm_dir.clone(), ".".to_string()));
                    norm_dir
                } else {
                    let ext_str = folded.to_string_lossy().into_owned();
                    effective_base_url_kind = TsconfigBaseKind::ExternalAbs;
                    effective_base_url = Some((ext_str.clone(), ".".to_string()));
                    ext_str
                }
            } else {
                effective_base_url_kind = TsconfigBaseKind::EscapesAlways;
                effective_base_url = Some((dir, bu.clone()));
                bu
            }
        });

        // Effective `paths`: closest layer to child that defines `paths`
        // completely replaces ancestor `paths` (TypeScript inheritance rule).
        // Share compiled `Arc<Vec<TsconfigPathMapping>>` AND pattern-only
        // `Arc<TsconfigPathIndex>` (independent of `base_dir`) across members.
        let mut shared_paths: Option<(Arc<Vec<TsconfigPathMapping>>, Arc<TsconfigPathIndex>)> =
            None;
        if let Some(paths_layer) = ctx.layers.iter().find(|l| l.parsed.paths.is_some())
            && let Some(raw_entries) = &paths_layer.parsed.paths
        {
            let paths_layer_hash = paths_layer.content_hash;
            let (base_dir, base_dir_kind) = match effective_base_url_dir.clone() {
                Some(dir) => (dir, effective_base_url_kind),
                None => (
                    paths_layer.config_dir_rel.clone(),
                    TsconfigBaseKind::WorkspaceRel,
                ),
            };
            let uses_config_dir = raw_entries
                .iter()
                .any(|(_, targets)| targets.iter().any(|t| t.contains("${configDir}")));
            let paths_cache_key = (
                paths_layer_hash,
                base_dir.clone(),
                base_dir_kind,
                uses_config_dir.then(|| member_rel_dir.to_owned()),
            );
            let cached_paths = shared_compiled_tsconfig_paths_cache()
                .lock()
                .ok()
                .and_then(|cache| cache.get(&paths_cache_key).cloned());
            let arc_paths = if let Some(hit) = cached_paths {
                hit
            } else {
                let mut paths: Vec<TsconfigPathMapping> = Vec::new();
                for (pattern, raw_targets) in raw_entries {
                    let mut per_dir_targets: Vec<String> = Vec::new();
                    let mut config_dir_targets: Vec<String> = Vec::new();
                    for target in raw_targets {
                        if target.contains("${configDir}") {
                            config_dir_targets.push(substitute_config_dir(target));
                        } else {
                            per_dir_targets.push(target.clone());
                        }
                    }
                    if !per_dir_targets.is_empty() {
                        paths.push(TsconfigPathMapping {
                            pattern: pattern.clone(),
                            targets: per_dir_targets,
                            base_dir: base_dir.clone(),
                            base_dir_kind,
                        });
                    }
                    if !config_dir_targets.is_empty() {
                        paths.push(TsconfigPathMapping {
                            pattern: pattern.clone(),
                            targets: config_dir_targets,
                            base_dir: member_rel_dir.to_owned(),
                            base_dir_kind: TsconfigBaseKind::WorkspaceRel,
                        });
                    }
                }
                paths.sort_by(|a, b| a.pattern.cmp(&b.pattern));
                let arc = Arc::new(paths);
                if let Ok(mut cache) = shared_compiled_tsconfig_paths_cache().lock() {
                    if cache.len() > 2_048 {
                        cache.clear();
                    }
                    cache.insert(paths_cache_key, Arc::clone(&arc));
                }
                arc
            };
            let arc_index = if let Ok(cache) = shared_compiled_tsconfig_index_cache().lock()
                && let Some(hit) = cache.get(&paths_layer_hash)
            {
                Arc::clone(hit)
            } else {
                let built = Arc::new(TsconfigPathIndex::build(&arc_paths));
                if let Ok(mut cache) = shared_compiled_tsconfig_index_cache().lock() {
                    if cache.len() > 2_048 {
                        cache.clear();
                    }
                    cache.insert(paths_layer_hash, Arc::clone(&built));
                }
                built
            };
            shared_paths = Some((arc_paths, arc_index));
        }

        let (arc_paths, opt_index) = match shared_paths {
            Some((p, idx)) => (p, Some(idx)),
            None => (Arc::new(Vec::new()), None),
        };
        if effective_base_url.is_some() || !arc_paths.is_empty() || !ctx.warnings.is_empty() {
            return Ok((
                effective_base_url,
                effective_base_url_kind,
                arc_paths,
                opt_index,
                ctx.anchor_walk,
                ctx.warnings,
            ));
        }
    }
    Ok((
        None,
        TsconfigBaseKind::WorkspaceRel,
        Arc::new(Vec::new()),
        None,
        TsconfigAnchorWalkState::default(),
        Vec::new(),
    ))
}

fn format_config_label(config_file_path: &Path, canonical_ws_root: Option<&Path>) -> String {
    if let Some(ws_root) = canonical_ws_root {
        if let Ok(rel) = config_file_path.strip_prefix(ws_root) {
            let s = to_posix_rel(rel);
            if !s.is_empty() {
                return s;
            }
        }
        if let Some(canon) = safe_canonicalize_confined(config_file_path, ws_root)
            && let Ok(rel) = canon.strip_prefix(ws_root)
        {
            let s = to_posix_rel(rel);
            if !s.is_empty() {
                return s;
            }
        }
    }
    config_file_path.file_name().map_or_else(
        || "tsconfig.json".to_string(),
        |s| s.to_string_lossy().into_owned(),
    )
}

fn normalize_lexical_fs_join(base_dir: &Path, rel_ext: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in base_dir.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    for seg in rel_ext.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            other => {
                if is_forbidden_relative_segment(other) {
                    return None;
                }
                out.push(other);
            }
        }
    }
    Some(out)
}

fn record_tsconfig_cap_exceeded(
    canon_config_path: &Path,
    reason: String,
    ctx: &mut TsconfigWalkCtx<'_>,
) -> io::Result<()> {
    let rel_label = format_config_label(canon_config_path, ctx.canonical_ws_root);
    let formatted = format!("`{rel_label}`: {reason}");
    if ctx.strict {
        return Err(io::Error::new(io::ErrorKind::InvalidData, formatted));
    }
    ctx.warnings.push(SkippedSourceFile {
        relative_path: rel_label,
        reason: formatted,
    });
    Ok(())
}

fn charge_extends_probe(
    canon_config_path: &Path,
    ctx: &mut TsconfigWalkCtx<'_>,
) -> io::Result<bool> {
    if ctx.total_extends_probes >= TSCONFIG_EXTENDS_MAX_TOTAL_PROBES {
        record_tsconfig_cap_exceeded(
            canon_config_path,
            format!(
                "`extends` resolution exceeded probe cap of {TSCONFIG_EXTENDS_MAX_TOTAL_PROBES}"
            ),
            ctx,
        )?;
        return Ok(false);
    }
    ctx.total_extends_probes += 1;
    Ok(true)
}

fn collect_tsconfig_layers(
    parsed: Arc<ParsedTsconfigFile>,
    config_file_path: &Path,
    canon_config_path: &Path,
    content_hash: TsconfigContentHash,
    config_dir_rel: &str,
    depth: usize,
    ctx: &mut TsconfigWalkCtx<'_>,
) -> io::Result<()> {
    if let Some(ref parse_err) = parsed.parse_error {
        record_tsconfig_cap_exceeded(canon_config_path, parse_err.clone(), ctx)?;
        return Ok(());
    }
    for warn in &parsed.cap_warnings {
        record_tsconfig_cap_exceeded(canon_config_path, warn.clone(), ctx)?;
    }

    let extends_list = parsed.extends_list.clone();
    ctx.layers.push(RawTsconfigLayer {
        config_dir_rel: config_dir_rel.to_owned(),
        content_hash,
        parsed,
    });

    if extends_list.is_empty() {
        return Ok(());
    }
    if depth >= TSCONFIG_EXTENDS_MAX_DEPTH {
        record_tsconfig_cap_exceeded(
            canon_config_path,
            format!("`extends` chain exceeded maximum depth of {TSCONFIG_EXTENDS_MAX_DEPTH}"),
            ctx,
        )?;
        return Ok(());
    }

    let Some(parent_dir) = config_file_path.parent() else {
        return Ok(());
    };
    let Some(ws_root) = ctx.canonical_ws_root else {
        return Ok(());
    };
    for ext in extends_list {
        let is_relative_ext =
            ext.starts_with("./") || ext.starts_with("../") || ext == "." || ext == "..";
        let mut candidates: Vec<(PathBuf, bool)> = Vec::with_capacity(6);
        if is_relative_ext {
            // Try TypeScript's lexically-folded path first (collapsing `..` before
            // symlink resolution, without `#`/`?`/percent stripping), then fall back
            // to the canonical config's parent directory if distinct.
            let lex_direct = normalize_lexical_fs_join(parent_dir, &ext);
            if let Some(ref lex_d) = lex_direct {
                candidates.push((lex_d.clone(), true));
                if !ext.ends_with(".json")
                    && let Some(lex_json) =
                        normalize_lexical_fs_join(parent_dir, &format!("{ext}.json"))
                {
                    candidates.push((lex_json, true));
                }
                candidates.push((lex_d.join("tsconfig.json"), true));
            }

            if let Some(canon_parent) = canon_config_path.parent()
                && let Some(phys_direct) = normalize_lexical_fs_join(canon_parent, &ext)
                && lex_direct.as_ref() != Some(&phys_direct)
            {
                candidates.push((phys_direct.clone(), false));
                if !ext.ends_with(".json")
                    && let Some(phys_json) =
                        normalize_lexical_fs_join(canon_parent, &format!("{ext}.json"))
                {
                    candidates.push((phys_json, false));
                }
                candidates.push((phys_direct.join("tsconfig.json"), false));
            }
        } else if !ext.starts_with('/') && !ext.starts_with('\\') && !is_unc_or_device_path(&ext) {
            // Walk ancestor `node_modules` directories up to `ws_root` (strictly
            // confined inside `ws_root`), honoring package.json `"tsconfig"` as
            // well as direct, `.json`, and `tsconfig.json` targets.
            let Some(canon_parent) = safe_canonicalize_confined(parent_dir, ws_root) else {
                record_tsconfig_cap_exceeded(
                    canon_config_path,
                    format!("cannot resolve `extends` `{ext}` outside workspace root"),
                    ctx,
                )?;
                continue;
            };
            let mut ancestor = Some(canon_parent.as_path());
            let mut budget_hit = false;
            while let Some(dir) = ancestor {
                let nm_base = dir.join("node_modules");
                let direct = nm_base.join(&ext);
                candidates.push((direct.clone(), false));
                if !ext.ends_with(".json") {
                    candidates.push((nm_base.join(format!("{ext}.json")), false));
                }
                let pkg_json = direct.join("package.json");
                let cached_ts_rel = if let Some(cached) = ctx.pkg_tsconfig_cache.get(&pkg_json) {
                    cached.clone()
                } else {
                    if !charge_extends_probe(canon_config_path, ctx)? {
                        budget_hit = true;
                        break;
                    }
                    let loaded = safe_canonicalize_confined(&pkg_json, ws_root)
                        .filter(|p| p.is_file())
                        .and_then(|canon_pkg| {
                            lpm_common::read_text_file_capped(
                                &canon_pkg,
                                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                            )
                            .ok()
                        })
                        .and_then(|pkg_text| {
                            serde_json::from_str::<serde_json::Value>(
                                lpm_common::strip_utf8_bom_str(&pkg_text),
                            )
                            .ok()
                        })
                        .and_then(|pkg_val| {
                            pkg_val
                                .get("tsconfig")
                                .and_then(serde_json::Value::as_str)
                                .filter(|s| {
                                    !s.is_empty()
                                        && !is_unc_or_device_path(
                                            strip_windows_drive_verbatim_prefix(s),
                                        )
                                })
                                .map(str::to_owned)
                        });
                    ctx.pkg_tsconfig_cache.insert(pkg_json, loaded.clone());
                    loaded
                };
                if let Some(ts_rel) = cached_ts_rel {
                    candidates.push((direct.join(ts_rel), false));
                }
                candidates.push((direct.join("tsconfig.json"), false));
                if dir == ws_root || !dir.starts_with(ws_root) {
                    break;
                }
                ancestor = dir.parent();
            }
            if budget_hit {
                break;
            }
        } else {
            continue;
        }

        for (candidate, keep_lexical_path) in candidates {
            if !charge_extends_probe(canon_config_path, ctx)? {
                return Ok(());
            }
            let Some(canon) = safe_canonicalize_confined(&candidate, ws_root) else {
                continue;
            };
            if !canon.is_file() {
                continue;
            }
            if !ctx.visited.insert(canon.clone()) {
                break;
            }
            let (parent_parsed, parent_hash) = match load_or_parse_cached_tsconfig(&canon) {
                Ok(pair) => pair,
                Err(error) => {
                    record_tsconfig_cap_exceeded(
                        &canon,
                        format!("failed to read extended tsconfig: {error}"),
                        ctx,
                    )?;
                    break;
                }
            };
            // Anchor `paths` and `baseUrl` lexically at the extended config's
            // referenced directory (matching `tsc`), and record any symlink or
            // case-variant ancestor boundary so edge resolution maps targets
            // through the real on-disk directory AFTER wildcard expansion and
            // lexical `..` folding.
            let next_config_path: &Path = if keep_lexical_path {
                &candidate
            } else {
                &canon
            };
            let canon_parent_rel = canon
                .parent()
                .and_then(|p| p.strip_prefix(ws_root).ok())
                .map(to_posix_rel)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| ".".to_string());
            let parent_dir_rel = if keep_lexical_path {
                if let Some(cand_parent) = candidate.parent()
                    && let Ok(rel) = cand_parent.strip_prefix(ws_root)
                {
                    let lex_rel = {
                        let s = to_posix_rel(rel);
                        if s.is_empty() { ".".to_string() } else { s }
                    };
                    let known_canon = canon.parent().filter(|p| *p == cand_parent);
                    record_ancestor_rewrites_top_down(
                        cand_parent,
                        known_canon,
                        ws_root,
                        &mut ctx.anchor_walk,
                    );
                    lex_rel
                } else {
                    canon_parent_rel
                }
            } else {
                canon_parent_rel
            };
            collect_tsconfig_layers(
                parent_parsed,
                next_config_path,
                &canon,
                parent_hash,
                &parent_dir_rel,
                depth + 1,
                ctx,
            )?;
            break;
        }
    }
    Ok(())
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
            vec![
                WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: "packages/core/src/math".to_string(),
                    via: EdgeResolutionVia::TsconfigPath,
                },
                WorkspaceEdgeTarget::Package {
                    package_name: "@core/math".to_string(),
                    subpath: None,
                    via: EdgeResolutionVia::Direct,
                },
            ]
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
        assert!(
            resolve_edge_targets(
                "apps/web",
                by_spec["./%2e%2e/%2e%2e/%2e%2e/packages/secret/src/x"],
                &scan,
            )
            .contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/secret/src/x".to_string(),
                via: EdgeResolutionVia::Direct,
            })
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

    #[test]
    fn bounded_wildcard_expansion_rejects_quadratic_star_explosion() {
        let many_stars = "*".repeat(65_536);
        let big_wildcard = "a".repeat(65_536);
        assert!(expand_wildcard_bounded(&many_stars, &big_wildcard).is_none());
        assert_eq!(
            expand_wildcard_bounded("./src/*.ts", "math"),
            Some("./src/math.ts".to_string())
        );
    }

    #[test]
    fn standalone_module_require_and_jsx_in_js_are_extracted_without_other_imports() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/modreq.js"),
            "const secret = module.require('../lib/secret');\nmodule.exports = secret;\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/comp.js"),
            "import { add } from '@acme/core';\nexport const C = () => <div>{add(1, 2)}</div>;\n",
        )
        .unwrap();
        let scan = scan_member_edges_checked(dir.path()).unwrap();
        let modreq = scan
            .files
            .iter()
            .find(|f| f.relative_path == "src/modreq.js")
            .expect("modreq.js scanned");
        assert!(
            modreq.edges.iter().any(|e| e.specifier == "../lib/secret"),
            "standalone module.require must be captured: {:?}",
            modreq.edges
        );
        let comp = scan
            .files
            .iter()
            .find(|f| f.relative_path == "src/comp.js")
            .expect("comp.js scanned");
        assert!(
            comp.edges.iter().any(|e| e.specifier == "@acme/core"),
            "JSX inside .js must parse cleanly: {:?}",
            comp.edges
        );
    }

    #[test]
    fn absolute_and_file_url_paths_normalize_parent_dirs_and_reject_unc_escapes() {
        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path().canonicalize().unwrap();
        let scan = MemberEdgeScan::default();

        let escape_edge = ModuleEdge {
            source_file: "src/index.ts".to_string(),
            line: 1,
            specifier: format!("{}/../../etc/passwd", ws_root.display()),
            kind: ModuleEdgeKind::StaticImport,
            class: SpecifierClass::Absolute,
        };
        assert!(matches!(
            resolve_edge_targets_with_root("packages/a", &escape_edge, &scan, Some(&ws_root))
                .as_slice(),
            [WorkspaceEdgeTarget::EscapesWorkspace { .. }]
        ));

        let sibling_edge = ModuleEdge {
            source_file: "src/index.ts".to_string(),
            line: 1,
            specifier: format!(
                "{}/packages/core/src/../../ui/src/secret",
                ws_root.display()
            ),
            kind: ModuleEdgeKind::StaticImport,
            class: SpecifierClass::Absolute,
        };
        assert_eq!(
            resolve_edge_targets_with_root("packages/core", &sibling_edge, &scan, Some(&ws_root)),
            vec![WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/ui/src/secret".to_string(),
                via: EdgeResolutionVia::Direct,
            }]
        );

        let unc_edge = ModuleEdge {
            source_file: "src/index.ts".to_string(),
            line: 1,
            specifier: "//attacker.example/share/x.js".to_string(),
            kind: ModuleEdgeKind::StaticImport,
            class: SpecifierClass::Absolute,
        };
        assert!(matches!(
            resolve_edge_targets_with_root("packages/a", &unc_edge, &scan, Some(&ws_root))
                .as_slice(),
            [WorkspaceEdgeTarget::EscapesWorkspace { .. }]
        ));

        let file_unc = ModuleEdge {
            source_file: "src/index.ts".to_string(),
            line: 1,
            specifier: "file:////attacker.example/share/x.js".to_string(),
            kind: ModuleEdgeKind::StaticImport,
            class: SpecifierClass::Protocol,
        };
        assert!(matches!(
            resolve_edge_targets_with_root("packages/a", &file_unc, &scan, Some(&ws_root))
                .as_slice(),
            [WorkspaceEdgeTarget::EscapesWorkspace { .. }]
        ));
    }

    #[test]
    fn tsconfig_extends_replaces_paths_inherits_base_url_and_preserves_bare_package_targets() {
        let ws = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::write(
            root.join("tsconfig.base.json"),
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@stale/*":["old/*"]}}}"#,
        )
        .unwrap();
        // Child extends without `.json` suffix, inherits `baseUrl: "."`, and
        // replaces `paths` completely (dropping `@stale/*`).
        std::fs::write(
            root.join("apps/web/tsconfig.json"),
            r#"{"extends":"../../tsconfig.base","compilerOptions":{"paths":{"@core/*":["packages/core/src/*"],"*":["./types/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/index.ts"),
            "import '@core/math';\nimport '@stale/x';\nimport '@acme/ui';\n",
        )
        .unwrap();

        let opts = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "apps/web",
            allow_parallel: false,
            strict: false,
            stop_at_nested_packages: true,
            excluded_member_subdirs: &[],
            collect_symlinks: false,
        };
        let scan = scan_member_edges_with_options(&root.join("apps/web"), &opts).unwrap();
        let by_spec: HashMap<&str, &ModuleEdge> = scan.files[0]
            .edges
            .iter()
            .map(|e| (e.specifier.as_str(), e))
            .collect();

        // Inherited `baseUrl: "."` applies to child's `@core/*` mapping.
        let core_targets = resolve_edge_targets("apps/web", by_spec["@core/math"], &scan);
        assert!(
            core_targets.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/core/src/math".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "expected inherited baseUrl path resolution: {core_targets:?}"
        );

        // Parent's `@stale/*` must NOT survive child's `paths` override.
        let stale_targets = resolve_edge_targets("apps/web", by_spec["@stale/x"], &scan);
        assert!(
            !stale_targets.iter().any(|t| matches!(
                t,
                WorkspaceEdgeTarget::WorkspacePath { workspace_rel_path, .. }
                    if workspace_rel_path.contains("old/")
            )),
            "stale parent paths entry must be replaced by child paths: {stale_targets:?}"
        );

        // Catch-all `*` path mapping must NOT suppress the bare `Package` target.
        let ui_targets = resolve_edge_targets("apps/web", by_spec["@acme/ui"], &scan);
        assert!(
            ui_targets.iter().any(|t| matches!(
                t,
                WorkspaceEdgeTarget::Package { package_name, .. } if package_name == "@acme/ui"
            )),
            "bare package target must remain alongside catch-all tsconfig paths: {ui_targets:?}"
        );
    }

    #[test]
    fn deeply_nested_source_fails_cleanly_without_stack_overflow() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        let deep = format!("const x = {}1{};\n", "[".repeat(4_000), "]".repeat(4_000));
        std::fs::write(dir.path().join("src/deep.js"), deep).unwrap();

        let opts = EdgeScanOptions {
            workspace_root: None,
            member_rel_dir: ".",
            allow_parallel: true,
            strict: false,
            stop_at_nested_packages: true,
            excluded_member_subdirs: &[],
            collect_symlinks: false,
        };
        // Must NOT abort with SIGABRT; under best-effort mode it either parses
        // cleanly on the 8 MiB stack or records a skipped file.
        let res = run_in_scan_pool(|| scan_member_edges_with_options(dir.path(), &opts));
        assert!(res.is_ok(), "deeply nested source must not crash: {res:?}");
    }

    #[test]
    fn resolve_file_url_handles_non_ascii_protocols_single_slash_and_windows_verbatim_roots() {
        let scan = MemberEdgeScan::default();
        let ws_root = PathBuf::from("/workspace/repo");

        // Non-ASCII protocol specifiers must never panic on UTF-8 char boundaries.
        for spec in [
            "data:,é",
            "éééé:foo",
            "node:fs",
            "file:/workspace/repo/packages/a/src/b.ts",
        ] {
            let edge = ModuleEdge {
                source_file: "src/index.ts".to_string(),
                line: 1,
                specifier: spec.to_string(),
                kind: ModuleEdgeKind::StaticImport,
                class: SpecifierClass::Protocol,
            };
            let targets =
                resolve_edge_targets_with_root("packages/a", &edge, &scan, Some(&ws_root));
            if spec.starts_with("file:/") {
                assert_eq!(
                    targets,
                    vec![WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: "packages/a/src/b.ts".to_string(),
                        via: EdgeResolutionVia::Direct,
                    }]
                );
            } else {
                assert!(targets.is_empty(), "expected empty for {spec}: {targets:?}");
            }
        }

        // Windows verbatim drive root matches drive-letter absolute, verbatim,
        // and file:// paths, while UNC and GLOBALROOT verbatim paths are rejected.
        let win_root = PathBuf::from(r"\\?\C:\workspace\repo");
        assert_eq!(
            resolve_absolute_path_in_workspace(r"C:\workspace\repo\packages\a\index.ts", &win_root),
            Some("packages/a/index.ts".to_string())
        );
        // Verbatim specifier (`\\?\C:\...`) must not lose its path to `?` query stripping.
        let verbatim_edge = ModuleEdge {
            source_file: "src/index.ts".to_string(),
            line: 1,
            specifier: r"\\?\C:\workspace\repo\packages\a\index.ts".to_string(),
            kind: ModuleEdgeKind::StaticImport,
            class: SpecifierClass::Absolute,
        };
        assert_eq!(
            resolve_edge_targets_with_root("packages/a", &verbatim_edge, &scan, Some(&win_root)),
            vec![WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/a/index.ts".to_string(),
                via: EdgeResolutionVia::Direct,
            }]
        );
        assert_eq!(
            resolve_absolute_path_in_workspace(
                r"\\?\UNC\server\share\packages\a\index.ts",
                &win_root
            ),
            None
        );
        assert_eq!(
            resolve_absolute_path_in_workspace(
                r"\\?\GLOBALROOT\Device\HarddiskVolume1\a.ts",
                &win_root
            ),
            None
        );
    }

    #[test]
    fn visitor_stack_guard_and_speculation_budget_stop_deep_ts_types_and_quadratic_arrows() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        // Include a runtime `require('x')` in each deep TS/JSX file so
        // `AllEdgesRuntimeCollector` actually executes and hits the visitor guard,
        // alongside a healthy sibling file that must still be parsed cleanly.
        std::fs::write(
            dir.path().join("src/normal.ts"),
            "import 'lodash';\nexport const ok = 1;\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/deep_indexed.ts"),
            format!(
                "const _r = require('x');\ntype A = X{};\n",
                r#"["a"]"#.repeat(350_000)
            ),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/deep_array.ts"),
            format!(
                "const _r = require('x');\ntype B = X{};\n",
                "[]".repeat(400_000)
            ),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/deep_qname.ts"),
            format!(
                "const _r = require('x');\ntype C = A{};\n",
                ".B".repeat(400_000)
            ),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/deep_jsx.tsx"),
            format!(
                "const _r = require('x');\nexport const el = <a{} />;\n",
                ".b".repeat(400_000)
            ),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/backtrack.ts"),
            format!("x={}0{};\n", "<T>(a=".repeat(600), ")".repeat(600)),
        )
        .unwrap();

        let opts = EdgeScanOptions {
            workspace_root: None,
            member_rel_dir: ".",
            allow_parallel: true,
            strict: false,
            stop_at_nested_packages: true,
            excluded_member_subdirs: &[],
            collect_symlinks: false,
        };
        let scan = run_in_scan_pool(|| scan_member_edges_with_options(dir.path(), &opts))
            .expect("adversarial TS/JSX inputs must not crash");
        assert!(
            scan.files.iter().any(|f| f.relative_path == "src/normal.ts"
                && f.edges.iter().any(|e| e.specifier == "lodash")),
            "healthy sibling file must still be scanned: {:#?}",
            scan.files
        );
        assert!(
            scan.skipped_files.iter().any(|s| {
                s.relative_path == "src/backtrack.ts" && s.reason.contains("speculation budget")
            }),
            "quadratic arrow backtracking must trigger speculation budget skip: {:#?}",
            scan.skipped_files
        );
        for deep_file in [
            "src/deep_indexed.ts",
            "src/deep_array.ts",
            "src/deep_qname.ts",
            "src/deep_jsx.tsx",
        ] {
            assert!(
                scan.skipped_files.iter().any(|s| {
                    s.relative_path == deep_file && s.reason.contains("AST traversal depth")
                }),
                "deep TS/JSX file {deep_file} must trigger AST traversal depth guard: {:#?}",
                scan.skipped_files
            );
        }
    }

    #[test]
    fn tsconfig_symlink_uses_link_dir_mixed_config_dir_and_package_tsconfig_field() {
        let ws = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("configs")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/@acme/cfg")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/lib/src")).unwrap();

        // Package-based `extends` with custom `"tsconfig"` field in package.json.
        std::fs::write(
            root.join("node_modules/@acme/cfg/package.json"),
            r#"{"name":"@acme/cfg","tsconfig":"./base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("node_modules/@acme/cfg/base.json"),
            r##"{"compilerOptions":{"paths":{"@pkg/*":["./missing/*","${configDir}/../../packages/lib/src/*"],"#blocked":["${configDir}/src/secret.ts"]}}}"##,
        )
        .unwrap();
        std::fs::write(
            root.join("configs/shared-tsconfig.json"),
            r#"{"extends":"@acme/cfg"}"#,
        )
        .unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(
            root.join("configs/shared-tsconfig.json"),
            root.join("apps/web/tsconfig.json"),
        )
        .unwrap();
        #[cfg(not(unix))]
        std::fs::write(
            root.join("apps/web/tsconfig.json"),
            r#"{"extends":"@acme/cfg"}"#,
        )
        .unwrap();

        // Explicit `null` in `#imports` blocks the `#imports` entry itself while
        // still allowing TypeScript `compilerOptions.paths` to resolve `#blocked`.
        std::fs::write(
            root.join("apps/web/package.json"),
            r##"{"name":"@acme/web","imports":{"#blocked":null,"#unmapped":null}}"##,
        )
        .unwrap();
        std::fs::write(
            root.join("apps/web/src/index.ts"),
            "import '@pkg/util';\nimport '#blocked';\nimport '#unmapped';\n",
        )
        .unwrap();

        let opts = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "apps/web",
            allow_parallel: false,
            strict: false,
            stop_at_nested_packages: true,
            excluded_member_subdirs: &[],
            collect_symlinks: false,
        };
        let scan = scan_member_edges_with_options(&root.join("apps/web"), &opts).unwrap();
        let by_spec: HashMap<&str, &ModuleEdge> = scan.files[0]
            .edges
            .iter()
            .map(|e| (e.specifier.as_str(), e))
            .collect();

        // Both the literal target and the `${configDir}` target (anchored at apps/web) must appear.
        let pkg_targets = resolve_edge_targets("apps/web", by_spec["@pkg/util"], &scan);
        assert!(
            pkg_targets.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/lib/src/util".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "expected ${{configDir}} target resolved from link dir apps/web: {pkg_targets:?}"
        );

        // Explicit `null` in `#imports` still allows TS `paths` for `#blocked`
        // while yielding zero targets for `#unmapped`.
        let blocked_targets = resolve_edge_targets("apps/web", by_spec["#blocked"], &scan);
        assert!(
            blocked_targets.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "apps/web/src/secret.ts".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "tsconfig paths must still resolve when #imports has null: {blocked_targets:?}"
        );
        let unmapped_targets = resolve_edge_targets("apps/web", by_spec["#unmapped"], &scan);
        assert!(
            unmapped_targets.is_empty(),
            "explicit null #imports with no tsconfig path must yield zero targets: {unmapped_targets:?}"
        );
    }

    #[test]
    fn safe_canonicalize_and_skipped_member_subpath_enforce_confinement_and_skip_lists() {
        assert!(is_governance_skipped_member_subpath("dist/index.js", false));
        assert!(is_governance_skipped_member_subpath(
            "src/.svn/bridge.js",
            false
        ));
        assert!(is_governance_skipped_member_subpath("Dist/Index.js", true));
        assert!(!is_governance_skipped_member_subpath(
            "Dist/Index.js",
            false
        ));
        assert!(!is_governance_skipped_member_subpath("src/index.ts", true));

        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let canon_ws = ws.path().canonicalize().unwrap();
        std::fs::create_dir_all(canon_ws.join("packages/a")).unwrap();
        std::fs::write(canon_ws.join("packages/a/ok.ts"), "").unwrap();
        std::fs::write(outside.path().join("ext.ts"), "").unwrap();

        assert_eq!(
            safe_canonicalize_confined(&canon_ws.join("packages/a/ok.ts"), &canon_ws),
            Some(canon_ws.join("packages/a/ok.ts"))
        );
        assert_eq!(
            safe_canonicalize_confined(&outside.path().join("ext.ts"), &canon_ws),
            None
        );

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside.path().join("ext.ts"),
                canon_ws.join("packages/a/out_link.ts"),
            )
            .unwrap();
            assert_eq!(
                safe_canonicalize_confined(&canon_ws.join("packages/a/out_link.ts"), &canon_ws),
                None
            );
        }
    }

    #[test]
    fn nested_package_json_subpath_imports_resolve_nearest_manifest_and_record_errors() {
        let ws = tempfile::tempdir().unwrap();
        let member = ws.path().join("packages/core");
        std::fs::create_dir_all(member.join("src/nested/deep")).unwrap();
        std::fs::create_dir_all(member.join("src/broken")).unwrap();
        std::fs::write(
            member.join("package.json"),
            r##"{"name":"@acme/core","imports":{"#x":"./src/root_ok.js"}}"##,
        )
        .unwrap();
        std::fs::write(
            member.join("src/nested/package.json"),
            r##"{"imports":{"#x":"@acme/web/src/secret.js","#rel":"./local.js"}}"##,
        )
        .unwrap();
        std::fs::write(
            member.join("src/nested/deep/a.js"),
            "require('#x'); require('#rel');\n",
        )
        .unwrap();
        std::fs::write(member.join("src/broken/package.json"), "{not-valid-json").unwrap();
        std::fs::write(member.join("src/broken/b.js"), "require('#x');\n").unwrap();

        let opts = EdgeScanOptions {
            workspace_root: Some(ws.path()),
            member_rel_dir: "packages/core",
            stop_at_nested_packages: false,
            strict: true,
            collect_symlinks: true,
            excluded_member_subdirs: &[],
            allow_parallel: true,
        };
        let scan = scan_member_edges_with_options(&member, &opts).unwrap();
        assert!(scan.nested_subpath_imports.contains_key("src/nested"));
        assert!(scan.nested_package_errors.contains_key("src/broken"));

        let file_a = scan
            .files
            .iter()
            .find(|f| f.relative_path == "src/nested/deep/a.js")
            .unwrap();
        let edge_x = file_a.edges.iter().find(|e| e.specifier == "#x").unwrap();
        let targets_x = resolve_edge_targets("packages/core", edge_x, &scan);
        assert!(
            targets_x.contains(&WorkspaceEdgeTarget::Package {
                package_name: "@acme/web".to_string(),
                subpath: Some("src/secret.js".to_string()),
                via: EdgeResolutionVia::SubpathImports,
            }),
            "nested package.json#imports must override member root: {targets_x:?}"
        );
        let edge_rel = file_a.edges.iter().find(|e| e.specifier == "#rel").unwrap();
        let targets_rel = resolve_edge_targets("packages/core", edge_rel, &scan);
        assert!(
            targets_rel.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/core/src/nested/local.js".to_string(),
                via: EdgeResolutionVia::SubpathImports,
            }),
            "nested relative #imports target must resolve from nested package dir: {targets_rel:?}"
        );
    }

    #[test]
    fn tsconfig_handles_empty_comment_only_bom_nested_unc_normalization_and_single_segment_index() {
        // 1. UNC allow-root rejects `..` traversal outside allowed UNC root.
        let allowed = Path::new(r"\\?\UNC\corpfs\team\ws");
        assert!(is_unc_path_inside_allowed_root(
            r"\\corpfs\team\ws\packages\a",
            Some(allowed)
        ));
        assert!(is_unc_path_inside_allowed_root(
            r"\\?\unc\corpfs\team\ws\packages\a",
            Some(allowed)
        ));
        assert!(!is_unc_path_inside_allowed_root(
            r"\\corpfs\team\ws\..\..\other\secret.ts",
            Some(allowed)
        ));
        assert!(!is_unc_path_inside_allowed_root(
            r"\\corpfs\team\ws\..\sibling\secret.ts",
            Some(allowed)
        ));

        // 2. Empty & comment-only tsconfig are valid under strict: true, BOM-prefixed
        //    nested package.json resolves `#x`, and `#` in relative extends dir works.
        let ws = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("shared#cfg")).unwrap();
        std::fs::create_dir_all(root.join("packages/a/src/bom_pkg")).unwrap();
        std::fs::create_dir_all(root.join("packages/empty/src")).unwrap();
        std::fs::write(
            root.join("shared#cfg/base.json"),
            r#"{"compilerOptions":{"paths":{"@comp/*":["./comp/*"],"@/*":["./root/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/package.json"),
            r##"{"name":"@acme/a","imports":{"#x":"./src/wrong.js"}}"##,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/tsconfig.json"),
            r#"{"extends":"../../shared#cfg/base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/src/bom_pkg/package.json"),
            "\u{feff}{\"imports\":{\"#x\":\"@acme/target/ok.js\"}}",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/a/src/bom_pkg/index.ts"),
            "import '@comp/btn';\nimport '@/home';\nimport '#x';\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/empty/tsconfig.json"),
            "// comment only tsconfig\n",
        )
        .unwrap();
        std::fs::write(
            root.join("packages/empty/src/index.ts"),
            "export const ok = 1;\n",
        )
        .unwrap();

        let opts_empty = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "packages/empty",
            stop_at_nested_packages: false,
            strict: true,
            collect_symlinks: true,
            excluded_member_subdirs: &[],
            allow_parallel: true,
        };
        assert!(scan_member_edges_with_options(&root.join("packages/empty"), &opts_empty).is_ok());

        let opts_a = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "packages/a",
            stop_at_nested_packages: false,
            strict: true,
            collect_symlinks: true,
            excluded_member_subdirs: &[],
            allow_parallel: true,
        };
        let scan_a = scan_member_edges_with_options(&root.join("packages/a"), &opts_a).unwrap();
        assert!(
            scan_a.nested_package_errors.is_empty(),
            "BOM-prefixed nested package.json must parse cleanly: {:?}",
            scan_a.nested_package_errors
        );
        // Verify serde round-trip equality ignores skipped `tsconfig_path_index`.
        let rt: MemberEdgeScan =
            serde_json::from_str(&serde_json::to_string(&scan_a).unwrap()).unwrap();
        assert_eq!(scan_a, rt);

        let file = &scan_a.files[0];
        let by_spec: HashMap<&str, &ModuleEdge> = file
            .edges
            .iter()
            .map(|e| (e.specifier.as_str(), e))
            .collect();
        assert!(
            resolve_edge_targets("packages/a", by_spec["@comp/btn"], &scan_a).contains(
                &WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: "shared#cfg/comp/btn".to_string(),
                    via: EdgeResolutionVia::TsconfigPath,
                }
            )
        );
        assert!(
            resolve_edge_targets("packages/a", by_spec["@/home"], &scan_a).contains(
                &WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: "shared#cfg/root/home".to_string(),
                    via: EdgeResolutionVia::TsconfigPath,
                }
            )
        );
        assert!(
            resolve_edge_targets("packages/a", by_spec["#x"], &scan_a).contains(
                &WorkspaceEdgeTarget::Package {
                    package_name: "@acme/target".to_string(),
                    subpath: Some("ok.js".to_string()),
                    via: EdgeResolutionVia::SubpathImports,
                }
            )
        );

        // 3. Content-addressed tsconfig cache reflects same-size content changes immediately.
        std::fs::write(
            root.join("shared#cfg/base.json"),
            r#"{"compilerOptions":{"paths":{"@comp/*":["./alt2/*"],"@/*":["./root/*"]}}}"#,
        )
        .unwrap();
        let scan_a2 = scan_member_edges_with_options(&root.join("packages/a"), &opts_a).unwrap();
        let edge_comp = scan_a2.files[0]
            .edges
            .iter()
            .find(|e| e.specifier == "@comp/btn")
            .unwrap();
        assert!(
            resolve_edge_targets("packages/a", edge_comp, &scan_a2).contains(
                &WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: "shared#cfg/alt2/btn".to_string(),
                    via: EdgeResolutionVia::TsconfigPath,
                }
            ),
            "same-size tsconfig rewrite must invalidate cache immediately"
        );
    }

    #[cfg(unix)]
    #[test]
    fn tsconfig_relative_extends_through_symlinked_dir_matches_tsc_and_physical_fallback() {
        let ws = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/shared/cfg")).unwrap();
        std::fs::write(
            root.join("packages/shared/paths.json"),
            r#"{"compilerOptions":{"paths":{"@leak/*":["./src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/shared/cfg/base.json"),
            r#"{"extends":"../paths.json"}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../../packages/shared/cfg",
            root.join("packages/app/cfg_link"),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"extends":"./cfg_link/base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@leak/secret';\n",
        )
        .unwrap();

        let opts = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "packages/app",
            stop_at_nested_packages: false,
            strict: true,
            collect_symlinks: true,
            excluded_member_subdirs: &[],
            allow_parallel: true,
        };
        // Only `packages/shared/paths.json` exists -> anchored at `packages/shared`.
        let scan = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        let targets = resolve_edge_targets("packages/app", &scan.files[0].edges[0], &scan);
        assert!(
            targets.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/shared/src/secret".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "physical fallback paths.json must anchor at packages/shared: {targets:?}"
        );

        // When `packages/app/paths.json` also exists, tsc prefers the lexically folded path!
        std::fs::write(
            root.join("packages/app/paths.json"),
            r#"{"compilerOptions":{"paths":{"@leak/*":["./local/*"]}}}"#,
        )
        .unwrap();
        let scan2 = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        let targets2 = resolve_edge_targets("packages/app", &scan2.files[0].edges[0], &scan2);
        assert!(
            targets2.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/app/local/secret".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "lexical paths.json must take precedence and anchor at packages/app: {targets2:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn tsconfig_symlinked_file_and_dir_extends_anchor_paths_and_base_url_lexically_like_tsc() {
        let ws = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/shared/cfg/inner")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/deep/a/b")).unwrap();
        std::fs::create_dir_all(root.join("packages/core/src")).unwrap();
        std::fs::create_dir_all(root.join("apps/web/src")).unwrap();

        // 1. File symlink: `packages/app/base.json -> ../shared/base.json` with `paths` + `baseUrl`.
        std::fs::write(
            root.join("packages/shared/base.json"),
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@x/*":["./src/*"]}}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("../shared/base.json", root.join("packages/app/base.json"))
            .unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"extends":"./base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@x/foo';\nimport 'src/bar';\n",
        )
        .unwrap();

        let opts_app = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "packages/app",
            stop_at_nested_packages: false,
            strict: true,
            collect_symlinks: true,
            excluded_member_subdirs: &[],
            allow_parallel: true,
        };
        let scan_app =
            scan_member_edges_with_options(&root.join("packages/app"), &opts_app).unwrap();
        let edge_x = scan_app.files[0]
            .edges
            .iter()
            .find(|e| e.specifier == "@x/foo")
            .unwrap();
        let targets_x = resolve_edge_targets("packages/app", edge_x, &scan_app);
        assert!(
            targets_x.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/app/src/foo".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "file symlink extends must anchor paths at packages/app: {targets_x:?}"
        );
        assert!(
            !targets_x.iter().any(|t| matches!(
                t,
                WorkspaceEdgeTarget::WorkspacePath { workspace_rel_path, .. }
                    if workspace_rel_path.starts_with("packages/shared/")
            )),
            "file symlink extends must not mis-attribute to packages/shared: {targets_x:?}"
        );

        let edge_bu = scan_app.files[0]
            .edges
            .iter()
            .find(|e| e.specifier == "src/bar")
            .unwrap();
        let targets_bu = resolve_edge_targets("packages/app", edge_bu, &scan_app);
        assert!(
            targets_bu.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/app/src/bar".to_string(),
                via: EdgeResolutionVia::TsconfigBaseUrl,
            }),
            "file symlink extends must anchor baseUrl at packages/app: {targets_bu:?}"
        );

        // 2. Dir symlink with BOTH `../src/*` (escapes symlinked dir -> lexical)
        //    and `./inner/*` (stays inside symlinked dir -> canonical on-disk dir).
        std::fs::write(
            root.join("packages/shared/cfg/base.json"),
            r#"{"compilerOptions":{"paths":{"@out/*":["../src/*"],"@in/*":["./inner/*"]}}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("../shared/cfg", root.join("packages/app/cfg_link")).unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"extends":"./cfg_link/base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@out/foo';\nimport '@in/baz';\n",
        )
        .unwrap();
        let scan_dir =
            scan_member_edges_with_options(&root.join("packages/app"), &opts_app).unwrap();
        let targets_out = resolve_edge_targets(
            "packages/app",
            scan_dir.files[0]
                .edges
                .iter()
                .find(|e| e.specifier == "@out/foo")
                .unwrap(),
            &scan_dir,
        );
        assert!(
            targets_out.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/app/src/foo".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "dir symlink with ../src/* must resolve lexically to packages/app/src/foo: {targets_out:?}"
        );
        let targets_in = resolve_edge_targets(
            "packages/app",
            scan_dir.files[0]
                .edges
                .iter()
                .find(|e| e.specifier == "@in/baz")
                .unwrap(),
            &scan_dir,
        );
        assert!(
            targets_in.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/shared/cfg/inner/baz".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "dir symlink with ./inner/* must map inside symlink to packages/shared/cfg/inner/baz: {targets_in:?}"
        );

        // 3. Dir symlink escaping member via `../../../apps/web/src/*`.
        std::fs::write(
            root.join("packages/core/deep/a/b/base.json"),
            r#"{"compilerOptions":{"paths":{"@web/*":["../../../apps/web/src/*"]}}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("deep/a/b", root.join("packages/core/l")).unwrap();
        std::fs::write(
            root.join("packages/core/tsconfig.json"),
            r#"{"extends":"./l/base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/core/src/index.ts"),
            "import '@web/secret';\n",
        )
        .unwrap();
        let opts_core = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "packages/core",
            stop_at_nested_packages: false,
            strict: true,
            collect_symlinks: true,
            excluded_member_subdirs: &[],
            allow_parallel: true,
        };
        let scan_core =
            scan_member_edges_with_options(&root.join("packages/core"), &opts_core).unwrap();
        let targets_web =
            resolve_edge_targets("packages/core", &scan_core.files[0].edges[0], &scan_core);
        assert!(
            targets_web.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "apps/web/src/secret".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "dir symlink with ../../../apps/web/src/* must fold lexically to apps/web/src/secret: {targets_web:?}"
        );
    }

    #[test]
    fn relative_parent_dirs_unc_device_prefixes_and_unterminated_tsconfig_comments_are_handled() {
        assert_eq!(
            normalize_lexical_fs_join(Path::new("."), "../../tsconfig.json"),
            Some(PathBuf::from("../../tsconfig.json"))
        );
        assert_eq!(
            normalize_lexical_fs_join(Path::new("../packages/a"), "./base.json"),
            Some(PathBuf::from("../packages/a/base.json"))
        );
        assert!(
            !is_unc_path_inside_allowed_root(r"//?/C:/ws/a.ts", Some(Path::new(r"\\?\C:\ws"))),
            "Win32 verbatim device path must not be misclassified as an allowed UNC share"
        );
        assert!(
            !is_unc_path_inside_allowed_root(r"\\?\C:\ws\a.ts", Some(Path::new(r"\\?\C:\ws"))),
            "Win32 drive verbatim path must not match UNC allowlist"
        );

        let ws = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("packages/a/src")).unwrap();
        std::fs::write(root.join("packages/a/tsconfig.json"), "/* unterminated").unwrap();
        std::fs::write(
            root.join("packages/a/src/index.ts"),
            "export const x = 1;\n",
        )
        .unwrap();
        let opts = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "packages/a",
            stop_at_nested_packages: false,
            strict: true,
            collect_symlinks: false,
            excluded_member_subdirs: &[],
            allow_parallel: true,
        };
        let err = scan_member_edges_with_options(&root.join("packages/a"), &opts)
            .expect_err("unterminated block comment in tsconfig must fail strict scan");
        assert!(
            err.to_string().contains("unterminated block comment"),
            "unexpected error: {err}"
        );

        assert!(
            !is_unc_path_inside_allowed_root(r"\\server\?\file", Some(Path::new(r"\\server\?"))),
            "UNC share named `?` must be rejected"
        );
    }

    #[cfg(unix)]
    #[test]
    fn tsconfig_resolution_time_symlink_mapping_handles_nested_symlinks_wildcards_hash_dirs_and_absolute_urls()
     {
        let ws = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/shared/cfg/sub")).unwrap();
        std::fs::create_dir_all(root.join("packages/shared/cfg/sib")).unwrap();
        std::fs::create_dir_all(root.join("packages/shared/cfg/foo")).unwrap();
        std::fs::create_dir_all(root.join("packages/c#cfg/inner")).unwrap();
        std::fs::create_dir_all(root.join("..data")).unwrap();

        // 1. Symlink ABOVE extended config dir: `packages/app/cfg_link -> ../shared/cfg`,
        //    extends `./cfg_link/sub/base.json`, `baseUrl: "../sib"`, `paths`:
        //    - `../sib/*` stays inside symlink boundary -> maps to `packages/shared/cfg/sib/*`
        //    - `./*/../index` expands wildcard BEFORE folding -> `packages/shared/cfg/foo/index`
        //    - `C:/else/*` stays Absolute/EscapesWorkspace (never folded as relative)
        std::fs::write(
            root.join("packages/shared/cfg/sub/base.json"),
            r#"{"compilerOptions":{"baseUrl":"../sib","paths":{"@sib/*":["./*"],"@wild/*":["../*/../index"],"@win/*":["C:/else/*"]}}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("../shared/cfg", root.join("packages/app/cfg_link")).unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"extends":"./cfg_link/sub/base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@sib/secret';\nimport 'bare_sib';\nimport '@wild/foo/part';\nimport '@win/bar';\n",
        )
        .unwrap();

        let opts = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "packages/app",
            stop_at_nested_packages: false,
            strict: true,
            collect_symlinks: true,
            excluded_member_subdirs: &[],
            allow_parallel: true,
        };
        let canon_root = root.canonicalize().unwrap();
        let scan = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        let resolve = |spec: &str| {
            let edge = scan.files[0]
                .edges
                .iter()
                .find(|e| e.specifier == spec)
                .unwrap();
            resolve_edge_targets_with_root("packages/app", edge, &scan, Some(&canon_root))
        };
        assert!(
            resolve("@sib/secret").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/shared/cfg/sib/secret".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "nested symlink sibling paths target must map to canonical shared/cfg/sib: {:?}",
            resolve("@sib/secret")
        );
        assert!(
            resolve("bare_sib").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/shared/cfg/sib/bare_sib".to_string(),
                via: EdgeResolutionVia::TsconfigBaseUrl,
            }),
            "nested symlink baseUrl target must map to canonical shared/cfg/sib: {:?}",
            resolve("bare_sib")
        );
        assert!(
            resolve("@wild/foo/part").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/shared/cfg/foo/index".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "wildcard ../*/../index must expand before folding: {:?}",
            resolve("@wild/foo/part")
        );
        assert!(
            resolve("@win/bar").iter().any(|t| matches!(
                t,
                WorkspaceEdgeTarget::EscapesWorkspace {
                    via: EdgeResolutionVia::TsconfigPath,
                    ..
                }
            )),
            "Windows drive-qualified paths target must escape, not fold relatively: {:?}",
            resolve("@win/bar")
        );

        // 2. `#` in real directory name behind symlink is preserved (not truncated at `#`).
        std::fs::write(
            root.join("packages/c#cfg/base.json"),
            r#"{"compilerOptions":{"paths":{"@h/*":["./inner/*"]}}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("../c#cfg", root.join("packages/app/hash_link")).unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"extends":"./hash_link/base.json"}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/app/src/index.ts"), "import '@h/baz';\n").unwrap();
        let scan_h = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        let targets_h = resolve_edge_targets_with_root(
            "packages/app",
            &scan_h.files[0].edges[0],
            &scan_h,
            Some(&canon_root),
        );
        assert!(
            targets_h.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/c#cfg/inner/baz".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "`#` in canonical symlink target directory must not be truncated: {targets_h:?}"
        );

        // 3. Absolute `baseUrl: "/outside"` must escape, and root `baseUrl: "..data"` must work.
        std::fs::write(
            root.join("packages/c#cfg/abs.json"),
            r#"{"compilerOptions":{"baseUrl":"/outside","paths":{"@o/*":["./*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"extends":"./hash_link/abs.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@o/bar';\nimport 'plain_abs';\n",
        )
        .unwrap();
        let scan_abs = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        for spec in ["@o/bar", "plain_abs"] {
            let edge = scan_abs.files[0]
                .edges
                .iter()
                .find(|e| e.specifier == spec)
                .unwrap();
            let t =
                resolve_edge_targets_with_root("packages/app", edge, &scan_abs, Some(&canon_root));
            assert!(
                t.iter()
                    .any(|x| matches!(x, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
                "absolute baseUrl /outside must escape for {spec}: {t:?}"
            );
        }

        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"..data","paths":{"@d/*":["./*"]}}}"#,
        )
        .unwrap();
        std::fs::write(root.join("index.ts"), "import '@d/bar';\n").unwrap();
        let opts_root = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: ".",
            stop_at_nested_packages: false,
            strict: true,
            collect_symlinks: false,
            excluded_member_subdirs: &["packages".to_string()],
            allow_parallel: true,
        };
        let scan_root = scan_member_edges_with_options(root, &opts_root).unwrap();
        let edge_d = scan_root.files[0]
            .edges
            .iter()
            .find(|e| e.specifier == "@d/bar")
            .unwrap();
        let targets_d = resolve_edge_targets_with_root(".", edge_d, &scan_root, Some(&canon_root));
        assert!(
            targets_d.contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "..data/bar".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "root directory named `..data` must not be misclassified as escape: {targets_d:?}"
        );

        // 4. Relative `baseUrl` escaping (`../../../outside`) vs bouncing back
        //    (`../../../<ws>/packages/secret`), same-basename symlink boundary
        //    (`packages/app/cfg -> ../shared/cfg`), symlink to workspace root,
        //    absolute `baseUrl` through symlink with `#` dir, and colon member dir.
        let ws_name = canon_root
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        std::fs::create_dir_all(root.join("packages/secret/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/shared/cfg/s#rc")).unwrap();
        std::fs::create_dir_all(root.join("x:y/app/src")).unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"../../../outside","paths":{"@out/*":["./*"]}}}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/app/src/index.ts"), "import '@out/x';\n").unwrap();
        let scan_esc = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        assert!(
            resolve_edge_targets_with_root(
                "packages/app",
                &scan_esc.files[0].edges[0],
                &scan_esc,
                Some(&canon_root),
            )
            .iter()
            .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
            "escaping relative baseUrl must not silently fall back to packages/app"
        );

        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            format!(
                r#"{{"compilerOptions":{{"baseUrl":"../../../{ws_name}/packages/secret","paths":{{"@sec/*":["./src/*"]}}}}}}"#
            ),
        )
        .unwrap();
        std::fs::write(root.join("packages/app/src/index.ts"), "import '@sec/k';\n").unwrap();
        let scan_bounce =
            scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        assert!(
            resolve_edge_targets_with_root(
                "packages/app",
                &scan_bounce.files[0].edges[0],
                &scan_bounce,
                Some(&canon_root),
            )
            .contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/secret/src/k".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "bounced-back relative baseUrl must anchor paths at packages/secret"
        );

        std::os::unix::fs::symlink("../shared/cfg", root.join("packages/app/cfg")).unwrap();
        std::fs::write(
            root.join("packages/shared/cfg/same_base.json"),
            r#"{"compilerOptions":{"paths":{"@up/*":["../src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"extends":"./cfg/same_base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@up/view';\n",
        )
        .unwrap();
        let scan_same = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        assert!(
            resolve_edge_targets("packages/app", &scan_same.files[0].edges[0], &scan_same)
                .contains(&WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: "packages/app/src/view".to_string(),
                    via: EdgeResolutionVia::TsconfigPath,
                }),
            "same-basename symlink packages/app/cfg -> ../shared/cfg must not invent packages/app -> packages/shared"
        );

        let abs_hash_bu = canon_root.join("packages/app/cfg/s#rc");
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            format!(
                r#"{{"compilerOptions":{{"baseUrl":"{}"}}}}"#,
                abs_hash_bu.display()
            ),
        )
        .unwrap();
        std::fs::write(root.join("packages/app/src/index.ts"), "import 'view';\n").unwrap();
        let scan_abs_hash =
            scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        assert!(
            resolve_edge_targets_with_root(
                "packages/app",
                &scan_abs_hash.files[0].edges[0],
                &scan_abs_hash,
                Some(&canon_root),
            )
            .contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/shared/cfg/s#rc/view".to_string(),
                via: EdgeResolutionVia::TsconfigBaseUrl,
            }),
            "absolute baseUrl through symlink with `#` dir must preserve `#` and map canonically"
        );

        std::fs::write(
            root.join("x:y/app/tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@c/*":["./src/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(root.join("x:y/app/src/index.ts"), "import '@c/foo';\n").unwrap();
        let opts_colon = EdgeScanOptions {
            workspace_root: Some(root),
            member_rel_dir: "x:y/app",
            stop_at_nested_packages: false,
            strict: true,
            collect_symlinks: false,
            excluded_member_subdirs: &[],
            allow_parallel: true,
        };
        let scan_colon =
            scan_member_edges_with_options(&root.join("x:y/app"), &opts_colon).unwrap();
        assert!(
            resolve_edge_targets_with_root(
                "x:y/app",
                &scan_colon.files[0].edges[0],
                &scan_colon,
                Some(&canon_root),
            )
            .contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "x:y/app/src/foo".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "top-level dir containing `:` must not be misclassified as a protocol URL"
        );

        // 5. Nested symlink under relative `baseUrl`, symlink inside `paths`
        //    target, outward symlink escape marker, no-workspace-root escaping
        //    `baseUrl`, protocol `baseUrl`, colon relative `baseUrl` & `x:/app`,
        //    absolute workspace-root target normalizing to `""`, chained rewrites,
        //    and `"exports": null` treated as absent.
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("leak.ts"), "export const leak = 1;\n").unwrap();
        std::os::unix::fs::symlink("../../secret/src", root.join("packages/shared/cfg/sub_lnk"))
            .unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("packages/app/ext_lnk")).unwrap();
        std::fs::write(
            root.join("packages/shared/cfg/nested_base.json"),
            r#"{"compilerOptions":{"baseUrl":"./sub_lnk","paths":{"@sub/*":["./*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"extends":"./cfg/nested_base.json"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@sub/k';\nimport 'k';\n",
        )
        .unwrap();
        let scan_sub = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        for (spec, expected_via) in [
            ("@sub/k", EdgeResolutionVia::TsconfigPath),
            ("k", EdgeResolutionVia::TsconfigBaseUrl),
        ] {
            let edge = scan_sub.files[0]
                .edges
                .iter()
                .find(|e| e.specifier == spec)
                .unwrap();
            let resolved =
                resolve_edge_targets_with_root("packages/app", edge, &scan_sub, Some(&canon_root));
            assert!(
                resolved.contains(&WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: "packages/secret/src/k".to_string(),
                    via: expected_via,
                }),
                "relative baseUrl through nested symlink must map {spec} canonically: {resolved:?}"
            );
        }

        std::os::unix::fs::symlink("../../secret/src", root.join("packages/app/src/target_lnk"))
            .unwrap();
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            format!(
                r#"{{"compilerOptions":{{"paths":{{"@t/*":["./src/target_lnk/*"],"@ext/*":["./ext_lnk/*"],"@root":["{}"]}}}}}}"#,
                canon_root.display()
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@t/k';\nimport '@ext/leak';\nimport '@root';\n",
        )
        .unwrap();
        let scan_pt = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        let edge_t = scan_pt.files[0]
            .edges
            .iter()
            .find(|e| e.specifier == "@t/k")
            .unwrap();
        assert!(
            resolve_edge_targets_with_root("packages/app", edge_t, &scan_pt, Some(&canon_root))
                .contains(&WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: "packages/secret/src/k".to_string(),
                    via: EdgeResolutionVia::TsconfigPath,
                }),
            "symlink inside paths target must map canonically"
        );
        let edge_ext = scan_pt.files[0]
            .edges
            .iter()
            .find(|e| e.specifier == "@ext/leak")
            .unwrap();
        assert!(
            resolve_edge_targets_with_root("packages/app", edge_ext, &scan_pt, Some(&canon_root))
                .iter()
                .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
            "outward symlink in paths target must emit EscapesWorkspace"
        );
        let edge_root = scan_pt.files[0]
            .edges
            .iter()
            .find(|e| e.specifier == "@root")
            .unwrap();
        assert!(
            resolve_edge_targets_with_root("packages/app", edge_root, &scan_pt, Some(&canon_root))
                .contains(&WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: String::new(),
                    via: EdgeResolutionVia::TsconfigPath,
                }),
            "absolute paths target equal to workspace root must normalize to empty string"
        );

        // No-workspace-root escaping relative `baseUrl` must fail closed.
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"../outside","paths":{"@out/*":["./*"],"@deep/*":["../../../*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@out/x';\nimport '@deep/secret';\nimport 'x';\n",
        )
        .unwrap();
        let scan_no_root = scan_member_edges_checked(&root.join("packages/app")).unwrap();
        for edge in &scan_no_root.files[0].edges {
            let resolved = resolve_edge_targets("packages/app", edge, &scan_no_root);
            assert!(
                resolved
                    .iter()
                    .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
                "no-workspace-root escaping baseUrl must escape for {}: {resolved:?}",
                edge.specifier
            );
            assert!(
                !resolved
                    .iter()
                    .any(|t| matches!(t, WorkspaceEdgeTarget::WorkspacePath { .. })),
                "no-workspace-root escaping baseUrl must never forge WorkspacePath for {}: {resolved:?}",
                edge.specifier
            );
        }

        // Protocol `baseUrl` must emit EscapesWorkspace for both `paths` and bare `baseUrl`.
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"file:///etc","paths":{"@p/*":["./*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@p/passwd';\nimport 'passwd';\n",
        )
        .unwrap();
        let scan_proto = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        for edge in &scan_proto.files[0].edges {
            let resolved = resolve_edge_targets_with_root(
                "packages/app",
                edge,
                &scan_proto,
                Some(&canon_root),
            );
            assert!(
                resolved
                    .iter()
                    .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
                "protocol baseUrl must escape for {}: {resolved:?}",
                edge.specifier
            );
        }

        // Colon-named relative `baseUrl` (`x:y/src`) resolves inside member for both `paths` and bare `baseUrl`.
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"x:y/src","paths":{"@c/*":["./*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@c/foo';\nimport 'foo';\n",
        )
        .unwrap();
        let scan_colon_bu =
            scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        for (spec, via) in [
            ("@c/foo", EdgeResolutionVia::TsconfigPath),
            ("foo", EdgeResolutionVia::TsconfigBaseUrl),
        ] {
            let edge = scan_colon_bu.files[0]
                .edges
                .iter()
                .find(|e| e.specifier == spec)
                .unwrap();
            assert!(
                resolve_edge_targets_with_root(
                    "packages/app",
                    edge,
                    &scan_colon_bu,
                    Some(&canon_root),
                )
                .contains(&WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: "packages/app/x:y/src/foo".to_string(),
                    via,
                }),
                "colon relative baseUrl must anchor inside packages/app for {spec}"
            );
        }

        // `"exports": null` must yield `package_exports: None` (matching Node.js).
        std::fs::write(
            root.join("packages/app/package.json"),
            r#"{"name":"@acme/app","exports":null}"#,
        )
        .unwrap();
        let scan_null_exp =
            scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        assert!(scan_null_exp.package_exports.is_none());

        // Chained rewrites resolve across multiple hops.
        let chained = map_tsconfig_resolved_path(
            "a/c/x".to_string(),
            &[
                ("b/c".to_string(), Some("d".to_string())),
                ("a".to_string(), Some("b".to_string())),
            ],
        );
        assert_eq!(chained, Ok("d/x".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn tsconfig_matched_target_rewrites_handle_self_cycles_dangling_links_reentry_and_many_aliases()
    {
        let outer = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = outer.path().join("frontend");
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/lib/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/ui/src")).unwrap();
        std::fs::create_dir_all(outside.path().join("secret")).unwrap();
        let canon_root = root.canonicalize().unwrap();
        let opts = EdgeScanOptions {
            workspace_root: Some(&canon_root),
            member_rel_dir: "packages/app",
            allow_parallel: false,
            strict: true,
            stop_at_nested_packages: false,
            excluded_member_subdirs: &[],
            collect_symlinks: false,
        };

        // 1. Self-referential symlink + outward escape fails closed even across
        //    repeated self-hops, and >16 rewrite hops fail closed too.
        std::os::unix::fs::symlink(".", root.join("packages/app/self")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), root.join("packages/app/out"))
            .unwrap();
        assert!(
            map_tsconfig_resolved_path(
                "packages/app/self/self/self/out/passwd".to_string(),
                &[
                    (
                        "packages/app/self".to_string(),
                        Some("packages/app".to_string())
                    ),
                    ("packages/app/out".to_string(), None),
                ],
            )
            .is_err(),
            "repeated self-hops leading to an escape marker must fail closed"
        );
        let deep_self = format!("packages/app/{}x", "self/".repeat(20));
        assert!(
            map_tsconfig_resolved_path(
                deep_self,
                &[(
                    "packages/app/self".to_string(),
                    Some("packages/app".to_string())
                )],
            )
            .is_err(),
            "more than 16 rewrite hops must fail closed"
        );

        // 2. Dangling in-workspace symlink (`packages/ui/dist -> ../../out/ui`)
        //    stays lexical (not EscapesWorkspace), while outward symlink escapes.
        std::os::unix::fs::symlink("../../out/ui", root.join("packages/ui/dist")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret"),
            root.join("packages/ui/ext_dist"),
        )
        .unwrap();
        std::os::unix::fs::symlink("../lib/src", root.join("packages/app/shortcut")).unwrap();

        // 3. External relative `baseUrl` (`../../..`) whose target re-enters the
        //    workspace, absolute & file:// targets under an escaping `baseUrl`,
        //    and >1,024 unused aliases with a real symlinked target past #1,024.
        let mut paths_entries: Vec<String> = (0..1_200)
            .map(|i| format!(r#""@unused-{i}/*":["./frontend/packages/unused-{i}/*"]"#))
            .collect();
        paths_entries.push(r#""@reenter/*":["./frontend/packages/lib/src/*"]"#.to_string());
        paths_entries.push(r#""@dangling/*":["./frontend/packages/ui/dist/*"]"#.to_string());
        paths_entries.push(r#""@outward/*":["./frontend/packages/ui/ext_dist/*"]"#.to_string());
        paths_entries
            .push(r#""@selfesc/*":["./frontend/packages/app/self/self/out/*"]"#.to_string());
        paths_entries.push(format!(
            r#""@abs/*":["{}/packages/app/shortcut/*"]"#,
            canon_root.display()
        ));
        paths_entries.push(format!(
            r#""@furl/*":["file://{}/packages/app/shortcut/*"]"#,
            canon_root.display()
        ));
        paths_entries.push(r#""@stillout/*":["./other-repo/src/*"]"#.to_string());
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            format!(
                r#"{{"compilerOptions":{{"baseUrl":"../../..","paths":{{{}}}}}}}"#,
                paths_entries.join(",")
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@reenter/k';\nimport '@dangling/btn';\nimport '@outward/btn';\nimport '@selfesc/p';\nimport '@abs/x';\nimport '@furl/y';\nimport '@stillout/z';\n",
        )
        .unwrap();

        let scan = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        let resolve = |spec: &str| {
            let edge = scan.files[0]
                .edges
                .iter()
                .find(|e| e.specifier == spec)
                .unwrap_or_else(|| panic!("missing edge {spec}"));
            resolve_edge_targets_with_root("packages/app", edge, &scan, Some(&canon_root))
        };

        assert!(
            resolve("@reenter/k").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/lib/src/k".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "external baseUrl re-entering workspace must resolve: {:?}",
            resolve("@reenter/k")
        );
        assert!(
            resolve("@dangling/btn").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/ui/dist/btn".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "dangling in-workspace symlink must preserve lexical path: {:?}",
            resolve("@dangling/btn")
        );
        assert!(
            resolve("@outward/btn").contains(&WorkspaceEdgeTarget::EscapesWorkspace {
                raw_specifier: "packages/ui/ext_dist/btn".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "outward symlink must emit EscapesWorkspace with lexical path: {:?}",
            resolve("@outward/btn")
        );
        assert!(
            resolve("@selfesc/p")
                .iter()
                .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
            "self-cycle leading to outward symlink must fail closed: {:?}",
            resolve("@selfesc/p")
        );
        assert!(
            resolve("@abs/x").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/lib/src/x".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "absolute target past 1,024 aliases under external baseUrl must map symlink: {:?}",
            resolve("@abs/x")
        );
        assert!(
            resolve("@furl/y").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/lib/src/y".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "file:// target past 1,024 aliases under external baseUrl must map symlink: {:?}",
            resolve("@furl/y")
        );
        assert!(
            resolve("@stillout/z")
                .iter()
                .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
            "target remaining outside workspace under external baseUrl must escape: {:?}",
            resolve("@stillout/z")
        );
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_check_resolves_parent_dirs_left_to_right_without_bypassing_outward_symlinks()
     {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/ui/src")).unwrap();
        std::fs::create_dir_all(root.join("out/versions/v1")).unwrap();
        std::fs::create_dir_all(root.join("out/ui")).unwrap();
        std::fs::create_dir_all(outside.path().join("sub")).unwrap();
        std::fs::create_dir_all(outside.path().join("secret")).unwrap();
        std::fs::write(
            outside.path().join("secret/leak.ts"),
            "export const leaked = 1;\n",
        )
        .unwrap();

        let canon_root = root.canonicalize().unwrap();
        // Outward symlink `ws/escape -> <outside>/sub`
        std::os::unix::fs::symlink(outside.path().join("sub"), root.join("escape")).unwrap();
        // Relative and absolute symlinks crossing `escape/..` must fail closed as EscapesWorkspace.
        std::os::unix::fs::symlink("../../escape/../secret", root.join("packages/ui/dist"))
            .unwrap();
        std::os::unix::fs::symlink(
            format!("{}/escape/../secret", canon_root.display()),
            root.join("packages/ui/abs_dist"),
        )
        .unwrap();
        // Genuine dangling in-workspace symlink crossing an in-workspace symlink `out/current -> versions/v1`
        // where `out/versions/ui` is missing (even though `out/ui` exists).
        std::os::unix::fs::symlink("versions/v1", root.join("out/current")).unwrap();
        std::os::unix::fs::symlink(
            "../../out/current/../ui",
            root.join("packages/ui/dangling_ok"),
        )
        .unwrap();

        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@rel/*":["../ui/dist/*"],"@abs/*":["../ui/abs_dist/*"],"@ok/*":["../ui/dangling_ok/*"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@rel/leak';\nimport '@abs/leak';\nimport '@ok/btn';\n",
        )
        .unwrap();

        let opts = EdgeScanOptions {
            workspace_root: Some(&canon_root),
            member_rel_dir: "packages/app",
            allow_parallel: false,
            strict: true,
            stop_at_nested_packages: false,
            excluded_member_subdirs: &[],
            collect_symlinks: false,
        };
        let scan = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        let resolve = |spec: &str| {
            let edge = scan.files[0]
                .edges
                .iter()
                .find(|e| e.specifier == spec)
                .unwrap();
            resolve_edge_targets_with_root("packages/app", edge, &scan, Some(&canon_root))
        };

        assert!(
            resolve("@rel/leak")
                .iter()
                .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
            "relative symlink crossing outward escape/.. must emit EscapesWorkspace: {:?}",
            resolve("@rel/leak")
        );
        assert!(
            resolve("@abs/leak")
                .iter()
                .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
            "absolute symlink crossing outward escape/.. must emit EscapesWorkspace: {:?}",
            resolve("@abs/leak")
        );
        assert!(
            resolve("@ok/btn").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/ui/dangling_ok/btn".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "dangling in-workspace symlink through out/current/.. must preserve lexical path: {:?}",
            resolve("@ok/btn")
        );
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_handles_unix_special_names_escaping_tails_and_unicode_case_leaves() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/ui/src")).unwrap();
        std::fs::write(
            root.join("packages/ui/src/button.ts"),
            "export const Btn = 1;\n",
        )
        .unwrap();
        std::fs::write(outside.path().join("secret.ts"), "export const s = 1;\n").unwrap();

        let canon_root = root.canonicalize().unwrap();
        // 1. Outward symlinks reached via Unix literal backslash and trailing space names.
        std::os::unix::fs::symlink(outside.path(), root.join(r"esc\dir")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("esc_space ")).unwrap();
        std::os::unix::fs::symlink(
            r"../../esc\dir/secret.ts",
            root.join("packages/ui/bs_escape"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../../esc_space /secret.ts",
            root.join("packages/ui/sp_escape"),
        )
        .unwrap();
        // 2. Dangling symlink whose remaining unprobed tail escapes via `..`.
        std::os::unix::fs::symlink(
            "../../missing_dir/../../../outside",
            root.join("packages/ui/tail_escape"),
        )
        .unwrap();
        // 3. Absolute dangling symlink with harmless `.` in workspace root prefix.
        let dot_abs = format!(
            "{}/./{}/out/unbuilt",
            canon_root.parent().unwrap().display(),
            canon_root.file_name().unwrap().to_str().unwrap()
        );
        std::os::unix::fs::symlink(&dot_abs, root.join("packages/ui/dot_dangling")).unwrap();
        // 4. Unicode case / NFD-NFC leaf symlink (on macOS APFS case-insensitive/NFD-normalizing).
        std::os::unix::fs::symlink("src/button.ts", root.join("packages/ui/\u{00C9}cran.ts"))
            .unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret.ts"),
            root.join("packages/ui/cafe\u{0301}.ts"),
        )
        .unwrap();

        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{
                "compilerOptions": {
                    "paths": {
                        "@bs/*": ["../ui/bs_escape/*"],
                        "@sp/*": ["../ui/sp_escape/*"],
                        "@tail/*": ["../ui/tail_escape/*"],
                        "@dot/*": ["../ui/dot_dangling/*"],
                        "@uni": ["../ui/\u00e9cran.ts"],
                        "@nfc": ["../ui/caf\u00e9.ts"]
                    }
                }
            }"#,
        )
        .unwrap();
        std::fs::write(
            root.join("packages/app/src/index.ts"),
            "import '@bs/x';\nimport '@sp/x';\nimport '@tail/x';\nimport '@dot/x';\nimport '@uni';\nimport '@nfc';\n",
        )
        .unwrap();

        let opts = EdgeScanOptions {
            workspace_root: Some(&canon_root),
            member_rel_dir: "packages/app",
            allow_parallel: false,
            strict: true,
            stop_at_nested_packages: false,
            excluded_member_subdirs: &[],
            collect_symlinks: false,
        };
        let scan = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        let resolve = |spec: &str| {
            let edge = scan.files[0]
                .edges
                .iter()
                .find(|e| e.specifier == spec)
                .unwrap();
            resolve_edge_targets_with_root("packages/app", edge, &scan, Some(&canon_root))
        };

        assert!(
            resolve("@bs/x")
                .iter()
                .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
            "backslash symlink component escaping workspace must emit EscapesWorkspace: {:?}",
            resolve("@bs/x")
        );
        assert!(
            resolve("@sp/x")
                .iter()
                .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
            "trailing-space symlink component escaping workspace must emit EscapesWorkspace: {:?}",
            resolve("@sp/x")
        );
        assert!(
            resolve("@tail/x")
                .iter()
                .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
            "dangling symlink with escaping remaining tail must emit EscapesWorkspace: {:?}",
            resolve("@tail/x")
        );
        assert!(
            resolve("@dot/x").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/ui/dot_dangling/x".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "absolute dangling symlink with harmless `.` in ws_root prefix must stay in-workspace: {:?}",
            resolve("@dot/x")
        );
        #[cfg(target_os = "macos")]
        {
            if root
                .join("packages/ui/\u{00e9}cran.ts")
                .symlink_metadata()
                .is_ok()
            {
                assert!(
                    resolve("@uni").contains(&WorkspaceEdgeTarget::WorkspacePath {
                        workspace_rel_path: "packages/ui/src/button.ts".to_string(),
                        via: EdgeResolutionVia::TsconfigPath,
                    }),
                    "Unicode case-folded leaf symlink must map on case-insensitive macOS: {:?}",
                    resolve("@uni")
                );
            }
            if root
                .join("packages/ui/caf\u{00e9}.ts")
                .symlink_metadata()
                .is_ok()
            {
                assert!(
                    resolve("@nfc")
                        .iter()
                        .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
                    "NFD/NFC-equivalent outward leaf symlink must emit EscapesWorkspace on macOS: {:?}",
                    resolve("@nfc")
                );
            }
        }
        // Dangling symlink stepping back above a missing component into an existing
        // outward symlink must fail closed, and root `/` prefix stripping works.
        std::os::unix::fs::symlink(
            "../../missing_dir/../esc_space /secret.ts",
            root.join("packages/ui/step_back_escape"),
        )
        .unwrap();
        assert!(!is_dangling_in_workspace_symlink(
            &canon_root.join("packages/ui/step_back_escape"),
            &canon_root
        ));
        assert_eq!(
            strip_ws_root_preserving_raw_tail(Path::new("/build/out"), Path::new("/")),
            Some(vec![OsString::from("build"), OsString::from("out")])
        );
        assert_eq!(
            strip_ws_root_preserving_raw_tail(
                Path::new("/Users/other/build"),
                Path::new("/private")
            ),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn dense_regular_file_leaf_cache_preserves_symlinks_and_memoizes_case_variant_rewrites() {
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = ws.path();
        std::fs::create_dir_all(root.join("packages/app/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/ui/src")).unwrap();
        std::fs::create_dir_all(root.join("packages/ui/real")).unwrap();
        std::fs::write(
            root.join("packages/ui/real/inward.ts"),
            "export const inward = 1;\n",
        )
        .unwrap();
        std::fs::write(outside.path().join("leak.ts"), "export const leak = 1;\n").unwrap();

        // Populate >32 regular files so `ExactRegularFilesCache` transitions to `Loaded`
        // on macOS/Windows, alongside a case-variant file, inward symlink, and outward symlink.
        let mut imports = String::new();
        for i in 0..45 {
            std::fs::write(
                root.join(format!("packages/ui/src/mod_{i:02}.js")),
                format!("export const m{i} = {i};\n"),
            )
            .unwrap();
            imports.push_str(&format!("import '@ui/mod_{i:02}.js';\n"));
        }
        std::fs::write(
            root.join("packages/ui/src/Model.ts"),
            "export const Model = 1;\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../real/inward.ts", root.join("packages/ui/src/in_link.ts"))
            .unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("leak.ts"),
            root.join("packages/ui/src/out_link.ts"),
        )
        .unwrap();

        imports.push_str("import '@ui/in_link.ts';\nimport '@ui/out_link.ts';\n");
        for i in 0..10 {
            imports.push_str(&format!("import '@types/item_{i}';\n"));
        }
        std::fs::write(
            root.join("packages/app/tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@ui/*":["../ui/src/*"],"@types/*":["../ui/src/model.ts"]}}}"#,
        )
        .unwrap();
        std::fs::write(root.join("packages/app/src/index.ts"), imports).unwrap();

        let canon_root = root.canonicalize().unwrap();
        let opts = EdgeScanOptions {
            workspace_root: Some(&canon_root),
            member_rel_dir: "packages/app",
            allow_parallel: false,
            strict: true,
            stop_at_nested_packages: false,
            excluded_member_subdirs: &[],
            collect_symlinks: false,
        };
        let scan = scan_member_edges_with_options(&root.join("packages/app"), &opts).unwrap();
        let resolve = |spec: &str| {
            let edge = scan.files[0]
                .edges
                .iter()
                .find(|e| e.specifier == spec)
                .unwrap();
            resolve_edge_targets_with_root("packages/app", edge, &scan, Some(&canon_root))
        };

        assert!(
            resolve("@ui/mod_40.js").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/ui/src/mod_40.js".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            })
        );
        assert!(
            resolve("@ui/in_link.ts").contains(&WorkspaceEdgeTarget::WorkspacePath {
                workspace_rel_path: "packages/ui/real/inward.ts".to_string(),
                via: EdgeResolutionVia::TsconfigPath,
            }),
            "inward symlink leaf must still map after dense cache loads: {:?}",
            resolve("@ui/in_link.ts")
        );
        assert!(
            resolve("@ui/out_link.ts")
                .iter()
                .any(|t| matches!(t, WorkspaceEdgeTarget::EscapesWorkspace { .. })),
            "outward symlink leaf must still escape after dense cache loads: {:?}",
            resolve("@ui/out_link.ts")
        );
        if root
            .join("packages/ui/src/model.ts")
            .symlink_metadata()
            .is_ok()
        {
            assert!(
                resolve("@types/item_5").contains(&WorkspaceEdgeTarget::WorkspacePath {
                    workspace_rel_path: "packages/ui/src/Model.ts".to_string(),
                    via: EdgeResolutionVia::TsconfigPath,
                }),
                "case-variant regular-file leaf must still map after dense cache loads: {:?}",
                resolve("@types/item_5")
            );
        }
    }

    #[test]
    fn tsconfig_rewrite_index_bounds_deep_path_probes_and_caps_base_url_fallback() {
        let rewrites = vec![("packages/ui/dist".to_string(), Some("out/ui".to_string()))];
        let index = TsconfigAnchorRewriteIndex::from_rewrites(&rewrites).unwrap();
        assert_eq!(index.max_depth, 3);

        let mut deep = "packages/ui/dist".to_string();
        for _ in 0..4_000 {
            deep.push_str("/a");
        }
        let (mapped, lex) =
            map_tsconfig_resolved_path_indexed(deep.clone(), &rewrites, Some(&index)).unwrap();
        assert!(mapped.starts_with("out/ui/a/a"));
        assert_eq!(lex.as_deref(), Some(deep.as_str()));

        // Exact 4,096-byte specifier under `baseUrl: "."` stays within the cap,
        // while oversized specifiers are rejected.
        let exact_spec = "a".repeat(MAX_EXPANDED_SPECIFIER_BYTES);
        let dot_base = ("packages/app".to_string(), ".".to_string());
        assert_eq!(
            resolve_tsconfig_alias(&exact_spec, &[], Some(&dot_base)).len(),
            1
        );
        let huge_spec = "a/".repeat(MAX_EXPANDED_SPECIFIER_BYTES / 2 + 8);
        let base = ("packages/app".to_string(), "src".to_string());
        assert!(resolve_tsconfig_alias(&huge_spec, &[], Some(&base)).is_empty());
    }
}
