//! LPM-Native Intelligence: features only possible because we own both client and registry.
//!
//! - **Phantom dependency detection**: Scan source code for imports, cross-reference
//!   against declared deps. Warn about undeclared transitive deps.
//! - **Install-time import verification**: After linking, verify all imports in source
//!   code resolve to installed packages. Catch missing deps before runtime.
//! - **Quality/security warnings**: Surface registry-side analysis during install.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use cap_fs_ext::OpenOptionsExt as _;
use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, OpenOptions};
use dashmap::DashMap;
use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::{
    ArrowFunctionExpression, AssignmentExpression, AssignmentTarget, BindingPattern,
    BlockStatement, CallExpression, CatchClause, Expression, ForInStatement, ForOfStatement,
    ForStatement, FormalParameters, Function, ImportDeclaration, ImportDeclarationSpecifier,
    ImportExpression, ObjectExpression, ObjectPropertyKind, PropertyKey, TSImportEqualsDeclaration,
    TSImportType, TSModuleReference, VariableDeclaration, VariableDeclarationKind,
};
use oxc_ast_visit::Visit;
use oxc_ast_visit::walk::{
    walk_arrow_function_expression, walk_assignment_expression, walk_block_statement,
    walk_call_expression, walk_catch_clause, walk_expression, walk_for_in_statement,
    walk_for_of_statement, walk_for_statement, walk_function, walk_import_declaration,
    walk_import_expression, walk_jsx_member_expression, walk_object_expression, walk_statement,
    walk_ts_import_equals_declaration, walk_ts_import_type, walk_ts_type, walk_ts_type_name,
    walk_variable_declarator,
};
use oxc_parser::{ParseOptions, Parser};
use oxc_span::SourceType;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::panic::AssertUnwindSafe;

// ─── Source Scanner ────────────────────────────────────────────────

/// An import found in source code.
#[derive(Debug, Clone)]
pub struct SourceImport {
    /// The import specifier (e.g., "react", "@types/node", "./utils")
    pub specifier: String,
    /// The file that contains this import
    pub file: Arc<Path>,
    /// Line number (1-based)
    pub line: usize,
    /// The package name extracted from the specifier (bare specifier only)
    pub package_name: Option<String>,
    /// Whether this is a TypeScript reference to a type provider.
    pub type_reference: bool,
    /// Whether this is a TypeScript type-only import (`import type ...`,
    /// `export type ...`, `import("x").T`, or `import type x = require("x")`).
    pub type_only: bool,
    /// Whether this entry is a runtime plugin hint (e.g. Pino transport or Express view engine)
    /// that marks declared dependencies as used without claiming phantom imports.
    pub plugin_hint: bool,
}

/// Scan all source files in a project for import/require statements.
///
/// Returns all external package imports. Path-relative specifiers
/// (`./foo`, `/abs/path`) and user-declared bundler/TS path aliases
/// (e.g., `@/components`, `~/lib`, anything in `tsconfig.json` `paths`
/// or `lpm.config.json` `importAlias`) are skipped — those resolve to
/// local source files, not packages.
///
/// **Nested-package boundaries are opaque.** Descent stops at any
/// subdirectory containing its own `package.json` — that directory is
/// its own package and its imports are checked against its own manifest,
/// not the parent's.
///
/// Callers that need to distinguish incomplete analysis from an empty scan
/// must use [`scan_source_imports_checked`].
///
/// Target: < 100ms for a typical project (~500 source files).
pub fn scan_source_imports(project_dir: &Path) -> Vec<SourceImport> {
    scan_source_imports_checked(project_dir).unwrap_or_default()
}

pub fn scan_source_imports_cancellable(
    project_dir: &Path,
    cancel: &std::sync::atomic::AtomicBool,
) -> Vec<SourceImport> {
    scan_source_imports_with_options(
        project_dir,
        SourceScanLimits::default(),
        SourceScanOptions {
            cancel: Some(cancel),
            ..SourceScanOptions::default()
        },
    )
    .map(|(imports, _)| imports)
    .unwrap_or_default()
}

pub(crate) const SOURCE_SCAN_MAX_FILES: usize = 10_000;
pub const SOURCE_SCAN_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub(crate) const SOURCE_SCAN_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const SOURCE_SCAN_MAX_DEPTH: usize = 64;
pub(crate) const SOURCE_SCAN_MAX_IMPORTS: usize = 100_000;
pub(crate) const SOURCE_SCAN_MAX_ENTRIES: usize = 100_000;

pub(crate) const SOURCE_SCAN_PARALLEL_THRESHOLD: usize = 8;
pub(crate) const SOURCE_SCAN_BATCH_MAX_FILES: usize = 256;
pub(crate) const SOURCE_SCAN_BATCH_MAX_DIRS: usize = 32;
pub(crate) const SOURCE_SCAN_BATCH_MAX_BYTES: u64 = 8 * 1024 * 1024;
const SOURCE_SCAN_MAX_WORKERS: usize = 8;
const SOURCE_IMPORT_CACHE_MAGIC: &[u8; 8] = b"LPMSIC06";
pub(crate) const SOURCE_IMPORT_SCANNER_VERSION: &str = match option_env!("LPM_BUILD_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};
pub(crate) const SOURCE_IMPORT_CACHE_MAX_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const SOURCE_IMPORT_CACHE_MAX_ENTRIES: usize = 20_000;
pub(crate) const SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE: usize = 10_000;
pub(crate) const SOURCE_IMPORT_RACILY_CLEAN_NANOS: i128 = 2_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SourceFileStamp {
    pub(crate) size: u64,
    pub(crate) mtime_secs: i64,
    pub(crate) mtime_nanos: u32,
    pub(crate) ctime_secs: i64,
    pub(crate) ctime_nanos: u32,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

impl SourceFileStamp {
    #[cfg(not(windows))]
    pub(crate) fn from_cap_metadata(meta: &cap_std::fs::Metadata) -> Option<Self> {
        let modified = meta.modified().ok()?.into_std();
        let (mtime_secs, mtime_nanos) = system_time_parts(modified)?;
        #[cfg(unix)]
        let (ctime_secs, ctime_nanos, dev, ino) = {
            use cap_std::fs::MetadataExt as _;
            (
                meta.ctime(),
                u32::try_from(meta.ctime_nsec()).unwrap_or(0),
                meta.dev(),
                meta.ino(),
            )
        };
        #[cfg(not(unix))]
        let (ctime_secs, ctime_nanos, dev, ino) = (0, 0, 0, 0);
        Some(Self {
            size: meta.len(),
            mtime_secs,
            mtime_nanos,
            ctime_secs,
            ctime_nanos,
            dev,
            ino,
        })
    }

    #[cfg(windows)]
    pub(crate) fn from_windows_stamp(stamp: lpm_common::WindowsFileStamp) -> Option<Self> {
        let mtime_secs = i64::try_from(stamp.mtime_ns / 1_000_000_000).ok()?;
        let mtime_nanos = (stamp.mtime_ns % 1_000_000_000) as u32;
        let ctime_secs = i64::try_from(stamp.ctime_ns / 1_000_000_000).ok()?;
        let ctime_nanos = (stamp.ctime_ns % 1_000_000_000) as u32;
        let ino = (stamp.identity.file_id as u64) ^ ((stamp.identity.file_id >> 64) as u64);
        Some(Self {
            size: stamp.len,
            mtime_secs,
            mtime_nanos,
            ctime_secs,
            ctime_nanos,
            dev: stamp.identity.volume,
            ino,
        })
    }

    pub(crate) fn from_dir_entry(
        directory: &Dir,
        file_name: &OsStr,
        meta: &cap_std::fs::Metadata,
    ) -> Option<Self> {
        #[cfg(windows)]
        {
            let _ = meta;
            lpm_common::windows_regular_file_stamp_from_cap_dir(directory, file_name)
                .and_then(Self::from_windows_stamp)
        }
        #[cfg(not(windows))]
        {
            let _ = (directory, file_name);
            Self::from_cap_metadata(meta)
        }
    }

    pub(crate) fn is_racily_clean_safe(&self, now_nanos: i128) -> bool {
        let mtime_ns = i128::from(self.mtime_secs) * 1_000_000_000 + i128::from(self.mtime_nanos);
        let latest = if self.ctime_secs != 0 || self.ctime_nanos != 0 {
            let ctime_ns =
                i128::from(self.ctime_secs) * 1_000_000_000 + i128::from(self.ctime_nanos);
            mtime_ns.max(ctime_ns)
        } else {
            mtime_ns
        };
        now_nanos.saturating_sub(latest) >= SOURCE_IMPORT_RACILY_CLEAN_NANOS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum CachedImportKind {
    Runtime = 0,
    TypeOnly = 1,
    TypeReference = 2,
    RuntimePluginHint = 3,
    StaticTypeOnly = 4,
}

impl CachedImportKind {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Runtime),
            1 => Some(Self::TypeOnly),
            2 => Some(Self::TypeReference),
            3 => Some(Self::RuntimePluginHint),
            4 => Some(Self::StaticTypeOnly),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedRawImport {
    line: u32,
    specifier: String,
    kind: CachedImportKind,
}

#[derive(Debug, Clone)]
struct CachedFileEntry {
    stamp: SourceFileStamp,
    opened_bytes: u64,
    content_bytes: u64,
    includes_declarations: bool,
    imports: Vec<CachedRawImport>,
}

struct SourceImportCache {
    path: PathBuf,
    entries: HashMap<String, CachedFileEntry>,
    dirty: bool,
}

impl SourceImportCache {
    fn open_for_project(project_dir: &Path) -> Option<Self> {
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
            std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
        let mut hasher = Sha256::new();
        hasher.update(canonical.to_string_lossy().as_bytes());
        let key = hex::encode(hasher.finalize());
        let path = root
            .cache_root()
            .join("source-imports")
            .join(format!("{key}.bin"));
        Some(Self::load_at(path))
    }

    fn load_at(path: PathBuf) -> Self {
        let entries = lpm_common::read_file_capped(&path, SOURCE_IMPORT_CACHE_MAX_BYTES)
            .ok()
            .and_then(|bytes| decode_source_import_cache(&bytes))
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
        let encoded = encode_source_import_cache(&self.entries);
        let _ = lpm_common::write_file_atomic_with_options(
            &self.path,
            encoded,
            lpm_common::AtomicWriteOptions::new().owner_only(),
        );
    }
}

#[cfg(not(windows))]
fn system_time_parts(time: SystemTime) -> Option<(i64, u32)> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos())),
        Err(err) => {
            let dur = err.duration();
            let secs = i64::try_from(dur.as_secs()).ok()?;
            if dur.subsec_nanos() == 0 {
                Some((-secs, 0))
            } else {
                Some((-secs - 1, 1_000_000_000 - dur.subsec_nanos()))
            }
        }
    }
}

pub(crate) fn now_unix_nanos() -> i128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        i128::from(d.as_secs()) * 1_000_000_000 + i128::from(d.subsec_nanos())
    })
}

fn encode_source_import_cache(entries: &HashMap<String, CachedFileEntry>) -> Vec<u8> {
    encode_source_import_cache_with_limit(entries, SOURCE_IMPORT_CACHE_MAX_BYTES as usize)
}

fn encode_source_import_cache_with_limit(
    entries: &HashMap<String, CachedFileEntry>,
    max_bytes: usize,
) -> Vec<u8> {
    let ver_bytes = SOURCE_IMPORT_SCANNER_VERSION.as_bytes();
    let ver_len = u16::try_from(ver_bytes.len()).unwrap_or(0);
    let header_len = SOURCE_IMPORT_CACHE_MAGIC.len() + 2 + usize::from(ver_len) + 4;
    let mut out = Vec::with_capacity(
        entries
            .len()
            .saturating_mul(96)
            .saturating_add(header_len)
            .min(max_bytes),
    );
    out.extend_from_slice(SOURCE_IMPORT_CACHE_MAGIC);
    out.extend_from_slice(&ver_len.to_le_bytes());
    out.extend_from_slice(&ver_bytes[..usize::from(ver_len)]);
    let count_offset = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());

    let mut written_count = 0u32;
    for (rel_path, entry) in entries.iter().take(SOURCE_IMPORT_CACHE_MAX_ENTRIES) {
        let Ok(path_len) = u32::try_from(rel_path.len()) else {
            continue;
        };
        let imp_count = entry
            .imports
            .len()
            .min(SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE);
        let Ok(imp_count_u32) = u32::try_from(imp_count) else {
            continue;
        };
        // Exact serialized size for this entry so the writer never produces
        // a file exceeding `max_bytes` (which `load_at` would reject).
        let mut entry_bytes = 4usize
            .saturating_add(rel_path.len())
            .saturating_add(8 + 8 + 4 + 8 + 4 + 8 + 8 + 8 + 8 + 1 + 4);
        for imp in entry.imports.iter().take(imp_count) {
            entry_bytes = entry_bytes
                .saturating_add(4 + 1 + 4)
                .saturating_add(imp.specifier.len());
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
        out.push(u8::from(entry.includes_declarations));
        out.extend_from_slice(&imp_count_u32.to_le_bytes());
        for imp in entry.imports.iter().take(imp_count) {
            out.extend_from_slice(&imp.line.to_le_bytes());
            out.push(imp.kind as u8);
            let spec_len = u32::try_from(imp.specifier.len()).unwrap_or(0);
            out.extend_from_slice(&spec_len.to_le_bytes());
            out.extend_from_slice(imp.specifier.as_bytes());
        }
        written_count += 1;
    }
    out[count_offset..count_offset + 4].copy_from_slice(&written_count.to_le_bytes());
    out
}

fn decode_source_import_cache(bytes: &[u8]) -> Option<HashMap<String, CachedFileEntry>> {
    if bytes.len() < 14 || &bytes[..8] != SOURCE_IMPORT_CACHE_MAGIC {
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
    let ver_bytes = take(&mut pos, ver_len)?;
    if ver_bytes != SOURCE_IMPORT_SCANNER_VERSION.as_bytes() {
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
        let includes_declarations = *take(&mut pos, 1)?.first()? != 0;
        let imp_count = usize::try_from(read_u32(&mut pos)?).ok()?;
        if imp_count > SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE {
            return None;
        }
        let mut imports = Vec::with_capacity(imp_count);
        for _ in 0..imp_count {
            let line = read_u32(&mut pos)?;
            let kind = CachedImportKind::from_byte(*take(&mut pos, 1)?.first()?)?;
            let spec_len = usize::try_from(read_u32(&mut pos)?).ok()?;
            let specifier = std::str::from_utf8(take(&mut pos, spec_len)?)
                .ok()?
                .to_owned();
            imports.push(CachedRawImport {
                line,
                specifier,
                kind,
            });
        }
        entries.insert(
            rel_path,
            CachedFileEntry {
                stamp,
                opened_bytes,
                content_bytes,
                includes_declarations,
                imports,
            },
        );
    }
    if pos != bytes.len() {
        return None;
    }
    Some(entries)
}

const SOURCE_SCAN_WORKER_STACK_BYTES: usize = 8 * 1024 * 1024;
const OXC_STACK_RED_ZONE: usize = 256 * 1024;
pub(crate) const OXC_UNWIND_BELOW_FLOOR: usize = 64 * 1024;
const PARSE_SPECULATION_PER_BYTE: u64 = 2;
const PARSE_SPECULATION_FLOOR: u64 = 64 * 1024;

pub(crate) struct VisitorStackExhausted;

#[inline]
pub(crate) fn stack_address() -> usize {
    let marker = 0u8;
    (&raw const marker).addr()
}

pub(crate) fn current_oxc_stack_floor() -> Option<usize> {
    let remaining = stacker::remaining_stack()?;
    (remaining > 2 * OXC_STACK_RED_ZONE)
        .then(|| stack_address().saturating_sub(remaining) + OXC_STACK_RED_ZONE)
}

/// Run `op` with a guaranteed safe OXC stack floor. On stacks whose reported
/// remaining space is below `2 * OXC_STACK_RED_ZONE` (notably musl's main
/// thread where `pthread_getattr_np` reports only currently mapped pages),
/// switches onto an 8 MiB `stacker::grow` segment before failing closed.
pub(crate) fn with_oxc_stack_floor<R>(op: impl FnOnce(Option<usize>) -> R) -> R {
    if let Some(floor) = current_oxc_stack_floor() {
        op(Some(floor))
    } else {
        stacker::grow(SOURCE_SCAN_WORKER_STACK_BYTES, || {
            op(current_oxc_stack_floor())
        })
    }
}

#[inline]
pub(crate) fn parse_speculation_budget(source: &str) -> u64 {
    (source.len() as u64)
        .saturating_mul(PARSE_SPECULATION_PER_BYTE)
        .max(PARSE_SPECULATION_FLOOR)
}

pub(crate) fn source_scan_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads =
            lpm_common::resources::effective_cpu_count().clamp(1, SOURCE_SCAN_MAX_WORKERS);
        if threads <= 1 {
            return None;
        }
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .stack_size(SOURCE_SCAN_WORKER_STACK_BYTES)
            .thread_name(|index| format!("lpm-src-scan-{index}"))
            .build()
            .ok()
    })
    .as_ref()
}

#[derive(Clone, Copy)]
struct SourceScanLimits {
    max_files: usize,
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_depth: usize,
    max_imports: usize,
    max_entries: usize,
}

impl Default for SourceScanLimits {
    fn default() -> Self {
        Self {
            max_files: SOURCE_SCAN_MAX_FILES,
            max_file_bytes: SOURCE_SCAN_MAX_FILE_BYTES,
            max_total_bytes: SOURCE_SCAN_MAX_TOTAL_BYTES,
            max_depth: SOURCE_SCAN_MAX_DEPTH,
            max_imports: SOURCE_SCAN_MAX_IMPORTS,
            max_entries: SOURCE_SCAN_MAX_ENTRIES,
        }
    }
}

/// Scan source imports and fail if traversal, parsing, or a safety budget
/// prevents a complete result.
pub fn scan_source_imports_checked(project_dir: &Path) -> io::Result<Vec<SourceImport>> {
    scan_source_imports_with_limits(project_dir, SourceScanLimits::default())
}

/// Scan dependency usage throughout one package, including type declarations.
/// Returns both the discovered imports and the raw `tsconfig.json` content if
/// present so callers avoid re-reading `tsconfig.json` from disk.
///
/// With `unparsed`, a file whose syntax the parser rejects is added to it
/// instead of failing the scan, and contributes no imports.
pub fn scan_dependency_imports_checked(
    project_dir: &Path,
    skip_path: Option<SourcePathFilter<'_>>,
    entrypoints: &[String],
    unparsed: Option<&std::sync::Mutex<Vec<PathBuf>>>,
) -> io::Result<(Vec<SourceImport>, Option<String>)> {
    scan_dependency_imports_checked_with_script_files(
        project_dir,
        skip_path,
        entrypoints,
        &[],
        unparsed,
    )
}

/// Like [`scan_dependency_imports_checked`], and additionally scans exact
/// `script_files` paths (such as `build/b.mjs` or `dist/server.js` referenced
/// by `package.json > scripts`) without recursing into sibling generated files
/// under `build/` or `dist/`, and gracefully skips any script-referenced file
/// that exceeds the per-file byte cap (such as a >2 MiB bundle).
pub fn scan_dependency_imports_checked_with_script_files(
    project_dir: &Path,
    skip_path: Option<SourcePathFilter<'_>>,
    entrypoints: &[String],
    script_files: &[String],
    unparsed: Option<&std::sync::Mutex<Vec<PathBuf>>>,
) -> io::Result<(Vec<SourceImport>, Option<String>)> {
    scan_source_imports_with_options(
        project_dir,
        SourceScanLimits::default(),
        SourceScanOptions {
            all_sources: true,
            include_declarations: true,
            skip_path,
            entrypoints,
            extra_script_files: script_files,
            allow_parallel: true,
            cancel: None,
            unparsed,
        },
    )
}

pub type SourcePathFilter<'a> = &'a dyn Fn(&Path, bool) -> bool;

struct SourceScanOptions<'a> {
    all_sources: bool,
    include_declarations: bool,
    skip_path: Option<SourcePathFilter<'a>>,
    entrypoints: &'a [String],
    extra_script_files: &'a [String],
    allow_parallel: bool,
    cancel: Option<&'a std::sync::atomic::AtomicBool>,
    unparsed: Option<&'a std::sync::Mutex<Vec<PathBuf>>>,
}

/// A source file's syntax the parser rejected.
#[derive(Debug)]
struct SourceSyntaxError(String);

impl std::fmt::Display for SourceSyntaxError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for SourceSyntaxError {}

impl Default for SourceScanOptions<'_> {
    fn default() -> Self {
        Self {
            all_sources: false,
            include_declarations: false,
            skip_path: None,
            entrypoints: &[],
            extra_script_files: &[],
            allow_parallel: true,
            cancel: None,
            unparsed: None,
        }
    }
}

fn scan_source_imports_with_limits(
    project_dir: &Path,
    limits: SourceScanLimits,
) -> io::Result<Vec<SourceImport>> {
    scan_source_imports_with_options(project_dir, limits, SourceScanOptions::default())
        .map(|(imports, _)| imports)
}

fn scan_source_imports_with_options(
    project_dir: &Path,
    limits: SourceScanLimits,
    options: SourceScanOptions<'_>,
) -> io::Result<(Vec<SourceImport>, Option<String>)> {
    scan_source_imports_with_options_and_hook(project_dir, limits, options, || {})
}

fn scan_source_imports_with_options_and_hook(
    project_dir: &Path,
    limits: SourceScanLimits,
    options: SourceScanOptions<'_>,
    after_project_open: impl FnOnce(),
) -> io::Result<(Vec<SourceImport>, Option<String>)> {
    let cache = SourceImportCache::open_for_project(project_dir);
    let (imports, tsconfig_text, _parsed_count) = scan_source_imports_with_cache(
        project_dir,
        limits,
        options,
        cache,
        now_unix_nanos(),
        after_project_open,
    )?;
    Ok((imports, tsconfig_text))
}

fn scan_source_imports_with_cache(
    project_dir: &Path,
    limits: SourceScanLimits,
    options: SourceScanOptions<'_>,
    mut cache: Option<SourceImportCache>,
    now_nanos: i128,
    after_project_open: impl FnOnce(),
) -> io::Result<(Vec<SourceImport>, Option<String>, usize)> {
    let project = Arc::new(
        Dir::open_ambient_dir(project_dir, cap_std::ambient_authority())
            .map_err(|source| scan_io_error("open project directory", project_dir, source))?,
    );
    after_project_open();
    let (aliases, tsconfig_text) = if options.include_declarations {
        ProjectAliases::load_checked_with_tsconfig_in_dir(&project, project_dir)?
    } else {
        (ProjectAliases::load_in_dir(&project, project_dir), None)
    };
    let track_visited = cache.is_some() && options.skip_path.is_none();
    let mut state = SourceScanState {
        project_dir,
        aliases: &aliases,
        limits,
        files: 0,
        total_bytes: 0,
        entries: 0,
        imports: Vec::with_capacity(128),
        pending: Vec::with_capacity(64),
        pending_cold: 0,
        pending_dirs: 0,
        pending_bytes: 0,
        batch_generation: 1,
        parser_allocator: Allocator::default(),
        options,
        cache: cache.as_mut(),
        visited_keys: track_visited.then(HashSet::new),
        scanned_output_files: HashSet::new(),
        now_nanos,
        parsed_files: 0,
    };

    let mut scanned_full_tree = false;
    let mut scanned_roots: Vec<&'static str> = Vec::new();
    let scan_result: io::Result<()> = (|| {
        if state.options.all_sources {
            scanned_full_tree = true;
            scan_dir(Arc::clone(&project), Path::new(""), true, 0, &mut state)?;
            scan_exact_script_files(&project, &mut state)?;
            flush_pending_files(&mut state)?;
            return Ok(());
        }
        let mut found_source_root = false;

        for candidate in ["src", "app", "pages", "components", "lib"] {
            if state.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "source scan cancelled",
                ));
            }
            let metadata = match project.symlink_metadata(candidate) {
                Ok(metadata) => metadata,
                Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(scan_io_error(
                        "inspect source directory",
                        &project_dir.join(candidate),
                        source,
                    ));
                }
            };
            if metadata.is_symlink() || !metadata.is_dir() {
                continue;
            }
            let directory = Arc::new(project.open_dir_nofollow(candidate).map_err(|source| {
                scan_io_error(
                    "open source directory without following links",
                    &project_dir.join(candidate),
                    source,
                )
            })?);
            found_source_root = true;
            scanned_roots.push(candidate);
            scan_dir(directory, Path::new(candidate), false, 0, &mut state)?;
        }

        if !found_source_root {
            scanned_full_tree = true;
            scan_dir(project, Path::new(""), true, 0, &mut state)?;
        }

        flush_pending_files(&mut state)?;
        Ok(())
    })();

    let include_declarations = state.options.include_declarations;
    let cancelled = state.is_cancelled();
    let parsed_files = state.parsed_files;
    let imports = std::mem::take(&mut state.imports);
    let visited_keys = state.visited_keys.take();
    drop(state);

    let scan_result = if cancelled && scan_result.is_ok() {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "source scan cancelled",
        ))
    } else {
        scan_result
    };

    match scan_result {
        Ok(()) => {
            if let (Some(cache), Some(visited)) = (cache.as_mut(), visited_keys.as_ref()) {
                let before = cache.entries.len();
                let is_decl_key = |k: &str| {
                    k.ends_with(".d.ts") || k.ends_with(".d.cts") || k.ends_with(".d.mts")
                };
                if scanned_full_tree {
                    cache.entries.retain(|k, _| {
                        visited.contains(k) || (!include_declarations && is_decl_key(k))
                    });
                } else {
                    cache.entries.retain(|k, _| {
                        let under_scanned_root = scanned_roots.iter().any(|root| {
                            k.strip_prefix(root)
                                .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'))
                        });
                        !under_scanned_root
                            || visited.contains(k)
                            || (!include_declarations && is_decl_key(k))
                    });
                }
                if cache.entries.len() != before {
                    cache.dirty = true;
                }
            }
            if let Some(cache) = cache {
                cache.save_if_dirty();
            }
            Ok((imports, tsconfig_text, parsed_files))
        }
        Err(err) => {
            if let Some(cache) = cache
                && !cancelled
            {
                cache.save_if_dirty();
            }
            Err(err)
        }
    }
}

struct PendingSourceFile {
    dir: Arc<Dir>,
    file_name: OsString,
    relative_path: PathBuf,
    display_path: PathBuf,
}

enum PendingBatchItem {
    Cold(PendingSourceFile),
    Cached(io::Result<ParsedSourceFile>),
}

struct ParsedSourceFile {
    relative_path: PathBuf,
    display_path: PathBuf,
    stamp: Option<SourceFileStamp>,
    opened_bytes: u64,
    content_bytes: u64,
    imports: Vec<SourceImport>,
    raw_imports: Vec<CachedRawImport>,
    raw_imports_overflowed: bool,
}

struct SourceScanState<'a> {
    project_dir: &'a Path,
    aliases: &'a ProjectAliases,
    limits: SourceScanLimits,
    files: usize,
    total_bytes: u64,
    entries: usize,
    imports: Vec<SourceImport>,
    pending: Vec<PendingBatchItem>,
    pending_cold: usize,
    pending_dirs: usize,
    pending_bytes: u64,
    batch_generation: u64,
    parser_allocator: Allocator,
    options: SourceScanOptions<'a>,
    cache: Option<&'a mut SourceImportCache>,
    visited_keys: Option<HashSet<String>>,
    scanned_output_files: HashSet<PathBuf>,
    now_nanos: i128,
    parsed_files: usize,
}

impl SourceScanState<'_> {
    #[inline]
    fn is_cancelled(&self) -> bool {
        self.options
            .cancel
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }
}

/// Whether the directory holds a package of its own. A `package.json` without
/// a name only sets how the files beside it load, such as their module type.
fn names_a_package(directory: &Dir) -> bool {
    let Ok(file) = directory.open("package.json") else {
        return directory.symlink_metadata("package.json").is_ok();
    };
    lpm_common::read_stream_capped(file, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).map_or(
        true,
        |content| {
            serde_json::from_slice::<serde_json::Value>(lpm_common::strip_utf8_bom_bytes(&content))
                .map_or(true, |manifest| manifest.get("name").is_some())
        },
    )
}

/// Extract relative script-referenced entrypoints under `build/` or `dist/`
/// from `package.json > scripts` values (for example `node build/b.mjs` ->
/// `"build/b.mjs"`), so source scanners inspect script-invoked build scripts
/// without scanning unreferenced generated output folders.
pub fn extract_script_entrypoints<'a>(scripts: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut entrypoints = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for command in scripts {
        for raw_token in command.split_whitespace() {
            let trimmed = raw_token.trim_matches(|ch: char| {
                matches!(
                    ch,
                    '"' | '\'' | '`' | ';' | '&' | '|' | ',' | '(' | ')' | '<' | '>'
                )
            });
            if trimmed.is_empty() {
                continue;
            }
            let candidates = match trimmed.split_once('=') {
                Some((_, rhs)) if !rhs.is_empty() => [Some(trimmed), Some(rhs)],
                _ => [Some(trimmed), None],
            };
            for candidate in candidates.into_iter().flatten() {
                let unquoted = candidate.trim_matches(|ch: char| matches!(ch, '"' | '\'' | '`'));
                let normalized = unquoted.replace('\\', "/");
                let rel = normalized.strip_prefix("./").unwrap_or(&normalized);
                if !is_script_output_dir_entrypoint(rel) {
                    continue;
                }
                if seen.insert(rel.to_owned()) {
                    entrypoints.push(rel.to_owned());
                }
            }
        }
    }

    entrypoints
}

fn is_script_output_dir_entrypoint(rel: &str) -> bool {
    let Some(rest) = rel
        .strip_prefix("build/")
        .or_else(|| rel.strip_prefix("dist/"))
    else {
        return false;
    };
    if rest.is_empty()
        || rel.contains("..")
        || rel.contains('*')
        || rel.contains('?')
        || rel.contains('[')
        || rel.contains('$')
    {
        return false;
    }
    let path = Path::new(rel);
    is_source_file(path, false)
}

/// Scan only the exact script-referenced relative file paths under `build/` or
/// `dist/` (such as `build/b.mjs` or `dist/server.js`) without recursing into
/// sibling files. Symlinks and missing files are skipped; oversized files
/// (> per-file byte limit) are recorded in `unparsed` when provided or fail
/// closed when `unparsed` is `None`.
fn scan_exact_script_files(project: &Arc<Dir>, state: &mut SourceScanState<'_>) -> io::Result<()> {
    static SKIP_INTERMEDIATE_DIRS: &[&str] = &["node_modules", ".git", ".lpm"];
    if state.options.extra_script_files.is_empty() {
        return Ok(());
    }
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for raw in state.options.extra_script_files {
        if state.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "source scan cancelled",
            ));
        }
        let rel = Path::new(raw);
        let mut components: Vec<&std::ffi::OsStr> = Vec::new();
        let mut valid = true;
        for comp in rel.components() {
            match comp {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(part) => components.push(part),
                _ => {
                    valid = false;
                    break;
                }
            }
        }
        if !valid || components.len() < 2 {
            continue;
        }
        if !components[0]
            .to_str()
            .is_some_and(|top| matches!(top, "build" | "dist"))
        {
            continue;
        }
        if components[1..components.len() - 1].iter().any(|segment| {
            segment.to_str().is_some_and(|s| {
                SKIP_INTERMEDIATE_DIRS
                    .iter()
                    .any(|skip| skip.eq_ignore_ascii_case(s))
            })
        }) {
            continue;
        }
        let normalized_rel: PathBuf = components.iter().collect();
        if !seen.insert(normalized_rel.clone()) {
            continue;
        }
        if !is_source_file(&normalized_rel, state.options.include_declarations) {
            continue;
        }
        if state.scanned_output_files.contains(&normalized_rel) {
            continue;
        }
        if state
            .options
            .skip_path
            .is_some_and(|skip| skip(&normalized_rel, false))
        {
            continue;
        }

        let mut dir = Arc::clone(project);
        let mut walked = PathBuf::new();
        let mut missing_or_skipped = false;
        for &part in &components[..components.len() - 1] {
            walked.push(part);
            if state
                .options
                .skip_path
                .is_some_and(|skip| skip(&walked, true))
            {
                missing_or_skipped = true;
                break;
            }
            let Ok(meta) = dir.symlink_metadata(part) else {
                missing_or_skipped = true;
                break;
            };
            if meta.is_symlink() || !meta.is_dir() {
                missing_or_skipped = true;
                break;
            }
            match dir.open_dir_nofollow(part) {
                Ok(child) => dir = Arc::new(child),
                Err(_) => {
                    missing_or_skipped = true;
                    break;
                }
            }
        }
        if missing_or_skipped {
            continue;
        }
        let leaf = components[components.len() - 1];
        let Ok(meta) = dir.symlink_metadata(leaf) else {
            continue;
        };
        if meta.is_symlink() || !meta.is_file() {
            continue;
        }
        let display_path = state.project_dir.join(&normalized_rel);
        if meta.len() > state.limits.max_file_bytes {
            if let Some(unparsed) = state.options.unparsed {
                unparsed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(normalized_rel);
                continue;
            }
            return Err(scan_limit_error(
                "per-file byte",
                state.limits.max_file_bytes,
                &display_path,
            ));
        }
        let mut dir_batch_gen = None;
        queue_source_file(
            &dir,
            leaf.to_os_string(),
            normalized_rel,
            display_path,
            &meta,
            &mut dir_batch_gen,
            state,
        )?;
    }
    Ok(())
}

const SCAN_DIR_SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".lpm",
    ".git",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "coverage",
    ".cache",
    "__pycache__",
    ".svn",
];

/// Recursively scan a directory for source files.
///
/// At the project root, its own `package.json` is the manifest being checked,
/// not a boundary. Nested packages are opaque unless a published entrypoint
/// explicitly points into them during dependency analysis.
fn scan_dir(
    directory: Arc<Dir>,
    relative_dir: &Path,
    is_project_root: bool,
    depth: usize,
    state: &mut SourceScanState<'_>,
) -> io::Result<()> {
    let skip_dirs = SCAN_DIR_SKIP_DIRS;

    if state.is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "source scan cancelled",
        ));
    }
    let display_dir = state.project_dir.join(relative_dir);
    let contains_entrypoint = state
        .options
        .entrypoints
        .iter()
        .any(|entry| Path::new(entry).starts_with(relative_dir));
    let check_nested_package = !is_project_root && !contains_entrypoint;
    if depth > state.limits.max_depth {
        if check_nested_package && names_a_package(&directory) {
            return Ok(());
        }
        return Err(scan_limit_error(
            "directory depth",
            state.limits.max_depth,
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
            if file_name == "package.json" && names_a_package(&directory) {
                return Ok(());
            }
            // On case-insensitive volumes (default macOS/Windows), `Package.json`
            // is also a nested package boundary; verify via `symlink_metadata`
            // only when a case-variant name actually appears.
            if file_name
                .to_str()
                .is_some_and(|s| s != "package.json" && s.eq_ignore_ascii_case("package.json"))
                && names_a_package(&directory)
            {
                return Ok(());
            }
        }
        if state
            .entries
            .checked_add(dir_entries.len().saturating_add(1))
            .is_none_or(|total| total > state.limits.max_entries)
        {
            if check_nested_package && names_a_package(&directory) {
                return Ok(());
            }
            return Err(scan_limit_error(
                "directory entry count",
                state.limits.max_entries,
                &display_dir,
            ));
        }
        dir_entries.push((file_name, entry.file_type().ok()));
    }
    state.entries = state
        .entries
        .checked_add(dir_entries.len())
        .ok_or_else(|| {
            scan_limit_error(
                "directory entry count",
                state.limits.max_entries,
                &display_dir,
            )
        })?;
    dir_entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let mut dir_batch_gen: Option<u64> = None;
    for (name, known_type) in dir_entries {
        if state.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "source scan cancelled",
            ));
        }
        let path = relative_dir.join(&name);
        if state.options.skip_path.is_none()
            && let Some(ft) = known_type
        {
            if ft.is_symlink() {
                continue;
            }
            if ft.is_file() && !is_source_file(&path, state.options.include_declarations) {
                continue;
            }
            if ft.is_dir() {
                let name_str = name.to_string_lossy();
                let published_output = matches!(name_str.as_ref(), "dist" | "build")
                    && state
                        .options
                        .entrypoints
                        .iter()
                        .any(|entry| Path::new(entry).starts_with(&path));
                if (skip_dirs.contains(&name_str.as_ref()) && !published_output)
                    || name_str.starts_with('.')
                {
                    continue;
                }
            }
        }
        let display_path = state.project_dir.join(&path);
        let metadata = match directory.symlink_metadata(&name) {
            Ok(meta) => meta,
            Err(source)
                if source.kind() == io::ErrorKind::NotFound && state.options.cancel.is_some() =>
            {
                continue;
            }
            Err(source) => {
                return Err(scan_io_error("inspect source entry", &display_path, source));
            }
        };

        if state
            .options
            .skip_path
            .is_some_and(|skip| skip(&path, metadata.is_dir()))
        {
            continue;
        }
        if metadata.is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            let name_str = name.to_string_lossy();
            let published_output = matches!(name_str.as_ref(), "dist" | "build")
                && state
                    .options
                    .entrypoints
                    .iter()
                    .any(|entry| Path::new(entry).starts_with(&path));
            if (skip_dirs.contains(&name_str.as_ref()) && !published_output)
                || name_str.starts_with('.')
            {
                continue;
            }
            let child = Arc::new(directory.open_dir_nofollow(&name).map_err(|source| {
                scan_io_error(
                    "open source directory without following links",
                    &display_path,
                    source,
                )
            })?);
            scan_dir(child, &path, false, depth + 1, state)?;
        } else if metadata.is_file() && is_source_file(&path, state.options.include_declarations) {
            queue_source_file(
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

pub(crate) fn is_source_file(path: &Path, include_declarations: bool) -> bool {
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !include_declarations
        && (file_name.ends_with(".d.ts")
            || file_name.ends_with(".d.cts")
            || file_name.ends_with(".d.mts"))
    {
        return false;
    }

    matches!(
        path.extension().and_then(|e| e.to_str()).unwrap_or(""),
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts"
    )
}

fn queue_source_file(
    directory: &Arc<Dir>,
    file_name: OsString,
    relative_path: PathBuf,
    display_path: PathBuf,
    metadata: &cap_std::fs::Metadata,
    dir_batch_gen: &mut Option<u64>,
    state: &mut SourceScanState<'_>,
) -> io::Result<()> {
    let expected_bytes = metadata.len();
    if expected_bytes > state.limits.max_file_bytes {
        return Err(scan_limit_error(
            "per-file byte",
            state.limits.max_file_bytes,
            &display_path,
        ));
    }
    state.files = state
        .files
        .checked_add(1)
        .ok_or_else(|| scan_limit_error("file count", state.limits.max_files, &display_path))?;
    if state.files > state.limits.max_files {
        return Err(scan_limit_error(
            "file count",
            state.limits.max_files,
            &display_path,
        ));
    }

    if !state.options.extra_script_files.is_empty()
        && (relative_path.starts_with("dist") || relative_path.starts_with("build"))
    {
        state.scanned_output_files.insert(relative_path.clone());
    }

    if let Some(visited) = state.visited_keys.as_mut()
        && let Some(rel_key) = relative_path.to_str()
    {
        visited.insert(rel_key.to_owned());
    }

    if let Some(cache) = state.cache.as_deref()
        && let Some(rel_key) = relative_path.to_str()
        && let Some(entry) = cache.entries.get(rel_key)
        && entry.stamp.size == expected_bytes
        && (entry.includes_declarations || !state.options.include_declarations)
        && let Some(stamp) = SourceFileStamp::from_dir_entry(directory, &file_name, metadata)
        && stamp.is_racily_clean_safe(state.now_nanos)
        && entry.stamp == stamp
    {
        let opened_bytes = entry.opened_bytes;
        let content_bytes = entry.content_bytes;
        let materialized = materialize_cached_imports(
            &entry.imports,
            &display_path,
            state.aliases,
            state.options.include_declarations,
            state.limits.max_imports,
        )
        .map(|imports| ParsedSourceFile {
            relative_path,
            display_path,
            stamp: None,
            opened_bytes,
            content_bytes,
            imports,
            raw_imports: Vec::new(),
            raw_imports_overflowed: false,
        });
        // Buffer hits alongside pending cold files so interleaved warm/cold
        // scans preserve parallel Rayon batches without breaking traversal order,
        // while keeping buffered bytes/count bounded and flushing errors promptly.
        if state.pending.is_empty() {
            absorb_parsed_file(materialized?, state, false)?;
        } else {
            let hit_is_err = materialized.is_err();
            state.pending_bytes = state.pending_bytes.saturating_add(opened_bytes);
            state.pending.push(PendingBatchItem::Cached(materialized));
            let exceeds_aggregate = state.total_bytes.saturating_add(state.pending_bytes)
                > state.limits.max_total_bytes;
            if hit_is_err
                || exceeds_aggregate
                || state.pending.len() >= SOURCE_SCAN_BATCH_MAX_FILES
                || state.pending_bytes > SOURCE_SCAN_BATCH_MAX_BYTES
            {
                flush_pending_files(state)?;
            }
        }
        return Ok(());
    }

    let dir_in_current_batch = *dir_batch_gen == Some(state.batch_generation);
    let exceeds_aggregate_with_pending = state
        .total_bytes
        .saturating_add(state.pending_bytes)
        .saturating_add(expected_bytes)
        > state.limits.max_total_bytes;
    let batch_full = state.pending_cold >= SOURCE_SCAN_BATCH_MAX_FILES
        || state.pending_bytes.saturating_add(expected_bytes) > SOURCE_SCAN_BATCH_MAX_BYTES
        || (!dir_in_current_batch && state.pending_dirs >= SOURCE_SCAN_BATCH_MAX_DIRS);

    if !state.pending.is_empty() && (batch_full || exceeds_aggregate_with_pending) {
        flush_pending_files(state)?;
    }

    let pending_file = PendingSourceFile {
        dir: Arc::clone(directory),
        file_name,
        relative_path,
        display_path,
    };

    if state
        .total_bytes
        .checked_add(expected_bytes)
        .is_none_or(|bytes| bytes > state.limits.max_total_bytes)
    {
        let collect_raw = state.cache.is_some();
        let parsed = parse_pending_file(
            pending_file,
            state.aliases,
            state.limits,
            state.options.include_declarations,
            collect_raw,
            state.options.unparsed,
            &mut state.parser_allocator,
        )?;
        absorb_parsed_file(parsed, state, true)?;
        return Ok(());
    }

    if *dir_batch_gen != Some(state.batch_generation) {
        state.pending_dirs += 1;
        *dir_batch_gen = Some(state.batch_generation);
    }
    state.pending_bytes = state.pending_bytes.saturating_add(expected_bytes);
    state.pending_cold += 1;
    state.pending.push(PendingBatchItem::Cold(pending_file));
    Ok(())
}

fn materialize_cached_imports(
    raw: &[CachedRawImport],
    display_path: &Path,
    aliases: &ProjectAliases,
    include_declarations: bool,
    max_imports: usize,
) -> io::Result<Vec<SourceImport>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let shared_file: Arc<Path> = Arc::from(display_path);
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let (type_reference, type_only, plugin_hint) = match item.kind {
            CachedImportKind::Runtime => (false, false, false),
            CachedImportKind::StaticTypeOnly => (false, true, false),
            CachedImportKind::TypeOnly => {
                if !include_declarations {
                    continue;
                }
                (false, true, false)
            }
            CachedImportKind::RuntimePluginHint => {
                if !include_declarations {
                    continue;
                }
                (false, false, true)
            }
            CachedImportKind::TypeReference => {
                if !include_declarations {
                    continue;
                }
                (true, false, false)
            }
        };
        let Some(pkg) = filter_external_specifier(
            &item.specifier,
            include_declarations || type_reference,
            aliases,
        ) else {
            continue;
        };
        if out.len() >= max_imports {
            return Err(scan_limit_error(
                "import finding",
                max_imports,
                display_path,
            ));
        }
        out.push(SourceImport {
            specifier: item.specifier.clone(),
            file: Arc::clone(&shared_file),
            line: item.line as usize,
            package_name: pkg.map(str::to_owned),
            type_reference,
            type_only,
            plugin_hint,
        });
    }
    Ok(out)
}

thread_local! {
    static WORKER_PARSER_ALLOCATOR: std::cell::RefCell<Allocator> =
        std::cell::RefCell::new(Allocator::default());
}

const MAX_RETAINED_WORKER_ALLOCATOR_BYTES: usize = 4 * 1024 * 1024;

fn flush_pending_files(state: &mut SourceScanState<'_>) -> io::Result<()> {
    if state.pending.is_empty() {
        return Ok(());
    }
    let batch = std::mem::take(&mut state.pending);
    let cold_count = state.pending_cold;
    state.pending_cold = 0;
    state.pending_dirs = 0;
    state.pending_bytes = 0;
    state.batch_generation = state.batch_generation.wrapping_add(1);

    if state.is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "source scan cancelled",
        ));
    }

    let include_declarations = state.options.include_declarations;
    let collect_raw = state.cache.is_some();
    let limits = state.limits;
    let aliases = state.aliases;
    let unparsed = state.options.unparsed;

    if state.options.allow_parallel
        && cold_count >= SOURCE_SCAN_PARALLEL_THRESHOLD
        && let Some(pool) = source_scan_pool()
    {
        let mut slots: Vec<Option<(io::Result<ParsedSourceFile>, bool)>> =
            (0..batch.len()).map(|_| None).collect();
        let mut cold_jobs: Vec<(usize, PendingSourceFile)> = Vec::with_capacity(cold_count);
        for (idx, item) in batch.into_iter().enumerate() {
            match item {
                PendingBatchItem::Cold(file) => cold_jobs.push((idx, file)),
                PendingBatchItem::Cached(res) => slots[idx] = Some((res, false)),
            }
        }
        let any_oversized = std::sync::atomic::AtomicBool::new(false);
        let cold_results: Vec<(usize, io::Result<ParsedSourceFile>)> = pool.install(|| {
            cold_jobs
                .into_par_iter()
                .map(|(idx, file)| {
                    let res = WORKER_PARSER_ALLOCATOR.with(|cell| {
                        let mut allocator = cell.borrow_mut();
                        let res = parse_pending_file(
                            file,
                            aliases,
                            limits,
                            include_declarations,
                            collect_raw,
                            unparsed,
                            &mut allocator,
                        );
                        if allocator.capacity() > MAX_RETAINED_WORKER_ALLOCATOR_BYTES {
                            any_oversized.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                        res
                    });
                    (idx, res)
                })
                .collect()
        });
        if any_oversized.load(std::sync::atomic::Ordering::Relaxed) {
            pool.broadcast(|_| {
                WORKER_PARSER_ALLOCATOR.with(|cell| {
                    let mut allocator = cell.borrow_mut();
                    if allocator.capacity() > MAX_RETAINED_WORKER_ALLOCATOR_BYTES {
                        *allocator = Allocator::default();
                    }
                });
            });
        }
        for (idx, res) in cold_results {
            slots[idx] = Some((res, true));
        }
        for (res, was_parsed) in slots.into_iter().flatten() {
            absorb_parsed_file(res?, state, was_parsed)?;
        }
        return Ok(());
    }

    for item in batch {
        match item {
            PendingBatchItem::Cold(file) => {
                let parsed = parse_pending_file(
                    file,
                    aliases,
                    limits,
                    include_declarations,
                    collect_raw,
                    unparsed,
                    &mut state.parser_allocator,
                )?;
                absorb_parsed_file(parsed, state, true)?;
            }
            PendingBatchItem::Cached(res) => {
                absorb_parsed_file(res?, state, false)?;
            }
        }
    }
    Ok(())
}

fn absorb_parsed_file(
    parsed: ParsedSourceFile,
    state: &mut SourceScanState<'_>,
    was_parsed: bool,
) -> io::Result<()> {
    if state
        .total_bytes
        .checked_add(parsed.opened_bytes)
        .is_none_or(|bytes| bytes > state.limits.max_total_bytes)
    {
        return Err(scan_limit_error(
            "aggregate byte",
            state.limits.max_total_bytes,
            &parsed.display_path,
        ));
    }
    state.total_bytes = state
        .total_bytes
        .checked_add(parsed.content_bytes)
        .ok_or_else(|| {
            scan_limit_error(
                "aggregate byte",
                state.limits.max_total_bytes,
                &parsed.display_path,
            )
        })?;
    if state.total_bytes > state.limits.max_total_bytes {
        return Err(scan_limit_error(
            "aggregate byte",
            state.limits.max_total_bytes,
            &parsed.display_path,
        ));
    }
    let next_imports = state
        .imports
        .len()
        .checked_add(parsed.imports.len())
        .ok_or_else(|| {
            scan_limit_error(
                "import finding",
                state.limits.max_imports,
                &parsed.display_path,
            )
        })?;
    if next_imports > state.limits.max_imports {
        return Err(scan_limit_error(
            "import finding",
            state.limits.max_imports,
            &parsed.display_path,
        ));
    }
    if was_parsed {
        state.parsed_files = state.parsed_files.saturating_add(1);
        if let Some(cache) = state.cache.as_deref_mut()
            && let Some(stamp) = parsed.stamp
            && parsed.opened_bytes == parsed.content_bytes
            && parsed.opened_bytes == stamp.size
            && !parsed.raw_imports_overflowed
            && stamp.is_racily_clean_safe(state.now_nanos)
            && let Some(rel_key) = parsed.relative_path.to_str()
            && parsed.raw_imports.len() <= SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE
        {
            cache.entries.insert(
                rel_key.to_owned(),
                CachedFileEntry {
                    stamp,
                    opened_bytes: parsed.opened_bytes,
                    content_bytes: parsed.content_bytes,
                    includes_declarations: state.options.include_declarations,
                    imports: parsed.raw_imports,
                },
            );
            cache.dirty = true;
        }
    }
    state.imports.extend(parsed.imports);
    Ok(())
}

/// Extract import specifiers from a single source file.
///
/// Handles:
/// - `import ... from "specifier"`
/// - `import "specifier"` (side-effect imports)
/// - `require("specifier")`
/// - `import("specifier")` (dynamic imports)
fn parse_pending_file(
    file: PendingSourceFile,
    aliases: &ProjectAliases,
    limits: SourceScanLimits,
    include_declarations: bool,
    collect_raw_imports: bool,
    unparsed: Option<&std::sync::Mutex<Vec<PathBuf>>>,
    allocator: &mut Allocator,
) -> io::Result<ParsedSourceFile> {
    let PendingSourceFile {
        dir,
        file_name,
        relative_path,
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
    if opened_bytes > limits.max_file_bytes {
        return Err(scan_limit_error(
            "per-file byte",
            limits.max_file_bytes,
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
        limits.max_file_bytes,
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
    let parsed = parse_imports_from_source(
        &content,
        source_type,
        &display_path,
        aliases,
        limits.max_imports,
        include_declarations,
        collect_raw_imports,
        allocator,
    );
    let (imports, raw_imports, raw_imports_overflowed) = match (parsed, unparsed) {
        (Err(error), Some(unparsed))
            if error
                .get_ref()
                .is_some_and(|inner| inner.is::<SourceSyntaxError>()) =>
        {
            unparsed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(relative_path.clone());
            // Reported as overflowed, so that no cache entry says the file
            // has no imports.
            (Vec::new(), Vec::new(), true)
        }
        (parsed, _) => parsed?,
    };

    Ok(ParsedSourceFile {
        relative_path,
        display_path,
        stamp,
        opened_bytes,
        content_bytes,
        imports,
        raw_imports,
        raw_imports_overflowed,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_imports_from_source(
    content: &str,
    source_type: SourceType,
    display_path: &Path,
    aliases: &ProjectAliases,
    max_imports: usize,
    include_declarations: bool,
    collect_raw_imports: bool,
    allocator: &mut Allocator,
) -> io::Result<(Vec<SourceImport>, Vec<CachedRawImport>, bool)> {
    with_oxc_stack_floor(|stack_floor_opt| {
        parse_imports_from_source_inner(
            content,
            source_type,
            display_path,
            aliases,
            max_imports,
            include_declarations,
            collect_raw_imports,
            allocator,
            stack_floor_opt,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_imports_from_source_inner(
    content: &str,
    source_type: SourceType,
    display_path: &Path,
    aliases: &ProjectAliases,
    max_imports: usize,
    include_declarations: bool,
    collect_raw_imports: bool,
    allocator: &mut Allocator,
    stack_floor_opt: Option<usize>,
) -> io::Result<(Vec<SourceImport>, Vec<CachedRawImport>, bool)> {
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            SourceSyntaxError(message),
        ));
    }

    let module_record = parsed
        .module_record
        .as_ref()
        .expect("build_module_record is enabled for import scanning");
    // OXC sets `occurrence.is_type` for statement-level `import type` /
    // `export type`, but not when every inline specifier in `import { type X }`
    // or `export { type X } from ...` is type-only. Collect those spans cheaply.
    let mut inline_type_only_spans: Vec<u32> = Vec::new();
    for stmt in &parsed.program.body {
        match stmt {
            oxc_ast::ast::Statement::ImportDeclaration(decl) => {
                if !decl.import_kind.is_type()
                    && let Some(specifiers) = &decl.specifiers
                    && !specifiers.is_empty()
                    && specifiers.iter().all(|spec| {
                        matches!(
                            spec,
                            ImportDeclarationSpecifier::ImportSpecifier(named)
                                if named.import_kind.is_type()
                        )
                    })
                {
                    inline_type_only_spans.push(decl.span.start);
                }
            }
            oxc_ast::ast::Statement::ExportFromDeclaration(decl)
                if !decl.export_kind.is_type()
                    && !decl.specifiers.is_empty()
                    && decl
                        .specifiers
                        .iter()
                        .all(|spec| spec.export_kind.is_type()) =>
            {
                inline_type_only_spans.push(decl.span.start);
            }
            _ => {}
        }
    }
    // Tuple: (byte_offset, specifier, kind). Non-relative, non-subpath
    // specifiers are kept before alias filtering so cache hits can re-apply
    // alias changes without reparsing.
    let mut found: Vec<(u32, Cow<'_, str>, CachedImportKind)> = Vec::with_capacity(
        module_record.requested_modules.len() + module_record.dynamic_imports.len(),
    );
    for (specifier, occurrences) in &module_record.requested_modules {
        let spec = specifier.as_str();
        if !spec.starts_with('.') && !spec.starts_with('/') && !spec.starts_with('#') {
            for occurrence in occurrences {
                let is_type_only = occurrence.is_type
                    || inline_type_only_spans
                        .binary_search(&occurrence.statement_span.start)
                        .is_ok();
                let kind = if is_type_only {
                    CachedImportKind::StaticTypeOnly
                } else {
                    CachedImportKind::Runtime
                };
                found.push((occurrence.statement_span.start, Cow::Borrowed(spec), kind));
            }
        }
    }

    let content_bytes = content.as_bytes();
    let needs_plugin_hint_walk = include_declarations
        && (memchr::memmem::find(content_bytes, b"view engine").is_some()
            || memchr::memmem::find(content_bytes, b"transport").is_some());
    if !module_record.dynamic_imports.is_empty()
        || needs_runtime_import_ast_walk(content_bytes)
        || needs_plugin_hint_walk
    {
        let mut runtime_imports = RuntimeImportCollector {
            imports: &mut found,
            include_types: include_declarations,
            create_require_callees: vec!["createRequire".to_owned()],
            scopes: vec![RuntimeScopeFrame::new(RuntimeScopeKind::FunctionOrModule)],
            remaining_transport_target_budget: MAX_TRANSPORT_TARGETS_PER_FILE,
            stack_floor,
            stopped: false,
        };
        let unwound = std::panic::catch_unwind(AssertUnwindSafe(|| {
            runtime_imports.visit_program(&parsed.program);
        }));
        let hit_depth_limit = match unwound {
            Ok(()) => runtime_imports.stopped,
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

    let has_reference_comment =
        include_declarations && memchr::memmem::find(content_bytes, b"<reference").is_some();
    let has_jsx_import_source = memchr::memmem::find(content_bytes, b"@jsxImportSource").is_some();
    if has_reference_comment || has_jsx_import_source {
        for comment in &parsed.program.comments {
            let span = comment.content_span();
            let text = &content[span.start as usize..span.end as usize];
            if has_reference_comment
                && comment.is_line()
                && let Some(specifier) = type_reference_directive(text)
                && !specifier.starts_with('.')
                && !specifier.starts_with('/')
                && !specifier.starts_with('#')
            {
                found.push((
                    span.start,
                    Cow::Borrowed(specifier),
                    CachedImportKind::TypeReference,
                ));
            }
            if has_jsx_import_source
                && let Some(specifier) = jsx_import_source_directive(text)
                && !specifier.starts_with('.')
                && !specifier.starts_with('/')
                && !specifier.starts_with('#')
            {
                found.push((
                    span.start,
                    Cow::Borrowed(specifier),
                    CachedImportKind::Runtime,
                ));
            }
        }
    }

    if found.is_empty() {
        drop(parsed);
        allocator.reset();
        return Ok((Vec::new(), Vec::new(), false));
    }

    found.sort_unstable_by_key(|(offset, _, _)| *offset);

    let mut line = 1usize;
    let mut cursor = 0usize;
    let shared_file: Arc<Path> = Arc::from(display_path);
    let mut file_imports = Vec::with_capacity(found.len());
    let mut raw_imports = if collect_raw_imports {
        Vec::with_capacity(found.len().min(SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE))
    } else {
        Vec::new()
    };
    let mut raw_imports_overflowed = false;
    for (offset, specifier, kind) in found {
        let end = (offset as usize).min(content_bytes.len());
        if end > cursor {
            line += memchr::memchr_iter(b'\n', &content_bytes[cursor..end]).count();
            cursor = end;
        }
        let spec_str = specifier.as_ref();
        if collect_raw_imports && !raw_imports_overflowed && !spec_str.starts_with('#') {
            if raw_imports.len() >= SOURCE_IMPORT_CACHE_MAX_IMPORTS_PER_FILE {
                raw_imports_overflowed = true;
                raw_imports.clear();
            } else if let Ok(line_u32) = u32::try_from(line) {
                raw_imports.push(CachedRawImport {
                    line: line_u32,
                    specifier: spec_str.to_owned(),
                    kind,
                });
            }
        }
        let type_reference = kind == CachedImportKind::TypeReference;
        let type_only = matches!(
            kind,
            CachedImportKind::TypeOnly | CachedImportKind::StaticTypeOnly
        );
        let plugin_hint = kind == CachedImportKind::RuntimePluginHint;
        if let Some(pkg) =
            filter_external_specifier(spec_str, include_declarations || type_reference, aliases)
        {
            if file_imports.len() >= max_imports {
                drop(parsed);
                allocator.reset();
                return Err(scan_limit_error(
                    "import finding",
                    max_imports,
                    display_path,
                ));
            }
            let package_name = pkg.map(str::to_owned);
            file_imports.push(SourceImport {
                specifier: specifier.into_owned(),
                file: Arc::clone(&shared_file),
                line,
                package_name,
                type_reference,
                type_only,
                plugin_hint,
            });
        }
    }

    drop(parsed);
    allocator.reset();
    Ok((file_imports, raw_imports, raw_imports_overflowed))
}

#[inline]
fn filter_external_specifier<'a>(
    specifier: &'a str,
    include_declarations: bool,
    aliases: &ProjectAliases,
) -> Option<Option<&'a str>> {
    if specifier.starts_with('.') || specifier.starts_with('/') || aliases.matches(specifier) {
        return None;
    }
    let package_name = extract_package_name_str(specifier);
    if package_name.is_none() && !(include_declarations && specifier.starts_with("node:")) {
        return None;
    }
    Some(package_name)
}

/// Fast byte-level pre-scan before walking the full OXC AST for `require(...)`,
/// `import(...)`, `import x = require(...)`, or TS `import("...").T`.
/// Conservatively returns `true` whenever a non-member `require` identifier is
/// followed by call/TS/comment syntax (`(`, `!`, `<`, `?`, `)`, `-`, `as`,
/// `satisfies`), when `import` could be followed by `(` or an Annex B HTML
/// comment, or when a `\u` identifier escape appears in source.
pub(crate) fn needs_runtime_import_ast_walk(bytes: &[u8]) -> bool {
    contains_require_call_candidate(bytes, false)
        || contains_keyword_before_any(bytes, b"import", b"(<-.")
        || memchr::memmem::find(bytes, b"createRequire").is_some()
        || memchr::memmem::find(bytes, b"\\u").is_some()
}

/// Edge-scanner variant of `needs_runtime_import_ast_walk` that also triggers
/// when `module.require(...)`, computed `module['require'](...)`, or any
/// backslash-escaped `module[...]` key appears without a bare `require(...)`
/// call in the same file.
pub(crate) fn needs_edge_runtime_import_ast_walk(bytes: &[u8]) -> bool {
    contains_require_call_candidate(bytes, true)
        || contains_keyword_before_any(bytes, b"import", b"(<-")
        || memchr::memmem::find(bytes, b"\\u").is_some()
        || (memchr::memmem::find(bytes, b"module").is_some()
            && memchr::memchr(b'\\', bytes).is_some())
}

#[inline]
fn is_ascii_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

#[inline]
fn is_ascii_js_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
}

#[inline]
fn starts_with_keyword(bytes: &[u8], pos: usize, kw: &[u8]) -> bool {
    let end = pos + kw.len();
    bytes.get(pos..end) == Some(kw)
        && bytes
            .get(end)
            .is_none_or(|&next| next < 0x80 && !is_ascii_ident_byte(next))
}

fn contains_require_call_candidate(bytes: &[u8], include_member_require: bool) -> bool {
    const KEYWORD: &[u8] = b"require";
    for pos in memchr::memmem::find_iter(bytes, KEYWORD) {
        if pos > 0 {
            let prev = bytes[pos - 1];
            if prev >= 0x80 {
                return true;
            }
            if is_ascii_ident_byte(prev) {
                continue;
            }
            if !include_member_require {
                // Skip same-line member accesses (`obj.require(...)`), without
                // crossing line terminators (which could hit a comment's trailing
                // `.`) and without misclassifying spread (`...require(...)`).
                let mut back = pos;
                while back > 0 && matches!(bytes[back - 1], b' ' | b'\t') {
                    back -= 1;
                }
                if back > 0 {
                    if bytes[back - 1] >= 0x80 {
                        return true;
                    }
                    if bytes[back - 1] == b'.' && !(back >= 2 && bytes[back - 2] == b'.') {
                        continue;
                    }
                }
            }
        }
        let end = pos + KEYWORD.len();
        if end < bytes.len() {
            let next = bytes[end];
            if next >= 0x80 {
                return true;
            }
            if is_ascii_ident_byte(next) {
                continue;
            }
        }
        let mut i = end;
        while i < bytes.len() {
            let b = bytes[i];
            if b >= 0x80 {
                return true;
            }
            if is_ascii_js_whitespace(b) {
                i += 1;
                continue;
            }
            if (b == b'/' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'/' | b'*'))
                || matches!(b, b'(' | b'!' | b'<' | b'?' | b')' | b'-' | b'.' | b'[')
                || (include_member_require && matches!(b, b'\'' | b'"' | b'`'))
                || starts_with_keyword(bytes, i, b"as")
                || starts_with_keyword(bytes, i, b"satisfies")
            {
                return true;
            }
            break;
        }
    }
    false
}

fn contains_keyword_before_any(bytes: &[u8], keyword: &[u8], targets: &[u8]) -> bool {
    for pos in memchr::memmem::find_iter(bytes, keyword) {
        let mut i = pos + keyword.len();
        while i < bytes.len() {
            let b = bytes[i];
            if b >= 0x80 {
                // Non-ASCII whitespace or line terminators — fall back to AST walk.
                return true;
            }
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
                i += 1;
                continue;
            }
            if (b == b'/' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'/' | b'*'))
                || targets.contains(&b)
            {
                return true;
            }
            break;
        }
    }
    false
}

const MAX_TRANSPORT_TARGETS_PER_BINDING: usize = 64;
const MAX_TRANSPORT_TARGETS_PER_FILE: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuntimeScopeKind {
    FunctionOrModule,
    Block,
}

enum TransportCollectWork<'a> {
    Target(&'a Expression<'a>),
    TargetArray(&'a Expression<'a>),
    StringLiterals(&'a Expression<'a>),
}

struct RuntimeScopeFrame {
    kind: RuntimeScopeKind,
    create_require_bindings: HashMap<String, bool>,
    transport_bindings: HashMap<String, Option<Vec<String>>>,
}

impl RuntimeScopeFrame {
    fn new(kind: RuntimeScopeKind) -> Self {
        Self {
            kind,
            create_require_bindings: HashMap::new(),
            transport_bindings: HashMap::new(),
        }
    }
}

fn push_unique_transport_target(
    out: &mut Vec<(u32, String)>,
    span_start: u32,
    target: &str,
) -> bool {
    if out.len() >= MAX_TRANSPORT_TARGETS_PER_BINDING {
        return false;
    }
    if !out.iter().any(|(_, existing)| existing == target) {
        out.push((span_start, target.to_owned()));
    }
    out.len() < MAX_TRANSPORT_TARGETS_PER_BINDING
}

fn merge_transport_targets(
    existing: &mut Vec<String>,
    incoming: Vec<String>,
    remaining_budget: &mut usize,
) {
    for target in incoming {
        if existing.len() >= MAX_TRANSPORT_TARGETS_PER_BINDING || *remaining_budget == 0 {
            break;
        }
        if !existing.iter().any(|cur| cur == &target) {
            existing.push(target);
            *remaining_budget -= 1;
        }
    }
}

fn merge_into_transport_slot(
    slot: &mut Option<Vec<String>>,
    incoming: Vec<String>,
    remaining_budget: &mut usize,
) {
    if *remaining_budget == 0 || incoming.is_empty() {
        return;
    }
    let targets = slot.get_or_insert_with(Vec::new);
    merge_transport_targets(targets, incoming, remaining_budget);
    if targets.is_empty() {
        *slot = None;
    }
}

struct RuntimeImportCollector<'a, 'b> {
    imports: &'b mut Vec<(u32, Cow<'a, str>, CachedImportKind)>,
    include_types: bool,
    create_require_callees: Vec<String>,
    scopes: Vec<RuntimeScopeFrame>,
    remaining_transport_target_budget: usize,
    stack_floor: usize,
    stopped: bool,
}

impl RuntimeImportCollector<'_, '_> {
    #[inline]
    fn reached_floor(&mut self) -> bool {
        if self.stack_floor != 0 && stack_address() < self.stack_floor {
            self.stopped = true;
        }
        self.stopped
    }

    #[inline]
    fn record(&mut self, offset: u32, source: &str, kind: CachedImportKind) {
        if !source.starts_with('.') && !source.starts_with('/') {
            self.imports
                .push((offset, Cow::Owned(source.to_owned()), kind));
        }
    }

    fn nearest_function_scope_index(&self) -> usize {
        self.scopes
            .iter()
            .rposition(|scope| scope.kind == RuntimeScopeKind::FunctionOrModule)
            .unwrap_or(0)
    }

    fn declare_binding(
        &mut self,
        scope_idx: usize,
        name: &str,
        is_create_require: bool,
        transport_targets: Option<Vec<String>>,
    ) {
        if let Some(scope) = self.scopes.get_mut(scope_idx) {
            scope
                .create_require_bindings
                .insert(name.to_owned(), is_create_require);
            if self.include_types {
                let mut stored = None;
                if let Some(incoming) = transport_targets {
                    merge_into_transport_slot(
                        &mut stored,
                        incoming,
                        &mut self.remaining_transport_target_budget,
                    );
                }
                scope.transport_bindings.insert(name.to_owned(), stored);
            }
        }
    }

    fn declare_var_binding(
        &mut self,
        scope_idx: usize,
        name: &str,
        has_init: bool,
        is_create_require: bool,
        transport_targets: Option<Vec<String>>,
    ) {
        let Some(scope) = self.scopes.get_mut(scope_idx) else {
            return;
        };
        if !has_init {
            scope
                .create_require_bindings
                .entry(name.to_owned())
                .or_insert(false);
            if self.include_types {
                scope
                    .transport_bindings
                    .entry(name.to_owned())
                    .or_insert(None);
            }
            return;
        }
        scope
            .create_require_bindings
            .entry(name.to_owned())
            .and_modify(|existing| *existing |= is_create_require)
            .or_insert(is_create_require);
        if self.include_types {
            let slot = scope
                .transport_bindings
                .entry(name.to_owned())
                .or_insert(None);
            if let Some(incoming) = transport_targets {
                merge_into_transport_slot(
                    slot,
                    incoming,
                    &mut self.remaining_transport_target_budget,
                );
            }
        }
    }

    fn assign_binding(
        &mut self,
        name: &str,
        is_create_require: bool,
        transport_targets: Option<Vec<String>>,
    ) {
        if is_create_require {
            let idx = self
                .scopes
                .iter()
                .rposition(|scope| scope.create_require_bindings.contains_key(name))
                .unwrap_or(0);
            if let Some(scope) = self.scopes.get_mut(idx) {
                scope.create_require_bindings.insert(name.to_owned(), true);
            }
        }

        if self.include_types
            && let Some(incoming) = transport_targets
        {
            let idx = self
                .scopes
                .iter()
                .rposition(|scope| scope.transport_bindings.contains_key(name))
                .unwrap_or(0);
            if let Some(scope) = self.scopes.get_mut(idx) {
                let slot = scope
                    .transport_bindings
                    .entry(name.to_owned())
                    .or_insert(None);
                merge_into_transport_slot(
                    slot,
                    incoming,
                    &mut self.remaining_transport_target_budget,
                );
            }
        }
    }

    fn has_create_require_binding(&self, name: &str) -> bool {
        for scope in self.scopes.iter().rev() {
            if let Some(&is_cr) = scope.create_require_bindings.get(name) {
                return is_cr;
            }
        }
        false
    }

    fn lookup_transport_targets(&self, name: &str) -> Option<&[String]> {
        for scope in self.scopes.iter().rev() {
            if let Some(targets) = scope.transport_bindings.get(name) {
                return targets.as_deref();
            }
        }
        None
    }

    fn collect_pino_transport_targets_worklist(
        &mut self,
        initial: TransportCollectWork<'_>,
        out: &mut Vec<(u32, String)>,
    ) {
        if self.reached_floor() || out.len() >= MAX_TRANSPORT_TARGETS_PER_BINDING {
            return;
        }
        let mut stack = vec![initial];
        while let Some(item) = stack.pop() {
            if out.len() >= MAX_TRANSPORT_TARGETS_PER_BINDING {
                break;
            }
            match item {
                TransportCollectWork::Target(expr) => match expr.get_inner_expression() {
                    Expression::ObjectExpression(obj) => {
                        for prop in obj.properties.iter().rev() {
                            let ObjectPropertyKind::ObjectProperty(prop) = prop else {
                                continue;
                            };
                            match property_key_name(&prop.key) {
                                Some("target") => {
                                    stack.push(TransportCollectWork::StringLiterals(&prop.value));
                                }
                                Some("targets") => {
                                    stack.push(TransportCollectWork::TargetArray(&prop.value));
                                }
                                _ => {}
                            }
                        }
                    }
                    Expression::ConditionalExpression(cond) => {
                        stack.push(TransportCollectWork::Target(&cond.alternate));
                        stack.push(TransportCollectWork::Target(&cond.consequent));
                    }
                    Expression::LogicalExpression(logic) => {
                        stack.push(TransportCollectWork::Target(&logic.right));
                        stack.push(TransportCollectWork::Target(&logic.left));
                    }
                    Expression::Identifier(ident) => {
                        if let Some(targets) = self.lookup_transport_targets(ident.name.as_str()) {
                            for target in targets {
                                if !push_unique_transport_target(out, ident.span.start, target) {
                                    break;
                                }
                            }
                        }
                    }
                    _ => {}
                },
                TransportCollectWork::TargetArray(expr) => match expr.get_inner_expression() {
                    Expression::ArrayExpression(arr) => {
                        for elem in arr.elements.iter().rev() {
                            if let Some(elem_expr) = elem.as_expression() {
                                stack.push(TransportCollectWork::Target(elem_expr));
                            }
                        }
                    }
                    Expression::ConditionalExpression(cond) => {
                        stack.push(TransportCollectWork::TargetArray(&cond.alternate));
                        stack.push(TransportCollectWork::TargetArray(&cond.consequent));
                    }
                    Expression::LogicalExpression(logic) => {
                        stack.push(TransportCollectWork::TargetArray(&logic.right));
                        stack.push(TransportCollectWork::TargetArray(&logic.left));
                    }
                    Expression::Identifier(ident) => {
                        if let Some(targets) = self.lookup_transport_targets(ident.name.as_str()) {
                            for target in targets {
                                if !push_unique_transport_target(out, ident.span.start, target) {
                                    break;
                                }
                            }
                        }
                    }
                    _ => {}
                },
                TransportCollectWork::StringLiterals(expr) => {
                    collect_string_literals(expr, &mut |span_start, target| {
                        push_unique_transport_target(out, span_start, target)
                    });
                }
            }
        }
    }

    fn collect_pino_transport_targets_into(
        &mut self,
        expr: &Expression<'_>,
        out: &mut Vec<(u32, String)>,
    ) {
        self.collect_pino_transport_targets_worklist(TransportCollectWork::Target(expr), out);
    }

    fn collect_pino_transport_targets_array(
        &mut self,
        expr: &Expression<'_>,
        out: &mut Vec<(u32, String)>,
    ) {
        self.collect_pino_transport_targets_worklist(TransportCollectWork::TargetArray(expr), out);
    }

    fn extract_transport_targets_owned(&mut self, expr: &Expression<'_>) -> Option<Vec<String>> {
        if self.remaining_transport_target_budget == 0 {
            return None;
        }
        let mut raw = Vec::new();
        match expr.get_inner_expression() {
            Expression::ArrayExpression(_) => {
                self.collect_pino_transport_targets_array(expr, &mut raw);
            }
            _ => {
                self.collect_pino_transport_targets_into(expr, &mut raw);
            }
        }
        if raw.is_empty() {
            None
        } else {
            Some(raw.into_iter().map(|(_, target)| target).collect())
        }
    }
}

impl<'a> Visit<'a> for RuntimeImportCollector<'_, '_> {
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

    fn visit_statement(&mut self, stmt: &oxc_ast::ast::Statement<'a>) {
        if self.reached_floor() {
            return;
        }
        walk_statement(self, stmt);
    }

    fn visit_ts_type(&mut self, ty: &oxc_ast::ast::TSType<'a>) {
        if self.reached_floor() {
            return;
        }
        walk_ts_type(self, ty);
    }

    fn visit_ts_type_name(&mut self, name: &oxc_ast::ast::TSTypeName<'a>) {
        if self.reached_floor() {
            return;
        }
        walk_ts_type_name(self, name);
    }

    fn visit_jsx_member_expression(&mut self, expr: &oxc_ast::ast::JSXMemberExpression<'a>) {
        if self.reached_floor() {
            return;
        }
        walk_jsx_member_expression(self, expr);
    }

    fn visit_ts_import_type(&mut self, import: &TSImportType<'a>) {
        // A specifier with lone surrogates names no file or package.
        if self.include_types
            && let Some(source) = import.source.value.as_str()
        {
            self.record(import.span.start, source, CachedImportKind::TypeOnly);
        }
        walk_ts_import_type(self, import);
    }

    fn visit_ts_import_equals_declaration(&mut self, import: &TSImportEqualsDeclaration<'a>) {
        if let TSModuleReference::ExternalModuleReference(reference) = &import.module_reference
            && let Some(source) = reference.expression.value.as_str()
        {
            let kind = if import.import_kind.is_type() {
                CachedImportKind::StaticTypeOnly
            } else {
                CachedImportKind::Runtime
            };
            self.record(import.span.start, source, kind);
        }
        walk_ts_import_equals_declaration(self, import);
    }

    fn visit_import_declaration(&mut self, decl: &ImportDeclaration<'a>) {
        if matches!(decl.source.value.as_str(), Some("module" | "node:module"))
            && let Some(specifiers) = &decl.specifiers
        {
            for spec in specifiers {
                if let ImportDeclarationSpecifier::ImportSpecifier(named) = spec
                    && named.imported.name().as_str() == "createRequire"
                {
                    let local = named.local.name.as_str();
                    if !self.create_require_callees.iter().any(|c| c == local) {
                        self.create_require_callees.push(local.to_owned());
                    }
                }
            }
        }
        walk_import_declaration(self, decl);
    }

    fn visit_block_statement(&mut self, block: &BlockStatement<'a>) {
        self.scopes
            .push(RuntimeScopeFrame::new(RuntimeScopeKind::Block));
        walk_block_statement(self, block);
        self.scopes.pop();
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        self.scopes
            .push(RuntimeScopeFrame::new(RuntimeScopeKind::Block));
        walk_for_statement(self, stmt);
        self.scopes.pop();
    }

    fn visit_for_in_statement(&mut self, stmt: &ForInStatement<'a>) {
        self.scopes
            .push(RuntimeScopeFrame::new(RuntimeScopeKind::Block));
        walk_for_in_statement(self, stmt);
        self.scopes.pop();
    }

    fn visit_for_of_statement(&mut self, stmt: &ForOfStatement<'a>) {
        self.scopes
            .push(RuntimeScopeFrame::new(RuntimeScopeKind::Block));
        walk_for_of_statement(self, stmt);
        self.scopes.pop();
    }

    fn visit_catch_clause(&mut self, clause: &CatchClause<'a>) {
        self.scopes
            .push(RuntimeScopeFrame::new(RuntimeScopeKind::Block));
        if let Some(param) = &clause.param {
            let mut names = Vec::new();
            collect_binding_pattern_names(&param.pattern, &mut names);
            let scope_idx = self.scopes.len().saturating_sub(1);
            for name in names {
                self.declare_binding(scope_idx, name, false, None);
            }
        }
        walk_catch_clause(self, clause);
        self.scopes.pop();
    }

    fn visit_function(&mut self, func: &Function<'a>, flags: oxc_syntax::scope::ScopeFlags) {
        if func.is_declaration()
            && let Some(id) = &func.id
        {
            let outer_idx = self.scopes.len().saturating_sub(1);
            self.declare_binding(outer_idx, id.name.as_str(), false, None);
        }
        self.scopes
            .push(RuntimeScopeFrame::new(RuntimeScopeKind::FunctionOrModule));
        let scope_idx = self.scopes.len().saturating_sub(1);
        if let Some(id) = &func.id {
            self.declare_binding(scope_idx, id.name.as_str(), false, None);
        }
        let mut param_names = Vec::new();
        collect_formal_param_names(&func.params, &mut param_names);
        for name in param_names {
            self.declare_binding(scope_idx, name, false, None);
        }
        walk_function(self, func, flags);
        self.scopes.pop();
    }

    fn visit_arrow_function_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        self.scopes
            .push(RuntimeScopeFrame::new(RuntimeScopeKind::FunctionOrModule));
        let scope_idx = self.scopes.len().saturating_sub(1);
        let mut param_names = Vec::new();
        collect_formal_param_names(&arrow.params, &mut param_names);
        for name in param_names {
            self.declare_binding(scope_idx, name, false, None);
        }
        walk_arrow_function_expression(self, arrow);
        self.scopes.pop();
    }

    fn visit_variable_declaration(&mut self, decl: &VariableDeclaration<'a>) {
        if self.reached_floor() {
            return;
        }
        let is_var = decl.kind == VariableDeclarationKind::Var;
        let target_idx = if is_var {
            self.nearest_function_scope_index()
        } else {
            self.scopes.len().saturating_sub(1)
        };
        for declarator in &decl.declarations {
            if let BindingPattern::BindingIdentifier(ident) = &declarator.id {
                let name = ident.name.as_str();
                let is_cr = declarator
                    .init
                    .as_ref()
                    .is_some_and(|init| is_create_require_call(init, &self.create_require_callees));
                let transport_targets = if self.include_types {
                    declarator
                        .init
                        .as_ref()
                        .and_then(|init| self.extract_transport_targets_owned(init))
                } else {
                    None
                };
                if is_var {
                    self.declare_var_binding(
                        target_idx,
                        name,
                        declarator.init.is_some(),
                        is_cr,
                        transport_targets,
                    );
                } else {
                    self.declare_binding(target_idx, name, is_cr, transport_targets);
                }
            } else {
                let mut names = Vec::new();
                collect_binding_pattern_names(&declarator.id, &mut names);
                for name in names {
                    if is_var {
                        self.declare_var_binding(
                            target_idx,
                            name,
                            declarator.init.is_some(),
                            false,
                            None,
                        );
                    } else {
                        self.declare_binding(target_idx, name, false, None);
                    }
                }
            }
            walk_variable_declarator(self, declarator);
        }
    }

    fn visit_assignment_expression(&mut self, expr: &AssignmentExpression<'a>) {
        if self.reached_floor() {
            return;
        }
        // Walk before updating the LHS binding so RHS self-reads like
        // `req = req('pkg')` and `transport = pino.transport(transport)` observe
        // the prior binding.
        walk_assignment_expression(self, expr);
        if let AssignmentTarget::AssignmentTargetIdentifier(ident) = &expr.left {
            let is_cr = is_create_require_call(&expr.right, &self.create_require_callees);
            let transport_targets = if self.include_types {
                self.extract_transport_targets_owned(&expr.right)
            } else {
                None
            };
            self.assign_binding(ident.name.as_str(), is_cr, transport_targets);
        }
    }

    fn visit_call_expression(&mut self, expression: &CallExpression<'a>) {
        if self.reached_floor() {
            return;
        }
        if let Some(specifier) = expression.common_js_require()
            && let Some(source) = specifier.value.as_str()
        {
            self.record(expression.span.start, source, CachedImportKind::Runtime);
        } else if let Some(source) = extract_resolve_or_create_require_specifier(
            expression,
            &self.create_require_callees,
            |name| self.has_create_require_binding(name),
        ) {
            self.record(expression.span.start, source, CachedImportKind::Runtime);
        } else if self.include_types {
            let mut hint_targets: Vec<(u32, String)> = Vec::new();
            collect_express_view_engines(expression, &mut |span_start, engine| {
                push_unique_transport_target(&mut hint_targets, span_start, engine)
            });
            if is_pino_transport_call(expression)
                && let Some(arg) = expression
                    .arguments
                    .first()
                    .and_then(|arg| arg.as_expression())
            {
                self.collect_pino_transport_targets_into(arg, &mut hint_targets);
            }
            for (span_start, target) in hint_targets {
                self.record(span_start, &target, CachedImportKind::RuntimePluginHint);
            }
        }
        walk_call_expression(self, expression);
    }

    fn visit_object_expression(&mut self, obj: &ObjectExpression<'a>) {
        if self.reached_floor() {
            return;
        }
        if self.include_types {
            let mut hint_targets: Vec<(u32, String)> = Vec::new();
            for prop in &obj.properties {
                let ObjectPropertyKind::ObjectProperty(prop) = prop else {
                    continue;
                };
                if property_key_name(&prop.key) != Some("transport") {
                    continue;
                }
                self.collect_pino_transport_targets_into(&prop.value, &mut hint_targets);
            }
            for (span_start, target) in hint_targets {
                self.record(span_start, &target, CachedImportKind::RuntimePluginHint);
            }
        }
        walk_object_expression(self, obj);
    }

    fn visit_import_expression(&mut self, expression: &ImportExpression<'a>) {
        if let Expression::StringLiteral(specifier) = &expression.source
            && let Some(source) = specifier.value.as_str()
        {
            self.record(expression.span.start, source, CachedImportKind::Runtime);
        }
        walk_import_expression(self, expression);
    }
}

fn collect_binding_pattern_names<'a>(pattern: &BindingPattern<'a>, names: &mut Vec<&'a str>) {
    match pattern {
        BindingPattern::BindingIdentifier(ident) => names.push(ident.name.as_str()),
        BindingPattern::ObjectPattern(obj) => {
            for prop in &obj.properties {
                collect_binding_pattern_names(&prop.value, names);
            }
            if let Some(rest) = &obj.rest {
                collect_binding_pattern_names(&rest.argument, names);
            }
        }
        BindingPattern::ArrayPattern(arr) => {
            for elem in &arr.elements {
                if let Some(binding) = elem.as_binding_pattern() {
                    collect_binding_pattern_names(binding, names);
                }
            }
            if let Some(rest) = &arr.rest {
                collect_binding_pattern_names(&rest.argument, names);
            }
        }
        BindingPattern::AssignmentPattern(assign) => {
            collect_binding_pattern_names(&assign.left, names);
        }
    }
}

fn collect_formal_param_names<'a>(params: &FormalParameters<'a>, names: &mut Vec<&'a str>) {
    for param in &params.items {
        collect_binding_pattern_names(&param.pattern, names);
    }
    if let Some(rest) = &params.rest {
        collect_binding_pattern_names(&rest.rest.argument, names);
    }
}

fn collect_string_literals<'a>(
    expr: &'a Expression<'a>,
    record: &mut impl FnMut(u32, &'a str) -> bool,
) {
    let mut stack = vec![expr];
    while let Some(current) = stack.pop() {
        match current.get_inner_expression() {
            Expression::StringLiteral(lit) => {
                if let Some(value) = lit.value.as_str()
                    && !record(lit.span.start, value)
                {
                    break;
                }
            }
            Expression::ConditionalExpression(cond) => {
                stack.push(&cond.alternate);
                stack.push(&cond.consequent);
            }
            Expression::LogicalExpression(logic) => {
                stack.push(&logic.right);
                stack.push(&logic.left);
            }
            _ => {}
        }
    }
}

fn is_pino_transport_call(call: &CallExpression<'_>) -> bool {
    match call.callee.get_inner_expression() {
        Expression::StaticMemberExpression(member) => member.property.name.as_str() == "transport",
        Expression::ComputedMemberExpression(member) => matches!(
            member.expression.get_inner_expression(),
            Expression::StringLiteral(lit) if lit.value.as_str() == Some("transport")
        ),
        _ => false,
    }
}

fn is_create_require_call(expr: &Expression<'_>, callees: &[String]) -> bool {
    let expr = expr.get_inner_expression();
    let Expression::CallExpression(call) = expr else {
        return false;
    };
    match call.callee.get_inner_expression() {
        Expression::Identifier(ident) => callees.iter().any(|c| c == ident.name.as_str()),
        Expression::StaticMemberExpression(member) => {
            member.property.name.as_str() == "createRequire"
        }
        _ => false,
    }
}

fn first_string_literal_arg<'a>(call: &'a CallExpression<'a>) -> Option<&'a str> {
    let first = call.arguments.first()?.as_expression()?;
    let Expression::StringLiteral(lit) = first.get_inner_expression() else {
        return None;
    };
    lit.value.as_str()
}

fn is_resolve_receiver(
    obj: &Expression<'_>,
    callees: &[String],
    has_binding: &impl Fn(&str) -> bool,
) -> bool {
    match obj {
        Expression::Identifier(ident) => {
            let name = ident.name.as_str();
            name == "require" || has_binding(name)
        }
        Expression::ImportMeta(_) => true,
        _ => is_create_require_call(obj, callees),
    }
}

fn extract_resolve_or_create_require_specifier<'a>(
    call: &'a CallExpression<'a>,
    callees: &[String],
    has_binding: impl Fn(&str) -> bool,
) -> Option<&'a str> {
    let callee = call.callee.get_inner_expression();
    match callee {
        Expression::StaticMemberExpression(member)
            if member.property.name.as_str() == "resolve" =>
        {
            if is_resolve_receiver(member.object.get_inner_expression(), callees, &has_binding) {
                return first_string_literal_arg(call);
            }
            None
        }
        Expression::ComputedMemberExpression(member) => {
            let Expression::StringLiteral(prop) = member.expression.get_inner_expression() else {
                return None;
            };
            if prop.value.as_str() == Some("resolve")
                && is_resolve_receiver(member.object.get_inner_expression(), callees, &has_binding)
            {
                return first_string_literal_arg(call);
            }
            None
        }
        Expression::Identifier(ident) if has_binding(ident.name.as_str()) => {
            first_string_literal_arg(call)
        }
        _ if is_create_require_call(callee, callees) => first_string_literal_arg(call),
        _ => None,
    }
}

fn collect_express_view_engines<'a>(
    call: &'a CallExpression<'a>,
    record: &mut impl FnMut(u32, &'a str) -> bool,
) {
    let Expression::StaticMemberExpression(member) = call.callee.get_inner_expression() else {
        return;
    };
    if member.property.name.as_str() != "set" || call.arguments.len() < 2 {
        return;
    }
    let Some(key) = call
        .arguments
        .first()
        .and_then(|arg| arg.as_expression())
        .map(|arg| arg.get_inner_expression())
    else {
        return;
    };
    let Expression::StringLiteral(key_lit) = key else {
        return;
    };
    if key_lit.value.as_str() != Some("view engine") {
        return;
    }
    let Some(val) = call.arguments.get(1).and_then(|arg| arg.as_expression()) else {
        return;
    };
    collect_string_literals(val, record);
}

fn property_key_name<'a>(key: &'a PropertyKey<'a>) -> Option<&'a str> {
    match key {
        PropertyKey::StaticIdentifier(ident) => Some(ident.name.as_str()),
        PropertyKey::StringLiteral(lit) => lit.value.as_str(),
        _ => None,
    }
}

fn jsx_import_source_directive(comment: &str) -> Option<&str> {
    for line in comment.lines() {
        let trimmed = line.trim_start_matches(|ch: char| ch.is_whitespace() || ch == '*');
        if let Some(rest) = trimmed.strip_prefix("@jsxImportSource")
            && rest.starts_with(char::is_whitespace)
        {
            let specifier = rest.split_whitespace().next()?;
            if !specifier.is_empty() {
                return Some(specifier);
            }
        }
    }
    None
}

fn type_reference_directive(comment: &str) -> Option<&str> {
    let mut attributes = comment
        .strip_prefix('/')?
        .trim_start()
        .strip_prefix("<reference")?;
    if !attributes.starts_with(char::is_whitespace) {
        return None;
    }
    while !attributes.trim_start().starts_with(['/', '>']) {
        attributes = attributes.trim_start();
        let name_end = attributes.find(|ch: char| ch == '=' || ch.is_whitespace())?;
        let name = &attributes[..name_end];
        attributes = attributes[name_end..]
            .trim_start()
            .strip_prefix('=')?
            .trim_start();
        let quote = attributes.chars().next()?;
        if !matches!(quote, '\'' | '"') {
            return None;
        }
        attributes = &attributes[1..];
        let value_end = attributes.find(quote)?;
        let value = &attributes[..value_end];
        if name == "types" {
            return Some(value);
        }
        attributes = &attributes[value_end + 1..];
    }
    None
}

pub(crate) fn scan_io_error(action: &str, path: &Path, source: io::Error) -> io::Error {
    io::Error::new(
        source.kind(),
        format!("failed to {action} at {}: {source}", path.display()),
    )
}

pub(crate) fn scan_limit_error(
    kind: &str,
    limit: impl std::fmt::Display,
    path: &Path,
) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "source scan {kind} limit of {limit} exceeded at {}",
            path.display()
        ),
    )
}

/// Zero-allocation package name extractor returning a slice into `specifier`.
///
/// Rejects (returns `None`):
/// - URL schemes / protocols (`bun:test`, `node:fs`, `npm:lodash`, `data:...`)
/// - Empty-scope path aliases (`@/components`)
/// - Bare `@scope` with no `/name`
/// - Aliases starting with `~`, `#`, `.`, `/` (path-relative or subpath imports)
/// - Segments containing whitespace or characters that npm names never have
///
/// Returns `Some(name)` for valid shapes:
/// - `react` → `react`
/// - `react/jsx-runtime` → `react`
/// - `@types/node` → `@types/node`
/// - `@scope/pkg/sub/path` → `@scope/pkg`
#[inline]
pub fn extract_package_name_str(specifier: &str) -> Option<&str> {
    let bytes = specifier.as_bytes();
    let &first = bytes.first()?;
    // Path-relative, subpath-import, and tilde-alias prefixes.
    if matches!(first, b'~' | b'#' | b'.' | b'/') {
        return None;
    }

    // Reject protocol schemes — `bun:test`, `node:fs`, `npm:lodash`,
    // `data:...`, etc. Detected as a `:` before any `/`.
    let first_slash = memchr::memchr(b'/', bytes);
    if let Some(colon) = memchr::memchr(b':', bytes)
        && colon < first_slash.unwrap_or(usize::MAX)
    {
        return None;
    }

    if first == b'@' {
        // Scoped: `@<scope>/<name>` (with optional `/subpath`).
        let slash1 = first_slash?;
        let scope = &specifier[1..slash1];
        let after_slash1 = &bytes[slash1 + 1..];
        let name_end =
            slash1 + 1 + memchr::memchr(b'/', after_slash1).unwrap_or(after_slash1.len());
        let name = &specifier[slash1 + 1..name_end];
        if !is_valid_npm_segment(scope) || !is_valid_npm_segment(name) {
            return None;
        }
        Some(&specifier[..name_end])
    } else {
        let end = first_slash.unwrap_or(bytes.len());
        let name = &specifier[..end];
        if !is_valid_npm_segment(name) {
            return None;
        }
        Some(name)
    }
}

/// Extract the package name from an import specifier, returning `None`
/// when the specifier cannot possibly be a valid npm package name.
#[inline]
pub fn extract_package_name(specifier: &str) -> Option<String> {
    extract_package_name_str(specifier).map(str::to_owned)
}

/// Conservative npm-name segment validator. Rejects shapes that
/// cannot be valid npm names without over-rejecting legacy uppercase
/// packages (`JSONStream`, `Base64`, etc.).
///
/// Rules:
/// - Non-empty
/// - First character isn't `.` or `_` (npm forbids both)
/// - Every character is ASCII-alphanumeric, `-`, `_`, or `.`
#[inline]
fn is_valid_npm_segment(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if first == b'.' || first == b'_' {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

// ─── Project-Local Import Aliases ──────────────────────────────────

#[derive(Debug)]
struct BaseUrlRoot {
    path: PathBuf,
    project_dir: PathBuf,
    /// Cloned project directory handle pinned to the scanner's opened root so
    /// lazy `package.json` checks stay bound to the same directory tree.
    project_handle: Option<Dir>,
    /// Opened handle to the in-project `baseUrl` directory pinned to the
    /// scanner's project handle so lazy probes stay bound to the same tree as
    /// source discovery and top-level enumeration. `None` only when `baseUrl`
    /// points outside `project_dir` or traverses a symlink.
    base_dir: Option<Dir>,
    /// ASCII-lowercased top-level directory entry names and file stems directly
    /// under `path`. When `Some`, any pure-ASCII specifier whose first path
    /// segment (or stem, for single-segment specifiers) is absent from this set
    /// cannot resolve under `path` and short-circuits with zero syscalls.
    top_level_names: Option<HashSet<String>>,
    /// Lazily loaded package names declared in `project_dir/package.json`.
    /// Consulted only when a `baseUrl` probe resolves solely to a `.d.ts` file
    /// so ambient module shims (`src/left-pad.d.ts`) never shadow real packages.
    declared_packages: std::sync::OnceLock<HashSet<String>>,
    /// Memoized resolution cache for specifiers that pass the top-level filter
    /// (or when `read_dir` was unavailable).
    cache: DashMap<String, bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BaseUrlResolution {
    None,
    RuntimeOrDir,
    DeclarationOnly(String),
}

const BASE_URL_TOP_LEVEL_ENTRY_CAP: usize = 2048;
const BASE_URL_DTS_SHIM_INSPECT_CAP_BYTES: u64 = 64 * 1024;

impl BaseUrlRoot {
    fn new(project_handle: Option<&Dir>, project_dir: &Path, base_url_raw: &str) -> Self {
        let path = project_dir.join(base_url_raw);
        let (base_dir, top_level_names) =
            open_base_url_dir_and_names_with_hook(project_handle, project_dir, base_url_raw, || {});
        Self {
            path,
            project_dir: project_dir.to_path_buf(),
            project_handle: project_handle.and_then(|dir| dir.try_clone().ok()),
            base_dir,
            top_level_names,
            declared_packages: std::sync::OnceLock::new(),
            cache: DashMap::new(),
        }
    }

    fn read_base_url_dts_snippet(&self, rel_dts: &str) -> Option<String> {
        use std::io::Read as _;

        if !is_safe_base_url_relative_specifier(rel_dts) {
            return None;
        }
        let file = match &self.base_dir {
            Some(dir) => {
                let opened = dir.open(rel_dts).ok()?;
                if !opened.metadata().ok()?.is_file() {
                    return None;
                }
                opened
            }
            None => {
                let target = self.path.join(rel_dts);
                let meta = std::fs::symlink_metadata(&target).ok()?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return None;
                }
                let opened = std::fs::File::open(target).ok()?;
                if !opened.metadata().ok()?.is_file() {
                    return None;
                }
                cap_std::fs::File::from_std(opened)
            }
        };
        let mut buf = Vec::new();
        file.take(BASE_URL_DTS_SHIM_INSPECT_CAP_BYTES)
            .read_to_end(&mut buf)
            .ok()?;
        Some(String::from_utf8_lossy(&buf).into_owned())
    }

    fn is_external_package_declaration_shim(&self, specifier: &str, rel_dts: &str) -> bool {
        let Some(pkg) = extract_package_name_str(specifier) else {
            return false;
        };
        let declared = self.declared_packages.get_or_init(|| {
            let mut out = HashSet::new();
            let raw = match &self.project_handle {
                Some(project) => {
                    read_regular_config_in_dir(project, &self.project_dir, "package.json")
                        .ok()
                        .flatten()
                }
                None => lpm_common::read_text_file_capped(
                    &self.project_dir.join("package.json"),
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                )
                .ok(),
            };
            let Some(raw) = raw else {
                return out;
            };
            let Ok(val) =
                serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw))
            else {
                return out;
            };
            for section in [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ] {
                if let Some(map) = val.get(section).and_then(serde_json::Value::as_object) {
                    for key in map.keys() {
                        out.insert(key.clone());
                    }
                }
            }
            out
        });
        if declared.contains(pkg) {
            return true;
        }
        if self
            .read_base_url_dts_snippet(rel_dts)
            .is_some_and(|content| dts_declares_ambient_module_for(&content, specifier, pkg))
        {
            return true;
        }
        // Only check project-local `node_modules` (not ancestor directories up to
        // `$HOME`) so an unrelated global/parent package never shadows a local `.d.ts`.
        self.project_dir.join("node_modules").join(pkg).is_dir()
    }

    fn resolves(&self, specifier: &str) -> bool {
        if specifier.is_empty() {
            return false;
        }
        if let Some(top_level) = &self.top_level_names
            && can_short_circuit_base_url(top_level, specifier)
        {
            return false;
        }
        if let Some(cached) = self.cache.get(specifier) {
            return *cached;
        }
        let resolution = match &self.base_dir {
            Some(dir) => specifier_resolves_under_base_url_dir(dir, specifier),
            None => specifier_resolves_under_base_url_uncached(&self.path, specifier),
        };
        let resolved = match resolution {
            BaseUrlResolution::None => false,
            BaseUrlResolution::RuntimeOrDir => true,
            BaseUrlResolution::DeclarationOnly(rel_dts) => {
                !self.is_external_package_declaration_shim(specifier, &rel_dts)
            }
        };
        self.cache.insert(specifier.to_owned(), resolved);
        resolved
    }
}

/// Detect ambient external-module shims (`declare module "pkg"` or
/// `declare module "pkg/*"`) inside a `.d.ts` file placed under `baseUrl`,
/// ignoring comments and string literals.
fn dts_declares_ambient_module_for(content: &str, specifier: &str, pkg: &str) -> bool {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let skip_ws_and_comments = |mut idx: usize| -> usize {
        while idx < len {
            let b = bytes[idx];
            if b.is_ascii_whitespace() {
                idx += 1;
            } else if b == b'/' && idx + 1 < len && bytes[idx + 1] == b'/' {
                idx += 2;
                while idx < len && bytes[idx] != b'\n' {
                    idx += 1;
                }
            } else if b == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
                idx += 2;
                while idx + 1 < len && !(bytes[idx] == b'*' && bytes[idx + 1] == b'/') {
                    idx += 1;
                }
                idx = (idx + 2).min(len);
            } else {
                break;
            }
        }
        idx
    };

    while i < len {
        let next = skip_ws_and_comments(i);
        if next != i {
            i = next;
            continue;
        }
        let b = bytes[i];
        // Skip string and template literals so commented/quoted examples don't trigger.
        if b == b'"' || b == b'\'' || b == b'`' {
            let quote = b;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if is_ident(b) {
            let start = i;
            while i < len && is_ident(bytes[i]) {
                i += 1;
            }
            if &content[start..i] == "declare" {
                let mod_start = skip_ws_and_comments(i);
                // Require at least one separator (whitespace or comment) between `declare` and `module`.
                if mod_start > i
                    && content[mod_start..].starts_with("module")
                    && !bytes
                        .get(mod_start + "module".len())
                        .copied()
                        .is_some_and(is_ident)
                {
                    let quote_pos = skip_ws_and_comments(mod_start + "module".len());
                    if let Some(&q @ (b'"' | b'\'')) = bytes.get(quote_pos) {
                        let mut end = quote_pos + 1;
                        while end < len && bytes[end] != q && bytes[end] != b'\n' {
                            if bytes[end] == b'\\' {
                                end = (end + 2).min(len);
                                continue;
                            }
                            end += 1;
                        }
                        if end < len && bytes[end] == q {
                            let target = &content[quote_pos + 1..end];
                            if target == specifier
                                || target == pkg
                                || target
                                    .strip_suffix('*')
                                    .is_some_and(|prefix| specifier.starts_with(prefix))
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
fn read_base_url_top_level_names_from_handle(
    project_handle: Option<&Dir>,
    project_dir: &Path,
    base_url_raw: &str,
) -> Option<HashSet<String>> {
    open_base_url_dir_and_names_with_hook(project_handle, project_dir, base_url_raw, || {}).1
}

#[cfg(all(test, unix))]
fn read_base_url_top_level_names_with_hook(
    project_handle: Option<&Dir>,
    project_dir: &Path,
    base_url_raw: &str,
    after_root_open: impl FnOnce(),
) -> Option<HashSet<String>> {
    open_base_url_dir_and_names_with_hook(
        project_handle,
        project_dir,
        base_url_raw,
        after_root_open,
    )
    .1
}

fn open_base_url_dir_and_names_with_hook(
    project_handle: Option<&Dir>,
    project_dir: &Path,
    base_url_raw: &str,
    after_root_open: impl FnOnce(),
) -> (Option<Dir>, Option<HashSet<String>>) {
    // Only open and enumerate `baseUrl` via the project handle when it stays
    // lexically inside the project directory (no `..` escapes) and traverses no
    // symlinks; otherwise fall back to lazy per-specifier path probing.
    let raw_path = Path::new(base_url_raw);
    let rel = if raw_path.is_absolute() {
        let Ok(stripped) = raw_path.strip_prefix(project_dir) else {
            return (None, None);
        };
        stripped
    } else {
        raw_path
    };
    let mut segments = Vec::new();
    for component in rel.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(segment) => segments.push(segment),
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return (None, None),
        }
    }
    let mut dir = match project_handle {
        Some(handle) => match handle.try_clone() {
            Ok(cloned) => cloned,
            Err(_) => return (None, None),
        },
        None => match Dir::open_ambient_dir(project_dir, cap_std::ambient_authority()) {
            Ok(opened) => opened,
            Err(_) => return (None, None),
        },
    };
    after_root_open();
    for segment in segments {
        dir = match dir.open_dir_nofollow(segment) {
            Ok(next) => next,
            Err(_) => return (None, None),
        };
    }
    let entries = match dir.entries() {
        Ok(entries) => entries,
        Err(_) => return (Some(dir), None),
    };
    let mut names = HashSet::new();
    let mut entry_count = 0usize;
    for entry in entries {
        entry_count += 1;
        if entry_count > BASE_URL_TOP_LEVEL_ENTRY_CAP {
            return (Some(dir), None);
        }
        let Ok(entry) = entry else {
            return (Some(dir), None);
        };
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            // Non-UTF-8 entry under baseUrl: disable negative filter so we never
            // falsely reject a matching import.
            return (Some(dir), None);
        };
        let lower = name_str.to_ascii_lowercase();
        names.insert(lower.clone());
        if let Some(stem) = Path::new(name_str).file_stem().and_then(|s| s.to_str())
            && stem != name_str
        {
            names.insert(stem.to_ascii_lowercase());
        }
        // Strip multi-part declaration suffixes so top-level `foo.d.ts` isn't
        // rejected by the negative cache when imported as `foo` or `foo.js`.
        for dts_suffix in [".d.ts", ".d.mts", ".d.cts"] {
            if let Some(dts_stem) = lower.strip_suffix(dts_suffix)
                && !dts_stem.is_empty()
            {
                names.insert(dts_stem.to_string());
                break;
            }
        }
    }
    (Some(dir), Some(names))
}

#[inline]
fn top_level_contains_ascii_ci(top_level: &HashSet<String>, segment: &str) -> bool {
    if segment.bytes().all(|b| !b.is_ascii_uppercase()) {
        top_level.contains(segment)
    } else {
        top_level.contains(&segment.to_ascii_lowercase())
    }
}

/// Returns `true` ONLY when `specifier` is provably absent under `base_url_root`
/// given the directory's top-level entries, on both case-sensitive and
/// case-insensitive filesystems.
fn can_short_circuit_base_url(top_level: &HashSet<String>, specifier: &str) -> bool {
    let bytes = specifier.as_bytes();
    if memchr::memchr(b'\\', bytes).is_some() {
        return false;
    }
    if let Some(slash) = memchr::memchr(b'/', bytes) {
        let first = &specifier[..slash];
        if first.is_empty() || first == "." || first == ".." || !first.is_ascii() {
            return false;
        }
        !top_level_contains_ascii_ci(top_level, first)
    } else {
        if specifier == "." || specifier == ".." || !specifier.is_ascii() {
            return false;
        }
        if top_level_contains_ascii_ci(top_level, specifier) {
            return false;
        }
        if let Some(stem) = Path::new(specifier).file_stem().and_then(|s| s.to_str())
            && stem != specifier
            && top_level_contains_ascii_ci(top_level, stem)
        {
            return false;
        }
        true
    }
}

/// User-declared import alias prefixes that resolve to local source
/// files, not packages.
///
/// Populated from (in order; first present wins for TS-style paths):
/// 1. `tsconfig.json` `compilerOptions.paths`
/// 2. `jsconfig.json` `compilerOptions.paths`
/// 3. `lpm.config.json` `importAlias` (additive — shadcn-style)
///
/// Patterns ending in `/*` or `*` are stored as prefix matches; bare
/// keys are stored as exact matches. Prefixes are sorted longest-first
/// so more-specific patterns shadow generic ones at match time.
#[derive(Debug, Default)]
pub struct ProjectAliases {
    prefixes: Vec<String>,
    exact: HashSet<String>,
    base_url_roots: Vec<BaseUrlRoot>,
}

pub(crate) fn read_regular_config_bytes_in_dir(
    project: &Dir,
    project_dir: &Path,
    name: &str,
) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read as _;
    let display_path = project_dir.join(name);
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK);
    let opened = match project.open_with(name, &options) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
    };
    let metadata = opened
        .metadata()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("not a regular file at {}", display_path.display()),
        ));
    }
    let cap = lpm_common::CONFIG_FILE_SIZE_CAP_BYTES;
    if metadata.len() > cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "config file {} exceeds {} byte cap ({} bytes)",
                display_path.display(),
                cap,
                metadata.len()
            ),
        ));
    }
    let mut buf = Vec::with_capacity((metadata.len() as usize).min(cap as usize));
    opened
        .into_std()
        .take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if buf.len() as u64 > cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "config file {} exceeds {} byte cap",
                display_path.display(),
                cap
            ),
        ));
    }
    Ok(Some(buf))
}

pub(crate) fn read_regular_config_in_dir(
    project: &Dir,
    project_dir: &Path,
    name: &str,
) -> io::Result<Option<String>> {
    let display_path = project_dir.join(name);
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK);
    let opened = match project.open_with(name, &options) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
    };
    let metadata = opened
        .metadata()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("not a regular file at {}", display_path.display()),
        ));
    }
    lpm_common::read_text_file_capped_from_open_file_with_known_size(
        opened.into_std(),
        &display_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        metadata.len(),
    )
    .map(Some)
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

impl ProjectAliases {
    /// Load aliases from the project's TS/JS config files. Missing or
    /// malformed files are silently ignored — the scanner still works,
    /// it just won't filter aliases.
    pub fn load(project_dir: &Path) -> Self {
        let handle = Dir::open_ambient_dir(project_dir, cap_std::ambient_authority()).ok();
        Self::load_with_handle(handle.as_ref(), project_dir)
    }

    fn load_in_dir(project: &Dir, project_dir: &Path) -> Self {
        Self::load_with_handle(Some(project), project_dir)
    }

    fn load_with_handle(project_handle: Option<&Dir>, project_dir: &Path) -> Self {
        let mut aliases = ProjectAliases::default();
        let read = |cfg: &str| -> Option<String> {
            match project_handle {
                Some(project) => read_regular_config_in_dir(project, project_dir, cfg)
                    .ok()
                    .flatten(),
                None => lpm_common::read_text_file_capped(
                    &project_dir.join(cfg),
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                )
                .ok(),
            }
        };

        for cfg in ["tsconfig.json", "jsconfig.json"] {
            if let Some(content) = read(cfg)
                && absorb_ts_config(&content, project_handle, project_dir, &mut aliases)
            {
                break;
            }
        }

        if let Some(content) = read("lpm.config.json") {
            absorb_lpm_import_alias(&content, &mut aliases);
        }

        aliases.prefixes.sort_by_key(|p| std::cmp::Reverse(p.len()));
        aliases
    }

    fn load_checked_with_tsconfig_in_dir(
        project: &Dir,
        project_dir: &Path,
    ) -> io::Result<(Self, Option<String>)> {
        let mut aliases = Self::default();
        let mut tsconfig_content = None;
        for name in ["tsconfig.json", "jsconfig.json"] {
            if let Some(content) = read_regular_config_in_dir(project, project_dir, name)? {
                let absorbed = absorb_ts_config(
                    lpm_common::strip_utf8_bom_str(&content),
                    Some(project),
                    project_dir,
                    &mut aliases,
                );
                if name == "tsconfig.json" {
                    tsconfig_content = Some(content);
                }
                if absorbed {
                    break;
                }
            }
        }
        if let Some(content) = read_regular_config_in_dir(project, project_dir, "lpm.config.json")?
        {
            absorb_lpm_import_alias(lpm_common::strip_utf8_bom_str(&content), &mut aliases);
        }
        aliases
            .prefixes
            .sort_by_key(|prefix| std::cmp::Reverse(prefix.len()));
        Ok((aliases, tsconfig_content))
    }

    /// Does this specifier match a user-declared alias?
    pub fn matches(&self, specifier: &str) -> bool {
        if self.exact.contains(specifier) {
            return true;
        }
        self.prefixes
            .iter()
            .any(|p| specifier.starts_with(p) || specifier == p.trim_end_matches('/'))
            || self
                .base_url_roots
                .iter()
                .any(|root| root.resolves(specifier))
    }
}

/// Parse the input as JSONC (JSON + `//` / `/* */` comments + trailing
/// commas) and absorb `compilerOptions.paths` aliases plus a `baseUrl`
/// root when present. Returns true when the config contributed at least
/// one aliasing rule.
fn absorb_ts_config(
    content: &str,
    project_handle: Option<&Dir>,
    project_dir: &Path,
    aliases: &mut ProjectAliases,
) -> bool {
    let stripped = strip_trailing_commas(&strip_jsonc_comments(content));
    let value: serde_json::Value = match serde_json::from_str(&stripped) {
        Ok(v) => v,
        Err(_) => return false,
    };

    let compiler_options = match value.get("compilerOptions") {
        Some(options) => options,
        None => return false,
    };

    let mut found = false;

    if let Some(paths) = compiler_options.get("paths").and_then(|p| p.as_object()) {
        for key in paths.keys() {
            absorb_alias_key(key, aliases);
        }
        found = found || !paths.is_empty();
    }

    if let Some(base_url) = compiler_options.get("baseUrl").and_then(|v| v.as_str()) {
        let trimmed = base_url.trim();
        if !trimmed.is_empty() {
            aliases
                .base_url_roots
                .push(BaseUrlRoot::new(project_handle, project_dir, trimmed));
            found = true;
        }
    }

    found
}

/// Absorb the `importAlias` field from an `lpm.config.json`.
fn absorb_lpm_import_alias(content: &str, aliases: &mut ProjectAliases) {
    let value: serde_json::Value = match serde_json::from_str(content) {
        Ok(v) => v,
        Err(_) => return,
    };
    if let Some(prefix) = value
        .get("importAlias")
        .and_then(|v| v.as_str())
        .and_then(lpm_source_config::import_alias_prefix)
    {
        aliases.prefixes.push(prefix);
    }
}

fn absorb_alias_key(key: &str, aliases: &mut ProjectAliases) {
    if let Some(prefix) = key.strip_suffix("/*") {
        // `@/*` → prefix `@/`
        aliases.prefixes.push(format!("{prefix}/"));
    } else if let Some(prefix) = key.strip_suffix('*') {
        // `@components*` → prefix `@components`
        aliases.prefixes.push(prefix.to_string());
    } else if key.ends_with('/') {
        // Already a prefix: `@/`
        aliases.prefixes.push(key.to_string());
    } else {
        aliases.exact.insert(key.to_string());
    }
}

static LOCAL_IMPORT_EXTENSIONS: &[&str] = &[
    "js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts", "json", "css", "scss", "sass", "less",
    "md", "mdx",
];

static LOCAL_DECLARATION_EXTENSIONS: &[&str] = &["d.ts", "d.mts", "d.cts"];

fn is_declaration_specifier(specifier: &str) -> bool {
    specifier.ends_with(".d.ts") || specifier.ends_with(".d.mts") || specifier.ends_with(".d.cts")
}

fn is_safe_base_url_relative_specifier(specifier: &str) -> bool {
    if specifier.is_empty()
        || specifier.contains('\0')
        || specifier.contains('\\')
        || specifier.starts_with('/')
    {
        return false;
    }
    let mut has_normal = false;
    for component in Path::new(specifier).components() {
        match component {
            std::path::Component::Normal(_) => has_normal = true,
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return false,
        }
    }
    has_normal
}

fn ts_remapped_specifier_extensions(
    specifier: &str,
) -> Option<(&str, &'static [&'static str], &'static [&'static str])> {
    let (stem, runtime_replacements, decl_replacements): (
        &str,
        &'static [&'static str],
        &'static [&'static str],
    ) = if let Some(stem) = specifier.strip_suffix(".js") {
        (stem, &["ts", "tsx", "jsx"], &["d.ts"])
    } else if let Some(stem) = specifier.strip_suffix(".jsx") {
        (stem, &["tsx", "ts", "js"], &["d.ts"])
    } else if let Some(stem) = specifier.strip_suffix(".mjs") {
        (stem, &["mts"], &["d.mts"])
    } else {
        let stem = specifier.strip_suffix(".cjs")?;
        (stem, &["cts"], &["d.cts"])
    };
    if stem.is_empty() || stem.ends_with('/') {
        return None;
    }
    Some((stem, runtime_replacements, decl_replacements))
}

fn specifier_resolves_under_base_url_dir(base_dir: &Dir, specifier: &str) -> BaseUrlResolution {
    if !is_safe_base_url_relative_specifier(specifier) {
        return BaseUrlResolution::None;
    }

    if let Ok(metadata) = base_dir.metadata(specifier) {
        if metadata.is_dir() {
            return BaseUrlResolution::RuntimeOrDir;
        }
        if metadata.is_file() {
            return if is_declaration_specifier(specifier) {
                BaseUrlResolution::DeclarationOnly(specifier.to_owned())
            } else {
                BaseUrlResolution::RuntimeOrDir
            };
        }
    }

    let mut candidate = String::with_capacity(specifier.len() + 6);
    let mut remapped_decl: Option<(&str, &'static [&'static str])> = None;
    if let Some((stem, runtime_replacements, decl_replacements)) =
        ts_remapped_specifier_extensions(specifier)
    {
        candidate.push_str(stem);
        let stem_len = candidate.len();
        for extension in runtime_replacements {
            candidate.truncate(stem_len);
            candidate.push('.');
            candidate.push_str(extension);
            if base_dir
                .metadata(&candidate)
                .is_ok_and(|metadata| metadata.is_file())
            {
                return BaseUrlResolution::RuntimeOrDir;
            }
        }
        remapped_decl = Some((stem, decl_replacements));
        candidate.clear();
    }

    candidate.push_str(specifier);
    let base_len = candidate.len();
    for extension in LOCAL_IMPORT_EXTENSIONS {
        candidate.truncate(base_len);
        candidate.push('.');
        candidate.push_str(extension);
        if base_dir
            .metadata(&candidate)
            .is_ok_and(|metadata| metadata.is_file())
        {
            return BaseUrlResolution::RuntimeOrDir;
        }
    }

    if let Some((stem, decl_replacements)) = remapped_decl {
        candidate.clear();
        candidate.push_str(stem);
        let stem_len = candidate.len();
        for extension in decl_replacements {
            candidate.truncate(stem_len);
            candidate.push('.');
            candidate.push_str(extension);
            if base_dir
                .metadata(&candidate)
                .is_ok_and(|metadata| metadata.is_file())
            {
                return BaseUrlResolution::DeclarationOnly(candidate);
            }
        }
    }

    candidate.clear();
    candidate.push_str(specifier);
    for extension in LOCAL_DECLARATION_EXTENSIONS {
        candidate.truncate(base_len);
        candidate.push('.');
        candidate.push_str(extension);
        if base_dir
            .metadata(&candidate)
            .is_ok_and(|metadata| metadata.is_file())
        {
            return BaseUrlResolution::DeclarationOnly(candidate);
        }
    }

    BaseUrlResolution::None
}

fn specifier_resolves_under_base_url_uncached(
    base_url_root: &Path,
    specifier: &str,
) -> BaseUrlResolution {
    if !is_safe_base_url_relative_specifier(specifier) {
        return BaseUrlResolution::None;
    }

    let base_probe = base_url_root.join(specifier);
    if let Ok(metadata) = std::fs::metadata(&base_probe) {
        if metadata.is_dir() {
            return BaseUrlResolution::RuntimeOrDir;
        }
        if metadata.is_file() {
            return if is_declaration_specifier(specifier) {
                BaseUrlResolution::DeclarationOnly(specifier.to_owned())
            } else {
                BaseUrlResolution::RuntimeOrDir
            };
        }
    }

    let probe_stem_extensions = |stem: &str, extensions: &[&str]| -> Option<String> {
        let stem_path = base_url_root.join(stem);
        if let Some(stem_str) = stem_path.to_str() {
            let mut candidate = String::with_capacity(stem_str.len() + 6);
            candidate.push_str(stem_str);
            let stem_len = candidate.len();
            for extension in extensions {
                candidate.truncate(stem_len);
                candidate.push('.');
                candidate.push_str(extension);
                if Path::new(&candidate).is_file() {
                    return Some(format!("{stem}.{extension}"));
                }
            }
        } else {
            let mut candidate = String::with_capacity(stem.len() + 6);
            candidate.push_str(stem);
            let stem_len = candidate.len();
            for extension in extensions {
                candidate.truncate(stem_len);
                candidate.push('.');
                candidate.push_str(extension);
                if base_url_root.join(&candidate).is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    };

    let mut remapped_decl: Option<(&str, &'static [&'static str])> = None;
    if let Some((stem, runtime_replacements, decl_replacements)) =
        ts_remapped_specifier_extensions(specifier)
    {
        if probe_stem_extensions(stem, runtime_replacements).is_some() {
            return BaseUrlResolution::RuntimeOrDir;
        }
        remapped_decl = Some((stem, decl_replacements));
    }

    let mut buf = base_probe.to_str().map(|s| {
        let mut out = String::with_capacity(s.len() + 6);
        out.push_str(s);
        out
    });
    if probe_extensions_on_base(&mut buf, base_url_root, specifier, LOCAL_IMPORT_EXTENSIONS)
        .is_some()
    {
        return BaseUrlResolution::RuntimeOrDir;
    }

    if let Some((stem, decl_replacements)) = remapped_decl
        && let Some(rel) = probe_stem_extensions(stem, decl_replacements)
    {
        return BaseUrlResolution::DeclarationOnly(rel);
    }

    if let Some(ext) = probe_extensions_on_base(
        &mut buf,
        base_url_root,
        specifier,
        LOCAL_DECLARATION_EXTENSIONS,
    ) {
        return BaseUrlResolution::DeclarationOnly(format!("{specifier}.{ext}"));
    }

    BaseUrlResolution::None
}

fn probe_extensions_on_base(
    buf: &mut Option<String>,
    base_url_root: &Path,
    specifier: &str,
    extensions: &[&'static str],
) -> Option<&'static str> {
    if let Some(candidate) = buf.as_mut() {
        let base_len = candidate.len();
        for &extension in extensions {
            candidate.truncate(base_len);
            candidate.push('.');
            candidate.push_str(extension);
            if Path::new(candidate.as_str()).is_file() {
                return Some(extension);
            }
        }
        candidate.truncate(base_len);
    } else {
        let mut candidate = String::with_capacity(specifier.len() + 6);
        candidate.push_str(specifier);
        let base_len = candidate.len();
        for &extension in extensions {
            candidate.truncate(base_len);
            candidate.push('.');
            candidate.push_str(extension);
            if base_url_root.join(&candidate).is_file() {
                return Some(extension);
            }
        }
    }
    None
}

/// Parses JSON with comments and trailing commas, as tsconfig files use.
pub fn parse_jsonc(input: &str) -> Option<serde_json::Value> {
    let input = lpm_common::strip_utf8_bom_str(input);
    serde_json::from_str(&strip_trailing_commas(&strip_jsonc_comments(input))).ok()
}

/// Strip `//` line comments and `/* … */` block comments from JSONC
/// input, preserving string contents. Quote-state aware so `"//"` and
/// `"/*"` inside string literals survive untouched.
fn strip_jsonc_comments_inner(
    input: &str,
    reject_unterminated: bool,
) -> Result<String, &'static str> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;
    let mut escape = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if escape {
                escape = false;
                continue;
            }
            if c == '\\' {
                escape = true;
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            continue;
        }
        if c == '/' {
            match chars.peek() {
                Some('/') => {
                    while let Some(&n) = chars.peek() {
                        chars.next();
                        if n == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                    continue;
                }
                Some('*') => {
                    chars.next();
                    let mut prev = '\0';
                    let mut closed = false;
                    for n in chars.by_ref() {
                        if prev == '*' && n == '/' {
                            closed = true;
                            break;
                        }
                        prev = n;
                    }
                    if reject_unterminated && !closed {
                        return Err("unterminated block comment in JSONC");
                    }
                    continue;
                }
                _ => {}
            }
        }
        out.push(c);
    }
    Ok(out)
}

pub(crate) fn strip_jsonc_comments_checked(input: &str) -> Result<String, &'static str> {
    strip_jsonc_comments_inner(input, true)
}

pub(crate) fn strip_jsonc_comments(input: &str) -> String {
    strip_jsonc_comments_inner(input, false).expect("non-strict JSONC stripping cannot fail")
}

/// Replace trailing commas before `}` / `]` with nothing — JSONC
/// tolerates them, strict JSON doesn't. Quote-state aware so commas
/// inside string literals are left alone.
pub(crate) fn strip_trailing_commas(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut in_string = false;
    let mut escape = false;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if in_string {
            out.push(c);
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if c == '\\' {
                escape = true;
                i += 1;
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == ',' {
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                j += 1;
            }
            if j < bytes.len() {
                let next = bytes[j] as char;
                if next == '}' || next == ']' {
                    i += 1;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

// ─── Tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phantom::*;

    #[test]
    fn extract_package_name_plain() {
        assert_eq!(extract_package_name("react"), Some("react".to_string()));
        assert_eq!(
            extract_package_name("react/jsx-runtime"),
            Some("react".to_string())
        );
    }

    #[test]
    fn extract_package_name_scoped() {
        assert_eq!(
            extract_package_name("@types/node"),
            Some("@types/node".to_string())
        );
        assert_eq!(
            extract_package_name("@scope/pkg/sub/path"),
            Some("@scope/pkg".to_string())
        );
        assert_eq!(
            extract_package_name("@lpm.dev/owner.tool"),
            Some("@lpm.dev/owner.tool".to_string())
        );
    }

    #[test]
    fn extract_package_name_rejects_empty_scope() {
        // `@/foo` is a TS path alias — empty scope is never valid npm.
        assert_eq!(extract_package_name("@/components"), None);
        assert_eq!(extract_package_name("@/components/Button"), None);
    }

    #[test]
    fn extract_package_name_rejects_bare_scope() {
        // `@scope` with no `/name` — incomplete.
        assert_eq!(extract_package_name("@scope"), None);
    }

    #[test]
    fn extract_package_name_rejects_alias_prefixes() {
        assert_eq!(extract_package_name("~/lib"), None);
        assert_eq!(extract_package_name("#imports/foo"), None);
        assert_eq!(extract_package_name("#foo"), None);
    }

    #[test]
    fn extract_package_name_rejects_protocol_schemes() {
        assert_eq!(extract_package_name("bun:test"), None);
        assert_eq!(extract_package_name("node:fs"), None);
        assert_eq!(extract_package_name("npm:lodash"), None);
        assert_eq!(extract_package_name("data:text/plain,foo"), None);
        assert_eq!(extract_package_name("jsr:@foo/bar"), None);
    }

    #[test]
    fn extract_package_name_rejects_invalid_segments() {
        assert_eq!(extract_package_name(".hidden"), None);
        assert_eq!(extract_package_name("_underscore"), None);
        assert_eq!(extract_package_name("foo!bar"), None);
    }

    #[test]
    fn is_valid_npm_segment_rules() {
        assert!(is_valid_npm_segment("react"));
        assert!(is_valid_npm_segment("react-dom"));
        assert!(is_valid_npm_segment("lodash.merge"));
        assert!(is_valid_npm_segment("JSONStream")); // legacy uppercase
        assert!(!is_valid_npm_segment(""));
        assert!(!is_valid_npm_segment(".hidden"));
        assert!(!is_valid_npm_segment("_under"));
        assert!(!is_valid_npm_segment("has space"));
        assert!(!is_valid_npm_segment("has!bang"));
    }

    #[test]
    fn strip_jsonc_handles_comments_and_strings() {
        let input = r#"{
            // line comment
            "key": "value", /* block */
            "url": "https://example.com/path", // trailing
            "blob": "// not a comment"
        }"#;
        let out = strip_jsonc_comments(input);
        // Comments removed, strings preserved including embedded `//`.
        assert!(!out.contains("// line comment"));
        assert!(!out.contains("/* block */"));
        assert!(out.contains("https://example.com/path"));
        assert!(out.contains("// not a comment"));
    }

    #[test]
    fn strip_trailing_commas_basic() {
        let input = r#"{"a": 1, "b": [1, 2, 3,], "c": {"d": "e",},}"#;
        let out = strip_trailing_commas(input);
        assert_eq!(out, r#"{"a": 1, "b": [1, 2, 3], "c": {"d": "e"}}"#);
    }

    #[test]
    fn strip_trailing_commas_preserves_string_commas() {
        let input = r#"{"k": "a,b,c,"}"#;
        let out = strip_trailing_commas(input);
        assert_eq!(out, r#"{"k": "a,b,c,"}"#);
    }

    #[test]
    fn project_aliases_load_tsconfig_paths() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{
                "compilerOptions": {
                    "baseUrl": ".",
                    "paths": {
                        "@/*": ["./*"],
                        "internal/*": ["./internal/*"],
                        "~/lib": ["./src/lib"]
                    }
                }
            }"#,
        )
        .unwrap();

        let aliases = ProjectAliases::load(dir.path());

        assert!(aliases.matches("@/components/Button"));
        assert!(aliases.matches("@/components"));
        assert!(aliases.matches("internal/foo"));
        assert!(aliases.matches("~/lib"));
        assert!(!aliases.matches("react"));
        assert!(!aliases.matches("@types/node"));
    }

    #[test]
    fn project_aliases_load_jsconfig_when_no_tsconfig() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("jsconfig.json"),
            r#"{ "compilerOptions": { "paths": { "@/*": ["./*"] } } }"#,
        )
        .unwrap();

        let aliases = ProjectAliases::load(dir.path());
        assert!(aliases.matches("@/foo"));
    }

    #[test]
    fn project_aliases_load_lpm_import_alias() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lpm.config.json"),
            r#"{ "importAlias": "@/" }"#,
        )
        .unwrap();

        let aliases = ProjectAliases::load(dir.path());
        assert!(aliases.matches("@/components"));
    }

    #[test]
    fn project_aliases_treat_baseurl_only_root_imports_as_local() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("components")).unwrap();
        std::fs::create_dir_all(dir.path().join("src/lib")).unwrap();
        std::fs::write(dir.path().join("components/Button.js"), "export default 1;").unwrap();
        std::fs::write(dir.path().join("src/lib/foo.ts"), "export default 1;").unwrap();
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{
                "compilerOptions": {
                    "baseUrl": "."
                }
            }"#,
        )
        .unwrap();

        let aliases = ProjectAliases::load(dir.path());

        assert!(aliases.matches("components/Button"));
        assert!(aliases.matches("src/lib/foo"));
        assert!(!aliases.matches("react"));
        assert!(!aliases.matches("@types/node"));
    }

    #[test]
    fn project_aliases_treat_bare_import_alias_as_prefix() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lpm.config.json"),
            r#"{ "importAlias": "components" }"#,
        )
        .unwrap();

        let aliases = ProjectAliases::load(dir.path());

        assert!(aliases.matches("components/Button"));
        assert!(aliases.matches("components/forms/input"));
        assert!(!aliases.matches("component-kit/Button"));
    }

    #[test]
    fn project_aliases_tolerates_jsonc_comments_and_trailing_commas() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("tsconfig.json"),
            r#"{
                // Project paths
                "compilerOptions": {
                    "paths": {
                        "@/*": ["./*"], // trailing comment
                    },
                },
            }"#,
        )
        .unwrap();

        let aliases = ProjectAliases::load(dir.path());
        assert!(aliases.matches("@/components"));
    }

    #[test]
    fn project_aliases_missing_config_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let aliases = ProjectAliases::load(dir.path());
        assert!(!aliases.matches("@/anything"));
    }

    #[test]
    fn scan_dir_stops_at_nested_package_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::write(root.join("root.js"), r#"import "root-pkg""#).unwrap();

        let child = root.join("child");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(child.join("package.json"), r#"{"name":"child"}"#).unwrap();
        std::fs::write(child.join("child.js"), r#"import "child-pkg""#).unwrap();

        let imports = scan_source_imports(root);
        let specifiers: HashSet<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();
        assert!(specifiers.contains("root-pkg"));
        assert!(!specifiers.contains("child-pkg"));
    }

    #[test]
    fn scan_file_filters_aliased_imports() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{ "compilerOptions": { "paths": { "@/*": ["./*"] } } }"#,
        )
        .unwrap();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::write(
            root.join("app.js"),
            r#"
            import { Button } from "@/components/Button";
            import React from "react";
            "#,
        )
        .unwrap();

        let imports = scan_source_imports(root);
        let specifiers: HashSet<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();
        assert!(specifiers.contains("react"));
        assert!(!specifiers.contains("@/components/Button"));
    }

    #[test]
    fn scan_file_filters_baseurl_only_imports() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{ "compilerOptions": { "baseUrl": "." } }"#,
        )
        .unwrap();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("components")).unwrap();
        std::fs::write(root.join("components/Button.js"), "export default 1;").unwrap();
        std::fs::write(
            root.join("src/app.js"),
            r#"
            import { Button } from "components/Button";
            import React from "react";
            "#,
        )
        .unwrap();

        let imports = scan_source_imports(root);
        let specifiers: HashSet<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();
        assert!(specifiers.contains("react"));
        assert!(!specifiers.contains("components/Button"));
    }

    #[test]
    fn scan_file_filters_bare_import_alias_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("lpm.config.json"),
            r#"{ "importAlias": "components" }"#,
        )
        .unwrap();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("components")).unwrap();
        std::fs::write(
            root.join("src/app.js"),
            r#"
            import { Button } from "components/Button";
            import React from "react";
            "#,
        )
        .unwrap();

        let imports = scan_source_imports(root);
        let specifiers: HashSet<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();
        assert!(specifiers.contains("react"));
        assert!(!specifiers.contains("components/Button"));
    }

    #[test]
    fn scan_file_filters_import_alias_prefixes_with_repeated_trailing_slashes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("lpm.config.json"),
            r#"{ "importAlias": "components//" }"#,
        )
        .unwrap();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/app.js"),
            r#"
            import { Button } from "components/Button";
            import React from "react";
            "#,
        )
        .unwrap();

        let imports = scan_source_imports(root);
        let specifiers: HashSet<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();
        assert!(specifiers.contains("react"));
        assert!(!specifiers.contains("components/Button"));
    }

    #[test]
    fn scan_source_imports_skips_declaration_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::create_dir_all(root.join("components/dialog")).unwrap();
        std::fs::write(
            root.join("components/dialog/Dialog.d.ts"),
            r#"
            import { ReactNode } from "react";
            export interface DialogProps {
                children?: ReactNode;
            }
            "#,
        )
        .unwrap();

        let imports = scan_source_imports(root);
        let specifiers: HashSet<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();
        assert!(
            !specifiers.contains("react"),
            "declaration files are type-only and must not contribute runtime import warnings"
        );
    }

    #[test]
    fn scan_source_imports_includes_mts_and_cts_runtime_modules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::write(root.join("module.mts"), r#"import "esm-package";"#).unwrap();
        std::fs::write(root.join("module.cts"), r#"require("commonjs-package");"#).unwrap();

        let imports = scan_source_imports(root);
        let specifiers: HashSet<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();

        assert!(specifiers.contains("esm-package"));
        assert!(specifiers.contains("commonjs-package"));
    }

    #[test]
    fn scan_source_imports_finds_multiline_and_repeated_imports() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::write(
            root.join("app.js"),
            r#"
            import {
                first
            } from "multiline-package";
            import "first-package"; import "second-package";
            "#,
        )
        .unwrap();

        let imports = scan_source_imports(root);
        let specifiers: HashSet<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();

        assert!(specifiers.contains("multiline-package"));
        assert!(specifiers.contains("first-package"));
        assert!(specifiers.contains("second-package"));
    }

    #[test]
    fn scan_source_imports_ignores_import_syntax_inside_comments_and_strings() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::write(
            root.join("app.js"),
            r#"
            const value = 1; // require("line-comment-package")
            const text = "import('string-package')";
            /* require("block-comment-package"); */
            import "real-package";
            console.log(value, text);
            "#,
        )
        .unwrap();

        let imports = scan_source_imports(root);
        let specifiers: HashSet<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();

        assert_eq!(specifiers, HashSet::from(["real-package"]));
    }

    #[cfg(unix)]
    #[test]
    fn scan_source_imports_does_not_follow_file_or_directory_symlinks() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = project.path();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("src/local.js"), r#"import "local-package";"#).unwrap();
        std::fs::write(
            outside.path().join("outside.js"),
            r#"import "outside-file-package";"#,
        )
        .unwrap();
        std::fs::create_dir(outside.path().join("tree")).unwrap();
        std::fs::write(
            outside.path().join("tree/index.js"),
            r#"import "outside-directory-package";"#,
        )
        .unwrap();
        symlink(
            outside.path().join("outside.js"),
            root.join("src/linked.js"),
        )
        .unwrap();
        symlink(outside.path().join("tree"), root.join("src/linked-tree")).unwrap();

        let imports = scan_source_imports(root);
        let specifiers: HashSet<&str> = imports.iter().map(|i| i.specifier.as_str()).collect();

        assert!(specifiers.contains("local-package"));
        assert!(!specifiers.contains("outside-file-package"));
        assert!(!specifiers.contains("outside-directory-package"));
    }

    fn restrictive_scan_limits() -> SourceScanLimits {
        SourceScanLimits {
            max_files: 100,
            max_file_bytes: 1024,
            max_total_bytes: 4096,
            max_depth: 16,
            max_imports: 100,
            max_entries: 1000,
        }
    }

    #[test]
    fn source_scan_rejects_file_counts_above_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("src/one.js"), "export default 1;").unwrap();
        std::fs::write(root.join("src/two.js"), "export default 2;").unwrap();
        let mut limits = restrictive_scan_limits();
        limits.max_files = 1;

        let error = scan_source_imports_with_limits(root, limits).unwrap_err();

        assert!(error.to_string().contains("file count"));
    }

    #[test]
    fn source_scan_rejects_individual_files_above_the_byte_limit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/index.js"),
            r#"import "package-with-a-long-name";"#,
        )
        .unwrap();
        let mut limits = restrictive_scan_limits();
        limits.max_file_bytes = 16;

        let error = scan_source_imports_with_limits(root, limits).unwrap_err();

        assert!(error.to_string().contains("per-file byte"));
    }

    #[test]
    fn source_scan_rejects_aggregate_source_bytes_above_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("src/one.js"), "export default 123456;").unwrap();
        std::fs::write(root.join("src/two.js"), "export default 123456;").unwrap();
        let mut limits = restrictive_scan_limits();
        limits.max_total_bytes = 30;

        let error = scan_source_imports_with_limits(root, limits).unwrap_err();

        assert!(error.to_string().contains("aggregate byte"));
    }

    #[test]
    fn source_scan_rejects_directory_depth_above_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/one/two")).unwrap();
        std::fs::write(root.join("src/one/two/index.js"), "export default 1;").unwrap();
        let mut limits = restrictive_scan_limits();
        limits.max_depth = 1;

        let error = scan_source_imports_with_limits(root, limits).unwrap_err();

        assert!(error.to_string().contains("directory depth"));
    }

    #[test]
    fn source_scan_rejects_import_findings_above_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/index.js"),
            r#"import "first-package"; import "second-package";"#,
        )
        .unwrap();
        let mut limits = restrictive_scan_limits();
        limits.max_imports = 1;

        let error = scan_source_imports_with_limits(root, limits).unwrap_err();

        assert!(error.to_string().contains("import finding"));
    }

    #[test]
    fn detect_phantom_deps_treats_only_exact_builtin_specifiers_as_builtins() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::write(
            root.join("app.js"),
            r#"
            import { readFile } from "fs/promises";
            import { connect } from "http2";
            import polyfill from "http2/browser";
            import punycode from "punycode/";
            import process from "process/browser";
            "#,
        )
        .unwrap();

        let result = detect_phantom_deps(root, &HashMap::new(), &HashSet::new());
        let names: HashSet<&str> = result
            .phantom_imports
            .iter()
            .map(|phantom| phantom.package_name.as_str())
            .collect();
        assert_eq!(names, HashSet::from(["http2", "process", "punycode"]));
    }

    #[test]
    fn detect_phantom_deps_skips_aliases_and_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"root"}"#).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{ "compilerOptions": { "paths": { "@/*": ["./*"] } } }"#,
        )
        .unwrap();
        std::fs::write(
            root.join("app.js"),
            r#"
            import { Button } from "@/components/Button";
            import { defineConfig } from "@pandacss/dev";
            "#,
        )
        .unwrap();

        // Nested child package — its imports must not pollute the parent's
        // phantom set, even though the parent doesn't declare `child-only-dep`.
        let child = root.join("child");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(child.join("package.json"), r#"{"name":"child"}"#).unwrap();
        std::fs::write(child.join("c.js"), r#"import "child-only-dep""#).unwrap();

        let declared = HashMap::new();
        let installed = HashSet::new();
        let result = detect_phantom_deps(root, &declared, &installed);

        let names: HashSet<&str> = result
            .phantom_imports
            .iter()
            .map(|p| p.package_name.as_str())
            .collect();
        assert!(names.contains("@pandacss/dev")); // real phantom
        assert!(!names.contains("@/components")); // alias — skipped
        assert!(!names.contains("child-only-dep")); // child boundary
    }

    #[test]
    fn base_url_resolution_short_circuits_external_packages_and_caches_local_hits() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/utils")).unwrap();
        std::fs::create_dir_all(root.join("src/components")).unwrap();
        std::fs::write(root.join("src/utils/math.ts"), "export const add = 1;").unwrap();
        std::fs::write(root.join("src/components/index.tsx"), "export default 1;").unwrap();
        std::fs::write(root.join("src/SingleFile.ts"), "export const x = 1;").unwrap();
        std::fs::write(root.join("src/foo.ts"), "export const y = 1;").unwrap();
        std::fs::write(root.join("src/foo.bar.ts"), "export const z = 2;").unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{ "compilerOptions": { "baseUrl": "src" } }"#,
        )
        .unwrap();

        let aliases = ProjectAliases::load(root);
        assert_eq!(aliases.base_url_roots.len(), 1);
        let base_root = &aliases.base_url_roots[0];

        // External packages whose first segment is absent under `src/` short-circuit
        // via the top-level directory set without touching the filesystem or cache.
        assert!(!aliases.matches("react"));
        assert!(!aliases.matches("@types/node"));
        assert!(!aliases.matches("lodash/debounce"));
        assert!(base_root.cache.is_empty());

        // Local modules resolve and populate the memoization cache.
        assert!(aliases.matches("utils/math"));
        assert!(aliases.matches("components"));
        assert!(aliases.matches("SingleFile"));
        assert!(aliases.matches("foo.js"));
        assert!(aliases.matches("foo.bar"));
        assert!(!aliases.matches("foo.baz"));
        assert!(!aliases.matches("utils/does-not-exist"));
        assert_eq!(base_root.cache.get("utils/math").map(|v| *v), Some(true));
        assert_eq!(
            base_root.cache.get("utils/does-not-exist").map(|v| *v),
            Some(false)
        );
    }

    #[test]
    fn parallel_source_scan_matches_sequential_order_and_import_lines() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"parallel-scan"}"#).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{ "compilerOptions": { "baseUrl": "src", "paths": { "@/*": ["src/*"] } } }"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("src/local")).unwrap();
        std::fs::write(root.join("src/local/helper.ts"), "export const ok = true;").unwrap();

        for i in 0..20 {
            let subdir = root.join(format!("src/mod_{:02}", i % 4));
            std::fs::create_dir_all(&subdir).unwrap();
            let content = format!(
                "/// <reference types=\"ref-pkg-{i}\" />\r\n\
                 // café UTF-8 comment before imports\r\n\
                 import \"./relative\";\r\n\
                 import \"@/ignored\";\r\n\
                 import \"local/helper\";\r\n\
                 import a from \"pkg-{i}/sub\";\r\n\
                 export type T = import /* comment */ (\"type-pkg-{i}\").Thing;\r\n\
                 const x = require(\"cjs-pkg-{i}\");\r\n\
                 const dyn = () => import(\"dyn-pkg-{i}\");\r\n\
                 export {{ a, x, dyn }};\r\n"
            );
            std::fs::write(subdir.join(format!("file_{i:02}.ts")), content).unwrap();
        }

        let (sequential, seq_ts) = scan_source_imports_with_options(
            root,
            SourceScanLimits::default(),
            SourceScanOptions {
                all_sources: true,
                include_declarations: true,
                skip_path: None,
                entrypoints: &[],
                extra_script_files: &[],
                allow_parallel: false,
                cancel: None,
                unparsed: None,
            },
        )
        .unwrap();
        let (parallel, par_ts) = scan_source_imports_with_options(
            root,
            SourceScanLimits::default(),
            SourceScanOptions {
                all_sources: true,
                include_declarations: true,
                skip_path: None,
                entrypoints: &[],
                extra_script_files: &[],
                allow_parallel: true,
                cancel: None,
                unparsed: None,
            },
        )
        .unwrap();

        assert_eq!(seq_ts, par_ts);
        assert!(seq_ts.is_some());
        let project_key = |imp: &SourceImport| {
            (
                imp.file.to_path_buf(),
                imp.line,
                imp.specifier.clone(),
                imp.package_name.clone(),
                imp.type_reference,
            )
        };
        let seq_items: Vec<_> = sequential.iter().map(project_key).collect();
        let par_items: Vec<_> = parallel.iter().map(project_key).collect();
        assert_eq!(seq_items, par_items);
        // 20 files * 5 retained external imports (ref, static, import-type, cjs, dyn)
        assert_eq!(par_items.len(), 100);
        // Verify exact CRLF + UTF-8 1-based line numbers on file 00.
        let file0_lines: Vec<(usize, &str)> = parallel
            .iter()
            .filter(|imp| imp.file.ends_with("file_00.ts"))
            .map(|imp| (imp.line, imp.specifier.as_str()))
            .collect();
        assert_eq!(
            file0_lines,
            vec![
                (1, "ref-pkg-0"),
                (6, "pkg-0/sub"),
                (7, "type-pkg-0"),
                (8, "cjs-pkg-0"),
                (9, "dyn-pkg-0"),
            ]
        );
    }

    #[test]
    fn needs_runtime_import_ast_walk_skips_plain_esm_and_catches_commented_calls() {
        let plain_esm = br#"
            import React from "react";
            import type { FC } from "react";
            export const Input: FC<{ required?: boolean }> = ({ required }) => null;
        "#;
        assert!(!needs_runtime_import_ast_walk(plain_esm));

        assert!(needs_runtime_import_ast_walk(
            br#"const x = require("pkg");"#
        ));
        assert!(needs_runtime_import_ast_walk(
            br#"const x = require /* note */ ("pkg");"#
        ));
        assert!(needs_runtime_import_ast_walk(
            br#"type T = import /* c */ ("pkg").Foo;"#
        ));
        assert!(needs_runtime_import_ast_walk(
            br#"const p = import
                ("pkg");"#
        ));
        assert!(needs_runtime_import_ast_walk(
            br#"const x = requ\u{69}re("pkg");"#
        ));
    }

    #[test]
    fn shared_scan_matches_standalone_phantom_and_verify_helpers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("package.json"), r#"{"name":"shared-scan"}"#).unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/index.ts"),
            r#"
            import "declared-installed";
            import "phantom-installed";
            import "missing-pkg";
            import "missing-pkg/sub";
            "#,
        )
        .unwrap();

        let declared = HashMap::from([("declared-installed".to_string(), "1.0.0".to_string())]);
        let installed = HashSet::from([
            "declared-installed".to_string(),
            "phantom-installed".to_string(),
        ]);

        let scanned = scan_source_imports(root);
        let shared_phantoms = detect_phantom_deps_from_imports(&scanned, &declared, &installed);
        let direct_phantoms = detect_phantom_deps(root, &declared, &installed);
        assert_eq!(
            shared_phantoms
                .phantom_imports
                .iter()
                .map(|p| (&p.package_name, p.import_count, p.line))
                .collect::<Vec<_>>(),
            direct_phantoms
                .phantom_imports
                .iter()
                .map(|p| (&p.package_name, p.import_count, p.line))
                .collect::<Vec<_>>()
        );

        let shared_verify = verify_imports_from_imports(&scanned, &installed, &declared);
        let direct_verify = verify_imports(root, &installed, &declared);
        assert_eq!(shared_verify.total_checked, direct_verify.total_checked);
        assert_eq!(
            shared_verify
                .unresolved
                .iter()
                .map(|u| (&u.package_name, &u.specifier, u.line))
                .collect::<Vec<_>>(),
            direct_verify
                .unresolved
                .iter()
                .map(|u| (&u.package_name, &u.specifier, u.line))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn nested_scan_keeps_pending_dir_accounting_exact_across_child_flushes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Build a nested chain of directories where each ancestor has `a.js` before
        // its child directory and `z.js` after, plus a fan-out subtree deep enough to
        // trigger a batch flush mid-descent while leaving a file queued.
        let mut cursor = root.to_path_buf();
        for level in 0..8 {
            std::fs::write(cursor.join("a.js"), "import 'pkg-a';\n").unwrap();
            std::fs::write(cursor.join("z.js"), "import 'pkg-z';\n").unwrap();
            cursor = cursor.join(format!("m_level_{level}"));
            std::fs::create_dir_all(&cursor).unwrap();
        }
        for i in 0..=SOURCE_SCAN_BATCH_MAX_DIRS {
            let leaf = cursor.join(format!("leaf_{i:03}"));
            std::fs::create_dir_all(&leaf).unwrap();
            std::fs::write(leaf.join("index.js"), "import 'leaf-pkg';\n").unwrap();
        }

        let aliases = ProjectAliases::default();
        let mut state = SourceScanState {
            project_dir: root,
            aliases: &aliases,
            limits: SourceScanLimits::default(),
            files: 0,
            total_bytes: 0,
            entries: 0,
            imports: Vec::new(),
            pending: Vec::new(),
            pending_cold: 0,
            pending_dirs: 0,
            pending_bytes: 0,
            batch_generation: 1,
            parser_allocator: Allocator::default(),
            options: SourceScanOptions {
                include_declarations: false,
                entrypoints: &[],
                extra_script_files: &[],
                skip_path: None,
                all_sources: false,
                allow_parallel: false,
                cancel: None,
                unparsed: None,
            },
            cache: None,
            visited_keys: None,
            scanned_output_files: HashSet::new(),
            now_nanos: now_unix_nanos(),
            parsed_files: 0,
        };

        let root_dir = Arc::new(Dir::open_ambient_dir(root, cap_std::ambient_authority()).unwrap());
        scan_dir(root_dir, Path::new(""), true, 0, &mut state).unwrap();

        let distinct_dirs: HashSet<usize> = state
            .pending
            .iter()
            .filter_map(|item| match item {
                PendingBatchItem::Cold(f) => Some(Arc::as_ptr(&f.dir) as usize),
                PendingBatchItem::Cached(_) => None,
            })
            .collect();
        assert_eq!(
            state.pending_dirs,
            distinct_dirs.len(),
            "pending_dirs must equal the distinct queued directory handles after child flushes"
        );
        assert!(
            distinct_dirs.len() <= SOURCE_SCAN_BATCH_MAX_DIRS,
            "pending batch must never exceed SOURCE_SCAN_BATCH_MAX_DIRS distinct handles"
        );
    }

    #[test]
    fn base_url_top_level_cache_refuses_roots_outside_project() {
        let outer = tempfile::tempdir().unwrap();
        let project = outer.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            outer.path().join("outside-file.ts"),
            "export const x = 1;\n",
        )
        .unwrap();
        std::fs::write(
            project.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":".."}}"#,
        )
        .unwrap();

        let aliases = ProjectAliases::load(&project);
        assert_eq!(aliases.base_url_roots.len(), 1);
        assert!(
            aliases.base_url_roots[0].top_level_names.is_none(),
            "baseUrl escaping project directory must not eagerly enumerate parent directories"
        );
    }

    #[test]
    fn base_url_top_level_cache_falls_back_when_directory_exceeds_entry_cap() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path().join("many");
        std::fs::create_dir_all(&root).unwrap();
        for i in 0..=BASE_URL_TOP_LEVEL_ENTRY_CAP {
            std::fs::write(root.join(format!("f_{i:04}.ts")), "").unwrap();
        }
        assert!(
            read_base_url_top_level_names_from_handle(None, project.path(), "many").is_none(),
            "directory exceeding BASE_URL_TOP_LEVEL_ENTRY_CAP must disable eager enumeration"
        );
    }

    #[test]
    fn runtime_import_prescan_matches_always_walk_across_require_and_import_forms() {
        let cases = [
            ("simple require", "const a = require('pkg-a');", "pkg-a"),
            ("non-null require", "const a = require!('pkg-b');", "pkg-b"),
            (
                "ts cast require",
                "const a = (require as any)('pkg-c');",
                "pkg-c",
            ),
            (
                "html close comment require",
                "const a = require\n--> comment\n('pkg-d');",
                "pkg-d",
            ),
            (
                "html open comment import",
                "const a = import\n<!-- comment\n('pkg-e');",
                "pkg-e",
            ),
            (
                "unicode escape require",
                "const a = requir\\u0065('pkg-f');",
                "pkg-f",
            ),
            (
                "array spread require",
                "const items = [...require('pkg-g')];",
                "pkg-g",
            ),
            (
                "object spread require",
                "module.exports = { ...require('pkg-h') };",
                "pkg-h",
            ),
            (
                "call argument spread require",
                "foo(...require('pkg-i'));",
                "pkg-i",
            ),
            (
                "comment ending in period before require",
                "// Load env vars.\nrequire('pkg-j').config();",
                "pkg-j",
            ),
        ];
        let mut allocator = Allocator::default();
        for (label, source, _expected) in cases {
            let ext = if label.contains("html") { "cjs" } else { "ts" };
            let path = PathBuf::from(format!("test.{ext}"));
            let source_type = SourceType::from_path(&path).unwrap();
            allocator.reset();
            let parsed = Parser::new(&allocator, source, source_type)
                .with_options(ParseOptions {
                    build_module_record: true,
                    ..ParseOptions::default()
                })
                .parse();
            if parsed.diagnostics.errors().next().is_some() {
                continue;
            }
            let mut always_walk = Vec::new();
            let mut collector = RuntimeImportCollector {
                imports: &mut always_walk,
                include_types: true,
                create_require_callees: vec!["createRequire".to_owned()],
                scopes: vec![RuntimeScopeFrame::new(RuntimeScopeKind::FunctionOrModule)],
                remaining_transport_target_budget: MAX_TRANSPORT_TARGETS_PER_FILE,
                stack_floor: 0,
                stopped: false,
            };
            collector.visit_program(&parsed.program);

            if !always_walk.is_empty() {
                assert!(
                    !parsed
                        .module_record
                        .as_ref()
                        .expect("build_module_record is enabled")
                        .dynamic_imports
                        .is_empty()
                        || needs_runtime_import_ast_walk(source.as_bytes()),
                    "pre-scan missed runtime import in case `{label}`: {source}"
                );
            }
        }
    }

    #[test]
    fn runtime_import_prescan_skips_prose_and_member_access_require() {
        assert!(!needs_runtime_import_ast_walk(
            b"const p = Promise.resolve(1); const d = path.resolve('a', 'b');"
        ));
        assert!(needs_runtime_import_ast_walk(
            b"const p = require.resolve('foo');"
        ));
        assert!(needs_runtime_import_ast_walk(
            b"const p = require['resolve']('foo');"
        ));
        assert!(needs_runtime_import_ast_walk(
            b"const p = import.meta.resolve('foo');"
        ));
        assert!(
            !needs_runtime_import_ast_walk(
                b"// We require a valid config here\nexport const x = obj.require('foo');\n"
            ),
            "prose comments and member-property `obj.require` should not trigger full AST walks"
        );
        assert!(needs_runtime_import_ast_walk(
            b"const x = (require satisfies Loader)('foo');\n"
        ));
        assert!(needs_runtime_import_ast_walk(
            b"const x = require?.('foo');\n"
        ));
        assert!(needs_runtime_import_ast_walk(
            b"const x = require<any>('foo');\n"
        ));
    }

    #[test]
    fn runtime_import_prescan_stays_linear_on_repeated_comment_openers() {
        let line_comment_input = "require//".repeat(60_000);
        let block_comment_input = format!("{}*/", "require/*".repeat(60_000));
        let import_comment_input = "import//".repeat(60_000);
        let start = std::time::Instant::now();
        assert!(needs_runtime_import_ast_walk(line_comment_input.as_bytes()));
        assert!(needs_runtime_import_ast_walk(
            block_comment_input.as_bytes()
        ));
        assert!(needs_runtime_import_ast_walk(
            import_comment_input.as_bytes()
        ));
        // Quadratic re-scanning took >70s on 60k repeats; linear O(1)-exit takes <1ms.
        // Use a generous 2s ceiling so loaded debug CI runners do not flake.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "prescan should complete in linear time on repeated comment openers, took {:?}",
            start.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn base_url_top_level_cache_refuses_symlink_swap_between_validation_and_enumeration() {
        use std::os::unix::fs::symlink;

        let outer = tempfile::tempdir().unwrap();
        let project = outer.path().join("project");
        let base_dir = project.join("src");
        let outside = outer.path().join("outside");
        std::fs::create_dir_all(&base_dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(base_dir.join("inside.ts"), "").unwrap();
        std::fs::write(outside.join("leaked_secret.ts"), "").unwrap();

        let names = read_base_url_top_level_names_with_hook(None, &project, "src", || {
            std::fs::remove_dir_all(&base_dir).unwrap();
            symlink(&outside, &base_dir).unwrap();
        });
        assert!(
            names.is_none(),
            "directory replaced by an external symlink after validation must not be enumerated, got {names:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn base_url_top_level_cache_stays_pinned_to_opened_project_handle_when_root_path_is_swapped() {
        let outer = tempfile::tempdir().unwrap();
        let project = outer.path().join("project");
        let displaced = outer.path().join("project_displaced");
        let swapped = outer.path().join("project_swapped");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(project.join("src").join("original_mod.ts"), "").unwrap();
        std::fs::create_dir_all(swapped.join("src")).unwrap();
        std::fs::write(swapped.join("src").join("attacker_mod.ts"), "").unwrap();

        let opened_root = Dir::open_ambient_dir(&project, cap_std::ambient_authority()).unwrap();
        std::fs::rename(&project, &displaced).unwrap();
        std::fs::rename(&swapped, &project).unwrap();

        let names = read_base_url_top_level_names_from_handle(Some(&opened_root), &project, "src")
            .expect("opened project handle should enumerate original baseUrl");
        assert!(names.contains("original_mod"));
        assert!(
            !names.contains("attacker_mod"),
            "alias discovery must stay pinned to the scanner's opened project handle"
        );
    }

    #[cfg(unix)]
    #[test]
    fn source_scan_base_url_stays_pinned_to_opened_project_handle_when_root_is_swapped() {
        for include_declarations in [false, true] {
            let outer = tempfile::tempdir().unwrap();
            let project = outer.path().join("project");
            let displaced = outer.path().join("project_displaced");
            let swapped = outer.path().join("project_swapped");
            std::fs::create_dir_all(project.join("src")).unwrap();
            std::fs::write(
                project.join("tsconfig.json"),
                r#"{"compilerOptions":{"baseUrl":"src"}}"#,
            )
            .unwrap();
            std::fs::write(
                project.join("src").join("original_mod.ts"),
                "export const value = 1;\n",
            )
            .unwrap();
            std::fs::write(
                project.join("src").join("index.ts"),
                "import { value } from 'original_mod';\nimport pkg from 'external-pkg';\nconsole.log(value, pkg);\n",
            )
            .unwrap();

            // Replacement directory has no `original_mod.ts` and no `tsconfig.json`.
            std::fs::create_dir_all(swapped.join("src")).unwrap();
            std::fs::write(swapped.join("src").join("attacker_mod.ts"), "").unwrap();

            let project_for_hook = project.clone();
            let (imports, _) = scan_source_imports_with_options_and_hook(
                &project,
                SourceScanLimits::default(),
                SourceScanOptions {
                    include_declarations,
                    ..SourceScanOptions::default()
                },
                move || {
                    std::fs::rename(&project_for_hook, &displaced).unwrap();
                    std::fs::rename(&swapped, &project_for_hook).unwrap();
                },
            )
            .unwrap();

            let names: Vec<&str> = imports
                .iter()
                .filter_map(|imp| imp.package_name.as_deref())
                .collect();
            assert_eq!(
                names,
                vec!["external-pkg"],
                "full source scan must resolve tsconfig and baseUrl modules through the opened project handle (include_declarations={include_declarations})"
            );
        }
    }

    #[test]
    fn source_import_cache_skips_reparse_on_unchanged_files_and_reapplies_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        let cache_path = dir.path().join("nested").join("source-imports.bin");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(
            project.join("src").join("index.ts"),
            "import React from 'react';\nimport util from '@/utils';\nimport './local';\n",
        )
        .unwrap();
        std::fs::write(
            project.join("src").join("styles.css"),
            "body { color: red; }\n",
        )
        .unwrap();

        let future_now = now_unix_nanos() + 10_000_000_000;
        let (first_imports, _, first_parsed) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path.clone())),
            future_now,
            || {},
        )
        .unwrap();
        assert_eq!(first_parsed, 1);
        assert!(cache_path.exists());
        let first_specs: Vec<&str> = first_imports.iter().map(|i| i.specifier.as_str()).collect();
        assert_eq!(first_specs, vec!["react"]);

        let (second_imports, _, second_parsed) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path.clone())),
            future_now,
            || {},
        )
        .unwrap();
        assert_eq!(
            second_parsed, 0,
            "warm scan must not re-parse unchanged source files"
        );
        let second_specs: Vec<&str> = second_imports
            .iter()
            .map(|i| i.specifier.as_str())
            .collect();
        assert_eq!(second_specs, first_specs);

        std::fs::write(
            project.join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"react":["./src/react-shim.ts"]}}}"#,
        )
        .unwrap();
        let (aliased_imports, _, aliased_parsed) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path.clone())),
            future_now,
            || {},
        )
        .unwrap();
        assert_eq!(
            aliased_parsed, 0,
            "alias update should still reuse cached raw imports"
        );
        assert!(
            aliased_imports.is_empty(),
            "new tsconfig path alias must filter cached specifier"
        );

        std::fs::write(
            project.join("src").join("index.ts"),
            "import React from 'react';\nimport zod from 'zod';\n",
        )
        .unwrap();
        let (modified_imports, _, modified_parsed) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path)),
            future_now + 10_000_000_000,
            || {},
        )
        .unwrap();
        assert_eq!(modified_parsed, 1, "modified file must be re-parsed");
        let modified_specs: Vec<&str> = modified_imports
            .iter()
            .map(|i| i.specifier.as_str())
            .collect();
        assert_eq!(modified_specs, vec!["zod"]);
    }

    #[test]
    fn corrupt_or_truncated_source_import_cache_is_safely_ignored() {
        assert!(decode_source_import_cache(b"").is_none());
        assert!(decode_source_import_cache(b"BADMAGIC\x01\x00\x00\x00\x00\x00").is_none());
        let mut wrong_ver = Vec::from(&SOURCE_IMPORT_CACHE_MAGIC[..]);
        wrong_ver.extend_from_slice(&5u16.to_le_bytes());
        wrong_ver.extend_from_slice(b"0.0.0");
        wrong_ver.extend_from_slice(&0u32.to_le_bytes());
        assert!(decode_source_import_cache(&wrong_ver).is_none());

        let ver = SOURCE_IMPORT_SCANNER_VERSION.as_bytes();
        let mut oversized_count = Vec::from(&SOURCE_IMPORT_CACHE_MAGIC[..]);
        oversized_count.extend_from_slice(&u16::try_from(ver.len()).unwrap().to_le_bytes());
        oversized_count.extend_from_slice(ver);
        oversized_count.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_source_import_cache(&oversized_count).is_none());

        let mut truncated = Vec::from(&SOURCE_IMPORT_CACHE_MAGIC[..]);
        truncated.extend_from_slice(&u16::try_from(ver.len()).unwrap().to_le_bytes());
        truncated.extend_from_slice(ver);
        truncated.extend_from_slice(&1u32.to_le_bytes());
        truncated.extend_from_slice(&100u32.to_le_bytes());
        truncated.extend_from_slice(b"short");
        assert!(decode_source_import_cache(&truncated).is_none());
    }

    #[test]
    fn source_import_cache_enforces_byte_budget_and_prunes_deleted_files() {
        let mut entries = HashMap::new();
        for i in 0..20 {
            entries.insert(
                format!("src/file_{i}.ts"),
                CachedFileEntry {
                    stamp: SourceFileStamp {
                        size: 100,
                        mtime_secs: 1000,
                        mtime_nanos: 0,
                        ctime_secs: 1000,
                        ctime_nanos: 0,
                        dev: 1,
                        ino: i as u64,
                    },
                    opened_bytes: 100,
                    content_bytes: 100,
                    includes_declarations: false,
                    imports: vec![CachedRawImport {
                        line: 1,
                        specifier: "x".repeat(120),
                        kind: CachedImportKind::Runtime,
                    }],
                },
            );
        }
        let encoded = encode_source_import_cache_with_limit(&entries, 1024);
        assert!(
            encoded.len() <= 1024,
            "encoded cache must respect max byte budget"
        );
        let decoded =
            decode_source_import_cache(&encoded).expect("truncated-by-budget cache must decode");
        assert!(!decoded.is_empty() && decoded.len() < entries.len());

        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("proj");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(project.join("src/a.ts"), "import a from 'pkg-a';\n").unwrap();
        std::fs::write(project.join("src/b.ts"), "import b from 'pkg-b';\n").unwrap();
        let cache_path = dir.path().join("cache.bin");
        let future_now = now_unix_nanos() + 10_000_000_000;

        let (_, _, parsed1) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path.clone())),
            future_now,
            || {},
        )
        .unwrap();
        assert_eq!(parsed1, 2);
        assert_eq!(
            SourceImportCache::load_at(cache_path.clone()).entries.len(),
            2
        );

        std::fs::remove_file(project.join("src/b.ts")).unwrap();
        let (_, _, parsed2) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path.clone())),
            future_now + 10_000_000_000,
            || {},
        )
        .unwrap();
        assert_eq!(parsed2, 0);
        let after = SourceImportCache::load_at(cache_path);
        assert_eq!(
            after.entries.len(),
            1,
            "deleted file entry must be pruned after successful scan"
        );
        let expected_key = Path::new("src").join("a.ts");
        assert!(after.entries.contains_key(expected_key.to_str().unwrap()));
    }

    #[test]
    fn source_import_cache_invalidates_on_same_size_rewrite_and_fast_recreate_with_restored_mtime()
    {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("proj");
        std::fs::create_dir_all(project.join("src")).unwrap();
        let target = project.join("src/a.ts");
        let original = "import a from 'pkg-aaaa';\n";
        let rewritten = "import b from 'pkg-bbbb';\n";
        let recreated = "import c from 'pkg-cccc';\n";
        assert_eq!(original.len(), rewritten.len());
        assert_eq!(original.len(), recreated.len());

        std::fs::write(&target, original).unwrap();
        let original_mtime = std::fs::metadata(&target).unwrap().modified().unwrap();
        let cache_path = dir.path().join("cache.bin");
        let future_now = now_unix_nanos() + 10_000_000_000;

        let (imports1, _, parsed1) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path.clone())),
            future_now,
            || {},
        )
        .unwrap();
        assert_eq!(parsed1, 1);
        assert_eq!(
            imports1
                .iter()
                .map(|i| i.specifier.as_str())
                .collect::<Vec<_>>(),
            vec!["pkg-aaaa"]
        );

        std::thread::sleep(std::time::Duration::from_millis(20));
        {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&target)
                .unwrap();
            file.write_all(rewritten.as_bytes()).unwrap();
            file.set_modified(original_mtime).unwrap();
        }

        let (imports2, _, parsed2) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path.clone())),
            future_now + 10_000_000_000,
            || {},
        )
        .unwrap();
        assert_eq!(
            parsed2, 1,
            "same-size in-place rewrite with restored mtime must miss cache"
        );
        assert_eq!(
            imports2
                .iter()
                .map(|i| i.specifier.as_str())
                .collect::<Vec<_>>(),
            vec!["pkg-bbbb"]
        );

        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::remove_file(&target).unwrap();
        {
            use std::io::Write as _;
            let mut file = std::fs::File::create(&target).unwrap();
            file.write_all(recreated.as_bytes()).unwrap();
            file.set_modified(original_mtime).unwrap();
        }

        let (imports3, _, parsed3) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path)),
            future_now + 20_000_000_000,
            || {},
        )
        .unwrap();
        assert_eq!(
            parsed3, 1,
            "fast delete+recreate with restored mtime must miss cache even under NTFS creation-time tunneling"
        );
        assert_eq!(
            imports3
                .iter()
                .map(|i| i.specifier.as_str())
                .collect::<Vec<_>>(),
            vec!["pkg-cccc"]
        );
    }

    #[test]
    fn scanner_detects_require_resolve_import_meta_resolve_create_require_and_jsx_import_source() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("index.tsx"),
            r#"
/** @jsxImportSource @emotion/react */
import { createRequire } from 'node:module';
const req = createRequire(import.meta.url);
const a = require.resolve('pkg-require-resolve/sub');
const b = import.meta.resolve('pkg-meta-resolve');
const c = req('pkg-create-require');
const d = req.resolve('pkg-create-require-resolve');
export { a, b, c, d };
"#,
        )
        .unwrap();

        let imports = scan_source_imports(dir.path());
        let pkgs: HashSet<&str> = imports
            .iter()
            .filter_map(|imp| imp.package_name.as_deref())
            .collect();
        for expected in [
            "@emotion/react",
            "pkg-require-resolve",
            "pkg-meta-resolve",
            "pkg-create-require",
            "pkg-create-require-resolve",
        ] {
            assert!(
                pkgs.contains(expected),
                "expected `{expected}` to be detected in scanned imports: {pkgs:?}"
            );
        }
    }

    #[test]
    fn scanner_detects_pino_transport_forms_and_conditional_view_engine_as_plugin_hints() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("proj");
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(
            project.join("src/server.js"),
            r#"
const link = { target: 'unrelated-target' };
const transport = { target: 'pino-shorthand' };
pino({ transport });
pino.transport({ target: 'pino-direct' });
pino.transport({ targets: [{ target: 'pino-targets-a' }, { target: 'pino-targets-b' }] });
pino({ transport: dev ? { target: 'pino-ternary' } : undefined });
pino({ transport: dev && { target: 'pino-logical' } });
app.set('view engine', x || 'ejs');
app.set('view engine', dev ? 'pug' : 'hbs');
export { link };
"#,
        )
        .unwrap();

        let cache_path = dir.path().join("cache.bin");
        let future_now = now_unix_nanos() + 10_000_000_000;
        let (imports, _, parsed1) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions {
                include_declarations: true,
                ..SourceScanOptions::default()
            },
            Some(SourceImportCache::load_at(cache_path.clone())),
            future_now,
            || {},
        )
        .unwrap();
        assert_eq!(parsed1, 1);

        let check_imports = |imports: &[SourceImport]| {
            let hints: HashSet<&str> = imports
                .iter()
                .filter(|imp| imp.plugin_hint)
                .filter_map(|imp| imp.package_name.as_deref())
                .collect();
            for expected in [
                "pino-shorthand",
                "pino-direct",
                "pino-targets-a",
                "pino-targets-b",
                "pino-ternary",
                "pino-logical",
                "ejs",
                "pug",
                "hbs",
            ] {
                assert!(
                    hints.contains(expected),
                    "expected `{expected}` as plugin hint: {hints:?}"
                );
            }
            assert!(
                !imports
                    .iter()
                    .any(|imp| imp.package_name.as_deref() == Some("unrelated-target")),
                "unrelated object with `target` key must not be emitted as a hint"
            );
            assert!(
                imports.iter().all(|imp| imp.plugin_hint),
                "all detected entries in this fixture must be marked plugin_hint=true: {imports:?}"
            );
        };

        check_imports(&imports);

        // Verify cached reload preserves `plugin_hint = true`.
        let (cached_imports, _, parsed2) = scan_source_imports_with_cache(
            &project,
            SourceScanLimits::default(),
            SourceScanOptions {
                include_declarations: true,
                ..SourceScanOptions::default()
            },
            Some(SourceImportCache::load_at(cache_path)),
            future_now + 10_000_000_000,
            || {},
        )
        .unwrap();
        assert_eq!(parsed2, 0);
        check_imports(&cached_imports);
    }

    #[test]
    fn scanner_tracks_create_require_scopes_var_hoisting_assignments_and_shadowing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("scopes.js"),
            r#"
import { createRequire } from 'node:module';

if (cond) {
    var hoistedReq = createRequire(import.meta.url);
}
hoistedReq('var-hoisted-pkg');

let assignedReq;
if (cond) {
    assignedReq = createRequire(import.meta.url);
}
assignedReq('assigned-outer-pkg');

function initGlobal() {
    undeclaredReq = createRequire(import.meta.url);
}
undeclaredReq('undeclared-root-pkg');

const shadowed = createRequire(import.meta.url);
const arrowFn = (shadowed) => shadowed('arrow-param-shadowed');
function regularFn(shadowed) {
    return shadowed('fn-param-shadowed');
}
{
    const shadowed = otherFn;
    shadowed('block-shadowed');
}
shadowed('outer-still-active');

export { initGlobal, arrowFn, regularFn };
"#,
        )
        .unwrap();

        let imports = scan_source_imports(dir.path());
        let pkgs: HashSet<&str> = imports
            .iter()
            .filter_map(|imp| imp.package_name.as_deref())
            .collect();

        for expected in [
            "var-hoisted-pkg",
            "assigned-outer-pkg",
            "undeclared-root-pkg",
            "outer-still-active",
        ] {
            assert!(
                pkgs.contains(expected),
                "expected `{expected}` to be detected: {pkgs:?}"
            );
        }
        for shadowed in [
            "arrow-param-shadowed",
            "fn-param-shadowed",
            "block-shadowed",
        ] {
            assert!(
                !pkgs.contains(shadowed),
                "shadowed call `{shadowed}` must not be detected: {pkgs:?}"
            );
        }
    }

    #[test]
    fn scanner_prescan_handles_whitespace_between_import_and_meta_resolve() {
        let space_src = "export const a = import .meta.resolve('space-meta-pkg');\n";
        let newline_src = "export const b = import\n  .meta.resolve('newline-meta-pkg');\n";
        assert!(needs_runtime_import_ast_walk(space_src.as_bytes()));
        assert!(needs_runtime_import_ast_walk(newline_src.as_bytes()));

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("space.mjs"), space_src).unwrap();
        std::fs::write(dir.path().join("newline.mjs"), newline_src).unwrap();

        let imports = scan_source_imports(dir.path());
        let pkgs: HashSet<&str> = imports
            .iter()
            .filter_map(|imp| imp.package_name.as_deref())
            .collect();
        assert!(
            pkgs.contains("space-meta-pkg"),
            "missing space-meta-pkg: {pkgs:?}"
        );
        assert!(
            pkgs.contains("newline-meta-pkg"),
            "missing newline-meta-pkg: {pkgs:?}"
        );
    }

    #[test]
    fn scanner_bounds_doubling_pino_transport_binding_chain_without_exponential_blowup() {
        let dir = tempfile::tempdir().unwrap();
        let mut source = String::from("const a0 = { target: 'pino-doubled' };\n");
        for i in 1..=40 {
            source.push_str(&format!("const a{i} = a{} || a{};\n", i - 1, i - 1));
        }
        source.push_str("pino({ transport: a40 });\n");
        std::fs::write(dir.path().join("doubling.js"), source).unwrap();

        let (imports, _, _) = scan_source_imports_with_cache(
            dir.path(),
            SourceScanLimits::default(),
            SourceScanOptions {
                include_declarations: true,
                ..SourceScanOptions::default()
            },
            None,
            0,
            || {},
        )
        .unwrap();

        let matched: Vec<&str> = imports
            .iter()
            .filter(|imp| imp.plugin_hint)
            .filter_map(|imp| imp.package_name.as_deref())
            .collect();
        assert_eq!(matched, vec!["pino-doubled"]);
    }

    #[test]
    fn scanner_handles_deep_logical_chains_in_transport_and_view_engine_without_stack_overflow() {
        let chain = "a || ".repeat(20_000);
        let cases = [
            format!("const t = {chain}{{ target: 'pino-deep' }};\npino({{ transport: t }});\n"),
            format!("pino.transport({{ targets: {chain}[{{ target: 'pino-arr-deep' }}] }});\n"),
            format!("app.set('view engine', {chain}'ejs');\n"),
        ];

        for (idx, source) in cases.into_iter().enumerate() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(format!("deep_{idx}.js"));
            std::fs::write(&path, &source).unwrap();
            let result = scan_source_imports_with_cache(
                dir.path(),
                SourceScanLimits::default(),
                SourceScanOptions {
                    include_declarations: true,
                    ..SourceScanOptions::default()
                },
                None,
                0,
                || {},
            );
            match result {
                Ok(_) => {}
                Err(error) => {
                    let message = error.to_string();
                    assert!(
                        message.contains("exceeds AST traversal depth")
                            || message.contains("exceeds parser nesting depth"),
                        "unexpected error on deep logical chain case {idx}: {message}"
                    );
                }
            }
        }
    }

    #[test]
    fn scanner_preserves_bindings_across_branch_assignments_self_reads_and_bare_var_redeclarations()
    {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("bindings.js"),
            r#"
import { createRequire } from 'node:module';

let branchReq;
if (cond) {
    branchReq = createRequire(import.meta.url);
} else {
    branchReq = null;
}
branchReq('branch-cr-pkg');

let resetReq = createRequire(import.meta.url);
function clearReq() {
    resetReq = null;
}
resetReq('uncalled-reset-cr-pkg');

let branchTransport;
if (dev) {
    branchTransport = { target: 'pino-branch-dev' };
} else {
    branchTransport = { target: 'pino-branch-prod' };
}
if (!enabled) {
    branchTransport = undefined;
}
pino({ transport: branchTransport });

let selfReq = createRequire(import.meta.url);
selfReq = selfReq('self-read-cr-pkg');

let selfTransport = { target: 'pino-self-read' };
selfTransport = pino.transport(selfTransport);

var bareVarReq = createRequire(import.meta.url);
var bareVarReq;
bareVarReq('bare-var-cr-pkg');

var bareVarTransport = { target: 'pino-bare-var' };
if (cond) {
    var bareVarTransport;
}
pino({ transport: bareVarTransport });

const outerReq = createRequire(import.meta.url);
const outerTransport = { target: 'pino-outer' };
function innerShadow() {
    var outerReq;
    var outerTransport;
    outerReq('inner-var-shadowed-cr');
    pino({ transport: outerTransport });
}
{
    const outerTransport = { target: 'pino-inner-block' };
    pino({ transport: outerTransport });
}

export { clearReq, innerShadow };
"#,
        )
        .unwrap();

        let (imports, _, _) = scan_source_imports_with_cache(
            dir.path(),
            SourceScanLimits::default(),
            SourceScanOptions {
                include_declarations: true,
                ..SourceScanOptions::default()
            },
            None,
            0,
            || {},
        )
        .unwrap();

        let runtime_pkgs: HashSet<&str> = imports
            .iter()
            .filter(|imp| !imp.plugin_hint)
            .filter_map(|imp| imp.package_name.as_deref())
            .collect();
        let hint_pkgs: HashSet<&str> = imports
            .iter()
            .filter(|imp| imp.plugin_hint)
            .filter_map(|imp| imp.package_name.as_deref())
            .collect();

        for expected in [
            "branch-cr-pkg",
            "uncalled-reset-cr-pkg",
            "self-read-cr-pkg",
            "bare-var-cr-pkg",
        ] {
            assert!(
                runtime_pkgs.contains(expected),
                "expected runtime package `{expected}`: {runtime_pkgs:?}"
            );
        }
        assert!(
            !runtime_pkgs.contains("inner-var-shadowed-cr"),
            "bare var in inner function scope must shadow outer createRequire: {runtime_pkgs:?}"
        );

        for expected in [
            "pino-branch-dev",
            "pino-branch-prod",
            "pino-self-read",
            "pino-bare-var",
            "pino-inner-block",
        ] {
            assert!(
                hint_pkgs.contains(expected),
                "expected transport hint `{expected}`: {hint_pkgs:?}"
            );
        }
        assert!(
            !hint_pkgs.contains("pino-outer"),
            "bare var in inner function scope and block const must shadow outer transport: {hint_pkgs:?}"
        );
    }

    #[test]
    fn extract_script_entrypoints_finds_build_and_dist_scripts_without_globs_or_traversal() {
        let scripts = [
            "node build/b.mjs",
            "node ./build/tasks/compile.js --minify && tsx \"dist/run.ts\"",
            "node --config=build/rollup.config.mjs src/index.js",
            "node build/../escape.js",
            "rm -rf dist/*.js build/output",
            "node src/index.js",
        ];
        let entrypoints = extract_script_entrypoints(scripts);
        assert_eq!(
            entrypoints,
            vec![
                "build/b.mjs",
                "build/tasks/compile.js",
                "dist/run.ts",
                "build/rollup.config.mjs",
            ]
        );
    }

    #[test]
    fn scan_dependency_imports_checked_scans_script_referenced_build_entrypoints_only() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join("build/node_modules/nested")).unwrap();
        std::fs::create_dir_all(dir.path().join("dist/coverage")).unwrap();
        std::fs::write(dir.path().join("src/index.js"), "import 'src-pkg';\n").unwrap();
        std::fs::write(
            dir.path().join("build/b.mjs"),
            "import etag from 'etag';\nconsole.log(etag);\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("build/unreferenced-sibling.mjs"),
            "import sibling from 'sibling-should-stay-skipped';\nconsole.log(sibling);\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("build/node_modules/nested/index.js"),
            "import 'skip-node-modules';\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("dist/coverage/r.js"),
            "import 'coverage-reporter';\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("dist/generated.js"),
            "import unused from 'should-stay-skipped';\nconsole.log(unused);\n",
        )
        .unwrap();
        let mut big_bundle = String::from("import 'oversized-bundle-dep';\n");
        big_bundle.push_str(&"//".repeat(1_200_000));
        std::fs::write(dir.path().join("dist/server.js"), big_bundle).unwrap();

        let script_files = vec![
            "./build/b.mjs".to_string(),
            "dist/server.js".to_string(),
            "dist/coverage/r.js".to_string(),
            "src/index.js".to_string(),
            "build/node_modules/nested/index.js".to_string(),
        ];
        let unparsed = std::sync::Mutex::new(Vec::new());
        let (imports, _) = scan_dependency_imports_checked_with_script_files(
            dir.path(),
            None,
            &[],
            &script_files,
            Some(&unparsed),
        )
        .unwrap();
        let pkgs: HashSet<&str> = imports
            .iter()
            .filter_map(|imp| imp.package_name.as_deref())
            .collect();
        assert!(
            pkgs.contains("etag"),
            "expected ./build/b.mjs import: {pkgs:?}"
        );
        assert!(
            pkgs.contains("coverage-reporter"),
            "exact script under dist/coverage/ must not be silently dropped: {pkgs:?}"
        );
        assert_eq!(
            imports
                .iter()
                .filter(|imp| imp.package_name.as_deref() == Some("src-pkg"))
                .count(),
            1,
            "src/index.js passed in extra_script_files must not be double-scanned"
        );
        assert!(
            !pkgs.contains("sibling-should-stay-skipped"),
            "unreferenced sibling file in build/ must stay skipped: {pkgs:?}"
        );
        assert!(
            !pkgs.contains("skip-node-modules"),
            "intermediate node_modules directory must stay skipped: {pkgs:?}"
        );
        assert!(
            !pkgs.contains("should-stay-skipped"),
            "unreferenced dist/ file must stay skipped: {pkgs:?}"
        );
        assert_eq!(
            unparsed.into_inner().unwrap(),
            vec![PathBuf::from("dist/server.js")],
            "oversized bundled script entrypoint must be recorded in unparsed"
        );

        // Without an `unparsed` sink, oversized script entrypoints must fail
        // closed rather than silently dropping imports.
        let strict_err = scan_dependency_imports_checked_with_script_files(
            dir.path(),
            None,
            &[],
            &["dist/server.js".to_string()],
            None,
        )
        .unwrap_err();
        assert!(
            strict_err.to_string().contains("per-file byte"),
            "expected per-file byte limit error without unparsed sink, got: {strict_err}"
        );

        // When a published entrypoint opens `dist/` (e.g. `main: "dist/index.js"`),
        // an exact script inside a `SKIP_DIRS` subdirectory (`dist/coverage/r.js`)
        // must still be scanned while `dist/index.js` is scanned only once.
        let main_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(main_dir.path().join("dist/coverage")).unwrap();
        std::fs::create_dir_all(main_dir.path().join("dist/tools")).unwrap();
        std::fs::write(
            main_dir.path().join("dist/index.js"),
            "import 'published-main-dep';\n",
        )
        .unwrap();
        std::fs::write(
            main_dir.path().join("dist/coverage/r.js"),
            "import 'coverage-reporter';\n",
        )
        .unwrap();
        std::fs::write(
            main_dir.path().join("dist/tools/package.json"),
            r#"{"name":"nested-tool"}"#,
        )
        .unwrap();
        std::fs::write(
            main_dir.path().join("dist/tools/run.js"),
            "import 'nested-tool-dep';\n",
        )
        .unwrap();
        let (with_main_imports, _) = scan_dependency_imports_checked_with_script_files(
            main_dir.path(),
            None,
            &["dist/index.js".to_string()],
            &[
                "dist/index.js".to_string(),
                "dist/coverage/r.js".to_string(),
                "dist/tools/run.js".to_string(),
            ],
            None,
        )
        .unwrap();
        assert_eq!(
            with_main_imports
                .iter()
                .filter(|imp| imp.package_name.as_deref() == Some("published-main-dep"))
                .count(),
            1,
            "dist/index.js must not be double-scanned when listed in both entrypoints and script files"
        );
        assert_eq!(
            with_main_imports
                .iter()
                .filter(|imp| imp.package_name.as_deref() == Some("coverage-reporter"))
                .count(),
            1,
            "dist/coverage/r.js must still be scanned even when main opens dist/"
        );
        assert_eq!(
            with_main_imports
                .iter()
                .filter(|imp| imp.package_name.as_deref() == Some("nested-tool-dep"))
                .count(),
            1,
            "dist/tools/run.js inside a nested named package must still be scanned even when main opens dist/"
        );
    }

    #[test]
    fn base_url_resolution_appends_extension_for_dotted_filenames() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/utils")).unwrap();
        std::fs::create_dir_all(root.join("src/components")).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"src","module":"esnext","moduleResolution":"bundler","noEmit":true},"include":["src"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/utils/concepts.helpers.ts"),
            "export const a = 1;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/components/common.styles.ts"),
            "export const b = 2;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/main.ts"),
            "import { a } from \"utils/concepts.helpers\";\nimport { b } from \"components/common.styles\";\nimport isOdd from \"is-odd\";\nconsole.log(a, b, isOdd);\n",
        )
        .unwrap();

        assert_ne!(
            specifier_resolves_under_base_url_uncached(&root.join("src"), "utils/concepts.helpers"),
            BaseUrlResolution::None,
            "uncached baseUrl resolver must append .ts rather than replacing .helpers"
        );
        let opened =
            cap_std::fs::Dir::open_ambient_dir(root.join("src"), cap_std::ambient_authority())
                .unwrap();
        assert_ne!(
            specifier_resolves_under_base_url_dir(&opened, "components/common.styles"),
            BaseUrlResolution::None,
            "cached Dir baseUrl resolver must append .ts rather than replacing .styles"
        );

        let declared = HashMap::from([("is-odd".to_string(), "3.0.1".to_string())]);
        let installed = HashSet::from(["is-odd".to_string()]);
        let phantoms = detect_phantom_deps(root, &declared, &installed);
        assert!(
            phantoms.phantom_imports.is_empty(),
            "baseUrl dotted files must not be reported as phantom npm packages: {:?}",
            phantoms.phantom_imports
        );
    }

    #[test]
    fn base_url_resolution_handles_ts_jsx_remaps_top_level_dts_and_blocks_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("outside.ts"), "export const secret = 1;\n").unwrap();
        std::fs::write(root.join("src/a.ts"), "export const a = 1;\n").unwrap();
        std::fs::write(root.join("src/b.jsx"), "export const b = 2;\n").unwrap();
        std::fs::write(root.join("src/c.js"), "export const c = 3;\n").unwrap();
        std::fs::write(
            root.join("src/foo.d.ts"),
            "export declare const f: number;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"src","module":"esnext","moduleResolution":"bundler","noEmit":true},"include":["src"]}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/index.ts"),
            "import { a } from \"a.jsx\";\nimport { b } from \"b.js\";\nimport { c } from \"c.jsx\";\nimport { f } from \"foo.js\";\nconsole.log(a, b, c, f);\n",
        )
        .unwrap();

        let opened =
            cap_std::fs::Dir::open_ambient_dir(root.join("src"), cap_std::ambient_authority())
                .unwrap();
        for spec in ["a.jsx", "b.js", "c.jsx", "foo.js", "foo"] {
            assert_ne!(
                specifier_resolves_under_base_url_dir(&opened, spec),
                BaseUrlResolution::None,
                "cached Dir baseUrl must resolve {spec}"
            );
            assert_ne!(
                specifier_resolves_under_base_url_uncached(&root.join("src"), spec),
                BaseUrlResolution::None,
                "uncached baseUrl must resolve {spec}"
            );
        }

        // Security: traversal, absolute paths, and backslashes must never resolve.
        for bad in [
            "../outside",
            "../outside.ts",
            "/etc/hosts",
            "..\\outside",
            ".js",
            "dir/.js",
        ] {
            assert_eq!(
                specifier_resolves_under_base_url_uncached(&root.join("src"), bad),
                BaseUrlResolution::None,
                "uncached baseUrl must reject traversal/malformed specifier {bad:?}"
            );
            assert_eq!(
                specifier_resolves_under_base_url_dir(&opened, bad),
                BaseUrlResolution::None,
                "cached Dir baseUrl must reject traversal/malformed specifier {bad:?}"
            );
        }

        // Top-level negative cache must not reject `foo.js` when `foo.d.ts` exists.
        let declared = HashMap::new();
        let installed = HashSet::new();
        let phantoms = detect_phantom_deps(root, &declared, &installed);
        assert!(
            phantoms.phantom_imports.is_empty(),
            "top-level .d.ts and JS/JSX/TS remaps must not be reported as phantoms: {:?}",
            phantoms.phantom_imports
        );
    }

    #[test]
    fn base_url_ambient_dts_shim_does_not_hide_declared_or_installed_external_package() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"src"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"app","dependencies":{"left-pad":"^1.3.0","chart.js":"^4.0.0"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("node_modules/unlisted-pkg")).unwrap();
        std::fs::write(
            root.join("src/left-pad.d.ts"),
            "declare module \"left-pad\";\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/chart.d.ts"),
            "declare module \"chart.js\";\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/unlisted-pkg.d.ts"),
            "declare module \"unlisted-pkg\";\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/local-types.d.ts"),
            "export type T = string;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/index.ts"),
            "import lp from 'left-pad';\n\
             import Chart from 'chart.js';\n\
             import u from 'unlisted-pkg';\n\
             import type { T } from 'local-types';\n\
             export const x: T = String(lp) + String(Chart) + String(u);\n",
        )
        .unwrap();

        let imports = scan_source_imports(root);
        let pkgs: HashSet<&str> = imports
            .iter()
            .filter_map(|imp| imp.package_name.as_deref())
            .collect();
        assert!(
            pkgs.contains("left-pad"),
            "ambient src/left-pad.d.ts must not hide declared package `left-pad`: {pkgs:?}"
        );
        assert!(
            pkgs.contains("chart.js"),
            "ambient src/chart.d.ts must not hide declared package `chart.js`: {pkgs:?}"
        );
        assert!(
            pkgs.contains("unlisted-pkg"),
            "ambient src/unlisted-pkg.d.ts must not hide installed package `unlisted-pkg`: {pkgs:?}"
        );
        assert!(
            !pkgs.contains("local-types"),
            "pure local src/local-types.d.ts must still resolve locally: {pkgs:?}"
        );
    }

    #[test]
    fn scanner_marks_import_type_as_type_only_and_import_equals_require_as_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/type_only.ts"),
            "import type { Buffer } from 'buffer';\n\
             import { type EventEmitter } from 'events';\n\
             export type { Buffer as B } from 'buffer';\n\
             export { type Readable } from 'stream';\n\
             export type X = Buffer | EventEmitter;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/import_equals.ts"),
            "import buf = require('buffer');\n\
             import type stream = require('stream');\n\
             export type S = typeof stream;\n\
             export const out = buf;\n",
        )
        .unwrap();

        let imports = scan_source_imports(root);
        let type_only_file = root.join("src/type_only.ts");
        let type_only_imports: Vec<&SourceImport> = imports
            .iter()
            .filter(|imp| imp.file.as_ref() == type_only_file.as_path())
            .collect();
        assert!(
            !type_only_imports.is_empty() && type_only_imports.iter().all(|imp| imp.type_only),
            "all static import/export type statements must set type_only=true: {type_only_imports:?}"
        );

        let equals_file = root.join("src/import_equals.ts");
        let buf_equals = imports
            .iter()
            .find(|imp| imp.file.as_ref() == equals_file.as_path() && imp.specifier == "buffer")
            .expect("import buf = require('buffer') must be scanned");
        assert!(
            !buf_equals.type_only,
            "runtime `import buf = require('buffer')` must have type_only=false"
        );
        let stream_equals = imports
            .iter()
            .find(|imp| imp.file.as_ref() == equals_file.as_path() && imp.specifier == "stream")
            .expect("import type stream = require('stream') must be scanned");
        assert!(
            stream_equals.type_only,
            "`import type stream = require('stream')` must have type_only=true"
        );

        // End-to-end check: browser buffer phantom detector must skip `import type`
        // and catch runtime `import buf = require('buffer')`.
        let browser_declared: HashSet<&str> = ["react", "vite"].into_iter().collect();
        let excluded: HashSet<&str> = HashSet::new();
        let installed: HashSet<String> = ["buffer".to_string()].into_iter().collect();
        let found = crate::phantom::detect_browser_polyfill_builtin_phantoms(
            root,
            &imports,
            &browser_declared,
            &excluded,
            &installed,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].import_count, 1);
        assert_eq!(found[0].file, equals_file);

        // Explicit cache + future clock ensures the second scan hits the cache with zero reparses.
        let cache_path = dir.path().join("source-imports-type-only.bin");
        let future_now = now_unix_nanos() + 10_000_000_000;
        let (first_cached, _, first_parsed) = scan_source_imports_with_cache(
            root,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path.clone())),
            future_now,
            || {},
        )
        .unwrap();
        assert_eq!(first_parsed, 2);
        let (second_cached, _, second_parsed) = scan_source_imports_with_cache(
            root,
            SourceScanLimits::default(),
            SourceScanOptions::default(),
            Some(SourceImportCache::load_at(cache_path)),
            future_now,
            || {},
        )
        .unwrap();
        assert_eq!(
            second_parsed, 0,
            "second scan must hit the on-disk import cache without reparsing"
        );
        let cached_type_only: Vec<&SourceImport> = second_cached
            .iter()
            .filter(|imp| imp.file.as_ref() == type_only_file.as_path())
            .collect();
        assert_eq!(cached_type_only.len(), type_only_imports.len());
        assert!(
            cached_type_only
                .iter()
                .any(|imp| imp.specifier == "stream" && imp.type_only),
            "cached scan must preserve inline `export {{ type Readable }} from 'stream'` as type_only=true"
        );
        assert!(
            cached_type_only.iter().all(|imp| imp.type_only),
            "cached scan must preserve StaticTypeOnly across cache round-trips"
        );
        assert_eq!(first_cached.len(), second_cached.len());
    }

    #[test]
    fn base_url_ambient_dts_shim_ignores_commented_out_declare_module() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"src"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/local-types.d.ts"),
            "// Example: declare module \"local-types\" {}\n/* declare module 'local-types' */\nexport const doc = 'declare module \"local-types\"';\nexport interface LocalConfig { flag: boolean; }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/index.ts"),
            "import type { LocalConfig } from 'local-types';\nexport type C = LocalConfig;\n",
        )
        .unwrap();

        let imports = scan_source_imports(root);
        assert!(
            !imports.iter().any(|imp| imp.specifier == "local-types"),
            "commented or quoted `declare module` inside a local `.d.ts` must not turn it into an external phantom"
        );
    }

    #[test]
    fn base_url_ambient_dts_shim_does_not_hide_undeclared_phantom_even_without_node_modules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"baseUrl":"src"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/left-pad.d.ts"),
            "declare module \"left-pad\" {\n  export default function leftPad(s: string): string;\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/local-types.d.ts"),
            "export interface LocalConfig { flag: boolean; }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/index.ts"),
            "import leftPad from 'left-pad';\nimport type { LocalConfig } from 'local-types';\nexport const x = leftPad;\nexport type C = LocalConfig;\n",
        )
        .unwrap();

        let imports = scan_source_imports(root);
        assert!(
            imports.iter().any(|imp| imp.specifier == "left-pad"),
            "ambient `declare module` shim under baseUrl must remain an external import"
        );
        assert!(
            !imports.iter().any(|imp| imp.specifier == "local-types"),
            "plain local `.d.ts` module under baseUrl must still resolve locally"
        );
    }
}
