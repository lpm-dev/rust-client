//! Discover `node_modules/.bin` directories and build an augmented PATH.
//!
//! Walks up from the project directory to find all `node_modules/.bin` dirs,
//! supporting monorepo layouts where workspace root also has a `.bin` dir.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Discover all `node_modules/.bin` directories from `start_dir` upward.
///
/// Returns paths ordered from most specific (project-level) to least specific
/// (workspace root), which is the correct precedence for PATH.
///
/// Walks up the directory tree like Node.js module resolution — doesn't stop
/// at intermediate dirs without package.json (e.g., `packages/` in monorepos).
/// Stops at the first directory that has a `node_modules/.bin` AND a workspace
/// indicator (package.json with workspaces or pnpm-workspace.yaml), or at the
/// filesystem root.
pub fn find_bin_dirs(start_dir: &Path) -> Vec<PathBuf> {
    let mut bin_dirs = Vec::new();
    let mut current = start_dir.to_path_buf();

    loop {
        let bin_dir = current.join("node_modules").join(".bin");
        if bin_dir.is_dir() {
            bin_dirs.push(bin_dir);
        }

        // If this directory is a workspace root, we've reached the top
        if is_workspace_root(&current) {
            break;
        }

        // Stop at filesystem root
        if !current.pop() {
            break;
        }
    }

    bin_dirs
}

/// Discover `node_modules/.bin` directories without walking above `boundary`.
///
/// The boundary must be `start_dir` or one of its ancestors. This is the
/// appropriate lookup for commands that already know their selected project
/// or workspace root and must not execute binaries from an unrelated parent.
pub fn find_bin_dirs_bounded(
    start_dir: &Path,
    boundary: &Path,
) -> Result<Vec<PathBuf>, lpm_common::LpmError> {
    if !start_dir.starts_with(boundary) {
        return Err(lpm_common::LpmError::Internal(format!(
            "binary lookup boundary {} is not an ancestor of {}",
            boundary.display(),
            start_dir.display()
        )));
    }

    let mut bin_dirs = Vec::new();
    let mut current = start_dir.to_path_buf();
    loop {
        let mut bin_dir = PathBuf::with_capacity(current.as_os_str().len() + 18);
        bin_dir.push(&current);
        bin_dir.push("node_modules");
        bin_dir.push(".bin");
        if bin_dir.is_dir() {
            bin_dirs.push(bin_dir);
        }

        if current == boundary {
            break;
        }
        if !current.pop() {
            return Err(lpm_common::LpmError::Internal(format!(
                "binary lookup escaped its boundary at {}",
                boundary.display()
            )));
        }
    }

    Ok(bin_dirs)
}

pub use lpm_common::child_env::LPM_INTERNAL_INJECTED_NODE_PATH_ENV;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedLinkerSetting {
    Linked,
    DisablesFallback,
}

fn parse_linker_setting(raw: &str) -> Option<ParsedLinkerSetting> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("linked") {
        Some(ParsedLinkerSetting::Linked)
    } else if trimmed.eq_ignore_ascii_case("isolated")
        || trimmed.eq_ignore_ascii_case("hoisted")
        || trimmed.eq_ignore_ascii_case("flat")
    {
        Some(ParsedLinkerSetting::DisablesFallback)
    } else {
        None
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct InstallHashFallbackSignals {
    linker: Option<ParsedLinkerSetting>,
    strict_hoist: Option<bool>,
}

fn read_install_hash_fallback_signals(dir: &Path) -> InstallHashFallbackSignals {
    let mut signals = InstallHashFallbackSignals::default();
    let Ok(content) = lpm_common::read_text_file_capped(
        &dir.join(".lpm").join("install-hash"),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    ) else {
        return signals;
    };
    for line in content.lines() {
        match line {
            "l:isolated" | "l:hoisted" => {
                signals.linker = Some(ParsedLinkerSetting::DisablesFallback);
            }
            "l:linked" => {
                signals.linker = Some(ParsedLinkerSetting::Linked);
            }
            "h:strict" | "h:flat" => {
                signals.strict_hoist = Some(true);
            }
            "h:fallback" => {
                signals.strict_hoist = Some(false);
            }
            _ => {}
        }
    }
    signals
}

#[derive(Debug, Default, Clone, Copy)]
struct ManifestFallbackSignals {
    linker: Option<ParsedLinkerSetting>,
    strict_hoist: Option<bool>,
}

fn read_manifest_fallback_signals(dir: &Path) -> ManifestFallbackSignals {
    let mut signals = ManifestFallbackSignals::default();
    let Ok(content) = lpm_common::read_text_file_capped(
        &dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return signals;
    };
    let Ok(doc) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&content))
    else {
        return signals;
    };
    let Some(lpm) = doc.get("lpm").and_then(serde_json::Value::as_object) else {
        return signals;
    };
    signals.strict_hoist = lpm.get("strictHoist").and_then(serde_json::Value::as_bool);
    if let Some(linker) = lpm.get("linker").and_then(serde_json::Value::as_str) {
        signals.linker = parse_linker_setting(linker);
    }
    signals
}

fn read_npmrc_hoist_setting(dir: &Path) -> Option<bool> {
    let npmrc_path = dir.join(".npmrc");
    let content =
        lpm_common::read_text_file_capped(&npmrc_path, lpm_common::NPMRC_FILE_SIZE_CAP_BYTES)
            .ok()?;
    let mut warnings = Vec::new();
    let settings = lpm_common::parse_npmrc_ini_settings(
        lpm_common::strip_utf8_bom_str(&content),
        &npmrc_path.display().to_string(),
        &mut warnings,
    );
    let mut hoist_setting = None;
    for setting in settings {
        if setting.key.eq_ignore_ascii_case("hoist")
            && let Some(last) = setting.values.last()
        {
            let val = last.value.trim();
            if val.eq_ignore_ascii_case("false") {
                hoist_setting = Some(false);
            } else if val.eq_ignore_ascii_case("true") {
                hoist_setting = Some(true);
            }
        }
    }
    hoist_setting
}

/// Returns `true` when `project_dir` is configured or installed with a linker
/// mode or strict-hoist policy that forbids hidden fallback resolution
/// (`isolated`, `hoisted`, `strictHoist: true`, or `.npmrc` `hoist=false`).
pub fn project_disables_hidden_fallback(project_dir: &Path) -> bool {
    project_disables_hidden_fallback_with_boundary(project_dir, None)
}

fn project_disables_hidden_fallback_with_boundary(
    project_dir: &Path,
    boundary: Option<&Path>,
) -> bool {
    let env_linker =
        std::env::var_os("LPM_LINKER").and_then(|raw| raw.to_str().and_then(parse_linker_setting));
    project_disables_hidden_fallback_with_env_and_boundary(project_dir, boundary, env_linker)
}

fn project_disables_hidden_fallback_with_env_and_boundary(
    project_dir: &Path,
    boundary: Option<&Path>,
    env_linker: Option<ParsedLinkerSetting>,
) -> bool {
    if env_linker == Some(ParsedLinkerSetting::DisablesFallback) {
        return true;
    }

    let hash_signals = read_install_hash_fallback_signals(project_dir);
    let linker_before_manifests = env_linker.or(hash_signals.linker);
    if linker_before_manifests == Some(ParsedLinkerSetting::DisablesFallback) {
        return true;
    }
    if linker_before_manifests.is_some()
        && let Some(strict) = hash_signals.strict_hoist
    {
        return strict;
    }

    let distinct_boundary = boundary.filter(|root| *root != project_dir);
    let pkg_signals = read_manifest_fallback_signals(project_dir);
    let mut root_pkg_signals: Option<ManifestFallbackSignals> = None;
    let mut load_root_pkg = || -> Option<ManifestFallbackSignals> {
        if root_pkg_signals.is_none() {
            root_pkg_signals = distinct_boundary.map(read_manifest_fallback_signals);
        }
        root_pkg_signals
    };

    // Axis 1: effective linker mode (`LPM_LINKER` > install-hash > member package.json > workspace root package.json).
    let effective_linker = linker_before_manifests
        .or(pkg_signals.linker)
        .or_else(|| load_root_pkg().and_then(|s| s.linker));
    if effective_linker == Some(ParsedLinkerSetting::DisablesFallback) {
        return true;
    }

    // Axis 2: effective strict-hoist policy (install-hash `h:strict`/`h:fallback` >
    // member `lpm.strictHoist` > workspace root `lpm.strictHoist` > `.npmrc` `hoist=false`).
    let effective_strict = hash_signals
        .strict_hoist
        .or(pkg_signals.strict_hoist)
        .or_else(|| load_root_pkg().and_then(|s| s.strict_hoist));
    if let Some(strict) = effective_strict {
        return strict;
    }

    let npmrc_hoist = read_npmrc_hoist_setting(project_dir)
        .or_else(|| distinct_boundary.and_then(read_npmrc_hoist_setting));
    npmrc_hoist == Some(false)
}

fn collect_hidden_dirs_in_range(
    start_dir: &Path,
    boundary: &Path,
) -> Result<Vec<PathBuf>, lpm_common::LpmError> {
    if !start_dir.starts_with(boundary) {
        return Err(lpm_common::LpmError::Internal(format!(
            "hidden fallback lookup boundary {} is not an ancestor of {}",
            boundary.display(),
            start_dir.display()
        )));
    }

    let mut hidden_dirs = Vec::new();
    let mut current = start_dir.to_path_buf();
    loop {
        let hidden = current
            .join("node_modules")
            .join(".lpm")
            .join("node_modules");
        if hidden.is_dir() {
            hidden_dirs.push(hidden);
        }

        if current == boundary {
            break;
        }
        if !current.pop() {
            return Err(lpm_common::LpmError::Internal(format!(
                "hidden fallback lookup escaped its boundary at {}",
                boundary.display()
            )));
        }
    }

    // Importers that link into the global store share one at the boundary. It
    // comes before the fallback of a local store that the root may have.
    let shared = boundary
        .join("node_modules")
        .join(".lpm")
        .join(lpm_common::modules_yaml::WORKSPACE_GLOBAL_FALLBACK_DIRNAME)
        .join("node_modules");
    match nearest_global_layout(start_dir, boundary) {
        Some(layout) if !layout.has_hidden_fallback => return Ok(Vec::new()),
        Some(_) if shared.is_dir() => hidden_dirs.insert(0, shared),
        _ => {}
    }

    Ok(hidden_dirs)
}

fn nearest_global_layout(
    start_dir: &Path,
    boundary: &Path,
) -> Option<lpm_common::modules_yaml::GlobalLayout> {
    let importer = start_dir
        .ancestors()
        .take_while(|dir| dir.starts_with(boundary))
        .find(|dir| dir.join("package.json").is_file())?;
    lpm_common::modules_yaml::installed_global_layout(importer)
}

/// Discover `node_modules/.lpm/node_modules` hidden fallback directories from
/// `start_dir` upward, strictly bounded to the owning workspace root (or
/// `start_dir` itself for standalone projects, never walking unbounded to `/`).
///
/// Checks filesystem existence first and returns empty with zero config reads
/// when no hidden fallback directories exist, or when `start_dir` uses
/// `isolated`, `hoisted`, or `strictHoist`.
pub fn find_hidden_node_modules_dirs(start_dir: &Path) -> Vec<PathBuf> {
    let boundary = lpm_workspace::find_workspace_location(start_dir)
        .ok()
        .flatten()
        .filter(|loc| loc.undeclared_project.is_none())
        .map_or_else(|| start_dir.to_path_buf(), |loc| loc.root);
    find_hidden_node_modules_dirs_bounded(start_dir, &boundary).unwrap_or_default()
}

/// Discover `node_modules/.lpm/node_modules` hidden fallback directories without
/// walking above `boundary`.
///
/// Checks filesystem existence first and returns empty with zero config reads
/// when no hidden fallback directories exist, or when `start_dir` (or inherited
/// `boundary`) uses `isolated`, `hoisted`, or `strictHoist`.
pub fn find_hidden_node_modules_dirs_bounded(
    start_dir: &Path,
    boundary: &Path,
) -> Result<Vec<PathBuf>, lpm_common::LpmError> {
    let hidden_dirs = collect_hidden_dirs_in_range(start_dir, boundary)?;
    if hidden_dirs.is_empty() {
        return Ok(Vec::new());
    }
    if project_disables_hidden_fallback_with_boundary(start_dir, Some(boundary)) {
        return Ok(Vec::new());
    }
    Ok(hidden_dirs)
}

/// Append `hidden_dirs` after any `existing` `NODE_PATH` value, deduplicating
/// entries already present while preserving all existing user entries verbatim
/// (never dropping non-UTF-8 or custom user entries).
///
/// Returns `None` when `hidden_dirs` is empty or every hidden dir is already
/// present in `existing`.
pub fn append_hidden_node_modules_to_node_path(
    hidden_dirs: &[PathBuf],
    existing: Option<&std::ffi::OsStr>,
) -> Option<std::ffi::OsString> {
    let (updated, _) = append_hidden_node_modules_tracking_added(hidden_dirs, existing);
    updated
}

fn append_hidden_node_modules_tracking_added(
    hidden_dirs: &[PathBuf],
    existing: Option<&std::ffi::OsStr>,
) -> (Option<std::ffi::OsString>, Vec<PathBuf>) {
    if hidden_dirs.is_empty() {
        return (None, Vec::new());
    }

    let separator = if cfg!(windows) { ";" } else { ":" };
    let seen: Vec<PathBuf> = existing
        .filter(|val| !val.is_empty())
        .map(|val| std::env::split_paths(val).collect())
        .unwrap_or_default();

    let mut to_append: Vec<std::ffi::OsString> = Vec::new();
    let mut appended_paths: Vec<PathBuf> = Vec::new();
    for dir in hidden_dirs {
        if seen.contains(dir) || appended_paths.contains(dir) {
            continue;
        }
        if let Ok(encoded) = std::env::join_paths([dir]) {
            appended_paths.push(dir.clone());
            to_append.push(encoded);
        }
    }

    if to_append.is_empty() {
        return (None, Vec::new());
    }

    let mut result = std::ffi::OsString::new();
    if let Some(existing) = existing
        && !existing.is_empty()
    {
        result.push(existing);
    }
    for entry in to_append {
        if !result.is_empty() {
            result.push(separator);
        }
        result.push(entry);
    }
    (Some(result), appended_paths)
}

fn normalize_path_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if matches!(
                    out.components().next_back(),
                    Some(std::path::Component::Normal(_))
                ) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn node_path_entries_match(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn path_ends_with_hidden_node_modules_suffix(path: &Path) -> bool {
    let mut normals = path.components().rev().filter_map(|c| match c {
        std::path::Component::Normal(s) => Some(s),
        _ => None,
    });
    let eq_seg = |seg: Option<&std::ffi::OsStr>, expected: &str| -> bool {
        seg.is_some_and(|s| {
            if cfg!(windows) {
                s.to_string_lossy().eq_ignore_ascii_case(expected)
            } else {
                s == expected
            }
        })
    };
    if !eq_seg(normals.next(), "node_modules") {
        return false;
    }
    let mut store = normals.next();
    if eq_seg(
        store,
        lpm_common::modules_yaml::WORKSPACE_GLOBAL_FALLBACK_DIRNAME,
    ) {
        store = normals.next();
    }
    eq_seg(store, ".lpm") && eq_seg(normals.next(), "node_modules")
}

/// Strip entries listed in `outer_injected` from `inherited`, normalizing `.`
/// and `..` lexically (with canonical fallback only for entries whose lexical
/// path ends in `node_modules/.lpm/node_modules`, so symlinked aliases like
/// `/var` vs `/private/var` match without ever stripping a user-created
/// symlink pointing into the hidden dir). Surviving user entries are preserved
/// byte-for-byte.
/// Returns `(stripped_value, removed_any)`.
pub fn strip_outer_injected_node_path(
    inherited: Option<&std::ffi::OsStr>,
    outer_injected: Option<&std::ffi::OsStr>,
) -> (Option<std::ffi::OsString>, bool) {
    let Some(inherited) = inherited.filter(|v| !v.is_empty()) else {
        return (None, false);
    };
    let Some(outer_injected) = outer_injected.filter(|v| !v.is_empty()) else {
        return (Some(inherited.to_os_string()), false);
    };
    let outer_entries: Vec<PathBuf> = std::env::split_paths(outer_injected)
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    if outer_entries.is_empty() {
        return (Some(inherited.to_os_string()), false);
    }
    let mut outer_lex_keys: Vec<PathBuf> = Vec::with_capacity(outer_entries.len());
    let mut outer_canon_keys: Vec<PathBuf> = Vec::with_capacity(outer_entries.len());
    for outer in &outer_entries {
        let lex = normalize_path_lexically(outer);
        if lex.as_os_str().is_empty() {
            continue;
        }
        if !outer_lex_keys
            .iter()
            .any(|k| node_path_entries_match(k, &lex))
        {
            outer_lex_keys.push(lex);
        }
        if let Ok(canon) = std::fs::canonicalize(outer)
            && !outer_canon_keys
                .iter()
                .any(|k| node_path_entries_match(k, &canon))
        {
            outer_canon_keys.push(canon);
        }
    }
    if outer_lex_keys.is_empty() && outer_canon_keys.is_empty() {
        return (Some(inherited.to_os_string()), false);
    }

    let inherited_entries: Vec<PathBuf> = std::env::split_paths(inherited).collect();
    let mut remaining = Vec::with_capacity(inherited_entries.len());
    let mut removed_any = false;
    for entry in inherited_entries {
        let entry_lex = normalize_path_lexically(&entry);
        let matches = !entry_lex.as_os_str().is_empty()
            && (outer_lex_keys
                .iter()
                .any(|k| node_path_entries_match(k, &entry_lex))
                || (path_ends_with_hidden_node_modules_suffix(&entry_lex)
                    && std::fs::canonicalize(&entry).is_ok_and(|canon| {
                        outer_canon_keys
                            .iter()
                            .any(|k| node_path_entries_match(k, &canon))
                    })));
        if matches {
            removed_any = true;
        } else {
            remaining.push(entry);
        }
    }
    if !removed_any {
        return (Some(inherited.to_os_string()), false);
    }
    if remaining.is_empty() {
        return (None, true);
    }
    match std::env::join_paths(&remaining) {
        Ok(joined) => (Some(joined), true),
        Err(_) => (Some(inherited.to_os_string()), false),
    }
}

/// Resolved `NODE_PATH` and outer-injection tracking marker to apply directly
/// onto a spawned `std::process::Command` without lossy UTF-8 conversion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResolvedChildNodePath {
    /// `Some(Some(v))` sets `NODE_PATH=v`, `Some(None)` removes `NODE_PATH`,
    /// and `None` leaves inherited `NODE_PATH` untouched.
    pub node_path: Option<Option<std::ffi::OsString>>,
    /// Exact hidden fallback paths added by this invocation, stored in
    /// [`LPM_INTERNAL_INJECTED_NODE_PATH_ENV`] (or removed when `None`).
    pub injected_marker: Option<std::ffi::OsString>,
    /// Preload giving `import` the fallback `NODE_PATH` gives `require`.
    pub esm_fallback_preload: Option<PathBuf>,
}

impl ResolvedChildNodePath {
    pub(crate) fn apply_to_command(&self, command: &mut std::process::Command) {
        match &self.node_path {
            Some(Some(value)) => {
                command.env("NODE_PATH", value);
            }
            Some(None) => {
                command.env_remove("NODE_PATH");
            }
            None => {}
        }
        match &self.injected_marker {
            Some(marker) => {
                command.env(LPM_INTERNAL_INJECTED_NODE_PATH_ENV, marker);
            }
            None => {
                command.env_remove(LPM_INTERNAL_INJECTED_NODE_PATH_ENV);
            }
        }
        if let Some(preload) = &self.esm_fallback_preload {
            crate::esm_fallback::apply_to_command(preload, command);
        }
    }
}

/// Compute the child `NODE_PATH` update for an explicit list of `hidden_dirs`,
/// stripping any `outer_injected` paths from `inherited` first so nested LPM
/// invocations never inherit an outer project's hidden fallback entries.
pub(crate) fn resolve_node_path_for_hidden_dirs(
    hidden_dirs: &[PathBuf],
    inherited: Option<&std::ffi::OsStr>,
    outer_injected: Option<&std::ffi::OsStr>,
) -> ResolvedChildNodePath {
    let (base, stripped_any) = strip_outer_injected_node_path(inherited, outer_injected);
    let (appended, added_dirs) =
        append_hidden_node_modules_tracking_added(hidden_dirs, base.as_deref());
    let injected_marker = (!added_dirs.is_empty())
        .then(|| std::env::join_paths(&added_dirs).ok())
        .flatten();
    let node_path = if let Some(updated) = appended {
        Some(Some(updated))
    } else if stripped_any {
        Some(base)
    } else {
        None
    };
    ResolvedChildNodePath {
        node_path,
        injected_marker,
        esm_fallback_preload: None,
    }
}

/// Build an updated `NODE_PATH` value by appending discovered bounded
/// `node_modules/.lpm/node_modules` directories (project first, then owning
/// workspace root) after `existing`.
pub fn build_node_path_with_hidden_fallback(
    start_dir: &Path,
    existing: Option<&std::ffi::OsStr>,
) -> Option<std::ffi::OsString> {
    let hidden_dirs = find_hidden_node_modules_dirs(start_dir);
    append_hidden_node_modules_to_node_path(&hidden_dirs, existing)
}

/// Build an updated `NODE_PATH` value bounded by `boundary`.
pub fn build_node_path_with_hidden_fallback_bounded(
    start_dir: &Path,
    boundary: &Path,
    existing: Option<&std::ffi::OsStr>,
) -> Result<Option<std::ffi::OsString>, lpm_common::LpmError> {
    let hidden_dirs = find_hidden_node_modules_dirs_bounded(start_dir, boundary)?;
    Ok(append_hidden_node_modules_to_node_path(
        &hidden_dirs,
        existing,
    ))
}

/// Resolve the effective `NODE_PATH` update for a child command launched in
/// `cwd`, stripping any outer LPM-injected hidden fallback entries first and
/// then appending `cwd`'s own bounded hidden fallback directories (if enabled)
/// after any user-configured `NODE_PATH`.
pub(crate) fn resolve_child_node_path_for_command(
    cwd: &Path,
    boundary: Option<&Path>,
    remove_envs: &[String],
    preserve_inherited: bool,
) -> ResolvedChildNodePath {
    let removed = remove_envs.iter().any(|k| {
        if cfg!(windows) {
            k.eq_ignore_ascii_case("NODE_PATH")
        } else {
            k == "NODE_PATH"
        }
    });
    let inherited = if removed || !preserve_inherited {
        None
    } else {
        std::env::var_os("NODE_PATH")
    };
    let outer_injected = std::env::var_os(LPM_INTERNAL_INJECTED_NODE_PATH_ENV);
    let hidden_dirs = match boundary {
        Some(boundary) => find_hidden_node_modules_dirs_bounded(cwd, boundary).unwrap_or_default(),
        None => find_hidden_node_modules_dirs(cwd),
    };
    let mut resolved = resolve_node_path_for_hidden_dirs(
        &hidden_dirs,
        inherited.as_deref(),
        outer_injected.as_deref(),
    );
    resolved.esm_fallback_preload = crate::esm_fallback::preload_for_hidden_dirs(&hidden_dirs);
    resolved
}

/// Check if a directory is a workspace root (has workspaces config).
fn is_workspace_root(dir: &Path) -> bool {
    // Check pnpm-workspace.yaml
    if dir.join("pnpm-workspace.yaml").exists() {
        return true;
    }

    // Check package.json for workspaces field
    let pkg_json = dir.join("package.json");
    if let Ok(content) =
        lpm_common::read_text_file_capped(&pkg_json, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        && let Ok(doc) =
            serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&content))
    {
        return doc.get("workspaces").is_some();
    }

    false
}

/// Hint passed by callers that have already resolved (or definitively failed
/// to resolve) the project's managed runtime bins via `lpm_runtime::ensure_runtime`.
///
/// The PATH builder uses this to skip the `detect_node_version` + `list_installed`
/// I/O on the warm `lpm run` startup path.
///
/// Three states are required to honestly avoid redundant detection:
///
/// - `Resolved(bins)` — caller resolved zero or more typed runtime bin dirs.
/// - `Absent` — caller called `ensure_runtime` and confirmed there is no
///   managed runtime to use (no spec detected, or spec detected but no
///   matching install). The PATH builder skips the silent detect entirely.
/// - `Unknown` — caller hasn't checked. The PATH builder falls back to the
///   silent detect. Used by callers that don't go through `ensure_runtime`
///   first (rebuild, dlx, hooks, `lpm test/bench/check`, doctor, orchestrator).
#[derive(Debug, Clone)]
pub enum ManagedRuntimeHint {
    Resolved(Vec<ManagedRuntimeBin>),
    Absent,
    Unknown,
}

/// Per-command cache of installed managed runtimes used while building child PATH values.
#[derive(Debug, Default)]
pub struct ManagedRuntimeInventory {
    node: OnceLock<Result<Vec<String>, InventoryFailure>>,
    bun: OnceLock<Result<Vec<String>, InventoryFailure>>,
}

impl ManagedRuntimeInventory {
    /// Resolve the managed-runtime PATH hint for one project without rescanning inventories.
    pub fn resolve_for_project(
        &self,
        project_dir: &Path,
    ) -> Result<ManagedRuntimeHint, lpm_common::LpmError> {
        let detected = lpm_runtime::detect::detect_runtime_versions(project_dir)?;
        self.resolve_detected(&detected)
    }

    /// Resolve previously read selectors using the cached installed runtime inventories.
    pub fn resolve_detected(
        &self,
        detected: &[lpm_runtime::detect::DetectedRuntimeVersion],
    ) -> Result<ManagedRuntimeHint, lpm_common::LpmError> {
        let mut bins = Vec::with_capacity(detected.len());
        for runtime in detected {
            if !runtime.is_runtime_selector() {
                continue;
            }
            let installed = self.installed(runtime.runtime)?;
            let matched =
                lpm_runtime::find_matching_installed(runtime.runtime, &runtime.spec, installed);
            let Some(version) = matched else {
                continue;
            };
            let bin_dir = match runtime.runtime {
                lpm_runtime::detect::RuntimeKind::Node => {
                    lpm_runtime::node::node_bin_dir(&version)?
                }
                lpm_runtime::detect::RuntimeKind::Bun => lpm_runtime::bun::bun_bin_dir(&version)?,
            };
            bins.push(ManagedRuntimeBin {
                runtime: runtime.runtime,
                version,
                bin_dir,
            });
        }
        if bins.is_empty() {
            Ok(ManagedRuntimeHint::Absent)
        } else {
            Ok(ManagedRuntimeHint::Resolved(bins))
        }
    }

    fn installed(
        &self,
        runtime: lpm_runtime::detect::RuntimeKind,
    ) -> Result<&[String], lpm_common::LpmError> {
        match runtime {
            lpm_runtime::detect::RuntimeKind::Node => {
                cached_installed_versions(&self.node, lpm_runtime::node::list_installed)
            }
            lpm_runtime::detect::RuntimeKind::Bun => {
                cached_installed_versions(&self.bun, lpm_runtime::bun::list_installed)
            }
        }
    }
}

/// Loads an installed-runtime inventory once per command. A failure the
/// cache can keep comes back as the same error on every call; any other is
/// returned as it is, uncached, for a later call to load again.
fn cached_installed_versions(
    cache: &OnceLock<Result<Vec<String>, InventoryFailure>>,
    load: impl FnOnce() -> Result<Vec<String>, lpm_common::LpmError>,
) -> Result<&[String], lpm_common::LpmError> {
    let cached = match cache.get() {
        Some(cached) => cached,
        None => {
            let loaded = match load() {
                Ok(versions) => Ok(versions),
                Err(error) => Err(InventoryFailure::try_from(error)?),
            };
            cache.get_or_init(move || loaded)
        }
    };
    cached.as_deref().map_err(InventoryFailure::to_error)
}

/// An inventory failure as the cache keeps it: the error's kind and its
/// message without the kind's label, so it comes back as itself. Failing to
/// read the runtimes directory is a runtime error.
#[derive(Debug, Clone, PartialEq, Eq)]
enum InventoryFailure {
    Runtime(String),
    LpmHome(String),
}

impl TryFrom<lpm_common::LpmError> for InventoryFailure {
    type Error = lpm_common::LpmError;

    fn try_from(error: lpm_common::LpmError) -> Result<Self, Self::Error> {
        match error {
            lpm_common::LpmError::Io(error) => Ok(Self::Runtime(error.to_string())),
            lpm_common::LpmError::Runtime(message) => Ok(Self::Runtime(message)),
            lpm_common::LpmError::LpmHome(message) => Ok(Self::LpmHome(message)),
            other => Err(other),
        }
    }
}

impl InventoryFailure {
    fn to_error(&self) -> lpm_common::LpmError {
        match self {
            Self::Runtime(message) => lpm_common::LpmError::Runtime(message.clone()),
            Self::LpmHome(message) => lpm_common::LpmError::LpmHome(message.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedRuntimeBin {
    pub runtime: lpm_runtime::detect::RuntimeKind,
    pub version: String,
    pub bin_dir: std::path::PathBuf,
}

impl ManagedRuntimeHint {
    pub fn bin_dir(&self, runtime: lpm_runtime::detect::RuntimeKind) -> Option<&std::path::Path> {
        let Self::Resolved(bins) = self else {
            return None;
        };
        bins.iter()
            .find(|bin| bin.runtime == runtime)
            .map(|bin| bin.bin_dir.as_path())
    }

    pub fn inherit_unselected_from(
        &self,
        parent: &Self,
        locally_selected: &[lpm_runtime::detect::RuntimeKind],
    ) -> Self {
        let local = match self {
            Self::Resolved(bins) => bins.as_slice(),
            Self::Absent | Self::Unknown => &[],
        };
        let parent = match parent {
            Self::Resolved(bins) => bins.as_slice(),
            Self::Absent | Self::Unknown => &[],
        };
        let mut bins = Vec::with_capacity(2);
        for runtime in [
            lpm_runtime::detect::RuntimeKind::Node,
            lpm_runtime::detect::RuntimeKind::Bun,
        ] {
            let bin = if locally_selected.contains(&runtime) {
                local.iter().find(|bin| bin.runtime == runtime)
            } else {
                parent.iter().find(|bin| bin.runtime == runtime)
            };
            if let Some(bin) = bin {
                bins.push(bin.clone());
            }
        }
        if bins.is_empty() {
            Self::Absent
        } else {
            Self::Resolved(bins)
        }
    }
}

impl Default for ManagedRuntimeHint {
    /// `Unknown` is the safe default: the PATH builder falls back to silent
    /// detect. New callers that haven't been taught to call `ensure_runtime`
    /// first get correct behavior, just not the `lpm run` startup-time win.
    fn default() -> Self {
        Self::Unknown
    }
}

/// The `PATH` a script in `start_dir` searches, for a caller that only
/// looks a command up on it, such as the check of which `node` a script
/// will get. It is [`build_path_with_bins_pre_resolved`]'s without npm's
/// `node-gyp`, whose commands that one may write, and it detects a managed
/// runtime silently.
pub fn build_path_with_bins(start_dir: &Path) -> lpm_runtime::detect::DetectionResult<String> {
    let bin_dirs = find_bin_dirs(start_dir);
    let host = host_path_entries(start_dir, &ManagedRuntimeHint::Unknown)?;
    Ok(join_script_path(&bin_dirs, host, |_| None))
}

/// Build a PATH string, optionally skipping the managed-runtime detect when the
/// caller already resolved it via `lpm_runtime::ensure_runtime`.
///
/// Order (highest priority first):
/// 1. `node_modules/.bin` dirs (project-level, then workspace root)
/// 2. npm's `node-gyp`, where the program offers it (see [`crate::node_gyp`])
/// 3. Managed Node.js runtime bin dir, then managed Bun bin dir (per `hint`)
/// 4. Existing system PATH
pub fn build_path_with_bins_pre_resolved(
    start_dir: &Path,
    hint: &ManagedRuntimeHint,
) -> lpm_runtime::detect::DetectionResult<String> {
    let bin_dirs = find_bin_dirs(start_dir);
    build_path_from_bin_dirs(start_dir, &bin_dirs, hint)
}

/// Build a PATH whose project-local binary lookup cannot escape `boundary`.
pub fn build_path_with_bins_bounded(
    start_dir: &Path,
    boundary: &Path,
    hint: &ManagedRuntimeHint,
) -> Result<String, lpm_common::LpmError> {
    let bin_dirs = find_bin_dirs_bounded(start_dir, boundary)?;
    build_path_from_bin_dirs(start_dir, &bin_dirs, hint).map_err(Into::into)
}

/// Build a bounded PATH without probing or materializing npm's `node-gyp`
/// shim directory. Used by tool commands (`check`, `bundle`, `pack`) and
/// runtime probes that never invoke `node-gyp`.
pub fn build_path_with_bins_bounded_without_node_gyp(
    start_dir: &Path,
    boundary: &Path,
    hint: &ManagedRuntimeHint,
) -> Result<String, lpm_common::LpmError> {
    let bin_dirs = find_bin_dirs_bounded(start_dir, boundary)?;
    let host = host_path_entries(start_dir, hint)?;
    Ok(join_script_path(&bin_dirs, host, |_| None))
}

/// The child's environment is UTF-8, as its schema checks need, so a PATH
/// entry that isn't valid UTF-8 is left out on its own. The rest of the
/// inherited PATH is kept, where reading it as one string would lose all of it.
pub(crate) fn build_path_from_bin_dirs(
    start_dir: &Path,
    bin_dirs: &[PathBuf],
    hint: &ManagedRuntimeHint,
) -> lpm_runtime::detect::DetectionResult<String> {
    let host = host_path_entries(start_dir, hint)?;
    Ok(join_script_path(
        bin_dirs,
        host,
        crate::node_gyp::command_directory,
    ))
}

/// What follows the project's own command directories on a script's
/// `PATH`: the managed runtimes' directories, then the inherited `PATH`.
fn host_path_entries(
    start_dir: &Path,
    hint: &ManagedRuntimeHint,
) -> lpm_runtime::detect::DetectionResult<Vec<String>> {
    let mut host: Vec<String> = Vec::new();
    match hint {
        ManagedRuntimeHint::Resolved(bins) => {
            host.extend(bins.iter().filter_map(|bin| path_entry(&bin.bin_dir)));
        }
        ManagedRuntimeHint::Absent => {
            // Caller confirmed no managed runtime — skip the silent detect.
        }
        ManagedRuntimeHint::Unknown => {
            host.extend(detect_managed_runtime_bins(start_dir)?);
        }
    }

    if let Some(inherited) = std::env::var_os("PATH")
        && !inherited.is_empty()
    {
        host.extend(std::env::split_paths(&inherited).filter_map(|entry| path_entry(&entry)));
    }
    Ok(host)
}

/// The project's own command directories, then the directory `offered`
/// names for the rest, then the rest: `host`, as `PATH` entries. `offered`
/// is asked about `host` without the project's own directories, which an
/// lpm that runs inside a script finds in the `PATH` it inherited. That
/// `PATH` holds the offered directory too, which is kept only in its
/// place.
fn join_script_path(
    bin_dirs: &[PathBuf],
    mut host: Vec<String>,
    offered: impl FnOnce(&[PathBuf]) -> Option<PathBuf>,
) -> String {
    let separator = if cfg!(windows) { ";" } else { ":" };
    let mut parts: Vec<String> = bin_dirs.iter().filter_map(|dir| path_entry(dir)).collect();
    let outside_the_project: Vec<PathBuf> = host
        .iter()
        .flat_map(std::env::split_paths)
        .filter(|directory| !bin_dirs.contains(directory))
        .collect();
    if let Some(entry) = offered(&outside_the_project).and_then(|directory| path_entry(&directory))
    {
        host.retain(|inherited| *inherited != entry);
        parts.push(entry);
    }
    parts.extend(host);
    parts.join(separator)
}

/// `dir` written as one PATH entry, quoted where Windows needs it, or `None`
/// for a directory that isn't valid UTF-8 or that the platform's PATH can't
/// hold, as a Unix directory with `:` in its name.
fn path_entry(dir: &Path) -> Option<String> {
    let entry = std::env::join_paths([dir])
        .ok()
        .and_then(|entry| entry.into_string().ok());
    if entry.is_none() {
        tracing::debug!(
            "leaving a directory that can't be a UTF-8 PATH entry out of the child's PATH"
        );
    }
    entry
}

/// Detect if the project has pinned managed runtimes that are installed locally.
///
/// If found, returns managed runtime `bin/` directories in PATH precedence order.
/// Messaging is handled by `ensure_runtime()` in the CLI layer — this function
/// is a silent PATH builder.
fn detect_managed_runtime_bins(
    project_dir: &Path,
) -> lpm_runtime::detect::DetectionResult<Vec<String>> {
    let mut bins = Vec::with_capacity(2);
    for detected in lpm_runtime::detect::detect_runtime_versions(project_dir)? {
        if let Some(bin_dir) = detect_one_managed_runtime_bin(&detected) {
            bins.push(bin_dir);
        }
    }
    Ok(bins)
}

fn detect_one_managed_runtime_bin(
    detected: &lpm_runtime::detect::DetectedRuntimeVersion,
) -> Option<String> {
    if !detected.is_runtime_selector() {
        return None;
    }
    let (matched, bin_dir) = match detected.runtime {
        lpm_runtime::detect::RuntimeKind::Node => {
            let installed = lpm_runtime::node::list_installed().ok()?;
            let matched =
                lpm_runtime::find_matching_installed(detected.runtime, &detected.spec, &installed)?;
            let bin_dir = lpm_runtime::node::node_bin_dir(&matched).ok()?;
            (matched, bin_dir)
        }
        lpm_runtime::detect::RuntimeKind::Bun => {
            let installed = lpm_runtime::bun::list_installed().ok()?;
            let matched = lpm_runtime::bun::find_matching_installed(&detected.spec, &installed)?;
            let bin_dir = lpm_runtime::bun::bun_bin_dir(&matched).ok()?;
            (matched, bin_dir)
        }
    };

    if bin_dir.exists() {
        tracing::debug!(
            "using managed {} {} (from {})",
            detected.runtime,
            matched,
            detected.source_label()
        );
        path_entry(&bin_dir)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn an_offered_directory_follows_the_project_s_commands_and_is_chosen_without_them() {
        let project_bin = PathBuf::from(if cfg!(windows) {
            r"C:\project\node_modules\.bin"
        } else {
            "/project/node_modules/.bin"
        });
        let host_bin = PathBuf::from(if cfg!(windows) {
            r"C:\host\bin"
        } else {
            "/host/bin"
        });
        let offered = PathBuf::from(if cfg!(windows) {
            r"C:\lpm\node-gyp-bin"
        } else {
            "/lpm/node-gyp-bin"
        });
        let entry = |directory: &PathBuf| directory.to_str().unwrap().to_owned();
        // An lpm a script started inherits the project's directory in PATH,
        // and what the lpm above it was offered.
        let host = vec![entry(&project_bin), entry(&offered), entry(&host_bin)];
        let mut asked = Vec::new();

        let path = join_script_path(std::slice::from_ref(&project_bin), host.clone(), |host| {
            asked = host.to_vec();
            Some(offered.clone())
        });

        assert_eq!(asked, [offered.clone(), host_bin.clone()]);
        assert_eq!(
            std::env::split_paths(&path).collect::<Vec<_>>(),
            [
                project_bin.clone(),
                offered.clone(),
                project_bin.clone(),
                host_bin.clone()
            ]
        );
        let unchanged = join_script_path(std::slice::from_ref(&project_bin), host, |_| None);
        assert_eq!(
            std::env::split_paths(&unchanged).collect::<Vec<_>>(),
            [project_bin.clone(), project_bin, offered, host_bin]
        );
    }

    #[test]
    fn a_bin_directory_holding_the_path_separator_never_splits_into_two_path_entries() {
        let project = tempfile::tempdir().unwrap();
        let separator = if cfg!(windows) { ';' } else { ':' };
        let bin = project
            .path()
            .join(format!("tools{separator}special"))
            .join(".bin");

        let path = build_path_from_bin_dirs(
            project.path(),
            std::slice::from_ref(&bin),
            &ManagedRuntimeHint::Absent,
        )
        .unwrap();

        let entries: Vec<PathBuf> = std::env::split_paths(&path).collect();
        assert!(!entries.contains(&project.path().join("tools")), "{path}");
        // Windows quotes an entry holding `;`, and Unix has no way to write
        // one holding `:`, so it is left out there.
        assert_eq!(entries.contains(&bin), cfg!(windows), "{path}");
    }

    #[test]
    fn find_bin_dirs_single_project() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("node_modules/.bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();

        let dirs = find_bin_dirs(dir.path());
        assert_eq!(dirs.len(), 1);
        assert_eq!(dirs[0], bin);
    }

    #[test]
    fn bin_discovery_stops_at_workspace_root_whose_package_json_has_a_byte_order_mark() {
        let root = tempfile::tempdir().unwrap();
        let outside_bin = root.path().join("node_modules/.bin");
        let workspace = root.path().join("workspace");
        let workspace_bin = workspace.join("node_modules/.bin");
        let member = workspace.join("packages/app");
        fs::create_dir_all(&outside_bin).unwrap();
        fs::create_dir_all(&workspace_bin).unwrap();
        fs::create_dir_all(&member).unwrap();
        fs::write(
            workspace.join("package.json"),
            "\u{feff}{\"workspaces\": [\"packages/*\"]}",
        )
        .unwrap();
        fs::write(member.join("package.json"), "{}").unwrap();

        let dirs = find_bin_dirs(&member);

        assert_eq!(dirs, vec![workspace_bin]);
    }

    #[test]
    fn bounded_bin_discovery_does_not_escape_selected_project() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(root.path().join("node_modules/.bin")).unwrap();

        let dirs = find_bin_dirs_bounded(&project, &project).unwrap();

        assert!(dirs.is_empty());
    }

    #[test]
    fn installed_runtime_inventory_loads_each_family_once() {
        let cache = OnceLock::new();
        let calls = std::cell::Cell::new(0);

        let first = cached_installed_versions(&cache, || {
            calls.set(calls.get() + 1);
            Ok(vec!["22.12.0".to_string()])
        })
        .unwrap();
        let second = cached_installed_versions(&cache, || {
            calls.set(calls.get() + 1);
            Ok(vec!["23.0.0".to_string()])
        })
        .unwrap();

        assert_eq!(calls.get(), 1);
        assert_eq!(first, ["22.12.0"]);
        assert_eq!(second, ["22.12.0"]);
    }

    #[test]
    fn a_cached_inventory_failure_is_a_runtime_error_without_a_second_label() {
        let cache = OnceLock::new();
        let load = || {
            Err(lpm_common::LpmError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "runtimes directory is unreadable",
            )))
        };

        for error in [
            cached_installed_versions(&cache, load).unwrap_err(),
            cached_installed_versions(&cache, load).unwrap_err(),
        ] {
            assert_eq!(error.error_code(), "runtime");
            assert_eq!(
                error.to_string(),
                "runtime error: runtimes directory is unreadable"
            );
        }
    }

    #[test]
    fn a_cached_lpm_home_failure_comes_back_as_itself() {
        let cache = OnceLock::new();
        let calls = std::cell::Cell::new(0);
        let load = || {
            calls.set(calls.get() + 1);
            Err(lpm_common::LpmError::LpmHome(
                "LPM_HOME is not a directory".to_string(),
            ))
        };

        for error in [
            cached_installed_versions(&cache, load).unwrap_err(),
            cached_installed_versions(&cache, load).unwrap_err(),
        ] {
            assert_eq!(error.error_code(), "lpm_home");
            assert_eq!(
                error.to_string(),
                "LPM home error: LPM_HOME is not a directory"
            );
        }
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn an_inventory_failure_the_cache_cannot_keep_comes_back_as_itself_and_loads_again() {
        let cache = OnceLock::new();
        let calls = std::cell::Cell::new(0);
        let load = || {
            calls.set(calls.get() + 1);
            Err(lpm_common::LpmError::Internal(
                "inventory lock poisoned".to_string(),
            ))
        };

        for error in [
            cached_installed_versions(&cache, load).unwrap_err(),
            cached_installed_versions(&cache, load).unwrap_err(),
        ] {
            assert_eq!(error.error_code(), "internal");
        }
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn find_bin_dirs_monorepo() {
        let root = tempfile::tempdir().unwrap();
        let root_bin = root.path().join("node_modules/.bin");
        fs::create_dir_all(&root_bin).unwrap();
        fs::write(
            root.path().join("package.json"),
            r#"{"workspaces":["packages/*"]}"#,
        )
        .unwrap();

        let pkg_dir = root.path().join("packages/my-app");
        let pkg_bin = pkg_dir.join("node_modules/.bin");
        fs::create_dir_all(&pkg_bin).unwrap();
        fs::write(pkg_dir.join("package.json"), "{}").unwrap();

        let dirs = find_bin_dirs(&pkg_dir);
        // Should find both: package-level first, then root
        assert_eq!(dirs.len(), 2);
        assert_eq!(dirs[0], pkg_bin);
        assert_eq!(dirs[1], root_bin);
    }

    #[test]
    fn find_bin_dirs_no_bin_dir() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        // No node_modules/.bin exists

        let dirs = find_bin_dirs(dir.path());
        assert!(dirs.is_empty());
    }

    #[test]
    fn build_path_prepends_bins() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("node_modules").join(".bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();

        let path = build_path_with_bins(dir.path()).unwrap();
        assert_eq!(std::env::split_paths(&path).next(), Some(bin), "{path}");
    }

    #[test]
    fn build_path_unknown_hint_propagates_oversized_runtime_pin() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        let path = dir.path().join(".nvmrc");
        fs::File::create(&path)
            .unwrap()
            .set_len(lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1)
            .unwrap();

        assert!(matches!(
            build_path_with_bins(dir.path()),
            Err(lpm_common::BoundedReadError::TooLarge {
                path: error_path,
                ..
            }) if error_path == path
        ));
    }

    /// The entries of the inherited `PATH`, which the builder keeps after the
    /// ones it adds.
    fn inherited_path_entries() -> Vec<PathBuf> {
        std::env::var_os("PATH")
            .filter(|path| !path.is_empty())
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default()
    }

    #[test]
    fn build_path_with_bins_pre_resolved_uses_hinted_bin() {
        // When the caller hands the PATH builder a pre-resolved managed-runtime
        // bin via `Bin(...)`, the produced PATH must be exactly
        // `[nm_bin, fake_runtime_bin, ...inherited]` — proves the hint is
        // consumed verbatim with no re-stat / re-detect, and nothing else
        // gets prepended.
        let dir = tempfile::tempdir().unwrap();
        let nm_bin = dir.path().join("node_modules").join(".bin");
        fs::create_dir_all(&nm_bin).unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();

        // Path that does NOT exist on disk — proves the builder doesn't stat it.
        let fake_runtime_bin = dir.path().join("definitely-not-on-disk/.lpm-runtime/bin");

        let path = build_path_with_bins_pre_resolved(
            dir.path(),
            &ManagedRuntimeHint::Resolved(vec![ManagedRuntimeBin {
                runtime: lpm_runtime::detect::RuntimeKind::Node,
                version: "22.5.0".to_string(),
                bin_dir: fake_runtime_bin.clone(),
            }]),
        )
        .unwrap();

        // Exact prefix: nm_bin, then the hinted runtime bin, then the inherited
        // PATH verbatim. Testing the full structure (not just the first two
        // entries) catches accidental extra entries and is robust to whatever
        // the developer's PATH happens to contain.
        let mut expected = vec![nm_bin, fake_runtime_bin];
        expected.extend(inherited_path_entries());
        assert_eq!(std::env::split_paths(&path).collect::<Vec<_>>(), expected);
    }

    #[test]
    fn build_path_with_bins_pre_resolved_preserves_multiple_runtime_order() {
        let dir = tempfile::tempdir().unwrap();
        let nm_bin = dir.path().join("node_modules").join(".bin");
        fs::create_dir_all(&nm_bin).unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();

        let node_bin = dir.path().join("node").join("bin");
        let bun_bin = dir.path().join("bun").join("bin");

        let path = build_path_with_bins_pre_resolved(
            dir.path(),
            &ManagedRuntimeHint::Resolved(vec![
                ManagedRuntimeBin {
                    runtime: lpm_runtime::detect::RuntimeKind::Node,
                    version: "22.5.0".to_string(),
                    bin_dir: node_bin.clone(),
                },
                ManagedRuntimeBin {
                    runtime: lpm_runtime::detect::RuntimeKind::Bun,
                    version: "1.3.14".to_string(),
                    bin_dir: bun_bin.clone(),
                },
            ]),
        )
        .unwrap();

        let mut expected = vec![nm_bin, node_bin, bun_bin];
        expected.extend(inherited_path_entries());
        assert_eq!(std::env::split_paths(&path).collect::<Vec<_>>(), expected);
    }

    #[test]
    fn build_path_with_bins_pre_resolved_absent_skips_runtime() {
        // `Absent` means the caller confirmed there is no managed runtime: the
        // produced PATH must be exactly `[nm_bin, ...inherited]`. Asserting the
        // full structure is more reliable than substring checks against
        // ".lpm/runtimes/" — the inherited PATH may well contain that fragment
        // on a developer machine that has used `lpm use node@X`.
        let dir = tempfile::tempdir().unwrap();
        let nm_bin = dir.path().join("node_modules").join(".bin");
        fs::create_dir_all(&nm_bin).unwrap();
        fs::write(dir.path().join("package.json"), "{}").unwrap();

        let path =
            build_path_with_bins_pre_resolved(dir.path(), &ManagedRuntimeHint::Absent).unwrap();

        let mut expected = vec![nm_bin];
        expected.extend(inherited_path_entries());
        assert_eq!(std::env::split_paths(&path).collect::<Vec<_>>(), expected);
    }

    #[test]
    fn build_node_path_appends_project_and_workspace_hidden_folders_after_user_value() {
        let root = tempfile::tempdir().unwrap();
        let ws_hidden = root.path().join("node_modules/.lpm/node_modules");
        let member = root.path().join("packages/app");
        let member_hidden = member.join("node_modules/.lpm/node_modules");
        fs::create_dir_all(&ws_hidden).unwrap();
        fs::create_dir_all(&member_hidden).unwrap();
        fs::write(
            root.path().join("package.json"),
            r#"{"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(member.join("package.json"), "{}").unwrap();

        let user_dir = root.path().join("custom-libs");
        let existing = std::env::join_paths([&user_dir]).unwrap();
        let built = build_node_path_with_hidden_fallback(&member, Some(&existing)).unwrap();
        let entries: Vec<PathBuf> = std::env::split_paths(&built).collect();
        assert_eq!(
            entries,
            vec![user_dir.clone(), member_hidden.clone(), ws_hidden.clone()]
        );

        // Already present entries are not duplicated.
        let already = std::env::join_paths([&user_dir, &member_hidden, &ws_hidden]).unwrap();
        assert_eq!(
            build_node_path_with_hidden_fallback(&member, Some(&already)),
            None
        );

        // Returns None when no hidden fallback directories exist.
        let empty = tempfile::tempdir().unwrap();
        fs::write(empty.path().join("package.json"), "{}").unwrap();
        assert_eq!(
            build_node_path_with_hidden_fallback(empty.path(), None),
            None
        );
    }

    #[test]
    fn build_node_path_does_not_escape_standalone_project_to_unrelated_ancestor() {
        let outer = tempfile::tempdir().unwrap();
        fs::create_dir_all(outer.path().join("node_modules/.lpm/node_modules")).unwrap();
        let standalone = outer.path().join("nested/standalone");
        fs::create_dir_all(&standalone).unwrap();
        fs::write(standalone.join("package.json"), r#"{"name":"standalone"}"#).unwrap();

        assert_eq!(
            build_node_path_with_hidden_fallback(&standalone, None),
            None,
            "standalone project must not pick up an unrelated ancestor's hidden node_modules"
        );
    }

    #[test]
    fn build_node_path_skips_hidden_fallback_for_isolated_and_strict_hoist_members() {
        let root = tempfile::tempdir().unwrap();
        let ws_hidden = root.path().join("node_modules/.lpm/node_modules");
        let isolated = root.path().join("packages/isolated-app");
        let strict = root.path().join("packages/strict-app");
        fs::create_dir_all(&ws_hidden).unwrap();
        fs::create_dir_all(&isolated).unwrap();
        fs::create_dir_all(&strict).unwrap();
        fs::write(
            root.path().join("package.json"),
            r#"{"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(
            isolated.join("package.json"),
            r#"{"name":"isolated-app","lpm":{"linker":"isolated"}}"#,
        )
        .unwrap();
        fs::write(
            strict.join("package.json"),
            r#"{"name":"strict-app","lpm":{"strictHoist":true}}"#,
        )
        .unwrap();

        assert_eq!(
            build_node_path_with_hidden_fallback(&isolated, None),
            None,
            "isolated member must not receive ancestor hidden node_modules"
        );
        assert_eq!(
            build_node_path_with_hidden_fallback(&strict, None),
            None,
            "strictHoist member must not receive ancestor hidden node_modules"
        );
    }

    #[test]
    fn strict_hoist_false_and_install_hash_fallback_override_npmrc_hoist_false() {
        let manifest_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(manifest_dir.path().join("node_modules/.lpm/node_modules")).unwrap();
        fs::write(manifest_dir.path().join(".npmrc"), "hoist=false\n").unwrap();
        fs::write(
            manifest_dir.path().join("package.json"),
            r#"{"name":"app","lpm":{"strictHoist":false}}"#,
        )
        .unwrap();
        assert!(
            !project_disables_hidden_fallback_with_env_and_boundary(
                manifest_dir.path(),
                None,
                None,
            ),
            "package.json lpm.strictHoist=false must override .npmrc hoist=false"
        );
        assert!(
            build_node_path_with_hidden_fallback(manifest_dir.path(), None).is_some(),
            "hidden fallback must remain enabled when strictHoist=false overrides .npmrc"
        );

        let hash_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(hash_dir.path().join("node_modules/.lpm/node_modules")).unwrap();
        fs::create_dir_all(hash_dir.path().join(".lpm")).unwrap();
        fs::write(hash_dir.path().join(".npmrc"), "hoist=false\n").unwrap();
        fs::write(hash_dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        fs::write(
            hash_dir.path().join(".lpm/install-hash"),
            "v1\nl:linked\nh:fallback\n",
        )
        .unwrap();
        assert!(
            !project_disables_hidden_fallback_with_env_and_boundary(hash_dir.path(), None, None),
            "install-hash h:fallback must override .npmrc hoist=false"
        );
    }

    #[test]
    fn lpm_linker_env_linked_overrides_package_json_isolated_while_keeping_strict_hoist() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"app","lpm":{"linker":"isolated"}}"#,
        )
        .unwrap();
        assert!(project_disables_hidden_fallback_with_env_and_boundary(
            dir.path(),
            None,
            None,
        ));
        assert!(
            !project_disables_hidden_fallback_with_env_and_boundary(
                dir.path(),
                None,
                Some(ParsedLinkerSetting::Linked),
            ),
            "LPM_LINKER=linked must override package.json lpm.linker=isolated"
        );

        // Even with LPM_LINKER=linked, explicit strictHoist: true or .npmrc hoist=false still disables fallback.
        fs::write(dir.path().join(".npmrc"), "hoist=false\n").unwrap();
        assert!(
            project_disables_hidden_fallback_with_env_and_boundary(
                dir.path(),
                None,
                Some(ParsedLinkerSetting::Linked),
            ),
            "LPM_LINKER=linked must still respect .npmrc hoist=false"
        );
    }

    #[test]
    fn workspace_root_isolated_linker_is_inherited_by_unconfigured_member() {
        let root = tempfile::tempdir().unwrap();
        let ws_hidden = root.path().join("node_modules/.lpm/node_modules");
        let member = root.path().join("packages/app");
        fs::create_dir_all(&ws_hidden).unwrap();
        fs::create_dir_all(&member).unwrap();
        fs::write(
            root.path().join("package.json"),
            r#"{"workspaces":["packages/*"],"lpm":{"linker":"isolated"}}"#,
        )
        .unwrap();
        fs::write(member.join("package.json"), r#"{"name":"app"}"#).unwrap();

        assert_eq!(
            build_node_path_with_hidden_fallback(&member, None),
            None,
            "member without explicit linker must inherit workspace root lpm.linker=isolated"
        );
    }

    #[test]
    fn resolve_node_path_strips_outer_injected_and_preserves_user_entries() {
        let root = tempfile::tempdir().unwrap();
        let user_dir = root.path().join("user-lib");
        let outer_hidden = root.path().join("outer/node_modules/.lpm/node_modules");
        let inner_hidden = root.path().join("inner/node_modules/.lpm/node_modules");

        let inherited = std::env::join_paths([&user_dir, &outer_hidden]).unwrap();
        let outer_marker = std::env::join_paths([&outer_hidden]).unwrap();

        // Nested isolated member (no hidden dirs): strips outer_hidden, keeps user_dir.
        let isolated =
            resolve_node_path_for_hidden_dirs(&[], Some(&inherited), Some(&outer_marker));
        assert_eq!(
            isolated.node_path,
            Some(Some(std::env::join_paths([&user_dir]).unwrap()))
        );
        assert_eq!(isolated.injected_marker, None);

        // Nested isolated member with NO user_dir: removes NODE_PATH entirely.
        let only_outer =
            resolve_node_path_for_hidden_dirs(&[], Some(&outer_marker), Some(&outer_marker));
        assert_eq!(only_outer.node_path, Some(None));
        assert_eq!(only_outer.injected_marker, None);

        // Nested linked/dlx target: strips outer_hidden, keeps user_dir, appends inner_hidden.
        let nested_linked = resolve_node_path_for_hidden_dirs(
            std::slice::from_ref(&inner_hidden),
            Some(&inherited),
            Some(&outer_marker),
        );
        assert_eq!(
            nested_linked.node_path,
            Some(Some(
                std::env::join_paths([&user_dir, &inner_hidden]).unwrap()
            ))
        );
        assert_eq!(
            nested_linked.injected_marker,
            Some(std::env::join_paths([&inner_hidden]).unwrap())
        );

        // Non-UTF-8 user NODE_PATH entry on Unix is preserved losslessly.
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let non_utf8_user = PathBuf::from(OsStr::from_bytes(b"/custom/\xff/libs"));
            let raw_inherited = std::env::join_paths([&non_utf8_user, &outer_hidden]).unwrap();
            let preserved = resolve_node_path_for_hidden_dirs(
                std::slice::from_ref(&inner_hidden),
                Some(&raw_inherited),
                Some(&outer_marker),
            );
            let expected = std::env::join_paths([&non_utf8_user, &inner_hidden]).unwrap();
            assert_eq!(preserved.node_path, Some(Some(expected)));
        }

        // Wrapper-appended relative `..` segments matching outer_hidden are stripped
        // while surviving user entries remain untouched byte-for-byte.
        let wrapper_relative_outer = root.path().join(
            "outer/packages/linked/node_modules/.bin/../../../../node_modules/.lpm/node_modules",
        );
        let user_with_dots = root.path().join("custom/./sub/../keep");
        let combined_with_wrapper =
            std::env::join_paths([&user_with_dots, &wrapper_relative_outer]).unwrap();
        let stripped_wrapper = resolve_node_path_for_hidden_dirs(
            &[],
            Some(&combined_with_wrapper),
            Some(&outer_marker),
        );
        assert_eq!(
            stripped_wrapper.node_path,
            Some(Some(std::env::join_paths([&user_with_dots]).unwrap())),
            "lexical `..` wrapper entry must be stripped while user entry stays byte-for-byte intact"
        );
        assert_eq!(stripped_wrapper.injected_marker, None);

        // Empty segments in `outer_injected` must never strip `.` from user NODE_PATH.
        let sep = if cfg!(windows) { ";" } else { ":" };
        let marker_with_empty =
            std::ffi::OsString::from(format!("{sep}{}", outer_hidden.display()));
        let dot_and_outer = std::env::join_paths([Path::new("."), outer_hidden.as_path()]).unwrap();
        let (stripped_dot, removed_dot) =
            strip_outer_injected_node_path(Some(&dot_and_outer), Some(&marker_with_empty));
        assert!(removed_dot);
        assert_eq!(
            stripped_dot,
            Some(std::ffi::OsString::from(".")),
            "empty segment in outer marker must never strip `.` from user NODE_PATH"
        );

        // A user-created symlink pointing to the hidden dir must NOT be stripped
        // because its lexical path does not end with `node_modules/.lpm/node_modules`.
        #[cfg(unix)]
        {
            fs::create_dir_all(&outer_hidden).unwrap();
            let user_symlink = root.path().join("my-custom-alias");
            std::os::unix::fs::symlink(&outer_hidden, &user_symlink).unwrap();
            let with_user_symlink = std::env::join_paths([&user_symlink, &outer_hidden]).unwrap();
            let (stripped_alias, removed_alias) =
                strip_outer_injected_node_path(Some(&with_user_symlink), Some(&outer_marker));
            assert!(removed_alias);
            assert_eq!(
                stripped_alias,
                Some(std::env::join_paths([&user_symlink]).unwrap()),
                "user-created symlink pointing at hidden dir must not be stripped"
            );
        }
    }
}
