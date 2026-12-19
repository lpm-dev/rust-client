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
}
