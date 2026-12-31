//! Resolve Node.js versions from managed-runtime selectors or an explicit
//! script `PATH`.
//!
//! Used by the engine-strict gate (`crates/lpm-cli-install/src/engine_check.rs`)
//! to validate `engines.node` against the first Node on the final script
//! `PATH`, including project-local `node_modules/.bin` entries.
//!
//! Selector-based resolution order:
//!
//! 1. If the project selects a Node version (`lpm.json > runtime.node`,
//!    `.nvmrc`, `.node-version`) and a managed runtime under
//!    `~/.lpm/runtimes/node/` satisfies that selector, use the managed version.
//! 2. Else, fall back to `node --version` from the inherited `PATH`.
//! 3. Else, return [`Effective::Unknown`].
//!
//! The pin-but-not-yet-installed case intentionally falls through to
//! the inherited Node: that mirrors npm's behavior (compare engines.node
//! against the running Node), and it gives the user a clear escape
//! hatch — `lpm use node@<v>` first, then re-run install.

use crate::detect;
use crate::node;
use crate::node_identity::{
    ScriptNodeIdentity, SelectorEnvironment, identity_with_environment, script_node_identity,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Node version resolved from managed-runtime selectors and inherited `PATH`.
#[derive(Debug, Clone)]
pub enum Effective {
    /// A managed runtime at `~/.lpm/runtimes/node/<version>/` matched
    /// the project's pin.
    Managed { version: String, source: String },
    /// No managed runtime matched (or no pin exists). `node --version`
    /// from `PATH` will be invoked.
    System { version: String },
    /// No managed runtime matched and `node` is not on `PATH`.
    Unknown,
}

/// Effective Node selection paired with a stable executable fingerprint.
///
/// The fingerprint is derived without executing Node and is absent when
/// LPM cannot identify a concrete executable. Callers may persist it to
/// decide whether a later version probe can be reused safely.
#[derive(Debug, Clone)]
pub struct EffectiveNodeResolution {
    effective: Effective,
    runtime_fingerprint: Option<String>,
}

/// Node version and executable fingerprint resolved from an explicit `PATH`.
#[derive(Debug, Clone)]
pub struct PathNodeResolution {
    version: Option<String>,
    runtime_fingerprint: Option<String>,
    executable: Option<PathBuf>,
}

/// Node version that an earlier probe reported for a runtime fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedNodeVersion {
    runtime_fingerprint: String,
    version: String,
}

impl ObservedNodeVersion {
    /// Pair a bare version with the fingerprint it was observed under.
    pub fn new(runtime_fingerprint: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            runtime_fingerprint: runtime_fingerprint.into(),
            version: version.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PathNodeIdentity {
    script: ScriptNodeIdentity,
    context: PathNodeCacheContext,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PathNodeCacheContext {
    Script {
        working_directory: PathBuf,
        search_path: OsString,
    },
    ContextIndependent,
}

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// Reuses Node version probes within the same script execution context.
///
/// Managed runtimes and verified real Node binaries (including dynamically-linked
/// `libnode` executables whose library resolved concretely) are context-independent
/// and reused across working directories. Launchers and version-manager shims are
/// cached per cwd and PATH because they can select runtimes through project files
/// or helper executables.
///
/// Concurrent probes for different identities run in parallel without holding
/// the map lock across `node --version` subprocesses; identical identities
/// coalesce onto a single probe.
#[derive(Debug, Default)]
pub struct PathNodeVersionCache {
    resolutions: Mutex<HashMap<PathNodeIdentity, Arc<OnceLock<Option<PathNodeResolution>>>>>,
    managed_node_root: OnceLock<Option<PathBuf>>,
    selector_environment: OnceLock<SelectorEnvironment>,
    recorded: Option<RecordedNodeVersions>,
    recordings: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl Drop for PathNodeVersionCache {
    fn drop(&mut self) {
        // Records are written in the background, off the command's critical
        // path; they finish before the resolutions that produced them are
        // forgotten.
        for recording in self
            .recordings
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            let _ = recording.join();
        }
    }
}

/// Versions that real Node binaries reported, stored by fingerprint so that
/// later commands, in any project, can skip `node --version` for the same
/// binary.
///
/// Launchers are never recorded: a shim can report another version without
/// its fingerprint changing.
///
/// Task-cache keys record Node and Bun binaries here too, under fingerprints
/// of their own domain, so the two kinds of record never collide.
#[derive(Debug, Clone)]
pub struct RecordedNodeVersions {
    directory: PathBuf,
    reuse: bool,
}

const MAX_RECORDED_VERSION_BYTES: u64 = 256;

impl RecordedNodeVersions {
    /// Reuse and record versions under `directory`.
    pub fn at(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            reuse: true,
        }
    }

    /// Record probes without reusing earlier results, so each probe
    /// refreshes the version recorded for its binary.
    pub fn refreshing(mut self) -> Self {
        self.reuse = false;
        self
    }

    pub(crate) fn version(&self, fingerprint: &str) -> Option<String> {
        if !self.reuse {
            return None;
        }
        let recorded = lpm_common::read_text_file_capped_nofollow(
            &self.path(fingerprint)?,
            MAX_RECORDED_VERSION_BYTES,
        )
        .ok()?;
        let version = recorded.trim();
        lpm_semver::Version::parse(version).ok()?;
        Some(version.to_string())
    }

    fn record(&self, fingerprint: &str, version: &str) -> Option<std::thread::JoinHandle<()>> {
        self.path(fingerprint)?;
        lpm_semver::Version::parse(version).ok()?;
        let recorded = self.clone();
        let (fingerprint, version) = (fingerprint.to_owned(), version.to_owned());
        std::thread::Builder::new()
            .name("lpm-node-version-record".into())
            .spawn(move || recorded.record_now(&fingerprint, &version))
            .ok()
    }

    /// Record `version` before returning, for a caller that has no later
    /// point at which to wait for a background write. A version that cannot
    /// be recorded only costs a later probe.
    pub(crate) fn record_now(&self, fingerprint: &str, version: &str) {
        if let Some(path) = self.path(fingerprint)
            && lpm_semver::Version::parse(version).is_ok()
        {
            let _ = create_private_directory(&self.directory)
                .and_then(|()| lpm_common::write_file_atomic(&path, format!("{version}\n")));
        }
    }

    fn path(&self, fingerprint: &str) -> Option<PathBuf> {
        (fingerprint.len() == 64 && fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| self.directory.join(fingerprint))
    }
}

fn create_private_directory(directory: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        builder.mode(0o700);
    }
    builder.create(directory)
}

impl EffectiveNodeResolution {
    /// Resolved Node version and source.
    pub fn effective(&self) -> &Effective {
        &self.effective
    }

    /// Fingerprint of the selected executable, when one can be identified.
    pub fn runtime_fingerprint(&self) -> Option<&str> {
        self.runtime_fingerprint.as_deref()
    }
}

impl PathNodeResolution {
    /// Bare Node version without the leading `v`, when `node` is executable.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Fingerprint of the executable selected by `PATH`, when identifiable.
    pub fn runtime_fingerprint(&self) -> Option<&str> {
        self.runtime_fingerprint.as_deref()
    }

    /// Executable selected by the script `PATH`, when identifiable.
    pub fn executable(&self) -> Option<&Path> {
        self.executable.as_deref()
    }
}

impl PathNodeVersionCache {
    /// Reuse and record the versions of real Node binaries in `recorded`.
    pub fn with_recorded_versions(recorded: RecordedNodeVersions) -> Self {
        Self {
            resolutions: Mutex::new(HashMap::new()),
            managed_node_root: OnceLock::new(),
            selector_environment: OnceLock::new(),
            recorded: Some(recorded),
            recordings: Mutex::new(Vec::new()),
        }
    }

    /// Resolve Node from `path` as observed by a script running in `cwd`.
    ///
    /// Relative `PATH` entries are anchored to `cwd`. Version probes are reused
    /// only when the canonical executable, metadata fingerprint, and execution
    /// context match.
    pub fn resolve(&mut self, cwd: &Path, path: &OsStr) -> PathNodeResolution {
        self.resolve_with_observed_shared(cwd, path, None)
    }

    /// Resolve like [`Self::resolve`], reusing `observed` instead of probing
    /// when a real Node binary still has the fingerprint it was observed under.
    ///
    /// Launchers are always probed: a shim can select another version through
    /// inputs that its fingerprint does not cover.
    pub fn resolve_with_observed(
        &mut self,
        cwd: &Path,
        path: &OsStr,
        observed: Option<&ObservedNodeVersion>,
    ) -> PathNodeResolution {
        self.resolve_with_observed_shared(cwd, path, observed)
    }

    /// Thread-safe counterpart to [`Self::resolve_with_observed`] that releases
    /// internal synchronization before spawning `node --version`, coalescing
    /// concurrent misses for the same identity while letting distinct identities
    /// probe in parallel.
    pub fn resolve_with_observed_shared(
        &self,
        cwd: &Path,
        path: &OsStr,
        observed: Option<&ObservedNodeVersion>,
    ) -> PathNodeResolution {
        let managed_node_root = self
            .managed_node_root
            .get_or_init(managed_node_root)
            .as_deref();
        let selector_environment = self
            .selector_environment
            .get_or_init(SelectorEnvironment::from_process);

        for _attempt in 0..2 {
            let executable_before = node_executable_in_path(cwd, path);
            let identity_before = executable_before.as_deref().and_then(|executable| {
                path_node_identity(
                    executable,
                    cwd,
                    path,
                    managed_node_root,
                    selector_environment,
                )
            });
            let Some(identity) = identity_before else {
                let version = node_version_on_path(cwd, path, executable_before.as_deref());
                return PathNodeResolution {
                    version,
                    runtime_fingerprint: None,
                    executable: executable_before,
                };
            };

            let slot = {
                let mut map = self
                    .resolutions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                Arc::clone(map.entry(identity.clone()).or_default())
            };

            let cached = slot.get_or_init(|| {
                if let Some(observed) = observed
                    && identity.script.node_binary
                    && identity.script.fingerprint == observed.runtime_fingerprint
                {
                    return Some(PathNodeResolution {
                        version: Some(observed.version.clone()),
                        runtime_fingerprint: Some(observed.runtime_fingerprint.clone()),
                        executable: executable_before.clone(),
                    });
                }
                if let Some(recorded) = self.recorded.as_ref()
                    && identity.script.node_binary
                    && let Some(version) = recorded.version(&identity.script.fingerprint)
                {
                    return Some(PathNodeResolution {
                        version: Some(version),
                        runtime_fingerprint: Some(identity.script.fingerprint.clone()),
                        executable: executable_before.clone(),
                    });
                }

                let version = node_version_on_path(cwd, path, executable_before.as_deref());
                let identity_after =
                    node_executable_in_path(cwd, path)
                        .as_deref()
                        .and_then(|executable| {
                            path_node_identity(
                                executable,
                                cwd,
                                path,
                                managed_node_root,
                                selector_environment,
                            )
                        });
                let is_stable = identity_after.as_ref() == Some(&identity);
                let resolution = PathNodeResolution {
                    version,
                    runtime_fingerprint: is_stable.then(|| identity.script.fingerprint.clone()),
                    executable: executable_before.clone(),
                };
                if is_stable {
                    if identity.script.node_binary
                        && let (Some(recorded), Some(version)) =
                            (self.recorded.as_ref(), resolution.version.as_deref())
                        && let Some(recording) =
                            recorded.record(&identity.script.fingerprint, version)
                    {
                        self.recordings
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(recording);
                    }
                    Some(resolution)
                } else {
                    // Never publish or return a probe result already observed to be stale.
                    None
                }
            });

            if let Some(resolution) = cached {
                return resolution.clone();
            }

            {
                let mut map = self
                    .resolutions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if map
                    .get(&identity)
                    .is_some_and(|current| Arc::ptr_eq(current, &slot))
                {
                    map.remove(&identity);
                }
            }
        }

        let executable_final = node_executable_in_path(cwd, path);
        let identity_before = executable_final.as_deref().and_then(|executable| {
            path_node_identity(
                executable,
                cwd,
                path,
                managed_node_root,
                selector_environment,
            )
        });
        let version = node_version_on_path(cwd, path, executable_final.as_deref());
        let identity_after = node_executable_in_path(cwd, path)
            .as_deref()
            .and_then(|executable| {
                path_node_identity(
                    executable,
                    cwd,
                    path,
                    managed_node_root,
                    selector_environment,
                )
            });
        let is_stable = identity_before.is_some() && identity_after == identity_before;
        PathNodeResolution {
            version: is_stable.then_some(version).flatten(),
            runtime_fingerprint: None,
            executable: executable_final,
        }
    }
}

impl Effective {
    /// The resolved version string, if any.
    pub fn version(&self) -> Option<&str> {
        match self {
            Self::Managed { version, .. } | Self::System { version } => Some(version),
            Self::Unknown => None,
        }
    }

    /// Where the version came from, for user-facing error messages.
    pub fn source_label(&self) -> &str {
        match self {
            Self::Managed { source, .. } => source,
            Self::System { .. } => "system PATH",
            Self::Unknown => "unknown",
        }
    }
}

/// Resolve the effective Node version LPM would invoke for `project_dir`.
///
/// Pure helper: no network, no filesystem mutation. Reads the project's
/// pin sources and `~/.lpm/runtimes/node/`, and shells out to `node
/// --version` once at the system-fallback step.
pub fn resolve_effective_node_version(project_dir: &Path) -> detect::DetectionResult<Effective> {
    Ok(resolve_inner(detect::detect_node_version(project_dir)?))
}

/// Compatibility shim for callers that already parsed `package.json`.
///
/// The `engines` map is intentionally ignored because `engines.node` can only
/// validate the effective runtime; it cannot select one.
#[deprecated(note = "use resolve_effective_node_version; engines.node does not select a runtime")]
pub fn resolve_effective_node_version_with_engines(
    project_dir: &Path,
    _engines: &HashMap<String, String>,
) -> detect::DetectionResult<Effective> {
    resolve_effective_node_version(project_dir)
}

/// Resolve effective Node and fingerprint the selected executable.
///
/// System Node is executed once to obtain its version. The fingerprint uses
/// only the selected executable's path and filesystem metadata, so subsequent
/// freshness checks can probe it without spawning Node.
pub fn resolve_effective_node_with_fingerprint(
    project_dir: &Path,
) -> detect::DetectionResult<EffectiveNodeResolution> {
    Ok(resolve_detected_node_with_fingerprint(
        detect::detect_node_version(project_dir)?,
    ))
}

/// Compatibility shim that ignores `engines` during runtime selection.
#[deprecated(
    note = "use resolve_effective_node_with_fingerprint; engines.node does not select a runtime"
)]
pub fn resolve_effective_node_with_fingerprint_with_engines(
    project_dir: &Path,
    _engines: &HashMap<String, String>,
) -> detect::DetectionResult<EffectiveNodeResolution> {
    resolve_effective_node_with_fingerprint(project_dir)
}

/// Resolve and fingerprint an already-detected Node requirement.
pub fn resolve_detected_node_with_fingerprint(
    detected: Option<detect::DetectedNodeVersion>,
) -> EffectiveNodeResolution {
    resolve_inner_with_fingerprint(detected)
}

/// Resolve and fingerprint the Node executable selected by a script's cwd and `PATH`.
///
/// The version probe uses the same command lookup rules as script execution.
/// The fingerprint is retained only when the selected executable is unchanged
/// across that probe.
pub fn resolve_node_on_path_with_fingerprint(cwd: &Path, path: &OsStr) -> PathNodeResolution {
    PathNodeVersionCache::default().resolve(cwd, path)
}

/// Resolve like [`resolve_node_on_path_with_fingerprint`], reusing `observed`
/// for an unchanged Node binary. See [`PathNodeVersionCache::resolve_with_observed`].
pub fn resolve_node_on_path_with_observed(
    cwd: &Path,
    path: &OsStr,
    observed: Option<&ObservedNodeVersion>,
) -> PathNodeResolution {
    PathNodeVersionCache::default().resolve_with_observed(cwd, path, observed)
}

/// In-memory cache of `bun --version` results keyed by resolved executable path
/// (plus shim selection context for version-manager shims), avoiding redundant
/// subprocess spawns across workspace members or `lpm dev` services without
/// cross-contaminating cwd-dependent shims.
#[derive(Debug, Default)]
pub struct PathBunVersionCache {
    by_executable: std::collections::HashMap<(PathBuf, Option<String>), PathNodeResolution>,
}

impl PathBunVersionCache {
    pub fn resolve(&mut self, cwd: &Path, path: &OsStr) -> PathNodeResolution {
        let Some(executable) = runtime_executable_in_path(cwd, path, detect::RuntimeKind::Bun)
        else {
            return PathNodeResolution {
                version: None,
                runtime_fingerprint: None,
                executable: None,
            };
        };
        let key = (
            executable.clone(),
            crate::node_identity::bun_probe_cache_context(&executable, cwd),
        );
        if let Some(cached) = self.by_executable.get(&key) {
            return cached.clone();
        }
        let version = bun_version_on_path(cwd, path, Some(&executable));
        let resolution = PathNodeResolution {
            version,
            runtime_fingerprint: None,
            executable: Some(executable),
        };
        self.by_executable.insert(key, resolution.clone());
        resolution
    }
}

/// Resolve the Bun executable and version on an explicit script `PATH`.
pub fn resolve_bun_on_path(cwd: &Path, path: &OsStr) -> PathNodeResolution {
    PathBunVersionCache::default().resolve(cwd, path)
}

#[cfg(not(windows))]
fn bun_version_on_path(cwd: &Path, path: &OsStr, executable: Option<&Path>) -> Option<String> {
    parse_system_bun_version(node_version_output(
        Command::new(executable?)
            .arg("--version")
            .current_dir(cwd)
            .env("PATH", path),
    )?)
}

#[cfg(windows)]
fn bun_version_on_path(cwd: &Path, path: &OsStr, _executable: Option<&Path>) -> Option<String> {
    let mut command = Command::new("cmd");
    command
        .args(["/D", "/S", "/C", "bun --version"])
        .current_dir(cwd)
        .env("PATH", path);
    let _directory = lpm_common::script_directory::ScriptDirectory::reach_for(&mut command).ok();
    parse_system_bun_version(node_version_output(&mut command)?)
}

fn parse_system_bun_version(output: std::process::Output) -> Option<String> {
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let trimmed = stdout.trim();
    let bare = trimmed
        .strip_prefix("bun-v")
        .or_else(|| trimmed.strip_prefix('v'))
        .unwrap_or(trimmed);
    lpm_semver::Version::parse(bare).ok().map(|v| v.to_string())
}

/// Fingerprint the Node executable selected by a script's cwd and `PATH`.
pub fn probe_node_fingerprint_on_path(cwd: &Path, path: &OsStr) -> Option<String> {
    let executable = node_executable_in_path(cwd, path)?;
    script_node_identity(&executable, cwd, path, managed_node_root().as_deref())
        .map(|identity| identity.fingerprint)
}

/// Fingerprint a Node or Bun executable selected by a script's cwd and `PATH`.
pub fn probe_runtime_fingerprint_on_path(
    cwd: &Path,
    path: &OsStr,
    runtime: detect::RuntimeKind,
) -> Option<String> {
    let index = usize::from(runtime == detect::RuntimeKind::Bun);
    let mut executables = [None, None];
    executables[index] = runtime_executable_in_path(cwd, path, runtime);
    let root = managed_runtime_root(runtime);
    let mut roots = [None, None];
    roots[index] = root.as_deref();
    crate::node_identity::script_runtime_fingerprints(&executables, cwd, path, roots)[index].take()
}

/// Fingerprint Node and Bun while reading their shared version selectors once.
pub fn probe_script_runtime_fingerprints(cwd: &Path, path: &OsStr) -> [Option<String>; 2] {
    let executables = [
        node_executable_in_path(cwd, path),
        runtime_executable_in_path(cwd, path, detect::RuntimeKind::Bun),
    ];
    let node_root = managed_runtime_root(detect::RuntimeKind::Node);
    let bun_root = managed_runtime_root(detect::RuntimeKind::Bun);
    crate::node_identity::script_runtime_fingerprints(
        &executables,
        cwd,
        path,
        [node_root.as_deref(), bun_root.as_deref()],
    )
}

fn managed_runtime_root(runtime: detect::RuntimeKind) -> Option<PathBuf> {
    crate::node::runtimes_dir()
        .ok()?
        .join(runtime.as_str())
        .canonicalize()
        .ok()
}

/// Fingerprint the Node executable LPM would select without executing it.
///
/// Returns `None` when no concrete executable can be identified. Managed
/// runtime selection still follows project selectors and installed runtime state.
pub fn probe_effective_node_fingerprint(
    project_dir: &Path,
) -> detect::DetectionResult<Option<String>> {
    Ok(probe_detected_node_fingerprint(
        detect::detect_node_version(project_dir)?,
    ))
}

/// Compatibility shim that ignores `engines` during runtime selection.
#[deprecated(note = "use probe_effective_node_fingerprint; engines.node does not select a runtime")]
pub fn probe_effective_node_fingerprint_with_engines(
    project_dir: &Path,
    _engines: &HashMap<String, String>,
) -> detect::DetectionResult<Option<String>> {
    probe_effective_node_fingerprint(project_dir)
}

/// Fingerprint the executable selected for an already-detected Node requirement.
pub fn probe_detected_node_fingerprint(
    detected: Option<detect::DetectedNodeVersion>,
) -> Option<String> {
    selected_node(detected).runtime_fingerprint()
}

enum SelectedNode {
    Managed {
        version: String,
        source: String,
        executable: PathBuf,
    },
    System {
        executable: Option<PathBuf>,
    },
}

impl SelectedNode {
    fn runtime_fingerprint(&self) -> Option<String> {
        match self {
            Self::Managed { executable, .. } => executable_fingerprint(b"managed\0", executable),
            Self::System {
                executable: Some(executable),
            } => executable_fingerprint(b"system\0", executable),
            Self::System { executable: None } => None,
        }
    }
}

fn selected_node(detected: Option<detect::DetectedNodeVersion>) -> SelectedNode {
    if let Some(detected) = detected.filter(detect::DetectedRuntimeVersion::is_runtime_selector) {
        let installed = node::list_installed().unwrap_or_default();
        if let Some(version) = node::find_matching_installed(&detected.spec, &installed)
            && let Ok(executable) = node::node_binary_path(&version)
        {
            return SelectedNode::Managed {
                version,
                source: detected.source_label(),
                executable,
            };
        }
    }

    SelectedNode::System {
        executable: system_node_executable(),
    }
}

fn resolve_inner_with_fingerprint(
    detected: Option<detect::DetectedNodeVersion>,
) -> EffectiveNodeResolution {
    let selected = selected_node(detected);
    let runtime_fingerprint_before = selected.runtime_fingerprint();
    let effective = resolve_selected(&selected);
    let runtime_fingerprint = selected
        .runtime_fingerprint()
        .filter(|after| runtime_fingerprint_before.as_ref() == Some(after));
    EffectiveNodeResolution {
        effective,
        runtime_fingerprint,
    }
}

fn resolve_inner(detected: Option<detect::DetectedNodeVersion>) -> Effective {
    resolve_selected(&selected_node(detected))
}

fn resolve_selected(selected: &SelectedNode) -> Effective {
    match selected {
        SelectedNode::Managed {
            version, source, ..
        } => Effective::Managed {
            version: version.clone(),
            source: source.clone(),
        },
        SelectedNode::System { executable } => {
            let version = match executable {
                Some(executable) => system_node_version_at(executable),
                None => system_node_version(),
            };
            version.map_or(Effective::Unknown, |version| Effective::System { version })
        }
    }
}

/// Run `node --version` and return the bare version string (no `v`
/// prefix). Returns `None` when `node` is not on `PATH` or the output
/// is unparseable.
pub(crate) fn node_version_output(command: &mut Command) -> Option<std::process::Output> {
    lpm_common::child_env::strip_inherited_env_hooks(command);
    lpm_common::process_output::output_capped(command, std::time::Duration::from_secs(2), 4096).ok()
}

fn system_node_version() -> Option<String> {
    parse_system_node_version(node_version_output(Command::new("node").arg("--version"))?)
}

fn system_node_version_at(executable: &Path) -> Option<String> {
    parse_system_node_version(node_version_output(
        Command::new(executable).arg("--version"),
    )?)
}

#[cfg(not(windows))]
fn node_version_on_path(cwd: &Path, path: &OsStr, executable: Option<&Path>) -> Option<String> {
    parse_system_node_version(node_version_output(
        Command::new(executable?)
            .arg("--version")
            .current_dir(cwd)
            .env("PATH", path),
    )?)
}

#[cfg(windows)]
fn node_version_on_path(cwd: &Path, path: &OsStr, _executable: Option<&Path>) -> Option<String> {
    let mut command = Command::new("cmd");
    command
        .args(["/D", "/S", "/C", "node --version"])
        .current_dir(cwd)
        .env("PATH", path);
    // Without a drive letter, cmd.exe starts in the Windows directory, and
    // the absolute PATH still finds the same Node.
    let _directory = lpm_common::script_directory::ScriptDirectory::reach_for(&mut command).ok();
    parse_system_node_version(node_version_output(&mut command)?)
}

pub(crate) fn parse_system_node_version(output: std::process::Output) -> Option<String> {
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let trimmed = stdout.trim();
    let bare = trimmed.strip_prefix('v').unwrap_or(trimmed);
    if bare.is_empty() {
        return None;
    }
    Some(bare.to_string())
}

fn system_node_executable() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    node_executable_in_path(&std::env::current_dir().ok()?, &path)
}

fn node_executable_in_path(cwd: &Path, path: &OsStr) -> Option<PathBuf> {
    runtime_executable_in_path(cwd, path, detect::RuntimeKind::Node)
}

pub(crate) fn runtime_executable_in_path(
    cwd: &Path,
    path: &OsStr,
    runtime: detect::RuntimeKind,
) -> Option<PathBuf> {
    #[cfg(windows)]
    let executable_names = windows_runtime_executable_names(runtime);

    #[cfg(windows)]
    for executable_name in &executable_names {
        let candidate = cwd.join(executable_name);
        if executable_file(&candidate) {
            return Some(candidate);
        }
    }

    for dir in std::env::split_paths(path) {
        let dir = if dir.is_absolute() {
            dir
        } else {
            cwd.join(dir)
        };
        #[cfg(windows)]
        for executable_name in &executable_names {
            let candidate = dir.join(executable_name);
            if executable_file(&candidate) {
                return Some(candidate);
            }
        }
        #[cfg(not(windows))]
        let candidate = dir.join(runtime.binary_name());

        #[cfg(not(windows))]
        if executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(windows)]
fn windows_runtime_executable_names(runtime: detect::RuntimeKind) -> Vec<std::ffi::OsString> {
    let path_extensions =
        std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    let mut names = Vec::with_capacity(4);
    names.extend(
        path_extensions
            .split(';')
            .filter(|extension| !extension.is_empty())
            .map(|extension| {
                std::ffi::OsString::from(format!("{}{extension}", runtime.binary_name()))
            }),
    );
    names
}

#[cfg(unix)]
fn executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    path.metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn executable_file(path: &Path) -> bool {
    path.is_file()
}

fn executable_fingerprint(kind: &[u8], executable: &Path) -> Option<String> {
    let canonical = executable.canonicalize().ok()?;
    executable_fingerprint_from_canonical(kind, &canonical)
}

fn path_node_identity(
    executable: &Path,
    cwd: &Path,
    path: &OsStr,
    managed_node_root: Option<&Path>,
    environment: &SelectorEnvironment,
) -> Option<PathNodeIdentity> {
    let script = identity_with_environment(executable, cwd, path, managed_node_root, environment)?;
    let context = if script.node_binary
        || managed_node_root.is_some_and(|root| script.canonical_executable.starts_with(root))
    {
        PathNodeCacheContext::ContextIndependent
    } else {
        PathNodeCacheContext::Script {
            working_directory: cwd.canonicalize().ok()?,
            search_path: path.to_os_string(),
        }
    };
    Some(PathNodeIdentity { script, context })
}

fn managed_node_root() -> Option<PathBuf> {
    crate::node::runtimes_dir()
        .ok()?
        .join("node")
        .canonicalize()
        .ok()
}

fn executable_fingerprint_from_canonical(kind: &[u8], canonical: &Path) -> Option<String> {
    let metadata = canonical.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }

    let mut hasher = Sha256::new();
    hasher.update(b"lpm-node-runtime-fingerprint-v1\0");
    hasher.update(kind);
    hash_os_string(&mut hasher, canonical.as_os_str());
    update_with_file_metadata(&mut hasher, &metadata);
    Some(hex::encode(hasher.finalize()))
}

/// Hash the metadata that changes when a file is replaced or rewritten.
pub(crate) fn update_with_file_metadata(hasher: &mut Sha256, metadata: &std::fs::Metadata) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        hasher.update(metadata.dev().to_le_bytes());
        hasher.update(metadata.ino().to_le_bytes());
        hasher.update(metadata.size().to_le_bytes());
        hasher.update(metadata.mtime().to_le_bytes());
        hasher.update(metadata.mtime_nsec().to_le_bytes());
        hasher.update(metadata.mode().to_le_bytes());
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;

        hasher.update(metadata.file_size().to_le_bytes());
        hasher.update(metadata.creation_time().to_le_bytes());
        hasher.update(metadata.last_write_time().to_le_bytes());
        hasher.update(metadata.file_attributes().to_le_bytes());
    }

    #[cfg(not(any(unix, windows)))]
    {
        hasher.update(metadata.len().to_le_bytes());
        if let Ok(modified) = metadata.modified()
            && let Ok(elapsed) = modified.duration_since(std::time::UNIX_EPOCH)
        {
            hasher.update(elapsed.as_nanos().to_le_bytes());
        }
    }
}

#[cfg(unix)]
pub(crate) fn hash_os_string(hasher: &mut Sha256, value: &OsStr) {
    use std::os::unix::ffi::OsStrExt;

    hasher.update(value.as_bytes());
}

#[cfg(windows)]
pub(crate) fn hash_os_string(hasher: &mut Sha256, value: &OsStr) {
    use std::os::windows::ffi::OsStrExt;

    for unit in value.encode_wide() {
        hasher.update(unit.to_le_bytes());
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn hash_os_string(hasher: &mut Sha256, value: &OsStr) {
    hasher.update(value.to_string_lossy().as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(unix)]
    #[test]
    fn bun_fingerprints_cover_launcher_paths_and_version_selectors() {
        let project = tempfile::tempdir().unwrap();
        let executable = project.path().join("bun");
        write_test_executable(&executable, b"#!/bin/sh\nexec helper-bun \"$@\"\n");
        let first = std::env::join_paths([project.path(), Path::new("/a")]).unwrap();
        let second = std::env::join_paths([project.path(), Path::new("/b")]).unwrap();
        let probe = |path: &OsStr| {
            probe_runtime_fingerprint_on_path(project.path(), path, detect::RuntimeKind::Bun)
                .unwrap()
        };
        assert_ne!(probe(&first), probe(&second));
        for name in [".tool-versions", ".bun-version", ".prototools", "mise.toml"] {
            let before = probe(&first);
            fs::write(project.path().join(name), "bun 1.3.1").unwrap();
            assert_ne!(before, probe(&first), "{name}");
        }
    }

    fn test_node_path(dir: &Path) -> PathBuf {
        #[cfg(windows)]
        let name = "node.exe";
        #[cfg(not(windows))]
        let name = "node";
        dir.join(name)
    }

    fn write_test_executable(path: &Path, content: &[u8]) {
        fs::write(path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn no_pin_no_node_returns_managed_or_system_or_unknown() {
        // We can't reliably control PATH in a unit test, so the only
        // assertion that holds across CI environments is "doesn't panic
        // and returns one of the three variants."
        let dir = tempfile::tempdir().unwrap();
        let result = resolve_effective_node_version(dir.path()).unwrap();
        match result {
            Effective::Managed { .. } | Effective::System { .. } | Effective::Unknown => {}
        }
    }

    #[test]
    fn unknown_has_no_version() {
        let e = Effective::Unknown;
        assert!(e.version().is_none());
        assert_eq!(e.source_label(), "unknown");
    }

    #[test]
    fn managed_exposes_source_label() {
        let e = Effective::Managed {
            version: "22.5.0".into(),
            source: "lpm.json".into(),
        };
        assert_eq!(e.version(), Some("22.5.0"));
        assert_eq!(e.source_label(), "lpm.json");
    }

    #[test]
    fn system_exposes_path_source_label() {
        let e = Effective::System {
            version: "20.18.0".into(),
        };
        assert_eq!(e.version(), Some("20.18.0"));
        assert_eq!(e.source_label(), "system PATH");
    }

    #[test]
    fn selector_without_managed_runtime_falls_through_to_system() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"runtime": {"node": "99.0.0"}}"#,
        )
        .unwrap();
        let result = resolve_effective_node_version(dir.path()).unwrap();
        assert!(!matches!(
            result,
            Effective::Managed { ref version, .. } if version == "99.0.0"
        ));
    }

    #[test]
    fn package_json_engine_constraint_cannot_select_managed_node() {
        let detected = detect::DetectedRuntimeVersion {
            runtime: detect::RuntimeKind::Node,
            spec: ">=18".to_string(),
            source: detect::VersionSource::PackageJsonEngines,
            on_fail: None,
        };

        assert!(matches!(
            selected_node(Some(detected)),
            SelectedNode::System { .. }
        ));
    }

    #[test]
    fn unchanged_executable_has_stable_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let executable = test_node_path(dir.path());
        write_test_executable(&executable, b"node-runtime");

        let first = executable_fingerprint(b"system\0", &executable).unwrap();
        let second = executable_fingerprint(b"system\0", &executable).unwrap();

        assert_eq!(second, first);
    }

    #[test]
    fn replaced_executable_changes_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let executable = test_node_path(dir.path());
        let replacement = dir.path().join("replacement-node");
        write_test_executable(&executable, b"first-runtime");
        let first = executable_fingerprint(b"system\0", &executable).unwrap();

        write_test_executable(&replacement, b"second-runtime-with-different-size");
        #[cfg(windows)]
        fs::remove_file(&executable).unwrap();
        fs::rename(&replacement, &executable).unwrap();
        let second = executable_fingerprint(b"system\0", &executable).unwrap();

        assert_ne!(second, first);
    }

    #[test]
    fn path_selection_uses_first_executable() {
        let first_dir = tempfile::tempdir().unwrap();
        let second_dir = tempfile::tempdir().unwrap();
        let first = test_node_path(first_dir.path());
        let second = test_node_path(second_dir.path());
        write_test_executable(&first, b"first");
        write_test_executable(&second, b"second");
        let path = std::env::join_paths([first_dir.path(), second_dir.path()]).unwrap();

        assert_eq!(
            node_executable_in_path(first_dir.path(), &path),
            Some(first)
        );
    }

    #[cfg(unix)]
    #[test]
    fn explicit_path_resolution_versions_and_fingerprints_first_node() {
        let first_dir = tempfile::tempdir().unwrap();
        let second_dir = tempfile::tempdir().unwrap();
        let first = test_node_path(first_dir.path());
        let second = test_node_path(second_dir.path());
        write_test_executable(&first, b"#!/bin/sh\necho v16.0.0\n");
        write_test_executable(&second, b"#!/bin/sh\necho v22.0.0\n");
        let path = std::env::join_paths([first_dir.path(), second_dir.path()]).unwrap();

        let resolution = resolve_node_on_path_with_fingerprint(first_dir.path(), &path);

        assert_eq!(resolution.version(), Some("16.0.0"));
        assert_eq!(
            resolution.runtime_fingerprint(),
            probe_node_fingerprint_on_path(first_dir.path(), &path).as_deref()
        );
    }

    #[cfg(unix)]
    #[test]
    fn explicit_path_node_shim_resolves_helpers_from_the_supplied_path() {
        let shim_dir = tempfile::tempdir().unwrap();
        let helper_dir = tempfile::tempdir().unwrap();
        let helper_name = format!(
            "lpm-node-version-helper-{}",
            helper_dir.path().file_name().unwrap().to_string_lossy()
        );
        write_test_executable(
            &helper_dir.path().join(&helper_name),
            b"#!/bin/sh\nprintf 'v22.0.0\\n'\n",
        );
        write_test_executable(
            &test_node_path(shim_dir.path()),
            format!("#!/bin/sh\nexec {helper_name}\n").as_bytes(),
        );
        let path = std::env::join_paths([shim_dir.path(), helper_dir.path()]).unwrap();

        let resolution = resolve_node_on_path_with_fingerprint(shim_dir.path(), &path);

        assert_eq!(resolution.version(), Some("22.0.0"));
    }

    #[cfg(unix)]
    #[test]
    fn node_version_cache_reprobes_when_helper_search_path_changes() {
        let shim_dir = tempfile::tempdir().unwrap();
        let first_helper_dir = tempfile::tempdir().unwrap();
        let second_helper_dir = tempfile::tempdir().unwrap();
        let helper_name = format!(
            "lpm-node-cache-helper-{}",
            shim_dir.path().file_name().unwrap().to_string_lossy()
        );
        write_test_executable(
            &test_node_path(shim_dir.path()),
            format!("#!/bin/sh\nexec {helper_name}\n").as_bytes(),
        );
        write_test_executable(
            &first_helper_dir.path().join(&helper_name),
            b"#!/bin/sh\necho v18.0.0\n",
        );
        write_test_executable(
            &second_helper_dir.path().join(&helper_name),
            b"#!/bin/sh\necho v22.0.0\n",
        );
        let mut cache = PathNodeVersionCache::default();
        for (helper, expected) in [
            (first_helper_dir.path(), "18.0.0"),
            (second_helper_dir.path(), "22.0.0"),
        ] {
            let path = std::env::join_paths([shim_dir.path(), helper]).unwrap();
            assert_eq!(
                cache.resolve(shim_dir.path(), &path).version(),
                Some(expected)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn node_version_cache_reprobes_a_missing_helper_after_path_changes() {
        let shim_dir = tempfile::tempdir().unwrap();
        let helper_dir = tempfile::tempdir().unwrap();
        let helper_name = format!(
            "lpm-node-cache-helper-{}",
            helper_dir.path().file_name().unwrap().to_string_lossy()
        );
        write_test_executable(
            &test_node_path(shim_dir.path()),
            format!("#!/bin/sh\nexec {helper_name}\n").as_bytes(),
        );
        write_test_executable(
            &helper_dir.path().join(&helper_name),
            b"#!/bin/sh\necho v22.0.0\n",
        );
        let mut cache = PathNodeVersionCache::default();
        let missing_path = std::env::join_paths([shim_dir.path()]).unwrap();
        assert_eq!(
            cache.resolve(shim_dir.path(), &missing_path).version(),
            None
        );

        let complete_path = std::env::join_paths([shim_dir.path(), helper_dir.path()]).unwrap();
        assert_eq!(
            cache.resolve(shim_dir.path(), &complete_path).version(),
            Some("22.0.0")
        );
    }

    #[cfg(unix)]
    #[test]
    fn relative_path_entries_resolve_from_script_working_directory() {
        let script_dir = tempfile::tempdir().unwrap();
        let fallback_dir = tempfile::tempdir().unwrap();
        let local = test_node_path(script_dir.path());
        let fallback = test_node_path(fallback_dir.path());
        write_test_executable(&local, b"#!/bin/sh\necho v18.0.0\n");
        write_test_executable(&fallback, b"#!/bin/sh\necho v22.0.0\n");
        let path = std::env::join_paths([Path::new("."), fallback_dir.path()]).unwrap();

        let resolution = resolve_node_on_path_with_fingerprint(script_dir.path(), &path);

        assert_eq!(resolution.version(), Some("18.0.0"));
    }

    #[test]
    fn missing_executable_has_no_reusable_fingerprint() {
        let dir = tempfile::tempdir().unwrap();

        assert!(node_executable_in_path(dir.path(), dir.path().as_os_str()).is_none());
    }

    #[test]
    fn observed_version_replaces_the_probe_for_an_unchanged_node_binary() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node_path(dir.path());
        crate::node_identity::write_unrunnable_node_binary(&node);
        let path = std::env::join_paths([dir.path()]).unwrap();
        let fingerprint = probe_node_fingerprint_on_path(dir.path(), &path).unwrap();
        let observed = ObservedNodeVersion::new(fingerprint.clone(), "22.1.0");

        let reused = resolve_node_on_path_with_observed(dir.path(), &path, Some(&observed));
        assert_eq!(reused.version(), Some("22.1.0"));
        assert_eq!(reused.runtime_fingerprint(), Some(fingerprint.as_str()));
        assert_eq!(
            resolve_node_on_path_with_fingerprint(dir.path(), &path).version(),
            None,
            "the unrunnable binary must not produce a version when probed"
        );
    }

    #[test]
    fn observed_version_is_ignored_once_the_node_binary_changes() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node_path(dir.path());
        crate::node_identity::write_unrunnable_node_binary(&node);
        let path = std::env::join_paths([dir.path()]).unwrap();
        let observed = ObservedNodeVersion::new(
            probe_node_fingerprint_on_path(dir.path(), &path).unwrap(),
            "22.1.0",
        );
        fs::remove_file(&node).unwrap();
        crate::node_identity::write_unrunnable_node_binary(&node);
        fs::File::options()
            .write(true)
            .open(&node)
            .unwrap()
            .set_len(32 * 1024 * 1024)
            .unwrap();

        let resolution = resolve_node_on_path_with_observed(dir.path(), &path, Some(&observed));

        assert_eq!(resolution.version(), None);
    }

    #[cfg(unix)]
    #[test]
    fn launchers_are_probed_despite_a_matching_observed_version() {
        let dir = tempfile::tempdir().unwrap();
        write_test_executable(&test_node_path(dir.path()), b"#!/bin/sh\necho v18.0.0\n");
        let path = std::env::join_paths([dir.path()]).unwrap();
        let observed = ObservedNodeVersion::new(
            probe_node_fingerprint_on_path(dir.path(), &path).unwrap(),
            "22.1.0",
        );

        let resolution = resolve_node_on_path_with_observed(dir.path(), &path, Some(&observed));

        assert_eq!(resolution.version(), Some("18.0.0"));
    }

    fn record_version(records: &Path, fingerprint: &str, contents: &str) {
        fs::create_dir_all(records).unwrap();
        fs::write(records.join(fingerprint), contents).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn node_probes_run_in_an_environment_with_non_utf8_entries() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        const CHILD: &str = "LPM_TEST_NODE_PROBE_NON_UTF8";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "effective::tests::node_probes_run_in_an_environment_with_non_utf8_entries",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env(OsStr::from_bytes(b"LPM_TEST_\xff_TOKEN"), "secret")
                .env("LPM_TEST_PLAIN", OsStr::from_bytes(b"value-\xff"))
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        write_test_executable(&test_node_path(dir.path()), b"#!/bin/sh\necho v18.0.0\n");
        let path = std::env::join_paths([dir.path()]).unwrap();

        let resolution = PathNodeVersionCache::default().resolve(dir.path(), &path);

        assert_eq!(resolution.version(), Some("18.0.0"));
    }

    #[test]
    fn a_version_recorded_for_an_unchanged_node_binary_replaces_the_probe() {
        let dir = tempfile::tempdir().unwrap();
        crate::node_identity::write_unrunnable_node_binary(&test_node_path(dir.path()));
        let path = std::env::join_paths([dir.path()]).unwrap();
        let fingerprint = probe_node_fingerprint_on_path(dir.path(), &path).unwrap();
        let records = dir.path().join("node-versions");
        record_version(&records, &fingerprint, "22.1.0\n");

        let reused =
            PathNodeVersionCache::with_recorded_versions(RecordedNodeVersions::at(&records))
                .resolve(dir.path(), &path);
        let refreshed = PathNodeVersionCache::with_recorded_versions(
            RecordedNodeVersions::at(&records).refreshing(),
        )
        .resolve(dir.path(), &path);

        assert_eq!(reused.version(), Some("22.1.0"));
        assert_eq!(reused.runtime_fingerprint(), Some(fingerprint.as_str()));
        assert_eq!(
            refreshed.version(),
            None,
            "a refreshing record must probe the unrunnable binary"
        );
    }

    #[test]
    fn a_recorded_version_is_ignored_once_the_node_binary_changes() {
        let dir = tempfile::tempdir().unwrap();
        let node = test_node_path(dir.path());
        crate::node_identity::write_unrunnable_node_binary(&node);
        let path = std::env::join_paths([dir.path()]).unwrap();
        let records = dir.path().join("node-versions");
        record_version(
            &records,
            &probe_node_fingerprint_on_path(dir.path(), &path).unwrap(),
            "22.1.0\n",
        );
        fs::remove_file(&node).unwrap();
        crate::node_identity::write_unrunnable_node_binary(&node);
        fs::File::options()
            .write(true)
            .open(&node)
            .unwrap()
            .set_len(32 * 1024 * 1024)
            .unwrap();

        let resolution =
            PathNodeVersionCache::with_recorded_versions(RecordedNodeVersions::at(&records))
                .resolve(dir.path(), &path);

        assert_eq!(resolution.version(), None);
    }

    #[test]
    fn a_malformed_recorded_version_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        crate::node_identity::write_unrunnable_node_binary(&test_node_path(dir.path()));
        let path = std::env::join_paths([dir.path()]).unwrap();
        let records = dir.path().join("node-versions");
        record_version(
            &records,
            &probe_node_fingerprint_on_path(dir.path(), &path).unwrap(),
            "not a version\n",
        );

        let resolution =
            PathNodeVersionCache::with_recorded_versions(RecordedNodeVersions::at(&records))
                .resolve(dir.path(), &path);

        assert_eq!(resolution.version(), None);
    }

    #[cfg(unix)]
    #[test]
    fn launchers_are_neither_reused_nor_recorded() {
        let dir = tempfile::tempdir().unwrap();
        write_test_executable(&test_node_path(dir.path()), b"#!/bin/sh\necho v18.0.0\n");
        let path = std::env::join_paths([dir.path()]).unwrap();
        let fingerprint = probe_node_fingerprint_on_path(dir.path(), &path).unwrap();
        let records = dir.path().join("node-versions");
        record_version(&records, &fingerprint, "22.1.0\n");

        let resolution =
            PathNodeVersionCache::with_recorded_versions(RecordedNodeVersions::at(&records))
                .resolve(dir.path(), &path);

        assert_eq!(resolution.version(), Some("18.0.0"));
        assert_eq!(
            fs::read_to_string(records.join(&fingerprint)).unwrap(),
            "22.1.0\n",
            "a launcher's probe must not be recorded"
        );
        assert_eq!(fs::read_dir(&records).unwrap().count(), 1);
    }

    #[test]
    fn managed_and_system_selections_have_distinct_fingerprints() {
        let dir = tempfile::tempdir().unwrap();
        let executable = test_node_path(dir.path());
        write_test_executable(&executable, b"node-runtime");

        let managed = executable_fingerprint(b"managed\0", &executable).unwrap();
        let system = executable_fingerprint(b"system\0", &executable).unwrap();

        assert_ne!(managed, system);
    }

    #[test]
    fn shared_cache_reuses_real_node_binary_resolution_across_different_working_directories() {
        let bin_dir = tempfile::tempdir().unwrap();
        let member_a = tempfile::tempdir().unwrap();
        let member_b = tempfile::tempdir().unwrap();
        fs::write(
            member_a.path().join("package.json"),
            r#"{"name":"member-a","volta":{"node":"20.11.0"}}"#,
        )
        .unwrap();
        fs::write(member_a.path().join(".nvmrc"), "20\n").unwrap();
        fs::write(
            member_b.path().join("package.json"),
            r#"{"name":"member-b","volta":{"node":"22.14.0"}}"#,
        )
        .unwrap();
        fs::write(member_b.path().join(".nvmrc"), "22\n").unwrap();
        let node = test_node_path(bin_dir.path());
        crate::node_identity::write_unrunnable_node_binary(&node);

        let path_a = std::env::join_paths([member_a.path(), bin_dir.path()]).unwrap();
        let path_b = std::env::join_paths([member_b.path(), bin_dir.path()]).unwrap();
        let fingerprint_a = probe_node_fingerprint_on_path(member_a.path(), &path_a).unwrap();
        let fingerprint_b = probe_node_fingerprint_on_path(member_b.path(), &path_b).unwrap();
        assert_eq!(
            fingerprint_a, fingerprint_b,
            "real node binary must produce identical fingerprints across separate project directories"
        );
        let observed = ObservedNodeVersion::new(fingerprint_a.clone(), "22.14.0");

        let mut cache = PathNodeVersionCache::default();
        let first = cache.resolve_with_observed(member_a.path(), &path_a, Some(&observed));
        assert_eq!(first.version(), Some("22.14.0"));

        // Second project has different package.json + .nvmrc, different cwd and PATH prefix, and
        // passes no observed version; an unrunnable binary can only succeed here with 0 extra
        // subprocess spawns if the shared cache hits.
        let second = cache.resolve_with_observed(member_b.path(), &path_b, None);
        assert_eq!(
            second.version(),
            Some("22.14.0"),
            "real node binary resolution must reuse across project cwds without re-probing"
        );
        assert_eq!(second.runtime_fingerprint(), Some(fingerprint_a.as_str()));

        // Separate process-style RecordedNodeVersions reuse across two project directories.
        let records = tempfile::tempdir().unwrap();
        record_version(records.path(), &fingerprint_a, "22.14.0\n");
        let across_projects =
            PathNodeVersionCache::with_recorded_versions(RecordedNodeVersions::at(records.path()))
                .resolve(member_b.path(), &path_b);
        assert_eq!(across_projects.version(), Some("22.14.0"));
        assert_eq!(
            across_projects.runtime_fingerprint(),
            Some(fingerprint_a.as_str())
        );
    }

    #[cfg(unix)]
    #[test]
    fn shared_cache_runs_distinct_slow_launcher_probes_concurrently() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let marker_a = dir_a.path().join("started");
        let marker_b = dir_b.path().join("started");
        // Each probe creates its own started marker and waits up to 2s for the
        // peer's started marker. If the shared cache serialized distinct probes
        // under a mutex, the first probe would time out waiting for the second.
        let script_a = format!(
            "#!/bin/sh\n: > '{}'\ni=0\nwhile [ ! -f '{}' ] && [ $i -lt 100 ]; do sleep 0.01; i=$((i+1)); done\nif [ -f '{}' ]; then echo v22.1.0; else echo v0.0.0; fi\n",
            marker_a.display(),
            marker_b.display(),
            marker_b.display(),
        );
        let script_b = format!(
            "#!/bin/sh\n: > '{}'\ni=0\nwhile [ ! -f '{}' ] && [ $i -lt 100 ]; do sleep 0.01; i=$((i+1)); done\nif [ -f '{}' ]; then echo v22.2.0; else echo v0.0.0; fi\n",
            marker_b.display(),
            marker_a.display(),
            marker_a.display(),
        );
        write_test_executable(&test_node_path(dir_a.path()), script_a.as_bytes());
        write_test_executable(&test_node_path(dir_b.path()), script_b.as_bytes());

        let cache = Arc::new(PathNodeVersionCache::default());
        let cache_a = Arc::clone(&cache);
        let cache_b = Arc::clone(&cache);
        let cwd_a = dir_a.path().to_path_buf();
        let cwd_b = dir_b.path().to_path_buf();
        let path_a =
            std::env::join_paths([dir_a.path(), Path::new("/bin"), Path::new("/usr/bin")]).unwrap();
        let path_b =
            std::env::join_paths([dir_b.path(), Path::new("/bin"), Path::new("/usr/bin")]).unwrap();

        let t_a =
            std::thread::spawn(move || cache_a.resolve_with_observed_shared(&cwd_a, &path_a, None));
        let t_b =
            std::thread::spawn(move || cache_b.resolve_with_observed_shared(&cwd_b, &path_b, None));

        assert_eq!(
            t_a.join().unwrap().version(),
            Some("22.1.0"),
            "distinct launcher probes must overlap rather than serialize on the cache lock"
        );
        assert_eq!(
            t_b.join().unwrap().version(),
            Some("22.2.0"),
            "distinct launcher probes must overlap rather than serialize on the cache lock"
        );
    }

    #[cfg(unix)]
    #[test]
    fn waiter_re_resolves_new_node_selection_after_unstable_probe_invalidates_slot() {
        let dir = tempfile::tempdir().unwrap();
        let node_path = test_node_path(dir.path());
        let started_marker = dir.path().join("started");
        let release_marker = dir.path().join("release");
        let old_script = format!(
            "#!/bin/sh\n: > '{}'\ni=0\nwhile [ ! -f '{}' ] && [ $i -lt 300 ]; do sleep 0.01; i=$((i+1)); done\necho v20.0.0\n",
            started_marker.display(),
            release_marker.display(),
        );
        write_test_executable(&node_path, old_script.as_bytes());

        let path =
            std::env::join_paths([dir.path(), Path::new("/bin"), Path::new("/usr/bin")]).unwrap();
        let cache = Arc::new(PathNodeVersionCache::default());

        let t1 = {
            let cache = Arc::clone(&cache);
            let cwd = dir.path().to_path_buf();
            let path = path.clone();
            std::thread::spawn(move || cache.resolve_with_observed_shared(&cwd, &path, None))
        };

        // Wait until thread 1 enters the probe for v20.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !started_marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(started_marker.exists(), "first probe must start");

        // Launch thread 2 while thread 1 holds the OnceLock for v20's identity.
        let t2 = {
            let cache = Arc::clone(&cache);
            let cwd = dir.path().to_path_buf();
            let path = path.clone();
            std::thread::spawn(move || cache.resolve_with_observed_shared(&cwd, &path, None))
        };
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Replace `node` atomically with a new v22 executable while both threads wait.
        let replacement = dir.path().join("node.next");
        write_test_executable(&replacement, b"#!/bin/sh\necho v22.9.0\n");
        std::fs::rename(&replacement, &node_path).unwrap();
        let new_fingerprint = probe_node_fingerprint_on_path(dir.path(), &path)
            .expect("new node fingerprint must resolve");

        // Release thread 1 so it observes instability and wakes thread 2.
        std::fs::write(&release_marker, b"go").unwrap();

        let first = t1.join().unwrap();
        let second = t2.join().unwrap();
        assert_eq!(
            first.version(),
            Some("22.9.0"),
            "probing caller must retry after observing mid-probe Node replacement"
        );
        assert_eq!(
            first.runtime_fingerprint(),
            Some(new_fingerprint.as_str()),
            "probing caller must return the new executable's stable fingerprint after retry"
        );
        assert_eq!(
            second.version(),
            Some("22.9.0"),
            "waiting caller must retry with the newly selected Node executable"
        );
        assert_eq!(
            second.runtime_fingerprint(),
            Some(new_fingerprint.as_str()),
            "waiting caller must return the new executable's stable fingerprint"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_node_probe_converges_on_settled_version_after_double_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let node_path = test_node_path(dir.path());
        let v2_path = dir.path().join("node.v2");
        let v3_path = dir.path().join("node.v3");
        write_test_executable(&v3_path, b"#!/bin/sh\necho v22.0.0\n");
        let v2_script = format!(
            "#!/bin/sh\nmv '{}' '{}'\necho v21.0.0\n",
            v3_path.display(),
            node_path.display(),
        );
        write_test_executable(&v2_path, v2_script.as_bytes());
        let v1_script = format!(
            "#!/bin/sh\nmv '{}' '{}'\necho v20.0.0\n",
            v2_path.display(),
            node_path.display(),
        );
        write_test_executable(&node_path, v1_script.as_bytes());

        let path =
            std::env::join_paths([dir.path(), Path::new("/bin"), Path::new("/usr/bin")]).unwrap();
        let cache = PathNodeVersionCache::default();
        let resolved = cache.resolve_with_observed_shared(dir.path(), &path, None);
        assert_eq!(
            resolved.version(),
            Some("22.0.0"),
            "probe must not return the known-stale second version after double replacement"
        );
        assert_eq!(resolved.runtime_fingerprint(), None);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_node_probe_returns_unknown_when_final_attempt_still_churns() {
        let dir = tempfile::tempdir().unwrap();
        let node_path = test_node_path(dir.path());
        let v2_path = dir.path().join("node.v2");
        let v3_path = dir.path().join("node.v3");
        let v4_path = dir.path().join("node.v4");
        write_test_executable(&v4_path, b"#!/bin/sh\necho v23.0.0\n");
        let v3_script = format!(
            "#!/bin/sh\nmv '{}' '{}'\necho v22.0.0\n",
            v4_path.display(),
            node_path.display(),
        );
        write_test_executable(&v3_path, v3_script.as_bytes());
        let v2_script = format!(
            "#!/bin/sh\nmv '{}' '{}'\necho v21.0.0\n",
            v3_path.display(),
            node_path.display(),
        );
        write_test_executable(&v2_path, v2_script.as_bytes());
        let v1_script = format!(
            "#!/bin/sh\nmv '{}' '{}'\necho v20.0.0\n",
            v2_path.display(),
            node_path.display(),
        );
        write_test_executable(&node_path, v1_script.as_bytes());

        let path =
            std::env::join_paths([dir.path(), Path::new("/bin"), Path::new("/usr/bin")]).unwrap();
        let cache = PathNodeVersionCache::default();
        let resolved = cache.resolve_with_observed_shared(dir.path(), &path, None);
        assert_eq!(
            resolved.version(),
            None,
            "final probe attempt must reject a version whose binary was replaced mid-probe"
        );
        assert_eq!(resolved.runtime_fingerprint(), None);
    }
}
