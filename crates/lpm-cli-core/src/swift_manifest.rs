//! Package.swift editing for SE-0292 registry dependencies.
//!
//! Provides functions to:
//! - Convert LPM package names to SE-0292 identifiers
//! - Find and parse Package.swift manifests
//! - Insert registry dependencies into Package.swift
//! - Run `swift package resolve`

use lpm_common::{LpmError, PackageName};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

pub(crate) mod paths;
pub(crate) mod project;
mod requirement_edit;
mod tool_output;

use tool_output::run_forwarding_output_with_diagnostics;
pub(crate) use tool_output::{extract_diagnostic_excerpt, swift_failure_reason, tool_diagnostic};

const SWIFT_PROCESS_OUTPUT_LIMIT: usize = lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize;

/// Convert an LPM package name to an SE-0292 registry identifier.
///
/// `@lpm.dev/owner.pkg-name` → `lpmdev.owner_pkg-name`
///
/// The `_` between owner and name is the structurally unambiguous separator:
/// the LPM grammar forbids `_` in both owner and package name (enforced on
/// the server via CHECK constraints `users_username_no_underscore`,
/// `orgs_slug_no_underscore`, `packages_name_no_underscore`). SE-0292 permits
/// `_` in the name component, so the wire format is spec-legal.
pub fn lpm_to_se0292_id(name: &PackageName) -> String {
    format!("lpmdev.{}_{}", name.owner, name.name)
}

/// Walk up from `dir` to find a Package.swift file.
pub fn find_package_swift(dir: &Path) -> Option<PathBuf> {
    let mut current = dir.to_path_buf();
    loop {
        let manifest = current.join("Package.swift");
        if manifest.exists() {
            return Some(manifest);
        }
        if !current.pop() {
            return None;
        }
    }
}

/// Get non-test target names from the current SPM package.
/// Runs `swift package dump-package` and parses the JSON output.
pub fn get_spm_targets(project_dir: &Path) -> Result<Vec<String>, LpmError> {
    spm_targets_with_program(project_dir, std::ffi::OsStr::new("swift"))
}

fn spm_targets_with_program(
    project_dir: &Path,
    program: &std::ffi::OsStr,
) -> Result<Vec<String>, LpmError> {
    let mut command = swift_command_for(program);
    command.arg("package");
    paths::append_to(&mut command)?;
    command.arg("dump-package").current_dir(project_dir);
    let output = run_bounded_swift_output(command, "swift package dump-package")?;

    if !output.status.success() {
        return Err(LpmError::Swift(format!(
            "swift package dump-package failed: {}",
            swift_failure_reason(&output.status, &output.stderr)
        )));
    }

    let manifest: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| LpmError::Swift(format!("failed to parse manifest: {e}")))?;

    let targets = manifest
        .get("targets")
        .and_then(|t| t.as_array())
        .map(|targets| {
            targets
                .iter()
                .filter(|target| {
                    matches!(
                        target.get("type").and_then(|value| value.as_str()),
                        Some("regular" | "executable" | "macro")
                    )
                })
                .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    Ok(targets)
}

/// Result of editing a Package.swift manifest.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ManifestEdit {
    pub already_exists: bool,
    pub package_added: bool,
    pub requirement_updated: bool,
    pub product_added: bool,
    pub target_name: String,
    pub product_name: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SwiftRequirement {
    UpToNextMajor(String),
    Range { lower: String, upper: String },
    Exact(String),
}

impl SwiftRequirement {
    pub(crate) fn render_requirement_expr(&self) -> String {
        match self {
            Self::UpToNextMajor(version) => format!("from: \"{version}\""),
            Self::Range { lower, upper } => format!("\"{lower}\"..<\"{upper}\""),
            Self::Exact(version) => format!("exact: \"{version}\""),
        }
    }

    fn render(&self, se0292_id: &str) -> String {
        format!(
            ".package(id: \"{se0292_id}\", {})",
            self.render_requirement_expr()
        )
    }

    fn version(&self) -> &str {
        match self {
            Self::UpToNextMajor(version) | Self::Exact(version) => version,
            Self::Range { lower, .. } => lower,
        }
    }

    /// Checks whether a resolved SwiftPM package version satisfies this requirement.
    /// Rejects prerelease versions unless a range bound itself is a prerelease.
    pub(crate) fn matches_version(&self, resolved: &lpm_semver::Version) -> Result<bool, LpmError> {
        match self {
            Self::Exact(expected) => {
                let expected = lpm_semver::Version::parse(expected)?;
                Ok(resolved == &expected)
            }
            Self::UpToNextMajor(lower_str) => {
                let lower = lpm_semver::Version::parse(lower_str)?;
                if resolved.is_prerelease() && !lower.is_prerelease() {
                    return Ok(false);
                }
                let next_major = lower.major().checked_add(1).ok_or_else(|| {
                    LpmError::InvalidVersionRange(format!(
                        "Swift requirement upper bound overflows major version for `{lower_str}`"
                    ))
                })?;
                let upper = lpm_semver::Version::parse(&format!("{next_major}.0.0"))?;
                Ok(resolved >= &lower && resolved < &upper)
            }
            Self::Range { lower, upper } => {
                let lower = lpm_semver::Version::parse(lower)?;
                let upper = lpm_semver::Version::parse(upper)?;
                if resolved.is_prerelease() && !lower.is_prerelease() && !upper.is_prerelease() {
                    return Ok(false);
                }
                Ok(resolved >= &lower && resolved < &upper)
            }
        }
    }
}

/// Index of existing registry package declarations and target/product consumers in a manifest.
#[derive(Clone, Debug, Default)]
pub struct ManifestConsumerIndex {
    pub existing_packages: std::collections::HashSet<String>,
    pub existing_consumers: std::collections::HashMap<String, Vec<(String, String)>>,
    /// True when `targets:` or any target's `name:` / `dependencies:` uses a computed
    /// or conditional expression, meaning consumer bindings cannot be exhaustively proven.
    pub consumer_index_incomplete: bool,
}

/// Inspects a Swift manifest to find existing SE-0292 dependencies and target/product bindings.
pub fn index_registry_consumers(manifest_path: &Path) -> Result<ManifestConsumerIndex, LpmError> {
    let label = project::manifest_display_name(manifest_path);
    let content = read_managed_text(manifest_path, &label)?;
    let Some((package_open, package_close)) = find_package_call(&content) else {
        return Ok(ManifestConsumerIndex::default());
    };
    let mut index = ManifestConsumerIndex::default();
    if let Some(deps_array) =
        find_direct_argument_array(&content, package_open, package_close, "dependencies")
    {
        for call in direct_calls_in_array(&content, deps_array) {
            if let Some(id) = find_direct_string_argument(&content, call.open, call.close, "id") {
                index.existing_packages.insert(id);
            }
        }
    }
    let targets_label_present =
        find_direct_argument_label(&content, package_open, package_close, "targets").is_some();
    if let Some(targets_array) =
        find_direct_argument_array(&content, package_open, package_close, "targets")
    {
        if targets_array_has_non_literal_entries(&content, targets_array) {
            index.consumer_index_incomplete = true;
        }
        for target in direct_calls_in_array(&content, targets_array) {
            let Some(target_name) =
                find_direct_string_argument(&content, target.open, target.close, "name")
            else {
                index.consumer_index_incomplete = true;
                continue;
            };
            let target_deps_label_present =
                find_direct_argument_label(&content, target.open, target.close, "dependencies")
                    .is_some();
            let Some(target_deps) =
                find_direct_argument_array(&content, target.open, target.close, "dependencies")
            else {
                if target_deps_label_present {
                    index.consumer_index_incomplete = true;
                }
                continue;
            };
            if target_deps_array_has_non_literal_entries(&content, target_deps) {
                index.consumer_index_incomplete = true;
            }
            for product in direct_calls_in_array(&content, target_deps) {
                if let (Some(pkg), Some(prod_name)) = (
                    find_direct_string_argument(&content, product.open, product.close, "package"),
                    find_direct_string_argument(&content, product.open, product.close, "name"),
                ) {
                    let bindings = index.existing_consumers.entry(pkg).or_default();
                    let pair = (target_name.clone(), prod_name);
                    if !bindings.contains(&pair) {
                        bindings.push(pair);
                    }
                }
            }
        }
    } else if targets_label_present {
        index.consumer_index_incomplete = true;
    }
    Ok(index)
}

pub struct RegistryDependency<'a> {
    pub se0292_id: &'a str,
    pub requirement: SwiftRequirement,
    pub product_name: &'a str,
    pub module_names: &'a [String],
}

#[derive(Debug, Default)]
pub struct ManifestRemoval {
    pub removed: bool,
    pub product_names: Vec<String>,
}

/// Validate that a string value is safe to interpolate into Package.swift.
/// Rejects characters that could break out of a Swift string literal or inject code.
fn validate_manifest_value(value: &str, label: &str) -> Result<(), LpmError> {
    const DANGEROUS: &[char] = &['"', ')', '(', '\n', '\r', '\\'];
    if let Some(bad) = value.chars().find(|c| DANGEROUS.contains(c)) {
        return Err(LpmError::Registry(format!(
            "Invalid {label}: contains disallowed character {bad:?}"
        )));
    }
    Ok(())
}

fn validate_registry_identity(value: &str) -> Result<(), LpmError> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(LpmError::Internal(format!(
            "Invalid registry identity: {value:?}"
        )));
    }
    Ok(())
}

fn validate_swift_module_name(value: &str) -> Result<(), LpmError> {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return Err(LpmError::Registry(
            "Invalid Swift module name: empty".into(),
        ));
    };
    if !(first.is_ascii_alphabetic() || first == b'_')
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(LpmError::Registry(format!(
            "Invalid Swift module name: {value:?}"
        )));
    }
    Ok(())
}

fn validate_regular_single_link_file(
    path: &Path,
    label: &str,
) -> Result<std::fs::Metadata, LpmError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("failed to inspect {label}: {error}"),
        ))
    })?;
    if lpm_common::is_symlink_or_junction(&metadata) || !metadata.is_file() {
        return Err(LpmError::Swift(format!(
            "refusing {label} that is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.nlink() != 1 {
            return Err(LpmError::Swift(format!(
                "refusing hard-linked {label}: {}",
                path.display()
            )));
        }
    }
    Ok(metadata)
}

pub(crate) fn read_managed_text(path: &Path, label: &str) -> Result<String, LpmError> {
    let metadata = validate_regular_single_link_file(path, label)?;
    if metadata.len() > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
        return Err(LpmError::Swift(format!(
            "{label} exceeds the {} byte input limit: {}",
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            path.display()
        )));
    }
    lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).map_err(
        |error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!("failed to read {label}: {error}"),
            ))
        },
    )
}

fn write_managed_text(path: &Path, label: &str, content: &str) -> Result<(), LpmError> {
    if path.exists() {
        validate_regular_single_link_file(path, label)?;
    }
    lpm_common::write_file_atomic(path, content).map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("failed to write {label}: {error}"),
        ))
    })
}

fn replace_managed_text(
    path: &Path,
    label: &str,
    expected: &str,
    content: &str,
) -> Result<(), LpmError> {
    let current = read_managed_text(path, label)?;
    if current != expected {
        return Err(LpmError::Swift(format!(
            "{label} changed during the operation: {}",
            path.display()
        )));
    }
    write_managed_text(path, label, content)
}

fn ensure_real_directory(path: &Path, label: &str) -> Result<(), LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if lpm_common::is_symlink_or_junction(&metadata) || !metadata.is_dir() {
                return Err(LpmError::Swift(format!(
                    "refusing {label} that is not a real directory: {}",
                    path.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(path).map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!("failed to create {label} {}: {error}", path.display()),
                ))
            })?;
        }
        Err(error) => {
            return Err(LpmError::Io(std::io::Error::new(
                error.kind(),
                format!("failed to inspect {label} {}: {error}", path.display()),
            )));
        }
    }
    Ok(())
}

/// The shared child-process scrub, plus credentials and loader hooks that
/// Swift toolchains must not see even though script children may.
///
/// `GIT_SSH_COMMAND` is kept: `swift package resolve` fetches the project's
/// git dependencies, which may need the user's SSH configuration.
fn sensitive_swift_environment_key(key: &OsStr) -> bool {
    let upper = key.to_string_lossy().to_ascii_uppercase();
    if upper == "GIT_SSH_COMMAND" {
        return false;
    }
    if lpm_common::child_env::inherited_env_key_is_stripped(key) {
        return true;
    }
    let key = upper;
    key == "GOOGLE_APPLICATION_CREDENTIALS"
        || key == "ACTIONS_ID_TOKEN_REQUEST_URL"
        || key == "CI_JOB_JWT"
        || key == "CI_JOB_JWT_V2"
        || key.starts_with("DYLD_")
        || key.ends_with("_CREDENTIAL")
}

pub(crate) fn sanitize_swift_environment(command: &mut std::process::Command) {
    for (key, _) in std::env::vars_os() {
        if sensitive_swift_environment_key(&key) {
            command.env_remove(key);
        }
    }
}

pub(crate) fn swift_command() -> std::process::Command {
    swift_command_for(std::ffi::OsStr::new("swift"))
}

fn swift_command_for(program: &std::ffi::OsStr) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    sanitize_swift_environment(&mut command);
    command
}

#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub(crate) status: std::process::ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

#[cfg(any(not(unix), test))]
fn read_bounded_pipe(
    mut pipe: impl std::io::Read,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut bytes = Vec::with_capacity(limit.min(64 * 1024));
    let mut chunk = [0u8; 64 * 1024];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return Ok((bytes, false)),
            Ok(n) => {
                let remaining = limit.saturating_sub(bytes.len());
                if n <= remaining {
                    bytes.extend_from_slice(&chunk[..n]);
                } else {
                    bytes.extend_from_slice(&chunk[..remaining]);
                    return Ok((bytes, true));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Cooperative cancellation handle for blocking `swift` / `xcodebuild` child
#[derive(Clone, Copy, PartialEq, Eq)]
enum TaskLifecycle {
    Queued,
    Running,
    CancelledBeforeStart,
    Finished,
}

enum ActiveChild {
    #[cfg(unix)]
    UnixProcessGroup(libc::pid_t),
    #[cfg(windows)]
    WindowsJob(std::sync::Arc<lpm_common::process_job::ProcessJob>),
}

#[cfg(unix)]
struct CancelWakeupPipe {
    read: std::os::fd::OwnedFd,
    write: std::os::fd::OwnedFd,
}

#[cfg(unix)]
impl CancelWakeupPipe {
    fn new() -> Option<Self> {
        use std::os::fd::FromRawFd as _;

        let mut fds = [-1 as libc::c_int; 2];
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `fds` is a valid 2-element output buffer for atomic `pipe2`.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
                return None;
            }
            // SAFETY: Both descriptors were just created by `pipe2` and are uniquely owned.
            let read = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
            let write = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
            Some(Self { read, write })
        }
        #[cfg(not(target_os = "linux"))]
        {
            // SAFETY: `fds` is a valid 2-element output buffer for `pipe`.
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return None;
            }
            // SAFETY: Both descriptors were just created by `pipe` and are uniquely owned.
            let read = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
            let write = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
            for fd in [fds[0], fds[1]] {
                // SAFETY: Valid owned pipe fd; fail closed (`None`) if any fcntl fails.
                let ok = unsafe {
                    if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) != 0 {
                        false
                    } else {
                        let flags = libc::fcntl(fd, libc::F_GETFL);
                        flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
                    }
                };
                if !ok {
                    return None;
                }
            }
            Some(Self { read, write })
        }
    }

    fn signal(&self) {
        use std::os::fd::AsRawFd as _;

        let byte: u8 = 1;
        // SAFETY: Writing a single byte to a non-blocking owned pipe fd; EAGAIN is harmless.
        unsafe {
            let _ = libc::write(
                self.write.as_raw_fd(),
                (&raw const byte).cast::<libc::c_void>(),
                1,
            );
        }
    }

    /// Drains any unread wakeup bytes from a non-blocking pipe so a spurious
    /// write cannot cause a tight `poll` spin while uncancelled.
    fn drain(&self) {
        use std::os::fd::AsRawFd as _;

        let mut buf = [0u8; 64];
        for _ in 0..16 {
            // SAFETY: Reading into valid stack buffer from non-blocking owned pipe fd.
            let n = unsafe {
                libc::read(
                    self.read.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
        }
    }

    fn read_fd(&self) -> libc::c_int {
        use std::os::fd::AsRawFd as _;
        self.read.as_raw_fd()
    }
}

#[cfg(all(test, unix))]
std::thread_local! {
    static TEST_DROP_KILL_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(unix)]
fn kill_unix_process_group(pid: libc::pid_t) {
    if pid > 0 {
        #[cfg(test)]
        TEST_DROP_KILL_COUNT.with(|count| count.set(count.get().saturating_add(1)));
        // SAFETY: The child was spawned via `setsid()` and is un-reaped (`WNOWAIT`)
        // while registered, so `-pid` targets exclusively this child's process group.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
type PipeDoneWaiter = std::sync::Arc<(std::sync::Mutex<u8>, std::sync::Condvar)>;

struct CancellationState {
    lifecycle: TaskLifecycle,
    cancelled: bool,
    next_child_id: u64,
    active_children: Vec<(u64, ActiveChild)>,
    #[cfg(not(unix))]
    pipe_waiters: Vec<(u64, PipeDoneWaiter)>,
}

/// Cooperative cancellation handle shared between async install tasks and
/// blocking `swift`/`xcodebuild` child processes so dropping an outer async
/// future terminates the child process tree before manifest rollback runs.
pub(crate) struct ProcessCancellation {
    state: std::sync::Mutex<CancellationState>,
    cv: std::sync::Condvar,
    #[cfg(unix)]
    wakeup_pipe: std::sync::OnceLock<Option<CancelWakeupPipe>>,
}

impl ProcessCancellation {
    pub(crate) fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            state: std::sync::Mutex::new(CancellationState {
                lifecycle: TaskLifecycle::Queued,
                cancelled: false,
                next_child_id: 1,
                active_children: Vec::new(),
                #[cfg(not(unix))]
                pipe_waiters: Vec::new(),
            }),
            cv: std::sync::Condvar::new(),
            #[cfg(unix)]
            wakeup_pipe: std::sync::OnceLock::new(),
        })
    }

    /// Lazily initializes the Unix cancel-wakeup pipe on first pipe drain so
    /// cancelable tasks that do not spawn a piped child open zero extra fds.
    /// Callers must call this BEFORE checking `is_cancelled()` so a concurrent
    /// `cancel_and_wait` sees the initialized pipe under the `state` mutex.
    #[cfg(unix)]
    fn ensure_wakeup_pipe(&self) -> Option<&CancelWakeupPipe> {
        self.wakeup_pipe.get_or_init(CancelWakeupPipe::new).as_ref()
    }

    /// Waits up to `timeout` on the cancellation condvar, returning `true`
    /// immediately when cancellation is signalled.
    pub(crate) fn wait_cancelled_for(&self, timeout: std::time::Duration) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.cancelled {
            return true;
        }
        let (next_state, _) = self
            .cv
            .wait_timeout(state, timeout)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        next_state.cancelled
    }

    #[cfg(all(test, unix))]
    pub(crate) fn active_child_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .active_children
            .len()
    }

    #[cfg(not(unix))]
    fn register_pipe_waiter(&self, waiter: PipeDoneWaiter) -> Option<u64> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.cancelled {
            return None;
        }
        let id = state.next_child_id;
        state.next_child_id = state.next_child_id.wrapping_add(1).max(1);
        state.pipe_waiters.push((id, waiter));
        Some(id)
    }

    #[cfg(not(unix))]
    fn unregister_pipe_waiter(&self, id: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.pipe_waiters.retain(|(entry_id, _)| *entry_id != id);
    }

    #[inline]
    pub(crate) fn is_cancelled(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cancelled
    }

    /// Marks the blocking worker as started. Returns `false` if the task was
    /// already cancelled while queued, allowing the worker to exit immediately
    /// without spawning subprocesses or mutating project files.
    pub(crate) fn try_start(&self) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.cancelled || state.lifecycle == TaskLifecycle::CancelledBeforeStart {
            state.lifecycle = TaskLifecycle::Finished;
            self.cv.notify_all();
            return false;
        }
        state.lifecycle = TaskLifecycle::Running;
        true
    }

    pub(crate) fn mark_finished(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active_children.clear();
        state.lifecycle = TaskLifecycle::Finished;
        self.cv.notify_all();
    }

    fn register_child(&self, child: ActiveChild) -> Result<u64, ActiveChild> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.cancelled {
            return Err(child);
        }
        let id = state.next_child_id;
        state.next_child_id = state.next_child_id.wrapping_add(1).max(1);
        state.active_children.push((id, child));
        Ok(id)
    }

    fn unregister_child(&self, id: u64) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .active_children
            .retain(|(entry_id, _)| *entry_id != id);
        state.cancelled
    }

    fn kill_registered_child_now(&self, id: u64) {
        #[cfg(windows)]
        let mut windows_job = None;
        {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((_, active)) = state
                .active_children
                .iter()
                .find(|(entry_id, _)| *entry_id == id)
            {
                match active {
                    #[cfg(unix)]
                    ActiveChild::UnixProcessGroup(pid) => {
                        kill_unix_process_group(*pid);
                    }
                    #[cfg(windows)]
                    ActiveChild::WindowsJob(job) => {
                        windows_job = Some(std::sync::Arc::clone(job));
                    }
                }
            }
        }
        #[cfg(windows)]
        if let Some(job) = windows_job {
            let _ = job.end(std::time::Duration::from_millis(500));
        }
    }

    /// Signals cancellation to any running worker and its child process tree,
    /// returning `true` when the worker confirmed completion before the wait
    /// limit expired and `false` if waiting timed out.
    pub(crate) fn cancel_and_wait(&self) -> bool {
        self.cancel_and_wait_within(std::time::Duration::from_secs(3))
    }

    pub(crate) fn cancel_and_wait_within(&self, wait_limit: std::time::Duration) -> bool {
        #[cfg(windows)]
        let mut windows_jobs = Vec::new();
        #[cfg(not(unix))]
        let mut pipe_waiters = Vec::new();
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.cancelled = true;
            #[cfg(unix)]
            if let Some(pipe) = self.wakeup_pipe.get().and_then(Option::as_ref) {
                pipe.signal();
            }
            #[cfg(not(unix))]
            {
                pipe_waiters.extend(
                    state
                        .pipe_waiters
                        .iter()
                        .map(|(_, waiter)| std::sync::Arc::clone(waiter)),
                );
            }
            match state.lifecycle {
                TaskLifecycle::Queued => {
                    // Worker has not started yet; mark cancelled so it exits
                    // immediately when scheduled (or dropped unrun) without
                    // blocking the cancelling thread on a saturated pool.
                    state.lifecycle = TaskLifecycle::CancelledBeforeStart;
                    self.cv.notify_all();
                    return true;
                }
                TaskLifecycle::CancelledBeforeStart | TaskLifecycle::Finished => {
                    return true;
                }
                TaskLifecycle::Running => {
                    for (_, active) in &state.active_children {
                        match active {
                            #[cfg(unix)]
                            ActiveChild::UnixProcessGroup(pid) => {
                                kill_unix_process_group(*pid);
                            }
                            #[cfg(windows)]
                            ActiveChild::WindowsJob(job) => {
                                windows_jobs.push(std::sync::Arc::clone(job));
                            }
                        }
                    }
                    self.cv.notify_all();
                }
            }
        }

        #[cfg(not(unix))]
        for waiter in pipe_waiters {
            let (lock, cv) = &*waiter;
            let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            cv.notify_all();
        }

        #[cfg(windows)]
        for job in windows_jobs {
            let _ = job.end(std::time::Duration::from_millis(500));
        }

        let deadline = std::time::Instant::now() + wait_limit;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while state.lifecycle != TaskLifecycle::Finished {
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                break;
            };
            let (next_state, wait_result) = self
                .cv
                .wait_timeout(state, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next_state;
            if wait_result.timed_out() {
                break;
            }
        }
        state.lifecycle == TaskLifecycle::Finished
    }
}

struct SpawnedCancelableChild<'a> {
    child: std::process::Child,
    cancel: Option<&'a ProcessCancellation>,
    registration_id: Option<u64>,
    #[cfg(unix)]
    pgid: Option<libc::pid_t>,
    /// Set when `waitid` fails with `ECHILD` (e.g., inherited `SIGCHLD = SIG_IGN`),
    /// meaning the kernel may already have auto-reaped the child and recycled its
    /// PID; `Drop` must unregister without signalling the stale PID.
    may_be_reaped: bool,
    #[cfg(windows)]
    windows_job: Option<std::sync::Arc<lpm_common::process_job::ProcessJob>>,
}

impl SpawnedCancelableChild<'_> {
    fn kill_group_or_child_now(&mut self) {
        if self.may_be_reaped {
            return;
        }
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            kill_unix_process_group(pgid);
            return;
        }
        #[cfg(windows)]
        if let Some(job) = &self.windows_job {
            let _ = job.end(std::time::Duration::from_millis(500));
            return;
        }
        #[cfg(all(test, unix))]
        TEST_DROP_KILL_COUNT.with(|count| count.set(count.get().saturating_add(1)));
        let _ = self.child.kill();
    }
}

impl Drop for SpawnedCancelableChild<'_> {
    fn drop(&mut self) {
        let reg_id = self.registration_id.take();
        if self.may_be_reaped {
            if let (Some(cancel), Some(reg_id)) = (self.cancel, reg_id) {
                cancel.unregister_child(reg_id);
            }
            return;
        }
        // Kill the whole process group / job BEFORE unregistering and reaping so
        // same-group descendants never survive poll/read/panic error paths.
        if reg_id.is_some() {
            self.kill_group_or_child_now();
            if let (Some(cancel), Some(reg_id)) = (self.cancel, reg_id) {
                cancel.unregister_child(reg_id);
            }
            let _ = self.child.wait();
        }
    }
}

fn spawn_cancelable_command<'a>(
    mut command: std::process::Command,
    cancel: Option<&'a ProcessCancellation>,
    display_name: &str,
) -> Result<SpawnedCancelableChild<'a>, LpmError> {
    if cancel.is_some_and(ProcessCancellation::is_cancelled) {
        return Err(LpmError::Swift(format!("{display_name} was cancelled")));
    }

    #[cfg(unix)]
    if cancel.is_some() {
        use std::os::unix::process::CommandExt as _;
        // Detach from the controlling terminal with `setsid` and close stdin
        // so backgrounded children get immediate `ENXIO`/`EOF` on `/dev/tty`
        // or stdin instead of stopping on `SIGTTIN`/`SIGTTOU`, while still
        // establishing a dedicated process group (`pgid == child.pid`).
        command.stdin(std::process::Stdio::null());
        // SAFETY: `setsid()` is POSIX async-signal-safe and has no Rust
        // invariants to uphold between fork and exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    #[cfg(windows)]
    let windows_job = if cancel.is_some() {
        use std::os::windows::process::CommandExt as _;
        let job = lpm_common::process_job::ProcessJob::new().map_err(|error| {
            LpmError::Swift(format!(
                "failed to create Windows Job for {display_name}: {error}"
            ))
        })?;
        command
            .stdin(std::process::Stdio::null())
            .creation_flags(lpm_common::process_job::SUSPENDED);
        Some(std::sync::Arc::new(job))
    } else {
        None
    };

    let mut child = command
        .spawn()
        .map_err(|error| LpmError::Swift(format!("failed to run {display_name}: {error}")))?;

    #[cfg(windows)]
    if let Some(job) = &windows_job
        && let Err(error) = job
            .assign(&child)
            .and_then(|()| lpm_common::process_job::resume(&child))
    {
        let _ = job.end(std::time::Duration::from_millis(500));
        let _ = child.kill();
        let _ = child.wait();
        return Err(LpmError::Swift(format!(
            "failed to attach {display_name} to Windows Job: {error}"
        )));
    }

    #[cfg(unix)]
    let mut pgid: Option<libc::pid_t> = None;
    let registration_id = if let Some(cancel) = cancel {
        #[cfg(unix)]
        let active = {
            let pid = libc::pid_t::try_from(child.id()).map_err(|_| {
                let _ = child.kill();
                let _ = child.wait();
                LpmError::Internal(format!("invalid process ID for {display_name}"))
            })?;
            pgid = Some(pid);
            ActiveChild::UnixProcessGroup(pid)
        };
        #[cfg(windows)]
        let active = ActiveChild::WindowsJob(std::sync::Arc::clone(
            windows_job
                .as_ref()
                .expect("windows job created when cancel is Some"),
        ));
        match cancel.register_child(active) {
            Ok(id) => Some(id),
            Err(active) => {
                match active {
                    #[cfg(unix)]
                    ActiveChild::UnixProcessGroup(pid) => {
                        kill_unix_process_group(pid);
                    }
                    #[cfg(windows)]
                    ActiveChild::WindowsJob(job) => {
                        let _ = job.end(std::time::Duration::from_millis(500));
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err(LpmError::Swift(format!("{display_name} was cancelled")));
            }
        }
    } else {
        None
    };

    Ok(SpawnedCancelableChild {
        child,
        cancel,
        registration_id,
        #[cfg(unix)]
        pgid,
        may_be_reaped: false,
        #[cfg(windows)]
        windows_job,
    })
}

/// Blocks until `child` exits without polling. On Unix with cancellation,
/// waits with `WNOWAIT` so the zombie stays un-reaped (preserving exclusive
/// ownership of its process group ID) until pipes drain and the caller reaps.
fn wait_child_until_exited_unreaped(
    spawned: &mut SpawnedCancelableChild<'_>,
    cancel: Option<&ProcessCancellation>,
    display_name: &str,
) -> Result<Option<std::process::ExitStatus>, LpmError> {
    #[cfg(unix)]
    if cancel.is_some() {
        let pid = spawned.child.id() as libc::id_t;
        loop {
            // SAFETY: Zeroed `siginfo_t` is valid output storage for `waitid`.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: `pid` is our un-reaped direct child; `WNOWAIT` leaves
            // the zombie intact until `child.wait()` reaps it.
            let rc =
                unsafe { libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT) };
            if rc == 0 {
                return Ok(None);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::ECHILD) {
                spawned.may_be_reaped = true;
            }
            return Err(LpmError::Io(std::io::Error::new(
                err.kind(),
                format!("failed to wait for {display_name}: {err}"),
            )));
        }
    }
    let _ = cancel;
    spawned.child.wait().map(Some).map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("failed to wait for {display_name}: {error}"),
        ))
    })
}

fn reap_spawned_child(
    spawned: &mut SpawnedCancelableChild,
    cancel: Option<&ProcessCancellation>,
    already_reaped: Option<std::process::ExitStatus>,
    display_name: &str,
) -> Result<std::process::ExitStatus, LpmError> {
    let was_cancelled =
        if let (Some(cancel), Some(reg_id)) = (cancel, spawned.registration_id.take()) {
            if cancel.is_cancelled() {
                // Mop up any same-group descendants before unregistering and reaping.
                cancel.kill_registered_child_now(reg_id);
            }
            cancel.unregister_child(reg_id)
        } else {
            cancel.is_some_and(ProcessCancellation::is_cancelled)
        };
    let status = match already_reaped {
        Some(status) => Ok(status),
        None => spawned.child.wait().map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!("failed to wait for {display_name}: {error}"),
            ))
        }),
    };
    if was_cancelled {
        return Err(LpmError::Swift(format!("{display_name} was cancelled")));
    }
    status
}

pub(crate) fn run_bounded_swift_output(
    command: std::process::Command,
    display_name: &str,
) -> Result<BoundedOutput, LpmError> {
    run_bounded_swift_output_cancelable(command, display_name, None)
}

#[cfg(unix)]
fn set_fd_nonblocking(fd: libc::c_int) {
    // SAFETY: Setting `O_NONBLOCK` on an owned pipe descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PipeDrainOutcome {
    Eof,
    LimitExceeded,
    PassBudgetReached,
}

#[cfg(unix)]
const PIPE_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Reads at most one bounded 64 KiB chunk from a non-blocking pipe so the
/// caller's `poll` loop fairly services both stdout and stderr and checks
/// cancellation / deadlines promptly, and returns `LimitExceeded` immediately
/// on the first overflow byte without growing `buf` past `limit`.
#[cfg(unix)]
fn drain_nonblocking_pipe_once<R: std::io::Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<PipeDrainOutcome> {
    let mut chunk = [0u8; PIPE_READ_CHUNK_BYTES];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(PipeDrainOutcome::Eof),
            Ok(n) => {
                let remaining = limit.saturating_sub(buf.len());
                if n <= remaining {
                    buf.extend_from_slice(&chunk[..n]);
                    return Ok(PipeDrainOutcome::PassBudgetReached);
                }
                buf.extend_from_slice(&chunk[..remaining]);
                return Ok(PipeDrainOutcome::LimitExceeded);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                return Ok(PipeDrainOutcome::PassBudgetReached);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

#[cfg(unix)]
fn drain_pipes_unix(
    spawned: &mut SpawnedCancelableChild<'_>,
    mut stdout: Option<std::process::ChildStdout>,
    mut stderr: Option<std::process::ChildStderr>,
    cancel: Option<&ProcessCancellation>,
    display_name: &str,
    grace: std::time::Duration,
) -> Result<(Vec<u8>, Vec<u8>, bool, bool), LpmError> {
    use std::os::fd::AsRawFd as _;

    if let Some(ref pipe) = stdout {
        set_fd_nonblocking(pipe.as_raw_fd());
    }
    if let Some(ref pipe) = stderr {
        set_fd_nonblocking(pipe.as_raw_fd());
    }

    // Initialize the wakeup pipe BEFORE checking `cancel.is_cancelled()` so a
    // concurrent `cancel_and_wait` is guaranteed to observe it under the mutex.
    let wakeup_pipe = cancel.and_then(ProcessCancellation::ensure_wakeup_pipe);

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut stdout_exceeded = false;
    let mut stderr_exceeded = false;
    let mut cancel_deadline: Option<std::time::Instant> = None;

    while stdout.is_some() || stderr.is_some() {
        if let Some(cancel) = cancel
            && cancel.is_cancelled()
        {
            if cancel_deadline.is_none() {
                if let Some(reg_id) = spawned.registration_id {
                    cancel.kill_registered_child_now(reg_id);
                }
                cancel_deadline = Some(std::time::Instant::now() + grace);
            }
            if let Some(deadline) = cancel_deadline
                && std::time::Instant::now() >= deadline
            {
                // Close both pipe read ends immediately so even a `setsid`-escaped
                // descendant cannot keep descriptors, threads, or buffers alive.
                drop(stdout.take());
                drop(stderr.take());
                break;
            }
        }

        let mut pfds = [libc::pollfd {
            fd: -1,
            events: 0,
            revents: 0,
        }; 3];
        let mut nfds = 0usize;
        let mut stdout_idx = None;
        let mut stderr_idx = None;
        let mut wakeup_idx = None;
        if let Some(ref pipe) = stdout {
            stdout_idx = Some(nfds);
            pfds[nfds] = libc::pollfd {
                fd: pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref pipe) = stderr {
            stderr_idx = Some(nfds);
            pfds[nfds] = libc::pollfd {
                fd: pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if cancel_deadline.is_none()
            && let Some(wakeup) = wakeup_pipe
        {
            wakeup_idx = Some(nfds);
            pfds[nfds] = libc::pollfd {
                fd: wakeup.read_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }

        let timeout_ms: libc::c_int = match cancel_deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                remaining.as_millis().min(libc::c_int::MAX as u128) as libc::c_int
            }
            None => {
                if cancel.is_none() || wakeup_pipe.is_some() {
                    -1
                } else {
                    25
                }
            }
        };

        // SAFETY: `pfds` points to `nfds` initialized `pollfd` entries.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(LpmError::Io(std::io::Error::new(
                err.kind(),
                format!("failed to poll {display_name} output pipes: {err}"),
            )));
        }

        if let Some(idx) = wakeup_idx
            && pfds[idx].revents != 0
            && !cancel.is_some_and(ProcessCancellation::is_cancelled)
            && let Some(wakeup) = wakeup_pipe
        {
            // Drain any spurious bytes on the wakeup fd so it cannot busy-spin.
            wakeup.drain();
        }

        if let Some(idx) = stdout_idx
            && pfds[idx].revents != 0
            && let Some(ref mut pipe) = stdout
        {
            match drain_nonblocking_pipe_once(pipe, &mut stdout_buf, SWIFT_PROCESS_OUTPUT_LIMIT) {
                Ok(PipeDrainOutcome::Eof) => {
                    stdout = None;
                }
                Ok(PipeDrainOutcome::PassBudgetReached) => {}
                Ok(PipeDrainOutcome::LimitExceeded) => {
                    stdout_exceeded = true;
                    spawned.kill_group_or_child_now();
                    drop(stdout.take());
                    drop(stderr.take());
                    break;
                }
                Err(error) => {
                    return Err(LpmError::Io(std::io::Error::new(
                        error.kind(),
                        format!("failed to read {display_name} stdout: {error}"),
                    )));
                }
            }
        }
        if let Some(idx) = stderr_idx
            && pfds[idx].revents != 0
            && let Some(ref mut pipe) = stderr
        {
            match drain_nonblocking_pipe_once(pipe, &mut stderr_buf, SWIFT_PROCESS_OUTPUT_LIMIT) {
                Ok(PipeDrainOutcome::Eof) => {
                    stderr = None;
                }
                Ok(PipeDrainOutcome::PassBudgetReached) => {}
                Ok(PipeDrainOutcome::LimitExceeded) => {
                    stderr_exceeded = true;
                    spawned.kill_group_or_child_now();
                    drop(stdout.take());
                    drop(stderr.take());
                    break;
                }
                Err(error) => {
                    return Err(LpmError::Io(std::io::Error::new(
                        error.kind(),
                        format!("failed to read {display_name} stderr: {error}"),
                    )));
                }
            }
        }
    }

    Ok((stdout_buf, stderr_buf, stdout_exceeded, stderr_exceeded))
}

pub(crate) fn run_bounded_swift_output_cancelable(
    mut command: std::process::Command,
    display_name: &str,
    cancel: Option<&ProcessCancellation>,
) -> Result<BoundedOutput, LpmError> {
    const CANCEL_PIPE_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_millis(150);

    command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut spawned = spawn_cancelable_command(command, cancel, display_name)?;
    let stdout =
        spawned.child.stdout.take().ok_or_else(|| {
            LpmError::Internal(format!("failed to capture {display_name} stdout"))
        })?;
    let stderr =
        spawned.child.stderr.take().ok_or_else(|| {
            LpmError::Internal(format!("failed to capture {display_name} stderr"))
        })?;

    #[cfg(unix)]
    {
        let (stdout_buf, stderr_buf, stdout_exceeded, stderr_exceeded) = drain_pipes_unix(
            &mut spawned,
            Some(stdout),
            Some(stderr),
            cancel,
            display_name,
            CANCEL_PIPE_DRAIN_GRACE,
        )?;
        let already_reaped = if cancel.is_some_and(ProcessCancellation::is_cancelled) {
            None
        } else {
            wait_child_until_exited_unreaped(&mut spawned, cancel, display_name)?
        };
        let status = reap_spawned_child(&mut spawned, cancel, already_reaped, display_name)?;
        if stdout_exceeded || stderr_exceeded {
            return Err(LpmError::Swift(format!(
                "{display_name} output exceeded the {} byte limit",
                SWIFT_PROCESS_OUTPUT_LIMIT
            )));
        }
        Ok(BoundedOutput {
            status,
            stdout: stdout_buf,
            stderr: stderr_buf,
        })
    }

    #[cfg(not(unix))]
    {
        let Some(cancel) = cancel else {
            let stdout_reader =
                std::thread::spawn(move || read_bounded_pipe(stdout, SWIFT_PROCESS_OUTPUT_LIMIT));
            let stderr_reader =
                std::thread::spawn(move || read_bounded_pipe(stderr, SWIFT_PROCESS_OUTPUT_LIMIT));
            let status = spawned.child.wait().map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!("failed to wait for {display_name}: {error}"),
                ))
            })?;
            let (stdout, stdout_exceeded) = stdout_reader
                .join()
                .map_err(|_| LpmError::Internal(format!("{display_name} stdout reader panicked")))?
                .map_err(|error| {
                    LpmError::Io(std::io::Error::new(
                        error.kind(),
                        format!("failed to read {display_name} stdout: {error}"),
                    ))
                })?;
            let (stderr, stderr_exceeded) = stderr_reader
                .join()
                .map_err(|_| LpmError::Internal(format!("{display_name} stderr reader panicked")))?
                .map_err(|error| {
                    LpmError::Io(std::io::Error::new(
                        error.kind(),
                        format!("failed to read {display_name} stderr: {error}"),
                    ))
                })?;
            if stdout_exceeded || stderr_exceeded {
                return Err(LpmError::Swift(format!(
                    "{display_name} output exceeded the {} byte limit",
                    SWIFT_PROCESS_OUTPUT_LIMIT
                )));
            }
            return Ok(BoundedOutput {
                status,
                stdout,
                stderr,
            });
        };
        type PipeSlot = std::sync::Arc<std::sync::Mutex<Option<std::io::Result<(Vec<u8>, bool)>>>>;
        let stdout_slot: PipeSlot = std::sync::Arc::new(std::sync::Mutex::new(None));
        let stderr_slot: PipeSlot = std::sync::Arc::new(std::sync::Mutex::new(None));
        let pipes_done =
            std::sync::Arc::new((std::sync::Mutex::new(0u8), std::sync::Condvar::new()));

        let stdout_out = std::sync::Arc::clone(&stdout_slot);
        let stderr_out = std::sync::Arc::clone(&stderr_slot);
        let done_pair_out = std::sync::Arc::clone(&pipes_done);
        let done_pair_err = std::sync::Arc::clone(&pipes_done);

        let _stdout_reader = std::thread::spawn(move || {
            let res = read_bounded_pipe(stdout, SWIFT_PROCESS_OUTPUT_LIMIT);
            *stdout_out
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(res);
            let (lock, cv) = &*done_pair_out;
            let mut count = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            *count += 1;
            cv.notify_all();
        });
        let _stderr_reader = std::thread::spawn(move || {
            let res = read_bounded_pipe(stderr, SWIFT_PROCESS_OUTPUT_LIMIT);
            *stderr_out
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(res);
            let (lock, cv) = &*done_pair_err;
            let mut count = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            *count += 1;
            cv.notify_all();
        });

        let already_reaped =
            wait_child_until_exited_unreaped(&mut spawned, Some(cancel), display_name)?;

        let waiter_id = cancel.register_pipe_waiter(std::sync::Arc::clone(&pipes_done));
        let (done_lock, done_cv) = &*pipes_done;
        let mut cancel_deadline: Option<std::time::Instant> = None;
        loop {
            let guard = done_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *guard >= 2 {
                break;
            }
            if cancel.is_cancelled() {
                drop(guard);
                if let Some(reg_id) = spawned.registration_id {
                    cancel.kill_registered_child_now(reg_id);
                }
                let deadline = *cancel_deadline
                    .get_or_insert_with(|| std::time::Instant::now() + CANCEL_PIPE_DRAIN_GRACE);
                let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now())
                else {
                    break;
                };
                let guard = done_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if *guard < 2 {
                    let _ = done_cv.wait_timeout(guard, remaining);
                }
            } else {
                drop(done_cv.wait(guard));
            }
        }
        if let Some(id) = waiter_id {
            cancel.unregister_pipe_waiter(id);
        }

        let status = reap_spawned_child(&mut spawned, Some(cancel), already_reaped, display_name)?;

        let (stdout, stdout_exceeded) = stdout_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .ok_or_else(|| {
                LpmError::Internal(format!("{display_name} stdout reader did not finish"))
            })?
            .map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!("failed to read {display_name} stdout: {error}"),
                ))
            })?;
        let (stderr, stderr_exceeded) = stderr_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .ok_or_else(|| {
                LpmError::Internal(format!("{display_name} stderr reader did not finish"))
            })?
            .map_err(|error| {
                LpmError::Io(std::io::Error::new(
                    error.kind(),
                    format!("failed to read {display_name} stderr: {error}"),
                ))
            })?;
        if stdout_exceeded || stderr_exceeded {
            return Err(LpmError::Swift(format!(
                "{display_name} output exceeded the {} byte limit",
                SWIFT_PROCESS_OUTPUT_LIMIT
            )));
        }
        Ok(BoundedOutput {
            status,
            stdout,
            stderr,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct ArgumentArray {
    open: usize,
    close: usize,
}

#[derive(Clone, Copy, Debug)]
struct CallSpan {
    start: usize,
    open: usize,
    close: usize,
}

fn skip_non_code(bytes: &[u8], mut index: usize) -> usize {
    match bytes.get(index) {
        Some(b'"') => {
            index += 1;
            while index < bytes.len() {
                match bytes[index] {
                    b'\\' => index = (index + 2).min(bytes.len()),
                    b'"' => return index + 1,
                    _ => index += 1,
                }
            }
            index
        }
        Some(b'/') if bytes.get(index + 1) == Some(&b'/') => {
            index += 2;
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            index
        }
        Some(b'/') if bytes.get(index + 1) == Some(&b'*') => {
            index += 2;
            let mut depth = 1usize;
            while index + 1 < bytes.len() {
                if bytes[index] == b'/' && bytes[index + 1] == b'*' {
                    depth += 1;
                    index += 2;
                } else if bytes[index] == b'*' && bytes[index + 1] == b'/' {
                    depth -= 1;
                    index += 2;
                    if depth == 0 {
                        return index;
                    }
                } else {
                    index += 1;
                }
            }
            bytes.len()
        }
        _ => index + 1,
    }
}

fn skip_space_and_comments(content: &str, mut index: usize, end: usize) -> usize {
    let bytes = content.as_bytes();
    while index < end {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
        } else if bytes[index] == b'/' && matches!(bytes.get(index + 1), Some(b'/' | b'*')) {
            index = skip_non_code(bytes, index);
        } else {
            break;
        }
    }
    index
}

fn identifier_end(bytes: &[u8], mut index: usize, end: usize) -> usize {
    while index < end && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_') {
        index += 1;
    }
    index
}

fn find_package_call(content: &str) -> Option<(usize, usize)> {
    let bytes = content.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'"'
            || (bytes[index] == b'/' && matches!(bytes.get(index + 1), Some(b'/' | b'*')))
        {
            index = skip_non_code(bytes, index);
            continue;
        }
        if bytes[index..].starts_with(b"Package")
            && (index == 0
                || !(bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_'))
        {
            let after = index + "Package".len();
            if after == bytes.len()
                || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_')
            {
                let open = skip_space_and_comments(content, after, bytes.len());
                if bytes.get(open) == Some(&b'(') {
                    return find_matching_paren(content, open).map(|close| (open, close));
                }
            }
        }
        index += 1;
    }
    None
}

fn find_direct_argument_array(
    content: &str,
    call_open: usize,
    call_close: usize,
    label: &str,
) -> Option<ArgumentArray> {
    let bytes = content.as_bytes();
    let mut index = call_open + 1;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    while index < call_close {
        if bytes[index] == b'"'
            || (bytes[index] == b'/' && matches!(bytes.get(index + 1), Some(b'/' | b'*')))
        {
            index = skip_non_code(bytes, index);
            continue;
        }
        if paren_depth == 0
            && bracket_depth == 0
            && brace_depth == 0
            && (bytes[index].is_ascii_alphabetic() || bytes[index] == b'_')
        {
            let word_end = identifier_end(bytes, index, call_close);
            if &content[index..word_end] == label {
                let colon = skip_space_and_comments(content, word_end, call_close);
                if bytes.get(colon) == Some(&b':') {
                    let open = skip_space_and_comments(content, colon + 1, call_close);
                    if bytes.get(open) == Some(&b'[') {
                        let close = find_matching_bracket(content, open)?;
                        if close < call_close {
                            return Some(ArgumentArray { open, close });
                        }
                    }
                }
            }
            index = word_end;
            continue;
        }
        match bytes[index] {
            b'(' => paren_depth += 1,
            b')' if paren_depth > 0 => paren_depth -= 1,
            b'[' => bracket_depth += 1,
            b']' if bracket_depth > 0 => bracket_depth -= 1,
            b'{' => brace_depth += 1,
            b'}' if brace_depth > 0 => brace_depth -= 1,
            _ => {}
        }
        index += 1;
    }
    None
}

fn find_direct_argument_label(
    content: &str,
    call_open: usize,
    call_close: usize,
    label: &str,
) -> Option<usize> {
    let bytes = content.as_bytes();
    let mut index = call_open + 1;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    while index < call_close {
        if bytes[index] == b'"'
            || (bytes[index] == b'/' && matches!(bytes.get(index + 1), Some(b'/' | b'*')))
        {
            index = skip_non_code(bytes, index);
            continue;
        }
        if paren_depth == 0
            && bracket_depth == 0
            && brace_depth == 0
            && (bytes[index].is_ascii_alphabetic() || bytes[index] == b'_')
        {
            let word_end = identifier_end(bytes, index, call_close);
            if &content[index..word_end] == label {
                let colon = skip_space_and_comments(content, word_end, call_close);
                if bytes.get(colon) == Some(&b':') {
                    return Some(index);
                }
            }
            index = word_end;
            continue;
        }
        match bytes[index] {
            b'(' => paren_depth += 1,
            b')' if paren_depth > 0 => paren_depth -= 1,
            b'[' => bracket_depth += 1,
            b']' if bracket_depth > 0 => bracket_depth -= 1,
            b'{' => brace_depth += 1,
            b'}' if brace_depth > 0 => brace_depth -= 1,
            _ => {}
        }
        index += 1;
    }
    None
}

fn find_first_direct_argument_label_other_than<'a>(
    content: &'a str,
    call_open: usize,
    call_close: usize,
    excluded_labels: &[&str],
) -> Option<(usize, &'a str)> {
    let bytes = content.as_bytes();
    let mut index = call_open + 1;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut at_arg_start = true;
    while index < call_close {
        if bytes[index] == b'"'
            || (bytes[index] == b'/' && matches!(bytes.get(index + 1), Some(b'/' | b'*')))
        {
            let is_string = bytes[index] == b'"';
            index = skip_non_code(bytes, index);
            if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 && is_string {
                at_arg_start = false;
            }
            continue;
        }
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 {
            if bytes[index] == b',' {
                at_arg_start = true;
                index += 1;
                continue;
            }
            if at_arg_start && (bytes[index].is_ascii_alphabetic() || bytes[index] == b'_') {
                let word_end = identifier_end(bytes, index, call_close);
                let colon = skip_space_and_comments(content, word_end, call_close);
                let label = &content[index..word_end];
                if bytes.get(colon) == Some(&b':') {
                    if !excluded_labels.contains(&label) {
                        return Some((index, label));
                    }
                    at_arg_start = false;
                    index = colon + 1;
                    continue;
                }
                at_arg_start = false;
                index = word_end;
                continue;
            }
            at_arg_start = false;
        }
        match bytes[index] {
            b'(' => paren_depth += 1,
            b')' if paren_depth > 0 => paren_depth -= 1,
            b'[' => bracket_depth += 1,
            b']' if bracket_depth > 0 => bracket_depth -= 1,
            b'{' => brace_depth += 1,
            b'}' if brace_depth > 0 => brace_depth -= 1,
            _ => {}
        }
        index += 1;
    }
    None
}

fn detect_newline(content: &str) -> &'static str {
    if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

fn plan_new_target_dependencies_insert(
    content: &str,
    target_open: usize,
    target_close: usize,
    entries: &[String],
    newline: &str,
) -> Result<(std::ops::Range<usize>, String), LpmError> {
    if let Some((kw_pos, label)) = find_first_direct_argument_label_other_than(
        content,
        target_open,
        target_close,
        &["name", "capability"],
    ) {
        if label == "dependencies" {
            return Err(LpmError::Swift(
                "Target 'dependencies:' in Package.swift uses a computed or conditional expression instead of an inline array literal; update it manually".into(),
            ));
        }
        let line_start = content[..kw_pos].rfind('\n').map_or(0, |i| i + 1);
        let on_own_line = content[line_start..kw_pos].trim().is_empty();
        if on_own_line {
            let kw_indent = get_line_indent(content, kw_pos);
            let entry_indent = indent_one_level_from_context(content, &kw_indent);
            let mut new_deps = format!("{kw_indent}dependencies: [{newline}");
            for entry in entries {
                new_deps.push_str(&entry_indent);
                new_deps.push_str(entry);
                new_deps.push(',');
                new_deps.push_str(newline);
            }
            new_deps.push_str(&kw_indent);
            new_deps.push_str("],");
            new_deps.push_str(newline);
            return Ok((line_start..line_start, new_deps));
        }
        let joined = entries.join(", ");
        let new_deps = format!("dependencies: [{joined}], ");
        return Ok((kw_pos..kw_pos, new_deps));
    }

    let target_indent =
        indent_one_level_from_context(content, &get_line_indent(content, target_open));
    let entry_indent = indent_one_level_from_context(content, &target_indent);
    let last_code = last_code_token_end(content, target_open + 1, target_close);
    let leading_comma = match last_code {
        None | Some((_, b',')) => "",
        Some(_) => ",",
    };
    let close_line_start = content[..target_close].rfind('\n').map_or(0, |i| i + 1);
    let close_on_own_line = content[close_line_start..target_close].trim().is_empty();
    let tail_end = if close_on_own_line {
        close_line_start
    } else {
        target_close
    };

    let format_deps_block = |out: &mut String| {
        out.push_str(&target_indent);
        out.push_str("dependencies: [");
        out.push_str(newline);
        for entry in entries {
            out.push_str(&entry_indent);
            out.push_str(entry);
            out.push(',');
            out.push_str(newline);
        }
        out.push_str(&target_indent);
        out.push(']');
    };

    if let Some((last_code_end, _)) = last_code {
        let between = &content[last_code_end..tail_end];
        if !between.trim().is_empty() {
            let mut new_deps = String::new();
            new_deps.push_str(leading_comma);
            new_deps.push_str(between);
            if !between.ends_with('\n') {
                new_deps.push_str(newline);
            }
            format_deps_block(&mut new_deps);
            if close_on_own_line {
                new_deps.push_str(newline);
            }
            return Ok((last_code_end..tail_end, new_deps));
        }
        let mut new_deps = format!("{leading_comma}{newline}");
        format_deps_block(&mut new_deps);
        return Ok((last_code_end..last_code_end, new_deps));
    }

    let mut new_deps = String::new();
    if !close_on_own_line {
        new_deps.push_str(newline);
    }
    format_deps_block(&mut new_deps);
    if close_on_own_line {
        new_deps.push_str(newline);
    }
    Ok((tail_end..tail_end, new_deps))
}

#[cfg(test)]
fn find_package_argument_array(content: &str, label: &str) -> Option<ArgumentArray> {
    let (open, close) = find_package_call(content)?;
    find_direct_argument_array(content, open, close, label)
}

fn parse_string_literal(content: &str, start: usize, end: usize) -> Option<(String, usize)> {
    let bytes = content.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut value = String::new();
    let mut index = start + 1;
    while index < end {
        match bytes[index] {
            b'"' => return Some((value, index + 1)),
            b'\\' => {
                index += 1;
                let escaped = *bytes.get(index)?;
                match escaped {
                    b'"' => value.push('"'),
                    b'\\' => value.push('\\'),
                    b'n' => value.push('\n'),
                    b'r' => value.push('\r'),
                    b't' => value.push('\t'),
                    _ => return None,
                }
                index += 1;
            }
            byte if byte.is_ascii() => {
                value.push(byte as char);
                index += 1;
            }
            _ => {
                let character = content[index..].chars().next()?;
                value.push(character);
                index += character.len_utf8();
            }
        }
    }
    None
}

fn find_direct_string_argument(
    content: &str,
    call_open: usize,
    call_close: usize,
    label: &str,
) -> Option<String> {
    let bytes = content.as_bytes();
    let mut index = call_open + 1;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    while index < call_close {
        if bytes[index] == b'"'
            || (bytes[index] == b'/' && matches!(bytes.get(index + 1), Some(b'/' | b'*')))
        {
            index = skip_non_code(bytes, index);
            continue;
        }
        if paren_depth == 0
            && bracket_depth == 0
            && brace_depth == 0
            && (bytes[index].is_ascii_alphabetic() || bytes[index] == b'_')
        {
            let word_end = identifier_end(bytes, index, call_close);
            if &content[index..word_end] == label {
                let colon = skip_space_and_comments(content, word_end, call_close);
                if bytes.get(colon) == Some(&b':') {
                    let value_start = skip_space_and_comments(content, colon + 1, call_close);
                    let (value, value_end) =
                        parse_string_literal(content, value_start, call_close)?;
                    let after = skip_space_and_comments(content, value_end, call_close);
                    if after == call_close || bytes.get(after) == Some(&b',') {
                        return Some(value);
                    }
                    return None;
                }
            }
            index = word_end;
            continue;
        }
        match bytes[index] {
            b'(' => paren_depth += 1,
            b')' if paren_depth > 0 => paren_depth -= 1,
            b'[' => bracket_depth += 1,
            b']' if bracket_depth > 0 => bracket_depth -= 1,
            b'{' => brace_depth += 1,
            b'}' if brace_depth > 0 => brace_depth -= 1,
            _ => {}
        }
        index += 1;
    }
    None
}

fn direct_calls_in_array(content: &str, array: ArgumentArray) -> Vec<CallSpan> {
    let bytes = content.as_bytes();
    let mut calls = Vec::new();
    let mut index = array.open + 1;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    while index < array.close {
        if bytes[index] == b'"'
            || (bytes[index] == b'/' && matches!(bytes.get(index + 1), Some(b'/' | b'*')))
        {
            index = skip_non_code(bytes, index);
            continue;
        }
        if bracket_depth == 0 && brace_depth == 0 && bytes[index] == b'.' {
            let name_start = index + 1;
            let name_end = identifier_end(bytes, name_start, array.close);
            let open = skip_space_and_comments(content, name_end, array.close);
            if bytes.get(open) == Some(&b'(')
                && let Some(close) = find_matching_paren(content, open)
                && close < array.close
            {
                calls.push(CallSpan {
                    start: index,
                    open,
                    close,
                });
                index = close + 1;
                continue;
            }
        }
        match bytes[index] {
            b'[' => bracket_depth += 1,
            b']' if bracket_depth > 0 => bracket_depth -= 1,
            b'{' => brace_depth += 1,
            b'}' if brace_depth > 0 => brace_depth -= 1,
            _ => {}
        }
        index += 1;
    }
    calls
}

#[cfg(test)]
fn target_call(content: &str, target_name: &str) -> Option<CallSpan> {
    let targets = find_package_argument_array(content, "targets")?;
    direct_calls_in_array(content, targets)
        .into_iter()
        .find(|call| {
            find_direct_string_argument(content, call.open, call.close, "name").as_deref()
                == Some(target_name)
        })
}

fn call_removal_span(content: &str, array: ArgumentArray, call: CallSpan) -> (usize, usize) {
    let bytes = content.as_bytes();
    let line_start = content[..call.start]
        .rfind('\n')
        .map_or(array.open + 1, |i| i + 1);
    let line_end = content[call.close + 1..array.close]
        .find('\n')
        .map_or(array.close, |offset| call.close + 1 + offset + 1);
    let before_on_line = content[line_start..call.start].trim();
    let after_on_line = content[call.close + 1..line_end]
        .trim()
        .trim_start_matches(',')
        .trim();
    if before_on_line.is_empty() && after_on_line.is_empty() {
        return (line_start, line_end);
    }

    let mut end = call.close + 1;
    end = skip_space_and_comments(content, end, array.close);
    if bytes.get(end) == Some(&b',') {
        return (call.start, end + 1);
    }
    let mut start = call.start;
    while start > array.open + 1 && bytes[start - 1].is_ascii_whitespace() {
        start -= 1;
    }
    if start > array.open + 1 && bytes[start - 1] == b',' {
        start -= 1;
    }
    (start, call.close + 1)
}

/// Add an SE-0292 registry dependency to Package.swift.
///
/// Inserts:
/// 1. `.package(id: "lpmdev.owner_pkg", from: "1.0.0")` into top-level dependencies
/// 2. `.product(name: "ProductName", package: "lpmdev.owner_pkg")` into target dependencies
///
/// Idempotent — skips if the dependency already exists.
#[cfg(test)]
fn add_registry_dependency(
    manifest_path: &Path,
    se0292_id: &str,
    version: &str,
    product_name: &str,
    target_name: &str,
) -> Result<ManifestEdit, LpmError> {
    reconcile_registry_dependencies(
        manifest_path,
        target_name,
        &[RegistryDependency {
            se0292_id,
            requirement: SwiftRequirement::UpToNextMajor(version.to_string()),
            product_name,
            module_names: &[],
        }],
    )
    .map(|mut edits| edits.remove(0))
}

fn apply_byte_edits(content: &str, mut edits: Vec<(std::ops::Range<usize>, String)>) -> String {
    edits.sort_by_key(|(range, _)| (range.start, range.end));
    let mut result = String::with_capacity(content.len());
    let mut cursor = 0usize;
    for (range, replacement) in edits {
        debug_assert!(range.start >= cursor, "overlapping manifest edits");
        result.push_str(&content[cursor..range.start]);
        result.push_str(&replacement);
        cursor = range.end;
    }
    result.push_str(&content[cursor..]);
    result
}

fn last_code_token_end(content: &str, start: usize, end: usize) -> Option<(usize, u8)> {
    let bytes = content.as_bytes();
    let mut index = start;
    let mut last: Option<(usize, u8)> = None;
    while index < end {
        let b = bytes[index];
        if b == b'/' && matches!(bytes.get(index + 1), Some(b'/' | b'*')) {
            index = skip_non_code(bytes, index).min(end);
        } else if b == b'"' {
            let next = skip_non_code(bytes, index).min(end);
            last = Some((next, bytes[next - 1]));
            index = next;
        } else {
            let ch = content[index..end].chars().next()?;
            let next = index + ch.len_utf8();
            if !ch.is_whitespace() {
                last = Some((next, bytes[next - 1]));
            }
            index = next;
        }
    }
    last
}

fn plan_array_entries_insert(
    content: &str,
    bracket_start: usize,
    close_pos: usize,
    entries: &[String],
    newline: &str,
) -> (std::ops::Range<usize>, String) {
    let indent = detect_indent(content, bracket_start, close_pos);
    let close_indent = get_line_indent(content, bracket_start);
    let inner = content[bracket_start + 1..close_pos].trim();
    if inner.is_empty() {
        let mut insert = String::new();
        insert.push_str(newline);
        for entry in entries {
            insert.push_str(&indent);
            insert.push_str(entry);
            insert.push(',');
            insert.push_str(newline);
        }
        insert.push_str(&close_indent);
        return (bracket_start + 1..close_pos, insert);
    }

    let close_line_start = content[..close_pos].rfind('\n').map_or(0, |i| i + 1);
    let close_on_own_line = content[close_line_start..close_pos].trim().is_empty();
    let close_line_start = if close_on_own_line {
        close_line_start
    } else {
        close_pos
    };

    let last_code = last_code_token_end(content, bracket_start + 1, close_pos);
    let needs_comma = last_code.is_some_and(|(_, byte)| byte != b',');

    if let Some((last_code_end, _)) = last_code
        && needs_comma
        && last_code_end <= close_line_start
    {
        let between = &content[last_code_end..close_line_start];
        let mut insert = String::new();
        insert.push(',');
        if between.trim().is_empty() {
            insert.push_str(newline);
        } else {
            insert.push_str(between);
            if !between.ends_with('\n') {
                insert.push_str(newline);
            }
        }
        for entry in entries {
            insert.push_str(&indent);
            insert.push_str(entry);
            insert.push(',');
            insert.push_str(newline);
        }
        if !close_on_own_line {
            insert.push_str(&close_indent);
        }
        (last_code_end..close_line_start, insert)
    } else {
        let mut insert = String::new();
        if !close_on_own_line {
            insert.push_str(newline);
        }
        for entry in entries {
            insert.push_str(&indent);
            insert.push_str(entry);
            insert.push(',');
            insert.push_str(newline);
        }
        if !close_on_own_line {
            insert.push_str(&close_indent);
        }
        (close_line_start..close_line_start, insert)
    }
}

fn targets_array_has_non_literal_entries(content: &str, array: ArgumentArray) -> bool {
    let calls = direct_calls_in_array(content, array);
    for call in &calls {
        if find_direct_argument_label(content, call.open, call.close, "name").is_some()
            && find_direct_string_argument(content, call.open, call.close, "name").is_none()
        {
            return true;
        }
    }
    // Check if there is non-whitespace/non-comma/non-comment code outside direct calls
    // (such as variable references, conditional branches, or helper functions).
    let bytes = content.as_bytes();
    let mut cursor = array.open + 1;
    let mut call_idx = 0usize;
    while cursor < array.close {
        cursor = skip_space_and_comments(content, cursor, array.close);
        if cursor >= array.close {
            break;
        }
        if bytes[cursor] == b',' {
            cursor += 1;
            continue;
        }
        if let Some(call) = calls.get(call_idx)
            && cursor == call.start
        {
            cursor = call.close + 1;
            call_idx += 1;
            continue;
        }
        return true;
    }
    false
}

fn target_deps_array_has_non_literal_entries(content: &str, array: ArgumentArray) -> bool {
    let calls = direct_calls_in_array(content, array);
    let bytes = content.as_bytes();
    let mut cursor = array.open + 1;
    let mut call_idx = 0usize;
    while cursor < array.close {
        cursor = skip_space_and_comments(content, cursor, array.close);
        if cursor >= array.close {
            break;
        }
        if bytes[cursor] == b',' {
            cursor += 1;
            continue;
        }
        if bytes[cursor] == b'"' {
            let Some((_, next_pos)) = parse_string_literal(content, cursor, array.close) else {
                return true;
            };
            let after = skip_space_and_comments(content, next_pos, array.close);
            if after < array.close && bytes[after] != b',' {
                return true;
            }
            cursor = after;
            continue;
        }
        if let Some(call) = calls.get(call_idx)
            && cursor == call.start
        {
            let callee = content[call.start + 1..call.open].trim();
            let recognized = match callee {
                "product" => {
                    find_direct_string_argument(content, call.open, call.close, "name").is_some()
                        && find_direct_string_argument(content, call.open, call.close, "package")
                            .is_some()
                }
                "target" | "targetItem" | "byName" | "byNameItem" => {
                    find_direct_string_argument(content, call.open, call.close, "name").is_some()
                }
                _ => false,
            };
            if !recognized {
                return true;
            }
            let after = skip_space_and_comments(content, call.close + 1, array.close);
            if after < array.close && bytes[after] != b',' {
                return true;
            }
            cursor = after;
            call_idx += 1;
            continue;
        }
        return true;
    }
    false
}

pub fn reconcile_registry_dependencies(
    manifest_path: &Path,
    target_name: &str,
    dependencies: &[RegistryDependency<'_>],
) -> Result<Vec<ManifestEdit>, LpmError> {
    reconcile_registry_dependencies_inner(manifest_path, Some(target_name), dependencies, false)
}

pub fn reconcile_registry_dependencies_preserving_consumers(
    manifest_path: &Path,
    target_name: Option<&str>,
    dependencies: &[RegistryDependency<'_>],
) -> Result<Vec<ManifestEdit>, LpmError> {
    reconcile_registry_dependencies_inner(manifest_path, target_name, dependencies, true)
}

fn reconcile_registry_dependencies_inner(
    manifest_path: &Path,
    target_name: Option<&str>,
    dependencies: &[RegistryDependency<'_>],
    preserve_existing_consumers: bool,
) -> Result<Vec<ManifestEdit>, LpmError> {
    use std::collections::{HashMap, HashSet};

    for dependency in dependencies {
        validate_registry_identity(dependency.se0292_id)?;
        validate_manifest_value(dependency.requirement.version(), "version")?;
        if let SwiftRequirement::Range { upper, .. } = &dependency.requirement {
            validate_manifest_value(upper, "version")?;
        }
        validate_manifest_value(dependency.product_name, "product_name")?;
    }
    let label = project::manifest_display_name(manifest_path);
    let content = read_managed_text(manifest_path, &label)?;
    if dependencies.is_empty() {
        return Ok(Vec::new());
    }
    let newline = detect_newline(&content);

    let (package_open, package_close) = find_package_call(&content)
        .ok_or_else(|| LpmError::Swift(format!("Could not find Package(...) in {label}")))?;
    let deps_label_present =
        find_direct_argument_label(&content, package_open, package_close, "dependencies").is_some();
    let deps_array =
        find_direct_argument_array(&content, package_open, package_close, "dependencies");
    if deps_label_present && deps_array.is_none() {
        return Err(LpmError::Swift(format!(
            "{label} defines `dependencies:` using a computed or conditional expression instead of an inline array literal. Update {label} manually."
        )));
    }
    let mut existing_pkg_calls: HashMap<String, CallSpan> = HashMap::new();
    if let Some(array) = deps_array {
        for call in direct_calls_in_array(&content, array) {
            if let Some(id) = find_direct_string_argument(&content, call.open, call.close, "id") {
                existing_pkg_calls.entry(id).or_insert(call);
            }
        }
    }

    let targets_label_present =
        find_direct_argument_label(&content, package_open, package_close, "targets").is_some();
    let targets_array =
        find_direct_argument_array(&content, package_open, package_close, "targets");

    // Index existing (target, product) consumers across all literal targets so version updates
    // preserve existing target and product bindings without adding the package to another target.
    let mut existing_consumers_by_pkg: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut consumer_index_incomplete = targets_label_present && targets_array.is_none();
    if let Some(targets) = targets_array {
        if targets_array_has_non_literal_entries(&content, targets) {
            consumer_index_incomplete = true;
        }
        for target_call in direct_calls_in_array(&content, targets) {
            let Some(t_name) =
                find_direct_string_argument(&content, target_call.open, target_call.close, "name")
            else {
                consumer_index_incomplete = true;
                continue;
            };
            let t_deps_label = find_direct_argument_label(
                &content,
                target_call.open,
                target_call.close,
                "dependencies",
            )
            .is_some();
            let Some(t_deps) = find_direct_argument_array(
                &content,
                target_call.open,
                target_call.close,
                "dependencies",
            ) else {
                if t_deps_label {
                    consumer_index_incomplete = true;
                }
                continue;
            };
            if target_deps_array_has_non_literal_entries(&content, t_deps) {
                consumer_index_incomplete = true;
            }
            for product in direct_calls_in_array(&content, t_deps) {
                if let (Some(pkg), Some(prod_name)) = (
                    find_direct_string_argument(&content, product.open, product.close, "package"),
                    find_direct_string_argument(&content, product.open, product.close, "name"),
                ) {
                    let bindings = existing_consumers_by_pkg.entry(pkg).or_default();
                    let pair = (t_name.clone(), prod_name);
                    if !bindings.contains(&pair) {
                        bindings.push(pair);
                    }
                }
            }
        }
    }

    let is_preserved_existing_update = |se0292_id: &str| -> bool {
        preserve_existing_consumers
            && (existing_consumers_by_pkg.contains_key(se0292_id)
                || (consumer_index_incomplete && existing_pkg_calls.contains_key(se0292_id)))
    };

    let needs_new_target_binding = if preserve_existing_consumers {
        dependencies
            .iter()
            .any(|dep| !is_preserved_existing_update(dep.se0292_id))
    } else {
        true
    };

    let (selected_target_name, target_span, target_deps_array) = if needs_new_target_binding {
        if targets_label_present && targets_array.is_none() {
            return Err(LpmError::Swift(format!(
                "{label} defines `targets:` using a computed or conditional expression instead of an inline array literal. Add the dependency manually in {label}."
            )));
        }
        let target_name = target_name.ok_or_else(|| {
            LpmError::Swift(format!(
                "No target was selected for a new Swift dependency in {label}."
            ))
        })?;
        let Some(targets) = targets_array else {
            return Err(LpmError::Swift(format!(
                "Could not find target '{target_name}' in {label}"
            )));
        };
        let target = direct_calls_in_array(&content, targets)
            .into_iter()
            .find(|call| {
                find_direct_string_argument(&content, call.open, call.close, "name").as_deref()
                    == Some(target_name)
            });
        let target = match target {
            Some(found) => found,
            None if targets_array_has_non_literal_entries(&content, targets) => {
                return Err(LpmError::Swift(format!(
                    "Could not safely edit target '{target_name}' in {label} because the manifest uses computed or conditional target declarations. Add the dependency manually in {label}."
                )));
            }
            None => {
                return Err(LpmError::Swift(format!(
                    "Could not find target '{target_name}' in {label}"
                )));
            }
        };
        let target_deps_label_present =
            find_direct_argument_label(&content, target.open, target.close, "dependencies")
                .is_some();
        let target_deps_array =
            find_direct_argument_array(&content, target.open, target.close, "dependencies");
        if target_deps_label_present && target_deps_array.is_none() {
            return Err(LpmError::Swift(format!(
                "Target '{target_name}' in {label} defines `dependencies:` using a computed or conditional expression instead of an inline array literal. Update {label} manually."
            )));
        }
        (Some(target_name), Some(target), target_deps_array)
    } else {
        (target_name, None, None)
    };

    // Track last requested requirement per existing package ID if repeated in one batch.
    let mut planned_existing_reqs: HashMap<&str, &SwiftRequirement> = HashMap::new();
    let mut new_pkg_entries: Vec<String> = Vec::new();
    let mut new_pkg_ids: HashSet<&str> = HashSet::new();
    let mut new_target_entries: Vec<String> = Vec::new();
    let mut new_target_products: HashSet<(&str, &str)> = HashSet::new();
    let mut edits = Vec::with_capacity(dependencies.len());

    let mut byte_edits: Vec<(std::ops::Range<usize>, String)> = Vec::new();
    for dependency in dependencies {
        let mut package_added = false;
        let mut requirement_updated = false;
        let mut product_added = false;

        if let Some(&call) = existing_pkg_calls.get(dependency.se0292_id) {
            let prev = planned_existing_reqs.insert(dependency.se0292_id, &dependency.requirement);
            if prev.is_none() {
                let repls = requirement_edit::requirement_replacements(
                    &content,
                    call,
                    &dependency.requirement,
                )?;
                if !repls.is_empty() {
                    requirement_updated = true;
                    byte_edits.extend(repls);
                }
            } else if prev != Some(&dependency.requirement) {
                let repls = requirement_edit::requirement_replacements(
                    &content,
                    call,
                    &dependency.requirement,
                )?;
                byte_edits.retain(|(r, _)| !(r.start >= call.open && r.end <= call.close));
                if !repls.is_empty() {
                    requirement_updated = true;
                    byte_edits.extend(repls);
                }
            }
        } else if new_pkg_ids.insert(dependency.se0292_id) {
            new_pkg_entries.push(dependency.requirement.render(dependency.se0292_id));
            package_added = true;
        }

        let (resolved_target, resolved_product) = if preserve_existing_consumers
            && let Some(existing_bindings) = existing_consumers_by_pkg.get(dependency.se0292_id)
        {
            let (existing_target, existing_product) = &existing_bindings[0];
            (existing_target.clone(), existing_product.clone())
        } else if is_preserved_existing_update(dependency.se0292_id) {
            // Existing package in a manifest with computed target dependencies:
            // update only the top-level requirement and leave targets untouched.
            (String::new(), dependency.product_name.to_owned())
        } else {
            let target_for_new = selected_target_name.unwrap_or_default();
            let already_in_selected_target = existing_consumers_by_pkg
                .get(dependency.se0292_id)
                .is_some_and(|bindings| {
                    bindings.iter().any(|(target, product)| {
                        target == target_for_new && product == dependency.product_name
                    })
                });
            let product_key = (dependency.se0292_id, dependency.product_name);
            if !already_in_selected_target && new_target_products.insert(product_key) {
                new_target_entries.push(format!(
                    ".product(name: \"{}\", package: \"{}\")",
                    dependency.product_name, dependency.se0292_id
                ));
                product_added = true;
            }
            (
                target_for_new.to_owned(),
                dependency.product_name.to_owned(),
            )
        };

        let dep_changed = package_added || requirement_updated || product_added;
        edits.push(ManifestEdit {
            already_exists: !dep_changed,
            package_added,
            requirement_updated,
            product_added,
            target_name: resolved_target,
            product_name: resolved_product,
        });
    }

    if !new_pkg_entries.is_empty() {
        let pkg_edit = if let Some(array) = deps_array {
            plan_array_entries_insert(&content, array.open, array.close, &new_pkg_entries, newline)
        } else if let Some(kw_pos) =
            find_direct_argument_label(&content, package_open, package_close, "targets")
        {
            let kw_indent = get_line_indent(&content, kw_pos);
            let entry_indent = indent_one_level_from_context(&content, &kw_indent);
            let line_start = content[..kw_pos].rfind('\n').map_or(0, |i| i + 1);
            let on_own_line = content[line_start..kw_pos].trim().is_empty();
            let insertion = if on_own_line { line_start } else { kw_pos };
            let leading_indent = if on_own_line { kw_indent.as_str() } else { "" };
            let trailing_indent = if on_own_line { "" } else { kw_indent.as_str() };
            let mut new_deps = format!("{leading_indent}dependencies: [{newline}");
            for entry in &new_pkg_entries {
                new_deps.push_str(&entry_indent);
                new_deps.push_str(entry);
                new_deps.push(',');
                new_deps.push_str(newline);
            }
            new_deps.push_str(&kw_indent);
            new_deps.push_str("],");
            new_deps.push_str(newline);
            new_deps.push_str(trailing_indent);
            (insertion..insertion, new_deps)
        } else {
            return Err(LpmError::Swift(format!(
                "Could not find 'dependencies:' in {label}"
            )));
        };
        byte_edits.push(pkg_edit);
    }

    if !new_target_entries.is_empty() {
        let target = target_span.expect("target span resolved when adding target entries");
        let target_edit = if let Some(array) = target_deps_array {
            plan_array_entries_insert(
                &content,
                array.open,
                array.close,
                &new_target_entries,
                newline,
            )
        } else {
            plan_new_target_dependencies_insert(
                &content,
                target.open,
                target.close,
                &new_target_entries,
                newline,
            )?
        };
        byte_edits.push(target_edit);
    }

    if !byte_edits.is_empty() {
        let updated = apply_byte_edits(&content, byte_edits);
        if updated != content {
            replace_managed_text(manifest_path, &label, &content, &updated)?;
        }
    }
    Ok(edits)
}

pub fn remove_registry_dependencies(
    manifest_path: &Path,
    se0292_ids: &[String],
) -> Result<Vec<ManifestRemoval>, LpmError> {
    use std::collections::HashMap;

    for se0292_id in se0292_ids {
        validate_registry_identity(se0292_id)?;
    }
    let label = project::manifest_display_name(manifest_path);
    let content = read_managed_text(manifest_path, &label)?;
    let mut removals: Vec<ManifestRemoval> = (0..se0292_ids.len())
        .map(|_| ManifestRemoval::default())
        .collect();
    if se0292_ids.is_empty() {
        return Ok(removals);
    }

    let mut id_indices: HashMap<&str, Vec<usize>> = HashMap::with_capacity(se0292_ids.len());
    for (idx, id) in se0292_ids.iter().enumerate() {
        id_indices.entry(id.as_str()).or_default().push(idx);
    }

    let Some((package_open, package_close)) = find_package_call(&content) else {
        return Ok(removals);
    };

    let mut removal_spans: Vec<(usize, usize)> = Vec::new();
    if let Some(array) =
        find_direct_argument_array(&content, package_open, package_close, "dependencies")
    {
        for call in direct_calls_in_array(&content, array) {
            if let Some(id) = find_direct_string_argument(&content, call.open, call.close, "id")
                && let Some(indices) = id_indices.get(id.as_str())
            {
                removal_spans.push(call_removal_span(&content, array, call));
                for &idx in indices {
                    removals[idx].removed = true;
                }
            }
        }
    }

    if let Some(targets) =
        find_direct_argument_array(&content, package_open, package_close, "targets")
    {
        for target in direct_calls_in_array(&content, targets) {
            let Some(dependencies) =
                find_direct_argument_array(&content, target.open, target.close, "dependencies")
            else {
                continue;
            };
            for product in direct_calls_in_array(&content, dependencies) {
                if let Some(pkg) =
                    find_direct_string_argument(&content, product.open, product.close, "package")
                    && let Some(indices) = id_indices.get(pkg.as_str())
                {
                    let product_name =
                        find_direct_string_argument(&content, product.open, product.close, "name");
                    removal_spans.push(call_removal_span(&content, dependencies, product));
                    for &idx in indices {
                        removals[idx].removed = true;
                        if let Some(ref name) = product_name {
                            removals[idx].product_names.push(name.clone());
                        }
                    }
                }
            }
        }
    }

    for removal in &mut removals {
        removal.product_names.sort();
        removal.product_names.dedup();
    }

    if !removal_spans.is_empty() {
        removal_spans.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(removal_spans.len());
        for (start, end) in removal_spans {
            if let Some(last) = merged.last_mut()
                && start <= last.1
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        let mut updated = String::with_capacity(content.len());
        let mut cursor = 0usize;
        for (start, end) in merged {
            updated.push_str(&content[cursor..start]);
            cursor = end;
        }
        updated.push_str(&content[cursor..]);
        if updated != content {
            replace_managed_text(manifest_path, &label, &content, &updated)?;
        }
    }

    Ok(removals)
}

/// Insert an entry into the top-level `dependencies: [...]` array.
/// If `before_keyword` is Some, only consider arrays that appear before that keyword.
#[cfg(test)]
fn insert_into_dependencies_array(
    content: &str,
    entry: &str,
    before_keyword: Option<&str>,
) -> Result<String, LpmError> {
    let _ = before_keyword;
    let (package_open, package_close) = find_package_call(content)
        .ok_or_else(|| LpmError::Swift("Could not find Package(...) in Package.swift".into()))?;

    let (bracket_start, close_pos) = match find_direct_argument_array(
        content,
        package_open,
        package_close,
        "dependencies",
    ) {
        Some(array) => (array.open, array.close),
        None => {
            if let Some(kw_pos) =
                find_direct_argument_label(content, package_open, package_close, "targets")
            {
                let kw_indent = get_line_indent(content, kw_pos);
                let entry_indent = indent_one_level_from_context(content, &kw_indent);
                let line_start = content[..kw_pos].rfind('\n').map_or(0, |i| i + 1);
                let on_own_line = content[line_start..kw_pos].trim().is_empty();
                let insertion = if on_own_line { line_start } else { kw_pos };
                let leading_indent = if on_own_line { kw_indent.as_str() } else { "" };
                let trailing_indent = if on_own_line { "" } else { kw_indent.as_str() };
                let new_deps = format!(
                    "{leading_indent}dependencies: [\n{entry_indent}{entry},\n{kw_indent}],\n{trailing_indent}"
                );
                let mut new_content = String::with_capacity(content.len() + new_deps.len());
                new_content.push_str(&content[..insertion]);
                new_content.push_str(&new_deps);
                new_content.push_str(&content[insertion..]);
                return Ok(new_content);
            }
            return Err(LpmError::Swift(
                "Could not find 'dependencies:' in Package.swift".into(),
            ));
        }
    };

    // Detect indentation from existing entries or derive from context
    let indent = detect_indent(content, bracket_start, close_pos);

    // Check if array is empty (only whitespace between brackets)
    let inner = content[bracket_start + 1..close_pos].trim();
    if inner.is_empty() {
        // derive closing bracket indent from the opening bracket's line
        let close_indent = get_line_indent(content, bracket_start);
        let new_content = format!(
            "{}\n{}{},\n{}{}",
            &content[..bracket_start + 1],
            indent,
            entry,
            close_indent,
            &content[close_pos..]
        );
        return Ok(new_content);
    }

    // Non-empty: insert a new entry before the closing bracket line.
    // The closing `]` sits on its own line with leading whitespace. We insert
    // the new entry on a new line just before that line, using the detected indent.
    let before_close = content[bracket_start + 1..close_pos].trim_end();
    let needs_comma = !before_close.ends_with(',');

    // Find the start of the line containing `]` — we'll insert before it
    let close_line_start = content[..close_pos].rfind('\n').map_or(0, |i| i + 1);
    let close_on_own_line = content[close_line_start..close_pos].trim().is_empty();
    let close_line_start = if close_on_own_line {
        close_line_start
    } else {
        close_pos
    };

    let mut new_content = String::with_capacity(content.len() + entry.len() + 20);

    if needs_comma {
        // Find the last non-whitespace position before close_pos and add comma
        let last_char_pos = content[..close_pos]
            .rfind(|c: char| !c.is_whitespace())
            .unwrap_or(close_pos - 1);
        new_content.push_str(&content[..last_char_pos + 1]);
        new_content.push(',');
        new_content.push('\n');
    } else {
        // Content up to the close line (everything before the `]` line)
        new_content.push_str(&content[..close_line_start]);
        if !close_on_own_line {
            new_content.push('\n');
        }
    }

    new_content.push_str(&indent);
    new_content.push_str(entry);
    new_content.push(',');
    new_content.push('\n');
    // Keep the original `]` line (with its whitespace) intact
    new_content.push_str(&content[close_line_start..]);

    Ok(new_content)
}

/// Insert a product entry into a specific target's `dependencies: [...]` array.
#[cfg(test)]
fn insert_into_target_deps(
    content: &str,
    target_name: &str,
    entry: &str,
) -> Result<String, LpmError> {
    let target = target_call(content, target_name).ok_or_else(|| {
        LpmError::Swift(format!(
            "Could not find target '{target_name}' in Package.swift"
        ))
    })?;
    let target_call_open = target.open;
    let target_call_close = target.close;
    // Search for `dependencies:` only within this target's scope
    let (bracket_start, close_pos) = if let Some(array) =
        find_direct_argument_array(content, target_call_open, target_call_close, "dependencies")
    {
        (array.open, array.close)
    } else {
        let edit = plan_new_target_dependencies_insert(
            content,
            target_call_open,
            target_call_close,
            &[entry.to_string()],
            detect_newline(content),
        )?;
        return Ok(apply_byte_edits(content, vec![edit]));
    };

    let indent = detect_indent(content, bracket_start, close_pos);
    let inner = content[bracket_start + 1..close_pos].trim();

    if inner.is_empty() {
        // derive closing bracket indent from context
        let close_indent = get_line_indent(content, bracket_start);
        let new_content = format!(
            "{}\n{}{},\n{}{}",
            &content[..bracket_start + 1],
            indent,
            entry,
            close_indent,
            &content[close_pos..]
        );
        return Ok(new_content);
    }

    // Non-empty: insert new entry before the closing bracket line.
    let before_close = content[bracket_start + 1..close_pos].trim_end();
    let needs_comma = !before_close.ends_with(',');

    let close_line_start = content[..close_pos].rfind('\n').map_or(0, |i| i + 1);
    let close_on_own_line = content[close_line_start..close_pos].trim().is_empty();
    let close_line_start = if close_on_own_line {
        close_line_start
    } else {
        close_pos
    };

    let mut new_content = String::with_capacity(content.len() + entry.len() + 20);

    if needs_comma {
        let last_char_pos = content[..close_pos]
            .rfind(|c: char| !c.is_whitespace())
            .unwrap_or(close_pos - 1);
        new_content.push_str(&content[..last_char_pos + 1]);
        new_content.push(',');
        new_content.push('\n');
    } else {
        new_content.push_str(&content[..close_line_start]);
        if !close_on_own_line {
            new_content.push('\n');
        }
    }

    new_content.push_str(&indent);
    new_content.push_str(entry);
    new_content.push(',');
    new_content.push('\n');
    new_content.push_str(&content[close_line_start..]);

    Ok(new_content)
}

/// Find the position of the closing bracket `]` matching the opening bracket at `open_pos`.
/// Handles escaped quotes, line comments (`//`), and block comments (`/* */`).
fn find_matching_bracket(content: &str, open_pos: usize) -> Option<usize> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut depth = 0i32;
    let mut i = open_pos;

    while i < len {
        let b = bytes[i];
        match b {
            b'"' => {
                // Enter string -- scan until unescaped closing quote
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' {
                        i += 2; // skip escaped character
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                // i now points at the closing quote (or past end)
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                // Line comment -- skip to end of line
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                continue; // don't increment i again
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                // Block comment -- skip to */
                i += 2;
                while i + 1 < len {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 1; // will be incremented past '/' below
                        break;
                    }
                    i += 1;
                }
            }
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Find the position of the closing paren `)` matching the opening paren at `open_pos`.
/// Handles strings, line comments, and block comments.
fn find_matching_paren(content: &str, open_pos: usize) -> Option<usize> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut depth = 0i32;
    let mut i = open_pos;

    while i < len {
        let b = bytes[i];
        match b {
            b'"' => {
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < len {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Detect indentation of entries inside a bracket pair.
/// Returns the actual whitespace characters (tabs or spaces) used for indentation.
fn detect_indent(content: &str, bracket_start: usize, bracket_end: usize) -> String {
    let inner = &content[bracket_start + 1..bracket_end];
    // Find first non-empty line to detect indent, preserving actual whitespace chars
    for line in inner.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && trimmed.starts_with('.') {
            let leading = &line[..line.len() - line.trim_start().len()];
            return leading.to_string();
        }
    }
    // No existing entries: derive from the bracket's line indent + one indent level
    let bracket_indent = get_line_indent(content, bracket_start);
    indent_one_level_from_context(content, &bracket_indent)
}

/// Add one level of indentation, detecting the indent unit from the file content.
/// Unlike `indent_one_level`, this scans the file for the minimum non-zero indent
/// to determine the actual indent width (e.g., 4 spaces even when base is 12 spaces deep).
fn indent_one_level_from_context(content: &str, base_indent: &str) -> String {
    if base_indent.contains('\t') {
        return format!("{}\t", base_indent);
    }

    // Scan lines to find the minimum non-zero space indent — that's one indent unit
    let mut min_indent = usize::MAX;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let leading = line.len() - trimmed.len();
        if leading > 0 && leading < min_indent {
            min_indent = leading;
        }
    }

    let unit = if min_indent == usize::MAX {
        4
    } else {
        min_indent
    };
    format!("{}{}", base_indent, " ".repeat(unit))
}

/// Get the leading whitespace of the line containing the given position.
/// Preserves actual whitespace characters (tabs or spaces).
fn get_line_indent(content: &str, pos: usize) -> String {
    let line_start = content[..pos].rfind('\n').map_or(0, |i| i + 1);
    let line = &content[line_start..pos];
    let leading = &line[..line.len() - line.trim_start().len()];
    leading.to_string()
}

/// Run `swift package resolve` in the given directory.
pub fn run_swift_resolve(project_dir: &Path) -> Result<(), LpmError> {
    run_swift_resolve_with_force(project_dir, false)
}

pub(crate) fn run_swift_resolve_with_force(
    project_dir: &Path,
    force: bool,
) -> Result<(), LpmError> {
    run_swift_resolve_with_force_cancelable(project_dir, force, None)
}

fn contains_structured_auth_phrase(lower: &str) -> bool {
    const AUTH_PHRASES: &[&str] = &[
        "unauthorized",
        "forbidden",
        "authentication failed",
        "authentication required",
        "authentication error",
        "authentication credentials",
        "missing or invalid authentication credentials",
        "authentication method not supported",
        "not authenticated",
        "unauthenticated",
        "invalid credentials",
        "missing credentials",
        "credentials rejected",
        "invalid token",
        "expired token",
        "access denied",
        "http 401",
        "http 403",
        "status 401",
        "status 403",
        "status '401'",
        "status '403'",
        "status code 401",
        "status code 403",
        "status: 401",
        "status: 403",
        "401 unauthorized",
        "403 forbidden",
        "(401)",
        "(403)",
    ];
    AUTH_PHRASES.iter().any(|phrase| lower.contains(phrase))
}

fn contains_registry_not_found_phrase(lower: &str) -> bool {
    const NOT_FOUND_PHRASES: &[&str] = &[
        "not found on registry",
        "package not found",
        "cannot find package",
        "could not find package",
        "404 not found",
        "http 404",
        "status 404",
        "status '404'",
        "status code 404",
        "status: 404",
        "(404)",
    ];
    NOT_FOUND_PHRASES
        .iter()
        .any(|phrase| lower.contains(phrase))
}

fn is_non_config_failure_line(lower: &str) -> bool {
    lower.contains("swift-tools-version")
        || lower.contains("depends on")
        || lower.contains("version conflict")
        || lower.contains("cannot satisfy")
        || lower.contains("checksum")
        || lower.contains("unsigned")
        || lower.contains("not signed")
        || lower.contains("missing signature")
        || lower.contains("signature verification")
        || lower.contains("invalid manifest")
        || lower.contains("error: expected")
}

fn is_repairable_config_line(lower: &str) -> bool {
    lower.contains("untrusted")
        || lower.contains("certificate")
        || lower.contains("signing root")
        || lower.contains("registries.json")
        || lower.contains("registry configuration")
        || lower.contains("not configured")
        || lower.contains("no registry configured")
}

fn classify_diagnostic_line(line: &str, signals: &mut tool_output::DiagnosticSignals) {
    let lower = line.to_ascii_lowercase();
    if contains_structured_auth_phrase(&lower) {
        signals.saw_auth_failure = true;
    }
    if contains_registry_not_found_phrase(&lower) {
        signals.saw_not_found = true;
    }
    if is_repairable_config_line(&lower) {
        signals.saw_repairable_config_error = true;
    }
    if is_non_config_failure_line(&lower) {
        signals.saw_non_config_failure = true;
    }
}

fn should_suggest_registry_repair(diagnostic: &str) -> bool {
    if diagnostic.trim().is_empty() {
        return true;
    }
    let lower = diagnostic.to_ascii_lowercase();
    if is_non_config_failure_line(&lower) {
        return false;
    }
    contains_structured_auth_phrase(&lower) || is_repairable_config_line(&lower)
}

/// Whether a Swift or Xcode resolution error is plausibly caused by missing or
/// stale registry authentication, so retrying `swift package-registry login`
/// could fix it.
///
/// When `allow_not_found_as_auth` is true (credentials exist or cached auth was
/// skipped), registry 404 / "not found" responses also qualify because private
/// registry packages mask unauthorized access as 404.
pub(crate) fn looks_like_auth_failure(error: &LpmError, allow_not_found_as_auth: bool) -> bool {
    let lower = error.to_string().to_ascii_lowercase();
    contains_structured_auth_phrase(&lower)
        || lower.contains("without output")
        || (allow_not_found_as_auth && contains_registry_not_found_phrase(&lower))
}

pub(crate) fn run_swift_resolve_with_force_cancelable(
    project_dir: &Path,
    force: bool,
    cancel: Option<&ProcessCancellation>,
) -> Result<(), LpmError> {
    if cancel.is_some_and(ProcessCancellation::is_cancelled) {
        return Err(LpmError::Swift(
            "swift package resolve was cancelled".into(),
        ));
    }
    if force {
        let mut command = swift_command();
        command.arg("package");
        paths::append_to(&mut command)?;
        command.arg("reset").current_dir(project_dir);
        let (status, diagnostic, _signals) =
            run_forwarding_output_with_diagnostics(command, cancel, "swift package reset")?;
        if !status.success() {
            let detail = if diagnostic.is_empty() {
                format!("Swift package reset failed ({status}) before the forced install")
            } else {
                format!(
                    "Swift package reset failed ({status}) before the forced install: {diagnostic}"
                )
            };
            return Err(LpmError::Swift(detail));
        }
    }
    if cancel.is_some_and(ProcessCancellation::is_cancelled) {
        return Err(LpmError::Swift(
            "swift package resolve was cancelled".into(),
        ));
    }
    let mut command = swift_command();
    command.arg("package");
    paths::append_to(&mut command)?;
    if force {
        command.arg("--disable-dependency-cache");
    }
    command.arg("resolve").current_dir(project_dir);
    let (status, diagnostic, signals) =
        run_forwarding_output_with_diagnostics(command, cancel, "swift package resolve")?;

    if !status.success() {
        let mut message = if diagnostic.is_empty() {
            format!("swift package resolve failed ({status}).")
        } else {
            format!("swift package resolve failed: {diagnostic}")
        };
        let lower_diag = diagnostic.to_ascii_lowercase();
        if signals.saw_auth_failure && !contains_structured_auth_phrase(&lower_diag) {
            message.push_str(" (registry authentication failed)");
        } else if signals.saw_not_found && !contains_registry_not_found_phrase(&lower_diag) {
            message.push_str(" (package not found on registry)");
        }
        let suggest_repair = !signals.saw_non_config_failure
            && (signals.saw_auth_failure
                || signals.saw_repairable_config_error
                || should_suggest_registry_repair(&diagnostic));
        if suggest_repair {
            message.push_str(
                "\nIf Registry configuration or the signing roots are stale or corrupt, repair them with `lpm swift-registry --force`.",
            );
        }
        return Err(LpmError::Swift(message));
    }

    Ok(())
}

#[derive(serde::Deserialize)]
struct ResolvedSwiftDependency {
    identity: Option<String>,
    url: Option<String>,
    version: Option<String>,
    #[serde(default)]
    dependencies: Vec<ResolvedSwiftDependency>,
}

pub fn validate_swift_dependency_graph(
    project_dir: &Path,
) -> Result<lpm_registry::ManagedInstallGraph, LpmError> {
    validate_swift_dependency_graph_with_program(project_dir, std::ffi::OsStr::new("swift"))
}

fn validate_swift_dependency_graph_with_program(
    project_dir: &Path,
    program: &std::ffi::OsStr,
) -> Result<lpm_registry::ManagedInstallGraph, LpmError> {
    let mut command = swift_command_for(program);
    command.arg("package");
    paths::append_to(&mut command)?;
    command
        .args(["show-dependencies", "--format", "json"])
        .current_dir(project_dir);
    let output = run_bounded_swift_output(command, "swift package show-dependencies")?;
    if !output.status.success() {
        return Err(LpmError::Swift(format!(
            "Swift dependency validation failed: {}. Check required products and dependency compatibility.",
            tool_diagnostic(&output.stderr),
        )));
    }
    let graph: ResolvedSwiftDependency = serde_json::from_slice(&output.stdout)
        .map_err(|error| LpmError::Swift(format!("Invalid Swift dependency graph: {error}")))?;
    resolved_swift_install_graph(&graph)
}

fn resolved_swift_install_graph(
    graph: &ResolvedSwiftDependency,
) -> Result<lpm_registry::ManagedInstallGraph, LpmError> {
    use lpm_registry::{ManagedInstallGraph, ManagedInstallNode};
    use std::collections::HashMap;
    let mut result = ManagedInstallGraph::default();
    let mut indices = HashMap::new();
    let mut pending: Vec<(&ResolvedSwiftDependency, Option<usize>)> = graph
        .dependencies
        .iter()
        .rev()
        .map(|node| (node, None))
        .collect();
    let mut visited = 0;
    while let Some((dependency, parent)) = pending.pop() {
        visited += 1;
        if visited > lpm_registry::MAX_MANAGED_POOL_INSTALL_NODES {
            return Err(LpmError::Swift(
                "Swift dependency graph exceeds 10000 nodes".into(),
            ));
        }
        let identity = dependency
            .identity
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| LpmError::Swift("Swift dependency has no identity".into()))?;
        let native_identity = (dependency.url == dependency.identity)
            .then(|| identity.strip_prefix("lpmdev."))
            .flatten();
        let name = if let Some(identifier) = native_identity {
            let (owner, name) = identifier
                .split_once('_')
                .ok_or_else(|| LpmError::Swift("Invalid LPM Swift dependency identity".into()))?;
            PackageName::parse(&format!("@lpm.dev/{owner}.{name}"))?.scoped()
        } else {
            format!("swift:{identity}")
        };
        let version = dependency
            .version
            .as_deref()
            .filter(|value| !value.is_empty());
        if native_identity.is_some() && version.is_none() {
            return Err(LpmError::Swift(
                "LPM Swift dependency has no resolved version".into(),
            ));
        }
        let version = version.unwrap_or("unspecified");
        if name.len() > 214 || version.len() > 128 {
            return Err(LpmError::Swift(
                "Swift dependency identity or version exceeds the accounting limit".into(),
            ));
        }
        let key = (name.clone(), version.to_owned(), dependency.url.clone());
        let index = *indices.entry(key).or_insert_with(|| {
            let index = result.nodes.len();
            result.nodes.push(ManagedInstallNode {
                name,
                version: version.into(),
                dependencies: Vec::new(),
            });
            index
        });
        let edges = if let Some(parent) = parent {
            &mut result.nodes[parent].dependencies
        } else {
            &mut result.roots
        };
        edges.push(index);
        pending.extend(
            dependency
                .dependencies
                .iter()
                .rev()
                .map(|node| (node, Some(index))),
        );
    }
    result.roots.sort_unstable();
    result.roots.dedup();
    for node in &mut result.nodes {
        node.dependencies.sort_unstable();
        node.dependencies.dedup();
    }
    Ok(result)
}

// ── Xcode Wrapper Package (Packages/LPMDependencies/) ──────────────────

/// Directory name for the LPM dependencies wrapper package.
pub const LPM_DEPS_PACKAGE_NAME: &str = "LPMDependencies";

/// Relative path from the project root to the wrapper package.
pub const LPM_DEPS_REL_PATH: &str = "Packages/LPMDependencies";

const LPM_DEPS_EXPORTS_HEADER: &str = "// Managed by lpm — do not edit manually.\n\
// Re-exports all LPM dependencies so they are importable from any target.\n";

/// Result of ensuring the wrapper package exists.
pub struct WrapperPackageResult {
    #[cfg(test)]
    pub created: bool,
    pub manifest_path: PathBuf,
}

/// Ensure the LPMDependencies wrapper package exists under `project_dir/Packages/LPMDependencies/`.
///
/// If it doesn't exist yet, scaffolds the directory structure with Package.swift and Exports.swift.
/// If it already exists, returns the existing manifest path.
#[cfg(test)]
pub fn ensure_wrapper_package(project_dir: &Path) -> Result<WrapperPackageResult, LpmError> {
    ensure_wrapper_package_with_hook(project_dir, None, || {})
}

pub(crate) fn ensure_wrapper_package_with_hook(
    project_dir: &Path,
    cancel: Option<&ProcessCancellation>,
    before_scaffold_writes: impl FnOnce(),
) -> Result<WrapperPackageResult, LpmError> {
    ensure_wrapper_package_with_hooks(project_dir, cancel, before_scaffold_writes, || {})
}

fn ensure_wrapper_package_with_hooks(
    project_dir: &Path,
    cancel: Option<&ProcessCancellation>,
    before_scaffold_writes: impl FnOnce(),
    before_manifest_write: impl FnOnce(),
) -> Result<WrapperPackageResult, LpmError> {
    // Tracks newly created scaffolding paths so if cancellation arrives after a
    // pre-write check (including after `cancel_and_wait` times out on a slow
    // volume), the worker still removes any files/dirs it created on unwind.
    struct WrapperCancelCleanup {
        armed: bool,
        created_files: Vec<PathBuf>,
        created_dirs: Vec<PathBuf>,
    }
    impl WrapperCancelCleanup {
        fn new() -> Self {
            Self {
                armed: true,
                created_files: Vec::new(),
                created_dirs: Vec::new(),
            }
        }
        fn disarm(&mut self) {
            self.armed = false;
        }
    }
    impl Drop for WrapperCancelCleanup {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            for file in self.created_files.iter().rev() {
                let _ = std::fs::remove_file(file);
            }
            for dir in self.created_dirs.iter().rev() {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }

    let check_cancel = || -> Result<(), LpmError> {
        if cancel.is_some_and(ProcessCancellation::is_cancelled) {
            return Err(LpmError::Swift(
                "Xcode wrapper scaffolding was cancelled".into(),
            ));
        }
        Ok(())
    };
    let mut cleanup = WrapperCancelCleanup::new();
    check_cancel()?;
    before_scaffold_writes();
    check_cancel()?;
    let packages_dir = project_dir.join("Packages");
    let packages_existed = packages_dir.exists();
    ensure_real_directory(&packages_dir, "Swift packages directory")?;
    if !packages_existed {
        cleanup.created_dirs.push(packages_dir.clone());
    }
    check_cancel()?;
    let pkg_dir = packages_dir.join(LPM_DEPS_PACKAGE_NAME);
    let pkg_dir_existed = pkg_dir.exists();
    ensure_real_directory(&pkg_dir, "LPMDependencies package directory")?;
    if !pkg_dir_existed {
        cleanup.created_dirs.push(pkg_dir.clone());
    }
    let manifest_path = pkg_dir.join("Package.swift");
    let sources_root = pkg_dir.join("Sources");
    check_cancel()?;
    let sources_root_existed = sources_root.exists();
    ensure_real_directory(&sources_root, "LPMDependencies sources directory")?;
    if !sources_root_existed {
        cleanup.created_dirs.push(sources_root.clone());
    }
    let sources_dir = sources_root.join(LPM_DEPS_PACKAGE_NAME);
    check_cancel()?;
    let sources_dir_existed = sources_dir.exists();
    ensure_real_directory(&sources_dir, "LPMDependencies module directory")?;
    if !sources_dir_existed {
        cleanup.created_dirs.push(sources_dir.clone());
    }
    let exports_path = sources_dir.join("Exports.swift");

    if manifest_path.exists() {
        validate_regular_single_link_file(&manifest_path, "LPMDependencies Package.swift")?;
        if exports_path.exists() {
            read_managed_text(&exports_path, "LPMDependencies Exports.swift")?;
        } else {
            check_cancel()?;
            write_managed_text(
                &exports_path,
                "LPMDependencies Exports.swift",
                LPM_DEPS_EXPORTS_HEADER,
            )?;
            cleanup.created_files.push(exports_path);
            check_cancel()?;
        }
        check_cancel()?;
        cleanup.disarm();
        return Ok(WrapperPackageResult {
            #[cfg(test)]
            created: false,
            manifest_path,
        });
    }

    // Write Package.swift
    // Note: the template uses multi-line arrays and avoids `targets:` inside product
    // declarations (like `targets: ["X"]`) to prevent `insert_into_dependencies_array`
    // from confusing inline `targets:` with the top-level `targets:` keyword.
    let manifest = r#"// swift-tools-version: 5.9
// Managed by lpm — do not edit manually.

import PackageDescription

let package = Package(
    name: "LPMDependencies",
    platforms: [.iOS(.v13), .macOS(.v10_15)],
    products: [
        .library(
            name: "LPMDependencies",
            targets: ["LPMDependencies"]
        ),
    ],
    dependencies: [],
    targets: [
        .target(
            name: "LPMDependencies",
            dependencies: []
        ),
    ]
)
"#;
    check_cancel()?;
    before_manifest_write();
    write_managed_text(&manifest_path, "LPMDependencies Package.swift", manifest)?;
    cleanup.created_files.push(manifest_path.clone());
    check_cancel()?;

    // Write Exports.swift — re-exports are added by add_wrapper_dependency()
    write_managed_text(
        &exports_path,
        "LPMDependencies Exports.swift",
        LPM_DEPS_EXPORTS_HEADER,
    )?;
    cleanup.created_files.push(exports_path);
    check_cancel()?;
    cleanup.disarm();

    Ok(WrapperPackageResult {
        #[cfg(test)]
        created: true,
        manifest_path,
    })
}

pub(crate) fn reconcile_wrapper_platforms(
    manifest_path: &Path,
    platforms: &std::collections::BTreeMap<String, String>,
) -> Result<(), LpmError> {
    if platforms.is_empty() {
        return Ok(());
    }
    let content = read_managed_text(manifest_path, "LPMDependencies Package.swift")?;
    let (open, close) = find_package_call(&content)
        .ok_or_else(|| LpmError::Swift("Missing wrapper Package declaration".into()))?;
    let array = find_direct_argument_array(&content, open, close, "platforms")
        .ok_or_else(|| LpmError::Swift("Missing managed wrapper platforms array".into()))?;
    let mut merged = platforms.clone();
    for call in direct_calls_in_array(&content, array) {
        let name = content[call.start + 1..call.open].trim();
        let value = content[call.open + 1..call.close].trim();
        let version = if let Some(builtin) = value.strip_prefix(".v") {
            builtin.replace('_', ".")
        } else {
            value.trim_matches('"').to_owned()
        };
        let parsed = crate::xcode_project::deployment_version(&version).ok_or_else(|| {
            LpmError::Swift("Cannot update a nonliteral wrapper deployment target".into())
        })?;
        let entry = merged
            .entry(name.to_owned())
            .or_insert_with(|| version.clone());
        if Some(parsed) > crate::xcode_project::deployment_version(entry) {
            *entry = version;
        }
    }
    let values = merged
        .iter()
        .map(|(name, version)| format!(".{name}(\"{version}\")"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut updated = content.clone();
    updated.replace_range(array.open + 1..array.close, &values);
    if updated != content {
        write_managed_text(manifest_path, "LPMDependencies Package.swift", &updated)?;
    }
    Ok(())
}

/// Add an SE-0292 registry dependency to the LPMDependencies wrapper Package.swift.
///
/// Uses `None` as the `before_keyword` for the top-level dependencies array because
/// the wrapper template has inline `targets:` inside `.library(targets: [...])` which
/// would confuse the `Some("targets:")` search. Since the wrapper Package.swift is
/// generated by us, the first `dependencies:` array IS the top-level one.
#[cfg(test)]
fn add_wrapper_dependency(
    manifest_path: &Path,
    se0292_id: &str,
    version: &str,
    product_name: &str,
) -> Result<ManifestEdit, LpmError> {
    let modules = vec![product_name.to_string()];
    reconcile_wrapper_dependencies(
        manifest_path,
        &[RegistryDependency {
            se0292_id,
            requirement: SwiftRequirement::UpToNextMajor(version.to_string()),
            product_name,
            module_names: &modules,
        }],
    )
    .map(|mut edits| edits.remove(0))
}

pub fn reconcile_wrapper_dependencies(
    manifest_path: &Path,
    dependencies: &[RegistryDependency<'_>],
) -> Result<Vec<ManifestEdit>, LpmError> {
    for dependency in dependencies {
        for module_name in dependency.module_names {
            validate_swift_module_name(module_name)?;
        }
    }
    let exports_path = manifest_path
        .parent()
        .ok_or_else(|| LpmError::Internal("wrapper manifest has no parent directory".into()))?
        .join("Sources")
        .join(LPM_DEPS_PACKAGE_NAME)
        .join("Exports.swift");
    let mut exports = read_managed_text(&exports_path, "LPMDependencies Exports.swift")?;
    let original_exports = exports.clone();
    let mut edits =
        reconcile_registry_dependencies(manifest_path, LPM_DEPS_PACKAGE_NAME, dependencies)?;
    let mut existing_lines: std::collections::HashSet<String> =
        exports.lines().map(|line| line.trim().to_owned()).collect();
    for (dependency, edit) in dependencies.iter().zip(&mut edits) {
        for module_name in dependency.module_names {
            let import_line = format!(
                "@_exported import {module_name} // lpm:{}",
                dependency.se0292_id
            );
            if existing_lines.insert(import_line.clone()) {
                exports.reserve(import_line.len() + 1);
                exports.push_str(&import_line);
                exports.push('\n');
                edit.already_exists = false;
            }
        }
    }
    if exports != original_exports {
        replace_managed_text(
            &exports_path,
            "LPMDependencies Exports.swift",
            &original_exports,
            &exports,
        )?;
    }
    Ok(edits)
}

pub fn remove_wrapper_dependencies(
    manifest_path: &Path,
    se0292_ids: &[String],
) -> Result<Vec<ManifestRemoval>, LpmError> {
    use std::collections::HashSet;

    let exports_path = manifest_path
        .parent()
        .ok_or_else(|| LpmError::Internal("wrapper manifest has no parent directory".into()))?
        .join("Sources")
        .join(LPM_DEPS_PACKAGE_NAME)
        .join("Exports.swift");
    let exports = match exports_path.symlink_metadata() {
        Ok(_) => Some(read_managed_text(
            &exports_path,
            "LPMDependencies Exports.swift",
        )?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(LpmError::Io(std::io::Error::new(
                error.kind(),
                format!("failed to inspect LPMDependencies Exports.swift: {error}"),
            )));
        }
    };
    let removals = remove_registry_dependencies(manifest_path, se0292_ids)?;
    if let Some(exports) = exports {
        let removed_ids: HashSet<&str> = se0292_ids.iter().map(String::as_str).collect();
        let legacy_products: HashSet<&str> = removals
            .iter()
            .flat_map(|removal| removal.product_names.iter().map(String::as_str))
            .collect();
        let mut updated = String::with_capacity(exports.len());
        for line in exports.lines() {
            let tagged = line
                .trim_end()
                .rsplit_once("// lpm:")
                .is_some_and(|(_, id)| removed_ids.contains(id));
            let legacy = !legacy_products.is_empty()
                && line
                    .trim()
                    .strip_prefix("@_exported import ")
                    .is_some_and(|product| legacy_products.contains(product));
            if !tagged && !legacy {
                updated.push_str(line);
                updated.push('\n');
            }
        }
        if updated != exports {
            replace_managed_text(
                &exports_path,
                "LPMDependencies Exports.swift",
                &exports,
                &updated,
            )?;
        }
    }
    Ok(removals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn swift_package_commands_place_config_and_security_paths_before_subcommand() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let _home = swiftpm_home(directory.path());
        let program = directory.path().join("swift-strict-order");
        std::fs::write(
            &program,
            r#"#!/bin/sh
if [ "$1" != "package" ]; then
  echo "expected 'package' first, got: $*" >&2
  exit 2
fi
shift
seen_config=0
seen_security=0
while [ $# -gt 0 ]; do
  case "$1" in
    --config-path) seen_config=1; shift 2 ;;
    --security-path) seen_security=1; shift 2 ;;
    dump-package)
      if [ "$seen_config" -ne 1 ] || [ "$seen_security" -ne 1 ]; then
        echo "error: Unknown option '--config-path' after dump-package" >&2
        exit 64
      fi
      echo '{"targets":[{"name":"App","type":"executable"}]}'
      exit 0
      ;;
    show-dependencies)
      if [ "$seen_config" -ne 1 ] || [ "$seen_security" -ne 1 ]; then
        echo "error: Unknown option '--config-path' after show-dependencies" >&2
        exit 64
      fi
      echo '{"identity":"app","dependencies":[]}'
      exit 0
      ;;
    *)
      echo "unexpected argument before subcommand: $1 ($*)" >&2
      exit 3
      ;;
  esac
done
exit 4
"#,
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();

        let targets = spm_targets_with_program(directory.path(), program.as_os_str())
            .expect("dump-package must place --config-path and --security-path before subcommand");
        assert_eq!(targets, vec!["App".to_string()]);

        let _graph = validate_swift_dependency_graph_with_program(
            directory.path(),
            program.as_os_str(),
        )
        .expect("show-dependencies must place --config-path and --security-path before subcommand");
    }

    #[test]
    fn target_dependency_insert_places_dependencies_before_swift_settings() {
        let input = r#"// swift-tools-version: 6.4
import PackageDescription

let package = Package(
    name: "sw",
    dependencies: [
        .package(id: "lpmdev.acme_logger", from: "1.0.0"),
    ],
    targets: [
        .executableTarget(
            name: "sw",
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
    ]
)
"#;
        let updated = insert_into_target_deps(
            input,
            "sw",
            ".product(name: \"Logger\", package: \"lpmdev.acme_logger\")",
        )
        .expect("insert into Swift 6.4 executableTarget");
        let target_start = updated.find(".executableTarget(").unwrap();
        let target_body = &updated[target_start..];
        let deps_pos = target_body
            .find("dependencies:")
            .expect("dependencies inserted");
        let settings_pos = target_body
            .find("swiftSettings:")
            .expect("swiftSettings preserved");
        assert!(
            deps_pos < settings_pos,
            "dependencies: must be inserted before swiftSettings: in Swift Package.swift:\n{updated}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_dump_package_says_how_swift_ended() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let _home = swiftpm_home(directory.path());
        let program = directory.path().join("swift-fails");
        std::fs::write(
            &program,
            "#!/bin/sh\necho 'error: invalid manifest' >&2\nexit 3\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();

        let error = spm_targets_with_program(directory.path(), program.as_os_str())
            .unwrap_err()
            .to_string();

        assert!(
            error.contains(
                "swift package dump-package failed: exit status: 3: error: invalid manifest"
            ),
            "{error}"
        );
    }

    /// Holds HOME at `directory` while a test runs `swift`, whose SwiftPM
    /// paths come from HOME, which other tests change.
    #[cfg(unix)]
    fn swiftpm_home(directory: &Path) -> crate::test_env::ScopedEnv {
        crate::test_env::ScopedEnv::update([
            ("HOME", Some(directory.as_os_str().to_owned())),
            ("XDG_CONFIG_HOME", None),
        ])
    }

    #[cfg(unix)]
    fn failing_swift(directory: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;

        let program = directory.join("swift-fails");
        std::fs::write(
            &program,
            "#!/bin/sh\necho 'error: failed to clone https://x-access-token:SWIFT-SECRET@github.com/org/repo.git?token=QUERY-SECRET' >&2\nprintf 'error: failed to clone https://x-access-token:\\033[31mCOLORED-SECRET\\033[0m@github.com/org/colored.git\\n' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        program
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_dump_package_leaves_out_url_credentials_swift_printed() {
        let directory = tempfile::tempdir().unwrap();
        let _home = swiftpm_home(directory.path());
        let program = failing_swift(directory.path());

        let error = spm_targets_with_program(directory.path(), program.as_os_str()).unwrap_err();

        let message = error.to_string();
        assert_eq!(error.error_code(), "swift");
        assert!(message.contains("github.com/org/repo.git"), "{message}");
        assert!(message.contains("github.com/org/colored.git"), "{message}");
        assert!(
            !message.contains("SWIFT-SECRET")
                && !message.contains("QUERY-SECRET")
                && !message.contains("COLORED-SECRET"),
            "{message}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_dependency_validation_leaves_out_url_credentials_swift_printed() {
        let directory = tempfile::tempdir().unwrap();
        let _home = swiftpm_home(directory.path());
        let program = failing_swift(directory.path());

        let error =
            validate_swift_dependency_graph_with_program(directory.path(), program.as_os_str())
                .unwrap_err();

        let message = error.to_string();
        assert_eq!(error.error_code(), "swift");
        assert!(message.contains("github.com/org/repo.git"), "{message}");
        assert!(message.contains("github.com/org/colored.git"), "{message}");
        assert!(
            !message.contains("SWIFT-SECRET")
                && !message.contains("QUERY-SECRET")
                && !message.contains("COLORED-SECRET"),
            "{message}"
        );
    }

    #[test]
    fn swift_environment_scrub_covers_the_shared_baseline_and_its_own_credentials() {
        for key in [
            "NODE_OPTIONS",
            "BASH_ENV",
            "PYTHONPATH",
            "DEPLOY_KEY",
            "AWS_ACCESS_KEY_ID",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "CI_JOB_JWT_V2",
            "DYLD_ANY_HOOK",
            "REGISTRY_CREDENTIAL",
            "npm_token",
        ] {
            assert!(
                sensitive_swift_environment_key(std::ffi::OsStr::new(key)),
                "{key} must be removed"
            );
        }
        for key in [
            "PATH",
            "HOME",
            "DEVELOPER_DIR",
            "SWIFTPM_CACHE",
            "GIT_SSH_COMMAND",
        ] {
            assert!(
                !sensitive_swift_environment_key(std::ffi::OsStr::new(key)),
                "{key} must be kept"
            );
        }
    }

    #[test]
    fn native_install_graph_merges_a_diamond_and_preserves_git_bridges() {
        let child = serde_json::json!({"identity":"lpmdev.other_child", "url":"lpmdev.other_child", "version":"1.0.0", "dependencies":[]});
        let graph: ResolvedSwiftDependency = serde_json::from_value(serde_json::json!({"dependencies":[
            {"identity":"lpmdev.owner_root", "url":"lpmdev.owner_root", "version":"1.0.0", "dependencies":[child.clone(), {"identity":"bridge", "url":"https://example.com/bridge.git", "version":"1.0.0", "dependencies":[child]}]}
        ]})).unwrap();
        let result = resolved_swift_install_graph(&graph).unwrap();
        assert_eq!(result.nodes.len(), 3);
        assert_eq!(result.roots, vec![0]);
        assert_eq!(result.nodes[0].dependencies, vec![1, 2]);
        assert_eq!(result.nodes[2].dependencies, vec![1]);
        assert_eq!(result.nodes[2].name, "swift:bridge");
    }

    #[test]
    fn wrapper_platform_updates_keep_higher_existing_requirements() {
        let dir = tempfile::tempdir().unwrap();
        let wrapper = ensure_wrapper_package(dir.path()).unwrap();
        let first = std::collections::BTreeMap::from([
            ("macOS".into(), "14.0".into()),
            ("iOS".into(), "17.0".into()),
        ]);
        reconcile_wrapper_platforms(&wrapper.manifest_path, &first).unwrap();
        let second = std::collections::BTreeMap::from([("macOS".into(), "13.0".into())]);
        reconcile_wrapper_platforms(&wrapper.manifest_path, &second).unwrap();
        let contents = std::fs::read_to_string(wrapper.manifest_path).unwrap();
        assert!(contents.contains(".macOS(\"14.0\")"), "{contents}");
        assert!(contents.contains(".iOS(\"17.0\")"), "{contents}");
    }

    #[test]
    fn test_lpm_to_se0292_id() {
        let name = PackageName::parse("@lpm.dev/acme.swift-logger").unwrap();
        assert_eq!(lpm_to_se0292_id(&name), "lpmdev.acme_swift-logger");

        let name2 = PackageName::parse("@lpm.dev/neo.haptic").unwrap();
        assert_eq!(lpm_to_se0292_id(&name2), "lpmdev.neo_haptic");
    }

    /// C1 regression: `(owner=foo-bar, name=baz)` and `(owner=foo, name=bar-baz)`
    /// used to flatten to the same SE-0292 identifier under the old hyphen
    /// separator, allowing cross-tenant impersonation. With the underscore
    /// separator the two pairs MUST produce distinct identifiers — the
    /// LPM grammar forbids `_` in owner and name (enforced server-side via
    /// CHECK constraints), so the boundary between owner and name in
    /// `lpmdev.<owner>_<name>` is structurally unambiguous.
    #[test]
    fn lpm_to_se0292_id_disambiguates_hyphenated_pairs() {
        let a = PackageName {
            owner: "foo-bar".into(),
            name: "baz".into(),
        };
        let b = PackageName {
            owner: "foo".into(),
            name: "bar-baz".into(),
        };
        assert_eq!(lpm_to_se0292_id(&a), "lpmdev.foo-bar_baz");
        assert_eq!(lpm_to_se0292_id(&b), "lpmdev.foo_bar-baz");
        assert_ne!(lpm_to_se0292_id(&a), lpm_to_se0292_id(&b));
    }

    #[test]
    fn test_add_dependency_to_existing() {
        let input = r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyApp",
    platforms: [.macOS(.v12)],
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.60.0"),
    ],
    targets: [
        .target(name: "MyApp", dependencies: [
            .product(name: "NIOCore", package: "swift-nio"),
        ]),
    ]
)
"#;

        let _result = add_registry_dependency(
            Path::new("/tmp/test-manifest.swift"),
            "lpmdev.acme_swift-logger",
            "1.0.0",
            "Logger",
            "MyApp",
        );

        // Can't test file I/O in unit test, so test the internal functions
        let content = insert_into_dependencies_array(
            input,
            ".package(id: \"lpmdev.acme_swift-logger\", from: \"1.0.0\")",
            Some("targets:"),
        )
        .unwrap();

        assert!(content.contains("lpmdev.acme_swift-logger"));
        assert!(content.contains(".package(url:")); // existing dep preserved

        let content = insert_into_target_deps(
            &content,
            "MyApp",
            ".product(name: \"Logger\", package: \"lpmdev.acme_swift-logger\")",
        )
        .unwrap();

        assert!(content.contains("product(name: \"Logger\""));
        assert!(content.contains("product(name: \"NIOCore\"")); // existing preserved
    }

    #[test]
    fn test_add_dependency_to_empty() {
        let input = r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyApp",
    dependencies: [],
    targets: [
        .target(name: "MyApp", dependencies: []),
    ]
)
"#;

        let content = insert_into_dependencies_array(
            input,
            ".package(id: \"lpmdev.acme_logger\", from: \"1.0.0\")",
            Some("targets:"),
        )
        .unwrap();

        assert!(content.contains("lpmdev.acme_logger"));

        let content = insert_into_target_deps(
            &content,
            "MyApp",
            ".product(name: \"Logger\", package: \"lpmdev.acme_logger\")",
        )
        .unwrap();

        assert!(content.contains("product(name: \"Logger\""));
    }

    #[test]
    fn test_find_matching_bracket() {
        let content = "dependencies: [\n    .package(url: \"test\"),\n]";
        let open = content.find('[').unwrap();
        let close = find_matching_bracket(content, open).unwrap();
        assert_eq!(&content[close..close + 1], "]");
    }

    // === before_keyword — inserts dependencies array when missing ===
    #[test]
    fn inserts_top_level_dependencies_array_before_targets_when_missing() {
        // Package.swift where there's NO top-level `dependencies:` before `targets:`,
        // but a target has `dependencies:`.
        let input = r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyApp",
    targets: [
        .target(name: "MyApp", dependencies: [
            .product(name: "NIOCore", package: "swift-nio"),
        ]),
    ]
)
"#;
        // Should insert a new top-level dependencies array before `targets:`.
        let result = insert_into_dependencies_array(
            input,
            ".package(id: \"lpmdev.acme_logger\", from: \"1.0.0\")",
            Some("targets:"),
        );
        assert!(
            result.is_ok(),
            "Should insert dependencies array when missing. Error: {:?}",
            result.err()
        );
        let content = result.unwrap();
        assert!(
            content.contains("dependencies: ["),
            "Should contain a new dependencies array"
        );
        assert!(
            content.contains("lpmdev.acme_logger"),
            "Should contain the new dependency"
        );
        // The new dependencies array should appear before targets:
        let deps_pos = content.find("dependencies: [").unwrap();
        let targets_pos = content.find("targets:").unwrap();
        assert!(
            deps_pos < targets_pos,
            "dependencies should appear before targets"
        );
    }

    #[test]
    fn add_registry_dependency_inserts_top_level_dependencies_array_when_missing() {
        // Verify that add_registry_dependency inserts a top-level dependencies array
        // when one doesn't exist (e.g., Swift 6.3 `swift package init` output).
        let input = r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyApp",
    targets: [
        .target(name: "MyApp", dependencies: [
            .product(name: "NIOCore", package: "swift-nio"),
        ]),
    ]
)
"#;
        let tmp = std::env::temp_dir().join("swift_manifest_missing_dependencies.swift");
        std::fs::write(&tmp, input).unwrap();

        let result =
            add_registry_dependency(&tmp, "lpmdev.acme_logger", "1.0.0", "Logger", "MyApp");

        let content = std::fs::read_to_string(&tmp).unwrap_or_default();
        std::fs::remove_file(&tmp).ok();

        assert!(
            result.is_ok(),
            "Should succeed by inserting dependencies array. Error: {:?}",
            result.err()
        );
        assert!(
            content.contains("lpmdev.acme_logger"),
            "Package.swift should contain the new dependency"
        );
    }

    // === escaped quotes break bracket matcher ===
    #[test]
    fn find_matching_bracket_ignores_escaped_brackets_inside_strings() {
        let content = "dependencies: [\n    .package(url: \"test\\\"]\"),\n]";
        let open = content.find('[').unwrap();
        let close = find_matching_bracket(content, open);
        assert!(
            close.is_some(),
            "Bracket matcher should handle escaped quotes in strings"
        );
        let close = close.unwrap();
        assert_eq!(
            close,
            content.rfind(']').unwrap(),
            "Should find the actual closing bracket, not the one inside the string. Found pos {} but expected {}",
            close,
            content.rfind(']').unwrap()
        );
    }

    // === comments break bracket matcher ===
    #[test]
    fn find_matching_bracket_ignores_line_comment_brackets() {
        let content = "dependencies: [\n    // removed: ]\n    .package(url: \"https://example.com/repo.git\", from: \"1.0.0\"),\n]";
        let open = content.find('[').unwrap();
        let close = find_matching_bracket(content, open);
        assert!(
            close.is_some(),
            "Bracket matcher should skip brackets inside // comments"
        );
        let close = close.unwrap();
        assert_eq!(
            close,
            content.rfind(']').unwrap(),
            "Should find the actual closing bracket, not the one in the comment"
        );
    }

    #[test]
    fn find_matching_bracket_ignores_block_comment_brackets() {
        let content = "dependencies: [\n    /* removed: ] */\n    .package(url: \"https://example.com/repo.git\", from: \"1.0.0\"),\n]";
        let open = content.find('[').unwrap();
        let close = find_matching_bracket(content, open);
        assert!(
            close.is_some(),
            "Bracket matcher should skip /* */ comments"
        );
        let close = close.unwrap();
        assert_eq!(close, content.rfind(']').unwrap());
    }

    // === wrong target modified when target lacks dependencies ===
    #[test]
    fn target_dependency_insert_does_not_modify_following_target_when_array_missing() {
        let input = r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyApp",
    dependencies: [
        .package(id: "lpmdev.acme_logger", from: "1.0.0"),
    ],
    targets: [
        .target(
            name: "FirstTarget",
            path: "Sources/First"
        ),
        .target(
            name: "SecondTarget",
            dependencies: [
                .product(name: "Existing", package: "some-pkg"),
            ]
        ),
    ]
)
"#;
        let result = insert_into_target_deps(
            input,
            "FirstTarget",
            ".product(name: \"Logger\", package: \"lpmdev.acme_logger\")",
        );

        match &result {
            Ok(content) => {
                // SecondTarget's deps section should be unchanged.
                let second_target_pos = content.find("name: \"SecondTarget\"").unwrap();
                let second_deps_start = content[second_target_pos..].find("dependencies:").unwrap();
                let section_end = (second_target_pos + second_deps_start + 200).min(content.len());
                let second_deps_section =
                    &content[second_target_pos + second_deps_start..section_end];
                assert!(
                    !second_deps_section.contains("Logger"),
                    "Should NOT insert into SecondTarget's dependencies. Got:\n{}",
                    content
                );
                // FirstTarget should have the new dependency
                let first_target_pos = content.find("name: \"FirstTarget\"").unwrap();
                let first_section_end = content.find("name: \"SecondTarget\"").unwrap();
                let first_section = &content[first_target_pos..first_section_end];
                assert!(
                    first_section.contains("Logger"),
                    "Should insert into FirstTarget. Got:\n{}",
                    content
                );
            }
            Err(_) => {
                // An error is acceptable if it correctly detects FirstTarget has no deps.
            }
        }
    }

    // === no validation of version/product_name ===
    #[test]
    fn add_registry_dependency_rejects_product_name_with_quotes() {
        let input = r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyApp",
    dependencies: [],
    targets: [
        .target(name: "MyApp", dependencies: []),
    ]
)
"#;
        let tmp = std::env::temp_dir().join("swift_manifest_invalid_product_name.swift");
        std::fs::write(&tmp, input).unwrap();

        let result = add_registry_dependency(
            &tmp,
            "lpmdev.acme_logger",
            "1.0.0",
            r#"Evil", package: "hack"#,
            "MyApp",
        );

        std::fs::remove_file(&tmp).ok();

        assert!(
            result.is_err(),
            "Should reject product_name containing quotes"
        );
    }

    #[test]
    fn add_registry_dependency_rejects_version_with_quotes() {
        let input = r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyApp",
    dependencies: [],
    targets: [
        .target(name: "MyApp", dependencies: []),
    ]
)
"#;
        let tmp = std::env::temp_dir().join("swift_manifest_invalid_version.swift");
        std::fs::write(&tmp, input).unwrap();

        let result = add_registry_dependency(
            &tmp,
            "lpmdev.acme_logger",
            "1.0.0\"), .package(url: \"evil",
            "Logger",
            "MyApp",
        );

        std::fs::remove_file(&tmp).ok();

        assert!(result.is_err(), "Should reject version containing quotes");
    }

    // === indent assumes 4-space ===
    #[test]
    fn insert_into_dependencies_array_preserves_two_space_indent() {
        let input = "// swift-tools-version: 5.9\nimport PackageDescription\n\nlet package = Package(\n  name: \"MyApp\",\n  dependencies: [],\n  targets: [\n    .target(name: \"MyApp\", dependencies: []),\n  ]\n)\n";

        let content = insert_into_dependencies_array(
            input,
            ".package(id: \"lpmdev.acme_logger\", from: \"1.0.0\")",
            Some("targets:"),
        )
        .unwrap();

        let lines: Vec<&str> = content.lines().collect();
        let deps_line_idx = lines
            .iter()
            .position(|l| l.contains("dependencies: ["))
            .expect("Should find dependencies line");
        let close_bracket_line = lines[deps_line_idx + 1..deps_line_idx + 5]
            .iter()
            .find(|l| l.trim() == "]" || l.trim() == "],")
            .expect("Should find a closing bracket line near dependencies");
        let close_indent = close_bracket_line.len() - close_bracket_line.trim_start().len();
        assert_eq!(
            close_indent, 2,
            "Closing bracket should be indented 2 spaces to match `dependencies:`. Got line: {:?}\nFull:\n{}",
            close_bracket_line, content
        );
    }

    #[test]
    fn insert_into_dependencies_array_preserves_tab_indent() {
        let input = "// swift-tools-version: 5.9\nimport PackageDescription\n\nlet package = Package(\n\tname: \"MyApp\",\n\tdependencies: [],\n\ttargets: [\n\t\t.target(name: \"MyApp\", dependencies: []),\n\t]\n)\n";

        let content = insert_into_dependencies_array(
            input,
            ".package(id: \"lpmdev.acme_logger\", from: \"1.0.0\")",
            Some("targets:"),
        )
        .unwrap();

        let lines: Vec<&str> = content.lines().collect();
        let deps_line_idx = lines
            .iter()
            .position(|l| l.contains("dependencies: ["))
            .expect("Should find dependencies line");
        let close_bracket_line = lines[deps_line_idx + 1..deps_line_idx + 5]
            .iter()
            .find(|l| l.trim() == "]" || l.trim() == "],")
            .expect("Should find a closing bracket line near dependencies");
        assert!(
            close_bracket_line.starts_with('\t'),
            "Closing bracket should use tab indent, not spaces. Line: {:?}\nFull:\n{}",
            close_bracket_line,
            content
        );
    }

    // === validate_manifest_value unit tests ===
    #[test]
    fn test_validate_manifest_value_rejects_dangerous_chars() {
        assert!(validate_manifest_value("valid-name", "test").is_ok());
        assert!(validate_manifest_value("1.0.0", "test").is_ok());
        assert!(validate_manifest_value("MyLib", "test").is_ok());

        assert!(validate_manifest_value("has\"quote", "test").is_err());
        assert!(validate_manifest_value("has)paren", "test").is_err());
        assert!(validate_manifest_value("has(paren", "test").is_err());
        assert!(validate_manifest_value("has\nnewline", "test").is_err());
        assert!(validate_manifest_value("has\\backslash", "test").is_err());
    }

    // === verify insert creates deps array in target ===
    #[test]
    fn registry_dependencies_preserve_inline_package_arguments() {
        let entry = ".package(id: \"lpmdev.acme_logger\", from: \"1.0.0\")";
        for dependencies in [
            "",
            "dependencies: [.package(url: \"https://example.com/a\", from: \"1.0.0\")], ",
            "dependencies: [.package(url: \"https://example.com/a\", from: \"1.0.0\"),], ",
        ] {
            let input = format!(
                "import PackageDescription\nlet package = Package(name: \"App\", {dependencies}targets: [.target(name: \"App\")])\n"
            );
            let output = insert_into_dependencies_array(&input, entry, Some("targets:")).unwrap();
            assert_eq!(
                output.matches("let package = Package(").count(),
                1,
                "{output}"
            );
            let array = find_package_argument_array(&output, "dependencies")
                .unwrap_or_else(|| panic!("Package dependencies are missing: {output}"));
            let calls = direct_calls_in_array(&output, array);
            assert_eq!(
                calls.len(),
                if dependencies.is_empty() { 1 } else { 2 },
                "{output}"
            );
            assert!(
                output[..array.open].contains("let package = Package(name: \"App\","),
                "{output}"
            );
            assert!(
                output.contains("targets: [.target(name: \"App\")]"),
                "{output}"
            );
        }
    }

    #[test]
    fn insert_into_target_deps_creates_dependencies_array_when_target_lacks_one() {
        let input = r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyApp",
    dependencies: [
        .package(id: "lpmdev.acme_logger", from: "1.0.0"),
    ],
    targets: [
        .target(
            name: "OnlyTarget",
            path: "Sources/Only"
        ),
    ]
)
"#;
        let result = insert_into_target_deps(
            input,
            "OnlyTarget",
            ".product(name: \"Logger\", package: \"lpmdev.acme_logger\")",
        );
        assert!(
            result.is_ok(),
            "Should succeed by inserting a dependencies array. Error: {:?}",
            result.err()
        );
        let content = result.unwrap();
        assert!(
            content.contains("Logger"),
            "Should contain the new dependency"
        );
        assert!(
            content.contains("dependencies:"),
            "Should have a dependencies array"
        );
    }

    // === Additional bracket/paren matcher tests ===
    #[test]
    fn test_find_matching_paren() {
        let content = ".target(name: \"X\", path: \"Y\")";
        let open = content.find('(').unwrap();
        let close = find_matching_paren(content, open).unwrap();
        assert_eq!(&content[close..close + 1], ")");
    }

    #[test]
    fn test_find_matching_paren_with_nested() {
        let content = ".target(name: \"X\", dependencies: [.product(name: \"Y\", package: \"Z\")])";
        let open = content.find('(').unwrap();
        let close = find_matching_paren(content, open).unwrap();
        assert_eq!(close, content.len() - 1);
    }

    // === Swift 6.3 — no top-level dependencies array ===
    #[test]
    fn test_swift63_no_dependencies_array() {
        // Swift 6.3's `swift package init` generates Package.swift without a dependencies array
        let input = r#"// swift-tools-version: 6.3
import PackageDescription

let package = Package(
    name: "SwiftLPMTest",
    targets: [
        .executableTarget(
            name: "SwiftLPMTest"
        ),
        .testTarget(
            name: "SwiftLPMTestTests",
            dependencies: ["SwiftLPMTest"]
        ),
    ],
    swiftLanguageModes: [.v6]
)
"#;
        let tmp = std::env::temp_dir().join("test_swift63.swift");
        std::fs::write(&tmp, input).unwrap();

        let result =
            add_registry_dependency(&tmp, "lpmdev.swiftd_hue", "1.0.2", "Hue", "SwiftLPMTest");

        let content = std::fs::read_to_string(&tmp).unwrap_or_default();
        std::fs::remove_file(&tmp).ok();

        assert!(
            result.is_ok(),
            "Should handle Swift 6.3 manifest without dependencies array. Error: {:?}",
            result.err()
        );
        assert!(
            content.contains("dependencies: ["),
            "Should have inserted a top-level dependencies array"
        );
        assert!(
            content.contains("lpmdev.swiftd_hue"),
            "Should contain the package dependency"
        );
        assert!(
            content.contains("product(name: \"Hue\""),
            "Should contain the product dependency in the target"
        );
        // Verify order: dependencies before targets
        let deps_pos = content.find("dependencies: [").unwrap();
        let targets_pos = content.find("targets:").unwrap();
        assert!(
            deps_pos < targets_pos,
            "dependencies should appear before targets in output"
        );
    }

    // === Wrapper package tests ===
    #[test]
    fn test_ensure_wrapper_package_creates_scaffold() {
        let tmp = tempfile::TempDir::new().unwrap();
        let result = ensure_wrapper_package(tmp.path()).unwrap();

        assert!(result.created);
        assert!(result.manifest_path.exists());
        let manifest = std::fs::read_to_string(&result.manifest_path).unwrap();
        assert!(manifest.contains("name: \"LPMDependencies\""));
        assert!(manifest.contains("dependencies: []"));

        let exports = tmp
            .path()
            .join("Packages/LPMDependencies/Sources/LPMDependencies/Exports.swift");
        assert!(exports.exists());
    }

    #[test]
    fn test_ensure_wrapper_package_idempotent() {
        let tmp = tempfile::TempDir::new().unwrap();
        let first = ensure_wrapper_package(tmp.path()).unwrap();
        assert!(first.created);

        let second = ensure_wrapper_package(tmp.path()).unwrap();
        assert!(!second.created);
        assert_eq!(first.manifest_path, second.manifest_path);
    }

    #[test]
    fn test_add_wrapper_dependency() {
        let tmp = tempfile::TempDir::new().unwrap();
        let wrapper = ensure_wrapper_package(tmp.path()).unwrap();

        let edit =
            add_wrapper_dependency(&wrapper.manifest_path, "lpmdev.swiftd_hue", "1.0.2", "Hue")
                .unwrap();
        assert!(!edit.already_exists);

        let content = std::fs::read_to_string(&wrapper.manifest_path).unwrap();
        assert!(content.contains("lpmdev.swiftd_hue"));
        assert!(content.contains("product(name: \"Hue\""));

        // Verify @_exported import was added to Exports.swift
        let exports_path = tmp
            .path()
            .join("Packages/LPMDependencies/Sources/LPMDependencies/Exports.swift");
        let exports = std::fs::read_to_string(exports_path).unwrap();
        assert!(
            exports.contains("@_exported import Hue"),
            "Exports.swift should contain @_exported import Hue, got: {exports}"
        );
    }

    #[test]
    fn test_add_wrapper_dependency_idempotent() {
        let tmp = tempfile::TempDir::new().unwrap();
        let wrapper = ensure_wrapper_package(tmp.path()).unwrap();

        let first =
            add_wrapper_dependency(&wrapper.manifest_path, "lpmdev.swiftd_hue", "1.0.2", "Hue")
                .unwrap();
        assert!(!first.already_exists);

        let second =
            add_wrapper_dependency(&wrapper.manifest_path, "lpmdev.swiftd_hue", "1.0.2", "Hue")
                .unwrap();
        assert!(second.already_exists);

        // Verify @_exported import appears only once
        let exports_path = tmp
            .path()
            .join("Packages/LPMDependencies/Sources/LPMDependencies/Exports.swift");
        let exports = std::fs::read_to_string(exports_path).unwrap();
        let count = exports.matches("@_exported import Hue").count();
        assert_eq!(count, 1, "should have exactly one @_exported import Hue");
    }

    #[test]
    fn test_add_wrapper_multiple_deps() {
        let tmp = tempfile::TempDir::new().unwrap();
        let wrapper = ensure_wrapper_package(tmp.path()).unwrap();

        add_wrapper_dependency(&wrapper.manifest_path, "lpmdev.swiftd_hue", "1.0.2", "Hue")
            .unwrap();
        add_wrapper_dependency(
            &wrapper.manifest_path,
            "lpmdev.swiftd_haptic",
            "1.0.0",
            "Haptic",
        )
        .unwrap();

        let content = std::fs::read_to_string(&wrapper.manifest_path).unwrap();
        assert!(content.contains("lpmdev.swiftd_hue"));
        assert!(content.contains("lpmdev.swiftd_haptic"));
        assert!(content.contains("product(name: \"Hue\""));
        assert!(content.contains("product(name: \"Haptic\""));

        // Verify both @_exported imports in Exports.swift
        let exports_path = tmp
            .path()
            .join("Packages/LPMDependencies/Sources/LPMDependencies/Exports.swift");
        let exports = std::fs::read_to_string(exports_path).unwrap();
        assert!(
            exports.contains("@_exported import Hue"),
            "should contain @_exported import Hue"
        );
        assert!(
            exports.contains("@_exported import Haptic"),
            "should contain @_exported import Haptic"
        );
    }

    #[test]
    fn registry_dependency_is_inserted_after_products_with_nested_targets() {
        let directory = tempfile::tempdir().unwrap();
        let manifest_path = directory.path().join("Package.swift");
        std::fs::write(
            &manifest_path,
            r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Conventional",
    products: [
        .library(name: "Conventional", targets: ["Conventional"]),
    ],
    dependencies: [],
    targets: [
        .target(name: "Conventional", dependencies: []),
    ]
)
"#,
        )
        .unwrap();

        add_registry_dependency(
            &manifest_path,
            "lpmdev.acme_swift-logger",
            "1.0.0",
            "SwiftLogger",
            "Conventional",
        )
        .unwrap();

        let updated = std::fs::read_to_string(manifest_path).unwrap();
        assert_eq!(
            updated.matches("dependencies: [").count(),
            2,
            "install must reuse the top-level and target dependency arrays without creating a nested third array:\n{updated}"
        );
    }

    #[test]
    fn registry_dependency_comment_does_not_count_as_an_installation() {
        let directory = tempfile::tempdir().unwrap();
        let manifest_path = directory.path().join("Package.swift");
        std::fs::write(
            &manifest_path,
            r#"// swift-tools-version: 5.9
import PackageDescription
// Documentation mentions "lpmdev.acme_swift-logger".
let package = Package(
    name: "App",
    dependencies: [],
    targets: [.target(name: "App", dependencies: [])]
)
"#,
        )
        .unwrap();

        let edit = add_registry_dependency(
            &manifest_path,
            "lpmdev.acme_swift-logger",
            "1.0.0",
            "SwiftLogger",
            "App",
        )
        .unwrap();

        assert!(!edit.already_exists);
        let updated = std::fs::read_to_string(manifest_path).unwrap();
        assert!(updated.contains(".package(id: \"lpmdev.acme_swift-logger\", from: \"1.0.0\")"));
    }

    #[test]
    fn registry_dependency_reconciles_a_missing_target_product() {
        let directory = tempfile::tempdir().unwrap();
        let manifest_path = directory.path().join("Package.swift");
        std::fs::write(
            &manifest_path,
            r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "App",
    dependencies: [.package(id: "lpmdev.acme_swift-logger", from: "1.0.0")],
    targets: [.target(name: "App", dependencies: [])]
)
"#,
        )
        .unwrap();

        let edit = add_registry_dependency(
            &manifest_path,
            "lpmdev.acme_swift-logger",
            "1.0.0",
            "SwiftLogger",
            "App",
        )
        .unwrap();

        assert!(!edit.already_exists);
        let updated = std::fs::read_to_string(manifest_path).unwrap();
        assert!(
            updated
                .contains(".product(name: \"SwiftLogger\", package: \"lpmdev.acme_swift-logger\")")
        );
    }

    #[test]
    fn registry_dependency_updates_an_existing_version_requirement() {
        let directory = tempfile::tempdir().unwrap();
        let manifest_path = directory.path().join("Package.swift");
        std::fs::write(
            &manifest_path,
            r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "App",
    dependencies: [.package(id: "lpmdev.acme_swift-logger", from: "1.0.0")],
    targets: [.target(name: "App", dependencies: [.product(name: "SwiftLogger", package: "lpmdev.acme_swift-logger")])]
)
"#,
        )
        .unwrap();

        let edit = add_registry_dependency(
            &manifest_path,
            "lpmdev.acme_swift-logger",
            "2.0.0",
            "SwiftLogger",
            "App",
        )
        .unwrap();

        assert!(!edit.already_exists);
        let updated = std::fs::read_to_string(manifest_path).unwrap();
        assert!(updated.contains("from: \"2.0.0\""));
        assert!(!updated.contains("from: \"1.0.0\""));
    }

    #[test]
    fn registry_reinstall_preserves_products_conditions_aliases_and_comments() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("Package.swift");
        let original = r#"import PackageDescription
let package = Package(
    name: "App",
    dependencies: [.package(id: "lpmdev.acme_kit", /* policy */ from: "1.0.0")],
    targets: [.target(name: "App", dependencies: [
        .product(name: "Core", package: "lpmdev.acme_kit"),
        .product(name: "UI", package: "lpmdev.acme_kit", moduleAliases: ["UI": "KitUI"], condition: .when(platforms: [.iOS])),
        .product(name: "UI", package: "lpmdev.acme_kit", condition: .when(platforms: [.macOS]))
    ])]
)
"#;
        std::fs::write(&path, original).unwrap();
        for _ in 0..2 {
            let edit =
                add_registry_dependency(&path, "lpmdev.acme_kit", "1.0.0", "UI", "App").unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
            assert!(edit.already_exists);
        }
        add_registry_dependency(&path, "lpmdev.acme_kit", "2.0.0", "UI", "App").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            original.replace("1.0.0", "2.0.0")
        );
    }

    #[test]
    fn registry_product_addition_keeps_other_products_from_the_same_package() {
        let directory = tempfile::tempdir().unwrap();
        let wrapper = ensure_wrapper_package(directory.path()).unwrap();
        add_wrapper_dependency(&wrapper.manifest_path, "lpmdev.acme_kit", "1.0.0", "Core").unwrap();
        add_wrapper_dependency(&wrapper.manifest_path, "lpmdev.acme_kit", "1.0.0", "UI").unwrap();
        let manifest = std::fs::read_to_string(&wrapper.manifest_path).unwrap();
        assert!(manifest.contains(".product(name: \"Core\", package: \"lpmdev.acme_kit\")"));
        assert!(manifest.contains(".product(name: \"UI\", package: \"lpmdev.acme_kit\")"));
        let exports = std::fs::read_to_string(
            wrapper
                .manifest_path
                .parent()
                .unwrap()
                .join("Sources/LPMDependencies/Exports.swift"),
        )
        .unwrap();
        assert!(exports.contains("@_exported import Core"));
        assert!(exports.contains("@_exported import UI"));
    }

    #[test]
    fn registry_requirement_update_rejects_expressions_without_changing_the_manifest() {
        for requirement in [
            "from: minimumVersion",
            "exact: version(1)",
            "\"1.0.0\"...\"2.0.0\"",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("Package.swift");
            let original = format!(
                r#"let package = Package(name: "App", dependencies: [.package(id: "lpmdev.acme_kit", {requirement})], targets: [.target(name: "App", dependencies: [])])"#
            );
            std::fs::write(&path, &original).unwrap();
            let result = add_registry_dependency(&path, "lpmdev.acme_kit", "2.0.0", "UI", "App");
            assert!(
                result.is_err(),
                "must preserve unsupported requirement: {requirement}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        }
    }

    #[test]
    fn wrapper_dependency_rejects_a_source_injecting_module_name_before_mutation() {
        let directory = tempfile::tempdir().unwrap();
        let wrapper = ensure_wrapper_package(directory.path()).unwrap();
        let manifest_before = std::fs::read(&wrapper.manifest_path).unwrap();
        let exports_path = wrapper
            .manifest_path
            .parent()
            .unwrap()
            .join("Sources/LPMDependencies/Exports.swift");
        let exports_before = std::fs::read(&exports_path).unwrap();

        let error = add_wrapper_dependency(
            &wrapper.manifest_path,
            "lpmdev.acme_swift-logger",
            "1.0.0",
            "SwiftLogger; @_exported import Foundation",
        )
        .expect_err("source-injecting module metadata must be rejected");

        assert!(error.to_string().contains("module"));
        assert_eq!(
            std::fs::read(wrapper.manifest_path).unwrap(),
            manifest_before
        );
        assert_eq!(std::fs::read(exports_path).unwrap(), exports_before);
    }

    #[cfg(unix)]
    #[test]
    fn registry_dependency_rejects_a_linked_manifest_without_touching_its_target() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let outside = directory.path().join("outside.swift");
        let manifest_path = directory.path().join("Package.swift");
        let original = b"outside sentinel\n";
        std::fs::write(&outside, original).unwrap();
        symlink(&outside, &manifest_path).unwrap();

        let result = add_registry_dependency(
            &manifest_path,
            "lpmdev.acme_swift-logger",
            "1.0.0",
            "SwiftLogger",
            "App",
        );

        assert!(result.is_err());
        assert_eq!(std::fs::read(outside).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn registry_dependency_rejects_a_hard_linked_manifest_without_touching_its_peer() {
        let directory = tempfile::tempdir().unwrap();
        let outside = directory.path().join("outside.swift");
        let manifest_path = directory.path().join("Package.swift");
        let original = r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "App", dependencies: [], targets: [.target(name: "App")])
"#;
        std::fs::write(&outside, original).unwrap();
        std::fs::hard_link(&outside, &manifest_path).unwrap();

        let result = add_registry_dependency(
            &manifest_path,
            "lpmdev.acme_swift-logger",
            "1.0.0",
            "SwiftLogger",
            "App",
        );

        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(outside).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn wrapper_creation_rejects_a_linked_packages_directory() {
        use std::os::unix::fs::symlink;

        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), project.path().join("Packages")).unwrap();

        let result = ensure_wrapper_package(project.path());

        assert!(result.is_err());
        assert!(
            !outside
                .path()
                .join("LPMDependencies/Package.swift")
                .exists()
        );
    }

    #[test]
    fn registry_dependency_rejects_an_oversized_manifest_before_parsing() {
        use std::io::{Seek as _, SeekFrom, Write as _};

        let directory = tempfile::tempdir().unwrap();
        let manifest_path = directory.path().join("Package.swift");
        let mut file = std::fs::File::create(&manifest_path).unwrap();
        file.set_len(lpm_common::CONFIG_FILE_SIZE_CAP_BYTES + 1)
            .unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"// oversized").unwrap();

        let error = add_registry_dependency(
            &manifest_path,
            "lpmdev.acme_swift-logger",
            "1.0.0",
            "SwiftLogger",
            "App",
        )
        .expect_err("oversized manifests must be rejected");

        assert!(error.to_string().contains("limit"));
    }

    #[test]
    fn existing_wrapper_repairs_a_missing_exports_file() {
        let directory = tempfile::tempdir().unwrap();
        let wrapper = ensure_wrapper_package(directory.path()).unwrap();
        let exports = wrapper
            .manifest_path
            .parent()
            .unwrap()
            .join("Sources/LPMDependencies/Exports.swift");
        std::fs::remove_file(&exports).unwrap();

        ensure_wrapper_package(directory.path()).unwrap();

        assert_eq!(
            std::fs::read_to_string(exports).unwrap(),
            LPM_DEPS_EXPORTS_HEADER
        );
    }

    #[cfg(unix)]
    #[test]
    fn existing_wrapper_rejects_a_linked_exports_file_before_manifest_mutation() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let outside = directory.path().join("outside.swift");
        std::fs::write(&outside, "outside sentinel\n").unwrap();
        let wrapper = ensure_wrapper_package(directory.path()).unwrap();
        let manifest_before = std::fs::read(&wrapper.manifest_path).unwrap();
        let exports = wrapper
            .manifest_path
            .parent()
            .unwrap()
            .join("Sources/LPMDependencies/Exports.swift");
        std::fs::remove_file(&exports).unwrap();
        symlink(&outside, &exports).unwrap();

        let error = ensure_wrapper_package(directory.path())
            .err()
            .expect("linked wrapper exports must be rejected");

        assert!(error.to_string().contains("regular file"));
        assert_eq!(
            std::fs::read(wrapper.manifest_path).unwrap(),
            manifest_before
        );
        assert_eq!(
            std::fs::read_to_string(outside).unwrap(),
            "outside sentinel\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn wrapper_uninstall_rejects_linked_exports_before_manifest_mutation() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let wrapper = ensure_wrapper_package(directory.path()).unwrap();
        add_wrapper_dependency(
            &wrapper.manifest_path,
            "lpmdev.acme_swift-logger",
            "1.0.0",
            "SwiftLogger",
        )
        .unwrap();
        let manifest_before = std::fs::read(&wrapper.manifest_path).unwrap();
        let exports = wrapper
            .manifest_path
            .parent()
            .unwrap()
            .join("Sources/LPMDependencies/Exports.swift");
        let outside = directory.path().join("outside.swift");
        std::fs::write(&outside, "outside sentinel\n").unwrap();
        std::fs::remove_file(&exports).unwrap();
        symlink(&outside, &exports).unwrap();

        let error = remove_wrapper_dependencies(
            &wrapper.manifest_path,
            &["lpmdev.acme_swift-logger".into()],
        )
        .expect_err("linked wrapper exports must be rejected during uninstall");

        assert!(error.to_string().contains("regular file"));
        assert_eq!(
            std::fs::read(wrapper.manifest_path).unwrap(),
            manifest_before
        );
        assert_eq!(
            std::fs::read_to_string(outside).unwrap(),
            "outside sentinel\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_swift_output_rejects_oversized_stdout() {
        let mut command = std::process::Command::new("sh");
        command.args([
            "-c",
            &format!("yes x | head -c {}", SWIFT_PROCESS_OUTPUT_LIMIT + 1),
        ]);

        let error = run_bounded_swift_output(command, "swift package dump-package")
            .expect_err("oversized child output must be rejected");

        assert!(error.to_string().contains("output exceeded"));
    }

    #[test]
    fn batch_reconcile_and_remove_handle_multiple_dependencies_and_inline_removals() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("Package.swift");
        std::fs::write(
            &manifest_path,
            r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_alpha", from: "1.0.0"),
    ],
    targets: [
        .executableTarget(
            name: "App",
            dependencies: [.product(name: "Alpha", package: "lpmdev.acme_alpha")]
        ),
    ]
)
"#,
        )
        .unwrap();

        let edits = reconcile_registry_dependencies(
            &manifest_path,
            "App",
            &[
                RegistryDependency {
                    se0292_id: "lpmdev.acme_alpha",
                    requirement: SwiftRequirement::UpToNextMajor("2.0.0".into()),
                    product_name: "Alpha",
                    module_names: &[],
                },
                RegistryDependency {
                    se0292_id: "lpmdev.acme_beta",
                    requirement: SwiftRequirement::Exact("1.2.3".into()),
                    product_name: "Beta",
                    module_names: &[],
                },
                RegistryDependency {
                    se0292_id: "lpmdev.acme_gamma",
                    requirement: SwiftRequirement::Range {
                        lower: "3.1.0".into(),
                        upper: "3.2.0".into(),
                    },
                    product_name: "Gamma",
                    module_names: &[],
                },
            ],
        )
        .unwrap();
        assert!(edits.iter().all(|edit| !edit.already_exists));
        let content = std::fs::read_to_string(&manifest_path).unwrap();
        assert!(content.contains(r#".package(id: "lpmdev.acme_alpha", from: "2.0.0")"#));
        assert!(content.contains(r#".package(id: "lpmdev.acme_beta", exact: "1.2.3")"#));
        assert!(content.contains(r#".package(id: "lpmdev.acme_gamma", "3.1.0"..<"3.2.0")"#));
        assert!(content.contains(r#".product(name: "Beta", package: "lpmdev.acme_beta")"#));
        assert!(content.contains(r#".product(name: "Gamma", package: "lpmdev.acme_gamma")"#));

        let idempotent = reconcile_registry_dependencies(
            &manifest_path,
            "App",
            &[
                RegistryDependency {
                    se0292_id: "lpmdev.acme_alpha",
                    requirement: SwiftRequirement::UpToNextMajor("2.0.0".into()),
                    product_name: "Alpha",
                    module_names: &[],
                },
                RegistryDependency {
                    se0292_id: "lpmdev.acme_beta",
                    requirement: SwiftRequirement::Exact("1.2.3".into()),
                    product_name: "Beta",
                    module_names: &[],
                },
            ],
        )
        .unwrap();
        assert!(idempotent.iter().all(|edit| edit.already_exists));

        let removals = remove_registry_dependencies(
            &manifest_path,
            &["lpmdev.acme_alpha".into(), "lpmdev.acme_gamma".into()],
        )
        .unwrap();
        assert!(removals[0].removed);
        assert_eq!(removals[0].product_names, vec!["Alpha"]);
        assert!(removals[1].removed);
        assert_eq!(removals[1].product_names, vec!["Gamma"]);
        let after = std::fs::read_to_string(&manifest_path).unwrap();
        assert!(!after.contains("lpmdev.acme_alpha"));
        assert!(!after.contains("lpmdev.acme_gamma"));
        assert!(after.contains("lpmdev.acme_beta"));
    }

    #[test]
    fn reconcile_registry_dependencies_preserves_multibyte_trailing_comments_without_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("Package.swift");
        std::fs::write(
            &manifest_path,
            r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_alpha", from: "1.0.0") // café
    ],
    targets: [
        .executableTarget(
            name: "App",
            dependencies: [
                .product(name: "Alpha", package: "lpmdev.acme_alpha"), // café
            ]
        ),
    ]
)
"#,
        )
        .unwrap();

        let edits = reconcile_registry_dependencies(
            &manifest_path,
            "App",
            &[RegistryDependency {
                se0292_id: "lpmdev.acme_beta",
                requirement: SwiftRequirement::Exact("2.0.0".into()),
                product_name: "Beta",
                module_names: &[],
            }],
        )
        .unwrap();
        assert_eq!(edits.len(), 1);
        assert!(!edits[0].already_exists);
        let content = std::fs::read_to_string(&manifest_path).unwrap();
        assert!(
            content.contains(r#".package(id: "lpmdev.acme_alpha", from: "1.0.0"), // café"#),
            "comma must be inserted before trailing comment, got:\n{content}"
        );
        assert!(
            content.contains(r#".package(id: "lpmdev.acme_beta", exact: "2.0.0"),"#),
            "new package dependency missing:\n{content}"
        );
        assert!(
            content.contains(r#".product(name: "Alpha", package: "lpmdev.acme_alpha"), // café"#),
            "existing comma before trailing comment must not be duplicated:\n{content}"
        );
        assert!(
            !content.contains(",, // café"),
            "duplicate comma inserted before comment:\n{content}"
        );
        assert!(
            content.contains(r#".product(name: "Beta", package: "lpmdev.acme_beta"),"#),
            "new target product missing:\n{content}"
        );
    }

    #[test]
    fn reconcile_registry_dependencies_handles_vertical_tab_before_closing_bracket() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("Package.swift");
        std::fs::write(
            &manifest_path,
            "// swift-tools-version: 5.9\n\
             import PackageDescription\n\n\
             let package = Package(\n\
                 name: \"App\",\n\
                 dependencies: [\n\
                     .package(id: \"lpmdev.acme_alpha\", from: \"1.0.0\")\n\u{000B}],\n\
                 targets: [\n\
                     .executableTarget(\n\
                         name: \"App\",\n\
                         dependencies: [\n\
                             .product(name: \"Alpha\", package: \"lpmdev.acme_alpha\")\n\u{000B}]\n\
                     ),\n\
                 ]\n\
             )\n",
        )
        .unwrap();

        let edits = reconcile_registry_dependencies(
            &manifest_path,
            "App",
            &[RegistryDependency {
                se0292_id: "lpmdev.acme_beta",
                requirement: SwiftRequirement::Exact("2.0.0".into()),
                product_name: "Beta",
                module_names: &[],
            }],
        )
        .expect("vertical tab before closing bracket must not panic");
        assert_eq!(edits.len(), 1);
        let content = std::fs::read_to_string(&manifest_path).unwrap();
        assert!(content.contains("lpmdev.acme_beta"));
    }

    #[test]
    fn swift_dependency_insertion_preserves_crlf_and_closing_bracket_indentation() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("Package.swift");
        let original = "// swift-tools-version: 5.9\r\n\
            import PackageDescription\r\n\r\n\
            let package = Package(\r\n    \
                name: \"App\",\r\n    \
                dependencies: [],\r\n    \
                targets: [\r\n        \
                    .target(name: \"App\", dependencies: [\"Util\"]),\r\n    \
                ]\r\n\
            )\r\n";
        std::fs::write(&manifest_path, original).unwrap();

        reconcile_registry_dependencies(
            &manifest_path,
            "App",
            &[RegistryDependency {
                se0292_id: "lpmdev.acme_kit",
                requirement: SwiftRequirement::UpToNextMajor("1.0.0".into()),
                product_name: "AcmeKit",
                module_names: &[],
            }],
        )
        .unwrap();

        let updated = std::fs::read_to_string(&manifest_path).unwrap();
        assert!(
            updated.contains("\r\n"),
            "CRLF line endings must be preserved"
        );
        assert!(
            !updated.replace("\r\n", "").contains('\n'),
            "must not mix bare LF into a CRLF manifest:\n{updated:?}"
        );
        assert!(
            updated.contains("\r\n        ]),\r\n"),
            "closing bracket of compact target dependencies array must align with owning line:\n{updated:?}"
        );
    }

    #[test]
    fn computed_swift_targets_receive_manual_edit_guidance_without_manifest_changes() {
        let dir = tempfile::tempdir().unwrap();
        let computed_array = dir.path().join("Package.swift");
        let original_array = r#"// swift-tools-version: 5.9
import PackageDescription
let appTargets: [Target] = [.target(name: "App")]
let package = Package(
    name: "App",
    dependencies: [],
    targets: appTargets
)
"#;
        std::fs::write(&computed_array, original_array).unwrap();
        let err = reconcile_registry_dependencies_preserving_consumers(
            &computed_array,
            Some("App"),
            &[RegistryDependency {
                se0292_id: "lpmdev.acme_kit",
                requirement: SwiftRequirement::UpToNextMajor("1.0.0".into()),
                product_name: "AcmeKit",
                module_names: &[],
            }],
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "swift");
        assert!(
            err.to_string().contains("computed or conditional")
                && err.to_string().contains("manually"),
            "{err}"
        );
        assert_eq!(
            std::fs::read_to_string(&computed_array).unwrap(),
            original_array
        );

        let computed_name = dir.path().join("PackageName.swift");
        let original_name = r#"// swift-tools-version: 5.9
import PackageDescription
let appName = "App"
let package = Package(
    name: "App",
    dependencies: [],
    targets: [
        .target(name: appName, dependencies: []),
    ]
)
"#;
        std::fs::write(&computed_name, original_name).unwrap();
        let err = reconcile_registry_dependencies_preserving_consumers(
            &computed_name,
            Some("App"),
            &[RegistryDependency {
                se0292_id: "lpmdev.acme_kit",
                requirement: SwiftRequirement::UpToNextMajor("1.0.0".into()),
                product_name: "AcmeKit",
                module_names: &[],
            }],
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "swift");
        assert!(err.to_string().contains("manually"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&computed_name).unwrap(),
            original_name
        );
    }

    #[test]
    fn swift_version_update_preserves_existing_target_and_product_and_tracks_edit_flags() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("Package.swift");
        std::fs::write(
            &manifest_path,
            r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_multi", from: "1.0.0"),
    ],
    targets: [
        .target(name: "Core", dependencies: []),
        .target(name: "Api", dependencies: [
            .product(name: "MultiB", package: "lpmdev.acme_multi"),
        ]),
    ]
)
"#,
        )
        .unwrap();

        let edits = reconcile_registry_dependencies_preserving_consumers(
            &manifest_path,
            None,
            &[RegistryDependency {
                se0292_id: "lpmdev.acme_multi",
                requirement: SwiftRequirement::UpToNextMajor("2.0.0".into()),
                product_name: "MultiA",
                module_names: &[],
            }],
        )
        .unwrap();

        assert_eq!(edits.len(), 1);
        assert!(!edits[0].already_exists);
        assert!(!edits[0].package_added);
        assert!(edits[0].requirement_updated);
        assert!(!edits[0].product_added);
        assert_eq!(edits[0].target_name, "Api");
        assert_eq!(edits[0].product_name, "MultiB");

        let updated = std::fs::read_to_string(&manifest_path).unwrap();
        assert!(updated.contains(r#".package(id: "lpmdev.acme_multi", from: "2.0.0")"#));
        assert!(updated.contains(r#".target(name: "Core", dependencies: [])"#));
        assert!(!updated.contains("MultiA"), "{updated}");
        assert_eq!(updated.matches("MultiB").count(), 1, "{updated}");
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_swift_output_cancelable_returns_promptly_when_descendant_holds_stdout_open() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        struct CleanupSetsidDescendant {
            ready: std::path::PathBuf,
            stop: std::path::PathBuf,
        }
        impl Drop for CleanupSetsidDescendant {
            fn drop(&mut self) {
                let _ = std::fs::write(&self.stop, "stop");
                let Ok(pid_text) = std::fs::read_to_string(&self.ready) else {
                    return;
                };
                let Ok(pid) = pid_text.trim().parse::<libc::pid_t>() else {
                    return;
                };
                if pid <= 0 {
                    return;
                }
                let deadline = Instant::now() + Duration::from_millis(500);
                while Instant::now() < deadline {
                    // SAFETY: Signal 0 only probes process existence without sending a signal.
                    if unsafe { libc::kill(pid, 0) } != 0 {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                // SAFETY: Fallback cleanup for our own test-spawned setsid descendant.
                unsafe {
                    let _ = libc::kill(pid, libc::SIGKILL);
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let stop = dir.path().join("stop");
        let _cleanup = CleanupSetsidDescendant {
            ready: ready.clone(),
            stop: stop.clone(),
        };
        let cancel = ProcessCancellation::new();
        let cancel_worker = Arc::clone(&cancel);
        let (done_tx, done_rx) = std::sync::mpsc::channel();

        // Direct child spawns a same-pgrp sleeper AND a setsid-detached sleeper
        // that both inherit stdout, then exits immediately.
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.env("READY", &ready).env("STOP", &stop).args([
            "-c",
            "sleep 30 & (python3 -c 'import os,time\nos.setsid()\nt=os.environ[\"READY\"]+\".tmp\"\nwith open(t,\"w\") as f: f.write(str(os.getpid()))\nos.replace(t,os.environ[\"READY\"])\nd=time.monotonic()+10.0\nwhile not os.path.exists(os.environ[\"STOP\"]) and time.monotonic()<d: time.sleep(0.02)\n' &) ; exit 0",
        ]);

        let worker = std::thread::spawn(move || {
            assert!(cancel_worker.try_start());
            let res =
                run_bounded_swift_output_cancelable(cmd, "test-pipe-holder", Some(&cancel_worker));
            cancel_worker.mark_finished();
            let _ = done_tx.send(res);
        });

        let ready_deadline = Instant::now() + Duration::from_secs(3);
        while !ready.exists() && Instant::now() < ready_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            ready.exists(),
            "setsid sleeper descendant did not signal readiness"
        );

        let started = Instant::now();
        let cancel_handle = std::thread::spawn(move || {
            cancel.cancel_and_wait();
        });

        let result = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("cancellation must return within 2s even when a descendant keeps stdout open");
        assert!(
            result.is_err(),
            "cancelled command with open descendant pipe must fail"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancel_and_wait took {:?}",
            started.elapsed()
        );
        let _ = cancel_handle.join();
        let _ = worker.join();
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_swift_output_cancelable_does_not_stop_on_controlling_tty_read() {
        use std::time::{Duration, Instant};

        // Run a cancelable child that opens and reads `/dev/tty`. Because
        // cancelable children detach via `setsid()` + null stdin, `/dev/tty`
        // fails fast with ENXIO instead of stopping on SIGTTIN.
        let cancel = ProcessCancellation::new();
        assert!(cancel.try_start());
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "exec < /dev/tty 2>/dev/null; echo done"]);
        let started = Instant::now();
        let output = run_bounded_swift_output_cancelable(cmd, "tty-probe", Some(&cancel))
            .expect("child probing /dev/tty must return promptly without SIGTTIN stop");
        cancel.mark_finished();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "tty probe should fail fast rather than hanging: {:?}",
            started.elapsed()
        );
        assert!(
            !output.status.success(),
            "opening /dev/tty in a detached session must fail fast"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_swift_output_cancelable_closes_pipe_read_end_for_setsid_descendant() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let go = dir.path().join("go");
        let marker = dir.path().join("pipe-state.txt");
        let cancel = ProcessCancellation::new();
        let cancel_worker = Arc::clone(&cancel);
        let (done_tx, done_rx) = std::sync::mpsc::channel();

        // Direct child spawns a `setsid`-detached descendant that signals
        // readiness after `os.setsid()`, waits for the parent's `go` signal
        // (written only after `cancel_and_wait` finishes), then probes stdout
        // (ignoring SIGPIPE) and atomically records whether it received EPIPE.
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.env("READY", &ready)
            .env("GO", &go)
            .env("MARKER", &marker)
            .args([
                "-c",
                concat!(
                    "python3 -c '",
                    "import errno,os,signal,time\n",
                    "def publish(path, text):\n",
                    "  tmp = path + \".tmp\"\n",
                    "  with open(tmp, \"w\") as f:\n",
                    "    f.write(text)\n",
                    "  os.replace(tmp, path)\n",
                    "signal.signal(signal.SIGPIPE, signal.SIG_IGN)\n",
                    "os.setsid()\n",
                    "publish(os.environ[\"READY\"], \"ready\")\n",
                    "deadline = time.monotonic() + 5.0\n",
                    "while not os.path.exists(os.environ[\"GO\"]) and time.monotonic() < deadline:\n",
                    "  time.sleep(0.01)\n",
                    "res = \"ok\"\n",
                    "try:\n",
                    "  os.write(1, b\"probe\")\n",
                    "except OSError as e:\n",
                    "  res = \"EPIPE\" if e.errno == errno.EPIPE else str(e.errno)\n",
                    "publish(os.environ[\"MARKER\"], res)\n",
                    "' & exit 0",
                ),
            ]);

        let worker = std::thread::spawn(move || {
            assert!(cancel_worker.try_start());
            let res =
                run_bounded_swift_output_cancelable(cmd, "test-epipe-close", Some(&cancel_worker));
            cancel_worker.mark_finished();
            let _ = done_tx.send(res);
        });

        let ready_deadline = Instant::now() + Duration::from_secs(3);
        while !ready.exists() && Instant::now() < ready_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            ready.exists(),
            "setsid descendant did not signal readiness after setsid()"
        );

        let started = Instant::now();
        let finished = cancel.cancel_and_wait();
        assert!(finished, "cancel_and_wait must complete cleanly");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "cancel_and_wait took {:?}",
            started.elapsed()
        );
        let res = done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker must finish");
        assert!(res.is_err(), "cancelled command must return Err");
        let _ = worker.join();

        std::fs::write(&go, "go").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let observed = std::fs::read_to_string(&marker)
            .expect("setsid descendant should have recorded write outcome");
        assert_eq!(
            observed, "EPIPE",
            "cancelled command must close pipe read end instead of leaking reader thread/fd"
        );
    }

    #[cfg(unix)]
    #[test]
    fn waitid_error_under_ignored_sigchld_unregisters_child_and_leaves_no_stale_pid() {
        // An ignored SIGCHLD reaps every child of the process, so other
        // tests' waits would fail with ECHILD while this one runs.
        if !crate::test_env::alone_in_a_process(
            "swift_manifest::tests::waitid_error_under_ignored_sigchld_unregisters_child_and_leaves_no_stale_pid",
        ) {
            return;
        }
        struct RestoreSigchld(libc::sighandler_t);
        impl Drop for RestoreSigchld {
            fn drop(&mut self) {
                // SAFETY: Restoring the previous process SIGCHLD handler saved by `signal`.
                unsafe {
                    libc::signal(libc::SIGCHLD, self.0);
                }
            }
        }

        // SAFETY: Setting SIGCHLD to SIG_IGN in a process that runs only this
        // test, and restoring it unconditionally on drop.
        let prev = unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
        let _restore = RestoreSigchld(prev);

        TEST_DROP_KILL_COUNT.with(|count| count.set(0));
        let cancel = ProcessCancellation::new();
        assert!(cancel.try_start());
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "echo ok"]);
        let _ = run_bounded_swift_output_cancelable(cmd, "sigchld-ign-probe", Some(&cancel));
        assert_eq!(
            cancel.active_child_count(),
            0,
            "child registration must be cleaned up on every waitid error path"
        );
        assert_eq!(
            TEST_DROP_KILL_COUNT.with(std::cell::Cell::get),
            0,
            "ECHILD under SIG_IGN must not signal a potentially reaped/recycled PID"
        );
        cancel.mark_finished();
    }

    #[cfg(unix)]
    #[test]
    fn spawned_cancelable_child_drop_kills_same_group_grandchild_on_error_path() {
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("grandchild.pid");
        let cancel = ProcessCancellation::new();
        assert!(cancel.try_start());

        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args([
            "-c",
            &format!(
                "sleep 30 & echo $! > {:?}; wait",
                pid_file.to_string_lossy()
            ),
        ]);
        let spawned = spawn_cancelable_command(cmd, Some(&cancel), "grandchild-drop-test").unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(text) = std::fs::read_to_string(&pid_file)
                && !text.trim().is_empty()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let grandchild_pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .expect("grandchild pid should be written")
            .trim()
            .parse()
            .expect("valid pid");

        // Drop `spawned` directly (simulating a poll/read error before reap).
        drop(spawned);
        assert_eq!(cancel.active_child_count(), 0);
        cancel.mark_finished();

        let exit_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            // SAFETY: Signal 0 probes whether `grandchild_pid` still exists.
            let alive = unsafe { libc::kill(grandchild_pid, 0) } == 0;
            if !alive {
                break;
            }
            assert!(
                Instant::now() < exit_deadline,
                "same-group grandchild {grandchild_pid} survived SpawnedCancelableChild::drop"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    #[test]
    fn cancel_wakeup_pipe_sets_cloexec_nonblock_and_drains_spurious_bytes() {
        use std::os::fd::AsRawFd as _;

        let pipe = CancelWakeupPipe::new().expect("wakeup pipe creation");
        for fd in [pipe.read.as_raw_fd(), pipe.write.as_raw_fd()] {
            // SAFETY: Querying fd/status flags on our own open pipe descriptors.
            let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            let status_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            assert!(fd_flags >= 0 && (fd_flags & libc::FD_CLOEXEC) != 0);
            assert!(status_flags >= 0 && (status_flags & libc::O_NONBLOCK) != 0);
        }

        // Write a spurious wakeup byte, drain it, and confirm `poll` no longer wakes.
        pipe.signal();
        pipe.drain();
        let mut pfd = libc::pollfd {
            fd: pipe.read_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: Valid single `pollfd` with 0ms non-blocking timeout.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
        assert_eq!(rc, 0, "drained wakeup pipe must not stay readable and spin");
    }

    #[cfg(unix)]
    #[test]
    fn drain_nonblocking_pipe_once_bounds_work_per_pass_and_caps_buffer_at_limit() {
        struct EndlessReader;
        impl std::io::Read for EndlessReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(b'a');
                Ok(buf.len())
            }
        }

        let mut reader = EndlessReader;
        let limit = 100 * 1024;
        let mut buf = Vec::new();
        // First pass reads at most one 64 KiB chunk and yields back to the caller.
        let first = drain_nonblocking_pipe_once(&mut reader, &mut buf, limit).unwrap();
        assert_eq!(first, PipeDrainOutcome::PassBudgetReached);
        assert_eq!(buf.len(), PIPE_READ_CHUNK_BYTES);

        // Second pass hits the limit and stops immediately without exceeding `limit`.
        let second = drain_nonblocking_pipe_once(&mut reader, &mut buf, limit).unwrap();
        assert_eq!(second, PipeDrainOutcome::LimitExceeded);
        assert_eq!(buf.len(), limit);

        // Verify `read_bounded_pipe` (Windows / non-Unix helper) also stops at `limit`
        // without allocating a 2x oversized buffer.
        let (bounded, exceeded) = read_bounded_pipe(EndlessReader, limit).unwrap();
        assert!(exceeded);
        assert_eq!(bounded.len(), limit);
        assert!(bounded.capacity() <= limit + PIPE_READ_CHUNK_BYTES);
    }

    #[test]
    fn ensure_wrapper_package_aborts_without_writes_when_cancelled_after_timeout() {
        use std::sync::{Arc, Condvar, Mutex};
        use std::time::Duration;

        // Case 1: stalled before any scaffolding directory/file creation.
        {
            let dir = tempfile::tempdir().unwrap();
            let cancel = ProcessCancellation::new();
            let cancel_worker = Arc::clone(&cancel);
            let entered = Arc::new((Mutex::new(false), Condvar::new()));
            let release = Arc::new((Mutex::new(false), Condvar::new()));
            let entered_w = Arc::clone(&entered);
            let release_w = Arc::clone(&release);
            let root = dir.path().to_path_buf();

            let worker = std::thread::spawn(move || {
                assert!(cancel_worker.try_start());
                let res =
                    ensure_wrapper_package_with_hook(&root, Some(&cancel_worker), move || {
                        let (lock, cv) = &*entered_w;
                        *lock.lock().unwrap() = true;
                        cv.notify_all();
                        let (rlock, rcv) = &*release_w;
                        let mut ready = rlock.lock().unwrap();
                        while !*ready {
                            ready = rcv.wait(ready).unwrap();
                        }
                    });
                cancel_worker.mark_finished();
                res
            });

            {
                let (lock, cv) = &*entered;
                let mut is_entered = lock.lock().unwrap();
                while !*is_entered {
                    is_entered = cv.wait(is_entered).unwrap();
                }
            }
            assert!(
                !cancel.cancel_and_wait_within(Duration::from_millis(50)),
                "cancel_and_wait_within must report timeout when worker has not exited yet"
            );
            {
                let (rlock, rcv) = &*release;
                *rlock.lock().unwrap() = true;
                rcv.notify_all();
            }
            let result = worker.join().unwrap();
            assert!(
                result.is_err(),
                "stalled scaffolding worker must abort on resume after cancellation"
            );
            assert!(
                !dir.path().join("Packages").exists(),
                "cancelled scaffolding must not create Packages/LPMDependencies after rollback"
            );
        }

        // Case 2: stalled BETWEEN the last pre-write cancel check and
        // `write_managed_text` (simulating a write stalled past the cancel timeout);
        // worker must clean up any newly created directories/files on unwind.
        {
            let dir = tempfile::tempdir().unwrap();
            let cancel = ProcessCancellation::new();
            let cancel_worker = Arc::clone(&cancel);
            let entered = Arc::new((Mutex::new(false), Condvar::new()));
            let release = Arc::new((Mutex::new(false), Condvar::new()));
            let entered_w = Arc::clone(&entered);
            let release_w = Arc::clone(&release);
            let root = dir.path().to_path_buf();

            let worker = std::thread::spawn(move || {
                assert!(cancel_worker.try_start());
                let res = ensure_wrapper_package_with_hooks(
                    &root,
                    Some(&cancel_worker),
                    || {},
                    move || {
                        let (lock, cv) = &*entered_w;
                        *lock.lock().unwrap() = true;
                        cv.notify_all();
                        let (rlock, rcv) = &*release_w;
                        let mut ready = rlock.lock().unwrap();
                        while !*ready {
                            ready = rcv.wait(ready).unwrap();
                        }
                    },
                );
                cancel_worker.mark_finished();
                res
            });

            {
                let (lock, cv) = &*entered;
                let mut is_entered = lock.lock().unwrap();
                while !*is_entered {
                    is_entered = cv.wait(is_entered).unwrap();
                }
            }
            assert!(!cancel.cancel_and_wait_within(Duration::from_millis(50)));
            {
                let (rlock, rcv) = &*release;
                *rlock.lock().unwrap() = true;
                rcv.notify_all();
            }
            let result = worker.join().unwrap();
            assert!(result.is_err());
            assert!(
                !dir.path().join("Packages").exists(),
                "post-write cancellation cleanup must remove newly created wrapper scaffolding"
            );
        }
    }

    #[test]
    fn ensure_wrapper_package_stops_before_any_directory_when_cancelled_during_the_scaffold_hook() {
        let dir = tempfile::tempdir().unwrap();
        let packages = dir.path().join("Packages");
        std::fs::write(&packages, "not a directory").unwrap();
        let cancel = ProcessCancellation::new();
        assert!(cancel.try_start());

        let result = ensure_wrapper_package_with_hook(dir.path(), Some(&cancel), || {
            cancel.cancel_and_wait_within(std::time::Duration::ZERO);
        });

        // A worker that went on into directory setup would fail on the file at
        // `Packages` with another error, so only the cancellation error passes.
        match result {
            Err(LpmError::Swift(message)) => {
                assert_eq!(message, "Xcode wrapper scaffolding was cancelled");
            }
            other => panic!(
                "expected the scaffolding cancellation, got {:?}",
                other.map(|_| ())
            ),
        }
        assert_eq!(
            std::fs::read_to_string(&packages).unwrap(),
            "not a directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_swift_output_cancelable_aborts_runaway_stdout_and_stderr_floods_promptly() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        for (label, script) in [("stdout flood", "yes"), ("stderr flood", "yes >&2")] {
            let cancel = ProcessCancellation::new();
            let cancel_worker = Arc::clone(&cancel);
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.args(["-c", script]);

            let started = Instant::now();
            let worker = std::thread::spawn(move || {
                assert!(cancel_worker.try_start());
                let res = run_bounded_swift_output_cancelable(cmd, label, Some(&cancel_worker));
                cancel_worker.mark_finished();
                let _ = done_tx.send(res);
            });

            let result = match done_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(res) => res,
                Err(_) => {
                    let _ = cancel.cancel_and_wait();
                    let _ = worker.join();
                    panic!("{label} hung past 2s instead of aborting on output limit");
                }
            };
            let _ = worker.join();
            let err = result.expect_err("runaway flood must return output-limit error");
            assert!(
                err.to_string().contains("byte limit"),
                "{label} should report byte limit error, got: {err}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "{label} took {:?}",
                started.elapsed()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_bounded_swift_output_cancelable_honors_cancel_deadline_under_continuous_setsid_flood() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let marker = dir.path().join("pipe-state.txt");
        let cancel = ProcessCancellation::new();
        let cancel_worker = Arc::clone(&cancel);
        let (done_tx, done_rx) = std::sync::mpsc::channel();

        // Detached descendant signals readiness after `setsid()`, then floods stdout
        // continuously while holding stderr open until stdout fails with EPIPE,
        // publishing the outcome atomically via temp-file rename.
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.env("READY", &ready).env("MARKER", &marker).args([
            "-c",
            concat!(
                "python3 -c '",
                "import errno,os,signal\n",
                "def publish(path, text):\n",
                "  tmp = path + \".tmp\"\n",
                "  with open(tmp, \"w\") as f:\n",
                "    f.write(text)\n",
                "  os.replace(tmp, path)\n",
                "signal.signal(signal.SIGPIPE, signal.SIG_IGN)\n",
                "os.setsid()\n",
                "publish(os.environ[\"READY\"], \"ready\")\n",
                "chunk = b\"x\" * 16\n",
                "res = \"ok\"\n",
                "while True:\n",
                "  try:\n",
                "    os.write(1, chunk)\n",
                "  except OSError as e:\n",
                "    res = \"EPIPE\" if e.errno == errno.EPIPE else str(e.errno)\n",
                "    break\n",
                "publish(os.environ[\"MARKER\"], res)\n",
                "' & exit 0",
            ),
        ]);

        let worker = std::thread::spawn(move || {
            assert!(cancel_worker.try_start());
            let res = run_bounded_swift_output_cancelable(
                cmd,
                "test-continuous-flood-cancel",
                Some(&cancel_worker),
            );
            cancel_worker.mark_finished();
            let _ = done_tx.send(res);
        });

        let ready_deadline = Instant::now() + Duration::from_secs(3);
        while !ready.exists() && Instant::now() < ready_deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            ready.exists(),
            "setsid flood descendant did not become ready"
        );

        let started = Instant::now();
        let finished = cancel.cancel_and_wait_within(Duration::from_secs(1));
        assert!(
            finished,
            "cancel_and_wait must complete within 1s even while detached descendant floods stdout"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "cancel_and_wait took {:?}",
            started.elapsed()
        );
        let err = done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker must finish")
            .expect_err("cancelled flood must return Err");
        let err_text = err.to_string();
        assert!(
            err_text.contains("cancelled") || err_text.contains("byte limit"),
            "unexpected flood abort error: {err_text}"
        );
        let _ = worker.join();

        let marker_deadline = Instant::now() + Duration::from_secs(2);
        while !marker.exists() && Instant::now() < marker_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let observed = std::fs::read_to_string(&marker)
            .expect("flooding setsid descendant should have recorded write outcome");
        assert_eq!(observed, "EPIPE");
    }

    #[test]
    fn target_dependency_insert_handles_plugin_capability_ternary_and_rejects_non_array_deps() {
        let plugin_manifest = r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Demo",
    targets: [
        .plugin(
            name: "MyPlugin",
            capability: .buildTool(),
            path: "Plugins/MyPlugin"
        )
    ]
)
"#;
        let updated = insert_into_target_deps(
            plugin_manifest,
            "MyPlugin",
            r#".product(name: "Tool", package: "acme.tool")"#,
        )
        .unwrap();
        let cap_idx = updated.find("capability:").unwrap();
        let deps_idx = updated.find("dependencies:").unwrap();
        let path_idx = updated.find("path:").unwrap();
        assert!(
            cap_idx < deps_idx && deps_idx < path_idx,
            "plugin dependencies must come after capability and before path:\n{updated}"
        );

        let ternary_manifest = r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Demo",
    targets: [
        .target(
            name: "App",
            path: useAlt ? foo : bar
        )
    ]
)
"#;
        let updated_ternary = insert_into_target_deps(
            ternary_manifest,
            "App",
            r#".product(name: "Kit", package: "acme.kit")"#,
        )
        .unwrap();
        assert!(
            updated_ternary.contains("path: useAlt ? foo : bar"),
            "ternary colon must not split expression:\n{updated_ternary}"
        );

        let non_array_manifest = r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Demo",
    targets: [
        .target(
            name: "App",
            dependencies: sharedDeps
        )
    ]
)
"#;
        let err = insert_into_target_deps(
            non_array_manifest,
            "App",
            r#".product(name: "Kit", package: "acme.kit")"#,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("inline array literal"),
            "non-array dependencies must fail cleanly: {err}"
        );
    }

    #[test]
    fn target_dependency_insert_handles_line_comment_ending_in_quote_and_utf8_trailing_comments() {
        let quoted_comment_manifest = r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Demo",
    targets: [
        .plugin(
            name: "MyPlugin",
            capability: .buildTool(),
            // keep "path"
            path: "Plugins/MyPlugin"
        )
    ]
)
"#;
        let updated_quoted = insert_into_target_deps(
            quoted_comment_manifest,
            "MyPlugin",
            r#".product(name: "Tool", package: "acme.tool")"#,
        )
        .unwrap();
        let cap_idx = updated_quoted.find("capability:").unwrap();
        let deps_idx = updated_quoted.find("dependencies:").unwrap();
        let path_idx = updated_quoted.find("path:").unwrap();
        assert!(
            cap_idx < deps_idx && deps_idx < path_idx,
            "comment ending in quote must not hide following argument label:\n{updated_quoted}"
        );

        let trailing_utf8_manifest = r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Demo",
    targets: [
        .plugin(
            name: "MyPlugin",
            capability: .buildTool() // generate café 🚀
        )
    ]
)
"#;
        let updated_trailing = insert_into_target_deps(
            trailing_utf8_manifest,
            "MyPlugin",
            r#".product(name: "Tool", package: "acme.tool")"#,
        )
        .unwrap();
        assert!(
            updated_trailing.contains("capability: .buildTool(), // generate café 🚀\n"),
            "separator comma must land before trailing UTF-8 comment:\n{updated_trailing}"
        );
        assert!(
            updated_trailing.contains("dependencies: [\n"),
            "dependencies block must be inserted after trailing comment:\n{updated_trailing}"
        );

        let trailing_comma_utf8_manifest = r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "Demo",
    targets: [
        .plugin(
            name: "MyPlugin",
            capability: .buildTool(), // déjà vu
        )
    ]
)
"#;
        let updated_comma = insert_into_target_deps(
            trailing_comma_utf8_manifest,
            "MyPlugin",
            r#".product(name: "Tool", package: "acme.tool")"#,
        )
        .unwrap();
        assert!(
            updated_comma.contains("capability: .buildTool(), // déjà vu\n")
                && !updated_comma.contains("capability: .buildTool(),,"),
            "existing comma before trailing UTF-8 comment must not be duplicated:\n{updated_comma}"
        );
    }

    #[test]
    fn matches_version_rejects_prerelease_for_stable_ranges_and_allows_when_bound_is_prerelease() {
        let up_to = SwiftRequirement::UpToNextMajor("1.0.0".into());
        assert!(
            up_to
                .matches_version(&lpm_semver::Version::parse("1.2.0").unwrap())
                .unwrap()
        );
        assert!(
            !up_to
                .matches_version(&lpm_semver::Version::parse("1.2.0-beta.1").unwrap())
                .unwrap(),
            "stable UpToNextMajor must not accept prerelease versions"
        );

        let stable_range = SwiftRequirement::Range {
            lower: "1.0.0".into(),
            upper: "2.0.0".into(),
        };
        assert!(
            !stable_range
                .matches_version(&lpm_semver::Version::parse("1.5.0-rc.1").unwrap())
                .unwrap(),
            "stable half-open range must not accept prerelease versions"
        );

        let pre_range = SwiftRequirement::Range {
            lower: "1.2.0-alpha.1".into(),
            upper: "2.0.0".into(),
        };
        assert!(
            pre_range
                .matches_version(&lpm_semver::Version::parse("1.2.0-beta.1").unwrap())
                .unwrap(),
            "range with prerelease lower bound may accept prerelease versions"
        );

        let exact_pre = SwiftRequirement::Exact("1.2.0-alpha.1".into());
        assert!(
            exact_pre
                .matches_version(&lpm_semver::Version::parse("1.2.0-alpha.1").unwrap())
                .unwrap()
        );
    }

    #[test]
    fn reconcile_preserving_consumers_keeps_computed_target_dependencies_unmodified_on_update() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("Package.swift");
        let original = r#"// swift-tools-version: 5.9
import PackageDescription

let sharedDeps: [Target.Dependency] = [
    .product(name: "Core", package: "lpmdev.acme_kit"),
]

let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_kit", from: "1.0.0"),
    ],
    targets: [
        .target(name: "FirstTarget", dependencies: []),
        .target(name: "SecondTarget", dependencies: sharedDeps),
    ]
)
"#;
        std::fs::write(&manifest, original).unwrap();

        let index = index_registry_consumers(&manifest).unwrap();
        assert!(index.consumer_index_incomplete);
        assert!(index.existing_packages.contains("lpmdev.acme_kit"));

        let edits = reconcile_registry_dependencies_preserving_consumers(
            &manifest,
            Some("FirstTarget"),
            &[RegistryDependency {
                se0292_id: "lpmdev.acme_kit",
                requirement: SwiftRequirement::UpToNextMajor("2.0.0".into()),
                product_name: "Kit",
                module_names: &["Kit".into()],
            }],
        )
        .unwrap();
        assert_eq!(edits.len(), 1);
        assert!(edits[0].requirement_updated);
        assert!(!edits[0].product_added);
        let updated = std::fs::read_to_string(&manifest).unwrap();
        assert!(
            updated.contains(r#".package(id: "lpmdev.acme_kit", from: "2.0.0")"#),
            "{updated}"
        );
        assert!(
            updated.contains(r#".target(name: "FirstTarget", dependencies: []),"#),
            "must not add a new product binding to FirstTarget when another target uses computed dependencies:\n{updated}"
        );
    }

    #[test]
    fn looks_like_auth_failure_avoids_false_positives_and_recognizes_structured_auth_and_404() {
        let token_kit = LpmError::Swift(
            "swift package resolve failed: error: package TokenKit failed to compile checksum 40199".into(),
        );
        assert!(!looks_like_auth_failure(&token_kit, false));
        assert!(!looks_like_auth_failure(&token_kit, true));

        let login_app = LpmError::Swift(
            "swift package resolve failed: error: target LoginApp missing module Auth403Helper"
                .into(),
        );
        assert!(!looks_like_auth_failure(&login_app, true));

        let http_401 = LpmError::Swift(
            "swift package resolve failed: error: failed downloading registry metadata: HTTP 401"
                .into(),
        );
        assert!(looks_like_auth_failure(&http_401, false));

        let status_403 = LpmError::Swift(
            "swift package resolve failed: error: registry returned status code 403".into(),
        );
        assert!(looks_like_auth_failure(&status_403, false));

        let masked_private_404 = LpmError::Swift(
            "swift package resolve failed: error: package lpmdev.acme_private not found on registry".into(),
        );
        assert!(!looks_like_auth_failure(&masked_private_404, false));
        assert!(looks_like_auth_failure(&masked_private_404, true));

        let swiftpm_missing_creds = LpmError::Swift(
            "swift package resolve failed: error: failed fetching lpmdev.acme_kit releases list: missing or invalid authentication credentials".into(),
        );
        assert!(looks_like_auth_failure(&swiftpm_missing_creds, false));
        assert!(should_suggest_registry_repair(
            "error: failed fetching lpmdev.acme_kit releases list: missing or invalid authentication credentials"
        ));

        let swiftpm_status_401 = LpmError::Swift(
            "swift package resolve failed: error: invalid registry response status '401', expected '[200]'".into(),
        );
        assert!(looks_like_auth_failure(&swiftpm_status_401, false));
        assert!(should_suggest_registry_repair(
            "error: invalid registry response status '401', expected '[200]'"
        ));

        let swiftpm_status_403 = LpmError::Swift(
            "swift package resolve failed: error: invalid registry response status '403', expected '[200]'".into(),
        );
        assert!(looks_like_auth_failure(&swiftpm_status_403, false));

        let swiftpm_auth_method = LpmError::Swift(
            "swift package resolve failed: error: authentication method not supported".into(),
        );
        assert!(looks_like_auth_failure(&swiftpm_auth_method, false));
        assert!(should_suggest_registry_repair(
            "error: authentication method not supported"
        ));
        assert!(should_suggest_registry_repair(
            "error: no registry configured for scope lpmdev"
        ));
    }

    #[test]
    fn concatenated_string_arguments_mark_consumer_index_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("Package.swift");
        std::fs::write(
            &manifest,
            r#"// swift-tools-version: 5.9
import PackageDescription

let suffix = "kit"

let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_kit", from: "1.0.0"),
    ],
    targets: [
        .target(
            name: "FirstTarget",
            dependencies: [.product(name: "Kit", package: "lpmdev.acme_" + suffix)]
        ),
    ]
)
"#,
        )
        .unwrap();
        let index = index_registry_consumers(&manifest).unwrap();
        assert!(
            index.consumer_index_incomplete,
            "concatenated string argument must mark consumer index incomplete"
        );
        assert!(
            !index.existing_consumers.contains_key("lpmdev.acme_"),
            "partial string prefix before `+` must never be recorded as a literal package identity"
        );
    }

    #[test]
    fn computed_elements_inside_target_dependencies_literal_mark_consumer_index_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_ident = dir.path().join("Package.swift");
        let with_ident = r#"// swift-tools-version: 5.9
import PackageDescription

let sharedProduct: Target.Dependency = .product(name: "Core", package: "lpmdev.acme_kit")

let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_kit", from: "1.0.0"),
    ],
    targets: [
        .target(name: "FirstTarget", dependencies: []),
        .target(name: "SecondTarget", dependencies: [sharedProduct]),
    ]
)
"#;
        std::fs::write(&manifest_ident, with_ident).unwrap();
        let index = index_registry_consumers(&manifest_ident).unwrap();
        assert!(
            index.consumer_index_incomplete,
            "identifier inside dependencies array must mark consumer index incomplete"
        );

        let edits = reconcile_registry_dependencies_preserving_consumers(
            &manifest_ident,
            Some("FirstTarget"),
            &[RegistryDependency {
                se0292_id: "lpmdev.acme_kit",
                requirement: SwiftRequirement::UpToNextMajor("2.0.0".into()),
                product_name: "Kit",
                module_names: &["Kit".into()],
            }],
        )
        .unwrap();
        assert!(edits[0].requirement_updated);
        assert!(!edits[0].product_added);
        assert!(edits[0].target_name.is_empty());
        let updated = std::fs::read_to_string(&manifest_ident).unwrap();
        assert!(
            updated.contains(r#".target(name: "FirstTarget", dependencies: []),"#),
            "must not auto-add a duplicate product to FirstTarget:\n{updated}"
        );

        let manifest_dynamic_product = dir.path().join("PackageDynamic.swift");
        let with_dynamic_product = r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_kit", from: "1.0.0"),
    ],
    targets: [
        .target(name: "FirstTarget", dependencies: [.product(name: prodVar, package: pkgVar)]),
    ]
)
"#;
        std::fs::write(&manifest_dynamic_product, with_dynamic_product).unwrap();
        let dynamic_index = index_registry_consumers(&manifest_dynamic_product).unwrap();
        assert!(
            dynamic_index.consumer_index_incomplete,
            ".product with non-literal args must mark consumer index incomplete"
        );
    }
}
