#[cfg(any(unix, windows))]
use super::output_wait::{Looked, wait_for_output};
use super::process_tree::{wait_with_timeout, wait_with_timeout_or_cancel};
use lpm_common::sanitize_terminal_multiline;
use lpm_sandbox::SandboxMode;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// `options` for a lifecycle script whose environment is `env`, with the
/// Apple developer directory its build tools use, and those tools, when the
/// caller named no directory.
#[cfg(target_os = "macos")]
fn lifecycle_sandbox_options<'a>(
    options: &lpm_sandbox::SandboxOptions,
    env: impl IntoIterator<Item = (&'a OsStr, &'a OsStr)>,
) -> lpm_sandbox::SandboxOptions {
    let mut options = options.clone();
    if options.apple_developer_dir.is_none() {
        let developer_dir = env
            .into_iter()
            .find(|(name, _)| *name == "DEVELOPER_DIR")
            .map(|(_, value)| value);
        options.apple_developer_dir = lifecycle_developer_dir(developer_dir);
        options.apple_build_tools = true;
    }
    options
}

#[cfg(not(target_os = "macos"))]
fn lifecycle_sandbox_options<'a>(
    options: &lpm_sandbox::SandboxOptions,
    _env: impl IntoIterator<Item = (&'a OsStr, &'a OsStr)>,
) -> lpm_sandbox::SandboxOptions {
    options.clone()
}

/// The Apple developer directory a lifecycle script's build tools use: its
/// approved `DEVELOPER_DIR` when that names one, otherwise the system's
/// selection, as `xcrun` chooses; an empty `DEVELOPER_DIR` counts as unset.
/// Its sandbox grants that directory, so `/usr/bin/cc`, `make` and `python3`
/// work with Xcode selected as well as with the Command Line Tools.
#[cfg(target_os = "macos")]
fn lifecycle_developer_dir(developer_dir: Option<&OsStr>) -> Option<PathBuf> {
    match developer_dir.filter(|value| !value.is_empty()) {
        Some(value) => lpm_common::platform::macos_developer_dir(Path::new(value)),
        None => lpm_common::platform::macos_selected_developer_dir(),
    }
}

/// Whether `/usr/bin`'s `cc`, `make`, `git` and `python3` can run from
/// `directory`, the developer directory `xcrun` chooses: it holds their
/// library, or, in older tools, an `xcrun` that can run.
#[cfg(target_os = "macos")]
fn runs_apple_build_tools(directory: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;

    directory.join("usr/lib/libxcrun.dylib").is_file()
        || std::fs::metadata(directory.join("usr/bin/xcrun"))
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

/// The developer directory Apple's tools use for a `DEVELOPER_DIR` of
/// `path`, found as `xcrun` finds it: `path` itself when it holds their
/// entry points, otherwise its `Contents/Developer`, as in an Xcode bundle,
/// or that of an `Xcode.app` inside it.
#[cfg(target_os = "macos")]
fn apple_developer_contents(path: &Path) -> PathBuf {
    if path.join("usr/lib/libxcrun.dylib").exists() || path.join("usr/bin/xcrun").exists() {
        return path.to_path_buf();
    }
    ["Contents/Developer", "Xcode.app/Contents/Developer"]
        .into_iter()
        .map(|inner| path.join(inner))
        .find(|candidate| candidate.is_dir())
        .unwrap_or_else(|| path.to_path_buf())
}

/// Where Apple's tools find their developer directory, for
/// [`apple_build_tools_hint`].
#[cfg(target_os = "macos")]
pub trait AppleDeveloperDirs {
    /// Where the Command Line Tools install.
    fn command_line_tools(&self) -> &Path;
    /// The developer directory Apple's tools use without `DEVELOPER_DIR`.
    fn system(&self) -> Option<PathBuf>;
}

/// This Mac's developer directories.
#[cfg(target_os = "macos")]
pub struct MacDeveloperDirs;

#[cfg(target_os = "macos")]
impl AppleDeveloperDirs for MacDeveloperDirs {
    fn command_line_tools(&self) -> &Path {
        Path::new("/Library/Developer/CommandLineTools")
    }

    fn system(&self) -> Option<PathBuf> {
        lpm_common::platform::macos_system_developer_dir()
    }
}

/// What the failure of a script `/usr/bin`'s build tools can't serve says.
#[cfg(target_os = "macos")]
const BUILD_TOOLS_CANT_RUN: &str =
    "`cc`, `make` and Apple's other `/usr/bin` build tools can't run";

/// What may help after a lifecycle script exited with `exit_code` on a Mac
/// whose Apple build tools can't run, found as those tools find their
/// developer directory: from the script's `DEVELOPER_DIR`, or, with none
/// set, from the system's selection in `dirs`. `retry` says how to run the
/// script again, where that is safe. `None` where the tools can run, and for
/// a script that a signal, its timeout or an interrupt stopped, or that never
/// started.
///
/// Without a developer directory, those tools ask `xcode-select` to offer
/// the Command Line Tools, a request the sandbox refuses, so the script
/// fails with Apple's error and nothing says what to do.
#[cfg(target_os = "macos")]
pub fn apple_build_tools_hint(
    exit_code: Option<i32>,
    developer_dir: Option<&OsStr>,
    retry: Option<&dyn std::fmt::Display>,
    dirs: &impl AppleDeveloperDirs,
) -> Option<String> {
    exit_code?;
    let command_line_tools = dirs.command_line_tools();
    let mut hint = match developer_dir
        .filter(|value| !value.is_empty())
        .map(Path::new)
    {
        // A relative `DEVELOPER_DIR` names a directory beside the script,
        // which LPM doesn't judge.
        Some(named)
            if !named.is_absolute() || runs_apple_build_tools(&apple_developer_contents(named)) =>
        {
            return None;
        }
        Some(named) if named == command_line_tools => format!(
            "DEVELOPER_DIR names the Command Line Tools, which aren't installed, so \
             {BUILD_TOOLS_CANT_RUN}: install them with `xcode-select --install`, or unset \
             DEVELOPER_DIR"
        ),
        Some(named) => format!(
            "DEVELOPER_DIR, {}, names no Xcode or Command Line Tools, so \
             {BUILD_TOOLS_CANT_RUN}: correct it or unset it",
            named.display()
        ),
        None => match dirs.system() {
            Some(selected) if runs_apple_build_tools(&selected) => return None,
            Some(selected) if selected != command_line_tools => {
                let fix = if runs_apple_build_tools(command_line_tools) {
                    "use the Command Line Tools with `sudo xcode-select --reset`, or select an \
                     Xcode with `sudo xcode-select --switch <path>`"
                } else {
                    "select an Xcode with `sudo xcode-select --switch <path>`, or install the \
                     Command Line Tools with `xcode-select --install` and run \
                     `sudo xcode-select --reset`"
                };
                format!(
                    "xcode-select selects {}, which holds no build tools, so \
                     {BUILD_TOOLS_CANT_RUN}: {fix}",
                    selected.display()
                )
            }
            _ => format!(
                "Apple's Command Line Tools aren't installed, so {BUILD_TOOLS_CANT_RUN}: \
                 install them with `xcode-select --install`"
            ),
        },
    };
    if let Some(retry) = retry {
        use std::fmt::Write as _;
        let _ = write!(hint, ", then run {retry}");
    }
    Some(hint)
}

/// Where `xcrun` caches the tools it has looked up. Its default, in the
/// user's temporary directory, is outside the sandbox, so `xcrun` would
/// print an error and ask Xcode's `xcodebuild` again, most of a second, for
/// every tool a script runs. Each package's scripts keep the cache in their
/// own temporary directory, seeded from the user's, so no package's lookups
/// reach another's.
pub const XCRUN_CACHE: &str = "xcrun_db";

/// The `xcrun` cache variable for a script whose temporary directory is
/// `tmpdir`, on macOS.
pub fn xcrun_cache_variable(tmpdir: &Path) -> Option<(OsString, OsString)> {
    cfg!(target_os = "macos").then(|| {
        (
            XCRUN_CACHE.into(),
            tmpdir.join(XCRUN_CACHE).into_os_string(),
        )
    })
}

/// Prebuilt per-package sandbox and base environment reused across `preinstall`,
/// `install`, and `postinstall` phases of the same package.
pub(super) struct PreparedPackageScripts {
    sandbox: Box<dyn lpm_sandbox::Sandbox>,
    sandbox_mode: SandboxMode,
    package_dir: PathBuf,
    base_envs: HashMap<OsString, OsString>,
    npm_context: lpm_runner::npm_context::NpmScriptContext,
    gyp_scratch_dirs: Vec<PathBuf>,
}

impl Drop for PreparedPackageScripts {
    fn drop(&mut self) {
        for dir in &self.gyp_scratch_dirs {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl PreparedPackageScripts {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        tools: &super::lifecycle_tools::LifecycleTools,
        pkg_name: &str,
        pkg_version: &str,
        package_dir: &Path,
        project_dir: &Path,
        env: &super::sandbox_env::ChildEnvironment,
        unix_socket_connect_allow: &[PathBuf],
        sandbox_mode: SandboxMode,
        read_project_full: bool,
        sandbox_options: &lpm_sandbox::SandboxOptions,
        extra_write_dirs: &[PathBuf],
        extra_secret_read_allow: &[PathBuf],
        managed_runtime_read_roots: &[PathBuf],
        active_node_version: Option<&str>,
        store_root: &Path,
        explicit_lpm_root: Option<&lpm_common::LpmRoot>,
        home_dir: &Path,
        tmpdir: &Path,
        policy_project_dir: &Path,
    ) -> Result<Self, String> {
        use lpm_sandbox::{SandboxSpec, new_for_platform_with_options};

        #[cfg(target_os = "macos")]
        lpm_common::platform::macos_seed_xcrun_cache(tmpdir);
        // Only isolate npm configuration files when sandboxing is active;
        // `--no-sandbox` intentionally preserves host `~/.npmrc` settings.
        let isolated_npm_configs = if matches!(sandbox_mode, SandboxMode::Disabled) {
            None
        } else {
            Some(prepare_isolated_npm_configs(tmpdir)?)
        };
        let selected_headers_dir = sandboxed_headers_dir(
            sandbox_mode,
            sandbox_options,
            home_dir,
            env,
            active_node_version,
        );
        let base_envs: HashMap<_, _> = build_lifecycle_environment(
            env,
            project_dir,
            tmpdir,
            Some(&tools.bin_dir),
            tools.project_bins,
            tools.node_gyp.as_ref(),
            selected_headers_dir.as_deref(),
            isolated_npm_configs.as_ref(),
        )
        .into_iter()
        .collect();
        let npm_context = lpm_runner::npm_context::NpmScriptContext::new(
            Some(pkg_name),
            Some(pkg_version),
            package_dir,
            &std::env::current_dir().map_err(|e| e.to_string())?,
        )
        .without_pm_identity()
        .with_npm_command("install");
        let mut dependency_read_dirs = if sandbox_options.build_cache_isolation {
            tools.isolated_build_read_dirs()
        } else {
            tools.sandbox_read_dirs()
        };
        #[cfg(windows)]
        {
            // Break any NTFS hardlinks in every grant root that may contain
            // hardlinked `.lpm` packages before Windows AppContainer writes
            // per-script ACEs so DACL changes never propagate onto shared CAS
            // objects in `~/.lpm/store`.
            for dep_dir in &dependency_read_dirs {
                if dep_dir.is_dir()
                    && let Err(e) = lpm_linker::detach_package_hardlinks(dep_dir)
                {
                    return Err(format!(
                        "failed to detach hardlinks in dependency directory {}: {e}",
                        dep_dir.display()
                    ));
                }
            }
            for write_dir in extra_write_dirs {
                if write_dir.is_dir()
                    && let Err(e) = lpm_linker::detach_package_hardlinks(write_dir)
                {
                    return Err(format!(
                        "failed to detach hardlinks in writable directory {}: {e}",
                        write_dir.display()
                    ));
                }
            }
            for ws_dir in &tools.workspace_read_dirs {
                let ws_nm = ws_dir.dir.join("node_modules");
                let ws_lpm = ws_nm.join(".lpm");
                if ws_lpm.is_dir() {
                    if let Err(e) = lpm_linker::detach_package_hardlinks(&ws_lpm) {
                        return Err(format!(
                            "failed to detach hardlinks in workspace virtual store {}: {e}",
                            ws_lpm.display()
                        ));
                    }
                } else if ws_nm.is_dir()
                    && let Err(e) = lpm_linker::detach_package_hardlinks(&ws_nm)
                {
                    return Err(format!(
                        "failed to detach hardlinks in workspace node_modules {}: {e}",
                        ws_nm.display()
                    ));
                }
            }
            for base in [project_dir, policy_project_dir] {
                let local_nm = base.join("node_modules");
                let local_lpm = local_nm.join(".lpm");
                if local_lpm.is_dir() {
                    if (read_project_full || package_dir == policy_project_dir)
                        && let Err(e) = lpm_linker::detach_package_hardlinks(&local_lpm)
                    {
                        return Err(format!(
                            "failed to detach hardlinks in project virtual store {}: {e}",
                            local_lpm.display()
                        ));
                    }
                } else {
                    // Legacy v1 / hoisted layouts materialize hardlinked packages
                    // directly under `node_modules/` and `.lpm/{wrappers,nested}`
                    // which AppContainer grants recursively even when
                    // `read_project_full == false`.
                    if local_nm.is_dir()
                        && let Err(e) = lpm_linker::detach_package_hardlinks(&local_nm)
                    {
                        return Err(format!(
                            "failed to detach hardlinks in project node_modules {}: {e}",
                            local_nm.display()
                        ));
                    }
                    for pkg_root in lpm_common::project_package_dirs(base) {
                        if pkg_root.is_dir()
                            && let Err(e) = lpm_linker::detach_package_hardlinks(&pkg_root)
                        {
                            return Err(format!(
                                "failed to detach hardlinks in project package dir {}: {e}",
                                pkg_root.display()
                            ));
                        }
                    }
                }
            }
        }
        dependency_read_dirs.extend(managed_runtime_read_roots.iter().cloned());
        if sandbox_options.deny_outbound_network
            && let Some(headers_dir) = &selected_headers_dir
            && headers_root_has_no_symlinks(headers_dir, home_dir, env)
        {
            dependency_read_dirs.push(headers_dir.clone());
        }

        let spec = SandboxSpec {
            package_dir: package_dir.to_path_buf(),
            project_dir: policy_project_dir.to_path_buf(),
            package_name: pkg_name.to_string(),
            package_version: pkg_version.to_string(),
            store_root: store_root.to_path_buf(),
            home_dir: home_dir.to_path_buf(),
            tmpdir: tmpdir.to_path_buf(),
            read_project_full,
            secret_read_allow: extra_secret_read_allow.to_vec(),
            dependency_read_dirs,
            dependency_links: tools.dependency_links.clone(),
            // A cached build's output may come only from what its key
            // covers, so what it reads is never widened.
            dependency_package_roots: if sandbox_options.build_cache_isolation {
                Vec::new()
            } else {
                store_package_roots(project_dir, explicit_lpm_root)
            },
            workspace_read_dirs: tools.workspace_read_dirs.clone(),
            source_read_dirs: Vec::new(),
            unix_socket_connect_allow: unix_socket_connect_allow.to_vec(),
            extra_write_dirs: extra_write_dirs.to_vec(),
        };
        let gyp_scratch_dirs = lpm_sandbox::gyp_target_write_dirs(&spec);
        let options = lifecycle_sandbox_options(
            sandbox_options,
            base_envs
                .iter()
                .map(|(name, value)| (name.as_os_str(), value.as_os_str())),
        );
        let sandbox = new_for_platform_with_options(spec, sandbox_mode, options)
            .map_err(|e| format!("sandbox init failed: {e}"))?;
        Ok(Self {
            sandbox,
            sandbox_mode,
            package_dir: package_dir.to_path_buf(),
            base_envs,
            npm_context,
            gyp_scratch_dirs,
        })
    }

    pub(super) fn execute_phase(
        &self,
        cmd: &str,
        phase: &str,
        timeout: &Duration,
        cancelled: &AtomicBool,
        json_output: bool,
    ) -> Result<PhaseObservation, PhaseFailure> {
        if cancelled.load(Ordering::Acquire) {
            return Err(PhaseFailure::interrupted());
        }
        let mut envs = self.base_envs.clone();
        self.npm_context.apply(&mut envs, phase, cmd);
        let envs = envs.into_iter().collect::<Vec<_>>();

        let start = std::time::Instant::now();

        if cancelled.load(Ordering::Acquire) {
            return Err(PhaseFailure::interrupted());
        }
        let (mut child, _directory) = spawn_with_sandbox(
            self.sandbox.as_ref(),
            self.sandbox_mode,
            cmd,
            &self.package_dir,
            &envs,
            lpm_sandbox::SandboxStdio::Inherit,
            None,
        )?;
        let output_readers = spawn_sanitized_output_readers(&mut child, json_output);

        let output = wait_with_timeout_or_cancel(child, timeout, cancelled, INTERRUPTED);
        let observation = output_readers.finish_and_join();

        match output {
            Ok(status) => {
                if cancelled.load(Ordering::Acquire) {
                    return Err(PhaseFailure::interrupted());
                }
                if status.success() {
                    let elapsed = start.elapsed();
                    tracing::debug!("script completed in {:.1}s", elapsed.as_secs_f64());
                    Ok(observation)
                } else {
                    Err(PhaseFailure::exited(status.code(), observation))
                }
            }
            Err(e) => Err(PhaseFailure::other(e, observation)),
        }
    }
}

const INTERRUPTED: &str = "Lifecycle script interrupted";

/// Bounded diagnostic signals observed from sanitized child stdout/stderr.
/// Never used to grant authorization or determine build-cache validity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct PhaseObservation {
    pub(super) saw_eacces_or_eperm: bool,
    pub(super) saw_prisma_schema_denied: bool,
    pub(super) saw_git_hook_unavailable: bool,
    pub(super) saw_node_modules_bin_denied: bool,
    pub(super) saw_node_modules_cache_denied: bool,
    pub(super) saw_mongodb_binary_failed: bool,
    pub(super) saw_bun_unsupported_pm: bool,
    pub(super) saw_opencode_install_failed: bool,
    pub(super) saw_home_state_denied: bool,
    pub(super) saw_network_error: bool,
    pub(super) saw_node_gyp_headers_error: bool,
}

impl PhaseObservation {
    pub(super) fn observe_line(&mut self, line: &str) {
        let lower = line.to_ascii_lowercase();
        let is_perm_denied = lower.contains("eacces")
            || lower.contains("eperm")
            || lower.contains("permission denied")
            || lower.contains("operation not permitted");
        if is_perm_denied {
            self.saw_eacces_or_eperm = true;
        }
        if is_perm_denied && lower.contains("schema.prisma") {
            self.saw_prisma_schema_denied = true;
        }
        if lower.contains("not a git repository")
            || lower.contains("can't find .git")
            || lower.contains("cannot find .git")
            || lower.contains("skipping git hooks")
            || lower.contains("git directory not found")
            || (is_perm_denied && lower.contains(".git"))
        {
            self.saw_git_hook_unavailable = true;
        }
        if is_perm_denied
            && (lower.contains("node_modules/.bin") || lower.contains("node_modules\\.bin"))
        {
            self.saw_node_modules_bin_denied = true;
        }
        if is_perm_denied
            && (lower.contains("node_modules/.cache") || lower.contains("node_modules\\.cache"))
        {
            self.saw_node_modules_cache_denied = true;
        }
        if lower.contains("mongodb-memory-server")
            && (lower.contains("failed to find")
                || lower.contains("failed to download")
                || lower.contains("unable to download")
                || is_perm_denied)
        {
            self.saw_mongodb_binary_failed = true;
        }
        if lower.contains("doesn't seem to support bun") {
            self.saw_bun_unsupported_pm = true;
        }
        if lower.contains("failed to install the right opencode") {
            self.saw_opencode_install_failed = true;
        }
        if is_perm_denied
            && (lower.contains("/.local")
                || lower.contains("/.config")
                || lower.contains("\\.local")
                || lower.contains("\\.config"))
        {
            self.saw_home_state_denied = true;
        }
        if lower.contains("eai_again")
            || lower.contains("enotfound")
            || lower.contains("econnrefused")
            || lower.contains("enetunreach")
            || lower.contains("ehostunreach")
            || lower.contains("etimedout")
            || lower.contains("fetch failed")
            || lower.contains("getaddrinfo")
            || lower.contains("unable to download")
            || lower.contains("failed to download")
            || lower.contains("download failed")
            || lower.contains("connect eacces")
            || lower.contains("connect eperm")
            || lower.contains("socket hang up")
        {
            self.saw_network_error = true;
        }
        if (lower.contains("node-gyp") || lower.contains("gyp err!"))
            && (lower.contains("installversion")
                || lower.contains("node-gyp")
                    && (is_perm_denied || lower.contains("headers") || lower.contains("download")))
        {
            self.saw_node_gyp_headers_error = true;
        }
    }

    fn merge(&mut self, other: &Self) {
        self.saw_eacces_or_eperm |= other.saw_eacces_or_eperm;
        self.saw_prisma_schema_denied |= other.saw_prisma_schema_denied;
        self.saw_git_hook_unavailable |= other.saw_git_hook_unavailable;
        self.saw_node_modules_bin_denied |= other.saw_node_modules_bin_denied;
        self.saw_node_modules_cache_denied |= other.saw_node_modules_cache_denied;
        self.saw_mongodb_binary_failed |= other.saw_mongodb_binary_failed;
        self.saw_bun_unsupported_pm |= other.saw_bun_unsupported_pm;
        self.saw_opencode_install_failed |= other.saw_opencode_install_failed;
        self.saw_home_state_denied |= other.saw_home_state_denied;
        self.saw_network_error |= other.saw_network_error;
        self.saw_node_gyp_headers_error |= other.saw_node_gyp_headers_error;
    }
}

/// Bounded streaming line scanner that feeds [`PhaseObservation`] without
/// retaining child output history.
#[derive(Default)]
struct BoundedLineScanner {
    line: String,
    observation: PhaseObservation,
}

impl BoundedLineScanner {
    const MAX_LINE_BYTES: usize = 512;

    fn push_str(&mut self, chunk: &str) {
        for ch in chunk.chars() {
            if ch == '\n' || ch == '\r' {
                if !self.line.is_empty() {
                    self.observation.observe_line(&self.line);
                    self.line.clear();
                }
            } else if self.line.len() + ch.len_utf8() <= Self::MAX_LINE_BYTES {
                self.line.push(ch);
            }
        }
    }

    fn finish(mut self) -> PhaseObservation {
        if !self.line.is_empty() {
            self.observation.observe_line(&self.line);
            self.line.clear();
        }
        self.observation
    }
}

/// Why a lifecycle script phase failed.
#[derive(Debug)]
pub(super) struct PhaseFailure {
    reason: String,
    exit_code: Option<i32>,
    is_child_exit: bool,
    observation: PhaseObservation,
}

impl PhaseFailure {
    pub(super) fn interrupted() -> Self {
        Self {
            reason: INTERRUPTED.to_owned(),
            exit_code: None,
            is_child_exit: false,
            observation: PhaseObservation::default(),
        }
    }

    /// A script that ended with `code`, `None` when a signal stopped it.
    pub(super) fn exited(code: Option<i32>, observation: PhaseObservation) -> Self {
        Self {
            reason: format!("exit code {}", code.unwrap_or(-1)),
            exit_code: code,
            is_child_exit: true,
            observation,
        }
    }

    fn other(reason: String, observation: PhaseObservation) -> Self {
        Self {
            reason,
            exit_code: None,
            is_child_exit: false,
            observation,
        }
    }

    /// What went wrong, for the failure line.
    pub(super) fn reason(&self) -> &str {
        &self.reason
    }

    /// The code the script exited with, when it ran to its end and failed.
    /// `None` when a signal, its timeout or an interrupt stopped it, or it
    /// never started.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(super) fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// True only when the child process actually started and exited normally
    /// with a non-zero exit code (not a signal death, sandbox init failure,
    /// timeout, or Ctrl-C interrupt).
    pub(super) fn is_child_exit(&self) -> bool {
        self.is_child_exit && self.exit_code.is_some()
    }

    pub(super) fn observation(&self) -> &PhaseObservation {
        &self.observation
    }
}

impl From<String> for PhaseFailure {
    fn from(reason: String) -> Self {
        Self {
            reason,
            exit_code: None,
            is_child_exit: false,
            observation: PhaseObservation::default(),
        }
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_script(
    cmd: &str,
    phase: &str,
    tools: &super::lifecycle_tools::LifecycleTools,
    pkg_name: &str,
    pkg_version: &str,
    package_dir: &Path,
    project_dir: &Path,
    env: &super::sandbox_env::ChildEnvironment,
    timeout: &Duration,
    cancelled: &AtomicBool,
    sandbox_mode: SandboxMode,
    read_project_full: bool,
    sandbox_options: &lpm_sandbox::SandboxOptions,
    extra_write_dirs: &[PathBuf],
    extra_secret_read_allow: &[PathBuf],
    store_root: &Path,
    home_dir: &Path,
    tmpdir: &Path,
    json_output: bool,
    policy_project_dir: &Path,
) -> Result<(), PhaseFailure> {
    if cancelled.load(Ordering::Acquire) {
        return Err(PhaseFailure::interrupted());
    }
    let prepared = PreparedPackageScripts::new(
        tools,
        pkg_name,
        pkg_version,
        package_dir,
        project_dir,
        env,
        &[],
        sandbox_mode,
        read_project_full,
        sandbox_options,
        extra_write_dirs,
        extra_secret_read_allow,
        &[],
        None,
        store_root,
        None,
        home_dir,
        tmpdir,
        policy_project_dir,
    )?;
    prepared
        .execute_phase(cmd, phase, timeout, cancelled, json_output)
        .map(|_| ())
}

/// Settings that keep a package manager started by a dependency's
/// lifecycle script from running the lifecycle scripts of whatever it
/// installs, so approving one package's script never approves others.
/// npm's and pnpm's settings also outrank their approval lists
/// (`allowScripts`, `allowBuilds`, `dangerously-allow-all-*`).
///
/// pnpm 11 reads only its own `pnpm_config_` prefix. Yarn 2+ still
/// builds a dependency its project marks `dependenciesMeta.<name>.built`,
/// and bun has no environment switch; the static gate and the reach scan
/// cover those.
const NESTED_INSTALL_SCRIPT_GUARD: [(&str, &str); 3] = [
    ("npm_config_ignore_scripts", "true"),
    ("pnpm_config_ignore_scripts", "true"),
    ("YARN_ENABLE_SCRIPTS", "false"),
];

/// Where node-pre-gyp and other build tools look for `node-gyp` before
/// they search `PATH`, as npm sets it.
pub const NPM_CONFIG_NODE_GYP: &str = "npm_config_node_gyp";

/// The settings node-gyp reads its headers folder from, the one LPM sets
/// first. A caller that set either keeps its choice.
const NODE_GYP_HEADERS_DIR: [&str; 2] = ["npm_config_devdir", "npm_package_config_node_gyp_devdir"];

/// Distinct empty npm userconfig and globalconfig files created inside the
/// private per-package scratch directory so nested `npm`/`npx` calls neither
/// read host configuration nor abort on double-loading `/dev/null`.
#[derive(Debug, Clone)]
pub(super) struct IsolatedNpmConfigs {
    pub(super) userconfig: PathBuf,
    pub(super) globalconfig: PathBuf,
}

pub(super) fn prepare_isolated_npm_configs(tmpdir: &Path) -> Result<IsolatedNpmConfigs, String> {
    let userconfig = tmpdir.join(".lpm-npm-userconfig");
    let globalconfig = tmpdir.join(".lpm-npm-globalconfig");
    for path in [&userconfig, &globalconfig] {
        create_empty_regular_config_file(path)?;
    }
    Ok(IsolatedNpmConfigs {
        userconfig,
        globalconfig,
    })
}

fn create_empty_regular_config_file(path: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "refusing to use non-regular isolated npm config path {}",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|error| {
        format!(
            "failed to prepare isolated npm config {}: {error}",
            path.display()
        )
    })?;
    let meta = std::fs::symlink_metadata(path).map_err(|error| {
        format!(
            "failed to verify isolated npm config {}: {error}",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "isolated npm config {} is not a regular file",
            path.display()
        ));
    }
    Ok(())
}

/// Ordered candidate roots where `node-gyp` caches Node headers on this
/// platform. Shared by strict sandbox header selection, sandbox read rules,
/// and build-cache fingerprinting so all three stay in sync.
pub(super) fn node_gyp_header_candidate_roots(
    home_dir: &Path,
    env: &super::sandbox_env::ChildEnvironment,
) -> Vec<PathBuf> {
    let mut roots = Vec::with_capacity(3);
    #[cfg(target_os = "linux")]
    {
        if let Some(xdg) = find_env_case_insensitive(env, "XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            roots.push(xdg.join("node-gyp"));
        }
        roots.push(home_dir.join(".cache").join("node-gyp"));
        roots.push(home_dir.join(".node-gyp"));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = env;
        roots.push(home_dir.join("Library").join("Caches").join("node-gyp"));
        roots.push(home_dir.join(".node-gyp"));
    }
    #[cfg(windows)]
    {
        if let Some(local) = find_env_case_insensitive(env, "LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            roots.push(local.join("node-gyp").join("Cache"));
        }
        roots.push(
            home_dir
                .join("AppData")
                .join("Local")
                .join("node-gyp")
                .join("Cache"),
        );
        roots.push(home_dir.join(".node-gyp"));
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = env;
        roots.push(home_dir.join(".node-gyp"));
    }
    let mut deduped = Vec::with_capacity(roots.len());
    for root in roots {
        if !deduped.contains(&root) {
            deduped.push(root);
        }
    }
    deduped
}

fn headers_version_dir_is_usable(dir: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if !meta.is_dir() || lpm_common::is_symlink_or_junction(&meta) {
        return false;
    }
    let install_ver = dir.join("installVersion");
    let header_file = dir.join("include").join("node").join("node_version.h");
    let is_real_file = |p: &Path| {
        std::fs::symlink_metadata(p)
            .is_ok_and(|m| m.is_file() && !lpm_common::is_symlink_or_junction(&m))
    };
    is_real_file(&install_ver) || is_real_file(&header_file)
}

fn dir_has_cached_node_gyp_headers_for_version(root: &Path, node_version: &str) -> bool {
    let clean = node_version.trim().trim_start_matches(['v', 'V']);
    if clean.is_empty() || clean.contains(['/', '\\']) || clean.contains("..") {
        return false;
    }
    headers_version_dir_is_usable(&root.join(clean))
}

fn dir_has_cached_node_gyp_headers(root: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        if entry
            .file_type()
            .is_ok_and(|kind| kind.is_dir() && !kind.is_symlink())
            && headers_version_dir_is_usable(&entry.path())
        {
            return true;
        }
    }
    false
}

/// Rejects any candidate `node-gyp` header root that is itself a symlink,
/// contains parent traversal (`..`), traverses a symlink component under its
/// home/cache base, has a symlinked cache base (`XDG_CACHE_HOME` /
/// `LOCALAPPDATA`), or does not reside under any verified base directory.
pub(super) fn headers_root_has_no_symlinks(
    root: &Path,
    home_dir: &Path,
    env: &super::sandbox_env::ChildEnvironment,
) -> bool {
    if root
        .components()
        .any(|comp| matches!(comp, std::path::Component::ParentDir))
    {
        return false;
    }
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return false;
    };
    if !root_meta.is_dir() || lpm_common::is_symlink_or_junction(&root_meta) {
        return false;
    }

    let canon_home = home_dir.canonicalize().ok();
    if let Some(canon_home) = canon_home.as_deref()
        && let Ok(rel) = root
            .strip_prefix(home_dir)
            .or_else(|_| root.strip_prefix(canon_home))
    {
        let mut cursor = canon_home.to_path_buf();
        for comp in rel.components() {
            cursor.push(comp);
            let Ok(meta) = std::fs::symlink_metadata(&cursor) else {
                return false;
            };
            if lpm_common::is_symlink_or_junction(&meta) {
                return false;
            }
        }
        return true;
    }

    for key in ["XDG_CACHE_HOME", "LOCALAPPDATA"] {
        let Some(val) = find_env_case_insensitive(env, key) else {
            continue;
        };
        let base = PathBuf::from(val);
        if !base.is_absolute()
            || base
                .components()
                .any(|comp| matches!(comp, std::path::Component::ParentDir))
        {
            continue;
        }
        let Ok(rel) = root.strip_prefix(&base) else {
            continue;
        };
        let Ok(base_meta) = std::fs::symlink_metadata(&base) else {
            return false;
        };
        if !base_meta.is_dir() || lpm_common::is_symlink_or_junction(&base_meta) {
            return false;
        }
        if let Some(canon_home) = canon_home.as_deref()
            && let Ok(base_rel) = base
                .strip_prefix(home_dir)
                .or_else(|_| base.strip_prefix(canon_home))
        {
            let mut cursor = canon_home.to_path_buf();
            for comp in base_rel.components() {
                cursor.push(comp);
                let Ok(meta) = std::fs::symlink_metadata(&cursor) else {
                    return false;
                };
                if lpm_common::is_symlink_or_junction(&meta) {
                    return false;
                }
            }
        }
        let mut cursor = base;
        for comp in rel.components() {
            cursor.push(comp);
            let Ok(meta) = std::fs::symlink_metadata(&cursor) else {
                return false;
            };
            if lpm_common::is_symlink_or_junction(&meta) {
                return false;
            }
        }
        return true;
    }
    false
}

/// Where a script that runs in the sandbox is told to look for or store
/// `node-gyp` Node headers. Under strict mode (`deny_outbound_network`),
/// prefers the first symlink-free platform cache root holding headers for the
/// active Node version, falling back to any usable cached version before
/// returning `None`. Under default enforcing mode on macOS/Windows, redirects
/// downloads to `~/.node-gyp`.
pub(super) fn sandboxed_headers_dir(
    sandbox_mode: SandboxMode,
    sandbox_options: &lpm_sandbox::SandboxOptions,
    home_dir: &Path,
    env: &super::sandbox_env::ChildEnvironment,
    active_node_version: Option<&str>,
) -> Option<PathBuf> {
    if !matches!(sandbox_mode, SandboxMode::Enforce) {
        return None;
    }
    if sandbox_options.deny_outbound_network {
        let candidates: Vec<PathBuf> = node_gyp_header_candidate_roots(home_dir, env)
            .into_iter()
            .filter(|root| headers_root_has_no_symlinks(root, home_dir, env))
            .collect();
        if let Some(version) = active_node_version
            && let Some(matched) = candidates
                .iter()
                .find(|root| dir_has_cached_node_gyp_headers_for_version(root, version))
        {
            return Some(matched.clone());
        }
        return candidates
            .into_iter()
            .find(|root| dir_has_cached_node_gyp_headers(root));
    }
    cfg!(any(target_os = "macos", windows)).then(|| home_dir.join(".node-gyp"))
}

/// Makes cmd.exe leave the current directory, which is the package's, out of
/// its search for commands named without a path.
const NO_CURRENT_DIRECTORY_SEARCH: (&str, &str) = ("NoDefaultCurrentDirectoryInExePath", "1");

/// With `project_bins`, the `PATH` is npm's: `bin_dir`, the project's
/// `node_modules/.bin`, then the caller's own entries. Without it, a package
/// supplies commands through `bin_dir` alone: the caller's entries that could
/// hold a package's commands are dropped, and cmd.exe doesn't search the
/// package's directory.
///
/// npm's own `node-gyp`, when offered, follows every command a package
/// supplies and precedes the caller's entries, as npm orders it.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_lifecycle_environment(
    env: &super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
    tmpdir: &Path,
    bin_dir: Option<&Path>,
    project_bins: bool,
    node_gyp: Option<&super::lifecycle_tools::OfferedNodeGyp>,
    headers_dir: Option<&Path>,
    isolated_npm_configs: Option<&IsolatedNpmConfigs>,
) -> Vec<(OsString, OsString)> {
    let parent_path = inherited_path(find_env_case_insensitive(env, "PATH"));
    let separator = if cfg!(windows) { ";" } else { ":" };
    let mut path_value = OsString::new();
    let mut push_entry = |entry: &OsStr| {
        if !path_value.is_empty() {
            path_value.push(separator);
        }
        path_value.push(entry);
    };
    // cmd.exe hands a command found through a `\\?\` entry that prefix as
    // its own folder (`%~dp0`), and Node can't start the script a command
    // shim then names with it.
    if let Some(bin_dir) = bin_dir {
        push_entry(lpm_common::symlink::windows_plain_path(bin_dir).as_os_str());
    }
    if project_bins {
        push_entry(project_bin_dir(project_dir).as_os_str());
    }
    if let Some(node_gyp) = node_gyp {
        push_entry(lpm_common::symlink::windows_plain_path(&node_gyp.command_dir).as_os_str());
    }
    if project_bins {
        push_entry(parent_path);
    } else {
        push_entry(&host_path(parent_path, project_dir));
    }
    let mut envs: Vec<(OsString, OsString)> =
        Vec::with_capacity(env.len() + 6 + NESTED_INSTALL_SCRIPT_GUARD.len());
    envs.extend(
        env.iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case("PATH")
                    && (node_gyp.is_none() || !k.eq_ignore_ascii_case(NPM_CONFIG_NODE_GYP))
                    && !k.eq_ignore_ascii_case("INIT_CWD")
                    && !k.eq_ignore_ascii_case("TMPDIR")
                    && !k.eq_ignore_ascii_case("TMP")
                    && !k.eq_ignore_ascii_case("TEMP")
                    && (isolated_npm_configs.is_none()
                        || (!k.eq_ignore_ascii_case("NPM_CONFIG_USERCONFIG")
                            && !k.eq_ignore_ascii_case("NPM_CONFIG_GLOBALCONFIG")))
                    && !NESTED_INSTALL_SCRIPT_GUARD
                        .iter()
                        .any(|(name, _)| k.eq_ignore_ascii_case(name))
                    && (project_bins || !k.eq_ignore_ascii_case(NO_CURRENT_DIRECTORY_SEARCH.0))
            })
            .map(|(k, v)| (k.clone(), v.clone())),
    );
    envs.push(("INIT_CWD".into(), project_dir.as_os_str().to_owned()));
    envs.push(("PATH".into(), path_value));
    if let Some(node_gyp) = node_gyp {
        envs.push((
            NPM_CONFIG_NODE_GYP.into(),
            node_gyp.script.as_os_str().to_owned(),
        ));
    }
    let caller_chose = NODE_GYP_HEADERS_DIR
        .iter()
        .any(|name| find_env_case_insensitive(env, name).is_some());
    if !caller_chose && let Some(headers_dir) = headers_dir {
        envs.push((
            NODE_GYP_HEADERS_DIR[0].into(),
            headers_dir.as_os_str().to_owned(),
        ));
    }
    let tmp = tmpdir.as_os_str();
    envs.push(("TMPDIR".into(), tmp.to_owned()));
    envs.push(("TMP".into(), tmp.to_owned()));
    envs.push(("TEMP".into(), tmp.to_owned()));
    if let Some(configs) = isolated_npm_configs {
        envs.push((
            "NPM_CONFIG_USERCONFIG".into(),
            configs.userconfig.as_os_str().to_owned(),
        ));
        envs.push((
            "NPM_CONFIG_GLOBALCONFIG".into(),
            configs.globalconfig.as_os_str().to_owned(),
        ));
    }
    envs.extend(xcrun_cache_variable(tmpdir));
    envs.extend(
        NESTED_INSTALL_SCRIPT_GUARD
            .iter()
            .map(|(name, value)| ((*name).into(), (*value).into())),
    );
    if !project_bins {
        envs.push((
            NO_CURRENT_DIRECTORY_SEARCH.0.into(),
            NO_CURRENT_DIRECTORY_SEARCH.1.into(),
        ));
    }
    envs
}

/// The entries of `path` where no package's command can sit: an absolute
/// directory outside every `node_modules` and outside the project's `.lpm`.
/// The rest hold what dependencies declare, such as the project's `.bin`
/// when LPM was started from a package script, or are the current
/// directory, through an empty or relative entry. The project's own
/// directories stay: a Python environment or a toolchain kept in the
/// project is the user's, and a green tool may need it.
///
/// When no entry is left the system directories stand in, because the
/// shell reads an empty `PATH` component as the current directory.
pub(super) fn host_path(path: &OsStr, project_dir: &Path) -> OsString {
    let lpm_state = project_dir.join(".lpm");
    let resolved_lpm_state = lpm_state.canonicalize().ok();
    let host = std::env::split_paths(path).filter(|entry| {
        if !entry.is_absolute() {
            return false;
        }
        let resolved = entry.canonicalize().unwrap_or_else(|_| entry.clone());
        !entry.starts_with(&lpm_state)
            && !resolved_lpm_state
                .as_ref()
                .is_some_and(|state| resolved.starts_with(state))
            && !resolved
                .components()
                .chain(entry.components())
                .any(|component| component.as_os_str() == "node_modules")
    });
    let host = std::env::join_paths(host).unwrap_or_default();
    if host.is_empty() {
        inherited_path(None).to_owned()
    } else {
        host
    }
}

/// The store folders that hold installed packages, resolved, which a macOS
/// sandbox may grant whole when it can't list a script's every dependency
/// ([`lpm_sandbox::SandboxSpec::dependency_package_roots`]). Taken from the
/// LPM home, not a spec's `store_root`, which a publish script runs with a
/// store of its own. Each must be the store's own `links` folder, never a
/// link to one, so a stale link can't widen a grant to wherever it leads.
/// Other backends never widen, so they get none.
fn store_package_roots(
    project_dir: &Path,
    explicit_lpm_root: Option<&lpm_common::LpmRoot>,
) -> Vec<PathBuf> {
    if !cfg!(target_os = "macos") {
        return Vec::new();
    }
    let mut roots = Vec::new();
    let owned_root;
    let resolved_root = match explicit_lpm_root {
        Some(root) => Some(root),
        None => {
            owned_root = super::active_rebuild_lpm_root().ok();
            owned_root.as_ref()
        }
    };
    if let Some(lpm_root) = resolved_root {
        roots.extend(
            [
                lpm_store::v2::StoreV2Paths::from_lpm_root(lpm_root).links_root(),
                lpm_store::v2::StoreV2Paths::from_lpm_root_v3(lpm_root).links_root(),
            ]
            .into_iter()
            .filter(|links| {
                links.symlink_metadata().is_ok_and(|metadata| {
                    metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata)
                })
            })
            .filter_map(|links| links.canonicalize().ok())
            .filter(|links| links.file_name().is_some_and(|name| name == "links")),
        );
    }
    let (local_links, _) = lpm_linker::v2::resolve_installed_virtual_store_root(project_dir);
    let local_links_is_real = local_links
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata));
    let parent_is_real = local_links.parent().is_some_and(|parent| {
        parent.symlink_metadata().is_ok_and(|metadata| {
            metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata)
        })
    });
    if local_links_is_real
        && parent_is_real
        && let Ok(canonical) = local_links.canonicalize()
        && canonical.file_name().and_then(|n| n.to_str()) == Some(".lpm")
        && canonical
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            == Some("node_modules")
    {
        roots.push(canonical);
    }
    roots
}

/// — resolve the live per-package directory where lifecycle
/// scripts should `current_dir` to.
///
/// **Why this matters.** Previously, `execute_script` passed
/// `pkg.store_path` (the global `~/.lpm/store/v1/<pkg>@<ver>/` location)
/// as the script's working directory. Scripts that resolve sibling
/// dependencies via `require.resolve()` failed because the global store
/// has no `node_modules/` upstream — Node's module resolution walks
/// from `__dirname` upward looking for `node_modules/` directories, and
/// in the global store there are none until you reach `~/.lpm/store/`
/// (and even then, no sibling deps for the package). esbuild's
/// `install.js` is the canonical reproducer: it does
/// `require.resolve('@esbuild/<platform>/bin/esbuild')` which fails
/// with "Failed to find package @esbuild/<platform> on the file
/// system" before falling through to a network-install fallback.
///
/// **Two layouts to handle.** The default isolated linker places each
/// package at `<project>/.lpm/wrappers/<safe_name>@<version>/node_modules/<name>/`
/// with sibling deps symlinked into the same wrapper's
/// `node_modules/`. The opt-in hoisted linker (`LPM_LINKER=hoisted`)
/// places packages at `<project>/node_modules/<name>/` with all deps
/// hoisted to the root `node_modules/`; its incremental state lives
/// at `<project>/.lpm/hoisted/metadata.json` (post-symmetry), but the
/// per-package directory probe in this function only cares about the
/// hoisted *package* location, which is unchanged. We probe both
/// Spawn a lifecycle script through the sandbox backend. The caller
/// must pass an already-resolved live package directory; this helper
/// only prepares the command and delegates containment to `lpm_sandbox`.
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_lifecycle_child(
    cmd: &str,
    pkg_name: &str,
    pkg_version: &str,
    package_dir: &Path,
    project_dir: &Path,
    envs: &[(OsString, OsString)],
    sandbox_mode: SandboxMode,
    read_project_full: bool,
    sandbox_options: &lpm_sandbox::SandboxOptions,
    extra_write_dirs: &[PathBuf],
    extra_secret_read_allow: &[PathBuf],
    reads: &PublishReads,
    store_root: &Path,
    home_dir: &Path,
    tmpdir: &Path,
    stdin: lpm_sandbox::SandboxStdio,
    retained_directory: Option<&cap_std::fs::Dir>,
) -> Result<
    (
        std::process::Child,
        Option<lpm_common::script_directory::ScriptDirectory>,
    ),
    String,
> {
    use lpm_sandbox::{SandboxSpec, new_for_platform_with_options};

    if let Some(directory) = retained_directory {
        validate_retained_lifecycle_directory(package_dir, directory)?;
    }

    #[cfg(windows)]
    {
        for dep_dir in reads
            .dependency_dirs
            .iter()
            .chain(reads.source_dirs.iter())
            .chain(extra_write_dirs.iter())
        {
            if dep_dir.is_dir()
                && let Err(e) = lpm_linker::detach_package_hardlinks(dep_dir)
            {
                return Err(format!(
                    "failed to detach hardlinks in lifecycle directory {}: {e}",
                    dep_dir.display()
                ));
            }
        }
        let local_nm = project_dir.join("node_modules");
        let local_lpm = local_nm.join(".lpm");
        if local_lpm.is_dir() {
            if (read_project_full || package_dir == project_dir)
                && let Err(e) = lpm_linker::detach_package_hardlinks(&local_lpm)
            {
                return Err(format!(
                    "failed to detach hardlinks in project virtual store {}: {e}",
                    local_lpm.display()
                ));
            }
        } else {
            if local_nm.is_dir()
                && let Err(e) = lpm_linker::detach_package_hardlinks(&local_nm)
            {
                return Err(format!(
                    "failed to detach hardlinks in project node_modules {}: {e}",
                    local_nm.display()
                ));
            }
            for pkg_root in lpm_common::project_package_dirs(project_dir) {
                if pkg_root.is_dir()
                    && let Err(e) = lpm_linker::detach_package_hardlinks(&pkg_root)
                {
                    return Err(format!(
                        "failed to detach hardlinks in project package dir {}: {e}",
                        pkg_root.display()
                    ));
                }
            }
        }
    }

    let spec = SandboxSpec {
        package_dir: package_dir.to_path_buf(),
        project_dir: project_dir.to_path_buf(),
        package_name: pkg_name.to_string(),
        package_version: pkg_version.to_string(),
        store_root: store_root.to_path_buf(),
        home_dir: home_dir.to_path_buf(),
        tmpdir: tmpdir.to_path_buf(),
        read_project_full,
        secret_read_allow: extra_secret_read_allow.to_vec(),
        dependency_read_dirs: reads.dependency_dirs.clone(),
        dependency_links: Vec::new(),
        dependency_package_roots: store_package_roots(project_dir, None),
        workspace_read_dirs: Vec::new(),
        source_read_dirs: reads.source_dirs.clone(),
        // Only the publish lifecycle spawns here, with the network denied,
        // where no socket is reachable.
        unix_socket_connect_allow: Vec::new(),
        extra_write_dirs: extra_write_dirs.to_vec(),
    };
    // thread the resolved `[sandbox] allow-degraded`
    // opt-in through so per-package sandbox construction picks the
    // same posture the pre-probe used. Posture mismatches between
    // pre-probe and per-package construction would surface as a
    // visible behavior change midway through an install, which is
    // exactly the inconsistency the shared `sandbox_options` value
    // exists to prevent.
    let options = lifecycle_sandbox_options(
        sandbox_options,
        envs.iter()
            .map(|(name, value)| (name.as_os_str(), value.as_os_str())),
    );
    let sandbox = new_for_platform_with_options(spec, sandbox_mode, options)
        .map_err(|e| format!("sandbox init failed: {e}"))?;

    if let Some(directory) = retained_directory {
        validate_retained_lifecycle_directory(package_dir, directory)?;
    }

    spawn_with_sandbox(
        sandbox.as_ref(),
        sandbox_mode,
        cmd,
        package_dir,
        envs,
        stdin,
        retained_directory,
    )
}

fn spawn_with_sandbox(
    sandbox: &dyn lpm_sandbox::Sandbox,
    sandbox_mode: SandboxMode,
    cmd: &str,
    package_dir: &Path,
    envs: &[(OsString, OsString)],
    stdin: lpm_sandbox::SandboxStdio,
    retained_directory: Option<&cap_std::fs::Dir>,
) -> Result<
    (
        std::process::Child,
        Option<lpm_common::script_directory::ScriptDirectory>,
    ),
    String,
> {
    use lpm_sandbox::{SandboxStdio, SandboxedCommand};

    let (shell_program, shell_args) = platform_shell_invocation(cmd)?;
    // Without the sandbox, cmd.exe reaches a package in a network folder
    // through a drive letter, which the caller keeps until the script has
    // exited. A sandboxed script is left to the sandbox, which refuses a
    // network folder: the access rules it sets name the network path.
    let directory = matches!(sandbox_mode, SandboxMode::Disabled)
        .then(|| lpm_common::script_directory::ScriptDirectory::for_shell(package_dir))
        .transpose()
        .map_err(|error| error.to_string())?;
    let mut sbcmd = SandboxedCommand::new(shell_program);
    for arg in shell_args {
        sbcmd = sbcmd.arg(arg);
    }
    sbcmd = sbcmd
        .current_dir(directory.as_ref().map_or(
            package_dir,
            lpm_common::script_directory::ScriptDirectory::path,
        ))
        .envs_cleared(envs.iter().map(|(k, v)| (k.clone(), v.clone())));
    #[cfg(unix)]
    if let Some(directory) = retained_directory {
        sbcmd = sbcmd.current_dir_from_file(
            directory
                .try_clone()
                .map_err(|error| error.to_string())?
                .into_std_file(),
        );
    }
    #[cfg(not(unix))]
    let _ = retained_directory;
    sbcmd.stdout = SandboxStdio::Piped;
    sbcmd.stderr = SandboxStdio::Piped;
    sbcmd.stdin = stdin;

    let child = sandbox
        .spawn(sbcmd)
        .map_err(|e| format!("failed to spawn: {e}"))?;
    Ok((child, directory))
}

fn validate_retained_lifecycle_directory(
    package_dir: &Path,
    retained_directory: &cap_std::fs::Dir,
) -> Result<(), String> {
    use lpm_common::directory_transaction::{directory_identity, open_directory_nofollow};

    let current = open_directory_nofollow(package_dir).map_err(|error| {
        format!(
            "failed to open publish source directory {}: {error}",
            package_dir.display()
        )
    })?;
    let retained_identity =
        directory_identity(retained_directory).map_err(|error| error.to_string())?;
    let current_identity = directory_identity(&current).map_err(|error| error.to_string())?;
    if current_identity != retained_identity {
        return Err("publish lifecycle directory changed; retry the command".into());
    }
    Ok(())
}

struct OutputReaders {
    stdout: Option<JoinHandle<PhaseObservation>>,
    stderr: Option<JoinHandle<PhaseObservation>>,
    process_finished: Arc<AtomicBool>,
}

impl OutputReaders {
    fn finish_and_join(self) -> PhaseObservation {
        self.process_finished.store(true, Ordering::Release);
        let mut combined = PhaseObservation::default();
        if let Some(handle) = self.stdout
            && let Ok(obs) = handle.join()
        {
            combined.merge(&obs);
        }
        if let Some(handle) = self.stderr
            && let Ok(obs) = handle.join()
        {
            combined.merge(&obs);
        }
        combined
    }
}

fn spawn_sanitized_output_readers(child: &mut Child, stdout_to_stderr: bool) -> OutputReaders {
    let process_finished = Arc::new(AtomicBool::new(false));
    let stdout = child.stdout.take().map(|stdout| {
        let process_finished = Arc::clone(&process_finished);
        std::thread::spawn(move || {
            if stdout_to_stderr {
                copy_sanitized_output(stdout, std::io::stderr(), &process_finished)
            } else {
                copy_sanitized_output(stdout, std::io::stdout(), &process_finished)
            }
        })
    });
    let stderr = child.stderr.take().map(|stderr| {
        let process_finished = Arc::clone(&process_finished);
        std::thread::spawn(move || {
            copy_sanitized_output(stderr, std::io::stderr(), &process_finished)
        })
    });
    OutputReaders {
        stdout,
        stderr,
        process_finished,
    }
}

/// What a publish script reads besides its project.
#[derive(Debug, Default)]
pub struct PublishReads {
    /// Installed dependency directories and the workspace root's metadata.
    pub dependency_dirs: Vec<PathBuf>,
    /// Workspace members the project depends on, read as source.
    pub source_dirs: Vec<PathBuf>,
}

#[allow(clippy::too_many_arguments)]
pub fn execute_publish_lifecycle_script(
    cmd: &str,
    package_name: &str,
    package_version: &str,
    project_dir: &Path,
    retained_directory: &cap_std::fs::Dir,
    envs: &[(OsString, OsString)],
    reads: &PublishReads,
    store_root: &Path,
    home_dir: &Path,
    tmpdir: &Path,
    timeout: Duration,
    retry: Option<&str>,
) -> Result<(), String> {
    let sandbox_options = lpm_sandbox::SandboxOptions {
        allow_degraded: false,
        deny_outbound_network: true,
        build_cache_isolation: true,
        #[cfg(target_os = "linux")]
        virtualize_self_process_group: false,
        #[cfg(target_os = "macos")]
        apple_developer_dir: None,
        #[cfg(target_os = "macos")]
        apple_build_tools: false,
    };
    let (mut child, _directory) = spawn_lifecycle_child(
        cmd,
        package_name,
        package_version,
        project_dir,
        project_dir,
        envs,
        SandboxMode::Enforce,
        false,
        &sandbox_options,
        &[],
        &[],
        reads,
        store_root,
        home_dir,
        tmpdir,
        lpm_sandbox::SandboxStdio::Null,
        Some(retained_directory),
    )?;
    let output_readers = spawn_sanitized_output_readers(&mut child, true);
    let output = wait_with_timeout(child, &timeout);
    output_readers.finish_and_join();
    match output {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(publish_script_failure(
            status.code(),
            retry,
            #[cfg(target_os = "macos")]
            &MacDeveloperDirs,
        )),
        Err(error) => Err(error),
    }
}

/// Why a publish script that exited with `code` failed, with what may help,
/// `retry` saying how to run it again where that is safe. Publish scripts
/// get no `DEVELOPER_DIR`, so on macOS their build tools are those of the
/// system's developer directory in `dirs`.
fn publish_script_failure(
    code: Option<i32>,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))] retry: Option<&str>,
    #[cfg(target_os = "macos")] dirs: &impl AppleDeveloperDirs,
) -> String {
    #[allow(unused_mut)]
    let mut failure = format!("exit code {}", code.unwrap_or(-1));
    #[cfg(target_os = "macos")]
    if let Some(hint) = apple_build_tools_hint(
        code,
        None,
        retry.as_ref().map(|retry| retry as &dyn std::fmt::Display),
        dirs,
    ) {
        failure.push_str(". ");
        failure.push_str(&hint);
    }
    failure
}

#[cfg(unix)]
fn copy_sanitized_output<R, W>(
    mut reader: R,
    mut writer: W,
    process_finished: &AtomicBool,
) -> PhaseObservation
where
    R: Read + std::os::fd::AsRawFd,
    W: Write,
{
    let mut buf = [0_u8; 8192];
    let mut post_finish_bytes = 0_usize;
    let mut scanner = BoundedLineScanner::default();
    loop {
        if !wait_for_unix_output(reader.as_raw_fd(), process_finished) {
            break;
        }
        let read = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => break,
        };
        let lossy = String::from_utf8_lossy(&buf[..read]);
        let safe = sanitize_terminal_multiline(&lossy);
        scanner.push_str(&safe);
        if writer.write_all(safe.as_bytes()).is_err() {
            break;
        }
        if writer.flush().is_err() {
            break;
        }
        if process_finished.load(Ordering::Acquire) {
            post_finish_bytes = post_finish_bytes.saturating_add(read);
            if post_finish_bytes >= 1024 * 1024 {
                break;
            }
        }
    }
    scanner.finish()
}

#[cfg(unix)]
fn wait_for_unix_output(fd: std::os::fd::RawFd, process_finished: &AtomicBool) -> bool {
    wait_for_output(process_finished, |may_wait| {
        look_at_unix_output(fd, may_wait)
    })
    .unwrap_or(false)
}

#[cfg(unix)]
fn look_at_unix_output(fd: std::os::fd::RawFd, may_wait: bool) -> std::io::Result<Looked> {
    let mut poll_fd = libc::pollfd {
        fd,
        events: libc::POLLIN | libc::POLLHUP,
        revents: 0,
    };
    let timeout_ms = if may_wait { 50 } else { 0 };
    // SAFETY: poll_fd points to one initialized pollfd for the duration of
    // the call. The descriptor remains owned by the reader thread.
    let result = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
    if result > 0 {
        return Ok(if poll_fd.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            Looked::Readable
        } else {
            Looked::Closed
        });
    }
    if result == 0 {
        return Ok(Looked::Nothing);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::Interrupted {
        Ok(Looked::Interrupted)
    } else {
        Err(error)
    }
}

#[cfg(windows)]
fn copy_sanitized_output<R, W>(
    mut reader: R,
    mut writer: W,
    process_finished: &AtomicBool,
) -> PhaseObservation
where
    R: Read + std::os::windows::io::AsRawHandle,
    W: Write,
{
    let mut buf = [0_u8; 8192];
    let mut post_finish_bytes = 0_usize;
    let mut scanner = BoundedLineScanner::default();
    loop {
        if !wait_for_windows_output(reader.as_raw_handle(), process_finished) {
            break;
        }
        let read = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => break,
        };
        let lossy = String::from_utf8_lossy(&buf[..read]);
        let safe = sanitize_terminal_multiline(&lossy);
        scanner.push_str(&safe);
        if writer.write_all(safe.as_bytes()).is_err() {
            break;
        }
        if writer.flush().is_err() {
            break;
        }
        if process_finished.load(Ordering::Acquire) {
            post_finish_bytes = post_finish_bytes.saturating_add(read);
            if post_finish_bytes >= 1024 * 1024 {
                break;
            }
        }
    }
    scanner.finish()
}

#[cfg(windows)]
fn wait_for_windows_output(
    handle: std::os::windows::io::RawHandle,
    process_finished: &AtomicBool,
) -> bool {
    wait_for_output(process_finished, |may_wait| {
        look_at_windows_output(handle, may_wait)
    })
    .unwrap_or(false)
}

#[cfg(windows)]
fn look_at_windows_output(
    handle: std::os::windows::io::RawHandle,
    may_wait: bool,
) -> std::io::Result<Looked> {
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;

    let mut available = 0_u32;
    // SAFETY: handle belongs to the reader thread and remains valid for the
    // call. The null buffer requests only the available-byte count.
    let result = unsafe {
        PeekNamedPipe(
            handle as _,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut available,
            std::ptr::null_mut(),
        )
    };
    if result == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if available > 0 {
        return Ok(Looked::Readable);
    }
    if may_wait {
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(Looked::Nothing)
}

#[cfg(not(any(unix, windows)))]
fn copy_sanitized_output<R, W>(
    reader: R,
    writer: W,
    process_finished: &AtomicBool,
) -> PhaseObservation
where
    R: Read,
    W: Write,
{
    copy_sanitized_output_by_reading(reader, writer, process_finished)
}

/// Copies a stream until it ends, for a target that can't ask whether a
/// stream has output. Stopping once the process has ended would drop what
/// it wrote last, so this waits for as long as anything the process
/// started keeps the stream open. Of what arrives after the process ended
/// it copies as much as the other targets do.
#[cfg(any(test, not(any(unix, windows))))]
fn copy_sanitized_output_by_reading<R, W>(
    mut reader: R,
    mut writer: W,
    process_finished: &AtomicBool,
) -> PhaseObservation
where
    R: Read,
    W: Write,
{
    let mut buf = [0_u8; 8192];
    let mut post_finish_bytes = 0_usize;
    let mut scanner = BoundedLineScanner::default();
    loop {
        let read = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => break,
        };
        let lossy = String::from_utf8_lossy(&buf[..read]);
        let safe = sanitize_terminal_multiline(&lossy);
        scanner.push_str(&safe);
        if writer.write_all(safe.as_bytes()).is_err() {
            break;
        }
        if writer.flush().is_err() {
            break;
        }
        if process_finished.load(Ordering::Acquire) {
            post_finish_bytes = post_finish_bytes.saturating_add(read);
            if post_finish_bytes >= 1024 * 1024 {
                break;
            }
        }
    }
    scanner.finish()
}

#[cfg(all(test, unix))]
mod timeout_output_tests {
    use super::{copy_sanitized_output, spawn_sanitized_output_readers};
    use crate::commands::rebuild::process_tree::wait_with_timeout;
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    struct ProcessGuard(u32);

    impl Drop for ProcessGuard {
        fn drop(&mut self) {
            // SAFETY: the PID was written by the isolated fixture process. The
            // guard exists only to ensure a failed assertion cannot leak it.
            unsafe {
                libc::kill(self.0 as libc::pid_t, libc::SIGKILL);
            }
        }
    }

    fn write_detach_helper(path: &std::path::Path) {
        std::fs::write(
            path,
            r#"import os
import sys
import time

if os.fork() != 0:
    os._exit(0)
os.setsid()
if os.fork() != 0:
    os._exit(0)
with open(sys.argv[1], "w", encoding="utf-8") as pid_file:
    pid_file.write(str(os.getpid()))
    pid_file.flush()
time.sleep(4)
"#,
        )
        .unwrap();
    }

    fn wait_for_daemon_pid(pid_file: &std::path::Path) -> u32 {
        let pid_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(text) = std::fs::read_to_string(pid_file)
                && let Ok(pid) = text.parse::<u32>()
            {
                return pid;
            }
            assert!(
                Instant::now() < pid_deadline,
                "detached fixture did not publish its PID"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn timed_out_output_readers_do_not_wait_for_reparented_pipe_holder() {
        let fixture = tempfile::tempdir().unwrap();
        let helper = fixture.path().join("detach.py");
        let pid_file = fixture.path().join("daemon.pid");
        write_detach_helper(&helper);

        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                r#"python3 "$1" "$2" & while [ ! -s "$2" ]; do sleep 0.01; done; sleep 4"#,
                "lpm-timeout-fixture",
            ])
            .arg(&helper)
            .arg(&pid_file)
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let output_readers = spawn_sanitized_output_readers(&mut child, false);

        let daemon_pid = wait_for_daemon_pid(&pid_file);
        let _daemon_guard = ProcessGuard(daemon_pid);

        let start = Instant::now();
        let error = wait_with_timeout(child, &Duration::from_millis(100)).unwrap_err();
        output_readers.finish_and_join();
        let elapsed = start.elapsed();

        assert!(error.starts_with("timeout after "));
        assert!(
            elapsed < Duration::from_secs(2),
            "output readers exceeded lifecycle timeout bound: {elapsed:?}"
        );
    }

    #[test]
    fn completed_output_readers_do_not_wait_for_reparented_pipe_holder() {
        let fixture = tempfile::tempdir().unwrap();
        let helper = fixture.path().join("detach.py");
        let pid_file = fixture.path().join("daemon.pid");
        write_detach_helper(&helper);

        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                r#"python3 "$1" "$2" & while [ ! -s "$2" ]; do sleep 0.01; done; exit 0"#,
                "lpm-completed-fixture",
            ])
            .arg(&helper)
            .arg(&pid_file)
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let output_readers = spawn_sanitized_output_readers(&mut child, false);
        let daemon_pid = wait_for_daemon_pid(&pid_file);
        let _daemon_guard = ProcessGuard(daemon_pid);

        let start = Instant::now();
        let status = wait_with_timeout(child, &Duration::from_secs(2)).unwrap();
        output_readers.finish_and_join();
        let elapsed = start.elapsed();

        assert!(status.success());
        assert!(
            elapsed < Duration::from_secs(2),
            "output readers waited for a completed script's detached pipe holder: {elapsed:?}"
        );
    }

    #[test]
    fn finished_output_reader_drains_bytes_already_in_pipe() {
        let (mut pipe_writer, pipe_reader) = UnixStream::pair().unwrap();
        pipe_writer.write_all(b"lifecycle tail\n").unwrap();
        let finished = AtomicBool::new(true);
        let mut output = Vec::new();

        copy_sanitized_output(pipe_reader, &mut output, &finished);

        assert_eq!(output, b"lifecycle tail\n");
    }
}

/// Case-insensitive env-var lookup against the sanitized env map.
/// Returns the first value whose key matches `target` ignoring ASCII
/// case. POSIX env keys are case-sensitive so this only ever changes
/// behavior on Windows, where `std::env::vars_os()` yields `"Path"`
/// (registry-preserved case) but the rest of the codebase looks up
/// `"PATH"`. Without this helper, lifecycle scripts on Windows ran
/// with the System32-only fallback PATH because the parent PATH
/// pass-through was silently missed.
pub(super) fn find_env_case_insensitive<'a>(
    env: &'a super::sandbox_env::ChildEnvironment,
    target: &str,
) -> Option<&'a OsStr> {
    env.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_os_str())
}

/// The `PATH` a script of the project itself runs with: the project's
/// `node_modules/.bin`, then the caller's entries, or the system
/// directories when the caller has none.
/// A publish script's `PATH`: the project's `node_modules/.bin`, then the
/// workspace root's for a member, then the caller's.
pub fn build_lifecycle_path(
    project_dir: &Path,
    workspace_root: Option<&Path>,
    parent_path: Option<&OsStr>,
) -> OsString {
    let separator = if cfg!(windows) { ";" } else { ":" };
    let mut path = project_bin_dir(project_dir).into_os_string();
    path.push(separator);
    if let Some(root) = workspace_root {
        path.push(project_bin_dir(root));
        path.push(separator);
    }
    path.push(inherited_path(parent_path));
    path
}

fn project_bin_dir(project_dir: &Path) -> PathBuf {
    lpm_common::symlink::windows_plain_path(project_dir)
        .join("node_modules")
        .join(".bin")
}

/// The caller's `PATH`, or the system directories when it has none.
pub(super) fn inherited_path(parent_path: Option<&OsStr>) -> &OsStr {
    #[cfg(windows)]
    let fallback = r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem";
    #[cfg(not(windows))]
    let fallback = "/usr/bin:/bin";
    parent_path.unwrap_or(OsStr::new(fallback))
}

/// Returns an absolute system shell path so package-local PATH entries cannot
/// intercept lifecycle execution before the approved command starts.
#[cfg_attr(not(windows), allow(clippy::unnecessary_wraps))]
pub(super) fn platform_shell_invocation(cmd: &str) -> Result<(PathBuf, Vec<String>), String> {
    #[cfg(unix)]
    {
        Ok((
            PathBuf::from("/bin/sh"),
            vec!["-c".to_string(), cmd.to_string()],
        ))
    }
    #[cfg(windows)]
    {
        let mut shell = lpm_common::platform::windows_system_directory()
            .map_err(|error| format!("failed to resolve Windows system directory: {error}"))?;
        shell.push("cmd.exe");
        Ok((
            shell,
            vec![
                "/D".to_string(),
                "/S".to_string(),
                "/C".to_string(),
                cmd.to_string(),
            ],
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok((
            PathBuf::from("/bin/sh"),
            vec!["-c".to_string(), cmd.to_string()],
        ))
    }
}

#[cfg(all(test, unix))]
mod cancellation_tests {
    use super::*;

    #[test]
    fn already_cancelled_script_never_starts() {
        let root = tempfile::tempdir().unwrap();
        let result = execute_script(
            "printf started > started.txt",
            "postinstall",
            &super::super::lifecycle_tools::LifecycleTools::prepare(
                root.path(),
                None,
                root.path(),
                root.path(),
                super::super::lifecycle_tools::ToolScope::Dependencies,
                None,
                &Default::default(),
                None,
            )
            .unwrap(),
            "cancel-probe",
            "1.0.0",
            root.path(),
            root.path(),
            &HashMap::new(),
            &Duration::from_secs(2),
            &AtomicBool::new(true),
            SandboxMode::Enforce,
            false,
            &lpm_sandbox::SandboxOptions::default(),
            &[PathBuf::from("invalid-relative")],
            &[],
            root.path(),
            root.path(),
            root.path(),
            false,
            root.path(),
        );
        assert_eq!(result.unwrap_err().reason(), "Lifecycle script interrupted");
        assert!(!root.path().join("started.txt").exists());
    }

    fn run(script: &str, timeout: Duration, cancelled: &AtomicBool) -> PhaseFailure {
        let root = tempfile::tempdir().unwrap();
        execute_script(
            script,
            "postinstall",
            &super::super::lifecycle_tools::LifecycleTools::prepare(
                root.path(),
                None,
                root.path(),
                root.path(),
                super::super::lifecycle_tools::ToolScope::Dependencies,
                None,
                &Default::default(),
                None,
            )
            .unwrap(),
            "exit-probe",
            "1.0.0",
            root.path(),
            root.path(),
            &HashMap::new(),
            &timeout,
            cancelled,
            SandboxMode::Disabled,
            false,
            &lpm_sandbox::SandboxOptions::default(),
            &[],
            &[],
            root.path(),
            root.path(),
            root.path(),
            false,
            root.path(),
        )
        .unwrap_err()
    }

    #[test]
    fn a_script_that_fails_reports_the_code_it_exited_with() {
        let failure = run("exit 3", Duration::from_secs(10), &AtomicBool::new(false));
        assert_eq!(failure.reason(), "exit code 3");
        assert_eq!(failure.exit_code(), Some(3));
    }

    #[test]
    fn a_script_a_signal_or_its_timeout_stopped_reports_no_exit_code() {
        let killed = run(
            "kill -9 $$",
            Duration::from_secs(10),
            &AtomicBool::new(false),
        );
        assert_eq!(killed.reason(), "exit code -1");
        assert_eq!(killed.exit_code(), None);

        let timed_out = run(
            "exec /bin/sleep 10",
            Duration::from_millis(200),
            &AtomicBool::new(false),
        );
        assert_eq!(timed_out.exit_code(), None, "{}", timed_out.reason());
    }

    #[test]
    fn a_script_an_interrupt_stopped_reports_no_exit_code() {
        let cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let interrupt = {
            let cancelled = std::sync::Arc::clone(&cancelled);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                cancelled.store(true, Ordering::Release);
            })
        };
        let failure = run("exec /bin/sleep 10", Duration::from_secs(10), &cancelled);
        interrupt.join().unwrap();
        assert_eq!(failure.reason(), "Lifecycle script interrupted");
        assert_eq!(failure.exit_code(), None);
    }
}

#[cfg(test)]
mod output_by_reading_tests {
    use super::copy_sanitized_output_by_reading;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn output_left_when_the_process_ended_is_still_copied() {
        let finished = AtomicBool::new(true);
        let mut copied = Vec::new();

        copy_sanitized_output_by_reading(&b"the last line\n"[..], &mut copied, &finished);

        assert_eq!(copied, b"the last line\n");
    }

    #[test]
    fn output_that_keeps_coming_after_the_process_ended_is_cut_off() {
        let finished = AtomicBool::new(true);
        let mut copied = Vec::new();

        copy_sanitized_output_by_reading(std::io::repeat(b'x'), &mut copied, &finished);

        assert_eq!(copied.len(), 1024 * 1024);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod lifecycle_developer_dir_tests {
    use super::{AppleDeveloperDirs, apple_build_tools_hint, lifecycle_sandbox_options};
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

    struct Dirs {
        command_line_tools: PathBuf,
        /// `None` where the hint must not look up the system's selection.
        system: Option<Option<PathBuf>>,
    }

    impl AppleDeveloperDirs for Dirs {
        fn command_line_tools(&self) -> &Path {
            &self.command_line_tools
        }

        fn system(&self) -> Option<PathBuf> {
            self.system
                .clone()
                .expect("a DEVELOPER_DIR, not the system's selection, decides this hint")
        }
    }

    struct Unreached;

    impl AppleDeveloperDirs for Unreached {
        fn command_line_tools(&self) -> &Path {
            panic!("a stopped script's developer directory isn't looked up")
        }

        fn system(&self) -> Option<PathBuf> {
            panic!("a stopped script's developer directory isn't looked up")
        }
    }

    /// A developer directory at `root/relative`, with `/usr/bin`'s build
    /// tools' library when `working`.
    fn developer_dir(root: &Path, relative: &str, working: bool) -> PathBuf {
        let developer = root.join(relative);
        std::fs::create_dir_all(developer.join("usr/lib")).unwrap();
        if working {
            std::fs::write(developer.join("usr/lib/libxcrun.dylib"), b"").unwrap();
        }
        developer.canonicalize().unwrap()
    }

    fn xcode(root: &Path, working: bool) -> PathBuf {
        developer_dir(root, "Xcode.app/Contents/Developer", working)
    }

    /// The hint after a script exited with 1, its retry `lpm rebuild probe`.
    fn hint(developer_dir: Option<&OsStr>, dirs: &Dirs) -> Option<String> {
        apple_build_tools_hint(Some(1), developer_dir, Some(&"`lpm rebuild probe`"), dirs)
    }

    fn selecting(command_line_tools: PathBuf, system: Option<PathBuf>) -> Dirs {
        Dirs {
            command_line_tools,
            system: Some(system),
        }
    }

    fn named_only(command_line_tools: PathBuf) -> Dirs {
        Dirs {
            command_line_tools,
            system: None,
        }
    }

    const CANT_RUN: &str = "`cc`, `make` and Apple's other `/usr/bin` build tools can't run";

    #[test]
    fn a_failed_script_on_a_mac_without_developer_tools_is_told_to_install_them() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("CommandLineTools");
        let told = hint(None, &selecting(missing.clone(), None))
            .expect("a hint where Apple's tools find no developer directory");
        assert!(
            told.starts_with(&format!(
                "Apple's Command Line Tools aren't installed, so {CANT_RUN}: install them \
                 with `xcode-select --install`"
            )),
            "{told}"
        );
        assert!(told.ends_with(", then run `lpm rebuild probe`"), "{told}");
        assert_eq!(
            hint(Some(OsStr::new("")), &selecting(missing, None)),
            Some(told.clone()),
            "an empty DEVELOPER_DIR counts as unset, as xcrun reads it"
        );

        let without_library = developer_dir(root.path(), "CommandLineTools", false);
        assert_eq!(
            hint(
                None,
                &selecting(without_library.clone(), Some(without_library))
            ),
            Some(told),
            "Command Line Tools without their library aren't installed, by the file \
             `xcode-select --install` checks"
        );
    }

    #[test]
    fn a_failed_script_whose_selected_xcode_holds_no_tools_is_told_to_reset_or_switch() {
        let root = tempfile::tempdir().unwrap();
        let broken = xcode(root.path(), false);
        let installed = developer_dir(root.path(), "CommandLineTools", true);
        let told = hint(None, &selecting(installed, Some(broken.clone())))
            .expect("a hint where the selected Xcode holds no build tools");
        assert!(
            told.starts_with(&format!(
                "xcode-select selects {}, which holds no build tools, so {CANT_RUN}: use the \
                 Command Line Tools with `sudo xcode-select --reset`, or select an Xcode with \
                 `sudo xcode-select --switch <path>`",
                broken.display()
            )),
            "{told}"
        );
        assert!(
            !told.contains("--install"),
            "the Command Line Tools are installed; the selection is what's wrong: {told}"
        );
        assert!(told.ends_with(", then run `lpm rebuild probe`"), "{told}");

        let missing = root.path().join("Missing/CommandLineTools");
        let told = hint(None, &selecting(missing, Some(broken))).unwrap();
        assert!(
            told.contains(
                "install the Command Line Tools with `xcode-select --install` and run \
                 `sudo xcode-select --reset`"
            ),
            "{told}"
        );
    }

    #[test]
    fn a_failed_script_with_working_developer_tools_gets_no_hint_about_them() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("CommandLineTools");
        let working = xcode(root.path(), true);
        assert_eq!(hint(None, &selecting(missing.clone(), Some(working))), None);
        let installed = developer_dir(root.path(), "CommandLineTools", true);
        assert_eq!(
            hint(None, &selecting(installed.clone(), Some(installed))),
            None
        );
        assert_eq!(
            hint(
                Some(root.path().join("Xcode.app").as_os_str()),
                &named_only(missing)
            ),
            None,
            "an approved DEVELOPER_DIR naming working tools needs no selection"
        );
    }

    #[test]
    fn older_tools_count_as_working_only_with_an_xcrun_that_can_run() {
        use std::os::unix::fs::PermissionsExt as _;

        let older = tempfile::tempdir().unwrap();
        let developer = xcode(older.path(), false);
        let xcrun = developer.join("usr/bin/xcrun");
        std::fs::create_dir_all(xcrun.parent().unwrap()).unwrap();
        std::fs::write(&xcrun, b"").unwrap();
        std::fs::set_permissions(&xcrun, std::fs::Permissions::from_mode(0o644)).unwrap();
        let dirs = selecting(older.path().join("CommandLineTools"), Some(developer));
        assert!(
            hint(None, &dirs).is_some(),
            "an xcrun that can't run is no build tool"
        );
        std::fs::set_permissions(&xcrun, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(hint(None, &dirs), None);
    }

    #[test]
    fn a_failed_script_whose_developer_dir_names_no_tools_is_told_to_correct_or_unset_it() {
        let root = tempfile::tempdir().unwrap();
        let dirs = named_only(developer_dir(root.path(), "CommandLineTools", true));
        let empty = root.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        let without_library = root.path().join("Broken");
        xcode(&without_library, false);
        for named in [
            empty,
            root.path().join("missing"),
            without_library.join("Xcode.app"),
        ] {
            let told = hint(Some(named.as_os_str()), &dirs)
                .unwrap_or_else(|| panic!("a hint where DEVELOPER_DIR={named:?} holds no tools"));
            assert!(
                told.starts_with(&format!(
                    "DEVELOPER_DIR, {}, names no Xcode or Command Line Tools, so {CANT_RUN}: \
                     correct it or unset it",
                    named.display()
                )),
                "{told}"
            );
            assert!(
                !told.contains("--install"),
                "the tools may be installed; the variable is what's wrong: {told}"
            );
        }
    }

    #[test]
    fn a_developer_dir_apples_tools_accept_gets_no_hint() {
        let root = tempfile::tempdir().unwrap();
        let dirs = named_only(root.path().join("CommandLineTools"));
        developer_dir(root.path(), "renamed-xcode/Contents/Developer", true);
        developer_dir(root.path(), "xcodes/Xcode.app/Contents/Developer", true);
        developer_dir(root.path(), "tools", true);
        for named in ["renamed-xcode", "xcodes", "tools"] {
            assert_eq!(
                hint(Some(root.path().join(named).as_os_str()), &dirs),
                None,
                "xcrun finds tools from DEVELOPER_DIR={named}"
            );
        }
        assert_eq!(
            hint(Some(OsStr::new("relative/Xcode.app")), &dirs),
            None,
            "a relative DEVELOPER_DIR names a directory beside the script, which LPM \
             doesn't judge"
        );
    }

    #[test]
    fn a_developer_dir_naming_missing_command_line_tools_is_told_to_install_them() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("CommandLineTools");
        let dirs = named_only(missing.clone());
        let expected = format!(
            "DEVELOPER_DIR names the Command Line Tools, which aren't installed, so \
             {CANT_RUN}: install them with `xcode-select --install`, or unset DEVELOPER_DIR, \
             then run `lpm rebuild probe`"
        );
        assert_eq!(
            hint(Some(missing.as_os_str()), &dirs).as_deref(),
            Some(expected.as_str())
        );
        assert_eq!(
            hint(Some(OsStr::new(&format!("{}/", missing.display()))), &dirs).as_deref(),
            Some(expected.as_str()),
            "a trailing slash names the same directory"
        );
    }

    #[test]
    fn a_hint_without_a_safe_retry_names_none() {
        let root = tempfile::tempdir().unwrap();
        let told = apple_build_tools_hint(
            Some(1),
            None,
            None,
            &selecting(root.path().join("CommandLineTools"), None),
        )
        .unwrap();
        assert!(told.ends_with("`xcode-select --install`"), "{told}");
        assert!(!told.contains("then run"), "{told}");
    }

    #[test]
    fn a_script_a_signal_timeout_or_interrupt_stopped_gets_no_hint_about_developer_tools() {
        assert_eq!(
            apple_build_tools_hint(
                None,
                Some(OsStr::new("/nonexistent")),
                Some(&"`lpm rebuild probe`"),
                &Unreached
            ),
            None
        );
    }

    #[test]
    fn a_failed_publish_script_on_a_mac_without_developer_tools_says_to_install_them() {
        let root = tempfile::tempdir().unwrap();
        let missing = selecting(root.path().join("CommandLineTools"), None);
        let failure = super::publish_script_failure(Some(1), Some("the command again"), &missing);
        assert!(failure.starts_with("exit code 1. "), "{failure}");
        assert!(failure.contains("`xcode-select --install`"), "{failure}");
        assert!(failure.ends_with("then run the command again"), "{failure}");

        let after_upload = super::publish_script_failure(Some(1), None, &missing);
        assert!(
            after_upload.contains("`xcode-select --install`"),
            "{after_upload}"
        );
        assert!(!after_upload.contains("then run"), "{after_upload}");

        let working = selecting(
            root.path().join("CommandLineTools"),
            Some(xcode(root.path(), true)),
        );
        assert_eq!(
            super::publish_script_failure(Some(2), Some("the command again"), &working),
            "exit code 2"
        );
    }

    #[test]
    fn a_publish_script_a_signal_stopped_gets_no_hint_about_developer_tools() {
        assert_eq!(
            super::publish_script_failure(None, Some("the command again"), &Unreached),
            "exit code -1"
        );
    }

    fn options_with(env: &[(&str, &OsStr)]) -> lpm_sandbox::SandboxOptions {
        lifecycle_sandbox_options(
            &lpm_sandbox::SandboxOptions::default(),
            env.iter().map(|(name, value)| (OsStr::new(name), *value)),
        )
    }

    #[test]
    fn a_script_gets_the_selected_developer_directory_and_its_build_tools_without_its_own() {
        let options = options_with(&[("PATH", OsStr::new("/usr/bin"))]);
        assert_eq!(
            options.apple_developer_dir,
            lpm_common::platform::macos_selected_developer_dir()
        );
        assert!(options.apple_build_tools);
    }

    #[test]
    fn an_empty_developer_dir_counts_as_unset_as_xcrun_reads_it() {
        assert_eq!(
            options_with(&[("DEVELOPER_DIR", OsStr::new(""))]).apple_developer_dir,
            lpm_common::platform::macos_selected_developer_dir()
        );
    }

    #[test]
    fn a_scripts_approved_developer_dir_names_the_directory_it_gets() {
        let root = tempfile::tempdir().unwrap();
        let developer = root.path().join("Xcode-beta.app/Contents/Developer");
        std::fs::create_dir_all(&developer).unwrap();
        assert_eq!(
            options_with(&[(
                "DEVELOPER_DIR",
                root.path().join("Xcode-beta.app").as_os_str()
            )])
            .apple_developer_dir,
            Some(developer.canonicalize().unwrap())
        );
        assert_eq!(
            options_with(&[("DEVELOPER_DIR", root.path().as_os_str())]).apple_developer_dir,
            None,
            "a DEVELOPER_DIR naming no developer directory grants nothing"
        );
    }

    #[test]
    fn a_callers_developer_directory_is_kept() {
        let chosen = std::path::PathBuf::from("/Library/Developer/CommandLineTools");
        let options = lpm_sandbox::SandboxOptions {
            apple_developer_dir: Some(chosen.clone()),
            ..lpm_sandbox::SandboxOptions::default()
        };
        assert_eq!(
            lifecycle_sandbox_options(&options, std::iter::empty()).apple_developer_dir,
            Some(chosen)
        );
    }

    #[cfg(unix)]
    #[test]
    fn headers_root_has_no_symlinks_rejects_symlinked_cache_base_parent_traversal_and_unmatched_root()
     {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let real_cache = temp.path().join("real-cache");
        let symlink_cache = temp.path().join("link-cache");
        let real_headers = real_cache.join("node-gyp");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&real_headers).unwrap();
        std::os::unix::fs::symlink(&real_cache, &symlink_cache).unwrap();

        let mut env = super::super::sandbox_env::ChildEnvironment::new();
        env.insert("XDG_CACHE_HOME".into(), symlink_cache.as_os_str().into());
        assert!(
            !super::headers_root_has_no_symlinks(&symlink_cache.join("node-gyp"), &home, &env),
            "symlinked XDG_CACHE_HOME base must be rejected"
        );

        let traversal = home.join(".cache/../.cache/node-gyp");
        std::fs::create_dir_all(home.join(".cache/node-gyp")).unwrap();
        assert!(
            !super::headers_root_has_no_symlinks(&traversal, &home, &env),
            "parent traversal components must be rejected"
        );

        let outside = temp.path().join("unrelated/node-gyp");
        std::fs::create_dir_all(&outside).unwrap();
        assert!(
            !super::headers_root_has_no_symlinks(&outside, &home, &env),
            "unmatched root outside verified home/cache bases must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn headers_root_has_no_symlinks_allows_symlinked_home_while_rejecting_symlinks_under_home() {
        let temp = tempfile::tempdir().unwrap();
        let real_home = temp.path().join("real-home");
        let home_link = temp.path().join("home-link");
        std::fs::create_dir_all(real_home.join(".cache/node-gyp")).unwrap();
        std::os::unix::fs::symlink(&real_home, &home_link).unwrap();

        let env = super::super::sandbox_env::ChildEnvironment::new();
        assert!(
            super::headers_root_has_no_symlinks(
                &home_link.join(".cache/node-gyp"),
                &home_link,
                &env
            ),
            "symlinked $HOME itself must be canonicalized before checking subdirs beneath it"
        );

        let escape_target = temp.path().join("outside-cache");
        std::fs::create_dir_all(escape_target.join("node-gyp")).unwrap();
        std::os::unix::fs::symlink(&escape_target, real_home.join(".symlink-cache")).unwrap();
        assert!(
            !super::headers_root_has_no_symlinks(
                &home_link.join(".symlink-cache/node-gyp"),
                &home_link,
                &env
            ),
            "symlink component below canonicalized $HOME must still be rejected"
        );
    }
}
