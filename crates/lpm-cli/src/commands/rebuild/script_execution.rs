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
    resolve_developer_dir(
        developer_dir,
        lpm_common::platform::macos_selected_developer_dir,
    )
}

#[cfg(target_os = "macos")]
fn resolve_developer_dir(
    developer_dir: Option<&OsStr>,
    selected: impl FnOnce() -> Option<PathBuf>,
) -> Option<PathBuf> {
    match developer_dir.filter(|value| !value.is_empty()) {
        Some(value) => lpm_common::platform::macos_developer_dir(Path::new(value)),
        None => selected(),
    }
}

/// What `/usr/bin`'s `cc`, `make`, `git` and `python3` run from the developer
/// directory `xcrun` chooses: its library, or, in older tools, `xcrun` itself.
#[cfg(target_os = "macos")]
const XCRUN_ENTRY_POINTS: [&str; 2] = ["usr/lib/libxcrun.dylib", "usr/bin/xcrun"];

/// What may help after a lifecycle script failed on a Mac whose Apple build
/// tools can't run: the script's `DEVELOPER_DIR` names no working developer
/// directory, or, with none set, `selected` finds none installed. `retry`
/// says how to run the script again. `None` where the tools can run.
///
/// Without the tools, those commands ask `xcode-select` to offer the
/// Command Line Tools, a request the sandbox refuses, so the script fails
/// with Apple's error and nothing says what to do.
#[cfg(target_os = "macos")]
pub(in crate::commands) fn apple_build_tools_hint(
    developer_dir: Option<&OsStr>,
    retry: std::fmt::Arguments<'_>,
    selected: impl FnOnce() -> Option<PathBuf>,
) -> Option<String> {
    let named = developer_dir.is_some_and(|value| !value.is_empty());
    if resolve_developer_dir(developer_dir, selected).is_some_and(|directory| {
        XCRUN_ENTRY_POINTS
            .iter()
            .any(|entry| directory.join(entry).is_file())
    }) {
        return None;
    }
    Some(if named {
        format!(
            "DEVELOPER_DIR names no Xcode or Command Line Tools, so builds that compile code \
             can't run: correct it, or take it out of passEnv, then run {retry}"
        )
    } else {
        format!(
            "Apple's Command Line Tools aren't installed, and builds that compile code need \
             them: install them with `xcode-select --install`, then run {retry}"
        )
    })
}

/// Where `xcrun` caches the tools it has looked up. Its default, in the
/// user's temporary directory, is outside the sandbox, so `xcrun` would
/// print an error and ask Xcode's `xcodebuild` again, most of a second, for
/// every tool a script runs. Each package's scripts keep the cache in their
/// own temporary directory, seeded from the user's, so no package's lookups
/// reach another's.
pub(in crate::commands) const XCRUN_CACHE: &str = "xcrun_db";

/// The `xcrun` cache variable for a script whose temporary directory is
/// `tmpdir`, on macOS.
pub(in crate::commands) fn xcrun_cache_variable(tmpdir: &Path) -> Option<(OsString, OsString)> {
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
        store_root: &Path,
        home_dir: &Path,
        tmpdir: &Path,
        policy_project_dir: &Path,
    ) -> Result<Self, String> {
        use lpm_sandbox::{SandboxSpec, new_for_platform_with_options};

        #[cfg(target_os = "macos")]
        lpm_common::platform::macos_seed_xcrun_cache(tmpdir);
        let base_envs: HashMap<_, _> = build_lifecycle_environment(
            env,
            project_dir,
            tmpdir,
            Some(&tools.bin_dir),
            tools.project_bins,
            tools.node_gyp.as_ref(),
            sandboxed_headers_dir(sandbox_mode, sandbox_options, home_dir).as_deref(),
        )
        .into_iter()
        .collect();
        let npm_context = lpm_runner::npm_context::NpmScriptContext::new(
            Some(pkg_name),
            Some(pkg_version),
            package_dir,
            &std::env::current_dir().map_err(|e| e.to_string())?,
        );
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
            dependency_read_dirs: tools.sandbox_read_dirs(),
            dependency_links: tools.dependency_links.clone(),
            workspace_read_dirs: tools.workspace_read_dirs.clone(),
            unix_socket_connect_allow: unix_socket_connect_allow.to_vec(),
            extra_write_dirs: extra_write_dirs.to_vec(),
        };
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
        })
    }

    pub(super) fn execute_phase(
        &self,
        cmd: &str,
        phase: &str,
        timeout: &Duration,
        cancelled: &AtomicBool,
        json_output: bool,
    ) -> Result<(), String> {
        if cancelled.load(Ordering::Acquire) {
            return Err("Lifecycle script interrupted".to_string());
        }
        let mut envs = self.base_envs.clone();
        self.npm_context.apply(&mut envs, phase, cmd);
        let envs = envs.into_iter().collect::<Vec<_>>();

        let start = std::time::Instant::now();

        if cancelled.load(Ordering::Acquire) {
            return Err("Lifecycle script interrupted".to_string());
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

        let output =
            wait_with_timeout_or_cancel(child, timeout, cancelled, "Lifecycle script interrupted");
        output_readers.finish_and_join();

        match output {
            Ok(status) => {
                if cancelled.load(Ordering::Acquire) {
                    return Err("Lifecycle script interrupted".to_string());
                }
                if status.success() {
                    let elapsed = start.elapsed();
                    tracing::debug!("script completed in {:.1}s", elapsed.as_secs_f64());
                    Ok(())
                } else {
                    Err(format!("exit code {}", status.code().unwrap_or(-1)))
                }
            }
            Err(e) => Err(e),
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
) -> Result<(), String> {
    if cancelled.load(Ordering::Acquire) {
        return Err("Lifecycle script interrupted".to_string());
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
        store_root,
        home_dir,
        tmpdir,
        policy_project_dir,
    )?;
    prepared.execute_phase(cmd, phase, timeout, cancelled, json_output)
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
pub(crate) const NPM_CONFIG_NODE_GYP: &str = "npm_config_node_gyp";

/// The settings node-gyp reads its headers folder from, the one LPM sets
/// first. A caller that set either keeps its choice.
const NODE_GYP_HEADERS_DIR: [&str; 2] = ["npm_config_devdir", "npm_package_config_node_gyp_devdir"];

/// Where a script that runs in the sandbox is told to keep the Node
/// headers node-gyp downloads. node-gyp's own choice on macOS and Windows
/// is a per-user cache folder the sandbox doesn't let a script write;
/// `~/.node-gyp` is one it does. A script without the network downloads
/// nothing and one outside the sandbox can write node-gyp's folder, so
/// both keep it, with the headers it may already hold.
pub(super) fn sandboxed_headers_dir(
    sandbox_mode: SandboxMode,
    sandbox_options: &lpm_sandbox::SandboxOptions,
    home_dir: &Path,
) -> Option<PathBuf> {
    (matches!(sandbox_mode, SandboxMode::Enforce)
        && !sandbox_options.deny_outbound_network
        && cfg!(any(target_os = "macos", windows)))
    .then(|| home_dir.join(".node-gyp"))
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
pub(super) fn build_lifecycle_environment(
    env: &super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
    tmpdir: &Path,
    bin_dir: Option<&Path>,
    project_bins: bool,
    node_gyp: Option<&super::lifecycle_tools::OfferedNodeGyp>,
    headers_dir: Option<&Path>,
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
    dependency_read_dirs: &[PathBuf],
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
        dependency_read_dirs: dependency_read_dirs.to_vec(),
        dependency_links: Vec::new(),
        workspace_read_dirs: Vec::new(),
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
    use crate::commands::publish_common::{DirectoryIdentity, open_tarball_source_root};

    let current = open_tarball_source_root(package_dir).map_err(|error| error.to_string())?;
    let retained_identity =
        DirectoryIdentity::from_directory(retained_directory).map_err(|error| error.to_string())?;
    let current_identity =
        DirectoryIdentity::from_directory(&current).map_err(|error| error.to_string())?;
    if current_identity != retained_identity {
        return Err("publish lifecycle directory changed; retry the command".into());
    }
    Ok(())
}

struct OutputReaders {
    stdout: Option<JoinHandle<()>>,
    stderr: Option<JoinHandle<()>>,
    process_finished: Arc<AtomicBool>,
}

impl OutputReaders {
    fn finish_and_join(self) {
        self.process_finished.store(true, Ordering::Release);
        if let Some(handle) = self.stdout {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr {
            let _ = handle.join();
        }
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

#[allow(clippy::too_many_arguments)]
pub(in crate::commands) fn execute_publish_lifecycle_script(
    cmd: &str,
    package_name: &str,
    package_version: &str,
    project_dir: &Path,
    retained_directory: &cap_std::fs::Dir,
    envs: &[(OsString, OsString)],
    store_root: &Path,
    home_dir: &Path,
    tmpdir: &Path,
    timeout: Duration,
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
        &[],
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
            #[cfg(target_os = "macos")]
            lpm_common::platform::macos_selected_developer_dir,
        )),
        Err(error) => Err(error),
    }
}

/// Why a publish script that exited with `code` failed, with what may help.
/// Publish scripts get no `DEVELOPER_DIR`, so on macOS their build tools are
/// those of the developer directory `selected` finds.
fn publish_script_failure(
    code: Option<i32>,
    #[cfg(target_os = "macos")] selected: impl FnOnce() -> Option<PathBuf>,
) -> String {
    #[allow(unused_mut)]
    let mut failure = format!("exit code {}", code.unwrap_or(-1));
    #[cfg(target_os = "macos")]
    if let Some(hint) = apple_build_tools_hint(None, format_args!("the command again"), selected) {
        failure.push_str(". ");
        failure.push_str(&hint);
    }
    failure
}

#[cfg(unix)]
fn copy_sanitized_output<R, W>(mut reader: R, mut writer: W, process_finished: &AtomicBool)
where
    R: Read + std::os::fd::AsRawFd,
    W: Write,
{
    let mut buf = [0_u8; 8192];
    let mut post_finish_bytes = 0_usize;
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
fn copy_sanitized_output<R, W>(mut reader: R, mut writer: W, process_finished: &AtomicBool)
where
    R: Read + std::os::windows::io::AsRawHandle,
    W: Write,
{
    let mut buf = [0_u8; 8192];
    let mut post_finish_bytes = 0_usize;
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
fn copy_sanitized_output<R, W>(reader: R, writer: W, process_finished: &AtomicBool)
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
) where
    R: Read,
    W: Write,
{
    let mut buf = [0_u8; 8192];
    let mut post_finish_bytes = 0_usize;
    loop {
        let read = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => break,
        };
        let lossy = String::from_utf8_lossy(&buf[..read]);
        let safe = sanitize_terminal_multiline(&lossy);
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
pub(in crate::commands) fn build_lifecycle_path(
    project_dir: &Path,
    parent_path: Option<&OsStr>,
) -> OsString {
    let mut path = project_bin_dir(project_dir).into_os_string();
    path.push(if cfg!(windows) { ";" } else { ":" });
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
        assert_eq!(result.unwrap_err(), "Lifecycle script interrupted");
        assert!(!root.path().join("started.txt").exists());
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
    use super::{apple_build_tools_hint, lifecycle_sandbox_options};
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

    /// An Xcode bundle's developer directory under `root`, with `/usr/bin`'s
    /// build tools' library when `working`.
    fn xcode_developer_dir(root: &Path, working: bool) -> PathBuf {
        let developer = root.join("Xcode.app/Contents/Developer");
        std::fs::create_dir_all(developer.join("usr/lib")).unwrap();
        if working {
            std::fs::write(developer.join("usr/lib/libxcrun.dylib"), b"").unwrap();
        }
        developer.canonicalize().unwrap()
    }

    fn hint(developer_dir: Option<&OsStr>, selected: Option<PathBuf>) -> Option<String> {
        apple_build_tools_hint(developer_dir, format_args!("`lpm rebuild probe`"), || {
            selected
        })
    }

    #[test]
    fn a_failed_script_on_a_mac_without_developer_tools_is_told_to_install_them() {
        let told = hint(None, None).expect("a hint where no developer directory is selected");
        assert!(
            told.contains("Command Line Tools aren't installed"),
            "{told}"
        );
        assert!(told.contains("`xcode-select --install`"), "{told}");
        assert!(told.contains("then run `lpm rebuild probe`"), "{told}");
        assert_eq!(
            hint(Some(OsStr::new("")), None),
            Some(told),
            "an empty DEVELOPER_DIR counts as unset, as xcrun reads it"
        );
    }

    #[test]
    fn a_selected_developer_directory_without_its_build_tools_library_counts_as_missing() {
        let root = tempfile::tempdir().unwrap();
        let told = hint(None, Some(xcode_developer_dir(root.path(), false)))
            .expect("a hint where the selection holds no libxcrun");
        assert!(told.contains("`xcode-select --install`"), "{told}");
    }

    #[test]
    fn a_failed_script_with_working_developer_tools_gets_no_hint_about_them() {
        let root = tempfile::tempdir().unwrap();
        let developer = xcode_developer_dir(root.path(), true);
        assert_eq!(hint(None, Some(developer)), None);
        assert_eq!(
            hint(Some(root.path().join("Xcode.app").as_os_str()), None),
            None,
            "an approved DEVELOPER_DIR naming working tools needs no selection"
        );

        let older = tempfile::tempdir().unwrap();
        let developer = xcode_developer_dir(older.path(), false);
        std::fs::create_dir_all(developer.join("usr/bin")).unwrap();
        std::fs::write(developer.join("usr/bin/xcrun"), b"").unwrap();
        assert_eq!(
            hint(None, Some(developer)),
            None,
            "older tools run xcrun itself rather than its library"
        );
    }

    #[test]
    fn a_failed_publish_script_on_a_mac_without_developer_tools_says_to_install_them() {
        let failure = super::publish_script_failure(Some(1), || None);
        assert!(failure.starts_with("exit code 1. "), "{failure}");
        assert!(failure.contains("`xcode-select --install`"), "{failure}");
        assert!(failure.ends_with("then run the command again"), "{failure}");

        let root = tempfile::tempdir().unwrap();
        let developer = xcode_developer_dir(root.path(), true);
        assert_eq!(
            super::publish_script_failure(Some(2), || Some(developer)),
            "exit code 2"
        );
    }

    #[test]
    fn a_failed_script_whose_developer_dir_names_no_tools_is_told_to_correct_it() {
        let root = tempfile::tempdir().unwrap();
        let selected = xcode_developer_dir(root.path(), true);
        let told = hint(Some(root.path().as_os_str()), Some(selected))
            .expect("a hint where DEVELOPER_DIR names no developer directory");
        assert!(
            told.contains("DEVELOPER_DIR names no Xcode or Command Line Tools"),
            "{told}"
        );
        assert!(told.contains("passEnv"), "{told}");
        assert!(told.contains("then run `lpm rebuild probe`"), "{told}");
        assert!(
            !told.contains("xcode-select --install"),
            "the tools may be installed; the variable is what's wrong: {told}"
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
}
