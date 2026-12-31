use std::io::Read;
#[cfg(unix)]
use std::os::fd::AsRawFd as PipeHandle;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle as PipeHandle;
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
#[cfg(not(any(unix, windows)))]
trait PipeHandle {}
#[cfg(not(any(unix, windows)))]
impl<T> PipeHandle for T {}
use std::time::Duration;

use crate::doctor_catalog;

use super::check::{Check, FixTarget};

#[derive(Clone)]
pub(super) struct InstalledDoctorPlugin {
    definition: &'static lpm_plugin::registry::PluginDef,
    version: String,
    binary: PathBuf,
}

pub(super) fn discover_installed_plugins(
    project: &Path,
) -> (Vec<InstalledDoctorPlugin>, Vec<Check>) {
    let mut plugins = Vec::new();
    let mut checks = Vec::new();
    for definition in lpm_plugin::registry::list_plugins() {
        let pin = match crate::commands::tools::effective_tool_version(project, definition.name) {
            Ok(pin) => pin,
            Err(error) => {
                checks.push(Check::warn(
                    &doctor_catalog::PLUGIN_PIN_UNAVAILABLE,
                    &error.to_string(),
                ));
                continue;
            }
        };
        let installed = if let Some(version) = pin {
            match pinned_plugin_binary(definition, &version) {
                Ok(Some(binary)) => Some((version, binary)),
                result => {
                    let detail = match result {
                        Err(error) => error.to_string(),
                        _ => "not installed or its verification receipt is invalid".into(),
                    };
                    checks.push(Check::warn(&doctor_catalog::PLUGIN_PIN_UNAVAILABLE,
                        &format!("{}@{version}: {detail}; run the tool command to install the pinned version", definition.name)));
                    None
                }
            }
        } else {
            lpm_plugin::find_installed_for_current_platform(definition.name, definition.binary_name)
        };
        if let Some((version, binary)) = installed {
            plugins.push(InstalledDoctorPlugin {
                definition,
                version,
                binary,
            });
        }
    }
    (plugins, checks)
}

fn pinned_plugin_binary(
    definition: &lpm_plugin::registry::PluginDef,
    version: &str,
) -> Result<Option<PathBuf>, lpm_common::LpmError> {
    let detected = lpm_runtime::platform::Platform::detect()
        .map_err(|unsupported| lpm_common::LpmError::Plugin(unsupported.to_string()))?;
    let platform = lpm_plugin::plugin_platform_key(&detected);
    let binary = lpm_plugin::store::plugin_binary_path(
        definition.name,
        version,
        &platform,
        definition.binary_name,
    )?;
    let receipt = lpm_plugin::store::plugin_sidecar_path(definition.name, version, &platform)?;
    lpm_common::with_shared_lock(
        lpm_plugin::store::plugin_update_lock_path(definition.name)?,
        || {
            let valid = matches!(
                lpm_plugin::sidecar::validate_for_reuse(
                    &receipt,
                    &binary,
                    definition.name,
                    version,
                    &platform,
                    lpm_plugin::download::allow_unverified_override()
                ),
                lpm_plugin::sidecar::ReuseDecision::Hit
            );
            Ok(valid.then_some(binary))
        },
    )
}

pub(in crate::commands) fn run_tool_with_timeout(
    cmd: &Path,
    args: &[&str],
    cwd: &Path,
    extra_path: Option<&str>,
) -> Result<(String, String, i32), String> {
    let output = run_tool_output_with_timeout(cmd, args, cwd, extra_path)?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let code = output.status.code().unwrap_or(1);

    Ok((stdout, stderr, code))
}

fn run_tool_output_with_timeout(
    cmd: &Path,
    args: &[&str],
    cwd: &Path,
    extra_path: Option<&str>,
) -> Result<std::process::Output, String> {
    let mut command = Command::new(cmd);
    command
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .envs(crate::commands::rebuild::sandbox_env::build_sanitized_env());

    if let Some(path) = extra_path {
        command.env("PATH", path);
    }

    let child = lpm_sandbox::spawn_tracked_command(&mut command)
        .map_err(|error| format!("failed to start {}: {error}", cmd.display()))?;

    wait_with_timeout(child, Duration::from_secs(30)).map_err(|error| match error {
        ChildWaitError::Timeout => format!("{} exceeded its 30-second deadline", cmd.display()),
        ChildWaitError::Wait(error) => format!("failed to wait for {}: {error}", cmd.display()),
    })
}

const TOOL_OUTPUT_TAIL_CAP_BYTES: usize = 1024 * 1024;

pub(super) fn wait_with_timeout(
    mut child: std::process::Child,
    timeout: Duration,
) -> Result<std::process::Output, ChildWaitError> {
    let finished = Arc::new(AtomicBool::new(false));
    let stdout_reader = child
        .stdout
        .take()
        .map(|pipe| spawn_tail_reader(pipe, Arc::clone(&finished)))
        .transpose();
    let stdout_reader = match stdout_reader {
        Ok(reader) => reader,
        Err(error) => {
            let cleanup = crate::commands::rebuild::process_tree::kill_process_tree(&mut child);
            let _ = child.wait();
            return Err(ChildWaitError::Wait(
                crate::commands::rebuild::process_tree::with_survivors(error.to_string(), cleanup),
            ));
        }
    };
    let stderr_reader = child
        .stderr
        .take()
        .map(|pipe| spawn_tail_reader(pipe, Arc::clone(&finished)))
        .transpose();
    let stderr_reader = match stderr_reader {
        Ok(reader) => reader,
        Err(error) => {
            let cleanup = crate::commands::rebuild::process_tree::kill_process_tree(&mut child);
            let _ = child.wait();
            finished.store(true, Ordering::Release);
            join_tail_reader(stdout_reader);
            return Err(ChildWaitError::Wait(
                crate::commands::rebuild::process_tree::with_survivors(error.to_string(), cleanup),
            ));
        }
    };
    let status = crate::commands::rebuild::process_tree::wait_with_timeout(child, &timeout);
    finished.store(true, Ordering::Release);
    let status = match status {
        Ok(status) => status,
        Err(error) => {
            join_tail_reader(stdout_reader);
            join_tail_reader(stderr_reader);
            return Err(if error.starts_with("timeout after ") {
                ChildWaitError::Timeout
            } else {
                ChildWaitError::Wait(error)
            });
        }
    };

    Ok(std::process::Output {
        status,
        stdout: join_tail_reader(stdout_reader),
        stderr: join_tail_reader(stderr_reader),
    })
}

#[derive(Debug)]
pub(super) enum ChildWaitError {
    Timeout,
    Wait(String),
}

fn spawn_tail_reader(
    mut reader: impl Read + PipeHandle + Send + 'static,
    finished: Arc<AtomicBool>,
) -> std::io::Result<JoinHandle<Vec<u8>>> {
    lpm_common::process_output::prepare_reader(&reader)?;
    std::thread::Builder::new()
        .name("lpm-doctor-output".into())
        .spawn(move || {
            let mut tail = TailBuffer::new();
            let mut chunk = [0u8; 16 * 1024];
            let mut finished_at = None;
            loop {
                if finished.load(Ordering::Acquire) {
                    let at = finished_at.get_or_insert_with(std::time::Instant::now);
                    if at.elapsed() >= Duration::from_millis(250) {
                        return tail.into_vec();
                    }
                }
                match lpm_common::process_output::read_available(&mut reader, &mut chunk) {
                    Ok(Some(0)) => return tail.into_vec(),
                    Ok(Some(read)) => tail.push(&chunk[..read]),
                    Ok(None) if finished_at.is_some() => return tail.into_vec(),
                    Ok(None) => {
                        if lpm_common::process_output::wait_readable(
                            &reader,
                            Duration::from_millis(25),
                        )
                        .is_err()
                        {
                            return tail.into_vec();
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => return tail.into_vec(),
                }
            }
        })
}

fn join_tail_reader(reader: Option<JoinHandle<Vec<u8>>>) -> Vec<u8> {
    reader
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default()
}

struct TailBuffer {
    bytes: Vec<u8>,
    start: usize,
}

impl TailBuffer {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            start: 0,
        }
    }

    fn push(&mut self, mut input: &[u8]) {
        if input.len() >= TOOL_OUTPUT_TAIL_CAP_BYTES {
            self.bytes.clear();
            self.bytes
                .extend_from_slice(&input[input.len() - TOOL_OUTPUT_TAIL_CAP_BYTES..]);
            self.start = 0;
            return;
        }

        let available = TOOL_OUTPUT_TAIL_CAP_BYTES - self.bytes.len();
        let appended = available.min(input.len());
        self.bytes.extend_from_slice(&input[..appended]);
        input = &input[appended..];
        if input.is_empty() {
            return;
        }

        let first = input.len().min(TOOL_OUTPUT_TAIL_CAP_BYTES - self.start);
        self.bytes[self.start..self.start + first].copy_from_slice(&input[..first]);
        self.start = (self.start + first) % TOOL_OUTPUT_TAIL_CAP_BYTES;

        let remaining = &input[first..];
        if !remaining.is_empty() {
            self.bytes[..remaining.len()].copy_from_slice(remaining);
            self.start = remaining.len();
        }
    }

    fn into_vec(self) -> Vec<u8> {
        if self.bytes.len() < TOOL_OUTPUT_TAIL_CAP_BYTES || self.start == 0 {
            return self.bytes;
        }

        let mut ordered = Vec::with_capacity(TOOL_OUTPUT_TAIL_CAP_BYTES);
        ordered.extend_from_slice(&self.bytes[self.start..]);
        ordered.extend_from_slice(&self.bytes[..self.start]);
        ordered
    }
}

/// Run oxlint silently and count errors/warnings (30s timeout).
pub(super) fn run_lint_check(
    project_dir: &Path,
    plugins: &[InstalledDoctorPlugin],
) -> Option<Check> {
    let plugin = plugins
        .iter()
        .find(|plugin| plugin.definition.name == "oxlint")?;
    Some(run_lint_check_with_binary(&plugin.binary, project_dir))
}

fn run_lint_check_with_binary(bin: &Path, project_dir: &Path) -> Check {
    let output = match run_tool_output_with_timeout(bin, &["."], project_dir, None) {
        Ok(output) => output,
        Err(error) => return Check::warn(&doctor_catalog::LINT_PROBE_FAILED, &error),
    };
    let code = output.status.code().unwrap_or(1);

    if code == 0 {
        return Check::pass(&doctor_catalog::LINT_CLEAN, "no issues");
    }

    // Try to parse oxlint summary line, fall back to exit code
    let stdout = String::from_utf8_lossy(&output.stdout);
    if let Some(summary) = stdout.lines().rev().find(|l| l.contains("Found")) {
        let has_errors = summary.contains("error");
        if has_errors {
            Check::fail(
                &doctor_catalog::LINT_ERRORS,
                &format!("{} — run: lpm lint --fix", summary.trim()),
            )
        } else {
            Check::warn(
                &doctor_catalog::LINT_WARNINGS,
                &format!("{} — run: lpm lint --fix", summary.trim()),
            )
        }
    } else {
        Check::warn(
            &doctor_catalog::LINT_UNPARSEABLE,
            &format!("exited with code {code} — run: lpm lint for details"),
        )
    }
}

/// Run oxfmt in check mode silently (30s timeout).
pub(super) fn run_fmt_check(
    project_dir: &Path,
    plugins: &[InstalledDoctorPlugin],
) -> Option<Check> {
    let plugin = plugins
        .iter()
        .find(|plugin| plugin.definition.name == "oxfmt")?;
    Some(run_fmt_check_with_binary(&plugin.binary, project_dir))
}

fn run_fmt_check_with_binary(bin: &Path, project_dir: &Path) -> Check {
    if let Err(lpm_common::LpmError::FmtPrettierConfigConflict(ctx)) =
        crate::commands::tools::check_prettier_config_conflict(project_dir, &[], false)
    {
        return Check::warn(
            &doctor_catalog::FMT_OTHER_ISSUE,
            &format!(
                "Prettier configuration `{}` found without `.oxfmtrc.json` — migrate to `.oxfmtrc.json` or run `lpm fmt --use-oxfmt-defaults`",
                ctx.prettier_config
            ),
        );
    }
    let output = match run_tool_output_with_timeout(
        bin,
        &["--list-different", "--no-error-on-unmatched-pattern", "."],
        project_dir,
        None,
    ) {
        Ok(output) => output,
        Err(error) => return Check::warn(&doctor_catalog::FMT_PROBE_FAILED, &error),
    };

    match output.status.code() {
        Some(0) => Check::pass(&doctor_catalog::FMT_CLEAN, "all files formatted"),
        Some(1) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let count = stdout
                .lines()
                .filter(|line| !line.trim().is_empty())
                .count();
            if count > 0 {
                let count_label = if output.stdout.len() >= TOOL_OUTPUT_TAIL_CAP_BYTES {
                    format!("at least {count}")
                } else {
                    count.to_string()
                };
                return Check::warn(
                    &doctor_catalog::FMT_UNFORMATTED,
                    &format!("{count_label} file(s) need formatting — run: lpm fmt"),
                );
            }
            Check::warn(
                &doctor_catalog::FMT_OTHER_ISSUE,
                "formatting issues found (exit 1) — run: lpm fmt --check",
            )
        }
        Some(code) => Check::warn(
            &doctor_catalog::FMT_OTHER_ISSUE,
            &format!("formatting issues found (exit {code}) — run: lpm fmt --check"),
        ),
        None => Check::warn(
            &doctor_catalog::FMT_OTHER_ISSUE,
            "formatting check terminated by signal — run: lpm fmt --check",
        ),
    }
}

/// TypeScript readiness checks — one per tsconfig-owning directory.
/// Workspace-aware: in a monorepo this emits a check for the root (if
/// it has a `tsconfig.json`) plus every member with a local
/// `tsconfig.json`.
///
/// Codes:
///
/// - `typescript_healthy` (pass) — `tsc` resolves through the local
///   `node_modules/.bin` chain. Editor (`tsserver` from
///   `node_modules/typescript`) and CI agree on the version.
/// - `typescript_missing_for_tsconfig` (warn) — `tsc` runs only via
///   the system `PATH`. The project lacks a local install, so editor
///   and CI may use a different version. Fix: `lpm install -D typescript`.
/// - `typescript_unavailable` (fail) — `tsc` cannot run at all. Fix
///   depends on whether `typescript` is already declared (run `lpm
///   install`) or needs to be added (run `lpm install -D typescript`).
pub(super) fn check_typescript_setup(
    project_dir: &Path,
    project_package: &lpm_workspace::PackageJson,
    workspace: Option<&lpm_workspace::Workspace>,
) -> Vec<Check> {
    let mut checks = Vec::new();

    let candidates = collect_tsconfig_candidates(project_dir, project_package, workspace);
    if candidates.is_empty() {
        return checks;
    }

    let root_declares_typescript = workspace.as_ref().is_some_and(|workspace| {
        crate::tsc_status::manifest_declares_typescript(&workspace.root_package)
    });
    let system_tsc = crate::tsc_status::SystemTscResolver::new();
    let mut local_tsc = crate::tsc_status::LocalTscResolver::new(project_dir);

    for (dir, package) in candidates {
        let in_deps =
            root_declares_typescript || crate::tsc_status::manifest_declares_typescript(package);
        let status = crate::tsc_status::TscStatus::probe_with_local_snapshot(
            local_tsc.find(&dir),
            system_tsc.find(&dir).as_deref(),
            in_deps,
        );
        let label = label_for_tsconfig(project_dir, &dir);

        if let Some(ref bin) = status.local_bin {
            checks.push(Check::pass(
                &doctor_catalog::TYPESCRIPT_HEALTHY,
                &format!("{label}local tsc resolves at {}", bin.display()),
            ));
        } else if status.system_bin.is_some() {
            checks.push(Check::warn(&doctor_catalog::TYPESCRIPT_MISSING_FOR_TSCONFIG, &format!(
                    "{label}using system tsc — editor + CI may diverge. Run: lpm install -D typescript"
                ),));
        } else if status.in_deps {
            checks.push(Check::fail(
                &doctor_catalog::TYPESCRIPT_UNAVAILABLE,
                &format!("{label}declared but not installed — run: lpm install"),
            ));
        } else {
            checks.push(Check::fail(
                &doctor_catalog::TYPESCRIPT_UNAVAILABLE,
                &format!("{label}not installed — run: lpm install -D typescript"),
            ));
        }
    }

    checks
}

/// Collect every directory in the workspace that owns a `tsconfig.json`.
/// Always includes `project_dir` if it has one. In a workspace, also
/// includes every member directory with a `tsconfig.json` — covers the
/// monorepo case where `run_typecheck` previously missed every member.
fn collect_tsconfig_candidates<'a>(
    project_dir: &Path,
    project_package: &'a lpm_workspace::PackageJson,
    workspace: Option<&'a lpm_workspace::Workspace>,
) -> Vec<(std::path::PathBuf, &'a lpm_workspace::PackageJson)> {
    let mut candidates = Vec::new();

    if project_dir.join("tsconfig.json").is_file() {
        candidates.push((project_dir.to_path_buf(), project_package));
    }

    if let Some(workspace) = workspace {
        for member in &workspace.members {
            if member.path == project_dir {
                continue;
            }
            if member.path.join("tsconfig.json").is_file() {
                candidates.push((member.path.clone(), &member.package));
            }
        }
    }

    candidates
}

/// Format a relative-path prefix for a tsconfig directory. Empty when
/// `dir` is the project root (the common single-package case).
fn label_for_tsconfig(project_dir: &Path, dir: &Path) -> String {
    if dir == project_dir {
        return String::new();
    }
    if let Ok(rel) = dir.strip_prefix(project_dir) {
        return format!("{}: ", rel.display());
    }
    format!("{}: ", dir.display())
}

/// Check installed plugins for available updates.
///
/// Fetches latest versions in parallel for all installed plugins.
pub(super) async fn check_plugins(plugins: &[InstalledDoctorPlugin]) -> Vec<Check> {
    let client = match lpm_plugin::versions::github_client() {
        Ok(client) => client,
        Err(error) => {
            return plugins
                .iter()
                .map(|plugin| {
                    Check::warn(
                        &doctor_catalog::PLUGIN_UPDATE_CHECK_FAILED,
                        &format!("{}: upstream check failed: {error}", plugin.definition.name),
                    )
                })
                .collect();
        }
    };
    let defs: Vec<_> = plugins.iter().map(|plugin| plugin.definition).collect();
    let latest_versions =
        lpm_plugin::versions::peek_latest_from_github_batch_with_client(&defs, &client).await;

    let mut checks = Vec::new();
    for (plugin, latest) in plugins.iter().zip(latest_versions) {
        let def = plugin.definition;
        let current = &plugin.version;
        match latest {
            Ok(latest) if lpm_plugin::versions::is_newer_semver(&latest, current) => {
                checks.push(Check::warn_with_fix_target(
                    &doctor_catalog::PLUGIN_UPDATE_AVAILABLE,
                    &format!(
                        "{}: v{current} → v{latest} available — run: lpm plugin update {}",
                        def.name, def.name,
                    ),
                    FixTarget::PluginName(def.name.to_string()),
                ));
            }
            Ok(latest) => {
                let detail = if latest == *current {
                    format!("{}: v{current} (up to date)", def.name)
                } else {
                    format!("{}: v{current} (newer than upstream v{latest})", def.name)
                };
                checks.push(Check::pass(&doctor_catalog::PLUGIN_UP_TO_DATE, &detail));
            }
            Err(error) => checks.push(Check::warn(
                &doctor_catalog::PLUGIN_UPDATE_CHECK_FAILED,
                &format!("{}: upstream check failed: {error}", def.name),
            )),
        }
    }

    checks
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Instant;

    #[cfg(unix)]
    #[test]
    fn detached_descendant_cannot_hold_probe_output_open() {
        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("detached-pid");
        let mut cmd = Command::new("python3");
        cmd.args(["-c", "import os,sys,time; p=os.fork(); (os.setsid(),open(sys.argv[1],'w').write(str(os.getpid())),time.sleep(30)) if p==0 else time.sleep(0.1)"])
            .arg(&marker).stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = lpm_sandbox::spawn_tracked_command(&mut cmd).unwrap();
        let start = std::time::Instant::now();
        // The deadline only has to cover python3 starting on a loaded runner;
        // the descendant holds the pipes open well past it.
        let result = wait_with_timeout(child, Duration::from_secs(15));
        let elapsed = start.elapsed();
        let pid = (0..100).find_map(|_| {
            std::fs::read_to_string(&marker)
                .ok()
                .filter(|pid| !pid.is_empty())
                .or_else(|| {
                    std::thread::sleep(Duration::from_millis(50));
                    None
                })
        });
        if let Some(pid) = pid {
            // SAFETY: the pid belongs to this isolated test fixture.
            unsafe {
                libc::kill(pid.parse().unwrap(), libc::SIGKILL);
            }
        }
        assert!(result.is_ok(), "{result:?}");
        assert!(
            elapsed < Duration::from_secs(25),
            "the probe waited for the detached descendant: {elapsed:?}"
        );
    }

    #[test]
    fn wait_with_timeout_drains_full_stdout_and_stderr_pipes_before_child_exit() {
        let child = Command::new("sh")
            .args([
                "-c",
                "dd if=/dev/zero bs=1024 count=1024 2>/dev/null; \
                 printf '\\nstdout-complete\\n'; \
                 dd if=/dev/zero bs=1024 count=1024 1>&2 2>/dev/null; \
                 printf '\\nstderr-complete\\n' 1>&2",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pipe-filling child");

        let output = wait_with_timeout(child, Duration::from_secs(2))
            .expect("pipe-filling child must complete before the timeout");

        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.ends_with(b"stdout-complete\n"));
        assert!(output.stderr.ends_with(b"stderr-complete\n"));
    }

    #[test]
    fn wait_with_timeout_terminates_descendants_that_retain_output_pipes() {
        use std::os::unix::process::CommandExt as _;

        let mut command = Command::new("sh");
        command
            .args(["-c", "sleep 1 & exit 0"])
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command.spawn().expect("spawn descendant-holding child");
        let started = Instant::now();

        let output = wait_with_timeout(child, Duration::from_millis(100))
            .expect("the direct child exits successfully");

        assert!(output.status.success());
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "pipe readers must not wait for the one-second descendant: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn diagnostic_tools_do_not_inherit_ambient_secrets() {
        let output = {
            let _env = crate::test_env::ScopedEnv::set([(
                "LPM_DOCTOR_TOOL_UNIQUE_SECRET",
                "must-not-leak".into(),
            )]);
            run_tool_with_timeout(
                Path::new("/bin/sh"),
                &["-c", "printf '%s' \"$LPM_DOCTOR_TOOL_UNIQUE_SECRET\""],
                Path::new("/"),
                None,
            )
        };
        let (stdout, _, _) = output.expect("run diagnostic environment probe");
        assert!(
            stdout.is_empty(),
            "diagnostic tool inherited a secret: {stdout:?}"
        );
    }

    #[test]
    fn lint_spawn_failure_emits_a_coded_probe_result() {
        let dir = tempfile::tempdir().unwrap();
        let check = run_lint_check_with_binary(&dir.path().join("missing-oxlint"), dir.path());

        assert_eq!(check.code(), "lint_probe_failed");
    }

    #[test]
    fn format_spawn_failure_emits_a_coded_probe_result() {
        let dir = tempfile::tempdir().unwrap();
        let check = run_fmt_check_with_binary(&dir.path().join("missing-oxfmt"), dir.path());

        assert_eq!(check.code(), "fmt_probe_failed");
    }

    fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn format_check_classifies_oxfmt_exit_codes_and_signal_termination() {
        let dir = tempfile::tempdir().unwrap();

        let clean = write_executable_script(dir.path(), "fmt-clean", "exit 0");
        assert_eq!(
            run_fmt_check_with_binary(&clean, dir.path()).code(),
            "fmt_clean"
        );

        let unformatted = write_executable_script(
            dir.path(),
            "fmt-unformatted",
            "printf 'a.ts\\nb.ts\\n'\nexit 1",
        );
        let unformatted_check = run_fmt_check_with_binary(&unformatted, dir.path());
        assert_eq!(unformatted_check.code(), "fmt_unformatted");
        assert!(unformatted_check.detail.contains("2 file(s)"));

        let exit1_empty = write_executable_script(dir.path(), "fmt-exit1-empty", "exit 1");
        assert_eq!(
            run_fmt_check_with_binary(&exit1_empty, dir.path()).code(),
            "fmt_other_issue"
        );

        let parse_err =
            write_executable_script(dir.path(), "fmt-parse-err", "printf 'a.ts\\n'\nexit 2");
        assert_eq!(
            run_fmt_check_with_binary(&parse_err, dir.path()).code(),
            "fmt_other_issue"
        );
        assert!(doctor_catalog::FMT_OTHER_ISSUE.auto_fix.is_none());

        let signaled =
            write_executable_script(dir.path(), "fmt-signaled", "printf 'a.ts\\n'\nkill -9 $$");
        assert_eq!(
            run_fmt_check_with_binary(&signaled, dir.path()).code(),
            "fmt_other_issue"
        );
    }
}
