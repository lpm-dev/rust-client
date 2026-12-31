use super::*;

pub(crate) fn create_version_commit_and_tag(
    _project_dir: &Path,
    project_directory: &cap_std::fs::Dir,
    manifest: &PlannedManifest,
    old_head: &str,
    tag: &str,
    requested_message: &str,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
) -> Result<String, LpmError> {
    let runner = RecoveryVersionGitCommandRunner {
        working_directory: project_directory,
        #[cfg(not(unix))]
        display: _project_dir,
        cancelled,
    };
    let prefix = require_version_git_success_with(&runner, ["rev-parse", "--show-prefix"])?;
    let mut repository_manifest = path_from_git_output(prefix.stdout)?;
    repository_manifest.push("package.json");
    validate_version_git_relative_path(&repository_manifest)?;
    let mut manifest_pathspec = OsString::from(":(top,literal)");
    manifest_pathspec.push(&repository_manifest);
    require_version_git_success_with(
        &runner,
        [
            OsStr::new("add"),
            OsStr::new("--"),
            manifest_pathspec.as_os_str(),
        ],
    )?;
    super::fault_injection::abort_after_git_stage("add");
    require_version_git_success_with(
        &runner,
        [
            OsStr::new("commit"),
            OsStr::new("--only"),
            OsStr::new("-m"),
            OsStr::new(requested_message),
            OsStr::new("--"),
            manifest_pathspec.as_os_str(),
        ],
    )?;
    let created_head = resolve_version_git_commit_with(&runner, "HEAD^{commit}")?;
    verify_version_git_commit_with(
        &runner,
        &repository_manifest,
        old_head,
        &created_head,
        &sha256_hex(&manifest.updated_bytes),
    )?;
    super::fault_injection::abort_after_git_stage("commit");

    let actual_message = version_git_commit_message(&runner, &created_head)?;
    let tag_args = if version_git_config_bool(&runner, "tag.gpgSign")? {
        vec![
            OsString::from("tag"),
            OsString::from("-s"),
            OsString::from("-m"),
            OsString::from(&actual_message),
            OsString::from("--"),
            OsString::from(tag),
            OsString::from(&created_head),
        ]
    } else {
        vec![
            OsString::from("tag"),
            OsString::from("--"),
            OsString::from(tag),
            OsString::from(&created_head),
        ]
    };
    let tag_output = version_git_output_with(&runner, &tag_args)?;
    let tag_error = (!tag_output.status.success()).then(|| {
        let command = tag_args
            .iter()
            .map(|arg| arg.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        version_git_error(&command, tag_output)
    });
    let mut peeled_tag = OsString::from("refs/tags/");
    peeled_tag.push(tag);
    peeled_tag.push("^{commit}");
    let tag_commit = resolve_optional_version_git_commit_with(&runner, &peeled_tag)?;
    if let Some(error) = tag_error
        && tag_commit.as_deref() != Some(created_head.as_str())
    {
        return Err(error);
    }
    let tag_commit = tag_commit.ok_or_else(|| {
        LpmError::Release(format!(
            "Git reported success but tag `{tag}` was not created"
        ))
    })?;
    if tag_commit != created_head {
        return Err(LpmError::Release(format!(
            "Git tag `{tag}` does not identify the version commit; the release journal was preserved"
        )));
    }
    super::fault_injection::abort_after_git_stage("tag");
    Ok(actual_message)
}

fn version_git_commit_message(
    runner: &impl VersionGitCommandRunner,
    commit: &str,
) -> Result<String, LpmError> {
    let output = require_version_git_success_with(
        runner,
        [
            OsStr::new("log"),
            OsStr::new("--no-show-signature"),
            OsStr::new("-1"),
            OsStr::new("--format=%B"),
            OsStr::new(commit),
        ],
    )?;
    let message = String::from_utf8(output.stdout)
        .map_err(|_| LpmError::Release("version commit message is not valid UTF-8".into()))?;
    Ok(message.trim_end().to_string())
}

fn version_git_config_bool(
    runner: &impl VersionGitCommandRunner,
    key: &str,
) -> Result<bool, LpmError> {
    let output = version_git_output_with(
        runner,
        [
            OsStr::new("config"),
            OsStr::new("--type=bool"),
            OsStr::new("--get"),
            OsStr::new(key),
        ],
    )?;
    match output.status.code() {
        Some(0) => match output.stdout.as_slice() {
            b"true\n" | b"true\r\n" => Ok(true),
            b"false\n" | b"false\r\n" => Ok(false),
            _ => Err(LpmError::Release(format!(
                "git config {key} returned an invalid boolean"
            ))),
        },
        Some(1) => Ok(false),
        _ => Err(version_git_error("config --type=bool --get", output)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum VersionGitRecoveryState {
    RolledBack,
    Completed,
}

trait VersionGitCommandRunner {
    fn output(&self, args: &[OsString]) -> Result<Output, LpmError>;
}

struct RecoveryVersionGitCommandRunner<'a> {
    working_directory: &'a cap_std::fs::Dir,
    #[cfg(not(unix))]
    display: &'a Path,
    cancelled: Option<&'a std::sync::atomic::AtomicBool>,
}

fn run_git_command_cancellable(
    mut command: Command,
    cancelled: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Output, LpmError> {
    use std::process::Stdio;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use std::time::Instant;

    const MAX_GIT_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

    let Some(flag) = cancelled else {
        return command.output().map_err(LpmError::Io);
    };
    if flag.load(Ordering::Acquire) {
        return Err(LpmError::ExitCode(130));
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(LpmError::Io)?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
    let (stderr_tx, stderr_rx) = std::sync::mpsc::channel();
    let _stdout_thread = std::thread::spawn(move || {
        let buf = stdout_pipe
            .and_then(|pipe| lpm_common::read_stream_capped(pipe, MAX_GIT_OUTPUT_BYTES).ok())
            .unwrap_or_default();
        let _ = stdout_tx.send(buf);
    });
    let _stderr_thread = std::thread::spawn(move || {
        let buf = stderr_pipe
            .and_then(|pipe| lpm_common::read_stream_capped(pipe, MAX_GIT_OUTPUT_BYTES).ok())
            .unwrap_or_default();
        let _ = stderr_tx.send(buf);
    });
    const BACKOFF_MICROS: [u64; 6] = [250, 500, 1_000, 2_000, 5_000, 10_000];
    let mut backoff_idx = 0usize;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(LpmError::Io)? {
            break status;
        }
        if flag.load(Ordering::Acquire) {
            // Re-check exit status first so a command that already finished
            // cleanly is not misclassified as interrupted.
            if let Some(status) = child.try_wait().map_err(LpmError::Io)? {
                if status.success() {
                    break status;
                }
                return Err(LpmError::ExitCode(130));
            }
            // Ask Git to exit cleanly with SIGTERM first so it can release
            // `.git/index.lock` before we escalate to SIGKILL.
            #[cfg(unix)]
            let mut exited_gracefully = false;
            #[cfg(unix)]
            if let Ok(pid) = i32::try_from(child.id())
                && pid > 0
            {
                // SAFETY: `pid` belongs to our still-unreaped child process.
                let _ = unsafe { libc::kill(pid, libc::SIGTERM) };
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut grace_idx = 0usize;
                while Instant::now() < deadline {
                    if let Ok(Some(_)) = child.try_wait() {
                        exited_gracefully = true;
                        break;
                    }
                    let delay = BACKOFF_MICROS[grace_idx.min(BACKOFF_MICROS.len() - 1)];
                    grace_idx = grace_idx.saturating_add(1);
                    std::thread::sleep(Duration::from_micros(delay));
                }
            }
            #[cfg(unix)]
            if !exited_gracefully {
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(not(unix))]
            {
                let _ = child.kill();
                let _ = child.wait();
            }
            return Err(LpmError::ExitCode(130));
        }
        let delay = BACKOFF_MICROS[backoff_idx.min(BACKOFF_MICROS.len() - 1)];
        backoff_idx = backoff_idx.saturating_add(1);
        std::thread::sleep(Duration::from_micros(delay));
    };
    const CANCEL_PIPE_DRAIN_GRACE: Duration = Duration::from_millis(200);
    let collect_pipe = |rx: std::sync::mpsc::Receiver<Vec<u8>>| -> Result<Vec<u8>, LpmError> {
        let mut pipe_idx = 0usize;
        let mut cancel_deadline: Option<Instant> = None;
        loop {
            let wait = if let Some(deadline) = cancel_deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(LpmError::ExitCode(130));
                }
                remaining.min(Duration::from_millis(10))
            } else {
                let delay = BACKOFF_MICROS[pipe_idx.min(BACKOFF_MICROS.len() - 1)];
                pipe_idx = pipe_idx.saturating_add(1);
                Duration::from_micros(delay)
            };
            match rx.recv_timeout(wait) {
                Ok(bytes) => return Ok(bytes),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(Vec::new()),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if flag.load(Ordering::Acquire) {
                        if !status.success() {
                            return Err(LpmError::ExitCode(130));
                        }
                        cancel_deadline
                            .get_or_insert_with(|| Instant::now() + CANCEL_PIPE_DRAIN_GRACE);
                    }
                }
            }
        }
    };
    let stdout = collect_pipe(stdout_rx)?;
    let stderr = collect_pipe(stderr_rx)?;
    if !status.success() && flag.load(Ordering::Acquire) {
        return Err(LpmError::ExitCode(130));
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(unix)]
impl VersionGitCommandRunner for RecoveryVersionGitCommandRunner<'_> {
    fn output(&self, args: &[OsString]) -> Result<Output, LpmError> {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::process::CommandExt as _;

        let directory = self
            .working_directory
            .try_clone()
            .map_err(LpmError::Io)?
            .into_std_file();
        let descriptor = directory.as_raw_fd();
        let mut command = Command::new("git");
        command.args(args);
        unsafe {
            // SAFETY: the retained directory file remains open until `output` returns, and
            // `fchdir` is async-signal-safe between fork and exec.
            command.pre_exec(move || {
                if libc::fchdir(descriptor) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        run_git_command_cancellable(command, self.cancelled)
    }
}

#[cfg(not(unix))]
impl VersionGitCommandRunner for RecoveryVersionGitCommandRunner<'_> {
    fn output(&self, args: &[OsString]) -> Result<Output, LpmError> {
        let retained = same_file::Handle::from_file(
            self.working_directory
                .try_clone()
                .map_err(LpmError::Io)?
                .into_std_file(),
        )
        .map_err(LpmError::Io)?;
        #[cfg(windows)]
        let directory_guard = {
            use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
            };

            let guard = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(self.display)
                .map_err(LpmError::Io)?;
            let metadata = guard.metadata().map_err(LpmError::Io)?;
            if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(LpmError::Release(format!(
                    "version transaction Git directory changed before recovery: {}",
                    self.display.display()
                )));
            }
            guard
        };
        #[cfg(windows)]
        let current =
            same_file::Handle::from_file(directory_guard.try_clone().map_err(LpmError::Io)?)
                .map_err(LpmError::Io)?;
        #[cfg(not(windows))]
        let current = same_file::Handle::from_path(self.display).map_err(LpmError::Io)?;
        if retained != current {
            return Err(LpmError::Release(format!(
                "version transaction Git directory changed before recovery: {}",
                self.display.display()
            )));
        }
        let mut command = Command::new("git");
        command.args(args).current_dir(self.display);
        run_git_command_cancellable(command, self.cancelled)
    }
}

pub(super) fn recover_version_git_transaction(
    _canonical_root: &Path,
    git: &VersionGitJournal,
    entries: &[RecoveryEntry],
) -> Result<VersionGitRecoveryState, LpmError> {
    let [entry] = entries else {
        return Err(LpmError::Release(
            "version Git recovery requires exactly one package manifest".into(),
        ));
    };
    let _display = entry.target.display.parent().ok_or_else(|| {
        LpmError::Internal("version transaction manifest has no parent directory".into())
    })?;
    let runner = RecoveryVersionGitCommandRunner {
        working_directory: &entry.target.parent,
        #[cfg(not(unix))]
        display: _display,
        cancelled: None,
    };
    let prefix_output = require_version_git_success_with(
        &runner,
        [OsStr::new("rev-parse"), OsStr::new("--show-prefix")],
    )?;
    let mut prefix = path_from_git_output(prefix_output.stdout)?;
    prefix.push(&entry.target.file_name);
    validate_version_git_relative_path(&prefix)?;
    let repository_manifest = prefix;
    let old_head =
        resolve_version_git_commit_with(&runner, &format!("{}^{{commit}}", git.old_head))?;
    if old_head != git.old_head {
        return Err(LpmError::Release(
            "version transaction baseline Git commit does not match its journal".into(),
        ));
    }

    let tag_ref = format!("refs/tags/{}", git.tag);
    require_version_git_success_with(
        &runner,
        [OsStr::new("check-ref-format"), OsStr::new(&tag_ref)],
    )?;
    let mut peeled_tag = OsString::from(&tag_ref);
    peeled_tag.push("^{commit}");
    if let Some(tag_commit) = resolve_optional_version_git_commit_with(&runner, &peeled_tag)? {
        if !entry.restore {
            return Err(LpmError::Release(
                "the completed version tag exists but package.json no longer matches its journal; the release journal was preserved".into(),
            ));
        }
        verify_version_git_commit_with(
            &runner,
            &repository_manifest,
            &git.old_head,
            &tag_commit,
            &entry.updated_sha256,
        )?;
        return Ok(VersionGitRecoveryState::Completed);
    }
    if version_git_ref_exists_with(&runner, &tag_ref)? {
        return Err(LpmError::Release(format!(
            "Git tag `{}` exists but does not identify the expected version commit; the release journal was preserved",
            git.tag
        )));
    }

    let current_head = resolve_version_git_commit_with(&runner, "HEAD^{commit}")?;
    if current_head != git.old_head {
        verify_version_git_commit_with(
            &runner,
            &repository_manifest,
            &git.old_head,
            &current_head,
            &entry.updated_sha256,
        )?;
        require_version_git_success_with(
            &runner,
            [
                OsStr::new("update-ref"),
                OsStr::new("-m"),
                OsStr::new("lpm version rollback"),
                OsStr::new("HEAD"),
                OsStr::new(&git.old_head),
                OsStr::new(&current_head),
            ],
        )?;
    }
    let mut manifest_pathspec = OsString::from(":(top,literal)");
    manifest_pathspec.push(repository_manifest.as_os_str());
    require_version_git_success_with(
        &runner,
        [
            OsStr::new("reset"),
            OsStr::new("--quiet"),
            OsStr::new(&git.old_head),
            OsStr::new("--"),
            &manifest_pathspec,
        ],
    )?;
    Ok(VersionGitRecoveryState::RolledBack)
}

fn verify_version_git_commit_with(
    runner: &impl VersionGitCommandRunner,
    manifest: &Path,
    old_head: &str,
    candidate: &str,
    updated_sha256: &str,
) -> Result<(), LpmError> {
    let parents = require_version_git_success_with(
        runner,
        [
            OsStr::new("show"),
            OsStr::new("--no-show-signature"),
            OsStr::new("-s"),
            OsStr::new("--format=%P"),
            OsStr::new(candidate),
        ],
    )?;
    if String::from_utf8_lossy(&parents.stdout).trim() != old_head {
        return Err(LpmError::Release(format!(
            "Git HEAD moved outside the version transaction; expected exactly one parent {old_head}. The release journal was preserved."
        )));
    }

    let mut excluded_manifest = OsString::from(":(top,exclude,literal)");
    excluded_manifest.push(manifest.as_os_str());
    let unchanged_elsewhere = version_git_output_with(
        runner,
        [
            OsStr::new("diff"),
            OsStr::new("--quiet"),
            OsStr::new(old_head),
            OsStr::new(candidate),
            OsStr::new("--"),
            OsStr::new(":(top)"),
            excluded_manifest.as_os_str(),
        ],
    )?;
    match unchanged_elsewhere.status.code() {
        Some(0) => {}
        Some(1) => {
            return Err(LpmError::Release(
                "the version commit contains changes outside package.json; no automatic Git rollback was attempted and the release journal was preserved".into(),
            ));
        }
        _ => return Err(version_git_error("diff --quiet", unchanged_elsewhere)),
    }

    let mut object_spec = OsString::from(candidate);
    object_spec.push(":");
    object_spec.push(manifest.as_os_str());
    let size_output = require_version_git_success_with(
        runner,
        [
            OsStr::new("cat-file"),
            OsStr::new("-s"),
            object_spec.as_os_str(),
        ],
    )?;
    let size = parse_version_git_usize("cat-file -s", &size_output.stdout)?;
    if size as u64 > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
        return Err(LpmError::Release(
            "the version commit contains an oversized package.json; the release journal was preserved"
                .into(),
        ));
    }
    let manifest_output = require_version_git_success_with(
        runner,
        [
            OsStr::new("cat-file"),
            OsStr::new("blob"),
            object_spec.as_os_str(),
        ],
    )?;
    if manifest_output.stdout.len() != size || sha256_hex(&manifest_output.stdout) != updated_sha256
    {
        return Err(LpmError::Release(
            "the version commit does not contain the journaled package.json; no automatic Git rollback was attempted and the release journal was preserved".into(),
        ));
    }
    Ok(())
}

fn resolve_version_git_commit_with(
    runner: &impl VersionGitCommandRunner,
    object: &str,
) -> Result<String, LpmError> {
    let output = require_version_git_success_with(
        runner,
        [
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new(object),
        ],
    )?;
    version_git_stdout_text("rev-parse --verify", output.stdout)
}

fn resolve_optional_version_git_commit_with(
    runner: &impl VersionGitCommandRunner,
    object: &OsStr,
) -> Result<Option<String>, LpmError> {
    let output = version_git_output_with(
        runner,
        [
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            object,
        ],
    )?;
    match output.status.code() {
        Some(0) => Ok(Some(version_git_stdout_text(
            "rev-parse --verify --quiet",
            output.stdout,
        )?)),
        Some(1) => Ok(None),
        _ => Err(version_git_error("rev-parse --verify --quiet", output)),
    }
}

fn version_git_ref_exists_with(
    runner: &impl VersionGitCommandRunner,
    reference: &str,
) -> Result<bool, LpmError> {
    let output = version_git_output_with(
        runner,
        [
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(reference),
        ],
    )?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(version_git_error("rev-parse --verify --quiet", output)),
    }
}

fn require_version_git_success_with<I, S>(
    runner: &impl VersionGitCommandRunner,
    args: I,
) -> Result<Output, LpmError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let args = args
        .into_iter()
        .map(|arg| arg.as_ref().to_os_string())
        .collect::<Vec<_>>();
    let command = args
        .iter()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    let output = runner.output(&args)?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(version_git_error(&command, output))
    }
}

fn version_git_output_with<I, S>(
    runner: &impl VersionGitCommandRunner,
    args: I,
) -> Result<Output, LpmError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let args = args
        .into_iter()
        .map(|arg| arg.as_ref().to_os_string())
        .collect::<Vec<_>>();
    runner.output(&args)
}

pub(super) fn version_git_stdout_text(command: &str, bytes: Vec<u8>) -> Result<String, LpmError> {
    let value = String::from_utf8(bytes)
        .map_err(|_| LpmError::Release(format!("git {command} returned non-UTF-8 output")))?;
    Ok(value.trim().to_string())
}

pub(super) fn parse_version_git_usize(command: &str, bytes: &[u8]) -> Result<usize, LpmError> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(|| LpmError::Release(format!("git {command} returned an invalid size")))
}

pub(super) fn version_git_error(command: &str, output: Output) -> LpmError {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if stderr.is_empty() { stdout } else { stderr };
    LpmError::Release(format!("git {command} failed: {detail}"))
}

fn path_from_git_output(mut bytes: Vec<u8>) -> Result<PathBuf, LpmError> {
    while bytes
        .last()
        .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
    {
        bytes.pop();
    }
    path_from_git_bytes(bytes)
}

fn validate_version_git_relative_path(path: &Path) -> Result<(), LpmError> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(LpmError::Release(format!(
            "version transaction Git manifest path is unsafe: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the fallible non-Unix Git path decoding contract"
)]
pub(super) fn path_from_git_bytes(bytes: Vec<u8>) -> Result<PathBuf, LpmError> {
    use std::os::unix::ffi::OsStringExt as _;
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

#[cfg(not(unix))]
pub(super) fn path_from_git_bytes(bytes: Vec<u8>) -> Result<PathBuf, LpmError> {
    String::from_utf8(bytes)
        .map(PathBuf::from)
        .map_err(|_| LpmError::Release("Git worktree path is not valid UTF-8".into()))
}
