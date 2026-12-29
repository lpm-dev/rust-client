mod forwarder_executable;
mod proxy_platform;
mod proxy_service;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod root_fs;

#[cfg(test)]
mod tests;

use lpm_cli_ui::install_ui;
use lpm_common::LpmError;
use lpm_proxy::ProxyStatus;
use lpm_runner::lpm_json;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct DetachedProxyStart {
    pub status: ProxyStatus,
    pub started: bool,
}

pub struct ProxyRunOptions<'a> {
    pub action: &'a str,
    pub project_dir: &'a Path,
    pub json_output: bool,
    pub detach: bool,
    pub privileged_ports: bool,
    pub replace: bool,
    pub http_port: Option<u16>,
    pub http_redirect_port: Option<u16>,
    pub tls_port: Option<u16>,
    pub public_tls_port: Option<u16>,
    pub forwarder_config: Option<&'a Path>,
}

/// Run the `lpm proxy` subcommand.
pub fn run<'fut>(
    options: ProxyRunOptions<'fut>,
) -> lpm_common::BoxFuture<'fut, Result<(), LpmError>> {
    Box::pin(async move {
        let ProxyRunOptions {
            action,
            project_dir,
            json_output,
            detach,
            privileged_ports,
            replace,
            http_port,
            http_redirect_port,
            tls_port,
            public_tls_port,
            forwarder_config,
        } = options;
        if public_tls_port.is_some()
            && (action != "start" || tls_port.is_none() || public_tls_port == Some(0))
        {
            return Err(LpmError::Proxy(
                "`--public-tls-port` requires `proxy start --tls-port` and a nonzero public port"
                    .into(),
            ));
        }
        if forwarder_config.is_some() && action != "forwarder" {
            return Err(LpmError::Proxy(
                "`--forwarder-config` is only valid for the internal proxy forwarder".into(),
            ));
        }
        if replace && !(action == "install" && privileged_ports) {
            return Err(LpmError::Proxy(
                "`--replace` is only valid with `lpm proxy install --privileged-ports`".into(),
            ));
        }
        if action == "forwarder" {
            return run_forwarder_action(
                json_output,
                detach,
                privileged_ports,
                http_port,
                http_redirect_port,
                tls_port,
                forwarder_config,
            )
            .await;
        }
        if detach && action != "start" {
            return Err(LpmError::Proxy(
                "`--detach` is only valid as `lpm proxy start --detach`".into(),
            ));
        }
        if privileged_ports && !matches!(action, "install" | "uninstall") {
            return Err(LpmError::Proxy(
            "`--privileged-ports` is only valid with `lpm proxy install` or `lpm proxy uninstall`"
                .into(),
        ));
        }
        if http_port.is_some() && !matches!(action, "start" | "install") {
            return Err(LpmError::Proxy(
                "`--http-port` is only valid with `lpm proxy start` or `lpm proxy install`".into(),
            ));
        }
        if http_redirect_port.is_some() && !matches!(action, "start" | "install") {
            return Err(LpmError::Proxy(
            "`--http-redirect-port` is only valid with `lpm proxy start` or `lpm proxy install`"
                .into(),
        ));
        }
        if http_redirect_port.is_some() && tls_port.is_none() {
            return Err(LpmError::Proxy(
                "`--http-redirect-port <port>` requires `--tls-port <port>`".into(),
            ));
        }
        if tls_port.is_some() && !matches!(action, "start" | "install") {
            return Err(LpmError::Proxy(
                "`--tls-port` is only valid with `lpm proxy start` or `lpm proxy install`".into(),
            ));
        }

        match action {
            "status" => run_status(json_output).await,
            "list" => run_list(json_output).await,
            "start" => {
                run_start(
                    project_dir,
                    json_output,
                    detach,
                    http_port,
                    http_redirect_port,
                    tls_port,
                    public_tls_port,
                )
                .await
            }
            "stop" => run_stop(json_output).await,
            "install" => proxy_service::run_install(
                project_dir,
                json_output,
                privileged_ports,
                replace,
                http_port,
                http_redirect_port,
                tls_port,
            ),
            "uninstall" => proxy_service::run_uninstall(json_output, privileged_ports),
            _ => Err(LpmError::Proxy(format!(
                "unknown proxy action '{action}'. Available: status, list, start, stop, install, uninstall"
            ))),
        }
    })
}

async fn run_forwarder_action(
    json_output: bool,
    detach: bool,
    privileged_ports: bool,
    http_port: Option<u16>,
    http_redirect_port: Option<u16>,
    tls_port: Option<u16>,
    forwarder_config: Option<&Path>,
) -> Result<(), LpmError> {
    if json_output || detach || privileged_ports {
        return Err(LpmError::Proxy(
            "the internal proxy forwarder does not accept CLI output or service flags".into(),
        ));
    }
    if http_port.is_some() || http_redirect_port.is_some() || tls_port.is_some() {
        return Err(LpmError::Proxy(
            "the internal proxy forwarder reads listeners from `--forwarder-config`".into(),
        ));
    }
    let config_path = forwarder_config.ok_or_else(|| {
        LpmError::Proxy("the internal proxy forwarder requires `--forwarder-config <path>`".into())
    })?;
    run_forwarder(config_path).await
}

#[cfg(unix)]
async fn run_forwarder(config_path: &Path) -> Result<(), LpmError> {
    if proxy_service::current_effective_uid() != 0 {
        return Err(LpmError::Proxy(
            "the internal proxy forwarder must run as root".into(),
        ));
    }
    let bytes = lpm_common::read_file_capped(config_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
        .map_err(|error| LpmError::Proxy(error.to_string()))?;
    let config: proxy_service::PrivilegedForwarderConfig =
        serde_json::from_slice(&bytes).map_err(|err| LpmError::Proxy(err.to_string()))?;
    if config.rules.is_empty() {
        return Err(LpmError::Proxy(format!(
            "forwarder config {} has no rules",
            config_path.display()
        )));
    }

    let mut listeners = Vec::with_capacity(config.rules.len());
    for rule in &config.rules {
        if !rule.listen_addr.ip().is_loopback() {
            return Err(LpmError::Proxy(format!(
                "forwarder listen address must be loopback, got {}",
                rule.listen_addr
            )));
        }
        let listener = tokio::net::TcpListener::bind(rule.listen_addr)
            .await
            .map_err(|err| {
                LpmError::Proxy(format!("bind TCP forwarder on {}: {err}", rule.listen_addr))
            })?;
        listeners.push((rule.target, listener));
    }
    lpm_proxy::drop_root_privileges(config.target_uid)
        .map_err(|err| LpmError::Proxy(err.to_string()))?;

    let mut handles = Vec::with_capacity(listeners.len());
    for (target, listener) in listeners {
        let guard = lpm_proxy::UnixForwarderGuard::new(
            config.state_path.clone(),
            config.target_uid,
            target,
        );
        handles.push(
            lpm_proxy::start_guarded_tcp_forwarder(listener, guard)
                .map_err(|err| LpmError::Proxy(err.to_string()))?,
        );
    }

    let _handles = handles;
    std::future::pending::<()>().await;
    Ok(())
}

#[cfg(not(unix))]
async fn run_forwarder(_config_path: &Path) -> Result<(), LpmError> {
    Err(LpmError::Proxy(
        "the internal proxy forwarder is only supported on Unix platforms".into(),
    ))
}

async fn run_status(json_output: bool) -> Result<(), LpmError> {
    let status = read_status().await?;
    if json_output {
        print_status_json(&status);
        return Ok(());
    }

    render_status_human(&status);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(notice) = proxy_service::installed_forwarder_notice() {
        install_ui::warn_untrusted(&notice);
    }
    Ok(())
}

async fn run_list(json_output: bool) -> Result<(), LpmError> {
    let status = read_status().await?;
    if json_output {
        print_status_json(&status);
        return Ok(());
    }

    render_routes_human(&status);
    Ok(())
}

async fn run_start(
    project_dir: &Path,
    json_output: bool,
    detach: bool,
    http_port: Option<u16>,
    http_redirect_port: Option<u16>,
    tls_port: Option<u16>,
    public_tls_port: Option<u16>,
) -> Result<(), LpmError> {
    let mut options = resolve_start_options(project_dir, http_port, http_redirect_port, tls_port)?;
    options.public_tls_port = public_tls_port;
    if detach {
        return run_start_detached(project_dir, json_output, options).await;
    }
    if json_output {
        return Err(LpmError::Proxy(
            "`lpm proxy start --json` is not supported for foreground mode; use `lpm proxy status --json` from another shell"
            .into(),
        ));
    }

    let listeners: Vec<String> = [
        ("HTTP", options.http_port),
        ("HTTP redirect", options.http_redirect_port),
        ("HTTPS", options.tls_port),
    ]
    .into_iter()
    .filter_map(|(kind, port)| port.map(|port| listener_announcement(kind, port)))
    .collect();
    let message = if listeners.is_empty() {
        "Starting local proxy control daemon".to_string()
    } else {
        format!(
            "Starting local proxy control daemon with {}",
            listeners.join(", ")
        )
    };
    install_ui::phase_untrusted(&message);
    lpm_proxy::serve_control_default_with_options(options)
        .await
        .map_err(|err| LpmError::Proxy(err.to_string()))?;
    install_ui::done("local proxy control daemon stopped");
    Ok(())
}

async fn run_start_detached(
    project_dir: &Path,
    json_output: bool,
    options: lpm_proxy::ProxyDaemonOptions,
) -> Result<(), LpmError> {
    let start = ensure_detached_started_with_options(project_dir, options).await?;
    if json_output {
        print_status_json(&start.status);
    } else if start.started {
        install_ui::done("local proxy control daemon started in the background");
    } else {
        install_ui::done("local proxy control daemon is already running");
    }
    Ok(())
}

pub fn ensure_detached_started_for_config<'fut>(
    project_dir: &'fut Path,
    config: &'fut lpm_json::LpmJsonConfig,
) -> lpm_common::BoxFuture<'fut, Result<DetachedProxyStart, LpmError>> {
    Box::pin(async move {
        ensure_detached_started_with_options(project_dir, start_options_from_config(config)).await
    })
}

async fn ensure_detached_started_with_options(
    project_dir: &Path,
    options: lpm_proxy::ProxyDaemonOptions,
) -> Result<DetachedProxyStart, LpmError> {
    let status = read_status().await?;
    if status.running {
        return Ok(DetachedProxyStart {
            status,
            started: false,
        });
    }

    let exe = std::env::current_exe().map_err(LpmError::Io)?;
    let mut stderr_capture = DetachedStderrCapture::create();
    let mut command = std::process::Command::new(exe);
    command
        .arg("proxy")
        .arg("start")
        .current_dir(project_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    match stderr_capture
        .as_mut()
        .and_then(DetachedStderrCapture::take_stdio)
    {
        Some(stdio) => {
            command.stderr(stdio);
        }
        None => {
            command.stderr(Stdio::null());
        }
    }
    detach_background_command(&mut command);
    append_listener_args(&mut command, options);
    #[cfg(windows)]
    prepare_detached_spawn_handles().map_err(|err| {
        LpmError::Proxy(format!(
            "failed to prepare detached proxy daemon handles: {err}"
        ))
    })?;
    let mut daemon = spawn_detached_daemon(&mut command)
        .map_err(|err| LpmError::Proxy(format!("failed to start detached proxy daemon: {err}")))?;

    let status = wait_for_detached_start(&mut daemon.child, stderr_capture.as_ref()).await?;
    if daemon.runs_in_job(&status) {
        tracing::warn!(
            "the proxy daemon could not leave the Windows Job lpm runs in, such as an \
             `lpm dev` service's, so it may stop when that Job ends; run \
             `lpm proxy start --detach` from outside it to keep it running"
        );
    }
    Ok(DetachedProxyStart {
        status,
        started: true,
    })
}

/// Starts the proxy as the Windows sign-in task `lpm proxy install`
/// registers asks: lpm with `args`, `proxy start` and its listeners, in the
/// background, in `project`, with `home` as its LPM home and its output
/// appended to the logs. The task runs in no window, and conhost ends
/// with 0 whatever lpm did, so why the proxy didn't start goes to the
/// `stderr` log as well.
pub fn run_internal_proxy_service(
    home: &Path,
    project: &Path,
    stdout: &Path,
    stderr: &Path,
    args: &[std::ffi::OsString],
) -> Result<(), LpmError> {
    let open = |path: &Path| -> Result<std::fs::File, LpmError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(LpmError::Io)?;
        }
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(LpmError::Io)
    };
    let stdout_log = open(stdout)?;
    let mut stderr_log = open(stderr)?;
    let program = std::env::current_exe().map_err(LpmError::Io)?;
    let started = start_proxy_service(
        &program,
        home,
        project,
        stdout_log,
        &stderr_log,
        args,
        PROXY_SERVICE_STARTUP,
    );
    if let Err(error) = &started {
        use std::io::Write as _;
        let _ = writeln!(
            stderr_log,
            "lpm: the proxy didn't start at sign-in: {error}"
        );
    }
    started
}

/// How long a proxy started at sign-in must keep running to count as
/// started: one that can't start, as when another program holds its
/// ports, exits sooner.
const PROXY_SERVICE_STARTUP: Duration = Duration::from_secs(5);

/// [`run_internal_proxy_service`]'s start of `program`, which stands in for
/// lpm in tests.
fn start_proxy_service(
    program: &Path,
    home: &Path,
    project: &Path,
    stdout_log: std::fs::File,
    stderr_log: &std::fs::File,
    args: &[std::ffi::OsString],
    startup: Duration,
) -> Result<(), LpmError> {
    if !project.is_dir() {
        return Err(LpmError::Proxy(format!(
            "its project directory {} isn't there",
            project.display()
        )));
    }
    let mut command = Command::new(program);
    command
        .args(args)
        .env("LPM_HOME", home)
        .current_dir(project)
        .stdin(Stdio::null())
        .stdout(stdout_log)
        .stderr(stderr_log.try_clone().map_err(LpmError::Io)?);
    detach_background_command(&mut command);
    #[cfg(windows)]
    prepare_detached_spawn_handles().map_err(|err| {
        LpmError::Proxy(format!(
            "failed to prepare detached proxy daemon handles: {err}"
        ))
    })?;
    let mut child = command
        .spawn()
        .map_err(|err| LpmError::Proxy(format!("failed to start the proxy: {err}")))?;
    let deadline = Instant::now() + startup;
    while Instant::now() < deadline {
        // One that ends well was stopped, as by `lpm proxy stop`.
        match child.try_wait().map_err(LpmError::Io)? {
            Some(status) if status.success() => return Ok(()),
            Some(status) => {
                return Err(LpmError::Proxy(format!(
                    "it exited ({status}) before it was up; what it said is above"
                )));
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    Ok(())
}

fn detach_background_command(command: &mut std::process::Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        // SAFETY: setsid() is async-signal-safe and has no preconditions
        // beyond being called in a child process (guaranteed by pre_exec).
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        command.creation_flags(WINDOWS_DETACHED_FLAGS);
    }
}

#[cfg(windows)]
const WINDOWS_DETACHED_FLAGS: u32 = windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP
    | windows_sys::Win32::System::Threading::DETACHED_PROCESS;

/// A spawned proxy daemon, and whether a Windows Job it couldn't leave
/// keeps it.
struct DetachedDaemon {
    child: std::process::Child,
    kept_in_job: bool,
}

impl DetachedDaemon {
    /// Whether the proxy `status` reports runs in a Job it couldn't leave:
    /// it is this daemon, rather than another session's that took the socket
    /// first. lpm holds this daemon's process, so its ID can't name another.
    fn runs_in_job(&self, status: &ProxyStatus) -> bool {
        self.kept_in_job && status.pid == Some(self.child.id())
    }
}

/// Spawns the machine-wide proxy daemon, prepared by
/// [`detach_background_command`], so that it outlives what started it.
///
/// On Windows that means asking to start outside any Job lpm runs in, as
/// `setsid` takes it out of lpm's process group on Unix. A Job that refuses
/// breakaway, as an `lpm dev` service's does, makes Windows answer
/// ACCESS_DENIED; the daemon then starts inside it.
fn spawn_detached_daemon(command: &mut Command) -> std::io::Result<DetachedDaemon> {
    spawn_detached_daemon_with(command, Command::spawn)
}

fn spawn_detached_daemon_with(
    command: &mut Command,
    mut spawn: impl FnMut(&mut Command) -> std::io::Result<std::process::Child>,
) -> std::io::Result<DetachedDaemon> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        use windows_sys::Win32::System::Threading::CREATE_BREAKAWAY_FROM_JOB;

        command.creation_flags(WINDOWS_DETACHED_FLAGS | CREATE_BREAKAWAY_FROM_JOB);
        match spawn(command) {
            Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                command.creation_flags(WINDOWS_DETACHED_FLAGS);
                Ok(DetachedDaemon {
                    child: spawn(command)?,
                    kept_in_job: true,
                })
            }
            result => result.map(|child| DetachedDaemon {
                child,
                kept_in_job: false,
            }),
        }
    }
    #[cfg(not(windows))]
    spawn(command).map(|child| DetachedDaemon {
        child,
        kept_in_job: false,
    })
}

fn append_listener_args(command: &mut Command, options: lpm_proxy::ProxyDaemonOptions) {
    command.args(listener_args(options));
}

#[cfg(windows)]
fn prepare_detached_spawn_handles() -> std::io::Result<()> {
    clear_standard_handle_inheritance()
}

#[cfg(windows)]
fn clear_standard_handle_inheritance() -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::{
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };

    for handle_id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        let handle = unsafe {
            // SAFETY: `handle_id` is one of the documented standard-handle
            // constants accepted by GetStdHandle.
            GetStdHandle(handle_id)
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            continue;
        }
        let ok = unsafe {
            // SAFETY: `handle` is a process-owned standard handle. Clearing
            // only the inherit flag does not close or replace it.
            SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0)
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Describe a listener before it binds; port 0 asks the system for a free port.
pub(super) fn listener_announcement(kind: &str, port: u16) -> String {
    if port == 0 {
        format!("{kind} on a free 127.0.0.1 port")
    } else {
        format!("{kind} on 127.0.0.1:{port}")
    }
}

pub(super) fn listener_args(options: lpm_proxy::ProxyDaemonOptions) -> Vec<String> {
    let mut args = Vec::with_capacity(8);
    if let Some(port) = options.public_tls_port {
        args.push("--public-tls-port".to_string());
        args.push(port.to_string());
    }
    if let Some(port) = options.http_port {
        args.push("--http-port".to_string());
        args.push(port.to_string());
    }
    if let Some(port) = options.tls_port {
        args.push("--tls-port".to_string());
        args.push(port.to_string());
    }
    if let Some(port) = options.http_redirect_port {
        args.push("--http-redirect-port".to_string());
        args.push(port.to_string());
    }
    args
}

pub(super) struct DetachedStderrCapture {
    path: std::path::PathBuf,
    file: Option<std::fs::File>,
    start_offset: u64,
}

impl DetachedStderrCapture {
    fn create() -> Option<Self> {
        let root = lpm_common::LpmRoot::from_env().ok()?;
        Self::create_in(root.root())
    }

    pub(super) fn create_in(dir: &Path) -> Option<Self> {
        let _ = std::fs::create_dir_all(dir);
        let path = dir.join("proxy-start.stderr");
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(&path).ok()?;
        let start_offset = file.metadata().ok()?.len();
        Some(Self {
            path,
            file: Some(file),
            start_offset,
        })
    }

    pub(super) fn take_stdio(&mut self) -> Option<Stdio> {
        self.file.take().map(Stdio::from)
    }

    pub(super) fn read_summary(&self) -> Option<String> {
        use std::io::{Read as _, Seek as _, SeekFrom};
        const MAX_TAIL_BYTES: u64 = 4096;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&self.path).ok()?;
        let len = file.metadata().ok()?.len();
        if len <= self.start_offset {
            return None;
        }
        let available = len - self.start_offset;
        let read_start = if available > MAX_TAIL_BYTES {
            len - MAX_TAIL_BYTES
        } else {
            self.start_offset
        };
        file.seek(SeekFrom::Start(read_start)).ok()?;
        let cap = available.min(MAX_TAIL_BYTES) as usize;
        let mut buf = Vec::with_capacity(cap);
        let mut chunk = [0u8; 1024];
        while buf.len() < cap {
            let remaining = (cap - buf.len()).min(chunk.len());
            let read = file.read(&mut chunk[..remaining]).ok()?;
            if read == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..read]);
        }
        let content = String::from_utf8_lossy(&buf);
        summarize_detached_stderr(&content)
    }
}

pub(super) fn summarize_detached_stderr(raw: &str) -> Option<String> {
    let cleaned = strip_ansi_escapes(raw);
    let lines: Vec<String> = cleaned
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            lpm_common::sanitize_terminal_inline(line)
                .trim()
                .to_string()
        })
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let joined = lines.join(" ");
    const MAX_CHARS: usize = 600;
    if joined.len() > MAX_CHARS {
        let mut start = joined.len() - MAX_CHARS;
        while !joined.is_char_boundary(start) && start < joined.len() {
            start += 1;
        }
        Some(format!("...{}", &joined[start..]))
    } else {
        Some(joined)
    }
}

fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            match chars.peek() {
                Some(&'[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(&']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\u{07}' {
                            break;
                        }
                        if next == '\u{1b}' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
        } else {
            out.push(ch);
        }
    }
    out
}

async fn wait_for_detached_start(
    child: &mut std::process::Child,
    stderr_capture: Option<&DetachedStderrCapture>,
) -> Result<ProxyStatus, LpmError> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().map_err(LpmError::Io)? {
            // Another session may have started the daemon at the same time;
            // this child then exits because that one already owns the socket.
            if let Ok(running) = read_status().await
                && running.running
            {
                return Ok(running);
            }
            if let Some(detail) = stderr_capture.and_then(DetachedStderrCapture::read_summary) {
                return Err(LpmError::Proxy(format!(
                    "detached proxy daemon exited before becoming ready ({status}): {detail}"
                )));
            }
            return Err(LpmError::Proxy(format!(
                "detached proxy daemon exited before becoming ready ({status}); run `lpm proxy start` in the foreground for details"
            )));
        }
        match read_status().await {
            Ok(status) if status.running => return Ok(status),
            Ok(_) | Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = child.kill();
    if let Some(detail) = stderr_capture.and_then(DetachedStderrCapture::read_summary) {
        return Err(LpmError::Proxy(format!(
            "detached proxy daemon did not become ready within 10s: {detail}"
        )));
    }
    Err(LpmError::Proxy(
        "detached proxy daemon did not become ready within 10s".into(),
    ))
}

pub(super) fn resolve_start_options(
    project_dir: &Path,
    http_port: Option<u16>,
    http_redirect_port: Option<u16>,
    tls_port: Option<u16>,
) -> Result<lpm_proxy::ProxyDaemonOptions, LpmError> {
    if http_port.is_some() || http_redirect_port.is_some() || tls_port.is_some() {
        return Ok(lpm_proxy::ProxyDaemonOptions {
            public_tls_port: None,
            http_port,
            http_redirect_port,
            tls_port,
        });
    }

    let Some(config) =
        lpm_json::read_lpm_json_preserving_typed_errors(project_dir, LpmError::Proxy)?
    else {
        return Ok(lpm_proxy::ProxyDaemonOptions::default());
    };
    Ok(start_options_from_config(&config))
}

fn start_options_from_config(config: &lpm_json::LpmJsonConfig) -> lpm_proxy::ProxyDaemonOptions {
    if lpm_runner::local_domains::configured_hostnames(config).is_empty() {
        return lpm_proxy::ProxyDaemonOptions::default();
    }

    let proxy = config.proxy.as_ref();
    let tls_port = Some(proxy.and_then(|proxy| proxy.port).unwrap_or(443));
    let http_redirect_port = proxy
        .and_then(|proxy| proxy.http_redirect)
        .unwrap_or(true)
        .then_some(80);

    lpm_proxy::ProxyDaemonOptions {
        public_tls_port: None,
        http_port: None,
        http_redirect_port,
        tls_port,
    }
}

async fn run_stop(json_output: bool) -> Result<(), LpmError> {
    let stopped = match lpm_proxy::send_request(lpm_proxy::ProxyRequest::Stop).await {
        Ok(lpm_proxy::ProxyResponse::Stopped) => true,
        Ok(lpm_proxy::ProxyResponse::Error { message }) => {
            return Err(LpmError::Proxy(message));
        }
        Ok(other) => {
            return Err(LpmError::Proxy(format!(
                "unexpected proxy stop response: {other:?}"
            )));
        }
        Err(lpm_proxy::ProxyError::IpcUnavailable(_))
        | Err(lpm_proxy::ProxyError::IpcUnsupported) => false,
        Err(err) => return Err(LpmError::Proxy(err.to_string())),
    };

    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "success": true,
                "stopped": stopped,
            })
        );
    } else if stopped {
        install_ui::done("local proxy control daemon stopped");
    } else {
        install_ui::warn("local proxy control daemon is not running");
    }
    Ok(())
}

async fn read_status() -> Result<ProxyStatus, LpmError> {
    lpm_proxy::status()
        .await
        .map_err(|err| LpmError::Proxy(err.to_string()))
}

fn print_status_json(status: &ProxyStatus) {
    println!(
        "{}",
        serde_json::json!({
            "success": true,
            "running": status.running,
            "pid": status.pid,
            "httpAddr": status.http_addr,
            "httpRedirectAddr": status.http_redirect_addr,
            "tlsAddr": status.tls_addr,
            "public_tls_addr": status.public_tls_addr,
            "routes": status.routes,
            "stale": status.stale,
            "stateError": status.state_error,
        })
    );
}

fn render_status_human(status: &ProxyStatus) {
    eprintln!("{}", install_ui::section("Local proxy"));
    if status.running {
        let pid = status
            .pid
            .map_or_else(|| "PID unknown".to_string(), |pid| format!("PID {pid}"));
        print_field(
            "status",
            install_ui::terminal_line!("{} ({})", install_ui::status_ok("running"), pid),
        );
        if let Some(http_addr) = &status.http_addr {
            print_field("http", install_ui::url(http_addr));
        }
        if let Some(http_redirect_addr) = &status.http_redirect_addr {
            print_field("redirect", install_ui::url(http_redirect_addr));
        }
        if let Some(address) = &status.public_tls_addr {
            print_field("public https", install_ui::url(address));
        }
        if let Some(tls_addr) = &status.tls_addr {
            print_field("https", install_ui::url(tls_addr));
        }
    } else {
        print_field("status", install_ui::dim("not running"));
    }

    if status.stale {
        install_ui::warn("stale proxy state found; no routes are active");
        if let Some(error) = &status.state_error {
            eprintln!("  {}", install_ui::dim(error));
        }
    }

    eprintln!();
    render_routes_human(status);
}

fn render_routes_human(status: &ProxyStatus) {
    if status.routes.is_empty() {
        install_ui::warn("No proxy routes");
        return;
    }

    let host_width = status
        .routes
        .iter()
        .map(|route| route.host.len())
        .chain(std::iter::once("Host".len()))
        .max()
        .unwrap_or("Host".len());
    let project_width = status
        .routes
        .iter()
        .map(|route| route.project_dir.display().to_string().len())
        .chain(std::iter::once("Project".len()))
        .max()
        .unwrap_or("Project".len());

    eprintln!(
        "{}  {}  {}  {}",
        install_ui::dim(&format!("{:<host_width$}", "Host")),
        install_ui::dim("Port"),
        install_ui::dim(&format!("{:<project_width$}", "Project")),
        install_ui::dim("Service"),
    );
    for route in &status.routes {
        let project = route.project_dir.display().to_string();
        let service = route.service.as_deref().unwrap_or("-");
        install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
            "{}  {}  {}  {}",
            install_ui::yellow(&format!("{:<host_width$}", route.host)),
            install_ui::green(&route.upstream_port.to_string()),
            install_ui::dim(&format!("{project:<project_width$}")),
            service,
        ));
    }
}

fn print_field<T: install_ui::TerminalValue>(label: &'static str, value: T) {
    install_ui::detail_line(lpm_cli_ui::install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim(&format!("{label:<10}")),
        value
    ));
}
