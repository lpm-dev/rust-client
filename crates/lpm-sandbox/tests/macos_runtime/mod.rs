//! Runs the test-only `network-service-probe`, or any program, under the
//! real macOS Seatbelt profiles, for the runtime tests that share it.

#![allow(dead_code)]

use lpm_sandbox::{
    SandboxMode, SandboxOptions, SandboxSpec, SandboxStdio, SandboxedCommand,
    new_for_platform_with_options,
};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

pub const PROBE: &str = env!("CARGO_BIN_EXE_network-service-probe");
pub const REQUESTED: &str = "network-service-probe: requested";

pub fn spec(tmpdir: &Path) -> SandboxSpec {
    let home = dirs::home_dir().expect("home dir for test");
    SandboxSpec {
        package_dir: home.join(".lpm/store/testpkg@0.1.0"),
        project_dir: tmpdir.to_path_buf(),
        package_name: "testpkg".into(),
        package_version: "0.1.0".into(),
        store_root: home.join(".lpm/store"),
        home_dir: home,
        tmpdir: tmpdir.to_path_buf(),
        read_project_full: false,
        secret_read_allow: Vec::new(),
        dependency_read_dirs: Vec::new(),
        dependency_links: Vec::new(),
        workspace_read_dirs: Vec::new(),
        unix_socket_connect_allow: Vec::new(),
        extra_write_dirs: Vec::new(),
    }
}

/// What a run did, shown whole in failure messages.
pub struct Ran {
    pub status: Option<std::process::ExitStatus>,
    pub stdout: String,
    pub stderr: String,
}

impl Ran {
    /// Whether the program exited successfully after making its request.
    pub fn completed(&self) -> bool {
        self.status.is_some_and(|status| status.success()) && self.stdout.contains(REQUESTED)
    }
}

impl std::fmt::Display for Ran {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(status) => write!(formatter, "{status}")?,
            None => formatter.write_str("killed after the time limit")?,
        }
        write!(
            formatter,
            ", stdout {:?}, stderr {:?}",
            self.stdout, self.stderr
        )
    }
}

/// Runs `program args` under `mode`, ending it after thirty seconds at most,
/// well past the probe's own eight-second wait even on a loaded runner.
pub fn run(mode: SandboxMode, deny_outbound_network: bool, program: &str, args: &[String]) -> Ran {
    let tmp = tempfile::tempdir().expect("script tmpdir");
    run_in(tmp.path(), mode, deny_outbound_network, program, args)
}

/// Like [`run`], with `tmpdir` as the script's own temporary directory, which
/// it can write and run programs from.
pub fn run_in(
    tmpdir: &Path,
    mode: SandboxMode,
    deny_outbound_network: bool,
    program: &str,
    args: &[String],
) -> Ran {
    let options = SandboxOptions {
        allow_degraded: false,
        deny_outbound_network,
        build_cache_isolation: false,
        apple_developer_dir: None,
    };
    let sandbox =
        new_for_platform_with_options(spec(tmpdir), mode, options).expect("sandbox construction");
    let mut cmd = SandboxedCommand::new(program);
    cmd.args.extend(args.iter().map(Into::into));
    cmd.stdin = SandboxStdio::Null;
    cmd.stdout = SandboxStdio::Piped;
    cmd.stderr = SandboxStdio::Piped;
    let mut child = sandbox.spawn(cmd).expect("spawn");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let stdout_reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the child") {
            break Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Ran {
        status,
        stdout: stdout_reader.join().expect("stdout reader"),
        stderr: stderr_reader.join().expect("stderr reader"),
    }
}
