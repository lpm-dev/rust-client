//! Backend runtime gate: under the default Seatbelt sandbox, where the
//! network is allowed, a lifecycle script reaches a Unix socket only in its
//! own directories, or one the caller approved. A socket elsewhere, such as
//! another program's under `/tmp`, is refused. Runs `sandbox-exec` end to end
//! rather than asserting profile text, so a rule that renders but doesn't
//! fire at enforcement time fails here. Each refusal is paired with a control
//! that reaches the same path with no sandbox, so only the sandbox can refuse.

#![cfg(target_os = "macos")]

use lpm_sandbox::{
    SandboxMode, SandboxOptions, SandboxSpec, SandboxStdio, SandboxedCommand,
    new_for_platform_with_options,
};
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

const GREETING: &str = "socket-fixture-greeting";

/// A listener that greets every connection, in a fresh directory under
/// `parent`. Seatbelt matches the socket's resolved path, so `parent` is
/// canonicalized first.
struct Greeter {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl Greeter {
    fn start(parent: &Path) -> Self {
        let parent = std::fs::canonicalize(parent).expect("canonicalize the socket's parent");
        let dir = tempfile::Builder::new()
            .prefix("lpm-sock-")
            .tempdir_in(parent)
            .expect("socket directory");
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).expect("bind the fixture socket");
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = writeln!(stream, "{GREETING}");
            }
        });
        Self { _dir: dir, path }
    }
}

/// A spec whose project is the script's temporary directory, which the test
/// owns and removes.
fn spec(tmpdir: &Path, approved: Vec<PathBuf>) -> SandboxSpec {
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
        dependency_package_roots: Vec::new(),
        workspace_read_dirs: Vec::new(),
        source_read_dirs: Vec::new(),
        unix_socket_connect_allow: approved,
        extra_write_dirs: Vec::new(),
    }
}

/// What `/usr/bin/nc -U socket` did.
struct Connect {
    greeted: bool,
    detail: String,
}

fn connect(
    spec: SandboxSpec,
    mode: SandboxMode,
    deny_outbound_network: bool,
    socket: &Path,
) -> Connect {
    let options = SandboxOptions {
        allow_degraded: false,
        deny_outbound_network,
        build_cache_isolation: false,
        apple_developer_dir: None,
        apple_build_tools: false,
    };
    let sandbox = new_for_platform_with_options(spec, mode, options).expect("sandbox construction");
    let mut cmd = SandboxedCommand::new("/usr/bin/nc");
    cmd.args.push("-U".into());
    cmd.args.push(socket.into());
    cmd.stdin = SandboxStdio::Null;
    cmd.stdout = SandboxStdio::Piped;
    cmd.stderr = SandboxStdio::Piped;
    let output = sandbox
        .spawn(cmd)
        .expect("spawn nc")
        .wait_with_output()
        .expect("collect nc output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    Connect {
        greeted: stdout.contains(GREETING),
        detail: format!(
            "status {:?}, stdout {stdout:?}, stderr {:?}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

/// `nc` under the enforcing sandbox.
fn sandboxed(spec: SandboxSpec, deny_outbound_network: bool, socket: &Path) -> Connect {
    connect(spec, SandboxMode::Enforce, deny_outbound_network, socket)
}

/// Asserts `socket` greets `nc` with no sandbox, so a refusal under the
/// sandbox can only come from the sandbox.
fn assert_reachable_unsandboxed(spec: SandboxSpec, socket: &Path) {
    let control = connect(spec, SandboxMode::Disabled, false, socket);
    assert!(
        control.greeted,
        "control: {} isn't reachable even without the sandbox: {}",
        socket.display(),
        control.detail
    );
}

fn script_tmpdir() -> tempfile::TempDir {
    tempfile::tempdir().expect("script tmpdir")
}

#[test]
fn a_socket_outside_the_scripts_own_directories_is_refused_with_the_network_allowed() {
    let other_program = Greeter::start(Path::new("/tmp"));
    let tmp = script_tmpdir();
    assert_reachable_unsandboxed(spec(tmp.path(), Vec::new()), &other_program.path);
    let result = sandboxed(spec(tmp.path(), Vec::new()), false, &other_program.path);
    assert!(
        !result.greeted,
        "a script reached a socket outside its own directories: {}",
        result.detail
    );
}

#[test]
fn a_link_in_the_scripts_own_directory_to_a_socket_elsewhere_is_refused() {
    let other_program = Greeter::start(Path::new("/tmp"));
    let tmp = script_tmpdir();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&other_program.path, &link).expect("link to the socket");
    assert_reachable_unsandboxed(spec(tmp.path(), Vec::new()), &link);
    let result = sandboxed(spec(tmp.path(), Vec::new()), false, &link);
    assert!(
        !result.greeted,
        "a link in the script's own directory reached a socket elsewhere: {}",
        result.detail
    );
}

#[test]
fn a_socket_in_the_scripts_own_tmpdir_stays_reachable() {
    let tmp = script_tmpdir();
    let own = Greeter::start(tmp.path());
    let result = sandboxed(spec(tmp.path(), Vec::new()), false, &own.path);
    assert!(
        result.greeted,
        "a script couldn't reach a socket it could create itself: {}",
        result.detail
    );
}

#[test]
fn an_approved_socket_stays_reachable() {
    let agent = Greeter::start(Path::new("/tmp"));
    let tmp = script_tmpdir();
    let result = sandboxed(
        spec(tmp.path(), vec![agent.path.clone()]),
        false,
        &agent.path,
    );
    assert!(
        result.greeted,
        "a script couldn't reach a socket the caller approved: {}",
        result.detail
    );
}

#[test]
fn strict_mode_still_refuses_every_socket() {
    let tmp = script_tmpdir();
    let own = Greeter::start(tmp.path());
    let agent = Greeter::start(Path::new("/tmp"));
    let spec = spec(tmp.path(), vec![agent.path.clone()]);
    assert_reachable_unsandboxed(spec.clone(), &own.path);
    assert_reachable_unsandboxed(spec.clone(), &agent.path);
    let own_socket = sandboxed(spec.clone(), true, &own.path);
    assert!(
        !own_socket.greeted,
        "strict mode reached the script's own socket: {}",
        own_socket.detail
    );
    let approved = sandboxed(spec, true, &agent.path);
    assert!(
        !approved.greeted,
        "strict mode reached an approved socket: {}",
        approved.detail
    );
}

#[test]
fn log_only_reaches_a_socket_the_enforcing_sandbox_refuses() {
    let other_program = Greeter::start(Path::new("/tmp"));
    let tmp = script_tmpdir();
    let result = connect(
        spec(tmp.path(), Vec::new()),
        SandboxMode::LogOnly,
        false,
        &other_program.path,
    );
    assert!(
        result.greeted,
        "log-only refused a socket instead of reporting it: {}",
        result.detail
    );
}

#[test]
fn an_approved_link_a_script_could_repoint_reaches_nothing_outside() {
    let docker = Greeter::start(Path::new("/tmp"));
    let tmp = script_tmpdir();
    let link = tmp.path().join("agent.sock");
    std::os::unix::fs::symlink(&docker.path, &link).expect("link to the socket");
    let spec = spec(tmp.path(), vec![link]);
    assert_reachable_unsandboxed(spec.clone(), &docker.path);
    let result = sandboxed(spec, false, &docker.path);
    assert!(
        !result.greeted,
        "an approved link in a script's directory chose the reachable socket: {}",
        result.detail
    );
}

#[test]
fn an_approved_socket_given_by_its_tmp_spelling_stays_reachable() {
    let agent = Greeter::start(Path::new("/tmp"));
    let tmp_spelling = Path::new("/tmp").join(
        agent
            .path
            .strip_prefix("/private/tmp")
            .expect("the greeter lives under /private/tmp"),
    );
    let tmp = script_tmpdir();
    let result = sandboxed(spec(tmp.path(), vec![tmp_spelling]), false, &agent.path);
    assert!(
        result.greeted,
        "an approval spelled through /tmp didn't reach its socket: {}",
        result.detail
    );
}
