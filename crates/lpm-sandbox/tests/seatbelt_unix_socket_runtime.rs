//! Backend runtime gate: under the default Seatbelt sandbox, where the
//! network is allowed, a lifecycle script reaches a Unix socket only in its
//! own directories, or one the caller approved. A socket elsewhere, such as
//! another program's under `/tmp`, is refused. Runs `sandbox-exec` end to end
//! rather than asserting profile text, so a rule that renders but doesn't
//! fire at enforcement time fails here.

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

fn spec(tmpdir: &Path, approved: Vec<PathBuf>) -> SandboxSpec {
    let home = dirs::home_dir().expect("home dir for test");
    let project = tempfile::tempdir().expect("project dir");
    SandboxSpec {
        package_dir: home.join(".lpm/store/testpkg@0.1.0"),
        project_dir: project.keep(),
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
        unix_socket_connect_allow: approved,
        extra_write_dirs: Vec::new(),
    }
}

/// Whether `/usr/bin/nc` in the sandbox got the greeting from `socket`.
fn greeted(spec: SandboxSpec, deny_outbound_network: bool, socket: &Path) -> bool {
    let options = SandboxOptions {
        allow_degraded: false,
        deny_outbound_network,
        build_cache_isolation: false,
        apple_developer_dir: None,
    };
    let sandbox = new_for_platform_with_options(spec, SandboxMode::Enforce, options)
        .expect("sandbox construction");
    let mut cmd = SandboxedCommand::new("/usr/bin/nc");
    cmd.args.push("-U".into());
    cmd.args.push(socket.into());
    cmd.stdin = SandboxStdio::Null;
    cmd.stdout = SandboxStdio::Piped;
    cmd.stderr = SandboxStdio::Piped;
    let output = sandbox
        .spawn(cmd)
        .expect("sandbox-exec spawn for nc")
        .wait_with_output()
        .expect("collect nc output");
    String::from_utf8_lossy(&output.stdout).contains(GREETING)
}

fn script_tmpdir() -> tempfile::TempDir {
    tempfile::tempdir().expect("script tmpdir")
}

#[test]
fn a_socket_outside_the_scripts_own_directories_is_refused_with_the_network_allowed() {
    let other_program = Greeter::start(Path::new("/tmp"));
    let tmp = script_tmpdir();
    assert!(
        !greeted(spec(tmp.path(), Vec::new()), false, &other_program.path),
        "a script reached a socket outside its own directories"
    );
}

#[test]
fn a_link_in_the_scripts_own_directory_to_a_socket_elsewhere_is_refused() {
    let other_program = Greeter::start(Path::new("/tmp"));
    let tmp = script_tmpdir();
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&other_program.path, &link).expect("link to the socket");
    assert!(
        !greeted(spec(tmp.path(), Vec::new()), false, &link),
        "a link in the script's own directory reached a socket elsewhere"
    );
}

#[test]
fn a_socket_in_the_scripts_own_tmpdir_stays_reachable() {
    let tmp = script_tmpdir();
    let own = Greeter::start(tmp.path());
    assert!(
        greeted(spec(tmp.path(), Vec::new()), false, &own.path),
        "a script couldn't reach a socket it could create itself"
    );
}

#[test]
fn an_approved_socket_stays_reachable() {
    let agent = Greeter::start(Path::new("/tmp"));
    let tmp = script_tmpdir();
    assert!(
        greeted(
            spec(tmp.path(), vec![agent.path.clone()]),
            false,
            &agent.path
        ),
        "a script couldn't reach a socket the caller approved"
    );
}

#[test]
fn strict_mode_still_refuses_every_socket() {
    let tmp = script_tmpdir();
    let own = Greeter::start(tmp.path());
    let agent = Greeter::start(Path::new("/tmp"));
    let spec = spec(tmp.path(), vec![agent.path.clone()]);
    assert!(!greeted(spec.clone(), true, &own.path));
    assert!(!greeted(spec, true, &agent.path));
}
