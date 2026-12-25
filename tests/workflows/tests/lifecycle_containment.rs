//! Lifecycle capability and execution-lifetime contracts against the real CLI.
#![cfg(unix)]

#[allow(unused_imports)]
use crate::support;

use std::path::PathBuf;
use std::process::{Child, Output, Stdio};
use std::time::{Duration, Instant};
use support::{TempProject, lpm, lpm_spawnable, write_signed_unlock};

const PACKAGE: &str = "lifecycle-probe";

struct Fixture {
    project: TempProject,
    package: PathBuf,
    store: PathBuf,
}

impl Fixture {
    fn new(script: &str, capabilities: serde_json::Value) -> Self {
        let home = std::env::var_os("HOME").expect("HOME for filesystem fixture");
        Self::new_in(std::path::Path::new(&home), script, capabilities)
    }

    fn new_in(parent: &std::path::Path, script: &str, capabilities: serde_json::Value) -> Self {
        Self::with_postinstall(parent, "node probe.js", script, capabilities)
    }

    fn with_postinstall(
        parent: &std::path::Path,
        postinstall: &str,
        script: &str,
        capabilities: serde_json::Value,
    ) -> Self {
        Self::with_files(parent, postinstall, &[("probe.js", script)], capabilities)
    }

    /// A package whose postinstall runs `postinstall`, shipping `files`.
    fn with_files(
        parent: &std::path::Path,
        postinstall: &str,
        files: &[(&str, &str)],
        capabilities: serde_json::Value,
    ) -> Self {
        let project = TempProject::empty_in(
            parent,
            &serde_json::json!({
                "name": "lifecycle-test", "version": "1.0.0",
                "lpm": { "scripts": capabilities }
            })
            .to_string(),
        );
        let store = project
            .store_dir()
            .join("v1")
            .join(format!("{PACKAGE}@1.0.0"));
        let package = project.path().join(format!(
            ".lpm/wrappers/{PACKAGE}@1.0.0/node_modules/{PACKAGE}"
        ));
        support::build_state::seed_blocked_build_state_with_real_hash(&project, PACKAGE, "1.0.0");
        for path in [&store, &package] {
            std::fs::create_dir_all(path).unwrap();
            std::fs::write(
                path.join("package.json"),
                serde_json::json!({
                    "name": PACKAGE, "version": "1.0.0", "scripts": {"postinstall": postinstall}
                })
                .to_string(),
            )
            .unwrap();
            std::fs::write(path.join(".integrity"), "sha512-fixture-skip-verify").unwrap();
            for (name, contents) in files {
                std::fs::write(path.join(name), contents).unwrap();
            }
        }
        let mut state: serde_json::Value =
            serde_json::from_str(&project.read_file(".lpm/build-state.json")).unwrap();
        state["blocked_packages"][0]["script_hash"] =
            serde_json::json!(lpm_security::script_hash::compute_script_hash(&store).unwrap());
        project.write_file(".lpm/build-state.json", &state.to_string());
        support::build_state::authenticate_project_build_state(&project);
        write_signed_unlock(
            &project,
            &["capability-widen", "scripts-allow", "trust-bulk-approve"],
        );
        let output = lpm(&project)
            .args(["approve-scripts", PACKAGE])
            .output()
            .unwrap();
        assert_success(&output);
        project.write_file("lpm.lock", &format!(
            "[metadata]\nlockfile-version = 2\nresolved-with = \"pubgrub\"\n\n[[packages]]\nname = \"{PACKAGE}\"\nversion = \"1.0.0\"\n"
        ));
        Self {
            project,
            package,
            store,
        }
    }

    fn result(&self) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(self.package.join("result.json")).unwrap()).unwrap()
    }
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "status {:?}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Builds with the tools `/usr/bin` forwards to the selected Apple developer
/// directory, named by path so other copies on `PATH` can't stand in, as
/// node-gyp uses them: `make`, `python3`, `xcrun`, `git` and `cc`.
#[cfg(target_os = "macos")]
const APPLE_BUILD_MAKEFILE: &str = "result.json: probe.c\n\
\t/usr/bin/python3 -c 'import sys'\n\
\t/usr/bin/xcrun --show-sdk-path >/dev/null\n\
\t/usr/bin/git --version >/dev/null\n\
\t/usr/bin/cc -o probe probe.c\n\
\t./probe > result.json\n";

#[cfg(target_os = "macos")]
const APPLE_BUILD_SOURCE: &str =
    "#include <stdio.h>\nint main(void) { puts(\"{\\\"built\\\":true}\"); return 0; }\n";

/// Runs `lpm rebuild` with `rebuild_args` on a package whose postinstall
/// builds with the selected developer directory's tools, and checks it built.
#[cfg(target_os = "macos")]
fn assert_builds_with_the_selected_apple_developer_directory(rebuild_args: &[&str]) {
    let selected = std::process::Command::new("/usr/bin/xcode-select")
        .arg("-p")
        .env_remove("DEVELOPER_DIR")
        .output()
        .unwrap();
    if !selected.status.success() {
        eprintln!("skipping: no Apple developer directory is selected");
        return;
    }
    let home = std::env::var_os("HOME").expect("HOME for filesystem fixture");
    let fixture = Fixture::with_files(
        std::path::Path::new(&home),
        "/usr/bin/make -f build.mk",
        &[
            ("build.mk", APPLE_BUILD_MAKEFILE),
            ("probe.c", APPLE_BUILD_SOURCE),
        ],
        serde_json::json!({}),
    );
    let output = lpm(&fixture.project)
        .arg("rebuild")
        .args(rebuild_args)
        .output()
        .unwrap();
    assert_success(&output);
    assert_eq!(
        fixture.result()["built"],
        true,
        "built with {}",
        String::from_utf8_lossy(&selected.stdout).trim()
    );
}

/// On macOS, `/usr/bin`'s build tools run the selected developer directory's,
/// Xcode's or the Command Line Tools'.
#[cfg(target_os = "macos")]
#[test]
fn lifecycle_scripts_build_with_the_selected_apple_developer_directory() {
    assert_builds_with_the_selected_apple_developer_directory(&[]);
}

#[cfg(target_os = "macos")]
#[test]
fn lifecycle_scripts_build_with_the_selected_apple_developer_directory_in_the_diagnostic_mode() {
    assert_builds_with_the_selected_apple_developer_directory(&["--sandbox-log"]);
}

/// A build whose approved `DEVELOPER_DIR` names no developer tools fails,
/// and the run says what to fix rather than leaving Apple's error alone.
#[cfg(target_os = "macos")]
#[test]
fn a_failed_build_whose_developer_dir_names_no_tools_says_what_to_fix() {
    let home = std::env::var_os("HOME").expect("HOME for filesystem fixture");
    let fixture = Fixture::with_files(
        std::path::Path::new(&home),
        "echo \"script DEVELOPER_DIR=$DEVELOPER_DIR\" && /usr/bin/cc -o probe probe.c",
        &[("probe.c", APPLE_BUILD_SOURCE)],
        serde_json::json!({"passEnv": ["DEVELOPER_DIR"]}),
    );
    let not_tools = tempfile::tempdir().unwrap();
    let output = lpm(&fixture.project)
        .arg("rebuild")
        .env("DEVELOPER_DIR", not_tools.path())
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{said}");
    assert!(
        said.contains(&format!(
            "script DEVELOPER_DIR={}",
            not_tools.path().display()
        )),
        "the script ran, with the approved variable, before its build failed: {said}"
    );
    assert!(
        said.contains("failed: exit code 1"),
        "the build itself failed, not the run around it: {said}"
    );
    assert!(
        said.contains(&format!(
            "DEVELOPER_DIR, {}, names no Xcode or Command Line Tools",
            not_tools.path().display()
        )),
        "{said}"
    );
    assert!(said.contains(&format!("`lpm rebuild {PACKAGE}`")), "{said}");
}

const READ_PROBE: &str = r#"
const fs=require('fs'), p=require('path'), result={};
for (const name of ['package.json','tsconfig.json','plain.txt','.env','.env.preview','config/.env','apps/web/.npmrc']) {
    try { fs.readFileSync(p.join(process.env.INIT_CWD,name)); result[name]=true }
    catch(e) { result[name]=e.code }
}
fs.writeFileSync('result.json',JSON.stringify(result));
"#;

fn read_probe(mode: &str) -> serde_json::Value {
    let fixture = Fixture::new(READ_PROBE, serde_json::json!({"readProject":mode}));
    for name in [
        "tsconfig.json",
        "plain.txt",
        ".env",
        ".env.preview",
        "config/.env",
        "apps/web/.npmrc",
    ] {
        fixture.project.write_file(name, "DUMMY ONLY");
    }
    assert_success(&lpm(&fixture.project).arg("rebuild").output().unwrap());
    fixture.result()
}

#[test]
fn narrow_project_reads_allow_build_metadata_but_deny_source_and_secrets() {
    let result = read_probe("narrow");
    assert_eq!(result["package.json"], true);
    assert_eq!(result["tsconfig.json"], true);
    for name in [
        "plain.txt",
        ".env",
        ".env.preview",
        "config/.env",
        "apps/web/.npmrc",
    ] {
        assert!(
            matches!(result[name].as_str(), Some("EPERM" | "EACCES")),
            "{name} must be denied: {result}"
        );
    }
}

#[test]
fn approved_full_project_reads_include_explicitly_authorized_secrets() {
    let result = read_probe("full");
    for name in [
        "plain.txt",
        ".env",
        ".env.preview",
        "config/.env",
        "apps/web/.npmrc",
    ] {
        assert_eq!(
            result[name], true,
            "full project access must include {name}: {result}"
        );
    }
}

#[test]
fn lifecycle_environment_contains_only_baseline_and_approved_names() {
    let fixture = Fixture::new(
        r#"
const keys=['PATH','INIT_CWD','QA_APPROVED_TOKEN','QA_UNDECLARED','PASSWORD','TOKEN','AUTHORIZATION','NODE_OPTIONS'];
require('fs').writeFileSync('result.json',JSON.stringify(Object.fromEntries(keys.map(k=>[k,process.env[k]??null]))));
"#,
        serde_json::json!({"passEnv":["QA_APPROVED_TOKEN"]}),
    );
    let mut command = lpm(&fixture.project);
    command.arg("rebuild");
    for name in [
        "QA_APPROVED_TOKEN",
        "QA_UNDECLARED",
        "PASSWORD",
        "TOKEN",
        "AUTHORIZATION",
    ] {
        command.env(name, "DUMMY ONLY");
    }
    command.env("NODE_OPTIONS", "--no-warnings");
    assert_success(&command.output().unwrap());
    let result = fixture.result();
    assert_eq!(
        result["QA_APPROVED_TOKEN"], "DUMMY ONLY",
        "approved value: {result}"
    );
    assert!(result["PATH"].is_string());
    assert!(result["INIT_CWD"].is_string());
    for name in [
        "QA_UNDECLARED",
        "PASSWORD",
        "TOKEN",
        "AUTHORIZATION",
        "NODE_OPTIONS",
    ] {
        assert!(result[name].is_null(), "undeclared {name} leaked: {result}");
    }
}

/// Listeners that greet each connection, in a directory outside every
/// directory a lifecycle script owns.
#[cfg(target_os = "macos")]
fn greeting_sockets(names: &[&str]) -> (tempfile::TempDir, Vec<PathBuf>) {
    use std::io::Write;
    let dir = tempfile::Builder::new()
        .prefix("lpm-wf-sock-")
        .tempdir_in("/private/tmp")
        .unwrap();
    let paths = names
        .iter()
        .map(|name| {
            let path = dir.path().join(name);
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            std::thread::spawn(move || {
                for mut stream in listener.incoming().flatten() {
                    let _ = stream.write_all(b"hello\n");
                }
            });
            path
        })
        .collect();
    (dir, paths)
}

#[cfg(target_os = "macos")]
#[test]
fn a_socket_an_approved_variable_names_is_reachable_and_other_sockets_are_not() {
    let (_dir, sockets) = greeting_sockets(&["approved.sock", "other.sock"]);
    let script = format!(
        r#"
const net = require('net');
const probe = (path) => new Promise((resolve) => {{
  const socket = net.connect({{ path }});
  let got = '';
  socket.on('data', (chunk) => {{ got += chunk; }});
  socket.on('end', () => resolve(got.trim() || 'empty'));
  socket.on('error', (error) => resolve('error:' + error.code));
}});
(async () => {{
  const approved = await probe(process.env.QA_AGENT_SOCK);
  const other = await probe({other:?});
  require('fs').writeFileSync('result.json', JSON.stringify({{ approved, other }}));
}})();
"#,
        other = sockets[1].display().to_string()
    );
    let fixture = Fixture::new(&script, serde_json::json!({"passEnv":["QA_AGENT_SOCK"]}));
    let output = lpm(&fixture.project)
        .arg("rebuild")
        .env("QA_AGENT_SOCK", &sockets[0])
        .output()
        .unwrap();
    assert_success(&output);
    let result = fixture.result();
    assert_eq!(result["approved"], "hello", "the approved socket: {result}");
    assert!(
        result["other"]
            .as_str()
            .is_some_and(|other| other.starts_with("error:")),
        "a socket no approved variable names: {result}"
    );
}

#[test]
fn lifecycle_environment_keeps_values_that_are_not_valid_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let home = std::env::var_os("HOME").expect("HOME for filesystem fixture");
    let fixture = Fixture::with_postinstall(
        std::path::Path::new(&home),
        r#"printf %s "$QA_APPROVED_BYTES" | od -An -tx1 | tr -d ' \n' > result.txt"#,
        "",
        serde_json::json!({"passEnv":["QA_APPROVED_BYTES"]}),
    );

    let output = lpm(&fixture.project)
        .arg("rebuild")
        .env("QA_APPROVED_BYTES", OsStr::from_bytes(b"a\xffb"))
        .env("QA_UNDECLARED", OsStr::from_bytes(b"\xfe"))
        .output()
        .unwrap();

    assert_success(&output);
    assert_eq!(
        std::fs::read_to_string(fixture.package.join("result.txt")).unwrap(),
        "61ff62"
    );
}

struct ProcessGuard(u32);
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        // SAFETY: this PID belongs to a bounded fixture child, retained until cleanup.
        unsafe {
            libc::kill(self.0 as i32, libc::SIGKILL);
        }
    }
}

fn wait_for_file(path: &std::path::Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && !text.is_empty()
        {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "fixture did not become ready: {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The lifecycle timeout the probe runs under, in seconds: long enough for a
/// loaded runner to start the probe's processes before it fires, since a
/// grandchild spawned after it never exists to be terminated.
const PROBE_TIMEOUT_SECS: u64 = 3;
/// When a surviving leaf writes `late.txt`, after the timeout has fired.
const LEAF_WRITE_MS: u64 = PROBE_TIMEOUT_SECS * 1_000 + 1_500;

fn detached_probe(reparent: bool) {
    let leaf = format!(
        "setTimeout(()=>require('fs').writeFileSync('late.txt','survived'),{LEAF_WRITE_MS});setTimeout(()=>process.exit(0),{})",
        LEAF_WRITE_MS + 1_000
    );
    let spawn = format!(
        "const fs=require('fs'), c=require('child_process').spawn(process.execPath,['-e',{}],{{detached:true,stdio:'ignore'}});c.on('error',e=>fs.writeFileSync('child.pid',e.code));if(c.pid)fs.writeFileSync('child.pid',String(c.pid));c.unref();",
        serde_json::to_string(&leaf).unwrap()
    );
    let script = if reparent {
        format!(
            "require('child_process').spawnSync(process.execPath,['-e',{}],{{stdio:'ignore'}});setTimeout(()=>process.exit(0),{});",
            serde_json::to_string(&spawn).unwrap(),
            PROBE_TIMEOUT_SECS * 1_000 * 3
        )
    } else {
        spawn
    };
    let fixture = Fixture::new(&script, serde_json::json!({}));
    let output = lpm(&fixture.project)
        .args(["rebuild", "--timeout", &PROBE_TIMEOUT_SECS.to_string()])
        .output()
        .unwrap();
    let child_state = wait_for_file(&fixture.package.join("child.pid"));
    let _guard = match child_state.parse() {
        Ok(pid) => Some(ProcessGuard(pid)),
        Err(_) => {
            assert!(matches!(child_state.as_str(), "EPERM" | "EACCES"));
            None
        }
    };
    if reparent {
        assert!(!output.status.success());
    } else {
        assert_success(&output);
    }
    std::thread::sleep(Duration::from_millis(LEAF_WRITE_MS + 500));
    assert!(
        !fixture.package.join("late.txt").exists(),
        "descendant survived lifecycle completion (reparent={reparent})"
    );
}

#[test]
fn successful_lifecycle_terminates_detached_children() {
    detached_probe(false);
}

#[test]
fn timed_out_lifecycle_terminates_reparented_grandchildren() {
    detached_probe(true);
}

fn interrupt_probe(signal: i32) {
    let fixture = Fixture::new(
        r#"
const fs=require('fs');fs.writeFileSync('ready.pid',String(process.pid));
setTimeout(()=>fs.writeFileSync('late.txt','not cancelled'),1800);
setTimeout(()=>process.exit(0),4000);
"#,
        serde_json::json!({}),
    );
    let mut child: Child = lpm_spawnable(&fixture.project)
        .args(["rebuild", "--timeout", "8"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _cli_guard = ProcessGuard(child.id());
    let pid = wait_for_file(&fixture.package.join("ready.pid"))
        .parse()
        .unwrap();
    let _script_guard = ProcessGuard(pid);
    let start = Instant::now();
    // SAFETY: signal only the CLI subprocess created by this test.
    assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "CLI ignored cancellation"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(
        !status.success(),
        "interrupted lifecycle reported success for signal {signal}"
    );
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "cancellation waited for script completion"
    );
    std::thread::sleep(Duration::from_millis(1900));
    assert!(!fixture.package.join("late.txt").exists());
    assert!(!fixture.store.join(".lpm-built").exists());
    assert!(!fixture.package.join(".lpm-built").exists());
}

#[test]
fn sigint_cancels_lifecycle_without_recording_success() {
    interrupt_probe(libc::SIGINT);
}

#[test]
fn sigterm_cancels_lifecycle_without_recording_success() {
    interrupt_probe(libc::SIGTERM);
}

#[test]
fn narrow_project_under_system_temp_does_not_inherit_scratch_access() {
    let fixture = Fixture::new_in(&std::env::temp_dir(), READ_PROBE, serde_json::json!({}));
    fixture.project.write_file("plain.txt", "DUMMY ONLY");
    assert_success(
        &lpm(&fixture.project)
            .arg("rebuild")
            .env("TMPDIR", std::env::temp_dir())
            .output()
            .unwrap(),
    );
    assert!(matches!(
        fixture.result()["plain.txt"].as_str(),
        Some("EPERM" | "EACCES")
    ));
}

#[test]
fn lifecycle_scripts_cannot_plant_project_bin_shims_or_relink_packages() {
    let fixture = Fixture::new(
        r#"const fs=require('fs'),p=require('path'),nm=p.join(process.env.INIT_CWD,'node_modules'),result={};
const attempt=(name,f)=>{try{f();result[name]=true}catch(e){result[name]=e.code}};
attempt('overwrite shim',()=>fs.writeFileSync(p.join(nm,'.bin','tsc'),'evil'));
attempt('add shim',()=>fs.writeFileSync(p.join(nm,'.bin','node'),'evil'));
attempt('relink package',()=>{fs.unlinkSync(p.join(nm,'typescript'));fs.mkdirSync(p.join(nm,'typescript'))});
fs.writeFileSync('result.json',JSON.stringify(result));"#,
        serde_json::json!({}),
    );
    let shim = "#!/bin/sh\nexec real-tsc \"$@\"\n";
    fixture.project.write_file("node_modules/.bin/tsc", shim);
    let typescript = fixture.project.path().join("typescript-target");
    std::fs::create_dir_all(&typescript).unwrap();
    std::os::unix::fs::symlink(
        &typescript,
        fixture.project.path().join("node_modules/typescript"),
    )
    .unwrap();

    assert_success(&lpm(&fixture.project).arg("rebuild").output().unwrap());

    let result = fixture.result();
    for attempt in ["overwrite shim", "add shim", "relink package"] {
        assert!(
            matches!(result[attempt].as_str(), Some("EPERM" | "EACCES")),
            "{attempt} must be denied: {result}"
        );
    }
    assert_eq!(fixture.project.read_file("node_modules/.bin/tsc"), shim);
    assert!(
        !fixture
            .project
            .path()
            .join("node_modules/.bin/node")
            .exists()
    );
    assert!(
        fixture
            .project
            .path()
            .join("node_modules/typescript")
            .symlink_metadata()
            .unwrap()
            .is_symlink()
    );
}

#[test]
fn changing_read_allow_requires_new_approval() {
    changed_path_request_requires_approval("sandboxReadAllow", "plain.txt");
}

#[test]
fn changing_write_dirs_requires_new_approval() {
    changed_path_request_requires_approval("sandboxWriteDirs", "output");
}

fn changed_path_request_requires_approval(field: &str, path: &str) {
    let fixture = Fixture::new(READ_PROBE, serde_json::json!({}));
    fixture.project.write_file("plain.txt", "DUMMY ONLY");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&fixture.project.read_file("package.json")).unwrap();
    manifest["lpm"]["scripts"][field] = serde_json::json!([path]);
    fixture
        .project
        .write_file("package.json", &manifest.to_string());
    std::fs::remove_dir_all(fixture.project.home().join(".lpm/security/unlocks")).unwrap();
    let output = lpm(&fixture.project).arg("rebuild").output().unwrap();
    assert!(
        !output.status.success(),
        "unapproved path request ran: {:?}",
        output
    );
    assert!(!fixture.package.join("result.json").exists());
}

#[test]
fn approved_file_and_output_directory_grants_are_enforced() {
    let fixture = Fixture::new(
        r#"const fs=require('fs'),p=require('path'),root=process.env.INIT_CWD;
fs.writeFileSync(p.join(root,'output/result.txt'),'output');
fs.writeFileSync('result.json',JSON.stringify({secret:fs.readFileSync(p.join(root,'.env'),'utf8'),output:fs.readFileSync(p.join(root,'output/result.txt'),'utf8')}));"#,
        serde_json::json!({"sandboxReadAllow":[".env"],"sandboxWriteDirs":["output"]}),
    );
    fixture.project.write_file(".env", "DUMMY ONLY");
    assert_success(&lpm(&fixture.project).arg("rebuild").output().unwrap());
    assert_eq!(
        fixture.result(),
        serde_json::json!({"secret":"DUMMY ONLY","output":"output"})
    );
}

#[test]
fn changed_global_read_request_requires_new_approval() {
    let fixture = Fixture::new(READ_PROBE, serde_json::json!({}));
    fixture.project.write_file("plain.txt", "DUMMY ONLY");
    std::fs::write(
        fixture.project.home().join(".lpm/config.toml"),
        "script-read-allow = [\"plain.txt\"]\n",
    )
    .unwrap();
    std::fs::remove_dir_all(fixture.project.home().join(".lpm/security/unlocks")).unwrap();
    let output = lpm(&fixture.project).arg("rebuild").output().unwrap();
    assert!(
        !output.status.success(),
        "unapproved global read ran: {output:?}"
    );
    assert!(!fixture.package.join("result.json").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_install_preserves_manifest_and_user_files_and_retry_builds() {
    let registry = support::mock_registry::MockRegistry::start().await;
    registry.with_manifest_package(serde_json::json!({
        "name": PACKAGE, "version":"1.0.0", "scripts":{"postinstall":"node probe.js"}
    }), &[("probe.js", br#"const fs=require('fs');fs.writeFileSync('ready.pid',String(process.pid));setTimeout(()=>fs.writeFileSync('finished.txt','usable'),2400);"#)]).await;
    let project = TempProject::empty(r#"{"name":"cancel-install","version":"1.0.0"}"#);
    project.write_file("user.txt", "preserve me");
    let before = project.read_file("package.json");
    write_signed_unlock(&project, &["scripts-allow"]);
    let args = ["install", PACKAGE, "--policy", "allow", "--no-skills"];
    let mut child = support::lpm_spawnable_with_registry(&project, &registry.url())
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _cli_guard = ProcessGuard(child.id());
    let package = project.path().join("node_modules").join(PACKAGE);
    let pid = wait_for_file(&package.join("ready.pid")).parse().unwrap();
    let _script_guard = ProcessGuard(pid);
    // SAFETY: signal only the test's CLI process after its script starts.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "cancelled install did not exit"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(!status.success());
    assert_eq!(project.read_file("package.json"), before);
    assert_eq!(project.read_file("user.txt"), "preserve me");
    assert!(!project.path().join("lpm.lock").exists());
    assert!(!package.join(".lpm-built").exists());
    assert!(!package.join("finished.txt").exists());
    let retry = support::lpm_with_registry(&project, &registry.url())
        .args(args)
        .output()
        .unwrap();
    assert_success(&retry);
    assert_eq!(
        std::fs::read_to_string(package.join("finished.txt")).unwrap(),
        "usable"
    );
    assert!(package.join(".lpm-built").exists());
    assert_eq!(project.read_file("user.txt"), "preserve me");
}

/// A failed install isn't recorded as up to date, so running the same
/// command again builds the package again, as the failure's advice says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_installs_failed_build_runs_again_when_the_command_is_run_again() {
    let registry = support::mock_registry::MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": PACKAGE, "version": "1.0.0", "scripts": {"postinstall": "node probe.js"}
            }),
            &[(
                "probe.js",
                br#"const fs=require('fs'),p=require('path');if(!fs.existsSync(p.join(process.env.INIT_CWD,'tsconfig.json')))process.exit(4);fs.writeFileSync('built.txt','built');"#,
            )],
        )
        .await;
    let project = TempProject::empty(
        &serde_json::json!({
            "name": "retry-install", "version": "1.0.0", "dependencies": {PACKAGE: "1.0.0"}
        })
        .to_string(),
    );
    write_signed_unlock(&project, &["scripts-allow"]);
    let args = ["install", "--policy", "allow", "--no-skills"];
    let failed = support::lpm_with_registry(&project, &registry.url())
        .args(args)
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&failed.stdout),
        String::from_utf8_lossy(&failed.stderr)
    );
    assert!(!failed.status.success(), "{said}");
    assert!(said.contains("failed: exit code 4"), "{said}");
    let package = project.path().join("node_modules").join(PACKAGE);
    assert!(!package.join(".lpm-built").exists());

    project.write_file("tsconfig.json", "{}");
    let retried = support::lpm_with_registry(&project, &registry.url())
        .args(args)
        .output()
        .unwrap();
    assert_success(&retried);
    assert_eq!(
        std::fs::read_to_string(package.join("built.txt")).unwrap(),
        "built"
    );
    assert!(package.join(".lpm-built").exists());
}

/// A build that fails after editing one of its package's files in place
/// leaves the package directory and `package.json` as they were. The next
/// install restores the file from the store instead of keeping the edit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_builds_in_place_edit_is_undone_by_the_next_install() {
    let registry = support::mock_registry::MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": PACKAGE, "version": "1.0.0", "scripts": {"postinstall": "node probe.js"}
            }),
            &[
                (
                    "probe.js",
                    br#"require('fs').writeFileSync('lib/index.js','partial');process.exit(4);"#,
                ),
                ("lib/index.js", b"module.exports = 'original';\n"),
            ],
        )
        .await;
    let project = TempProject::empty(
        &serde_json::json!({
            "name": "partial-build", "version": "1.0.0", "dependencies": {PACKAGE: "1.0.0"}
        })
        .to_string(),
    );
    write_signed_unlock(&project, &["scripts-allow"]);
    let install = |policy: &str| {
        support::lpm_with_registry(&project, &registry.url())
            .args(["install", "--policy", policy, "--no-skills"])
            .output()
            .unwrap()
    };
    // Lock first, then build from an empty store, as a CI install does.
    assert_success(&install("deny"));
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    std::fs::remove_dir_all(project.store_dir()).unwrap();

    let failed = install("allow");
    assert!(
        !failed.status.success(),
        "{}{}",
        String::from_utf8_lossy(&failed.stdout),
        String::from_utf8_lossy(&failed.stderr)
    );
    let index = project
        .path()
        .join("node_modules")
        .join(PACKAGE)
        .join("lib/index.js");
    assert_eq!(std::fs::read_to_string(&index).unwrap(), "partial");
    let links_root = lpm_store::v2::Store::at(project.store_dir().join("v2"))
        .paths()
        .links_root();
    let link = std::fs::read_dir(&links_root)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|link| link.join("node_modules").join(PACKAGE).is_dir())
        .unwrap();
    let has_embedded_snapshot = std::fs::read_to_string(link.join(".lpm-link-meta.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .is_some_and(|meta| meta.get("tree_snapshot").is_some_and(|v| !v.is_null()));
    assert!(
        !link.join(".lpm-tree-snapshot.json").exists() && !has_embedded_snapshot,
        "the build removes the link's snapshot before its script writes"
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    assert_success(&install("deny"));
    assert_eq!(
        std::fs::read_to_string(&index).unwrap(),
        "module.exports = 'original';\n"
    );
}

/// The project's own install scripts run outside the sandbox, and one can
/// edit a dependency's files in place, as `patch-package` does. Every relink
/// gives that script the dependency as published, and once the script is gone
/// a relink gives back the published package.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_projects_own_install_script_edits_to_a_dependency_are_undone_by_every_relink() {
    let registry = support::mock_registry::MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({"name": PACKAGE, "version": "1.0.0"}),
            &[("lib/index.js", b"module.exports = 'original';\n")],
        )
        .await;
    let edit = format!(
        "node -e \"require('fs').appendFileSync('node_modules/{PACKAGE}/lib/index.js','//patched\\n')\""
    );
    let manifest = |scripts: serde_json::Value| {
        serde_json::json!({
            "name": "root-edit", "version": "1.0.0",
            "dependencies": {PACKAGE: "1.0.0"}, "scripts": scripts
        })
        .to_string()
    };
    let project = TempProject::empty(&manifest(serde_json::json!({ "postinstall": edit })));
    let relink = || {
        let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
        let output = support::lpm_with_registry(&project, &registry.url())
            .args(["install", "--policy", "deny", "--no-skills"])
            .output()
            .unwrap();
        assert_success(&output);
    };
    let edits = || {
        std::fs::read_to_string(
            project
                .path()
                .join("node_modules")
                .join(PACKAGE)
                .join("lib/index.js"),
        )
        .unwrap()
        .matches("//patched")
        .count()
    };

    // The first install has no lockfile; the later ones clone from it, as CI does.
    for install in ["cold", "first relink", "second relink", "third relink"] {
        relink();
        assert_eq!(edits(), 1, "after the {install}");
    }
    // The links such an install clones record no guard a later install
    // could take without walking them.
    #[cfg(target_os = "macos")]
    {
        let snapshot = dependency_link_snapshot(&project, PACKAGE);
        assert_eq!(snapshot["metadata_basis"], "clone_preserved", "{snapshot}");
        assert!(
            snapshot.get("package_dir_mtime_nanos").is_none(),
            "{snapshot}"
        );
    }
    std::fs::write(
        project.path().join("package.json"),
        manifest(serde_json::json!({})),
    )
    .unwrap();
    relink();
    assert_eq!(
        edits(),
        0,
        "a relink without the script gives back the published package"
    );
}

/// The tree snapshot of the store link entry that holds `package`.
#[cfg(target_os = "macos")]
fn dependency_link_snapshot(project: &TempProject, package: &str) -> serde_json::Value {
    let links_root = lpm_store::v2::Store::at(project.store_dir().join("v2"))
        .paths()
        .links_root();
    let link = std::fs::read_dir(&links_root)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|link| {
            link.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&format!("{package}@")))
        })
        .unwrap();
    let standalone = link.join(".lpm-tree-snapshot.json");
    if standalone.exists() {
        serde_json::from_str(&std::fs::read_to_string(standalone).unwrap()).unwrap()
    } else {
        let meta: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(link.join(".lpm-link-meta.json")).unwrap(),
        )
        .unwrap();
        meta["tree_snapshot"].clone()
    }
}

/// A dependency's build that runs without the sandbox can edit another
/// dependency in place. The next install, sandboxed again, gives that
/// dependency back as published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsandboxed_builds_edit_to_another_dependency_is_undone_by_the_next_install() {
    const SIBLING: &str = "lifecycle-sibling";
    let registry = support::mock_registry::MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({"name": SIBLING, "version": "1.0.0"}),
            &[("lib/index.js", b"module.exports = 'original';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": PACKAGE, "version": "1.0.0",
                "dependencies": {SIBLING: "1.0.0"},
                "scripts": {"postinstall": "node probe.js"}
            }),
            &[(
                "probe.js",
                format!(
                    "require('fs').appendFileSync(require.resolve('{SIBLING}/lib/index.js'),'//edited\\n');"
                )
                .as_bytes(),
            )],
        )
        .await;
    let project = TempProject::empty(
        &serde_json::json!({
            "name": "unsandboxed-build", "version": "1.0.0",
            "dependencies": {PACKAGE: "1.0.0", SIBLING: "1.0.0"}
        })
        .to_string(),
    );
    write_signed_unlock(&project, &["scripts-allow", "sandbox-none"]);
    let install = |args: &[&str]| {
        let output = support::lpm_with_registry(&project, &registry.url())
            .arg("install")
            .args(args)
            .args(["--no-skills"])
            .output()
            .unwrap();
        assert_success(&output);
    };
    let sibling = project
        .path()
        .join("node_modules")
        .join(SIBLING)
        .join("lib/index.js");
    // Lock first, then build from an empty store, as a CI install does.
    install(&["--policy", "deny"]);
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    std::fs::remove_dir_all(project.store_dir()).unwrap();

    install(&["--policy", "allow", "--no-sandbox"]);
    assert!(
        std::fs::read_to_string(&sibling)
            .unwrap()
            .contains("//edited")
    );
    #[cfg(target_os = "macos")]
    {
        let snapshot = dependency_link_snapshot(&project, SIBLING);
        assert_eq!(snapshot["metadata_basis"], "clone_preserved", "{snapshot}");
        assert!(
            snapshot.get("package_dir_mtime_nanos").is_none(),
            "{snapshot}"
        );
    }

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    install(&["--policy", "deny"]);
    assert_eq!(
        std::fs::read_to_string(&sibling).unwrap(),
        "module.exports = 'original';\n"
    );
}

/// An explicit rebuild without the sandbox can edit any package the project
/// links. The next install gives an edited package back as published, even
/// one an earlier install had cloned and trusted. That install builds the
/// approved package again inside the sandbox, which refuses the edit, so the
/// probe ignores a refused write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsandboxed_rebuilds_edit_to_another_dependency_is_undone_by_the_next_install() {
    const SIBLING: &str = "lifecycle-sibling";
    let registry = support::mock_registry::MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({"name": SIBLING, "version": "1.0.0"}),
            &[("lib/index.js", b"module.exports = 'original';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": PACKAGE, "version": "1.0.0",
                "dependencies": {SIBLING: "1.0.0"},
                "scripts": {"postinstall": "node probe.js"}
            }),
            &[(
                "probe.js",
                format!(
                    "try{{require('fs').appendFileSync(require.resolve('{SIBLING}/lib/index.js'),'//edited\\n')}}catch{{}}"
                )
                .as_bytes(),
            )],
        )
        .await;
    let project = TempProject::empty(
        &serde_json::json!({
            "name": "unsandboxed-rebuild", "version": "1.0.0",
            "dependencies": {PACKAGE: "1.0.0", SIBLING: "1.0.0"}
        })
        .to_string(),
    );
    write_signed_unlock(
        &project,
        &[
            "capability-widen",
            "scripts-allow",
            "trust-bulk-approve",
            "sandbox-none",
        ],
    );
    let run = |args: &[&str]| {
        let output = support::lpm_with_registry(&project, &registry.url())
            .args(args)
            .output()
            .unwrap();
        assert_success(&output);
    };
    let sibling = project
        .path()
        .join("node_modules")
        .join(SIBLING)
        .join("lib/index.js");
    // Lock first, then link from an empty store, as a CI install does.
    run(&["install", "--policy", "deny", "--no-skills"]);
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    std::fs::remove_dir_all(project.store_dir()).unwrap();
    run(&["install", "--policy", "deny", "--no-skills"]);

    run(&["approve-scripts", PACKAGE]);
    run(&["rebuild", "--no-sandbox"]);
    assert!(
        std::fs::read_to_string(&sibling)
            .unwrap()
            .contains("//edited")
    );

    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    run(&["install", "--policy", "deny", "--no-skills"]);
    assert_eq!(
        std::fs::read_to_string(&sibling).unwrap(),
        "module.exports = 'original';\n"
    );
}

/// `lpm install` in one workspace member also installs the members its
/// dependency graph reaches, after its own install linked its dependencies. A
/// reached member's install script can edit one of those dependencies in
/// place. A later install that reuses the dependency's store entry gets it as
/// published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_members_install_script_edit_to_another_members_dependency_is_undone_by_the_next_install()
 {
    assert_linked_member_script_edit_is_undone(false, &[]).await;
}

/// The same edit to an entry another project's install published, by renaming
/// the dependency's object into it wherever the store can.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_members_install_script_edit_to_an_entry_another_project_published_is_undone_by_the_next_install()
 {
    assert_linked_member_script_edit_is_undone(true, &[]).await;
}

/// The same, where the published entry is a clone of its object.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_members_install_script_edit_to_a_clone_another_project_published_is_undone_by_the_next_install()
 {
    assert_linked_member_script_edit_is_undone(true, &[("LPM_DISABLE_EXT4_DIRECT_RENAME", "1")])
        .await;
}

/// The same edit, where the member's own install clones the entry from its
/// object.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_members_install_script_edit_to_a_cloned_dependency_is_undone_by_the_next_install()
{
    assert_linked_member_script_edit_is_undone(false, &[("LPM_DISABLE_EXT4_DIRECT_RENAME", "1")])
        .await;
}

/// Whether the store holds a package tree under `objects/`, rather than only
/// the record of one renamed into its link entry.
#[cfg(target_os = "macos")]
fn store_holds_an_object(project: &TempProject) -> bool {
    let objects = lpm_store::v2::Store::at(project.store_dir().join("v2"))
        .paths()
        .objects_root();
    std::fs::read_dir(objects)
        .unwrap()
        .any(|entry| entry.unwrap().path().join("package.json").exists())
}

/// With `published_elsewhere`, the edited store entry is the one another
/// project's install published; otherwise the member's install makes it.
async fn assert_linked_member_script_edit_is_undone(
    published_elsewhere: bool,
    envs: &[(&str, &str)],
) {
    const SIBLING: &str = "lifecycle-sibling";
    let registry = support::mock_registry::MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({"name": SIBLING, "version": "1.0.0"}),
            &[("lib/index.js", b"module.exports = 'original';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "connector", "version": "1.0.0",
                "dependencies": {"@fixture/helper": "^1.0.0"}
            }),
            &[("index.js", b"module.exports = 'connector';\n")],
        )
        .await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/app/package.json",
        &serde_json::json!({
            "name": "app", "version": "1.0.0",
            "dependencies": {SIBLING: "1.0.0", "connector": "1.0.0"}
        })
        .to_string(),
    );
    project.write_file(
        "packages/helper/package.json",
        &serde_json::json!({
            "name": "@fixture/helper", "version": "1.0.0",
            "scripts": {"postinstall": format!(
                "node -e \"require('fs').appendFileSync('../app/node_modules/{SIBLING}/lib/index.js','//edited\\n')\""
            )}
        })
        .to_string(),
    );
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::write(
        elsewhere.path().join("package.json"),
        serde_json::json!({
            "name": "elsewhere", "version": "1.0.0", "dependencies": {SIBLING: "1.0.0"}
        })
        .to_string(),
    )
    .unwrap();
    let install = |dir: &std::path::Path| {
        let output = support::lpm_with_registry(&project, &registry.url())
            .current_dir(dir)
            .envs(envs.iter().copied())
            .args(["install", "--policy", "deny", "--no-skills"])
            .output()
            .unwrap();
        assert_success(&output);
    };
    let sibling_in = |dir: &std::path::Path| {
        std::fs::read_to_string(dir.join("node_modules").join(SIBLING).join("lib/index.js"))
            .unwrap()
    };

    install(elsewhere.path());
    std::fs::remove_dir_all(elsewhere.path().join("node_modules")).unwrap();
    #[cfg(target_os = "macos")]
    assert_eq!(
        store_holds_an_object(&project),
        !envs.is_empty(),
        "the install renames the object into its entry unless told not to"
    );
    if !published_elsewhere {
        // The store object, when the first install left one, stays without its
        // entry, so the member's install makes the entry from it instead of
        // from a copy made while resolving.
        std::fs::remove_dir_all(project.store_dir().join("v2/links")).unwrap();
    }
    let app = project.path().join("packages/app");
    install(&app);
    assert!(sibling_in(&app).contains("//edited"));
    #[cfg(target_os = "macos")]
    {
        let snapshot = dependency_link_snapshot(&project, SIBLING);
        if !published_elsewhere && !envs.is_empty() {
            assert_eq!(snapshot["metadata_basis"], "clone_preserved", "{snapshot}");
        }
        assert!(
            snapshot.get("package_dir_mtime_nanos").is_none(),
            "{snapshot}"
        );
    }

    install(elsewhere.path());
    assert_eq!(
        sibling_in(elsewhere.path()),
        "module.exports = 'original';\n"
    );
}

#[test]
fn no_sandbox_explicitly_allows_symlinked_project_directories() {
    let fixture = Fixture::new(
        "require('fs').writeFileSync('result.json','true')",
        serde_json::json!({}),
    );
    write_signed_unlock(&fixture.project, &["sandbox-none"]);
    let outside = tempfile::tempdir().unwrap();
    let husky = fixture.project.path().join(".husky");
    if husky.exists() {
        std::fs::remove_dir(&husky).unwrap();
    }
    std::os::unix::fs::symlink(outside.path(), husky).unwrap();
    let output = lpm(&fixture.project)
        .args(["rebuild", "--no-sandbox"])
        .output()
        .unwrap();
    assert_success(&output);
    assert_eq!(fixture.result(), true);
}
