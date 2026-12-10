//! Backend runtime gate: under the default Seatbelt sandbox, a
//! lifecycle script reading `<project>/.env`, `<project>/.npmrc`,
//! or any `*.pem` file fails — even though the broader
//! `project_dir` read allow rule would otherwise permit those
//! reads. Pins SBPL last-match-wins semantics for the
//! `(deny file-read* ...)` block emitted by
//! [`seatbelt::render_secret_denies`].
//! Sibling of [`seccomp_socket_deny.rs`] — runs the sandbox
//! backend end-to-end (real `sandbox-exec` invocation) rather
//! than asserting profile-string shape. Catches a regression
//! where the rendered profile parses cleanly but doesn't fire
//! at enforcement time (Apple SBPL `#"..."` regex semantics,
//! literal canonicalisation, etc.).
//! macOS-only: Linux has no `sandbox-exec` analogue; the Linux
//! equivalent of this contract lives in
//! [`secret_overlay_bind_mount.rs`].

#![cfg(target_os = "macos")]

use lpm_sandbox::{
    SandboxMode, SandboxOptions, SandboxSpec, SandboxStdio, SandboxedCommand,
    new_for_platform_with_options,
};
use std::path::{Path, PathBuf};

/// Build a SandboxSpec rooted at `project_dir`. Mirrors the
/// `seccomp_socket_deny.rs` realistic-spec shape — uses real
/// `dirs::home_dir()` and `$TMPDIR` so the macOS Seatbelt
/// profile canonicalisation (which calls
/// `std::fs::canonicalize` on every base path) doesn't fail at
/// render time.
fn fixture_spec(project_dir: &Path) -> SandboxSpec {
    let home = dirs::home_dir().expect("home dir for test");
    let tmp = std::env::var_os("TMPDIR").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
    SandboxSpec {
        package_dir: home.join(".lpm/store/testpkg@0.1.0"),
        project_dir: project_dir.to_path_buf(),
        package_name: "testpkg".into(),
        package_version: "0.1.0".into(),
        store_root: home.join(".lpm/store"),
        home_dir: home,
        tmpdir: tmp,
        read_project_full: false,
        secret_read_allow: Vec::new(),
        dependency_read_dirs: Vec::new(),
        workspace_read_dirs: Vec::new(),
        extra_write_dirs: Vec::new(),
    }
}

/// Spawn `/bin/cat <path>` through the default-mode Seatbelt
/// sandbox and return `(exit_code, stdout, stderr)`. The sandbox
/// is constructed per call so individual tests get isolated state.
fn cat_through_sandbox(project_dir: &Path, path_to_cat: &Path) -> (i32, Vec<u8>, Vec<u8>) {
    cat_through_sandbox_with(fixture_spec(project_dir), path_to_cat)
}

fn cat_through_sandbox_with(spec: SandboxSpec, path_to_cat: &Path) -> (i32, Vec<u8>, Vec<u8>) {
    run_through_sandbox_with(spec, "/bin/cat", path_to_cat)
}

fn run_through_sandbox_with(
    spec: SandboxSpec,
    program: &str,
    argument: &Path,
) -> (i32, Vec<u8>, Vec<u8>) {
    let options = SandboxOptions {
        allow_degraded: false,
        deny_outbound_network: false,
        build_cache_isolation: false,
        apple_developer_dir: None,
    };
    let sandbox = new_for_platform_with_options(spec, SandboxMode::Enforce, options)
        .expect("sandbox construction");

    let mut cmd = SandboxedCommand::new(program);
    cmd.args.push(argument.into());
    cmd.stdout = SandboxStdio::Piped;
    cmd.stderr = SandboxStdio::Piped;

    let child = sandbox.spawn(cmd).expect("sandbox-exec spawn");
    let output = child.wait_with_output().expect("collect output");

    (
        output.status.code().unwrap_or(-1),
        output.stdout,
        output.stderr,
    )
}

/// `<project>/.env` is on the literal deny list. `/bin/cat` must
/// fail (non-zero exit) and produce no stdout. Apple's SBPL
/// last-match-wins gates this — the deny block emitted after the
/// project_dir allow overrides the allow for the named path.
#[test]
fn seatbelt_denies_dotenv_at_project_root_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let env_path = project.path().join(".env");
    std::fs::write(&env_path, "API_KEY=actually-secret\n").expect("write .env");

    let (code, stdout, stderr) = cat_through_sandbox(project.path(), &env_path);

    assert_ne!(
        code,
        0,
        "/bin/cat must fail when reading project-rooted .env;\n\
         stdout = {:?}\n\
         stderr = {:?}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr),
    );
    assert!(
        stdout.is_empty(),
        "no stdout — the deny fired before read:\n{:?}",
        String::from_utf8_lossy(&stdout),
    );
}

/// `<project>/.npmrc` is on the literal deny list — pins the
/// auth-file convention beyond just `.env`.
#[test]
fn seatbelt_denies_npmrc_at_project_root_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let npmrc_path = project.path().join(".npmrc");
    std::fs::write(&npmrc_path, "//registry.npmjs.org/:_authToken=secret\n").expect("write .npmrc");

    let (code, stdout, _stderr) = cat_through_sandbox(project.path(), &npmrc_path);

    assert_ne!(code, 0, ".npmrc read must be denied by the sandbox");
    assert!(stdout.is_empty(), "no .npmrc bytes leak past the deny");
}

/// `*.pem` at any depth is denied via the derived-regex rule.
/// This is the load-bearing assertion that Apple SBPL's
/// `#"..."` regex literal parses `\.` as a literal dot (not as
/// an unescaped wildcard); a regression that interprets `\` as a
/// Scheme escape would turn the rule into `/.pem$` which still
/// denies but for the wrong reason. The non-secret assertion
/// below pins the opposite direction.
#[test]
fn seatbelt_denies_pem_files_via_regex_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let pem_path = project.path().join("cert.pem");
    std::fs::write(
        &pem_path,
        "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n",
    )
    .expect("write cert.pem");

    let (code, stdout, _stderr) = cat_through_sandbox(project.path(), &pem_path);

    assert_ne!(code, 0, "*.pem read must be denied by the regex rule");
    assert!(stdout.is_empty(), "no .pem bytes leak past the deny");
}

/// Nested `*.pem` — exercises the `^...<project>/.*\.pem$`
/// anchored regex's `.*` consuming intermediate path components.
#[test]
fn seatbelt_denies_pem_at_nested_depth_via_regex_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let nested = project.path().join("infra").join("certs");
    std::fs::create_dir_all(&nested).expect("create nested dir");
    let pem_path = nested.join("prod.pem");
    std::fs::write(&pem_path, "fake-cert").expect("write nested .pem");

    let (code, stdout, _stderr) = cat_through_sandbox(project.path(), &pem_path);

    assert_ne!(
        code, 0,
        "*.pem must be denied even when nested several directories deep"
    );
    assert!(stdout.is_empty());
}

/// `<project>/.aws/credentials` is denied via the subpath rule
/// for `.aws/`. Pins the subpath-style deny for credential dirs.
#[test]
fn seatbelt_denies_aws_credentials_via_subpath_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let aws_dir = project.path().join(".aws");
    std::fs::create_dir(&aws_dir).expect("create .aws/");
    let creds = aws_dir.join("credentials");
    std::fs::write(&creds, "[default]\naws_access_key_id=...").expect("write creds");

    let (code, stdout, _stderr) = cat_through_sandbox(project.path(), &creds);

    assert_ne!(
        code, 0,
        ".aws/ subpath deny must cover every file inside (credentials, config, ...)"
    );
    assert!(stdout.is_empty());
}

/// Symmetry: a non-secret project file (`hello.txt`) is NOT
/// denied — `/bin/cat` succeeds and emits the file contents.
/// Pins the negative side of the contract — the deny block
/// scopes only to the known secret conventions, not to every
/// project file. A regression that broadens the deny to
/// arbitrary project paths would fail this assertion.
#[test]
fn seatbelt_does_not_deny_non_secret_project_files_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let src_path = project.path().join("hello.txt");
    let expected = "hello, world\n";
    std::fs::write(&src_path, expected).expect("write hello.txt");

    let (code, stdout, stderr) = cat_through_sandbox(project.path(), &src_path);

    assert_eq!(
        code,
        0,
        "non-secret project file must remain readable; stderr = {:?}",
        String::from_utf8_lossy(&stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&stdout),
        expected,
        "full contents of hello.txt must reach stdout — the deny block must not over-match"
    );
}

/// opt-in: when the user lists `.env` in
/// `secret_read_allow`, the allow-override block emitted after
/// the deny restores read access. End-to-end gate that the
/// override mechanism actually works at the kernel layer (not
/// just at profile-render time).
#[test]
fn seatbelt_secret_read_allow_restores_dotenv_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let env_path = project.path().join(".env");
    let expected = "DATABASE_URL=postgres://example\n";
    std::fs::write(&env_path, expected).expect("write .env");

    // Build a spec that exempts `.env` via secret_read_allow.
    // The canonicalized path must match what the kernel sees at
    // enforcement time — Seatbelt's tempdir on macOS resolves
    // through /private, so use `canonicalize` to mirror the
    // backend's own canonicalisation.
    let mut spec = fixture_spec(project.path());
    spec.secret_read_allow =
        vec![std::fs::canonicalize(&env_path).expect("canonicalize allowed .env")];

    let options = SandboxOptions {
        allow_degraded: false,
        deny_outbound_network: false,
        build_cache_isolation: false,
        apple_developer_dir: None,
    };
    let sandbox = new_for_platform_with_options(spec, SandboxMode::Enforce, options)
        .expect("sandbox construction");

    let mut cmd = SandboxedCommand::new("/bin/cat");
    cmd.args.push(env_path.into());
    cmd.stdout = SandboxStdio::Piped;
    cmd.stderr = SandboxStdio::Piped;
    let child = sandbox.spawn(cmd).expect("spawn");
    let output = child.wait_with_output().expect("collect");

    assert_eq!(
        output.status.code().unwrap_or(-1),
        0,
        "the secret_read_allow override must restore read access; stderr = {:?}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        expected,
        "full .env contents must reach stdout when the file is on the override list"
    );
}

/// A spec reading `folders`, whose scratch directory is `scratch` rather
/// than the whole temp directory the fixtures live in, which the profile
/// grants as scratch space.
fn reading_workspace_folders(
    project_dir: &Path,
    scratch: &Path,
    folders: Vec<lpm_sandbox::WorkspaceReadDir>,
) -> SandboxSpec {
    let mut spec = fixture_spec(project_dir);
    spec.tmpdir = scratch.to_path_buf();
    spec.workspace_read_dirs = folders;
    spec
}

fn workspace_folder(dir: &Path, excluded: &[&Path]) -> lpm_sandbox::WorkspaceReadDir {
    lpm_sandbox::WorkspaceReadDir {
        dir: dir.to_path_buf(),
        excluded: excluded.iter().map(|path| path.to_path_buf()).collect(),
    }
}

/// A workspace folder a dependency links to is readable, but its secret
/// files stay denied at any depth, like the project's own.
#[test]
fn seatbelt_reads_a_workspace_folder_but_denies_its_secret_files_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let member = tempfile::tempdir().expect("member tempdir");
    let member = member.path();
    for dir in ["config", "examples/demo"] {
        std::fs::create_dir_all(member.join(dir)).unwrap();
    }
    std::fs::write(member.join("index.js"), "module.exports = 1;\n").unwrap();
    std::fs::write(member.join(".env"), "API_KEY=actually-secret\n").unwrap();
    std::fs::write(member.join("config/.env.production"), "K=nested\n").unwrap();
    std::fs::write(member.join("examples/demo/.npmrc"), "//r/:_authToken=x\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            project.path(),
            scratch.path(),
            vec![workspace_folder(member, &[])],
        )
    };

    let (code, stdout, stderr) = cat_through_sandbox_with(spec(), &member.join("index.js"));
    assert_eq!(
        code,
        0,
        "the member's code is readable: {:?}",
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(stdout, b"module.exports = 1;\n");

    for secret in [".env", "config/.env.production", "examples/demo/.npmrc"] {
        let (code, stdout, _stderr) = cat_through_sandbox_with(spec(), &member.join(secret));
        assert_ne!(code, 0, "{secret} under the member must be denied");
        assert!(stdout.is_empty(), "no {secret} bytes leak past the deny");
    }
}

/// A linked workspace root doesn't open the projects nested in it that the
/// script doesn't read, nor their secret files.
#[test]
fn seatbelt_denies_the_projects_nested_in_a_workspace_folder_at_runtime() {
    let workspace = tempfile::tempdir().expect("workspace tempdir");
    let root = workspace.path();
    let app = root.join("packages/app");
    let billing = root.join("packages/billing");
    std::fs::create_dir_all(billing.join(".aws")).unwrap();
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(root.join("index.js"), "module.exports = 'root';\n").unwrap();
    std::fs::write(app.join("private.js"), "PRIVATE\n").unwrap();
    std::fs::write(billing.join("index.js"), "BILLING\n").unwrap();
    std::fs::write(billing.join(".env"), "BILLING_SECRET=1\n").unwrap();
    std::fs::write(billing.join(".aws/credentials"), "aws_secret=1\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            &app,
            scratch.path(),
            vec![workspace_folder(root, &[app.as_path(), billing.as_path()])],
        )
    };

    let (code, stdout, stderr) = cat_through_sandbox_with(spec(), &root.join("index.js"));
    assert_eq!(code, 0, "{:?}", String::from_utf8_lossy(&stderr));
    assert_eq!(stdout, b"module.exports = 'root';\n");
    for withheld in [
        app.join("private.js"),
        billing.join("index.js"),
        billing.join(".env"),
        billing.join(".aws/credentials"),
    ] {
        let (code, stdout, _stderr) = cat_through_sandbox_with(spec(), &withheld);
        assert_ne!(code, 0, "{} must stay unreadable", withheld.display());
        assert!(stdout.is_empty(), "{} leaked bytes", withheld.display());
    }
}

/// A secret named in another case is still denied, through either spelling,
/// and the member's root can be listed.
#[test]
fn seatbelt_denies_a_case_variant_secret_and_lists_the_member_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let member = tempfile::tempdir().expect("member tempdir");
    let member = member.path();
    std::fs::write(member.join("index.js"), "module.exports = 1;\n").unwrap();
    std::fs::write(member.join(".ENV"), "API_KEY=actually-secret\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            project.path(),
            scratch.path(),
            vec![workspace_folder(member, &[])],
        )
    };

    for spelling in [".ENV", ".env"] {
        let (code, stdout, _stderr) = cat_through_sandbox_with(spec(), &member.join(spelling));
        assert_ne!(code, 0, "{spelling}: a case variant of .env must be denied");
        assert!(stdout.is_empty(), "{spelling}: no bytes leak");
    }
    let (code, stdout, stderr) = run_through_sandbox_with(spec(), "/bin/ls", member);
    assert_eq!(code, 0, "listing: {:?}", String::from_utf8_lossy(&stderr));
    assert!(String::from_utf8_lossy(&stdout).contains("index.js"));
}

/// A secret beside thousands of files keeps the profile small: the folder is
/// allowed and only the secret denied.
#[test]
fn seatbelt_reads_a_member_with_thousands_of_files_beside_a_secret_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let member = tempfile::tempdir().expect("member tempdir");
    let member = member.path();
    std::fs::create_dir_all(member.join("fixtures")).unwrap();
    for index in 0..5_000 {
        std::fs::write(
            member.join(format!("fixtures/case-{index:05}.json")),
            "{}\n",
        )
        .unwrap();
    }
    std::fs::write(
        member.join("fixtures/server.pem"),
        "-----BEGIN PRIVATE KEY-----\n",
    )
    .unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            project.path(),
            scratch.path(),
            vec![workspace_folder(member, &[])],
        )
    };

    let started = std::time::Instant::now();
    let (code, stdout, stderr) =
        cat_through_sandbox_with(spec(), &member.join("fixtures/case-04999.json"));
    assert_eq!(code, 0, "{:?}", String::from_utf8_lossy(&stderr));
    assert_eq!(stdout, b"{}\n");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the profile stays small: {:?}",
        started.elapsed()
    );
    let (code, _, _) = cat_through_sandbox_with(spec(), &member.join("fixtures/server.pem"));
    assert_ne!(code, 0, "the key stays denied");
}
