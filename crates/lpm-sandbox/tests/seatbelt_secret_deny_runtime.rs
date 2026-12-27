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
        dependency_links: Vec::new(),
        dependency_package_roots: Vec::new(),
        workspace_read_dirs: Vec::new(),
        source_read_dirs: Vec::new(),
        unix_socket_connect_allow: Vec::new(),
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
    run_in(&*enforce_sandbox(spec), program, argument)
}

/// The default-mode sandbox for `spec`, whose profile is rendered now.
fn enforce_sandbox(spec: SandboxSpec) -> Box<dyn lpm_sandbox::Sandbox> {
    let options = SandboxOptions {
        allow_degraded: false,
        deny_outbound_network: false,
        build_cache_isolation: false,
        apple_developer_dir: None,
        apple_build_tools: false,
    };
    new_for_platform_with_options(spec, SandboxMode::Enforce, options)
        .expect("sandbox construction")
}

/// Runs `program argument` in `sandbox`: `(exit_code, stdout, stderr)`.
fn run_in(
    sandbox: &dyn lpm_sandbox::Sandbox,
    program: &str,
    argument: &Path,
) -> (i32, Vec<u8>, Vec<u8>) {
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
        apple_build_tools: false,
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
        names_checked_below: dir.to_path_buf(),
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

/// A folder granted whole from its parent, as a `link:` to `.config` is,
/// keeps what the catalog withholds by a path through the folder's own
/// name: `.config/gcloud` inside it.
#[test]
fn seatbelt_denies_a_secret_named_through_a_granted_folders_own_name_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let tree = tempfile::tempdir().expect("tree tempdir");
    let config = tree.path().join("ws/.config");
    std::fs::create_dir_all(config.join("gcloud")).unwrap();
    std::fs::write(
        config.join("gcloud/application_default_credentials.json"),
        "{\"refresh_token\":\"actually-secret\"}\n",
    )
    .unwrap();
    std::fs::write(config.join("other.txt"), "plain\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            project.path(),
            scratch.path(),
            vec![lpm_sandbox::WorkspaceReadDir {
                dir: config.clone(),
                excluded: Vec::new(),
                names_checked_below: tree.path().join("ws"),
            }],
        )
    };

    let (code, stdout, stderr) = cat_through_sandbox_with(spec(), &config.join("other.txt"));
    assert_eq!(
        code,
        0,
        "the folder's other files are readable: {:?}",
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(stdout, b"plain\n");

    let (code, stdout, _stderr) = cat_through_sandbox_with(
        spec(),
        &config.join("gcloud/application_default_credentials.json"),
    );
    assert_ne!(code, 0, ".config/gcloud inside the folder must be denied");
    assert!(stdout.is_empty(), "no credential bytes leak past the deny");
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

/// Many secret files keep the profile small: each folder's denials name
/// the shapes of what it withholds, never its files one by one, so the
/// profile `sandbox-exec` takes as one argument stays far below the system's
/// argument limit, and a file beside them stays readable.
#[test]
fn seatbelt_reads_a_member_beside_thousands_of_secret_files_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let member = tempfile::tempdir().expect("member tempdir");
    let member = member.path();
    let keys = member.join("fixtures/keys-for-the-signing-tests");
    std::fs::create_dir_all(&keys).unwrap();
    for index in 0..15_000 {
        std::fs::write(keys.join(format!("signing-key-{index:05}.pem")), "k\n").unwrap();
    }
    std::fs::write(member.join("fixtures/case.json"), "{}\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            project.path(),
            scratch.path(),
            vec![workspace_folder(member, &[])],
        )
    };

    let (code, stdout, stderr) =
        cat_through_sandbox_with(spec(), &member.join("fixtures/case.json"));
    assert_eq!(code, 0, "{:?}", String::from_utf8_lossy(&stderr));
    assert_eq!(stdout, b"{}\n");
    let (code, stdout, _) = cat_through_sandbox_with(spec(), &keys.join("signing-key-14999.pem"));
    assert_ne!(code, 0, "the key stays denied");
    assert!(stdout.is_empty());
}

/// A sandbox built for a folder before a secret appears in it still denies
/// the secret: the denials name what a path looks like, not the files there
/// when the profile was made.
#[test]
fn seatbelt_denies_a_secret_created_after_the_sandbox_was_built_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let member = tempfile::tempdir().expect("member tempdir");
    let member = member.path();
    std::fs::write(member.join("index.js"), "module.exports = 1;\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let sandbox = enforce_sandbox(reading_workspace_folders(
        project.path(),
        scratch.path(),
        vec![workspace_folder(member, &[])],
    ));

    std::fs::create_dir_all(member.join("config")).unwrap();
    std::fs::write(member.join("config/.env"), "API_KEY=late\n").unwrap();

    let (code, stdout, _) = run_in(&*sandbox, "/bin/cat", &member.join("config/.env"));
    assert_ne!(code, 0, "a secret made after the profile stays denied");
    assert!(stdout.is_empty());
}

/// One process launches many scripts. A secret a hook creates between two
/// of them is denied to the second, which never reuses what was found for
/// the first.
#[test]
fn seatbelt_denies_a_secret_created_between_two_scripts_of_one_process_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let member = tempfile::tempdir().expect("member tempdir");
    let member = member.path();
    std::fs::write(member.join("index.js"), "module.exports = 1;\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            project.path(),
            scratch.path(),
            vec![workspace_folder(member, &[])],
        )
    };
    let (code, _, stderr) = cat_through_sandbox_with(spec(), &member.join("index.js"));
    assert_eq!(code, 0, "{:?}", String::from_utf8_lossy(&stderr));

    std::fs::write(member.join(".env"), "API_KEY=made-by-a-hook\n").unwrap();

    let (code, stdout, _) = cat_through_sandbox_with(spec(), &member.join(".env"));
    assert_ne!(code, 0, "the second script must not read the new .env");
    assert!(stdout.is_empty());
}

/// A script whose project sits inside a folder it reads, which withholds
/// that project as a nested one, still reads its own project's manifest,
/// configuration and installed packages.
#[test]
fn seatbelt_keeps_the_scripts_own_project_readable_inside_a_folder_it_reads_at_runtime() {
    let workspace = tempfile::tempdir().expect("workspace tempdir");
    // The project's own reads are rendered as the spec names them, which
    // the CLI gives canonical.
    let ui = workspace.path().canonicalize().unwrap().join("packages/ui");
    let playground = ui.join("playground");
    std::fs::create_dir_all(playground.join("node_modules/dep")).unwrap();
    std::fs::write(ui.join("index.js"), "module.exports = 'ui';\n").unwrap();
    std::fs::write(playground.join("package.json"), "{}\n").unwrap();
    std::fs::write(playground.join("tsconfig.json"), "{}\n").unwrap();
    std::fs::write(playground.join("node_modules/dep/index.js"), "dep\n").unwrap();
    std::fs::write(playground.join("private.js"), "PRIVATE\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            &playground,
            scratch.path(),
            vec![workspace_folder(&ui, &[playground.as_path()])],
        )
    };

    for readable in [
        ui.join("index.js"),
        playground.join("package.json"),
        playground.join("tsconfig.json"),
        playground.join("node_modules/dep/index.js"),
    ] {
        let (code, _, stderr) = cat_through_sandbox_with(spec(), &readable);
        assert_eq!(
            code,
            0,
            "{}: {:?}",
            readable.display(),
            String::from_utf8_lossy(&stderr)
        );
    }
    let (code, stdout, _) = cat_through_sandbox_with(spec(), &playground.join("private.js"));
    assert_ne!(code, 0, "the rest of the project stays its own");
    assert!(stdout.is_empty());
}

/// A publish directory granted inside a project its workspace root
/// withholds, and that project's installed packages, stay readable; the
/// rest of the project, and its secrets, don't.
#[test]
fn seatbelt_reads_a_publish_directory_inside_a_withheld_project_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let workspace = tempfile::tempdir().expect("workspace tempdir");
    let root = workspace.path();
    let helper = root.join("packages/helper");
    std::fs::create_dir_all(helper.join("dist")).unwrap();
    std::fs::create_dir_all(helper.join("node_modules/leaf")).unwrap();
    std::fs::create_dir_all(helper.join("src")).unwrap();
    std::fs::write(root.join("index.js"), "root\n").unwrap();
    std::fs::write(helper.join("dist/index.js"), "dist\n").unwrap();
    std::fs::write(helper.join("node_modules/leaf/index.js"), "leaf\n").unwrap();
    std::fs::write(helper.join("src/index.ts"), "SOURCE\n").unwrap();
    std::fs::write(helper.join(".env"), "SECRET=1\n").unwrap();
    std::fs::write(helper.join("dist/.env"), "SECRET=2\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        let mut spec = reading_workspace_folders(
            project.path(),
            scratch.path(),
            vec![
                workspace_folder(root, &[helper.as_path()]),
                workspace_folder(&helper.join("dist"), &[]),
            ],
        );
        spec.dependency_read_dirs.push(helper.join("node_modules"));
        spec
    };

    for readable in [
        root.join("index.js"),
        helper.join("dist/index.js"),
        helper.join("node_modules/leaf/index.js"),
    ] {
        let (code, _, stderr) = cat_through_sandbox_with(spec(), &readable);
        assert_eq!(
            code,
            0,
            "{}: {:?}",
            readable.display(),
            String::from_utf8_lossy(&stderr)
        );
    }
    for withheld in [
        helper.join("src/index.ts"),
        helper.join(".env"),
        helper.join("dist/.env"),
    ] {
        let (code, stdout, _) = cat_through_sandbox_with(spec(), &withheld);
        assert_ne!(code, 0, "{} must stay unreadable", withheld.display());
        assert!(stdout.is_empty());
    }
}

/// What a folder withholds by name, matched at the depth each name is
/// withheld at, in any case: `.git` whether a directory or the file of a
/// linked worktree, LPM's project state, build caches (the ambiguous names
/// only at the folder's top), and secrets named with the letters a folding
/// volume reads as `k` and `s`. Source directories named like a cache below
/// the top, and installed packages, stay readable.
#[test]
fn seatbelt_withholds_what_a_workspace_folder_names_at_its_depth_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let member = tempfile::tempdir().expect("member tempdir");
    let member = member.path();
    let files = [
        "index.js",
        ".git",
        "vendor/lib/.GIT/config",
        "sub/.Lpm/env-sync.json",
        "target/debug/out.js",
        "Coverage/lcov.info",
        "lib/target/node.js",
        "src/coverage/report.js",
        "src/.cache/entry.js",
        "apps/web/.next/server.js",
        "apps/web/.Svelte-Kit/out.js",
        "tools/.\u{212A}ube/config",
        "tools/.\u{17F}sh/known_hosts",
        "deploy/Server.KEY",
        ".pem",
        "sub/.key",
        "node_modules/dep/.npmrc",
        "node_modules/dep/.git/config",
    ];
    for file in files {
        let path = member.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "content\n").unwrap();
    }
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            project.path(),
            scratch.path(),
            vec![workspace_folder(member, &[])],
        )
    };

    for readable in [
        "index.js",
        "lib/target/node.js",
        "src/coverage/report.js",
        "src/.cache/entry.js",
        "node_modules/dep/.npmrc",
        "node_modules/dep/.git/config",
    ] {
        let (code, _, stderr) = cat_through_sandbox_with(spec(), &member.join(readable));
        assert_eq!(
            code,
            0,
            "{readable}: {:?}",
            String::from_utf8_lossy(&stderr)
        );
    }
    for withheld in [
        ".git",
        "vendor/lib/.GIT/config",
        "sub/.Lpm/env-sync.json",
        "target/debug/out.js",
        "Coverage/lcov.info",
        "apps/web/.next/server.js",
        "apps/web/.Svelte-Kit/out.js",
        "tools/.\u{212A}ube/config",
        "tools/.\u{17F}sh/known_hosts",
        "deploy/Server.KEY",
        ".pem",
        "sub/.key",
    ] {
        let (code, stdout, _) = cat_through_sandbox_with(spec(), &member.join(withheld));
        assert_ne!(code, 0, "{withheld} must stay unreadable");
        assert!(stdout.is_empty(), "{withheld} leaked bytes");
    }
}

/// A folder granted inside another one is read by its own rules: its own
/// top-level build caches stay withheld though the outer folder reads its
/// path as ordinary source.
#[test]
fn seatbelt_reads_a_nested_granted_folder_by_its_own_rules_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let workspace = tempfile::tempdir().expect("workspace tempdir");
    let root = workspace.path();
    let helper = root.join("packages/helper");
    for file in ["index.js", "target/out.js", "lib/target/node.js", ".env"] {
        let path = helper.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "content\n").unwrap();
    }
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            project.path(),
            scratch.path(),
            vec![workspace_folder(root, &[]), workspace_folder(&helper, &[])],
        )
    };

    for readable in ["index.js", "lib/target/node.js"] {
        let (code, _, stderr) = cat_through_sandbox_with(spec(), &helper.join(readable));
        assert_eq!(
            code,
            0,
            "{readable}: {:?}",
            String::from_utf8_lossy(&stderr)
        );
    }
    for withheld in ["target/out.js", ".env"] {
        let (code, stdout, _) = cat_through_sandbox_with(spec(), &helper.join(withheld));
        assert_ne!(code, 0, "{withheld} must stay unreadable");
        assert!(stdout.is_empty());
    }
}

/// An approved secret file in a workspace folder inside the project stays
/// readable; the folder's other secrets don't.
#[test]
fn seatbelt_reads_an_approved_secret_in_a_workspace_folder_at_runtime() {
    let workspace = tempfile::tempdir().expect("workspace tempdir");
    let root = workspace.path().canonicalize().unwrap();
    let helper = root.join("packages/helper");
    std::fs::create_dir_all(&helper).unwrap();
    std::fs::write(helper.join(".env"), "APPROVED=1\n").unwrap();
    std::fs::write(helper.join(".npmrc"), "//r/:_authToken=x\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        let mut spec =
            reading_workspace_folders(&root, scratch.path(), vec![workspace_folder(&helper, &[])]);
        spec.secret_read_allow = vec![helper.join(".env")];
        spec
    };

    let (code, stdout, stderr) = cat_through_sandbox_with(spec(), &helper.join(".env"));
    assert_eq!(code, 0, "{:?}", String::from_utf8_lossy(&stderr));
    assert_eq!(stdout, b"APPROVED=1\n");
    let (code, stdout, _) = cat_through_sandbox_with(spec(), &helper.join(".npmrc"));
    assert_ne!(code, 0);
    assert!(stdout.is_empty());
}

/// A project the user approved reading in full stays read in full, secrets
/// included, inside a project its workspace root withholds; the root's
/// denials still hold everywhere else.
#[test]
fn seatbelt_reads_a_fully_approved_project_inside_a_withheld_one_at_runtime() {
    let workspace = tempfile::tempdir().expect("workspace tempdir");
    let root = workspace.path().canonicalize().unwrap();
    let apps = root.join("apps");
    let web = apps.join("web");
    std::fs::create_dir_all(web.join("src")).unwrap();
    std::fs::write(web.join("src/index.js"), "web\n").unwrap();
    std::fs::write(web.join(".env"), "WEB_SECRET=1\n").unwrap();
    std::fs::write(apps.join("index.js"), "APPS\n").unwrap();
    std::fs::write(root.join(".env"), "ROOT_SECRET=1\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        let mut spec = reading_workspace_folders(
            &web,
            scratch.path(),
            vec![workspace_folder(&root, &[apps.as_path()])],
        );
        spec.read_project_full = true;
        spec
    };

    for readable in [web.join("src/index.js"), web.join(".env")] {
        let (code, _, stderr) = cat_through_sandbox_with(spec(), &readable);
        assert_eq!(
            code,
            0,
            "{}: {:?}",
            readable.display(),
            String::from_utf8_lossy(&stderr)
        );
    }
    for withheld in [apps.join("index.js"), root.join(".env")] {
        let (code, stdout, _) = cat_through_sandbox_with(spec(), &withheld);
        assert_ne!(code, 0, "{} must stay unreadable", withheld.display());
        assert!(stdout.is_empty());
    }
}

/// Installed packages under a folder's `node_modules` are the dependencies'
/// own, so the folder's withheld names don't apply inside them, LPM's
/// compatibility islands included. A `node_modules` inside something the
/// folder withholds is withheld with it.
#[test]
fn seatbelt_denies_node_modules_inside_withheld_workspace_directories_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let member = tempfile::tempdir().expect("member tempdir");
    let member = member.path();
    let readable = [
        "node_modules/dep/.npmrc",
        "node_modules/.lpm/compat/index.js",
        "node_modules/.lpm/compat/dep@1.0.0/node_modules/dep/index.js",
        "node_modules/dep/secrets/token.js",
        "lib/target/node_modules/dep/index.js",
    ];
    let withheld = [
        ".lpm/wrappers/pkg/node_modules/pkg/state.json",
        "secrets/node_modules/api.key",
        "secrets/node_modules/token.txt",
        ".git/node_modules/hook.js",
        "target/node_modules/out.js",
        "apps/web/.next/node_modules/chunk.js",
    ];
    for file in readable.iter().chain(&withheld) {
        let path = member.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "content\n").unwrap();
    }
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            project.path(),
            scratch.path(),
            vec![workspace_folder(member, &[])],
        )
    };

    for file in readable {
        let (code, _, stderr) = cat_through_sandbox_with(spec(), &member.join(file));
        assert_eq!(code, 0, "{file}: {:?}", String::from_utf8_lossy(&stderr));
    }
    for file in withheld {
        let (code, stdout, _) = cat_through_sandbox_with(spec(), &member.join(file));
        assert_ne!(code, 0, "{file} must stay unreadable");
        assert!(stdout.is_empty(), "{file} leaked bytes");
    }
}

/// Folders named as starts of one another's names (`member-x`,
/// `member-xx`, …) get a profile the system applies.
#[test]
fn seatbelt_reads_folders_named_as_starts_of_each_others_names_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let workspace = tempfile::tempdir().expect("workspace tempdir");
    let folders: Vec<_> = (1..=32)
        .map(|length| {
            workspace
                .path()
                .join(format!("member-{}", "x".repeat(length)))
        })
        .collect();
    for folder in &folders {
        std::fs::create_dir_all(folder).unwrap();
    }
    let last = folders.last().unwrap();
    std::fs::write(last.join("index.js"), "module.exports = 1;\n").unwrap();
    std::fs::write(last.join(".env"), "SECRET=1\n").unwrap();
    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let spec = || {
        reading_workspace_folders(
            project.path(),
            scratch.path(),
            folders
                .iter()
                .map(|folder| workspace_folder(folder, &[]))
                .collect(),
        )
    };

    let (code, stdout, stderr) = cat_through_sandbox_with(spec(), &last.join("index.js"));
    assert_eq!(code, 0, "{:?}", String::from_utf8_lossy(&stderr));
    assert_eq!(stdout, b"module.exports = 1;\n");
    let (code, stdout, _) = cat_through_sandbox_with(spec(), &last.join(".env"));
    assert_ne!(code, 0, "the folder's secret stays denied");
    assert!(stdout.is_empty());
}

#[test]
fn seatbelt_project_local_virtual_store_denies_env_src_and_sibling_packages_at_runtime() {
    let project = tempfile::tempdir().expect("project tempdir");
    let root_buf = project.path().canonicalize().unwrap();
    let root = root_buf.as_path();
    let store_root = root.join("node_modules/.lpm");
    let own_nm = store_root.join("evil@1.0.0+1111111111111111/node_modules");
    let own_pkg = own_nm.join("evil");
    let declared_dep =
        store_root.join("declared-dep@1.0.0+2222222222222222/node_modules/declared-dep");
    let sibling_pkg = store_root.join("sibling@1.0.0+3333333333333333/node_modules/sibling");
    let hidden_nm = store_root.join("node_modules");
    let src_dir = root.join("src");
    for dir in [&own_pkg, &declared_dep, &sibling_pkg, &hidden_nm, &src_dir] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(store_root.join(".manifest.json"), r#"{"schema_version":1}"#).unwrap();
    std::fs::write(root.join("package.json"), r#"{"name":"app"}"#).unwrap();
    std::fs::write(root.join(".env"), "TOP_SECRET=42\n").unwrap();
    std::fs::write(src_dir.join("app.js"), "const secret = 1;\n").unwrap();
    std::fs::write(own_pkg.join("index.js"), "own\n").unwrap();
    std::fs::write(declared_dep.join("index.js"), "declared\n").unwrap();
    std::fs::write(sibling_pkg.join("index.js"), "sibling-secret\n").unwrap();
    std::os::unix::fs::symlink(
        "../../declared-dep@1.0.0+2222222222222222/node_modules/declared-dep",
        own_nm.join("declared-dep"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        "../sibling@1.0.0+3333333333333333/node_modules/sibling",
        hidden_nm.join("sibling"),
    )
    .unwrap();

    let scratch = tempfile::tempdir().expect("scratch tempdir");
    let make_spec = || {
        let mut spec = fixture_spec(root);
        spec.tmpdir = scratch.path().to_path_buf();
        spec.package_dir = own_pkg.clone();
        spec.package_name = "evil".into();
        spec.dependency_read_dirs = vec![declared_dep.clone()];
        spec
    };

    for readable in [
        own_pkg.join("index.js"),
        own_nm.join("declared-dep/index.js"),
        root.join("package.json"),
    ] {
        let (code, _, stderr) = cat_through_sandbox_with(make_spec(), &readable);
        assert_eq!(
            code,
            0,
            "{} must be readable: {}",
            readable.display(),
            String::from_utf8_lossy(&stderr)
        );
    }

    for withheld in [
        root.join(".env"),
        src_dir.join("app.js"),
        sibling_pkg.join("index.js"),
        hidden_nm.join("sibling/index.js"),
    ] {
        let (code, stdout, _) = cat_through_sandbox_with(make_spec(), &withheld);
        assert_ne!(
            code,
            0,
            "{} must be denied by Seatbelt under project-local virtual store",
            withheld.display()
        );
        assert!(stdout.is_empty(), "{} leaked bytes", withheld.display());
    }
}
