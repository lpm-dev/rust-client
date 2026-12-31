//! Workflow tests for `lpm deploy <output> --filter`.
//!
//! Deploy materializes one workspace member's production closure into an
//! external directory. The full happy-path also runs an install at the
//! output, which requires a mock registry; these workflow tests focus on
//! the validation/dispatch contracts that don't require network:
//!
//! - `--dry-run` writes nothing, surfaces the resolved plan
//! - filter must match exactly one member (zero or many → error)
//! - output dir must be outside the workspace
//! - output dir must be empty without `--force`
//! - human + JSON envelope shape for the dry-run path

#[allow(unused_imports)]
use crate::support;

use support::{TempProject, lpm};

/// `lpm deploy` requires the output dir to be OUTSIDE the workspace. Use
/// the system temp area for that — every test gets a fresh tempdir.
fn external_output_dir() -> tempfile::TempDir {
    tempfile::TempDir::new().expect("failed to create external output dir")
}

// ─── --dry-run path (no filesystem writes) ──────────────────────────────

#[test]
fn deploy_dry_run_writes_nothing_to_output_dir() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();

    // Snapshot output dir state before
    let entries_before: Vec<_> = std::fs::read_dir(out.path())
        .expect("read output dir")
        .collect();

    let output = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "@test/utils",
            "--dry-run",
        ])
        .output()
        .expect("failed to run lpm deploy --dry-run");

    assert!(
        output.status.success(),
        "deploy --dry-run must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let entries_after: Vec<_> = std::fs::read_dir(out.path())
        .expect("read output dir")
        .collect();
    assert_eq!(
        entries_before.len(),
        entries_after.len(),
        "dry-run must not write any files to the output dir",
    );
}

/// Another user who can rename entries in a directory on the output's path
/// could swap what it leads to between the deploy's checks and its writes.
#[cfg(unix)]
#[test]
fn deploy_refuses_an_output_other_users_could_redirect() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();
    let shared = out.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();

    for dry_run in [true, false] {
        let mut command = lpm(&project);
        command.args([
            "deploy",
            shared.join("app").to_str().unwrap(),
            "--filter",
            "@test/utils",
        ]);
        if dry_run {
            command.arg("--dry-run");
        }
        let output = command.output().expect("failed to run lpm deploy");

        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("other users can change"), "{stderr}");
        assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0);
    }
}

#[test]
fn deploy_dry_run_json_envelope_carries_resolved_plan() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();

    let output = lpm(&project)
        .args([
            "--json",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "@test/utils",
            "--dry-run",
        ])
        .output()
        .expect("failed to run lpm deploy --dry-run --json");

    assert!(
        output.status.success(),
        "deploy --dry-run --json must succeed"
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("deploy --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["dry_run"], serde_json::json!(true));
    assert_eq!(envelope["member"], serde_json::json!("@test/utils"));
    assert!(
        envelope["member_dir"].is_string(),
        "envelope must carry member_dir"
    );
    assert!(
        envelope["output_dir"].is_string(),
        "envelope must carry output_dir"
    );
}

#[test]
fn deploy_dry_run_human_output_uses_slim_ui() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();

    let output = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "@test/utils",
            "--dry-run",
        ])
        .output()
        .expect("failed to run lpm deploy --dry-run");

    assert!(
        output.status.success(),
        "deploy --dry-run must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.trim().is_empty(),
        "human status output must stay off stdout; got:\n{stdout}"
    );
    assert!(
        stderr.contains("› Materializing production closure for @test/utils"),
        "stderr must show the slim deploy phase; got:\n{stderr}"
    );
    assert!(
        stderr.contains("output:") && stderr.contains("dry run:"),
        "stderr must show deploy details without a boxed prompt; got:\n{stderr}"
    );
    assert!(
        stderr.contains("✓ Done · dry run complete"),
        "stderr must show the slim dry-run terminus; got:\n{stderr}"
    );
    assert!(
        !stderr.contains('│') && !stderr.contains('◇'),
        "dry-run status must not use cliclack's boxed gutter; got:\n{stderr}"
    );
}

#[test]
fn deploy_dry_run_human_output_applies_slim_color_roles_when_forced() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();

    let output = lpm(&project)
        .args([
            "--color=always",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "@test/utils",
            "--dry-run",
        ])
        .output()
        .expect("failed to run colored lpm deploy --dry-run");

    assert!(
        output.status.success(),
        "colored deploy --dry-run must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("\x1b[33m@test/utils")
            && stderr.contains("\x1b[2moutput:")
            && stderr.contains("\x1b[33m/")
            && stderr.contains("\x1b[36m")
            && stderr.contains("\x1b[32myes")
            && stderr.contains("\x1b[32mproduction")
            && stderr.contains("\x1b[32mincluded"),
        "deploy dry-run should color target/path/status/count roles and dim labels, got:\n{stderr:?}",
    );
}

// ─── filter must match exactly one member ──────────────────────────────

#[test]
fn deploy_filter_matching_multiple_members_fails() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();

    let output = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "@test/*",
            "--dry-run",
        ])
        .output()
        .expect("failed to run lpm deploy with multi-match filter");

    assert!(
        !output.status.success(),
        "deploy with multi-match filter must exit non-zero",
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("exactly one") || stderr.contains("multiple") || stderr.contains("3"),
        "stderr must explain the single-target requirement, got:\n{stderr}",
    );
}

#[test]
fn deploy_filter_matching_zero_members_fails() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();

    let output = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "this-does-not-exist",
            "--dry-run",
        ])
        .output()
        .expect("failed to run lpm deploy with zero-match filter");

    assert!(
        !output.status.success(),
        "deploy with zero-match filter must exit non-zero",
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no")
            || stderr.contains("zero")
            || stderr.contains("did not match")
            || stderr.contains("matched"),
        "stderr must explain the no-match condition, got:\n{stderr}",
    );
}

// ─── output dir safety ──────────────────────────────────────────────────

#[test]
fn deploy_into_workspace_directory_is_rejected() {
    let project = TempProject::from_fixture("workspace-monorepo");

    // Try to deploy INTO the workspace itself (a subdir). Deploy must
    // refuse to prevent overwriting the source.
    let inside_workspace = project.path().join("deploy-output");
    std::fs::create_dir_all(&inside_workspace).expect("create inside-workspace dir");

    let output = lpm(&project)
        .args([
            "deploy",
            inside_workspace.to_str().unwrap(),
            "--filter",
            "@test/utils",
            "--dry-run",
        ])
        .output()
        .expect("failed to run lpm deploy into workspace");

    assert!(
        !output.status.success(),
        "deploy into the workspace tree must be rejected",
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("workspace") || stderr.contains("outside"),
        "stderr must explain the outside-workspace requirement, got:\n{stderr}",
    );
}

#[test]
fn deploy_refusing_a_non_empty_output_reports_the_deploy_code() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();
    std::fs::write(out.path().join("existing.txt"), b"hello").expect("seed existing file");

    let output = lpm(&project)
        .args([
            "--json",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "@test/utils",
        ])
        .output()
        .expect("failed to run lpm deploy into non-empty dir");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "deploy", "{envelope}");
    assert!(
        envelope["error"].as_str().unwrap().contains("is not empty"),
        "{envelope}"
    );
    assert_eq!(
        std::fs::read(out.path().join("existing.txt")).unwrap(),
        b"hello"
    );
}

#[tokio::test]
async fn deploy_reports_a_member_file_selection_refusal_as_a_deploy_error() {
    use support::lpm_with_registry;
    use support::mock_registry::MockRegistry;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","main":"index.js"}"#,
    );
    project.write_file("packages/app/index.js", "module.exports = 1;\n");
    project.write_file("packages/app/.npmignore", "dist/{a\n");
    let registry = MockRegistry::start().await;
    let out = external_output_dir();

    let output = lpm_with_registry(&project, &registry.url())
        .args([
            "--json",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "app",
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "deploy", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("invalid publish ignore rule"),
        "{envelope}"
    );
}

#[test]
fn deploy_names_a_member_s_lpm_json_field_of_the_wrong_type_without_its_value() {
    let project = workspace_with_refusable_main("index.js", "index.js");
    project.write_file(
        "packages/api/lpm.json",
        r#"{"publish":{"registries":"https://deploy-json-user:deploy-json-secret@registry.example.test/?token=deploy-json-query"}}"#,
    );
    let out = external_output_dir();

    let output = lpm(&project)
        .args([
            "--json",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--dry-run",
        ])
        .output()
        .expect("run lpm deploy --dry-run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    for secret in [
        "deploy-json-user",
        "deploy-json-secret",
        "deploy-json-query",
    ] {
        assert!(
            !stdout.contains(secret) && !stderr.contains(secret),
            "{secret} leaked:\n{stdout}\n{stderr}"
        );
    }
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "deploy", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("publish.registries")),
        "{envelope}"
    );
}

#[test]
fn deploy_filter_matching_zero_members_reports_not_found() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();

    let output = lpm(&project)
        .args([
            "--json",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "this-does-not-exist",
            "--dry-run",
        ])
        .output()
        .expect("failed to run lpm deploy with zero-match filter");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "not_found", "{envelope}");
}

#[test]
fn deploy_without_filter_or_filter_prod_is_a_usage_error() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();

    let output = lpm(&project)
        .args(["--json", "deploy", out.path().to_str().unwrap()])
        .output()
        .expect("failed to run lpm deploy without a filter");

    assert_eq!(output.status.code(), Some(2));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
    assert_eq!(envelope["kind"], "missing_required_argument", "{envelope}");
    assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0);
}

#[test]
fn deploy_into_nonempty_dir_without_force_is_rejected() {
    let project = TempProject::from_fixture("workspace-monorepo");
    let out = external_output_dir();

    // Seed a file in the output dir.
    std::fs::write(out.path().join("existing.txt"), b"hello").expect("seed existing file");

    let output = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "@test/utils",
            "--dry-run",
        ])
        .output()
        .expect("failed to run lpm deploy into non-empty dir");

    assert!(
        !output.status.success(),
        "deploy into non-empty dir without --force must be rejected",
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not empty") || stderr.contains("--force") || stderr.contains("empty"),
        "stderr must explain the empty-dir requirement, got:\n{stderr}",
    );

    // The existing file must be untouched.
    let content = std::fs::read(out.path().join("existing.txt")).expect("read existing.txt");
    assert_eq!(content, b"hello", "existing file must not be modified");
}

#[test]
fn deploy_outside_workspace_context_fails() {
    // Bare project (no workspaces) — deploy makes no sense.
    let project = TempProject::empty(r#"{"name":"single","version":"1.0.0"}"#);
    let out = external_output_dir();

    let output = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "single",
            "--dry-run",
        ])
        .output()
        .expect("failed to run lpm deploy outside workspace");

    assert!(
        !output.status.success(),
        "deploy outside a workspace must exit non-zero",
    );
}

#[tokio::test]
async fn deploy_excludes_registry_credentials_from_members_and_workspace_dependencies() {
    assert_deploy_excludes_credentials(&[".npmrc", ".netrc", "_netrc"]).await;
}

#[tokio::test]
async fn deploy_excludes_mixed_case_registry_credentials() {
    assert_deploy_excludes_credentials(&[".NpMrC", ".NeTrC", "_NeTrC"]).await;
}

async fn assert_deploy_excludes_credentials(credential_names: &[&str]) {
    use support::lpm_with_registry;
    use support::mock_registry::MockRegistry;
    for allowlist in [false, true] {
        let project =
            TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
        for member in ["app", "shared"] {
            let mut manifest =
                serde_json::json!({"name":member,"version":"1.0.0","main":"index.js"});
            if member == "app" {
                manifest["dependencies"] = serde_json::json!({"shared":"workspace:*"});
            }
            if allowlist {
                manifest["files"] = serde_json::json!([
                    "index.js",
                    credential_names[0],
                    credential_names[1],
                    credential_names[2],
                    "nested"
                ]);
            }
            project.write_file(
                &format!("packages/{member}/package.json"),
                &manifest.to_string(),
            );
            project.write_file(
                &format!("packages/{member}/index.js"),
                "module.exports = 1;\n",
            );
            for name in credential_names {
                for directory in ["", "nested/"] {
                    project.write_file(
                        &format!("packages/{member}/{directory}{name}"),
                        "private-fixture-credential\n",
                    );
                }
                #[cfg(unix)]
                {
                    let linked = project
                        .path()
                        .join(format!("packages/{member}/nested/linked/{name}"));
                    std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
                    std::os::unix::fs::symlink(
                        project.path().join(format!("packages/{member}/{name}")),
                        linked,
                    )
                    .unwrap();
                }
            }
        }
        let registry = MockRegistry::start().await;
        let out = external_output_dir();
        let output = lpm_with_registry(&project, &registry.url())
            .args([
                "deploy",
                out.path().to_str().unwrap(),
                "--filter",
                "app",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        assert_deployment_has_no_registry_credentials(out.path());
        assert!(out.path().join("index.js").is_file());
        assert_eq!(
            project.read_file(&format!("packages/shared/{}", credential_names[0])),
            "private-fixture-credential\n"
        );
    }
}

#[tokio::test]
async fn a_committed_deploy_output_keeps_what_the_deploy_wrote_whatever_rules_outside_it_say() {
    use support::lpm_with_registry;
    use support::mock_registry::{MockRegistry, compute_integrity, make_tarball_with_files};
    let package = "@lpm.dev/test.kept-pkg";
    let tarball = make_tarball_with_files(
        package,
        "1.0.0",
        &[("index.js", b"module.exports = 'kept';\n")],
    );
    let registry = MockRegistry::start().await;
    let metadata = serde_json::json!({
        "name": package,
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {
            "name": package,
            "version": "1.0.0",
            "main": "index.js",
            "dist": {
                "tarball": format!("{}{}", registry.url(), MockRegistry::tarball_path(package, "1.0.0")),
                "integrity": compute_integrity(&tarball),
            },
        }},
    });
    registry
        .with_package_metadata_and_tarballs(package, metadata, &[("1.0.0", tarball)])
        .await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/app/package.json",
        &format!(
            r#"{{"name":"app","version":"1.0.0","main":"index.js","dependencies":{{"shared":"workspace:*","{package}":"1.0.0"}}}}"#
        ),
    );
    project.write_file("packages/app/index.js", "require('./dist/lib');\n");
    project.write_file("packages/app/dist/lib.js", "require('./build/x');\n");
    project.write_file("packages/app/dist/build/x.js", "require('shared');\n");
    project.write_file(
        "packages/shared/package.json",
        r#"{"name":"shared","version":"1.0.0","main":"index.js"}"#,
    );
    project.write_file("packages/shared/index.js", "module.exports = 1;\n");
    let deploy = |out: &std::path::Path| {
        let output = lpm_with_registry(&project, &registry.url())
            .args(["deploy", out.to_str().unwrap(), "--filter", "app"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // What the user adds to the output afterwards still follows their
        // rules.
        std::fs::write(out.join(".env"), "TOKEN=placeholder\n").unwrap();
        std::fs::write(out.join("dist/.env"), "TOKEN=placeholder\n").unwrap();
    };
    let scratch = external_output_dir();
    let global = scratch.path().join("gitconfig");
    let git = |directory: &std::path::Path, arguments: &[&str]| {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(directory)
            .args(arguments)
            .env("GIT_CONFIG_GLOBAL", &global)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("run git");
        assert!(
            output.status.success(),
            "git {arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let check = |committed: &str, prefix: &str| {
        let committed: Vec<&str> = committed
            .lines()
            .filter_map(|path| path.strip_prefix(prefix))
            .collect();
        for kept in [
            ".gitignore",
            "index.js",
            "dist/lib.js",
            "dist/build/x.js",
            ".lpm/.gitignore",
        ] {
            assert!(committed.contains(&kept), "{kept}: {committed:#?}");
        }
        for payload in [
            "node_modules/shared",
            ".lpm/deploy-workspace/",
            ".lpm/store/",
        ] {
            assert!(
                committed.iter().any(|path| path.starts_with(payload)),
                "{payload}: {committed:#?}"
            );
        }
        for added in [".env", "dist/.env"] {
            assert!(!committed.contains(&added), "{added}: {committed:#?}");
        }
    };

    // The output inside a repository whose `.gitignore` names what a Node
    // project builds and installs.
    std::fs::write(&global, "").unwrap();
    let repository = scratch.path().join("repository");
    std::fs::create_dir_all(repository.join("deploy")).unwrap();
    git(&repository, &["init", "-q"]);
    std::fs::write(
        repository.join(".gitignore"),
        "node_modules/\ndist/\nbuild/\n.lpm/\n.env\n",
    )
    .unwrap();
    deploy(&repository.join("deploy/out"));
    git(&repository, &["add", "-A"]);
    check(&git(&repository, &["ls-files"]), "deploy/out/");

    // The output as a repository of its own, under a global excludes file.
    let excludes = scratch.path().join("excludes");
    std::fs::write(&excludes, "node_modules\ndist/\nbuild/\n.lpm/\n.env\n").unwrap();
    std::fs::write(
        &global,
        format!(
            "[core]\n\texcludesFile = {}\n",
            excludes.to_str().unwrap().replace('\\', "/")
        ),
    )
    .unwrap();
    let own = scratch.path().join("own");
    deploy(&own);
    git(&own, &["init", "-q"]);
    git(&own, &["add", "-A"]);
    check(&git(&own, &["ls-files"]), "");
}

#[tokio::test]
async fn a_deploy_output_git_commits_keeps_its_dependencies() {
    use support::lpm_with_registry;
    use support::mock_registry::MockRegistry;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","main":"index.js","dependencies":{"shared":"workspace:*"}}"#,
    );
    project.write_file("packages/app/index.js", "require('shared');\n");
    project.write_file(
        "packages/shared/package.json",
        r#"{"name":"shared","version":"1.0.0","main":"index.js"}"#,
    );
    project.write_file("packages/shared/index.js", "module.exports = 1;\n");
    let registry = MockRegistry::start().await;
    let out = external_output_dir();
    let output = lpm_with_registry(&project, &registry.url())
        .args(["deploy", out.path().to_str().unwrap(), "--filter", "app"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // A host that deploys what git pushes gets what `git add -A` stages.
    let git = |arguments: &[&str]| {
        std::process::Command::new("git")
            .arg("-C")
            .arg(out.path())
            .args(arguments)
            .output()
            .expect("run git")
    };
    assert!(git(&["init", "-q"]).status.success());
    let offered = || {
        String::from_utf8_lossy(&git(&["ls-files", "--others", "--exclude-standard"]).stdout)
            .into_owned()
    };
    let check = |offered: &str| {
        assert!(
            offered.lines().any(|path| path == ".lpm/.gitignore"),
            "a clone would lose what keeps the dependencies committed:\n{offered}"
        );
        for payload in [".lpm/deploy-workspace/", ".lpm/store/"] {
            assert!(
                offered.lines().any(|path| path.starts_with(payload)),
                "{payload} is left out of git:\n{offered}"
            );
        }
        // Machine-local state stays out, and nothing committed names a path
        // on this machine.
        assert!(!offered.contains(".lpm/known-projects.json"), "{offered}");
        let local_paths = [
            out.path().to_path_buf(),
            std::fs::canonicalize(out.path()).unwrap(),
            std::fs::canonicalize(project.path()).unwrap(),
        ];
        for path in offered.lines().filter(|path| path.starts_with(".lpm/")) {
            let content = std::fs::read(out.path().join(path)).unwrap_or_default();
            let content = String::from_utf8_lossy(&content);
            for local in &local_paths {
                assert!(
                    !content.contains(&*local.to_string_lossy()),
                    "{path} names {}",
                    local.display()
                );
            }
        }
    };
    check(&offered());

    // A later command in the output keeps it that way.
    let later = lpm_with_registry(&project, &registry.url())
        .current_dir(out.path())
        .args(["config", "list"])
        .output()
        .unwrap();
    assert!(
        later.status.success(),
        "{}",
        String::from_utf8_lossy(&later.stderr)
    );
    check(&offered());

    // A clone keeps them committed.
    assert!(git(&["add", "-A"]).status.success());
    let committed = git(&[
        "-c",
        "user.name=deploy",
        "-c",
        "user.email=deploy@example.invalid",
        "commit",
        "-q",
        "-m",
        "deploy",
    ]);
    assert!(
        committed.status.success(),
        "{}",
        String::from_utf8_lossy(&committed.stderr)
    );
    // Committed, the dependencies aren't machine-local state to untrack.
    let doctor = lpm_with_registry(&project, &registry.url())
        .current_dir(out.path())
        .args(["doctor", "--all", "--json"])
        .output()
        .unwrap();
    let report = support::assertions::parse_json_output(&doctor.stdout);
    let state = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| {
            check["code"]
                .as_str()
                .is_some_and(|code| code.starts_with("project_state_"))
                && check["check"] == ".lpm state"
        })
        .unwrap_or_else(|| panic!("no .lpm state row: {report}"));
    assert_eq!(state["severity"], "pass", "{state}");

    let clone = external_output_dir();
    let cloned = std::process::Command::new("git")
        .args(["clone", "-q"])
        .arg(out.path())
        .arg(clone.path().join("app"))
        .output()
        .unwrap();
    assert!(cloned.status.success());
    assert_eq!(
        std::fs::read_to_string(clone.path().join("app/.lpm/.gitignore")).unwrap(),
        std::fs::read_to_string(out.path().join(".lpm/.gitignore")).unwrap()
    );
}

fn assert_deployment_has_no_registry_credentials(directory: &std::path::Path) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        assert!(
            ![".npmrc", ".netrc", "_netrc"]
                .iter()
                .any(|denied| name.to_string_lossy().eq_ignore_ascii_case(denied)),
            "credential leaked: {}",
            entry.path().display()
        );
        if entry.file_type().unwrap().is_dir() {
            assert_deployment_has_no_registry_credentials(&entry.path());
        }
    }
}

/// A workspace whose `api` member depends on `util-pkg`, either of which can
/// have a `main` that a deploy's selection refuses.
#[cfg(unix)]
#[test]
fn deploy_selects_a_large_workspace_closure_within_a_small_descriptor_limit() {
    const PROVIDERS: usize = 150;
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    let dependencies = (0..PROVIDERS)
        .map(|index| format!(r#""p{index}":"workspace:*""#))
        .collect::<Vec<_>>()
        .join(",");
    project.write_file(
        "packages/app/package.json",
        &format!(r#"{{"name":"app","version":"1.0.0","dependencies":{{{dependencies}}}}}"#),
    );
    for index in 0..PROVIDERS {
        project.write_file(
            &format!("packages/p{index}/package.json"),
            &format!(r#"{{"name":"p{index}","version":"1.0.0","files":[]}}"#),
        );
    }
    let out = external_output_dir();

    // Fewer descriptors than the closure has packages.
    let output = support::lpm_from_path(&project, std::path::Path::new("/bin/sh"))
        .args(["-c", r#"ulimit -n 96 && exec "$0" "$@""#])
        .arg(support::lpm_binary())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "app",
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run lpm deploy --dry-run");

    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn workspace_with_refusable_main(api_main: &str, util_main: &str) -> TempProject {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        &format!(
            r#"{{"name":"api","version":"1.0.0","main":"{api_main}","dependencies":{{"util-pkg":"workspace:*"}}}}"#
        ),
    );
    project.write_file("packages/api/index.js", "module.exports = 1;");
    project.write_file(
        "packages/util/package.json",
        &format!(r#"{{"name":"util-pkg","version":"1.0.0","main":"{util_main}"}}"#),
    );
    project.write_file("packages/util/index.js", "module.exports = 2;");
    project
}

#[test]
fn deploy_force_never_clears_the_lpm_home_or_the_home_directory() {
    let project = workspace_with_refusable_main("index.js", "index.js");
    let out = external_output_dir();
    let elsewhere = external_output_dir();
    // The LPM home inside the output, the output inside the LPM home, and
    // an output that holds the home directory.
    let layouts = [
        (
            out.path().to_path_buf(),
            out.path().join(".lpm"),
            project.home().to_path_buf(),
        ),
        (
            out.path().join("deploy"),
            out.path().to_path_buf(),
            project.home().to_path_buf(),
        ),
        (
            out.path().to_path_buf(),
            elsewhere.path().join("lpm-home"),
            out.path().join("user"),
        ),
    ];
    // The home directory and LPM home inside the output, as links outside
    // it name them.
    #[cfg(unix)]
    let linked = {
        let real = out.path().join("linked-user");
        std::fs::create_dir_all(&real).unwrap();
        let alias = elsewhere.path().join("home-alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        // And an output that a link leads into the LPM home.
        let lpm_home = elsewhere.path().join("linked-lpm-home");
        std::fs::create_dir_all(lpm_home.join("store")).unwrap();
        let store_alias = elsewhere.path().join("store-alias");
        std::os::unix::fs::symlink(lpm_home.join("store"), &store_alias).unwrap();
        [
            (out.path().to_path_buf(), alias.join(".lpm"), alias),
            (
                store_alias.join("v2"),
                lpm_home,
                project.home().to_path_buf(),
            ),
        ]
    };
    #[cfg(not(unix))]
    let linked: [(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf); 0] = [];
    for (output, lpm_home, home) in layouts.into_iter().chain(linked) {
        let marker = lpm_home.join("certs/rootCA-key.pem");
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        std::fs::write(&marker, "private").unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("notes.txt"), "mine").unwrap();
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("keep.txt"), "earlier deploy").unwrap();

        let result = lpm(&project)
            .env("LPM_HOME", &lpm_home)
            .env("HOME", &home)
            .args([
                "deploy",
                output.to_str().unwrap(),
                "--filter",
                "api",
                "--force",
            ])
            .output()
            .expect("run lpm deploy --force");

        assert!(
            !result.status.success(),
            "{}: {}",
            output.display(),
            String::from_utf8_lossy(&result.stdout)
        );
        assert!(marker.is_file(), "{}", output.display());
        assert!(home.join("notes.txt").is_file(), "{}", output.display());
        assert!(output.join("keep.txt").is_file(), "{}", output.display());
    }
}

#[test]
fn deploy_force_keeps_the_previous_output_when_the_member_s_files_are_refused() {
    let project = workspace_with_refusable_main("../escape.js", "index.js");
    let out = external_output_dir();
    std::fs::write(out.path().join("keep.txt"), "earlier deploy").unwrap();

    let output = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("run lpm deploy --force");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("project-relative path"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(out.path().join("keep.txt")).unwrap(),
        "earlier deploy"
    );
}

#[test]
fn deploy_leaves_no_output_and_names_a_refused_workspace_provider() {
    let project = workspace_with_refusable_main("index.js", "../escape.js");
    let out = external_output_dir();

    let output = lpm(&project)
        .args(["deploy", out.path().to_str().unwrap(), "--filter", "api"])
        .output()
        .expect("run lpm deploy");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("workspace provider \"util-pkg\"")
            && stderr.contains("project-relative path"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_dir(out.path()).unwrap().count(),
        0,
        "a refused deploy wrote to the output"
    );
}

#[test]
fn deploy_dry_run_reports_a_selection_the_deploy_would_refuse() {
    let project = workspace_with_refusable_main("index.js", "../escape.js");
    let out = external_output_dir();

    let output = lpm(&project)
        .args([
            "--json",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--dry-run",
        ])
        .output()
        .expect("run lpm deploy --dry-run");

    assert!(!output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["success"], false, "{envelope}");
    assert!(
        envelope
            .to_string()
            .contains("workspace provider \\\"util-pkg\\\""),
        "{envelope}"
    );
}

#[test]
fn deploy_names_the_workspace_provider_whose_files_it_could_not_select() {
    let project = workspace_with_refusable_main("index.js", "index.js");
    let out = external_output_dir();

    let output = lpm(&project)
        .env("LPM_HOME", project.path().join("packages/util"))
        .args([
            "--json",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--dry-run",
        ])
        .output()
        .expect("run lpm deploy --dry-run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "lpm_home", "{envelope}");
    assert!(
        envelope["error"].as_str().is_some_and(|error| {
            error.contains("the package directory is the LPM home")
                && error.contains("workspace provider \"util-pkg\"")
        }),
        "{envelope}"
    );
}

#[tokio::test]
async fn deploy_refuses_a_private_key_publish_would_refuse_and_writes_nothing() {
    use support::lpm_with_registry;
    use support::mock_registry::MockRegistry;
    let project = workspace_with_refusable_main("index.js", "index.js");
    project.write_file(
        "packages/api/server.pem",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
    );
    project.write_file(
        "packages/util/certs/tls.key",
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----\n",
    );
    let registry = MockRegistry::start().await;
    let out = external_output_dir();
    std::fs::write(out.path().join("keep.txt"), "earlier deploy").unwrap();

    for dry_run in [false, true] {
        let mut arguments = vec![
            "--json",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ];
        if dry_run {
            arguments.push("--dry-run");
        }
        let output = lpm_with_registry(&project, &registry.url())
            .args(&arguments)
            .output()
            .unwrap();

        assert!(!output.status.success(), "dry run: {dry_run}");
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stdout)));
        assert_eq!(envelope["error"], "secret_scan_failed", "{envelope}");
        let found: Vec<(&str, &str, &str, &str)> = envelope["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|found| {
                (
                    found["package"].as_str().unwrap(),
                    found["directory"].as_str().unwrap(),
                    found["path"].as_str().unwrap(),
                    found["pattern"].as_str().unwrap(),
                )
            })
            .collect();
        let separator = std::path::MAIN_SEPARATOR_STR;
        assert_eq!(
            found,
            [
                (
                    "api",
                    &*format!("packages{separator}api"),
                    "server.pem",
                    "private_key_rsa"
                ),
                (
                    "util-pkg",
                    &*format!("packages{separator}util"),
                    "certs/tls.key",
                    "private_key_pkcs8"
                ),
            ],
            "{envelope}"
        );
        assert_eq!(
            std::fs::read_dir(out.path()).unwrap().count(),
            1,
            "a refused deploy changed the output"
        );
        assert_eq!(
            std::fs::read_to_string(out.path().join("keep.txt")).unwrap(),
            "earlier deploy"
        );
    }

    let human = lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!human.status.success());
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        stderr.contains("RSA private key in server.pem")
            && stderr.contains("Deploy blocked")
            && stderr.contains("--allow-secrets"),
        "{stderr}"
    );

    let allowed = lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
            "--allow-secrets",
        ])
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(out.path().join("server.pem").is_file());
}

#[tokio::test]
async fn deploy_names_the_dependency_ignore_files_a_commit_of_the_output_would_obey() {
    use support::lpm_with_registry;
    use support::mock_registry::{MockRegistry, compute_integrity, make_tarball_with_files};
    let package = "@lpm.dev/test.gi-pkg";
    let tarball = make_tarball_with_files(
        package,
        "1.0.0",
        &[
            (".gitignore", b"dist/\n"),
            ("dist/index.js", b"module.exports = 'from dist';\n"),
        ],
    );
    let registry = MockRegistry::start().await;
    let metadata = serde_json::json!({
        "name": package,
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {
            "name": package,
            "version": "1.0.0",
            "main": "dist/index.js",
            "dist": {
                "tarball": format!("{}{}", registry.url(), MockRegistry::tarball_path(package, "1.0.0")),
                "integrity": compute_integrity(&tarball),
            },
        }},
    });
    registry
        .with_package_metadata_and_tarballs(package, metadata, &[("1.0.0", tarball)])
        .await;
    let project =
        TempProject::empty(r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/app/package.json",
        &format!(r#"{{"name":"app","version":"1.0.0","dependencies":{{"{package}":"1.0.0"}}}}"#),
    );
    let out = external_output_dir();

    let output = lpm_with_registry(&project, &registry.url())
        .args([
            "--json",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "app",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary = support::assertions::parse_json_output(&output.stdout);
    let named: Vec<&str> = summary["dependency_ignore_files"]
        .as_array()
        .unwrap_or_else(|| panic!("{summary}"))
        .iter()
        .map(|path| path.as_str().unwrap())
        .collect();
    assert!(!named.is_empty(), "{summary}");
    for path in &named {
        assert!(
            out.path().join(path).is_file() && path.ends_with("/.gitignore"),
            "{path}"
        );
    }
    assert!(!named.contains(&".lpm/.gitignore"), "{summary}");
}

#[test]
fn source_first_library_runs_ts_in_workspace_refuses_raw_ts_deploy_and_ships_projected_publish_config_bytes()
 {
    let project = TempProject::empty(
        r#"{"name":"sf-mono","private":true,"workspaces":["packages/*","apps/*"]}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{
            "name": "@sf/lib",
            "version": "1.0.0",
            "type": "module",
            "main": "./src/index.ts",
            "exports": {
                ".": {
                    "types": "./src/index.ts",
                    "import": "./src/index.ts"
                }
            },
            "publishConfig": {
                "access": "public",
                "main": "./dist/index.mjs",
                "types": "./dist/index.d.ts",
                "exports": {
                    ".": {
                        "types": "./dist/index.d.ts",
                        "import": "./dist/index.mjs"
                    }
                },
                "files": ["dist"]
            }
        }"#,
    );
    project.write_file(
        "packages/lib/src/index.ts",
        "export enum Mode { Live = 42 }\nexport function greet(name: string): string { return `hello ${name}:${Mode.Live}`; }\n",
    );
    project.write_file(
        "packages/lib/dist/index.mjs",
        "export const Mode = { Live: 42 };\nexport function greet(name) { return `hello ${name}:${Mode.Live}`; }\n",
    );
    project.write_file(
        "packages/lib/dist/index.d.ts",
        "export declare enum Mode { Live = 42 }\nexport declare function greet(name: string): string;\n",
    );

    // A raw-TS library WITHOUT publishConfig must fail closed on deploy.
    project.write_file(
        "packages/raw-bad/package.json",
        r#"{
            "name": "@sf/raw-bad",
            "version": "1.0.0",
            "type": "module",
            "exports": { ".": "./src/index.ts" }
        }"#,
    );
    project.write_file(
        "packages/raw-bad/src/index.ts",
        "export const x: number = 1;\n",
    );

    project.write_file(
        "apps/web/package.json",
        r#"{
            "name": "@sf/web",
            "version": "1.0.0",
            "type": "module",
            "dependencies": { "@sf/lib": "workspace:*" },
            "scripts": { "smoke": "node index.mjs" }
        }"#,
    );
    project.write_file(
        "apps/web/index.mjs",
        "import { greet } from '@sf/lib';\nconsole.log(greet('world'));\n",
    );

    let install = lpm(&project).args(["install"]).output().expect("install");
    assert!(
        install.status.success(),
        "install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    // Inside the workspace, `lpm run smoke` executes `@sf/lib`'s raw TypeScript enum/types via OXC loader.
    let run_smoke = lpm(&project)
        .args(["run", "--filter", "@sf/web", "smoke"])
        .output()
        .expect("run smoke");
    assert!(
        run_smoke.status.success(),
        "workspace source-first TS run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_smoke.stdout),
        String::from_utf8_lossy(&run_smoke.stderr),
    );
    assert!(
        String::from_utf8_lossy(&run_smoke.stdout).contains("hello world:42"),
        "expected TS enum output, got: {}",
        String::from_utf8_lossy(&run_smoke.stdout)
    );

    // Deploying raw-bad (executable .ts without publishConfig) must fail closed before writing output.
    let bad_out = external_output_dir();
    let bad_deploy = lpm(&project)
        .args([
            "deploy",
            bad_out.path().to_str().unwrap(),
            "--filter",
            "@sf/raw-bad",
        ])
        .output()
        .expect("deploy raw-bad");
    assert!(
        !bad_deploy.status.success(),
        "deploy of raw executable .ts without publishConfig must fail closed"
    );
    let bad_err = String::from_utf8_lossy(&bad_deploy.stderr);
    assert!(
        bad_err.contains("raw executable TypeScript"),
        "unexpected error: {bad_err}"
    );

    // Deploying @sf/web projects @sf/lib's publishConfig so shipped bytes pass Node ESM import + .d.ts check outside the workspace.
    let good_out = external_output_dir();
    let good_deploy = lpm(&project)
        .args([
            "deploy",
            good_out.path().to_str().unwrap(),
            "--filter",
            "@sf/web",
        ])
        .output()
        .expect("deploy @sf/web");
    assert!(
        good_deploy.status.success(),
        "deploy @sf/web failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&good_deploy.stdout),
        String::from_utf8_lossy(&good_deploy.stderr),
    );

    // Run plain `node index.mjs` completely outside the workspace (no LPM TS loader!).
    let node_out = std::process::Command::new("node")
        .arg("index.mjs")
        .current_dir(good_out.path())
        .env_remove("NODE_OPTIONS")
        .env_remove("LPM_TS_RUNTIME_TRANSFORMER")
        .output()
        .expect("run plain node on deployed output");
    assert!(
        node_out.status.success(),
        "plain node import on deployed bytes failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&node_out.stdout),
        String::from_utf8_lossy(&node_out.stderr),
    );
    assert!(
        String::from_utf8_lossy(&node_out.stdout).contains("hello world:42"),
        "expected projected dist output, got: {}",
        String::from_utf8_lossy(&node_out.stdout)
    );

    // Verify shipped provider manifest has projected dist exports and ships dist/index.d.ts without raw src/.
    let shipped_lib = good_out.path().join("node_modules/@sf/lib");
    let shipped_pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(shipped_lib.join("package.json")).unwrap())
            .unwrap();
    assert_eq!(shipped_pkg["main"], "./dist/index.mjs");
    assert_eq!(shipped_pkg["types"], "./dist/index.d.ts");
    assert_eq!(shipped_pkg["exports"]["."]["import"], "./dist/index.mjs");
    assert_eq!(shipped_pkg["exports"]["."]["types"], "./dist/index.d.ts");
    assert!(shipped_lib.join("dist/index.d.ts").is_file());
    assert!(!shipped_lib.join("src/index.ts").exists());
}

#[test]
fn source_first_workspace_ts_loader_preserves_plain_cjs_nested_runs_and_nodenext_imports() {
    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        r#"{
            "name": "sf-loader-root",
            "private": true,
            "workspaces": ["packages/*", "apps/*"]
        }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{
            "name": "@sf/lib",
            "version": "1.0.0",
            "type": "module",
            "exports": { ".": "./src/index.ts" }
        }"#,
    );
    project.write_file(
        "packages/lib/src/helper.ts",
        "export const label: string = 'nodenext-ok';\n",
    );
    project.write_file(
        "packages/lib/src/index.ts",
        "import { label } from './helper.js';\nexport function value(): string { return label; }\n",
    );

    let bin_path = lpm(&project).get_program().to_string_lossy().into_owned();
    project.write_file(
        "apps/web/package.json",
        &format!(
            r#"{{
                "name": "@sf/web",
                "version": "1.0.0",
                "dependencies": {{ "@sf/lib": "workspace:*" }},
                "scripts": {{
                    "inner": "node check.mjs",
                    "outer": "\"{bin}\" run inner",
                    "cjs": "node cjs-check.cjs"
                }}
            }}"#,
            bin = bin_path.replace('\\', "\\\\")
        ),
    );
    project.write_file(
        "apps/web/check.mjs",
        "import { value } from '@sf/lib';\nconsole.log('VAL=' + value());\nconsole.log('TRACE=' + (process.env.LPM_TS_RUNTIME_TRACE || 'none'));\n",
    );
    project.write_file("apps/web/sib.js", "module.exports = 'from-js';\n");
    project.write_file("apps/web/sib.ts", "export default 'from-ts';\n");
    project.write_file(
        "apps/web/cjs-check.cjs",
        "console.log('SIB=' + require('./sib'));\n",
    );
    // Untrusted .env must not be able to turn on LPM_TS_RUNTIME_TRACE.
    project.write_file(
        "apps/web/.env",
        "LPM_TS_RUNTIME_TRACE=1\nLPM_TS_RUNTIME_TRACE_FILE=/tmp/should-never-be-written\n",
    );

    // Plain JS member that does NOT depend on @sf/lib must not get workspace loader env at all.
    project.write_file(
        "apps/plain/package.json",
        r#"{
            "name": "@sf/plain",
            "version": "1.0.0",
            "scripts": { "envcheck": "node -e \"console.log('WSROOT=' + (process.env.LPM_TS_RUNTIME_WORKSPACE_ROOT || 'none'))\"" }
        }"#,
    );

    let install = lpm(&project).args(["install"]).output().expect("install");
    assert!(
        install.status.success(),
        "install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    let outer = lpm(&project)
        .args(["run", "--filter", "@sf/web", "outer"])
        .output()
        .expect("nested lpm run");
    assert!(
        outer.status.success(),
        "nested lpm run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&outer.stdout),
        String::from_utf8_lossy(&outer.stderr),
    );
    let outer_out = String::from_utf8_lossy(&outer.stdout);
    assert!(
        outer_out.contains("VAL=nodenext-ok"),
        "expected NodeNext .js->.ts across nested lpm run, got: {outer_out}"
    );
    assert!(
        outer_out.contains("TRACE=none"),
        "untrusted .env must not set LPM_TS_RUNTIME_TRACE, got: {outer_out}"
    );

    let cjs = lpm(&project)
        .args(["run", "--filter", "@sf/web", "cjs"])
        .output()
        .expect("cjs check");
    assert!(
        cjs.status.success(),
        "cjs check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cjs.stdout),
        String::from_utf8_lossy(&cjs.stderr),
    );
    assert!(
        String::from_utf8_lossy(&cjs.stdout).contains("SIB=from-js"),
        "workspace TS loader must not hijack plain CJS require('./sib') when sib.js exists, got: {}",
        String::from_utf8_lossy(&cjs.stdout)
    );

    let plain = lpm(&project)
        .args(["run", "--filter", "@sf/plain", "envcheck"])
        .output()
        .expect("plain envcheck");
    assert!(
        plain.status.success(),
        "plain envcheck failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&plain.stdout),
        String::from_utf8_lossy(&plain.stderr),
    );
    assert!(
        String::from_utf8_lossy(&plain.stdout).contains("WSROOT=none"),
        "plain JS member outside TS dependency closure must not preload workspace TS loader, got: {}",
        String::from_utf8_lossy(&plain.stdout)
    );
}

#[tokio::test]
async fn deploy_strict_frozen_and_provider_deploys_preserve_locked_registry_pins_when_newer_version_exists()
 {
    use support::lpm_with_registry;
    use support::mock_registry::{MockRegistry, compute_integrity, make_tarball_with_files};

    let registry = MockRegistry::start().await;
    let package = "@lpm.dev/test.tiny-dep";
    let tarball_100 = make_tarball_with_files(
        package,
        "1.0.0",
        &[("index.js", b"module.exports = '1.0.0';\n")],
    );
    let tarball_110 = make_tarball_with_files(
        package,
        "1.1.0",
        &[("index.js", b"module.exports = '1.1.0';\n")],
    );
    let integrity_100 = compute_integrity(&tarball_100);
    let integrity_110 = compute_integrity(&tarball_110);
    let meta_100 = serde_json::json!({
        "name": package,
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": package,
                "version": "1.0.0",
                "main": "index.js",
                "dist": {
                    "tarball": format!("{}{}", registry.url(), MockRegistry::tarball_path(package, "1.0.0")),
                    "integrity": integrity_100,
                },
            }
        },
    });
    registry
        .with_package_metadata_and_tarballs(package, meta_100, &[("1.0.0", tarball_100.clone())])
        .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "package.json",
        r#"{
            "name": "reg-deploy-root",
            "private": true,
            "workspaces": ["packages/*", "apps/*"]
        }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        &format!(
            r#"{{
                "name": "@reg/lib",
                "version": "1.0.0",
                "main": "index.js",
                "dependencies": {{ "{package}": "^1.0.0" }}
            }}"#
        ),
    );
    project.write_file(
        "packages/lib/index.js",
        &format!("module.exports = require('{package}');\n"),
    );
    project.write_file(
        "apps/pure/package.json",
        &format!(
            r#"{{
                "name": "@reg/pure",
                "version": "1.0.0",
                "main": "index.js",
                "dependencies": {{ "{package}": "^1.0.0" }}
            }}"#
        ),
    );
    project.write_file(
        "apps/pure/index.js",
        &format!("module.exports = require('{package}');\n"),
    );
    project.write_file(
        "apps/with-provider/package.json",
        r#"{
            "name": "@reg/with-provider",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "@reg/lib": "workspace:*" }
        }"#,
    );
    project.write_file(
        "apps/with-provider/index.js",
        "module.exports = require('@reg/lib');\n",
    );

    let install = lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );

    // Publish a newer in-range version AFTER the workspace lockfile was written.
    // Mount with priority 1 so the mock registry keeps its built-in handlers.
    let meta_both = serde_json::json!({
        "name": package,
        "dist-tags": { "latest": "1.1.0" },
        "versions": {
            "1.0.0": {
                "name": package,
                "version": "1.0.0",
                "main": "index.js",
                "dist": {
                    "tarball": format!("{}{}", registry.url(), MockRegistry::tarball_path(package, "1.0.0")),
                    "integrity": integrity_100,
                },
            },
            "1.1.0": {
                "name": package,
                "version": "1.1.0",
                "main": "index.js",
                "dist": {
                    "tarball": format!("{}{}", registry.url(), MockRegistry::tarball_path(package, "1.1.0")),
                    "integrity": integrity_110,
                },
            },
        },
    });
    for meta_path in [format!("/api/registry/{package}"), format!("/{package}")] {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(meta_path))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(meta_both.clone()))
            .with_priority(1)
            .mount(registry.server())
            .await;
    }
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(MockRegistry::tarball_path(
            package, "1.1.0",
        )))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("Content-Type", "application/gzip")
                .set_body_bytes(tarball_110),
        )
        .with_priority(1)
        .mount(registry.server())
        .await;

    // 1. Pure-registry deploy (strict_frozen = true path under default autoInstallPeers).
    let out_pure = external_output_dir();
    let deploy_pure = lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out_pure.path().to_str().unwrap(),
            "--filter",
            "@reg/pure",
            "--force",
        ])
        .output()
        .expect("deploy pure-registry member");
    assert!(
        deploy_pure.status.success(),
        "pure-registry deploy must succeed under strict frozen mode:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy_pure.stdout),
        String::from_utf8_lossy(&deploy_pure.stderr),
    );
    let pure_lock = std::fs::read_to_string(out_pure.path().join("lpm.lock")).unwrap();
    assert!(
        pure_lock.contains("version = \"1.0.0\"") && !pure_lock.contains("version = \"1.1.0\""),
        "pure-registry deploy must preserve locked 1.0.0 pin, got:\n{pure_lock}"
    );

    // 2. Workspace-provider deploy (file: local provider + preferred_versions + post-install pin check).
    let out_provider = external_output_dir();
    let deploy_provider = lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out_provider.path().to_str().unwrap(),
            "--filter",
            "@reg/with-provider",
            "--force",
        ])
        .output()
        .expect("deploy member with workspace provider");
    assert!(
        deploy_provider.status.success(),
        "provider deploy must succeed and keep locked pins:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy_provider.stdout),
        String::from_utf8_lossy(&deploy_provider.stderr),
    );
    let provider_lock = std::fs::read_to_string(out_provider.path().join("lpm.lock")).unwrap();
    assert!(
        provider_lock.contains("version = \"1.0.0\"")
            && !provider_lock.contains("version = \"1.1.0\""),
        "provider deploy must preserve locked 1.0.0 pin, got:\n{provider_lock}"
    );
}

#[test]
fn standalone_lpm_ts_file_execution_runs_without_lazy_crypto_recursion() {
    let project = TempProject::empty(r#"{"name":"ts-exec-test","version":"1.0.0"}"#);
    project.write_file(
        "hello.ts",
        "import crypto from 'crypto';\nconst tag: string = crypto.createHash('sha256').update('ok').digest('hex').slice(0, 8);\nconsole.log('TS_EXEC=' + tag);\n",
    );
    let output = lpm(&project)
        .args(["hello.ts"])
        .output()
        .expect("run standalone TS file");
    assert!(
        output.status.success(),
        "standalone TS exec failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("TS_EXEC=2689367b"),
        "expected standalone TS exec output, got: {stdout}"
    );
}

#[test]
fn ts_loader_resolves_tsconfig_baseurl_modules_sharing_node_builtin_names() {
    let project = TempProject::empty(r#"{"name":"ts-baseurl-builtin","version":"1.0.0"}"#);
    project.write_file(
        "tsconfig.json",
        r#"{"compilerOptions":{"baseUrl":"./src","paths":{"events":["./events.ts"]}}}"#,
    );
    project.write_file("src/constants.ts", "export const LIMIT: number = 42;\n");
    project.write_file("src/events.ts", "export const TAG = 'local-events';\n");
    project.write_file(
        "main.ts",
        "import crypto from 'crypto';\nimport { LIMIT } from 'constants';\nimport { TAG } from 'events';\nconsole.log(`${LIMIT} ${TAG} ${crypto.createHash('sha256').update('ok').digest('hex').slice(0, 8)}`);\n",
    );
    let output = lpm(&project)
        .args(["main.ts"])
        .output()
        .expect("run TS file with baseUrl builtin-named modules");
    assert!(
        output.status.success(),
        "TS exec with baseUrl builtin-named modules failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("42 local-events 2689367b"),
        "expected local constants/events + crypto output, got: {stdout}"
    );
}

type CustomPackageVersion<'a> = (&'a str, serde_json::Value, &'a [(&'a str, &'a [u8])]);

async fn publish_custom_package_versions(
    registry: &support::mock_registry::MockRegistry,
    name: &str,
    versions: &[CustomPackageVersion<'_>],
) -> Vec<String> {
    let mut versions_obj = serde_json::Map::new();
    let mut tarballs: Vec<(&str, Vec<u8>)> = Vec::with_capacity(versions.len());
    let mut integrities = Vec::with_capacity(versions.len());
    let mut latest = "";
    for (version, pkg_json, extra_files) in versions {
        let mut pkg = pkg_json.clone();
        let tarball = support::mock_registry::make_tarball_from_pkg_json(pkg.clone(), extra_files);
        let integrity = lpm_store::compute_sri_hash(&tarball);
        pkg["dist"] = serde_json::json!({
            "tarball": format!(
                "{}{}",
                registry.url(),
                support::mock_registry::MockRegistry::tarball_path(name, version)
            ),
            "integrity": integrity,
        });
        versions_obj.insert((*version).to_string(), pkg);
        tarballs.push((*version, tarball));
        integrities.push(integrity);
        latest = version;
    }
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": serde_json::Value::Object(versions_obj),
    });
    registry
        .with_package_metadata_and_tarballs(name, metadata, &tarballs)
        .await;
    integrities
}

async fn publish_custom_package(
    registry: &support::mock_registry::MockRegistry,
    name: &str,
    version: &str,
    mut pkg_json: serde_json::Value,
    extra_files: &[(&str, &[u8])],
) -> String {
    let tarball = support::mock_registry::make_tarball_from_pkg_json(pkg_json.clone(), extra_files);
    let integrity = lpm_store::compute_sri_hash(&tarball);
    pkg_json["dist"] = serde_json::json!({
        "tarball": format!(
            "{}{}",
            registry.url(),
            support::mock_registry::MockRegistry::tarball_path(name, version)
        ),
        "integrity": integrity,
    });
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": version },
        "versions": { version: pkg_json },
    });
    registry
        .with_package_metadata_and_tarballs(name, metadata, &[(version, tarball)])
        .await;
    integrity
}

#[tokio::test]
async fn deploy_runs_an_approved_dependency_script_on_the_machine_that_approved_it() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let pkg_json = serde_json::json!({
        "name": "scripted-dep",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "postinstall": "node -e \"require('fs').writeFileSync('built.txt', 'ran')\""
        }
    });
    publish_custom_package(
        &registry,
        "scripted-dep",
        "1.0.0",
        pkg_json,
        &[("index.js", b"module.exports = 'ok';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        r#"{"name":"api","version":"1.0.0","dependencies":{"scripted-dep":"1.0.0"}}"#,
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    // Deploy before approval reports blocked scripts in human & JSON output.
    let out_before = external_output_dir();
    let deploy_before = support::lpm_with_registry(&project, &registry.url())
        .args([
            "--json",
            "deploy",
            out_before.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy before approval");
    assert!(
        deploy_before.status.success(),
        "deploy before approval failed: {}",
        String::from_utf8_lossy(&deploy_before.stderr)
    );
    let before_json: serde_json::Value =
        serde_json::from_slice(&deploy_before.stdout).expect("valid deploy json");
    assert_eq!(
        before_json["blocked_scripts"],
        serde_json::json!([{"name": "scripted-dep", "version": "1.0.0"}])
    );
    insta::assert_json_snapshot!(
        "deploy_blocked_scripts_json_summary",
        serde_json::json!({
            "success": before_json["success"],
            "blocked_scripts": before_json["blocked_scripts"],
        })
    );
    assert!(
        !out_before
            .path()
            .join("node_modules/scripted-dep/built.txt")
            .exists(),
        "unapproved script must not run"
    );

    // Approve in the workspace member on this machine.
    let api_dir = project.path().join("packages/api");
    support::write_signed_unlock_for(&project, &api_dir, &["trust-bulk-approve"]);
    let approve = lpm(&project)
        .current_dir(&api_dir)
        .args(["approve-scripts", "scripted-dep", "--yes"])
        .output()
        .expect("approve-scripts");
    assert!(
        approve.status.success(),
        "approve-scripts failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&approve.stdout),
        String::from_utf8_lossy(&approve.stderr),
    );

    // Deploy on the approving machine succeeds and runs the approved script.
    let out_dev = external_output_dir();
    let deploy_dev = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out_dev.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy after approval");
    assert!(
        deploy_dev.status.success(),
        "deploy on approving machine failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy_dev.stdout),
        String::from_utf8_lossy(&deploy_dev.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(out_dev.path().join("node_modules/scripted-dep/built.txt"))
            .unwrap_or_default(),
        "ran",
        "approved dependency script must execute during deploy"
    );
}

#[tokio::test]
async fn deploy_with_trust_committed_approvals_runs_approved_scripts_on_a_clean_machine() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let pkg_json = serde_json::json!({
        "name": "ci-scripted",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "postinstall": "node -e \"require('fs').writeFileSync('ci-ran.txt', 'yes')\""
        }
    });
    publish_custom_package(
        &registry,
        "ci-scripted",
        "1.0.0",
        pkg_json,
        &[("index.js", b"module.exports = 'ok';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        r#"{"name":"api","version":"1.0.0","dependencies":{"ci-scripted":"1.0.0"}}"#,
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");

    assert!(
        support::lpm_with_registry(&project, &registry.url())
            .args(["install"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let api_dir = project.path().join("packages/api");
    support::write_signed_unlock_for(&project, &api_dir, &["trust-bulk-approve"]);
    assert!(
        lpm(&project)
            .current_dir(&api_dir)
            .args(["approve-scripts", "ci-scripted", "--yes"])
            .output()
            .unwrap()
            .status
            .success()
    );

    // Clean CI machine with a brand-new TempProject home (no local approvals).
    let ci_project = TempProject::empty(&project.read_file("package.json"));
    ci_project.write_file("lpm.lock", &project.read_file("lpm.lock"));
    ci_project.write_file(
        "packages/api/package.json",
        &project.read_file("packages/api/package.json"),
    );
    ci_project.write_file("packages/api/index.js", "console.log('api');\n");

    let out_ci = external_output_dir();
    let deploy_ci = support::lpm_with_registry(&ci_project, &registry.url())
        .args([
            "deploy",
            out_ci.path().to_str().unwrap(),
            "--filter",
            "api",
            "--trust-committed-approvals",
            "--force",
        ])
        .output()
        .expect("deploy on clean CI machine");
    assert!(
        deploy_ci.status.success(),
        "deploy --trust-committed-approvals failed on clean machine:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy_ci.stdout),
        String::from_utf8_lossy(&deploy_ci.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(out_ci.path().join("node_modules/ci-scripted/ci-ran.txt"))
            .unwrap_or_default(),
        "yes",
        "committed approved script must run on clean CI machine"
    );

    let out_bad_hash = external_output_dir();
    let bad_hash = support::lpm_with_registry(&ci_project, &registry.url())
        .args([
            "deploy",
            out_bad_hash.path().to_str().unwrap(),
            "--filter",
            "api",
            "--trust-committed-approvals",
            "--trust-manifest-hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--force",
        ])
        .output()
        .expect("deploy with mismatched trust manifest hash");
    assert!(
        !bad_hash.status.success(),
        "mismatched --trust-manifest-hash must be rejected"
    );
}

#[tokio::test]
async fn deploy_is_not_blocked_by_an_approval_for_a_dev_dependency_it_omits() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let prod_json = serde_json::json!({
        "name": "plain-prod",
        "version": "1.0.0",
        "main": "index.js"
    });
    publish_custom_package(
        &registry,
        "plain-prod",
        "1.0.0",
        prod_json,
        &[("index.js", b"module.exports = 'prod';\n")],
    )
    .await;

    let dev_json = serde_json::json!({
        "name": "dev-tool",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "postinstall": "node -e \"console.log('dev')\""
        }
    });
    publish_custom_package(
        &registry,
        "dev-tool",
        "1.0.0",
        dev_json,
        &[("index.js", b"module.exports = 'dev';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": { "plain-prod": "1.0.0" },
            "devDependencies": { "dev-tool": "1.0.0" }
        }"#,
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");

    assert!(
        support::lpm_with_registry(&project, &registry.url())
            .args(["install"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let api_dir = project.path().join("packages/api");
    support::write_signed_unlock_for(&project, &api_dir, &["trust-bulk-approve"]);
    assert!(
        lpm(&project)
            .current_dir(&api_dir)
            .args(["approve-scripts", "dev-tool", "--yes"])
            .output()
            .unwrap()
            .status
            .success()
    );

    // Clean machine WITHOUT --trust-committed-approvals: production deploy
    // omits dev-tool so its approval must not block deploy.
    let clean_project = TempProject::empty(&project.read_file("package.json"));
    clean_project.write_file("lpm.lock", &project.read_file("lpm.lock"));
    clean_project.write_file(
        "packages/api/package.json",
        &project.read_file("packages/api/package.json"),
    );
    clean_project.write_file("packages/api/index.js", "console.log('api');\n");

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&clean_project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("production deploy omitting devDependency");
    assert!(
        deploy.status.success(),
        "production deploy must not be blocked by an omitted devDependency approval:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    assert!(
        out.path()
            .join("node_modules/plain-prod/index.js")
            .is_file()
    );
    assert!(!out.path().join("node_modules/dev-tool").exists());
}

#[tokio::test]
async fn deploy_applies_a_patch_owned_by_a_copied_workspace_dependency() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let dep_json = serde_json::json!({
        "name": "tiny-dep",
        "version": "1.0.0",
        "main": "index.js"
    });
    let integrity = publish_custom_package(
        &registry,
        "tiny-dep",
        "1.0.0",
        dep_json,
        &[("index.js", b"module.exports = 'ORIGINAL';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        &format!(
            r#"{{
            "name": "lib",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {{ "tiny-dep": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "tiny-dep@1.0.0": {{
                        "path": "patches/tiny-dep@1.0.0.patch",
                        "originalIntegrity": "{integrity}"
                    }}
                }}
            }}
        }}"#
        ),
    );
    project.write_file(
        "packages/lib/patches/tiny-dep@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'ORIGINAL';\n+module.exports = 'PATCHED_BY_LIB';\n",
    );
    project.write_file(
        "packages/lib/index.js",
        "module.exports = require('tiny-dep');\n",
    );
    project.write_file(
        "packages/api/package.json",
        r#"{"name":"api","version":"1.0.0","main":"index.js","dependencies":{"lib":"workspace:*"}}"#,
    );
    project.write_file("packages/api/index.js", "console.log(require('lib'));\n");

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy api");
    assert!(
        deploy.status.success(),
        "deploy failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    let node_out = std::process::Command::new("node")
        .current_dir(out.path())
        .arg("index.js")
        .output()
        .expect("run deployed api");
    assert!(node_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&node_out.stdout).trim(),
        "PATCHED_BY_LIB"
    );
}

#[tokio::test]
async fn deploy_applies_a_patch_declared_at_the_workspace_root() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let dep_json = serde_json::json!({
        "name": "root-patched-dep",
        "version": "1.0.0",
        "main": "index.js"
    });
    let integrity = publish_custom_package(
        &registry,
        "root-patched-dep",
        "1.0.0",
        dep_json,
        &[("index.js", b"module.exports = 'ORIGINAL';\n")],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {{
                "patchedDependencies": {{
                    "root-patched-dep@1.0.0": {{
                        "path": "patches/root-patched-dep@1.0.0.patch",
                        "originalIntegrity": "{integrity}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/root-patched-dep@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'ORIGINAL';\n+module.exports = 'PATCHED_BY_ROOT';\n",
    );
    project.write_file(
        "packages/api/package.json",
        r#"{"name":"api","version":"1.0.0","main":"index.js","dependencies":{"root-patched-dep":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/api/index.js",
        "console.log(require('root-patched-dep'));\n",
    );

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy api");
    assert!(
        deploy.status.success(),
        "deploy failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    let node_out = std::process::Command::new("node")
        .current_dir(out.path())
        .arg("index.js")
        .output()
        .expect("run deployed api");
    assert!(node_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&node_out.stdout).trim(),
        "PATCHED_BY_ROOT"
    );
}

#[tokio::test]
async fn deploy_copies_registered_patch_files_that_files_leaves_out() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let dep_json = serde_json::json!({
        "name": "files-filtered-dep",
        "version": "1.0.0",
        "main": "index.js"
    });
    let integrity = publish_custom_package(
        &registry,
        "files-filtered-dep",
        "1.0.0",
        dep_json,
        &[("index.js", b"module.exports = 'ORIGINAL';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        &format!(
            r#"{{
            "name": "api",
            "version": "1.0.0",
            "main": "dist/index.js",
            "files": ["dist"],
            "dependencies": {{ "files-filtered-dep": "1.0.0" }},
            "lpm": {{
                "patchedDependencies": {{
                    "files-filtered-dep@1.0.0": {{
                        "path": "patches/files-filtered-dep@1.0.0.patch",
                        "originalIntegrity": "{integrity}"
                    }}
                }}
            }}
        }}"#
        ),
    );
    project.write_file(
        "packages/api/patches/files-filtered-dep@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'ORIGINAL';\n+module.exports = 'PATCHED_WITH_FILES_LIST';\n",
    );
    project.write_file(
        "packages/api/dist/index.js",
        "console.log(require('files-filtered-dep'));\n",
    );

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy api");
    assert!(
        deploy.status.success(),
        "deploy must copy registered patches even when omitted from files:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    assert!(
        out.path()
            .join("patches/files-filtered-dep@1.0.0.patch")
            .is_file()
    );
    let node_out = std::process::Command::new("node")
        .current_dir(out.path())
        .arg("dist/index.js")
        .output()
        .expect("run deployed api");
    assert!(node_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&node_out.stdout).trim(),
        "PATCHED_WITH_FILES_LIST"
    );
}

#[tokio::test]
async fn deploy_refuses_two_different_patches_for_one_package_before_clearing_output() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let dep_json = serde_json::json!({
        "name": "conflict-dep",
        "version": "1.0.0",
        "main": "index.js"
    });
    publish_custom_package(
        &registry,
        "conflict-dep",
        "1.0.0",
        dep_json,
        &[("index.js", b"module.exports = 'ORIGINAL';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{
            "name": "lib",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "conflict-dep": "1.0.0" },
            "lpm": {
                "patchedDependencies": {
                    "conflict-dep@1.0.0": { "path": "patches/conflict-dep@1.0.0.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "packages/lib/patches/conflict-dep@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'ORIGINAL';\n+module.exports = 'FROM_LIB';\n",
    );
    project.write_file("packages/lib/index.js", "module.exports = 1;\n");

    project.write_file(
        "packages/api/package.json",
        r#"{
            "name": "api",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "lib": "workspace:*", "conflict-dep": "1.0.0" },
            "lpm": {
                "patchedDependencies": {
                    "conflict-dep@1.0.0": { "path": "patches/conflict-dep@1.0.0.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "packages/api/patches/conflict-dep@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'ORIGINAL';\n+module.exports = 'FROM_API';\n",
    );
    project.write_file("packages/api/index.js", "module.exports = 2;\n");

    let out = external_output_dir();
    let sentinel = out.path().join("previous-good-deploy.txt");
    std::fs::write(&sentinel, "keep-me").unwrap();

    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy conflicting patches");
    assert!(!deploy.status.success(), "conflicting patches must refuse");
    let stderr = String::from_utf8_lossy(&deploy.stderr);
    assert!(
        stderr.contains("api") && stderr.contains("lib") && stderr.contains("conflict-dep@1.0.0"),
        "refusal must name both owners and selector:\n{stderr}"
    );
    assert!(
        sentinel.is_file(),
        "preflight refusal must happen before --force clears existing output"
    );
}

#[cfg(unix)]
#[test]
fn deploy_succeeds_for_a_member_with_workspace_dependencies_under_umask_002() {
    use std::os::unix::process::CommandExt as _;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"a","version":"1.0.0","main":"index.js"}"#,
    );
    project.write_file("packages/a/index.js", "module.exports = 'a';\n");
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0","main":"index.js","dependencies":{"a":"workspace:*"}}"#,
    );
    project.write_file("packages/b/index.js", "console.log(require('a'));\n");

    let out = external_output_dir();
    let target_dir = out.path().join("out-umask");
    let mut cmd = support::lpm_spawnable(&project);
    cmd.args(["deploy", target_dir.to_str().unwrap(), "--filter", "b"]);
    // SAFETY: `umask` is async-signal-safe and mutates only the child process.
    unsafe {
        cmd.pre_exec(|| {
            libc::umask(0o002);
            Ok(())
        });
    }
    let output = cmd.output().expect("deploy under umask 002");
    assert!(
        output.status.success(),
        "deploy with workspace dependencies must succeed under umask 002:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn failed_deploy_removes_the_output_it_created() {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        r#"{"name":"api","version":"1.0.0","dependencies":{"nonexistent-pkg-for-cleanup":"1.0.0"}}"#,
    );
    project.write_file("packages/api/index.js", "console.log('hi');\n");

    let parent = external_output_dir();
    let created_out = parent.path().join("fresh-output");
    assert!(!created_out.exists());

    let deploy = support::lpm_with_registry(&project, "http://127.0.0.1:1")
        .args(["deploy", created_out.to_str().unwrap(), "--filter", "api"])
        .output()
        .expect("run failing deploy");
    assert!(!deploy.status.success(), "deploy must fail");
    assert!(
        !created_out.exists(),
        "failed deploy must remove the output directory it created"
    );
}

#[test]
fn failed_deploy_into_an_existing_empty_folder_leaves_it_empty() {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        r#"{"name":"api","version":"1.0.0","dependencies":{"nonexistent-pkg-for-cleanup":"1.0.0"}}"#,
    );
    project.write_file("packages/api/index.js", "console.log('hi');\n");

    let existing_empty = external_output_dir();
    let deploy = support::lpm_with_registry(&project, "http://127.0.0.1:1")
        .args([
            "deploy",
            existing_empty.path().to_str().unwrap(),
            "--filter",
            "api",
        ])
        .output()
        .expect("run failing deploy into existing empty dir");
    assert!(!deploy.status.success(), "deploy must fail");
    assert!(
        existing_empty.path().is_dir(),
        "existing empty output directory must remain"
    );
    assert_eq!(
        std::fs::read_dir(existing_empty.path()).unwrap().count(),
        0,
        "failed deploy into an existing empty folder must leave it empty"
    );
}

#[test]
fn deploy_refuses_a_target_whose_main_is_raw_typescript() {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        r#"{"name":"@acme/api","version":"1.0.0","main":"src/index.ts"}"#,
    );
    project.write_file("packages/api/src/index.ts", "export const x: number = 1;\n");

    let out = external_output_dir();
    let deploy = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "@acme/api",
        ])
        .output()
        .expect("deploy target with raw ts main");
    assert!(
        !deploy.status.success(),
        "deploy must refuse raw .ts main on target"
    );
    let stderr = String::from_utf8_lossy(&deploy.stderr);
    assert!(
        stderr.contains("src/index.ts") && stderr.contains("allowTsExports"),
        "expected raw TS entrypoint refusal mentioning allowTsExports, got:\n{stderr}"
    );

    // Opting in via lpm.allowTsExports allows main, but raw .ts bin still refuses.
    project.write_file(
        "packages/api/package.json",
        r#"{"name":"@acme/api","version":"1.0.0","main":"src/index.ts","bin":{"acme":"src/cli.ts"},"lpm":{"allowTsExports":true}}"#,
    );
    project.write_file(
        "packages/api/src/cli.ts",
        "#!/usr/bin/env node\nconsole.log(1);\n",
    );
    let deploy_bin = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "@acme/api",
            "--dry-run",
        ])
        .output()
        .expect("deploy target with raw ts bin");
    assert!(
        !deploy_bin.status.success(),
        "raw .ts bin must not be bypassed by lpm.allowTsExports"
    );
}

#[test]
fn deploy_follows_a_relative_workspace_path_dependency() {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"core","version":"1.0.0","main":"index.js"}"#,
    );
    project.write_file("packages/core/index.js", "module.exports = 'FROM_CORE';\n");
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","main":"index.js","dependencies":{"core":"workspace:../core"}}"#,
    );
    project.write_file("packages/web/index.js", "console.log(require('core'));\n");

    let out = external_output_dir();
    let deploy = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "web",
            "--force",
        ])
        .output()
        .expect("deploy member with relative workspace path dep");
    assert!(
        deploy.status.success(),
        "deploy with relative workspace: path must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    let node_out = std::process::Command::new("node")
        .current_dir(out.path())
        .arg("index.js")
        .output()
        .expect("run deployed web");
    assert!(node_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&node_out.stdout).trim(),
        "FROM_CORE"
    );
}

#[test]
fn deploy_by_path_copies_only_the_selected_same_named_members_dependencies() {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/core/package.json",
        r#"{"name":"demo","version":"1.0.0","main":"index.js"}"#,
    );
    project.write_file("packages/core/index.js", "console.log('core');\n");
    project.write_file(
        "packages/other/package.json",
        r#"{"name":"demo","version":"1.0.0","main":"index.js","dependencies":{"web":"workspace:*"}}"#,
    );
    project.write_file("packages/other/index.js", "console.log('other');\n");
    project.write_file(
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","main":"index.js"}"#,
    );
    project.write_file("packages/web/index.js", "module.exports = 'web';\n");
    project.write_file("packages/web/unique.txt", "from-web\n");

    let out = external_output_dir();
    let deploy = lpm(&project)
        .args([
            "--json",
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "./packages/core",
            "--force",
        ])
        .output()
        .expect("deploy selected same-named member by path");
    assert!(
        deploy.status.success(),
        "deploy by path must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    let summary: serde_json::Value = serde_json::from_slice(&deploy.stdout).unwrap();
    assert_eq!(summary["workspace_copy_stats"]["members_copied"], 0);
    assert!(
        !out.path()
            .join(".lpm/deploy-workspace/provider-000000")
            .exists(),
        "must not copy another same-named member's dependencies"
    );
}

#[tokio::test]
async fn deploy_member_patch_overrides_workspace_root_patch_for_same_package() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let pkg_json = serde_json::json!({
        "name": "override-lib",
        "version": "1.0.0",
        "main": "index.js"
    });
    let sri = publish_custom_package(
        &registry,
        "override-lib",
        "1.0.0",
        pkg_json,
        &[("index.js", b"module.exports = 'original';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {
                "patchedDependencies": {
                    "override-lib@^1.0.0": { "path": "patches/root-override.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "patches/root-override.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'root-patch';\n",
    );
    project.write_file(
        "packages/api/package.json",
        &format!(
            r#"{{
                "name": "api",
                "version": "1.0.0",
                "dependencies": {{ "override-lib": "1.0.0" }},
                "lpm": {{
                    "patchedDependencies": {{
                        "override-lib@1.0.0": {{
                            "path": "patches/member-override.patch",
                            "originalIntegrity": "{sri}"
                        }}
                    }}
                }}
            }}"#
        ),
    );
    project.write_file(
        "packages/api/patches/member-override.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'member-patch';\n",
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");
    project.write_file(
        "packages/other/package.json",
        r#"{"name":"other","version":"1.0.0","dependencies":{"override-lib":"1.0.0"}}"#,
    );
    project.write_file("packages/other/index.js", "console.log('other');\n");

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy with member overriding root patch");
    assert!(
        deploy.status.success(),
        "deploy must apply member override over root patch:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(out.path().join("node_modules/override-lib/index.js")).unwrap(),
        "module.exports = 'member-patch';\n"
    );
}

#[test]
fn deploy_refuses_relative_workspace_path_pointing_to_member_subdirectory() {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/ui/package.json",
        r#"{"name":"ui","version":"1.0.0","main":"index.js"}"#,
    );
    project.write_file("packages/ui/index.js", "module.exports = 'ui';\n");
    project.write_file("packages/ui/sub/helper.js", "module.exports = 'sub';\n");
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"ui":"workspace:../ui/sub"}}"#,
    );
    project.write_file("packages/app/index.js", "console.log('app');\n");

    let out = external_output_dir();
    let deploy = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "app",
            "--force",
        ])
        .output()
        .expect("deploy with relative subdirectory workspace path");
    assert!(
        !deploy.status.success(),
        "deploy must reject relative workspace path pointing inside a member subdirectory"
    );
}

#[test]
fn deploy_allows_same_named_member_depending_on_sibling_by_relative_path() {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/new/package.json",
        r#"{"name":"common","version":"2.0.0","main":"index.js"}"#,
    );
    project.write_file("packages/new/index.js", "module.exports = 'new';\n");
    project.write_file(
        "packages/old/package.json",
        r#"{"name":"common","version":"1.0.0","main":"index.js","dependencies":{"common":"workspace:../new"}}"#,
    );
    project.write_file("packages/old/index.js", "module.exports = 'old';\n");

    let out = external_output_dir();
    let deploy = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "./packages/old",
            "--force",
        ])
        .output()
        .expect("deploy same-named member depending on sibling");
    assert!(
        deploy.status.success(),
        "same-named member depending on a different sibling path must not be treated as a self-dependency:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(out.path().join("node_modules/common/index.js")).unwrap(),
        "module.exports = 'new';\n"
    );
}

#[tokio::test]
async fn deploy_with_trust_manifest_hash_from_sibling_validates_filtered_target_with_pruned_dev_approval()
 {
    let registry = support::mock_registry::MockRegistry::start().await;
    let prod_json = serde_json::json!({
        "name": "ci-prod-script",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "postinstall": "node -e \"require('fs').writeFileSync('prod-ran.txt', 'ok')\""
        }
    });
    let dev_json = serde_json::json!({
        "name": "ci-dev-script",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "postinstall": "node -e \"require('fs').writeFileSync('dev-ran.txt', 'dev')\""
        }
    });
    publish_custom_package(
        &registry,
        "ci-prod-script",
        "1.0.0",
        prod_json,
        &[("index.js", b"module.exports = 'prod';\n")],
    )
    .await;
    publish_custom_package(
        &registry,
        "ci-dev-script",
        "1.0.0",
        dev_json,
        &[("index.js", b"module.exports = 'dev';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": { "ci-prod-script": "1.0.0" },
            "devDependencies": { "ci-dev-script": "1.0.0" },
            "lpm": { "scriptPolicy": "deny" }
        }"#,
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");
    project.write_file(
        "packages/other/package.json",
        r#"{"name":"other","version":"1.0.0"}"#,
    );

    assert!(
        support::lpm_with_registry(&project, &registry.url())
            .args(["install"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let api_dir = project.path().join("packages/api");
    support::write_signed_unlock_for(&project, &api_dir, &["trust-bulk-approve"]);
    for pkg_name in ["ci-prod-script", "ci-dev-script"] {
        let approve = lpm(&project)
            .current_dir(&api_dir)
            .args(["approve-scripts", pkg_name, "--yes"])
            .output()
            .unwrap();
        assert!(
            approve.status.success(),
            "approve-scripts {pkg_name} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&approve.stdout),
            String::from_utf8_lossy(&approve.stderr),
        );
    }

    let hash_out = lpm(&project)
        .current_dir(&api_dir)
        .args(["--json", "approve-scripts", "--sync-committed", "--dry-run"])
        .output()
        .expect("compute api manifest hash");
    assert!(
        hash_out.status.success(),
        "sync-committed --dry-run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&hash_out.stdout),
        String::from_utf8_lossy(&hash_out.stderr),
    );
    let hash_json: serde_json::Value = serde_json::from_slice(&hash_out.stdout).unwrap();
    let api_hash = hash_json["manifest_hash"]
        .as_str()
        .expect("manifest_hash string")
        .to_string();

    // Clean CI machine with no local approvals; invoke deploy from sibling directory `packages/other`.
    let ci_project = TempProject::empty(&project.read_file("package.json"));
    ci_project.write_file("lpm.lock", &project.read_file("lpm.lock"));
    ci_project.write_file(
        "packages/api/package.json",
        &project.read_file("packages/api/package.json"),
    );
    ci_project.write_file("packages/api/index.js", "console.log('api');\n");
    ci_project.write_file(
        "packages/other/package.json",
        &project.read_file("packages/other/package.json"),
    );

    let out_ci = external_output_dir();
    let deploy_ci = support::lpm_with_registry(&ci_project, &registry.url())
        .current_dir(ci_project.path().join("packages/other"))
        .args([
            "deploy",
            out_ci.path().to_str().unwrap(),
            "--filter",
            "api",
            "--trust-committed-approvals",
            "--trust-manifest-hash",
            &api_hash,
            "--force",
        ])
        .output()
        .expect("deploy from sibling dir with target manifest hash");
    assert!(
        deploy_ci.status.success(),
        "deploy with target manifest hash from sibling dir must succeed even after pruning dev approvals:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy_ci.stdout),
        String::from_utf8_lossy(&deploy_ci.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(
            out_ci
                .path()
                .join("node_modules/ci-prod-script/prod-ran.txt")
        )
        .unwrap_or_default(),
        "ok"
    );
    let deployed_pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out_ci.path().join("package.json")).unwrap())
            .unwrap();
    assert!(
        deployed_pkg["lpm"]["trustedDependencies"]
            .get("ci-dev-script@1.0.0")
            .is_none(),
        "omitted dev approval must be pruned from deployed package.json: {deployed_pkg}"
    );
    assert!(
        deployed_pkg["lpm"]["trustedDependencies"]
            .get("ci-prod-script@1.0.0")
            .is_some(),
        "production approval must remain in deployed package.json: {deployed_pkg}"
    );
}

#[tokio::test]
async fn deploy_root_patch_does_not_overwrite_unrelated_member_file_under_patches() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let pkg_json = serde_json::json!({
        "name": "collision-lib",
        "version": "1.0.0",
        "main": "index.js"
    });
    let sri = publish_custom_package(
        &registry,
        "collision-lib",
        "1.0.0",
        pkg_json,
        &[("index.js", b"module.exports = 'base';\n")],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {{
                "patchedDependencies": {{
                    "collision-lib@1.0.0": {{
                        "path": "patches/shared.patch",
                        "originalIntegrity": "{sri}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/shared.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'base';\n+module.exports = 'from-root';\n",
    );
    project.write_file(
        "packages/api/package.json",
        r#"{
            "name": "api",
            "version": "1.0.0",
            "files": ["index.js", "patches"],
            "dependencies": { "collision-lib": "1.0.0" }
        }"#,
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");
    project.write_file(
        "packages/api/patches/shared.patch",
        "member-owned-content\n",
    );

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy with colliding patch filename");
    assert!(
        deploy.status.success(),
        "deploy must succeed without clobbering member file:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(out.path().join("patches/shared.patch")).unwrap(),
        "member-owned-content\n",
        "member's own file under patches/ must not be overwritten by merged root patch"
    );
    assert_eq!(
        std::fs::read_to_string(out.path().join("node_modules/collision-lib/index.js")).unwrap(),
        "module.exports = 'from-root';\n"
    );
}

#[tokio::test]
async fn deploy_preserves_workspace_ignored_built_dependencies_when_pruning_dev_approval() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let prod_json = serde_json::json!({
        "name": "ignored-script-dep",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "postinstall": "node -e \"require('fs').writeFileSync('ignored-ran.txt', 'ran')\""
        }
    });
    let dev_json = serde_json::json!({
        "name": "dev-only-script-dep",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "postinstall": "node -e \"require('fs').writeFileSync('dev-ran.txt', 'ran')\""
        }
    });
    publish_custom_package(
        &registry,
        "ignored-script-dep",
        "1.0.0",
        prod_json,
        &[("index.js", b"module.exports = 'prod';\n")],
    )
    .await;
    publish_custom_package(
        &registry,
        "dev-only-script-dep",
        "1.0.0",
        dev_json,
        &[("index.js", b"module.exports = 'dev';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "pnpm-workspace.yaml",
        "packages:\n  - 'packages/*'\nignoredBuiltDependencies:\n  - ignored-script-dep\n",
    );
    project.write_file(
        "packages/api/package.json",
        r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": { "ignored-script-dep": "1.0.0" },
            "devDependencies": { "dev-only-script-dep": "1.0.0" }
        }"#,
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");

    let api_dir = project.path().join("packages/api");
    support::write_signed_unlock_for(&project, &api_dir, &["trust-bulk-approve", "scripts-allow"]);
    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );
    let approve = lpm(&project)
        .current_dir(&api_dir)
        .args(["approve-scripts", "dev-only-script-dep", "--yes"])
        .output()
        .unwrap();
    assert!(
        approve.status.success(),
        "approve-scripts failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&approve.stdout),
        String::from_utf8_lossy(&approve.stderr),
    );
    let mut api_pkg: serde_json::Value =
        serde_json::from_str(&project.read_file("packages/api/package.json")).unwrap();
    api_pkg["lpm"]["scriptPolicy"] = serde_json::json!("allow");
    project.write_file(
        "packages/api/package.json",
        &serde_json::to_string_pretty(&api_pkg).unwrap(),
    );

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy with workspace ignoredBuiltDependencies and pruned dev approval");
    assert!(
        deploy.status.success(),
        "deploy failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    assert!(
        !out.path()
            .join("node_modules/ignored-script-dep/ignored-ran.txt")
            .exists(),
        "pnpm-workspace.yaml ignoredBuiltDependencies must still block scripts during deploy even after pruning dev approvals"
    );
}

#[tokio::test]
async fn deploy_preserves_workspace_root_trusted_manifest_hash_when_workspaces_lists_dot() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let prod_json = serde_json::json!({
        "name": "dot-ws-script",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": {
            "postinstall": "node -e \"require('fs').writeFileSync('dot-ran.txt', 'ok')\""
        }
    });
    publish_custom_package(
        &registry,
        "dot-ws-script",
        "1.0.0",
        prod_json,
        &[("index.js", b"module.exports = 'ok';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":[".","packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        r#"{"name":"api","version":"1.0.0","dependencies":{"dot-ws-script":"1.0.0"}}"#,
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");

    assert!(
        support::lpm_with_registry(&project, &registry.url())
            .args(["install"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let api_dir = project.path().join("packages/api");
    support::write_signed_unlock_for(&project, &api_dir, &["trust-bulk-approve"]);
    assert!(
        lpm(&project)
            .current_dir(&api_dir)
            .args(["approve-scripts", "dot-ws-script", "--yes"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let hash_out = lpm(&project)
        .args(["--json", "approve-scripts", "--sync-committed", "--dry-run"])
        .output()
        .expect("compute workspace manifest hash");
    assert!(
        hash_out.status.success(),
        "sync-committed --dry-run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&hash_out.stdout),
        String::from_utf8_lossy(&hash_out.stderr),
    );
    let hash_json: serde_json::Value = serde_json::from_slice(&hash_out.stdout).unwrap();
    let ws_hash = hash_json["manifest_hash"]
        .as_str()
        .expect("workspace manifest_hash")
        .to_string();

    let ci_project = TempProject::empty(&project.read_file("package.json"));
    ci_project.write_file("lpm.lock", &project.read_file("lpm.lock"));
    ci_project.write_file(
        "packages/api/package.json",
        &project.read_file("packages/api/package.json"),
    );
    ci_project.write_file("packages/api/index.js", "console.log('api');\n");

    let out_ci = external_output_dir();
    let deploy_ci = support::lpm_with_registry(&ci_project, &registry.url())
        .args([
            "deploy",
            out_ci.path().to_str().unwrap(),
            "--filter",
            "api",
            "--trust-committed-approvals",
            "--trust-manifest-hash",
            &ws_hash,
            "--force",
        ])
        .output()
        .expect("deploy with workspace manifest hash when workspaces lists dot");
    assert!(
        deploy_ci.status.success(),
        "deploy must match workspace manifest hash when workspaces includes '.':\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy_ci.stdout),
        String::from_utf8_lossy(&deploy_ci.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(out_ci.path().join("node_modules/dot-ws-script/dot-ran.txt"))
            .unwrap_or_default(),
        "ok"
    );
}

#[tokio::test]
async fn deploy_root_exact_patch_beats_member_range_patch_matching_workspace_install() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let pkg_100 = serde_json::json!({
        "name": "prec-lib",
        "version": "1.0.0",
        "main": "index.js"
    });
    let pkg_110 = serde_json::json!({
        "name": "prec-lib",
        "version": "1.1.0",
        "main": "index.js"
    });
    let tgz_100 = support::mock_registry::make_tarball_from_pkg_json(
        pkg_100.clone(),
        &[("index.js", b"module.exports = 'original';\n")],
    );
    let tgz_110 = support::mock_registry::make_tarball_from_pkg_json(
        pkg_110.clone(),
        &[("index.js", b"module.exports = 'original';\n")],
    );
    let sri_100 = lpm_store::compute_sri_hash(&tgz_100);
    let sri_110 = lpm_store::compute_sri_hash(&tgz_110);
    let mut v100 = pkg_100;
    v100["dist"] = serde_json::json!({
        "tarball": format!("{}{}", registry.url(), support::mock_registry::MockRegistry::tarball_path("prec-lib", "1.0.0")),
        "integrity": sri_100,
    });
    let mut v110 = pkg_110;
    v110["dist"] = serde_json::json!({
        "tarball": format!("{}{}", registry.url(), support::mock_registry::MockRegistry::tarball_path("prec-lib", "1.1.0")),
        "integrity": sri_110,
    });
    registry
        .with_package_metadata_and_tarballs(
            "prec-lib",
            serde_json::json!({
                "name": "prec-lib",
                "dist-tags": { "latest": "1.1.0" },
                "versions": { "1.0.0": v100, "1.1.0": v110 },
            }),
            &[("1.0.0", tgz_100), ("1.1.0", tgz_110)],
        )
        .await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {{
                "patchedDependencies": {{
                    "prec-lib@1.0.0": {{
                        "path": "patches/root-exact.patch",
                        "originalIntegrity": "{sri_100}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/root-exact.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'root-exact';\n",
    );
    project.write_file(
        "packages/api/package.json",
        r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": {
                "prec-lib": "1.0.0",
                "prec-newer": "npm:prec-lib@1.1.0"
            },
            "lpm": {
                "patchedDependencies": {
                    "prec-lib@^1.0.0": { "path": "patches/member-range.patch" }
                }
            }
        }"#,
    );
    project.write_file(
        "packages/api/patches/member-range.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'original';\n+module.exports = 'member-range';\n",
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(
            project
                .path()
                .join("packages/api/node_modules/prec-lib/index.js")
        )
        .unwrap(),
        "module.exports = 'root-exact';\n"
    );

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy with root exact patch and member range patch");
    assert!(
        deploy.status.success(),
        "deploy failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(out.path().join("node_modules/prec-lib/index.js")).unwrap(),
        "module.exports = 'root-exact';\n",
        "root exact patch must beat member range patch in deploy just like workspace install"
    );
    assert_eq!(
        std::fs::read_to_string(out.path().join("node_modules/prec-newer/index.js")).unwrap(),
        "module.exports = 'member-range';\n"
    );
}

#[tokio::test]
async fn deploy_omits_optional_peer_patch_and_dev_only_ambient_peer_patch() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let opt_peer_sri = publish_custom_package(
        &registry,
        "opt-peer-lib",
        "1.0.0",
        serde_json::json!({"name":"opt-peer-lib","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 'opt';\n")],
    )
    .await;
    let dev_peer_sri = publish_custom_package(
        &registry,
        "dev-peer-lib",
        "1.0.0",
        serde_json::json!({"name":"dev-peer-lib","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 'dev-peer';\n")],
    )
    .await;
    publish_custom_package(
        &registry,
        "dev-plugin-lib",
        "1.0.0",
        serde_json::json!({
            "name": "dev-plugin-lib",
            "version": "1.0.0",
            "main": "index.js",
            "peerDependencies": { "dev-peer-lib": "1.0.0" }
        }),
        &[("index.js", b"module.exports = 'plugin';\n")],
    )
    .await;
    publish_custom_package(
        &registry,
        "prod-plain-lib",
        "1.0.0",
        serde_json::json!({"name":"prod-plain-lib","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 'prod';\n")],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {{
                "patchedDependencies": {{
                    "opt-peer-lib@1.0.0": {{
                        "path": "patches/opt-peer.patch",
                        "originalIntegrity": "{opt_peer_sri}"
                    }},
                    "dev-peer-lib@1.0.0": {{
                        "path": "patches/dev-peer.patch",
                        "originalIntegrity": "{dev_peer_sri}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/opt-peer.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'opt';\n+module.exports = 'opt-patched';\n",
    );
    project.write_file(
        "patches/dev-peer.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'dev-peer';\n+module.exports = 'dev-peer-patched';\n",
    );
    project.write_file(
        "packages/api/package.json",
        r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": { "prod-plain-lib": "1.0.0" },
            "devDependencies": { "dev-plugin-lib": "1.0.0" },
            "peerDependencies": { "opt-peer-lib": "1.0.0" },
            "peerDependenciesMeta": { "opt-peer-lib": { "optional": true } }
        }"#,
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");
    project.write_file(
        "packages/other/package.json",
        r#"{"name":"other","version":"1.0.0","dependencies":{"opt-peer-lib":"1.0.0"}}"#,
    );
    project.write_file("packages/other/index.js", "console.log('other');\n");

    let install = support::lpm_with_registry(&project, &registry.url())
        .args(["install"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy omitting optional peer and dev-only ambient peer patches");
    assert!(
        deploy.status.success(),
        "deploy must not pull optional peer or dev-only ambient peer patches into production deploy:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    let deployed_pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.path().join("package.json")).unwrap())
            .unwrap();
    assert!(
        deployed_pkg["lpm"]["patchedDependencies"].is_null(),
        "unused optional-peer and dev-only ambient-peer patches must not appear in deployed manifest: {deployed_pkg}"
    );
}

#[tokio::test]
async fn deploy_without_lockfile_applies_transitive_root_patch_and_prunes_unused_root_patch() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let leaf_sri = publish_custom_package(
        &registry,
        "trans-leaf",
        "1.0.0",
        serde_json::json!({"name":"trans-leaf","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 'leaf-orig';\n")],
    )
    .await;
    publish_custom_package(
        &registry,
        "trans-parent",
        "1.0.0",
        serde_json::json!({
            "name": "trans-parent",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "trans-leaf": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('trans-leaf');\n")],
    )
    .await;
    let other_sri = publish_custom_package(
        &registry,
        "sibling-only-lib",
        "1.0.0",
        serde_json::json!({"name":"sibling-only-lib","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 'sibling';\n")],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {{
                "patchedDependencies": {{
                    "trans-leaf@1.0.0": {{
                        "path": "patches/trans-leaf.patch",
                        "originalIntegrity": "{leaf_sri}"
                    }},
                    "sibling-only-lib@1.0.0": {{
                        "path": "patches/sibling-only.patch",
                        "originalIntegrity": "{other_sri}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/trans-leaf.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'leaf-orig';\n+module.exports = 'leaf-patched';\n",
    );
    project.write_file(
        "patches/sibling-only.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'sibling';\n+module.exports = 'sibling-patched';\n",
    );
    project.write_file(
        "packages/api/package.json",
        r#"{"name":"api","version":"1.0.0","dependencies":{"trans-parent":"1.0.0"}}"#,
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");
    project.write_file(
        "packages/other/package.json",
        r#"{"name":"other","version":"1.0.0","dependencies":{"sibling-only-lib":"1.0.0"}}"#,
    );
    project.write_file("packages/other/index.js", "console.log('other');\n");

    // Deliberately deploy without a workspace lpm.lock.
    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("lockfile-less deploy with transitive and sibling root patches");
    assert!(
        deploy.status.success(),
        "lockfile-less deploy must apply transitive root patch and ignore unused sibling root patch:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    let node_check = std::process::Command::new("node")
        .current_dir(out.path())
        .args(["-e", "process.stdout.write(require('trans-parent'))"])
        .output()
        .expect("run node in lockfile-less deploy output");
    assert!(node_check.status.success());
    assert_eq!(
        String::from_utf8_lossy(&node_check.stdout),
        "leaf-patched",
        "transitive root patch must be applied in lockfile-less deploy"
    );
    let deployed_pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.path().join("package.json")).unwrap())
            .unwrap();
    assert!(
        deployed_pkg["lpm"]["patchedDependencies"]
            .get("trans-leaf@1.0.0")
            .is_some(),
        "applied transitive root patch must remain in deployed package.json: {deployed_pkg}"
    );
    assert!(
        deployed_pkg["lpm"]["patchedDependencies"]
            .get("sibling-only-lib@1.0.0")
            .is_none(),
        "unused sibling root patch must be pruned from deployed package.json: {deployed_pkg}"
    );
    assert!(
        !out.path().join("patches/sibling-only.patch").exists(),
        "unused sibling root patch file must be removed from deployed output"
    );

    // `lpm ci` in the deployed output must succeed (lockfile patches_fingerprint
    // and patch state must match the pruned package.json).
    let ci = support::lpm_with_registry(&project, &registry.url())
        .current_dir(out.path())
        .args(["ci"])
        .output()
        .expect("lpm ci inside lockfile-less deploy output");
    assert!(
        ci.status.success(),
        "lpm ci inside deployed output must succeed after pruning speculative root patches:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
}

#[tokio::test]
async fn deploy_pruning_dev_approval_preserves_source_member_signed_workstation_approvals() {
    let registry = support::mock_registry::MockRegistry::start().await;
    publish_custom_package(
        &registry,
        "keep-prod-script",
        "1.0.0",
        serde_json::json!({
            "name": "keep-prod-script",
            "version": "1.0.0",
            "main": "index.js",
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('prod-ran.txt', 'ok')\""
            }
        }),
        &[("index.js", b"module.exports = 'prod';\n")],
    )
    .await;
    publish_custom_package(
        &registry,
        "keep-dev-script",
        "1.0.0",
        serde_json::json!({
            "name": "keep-dev-script",
            "version": "1.0.0",
            "main": "index.js",
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('dev-ran.txt', 'ok')\""
            }
        }),
        &[("index.js", b"module.exports = 'dev';\n")],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/api/package.json",
        r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": { "keep-prod-script": "1.0.0" },
            "devDependencies": { "keep-dev-script": "1.0.0" }
        }"#,
    );
    project.write_file("packages/api/index.js", "console.log('api');\n");

    let api_dir = project.path().join("packages/api");
    assert!(
        support::lpm_with_registry(&project, &registry.url())
            .args(["install"])
            .output()
            .unwrap()
            .status
            .success()
    );
    support::write_signed_unlock_for(&project, &api_dir, &["trust-bulk-approve"]);
    for pkg in ["keep-prod-script", "keep-dev-script"] {
        let approve = lpm(&project)
            .current_dir(&api_dir)
            .args(["approve-scripts", pkg, "--yes"])
            .output()
            .unwrap();
        assert!(
            approve.status.success(),
            "approve-scripts {pkg} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&approve.stdout),
            String::from_utf8_lossy(&approve.stderr),
        );
    }

    // Remove active unlocks so deploy runs purely against saved signed approvals.
    let unlocks_dir = project.home().join(".lpm/security/unlocks");
    if unlocks_dir.exists() {
        std::fs::remove_dir_all(&unlocks_dir).unwrap();
        std::fs::create_dir_all(&unlocks_dir).unwrap();
    }

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("deploy with saved signed approvals and no active unlock");
    assert!(
        deploy.status.success(),
        "deploy must succeed with saved signed approvals:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(
            out.path()
                .join("node_modules/keep-prod-script/prod-ran.txt")
        )
        .unwrap_or_default(),
        "ok"
    );
    let trust_snapshot_raw =
        std::fs::read_to_string(out.path().join(".lpm/trust-snapshot.json")).unwrap_or_default();
    assert!(
        trust_snapshot_raw.contains("keep-prod-script")
            && !trust_snapshot_raw.contains("keep-dev-script"),
        "deploy output trust-snapshot.json must omit stripped dev approvals: {trust_snapshot_raw}"
    );

    // Subsequent `lpm install --force` in the source member (still with no active unlock)
    // must still succeed because deploy did not overwrite the saved approval state.
    let reinstall = support::lpm_with_registry(&project, &registry.url())
        .current_dir(&api_dir)
        .args(["install", "--force"])
        .output()
        .expect("reinstall in source member after deploy");
    assert!(
        reinstall.status.success(),
        "deploy must not overwrite or erase the source member's saved signed approvals:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&reinstall.stdout),
        String::from_utf8_lossy(&reinstall.stderr),
    );
}

#[tokio::test]
async fn deploy_without_lockfile_succeeds_for_dependency_free_member_with_root_patches() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let sri = publish_custom_package(
        &registry,
        "unrelated-lib",
        "1.0.0",
        serde_json::json!({"name":"unrelated-lib","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 'orig';\n")],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {{
                "patchedDependencies": {{
                    "unrelated-lib@1.0.0": {{
                        "path": "patches/unrelated-lib.patch",
                        "originalIntegrity": "{sri}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/unrelated-lib.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'patched';\n",
    );
    project.write_file(
        "packages/empty-app/package.json",
        r#"{"name":"empty-app","version":"1.0.0","devDependencies":{"unrelated-lib":"1.0.0"}}"#,
    );
    project.write_file("packages/empty-app/index.js", "console.log('empty');\n");

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "empty-app",
            "--force",
        ])
        .output()
        .expect("lockfile-less deploy of dependency-free member with root patches");
    assert!(
        deploy.status.success(),
        "lockfile-less deploy of a dependency-free member must succeed when root has unrelated patches:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );
    let deployed_pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.path().join("package.json")).unwrap())
            .unwrap();
    assert!(
        deployed_pkg["lpm"]["patchedDependencies"].is_null(),
        "unused root patches must be pruned from dependency-free deploy output: {deployed_pkg}"
    );
    assert!(
        !out.path().join("patches/unrelated-lib.patch").exists(),
        "unused root patch file must be removed from dependency-free deploy output"
    );
}

#[test]
fn deploy_dry_run_and_force_reject_relative_self_dependency_before_clearing_output() {
    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"self-alias":"workspace:."}}"#,
    );
    project.write_file("packages/app/index.js", "console.log('app');\n");

    let out = external_output_dir();
    std::fs::write(out.path().join("keep.txt"), "existing-output").unwrap();

    let dry_run = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "app",
            "--dry-run",
            "--force",
        ])
        .output()
        .expect("deploy --dry-run self dependency");
    assert!(
        !dry_run.status.success(),
        "deploy --dry-run must reject relative workspace self-dependency"
    );

    let deploy = lpm(&project)
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "app",
            "--force",
        ])
        .output()
        .expect("deploy --force self dependency");
    assert!(
        !deploy.status.success(),
        "deploy --force must reject relative workspace self-dependency"
    );
    assert_eq!(
        std::fs::read_to_string(out.path().join("keep.txt")).unwrap(),
        "existing-output",
        "deploy --force must not clear existing output before refusing a workspace self-dependency"
    );
}

#[tokio::test]
async fn deploy_without_lockfile_keeps_member_override_on_transitive_prod_dep_and_prunes_provider_dev_patch()
 {
    let registry = support::mock_registry::MockRegistry::start().await;
    let leaf_sri = publish_custom_package(
        &registry,
        "shared-leaf",
        "1.0.0",
        serde_json::json!({"name":"shared-leaf","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 'orig-leaf';\n")],
    )
    .await;
    let prov_dev_sri = publish_custom_package(
        &registry,
        "prov-dev-only",
        "1.0.0",
        serde_json::json!({"name":"prov-dev-only","version":"1.0.0","main":"index.js"}),
        &[("index.js", b"module.exports = 'orig-dev';\n")],
    )
    .await;
    publish_custom_package(
        &registry,
        "prod-parent",
        "1.0.0",
        serde_json::json!({
            "name": "prod-parent",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": { "shared-leaf": "1.0.0" }
        }),
        &[("index.js", b"module.exports = require('shared-leaf');\n")],
    )
    .await;

    let project = TempProject::empty(&format!(
        r#"{{
            "name": "root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": {{
                "patchedDependencies": {{
                    "shared-leaf@1.0.0": {{
                        "path": "patches/root-leaf.patch",
                        "originalIntegrity": "{leaf_sri}"
                    }}
                }}
            }}
        }}"#
    ));
    project.write_file(
        "patches/root-leaf.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig-leaf';\n+module.exports = 'root-patched';\n",
    );
    project.write_file(
        "packages/api/package.json",
        &format!(
            r#"{{
                "name": "api",
                "version": "1.0.0",
                "scripts": {{ "check": "node index.js" }},
                "dependencies": {{
                    "prod-parent": "1.0.0",
                    "prov": "workspace:*"
                }},
                "devDependencies": {{
                    "shared-leaf": "1.0.0"
                }},
                "lpm": {{
                    "patchedDependencies": {{
                        "shared-leaf@1.0.0": {{
                            "path": "patches/member-leaf.patch",
                            "originalIntegrity": "{leaf_sri}"
                        }}
                    }}
                }}
            }}"#
        ),
    );
    project.write_file(
        "packages/api/patches/member-leaf.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig-leaf';\n+module.exports = 'member-patched';\n",
    );
    project.write_file(
        "packages/api/index.js",
        "process.stdout.write(require('prod-parent'));\n",
    );
    project.write_file(
        "packages/prov/package.json",
        &format!(
            r#"{{
                "name": "prov",
                "version": "1.0.0",
                "main": "index.js",
                "devDependencies": {{ "prov-dev-only": "1.0.0" }},
                "lpm": {{
                    "patchedDependencies": {{
                        "prov-dev-only@1.0.0": {{
                            "path": "patches/prov-dev.patch",
                            "originalIntegrity": "{prov_dev_sri}"
                        }}
                    }}
                }}
            }}"#
        ),
    );
    project.write_file(
        "packages/prov/patches/prov-dev.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig-dev';\n+module.exports = 'prov-dev-patched';\n",
    );
    project.write_file("packages/prov/index.js", "module.exports = 'prov';\n");

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("lockfile-less deploy with member override and provider dev patch");
    assert!(
        deploy.status.success(),
        "lockfile-less deploy must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );

    let run = support::lpm_with_registry(&project, &registry.url())
        .current_dir(out.path())
        .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
        .args(["run", "check"])
        .output()
        .expect("lpm run check with LPM_VERIFY_DEPS_BEFORE_RUN=error");
    assert!(
        run.status.success(),
        "LPM_VERIFY_DEPS_BEFORE_RUN=error lpm run must succeed immediately after lockfile-less deploy:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("member-patched"),
        "member override patch must win over workspace root patch on transitive prod dep: stdout={}",
        String::from_utf8_lossy(&run.stdout),
    );

    let deployed_pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.path().join("package.json")).unwrap())
            .unwrap();
    assert!(
        deployed_pkg["lpm"]["patchedDependencies"]["prov-dev-only@1.0.0"].is_null(),
        "unused provider devDep patch must be pruned from output manifest: {deployed_pkg}"
    );
    assert!(
        !out.path().join("patches/prov-dev.patch").exists(),
        "unused provider devDep patch file must be deleted from output"
    );

    let ci = support::lpm_with_registry(&project, &registry.url())
        .current_dir(out.path())
        .args(["ci"])
        .output()
        .expect("lpm ci inside output");
    assert!(
        ci.status.success(),
        "lpm ci must succeed in deployed output:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
}

#[tokio::test]
async fn deploy_without_lockfile_deduplicates_identical_overlapping_range_patches() {
    let registry = support::mock_registry::MockRegistry::start().await;
    let index_file: &[(&str, &[u8])] = &[("index.js", b"module.exports = 'orig';\n")];
    publish_custom_package_versions(
        &registry,
        "multi-overlap",
        &[
            (
                "1.0.0",
                serde_json::json!({"name":"multi-overlap","version":"1.0.0","main":"index.js"}),
                index_file,
            ),
            (
                "1.5.0",
                serde_json::json!({"name":"multi-overlap","version":"1.5.0","main":"index.js"}),
                index_file,
            ),
            (
                "2.0.0",
                serde_json::json!({"name":"multi-overlap","version":"2.0.0","main":"index.js"}),
                index_file,
            ),
        ],
    )
    .await;

    let project = TempProject::empty(
        r#"{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    let same_patch = "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'patched';\n";
    project.write_file(
        "packages/api/package.json",
        r#"{
            "name": "api",
            "version": "1.0.0",
            "dependencies": {
                "m1": "npm:multi-overlap@1.0.0",
                "m15": "npm:multi-overlap@1.5.0",
                "prov": "workspace:*"
            },
            "lpm": {
                "patchedDependencies": {
                    "multi-overlap@^1.0.0": { "path": "patches/same.patch" }
                }
            }
        }"#,
    );
    project.write_file("packages/api/patches/same.patch", same_patch);
    project.write_file("packages/api/index.js", "console.log('api');\n");
    project.write_file(
        "packages/prov/package.json",
        r#"{
            "name": "prov",
            "version": "1.0.0",
            "main": "index.js",
            "dependencies": {
                "m2": "npm:multi-overlap@2.0.0"
            },
            "lpm": {
                "patchedDependencies": {
                    "multi-overlap@>=1.2.0 <3.0.0": { "path": "patches/same.patch" }
                }
            }
        }"#,
    );
    project.write_file("packages/prov/patches/same.patch", same_patch);
    project.write_file(
        "packages/prov/index.js",
        "module.exports = require('m2');\n",
    );

    let out = external_output_dir();
    let deploy = support::lpm_with_registry(&project, &registry.url())
        .args([
            "deploy",
            out.path().to_str().unwrap(),
            "--filter",
            "api",
            "--force",
        ])
        .output()
        .expect("lockfile-less deploy with identical overlapping range patches");
    assert!(
        deploy.status.success(),
        "lockfile-less deploy must deduplicate identical overlapping range patches:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&deploy.stdout),
        String::from_utf8_lossy(&deploy.stderr),
    );

    for alias in ["m1", "m15"] {
        let content =
            std::fs::read_to_string(out.path().join(format!("node_modules/{alias}/index.js")))
                .unwrap();
        assert_eq!(content, "module.exports = 'patched';\n");
    }

    let ci = support::lpm_with_registry(&project, &registry.url())
        .current_dir(out.path())
        .args(["ci"])
        .output()
        .expect("lpm ci after lockfile-less overlapping range deploy");
    assert!(
        ci.status.success(),
        "lpm ci must succeed after lockfile-less deploy rewrites identical overlapping ranges:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
}
