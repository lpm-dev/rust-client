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
