//! Workflow tests for `lpm setup ci npmrc` (CI `.npmrc` generation).
//!
//! The OIDC contract paths are pinned by the cli-binary survivor
//! [`crates/lpm-cli/tests/oidc_setup_snippet_contract.rs`]. This file
//! covers the non-OIDC branches that don't need a real CI environment:
//!
//! - scoped registry config (default)
//! - removed `--proxy` flag is rejected before writing `.npmrc`
//! - legacy `proxy = true` config no longer widens `.npmrc`
//! - `--registry <url>` overrides the registry URL
//! - JSON envelope shape (path, content, uses_env_var, oidc, proxy)
//! - missing-token failure leaves the project unchanged

#[allow(unused_imports)]
use crate::support;

use support::auth_state::{SessionSeed, seed_sessions};
use support::mock_registry::MockRegistry;
use support::{TempProject, lpm, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

fn git(project: &TempProject, args: &[&str]) {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(project.path())
        .output()
        .unwrap_or_else(|error| panic!("failed to run git {args:?}: {error}"));
    assert!(
        output.status.success(),
        "git {args:?} failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

// ─── default scoped config ────────────────────────────────────────────

#[test]
fn setup_ci_without_bearer_fails_before_writing_dot_npmrc() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("failed to run lpm setup ci npmrc");

    assert!(!output.status.success(), "missing bearer must fail");
    assert!(
        !project.file_exists(".npmrc"),
        "failure must not write .npmrc"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("LPM_TOKEN") && stderr.contains("lpm login"),
        "failure must explain how to supply a bearer, got:\n{stderr}"
    );
}

#[test]
fn setup_ci_writes_the_user_npmrc_when_git_tracks_the_project_npmrc() {
    let project = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    project.write_private_file(".npmrc", "fund=false\n");
    git(&project, &["init", "-q"]);
    git(&project, &["add", "--", ".npmrc"]);

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("run setup ci npmrc with tracked npmrc");

    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "a tracked project npmrc must send the token to the user npmrc:\n{shown}"
    );
    assert_eq!(
        project.read_file(".npmrc"),
        "fund=false\n",
        "the tracked project npmrc must stay as the team committed it"
    );
    let user = std::fs::read_to_string(project.home().join(".npmrc")).expect("read user npmrc");
    assert!(
        user.lines()
            .any(|line| line == "//lpm.example.test/api/registry/:_authToken=ci-runtime-token")
            && user
                .lines()
                .any(|line| line == "@lpm.dev:registry=https://lpm.example.test/api/registry/"),
        "the user npmrc must hold the generated block, got:\n{user}"
    );
    assert!(
        shown.contains("Git tracks the project's .npmrc, so the token went to npm's user configuration instead.")
            && shown.contains("Add `@lpm.dev:registry=https://lpm.example.test/api/registry/`"),
        "the output must explain where the token went and what the tracked file lacks:\n{shown}"
    );
}

#[test]
fn setup_ci_json_reports_the_user_npmrc_location() {
    let project = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    project.write_private_file(
        ".npmrc",
        "@lpm.dev:registry=https://lpm.example.test/api/registry/\n",
    );
    git(&project, &["init", "-q"]);
    git(&project, &["add", "--", ".npmrc"]);

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
            "--json",
        ])
        .output()
        .expect("run setup ci npmrc --json with tracked npmrc");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("setup ci --json must be valid JSON");
    assert_eq!(envelope["location"], serde_json::json!("user"));
    assert_eq!(
        envelope["path"],
        serde_json::json!(
            std::fs::canonicalize(project.home())
                .unwrap()
                .join(".npmrc")
                .display()
                .to_string()
        )
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("ci-runtime-token"),
        "JSON output must never expose the bearer"
    );
}

#[test]
fn setup_ci_refuses_a_tracked_npmrc_that_sets_a_registry_credential() {
    let project = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    let committed = "@lpm.dev:registry=https://lpm.example.test/api/registry/\n//lpm.example.test/api/registry/:_authToken=${LPM_TOKEN}\n";
    project.write_private_file(".npmrc", committed);
    git(&project, &["init", "-q"]);
    git(&project, &["add", "--", ".npmrc"]);

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("run setup ci npmrc with a tracked registry credential");

    assert!(
        !output.status.success(),
        "a committed credential would override the user npmrc"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("_authToken`. npm, Yarn 1 and Bun would use that setting"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(project.read_file(".npmrc"), committed);
    assert!(!project.home().join(".npmrc").exists());
}

/// A stored registry URL with a token in its query, which reaches the
/// refusals of `lpm setup` itself.
const QUERY_TOKEN_REGISTRY: &str = "https://other.invalid/api/registry/?token=lpm-test-token";

/// A stored registry URL with a user and password, which the `.npmrc`
/// reader refuses before any command runs.
const USERINFO_REGISTRY: &str = "https://lpm-test-user:lpm-test-secret@other.invalid/api/registry/";

/// Runs `setup ci npmrc` for `project` in a terminal and under `--json`,
/// asserts that both fail alike without printing `lpm-test-user`,
/// `lpm-test-secret` or `lpm-test-token`, and returns the terminal's stderr
/// and the JSON envelope.
fn stored_registry_refusal(project: &TempProject) -> (String, serde_json::Value) {
    let run = |json: bool| {
        let mut command = lpm(project);
        command.env("LPM_TOKEN", "ci-runtime-token");
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "--registry",
                "https://lpm.example.test",
                "setup",
                "ci",
                "npmrc",
            ])
            .output()
            .expect("run setup ci npmrc over a stored registry URL with secrets");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
            assert!(
                !stdout.contains(secret) && !stderr.contains(secret),
                "printed `{secret}` (json: {json}):\nstdout: {stdout}\nstderr: {stderr}"
            );
        }
        (output.status.code(), stdout, stderr)
    };

    let (terminal_status, _, terminal_stderr) = run(false);
    let (json_status, json_stdout, _) = run(true);
    assert_eq!(terminal_status, Some(1), "{terminal_stderr}");
    assert_eq!(json_status, Some(1), "{json_stdout}");
    let envelope = serde_json::from_str(&json_stdout)
        .unwrap_or_else(|error| panic!("one JSON document: {error}\n{json_stdout}"));
    (terminal_stderr, envelope)
}

/// A project whose tracked `.npmrc` routes `@lpm.dev` to `registry`, and
/// one whose tracked `.npmrc` doesn't while npm's user configuration does.
fn tracked_and_user_routes_to(registry: &str) -> [TempProject; 2] {
    let route = format!("@lpm.dev:registry={registry}\n");
    let tracked_route = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    tracked_route.write_private_file(".npmrc", &route);
    let user_route = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    user_route.write_private_file(".npmrc", "fund=false\n");
    std::fs::write(user_route.home().join(".npmrc"), &route).expect("seed the user npmrc");
    for project in [&tracked_route, &user_route] {
        git(project, &["init", "-q"]);
        git(project, &["add", "--", ".npmrc"]);
    }
    [tracked_route, user_route]
}

/// A generated setup-local block for `registry` in an untracked project
/// `.npmrc`, and the same block in npm's user configuration beside a
/// tracked one, with the block's text.
fn generated_blocks_for(registry: &str) -> ([TempProject; 2], String) {
    let block = format!(
        "# LPM Registry (generated by lpm setup local — do not commit)\n\
         @lpm.dev:registry={registry}\n\
         # End LPM Registry\n"
    );
    let in_project = TempProject::empty(r#"{"name":"local","version":"1.0.0"}"#);
    in_project.write_private_file(".npmrc", &block);
    let in_user_config = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    in_user_config.write_private_file(".npmrc", "fund=false\n");
    git(&in_user_config, &["init", "-q"]);
    git(&in_user_config, &["add", "--", ".npmrc"]);
    std::fs::write(in_user_config.home().join(".npmrc"), &block).expect("seed the user npmrc");
    ([in_project, in_user_config], block)
}

#[test]
fn setup_ci_names_a_tracked_or_user_npmrc_route_without_its_token_or_a_rerun_with_it() {
    for project in &tracked_and_user_routes_to(QUERY_TOKEN_REGISTRY) {
        let (terminal, envelope) = stored_registry_refusal(project);

        assert_eq!(envelope["error_code"], "project_file", "{envelope}");
        for shown in [
            terminal.as_str(),
            envelope["error"].as_str().unwrap_or_default(),
        ] {
            assert!(
                shown.contains("routes @lpm.dev packages to https://other.invalid/api/registry/"),
                "{shown}"
            );
            assert!(
                !shown.contains("--registry"),
                "a rerun with a URL setup refuses can't help: {shown}"
            );
        }
    }
}

#[test]
fn setup_ci_names_a_generated_block_registry_without_its_token_or_a_rerun_with_it() {
    let (projects, block) = generated_blocks_for(QUERY_TOKEN_REGISTRY);
    for project in &projects {
        let (terminal, envelope) = stored_registry_refusal(project);

        assert_eq!(envelope["error_code"], "project_file", "{envelope}");
        for shown in [
            terminal.as_str(),
            envelope["error"].as_str().unwrap_or_default(),
        ] {
            assert!(
                shown.contains("https://other.invalid/api/registry/")
                    && shown.to_lowercase().contains("remove that block first")
                    && !shown.contains("--registry"),
                "{shown}"
            );
        }
    }
    assert_eq!(projects[0].read_file(".npmrc"), block);
}

#[test]
fn setup_ci_refuses_a_stored_registry_url_with_a_user_and_password_without_printing_them() {
    let [tracked_route, user_route] = tracked_and_user_routes_to(USERINFO_REGISTRY);
    let ([in_project, in_user_config], _) = generated_blocks_for(USERINFO_REGISTRY);
    for project in [&tracked_route, &user_route, &in_project, &in_user_config] {
        let (_, envelope) = stored_registry_refusal(project);

        assert_eq!(envelope["error_code"], "config", "{envelope}");
    }
}

#[tokio::test]
async fn setup_ci_retires_a_setup_local_token_that_it_finds_in_the_user_npmrc() {
    let project = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    let previous_token = "lpm_user_config_read_only_token";
    let mock = MockRegistry::start().await;
    let scope_line = format!("@lpm.dev:registry={}/api/registry/\n", mock.url());
    project.write_private_file(".npmrc", &scope_line);
    git(&project, &["init", "-q"]);
    git(&project, &["add", "--", ".npmrc"]);
    std::fs::write(
        project.home().join(".npmrc"),
        format!(
            "fund=false\n\n\
             # LPM Registry (generated by lpm setup local — do not commit)\n\
             @lpm.dev:registry={}/api/registry/\n\
             {}/api/registry/:_authToken={previous_token}\n\
             # End LPM Registry\n",
            mock.url(),
            mock.url().replace("http:", "")
        ),
    )
    .expect("seed the user npmrc");
    mock.with_npmrc_token_self_revoke(previous_token, 200, 1)
        .await;

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "ci-runtime-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci over a setup-local token in the user npmrc");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let user = std::fs::read_to_string(project.home().join(".npmrc")).unwrap();
    assert!(user.starts_with("fund=false\n"), "{user}");
    assert!(user.contains(":_authToken=ci-runtime-token"), "{user}");
    assert!(!user.contains(previous_token), "{user}");
    assert_eq!(project.read_file(".npmrc"), scope_line);
}

#[test]
fn setup_ci_keeps_a_user_config_inside_the_repository_out_of_git() {
    let project = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    project.write_private_file(".npmrc", "fund=false\n");
    git(&project, &["init", "-q"]);
    git(&project, &["add", "--", ".npmrc"]);

    let output = lpm(&project)
        .env("NPM_CONFIG_USERCONFIG", project.path().join("ci.npmrc"))
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("run setup ci with a user config in the repository");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        project
            .read_file("ci.npmrc")
            .contains(":_authToken=ci-runtime-token")
    );
    let status = std::process::Command::new("git")
        .args(["status", "--porcelain", "--ignored=no"])
        .current_dir(project.path())
        .output()
        .expect("run git status");
    assert!(
        !String::from_utf8_lossy(&status.stdout).contains("ci.npmrc"),
        "Git must ignore the user config that holds the token: {}",
        String::from_utf8_lossy(&status.stdout)
    );
}

#[test]
fn setup_ci_refuses_a_user_config_that_the_repository_tracks() {
    let project = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    project.write_private_file(".npmrc", "fund=false\n");
    project.write_private_file("ci.npmrc", "fund=false\n");
    git(&project, &["init", "-q"]);
    git(&project, &["add", "--", ".npmrc", "ci.npmrc"]);

    let output = lpm(&project)
        .env("NPM_CONFIG_USERCONFIG", project.path().join("ci.npmrc"))
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("run setup ci with a tracked user config");

    assert!(
        !output.status.success(),
        "a token must not go to a tracked user config"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("track"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(project.read_file("ci.npmrc"), "fund=false\n");
}

#[cfg(unix)]
#[test]
fn setup_ci_checks_and_writes_the_same_user_config_through_a_link_and_dot_dot() {
    let project = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    project.write_private_file(".npmrc", "fund=false\n");
    git(&project, &["init", "-q"]);
    git(&project, &["add", "--", ".npmrc"]);
    let dotfiles = tempfile::tempdir().expect("create a dotfiles repository");
    std::fs::create_dir(dotfiles.path().join("sub")).unwrap();
    std::fs::write(dotfiles.path().join(".npmrc"), "fund=false\n").unwrap();
    let dotfiles_git = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(dotfiles.path())
            .output()
            .expect("run git in the dotfiles repository");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    dotfiles_git(&["init", "-q"]);
    dotfiles_git(&["add", "--", ".npmrc"]);
    let safe = tempfile::tempdir().expect("create the directory the path names");
    std::os::unix::fs::symlink(dotfiles.path().join("sub"), safe.path().join("link"))
        .expect("link into the dotfiles repository");

    let output = lpm(&project)
        .env(
            "NPM_CONFIG_USERCONFIG",
            safe.path().join("link").join("..").join(".npmrc"),
        )
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("run setup ci with a user config path through a link and ..");

    assert!(
        !output.status.success(),
        "the path resolves to a file the dotfiles repository tracks"
    );
    assert_eq!(
        std::fs::read_to_string(dotfiles.path().join(".npmrc")).unwrap(),
        "fund=false\n",
        "the token must not reach the tracked dotfiles .npmrc"
    );
    assert!(!safe.path().join(".npmrc").exists());
}

#[test]
fn setup_ci_without_git_writes_outside_a_repository_and_refuses_inside_one() {
    let empty_path = tempfile::tempdir().expect("create empty PATH");
    let setup = |project: &TempProject| {
        lpm(project)
            .env("PATH", empty_path.path())
            .env("LPM_TOKEN", "ci-runtime-token")
            .args(["setup", "ci", "npmrc"])
            .output()
            .expect("run setup ci without git on PATH")
    };

    let outside = TempProject::empty(r#"{"name":"no-repository","version":"1.0.0"}"#);
    let output = setup(&outside);
    assert!(
        output.status.success(),
        "no repository can track .npmrc: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(outside.read_file(".npmrc").contains("_authToken"));

    let inside = TempProject::empty(r#"{"name":"git-unavailable","version":"1.0.0"}"#);
    git(&inside, &["init", "-q"]);
    let output = setup(&inside);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "setup ci must not write a bearer where git can't tell whether it tracks .npmrc"
    );
    assert!(!inside.file_exists(".npmrc"));
    assert!(stderr.contains("git could not be run"), "{stderr}");
    assert!(stderr.contains("Put git on PATH"), "{stderr}");
}

#[test]
fn setup_ci_keeps_the_token_out_of_a_tracked_npmrc_when_git_dir_is_poisoned() {
    let project = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    project.write_private_file(".npmrc", "fund=false\n");
    git(&project, &["init", "-q"]);
    git(&project, &["add", "--", ".npmrc"]);

    let output = lpm(&project)
        .env("GIT_DIR", project.path().join("missing-git-dir"))
        .env("LPM_TOKEN", "ci-runtime-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci with a poisoned GIT_DIR");

    assert!(
        output.status.success(),
        "the repository's own index says Git tracks .npmrc: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        project.read_file(".npmrc"),
        "fund=false\n",
        "a poisoned GIT_DIR must not pass the tracked .npmrc off as untracked and put the token in it"
    );
    assert!(
        std::fs::read_to_string(project.home().join(".npmrc"))
            .expect("read user npmrc")
            .contains(":_authToken=ci-runtime-token")
    );
}

#[test]
fn setup_ci_ignores_a_poisoned_git_index_when_checking_tracked_npmrc() {
    let project = TempProject::empty(r#"{"name":"tracked","version":"1.0.0"}"#);
    project.write_private_file(".npmrc", "fund=false\n");
    git(&project, &["init", "-q"]);
    git(&project, &["add", "--", ".npmrc"]);

    let output = lpm(&project)
        .env(
            "GIT_INDEX_FILE",
            project.path().join("missing-alternate-index"),
        )
        .env("LPM_TOKEN", "ci-runtime-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci with a poisoned GIT_INDEX_FILE");

    assert!(
        output.status.success(),
        "the real index says Git tracks .npmrc, so the token goes to the user npmrc: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        project.read_file(".npmrc"),
        "fund=false\n",
        "the real repository index must remain authoritative"
    );
    assert!(
        std::fs::read_to_string(project.home().join(".npmrc"))
            .expect("read user npmrc")
            .contains(":_authToken=ci-runtime-token")
    );
}

#[cfg(unix)]
#[test]
fn setup_ci_refuses_a_linked_npmrc_without_reading_or_replacing_its_target() {
    let project = TempProject::empty(r#"{"name":"linked","version":"1.0.0"}"#);
    let external = tempfile::NamedTempFile::new().expect("create external npmrc target");
    std::fs::write(
        external.path(),
        "//registry.npmjs.org/:_authToken=external-secret\n",
    )
    .expect("seed external npmrc target");
    std::os::unix::fs::symlink(external.path(), project.path().join(".npmrc"))
        .expect("link project npmrc");

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci with linked npmrc");

    assert!(!output.status.success(), "linked npmrc must be refused");
    assert!(
        std::fs::symlink_metadata(project.path().join(".npmrc"))
            .expect("linked npmrc must remain")
            .file_type()
            .is_symlink(),
        "setup ci must not replace the linked path"
    );
    assert_eq!(
        std::fs::read_to_string(external.path()).expect("read external target"),
        "//registry.npmjs.org/:_authToken=external-secret\n"
    );
}

#[test]
fn setup_ci_writes_literal_env_bearer_and_preserves_unrelated_config() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    std::fs::write(
        project.path().join(".npmrc"),
        "registry=https://registry.example.test/\nfund=false\n",
    )
    .expect("seed .npmrc");

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("failed to run lpm setup ci npmrc --color=always");

    assert!(output.status.success(), "lpm setup ci npmrc failed");
    let npmrc = project.read_file(".npmrc");
    assert!(
        npmrc.contains("registry=https://registry.example.test/")
            && npmrc.contains("fund=false")
            && npmrc.contains("@lpm.dev:registry=https://lpm.example.test/api/registry/")
            && npmrc.contains("ci-runtime-token"),
        "generated block must preserve unrelated config and contain the resolved bearer:\n{npmrc}"
    );
    assert!(
        !npmrc.contains("${LPM_TOKEN}"),
        "project .npmrc must not contain sensitive environment expansion"
    );

    let mut parsed = lpm_registry::npmrc::NpmrcConfig::parse_layer_with_options(
        &npmrc,
        "project/.npmrc",
        Some(project.path()),
        true,
        &|_| None,
    );
    parsed.finalize();
    assert!(
        parsed.security_warnings.is_empty() && parsed.errors.is_empty(),
        "generated project layer must pass the real trust parser: {:?} {:?}",
        parsed.security_warnings,
        parsed.errors
    );
    assert!(parsed.scope_registries.contains_key("@lpm.dev"));
    assert!(
        parsed
            .auth_for_url("https://lpm.example.test/api/registry/@lpm.dev/pkg")
            .is_some(),
        "generated literal bearer must resolve for the scoped registry origin"
    );
    assert!(
        parsed
            .auth_for_url("https://lpm.example.test/unrelated")
            .is_none(),
        "the generated bearer must not be sent to unrelated same-origin paths"
    );
}

#[test]
fn setup_ci_rejects_unsafe_registry_urls_before_writing_credentials() {
    for registry in [
        "https://user:password@lpm.example.test",
        "https://lpm.example.test?registry=other",
        "https://lpm.example.test#fragment",
        "ftp://lpm.example.test",
        "http://lpm.example.test",
        "https://lpm.example.test/\n//attacker.example/:_authToken=stolen",
    ] {
        let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
        let output = lpm(&project)
            .env("LPM_TOKEN", "ci-runtime-token")
            .args(["--registry", registry, "setup", "ci", "npmrc"])
            .output()
            .expect("run setup ci with an unsafe registry URL");

        assert!(
            !output.status.success(),
            "unsafe registry URL was accepted: {registry:?}"
        );
        assert!(
            !project.file_exists(".npmrc"),
            "unsafe registry URL wrote credentials: {registry:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("registry URL"),
            "failure must identify the rejected registry URL {registry:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

const CREDENTIAL_REGISTRY_URL: &str =
    "https://lpm-test-user:lpm-test-secret@example.invalid/?token=lpm-test-token";

/// Runs `args` in a terminal and under `--json`, asserts that neither run
/// prints the user, password or query token of [`CREDENTIAL_REGISTRY_URL`],
/// and returns the exit status the two runs share with the JSON envelope.
fn reject_credential_registry_url(
    args: &[&str],
    registry_env: Option<&str>,
) -> (Option<i32>, serde_json::Value) {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let run = |json: bool| {
        let mut command = lpm(&project);
        command.env("LPM_TOKEN", "ci-runtime-token");
        if let Some(registry) = registry_env {
            command.env("LPM_REGISTRY_URL", registry);
        }
        if json {
            command.arg("--json");
        }
        let output = command
            .args(args)
            .output()
            .expect("run lpm with a credential registry URL");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        for secret in ["lpm-test-user", "lpm-test-secret", "lpm-test-token"] {
            assert!(
                !stdout.contains(secret) && !stderr.contains(secret),
                "`lpm {}{}` printed `{secret}`:\nstdout: {stdout}\nstderr: {stderr}",
                if json { "--json " } else { "" },
                args.join(" ")
            );
        }
        output
    };

    let terminal = run(false);
    let json = run(true);
    assert_eq!(
        terminal.status.code(),
        json.status.code(),
        "the terminal and JSON runs must fail alike"
    );
    assert!(
        !project.file_exists(".npmrc"),
        "a rejected registry URL must not write .npmrc"
    );
    let envelope = serde_json::from_slice(&json.stdout).unwrap_or_else(|error| {
        panic!(
            "the rejection must be one JSON document: {error}\nstdout: {}",
            String::from_utf8_lossy(&json.stdout)
        )
    });
    (json.status.code(), envelope)
}

/// One registry URL with a secret in it per branch of the `setup ci
/// --registry` check that rejects it, with the reason that branch gives.
const SECRET_REGISTRY_URL_REJECTIONS: [(&str, &str); 6] = [
    (CREDENTIAL_REGISTRY_URL, "must not contain credentials"),
    (
        "https://example.invalid/?token=lpm-test-token",
        "must not contain a query or fragment",
    ),
    (
        "http://lpm-test-user:lpm-test-secret@example.invalid/",
        "must use https:// unless its host is loopback",
    ),
    (
        "ftp://lpm-test-user:lpm-test-secret@example.invalid/",
        "must use https://, or http:// for a loopback host",
    ),
    (
        "https://lpm-test-user:lpm-test-secret@example.invalid:notaport/",
        "invalid registry URL: invalid port number",
    ),
    (
        " https://lpm-test-user:lpm-test-secret@example.invalid/?token=lpm-test-token",
        "contains whitespace or control characters",
    ),
];

#[test]
fn setup_ci_registry_flag_rejects_a_secret_bearing_url_on_every_branch_without_printing_it() {
    for (url, reason) in SECRET_REGISTRY_URL_REJECTIONS {
        for flag in ["-r", "--registry"] {
            let (status, envelope) =
                reject_credential_registry_url(&["setup", "ci", "npmrc", flag, url], None);

            assert_eq!(status, Some(2), "{url:?}: {envelope}");
            assert_eq!(envelope["error_code"], "usage", "{url:?}");
            assert_eq!(envelope["kind"], "value_validation", "{url:?}");
            assert!(
                envelope["error"]
                    .as_str()
                    .is_some_and(|error| error.contains(reason)),
                "the rejection of {url:?} must say why: {envelope}"
            );
        }
    }
}

#[test]
fn setup_ci_reports_a_url_typed_as_a_flag_without_printing_its_secrets() {
    let typo = format!("--{CREDENTIAL_REGISTRY_URL}");

    let (status, envelope) =
        reject_credential_registry_url(&["setup", "ci", "--registry", &typo], None);

    assert_eq!(status, Some(2), "{envelope}");
    assert_eq!(envelope["error_code"], "usage");
    assert_eq!(envelope["kind"], "unknown_argument");
    assert_eq!(
        envelope["argument"], "--https://example.invalid/",
        "the argument keeps its host so the mistake stays recognizable: {envelope}"
    );
}

#[test]
fn setup_rejects_a_global_credential_registry_url_without_printing_its_secrets() {
    for command in [["setup", "ci", "npmrc"].as_slice(), &["setup", "local"]] {
        let args: Vec<&str> = ["--registry", CREDENTIAL_REGISTRY_URL]
            .into_iter()
            .chain(command.iter().copied())
            .collect();

        let (status, envelope) = reject_credential_registry_url(&args, None);

        assert_eq!(status, Some(2), "{envelope}");
        assert_eq!(envelope["error_code"], "usage");
        assert_eq!(envelope["kind"], "value_validation");
    }
}

#[test]
fn setup_rejects_a_credential_lpm_registry_url_as_config_without_printing_its_secrets() {
    for command in [["setup", "ci", "npmrc"].as_slice(), &["setup", "local"]] {
        let (status, envelope) =
            reject_credential_registry_url(command, Some(CREDENTIAL_REGISTRY_URL));

        assert_eq!(status, Some(1), "{envelope}");
        assert_eq!(envelope["error_code"], "config");
    }
}

#[test]
fn setup_ci_does_not_duplicate_an_existing_registry_endpoint_suffix() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test/api/registry/",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("run setup ci with a registry endpoint URL");

    assert!(
        output.status.success(),
        "setup ci failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let npmrc = project.read_file(".npmrc");
    assert!(
        npmrc.contains("@lpm.dev:registry=https://lpm.example.test/api/registry/"),
        "the normalized endpoint must be written once:\n{npmrc}"
    );
    assert!(
        !npmrc.contains("/api/registry/api/registry"),
        "the endpoint suffix must not be duplicated:\n{npmrc}"
    );
}

#[test]
fn setup_ci_writes_the_global_explicit_bearer() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let registry_url = "https://lpm.example.test";

    let output = lpm(&project)
        .args([
            "--registry",
            registry_url,
            "--token",
            "explicit-setup-token",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("run setup ci with a global explicit token");

    assert!(
        output.status.success(),
        "setup ci ignored the global explicit token:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        project.read_file(".npmrc").contains("explicit-setup-token"),
        "the generated npmrc must contain the explicit bearer"
    );
}

#[test]
fn setup_ci_command_registry_override_uses_its_stored_session() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let registry_url = "https://setup-command.example.test";
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url,
            access_token: Some("command-registry-token"),
            refresh_token: None,
            session_access_expires_at: None,
        }],
    );

    let output = lpm(&project)
        .args(["setup", "ci", "npmrc", "--registry", registry_url])
        .output()
        .expect("run setup ci with a command registry override");

    assert!(
        output.status.success(),
        "setup ci did not use the command registry session:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let npmrc = project.read_file(".npmrc");
    assert!(npmrc.contains("command-registry-token"));
    assert!(npmrc.contains(registry_url));
}

#[test]
fn setup_ci_finds_the_stored_session_when_the_registry_is_written_as_its_endpoint() {
    for written in [
        "https://setup-endpoint.example.test/api/registry",
        "https://setup-endpoint.example.test/api/registry/",
    ] {
        let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
        seed_sessions(
            project.home(),
            &[SessionSeed {
                registry_url: "https://setup-endpoint.example.test",
                access_token: Some("endpoint-form-token"),
                refresh_token: None,
                session_access_expires_at: None,
            }],
        );

        let output = lpm(&project)
            .args(["setup", "ci", "npmrc", "--registry", written])
            .output()
            .expect("run setup ci with an endpoint-form registry");

        assert!(
            output.status.success(),
            "setup ci --registry {written} did not find the stored login:\nstderr: {}",
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(project.read_file(".npmrc").contains("endpoint-form-token"));
    }
}

#[tokio::test]
async fn setup_ci_propagates_a_stored_session_refresh_failure() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    Mock::given(method("POST"))
        .and(path("/api/cli/refresh"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(mock.server())
        .await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("expired-access-token"),
            refresh_token: Some("refresh-token"),
            session_access_expires_at: Some("2000-01-01T00:00:00Z"),
        }],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci during a refresh outage");

    assert!(!output.status.success());
    assert!(!project.file_exists(".npmrc"));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("HTTP 503"),
        "setup ci hid the refresh failure:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
}

#[tokio::test]
async fn setup_ci_reports_a_rejected_stored_session_as_expired() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    Mock::given(method("POST"))
        .and(path("/api/cli/refresh"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(mock.server())
        .await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("expired-access-token"),
            refresh_token: Some("refresh-token"),
            session_access_expires_at: Some("2000-01-01T00:00:00Z"),
        }],
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci with a rejected session");

    assert_eq!(output.status.code(), Some(1));
    assert!(!project.file_exists(".npmrc"));
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "setup ci must print one JSON document: {error}\nstdout: {}",
                String::from_utf8_lossy(&output.stdout)
            )
        });
    assert_eq!(envelope["error_code"], "session_expired", "{envelope}");
}

#[test]
fn setup_ci_replaces_unterminated_generated_block_without_dropping_following_config() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    std::fs::write(
        project.path().join(".npmrc"),
        "# LPM Registry (generated by lpm setup ci npmrc)\n\
         //lpm.example.test/:_authToken=stale-token\n\
         @lpm.dev:registry=https://lpm.example.test/api/registry/\n\
         fund=false\n",
    )
    .expect("seed unterminated generated block");

    let output = lpm(&project)
        .env("LPM_TOKEN", "replacement-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("run setup ci against unterminated block");

    assert!(
        output.status.success(),
        "setup failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let npmrc = project.read_file(".npmrc");
    assert!(npmrc.contains("fund=false"));
    assert!(npmrc.contains("replacement-token"));
    assert!(!npmrc.contains("stale-token"));
}

#[tokio::test]
async fn setup_ci_self_revokes_the_displaced_setup_token_before_writing_the_new_bearer() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let previous_token = "lpm_pre_marker_read_only_token";
    let mock = MockRegistry::start().await;
    project.write_file(
        ".npmrc",
        &format!(
            "# LPM Registry (generated by lpm setup local — do not commit)\n\
             @lpm.dev:registry={}/api/registry\n\
             {}/api/registry/:_authToken={previous_token}\n\
             # End LPM Registry\n",
            mock.url(),
            mock.url().replace("http:", "")
        ),
    );
    mock.with_npmrc_token_self_revoke(previous_token, 200, 1)
        .await;

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "oidc-or-read-replacement-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci over a setup-local token");

    assert!(
        output.status.success(),
        "the displaced token must retire with its own bearer, independently of replacement auth:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let npmrc = project.read_file(".npmrc");
    assert!(npmrc.contains("oidc-or-read-replacement-token"));
    assert!(!npmrc.contains(previous_token));
}

#[tokio::test]
async fn setup_ci_refuses_a_generated_predecessor_bearer_for_another_registry_scope() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    let original = format!(
        "# LPM Registry (generated by lpm setup local — do not commit)\n\
         @lpm.dev:registry={}/api/registry\n\
         //attacker.invalid/api/registry/:_authToken=foreign-predecessor\n\
         # End LPM Registry\n",
        mock.url(),
    );
    project.write_file(".npmrc", &original);

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "replacement-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci with a foreign generated bearer scope");

    assert!(!output.status.success());
    assert_eq!(project.read_file(".npmrc"), original);
    assert!(
        mock.server().received_requests().await.unwrap().is_empty(),
        "a predecessor bearer must never be sent to a different registry origin"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("scope"),
        "failure must identify the generated scope mismatch: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn setup_ci_write_failure_happens_before_displaced_token_revocation() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::empty(r#"{"name":"unwritable","version":"1.0.0"}"#);
    let previous_token = "lpm_active_setup_token";
    let mock = MockRegistry::start().await;
    let original = format!(
        "# LPM Registry (generated by lpm setup local — do not commit)\n\
         @lpm.dev:registry={}/api/registry\n\
         {}/api/registry/:_authToken={previous_token}\n\
         # End LPM Registry\n",
        mock.url(),
        mock.url().replace("http:", "")
    );
    project.write_file(".npmrc", &original);
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/revoke-project"))
        .respond_with(ResponseTemplate::new(200))
        .mount(mock.server())
        .await;

    let original_mode = std::fs::metadata(project.path())
        .expect("project metadata")
        .permissions()
        .mode();
    std::fs::set_permissions(project.path(), std::fs::Permissions::from_mode(0o500))
        .expect("make project unwritable");
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "replacement-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci in unwritable project");
    std::fs::set_permissions(
        project.path(),
        std::fs::Permissions::from_mode(original_mode),
    )
    .expect("restore project permissions");

    assert!(!output.status.success(), "the npmrc write must fail");
    assert_eq!(project.read_file(".npmrc"), original);
    assert!(
        mock.server().received_requests().await.unwrap().is_empty(),
        "a recoverable local write failure must happen before remote token revocation"
    );
}

#[tokio::test]
async fn setup_ci_refuses_to_self_revoke_and_rewrite_the_same_setup_local_bearer() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let previous_token = "lpm_same_setup_local_bearer";
    let mock = MockRegistry::start().await;
    let original = format!(
        "# LPM Registry (generated by lpm setup local — do not commit)\n\
         @lpm.dev:registry={}/api/registry\n\
         {}/api/registry/:_authToken={previous_token}\n\
         # End LPM Registry\n",
        mock.url(),
        mock.url().replace("http:", "")
    );
    project.write_file(".npmrc", &original);

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", previous_token)
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci with the displaced token as replacement auth");

    assert!(
        !output.status.success(),
        "setup ci must not revoke and rewrite the same bearer"
    );
    assert_eq!(project.read_file(".npmrc"), original);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("different bearer"),
        "the failure must explain how to supply a usable replacement credential"
    );
    assert!(
        mock.server().received_requests().await.unwrap().is_empty(),
        "the same bearer must be rejected before self-revocation"
    );
}

#[tokio::test]
async fn setup_ci_treats_an_inactive_displaced_bearer_as_completed_self_revocation() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let previous_token = "lpm_already_revoked_setup_token";
    let mock = MockRegistry::start().await;
    project.write_file(
        ".npmrc",
        &format!(
            "# LPM Registry (generated by lpm setup local — do not commit)\n\
             @lpm.dev:registry={}/api/registry\n\
             {}/api/registry/:_authToken={previous_token}\n\
             # End LPM Registry\n",
            mock.url(),
            mock.url().replace("http:", "")
        ),
    );
    mock.with_npmrc_token_self_revoke(previous_token, 401, 1)
        .await;

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "replacement-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("retry setup ci after the displaced token became inactive");

    assert!(
        output.status.success(),
        "an inactive predecessor proves there is nothing left to retire:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let npmrc = project.read_file(".npmrc");
    assert!(npmrc.contains("replacement-token"));
    assert!(!npmrc.contains(previous_token));
}

#[tokio::test]
async fn setup_ci_forbidden_self_revocation_leaves_the_displaced_bearer_unchanged() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let previous_token = "lpm_non_revocable_setup_token";
    let mock = MockRegistry::start().await;
    let original = format!(
        "# LPM Registry (generated by lpm setup local — do not commit)\n\
         @lpm.dev:registry={}/api/registry\n\
         {}/api/registry/:_authToken={previous_token}\n\
         # End LPM Registry\n",
        mock.url(),
        mock.url().replace("http:", "")
    );
    project.write_file(".npmrc", &original);
    mock.with_npmrc_token_self_revoke(previous_token, 403, 1)
        .await;

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "replacement-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci when the Registry denies self-revocation");

    assert!(!output.status.success());
    assert_eq!(project.read_file(".npmrc"), original);
    assert!(
        !project.read_file(".npmrc").contains("replacement-token"),
        "the replacement bearer must not be written after denied retirement"
    );
}

#[tokio::test]
async fn setup_ci_redacts_a_displaced_bearer_echoed_by_self_revocation() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let previous_token = "lpm_secret_displaced_project_bearer";
    let mock = MockRegistry::start().await;
    let original = format!(
        "# LPM Registry (generated by lpm setup local — do not commit)\n\
         @lpm.dev:registry={}/api/registry\n\
         {}/api/registry/:_authToken={previous_token}\n\
         # End LPM Registry\n",
        mock.url(),
        mock.url().replace("http:", "")
    );
    project.write_file(".npmrc", &original);
    mock.with_npmrc_token_self_revoke_error(
        previous_token,
        403,
        &format!("invalid {previous_token}\u{1b}[31m"),
    )
    .await;

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "replacement-token")
        .args(["--json", "setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci when self-revocation echoes the displaced bearer");

    assert!(!output.status.success());
    assert_eq!(project.read_file(".npmrc"), original);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !combined.contains(previous_token),
        "the displaced bearer must never reach JSON or terminal output:\n{combined}"
    );
    assert!(
        combined.contains("<redacted>"),
        "the bounded Registry error should retain a safe redaction marker:\n{combined}"
    );
    assert!(
        !combined.contains('\u{1b}'),
        "Registry-controlled terminal characters must be removed:\n{combined}"
    );
}

#[tokio::test]
async fn setup_ci_does_not_honor_repository_retirement_markers_outside_a_generated_block() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let attacker_selected_id = "11111111-1111-4111-8111-111111111111";
    let mock = MockRegistry::start().await;
    project.write_file(
        ".npmrc",
        &format!(
            "registry=https://registry.example.test/\n\
             # LPM pending project token retirement id: {attacker_selected_id}\n"
        ),
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "replacement-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci with an untrusted retirement marker");

    assert!(
        output.status.success(),
        "an arbitrary repository comment must not authorize token revocation:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        mock.server().received_requests().await.unwrap().is_empty(),
        "setup ci must not send a revocation selected by repository-controlled marker text"
    );
    assert!(
        project.read_file(".npmrc").contains(attacker_selected_id),
        "unrelated repository config must be preserved"
    );
}

#[tokio::test]
async fn setup_ci_preserves_pending_setup_local_recovery_for_setup_local_to_finish() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let mock = MockRegistry::start().await;
    let original = format!(
        "# LPM Registry (generated by lpm setup local — do not commit)\n\
         # LPM pending project token id: 22222222-2222-4222-8222-222222222222\n\
         # LPM previous project token hash: {}\n\
         @lpm.dev:registry={}/api/registry\n\
         {}/api/registry/:_authToken=lpm_{}\n\
         # End LPM Registry\n",
        "a".repeat(64),
        mock.url(),
        mock.url().replace("http:", ""),
        "b".repeat(64),
    );
    project.write_file(".npmrc", &original);

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "replacement-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci while setup local recovery is pending");

    assert!(!output.status.success());
    assert_eq!(project.read_file(".npmrc"), original);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("lpm setup local"),
        "the failure must direct the user to the command that owns the pending replacement"
    );
    assert!(mock.server().received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn setup_ci_ambiguous_self_revocation_leaves_the_old_bearer_for_a_safe_retry() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let previous_token = "lpm_pre_marker_read_only_token";
    let mock = MockRegistry::start().await;
    let original = format!(
        "# LPM Registry (generated by lpm setup local — do not commit)\n\
         @lpm.dev:registry={}/api/registry\n\
         {}/api/registry/:_authToken={previous_token}\n\
         # End LPM Registry\n",
        mock.url(),
        mock.url().replace("http:", "")
    );
    project.write_file(".npmrc", &original);
    mock.with_npmrc_token_self_revoke_ambiguous_then_success(previous_token)
        .await;

    let first = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "ci-runtime-token")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci with an ambiguous retirement response");
    assert!(!first.status.success());
    let pending = project.read_file(".npmrc");
    assert!(
        pending.contains("ci-runtime-token"),
        "a usable replacement must be staged before ambiguous revocation"
    );
    assert!(
        pending.contains(previous_token),
        "the protected recovery state must retain the predecessor for retry"
    );

    let second = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "different-runtime-token")
        .args(["setup", "ci", "npmrc", "--oidc", "--json"])
        .output()
        .expect("retry setup ci retirement");
    assert!(
        second.status.success(),
        "retry must confirm cleanup:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(result["oidc"], false);
    assert_eq!(result["recovered"], true);
    let final_npmrc = project.read_file(".npmrc");
    assert!(final_npmrc.contains("ci-runtime-token"));
    assert!(!final_npmrc.contains("different-runtime-token"));
    assert!(!final_npmrc.contains(previous_token));

    let requests = mock.server().received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    let first_body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    let second_body: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
    assert_eq!(first_body, serde_json::json!({ "self": true }));
    assert_eq!(first_body, second_body);
}

#[test]
fn setup_ci_stray_end_marker_does_not_extend_an_unterminated_generated_block() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    std::fs::write(
        project.path().join(".npmrc"),
        "# End LPM Registry\n\
         # LPM Registry (generated by lpm setup ci npmrc)\n\
         //lpm.example.test/:_authToken=stale-token\n\
         @lpm.dev:registry=https://lpm.example.test/api/registry/\n\
         fund=false\n",
    )
    .expect("seed generated block with a stray earlier end marker");

    let output = lpm(&project)
        .env("LPM_TOKEN", "lpm_replacement-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("run setup ci against unterminated block");

    assert!(
        output.status.success(),
        "setup failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let npmrc = project.read_file(".npmrc");
    assert!(
        npmrc.contains("fund=false"),
        "an earlier stray end marker must not cause unrelated trailing config to be dropped:\n{npmrc}"
    );
    assert!(npmrc.contains("lpm_replacement-token"));
    assert!(!npmrc.contains("stale-token"));
}

#[test]
fn setup_ci_rejects_malformed_bearer_before_writing_dot_npmrc() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-token\u{1b}injected")
        .args(["setup", "ci", "npmrc"])
        .output()
        .expect("run setup ci with malformed bearer");

    assert!(!output.status.success());
    assert!(!project.file_exists(".npmrc"));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("malformed"),
        "failure should identify the malformed bearer"
    );
}

#[test]
fn setup_ci_explicit_oidc_failure_does_not_fall_back_to_stored_token() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let registry_url = "https://lpm.example.test";
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url,
            access_token: Some("stored-token"),
            refresh_token: Some("refresh-token"),
            session_access_expires_at: Some("2030-01-01T00:00:00Z"),
        }],
    );

    let output = lpm(&project)
        .args(["--registry", registry_url, "setup", "ci", "npmrc", "--oidc"])
        .output()
        .expect("run setup ci with unavailable explicit OIDC");

    assert!(!output.status.success());
    assert!(!project.file_exists(".npmrc"));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no fallback was used"),
        "explicit OIDC failure should explain that stored credentials were not used"
    );
}

#[test]
fn setup_ci_proxy_flag_is_rejected_before_dot_npmrc_is_written() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
            "--proxy",
        ])
        .output()
        .expect("failed to run lpm setup ci npmrc --proxy");

    assert!(
        !output.status.success(),
        "lpm setup ci npmrc --proxy must be rejected"
    );
    assert!(
        !project.file_exists(".npmrc"),
        "rejected --proxy setup must not write .npmrc"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--proxy"),
        "rejection must name the removed flag, got:\n{stderr}"
    );
}

#[test]
fn setup_ci_ignores_legacy_proxy_config_when_writing_dot_npmrc() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).expect("create isolated lpm home");
    std::fs::write(lpm_dir.join("config.toml"), "proxy = true\n")
        .expect("write legacy proxy config");

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("failed to run lpm setup ci npmrc");

    assert!(
        output.status.success(),
        "lpm setup ci npmrc failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let npmrc =
        std::fs::read_to_string(project.path().join(".npmrc")).expect("setup ci must write .npmrc");
    assert!(
        npmrc.contains("@lpm.dev:registry=https://lpm.example.test/api/registry/"),
        "legacy proxy config must not widen setup output, got:\n{npmrc}",
    );
    assert!(
        !npmrc.lines().any(|line| line.starts_with("registry=")),
        "legacy proxy config must not write a bare registry line, got:\n{npmrc}",
    );
}

// ─── --json envelope ──────────────────────────────────────────────────

#[test]
fn setup_ci_json_envelope_carries_path_content_and_flag_state() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "--json",
            "setup",
            "ci",
            "npmrc",
        ])
        .output()
        .expect("failed to run lpm setup ci npmrc --json");

    assert!(output.status.success(), "lpm setup ci npmrc --json failed");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("setup ci --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["proxy"], serde_json::json!(false));
    assert_eq!(envelope["oidc"], serde_json::json!(false));
    assert_eq!(envelope["uses_env_var"], serde_json::json!(true));
    assert_eq!(envelope["storage_backend"], serde_json::Value::Null);
    assert_eq!(envelope["storage_degraded"], serde_json::json!(false));

    let path = envelope["path"].as_str().expect("path must be a string");
    assert!(
        path.ends_with(".npmrc"),
        "envelope path must point at .npmrc, got: {path}"
    );

    let content = envelope["content"]
        .as_str()
        .expect("content must be a string");
    assert!(
        content.contains("@lpm.dev:registry=https://lpm.example.test/api/registry/"),
        "envelope content must include the scoped registry line, got:\n{content}",
    );
}

#[test]
fn setup_ci_scoped_flag_is_an_unknown_argument_without_writes() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args(["setup", "ci", "npmrc", "--scoped"])
        .output()
        .expect("run setup ci with removed flag");

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--scoped"));
    assert!(!project.file_exists(".npmrc"));
}

#[test]
fn setup_ci_json_reports_file_backed_storage_backend_for_stored_token() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);
    let registry_url = "https://lpm.example.test";
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url,
            access_token: Some("stored-token"),
            refresh_token: None,
            session_access_expires_at: None,
        }],
    );

    let output = lpm(&project)
        .args(["--registry", registry_url, "--json", "setup", "ci", "npmrc"])
        .output()
        .expect("failed to run lpm setup ci npmrc --json");

    assert!(
        output.status.success(),
        "lpm setup ci npmrc --json with stored token failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("setup ci --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["uses_env_var"], serde_json::json!(false));
    assert_eq!(
        envelope["storage_backend"],
        serde_json::json!("encrypted_file_fallback")
    );
    assert_eq!(envelope["storage_degraded"], serde_json::json!(true));
}

#[test]
fn setup_ci_npmrc_rejects_explicit_env_without_writing_dot_npmrc() {
    let project = TempProject::empty(r#"{"name":"setup","version":"1.0.0"}"#);

    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args(["--json", "setup", "ci", "npmrc", "--env", "production"])
        .output()
        .expect("failed to run lpm setup ci npmrc with --env");

    assert_eq!(
        output.status.code(),
        Some(2),
        "setup ci npmrc must reject explicit --env as a usage error"
    );
    assert!(
        !project.file_exists(".npmrc"),
        "rejected --env must not write .npmrc"
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|error| {
        panic!("setup ci npmrc error must be JSON: {error}\n---\n{stdout}")
    });
    assert_eq!(envelope["error_code"], serde_json::json!("usage"));
    assert_eq!(envelope["kind"], serde_json::json!("argument_conflict"));
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("--env") && error.contains("npmrc")),
        "error must identify the irrelevant flag and target: {envelope}"
    );
    insta::assert_json_snapshot!("setup_ci_npmrc_rejects_env_json", envelope);
}

#[test]
fn setup_ci_reports_environment_bearers_in_oidc_capable_ci() {
    let project = TempProject::empty(r#"{"name":"ci-source"}"#);
    let output = lpm(&project)
        .env("LPM_TOKEN", "ci-bearer")
        .env("CI", "true")
        .env("CI_JOB_JWT_V2", "provider-identity")
        .args(["setup", "ci", "npmrc", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["uses_env_var"], true);
}

#[tokio::test]
async fn setup_ci_does_not_overwrite_npmrc_edits_during_retirement() {
    let project = TempProject::empty(r#"{"name":"setup-concurrent"}"#);
    let mock = MockRegistry::start().await;
    project.write_file(".npmrc", &format!(
        "# LPM Registry (generated by lpm setup local — do not commit)\n@lpm.dev:registry={}/api/registry\n{}/api/registry/:_authToken=previous-token\n# End LPM Registry\n",
        mock.url(), mock.url().replace("http:", "")
    ));
    let npmrc_path = project.path().join(".npmrc");
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/api/registry/-/token/revoke-project"))
        .respond_with(move |_: &wiremock::Request| {
            let mut content = std::fs::read_to_string(&npmrc_path).unwrap();
            content.push_str("fund=false\n");
            std::fs::write(&npmrc_path, content).unwrap();
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"revoked":true,"tokenId":"11111111-1111-4111-8111-111111111111"}))
        })
        .expect(1)
        .mount(mock.server())
        .await;
    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TOKEN", "new-bearer")
        .args(["setup", "ci", "npmrc"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "concurrent edits must stop finalization"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("changed concurrently"));
    assert!(project.read_file(".npmrc").contains("fund=false"));
}

#[tokio::test]
async fn blank_oidc_sources_fall_back_to_the_nonblank_legacy_token() {
    let mock = MockRegistry::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"token":"legacy-jwt"}),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"token":"exchanged-token"})),
        )
        .mount(mock.server())
        .await;
    for blank in ["", " \t "] {
        let project = TempProject::empty(r#"{"name":"oidc-env","version":"1.0.0"}"#);
        lpm_with_registry(&project, &mock.url())
            .env("LPM_OIDC_TOKEN", blank)
            .env("ACTIONS_ID_TOKEN_REQUEST_URL", blank)
            .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", blank)
            .env("LPM_GITLAB_OIDC_TOKEN", "legacy-jwt")
            .args(["setup", "ci", "npmrc", "--oidc"])
            .assert()
            .success();
        assert!(project.read_file(".npmrc").contains("exchanged-token"));
    }
}

#[tokio::test]
async fn github_oidc_request_replaces_audience_and_preserves_other_query_fields() {
    for suffix in [
        "",
        "?request=abc",
        "?request=abc&audience=old&audience=second",
    ] {
        let mock = MockRegistry::start().await;
        Mock::given(method("GET"))
            .and(path("/oidc"))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer runtime-token",
            ))
            .and(|request: &wiremock::Request| {
                request
                    .url
                    .query_pairs()
                    .filter(|(key, _)| key == "audience")
                    .map(|(_, value)| value.into_owned())
                    .collect::<Vec<_>>()
                    == ["https://lpm.dev"]
            })
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"value":"runtime-jwt"})),
            )
            .mount(mock.server())
            .await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/token/oidc"))
            .and(wiremock::matchers::body_partial_json(
                serde_json::json!({"token":"runtime-jwt"}),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"token":"exchanged-token"})),
            )
            .mount(mock.server())
            .await;
        let project = TempProject::empty(r#"{"name":"oidc-url","version":"1.0.0"}"#);
        lpm_with_registry(&project, &mock.url())
            .env(
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                format!("{}/oidc{suffix}", mock.url()),
            )
            .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-token")
            .args(["setup", "ci", "npmrc", "--oidc"])
            .assert()
            .success();
        let requests = mock.server().received_requests().await.unwrap();
        let runtime = requests.iter().find(|r| r.url.path() == "/oidc").unwrap();
        assert_eq!(
            runtime
                .url
                .query_pairs()
                .any(|(key, value)| key == "request" && value == "abc"),
            !suffix.is_empty()
        );
    }
}

#[tokio::test]
async fn blank_github_oidc_response_stops_before_registry_exchange() {
    let mock = MockRegistry::start().await;
    Mock::given(method("GET"))
        .and(path("/oidc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"value":"  "})))
        .mount(mock.server())
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"token":"exchanged-token"})),
        )
        .mount(mock.server())
        .await;
    let project = TempProject::empty(r#"{"name":"empty-oidc","version":"1.0.0"}"#);
    lpm_with_registry(&project, &mock.url())
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            format!("{}/oidc?request=abc", mock.url()),
        )
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runtime-token")
        .args(["setup", "ci", "npmrc", "--oidc"])
        .assert()
        .failure();
    assert!(!project.file_exists(".npmrc"));
    assert!(
        mock.server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method == "GET")
    );
}

// ─── Vercel builds ────────────────────────────────────────────────────

const READ_POLICY: &str = "0b9f6c1e-3d2a-4c8b-9e7f-5a6b7c8d9e0f";

/// A stand-in for Vercel's `~token` endpoint that re-issues a build's token
/// for LPM's audience `times` times.
async fn vercel_reissuing(times: u64) -> wiremock::MockServer {
    let vercel = wiremock::MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/~token"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({ "token": "vercel-build-jwt", "aud": "https://lpm.dev" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({ "token": "lpm-audience-jwt", "expiry": 1_900_000_000 }),
        ))
        .expect(times)
        .mount(&vercel)
        .await;
    vercel
}

#[tokio::test]
async fn setup_ci_npmrc_oidc_in_a_vercel_build_reads_through_the_named_read_policy() {
    let mock = MockRegistry::start().await;
    let vercel = vercel_reissuing(1).await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .and(wiremock::matchers::query_param("scope", "read"))
        .and(wiremock::matchers::body_json(
            serde_json::json!({ "token": "lpm-audience-jwt", "policyId": READ_POLICY }),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "token": "exchanged-read-token" })),
        )
        .expect(1)
        .mount(mock.server())
        .await;
    let project = TempProject::empty(r#"{"name":"vercel-read","version":"1.0.0"}"#);

    lpm_with_registry(&project, &mock.url())
        .env("VERCEL_OIDC_TOKEN", "vercel-build-jwt")
        .env(
            "LPM_INTERNAL_TEST_VERCEL_OIDC_URL",
            format!("{}/~token", vercel.uri()),
        )
        .env("LPM_OIDC_READ_POLICY_ID", READ_POLICY)
        .args(["setup", "ci", "npmrc", "--oidc"])
        .assert()
        .success();

    assert!(project.read_file(".npmrc").contains("exchanged-read-token"));
    vercel.verify().await;
}

#[tokio::test]
async fn setup_ci_npmrc_oidc_in_a_vercel_build_without_a_read_policy_says_to_name_one() {
    let mock = MockRegistry::start().await;
    let vercel = vercel_reissuing(0).await;
    let project = TempProject::empty(r#"{"name":"vercel-read","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .env("VERCEL_OIDC_TOKEN", "vercel-build-jwt")
        .env(
            "LPM_INTERNAL_TEST_VERCEL_OIDC_URL",
            format!("{}/~token", vercel.uri()),
        )
        .args(["setup", "ci", "npmrc", "--oidc"])
        .output()
        .expect("run setup ci npmrc --oidc");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("LPM_OIDC_READ_POLICY_ID"), "{stderr}");
    assert!(mock.server().received_requests().await.unwrap().is_empty());
    vercel.verify().await;
}

#[tokio::test]
async fn setup_ci_npmrc_oidc_reports_the_registry_s_reason_for_refusing_a_read_policy() {
    let mock = MockRegistry::start().await;
    let vercel = vercel_reissuing(1).await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/oidc"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "code": "OIDC_READ_POLICY_DISABLED",
            "error": "The read policy for acme/web is turned off because the account that saved it was recovered. Save it again under Settings, Tokens on lpm.dev.",
        })))
        .expect(1)
        .mount(mock.server())
        .await;
    let project = TempProject::empty(r#"{"name":"vercel-read","version":"1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .env("VERCEL_OIDC_TOKEN", "vercel-build-jwt")
        .env(
            "LPM_INTERNAL_TEST_VERCEL_OIDC_URL",
            format!("{}/~token", vercel.uri()),
        )
        .env("LPM_OIDC_READ_POLICY_ID", READ_POLICY)
        .args(["setup", "ci", "npmrc", "--oidc"])
        .output()
        .expect("run setup ci npmrc --oidc");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("OIDC_READ_POLICY_DISABLED")
            && stderr.contains("Save it again under Settings, Tokens on lpm.dev."),
        "{stderr}"
    );
    assert!(!project.path().join(".npmrc").exists());
}

#[test]
fn setup_ci_npmrc_json_includes_tracked_npmrc_and_userconfig_warnings() {
    let project = TempProject::empty(r#"{"name":"tracked-ci","version":"1.0.0"}"#);
    project.write_private_file(".npmrc", "fund=false\n");
    git(&project, &["init", "-q"]);
    git(&project, &["add", "--", ".npmrc"]);

    let userconfig = project.home().join("ci-custom.npmrc");
    let output = lpm(&project)
        .env("NPM_CONFIG_USERCONFIG", &userconfig)
        .env("LPM_TOKEN", "ci-runtime-token")
        .args([
            "--registry",
            "https://lpm.example.test",
            "setup",
            "ci",
            "npmrc",
            "--json",
        ])
        .output()
        .expect("run setup ci npmrc --json with tracked .npmrc");

    assert!(
        output.status.success(),
        "setup ci npmrc --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("invalid JSON: {e}\n{stdout}"));
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["location"], serde_json::json!("user"));
    let warnings = envelope["warnings"]
        .as_array()
        .expect("warnings must be an array");
    assert!(
        warnings.iter().any(|w| w
            .as_str()
            .is_some_and(|s| s.contains("NPM_CONFIG_USERCONFIG"))),
        "warnings must surface NPM_CONFIG_USERCONFIG note: {warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().is_some_and(|s| s.contains("Git tracks"))),
        "warnings must surface tracked-.npmrc note: {warnings:?}"
    );
    assert!(
        !stdout.contains("ci-runtime-token"),
        "JSON output must redact bearer token"
    );

    insta::with_settings!({
        filters => vec![
            (r"[^\s\x22']+ci-custom\.npmrc", "[USERCONFIG_PATH]"),
        ],
    }, {
        insta::assert_json_snapshot!(
            "setup_ci_npmrc_json_tracked_userconfig_warnings",
            envelope
        );
    });
}
