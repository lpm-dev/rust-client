#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
use support::{TempProject, lpm, lpm_with_registry};

const HOSTILE_ENV_NAME: &str =
    "safe\nFORGED\rrewritten\u{8}\u{1b}]52;c;AAAA\u{7}\u{0090}hidden\u{009c}end";

#[test]
fn ci_env_github_actions_masks_secret_values_and_emits_github_env_commands() {
    let project = TempProject::empty(r#"{"name":"ci-test","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
  "envSchema": {
    "vars": {
      "API_KEY": { "required": true, "secret": true },
      "PUBLIC_URL": { "required": true, "client": true }
    }
  }
}"#,
    );
    project.write_file(
        ".env",
        "PUBLIC_URL=https://example.test\nAPI_KEY=supersecret\n",
    );

    let output = lpm(&project)
        .env("GITHUB_ACTIONS", "1")
        .args(["env", "print", "--ci"])
        .output()
        .expect("failed to run lpm env print --ci");

    assert!(
        output.status.success(),
        "lpm env print --ci failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.trim(),
        concat!(
            "printf '%s\\n' ::add-mask::supersecret\n",
            "printf '%s\\n' 'API_KEY=supersecret' >> \"$GITHUB_ENV\"\n",
            "printf '%s\\n' 'PUBLIC_URL=https://example.test' >> \"$GITHUB_ENV\"",
        ),
        "GitHub Actions output must mask secrets before writing deterministic env commands"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Emitted 2 environment variables for GitHub Actions"),
        "env print --ci must report a slim terminus on stderr, got:\n{stderr}"
    );
}

#[test]
fn ci_env_shell_output_reports_generic_ci_terminus_on_stderr() {
    let project = TempProject::empty(r#"{"name":"ci-test","version":"1.0.0"}"#);
    project.write_file(
        ".env",
        "PUBLIC_URL=https://example.test\nAPI_KEY=local-key\n",
    );

    let output = lpm(&project)
        .env_remove("GITHUB_ACTIONS")
        .env_remove("VERCEL")
        .args(["env", "print", "--ci"])
        .output()
        .expect("failed to run lpm env print --ci");

    assert!(
        output.status.success(),
        "lpm env print --ci failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("export API_KEY=local-key")
            && stdout.contains("export PUBLIC_URL=https://example.test"),
        "shell output must stay machine-consumable on stdout, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Emitted 2 environment variables for generic CI"),
        "env print --ci shell path must report the generic CI terminus, got:\n{stderr}"
    );
}

#[test]
fn ci_env_output_writes_dotenv_file_for_selected_env_mode() {
    let project = TempProject::empty(r#"{"name":"ci-test","version":"1.0.0"}"#);
    project.write_file(".env", "SHARED=base\n");
    project.write_file(
        ".env.production",
        "API_URL=https://prod.example.test\nGREETING=hello world\n",
    );

    let output = lpm(&project)
        .args(["env", "export", "--ci", "--env=production", "ci.env"])
        .output()
        .expect("failed to run lpm env export --ci");

    assert!(
        output.status.success(),
        "lpm env export --ci failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assert_eq!(
        project.read_file("ci.env"),
        concat!(
            "API_URL=https://prod.example.test\n",
            "GREETING=\"hello world\"\n",
            "SHARED=base"
        )
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Wrote 3 vars to ci.env"),
        "env export --ci must report the file write, got:\n{stderr}"
    );
}

#[test]
fn ci_setup_github_actions_uses_project_vault_id_and_requested_env_name() {
    let project = TempProject::empty(r#"{"name":"ci-test","version":"1.0.0"}"#);
    project.write_file("lpm.json", r#"{ "vault": "vault-123" }"#);

    let output = lpm(&project)
        .args(["setup", "ci", "github-actions", "--env=preview"])
        .output()
        .expect("failed to run lpm setup ci github-actions");

    assert!(
        output.status.success(),
        "lpm setup ci github-actions failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("GitHub Actions OIDC Setup"),
        "setup output must identify the GitHub Actions snippet, got:\n{stdout}"
    );
    assert!(
        stdout.contains("lpm env pull --oidc --env=preview --output=.env"),
        "setup output must thread the requested env name through the pull step, got:\n{stdout}"
    );
    assert!(
        stdout.contains("LPM_VAULT_ID: \"vault-123\""),
        "setup output must use the project vault id when present, got:\n{stdout}"
    );
    assert!(
        stdout.contains("LPM_OIDC_POLICY_ID: ${{ vars.LPM_OIDC_POLICY_ID }}"),
        "setup output must read the server-issued policy ID from GitHub configuration, got:\n{stdout}"
    );
    assert!(
        stdout.contains("LPM_OIDC_POLICY_ID repository variable"),
        "setup output must recommend a repository variable for a job without an environment, got:\n{stdout}"
    );
    assert!(
        stdout.contains(
            "lpm env oidc allow --allow-server-decryption --provider=github --repo=<owner/repo> \
             --workflow=.github/workflows/deploy.yml --branch=main --env=preview"
        ),
        "setup output must print a runnable command that authorizes the workflow path displayed above it, got:\n{stdout}"
    );
}

#[test]
fn ci_setup_github_actions_emits_complete_job_with_default_runner() {
    let project = TempProject::empty(r#"{"name":"ci-runner","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["setup", "ci", "github-actions"])
        .output()
        .expect("failed to run lpm setup ci github-actions");

    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .contains("jobs:\n    deploy:\n      runs-on: ubuntu-latest\n      permissions:"),
        "GitHub Actions setup must emit a complete job with the default runner:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn ci_setup_github_actions_env_name_cannot_inject_terminal_rows() {
    let project = TempProject::empty(r#"{"name":"ci-controls","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args([
            "setup",
            "ci",
            "github-actions",
            &format!("--env={HOSTILE_ENV_NAME}"),
        ])
        .output()
        .expect("failed to run GitHub Actions setup with terminal controls");

    assert!(!output.status.success(), "invalid environment must fail");
    assert!(
        output.stdout.is_empty(),
        "no unsafe workflow must be printed"
    );
}

// ─── setup ci gitlab ──────────────────────────────────────────────────

#[test]
fn ci_setup_gitlab_emits_id_tokens_block_and_authorization_command() {
    let project = TempProject::empty(r#"{"name":"ci-gitlab","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["setup", "ci", "gitlab"])
        .output()
        .expect("failed to run lpm setup ci gitlab");

    assert!(
        output.status.success(),
        "lpm setup ci gitlab failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("GitLab CI OIDC Setup"),
        "setup output must identify the GitLab CI snippet, got:\n{stdout}"
    );
    assert!(
        stdout.contains("LPM_OIDC_TOKEN") && stdout.contains("aud: https://lpm.dev"),
        "setup snippet must declare the `LPM_OIDC_TOKEN` id_tokens block, got:\n{stdout}"
    );
    assert!(
        stdout.contains(
            "  id_tokens:\n    # For `lpm env pull --oidc` and `lpm publish`.\n    LPM_OIDC_TOKEN:\n      aud: https://lpm.dev\n"
        ) && stdout.contains(
            "    # takes each token once, so one LPM command in this job can read with it.\n    LPM_OIDC_READ_TOKEN:\n      aud: https://lpm.dev\n  script:"
        ),
        "setup snippet must declare each id_tokens entry with LPM's audience and say what it's for, got:\n{stdout}"
    );
    assert!(
        stdout.contains("LPM_OIDC_POLICY_ID")
            && stdout.contains("Mark it protected only when every allowed ref is protected"),
        "setup output must explain when GitLab variable protection is compatible with allowed refs, got:\n{stdout}"
    );
    assert!(
        stdout.contains("lpm env oidc allow --allow-server-decryption --provider=gitlab")
            && stdout.contains("--project-id=<numeric-project-id>")
            && !stdout.contains("--repo=<project-path>")
            && !stdout.contains("--workflow="),
        "setup output must print the matching authorization command, got:\n{stdout}"
    );
}

#[test]
fn ci_setup_gitlab_with_env_flag_threads_the_env_name() {
    let project = TempProject::empty(r#"{"name":"ci-gitlab","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["setup", "ci", "gitlab", "--env=staging"])
        .output()
        .expect("failed to run lpm setup ci gitlab --env=staging");

    assert!(output.status.success(), "setup ci gitlab --env failed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("--env=staging"),
        "setup output must thread the requested env name into the pull step + authorization command, got:\n{stdout}"
    );
}

#[test]
fn ci_setup_gitlab_env_name_cannot_inject_terminal_rows() {
    let project = TempProject::empty(r#"{"name":"ci-controls","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args([
            "setup",
            "ci",
            "gitlab",
            &format!("--env={HOSTILE_ENV_NAME}"),
        ])
        .output()
        .expect("failed to run GitLab setup with terminal controls");

    assert!(!output.status.success(), "invalid environment must fail");
    assert!(
        output.stdout.is_empty(),
        "no unsafe workflow must be printed"
    );
}

#[test]
fn ci_setup_unknown_platform_fails_with_helpful_message() {
    let project = TempProject::empty(r#"{"name":"ci","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["setup", "ci", "bitbucket"])
        .output()
        .expect("failed to run lpm setup ci bitbucket");

    assert!(
        !output.status.success(),
        "unknown CI platform must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("github-actions") && stderr.contains("gitlab"),
        "stderr must list valid platforms, got:\n{stderr}",
    );
}

#[test]
fn ci_setup_unknown_platform_under_json_emits_error_envelope_on_stdout() {
    let project = TempProject::empty(r#"{"name":"ci","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "setup", "ci", "bitbucket"])
        .output()
        .expect("failed to run lpm --json setup ci bitbucket");

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("--json setup ci unknown error path must emit JSON: {e}\n---\n{stdout}")
    });
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], serde_json::json!("usage"));
    assert_eq!(envelope["kind"], serde_json::json!("invalid_value"));
    assert_eq!(
        envelope["valid_values"],
        serde_json::json!(["npmrc", "github-actions", "gitlab", "vercel"]),
        "error must list valid platforms, got: {envelope}",
    );
}

#[test]
fn ci_setup_workflow_targets_and_aliases_reject_registry_and_oidc_flags() {
    let project = TempProject::empty(r#"{"name":"ci-flags","version":"1.0.0"}"#);
    let cases: &[(&str, &[&str], &str)] = &[
        (
            "github-actions --oidc",
            &["setup", "ci", "github-actions", "--oidc"],
            "--oidc",
        ),
        (
            "github --registry",
            &[
                "setup",
                "ci",
                "github",
                "--registry",
                "https://registry.example.test",
            ],
            "--registry",
        ),
        (
            "gha -r",
            &["setup", "ci", "gha", "-r", "https://registry.example.test"],
            "--registry",
        ),
        (
            "gitlab --oidc",
            &["setup", "ci", "gitlab", "--oidc"],
            "--oidc",
        ),
        (
            "gitlab-ci --registry",
            &[
                "setup",
                "ci",
                "gitlab-ci",
                "--registry",
                "https://registry.example.test",
            ],
            "--registry",
        ),
        (
            "global --registry",
            &[
                "--registry",
                "https://registry.example.test",
                "setup",
                "ci",
                "github-actions",
            ],
            "--registry",
        ),
    ];

    for (case, args, rejected_flag) in cases {
        let output = lpm(&project)
            .args(*args)
            .output()
            .unwrap_or_else(|error| panic!("failed to run {case}: {error}"));

        assert!(!output.status.success(), "{case} must fail");
        assert!(
            String::from_utf8_lossy(&output.stdout).trim().is_empty(),
            "{case} must fail before it prints a workflow fragment"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(rejected_flag),
            "{case} error must name {rejected_flag}, got:\n{stderr}"
        );
    }
}

#[test]
fn ci_setup_workflow_target_accepts_ambient_registry_configuration() {
    let project = TempProject::empty(r#"{"name":"ci-flags","version":"1.0.0"}"#);

    let output = lpm(&project)
        .env("LPM_REGISTRY_URL", "https://registry.example.test")
        .args(["setup", "ci", "github-actions"])
        .output()
        .expect("failed to run GitHub Actions setup with ambient registry configuration");

    assert!(
        output.status.success(),
        "ambient registry configuration is not an explicit target flag:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("GitHub Actions OIDC Setup"),
        "workflow target must still print its fragment"
    );
}

#[test]
fn ci_setup_workflow_flag_rejection_under_json_emits_stable_error() {
    let project = TempProject::empty(r#"{"name":"ci-flags","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "setup", "ci", "github-actions", "--oidc"])
        .output()
        .expect("failed to run JSON GitHub Actions setup with --oidc");

    assert_eq!(
        output.status.code(),
        Some(2),
        "irrelevant --oidc is a usage error"
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|error| {
        panic!("workflow flag rejection must emit JSON: {error}\n---\n{stdout}")
    });
    assert_eq!(envelope["error_code"], serde_json::json!("usage"));
    assert_eq!(envelope["kind"], serde_json::json!("argument_conflict"));
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("--oidc") && error.contains("github-actions")),
        "error must identify the irrelevant flag and target: {envelope}"
    );
    insta::assert_json_snapshot!("setup_ci_workflow_rejects_oidc_json", envelope);
}

// ─── setup ci vercel ──────────────────────────────────────────────────

#[test]
fn ci_setup_vercel_pulls_each_deployment_environment_s_own_env_in_the_build_command() {
    let project = TempProject::empty(r#"{"name":"ci-vercel","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["setup", "ci", "vercel"])
        .output()
        .expect("failed to run lpm setup ci vercel");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "lpm setup ci vercel failed:\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(stdout.contains("vercel.json"), "{stdout}");
    assert!(
        stdout.contains(
            r#""installCommand": "npm install -g @lpm-registry/cli && \"$(npm prefix -g)/bin/lpm\" install""#
        ),
        "installs must go through the LPM just installed, which reads private packages through a read policy: {stdout}"
    );
    assert!(
        stdout.contains(r#""buildCommand": "\"$(npm prefix -g)/bin/lpm\" env pull --oidc"#),
        "the build command must run the LPM the install step installed, not one in node_modules/.bin: {stdout}"
    );
    assert!(stdout.contains("LPM_OIDC_READ_POLICY_ID"), "{stdout}");
    assert!(
        stdout.contains(r#"--env=\"${VERCEL_TARGET_ENV:?"#),
        "a build without VERCEL_TARGET_ENV must stop rather than pull the default env: {stdout}"
    );
    assert!(
        !stdout.contains("LPM_INSTALL_VERSION"),
        "a pinned version stops installing once the installer's floor passes it: {stdout}"
    );
    assert!(
        stdout.contains("--provider=vercel --team=<team-slug> --project=<project-name> --vercel-env=production --env=production"),
        "{stdout}"
    );
    assert!(
        stdout.contains("--vercel-env=preview --allow-preview --env=preview")
            && stdout.contains("Every push to any branch builds a preview"),
        "preview builds need their own policy and a warning: {stdout}"
    );
    assert!(!project.path().join("vercel.json").exists());
}

#[test]
fn ci_setup_vercel_json_names_vercel_json_and_pulls_each_build_s_own_env() {
    let project = TempProject::empty(r#"{"name":"ci-vercel-json","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["setup", "ci", "vercel", "--json"])
        .output()
        .expect("failed to run lpm setup ci vercel --json");

    assert!(output.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("setup ci vercel must emit JSON");
    assert_eq!(envelope["platform"], "vercel");
    assert_eq!(envelope["workflow_path"], "vercel.json");
    let workflow: serde_json::Value = serde_json::from_str(envelope["workflow"].as_str().unwrap())
        .expect("the workflow is a vercel.json document");
    assert!(
        workflow["buildCommand"]
            .as_str()
            .is_some_and(|command| command.contains("--env=\"${VERCEL_TARGET_ENV:?")),
        "{workflow}"
    );
    assert_eq!(envelope["environment"], "$VERCEL_TARGET_ENV");
    insta::assert_json_snapshot!("setup_ci_vercel_json", envelope);
}

#[test]
fn ci_setup_vercel_with_an_explicit_env_never_suggests_giving_preview_builds_that_env() {
    let project = TempProject::empty(r#"{"name":"ci-vercel-env","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["setup", "ci", "vercel", "--env=production", "--json"])
        .output()
        .expect("failed to run lpm setup ci vercel --env=production");

    assert!(output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let instruction = envelope["policy_instruction"].as_str().unwrap();
    assert!(
        !instruction.contains("--allow-preview --env=production"),
        "{instruction}"
    );
    assert!(
        instruction.contains("pulls the env production in every deployment environment"),
        "{instruction}"
    );
    assert_eq!(envelope["environment"], "production");
}

#[test]
fn ci_setup_without_platform_arg_fails_with_usage_message() {
    let project = TempProject::empty(r#"{"name":"ci","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["setup", "ci"])
        .output()
        .expect("failed to run lpm setup ci (no platform)");

    assert_eq!(
        output.status.code(),
        Some(2),
        "setup ci without platform is a usage error"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("usage lpm setup ci <TARGET>"),
        "stderr must show usage, got:\n{stderr}",
    );
}

#[test]
fn ci_without_lockfile_fails_as_frozen_install() {
    let project = TempProject::empty(r#"{"name":"ci-frozen","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("failed to run lpm ci");

    assert!(
        !output.status.success(),
        "lpm ci must fail when the frozen lockfile is missing"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Frozen lockfile") && stderr.contains("lpm.lock"),
        "stderr must explain that lpm ci is a frozen install requiring lpm.lock, got:\n{stderr}"
    );
}

#[test]
fn ci_setup_workflows_emit_structured_json() {
    let project = TempProject::empty(r#"{"name":"ci-json"}"#);
    for target in ["github-actions", "gha", "gitlab", "gitlab-ci", "vercel"] {
        let output = lpm(&project)
            .args(["setup", "ci", target, "--env=preview", "--json"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let result: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("workflow JSON");
        assert_eq!(result["success"], true);
        assert_eq!(result["environment"], "preview");
        assert!(
            result["workflow"]
                .as_str()
                .unwrap()
                .contains("--env=preview")
        );
        assert!(
            result["authorization_command"]
                .as_str()
                .unwrap()
                .contains("--env=preview")
        );
        assert!(
            result["policy_instruction"]
                .as_str()
                .unwrap()
                .contains("LPM_OIDC_POLICY_ID")
        );
        assert!(!project.path().join(".github").exists());
    }
}

#[test]
fn ci_setup_rejects_shell_active_environment_names() {
    let project = TempProject::empty(r#"{"name":"ci-input"}"#);
    for target in ["github-actions", "gitlab", "vercel"] {
        for environment in [
            "production;printf injected",
            "$(id)",
            "../prod",
            "__index__",
            "",
        ] {
            let output = lpm(&project)
                .args(["setup", "ci", target, "--env", environment])
                .output()
                .unwrap();
            assert!(
                !output.status.success(),
                "accepted {target} environment {environment:?}"
            );
            assert!(output.stdout.is_empty());
        }
    }
}

#[test]
fn ci_setup_github_rejects_invalid_manifest_instead_of_printing_a_placeholder() {
    let project = TempProject::empty(r#"{"name":"ci-manifest"}"#);
    for manifest in ["{", r#"{"vault":42}"#, r#"{"vault":"../other"}"#] {
        project.write_file("lpm.json", manifest);
        let output = lpm(&project)
            .args(["setup", "ci", "github-actions"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted manifest {manifest}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn ci_setup_github_quotes_vault_values_and_rejects_expressions() {
    let project = TempProject::empty(r#"{"name":"ci-yaml"}"#);
    project.write_file("lpm.json", r##"{"vault":"#selected"}"##);
    let output = lpm(&project)
        .args(["setup", "ci", "github-actions"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("LPM_VAULT_ID: \"#selected\""));
    project.write_file("lpm.json", r#"{"vault":"${{ secrets.UNRELATED }}"}"#);
    let output = lpm(&project)
        .args(["setup", "ci", "github-actions"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn ci_setup_gitlab_prints_a_copyable_yaml_job() {
    let project = TempProject::empty(r#"{"name":"ci-yaml"}"#);
    let output = lpm(&project)
        .args(["setup", "ci", "gitlab"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("\ndeploy:\n  id_tokens:"));
}

#[tokio::test]
async fn ci_at_workspace_root_installs_all_workspace_members_from_frozen_lockfile() {
    let registry = MockRegistry::start().await;
    let leaf_tarball = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "leaf-pkg", "version": "1.0.0" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    );
    registry
        .with_package("leaf-pkg", "1.0.0", &leaf_tarball)
        .await;

    let workspace = TempProject::empty(
        r#"{
            "name": "mono-ci-root",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    workspace.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@mono/app",
            "version": "1.0.0",
            "dependencies": { "leaf-pkg": "1.0.0" }
        }"#,
    );

    let install = lpm_with_registry(&workspace, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "seed install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr),
    );
    assert!(workspace.path().join("lpm.lock").exists());
    assert!(
        workspace
            .path()
            .join("packages/app/node_modules/leaf-pkg/package.json")
            .exists()
    );

    std::fs::remove_dir_all(workspace.path().join("packages/app/node_modules")).unwrap();
    if workspace.path().join("node_modules").exists() {
        std::fs::remove_dir_all(workspace.path().join("node_modules")).unwrap();
    }

    let lockfile_before = std::fs::read(workspace.path().join("lpm.lock")).unwrap();
    let ci = lpm_with_registry(&workspace, &registry.url())
        .args(["ci", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        ci.status.success(),
        "lpm ci at workspace root failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    assert!(
        workspace
            .path()
            .join("packages/app/node_modules/leaf-pkg/package.json")
            .exists(),
        "lpm ci at a workspace root must install and link workspace member dependencies"
    );
    assert_eq!(
        std::fs::read(workspace.path().join("lpm.lock")).unwrap(),
        lockfile_before,
        "lpm ci must preserve lpm.lock byte-for-byte"
    );
    let json: serde_json::Value =
        serde_json::from_slice(&ci.stdout).expect("lpm ci --json must emit valid JSON");
    assert_eq!(json["success"], true);
    assert_eq!(json["recursive"], true);
    let targets = json["targets"].as_array().expect("targets array");
    assert!(targets.iter().any(|t| t["kind"] == "root"));
    assert!(targets.iter().any(|t| t["name"] == "@mono/app"));
}

#[tokio::test]
async fn ci_treats_empty_workspaces_and_unlisted_pnpm_subdir_as_single_project() {
    let registry = MockRegistry::start().await;
    let leaf_tarball = make_tarball_from_pkg_json(
        serde_json::json!({ "name": "leaf-pkg", "version": "1.0.0" }),
        &[("index.js", b"module.exports = 'leaf';\n")],
    );
    registry
        .with_package("leaf-pkg", "1.0.0", &leaf_tarball)
        .await;

    // Case 1: `"workspaces": []` is not a workspace and must run single-project ci.
    let empty_ws = TempProject::empty(
        r#"{
            "name": "empty-ws-pkg",
            "version": "1.0.0",
            "workspaces": [],
            "dependencies": { "leaf-pkg": "1.0.0" }
        }"#,
    );
    let seed = lpm_with_registry(&empty_ws, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(seed.status.success());
    std::fs::remove_dir_all(empty_ws.path().join("node_modules")).unwrap();
    let ci_empty = lpm_with_registry(&empty_ws, &registry.url())
        .args(["ci", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        ci_empty.status.success(),
        "lpm ci on workspaces:[] failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_empty.stdout),
        String::from_utf8_lossy(&ci_empty.stderr),
    );
    let empty_json: serde_json::Value = serde_json::from_slice(&ci_empty.stdout).unwrap();
    assert!(
        empty_json.get("recursive").is_none(),
        "workspaces:[] must dispatch single-project ci, got {empty_json}"
    );
    assert!(
        empty_ws
            .path()
            .join("node_modules/leaf-pkg/package.json")
            .exists()
    );

    // Case 2: an unlisted directory under an ancestor pnpm-workspace.yaml must run single-project ci.
    let pnpm_parent = TempProject::empty(r#"{"name":"pnpm-root","private":true}"#);
    pnpm_parent.write_file("pnpm-workspace.yaml", "packages:\n  - packages/*\n");
    pnpm_parent.write_file(
        "packages/listed/package.json",
        r#"{"name":"@p/listed","version":"1.0.0"}"#,
    );
    pnpm_parent.write_file(
        "standalone/package.json",
        r#"{"name":"standalone","version":"1.0.0","dependencies":{"leaf-pkg":"1.0.0"}}"#,
    );
    let standalone_dir = pnpm_parent.path().join("standalone");
    let seed_standalone = lpm_with_registry(&pnpm_parent, &registry.url())
        .current_dir(&standalone_dir)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        seed_standalone.status.success(),
        "seed install in unlisted subdir failed: {}",
        String::from_utf8_lossy(&seed_standalone.stderr)
    );
    std::fs::remove_dir_all(standalone_dir.join("node_modules")).unwrap();
    let ci_standalone = lpm_with_registry(&pnpm_parent, &registry.url())
        .current_dir(&standalone_dir)
        .args(["ci", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        ci_standalone.status.success(),
        "lpm ci in unlisted pnpm subdir failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_standalone.stdout),
        String::from_utf8_lossy(&ci_standalone.stderr),
    );
    let standalone_json: serde_json::Value = serde_json::from_slice(&ci_standalone.stdout).unwrap();
    assert!(
        standalone_json.get("recursive").is_none(),
        "unlisted subdir under pnpm-workspace.yaml must not run recursive ci, got {standalone_json}"
    );
    assert!(
        standalone_dir
            .join("node_modules/leaf-pkg/package.json")
            .exists()
    );

    // Case 3: a standalone project nested inside a listed pnpm member (`packages/listed/examples/demo`)
    // is NOT a declared workspace member and must use its own lockfile under both `lpm install` and `lpm ci`.
    pnpm_parent.write_file(
        "packages/listed/examples/demo/package.json",
        r#"{"name":"nested-demo","version":"1.0.0","dependencies":{"leaf-pkg":"1.0.0"}}"#,
    );
    let demo_dir = pnpm_parent.path().join("packages/listed/examples/demo");
    let seed_demo = lpm_with_registry(&pnpm_parent, &registry.url())
        .current_dir(&demo_dir)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        seed_demo.status.success(),
        "seed install in nested standalone demo failed: {}",
        String::from_utf8_lossy(&seed_demo.stderr)
    );
    assert!(
        demo_dir.join("lpm.lock").exists(),
        "nested standalone project must write its own lpm.lock"
    );
    assert!(
        !pnpm_parent.path().join("lpm.lock").exists(),
        "nested standalone project must not write to the outer workspace root lpm.lock"
    );
    std::fs::remove_dir_all(demo_dir.join("node_modules")).unwrap();
    let ci_demo = lpm_with_registry(&pnpm_parent, &registry.url())
        .current_dir(&demo_dir)
        .args(["ci", "--json", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        ci_demo.status.success(),
        "lpm ci in nested standalone demo failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_demo.stdout),
        String::from_utf8_lossy(&ci_demo.stderr),
    );
    let demo_json: serde_json::Value = serde_json::from_slice(&ci_demo.stdout).unwrap();
    assert!(
        demo_json.get("recursive").is_none(),
        "nested standalone demo must not run recursive ci, got {demo_json}"
    );
    assert!(demo_dir.join("node_modules/leaf-pkg/package.json").exists());
}

#[tokio::test]
async fn ci_mismatch_hint_omits_rejected_no_frozen_lockfile_flag() {
    let mock = MockRegistry::start().await;
    let ms = support::mock_registry::make_tarball("ms", "2.1.3");
    let chalk = support::mock_registry::make_tarball("chalk", "5.3.0");
    mock.with_package("ms", "2.1.3", &ms).await;
    mock.with_package("chalk", "5.3.0", &chalk).await;

    let project = TempProject::empty(
        r#"{
            "name": "ci-hint-check",
            "version": "1.0.0",
            "dependencies": { "ms": "2.1.3" }
        }"#,
    );
    let seed = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("seed lockfile");
    assert!(seed.status.success());

    project.write_file(
        "package.json",
        r#"{
            "name": "ci-hint-check",
            "version": "1.0.0",
            "dependencies": { "ms": "2.1.3", "chalk": "5.3.0" }
        }"#,
    );
    let ci = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run lpm ci on drifted manifest");
    assert!(!ci.status.success(), "lpm ci must fail on manifest drift");
    let stderr = String::from_utf8_lossy(&ci.stderr);
    assert!(
        stderr.contains("lpm install"),
        "lpm ci mismatch hint should point to lpm install:\n{stderr}"
    );
    assert!(
        !stderr.contains("--no-frozen-lockfile"),
        "lpm ci mismatch hint must not recommend rejected --no-frozen-lockfile flag:\n{stderr}"
    );
}

#[tokio::test]
async fn workspace_root_peer_provider_passes_ci_prod_and_unrelated_root_dep_addition() {
    let mock = MockRegistry::start().await;
    let react_tarball = support::mock_registry::make_tarball("react", "18.2.0");
    let chalk_tarball = support::mock_registry::make_tarball("chalk", "5.3.0");
    let ms_tarball = support::mock_registry::make_tarball("ms", "2.1.3");
    let plugin_tarball = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "ui-plugin",
            "version": "1.0.0",
            "peerDependencies": { "react": "^18.0.0" }
        }),
        &[],
    );
    let plugin_metadata = serde_json::json!({
        "name": "ui-plugin",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "ui-plugin",
                "version": "1.0.0",
                "peerDependencies": { "react": "^18.0.0" },
                "dist": {
                    "tarball": mock.tarball_url("ui-plugin", "1.0.0"),
                    "integrity": support::mock_registry::compute_integrity(&plugin_tarball)
                }
            }
        }
    });
    mock.with_package("react", "18.2.0", &react_tarball).await;
    mock.with_package("chalk", "5.3.0", &chalk_tarball).await;
    mock.with_package("ms", "2.1.3", &ms_tarball).await;
    mock.with_package_metadata_and_tarballs(
        "ui-plugin",
        plugin_metadata,
        &[("1.0.0", plugin_tarball)],
    )
    .await;

    let project = TempProject::empty(
        r#"{
            "name": "peer-ws",
            "private": true,
            "workspaces": ["packages/*"],
            "dependencies": { "react": "^18.0.0" },
            "devDependencies": { "chalk": "^5.0.0" }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@peer-ws/app",
            "version": "1.0.0",
            "dependencies": { "ui-plugin": "1.0.0" }
        }"#,
    );

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("workspace install");
    assert!(
        install.status.success(),
        "workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );

    let ci_prod = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--prod", "--no-skills", "--no-security-summary"])
        .output()
        .expect("workspace lpm ci --prod");
    assert!(
        ci_prod.status.success(),
        "lpm ci --prod must succeed when workspace members consume root peer providers:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_prod.stdout),
        String::from_utf8_lossy(&ci_prod.stderr)
    );

    let add_root = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "ms@2.1.3",
            "-w",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("add unrelated dep to workspace root");
    assert!(
        add_root.status.success(),
        "adding unrelated dep to root failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&add_root.stdout),
        String::from_utf8_lossy(&add_root.stderr)
    );

    let ci_after_root_add = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("workspace lpm ci after adding unrelated root dep");
    assert!(
        ci_after_root_add.status.success(),
        "lpm ci must succeed after adding an unrelated root dep:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_after_root_add.stdout),
        String::from_utf8_lossy(&ci_after_root_add.stderr)
    );
}

#[tokio::test]
async fn install_exact_latest_is_idempotent_and_cli_registry_flag_warns_for_npm_packages() {
    let mock = MockRegistry::start().await;
    let ms_tarball = support::mock_registry::make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &ms_tarball).await;

    let project = TempProject::empty(r#"{"name":"exact-latest-test","version":"1.0.0"}"#);
    for attempt in 1..=2 {
        let out = lpm_with_registry(&project, &mock.url())
            .args([
                "install",
                "ms@latest",
                "--exact",
                "--no-skills",
                "--no-security-summary",
            ])
            .output()
            .expect("run lpm install ms@latest --exact");
        assert!(
            out.status.success(),
            "attempt {attempt} of `lpm install ms@latest --exact` failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // (a) `lpm --registry https://lpm.dev install ms@2.1.3` must still resolve npm packages
    // via .npmrc / npm registry (never 404 against https://lpm.dev) and print a clear notice
    // naming https://lpm.dev.
    let lpm_reg_project = TempProject::empty(r#"{"name":"lpm-reg-test","version":"1.0.0"}"#);
    lpm_reg_project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    let lpm_reg_out = lpm(&lpm_reg_project)
        .args([
            "--registry",
            "https://lpm.dev",
            "install",
            "ms@2.1.3",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run lpm --registry https://lpm.dev install ms@2.1.3");
    assert!(
        lpm_reg_out.status.success(),
        "lpm --registry https://lpm.dev install ms@2.1.3 must succeed via npm registry:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&lpm_reg_out.stdout),
        String::from_utf8_lossy(&lpm_reg_out.stderr)
    );
    assert!(
        lpm_reg_project
            .path()
            .join("node_modules/ms/package.json")
            .exists()
    );
    let lpm_reg_stderr = String::from_utf8_lossy(&lpm_reg_out.stderr);
    assert!(
        lpm_reg_stderr.contains("https://lpm.dev")
            && lpm_reg_stderr.contains("NPM_CONFIG_REGISTRY"),
        "expected stderr notice naming https://lpm.dev and NPM_CONFIG_REGISTRY:\n{lpm_reg_stderr}"
    );

    // (b) `lpm install ms@2.1.3 --registry http://localhost:9` prints the notice naming
    // http://localhost:9 and `--help` clearly documents LPM.dev registry vs NPM_CONFIG_REGISTRY.
    let localhost_project =
        TempProject::empty(r#"{"name":"localhost-reg-test","version":"1.0.0"}"#);
    localhost_project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    let localhost_out = lpm(&localhost_project)
        .args([
            "install",
            "ms@2.1.3",
            "--registry",
            "http://localhost:9",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run lpm install ms@2.1.3 --registry http://localhost:9");
    assert!(
        localhost_out.status.success(),
        "install with .npmrc mock should succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&localhost_out.stdout),
        String::from_utf8_lossy(&localhost_out.stderr)
    );
    let localhost_stderr = String::from_utf8_lossy(&localhost_out.stderr);
    assert!(
        localhost_stderr.contains("http://localhost:9")
            && localhost_stderr.contains("NPM_CONFIG_REGISTRY"),
        "expected stderr notice naming http://localhost:9 and NPM_CONFIG_REGISTRY:\n{localhost_stderr}"
    );

    let help_out = lpm(&localhost_project)
        .args(["install", "--help"])
        .output()
        .expect("run lpm install --help");
    assert!(help_out.status.success());
    let help_stdout = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_stdout.contains("LPM.dev registry") && help_stdout.contains("NPM_CONFIG_REGISTRY"),
        "--help for --registry must explain LPM.dev registry vs NPM_CONFIG_REGISTRY:\n{help_stdout}"
    );
}
