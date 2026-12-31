#[allow(unused_imports)]
use crate::support;

use support::assertions::parse_json_output;
use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, lpm, lpm_with_registry, write_signed_typosquat_guard_posture};

fn enable_typosquat_guard(project: &TempProject) {
    lpm(project)
        .args(["config", "typosquat", "--set", "on"])
        .assert()
        .success();
}

#[tokio::test]
async fn install_default_allows_suspicious_package_name_without_approval() {
    let mock = MockRegistry::start().await;
    mock.with_package("axois", "1.0.0", &make_tarball("axois", "1.0.0"))
        .await;
    let project = TempProject::empty(r#"{"name":"default-guard","version":"1.0.0"}"#);

    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "axois",
            "--json",
            "--no-security-summary",
            "--no-skills",
        ])
        .assert()
        .success();
    assert!(project.file_exists("node_modules/axois/package.json"));
    assert!(project.read_file("package.json").contains("axois"));
}

#[test]
fn install_json_rejects_new_cli_arg_typosquat_before_manifest_mutation() {
    let project =
        TempProject::empty(r#"{"name":"typosquat-cli","version":"1.0.0","dependencies":{}}"#);

    enable_typosquat_guard(&project);

    let output = lpm(&project)
        .args(["install", "axois", "--json"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        !output.status.success(),
        "typosquat install must fail before network\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["schema_version"], serde_json::json!(1));
    assert_eq!(json["error_code"], "typosquat_suspected");
    assert_eq!(json["error"]["findings"][0]["package"], "axois");
    assert_eq!(json["error"]["findings"][0]["similar_to"], "axios");
    assert_eq!(
        json["error"]["findings"][0]["technique"],
        "adjacent_transposition"
    );
    assert_eq!(json["next_steps"][0]["command"], "lpm install axios");
    assert!(
        !project.read_file("package.json").contains("axois"),
        "guard must run before package.json is mutated"
    );

    let mut snapshot = json;
    snapshot["error"]["config_path"] = serde_json::json!("[PROJECT]/lpm.toml");
    insta::assert_json_snapshot!(snapshot, @r###"
        {
          "schema_version": 1,
          "success": false,
          "error_code": "typosquat_suspected",
          "error": {
            "code": "TYPOSQUAT_SUSPECTED",
            "message": "suspicious package name 'axois' looks like 'axios'",
            "findings": [
              {
                "package": "axois",
                "similar_to": "axios",
                "technique": "adjacent_transposition",
                "source": "cli"
              }
            ],
            "config_path": "[PROJECT]/lpm.toml",
            "allow_example": "[[policy.typosquat.allow]]\npackage = \"axois\"\nsimilar-to = \"axios\"\nreason = \"Intentional package\"",
            "suggested_command": "lpm install axios"
          },
          "next_steps": [
            {
              "description": "Install the suggested package",
              "command": "lpm install axios"
            }
          ],
          "remediation": {
            "actor": "human",
            "summary": "Verify the intended package name before installing or allowlisting it.",
            "command": "lpm install axios"
          }
        }
        "###);
}

#[test]
fn install_json_rejects_manifest_direct_typosquat_before_lockfile_write() {
    let project = TempProject::empty(
        r#"{
            "name":"typosquat-manifest",
            "version":"1.0.0",
            "dependencies":{"axois":"^1.0.0"}
        }"#,
    );

    enable_typosquat_guard(&project);

    let output = lpm(&project)
        .args(["install", "--json"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        !output.status.success(),
        "manifest typosquat must fail before resolver/network\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "typosquat_suspected");
    assert_eq!(json["error"]["findings"][0]["package"], "axois");
    assert!(!project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn install_json_allows_manifest_alias_whose_local_name_resembles_target() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("vite", "1.0.0");
    mock.with_package("vite", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name":"typosquat-alias",
            "version":"1.0.0",
            "dependencies":{"vite7":"npm:vite@1.0.0"}
        }"#,
    );

    enable_typosquat_guard(&project);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "an npm alias must analyze its canonical target rather than its local key\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert!(project.file_exists("lpm.lock"));
}

#[test]
fn install_json_rejects_manifest_alias_with_suspicious_registry_target() {
    let project = TempProject::empty(
        r#"{
            "name":"typosquat-alias-target",
            "version":"1.0.0",
            "dependencies":{"http-client":"npm:axois@1.0.0"}
        }"#,
    );

    enable_typosquat_guard(&project);

    let output = lpm(&project)
        .args(["install", "--json"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        !output.status.success(),
        "a suspicious npm alias target must fail before resolver/network\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "typosquat_suspected");
    assert_eq!(json["error"]["findings"][0]["package"], "axois");
    assert!(!project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn install_json_env_can_disable_manifest_typosquat_analysis() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("axois", "1.0.0");
    mock.with_package("axois", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name":"typosquat-env-disabled",
            "version":"1.0.0",
            "dependencies":{"axois":"^1.0.0"}
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "0")
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "env-disabled typosquat analysis should allow install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert!(project.file_exists("lpm.lock"));
}

#[test]
fn install_json_force_floor_keeps_typosquat_guard_enabled_against_env_disable() {
    let project = TempProject::empty(
        r#"{
            "name":"typosquat-force-floor",
            "version":"1.0.0",
            "dependencies":{"axois":"^1.0.0"}
        }"#,
    );
    let config_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&config_dir).expect("create isolated LPM_HOME");
    std::fs::write(
        config_dir.join("config.toml"),
        "force-security-floor = true\n",
    )
    .expect("seed force floor config");

    enable_typosquat_guard(&project);

    let output = lpm(&project)
        .env("LPM_TYPOSQUAT_GUARD", "off")
        .args(["install", "--json"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        !output.status.success(),
        "force floor must keep typosquat analysis enabled despite env override\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "typosquat_suspected");
    assert_eq!(json["error"]["findings"][0]["package"], "axois");
}

#[tokio::test]
async fn install_json_global_config_can_disable_manifest_typosquat_analysis() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("axois", "1.0.0");
    mock.with_package("axois", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name":"typosquat-config-disabled",
            "version":"1.0.0",
            "dependencies":{"axois":"^1.0.0"}
        }"#,
    );
    let config_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&config_dir).expect("create isolated LPM_HOME");
    std::fs::write(
        config_dir.join("config.toml"),
        "typosquat-guard = \"off\"\n",
    )
    .expect("seed global typosquat config");
    write_signed_typosquat_guard_posture(&project, "off");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "config-disabled typosquat analysis should allow install\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert!(project.file_exists("lpm.lock"));
}

#[test]
fn install_json_global_config_off_requires_security_approval_after_approved_enable() {
    let project = TempProject::empty(
        r#"{
            "name":"typosquat-config-unapproved",
            "version":"1.0.0",
            "dependencies":{"axois":"^1.0.0"}
        }"#,
    );
    write_signed_typosquat_guard_posture(&project, "on");
    let config_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&config_dir).expect("create isolated LPM_HOME");
    std::fs::write(
        config_dir.join("config.toml"),
        "typosquat-guard = \"off\"\n",
    )
    .expect("seed global typosquat config");

    let output = lpm(&project)
        .args(["install", "--json"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        !output.status.success(),
        "unapproved typosquat-guard off must require security approval\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "security_approval_required");
}

#[tokio::test]
async fn install_json_allows_known_legitimate_prismjs_package() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("prismjs", "1.0.0");
    mock.with_package("prismjs", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name":"typosquat-legitimate",
            "version":"1.0.0",
            "dependencies":{}
        }"#,
    );

    enable_typosquat_guard(&project);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "prismjs",
            "--json",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install");

    assert!(
        output.status.success(),
        "legitimate prismjs install should pass typosquat guard\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert!(project.read_file("package.json").contains("prismjs"));
    assert!(project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn install_json_allows_exact_inquirer_package() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("inquirer", "1.0.0");
    mock.with_package("inquirer", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name":"typosquat-inquirer-exact",
            "version":"1.0.0",
            "dependencies":{}
        }"#,
    );

    enable_typosquat_guard(&project);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "inquirer",
            "--json",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install inquirer");

    assert!(
        output.status.success(),
        "exact inquirer install should pass typosquat guard\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert!(project.read_file("package.json").contains("inquirer"));
    assert!(project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn install_json_allows_popular_clean_enquirer_package() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("enquirer", "1.0.0");
    mock.with_package("enquirer", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name":"typosquat-enquirer-legitimate",
            "version":"1.0.0",
            "dependencies":{}
        }"#,
    );

    enable_typosquat_guard(&project);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "enquirer",
            "--json",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install enquirer");

    assert!(
        output.status.success(),
        "popular clean enquirer install should pass typosquat guard\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_ne!(
        json.get("error_code"),
        Some(&serde_json::json!("typosquat_suspected"))
    );
    assert!(project.read_file("package.json").contains("enquirer"));
    assert!(project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn install_json_allows_popular_clean_chat_package() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("chat", "1.0.0");
    mock.with_package("chat", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name":"typosquat-chat-legitimate",
            "version":"1.0.0",
            "dependencies":{}
        }"#,
    );

    enable_typosquat_guard(&project);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "chat",
            "--json",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install chat");

    assert!(
        output.status.success(),
        "popular clean chat install should pass typosquat guard\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_ne!(
        json.get("error_code"),
        Some(&serde_json::json!("typosquat_suspected"))
    );
    assert!(project.read_file("package.json").contains("chat"));
    assert!(project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn install_json_allows_legitimate_fsevents_package() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("fsevents", "2.3.3");
    mock.with_package("fsevents", "2.3.3", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name":"typosquat-fsevents-legitimate",
            "version":"1.0.0",
            "dependencies":{}
        }"#,
    );

    enable_typosquat_guard(&project);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "fsevents@2.3.3",
            "--json",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install fsevents");

    assert!(
        output.status.success(),
        "legitimate fsevents install should pass typosquat guard\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_ne!(
        json.get("error_code"),
        Some(&serde_json::json!("typosquat_suspected"))
    );
    assert!(project.read_file("package.json").contains("fsevents"));
    assert!(project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn install_json_allows_legitimate_short_serve_package() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("serve", "14.2.4");
    mock.with_package("serve", "14.2.4", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name":"typosquat-serve-legitimate",
            "version":"1.0.0",
            "dependencies":{}
        }"#,
    );

    enable_typosquat_guard(&project);

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "serve@14.2.4",
            "--json",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install serve");

    assert!(
        output.status.success(),
        "legitimate short serve install should pass typosquat guard\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["success"], true);
    assert_ne!(
        json.get("error_code"),
        Some(&serde_json::json!("typosquat_suspected"))
    );
    assert!(project.read_file("package.json").contains("serve"));
    assert!(project.file_exists("lpm.lock"));
}

#[tokio::test]
async fn install_ci_replay_allows_suspicious_direct_dependency_already_locked() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("axois", "1.0.0");
    mock.with_package("axois", "1.0.0", &tarball).await;

    let project = TempProject::empty(
        r#"{
            "name":"typosquat-locked",
            "version":"1.0.0",
            "dependencies":{"axois":"^1.0.0"}
        }"#,
    );
    project.write_file(
        "lpm.toml",
        r#"[[policy.typosquat.allow]]
package = "axois"
similar-to = "axios"
reason = "fixture package name"
"#,
    );

    let first = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run initial lpm install");
    assert!(
        first.status.success(),
        "allow-listed install should succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(project.file_exists("lpm.lock"));
    std::fs::remove_file(project.path().join("lpm.toml")).unwrap();

    let replay = lpm_with_registry(&project, &mock.url())
        .env("CI", "true")
        .args(["install", "--json", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run CI replay install");

    assert!(
        replay.status.success(),
        "CI replay must not fail typosquat guard when direct dep is locked\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr)
    );
    let json = parse_json_output(&replay.stdout);
    assert_eq!(json["success"], true);
    assert_ne!(
        json.get("error_code"),
        Some(&serde_json::json!("typosquat_suspected"))
    );
}

#[test]
fn install_json_rejects_flag_name_after_dashdash() {
    let project =
        TempProject::empty(r#"{"name":"typosquat-flag","version":"1.0.0","dependencies":{}}"#);

    let output = lpm(&project)
        .args(["--json", "install", "--", "--legacy-peer-deps"])
        .output()
        .expect("failed to run lpm install");

    assert!(
        !output.status.success(),
        "flag-shaped package name must fail\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "invalid_package_name");
    assert!(
        json["error"]
            .as_str()
            .is_some_and(|message| message.contains("command-line flag")),
        "error must explain flag-shaped package names: {json}"
    );
}

#[test]
fn add_json_rejects_new_source_package_typosquat_before_fetch() {
    let project =
        TempProject::empty(r#"{"name":"typosquat-add","version":"1.0.0","dependencies":{}}"#);

    enable_typosquat_guard(&project);

    let output = lpm(&project)
        .args(["add", "axois", "--json"])
        .output()
        .expect("failed to run lpm add");

    assert!(
        !output.status.success(),
        "source add typosquat must fail before fetch\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_json_output(&output.stdout);
    assert_eq!(json["error_code"], "typosquat_suspected");
    assert_eq!(json["error"]["findings"][0]["package"], "axois");
}

#[tokio::test]
async fn malformed_typosquat_match_constraints_fail_before_install_mutation() {
    let mock = MockRegistry::start().await;
    mock.with_package("axois", "1.0.0", &make_tarball("axois", "1.0.0"))
        .await;
    for constraint in [
        "similar-to = 1",
        "similar-to = false",
        "similar-to = []",
        "similar-to = {}",
        "similar_to = 1",
        "similar-to = 1\nsimilar_to = \"axios\"",
        "similar-to = \"axios\"\nsimilar_to = \"react\"",
    ] {
        let project = TempProject::empty(r#"{"name":"policy-host","version":"1.0.0"}"#);
        enable_typosquat_guard(&project);
        let manifest = project.read_file("package.json");
        project.write_file("lpm.toml", &format!("[[policy.typosquat.allow]]\npackage = \"axois\"\nreason = \"fixture\"\n{constraint}\n"));
        let output = lpm_with_registry(&project, &mock.url())
            .args(["install", "axois", "--json", "--no-skills"])
            .output()
            .unwrap();
        let value = parse_json_output(&output.stdout);
        assert!(
            !output.status.success(),
            "malformed match broadened approval: {constraint}: {value}"
        );
        assert!(
            value["error"]
                .as_str()
                .is_some_and(|s| s.contains("lpm.toml") && s.contains("similar")),
            "{constraint}: {value}"
        );
        assert_eq!(project.read_file("package.json"), manifest);
        assert!(!project.file_exists("lpm.lock"));
        assert!(!project.path().join("node_modules").exists());
    }
}

#[test]
fn malformed_typosquat_policy_shapes_and_names_fail_before_resolution() {
    for configuration in [
        "policy = 1",
        "policy = []",
        "[policy]\ntyposquat = false",
        "[policy]\ntyposquat = []",
        "[[policy.typosquat.allow]]\npackage = \"\"\nreason = \"fixture\"",
        "[[policy.typosquat.allow]]\npackage = \"bad name\"\nreason = \"fixture\"",
    ] {
        let project = TempProject::empty(r#"{"name":"policy-host","version":"1.0.0"}"#);
        enable_typosquat_guard(&project);
        let manifest = project.read_file("package.json");
        project.write_file("lpm.toml", configuration);
        let output = lpm(&project)
            .args(["install", "axois", "--json"])
            .output()
            .unwrap();
        let value = parse_json_output(&output.stdout);
        assert!(!output.status.success(), "{configuration}: {value}");
        assert!(
            value["error"]
                .as_str()
                .is_some_and(|s| s.contains("lpm.toml") && s.contains("policy")),
            "malformed config did not fail at the policy boundary: {configuration}: {value}"
        );
        assert_eq!(project.read_file("package.json"), manifest);
        assert!(!project.file_exists("lpm.lock"));
    }
}

#[tokio::test]
async fn typosquat_match_aliases_keep_scoped_and_unrestricted_exceptions_distinct() {
    let mock = MockRegistry::start().await;
    mock.with_package("axois", "1.0.0", &make_tarball("axois", "1.0.0"))
        .await;
    for (constraint, allowed) in [
        ("", true),
        ("similar-to = \"axios\"", true),
        ("similar_to = \"axios\"", true),
        ("similar-to = \"react\"", false),
    ] {
        let project = TempProject::empty(r#"{"name":"policy-host","version":"1.0.0"}"#);
        enable_typosquat_guard(&project);
        project.write_file("lpm.toml", &format!("[[policy.typosquat.allow]]\npackage = \"axois\"\nreason = \"fixture\"\n{constraint}\n"));
        let output = lpm_with_registry(&project, &mock.url())
            .args(["install", "axois", "--json", "--no-skills"])
            .output()
            .unwrap();
        let value = parse_json_output(&output.stdout);
        assert_eq!(output.status.success(), allowed, "{constraint}: {value}");
        if !allowed {
            assert_eq!(value["error_code"], "typosquat_suspected");
        }
    }
}

#[tokio::test]
async fn typosquat_env_on_blocks_lookalike_even_when_default_and_managed_policy_ignores_repo_allow()
{
    let mock = MockRegistry::start().await;
    mock.with_package("expres", "1.0.0", &make_tarball("expres", "1.0.0"))
        .await;

    let env_project = TempProject::empty(r#"{"name":"env-on-typo","version":"1.0.0"}"#);
    let env_out = lpm_with_registry(&env_project, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "on")
        .args(["install", "expres", "--json", "--no-skills"])
        .output()
        .unwrap();
    assert!(!env_out.status.success());
    let env_json = parse_json_output(&env_out.stdout);
    assert_eq!(env_json["error_code"], "typosquat_suspected");

    let managed_project = TempProject::empty(r#"{"name":"managed-typo","version":"1.0.0"}"#);
    let policy_path = managed_project.home().join(".lpm/security-policy.toml");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    std::fs::write(&policy_path, "typosquat-guard = \"on\"\n").unwrap();
    managed_project.write_file(
        "lpm.toml",
        "[[policy.typosquat.allow]]\npackage = \"expres\"\nsimilar-to = \"express\"\nreason = \"repo attempt\"\n",
    );
    let managed_blocked = lpm_with_registry(&managed_project, &mock.url())
        .args(["install", "expres", "--json", "--no-skills"])
        .output()
        .unwrap();
    assert!(!managed_blocked.status.success());
    let blocked_json = parse_json_output(&managed_blocked.stdout);
    assert_eq!(blocked_json["error_code"], "managed_policy_denied");

    std::fs::write(
        &policy_path,
        "typosquat-guard = \"on\"\n\n[[typosquat.allow]]\npackage = \"expres\"\nsimilar-to = \"express\"\nreason = \"admin approved\"\n",
    )
    .unwrap();
    let managed_allowed = lpm_with_registry(&managed_project, &mock.url())
        .args(["install", "expres", "--json", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        managed_allowed.status.success(),
        "managed [[typosquat.allow]] must allow package:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&managed_allowed.stdout),
        String::from_utf8_lossy(&managed_allowed.stderr),
    );
}

#[tokio::test]
async fn install_multiple_suspicious_packages_json_suggests_rewritten_command_and_surfaces_invalid_env_warning()
 {
    let mock = MockRegistry::start().await;
    mock.with_package("expres", "1.0.0", &make_tarball("expres", "1.0.0"))
        .await;
    mock.with_package("axois", "1.0.0", &make_tarball("axois", "1.0.0"))
        .await;

    let project = TempProject::empty(r#"{"name":"multi-typo","version":"1.0.0"}"#);
    let config_path = project.home().join(".lpm/config.toml");
    std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();
    std::fs::write(&config_path, "typosquat-guard = \"on\"\n").unwrap();
    let out = lpm_with_registry(&project, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "maybe-typo")
        .args(["install", "expres", "axois", "--json", "--no-skills"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        out.stderr.is_empty(),
        "JSON mode must not emit invalid env warning to stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = parse_json_output(&out.stdout);
    assert_eq!(json["error_code"], "typosquat_suspected");
    assert_eq!(
        json["error"]["suggested_command"],
        "lpm install express axios"
    );
    assert!(
        json["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|item| item["code"] == "typosquat_env_invalid")),
        "expected typosquat_env_invalid warning in JSON response: {json}"
    );
}

#[tokio::test]
async fn install_valid_package_json_surfaces_invalid_typosquat_env_warning_with_empty_stderr() {
    let mock = MockRegistry::start().await;
    mock.with_package("left-pad", "1.0.0", &make_tarball("left-pad", "1.0.0"))
        .await;

    let project = TempProject::empty(r#"{"name":"valid-typo-env","version":"1.0.0"}"#);
    let out = lpm_with_registry(&project, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "maybe-typo")
        .args(["install", "left-pad", "--json", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "valid package install must succeed with invalid LPM_TYPOSQUAT_GUARD:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "JSON mode must not emit invalid env warning to stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = parse_json_output(&out.stdout);
    assert_eq!(json["success"], true);
    assert!(
        json["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|item| {
                item.as_str().is_some_and(|text| {
                    text.contains("LPM_TYPOSQUAT_GUARD") && text.contains("typosquat_env_invalid")
                })
            })),
        "expected invalid LPM_TYPOSQUAT_GUARD warning in successful install JSON response: {json}"
    );
}

#[tokio::test]
async fn standalone_warm_repeat_install_json_surfaces_invalid_typosquat_env_warning_with_empty_stderr()
 {
    let mock = MockRegistry::start().await;
    mock.with_package("left-pad", "1.0.0", &make_tarball("left-pad", "1.0.0"))
        .await;

    let project = TempProject::empty(
        r#"{"name":"warm-standalone-typo","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}"#,
    );
    let seed = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        seed.status.success(),
        "seed install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&seed.stdout),
        String::from_utf8_lossy(&seed.stderr)
    );

    let warm = lpm_with_registry(&project, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "maybe-typo")
        .args(["install", "--json", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        warm.status.success(),
        "warm repeat install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );
    assert!(
        warm.stderr.is_empty(),
        "JSON warm repeat install must not emit stderr warnings: {}",
        String::from_utf8_lossy(&warm.stderr)
    );
    let json = parse_json_output(&warm.stdout);
    assert_eq!(json["success"], true);
    assert_eq!(
        json["up_to_date"], true,
        "expected sync_noop fast path: {json}"
    );
    let warnings = json["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("expected warnings array on warm repeat install: {json}"));
    assert_eq!(warnings.len(), 1, "expected single warning: {json}");
    assert!(
        warnings[0].as_str().is_some_and(|text| {
            text.contains("LPM_TYPOSQUAT_GUARD") && text.contains("typosquat_env_invalid")
        }),
        "expected invalid LPM_TYPOSQUAT_GUARD warning in warm repeat install JSON: {json}"
    );
}

#[tokio::test]
async fn workspace_cold_and_warm_repeat_install_json_surface_single_invalid_typosquat_env_warning_with_empty_stderr()
 {
    let mock = MockRegistry::start().await;
    mock.with_package("left-pad", "1.0.0", &make_tarball("left-pad", "1.0.0"))
        .await;

    let project =
        TempProject::empty(r#"{"name":"warm-ws-typo","private":true,"workspaces":["packages/*"]}"#);
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}"#,
    );

    let cold = lpm_with_registry(&project, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "maybe-typo")
        .args(["install", "--json", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        cold.status.success(),
        "cold workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cold.stdout),
        String::from_utf8_lossy(&cold.stderr)
    );
    assert!(
        cold.stderr.is_empty(),
        "JSON cold workspace install must not emit stderr warnings: {}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let cold_json = parse_json_output(&cold.stdout);
    assert_eq!(cold_json["success"], true);
    assert_eq!(cold_json["recursive"], true);
    let cold_warnings = cold_json["warnings"].as_array().unwrap_or_else(|| {
        panic!("expected warnings array on cold workspace install: {cold_json}")
    });
    assert_eq!(
        cold_warnings.len(),
        1,
        "expected single deduplicated warning on cold workspace report: {cold_json}"
    );
    assert!(
        cold_warnings[0].as_str().is_some_and(|text| {
            text.contains("LPM_TYPOSQUAT_GUARD") && text.contains("typosquat_env_invalid")
        }),
        "expected invalid LPM_TYPOSQUAT_GUARD warning in cold workspace install JSON: {cold_json}"
    );

    let warm = lpm_with_registry(&project, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "maybe-typo")
        .args(["install", "--json", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        warm.status.success(),
        "warm workspace repeat install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warm.stdout),
        String::from_utf8_lossy(&warm.stderr)
    );
    assert!(
        warm.stderr.is_empty(),
        "JSON workspace warm repeat install must not emit stderr warnings: {}",
        String::from_utf8_lossy(&warm.stderr)
    );
    let json = parse_json_output(&warm.stdout);
    assert_eq!(json["success"], true);
    assert_eq!(json["recursive"], true);
    assert_eq!(
        json["up_to_date"], true,
        "expected workspace sync_noop fast path: {json}"
    );
    let warnings = json["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("expected warnings array on warm workspace install: {json}"));
    assert_eq!(
        warnings.len(),
        1,
        "expected single deduplicated warning on workspace report: {json}"
    );
    assert!(
        warnings[0].as_str().is_some_and(|text| {
            text.contains("LPM_TYPOSQUAT_GUARD") && text.contains("typosquat_env_invalid")
        }),
        "expected invalid LPM_TYPOSQUAT_GUARD warning in workspace warm install JSON: {json}"
    );
}

#[tokio::test]
async fn non_json_warm_install_emits_invalid_typosquat_env_warning_exactly_once_on_stderr() {
    let mock = MockRegistry::start().await;
    mock.with_package("left-pad", "1.0.0", &make_tarball("left-pad", "1.0.0"))
        .await;

    let standalone = TempProject::empty(
        r#"{"name":"warm-human-standalone","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}"#,
    );
    lpm_with_registry(&standalone, &mock.url())
        .args(["install", "--no-skills"])
        .assert()
        .success();

    let warm_standalone = lpm_with_registry(&standalone, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "maybe-typo")
        .args(["install", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        warm_standalone.status.success(),
        "warm standalone human install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warm_standalone.stdout),
        String::from_utf8_lossy(&warm_standalone.stderr)
    );
    let standalone_stderr = String::from_utf8_lossy(&warm_standalone.stderr);
    assert_eq!(
        standalone_stderr.matches("typosquat_env_invalid").count(),
        1,
        "expected exactly one typosquat_env_invalid warning on standalone stderr:\n{standalone_stderr}"
    );

    let workspace = TempProject::empty(
        r#"{"name":"warm-human-ws","private":true,"workspaces":["packages/*"]}"#,
    );
    workspace.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}"#,
    );
    workspace.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}"#,
    );
    lpm_with_registry(&workspace, &mock.url())
        .args(["install", "--no-skills"])
        .assert()
        .success();

    let warm_workspace = lpm_with_registry(&workspace, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "maybe-typo")
        .args(["install", "--no-skills"])
        .output()
        .unwrap();
    assert!(
        warm_workspace.status.success(),
        "warm workspace human install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&warm_workspace.stdout),
        String::from_utf8_lossy(&warm_workspace.stderr)
    );
    let workspace_stderr = String::from_utf8_lossy(&warm_workspace.stderr);
    assert_eq!(
        workspace_stderr.matches("typosquat_env_invalid").count(),
        1,
        "expected exactly one typosquat_env_invalid warning on workspace stderr:\n{workspace_stderr}"
    );
}

#[tokio::test]
async fn add_json_and_dry_run_json_surface_invalid_typosquat_env_warning_with_empty_stderr() {
    let mock = MockRegistry::start().await;
    mock.with_package("alpha-src", "1.0.0", &make_tarball("alpha-src", "1.0.0"))
        .await;
    mock.with_package("beta-src", "1.0.0", &make_tarball("beta-src", "1.0.0"))
        .await;

    let project = TempProject::empty(r#"{"name":"add-typo-warn","version":"1.0.0"}"#);

    let single_dry = lpm_with_registry(&project, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "maybe-typo")
        .args([
            "add",
            "alpha-src",
            "--path",
            "vendor",
            "--dry-run",
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        single_dry.status.success(),
        "single dry-run add failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&single_dry.stdout),
        String::from_utf8_lossy(&single_dry.stderr)
    );
    assert!(
        single_dry.stderr.is_empty(),
        "single dry-run add --json must not write to stderr: {}",
        String::from_utf8_lossy(&single_dry.stderr)
    );
    let single_dry_json = parse_json_output(&single_dry.stdout);
    assert_eq!(single_dry_json["dry_run"], true);
    assert!(
        single_dry_json["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|item| {
                item.as_str().is_some_and(|text| {
                    text.contains("LPM_TYPOSQUAT_GUARD") && text.contains("typosquat_env_invalid")
                })
            })),
        "expected typosquat_env_invalid in single dry-run JSON: {single_dry_json}"
    );

    let multi_dry = lpm_with_registry(&project, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "maybe-typo")
        .args([
            "add",
            "alpha-src",
            "beta-src",
            "--path",
            "vendor",
            "--dry-run",
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        multi_dry.status.success(),
        "multi dry-run add failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&multi_dry.stdout),
        String::from_utf8_lossy(&multi_dry.stderr)
    );
    assert!(
        multi_dry.stderr.is_empty(),
        "multi dry-run add --json must not write to stderr: {}",
        String::from_utf8_lossy(&multi_dry.stderr)
    );
    let multi_dry_json = parse_json_output(&multi_dry.stdout);
    assert_eq!(multi_dry_json["dry_run"], true);
    assert!(
        multi_dry_json["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|item| {
                item.as_str().is_some_and(|text| {
                    text.contains("LPM_TYPOSQUAT_GUARD") && text.contains("typosquat_env_invalid")
                })
            })),
        "expected typosquat_env_invalid in multi dry-run JSON: {multi_dry_json}"
    );

    let real_add = lpm_with_registry(&project, &mock.url())
        .env("LPM_TYPOSQUAT_GUARD", "maybe-typo")
        .args([
            "add",
            "alpha-src",
            "--path",
            "vendor",
            "--yes",
            "--no-skills",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        real_add.status.success(),
        "real add --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&real_add.stdout),
        String::from_utf8_lossy(&real_add.stderr)
    );
    assert!(
        real_add.stderr.is_empty(),
        "real add --json must not write to stderr: {}",
        String::from_utf8_lossy(&real_add.stderr)
    );
    let real_add_json = parse_json_output(&real_add.stdout);
    assert!(
        real_add_json["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|item| {
                item.as_str().is_some_and(|text| {
                    text.contains("LPM_TYPOSQUAT_GUARD") && text.contains("typosquat_env_invalid")
                })
            })),
        "expected typosquat_env_invalid in real add JSON: {real_add_json}"
    );
}
