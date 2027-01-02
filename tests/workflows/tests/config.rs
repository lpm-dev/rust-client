#[allow(unused_imports)]
use crate::support;

use support::{
    LOCK_CONTENTION_MARKER_ENV, TempProject, assertions, lpm, lpm_spawnable,
    wait_for_lock_contention, write_signed_release_age_exclusion_posture,
    write_signed_typosquat_guard_posture,
};

fn config_path(project: &TempProject) -> std::path::PathBuf {
    project.home().join(".lpm").join("config.toml")
}

fn seed_config(project: &TempProject, content: &str) {
    let path = config_path(project);
    std::fs::create_dir_all(path.parent().expect("config path must have a parent"))
        .expect("failed to create config dir");
    std::fs::write(path, content).expect("failed to seed config.toml");
}

#[test]
fn config_without_action_requires_interactive_terminal() {
    let project = TempProject::empty(r#"{"name":"config-menu","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["config"])
        .output()
        .expect("failed to run bare lpm config");

    assert!(
        !output.status.success(),
        "bare lpm config without a TTY must fail:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lpm config requires an interactive terminal"),
        "bare lpm config must emit the guided-editor TTY error, got:\n{stderr}",
    );
    assert!(
        !stderr.contains("required arguments") && !stderr.contains("Usage:"),
        "bare lpm config must be handled by the command, not rejected by clap, got:\n{stderr}",
    );
}

#[test]
fn config_lpm_skills_without_set_requires_interactive_terminal() {
    let project = TempProject::empty(r#"{"name":"config-lpm-skills","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["config", "lpm-skills"])
        .output()
        .expect("failed to run lpm config lpm-skills");

    assert!(
        !output.status.success(),
        "lpm config lpm-skills without --set and without a TTY must fail"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("lpm config lpm-skills requires a TTY; use `--set true|false` instead"),
        "non-interactive error must explain the --set form, got:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn config_lpm_skills_set_false_persists_boolean_and_migrates_legacy_key() {
    let project = TempProject::empty(r#"{"name":"config-lpm-skills","version":"1.0.0"}"#);
    seed_config(
        &project,
        "registry = \"https://registry.example.test\"\nnoSkills = false\n",
    );

    let output = lpm(&project)
        .args(["--json", "config", "lpm-skills", "--set", "false"])
        .output()
        .expect("failed to run lpm config lpm-skills --set false");

    assert!(
        output.status.success(),
        "lpm config lpm-skills --set false failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "config lpm-skills --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(
        envelope["skills.lpm-dev-packages"],
        serde_json::json!(false)
    );
    assert_eq!(
        envelope["auto-install-lpm-skills"],
        serde_json::json!(false),
        "the envelope keeps the key earlier releases printed"
    );
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "skills.lpm-dev-packages": false,
      "auto-install-lpm-skills": false
    }
    "###);

    let content = std::fs::read_to_string(config_path(&project)).expect("config file must exist");
    let written: toml::Value = toml::from_str(&content).unwrap();
    assert_eq!(
        written["skills"]["lpm-dev-packages"].as_bool(),
        Some(false),
        "wizard must persist a native TOML boolean under [skills], got:\n{content}"
    );
    assert!(
        !content.contains("auto-install-lpm-skills"),
        "wizard must replace the legacy key, got:\n{content}"
    );
    assert!(
        content.contains("registry = \"https://registry.example.test\""),
        "wizard must preserve unrelated config, got:\n{content}"
    );
    assert!(
        !content.contains("noSkills"),
        "wizard must remove the migrated legacy key, got:\n{content}"
    );
}

#[test]
fn the_legacy_lpm_skills_key_reads_and_deletes_the_setting_that_replaced_it() {
    let project = TempProject::empty(r#"{"name":"config-lpm-skills","version":"1.0.0"}"#);
    let run = |args: &[&str]| -> serde_json::Value {
        let output = lpm(&project).arg("--json").args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{args:?}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };

    run(&["config", "set", "auto-install-lpm-skills", "false"]);
    let read = run(&["config", "get", "auto-install-lpm-skills"]);
    assert_eq!(read["found"], serde_json::json!(true), "{read:#}");
    assert_eq!(read["value"], serde_json::json!(false), "{read:#}");

    let deleted = run(&["config", "delete", "auto-install-lpm-skills"]);
    assert_eq!(deleted["existed"], serde_json::json!(true), "{deleted:#}");
    let config: toml::Value =
        toml::from_str(&std::fs::read_to_string(config_path(&project)).unwrap()).unwrap();
    assert!(
        config
            .get("skills")
            .and_then(|skills| skills.get("lpm-dev-packages"))
            .is_none(),
        "{config:#?}"
    );

    seed_config(
        &project,
        "noSkills = true\n[skills]\nlpm-dev-packages = false\n",
    );
    run(&["config", "delete", "skills.lpm-dev-packages"]);
    let content = std::fs::read_to_string(config_path(&project)).unwrap();
    assert!(
        !content.contains("noSkills"),
        "deleting the setting must not leave an older key deciding it:\n{content}"
    );
}

#[test]
fn config_set_refuses_to_replace_the_skills_section_with_one_value() {
    let project = TempProject::empty(r#"{"name":"config-lpm-skills","version":"1.0.0"}"#);
    seed_config(&project, "[skills]\nother-packages = true\n");

    let output = lpm(&project)
        .args(["config", "set", "skills", "false"])
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "a scalar must not replace [skills]"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("skills.other-packages"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config: toml::Value =
        toml::from_str(&std::fs::read_to_string(config_path(&project)).unwrap()).unwrap();
    assert_eq!(config["skills"]["other-packages"].as_bool(), Some(true));
}

#[test]
fn generic_config_set_lpm_skills_rejects_non_boolean_values() {
    let project = TempProject::empty(r#"{"name":"config-lpm-skills","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["config", "set", "auto-install-lpm-skills", "sometimes"])
        .output()
        .expect("failed to run generic lpm-skills config setter");

    assert!(!output.status.success(), "invalid boolean value must fail");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("`auto-install-lpm-skills` must be true or false"),
        "invalid boolean error must name the canonical key, got:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !config_path(&project).exists(),
        "invalid lpm-skills config must not create config.toml"
    );
}

#[test]
fn config_lpm_insights_set_false_persists_boolean_json_contract() {
    let project = TempProject::empty(r#"{"name":"config-lpm-insights","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "lpm-insights", "--set", "false"])
        .output()
        .expect("failed to run lpm config lpm-insights --set false");

    assert!(
        output.status.success(),
        "lpm config lpm-insights --set false failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "fetch-lpm-security-insights": false
    }
    "###);
    let content = std::fs::read_to_string(config_path(&project)).unwrap();
    assert!(content.contains("fetch-lpm-security-insights = false"));
}

#[test]
fn config_source_analysis_set_true_persists_enabled_security_posture() {
    let project = TempProject::empty(r#"{"name":"config-source-analysis","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "source-analysis", "--set", "true"])
        .output()
        .expect("failed to run lpm config source-analysis --set true");

    assert!(
        output.status.success(),
        "lpm config source-analysis --set true failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "install-time-source-analysis": true
    }
    "###);
    let content = std::fs::read_to_string(config_path(&project)).unwrap();
    assert!(content.contains("install-time-source-analysis = true"));
}

#[test]
fn config_source_analysis_disable_requires_security_approval_in_json_mode() {
    let project = TempProject::empty(r#"{"name":"config-source-analysis","version":"1.0.0"}"#);

    lpm(&project)
        .args(["config", "source-analysis", "--set", "true"])
        .assert()
        .success();

    let output = lpm(&project)
        .args(["--json", "config", "source-analysis", "--set", "false"])
        .output()
        .expect("failed to run guarded source-analysis setter");

    let envelope = assertions::assert_security_approval_required(&output);
    assert!(
        envelope["error"]["requested_scopes"]
            .as_array()
            .is_some_and(|scopes| scopes
                .iter()
                .any(|scope| scope.as_str() == Some("source-analysis-disable"))),
        "guarded disable must request source-analysis-disable, got:\n{envelope}"
    );
    assert!(
        std::fs::read_to_string(config_path(&project))
            .unwrap()
            .contains("install-time-source-analysis = true")
    );
}

#[test]
fn config_source_analysis_delete_requires_approval_after_explicit_enable() {
    let project = TempProject::empty(r#"{"name":"source-analysis-delete","version":"1.0.0"}"#);
    lpm(&project)
        .args(["config", "source-analysis", "--set", "true"])
        .assert()
        .success();

    let output = lpm(&project)
        .args(["--json", "config", "delete", "install-time-source-analysis"])
        .output()
        .unwrap();
    let envelope = support::assertions::assert_security_approval_required(&output);
    assert!(
        envelope["error"]["requested_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|scope| scope == "source-analysis-disable")
    );
    assert!(
        std::fs::read_to_string(project.home().join(".lpm/config.toml"))
            .unwrap()
            .contains("install-time-source-analysis = true")
    );
}

#[test]
fn config_source_analysis_delete_preserves_enabled_force_floor() {
    let project = TempProject::empty(r#"{"name":"source-analysis-floor","version":"1.0.0"}"#);
    seed_config(
        &project,
        "force-security-floor = true\ninstall-time-source-analysis = true\n",
    );
    let output = lpm(&project)
        .args(["--json", "config", "delete", "install-time-source-analysis"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "security_floor");
    assert!(
        std::fs::read_to_string(project.home().join(".lpm/config.toml"))
            .unwrap()
            .contains("install-time-source-analysis = true")
    );
}

#[test]
fn config_source_analysis_disabled_default_remains_editable_under_force_floor() {
    let project = TempProject::empty(r#"{"name":"source-analysis-floor","version":"1.0.0"}"#);
    seed_config(&project, "force-security-floor = true\n");

    for args in [
        vec!["--json", "config", "source-analysis", "--set", "false"],
        vec!["--json", "config", "delete", "install-time-source-analysis"],
        vec![
            "--json",
            "config",
            "set",
            "install-time-source-analysis",
            "false",
        ],
        vec!["--json", "config", "delete", "install-time-source-analysis"],
    ] {
        lpm(&project).args(args).assert().success();
    }

    let config = std::fs::read_to_string(config_path(&project)).unwrap();
    assert!(config.contains("force-security-floor = true"));
    assert!(!config.contains("install-time-source-analysis"));
}

#[test]
fn config_socket_firewall_turns_on_freely_and_off_only_with_security_approval() {
    let project = TempProject::empty(r#"{"name":"config-socket","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "set", "socket.firewall", "true"])
        .output()
        .expect("failed to run lpm config set socket.firewall true");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "action": "set",
      "key": "socket.firewall",
      "value": true
    }
    "###);
    assert!(
        std::fs::read_to_string(config_path(&project))
            .unwrap()
            .contains("[socket]\nfirewall = true")
    );

    for args in [
        vec!["--json", "config", "set", "socket.firewall", "false"],
        vec!["--json", "config", "delete", "socket.firewall"],
        vec!["--json", "config", "delete", "socket"],
    ] {
        let output = lpm(&project).args(&args).output().unwrap();
        let envelope = assertions::assert_security_approval_required(&output);
        assert_eq!(
            envelope["error"]["requested_scopes"],
            serde_json::json!(["socket-firewall-disable"]),
            "{args:?}"
        );
        assert!(
            std::fs::read_to_string(config_path(&project))
                .unwrap()
                .contains("firewall = true"),
            "{args:?}"
        );
    }
}

#[test]
fn config_socket_firewall_stays_on_under_the_force_floor() {
    let project = TempProject::empty(r#"{"name":"config-socket-floor","version":"1.0.0"}"#);
    seed_config(
        &project,
        "force-security-floor = true\n\n[socket]\nfirewall = true\n",
    );

    for args in [
        vec!["--json", "config", "set", "socket.firewall", "false"],
        vec!["--json", "config", "delete", "socket.firewall"],
    ] {
        let output = lpm(&project).args(&args).output().unwrap();
        assert!(!output.status.success(), "{args:?}");
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["error_code"], "security_floor", "{args:?}");
    }
    assert!(
        std::fs::read_to_string(config_path(&project))
            .unwrap()
            .contains("firewall = true")
    );
}

#[test]
fn config_trust_policy_enables_freely_and_disables_only_with_security_approval() {
    let project = TempProject::empty(r#"{"name":"config-trust-policy","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "trust-policy", "--set", "no-downgrade"])
        .output()
        .expect("failed to run lpm config trust-policy --set no-downgrade");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["trust-policy"], serde_json::json!("no-downgrade"));
    assert!(
        std::fs::read_to_string(config_path(&project))
            .unwrap()
            .contains("trust-policy = \"no-downgrade\"")
    );

    for args in [
        vec!["--json", "config", "trust-policy", "--set", "off"],
        vec!["--json", "config", "set", "trust-policy", "off"],
        vec!["--json", "config", "delete", "trust-policy"],
    ] {
        let output = lpm(&project).args(&args).output().unwrap();
        let envelope = assertions::assert_security_approval_required(&output);
        assert_eq!(
            envelope["error"]["requested_scopes"],
            serde_json::json!(["trust-policy-disable"]),
            "{args:?}"
        );
        assert!(
            std::fs::read_to_string(config_path(&project))
                .unwrap()
                .contains("trust-policy = \"no-downgrade\""),
            "{args:?}"
        );
    }
}

#[test]
fn config_trust_policy_stays_enabled_under_the_force_floor() {
    let project = TempProject::empty(r#"{"name":"config-trust-policy-floor","version":"1.0.0"}"#);
    seed_config(
        &project,
        "force-security-floor = true\ntrust-policy = \"no-downgrade\"\n",
    );

    for args in [
        vec!["--json", "config", "trust-policy", "--set", "off"],
        vec!["--json", "config", "set", "trust-policy", "off"],
        vec!["--json", "config", "delete", "trust-policy"],
    ] {
        let output = lpm(&project).args(&args).output().unwrap();
        assert!(!output.status.success(), "{args:?}");
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["error_code"], "security_floor", "{args:?}");
    }
    assert!(
        std::fs::read_to_string(config_path(&project))
            .unwrap()
            .contains("trust-policy = \"no-downgrade\"")
    );
}

#[test]
fn install_rejects_hand_edited_weaker_trust_policy_against_approved_and_managed_posture() {
    let project = TempProject::empty(r#"{"name":"install-trust-posture","version":"1.0.0"}"#);
    lpm(&project)
        .args(["config", "trust-policy", "--set", "no-downgrade"])
        .assert()
        .success();

    seed_config(&project, "trust-policy = \"off\"\n");
    let output = lpm(&project)
        .args(["--json", "install"])
        .output()
        .expect("failed to run lpm --json install");
    let envelope = assertions::assert_security_approval_required(&output);
    assert_eq!(
        envelope["error"]["requested_scopes"],
        serde_json::json!(["trust-policy-disable"])
    );

    let managed_project =
        TempProject::empty(r#"{"name":"install-trust-managed","version":"1.0.0"}"#);
    let policy_path = managed_project.home().join(".lpm/security-policy.toml");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    std::fs::write(&policy_path, "trust-policy = \"no-downgrade\"\n").unwrap();
    seed_config(&managed_project, "trust-policy = \"off\"\n");

    let managed_out = lpm(&managed_project)
        .args(["--json", "install"])
        .output()
        .expect("failed to run lpm --json install under managed trust-policy");
    assert!(!managed_out.status.success());
    let managed_envelope: serde_json::Value = serde_json::from_slice(&managed_out.stdout).unwrap();
    assert_eq!(managed_envelope["error_code"], "managed_policy_denied");
}

#[test]
fn noop_install_rejects_hand_edited_weaker_trust_policy_after_up_to_date_install() {
    let project = TempProject::empty(r#"{"name":"noop-trust-posture","version":"1.0.0"}"#);
    lpm(&project)
        .args(["config", "trust-policy", "--set", "no-downgrade"])
        .assert()
        .success();

    lpm(&project).args(["--json", "install"]).assert().success();
    let second = lpm(&project)
        .args(["--json", "install"])
        .output()
        .expect("second install");
    assert!(second.status.success());

    seed_config(&project, "trust-policy = \"off\"\n");
    let third = lpm(&project)
        .args(["--json", "install"])
        .output()
        .expect("third install");
    let envelope = assertions::assert_security_approval_required(&third);
    assert_eq!(
        envelope["error"]["requested_scopes"],
        serde_json::json!(["trust-policy-disable"])
    );
}

#[test]
fn config_trust_policy_exclude_list_defaults_to_empty_and_guards_additions() {
    let project = TempProject::empty(r#"{"name":"config-trust-excludes","version":"1.0.0"}"#);

    let list = lpm(&project)
        .args(["--json", "config", "trust-policy-exclude", "list"])
        .output()
        .expect("failed to run lpm config trust-policy-exclude list");
    assert!(list.status.success());
    let list_envelope: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    insta::assert_json_snapshot!(list_envelope, @r###"
    {
      "success": true,
      "schema_version": 1,
      "command": "config trust-policy-exclude",
      "scope": "user",
      "action": "list",
      "changed": false,
      "normalized": false,
      "count": 0,
      "exclusions": []
    }
    "###);

    let add = lpm(&project)
        .args([
            "--json",
            "config",
            "trust-policy-exclude",
            "add",
            "legacy@1.0.0",
        ])
        .output()
        .unwrap();
    let add_env = assertions::assert_security_approval_required(&add);
    assert_eq!(
        add_env["error"]["requested_scopes"],
        serde_json::json!(["trust-policy-disable"])
    );

    let add_scope = lpm(&project)
        .args(["--json", "config", "trust-policy-exclude", "add", "@org/*"])
        .output()
        .unwrap();
    let add_scope_env = assertions::assert_security_approval_required(&add_scope);
    let suggested = add_scope_env["error"]["suggested_command"]
        .as_str()
        .expect("suggested command");
    assert!(
        suggested.contains("'@org/*'") || suggested.contains("\"@org/*\""),
        "wildcard exclusion suggestion must be shell-quoted, got: {suggested}"
    );

    let set_array = lpm(&project)
        .args(["--json", "config", "set", "trust-policy-exclude", "legacy"])
        .output()
        .unwrap();
    assert!(!set_array.status.success());
}

#[test]
fn config_trust_policy_exclude_remove_normalizes_unsorted_duplicate_entries() {
    let project = TempProject::empty(r#"{"name":"config-trust-normalize","version":"1.0.0"}"#);
    seed_config(
        &project,
        "trust-policy-exclude = [\"zlib@1.0.0\", \"alpha\", \"zlib@1.0.0\"]\n",
    );

    let remove = lpm(&project)
        .args([
            "--json",
            "config",
            "trust-policy-exclude",
            "remove",
            "nonexistent",
        ])
        .output()
        .unwrap();
    assert!(
        remove.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&remove.stdout),
        String::from_utf8_lossy(&remove.stderr)
    );
    let env: serde_json::Value = serde_json::from_slice(&remove.stdout).unwrap();
    assert_eq!(env["changed"], false);
    assert_eq!(env["normalized"], true);
    assert_eq!(
        env["exclusions"],
        serde_json::json!(["alpha", "zlib@1.0.0"])
    );
}

#[test]
fn config_trust_policy_ignore_after_persists_explicit_zero_for_off_and_guards_loosening() {
    let project = TempProject::empty(r#"{"name":"config-trust-ignore-after","version":"1.0.0"}"#);

    let ignore_off = lpm(&project)
        .args([
            "--json",
            "config",
            "trust-policy-ignore-after",
            "--set",
            "off",
        ])
        .output()
        .unwrap();
    assert!(ignore_off.status.success());
    let ignore_off_env: serde_json::Value = serde_json::from_slice(&ignore_off.stdout).unwrap();
    insta::assert_json_snapshot!(ignore_off_env, @r###"
    {
      "success": true,
      "trust-policy-ignore-after-secs": 0,
      "formatted": "off"
    }
    "###);
    let config_toml = std::fs::read_to_string(project.home().join(".lpm/config.toml")).unwrap();
    assert!(
        config_toml.contains("trust-policy-ignore-after-secs = 0"),
        "setting ignore-after to off must persist explicit 0 so it overrides inherited posture; got:\n{config_toml}"
    );

    let set_off = lpm(&project)
        .args([
            "--json",
            "config",
            "set",
            "trust-policy-ignore-after-secs",
            "off",
        ])
        .output()
        .unwrap();
    assert!(set_off.status.success());
    let set_off_env: serde_json::Value = serde_json::from_slice(&set_off.stdout).unwrap();
    assert_eq!(set_off_env["value"], serde_json::json!(0));

    let ignore_loosen = lpm(&project)
        .args([
            "--json",
            "config",
            "trust-policy-ignore-after",
            "--set",
            "30d",
        ])
        .output()
        .unwrap();
    let ignore_env = assertions::assert_security_approval_required(&ignore_loosen);
    assert_eq!(
        ignore_env["error"]["requested_scopes"],
        serde_json::json!(["trust-policy-disable"])
    );
}

#[test]
fn install_requires_approval_for_unapproved_trust_policy_exclude_only_when_no_downgrade_active() {
    let project =
        TempProject::empty(r#"{"name":"config-trust-runtime-exclude","version":"1.0.0"}"#);

    // With trust-policy = no-downgrade, a hand-edited unapproved exclude fails closed.
    seed_config(
        &project,
        "trust-policy = \"no-downgrade\"\ntrust-policy-exclude = [\"legacy@1.0.0\"]\n",
    );
    let install_out = lpm(&project).args(["--json", "install"]).output().unwrap();
    let install_env = assertions::assert_security_approval_required(&install_out);
    assert_eq!(
        install_env["error"]["requested_scopes"],
        serde_json::json!(["trust-policy-disable"])
    );

    // With trust-policy = off, stale exclusions do not block installs.
    let off_project =
        TempProject::empty(r#"{"name":"config-trust-runtime-off","version":"1.0.0"}"#);
    seed_config(&off_project, "trust-policy-exclude = [\"legacy@1.0.0\"]\n");
    let off_out = lpm(&off_project)
        .args(["--json", "install"])
        .output()
        .unwrap();
    assert!(
        off_out.status.success(),
        "trust-policy = off must not fail on stale trust-policy-exclude; stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&off_out.stdout),
        String::from_utf8_lossy(&off_out.stderr)
    );
}

#[test]
fn config_exotic_subdeps_wizard_approval_and_managed_policy_match_contract() {
    let project = TempProject::empty(r#"{"name":"config-exotic-subdeps","version":"1.0.0"}"#);

    let enable_out = lpm(&project)
        .args(["--json", "config", "exotic-subdeps", "--set", "true"])
        .output()
        .expect("failed to run lpm config exotic-subdeps --set true");
    assert!(enable_out.status.success());
    let enable_env: serde_json::Value = serde_json::from_slice(&enable_out.stdout).unwrap();
    insta::assert_json_snapshot!(enable_env, @r###"
    {
      "success": true,
      "block-exotic-subdeps": true
    }
    "###);

    let set_on = lpm(&project)
        .args(["--json", "config", "set", "block-exotic-subdeps", "on"])
        .output()
        .expect("failed to run lpm config set block-exotic-subdeps on");
    assert!(set_on.status.success());
    let set_on_env: serde_json::Value = serde_json::from_slice(&set_on.stdout).unwrap();
    assert_eq!(set_on_env["value"], serde_json::json!(true));

    let disable_out = lpm(&project)
        .args(["--json", "config", "exotic-subdeps", "--set", "false"])
        .output()
        .expect("failed to run lpm config exotic-subdeps --set false");
    let disable_env = assertions::assert_security_approval_required(&disable_out);
    assert_eq!(
        disable_env["error"]["requested_scopes"],
        serde_json::json!(["exotic-subdeps-disable"])
    );

    seed_config(&project, "block-exotic-subdeps = false\n");
    let install_out = lpm(&project).args(["--json", "install"]).output().unwrap();
    let install_env = assertions::assert_security_approval_required(&install_out);
    assert_eq!(
        install_env["error"]["requested_scopes"],
        serde_json::json!(["exotic-subdeps-disable"])
    );

    let policy_path = project.home().join(".lpm/security-policy.toml");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    std::fs::write(&policy_path, "block-exotic-subdeps = true\n").unwrap();
    let managed_out = lpm(&project).args(["--json", "install"]).output().unwrap();
    assert!(!managed_out.status.success());
    let managed_env: serde_json::Value = serde_json::from_slice(&managed_out.stdout).unwrap();
    assert_eq!(managed_env["error_code"], "managed_policy_denied");
}

#[test]
fn config_socket_section_and_editor_point_scripts_at_the_setting() {
    let project = TempProject::empty(r#"{"name":"config-socket-editor","version":"1.0.0"}"#);

    for args in [
        vec!["config", "set", "socket", "true"],
        vec!["config", "socket"],
        vec!["config", "socket", "--set", "true"],
    ] {
        let output = lpm(&project).args(&args).output().unwrap();
        assert!(!output.status.success(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("lpm config set socket.firewall"),
            "{args:?}: {stderr}"
        );
    }
    assert!(!config_path(&project).exists());
}

#[test]
fn config_list_reports_the_socket_dev_firewall_the_environment_turns_on() {
    let project = TempProject::empty(r#"{"name":"config-socket-env","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "list"])
        .env("LPM_SOCKET_FIREWALL", "1")
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let entry = envelope["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["key"] == "socket.firewall")
        .unwrap();
    assert_eq!(entry["value"], true);
    assert_eq!(entry["source"], "LPM_SOCKET_FIREWALL");
}

#[test]
fn config_release_age_default_reports_cooldown_is_off() {
    let project = TempProject::empty(r#"{"name":"default-release-age","version":"1.0.0"}"#);
    let output = lpm(&project)
        .args(["config", "release-age", "--set", "default"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(rendered.contains("Using default minimum release age (off)"));
}

#[test]
fn config_set_writes_value_into_isolated_home() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args([
            "--json",
            "config",
            "set",
            "--custom",
            "registry",
            "https://registry.example.test",
        ])
        .output()
        .expect("failed to run lpm config set");

    assert!(
        output.status.success(),
        "lpm config set failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "config set --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));

    let content = std::fs::read_to_string(config_path(&project))
        .expect("config set must create ~/.lpm/config.toml in the isolated HOME");
    assert!(
        content.contains("registry = \"https://registry.example.test\""),
        "config set must persist the key, got:\n{content}"
    );
}

#[test]
fn generic_config_set_sandbox_preserves_nested_sibling_fields() {
    let project = TempProject::empty(r#"{"name":"config-sandbox","version":"1.0.0"}"#);
    seed_config(
        &project,
        "[sandbox]\nmode = \"default\"\nallow-degraded = true\n",
    );

    let output = lpm(&project)
        .args(["--json", "config", "set", "sandbox", "strict"])
        .output()
        .expect("failed to run generic sandbox config setter");

    assert!(
        output.status.success(),
        "generic sandbox setter must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["success"], true);
    assert_eq!(envelope["action"], "set");
    assert_eq!(envelope["key"], "sandbox");
    assert_eq!(envelope["value"], serde_json::json!({ "mode": "strict" }));

    let config: toml::Value = toml::from_str(
        &std::fs::read_to_string(config_path(&project)).expect("read config after sandbox set"),
    )
    .expect("config must remain valid TOML");
    let sandbox = config["sandbox"]
        .as_table()
        .expect("sandbox must remain a table");
    assert_eq!(sandbox["mode"].as_str(), Some("strict"));
    assert_eq!(sandbox["allow-degraded"].as_bool(), Some(true));

    insta::assert_json_snapshot!("config_set_nested_sandbox_json_envelope", envelope);
}

#[test]
fn generic_config_set_sigstore_preserves_nested_sibling_fields() {
    let project = TempProject::empty(r#"{"name":"config-sigstore","version":"1.0.0"}"#);
    seed_config(
        &project,
        "[sigstore]\nverify = \"deny\"\nscope = \"approved\"\navailability = \"best-effort\"\n",
    );

    let output = lpm(&project)
        .args(["--json", "config", "set", "sigstore", "scope=all"])
        .output()
        .expect("failed to run generic sigstore config setter");

    assert!(
        output.status.success(),
        "generic sigstore setter must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["value"], serde_json::json!({ "scope": "all" }));

    let config: toml::Value = toml::from_str(
        &std::fs::read_to_string(config_path(&project)).expect("read config after sigstore set"),
    )
    .expect("config must remain valid TOML");
    let sigstore = config["sigstore"]
        .as_table()
        .expect("sigstore must remain a table");
    assert_eq!(sigstore["verify"].as_str(), Some("deny"));
    assert_eq!(sigstore["scope"].as_str(), Some("all"));
    assert_eq!(sigstore["availability"].as_str(), Some("best-effort"));
}

#[test]
fn generic_config_set_firewall_preserves_nested_sibling_fields() {
    let project = TempProject::empty(r#"{"name":"config-firewall","version":"1.0.0"}"#);
    seed_config(&project, "[firewall]\nmode = \"off\"\nnote = \"keep-me\"\n");

    let output = lpm(&project)
        .args(["--json", "config", "set", "firewall", "monitor"])
        .output()
        .expect("failed to run generic firewall config setter");

    assert!(
        output.status.success(),
        "generic firewall setter must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["value"], serde_json::json!({ "mode": "monitor" }));

    let config: toml::Value = toml::from_str(
        &std::fs::read_to_string(config_path(&project)).expect("read config after firewall set"),
    )
    .expect("config must remain valid TOML");
    let firewall = config["firewall"]
        .as_table()
        .expect("firewall must remain a table");
    assert_eq!(firewall["mode"].as_str(), Some("monitor"));
    assert_eq!(firewall["note"].as_str(), Some("keep-me"));
}

#[test]
fn generic_config_set_policy_rejects_scalar_without_mutation() {
    let project = TempProject::empty(r#"{"name":"config-policy","version":"1.0.0"}"#);
    let original = "[policy.extensions.fixture]\ncommand = [\"policy-fixture\"]\n";
    seed_config(&project, original);

    let output = lpm(&project)
        .args(["--json", "config", "set", "policy", "enforce"])
        .output()
        .expect("failed to run generic policy config setter");

    assert!(!output.status.success(), "nested policy set must fail");
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "config");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("cannot write nested section `policy`")),
        "error must identify the unsupported section: {envelope}"
    );
    assert_eq!(
        std::fs::read_to_string(config_path(&project)).expect("read preserved policy config"),
        original
    );
    insta::assert_json_snapshot!("config_set_nested_policy_rejected", envelope);
}

#[test]
fn generic_config_set_tunnel_rejects_scalar_without_mutation() {
    let project = TempProject::empty(r#"{"name":"config-tunnel","version":"1.0.0"}"#);
    let original = "[tunnel]\nrelay-url = \"wss://relay.example.test/connect\"\n";
    seed_config(&project, original);

    let output = lpm(&project)
        .args(["--json", "config", "set", "tunnel", "replacement"])
        .output()
        .expect("failed to run generic tunnel config setter");

    assert!(!output.status.success(), "nested tunnel set must fail");
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "config");
    assert_eq!(
        std::fs::read_to_string(config_path(&project)).expect("read preserved tunnel config"),
        original
    );
}

#[test]
fn generic_config_set_sandbox_rejects_invalid_mode_without_mutation() {
    let project = TempProject::empty(r#"{"name":"config-sandbox-invalid","version":"1.0.0"}"#);
    let original = "[sandbox]\nmode = \"strict\"\nallow-degraded = false\n";
    seed_config(&project, original);

    let output = lpm(&project)
        .args(["--json", "config", "set", "sandbox", "unrestricted"])
        .output()
        .expect("failed to run generic sandbox config setter");

    assert!(!output.status.success(), "invalid sandbox mode must fail");
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "config");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("default | strict | none")),
        "error must list valid sandbox modes: {envelope}"
    );
    assert_eq!(
        std::fs::read_to_string(config_path(&project)).expect("read preserved sandbox config"),
        original
    );
}

#[test]
fn generic_config_set_sandbox_uses_security_approval_without_mutation() {
    let project = TempProject::empty(r#"{"name":"config-sandbox-approval","version":"1.0.0"}"#);
    let original = "[sandbox]\nmode = \"strict\"\nallow-degraded = false\n";
    seed_config(&project, original);

    let output = lpm(&project)
        .args(["--json", "config", "set", "sandbox", "none"])
        .output()
        .expect("failed to run generic sandbox config setter");

    let envelope = assertions::assert_security_approval_required(&output);
    assert!(
        envelope["error"]["requested_scopes"]
            .as_array()
            .is_some_and(|scopes| scopes
                .iter()
                .any(|scope| scope.as_str() == Some("sandbox-none"))),
        "generic setter must request the sandbox-none scope: {envelope}"
    );
    assert_eq!(
        std::fs::read_to_string(config_path(&project)).expect("read preserved sandbox config"),
        original
    );
}

#[test]
fn config_set_signatures_true_persists_boolean() {
    let project = TempProject::empty(r#"{"name":"config-signatures","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "set", "signatures", "true"])
        .output()
        .expect("failed to run lpm config set signatures true");

    assert!(
        output.status.success(),
        "lpm config set signatures true failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "config set signatures --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["value"], serde_json::json!(true));

    let content = std::fs::read_to_string(config_path(&project))
        .expect("config set must create ~/.lpm/config.toml in the isolated HOME");
    assert!(
        content.contains("signatures = true"),
        "signatures config must persist as a TOML boolean, got:\n{content}"
    );
}

#[test]
fn generic_config_set_rejects_non_boolean_auto_build_and_security_summary_values() {
    for key in ["autoBuild", "noSecuritySummary"] {
        let project = TempProject::empty(r#"{"name":"config-bools","version":"1.0.0"}"#);

        let rejected = lpm(&project)
            .args(["config", "set", key, "ture"])
            .output()
            .expect("failed to run lpm config set");
        let accepted = lpm(&project)
            .args(["config", "set", key, "true"])
            .output()
            .expect("failed to run lpm config set");

        assert!(
            !rejected.status.success(),
            "`{key} = ture` must be rejected"
        );
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains(&format!(
                "invalid value `ture` for configuration key `{key}`"
            )),
            "{}",
            String::from_utf8_lossy(&rejected.stderr)
        );
        assert!(
            accepted.status.success(),
            "{}",
            String::from_utf8_lossy(&accepted.stderr)
        );
    }
}

#[test]
fn config_get_json_reports_a_saved_datetime_as_its_toml_text() {
    let project = TempProject::empty(r#"{"name":"config-datetime","version":"1.0.0"}"#);
    seed_config(&project, "custom-stamp = 1979-05-27T07:32:00Z\n");

    let output = lpm(&project)
        .args(["--json", "config", "get", "custom-stamp"])
        .output()
        .expect("failed to run lpm config get");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        envelope["value"],
        serde_json::json!("1979-05-27T07:32:00Z"),
        "{envelope}"
    );
}

#[test]
fn config_get_signatures_json_returns_boolean() {
    let project = TempProject::empty(r#"{"name":"config-signatures","version":"1.0.0"}"#);
    seed_config(&project, "signatures = true\n");

    let output = lpm(&project)
        .args(["--json", "config", "get", "signatures"])
        .output()
        .expect("failed to run lpm config get signatures");

    assert!(
        output.status.success(),
        "lpm config get signatures failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "config get signatures --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(
        envelope,
        serde_json::json!({
            "success": true,
            "action": "get",
            "key": "signatures",
            "value": true,
            "found": true,
        })
    );
}

#[test]
fn config_signatures_set_false_preserves_unrelated_keys() {
    let project = TempProject::empty(r#"{"name":"config-signatures","version":"1.0.0"}"#);
    seed_config(
        &project,
        "registry = \"https://registry.example.test\"\nsignatures = true\n",
    );

    let output = lpm(&project)
        .args(["--json", "config", "signatures", "--set", "false"])
        .output()
        .expect("failed to run lpm config signatures --set false");

    assert!(
        output.status.success(),
        "lpm config signatures --set false failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "config signatures --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["signatures"], serde_json::json!(false));

    let content = std::fs::read_to_string(config_path(&project)).expect("config file must exist");
    assert!(
        content.contains("registry = \"https://registry.example.test\""),
        "signatures wizard must preserve unrelated keys, got:\n{content}"
    );
    assert!(
        content.contains("signatures = false"),
        "signatures wizard must persist false as a TOML boolean, got:\n{content}"
    );
}

#[test]
fn config_set_trust_policy_no_downgrade_persists_string() {
    let project = TempProject::empty(r#"{"name":"config-trust-policy","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "set", "trust-policy", "no-downgrade"])
        .output()
        .expect("failed to run lpm config set trust-policy no-downgrade");

    assert!(
        output.status.success(),
        "lpm config set trust-policy no-downgrade failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "config set trust-policy --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["value"], serde_json::json!("no-downgrade"));

    let content = std::fs::read_to_string(config_path(&project))
        .expect("config set must create ~/.lpm/config.toml in the isolated HOME");
    assert!(
        content.contains("trust-policy = \"no-downgrade\""),
        "trust-policy config must persist as a TOML string, got:\n{content}"
    );
}

#[test]
fn config_set_release_age_policy_strict_persists_canonical_string() {
    let project = TempProject::empty(r#"{"name":"config-release-age-policy","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "set", "release-age-policy", "strict"])
        .output()
        .expect("failed to run lpm config set release-age-policy strict");

    assert!(
        output.status.success(),
        "lpm config set release-age-policy strict failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "config set release-age-policy --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["value"], serde_json::json!("strict"));

    let content = std::fs::read_to_string(config_path(&project))
        .expect("config set must create ~/.lpm/config.toml in the isolated HOME");
    assert!(
        content.contains("release-age-policy = \"strict\""),
        "release-age-policy config must persist as a TOML string, got:\n{content}"
    );
}

#[test]
fn config_get_release_age_policy_returns_stored_value() {
    let project = TempProject::empty(r#"{"name":"config-release-age-policy","version":"1.0.0"}"#);
    seed_config(&project, "release-age-policy = \"strict\"\n");

    let output = lpm(&project)
        .args(["--json", "config", "get", "release-age-policy"])
        .output()
        .expect("failed to run lpm config get release-age-policy");

    assert!(
        output.status.success(),
        "lpm config get release-age-policy failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "config get release-age-policy --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(
        envelope,
        serde_json::json!({
            "success": true,
            "action": "get",
            "key": "release-age-policy",
            "value": "strict",
            "found": true,
        })
    );
}

#[test]
fn config_set_release_age_policy_direct_requires_approval_after_strict() {
    let project = TempProject::empty(r#"{"name":"config-release-age-policy","version":"1.0.0"}"#);

    let strict = lpm(&project)
        .args(["--json", "config", "set", "release-age-policy", "strict"])
        .output()
        .expect("failed to run lpm config set release-age-policy strict");
    assert!(
        strict.status.success(),
        "strict setup must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&strict.stdout),
        String::from_utf8_lossy(&strict.stderr),
    );

    let direct = lpm(&project)
        .args(["--json", "config", "set", "release-age-policy", "direct"])
        .output()
        .expect("failed to run lpm config set release-age-policy direct");

    assert!(
        !direct.status.success(),
        "weakening strict release-age-policy must require approval:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&direct.stdout),
        String::from_utf8_lossy(&direct.stderr),
    );
    let envelope = assertions::assert_security_approval_required(&direct);
    assert!(
        envelope["error"]["requested_scopes"]
            .as_array()
            .is_some_and(|scopes| scopes
                .iter()
                .any(|scope| scope.as_str() == Some("cooldown-window"))),
        "approval envelope must name the cooldown-window scope; got {envelope}",
    );
}

#[test]
fn config_trust_policy_set_off_preserves_unrelated_keys() {
    let project = TempProject::empty(r#"{"name":"config-trust-policy","version":"1.0.0"}"#);
    seed_config(&project, "registry = \"https://registry.example.test\"\n");

    let output = lpm(&project)
        .args(["--json", "config", "trust-policy", "--set", "off"])
        .output()
        .expect("failed to run lpm config trust-policy --set off");

    assert!(
        output.status.success(),
        "lpm config trust-policy --set off failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "config trust-policy --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["trust-policy"], serde_json::json!("off"));

    let content = std::fs::read_to_string(config_path(&project)).expect("config file must exist");
    assert!(
        content.contains("registry = \"https://registry.example.test\""),
        "trust-policy wizard must preserve unrelated keys, got:\n{content}"
    );
    assert!(
        content.contains("trust-policy = \"off\""),
        "trust-policy wizard must persist off as a TOML string, got:\n{content}"
    );
}

#[test]
fn config_set_trust_policy_rejects_unknown_value() {
    let project = TempProject::empty(r#"{"name":"config-trust-policy","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "set", "trust-policy", "warn"])
        .output()
        .expect("failed to run lpm config set trust-policy warn");

    assert!(
        !output.status.success(),
        "invalid trust-policy must fail:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("invalid trust-policy") && combined.contains("no-downgrade"),
        "invalid trust-policy error must name accepted values; got:\n{combined}"
    );
    assert!(
        !config_path(&project).exists(),
        "invalid trust-policy must not create config.toml"
    );
}

#[test]
fn config_set_human_uses_slim_success() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args([
            "config",
            "set",
            "--custom",
            "registry",
            "https://registry.example.test",
        ])
        .output()
        .expect("failed to run lpm config set");

    assert!(
        output.status.success(),
        "lpm config set failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Done · registry = \"https://registry.example.test\""),
        "config set must use a slim success line, got:\n{stderr}",
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('│') && !stderr.contains('◇'),
        "config set must not use cliclack gutter output, got:\n{stderr}",
    );
}

#[test]
fn config_get_json_returns_existing_value() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    seed_config(&project, "registry = \"https://registry.example.test\"\n");

    let output = lpm(&project)
        .args(["config", "get", "registry", "--json"])
        .output()
        .expect("failed to run lpm config get --json");

    assert!(
        output.status.success(),
        "lpm config get --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("config get --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(
        envelope,
        serde_json::json!({
            "success": true,
            "action": "get",
            "key": "registry",
            "value": "https://registry.example.test",
            "found": true,
        })
    );

    insta::assert_json_snapshot!("config_get_json_envelope_single_key", envelope);
}

#[test]
fn config_get_missing_key_json_returns_stable_envelope() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["config", "get", "registry", "--json"])
        .output()
        .expect("failed to run lpm config get --json for a missing key");

    assert!(
        output.status.success(),
        "lpm config get --json failed for a missing key:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|error| {
        panic!("config get --json must return JSON for a missing key: {error}\n---\n{stdout}")
    });

    assert_eq!(
        envelope,
        serde_json::json!({
            "success": true,
            "action": "get",
            "key": "registry",
            "value": null,
            "found": false,
        })
    );
    assert!(
        output.stderr.is_empty(),
        "config get --json must not write human output to stderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    insta::assert_json_snapshot!("config_get_json_envelope_missing_key", envelope);
}

#[test]
fn config_get_json_preserves_special_characters_in_missing_key() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    let key = "registry\"\\path\n⚠";

    let output = lpm(&project)
        .args(["config", "get", key, "--json"])
        .output()
        .expect("failed to run lpm config get --json with a special-character key");

    assert!(
        output.status.success(),
        "lpm config get --json failed with a special-character key:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "config get --json must escape a special-character key: {error}\n---\n{}",
                String::from_utf8_lossy(&output.stdout)
            )
        });

    assert_eq!(
        envelope,
        serde_json::json!({
            "success": true,
            "action": "get",
            "key": key,
            "value": null,
            "found": false,
        })
    );
}

#[test]
fn config_delete_removes_existing_key_and_preserves_other_entries() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    seed_config(
        &project,
        "registry = \"https://registry.example.test\"\ncolor = \"always\"\n",
    );

    let output = lpm(&project)
        .args(["--json", "config", "delete", "registry"])
        .output()
        .expect("failed to run lpm config delete");

    assert!(
        output.status.success(),
        "lpm config delete failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "config delete --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));

    let content =
        std::fs::read_to_string(config_path(&project)).expect("config file must still exist");
    assert!(
        !content.contains("registry"),
        "config delete must remove the target key, got:\n{content}"
    );
    assert!(
        content.contains("color = \"always\""),
        "config delete must preserve unrelated entries, got:\n{content}"
    );
}

#[test]
fn config_mutations_wait_for_one_shared_transaction_lock_and_preserve_prior_updates() {
    let project = TempProject::empty(r#"{"name":"config-lock","version":"1.0.0"}"#);
    seed_config(&project, "color = \"always\"\n");
    write_signed_release_age_exclusion_posture(&project, &["react"]);
    let lock_path = project.home().join(".lpm/.config.lock");

    for (index, args) in [
        vec!["config", "release-age-exclude", "add", "react"],
        vec![
            "config",
            "set",
            "--custom",
            "registry",
            "https://registry.example.test",
        ],
        vec!["config", "lpm-skills", "--set", "false"],
        vec!["config", "delete", "registry"],
    ]
    .into_iter()
    .enumerate()
    {
        let transaction_lock = lpm_common::acquire_exclusive_lock(&lock_path)
            .expect("hold the config transaction lock");
        let marker_path = project
            .home()
            .join(format!("config-lock-contention-{index}"));
        let mut command = lpm_spawnable(&project);
        command
            .env(LOCK_CONTENTION_MARKER_ENV, &marker_path)
            .args(args);
        let mut child = command.spawn().expect("spawn config mutation");

        wait_for_lock_contention(&mut child, &marker_path, &lock_path);
        let current = std::fs::read_to_string(config_path(&project))
            .expect("read config as the active transaction owner");
        std::fs::write(
            config_path(&project),
            format!("lock-holder-update-{index} = true\n{current}"),
        )
        .expect("write a concurrent config transaction update as a top-level key");
        drop(transaction_lock);

        let output = child.wait_with_output().expect("finish config mutation");
        assert!(
            output.status.success(),
            "config mutation failed after lock release:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    let config: toml::Value =
        toml::from_str(&std::fs::read_to_string(config_path(&project)).unwrap()).unwrap();
    assert_eq!(config["color"].as_str(), Some("always"));
    assert_eq!(
        config["minimum-release-age-exclude"],
        toml::Value::Array(vec![toml::Value::String("react".to_string())])
    );
    assert_eq!(config["skills"]["lpm-dev-packages"].as_bool(), Some(false));
    assert!(config.get("auto-install-lpm-skills").is_none());
    assert!(config.get("registry").is_none());
    for index in 0..4 {
        assert_eq!(
            config[format!("lock-holder-update-{index}")].as_bool(),
            Some(true),
            "the waiting writer must reload the lock holder's update"
        );
    }
}

#[test]
fn config_list_json_reports_every_known_effective_key() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["config", "list", "--json"])
        .output()
        .expect("failed to run lpm config list --json");

    assert!(
        output.status.success(),
        "lpm config list --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("config list --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["action"], serde_json::json!("list"));
    let entries = envelope["entries"]
        .as_array()
        .expect("config list --json must return an entries array");
    let keys: Vec<&str> = entries
        .iter()
        .map(|entry| {
            entry["key"]
                .as_str()
                .expect("each effective config entry must have a string key")
        })
        .collect();
    assert_eq!(
        keys,
        [
            "save-prefix",
            "save-exact",
            "script-policy",
            "triage-advisor",
            "sandbox.mode",
            "sandbox.allow-degraded",
            "script-read-allow",
            "max-sandbox-write-roots",
            "minimum-release-age-secs",
            "release-age-policy",
            "minimum-release-age-exclude",
            "sigstore.verify",
            "sigstore.scope",
            "sigstore.availability",
            "signatures",
            "trust-policy",
            "trust-policy-ignore-after-secs",
            "trust-policy-exclude",
            "block-exotic-subdeps",
            "typosquat-guard",
            "key-storage",
            "firewall.mode",
            "firewall.npm.policies.trusted_public_malicious_advisories",
            "firewall.npm.policies.lpm_ai_confirmed_malware",
            "firewall.npm.policies.lpm_ai_dependency_script_policy",
            "firewall.npm.policies.lpm_ai_agent_control_surface",
            "firewall.npm.policies.lpm_ai_telemetry",
            "firewall.npm.policies.critical_vulnerability",
            "firewall.npm.policies.lpm_ai_suspicious",
            "integrity",
            "install-time-source-analysis",
            "socket.firewall",
            "fetch-lpm-security-insights",
            "engine-strict",
            "engine-strict-dependencies",
            "runtime-auto-download",
            "pm-on-fail",
            "strict-peer-dependencies",
            "strict-hoist",
            "auto-install-peers",
            "skills.lpm-dev-packages",
            "skills.other-packages",
            "skills.security-provider",
            "audit-after-install",
            "prefer-offline",
            "verify-deps-before-run",
            "resolution-mode",
            "linker",
            "virtual-store",
            "package-import-method",
            "workspace-concurrency",
            "tunnel.relay-url",
        ]
    );
    assert_eq!(envelope["count"], serde_json::json!(entries.len()));
    assert!(entries.iter().all(|entry| {
        entry["group"].is_string() && entry["source"].is_string() && !entry["value"].is_null()
    }));

    for (key, expected) in [
        ("minimum-release-age-secs", serde_json::json!(0)),
        ("typosquat-guard", serde_json::json!("default")),
        ("key-storage", serde_json::json!("keyring")),
        ("install-time-source-analysis", serde_json::json!(false)),
        ("socket.firewall", serde_json::json!(false)),
        ("block-exotic-subdeps", serde_json::json!(true)),
        ("engine-strict", serde_json::json!(true)),
        ("engine-strict-dependencies", serde_json::json!(false)),
        ("prefer-offline", serde_json::json!(false)),
    ] {
        let entry = entries.iter().find(|entry| entry["key"] == key).unwrap();
        assert_eq!(entry["value"], expected, "unexpected default for {key}");
        assert_eq!(entry["source"], "built-in default");
    }

    let mut snapshot = envelope;
    let workspace_concurrency = snapshot["entries"]
        .as_array_mut()
        .and_then(|entries| {
            entries
                .iter_mut()
                .find(|entry| entry["key"] == "workspace-concurrency")
        })
        .expect("workspace-concurrency must exist in the snapshot envelope");
    workspace_concurrency["value"] = serde_json::json!("[available parallelism]");
    insta::assert_json_snapshot!("config_list_json_effective_defaults", snapshot);
}

#[test]
fn config_list_resolves_project_user_and_environment_sources() {
    let project = TempProject::empty(
        r#"{
            "name": "config-test",
            "version": "1.0.0",
            "lpm": {
                "minimumReleaseAge": 172800,
                "autoInstallPeers": false,
                "strictPeerDependencies": true
            }
        }"#,
    );
    project.write_file(
        "lpm.toml",
        "save-prefix = \"~\"\n[workspace]\nconcurrency = 2\n[sandbox]\nmode = \"strict\"\n",
    );
    seed_config(
        &project,
        "save-exact = true\nlinker = \"isolated\"\ncustom-future-key = \"kept\"\n",
    );

    let output = lpm(&project)
        .env("LPM_AUDIT_AFTER_INSTALL", "true")
        .args(["config", "list", "--json"])
        .output()
        .expect("failed to run lpm config list --json");

    assert!(
        output.status.success(),
        "lpm config list --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("config list --json stdout must be valid JSON");
    let entries = envelope["entries"]
        .as_array()
        .expect("config list --json must return an entries array");
    let entry = |key: &str| {
        entries
            .iter()
            .find(|entry| entry["key"] == key)
            .unwrap_or_else(|| panic!("missing effective config entry for {key}"))
    };

    assert_eq!(entry("save-prefix")["value"], serde_json::json!("~"));
    assert_eq!(
        entry("save-prefix")["source"],
        serde_json::json!("lpm.toml")
    );
    assert_eq!(
        entry("save-exact")["source"],
        serde_json::json!("~/.lpm/config.toml")
    );
    assert_eq!(
        entry("minimum-release-age-secs")["source"],
        serde_json::json!("package.json > lpm")
    );
    assert_eq!(
        entry("sandbox.mode")["source"],
        serde_json::json!("lpm.toml")
    );
    assert_eq!(
        entry("auto-install-peers")["source"],
        serde_json::json!("package.json > lpm")
    );
    assert_eq!(
        entry("strict-peer-dependencies")["source"],
        serde_json::json!("package.json > lpm")
    );
    assert_eq!(
        entry("workspace-concurrency")["source"],
        serde_json::json!("lpm.toml")
    );
    assert_eq!(
        entry("audit-after-install")["source"],
        serde_json::json!("LPM_AUDIT_AFTER_INSTALL")
    );
    assert_eq!(
        entry("custom-future-key")["source"],
        serde_json::json!("~/.lpm/config.toml")
    );
}

#[test]
fn config_list_reports_whether_the_telemetry_policy_is_default_configured_or_inherited() {
    for (config, expected_value, expected_source) in [
        ("", "warn", "built-in default"),
        (
            "[firewall.npm.policies]\nlpm_ai_suspicious = \"block\"\nlpm_ai_telemetry = \"allow\"\n",
            "allow",
            "~/.lpm/config.toml",
        ),
        (
            "[firewall.npm.policies]\nlpm_ai_suspicious = \"block\"\n",
            "block",
            "inherited from lpm_ai_suspicious (~/.lpm/config.toml)",
        ),
        (
            "[firewall.npm.policies]\nstatic_only_suspicious = \"allow\"\n",
            "allow",
            "inherited from lpm_ai_suspicious (~/.lpm/config.toml)",
        ),
    ] {
        let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
        if !config.is_empty() {
            seed_config(&project, config);
        }

        let output = lpm(&project)
            .args(["config", "list", "--json"])
            .output()
            .expect("failed to run lpm config list --json");

        assert!(
            output.status.success(),
            "lpm config list --json failed for {config:?}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
            .expect("config list --json stdout must be valid JSON");
        let telemetry = envelope["entries"]
            .as_array()
            .expect("config list --json must return an entries array")
            .iter()
            .find(|entry| entry["key"] == "firewall.npm.policies.lpm_ai_telemetry")
            .expect("config list must report the telemetry policy");
        assert_eq!(
            telemetry["value"],
            serde_json::json!(expected_value),
            "value for {config:?}"
        );
        assert_eq!(
            telemetry["source"],
            serde_json::json!(expected_source),
            "source for {config:?}"
        );
    }
}

#[test]
fn config_list_rejects_an_invalid_telemetry_policy_action() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    seed_config(
        &project,
        "[firewall.npm.policies]\nlpm_ai_telemetry = \"deny\"\n",
    );

    let output = lpm(&project)
        .args(["config", "list", "--json"])
        .output()
        .expect("failed to run lpm config list --json");

    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("invalid `[firewall.npm.policies].lpm_ai_telemetry` value `deny`"),
        "{combined}"
    );
}

#[test]
fn config_list_human_groups_effective_values_and_sources() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    seed_config(&project, "[sigstore]\nverify = \"deny\"\nscope = \"all\"\n");

    let output = lpm(&project)
        .args(["config", "list"])
        .output()
        .expect("failed to run lpm config list");

    assert!(
        output.status.success(),
        "lpm config list failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Dependency saving"));
    assert!(stdout.contains("Lifecycle scripts"));
    assert!(stdout.contains("Supply-chain security"));
    assert!(stdout.contains("Installation"));
    assert!(stdout.contains("Workspaces"));
    assert!(stdout.contains("Network"));
    assert!(stdout.contains("sigstore.verify"));
    assert!(stdout.contains("~/.lpm/config.toml"));
    assert!(
        support::terminal::line_with(&stdout, "save-prefix").ends_with("  default"),
        "a built-in default must name its source as `default`, got:\n{stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains('●') && !stderr.contains('│') && !stderr.contains('◇'),
        "config list must not use cliclack gutter output, got:\n{stderr}",
    );
}

#[test]
fn config_list_lines_up_each_group_when_colored() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    seed_config(
        &project,
        "release-age-policy = \"strict\"\n[sigstore]\nverify = \"deny\"\n\
         [firewall.npm.policies]\nlpm_ai_suspicious = \"block\"\n",
    );

    let output = lpm(&project)
        .args(["--color=always", "config", "list"])
        .output()
        .expect("failed to run lpm config list");
    assert!(output.status.success(), "{output:?}");

    let raw = String::from_utf8_lossy(&output.stdout);
    assert!(
        raw.contains('\x1b'),
        "--color=always must color the list:\n{raw:?}"
    );
    let visible = support::terminal::visible_text(&raw);
    let columns: Vec<usize> = [
        "minimum-release-age-secs",
        "release-age-policy",
        "minimum-release-age-exclude",
        "sigstore.verify",
        "firewall.mode",
        "install-time-source-analysis",
    ]
    .iter()
    .map(|key| support::terminal::column_after(support::terminal::line_with(&visible, key), key))
    .collect();
    assert!(
        columns.windows(2).all(|pair| pair[0] == pair[1]),
        "every value in a group must start in the same column, got {columns:?} in:\n{visible}"
    );
    let save_column = |key: &str| {
        support::terminal::column_after(support::terminal::line_with(&visible, key), key)
    };
    assert_eq!(
        save_column("save-prefix"),
        save_column("save-exact"),
        "a short group must line up on its own keys, got:\n{visible}"
    );
    assert!(
        save_column("save-prefix") < 20,
        "a short group must not take the width of the longest key in another group, got:\n{visible}"
    );
}

#[test]
fn config_list_nests_firewall_policies_under_one_parent_key() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["config", "list"])
        .output()
        .expect("failed to run lpm config list");
    assert!(output.status.success(), "{output:?}");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.lines().any(|line| line == "  firewall.npm.policies"),
        "the shared parent must head the policies, got:\n{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("    lpm_ai_telemetry ")),
        "each policy must be listed under its parent by its own name, got:\n{stdout}"
    );
    assert!(
        !stdout.contains("firewall.npm.policies.lpm_ai_telemetry"),
        "the parent key must not repeat on every policy row, got:\n{stdout}"
    );
}

#[test]
fn config_list_keeps_unknown_keys_whole_when_their_names_contain_dots() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    seed_config(
        &project,
        "[mirrors]\n\"cdn.example.com\" = 1\n\"cdn.example.net\" = 2\n\"cdn.example.org\" = 3\n",
    );

    let output = lpm(&project)
        .args(["config", "list"])
        .output()
        .expect("failed to run lpm config list");
    assert!(output.status.success(), "{output:?}");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout
            .lines()
            .any(|line| line.trim() == "mirrors.cdn.example"),
        "a dot inside a saved key must not invent a parent key, got:\n{stdout}"
    );
    for key in [
        "mirrors.cdn.example.com",
        "mirrors.cdn.example.net",
        "mirrors.cdn.example.org",
    ] {
        assert!(
            stdout
                .lines()
                .any(|line| line.trim_start().starts_with(key)),
            "{key} must be listed whole, got:\n{stdout}"
        );
    }
}

#[test]
fn config_list_dims_defaults_and_highlights_values_that_were_set() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    seed_config(&project, "save-exact = true\n");

    let output = lpm(&project)
        .args(["--color=always", "config", "list"])
        .output()
        .expect("failed to run lpm config list");
    assert!(output.status.success(), "{output:?}");

    let raw = String::from_utf8_lossy(&output.stdout);
    let default_row = raw
        .lines()
        .find(|line| line.contains("save-prefix"))
        .expect("save-prefix row");
    let set_row = raw
        .lines()
        .find(|line| line.contains("save-exact"))
        .expect("save-exact row");
    assert!(
        default_row.contains("\x1b[2msave-prefix"),
        "a default's key must be dimmed, got {default_row:?}"
    );
    assert!(
        set_row.contains("\x1b[36msave-exact"),
        "a set key must be highlighted, got {set_row:?}"
    );
    assert!(
        set_row.contains("\x1b[33mtrue"),
        "a set value must be highlighted, got {set_row:?}"
    );
}

#[test]
fn config_list_reads_a_minimum_release_age_of_whole_hours_or_days_in_those_units() {
    for (config, expected) in [
        ("minimum-release-age-secs = 172800\n", "172800 (2d)"),
        ("minimum-release-age-secs = 7200\n", "7200 (2h)"),
        ("minimum-release-age-secs = 90\n", "90 "),
        ("", "0 (off)"),
    ] {
        let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
        if !config.is_empty() {
            seed_config(&project, config);
        }

        let output = lpm(&project)
            .args(["config", "list"])
            .output()
            .expect("failed to run lpm config list");
        assert!(output.status.success(), "{output:?}");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let row = support::terminal::line_with(&stdout, "minimum-release-age-secs");
        assert!(
            row.contains(expected) && (expected != "90 " || !row.contains('(')),
            "{config:?} must read as {expected:?}, got {row:?}"
        );
    }
}

#[test]
fn config_list_reports_managed_security_floor_sources() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    let policy_path = project.home().join(".lpm").join("security-policy.toml");
    std::fs::create_dir_all(
        policy_path
            .parent()
            .expect("policy path must have a parent"),
    )
    .expect("failed to create managed policy directory");
    std::fs::write(
        policy_path,
        "script-policy = \"deny\"\n[sandbox]\nmode = \"strict\"\n",
    )
    .expect("failed to seed managed security policy");

    let output = lpm(&project)
        .args(["config", "list", "--json"])
        .output()
        .expect("failed to run lpm config list --json");

    assert!(
        output.status.success(),
        "lpm config list --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("config list stdout must be JSON");
    let entries = envelope["entries"]
        .as_array()
        .expect("config list --json must return entries");
    let entry = |key: &str| {
        entries
            .iter()
            .find(|entry| entry["key"] == key)
            .unwrap_or_else(|| panic!("missing effective config entry for {key}"))
    };

    assert_eq!(
        entry("script-policy")["source"],
        serde_json::json!("managed security policy")
    );
    assert_eq!(entry("sandbox.mode")["value"], serde_json::json!("strict"));
    assert_eq!(
        entry("sandbox.mode")["source"],
        serde_json::json!("managed security policy")
    );
}

#[test]
fn config_list_reports_approved_security_posture_sources() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    write_signed_typosquat_guard_posture(&project, "off");

    let output = lpm(&project)
        .args(["config", "list", "--json"])
        .output()
        .expect("failed to run lpm config list --json");

    assert!(
        output.status.success(),
        "lpm config list --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("config list stdout must be JSON");
    let typosquat = envelope["entries"]
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry["key"] == "typosquat-guard")
        })
        .expect("config list must include typosquat-guard");

    assert_eq!(typosquat["value"], serde_json::json!("off"));
    assert_eq!(
        typosquat["source"],
        serde_json::json!("approved security posture")
    );
}

#[test]
fn config_list_expands_named_policy_extension_fields() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    seed_config(
        &project,
        r#"
[policy.extensions.local-feed]
command = ["node", "--version"]
mode = "enforce"
on-error = "block"
timeout-ms = 2500
events = ["package.candidate"]

[policy.extensions.defaults-feed]
command = ["node", "--version"]

[policy.extensions.paused-feed]
enabled = false
"#,
    );

    let output = lpm(&project)
        .args(["config", "list", "--json"])
        .output()
        .expect("failed to run lpm config list --json");

    assert!(
        output.status.success(),
        "lpm config list --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("config list stdout must be JSON");
    let entries = envelope["entries"]
        .as_array()
        .expect("config list --json must return entries");
    let extension_keys: Vec<_> = entries
        .iter()
        .filter_map(|entry| {
            entry["key"]
                .as_str()
                .filter(|key| key.starts_with("policy.extensions."))
        })
        .collect();

    assert_eq!(
        extension_keys,
        [
            "policy.extensions.defaults-feed.enabled",
            "policy.extensions.defaults-feed.command",
            "policy.extensions.defaults-feed.mode",
            "policy.extensions.defaults-feed.on-error",
            "policy.extensions.defaults-feed.timeout-ms",
            "policy.extensions.defaults-feed.events",
            "policy.extensions.local-feed.enabled",
            "policy.extensions.local-feed.command",
            "policy.extensions.local-feed.mode",
            "policy.extensions.local-feed.on-error",
            "policy.extensions.local-feed.timeout-ms",
            "policy.extensions.local-feed.events",
            "policy.extensions.paused-feed.enabled",
        ]
    );

    let entry = |key: &str| {
        entries
            .iter()
            .find(|entry| entry["key"] == key)
            .unwrap_or_else(|| panic!("missing effective config entry for {key}"))
    };
    assert_eq!(
        entry("policy.extensions.defaults-feed.enabled")["source"],
        serde_json::json!("built-in default")
    );
    assert_eq!(
        entry("policy.extensions.defaults-feed.command")["source"],
        serde_json::json!("~/.lpm/config.toml")
    );
    for key in ["mode", "on-error", "timeout-ms", "events"] {
        assert_eq!(
            entry(&format!("policy.extensions.defaults-feed.{key}"))["source"],
            serde_json::json!("built-in default"),
            "omitted extension field {key} must report its default source"
        );
    }
}

#[test]
fn config_list_shows_the_release_age_npm_or_pnpm_sets_unless_lpm_sets_one() {
    const NPMRC: &str = "min-release-age=2\nmin-release-age-exclude[]=react\n";
    for (case, npmrc, config, age, policy, exclude) in [
        (
            "npm",
            NPMRC,
            "",
            (172_800, "npm's min-release-age"),
            ("strict", "npm's min-release-age"),
            (vec!["react"], "npm's min-release-age"),
        ),
        (
            "pnpm",
            "minimum-release-age=60\n",
            "release-age-policy = \"direct\"\n",
            (3_600, "pnpm's minimumReleaseAge"),
            ("direct", "~/.lpm/config.toml"),
            (vec![], "built-in default"),
        ),
        (
            "LPM",
            NPMRC,
            "minimum-release-age-secs = 60\n",
            (60, "~/.lpm/config.toml"),
            ("direct", "built-in default"),
            (vec![], "built-in default"),
        ),
    ] {
        let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
        project.write_file(".npmrc", npmrc);
        seed_config(&project, config);

        let output = lpm(&project)
            .args(["config", "list", "--json"])
            .output()
            .unwrap();

        assert!(output.status.success(), "{case}: {output:?}");
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let shown = |key: &str| {
            let entry = envelope["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["key"] == key)
                .unwrap();
            (entry["value"].clone(), entry["source"].clone())
        };
        assert_eq!(
            shown("minimum-release-age-secs"),
            (age.0.into(), age.1.into()),
            "{case}"
        );
        assert_eq!(
            shown("release-age-policy"),
            (policy.0.into(), policy.1.into()),
            "{case}"
        );
        assert_eq!(
            shown("minimum-release-age-exclude"),
            (exclude.0.into(), exclude.1.into()),
            "{case}"
        );
    }
}

#[test]
fn config_list_rejects_a_malformed_known_value() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    seed_config(&project, "minimum-release-age-secs = \"soon\"\n");

    let output = lpm(&project)
        .args(["config", "list", "--json"])
        .output()
        .expect("failed to run lpm config list --json");

    assert!(
        !output.status.success(),
        "config list must reject a malformed known value"
    );
    let envelope = assertions::parse_json_output(&output.stdout);
    assert_eq!(envelope["error_code"], "config");
    assert!(
        envelope["error"].as_str().is_some_and(|error| {
            error.contains("minimum-release-age-secs")
                && error.contains("must be a non-negative integer")
        }),
        "config list must identify the malformed key and expected type: {envelope}"
    );
}

#[test]
fn config_get_missing_key_uses_slim_warning() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["config", "get", "registry"])
        .output()
        .expect("failed to run lpm config get");

    assert!(
        output.status.success(),
        "lpm config get missing key failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("! registry is not set"),
        "missing config key must use a slim warning, got:\n{stderr}",
    );
    assert!(
        !stderr.contains('●') && !stderr.contains('│') && !stderr.contains('◇'),
        "config get must not use cliclack gutter output, got:\n{stderr}",
    );
}

#[test]
fn generic_config_set_rejects_release_age_exclude_scalar_without_mutation() {
    let project = TempProject::empty(r#"{"name":"config-excludes","version":"1.0.0"}"#);
    seed_config(
        &project,
        "registry = \"https://registry.example.test\"\nminimum-release-age-exclude = [\"react\"]\n",
    );
    let path = config_path(&project);
    let before = std::fs::read(&path).unwrap();

    let output = lpm(&project)
        .args(["config", "set", "minimum-release-age-exclude", "lodash"])
        .output()
        .expect("failed to run generic release-age exclusion setter");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("lpm config release-age-exclude add lodash"),
        "error must point to the typed list command: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[test]
fn config_release_age_exclude_add_accepts_supported_selectors_and_writes_a_toml_array() {
    let project = TempProject::empty(r#"{"name":"config-excludes","version":"1.0.0"}"#);
    seed_config(&project, "registry = \"https://registry.example.test\"\n");
    let selectors = ["react", "@company/*", "react@1.0.0"];
    write_signed_release_age_exclusion_posture(&project, &selectors);

    for selector in selectors {
        let output = lpm(&project)
            .args(["--json", "config", "release-age-exclude", "add", selector])
            .output()
            .expect("failed to add user release-age exclusion");
        assert!(
            output.status.success(),
            "user exclusion add failed for {selector}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    let content = std::fs::read_to_string(config_path(&project)).unwrap();
    let config: toml::Value = toml::from_str(&content).unwrap();
    assert_eq!(
        config["minimum-release-age-exclude"],
        toml::Value::Array(
            ["react", "@company/*", "react@1.0.0"]
                .into_iter()
                .map(|entry| toml::Value::String(entry.to_string()))
                .collect()
        )
    );
    assert_eq!(
        config["registry"].as_str(),
        Some("https://registry.example.test")
    );

    let list = lpm(&project)
        .args(["--json", "config", "release-age-exclude", "list"])
        .output()
        .expect("failed to list user release-age exclusions");
    assert!(list.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "schema_version": 1,
      "command": "config release-age-exclude",
      "scope": "user",
      "action": "list",
      "changed": false,
      "normalized": false,
      "count": 3,
      "exclusions": [
        "react",
        "@company/*",
        "react@1.0.0"
      ]
    }
    "###);
}

#[test]
fn config_release_age_exclude_add_reports_a_duplicate_without_rewriting_config() {
    let project = TempProject::empty(r#"{"name":"config-excludes","version":"1.0.0"}"#);
    seed_config(
        &project,
        "registry = \"https://registry.example.test\"\nminimum-release-age-exclude = [\"react\"]\n",
    );
    let path = config_path(&project);
    let before = std::fs::read(&path).unwrap();

    let output = lpm(&project)
        .args(["--json", "config", "release-age-exclude", "add", "react"])
        .output()
        .expect("failed to repeat user release-age exclusion");

    assert!(output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "schema_version": 1,
      "command": "config release-age-exclude",
      "scope": "user",
      "action": "add",
      "selector": "react",
      "changed": false,
      "normalized": false,
      "count": 1,
      "exclusions": [
        "react"
      ]
    }
    "###);
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[test]
fn config_release_age_exclude_duplicate_add_normalizes_storage_without_claiming_a_selector_change()
{
    let project = TempProject::empty(r#"{"name":"config-excludes","version":"1.0.0"}"#);
    seed_config(
        &project,
        "minimum-release-age-exclude = [\"react\", \"react\"]\n",
    );

    let output = lpm(&project)
        .args(["--json", "config", "release-age-exclude", "add", "react"])
        .output()
        .expect("failed to normalize duplicate user release-age exclusions");

    assert!(output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["changed"], serde_json::json!(false));
    assert_eq!(envelope["normalized"], serde_json::json!(true));
    assert_eq!(envelope["count"], serde_json::json!(1));
    assert_eq!(envelope["exclusions"], serde_json::json!(["react"]));

    let config: toml::Value =
        toml::from_str(&std::fs::read_to_string(config_path(&project)).unwrap()).unwrap();
    assert_eq!(
        config["minimum-release-age-exclude"],
        toml::Value::Array(vec![toml::Value::String("react".to_string())])
    );
}

#[test]
fn config_release_age_exclude_remove_only_removes_the_complete_selector() {
    let project = TempProject::empty(r#"{"name":"config-excludes","version":"1.0.0"}"#);
    seed_config(
        &project,
        "minimum-release-age-exclude = [\"react\", \"react@1.0.0\", \"@company/*\"]\n",
    );

    let output = lpm(&project)
        .args([
            "--json",
            "config",
            "release-age-exclude",
            "remove",
            "react@1.0.0",
        ])
        .output()
        .expect("failed to remove user release-age exclusion");

    assert!(output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "schema_version": 1,
      "command": "config release-age-exclude",
      "scope": "user",
      "action": "remove",
      "selector": "react@1.0.0",
      "changed": true,
      "normalized": false,
      "count": 2,
      "exclusions": [
        "react",
        "@company/*"
      ]
    }
    "###);
}

#[test]
fn config_release_age_exclude_remove_last_selector_deletes_only_the_config_key() {
    let project = TempProject::empty(r#"{"name":"config-excludes","version":"1.0.0"}"#);
    seed_config(
        &project,
        "registry = \"https://registry.example.test\"\nminimum-release-age-exclude = [\"react\"]\n",
    );

    let output = lpm(&project)
        .args(["config", "release-age-exclude", "remove", "react"])
        .output()
        .expect("failed to remove final user release-age exclusion");

    assert!(output.status.success());
    let content = std::fs::read_to_string(config_path(&project)).unwrap();
    let config: toml::Value = toml::from_str(&content).unwrap();
    assert!(config.get("minimum-release-age-exclude").is_none());
    assert_eq!(
        config["registry"].as_str(),
        Some("https://registry.example.test")
    );
}

#[test]
fn config_release_age_exclude_rejects_ranges_without_creating_config() {
    let project = TempProject::empty(r#"{"name":"config-excludes","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["config", "release-age-exclude", "add", "react@^1.0.0"])
        .output()
        .expect("failed to run invalid user release-age exclusion");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("exact semantic version"),
        "error must explain exact-version selectors: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!config_path(&project).exists());
}

#[test]
fn config_release_age_exclude_rejects_the_legacy_scalar_without_mutation() {
    let project = TempProject::empty(r#"{"name":"config-excludes","version":"1.0.0"}"#);
    seed_config(&project, "minimum-release-age-exclude = \"react\"\n");
    let path = config_path(&project);
    let before = std::fs::read(&path).unwrap();

    let output = lpm(&project)
        .args(["config", "release-age-exclude", "add", "lodash"])
        .output()
        .expect("failed to inspect scalar user release-age exclusion");

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("must be an array of strings"),
        "error must identify the required list shape: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[test]
fn config_release_age_exclude_list_without_config_reports_an_empty_user_list() {
    let project = TempProject::empty(r#"{"name":"config-excludes","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "release-age-exclude", "list"])
        .output()
        .expect("failed to list user release-age exclusions without config");

    assert!(output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["exclusions"], serde_json::json!([]));
    assert_eq!(envelope["count"], serde_json::json!(0));
    assert_eq!(envelope["normalized"], serde_json::json!(false));
    assert!(!config_path(&project).exists());
}

#[test]
fn config_rejects_arguments_that_do_not_belong_to_the_selected_action() {
    let cases: &[&[&str]] = &[
        &["config", "list", "ignored"],
        &["config", "get", "registry", "ignored"],
        &["config", "delete", "registry", "ignored"],
        &["config", "scripts", "ignored", "--set", "deny"],
        &["config", "list", "--set", "anything"],
        &["config", "set", "registry", "value", "--set", "ignored"],
    ];

    for args in cases {
        let project = TempProject::empty(r#"{"name":"config-shape","version":"1.0.0"}"#);
        let output = lpm(&project)
            .args(*args)
            .output()
            .unwrap_or_else(|error| panic!("failed to run {args:?}: {error}"));
        assert!(
            !output.status.success(),
            "invalid config shape {args:?} must fail:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            !config_path(&project).exists(),
            "invalid config shape {args:?} must not create config.toml"
        );
    }
}

#[test]
fn config_mutation_preserves_unrelated_toml_comments_and_formatting() {
    let project = TempProject::empty(r#"{"name":"config-comments","version":"1.0.0"}"#);
    seed_config(
        &project,
        "# registry routing\nregistry = \"https://registry.example.test\" # keep inline\n\n[sandbox] # containment\nmode = \"default\"\n",
    );

    let output = lpm(&project)
        .args(["config", "set", "--custom", "color", "always"])
        .output()
        .expect("failed to mutate commented config");
    assert!(output.status.success());

    let content = std::fs::read_to_string(config_path(&project)).unwrap();
    assert!(content.contains("# registry routing"), "{content}");
    assert!(
        content.contains("registry = \"https://registry.example.test\" # keep inline"),
        "{content}"
    );
    assert!(content.contains("[sandbox] # containment"), "{content}");
}

#[test]
fn config_get_and_delete_round_trip_nested_list_keys() {
    let project = TempProject::empty(r#"{"name":"config-nested","version":"1.0.0"}"#);
    seed_config(
        &project,
        "[sandbox]\nmode = \"strict\"\nallow-degraded = false\n",
    );

    let get = lpm(&project)
        .args(["--json", "config", "get", "sandbox.mode"])
        .output()
        .expect("failed to get nested config key");
    assert!(get.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&get.stdout).unwrap();
    assert_eq!(envelope["found"], serde_json::json!(true));
    assert_eq!(envelope["value"], serde_json::json!("strict"));

    let delete = lpm(&project)
        .args(["--json", "config", "delete", "sandbox.mode"])
        .output()
        .expect("failed to delete nested config key");
    assert!(delete.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&delete.stdout).unwrap();
    assert_eq!(envelope["existed"], serde_json::json!(true));

    let config: toml::Value =
        toml::from_str(&std::fs::read_to_string(config_path(&project)).unwrap()).unwrap();
    assert!(config["sandbox"].get("mode").is_none());
    assert_eq!(config["sandbox"]["allow-degraded"].as_bool(), Some(false));
}

#[test]
fn deleting_an_absent_config_key_is_a_true_no_op() {
    let project = TempProject::empty(r#"{"name":"config-delete-noop","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "delete", "missing"])
        .output()
        .expect("failed to delete absent config key");
    assert!(output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["existed"], serde_json::json!(false));
    assert!(!config_path(&project).exists());
}

#[test]
fn config_list_rejects_every_malformed_known_scalar() {
    let cases = [
        ("signatures = \"sometimes\"\n", "signatures"),
        ("trust-policy = \"warn\"\n", "trust-policy"),
        ("typosquat-guard = \"maybe\"\n", "typosquat-guard"),
        ("engine-strict = \"maybe\"\n", "engine-strict"),
        (
            "strict-peer-dependencies = \"maybe\"\n",
            "strict-peer-dependencies",
        ),
        ("auto-install-peers = \"maybe\"\n", "auto-install-peers"),
        ("audit-after-install = \"maybe\"\n", "audit-after-install"),
        ("triage-advisor = 42\n", "triage-advisor"),
    ];

    for (content, key) in cases {
        let project = TempProject::empty(r#"{"name":"config-invalid","version":"1.0.0"}"#);
        seed_config(&project, content);
        let output = lpm(&project)
            .args(["--json", "config", "list"])
            .output()
            .unwrap_or_else(|error| panic!("failed to list malformed {key}: {error}"));
        assert!(
            !output.status.success(),
            "malformed known key {key} must fail:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let diagnostic = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            diagnostic.contains(key),
            "diagnostic must name {key}: {diagnostic}",
        );
    }
}

#[test]
fn sandbox_config_and_list_use_lpm_home_when_home_differs() {
    let project = TempProject::empty(r#"{"name":"config-lpm-home","version":"1.0.0"}"#);
    let other_home = project.path().join("other-home");
    std::fs::create_dir_all(&other_home).unwrap();

    let set = lpm(&project)
        .env("HOME", &other_home)
        .args(["config", "sandbox", "--set", "strict"])
        .output()
        .expect("failed to set sandbox under custom LPM_HOME");
    assert!(set.status.success());

    let list = lpm(&project)
        .env("HOME", &other_home)
        .args(["--json", "config", "list"])
        .output()
        .expect("failed to list sandbox under custom LPM_HOME");
    assert!(list.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let sandbox = envelope["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["key"] == "sandbox.mode")
        .expect("sandbox.mode entry");
    assert_eq!(sandbox["value"], serde_json::json!("strict"));
    assert_eq!(
        sandbox["source"],
        serde_json::json!("$LPM_HOME/config.toml")
    );
}

#[test]
fn managed_release_age_policy_rejects_a_new_user_wide_exclusion() {
    let project = TempProject::empty(r#"{"name":"config-managed-exclude","version":"1.0.0"}"#);
    let policy_path = project.home().join(".lpm/security-policy.toml");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    std::fs::write(&policy_path, "minimum-release-age-secs = 259200\n").unwrap();

    let output = lpm(&project)
        .args(["--json", "config", "release-age-exclude", "add", "react"])
        .output()
        .expect("failed to attempt managed release-age exclusion");
    assert!(!output.status.success());
    let diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        diagnostic.contains("managed security policy"),
        "managed-policy diagnostic missing: {diagnostic}",
    );
    assert!(!config_path(&project).exists());
}

#[test]
fn unapproved_user_wide_release_age_exclusion_requires_explicit_approval() {
    let project = TempProject::empty(r#"{"name":"config-unapproved-exclude","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "config", "release-age-exclude", "add", "react"])
        .output()
        .expect("failed to attempt unapproved release-age exclusion");

    assert!(!output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "security_approval_required");
    assert_eq!(
        envelope["error"]["requested_scopes"],
        serde_json::json!(["cooldown-bypass"])
    );
    assert!(!config_path(&project).exists());
}

#[test]
fn config_output_redacts_secret_values_except_for_explicit_get() {
    let project = TempProject::empty(r#"{"name":"config-redaction","version":"1.0.0"}"#);

    let set = lpm(&project)
        .args([
            "--json",
            "config",
            "set",
            "--custom",
            "api-token",
            "super-secret",
        ])
        .output()
        .expect("failed to set secret-like config key");
    assert!(set.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&set.stdout).unwrap();
    assert_eq!(envelope["value"], serde_json::json!("[REDACTED]"));
    assert!(!String::from_utf8_lossy(&set.stdout).contains("super-secret"));

    let list = lpm(&project)
        .args(["--json", "config", "list"])
        .output()
        .expect("failed to list secret-like config key");
    assert!(list.status.success());
    assert!(!String::from_utf8_lossy(&list.stdout).contains("super-secret"));

    let get = lpm(&project)
        .args(["--json", "config", "get", "api-token"])
        .output()
        .expect("failed to explicitly get secret-like config key");
    assert!(get.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&get.stdout).unwrap();
    assert_eq!(envelope["value"], serde_json::json!("super-secret"));
}

#[cfg(unix)]
#[test]
fn config_mutation_creates_an_owner_only_config_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::empty(r#"{"name":"config-mode","version":"1.0.0"}"#);
    let output = lpm(&project)
        .args(["config", "set", "--custom", "color", "always"])
        .output()
        .expect("failed to create config file");
    assert!(output.status.success());

    let mode = std::fs::metadata(config_path(&project))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn config_delete_sandbox_mode_preserves_the_forced_user_floor() {
    for action in ["delete", "unset"] {
        let project = TempProject::empty(r#"{"name":"config-floor","version":"1.0.0"}"#);
        let before = "force-security-floor = true\n[sandbox]\nmode = \"strict\"\n";
        seed_config(&project, before);
        let output = lpm(&project)
            .args(["config", action, "sandbox.mode", "--json"])
            .output()
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            !output.status.success(),
            "{action} bypassed the floor: {json}"
        );
        assert_eq!(json["error_code"], "security_floor");
        assert_eq!(
            std::fs::read_to_string(config_path(&project)).unwrap(),
            before
        );
    }
}

#[test]
fn config_set_rejects_unaddressable_keys_without_mutation() {
    for key in [
        "custom.a.b",
        "other.value",
        ".custom",
        "custom.",
        "custom..value",
        "",
    ] {
        let project = TempProject::empty(r#"{"name":"config-key","version":"1.0.0"}"#);
        let before = "custom = \"preserved\"\n";
        seed_config(&project, before);
        let output = lpm(&project)
            .args(["config", "set", key, "value", "--json"])
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "saved unaddressable {key}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(
            std::fs::read_to_string(config_path(&project)).unwrap(),
            before
        );
    }
}

#[test]
fn config_set_rejects_unknown_key_in_json_without_mutating_config() {
    let project = TempProject::empty(r#"{"name":"config-unknown","version":"1.0.0"}"#);
    let output = lpm(&project)
        .args([
            "--json",
            "config",
            "set",
            "registry",
            "https://registry.example.test",
        ])
        .output()
        .expect("failed to run lpm config set");
    assert!(!output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["success"], serde_json::json!(false));
    let message = envelope["error"].to_string();
    assert!(
        message.contains("unknown LPM config key") && message.contains(".npmrc"),
        "expected actionable unknown-key diagnostic, got: {envelope}"
    );
    assert!(
        !config_path(&project).exists(),
        "rejected unknown key must not create or mutate config.toml"
    );
}

#[test]
fn config_set_rejects_invalid_known_values_without_mutation() {
    let cases = [
        ("workspace-concurrency", "0"),
        ("workspace-concurrency", "-2"),
        ("workspace-concurrency", "+2"),
        ("save-prefix", "*"),
        ("save-exact", "on"),
        ("engine-strict", "maybe"),
        ("strict-peer-dependencies", "maybe"),
        ("auto-install-peers", "maybe"),
        ("audit-after-install", "maybe"),
        ("force-security-floor", "maybe"),
        ("triage-advisor", "unknown"),
        ("linker", "pnp"),
        ("script-read-allow", "/tmp/read"),
        ("max-sandbox-write-roots", "/tmp/bound"),
    ];
    for (key, value) in cases {
        let project = TempProject::empty(r#"{"name":"config-values","version":"1.0.0"}"#);
        let before = "max-sandbox-write-roots = [\"/approved\"]\n";
        seed_config(&project, before);
        let output = lpm(&project)
            .args(["config", "set", key, value, "--json"])
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "saved invalid {key}={value}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(
            std::fs::read_to_string(config_path(&project)).unwrap(),
            before
        );
    }
}

#[test]
fn config_list_environment_booleans_match_runtime_spellings() {
    let cases = [
        (
            "LPM_STRICT_SANDBOX",
            "enabled",
            "sandbox.mode",
            serde_json::json!("default"),
            "built-in default",
        ),
        (
            "LPM_VERIFY_REGISTRY_SIGNATURES",
            "enabled",
            "signatures",
            serde_json::json!(false),
            "built-in default",
        ),
        (
            "LPM_AUDIT_AFTER_INSTALL",
            "enabled",
            "audit-after-install",
            serde_json::json!(false),
            "built-in default",
        ),
        (
            "LPM_TYPOSQUAT_GUARD",
            "no",
            "typosquat-guard",
            serde_json::json!("off"),
            "LPM_TYPOSQUAT_GUARD",
        ),
        (
            "LPM_TYPOSQUAT_GUARD",
            "on",
            "typosquat-guard",
            serde_json::json!("on"),
            "LPM_TYPOSQUAT_GUARD",
        ),
        (
            "LPM_TYPOSQUAT_GUARD",
            "maybe",
            "typosquat-guard",
            serde_json::json!("default"),
            "built-in default",
        ),
        (
            "LPM_STRICT_SANDBOX",
            " ON ",
            "sandbox.mode",
            serde_json::json!("strict"),
            "LPM_STRICT_SANDBOX",
        ),
        (
            "LPM_AUDIT_AFTER_INSTALL",
            " YES ",
            "audit-after-install",
            serde_json::json!(true),
            "LPM_AUDIT_AFTER_INSTALL",
        ),
        (
            "LPM_TYPOSQUAT_GUARD",
            " DISABLED ",
            "typosquat-guard",
            serde_json::json!("off"),
            "LPM_TYPOSQUAT_GUARD",
        ),
    ];
    for (variable, raw, key, expected, source) in cases {
        let project = TempProject::empty(r#"{"name":"config-bool","version":"1.0.0"}"#);
        let output = lpm(&project)
            .env(variable, raw)
            .args(["config", "list", "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let entry = json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == key)
            .unwrap();
        assert_eq!(entry["value"], expected, "{variable}={raw}");
        assert_eq!(entry["source"], source, "{variable}={raw}");
    }
}

#[test]
fn config_list_rejects_save_exact_aliases_rejected_by_install() {
    let project = TempProject::empty(r#"{"name":"config-save","version":"1.0.0"}"#);
    project.write_file("lpm.toml", "save-exact = \"on\"\n");
    let output = lpm(&project)
        .args(["config", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(json["error"].as_str().unwrap().contains("save-exact"));
}

#[test]
fn config_list_honors_only_matching_project_script_unlocks() {
    for scenario in ["absent", "valid", "wrong-project", "expired", "managed"] {
        let project = TempProject::empty(
            r#"{"name":"config-unlock","version":"1.0.0","lpm":{"scriptPolicy":"allow"}}"#,
        );
        if scenario != "absent" {
            support::write_signed_unlock(&project, &["scripts-allow"]);
        }
        if scenario == "wrong-project" || scenario == "expired" {
            use hmac::{KeyInit, Mac};
            let directory = project.home().join(".lpm/security/unlocks");
            let path = std::fs::read_dir(directory)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let mut envelope: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            if scenario == "expired" {
                envelope["payload"]["expires_at"] = serde_json::json!(
                    (lpm_common::Timestamp::now() - lpm_common::timestamp::Duration::minutes(1))
                        .to_rfc3339()
                );
            } else {
                envelope["payload"]["project_root"] =
                    serde_json::json!(project.home().display().to_string());
            }
            let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&[42u8; 32]).unwrap();
            mac.update(&serde_json::to_vec(&envelope["payload"]).unwrap());
            envelope["signature"] = serde_json::json!(hex::encode(mac.finalize().into_bytes()));
            std::fs::write(path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        }
        if scenario == "managed" {
            std::fs::write(
                project.home().join(".lpm/security-policy.toml"),
                "script-policy = \"deny\"\n",
            )
            .unwrap();
        }
        let unlocked = scenario == "valid";
        let output = lpm(&project)
            .args(["config", "list", "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let entry = json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == "script-policy")
            .unwrap();
        assert_eq!(entry["value"], if unlocked { "allow" } else { "deny" });
        if unlocked {
            assert!(
                entry["source"]
                    .as_str()
                    .unwrap()
                    .contains("temporary project unlock")
            );
        }
    }
}

#[test]
fn invalid_user_trust_policy_fails_empty_install_and_effective_report() {
    for value in ["\"no-downgrad\"", "true", "1", "[]", "{}"] {
        let project = TempProject::empty(r#"{"name":"trust-policy-input","version":"1.0.0"}"#);
        seed_config(&project, &format!("trust-policy = {value}\n"));
        for args in [
            vec!["install", "--offline", "--json"],
            vec!["config", "list", "--json"],
        ] {
            let output = lpm(&project).args(&args).output().unwrap();
            let envelope = assertions::parse_json_output(&output.stdout);
            assert!(
                !output.status.success(),
                "invalid trust policy accepted by {args:?}: {value}: {envelope}"
            );
            let error = envelope["error"].as_str().unwrap();
            assert!(
                error.contains("trust-policy") && error.contains("config.toml"),
                "{envelope}"
            );
        }
        assert!(!project.path().join("node_modules").exists());
    }
}

#[test]
fn malformed_force_floor_fails_install_and_config_mutations() {
    for value in ["\"treu\"", "1", "[]", "{}"] {
        let project = TempProject::empty(r#"{"name":"floor-input","version":"1.0.0"}"#);
        let configuration = format!("force-security-floor = {value}\n");
        seed_config(&project, &configuration);
        for args in [
            vec!["install", "--offline", "--json"],
            vec!["config", "list", "--json"],
            vec!["config", "set", "save-prefix", "~", "--json"],
        ] {
            let output = lpm(&project).args(&args).output().unwrap();
            let envelope = assertions::parse_json_output(&output.stdout);
            assert!(
                !output.status.success(),
                "malformed floor accepted by {args:?}: {value}: {envelope}"
            );
            assert!(
                envelope["error"].as_str().is_some_and(
                    |s| s.contains("force-security-floor") && s.contains("config.toml")
                ),
                "{envelope}"
            );
            assert_eq!(
                std::fs::read_to_string(config_path(&project)).unwrap(),
                configuration
            );
        }
    }
}

#[test]
fn malformed_force_floor_fails_direct_rebuild_even_with_deny_all() {
    let project = TempProject::empty(r#"{"name":"floor-rebuild","version":"1.0.0"}"#);
    seed_config(&project, "force-security-floor = \"treu\"\n");
    let output = lpm(&project)
        .args(["rebuild", "--deny-all", "--json"])
        .output()
        .unwrap();
    let envelope = assertions::parse_json_output(&output.stdout);
    assert!(
        !output.status.success(),
        "malformed force floor accepted: {envelope}"
    );
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|s| s.contains("force-security-floor")),
        "{envelope}"
    );
}

#[test]
fn true_force_floor_aliases_do_not_require_weakening_approval() {
    for alias in ["true", "1", "yes", "on", "enabled"] {
        let project = TempProject::empty(r#"{"name":"floor-alias","version":"1.0.0"}"#);
        seed_config(&project, "force-security-floor = true\n");
        let output = lpm(&project)
            .args(["config", "set", "force-security-floor", alias, "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "true alias {alias} rejected: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn valid_or_absent_security_controls_preserve_empty_install_behavior() {
    for configuration in [
        "",
        "trust-policy = \"off\"\nforce-security-floor = false\n",
        "trust-policy = \"no-downgrade\"\nforce-security-floor = \"disabled\"\n",
    ] {
        let project = TempProject::empty(r#"{"name":"security-defaults","version":"1.0.0"}"#);
        seed_config(&project, configuration);
        lpm(&project)
            .args(["install", "--offline", "--json"])
            .assert()
            .success();
        lpm(&project)
            .args(["config", "list", "--json"])
            .assert()
            .success();
    }
}

#[test]
fn signature_environment_falls_back_only_when_the_boolean_is_invalid() {
    for (raw, expected, from_env) in [
        ("invalid", true, false),
        ("", true, false),
        ("  ", true, false),
        ("enabled", true, false),
        (" TRUE ", true, true),
        ("off", false, true),
    ] {
        let project = TempProject::empty(r#"{"name":"signature-env","version":"1.0.0"}"#);
        seed_config(&project, "signatures = true\n");
        let output = lpm(&project)
            .env("LPM_VERIFY_REGISTRY_SIGNATURES", raw)
            .args(["config", "list", "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let entry = json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["key"] == "signatures")
            .unwrap();
        assert_eq!(entry["value"], expected, "{raw:?}: {entry}");
        assert_eq!(
            entry["source"],
            if from_env {
                "LPM_VERIFY_REGISTRY_SIGNATURES"
            } else {
                "~/.lpm/config.toml"
            },
            "{raw:?}: {entry}"
        );
    }
}

#[test]
fn zero_or_invalid_blocking_thread_cap_warns_and_does_not_panic() {
    for (raw, warns) in [
        ("0", true),
        ("invalid", true),
        ("", true),
        ("-1", true),
        ("4097", true),
        (" 4 ", false),
        ("1", false),
    ] {
        let project = TempProject::empty(r#"{"name":"runtime-cap","version":"1.0.0"}"#);
        let output = lpm(&project)
            .env("LPM_MAX_BLOCKING_THREADS", raw)
            .args(["config", "list", "--json"])
            .output()
            .expect("run lpm config list");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{raw:?}: {stderr}");
        assert_eq!(
            stderr.contains("LPM_MAX_BLOCKING_THREADS="),
            warns,
            "{raw:?}: {stderr}"
        );
    }
}

fn config_list_entry(project: &TempProject, key: &str) -> serde_json::Value {
    let output = lpm(project)
        .args(["config", "list", "--json"])
        .output()
        .expect("failed to run lpm config list --json");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    envelope["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["key"] == key)
        .cloned()
        .unwrap_or_else(|| panic!("{key} is listed"))
}

#[test]
fn config_list_reports_the_approved_firewall_policy_when_config_has_none() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    support::write_signed_firewall_posture(
        &project,
        "enforce",
        &[("critical_vulnerability", "block")],
    );
    seed_config(&project, "[firewall]\nmode = \"enforce\"\n");

    let entry = config_list_entry(&project, "firewall.npm.policies.critical_vulnerability");

    assert_eq!(entry["value"], "block");
}

#[test]
fn config_list_reports_the_default_where_no_table_asks_for_an_approved_looser_policy() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    support::write_signed_firewall_posture(
        &project,
        "enforce",
        &[("lpm_ai_confirmed_malware", "allow")],
    );
    seed_config(&project, "[firewall]\nmode = \"enforce\"\n");

    let entry = config_list_entry(&project, "firewall.npm.policies.lpm_ai_confirmed_malware");

    assert_eq!(entry["value"], "block", "{entry}");
    assert_eq!(entry["source"], "built-in default", "{entry}");
}

#[test]
fn config_list_reports_the_approved_policy_for_a_group_a_partial_table_leaves_out() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    support::write_signed_firewall_posture(
        &project,
        "enforce",
        &[("lpm_ai_agent_control_surface", "block")],
    );
    seed_config(
        &project,
        "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_telemetry = \"block\"\n",
    );

    let entry = config_list_entry(
        &project,
        "firewall.npm.policies.lpm_ai_agent_control_surface",
    );

    assert_eq!(entry["value"], "block", "{entry}");
    assert_eq!(entry["source"], "approved security posture", "{entry}");
}

#[test]
fn config_list_reports_the_managed_policy_over_a_looser_value_under_a_stricter_local_mode() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
    std::fs::write(
        project.home().join(".lpm/security-policy.toml"),
        "[firewall]\nmode = \"monitor\"\n\n[firewall.npm.policies]\nlpm_ai_agent_control_surface = \"block\"\n",
    )
    .unwrap();
    seed_config(
        &project,
        "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_agent_control_surface = \"warn\"\n",
    );

    let entry = config_list_entry(
        &project,
        "firewall.npm.policies.lpm_ai_agent_control_surface",
    );

    assert_eq!(entry["value"], "block", "{entry}");
}

#[test]
fn config_list_reports_the_default_for_an_approved_looser_group_a_partial_table_leaves_out() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    support::write_signed_firewall_posture(
        &project,
        "enforce",
        &[("lpm_ai_confirmed_malware", "allow")],
    );
    seed_config(
        &project,
        "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_telemetry = \"block\"\n",
    );

    let entry = config_list_entry(&project, "firewall.npm.policies.lpm_ai_confirmed_malware");

    assert_eq!(entry["value"], "block", "{entry}");
    assert_eq!(entry["source"], "built-in default", "{entry}");
}

#[test]
fn config_list_reports_the_approved_firewall_policy_over_a_looser_config_value() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    support::write_signed_firewall_posture(&project, "enforce", &[]);
    seed_config(
        &project,
        "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_confirmed_malware = \"allow\"\n",
    );

    let entry = config_list_entry(&project, "firewall.npm.policies.lpm_ai_confirmed_malware");

    assert_eq!(entry["value"], "block");
}

#[test]
fn deleting_a_policy_key_never_copies_a_managed_action_into_the_local_posture() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
    std::fs::write(
        project.home().join(".lpm/security-policy.toml"),
        "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_telemetry = \"block\"\n",
    )
    .unwrap();
    seed_config(
        &project,
        "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_suspicious = \"warn\"\ncritical_vulnerability = \"block\"\n",
    );

    let output = lpm(&project)
        .args([
            "config",
            "delete",
            "firewall.npm.policies.lpm_ai_suspicious",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let posture_path = project.home().join(".lpm/security/approved-posture.json");
    let posture: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(posture_path).unwrap()).unwrap();
    assert!(
        posture["payload"]["firewall_policies"]
            .get("lpm_ai_telemetry")
            .is_none(),
        "{posture}"
    );
    assert_eq!(
        posture["payload"]["firewall_policies"]["critical_vulnerability"], "block",
        "{posture}"
    );
}

#[test]
fn config_list_reports_telemetry_held_at_an_approved_action_as_installs_send_it() {
    let project = TempProject::empty(r#"{"name":"config-test","version":"1.0.0"}"#);
    support::write_signed_firewall_posture(&project, "monitor", &[("lpm_ai_telemetry", "block")]);
    seed_config(
        &project,
        "[firewall]\nmode = \"monitor\"\n\n[firewall.npm.policies]\nlpm_ai_suspicious = \"warn\"\n",
    );

    let entry = config_list_entry(&project, "firewall.npm.policies.lpm_ai_telemetry");

    assert_eq!(entry["value"], "block", "{entry}");
    assert_eq!(entry["source"], "approved security posture", "{entry}");
}

/// A save that loosens a setting a managed security policy holds is refused
/// naming that policy, and recorded, even while `force-security-floor = true`
/// holds the same setting: lowering the floor wouldn't let the save through.
#[test]
fn a_save_a_managed_policy_holds_names_the_policy_before_the_forced_floor() {
    struct Case {
        held: &'static str,
        args: &'static [&'static str],
        knob: &'static str,
        scope: &'static str,
        /// More of `config.toml`, past what the managed policy holds.
        also_configured: &'static str,
    }
    let cases = [
        Case {
            held: "script-policy = \"deny\"\n",
            args: &["config", "set", "script-policy", "allow"],
            knob: "script-policy",
            also_configured: "",
            scope: "scripts-allow",
        },
        Case {
            held: "script-policy = \"deny\"\n",
            args: &["config", "scripts", "--set", "allow"],
            knob: "script-policy",
            also_configured: "",
            scope: "scripts-allow",
        },
        Case {
            held: "minimum-release-age-secs = 259200\n",
            args: &["config", "set", "minimum-release-age-secs", "0"],
            knob: "minimum-release-age-secs",
            also_configured: "",
            scope: "cooldown-bypass",
        },
        Case {
            held: "minimum-release-age-secs = 259200\n",
            args: &["config", "delete", "minimum-release-age-secs"],
            knob: "minimum-release-age-secs",
            also_configured: "",
            scope: "cooldown-bypass",
        },
        Case {
            held: "release-age-policy = \"strict\"\n",
            args: &["config", "set", "release-age-policy", "direct"],
            knob: "release-age-policy",
            also_configured: "",
            scope: "cooldown-window",
        },
        Case {
            held: "[sandbox]\nmode = \"strict\"\n",
            args: &["config", "set", "sandbox", "none"],
            knob: "sandbox.mode",
            also_configured: "",
            scope: "sandbox-none",
        },
        Case {
            held: "[sandbox]\nmode = \"strict\"\n",
            args: &["config", "sandbox", "--set", "none"],
            knob: "sandbox.mode",
            also_configured: "",
            scope: "sandbox-none",
        },
        Case {
            held: "[sigstore]\nverify = \"deny\"\n",
            args: &["config", "set", "sigstore", "verify=off"],
            knob: "[sigstore].verify",
            also_configured: "",
            scope: "provenance-unverified",
        },
        Case {
            held: "typosquat-guard = \"on\"\n",
            args: &["config", "set", "typosquat-guard", "off"],
            knob: "typosquat-guard",
            also_configured: "",
            scope: "typosquat-disable",
        },
        Case {
            held: "typosquat-guard = \"on\"\n",
            args: &["config", "typosquat", "--set", "off"],
            knob: "typosquat-guard",
            also_configured: "",
            scope: "typosquat-disable",
        },
        Case {
            held: "[firewall]\nmode = \"enforce\"\n",
            args: &["config", "set", "firewall", "off"],
            knob: "[firewall].mode",
            also_configured: "",
            scope: "firewall-disable",
        },
        Case {
            held: "[firewall]\nmode = \"enforce\"\n",
            args: &["config", "delete", "firewall.mode"],
            knob: "[firewall].mode",
            also_configured: "",
            scope: "firewall-disable",
        },
        Case {
            held: "install-time-source-analysis = true\n",
            args: &["config", "set", "install-time-source-analysis", "false"],
            knob: "install-time-source-analysis",
            also_configured: "",
            scope: "source-analysis-disable",
        },
        Case {
            held: "[firewall]\nmode = \"enforce\"\n",
            args: &["config", "delete", "firewall"],
            knob: "[firewall].mode",
            also_configured: "",
            scope: "firewall-disable",
        },
        Case {
            held: "[firewall]\nmode = \"enforce\"\n",
            args: &["config", "delete", "firewall"],
            knob: "[firewall].mode",
            also_configured: "[firewall.npm.policies]\nlpm_ai_agent_control_surface = \"block\"\n",
            scope: "firewall-disable",
        },
        Case {
            held: "[firewall]\nmode = \"enforce\"\n",
            args: &["config", "firewall", "--set", "off"],
            knob: "[firewall].mode",
            also_configured: "",
            scope: "firewall-disable",
        },
        Case {
            held: "minimum-release-age-secs = 259200\n",
            args: &["config", "release-age", "--set", "0"],
            knob: "minimum-release-age-secs",
            also_configured: "",
            scope: "cooldown-bypass",
        },
        Case {
            held: "release-age-policy = \"strict\"\n",
            args: &["config", "release-age-policy", "--set", "direct"],
            knob: "release-age-policy",
            also_configured: "",
            scope: "cooldown-window",
        },
        Case {
            held: "release-age-policy = \"strict\"\n",
            args: &["config", "delete", "release-age-policy"],
            knob: "release-age-policy",
            also_configured: "",
            scope: "cooldown-window",
        },
        Case {
            held: "[sandbox]\nmode = \"strict\"\n",
            args: &["config", "delete", "sandbox"],
            knob: "sandbox.mode",
            also_configured: "",
            scope: "sandbox-default",
        },
        Case {
            held: "[sigstore]\nverify = \"deny\"\n",
            args: &["config", "sigstore", "--set", "off"],
            knob: "[sigstore].verify",
            also_configured: "",
            scope: "provenance-unverified",
        },
        Case {
            held: "typosquat-guard = \"on\"\n",
            args: &["config", "delete", "typosquat-guard"],
            knob: "typosquat-guard",
            also_configured: "",
            scope: "typosquat-disable",
        },
        Case {
            held: "install-time-source-analysis = true\n",
            args: &["config", "source-analysis", "--set", "false"],
            knob: "install-time-source-analysis",
            also_configured: "",
            scope: "source-analysis-disable",
        },
        Case {
            held: "block-exotic-subdeps = true\n",
            args: &["config", "exotic-subdeps", "--set", "false"],
            knob: "block-exotic-subdeps",
            also_configured: "",
            scope: "exotic-subdeps-disable",
        },
    ];

    let mut failures = Vec::new();
    for case in cases {
        let project = TempProject::empty(r#"{"name":"config-managed-floor","version":"1.0.0"}"#);
        let policy_path = project.home().join(".lpm/security-policy.toml");
        std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
        std::fs::write(&policy_path, case.held).unwrap();
        let config = format!(
            "force-security-floor = true\n{}{}",
            case.held, case.also_configured
        );
        seed_config(&project, &config);

        let output = lpm(&project)
            .arg("--json")
            .args(case.args)
            .output()
            .unwrap();

        let envelope: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                panic!(
                    "{:?}: {error}: {}{}",
                    case.args,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
            });
        let names_the_policy = envelope["error_code"] == "managed_policy_denied"
            && envelope["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains(&format!(
                    "managed security policy `{}` keeps `{}`",
                    policy_path.display(),
                    case.knob
                ));
        let attempts: Vec<serde_json::Value> =
            std::fs::read_to_string(project.home().join(".lpm/security/audit.jsonl"))
                .unwrap_or_default()
                .lines()
                .map(|line| {
                    serde_json::from_str::<serde_json::Value>(line).unwrap()["payload"].clone()
                })
                .filter(|payload| payload["event"] == "persistent-guarded-attempt")
                .collect();
        let one_refusal = matches!(
            attempts.as_slice(),
            [only] if only["allowed"] == false && only["scopes"] == serde_json::json!([case.scope])
        );
        let config_kept = std::fs::read_to_string(config_path(&project)).unwrap() == config;
        if output.status.success() || !names_the_policy || !one_refusal || !config_kept {
            failures.push(format!(
                "{:?} with {:?}: attempts recorded {attempts:?}, config kept {config_kept}: {envelope}",
                case.args, case.also_configured
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn lpm_toml_unknown_keys_fail_with_wrong_home_and_typo_hints() {
    let cases = [
        ("[tasks]\nbuild = \"tsc\"\n", "tasks", "lpm.json"),
        ("linker = \"isolated\"\n", "linker", "package.json"),
        (
            "[workspace]\nconcurency = 4\n",
            "workspace.concurency",
            "Did you mean `concurrency`?",
        ),
    ];

    for (toml_body, expected_key, expected_hint) in cases {
        let project = TempProject::empty(r#"{"name":"strict-toml","version":"1.0.0"}"#);
        project.write_file("lpm.toml", toml_body);

        let output = lpm(&project)
            .args(["config", "list", "--json"])
            .output()
            .expect("run lpm config list with unknown lpm.toml key");
        assert!(
            !output.status.success(),
            "unknown key `{expected_key}` in lpm.toml must fail\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let envelope: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("error output must be valid JSON");
        let err = envelope["error"].as_str().unwrap_or_default();
        assert!(
            err.contains(expected_key) && err.contains(expected_hint),
            "expected key `{expected_key}` and hint `{expected_hint}` in error: {err}",
        );

        let install_output = lpm(&project)
            .args(["install", "--no-security-summary", "--no-skills"])
            .output()
            .expect("run lpm install with unknown lpm.toml key");
        assert!(
            !install_output.status.success(),
            "lpm install must also reject unknown key `{expected_key}` in lpm.toml"
        );
        let stderr = String::from_utf8_lossy(&install_output.stderr);
        assert!(
            stderr.contains(expected_key) && stderr.contains(expected_hint),
            "install stderr must include key `{expected_key}` and hint `{expected_hint}`, got:\n{stderr}",
        );
    }
}

#[test]
fn config_list_reports_unified_linker_precedence_env_over_repo_over_global() {
    let project = TempProject::empty(
        r#"{
            "name": "linker-precedence",
            "version": "1.0.0",
            "lpm": {
                "linker": "hoisted"
            }
        }"#,
    );
    seed_config(&project, "linker = \"isolated\"\n");

    let repo_wins = lpm(&project)
        .args(["config", "list", "--json"])
        .output()
        .expect("run config list for repo-over-global linker check");
    assert!(repo_wins.status.success());
    let repo_envelope: serde_json::Value = serde_json::from_slice(&repo_wins.stdout).unwrap();
    let repo_linker = repo_envelope["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "linker")
        .unwrap();
    assert_eq!(repo_linker["value"], serde_json::json!("hoisted"));
    assert_eq!(
        repo_linker["source"],
        serde_json::json!("package.json > lpm")
    );

    let env_wins = lpm(&project)
        .env("LPM_LINKER", "isolated")
        .args(["config", "list", "--json"])
        .output()
        .expect("run config list for env-over-repo linker check");
    assert!(env_wins.status.success());
    let env_envelope: serde_json::Value = serde_json::from_slice(&env_wins.stdout).unwrap();
    let env_linker = env_envelope["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "linker")
        .unwrap();
    assert_eq!(env_linker["value"], serde_json::json!("isolated"));
    assert_eq!(env_linker["source"], serde_json::json!("LPM_LINKER"));
}

#[test]
fn member_level_lpm_toml_emits_deprecation_warning_pointing_to_workspace_root() {
    let project = TempProject::empty(
        r#"{
            "name": "mono-root",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"@mono/app","version":"1.0.0"}"#,
    );
    project.write_file("packages/app/lpm.toml", "save-prefix = \"~\"\n");

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["config", "list", "--json"])
        .output()
        .expect("run config list inside workspace member with member lpm.toml");
    assert!(
        output.status.success(),
        "member lpm.toml should still load during deprecation window\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("deprecated") && stderr.contains("workspace root"),
        "expected member-level lpm.toml deprecation warning on stderr, got:\n{stderr}",
    );
    let _envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("--json stdout must remain valid JSON when deprecation warning is printed");
}

#[test]
fn config_set_key_storage_file_persists_and_enforces_managed_policy_and_anti_downgrade() {
    let project = TempProject::empty(r#"{"name":"key-storage-test","version":"1.0.0"}"#);

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        let rejected = lpm(&project)
            .env_remove("LPM_KEY_STORAGE")
            .env_remove("LPM_SECURITY_POLICY_PATH")
            .args(["config", "set", "key-storage", "file"])
            .output()
            .expect("run lpm config set key-storage file without managed policy");
        assert!(
            !rejected.status.success(),
            "macOS/Windows must reject key-storage=file without managed allow-file-key-storage=true"
        );
        let rejected_err = String::from_utf8_lossy(&rejected.stderr);
        assert!(
            rejected_err.contains("allow-file-key-storage = true"),
            "expected managed policy requirement diagnostic, got:\n{rejected_err}"
        );
    }

    let allow_policy_path = project.path().join("allow-file-policy.toml");
    std::fs::write(&allow_policy_path, "allow-file-key-storage = true\n").unwrap();

    let mut set_file_cmd = lpm(&project);
    set_file_cmd.env_remove("LPM_KEY_STORAGE");
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    set_file_cmd.env("LPM_SECURITY_POLICY_PATH", &allow_policy_path);
    let set_file = set_file_cmd
        .args(["config", "set", "key-storage", "file"])
        .output()
        .expect("run lpm config set key-storage file");
    assert!(
        set_file.status.success(),
        "setting key-storage=file on a fresh home must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&set_file.stdout),
        String::from_utf8_lossy(&set_file.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(project.home().join(".lpm").join(".key-storage-mode"))
            .unwrap()
            .trim(),
        "file"
    );

    let mut list_from_cfg_cmd = lpm(&project);
    list_from_cfg_cmd.env_remove("LPM_KEY_STORAGE");
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    list_from_cfg_cmd.env("LPM_SECURITY_POLICY_PATH", &allow_policy_path);
    let list_from_cfg = list_from_cfg_cmd
        .args(["config", "list", "--json"])
        .output()
        .expect("list config after setting key-storage");
    assert!(list_from_cfg.status.success());
    let cfg_json: serde_json::Value = serde_json::from_slice(&list_from_cfg.stdout).unwrap();
    let cfg_entry = cfg_json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "key-storage")
        .unwrap();
    assert_eq!(cfg_entry["value"], serde_json::json!("file"));

    let list_env_override = lpm(&project)
        .env("LPM_KEY_STORAGE", "keyring")
        .args(["config", "list", "--json"])
        .output()
        .expect("list config with LPM_KEY_STORAGE override");
    assert!(list_env_override.status.success());
    let env_json: serde_json::Value = serde_json::from_slice(&list_env_override.stdout).unwrap();
    let env_entry = env_json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "key-storage")
        .unwrap();
    assert_eq!(env_entry["value"], serde_json::json!("keyring"));
    assert_eq!(env_entry["source"], serde_json::json!("LPM_KEY_STORAGE"));

    // Managed policy forbidding file key storage must block setting key-storage=file and
    // make `lpm config list` hard-error rather than claiming a silent fallback.
    let policy_project = TempProject::empty(r#"{"name":"policy-forbid","version":"1.0.0"}"#);
    let policy_path = policy_project.path().join("managed-policy.toml");
    std::fs::write(&policy_path, "allow-file-key-storage = false\n").unwrap();
    let forbidden = lpm(&policy_project)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .args(["config", "set", "key-storage", "file"])
        .output()
        .expect("set key-storage=file under forbidding managed policy");
    assert!(
        !forbidden.status.success(),
        "managed policy allow-file-key-storage=false must refuse key-storage=file"
    );
    let forbidden_err = String::from_utf8_lossy(&forbidden.stderr);
    assert!(
        forbidden_err.contains("allow-file-key-storage"),
        "expected managed policy refusal message, got:\n{forbidden_err}"
    );
    let forbidden_list = lpm(&policy_project)
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .env("LPM_KEY_STORAGE", "file")
        .args(["config", "list", "--json"])
        .output()
        .expect("list config under forbidding managed policy");
    assert!(
        !forbidden_list.status.success(),
        "lpm config list must hard-error when file key-storage is forbidden by managed policy"
    );

    // Anti-downgrade: an LPM home with a keyring sticky marker must reject switching to file.
    let downgrade_project = TempProject::empty(r#"{"name":"no-downgrade","version":"1.0.0"}"#);
    std::fs::create_dir_all(downgrade_project.home().join(".lpm")).unwrap();
    std::fs::write(
        downgrade_project
            .home()
            .join(".lpm")
            .join(".key-storage-mode"),
        "keyring\n",
    )
    .unwrap();
    let downgraded = lpm(&downgrade_project)
        .args(["config", "set", "key-storage", "file"])
        .output()
        .expect("attempt downgrade from keyring to file");
    assert!(
        !downgraded.status.success(),
        "keyring sticky marker must refuse downgrade to key-storage=file"
    );
    let downgrade_err = String::from_utf8_lossy(&downgraded.stderr);
    assert!(
        downgrade_err.contains("keyring-backed state already exists"),
        "expected anti-downgrade diagnostic, got:\n{downgrade_err}"
    );

    // End-to-end `lpm env set` / `lpm env get` works with `LPM_KEY_STORAGE=file` (without LPM_FORCE_FILE_VAULT)
    // and with an operator-supplied `LPM_VAULT_KEY_FILE` (0600).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let vault_project = TempProject::empty(r#"{"name":"headless-vault","version":"1.0.0"}"#);
        let key_file = vault_project.home().join("operator-vault.key");
        std::fs::write(&key_file, "headless-container-secret-material\n").unwrap();
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        #[cfg(target_os = "macos")]
        {
            let rejected_env_set = lpm(&vault_project)
                .env_remove("LPM_FORCE_FILE_VAULT")
                .env_remove("LPM_FORCE_FILE_AUTH")
                .env_remove("LPM_SECURITY_POLICY_PATH")
                .env("LPM_KEY_STORAGE", "file")
                .env("LPM_VAULT_KEY_FILE", &key_file)
                .args(["env", "set", "HEADLESS_API_URL=https://api.example.test"])
                .output()
                .expect("run lpm env set under LPM_KEY_STORAGE=file without managed policy");
            assert!(
                !rejected_env_set.status.success(),
                "macOS must reject LPM_KEY_STORAGE=file without managed allow-file-key-storage=true"
            );
            let rejected_env_err = String::from_utf8_lossy(&rejected_env_set.stderr);
            assert!(
                rejected_env_err.contains("allow-file-key-storage = true"),
                "expected managed policy requirement diagnostic, got:\n{rejected_env_err}"
            );
        }

        let mut env_set_cmd = lpm(&vault_project);
        env_set_cmd
            .env_remove("LPM_FORCE_FILE_VAULT")
            .env_remove("LPM_FORCE_FILE_AUTH")
            .env("LPM_KEY_STORAGE", "file")
            .env("LPM_VAULT_KEY_FILE", &key_file);
        #[cfg(target_os = "macos")]
        env_set_cmd.env("LPM_SECURITY_POLICY_PATH", &allow_policy_path);
        let env_set = env_set_cmd
            .args(["env", "set", "HEADLESS_API_URL=https://api.example.test"])
            .output()
            .expect("run lpm env set under LPM_KEY_STORAGE=file");
        assert!(
            env_set.status.success(),
            "lpm env set with LPM_KEY_STORAGE=file must succeed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&env_set.stdout),
            String::from_utf8_lossy(&env_set.stderr),
        );

        let mut env_get_cmd = lpm(&vault_project);
        env_get_cmd
            .env_remove("LPM_FORCE_FILE_VAULT")
            .env_remove("LPM_FORCE_FILE_AUTH")
            .env("LPM_KEY_STORAGE", "file")
            .env("LPM_VAULT_KEY_FILE", &key_file);
        #[cfg(target_os = "macos")]
        env_get_cmd.env("LPM_SECURITY_POLICY_PATH", &allow_policy_path);
        let env_get = env_get_cmd
            .args(["env", "get", "HEADLESS_API_URL", "--reveal"])
            .output()
            .expect("run lpm env get under LPM_KEY_STORAGE=file");
        assert!(
            env_get.status.success(),
            "lpm env get with LPM_KEY_STORAGE=file must succeed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&env_get.stdout),
            String::from_utf8_lossy(&env_get.stderr),
        );
        assert!(
            String::from_utf8_lossy(&env_get.stdout).contains("https://api.example.test"),
            "expected saved env value, got:\n{}",
            String::from_utf8_lossy(&env_get.stdout)
        );

        // A different LPM_VAULT_KEY_FILE must report a wrong vault key, NOT vault damage.
        let wrong_key_file = vault_project.home().join("wrong-vault.key");
        std::fs::write(&wrong_key_file, "different-container-secret-material\n").unwrap();
        std::fs::set_permissions(&wrong_key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut wrong_get_cmd = lpm(&vault_project);
        wrong_get_cmd
            .env_remove("LPM_FORCE_FILE_VAULT")
            .env_remove("LPM_FORCE_FILE_AUTH")
            .env("LPM_KEY_STORAGE", "file")
            .env("LPM_VAULT_KEY_FILE", &wrong_key_file);
        #[cfg(target_os = "macos")]
        wrong_get_cmd.env("LPM_SECURITY_POLICY_PATH", &allow_policy_path);
        let wrong_get = wrong_get_cmd
            .args(["env", "get", "HEADLESS_API_URL", "--reveal"])
            .output()
            .expect("run lpm env get with wrong LPM_VAULT_KEY_FILE");
        assert!(
            !wrong_get.status.success(),
            "wrong LPM_VAULT_KEY_FILE must fail"
        );
        let wrong_err = String::from_utf8_lossy(&wrong_get.stderr);
        assert!(
            wrong_err.contains("wrong vault key"),
            "expected wrong vault key diagnostic, got:\n{wrong_err}"
        );
    }
}

#[tokio::test]
async fn install_honors_env_and_managed_policy_package_import_method_copy_end_to_end() {
    use support::mock_registry::MockRegistry;

    let mock = MockRegistry::start().await;
    mock.with_manifest_package(
        serde_json::json!({
            "name": "copy-check-pkg",
            "version": "1.0.0",
            "main": "index.js"
        }),
        &[("index.js", b"module.exports = 'copied';\n")],
    )
    .await;

    // 1. Event-driven install under `LPM_PACKAGE_IMPORT_METHOD=copy` produces
    // independent owner-writable files (`nlink == 1`) and records `im:copy`.
    let env_project = TempProject::empty(
        r#"{
            "name": "env-copy-project",
            "version": "1.0.0",
            "dependencies": {
                "copy-check-pkg": "^1.0.0"
            }
        }"#,
    );
    let env_out = support::lpm_with_registry(&env_project, &mock.url())
        .env("LPM_PACKAGE_IMPORT_METHOD", "copy")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run lpm install with LPM_PACKAGE_IMPORT_METHOD=copy");
    assert!(
        env_out.status.success(),
        "install with LPM_PACKAGE_IMPORT_METHOD=copy failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&env_out.stdout),
        String::from_utf8_lossy(&env_out.stderr),
    );
    let env_index = env_project
        .path()
        .join("node_modules/copy-check-pkg/index.js");
    assert_eq!(
        std::fs::read_to_string(&env_index).unwrap(),
        "module.exports = 'copied';\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let meta = std::fs::metadata(&env_index).unwrap();
        assert_eq!(meta.nlink(), 1, "Copy install must produce nlink == 1");
        assert_ne!(
            meta.permissions().mode() & 0o200,
            0,
            "Copy install must produce owner-writable files"
        );
    }
    let install_hash =
        std::fs::read_to_string(env_project.path().join(".lpm/install-hash")).unwrap();
    assert!(
        install_hash.lines().any(|line| line == "im:copy"),
        "install-hash must record im:copy:\n{install_hash}"
    );

    // 2. Managed security policy `package-import-method = "copy"` enforces `nlink == 1`
    // copies and denies weaker `LPM_PACKAGE_IMPORT_METHOD=hardlink`.
    let managed_project = TempProject::empty(
        r#"{
            "name": "managed-copy-project",
            "version": "1.0.0",
            "dependencies": {
                "copy-check-pkg": "^1.0.0"
            }
        }"#,
    );
    let policy_path = managed_project.home().join("managed-policy.toml");
    std::fs::write(&policy_path, "package-import-method = \"copy\"\n").unwrap();

    let denied = support::lpm_with_registry(&managed_project, &mock.url())
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .env("LPM_PACKAGE_IMPORT_METHOD", "hardlink")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run lpm install with weaker env under managed copy policy");
    assert!(
        !denied.status.success(),
        "managed copy policy must reject LPM_PACKAGE_IMPORT_METHOD=hardlink"
    );

    let allowed = support::lpm_with_registry(&managed_project, &mock.url())
        .env("LPM_SECURITY_POLICY_PATH", &policy_path)
        .env_remove("LPM_PACKAGE_IMPORT_METHOD")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run lpm install under managed copy policy");
    assert!(
        allowed.status.success(),
        "install under managed copy policy failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&allowed.stdout),
        String::from_utf8_lossy(&allowed.stderr),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let managed_index = managed_project
            .path()
            .join("node_modules/copy-check-pkg/index.js");
        let meta = std::fs::metadata(&managed_index).unwrap();
        assert_eq!(
            meta.nlink(),
            1,
            "managed copy policy must produce nlink == 1"
        );
        assert_ne!(meta.permissions().mode() & 0o200, 0);
    }
    let managed_hash =
        std::fs::read_to_string(managed_project.path().join(".lpm/install-hash")).unwrap();
    assert!(
        managed_hash.lines().any(|line| line == "im:copy"),
        "managed copy install-hash must record im:copy:\n{managed_hash}"
    );
}
