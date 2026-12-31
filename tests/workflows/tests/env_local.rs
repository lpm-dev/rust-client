#![cfg(debug_assertions)]

//! Workflow tests for the local-only `lpm env *` surfaces.
//!
//! `env_vault.rs` covers the cloud-sync surfaces (pair / push / pull /
//! OIDC) that require a vault server mock. This file covers the
//! purely-local surfaces — set / get / list / delete / import / export /
//! print / copy / diff / validate / check / init / ls — which act on
//! files in the project directory and `lpm_vault`'s local store.

#[allow(unused_imports)]
use crate::support;

use support::{TempProject, lpm};

#[test]
fn env_init_imports_colon_aliases_with_portable_file_suffixes() {
    let project = TempProject::empty(r#"{"name":"colon-env-init"}"#);
    project.write_file("lpm.json", r#"{"env":{"test:unit":".env.test"}}"#);
    project.write_file(".env.test", "COLON_VALUE=imported\n");
    let output = lpm(&project)
        .args(["env", "init", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let value = parse_json_stdout(&output, "colon alias initialization");
    assert_eq!(value["skipped"], serde_json::json!([]));
    let imported = lpm(&project)
        .args(["env", "get", "COLON_VALUE", "--env=test:unit", "--reveal"])
        .output()
        .unwrap();
    assert!(imported.status.success());
    assert!(String::from_utf8_lossy(&imported.stdout).contains("imported"));
}

#[test]
fn env_init_skipped_inheritance_diagnostics_identify_the_invalid_parent() {
    let project = TempProject::empty(r#"{"name":"invalid-parent-init"}"#);
    project.write_file("lpm.json", r#"{"environments":{"b":{"extends":"c:d"}}}"#);
    let output = lpm(&project)
        .args(["env", "init", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let value = parse_json_stdout(&output, "invalid parent initialization");
    assert!(
        value["skipped"][0]["error"]
            .as_str()
            .unwrap()
            .contains("parent \"c:d\"")
    );
}

#[test]
fn env_init_imports_custom_path_environment_mappings() {
    let project = TempProject::empty(r#"{"name":"custom-env-init"}"#);
    project.write_file("lpm.json", r#"{"env":{"unit":"config/unit.env"}}"#);
    project.write_file("config/unit.env", "CUSTOM_PATH_VALUE=fixture\n");
    lpm(&project)
        .args(["env", "init", "--json"])
        .assert()
        .success();
    let output = lpm(&project)
        .args(["env", "get", "CUSTOM_PATH_VALUE", "--env=unit", "--reveal"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("fixture"));
}

#[test]
fn env_init_skips_invalid_aliases_and_imports_valid_environments() {
    let project = TempProject::empty(r#"{"name":"mixed-env-init"}"#);
    project.write_file(
        "lpm.json",
        r#"{"env":{"test:unit":"config/bad.env","unit":"config/unit.env"}}"#,
    );
    project.write_file("config/bad.env", "VALUE=invalid-alias\n");
    project.write_file("config/unit.env", "VALUE=valid-alias\n");
    let output = lpm(&project)
        .args(["env", "init", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let value = parse_json_stdout(&output, "mixed env initialization");
    insta::assert_json_snapshot!("env_init_skips_invalid_aliases", value);
    assert_eq!(value["skipped"][0]["alias"], "test:unit");
    assert!(
        value["skipped"][0]["error"]
            .as_str()
            .unwrap()
            .contains("portable alias")
    );
    let value = lpm(&project)
        .args(["env", "get", "VALUE", "--env=unit", "--reveal"])
        .output()
        .unwrap();
    assert!(value.status.success());
    assert!(String::from_utf8_lossy(&value.stdout).contains("valid-alias"));
    let invalid = lpm(&project)
        .args(["env", "get", "VALUE", "--env=test:unit", "--reveal"])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
}

#[test]
fn env_ls_invalid_alias_errors_include_context_and_readable_human_separators() {
    let project = TempProject::empty(r#"{"name":"alias-status"}"#);
    project.write_file(
        "lpm.json",
        r#"{"env":{"test:unit":"config/unit.env"},"envSchema":{"vars":{"VALUE":{}}}}"#,
    );
    let output = lpm(&project)
        .args(["env", "ls", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let value = parse_json_stdout(&output, "alias status");
    let row = value["environments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["environment"] == "test:unit")
        .unwrap();
    let error = row["schemaError"].as_str().unwrap();
    assert!(error.contains("environment alias"), "{error}");
    assert!(error.contains("tasks.<name>.env"), "{error}");
    let output = lpm(&project).args(["env", "ls"]).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("failed:?"), "{text}");
    assert!(text.contains("portable alias"), "{text}");
}

#[test]
fn invalid_custom_path_alias_errors_name_the_alias_and_remedy() {
    let project = TempProject::empty(r#"{"name":"invalid-env-alias"}"#);
    project.write_file(
        "lpm.json",
        r#"{"env":{"test:unit":"config/unit.env"},"envSchema":{"vars":{"VALUE":{}}}}"#,
    );
    for args in [
        vec!["env", "check", "--json"],
        vec!["env", "print", "--env=test:unit"],
    ] {
        let output = lpm(&project).args(args).output().unwrap();
        assert!(!output.status.success());
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(text.contains("test:unit"), "{text}");
        assert!(text.contains("portable alias"), "{text}");
        assert!(!text.contains("invalid envSchema rule"), "{text}");
    }
}

#[test]
fn configured_services_reject_unknown_schema_selectors() {
    for field in ["requiredIn", "defaultsIn"] {
        let project = TempProject::empty(r#"{"name":"service-selectors"}"#);
        let selector = serde_json::json!({"service":["apii"]});
        let rule = if field == "requiredIn" {
            serde_json::json!({field:[selector]})
        } else {
            serde_json::json!({field:[{"when":selector,"value":"fixture"}]})
        };
        project.write_file("lpm.json", &serde_json::json!({"services":{"api":{"command":"echo api"}},"envSchema":{"vars":{"VALUE":rule}}}).to_string());
        let output = lpm(&project)
            .args(["env", "check", "--service=api", "--json"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "unconfigured {field} accepted");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(text.contains("apii") && text.contains(field), "{text}");
    }
}

#[test]
fn env_assignment_errors_do_not_print_secret_values() {
    let project = TempProject::empty(r#"{"name":"env-private-errors"}"#);
    for assignment in ["BAD-NAME=private-fixture-value", "private-fixture-value"] {
        let output = lpm(&project)
            .args(["env", "set", assignment, "--json"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        for bytes in [&output.stdout, &output.stderr] {
            assert!(
                !String::from_utf8_lossy(bytes).contains("private-fixture-value"),
                "assignment error exposed its value"
            );
        }
        assert!(!project.path().join("lpm.json").exists());
    }
}

#[test]
fn env_failures_are_reported_as_env_errors_without_a_script_hint() {
    let project = TempProject::empty(r#"{"name":"env-error-kind"}"#);
    for args in [
        &["env", "set", "bad key=1"][..],
        &["env", "copy", "missing", "staging"],
    ] {
        let output = lpm(&project).args(args).output().unwrap();
        assert!(!output.status.success(), "{args:?}");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(text.contains("Env error"), "{args:?}: {text}");
        assert!(!text.contains("Script error"), "{args:?}: {text}");
        assert!(!text.contains("package.json scripts"), "{args:?}: {text}");

        let output = lpm(&project).args(args).arg("--json").output().unwrap();
        assert!(!output.status.success(), "{args:?}");
        let value = parse_json_stdout(&output, &args.join(" "));
        assert_eq!(value["error_code"], "env", "{args:?}: {value}");
        assert!(
            value["error"].as_str().unwrap().starts_with("env error: "),
            "{args:?}: {value}"
        );
    }
}

#[test]
fn env_set_rejects_partial_assignments_before_writing_the_vault() {
    let project = TempProject::empty(r#"{"name":"env-assignment-validation"}"#);
    let output = lpm(&project)
        .args(["env", "set", "GOOD=fixture-only", "NOT_AN_ASSIGNMENT"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "malformed assignments must fail");
    assert!(!project.path().join("lpm.json").exists());
}

#[test]
fn env_local_arguments_reject_unknown_flags_and_extra_operands() {
    let cases: &[&[&str]] = &[
        &["list", "--unknown"],
        &["get", "GOOD", "EXTRA", "--reveal"],
        &["print", "--en=staging"],
        &["print", "--env"],
        &["print", "--format"],
        &["print", "--env="],
        &["list", "--env=staging", "--env=default"],
        &["import", ".env", "extra.env"],
        &["export", "out.env", "extra.env"],
        &["init", "--unknown"],
        &["ls", "--env=staging"],
        &["check", "--stage=unknown"],
        &["validate", "--unknown"],
        &["example", "--unknown"],
        &["copy", "default", "staging", "production"],
    ];
    let mut accepted = Vec::new();
    for args in cases {
        let project = TempProject::empty(r#"{"name":"env-argument-validation"}"#);
        project.write_file(".env", "GOOD=fixture-only\n");
        project.write_file(".env.example", "GOOD=\n");
        project.write_file("lpm.json", r#"{"envSchema":{"vars":{"GOOD":{}}}}"#);
        lpm(&project)
            .args(["env", "set", "GOOD=fixture-only"])
            .assert()
            .success();
        let output = lpm(&project).arg("env").args(*args).output().unwrap();
        if output.status.success() {
            accepted.push(args.join(" "));
        }
    }
    assert!(
        accepted.is_empty(),
        "accepted invalid arguments: {accepted:?}"
    );
}

#[test]
fn env_trailing_json_applies_to_success_and_error_output() {
    let project = TempProject::empty(r#"{"name":"env-trailing-json"}"#);
    lpm(&project)
        .args(["env", "set", "GOOD=fixture-only"])
        .assert()
        .success();
    let output = lpm(&project)
        .args(["env", "list", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let value = parse_json_stdout(&output, "env list --json");
    insta::assert_json_snapshot!(value, @r###"
    {
      "success": true,
      "env": "default",
      "count": 1,
      "values": {
        "GOOD": "••••••••"
      },
      "GOOD": "••••••••"
    }
    "###);
    let error = lpm(&project)
        .args(["env", "get", "MISSING", "--json"])
        .output()
        .unwrap();
    assert!(!error.status.success());
    assert_eq!(
        parse_json_stdout(&error, "env get --json")["success"],
        false
    );
}

#[test]
fn env_get_json_keeps_its_envelope_for_a_key_named_success() {
    let project = TempProject::empty(r#"{"name":"env-get-json"}"#);
    for pair in ["success=s3cret", "API_TOKEN=token"] {
        lpm(&project).args(["env", "set", pair]).assert().success();
    }

    let reserved = lpm(&project)
        .args(["env", "get", "success", "--json", "--reveal"])
        .output()
        .unwrap();
    assert!(reserved.status.success());
    let reserved = parse_json_stdout(&reserved, "env get --json");
    insta::assert_json_snapshot!(reserved, @r###"
    {
      "success": true,
      "key": "success",
      "value": "s3cret"
    }
    "###);

    let masked = lpm(&project)
        .args(["env", "get", "API_TOKEN", "--json"])
        .output()
        .unwrap();
    assert!(masked.status.success());
    let masked = parse_json_stdout(&masked, "env get --json");
    // The value stays under the key's own name too, as before.
    insta::assert_json_snapshot!(masked, @r###"
    {
      "success": true,
      "key": "API_TOKEN",
      "value": "••••••••",
      "API_TOKEN": "••••••••"
    }
    "###);
}

#[test]
fn env_json_print_and_ci_export_report_the_resolved_environment() {
    let project = TempProject::empty(r#"{"name":"env-json-outputs"}"#);
    project.write_file(".env", "VALUE=fixture-only\n");
    let printed = lpm(&project)
        .args(["env", "print", "--json"])
        .output()
        .unwrap();
    assert!(printed.status.success());
    insta::assert_json_snapshot!(parse_json_stdout(&printed, "env print --json"), @r###"
    {
      "VALUE": "fixture-only"
    }
    "###);
    let exported = lpm(&project)
        .args(["env", "export", "--ci", "ci.env", "--json"])
        .output()
        .unwrap();
    assert!(exported.status.success());
    insta::assert_json_snapshot!(parse_json_stdout(&exported, "env export --ci --json"), @r###"
    {
      "success": true,
      "exported": 1,
      "to": "ci.env",
      "env": "default",
      "warnings": []
    }
    "###);
    assert_eq!(project.read_file("ci.env"), "VALUE=fixture-only");
}

#[test]
fn env_dispatch_does_not_treat_a_global_flag_value_as_the_command() {
    let project = TempProject::empty(r#"{"name":"env-token-value"}"#);
    let output = lpm(&project)
        .args(["--token", "env", "--json", "env", "list"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        parse_json_stdout(&output, "env list"),
        serde_json::json!({
            "success": true,
            "env": "default",
            "count": 0,
            "values": {}
        })
    );
}

#[test]
fn env_list_json_keeps_its_envelope_for_keys_named_like_its_fields() {
    let project = TempProject::empty(r#"{"name":"env-list-json"}"#);
    for pair in [
        "success=s3cret",
        "env=e",
        "count=7",
        "values=v",
        "API_TOKEN=token",
    ] {
        lpm(&project).args(["env", "set", pair]).assert().success();
    }

    let revealed = lpm(&project)
        .args(["env", "list", "--json", "--reveal"])
        .output()
        .unwrap();
    assert!(revealed.status.success());
    let revealed = parse_json_stdout(&revealed, "env list --json --reveal");
    // A key named like an envelope field is listed only under `values`;
    // every other key also stays under its own name, as before.
    insta::assert_json_snapshot!(revealed, @r###"
    {
      "success": true,
      "env": "default",
      "count": 5,
      "values": {
        "API_TOKEN": "token",
        "count": "7",
        "env": "e",
        "success": "s3cret",
        "values": "v"
      },
      "API_TOKEN": "token"
    }
    "###);
}

#[test]
fn bare_env_validates_project_configuration_before_listing_secrets() {
    let project = TempProject::empty(r#"{"name":"env-bare-config"}"#);
    project.write_file("lpm.json", "{not json");
    let output = lpm(&project).args(["--json", "env"]).output().unwrap();
    assert!(!output.status.success());
    assert_eq!(parse_json_stdout(&output, "bare env")["success"], false);
}

#[cfg(unix)]
#[test]
fn env_ci_export_never_changes_a_linked_destination() {
    let project = TempProject::empty(r#"{"name":"env-ci-export-link"}"#);
    project.write_file(".env", "VALUE=fixture-only\n");
    project.write_file("sentinel.txt", "original");
    std::os::unix::fs::symlink("sentinel.txt", project.path().join("ci.env")).unwrap();
    let output = lpm(&project)
        .args(["env", "export", "--ci", "ci.env"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "export must atomically replace the link"
    );
    assert_eq!(project.read_file("sentinel.txt"), "original");
}

#[cfg(unix)]
#[test]
fn env_example_never_changes_a_linked_destination() {
    let project = TempProject::empty(r#"{"name":"env-example-link"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"VALUE":{"default":"fixture-only"}}}}"#,
    );
    project.write_file("sentinel.txt", "original");
    std::os::unix::fs::symlink("sentinel.txt", project.path().join(".env.example")).unwrap();
    let output = lpm(&project).args(["env", "example"]).output().unwrap();
    assert!(
        output.status.success(),
        "export must atomically replace the link"
    );
    assert_eq!(project.read_file("sentinel.txt"), "original");
}

/// `.env.example` holds no values and is committed, so it gets the mode any
/// new project file gets, not owner-only.
#[cfg(unix)]
#[test]
fn env_example_is_created_like_any_other_project_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::empty(r#"{"name":"env-example-mode"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"VALUE":{"description":"A value"}}}}"#,
    );
    std::fs::File::create(project.path().join("reference.txt")).unwrap();

    lpm(&project).args(["env", "example"]).assert().success();

    let mode = |name: &str| {
        std::fs::metadata(project.path().join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode(".env.example"), mode("reference.txt"));
}

#[test]
fn env_export_round_trips_multiline_values_through_project_loading() {
    let project = TempProject::empty(r#"{"name":"env-export-round-trip"}"#);
    let consumer = TempProject::empty(r#"{"name":"env-export-consumer"}"#);
    let value = "first \\\"quote\\\" \\path\nsecond $literal #hash\tend";
    lpm(&project)
        .args(["env", "set", &format!("VALUE={value}")])
        .assert()
        .success();
    lpm(&project)
        .args(["env", "export", "export.env"])
        .assert()
        .success();
    consumer.write_file(".env", &project.read_file("export.env"));
    let output = lpm(&consumer)
        .args(["env", "print", "--format=json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(parse_json_stdout(&output, "round trip")["VALUE"], value);
}

#[test]
fn env_example_keeps_multiline_metadata_and_defaults_in_one_variable() {
    let project = TempProject::empty(r#"{"name":"env-example-escaping"}"#);
    let consumer = TempProject::empty(r#"{"name":"env-example-consumer"}"#);
    let value = "first\nINJECTED=from-default\nlast \\\"quote\\\"";
    project.write_file(
        "lpm.json",
        &serde_json::json!({"envSchema":{"vars":{"VALUE":{
            "description":"description\nINJECTED_COMMENT=from-comment", "default":value
        }}}})
        .to_string(),
    );
    lpm(&project).args(["env", "example"]).assert().success();
    consumer.write_file(".env", &project.read_file(".env.example"));
    let output = lpm(&consumer)
        .args(["env", "print", "--format=json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        parse_json_stdout(&output, "example round trip"),
        serde_json::json!({"VALUE":value})
    );
}

#[test]
fn env_print_rejects_missing_schema_and_conflicting_formats() {
    let project = TempProject::empty(r#"{"name":"env-print-controls"}"#);
    project.write_file(".env", "UNDECLARED=fixture-only\n");
    for args in [
        vec!["--schema-only"],
        vec!["--ci", "--format=json"],
        vec!["--ci", "--schema-only"],
    ] {
        let output = lpm(&project)
            .args(["env", "print"])
            .args(&args)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "accepted unsupported print controls: {args:?}"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("fixture-only"));
    }
}

#[cfg(unix)]
#[test]
fn env_github_output_runs_as_shell_and_masks_multiline_secrets() {
    let project = TempProject::empty(r#"{"name":"env-github-format"}"#);
    let value = "first%0A;$(touch injected-marker)\nsecond'\\tail";
    project.write_file(
        "lpm.json",
        &serde_json::json!({"envSchema":{"vars":{"VALUE":{
            "secret":true
        }}}})
        .to_string(),
    );
    lpm(&project)
        .args(["env", "set", &format!("VALUE={value}")])
        .assert()
        .success();
    let output = lpm(&project)
        .args(["env", "print", "--format=github-actions"])
        .output()
        .unwrap();
    assert!(output.status.success());
    project.write_file("apply.sh", &String::from_utf8(output.stdout).unwrap());
    let applied = std::process::Command::new("sh")
        .args(["-eu", "apply.sh"])
        .current_dir(project.path())
        .env("GITHUB_ENV", project.path().join("github.env"))
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let log = String::from_utf8(applied.stdout).unwrap();
    assert!(
        log.contains("::add-mask::first%250A;$(touch injected-marker)%0Asecond'\\tail"),
        "{log}"
    );
    assert!(project.read_file("github.env").contains(value));
    assert!(!project.path().join("injected-marker").exists());
}

#[test]
fn env_list_and_validate_fail_closed_on_malformed_lpm_json() {
    let project = TempProject::empty(r#"{"name":"env-config-matrix","version":"1.0.0"}"#);
    project.write_file("lpm.json", "{ not valid json");

    let list = lpm(&project)
        .args(["--json", "env", "list"])
        .output()
        .expect("run env list with malformed config");
    assert!(
        !list.status.success(),
        "env list must fail closed because aliases and inheritance can change its result:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&list.stdout),
        String::from_utf8_lossy(&list.stderr)
    );
    assert_eq!(
        serde_json::Deserializer::from_slice(&list.stdout)
            .into_iter::<serde_json::Value>()
            .count(),
        1,
        "JSON mode must emit exactly one document"
    );

    let validate = lpm(&project)
        .args(["--json", "env", "validate"])
        .output()
        .expect("run config-dependent env validate");
    assert!(!validate.status.success());
    assert_eq!(
        serde_json::Deserializer::from_slice(&validate.stdout)
            .into_iter::<serde_json::Value>()
            .count(),
        1,
        "JSON mode must emit exactly one document"
    );
}

fn write_dotenv(project: &TempProject, file: &str, content: &str) {
    project.write_file(file, content);
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for code in chars.by_ref() {
                if code.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_json_stdout(output: &std::process::Output, command: &str) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{command} must emit exactly one JSON document: {error}\nstdout:\n{}",
            String::from_utf8_lossy(&output.stdout),
        )
    })
}

// ─── set / get / list / delete ────────────────────────────────────────

#[test]
fn env_set_persists_key_value_and_get_reveals_it() {
    let project = TempProject::empty(r#"{"name":"env-set","version":"1.0.0"}"#);

    let set = lpm(&project)
        .args(["env", "set", "FOO=bar"])
        .output()
        .expect("failed to run lpm env set");
    assert!(
        set.status.success(),
        "env set failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&set.stdout),
        String::from_utf8_lossy(&set.stderr),
    );

    let get = lpm(&project)
        .args(["env", "get", "FOO", "--reveal"])
        .output()
        .expect("failed to run lpm env get");
    assert!(get.status.success(), "env get failed");
    let stdout = String::from_utf8_lossy(&get.stdout);
    assert!(
        stdout.contains("bar"),
        "env get --reveal must surface the stored value, got:\n{stdout}",
    );
}

#[test]
fn env_get_without_reveal_masks_the_value() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);

    lpm(&project)
        .args(["env", "set", "SECRET=swordfish"])
        .assert()
        .success();

    let out = lpm(&project)
        .args(["env", "get", "SECRET"])
        .output()
        .expect("failed to run lpm env get");
    assert!(out.status.success());

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("swordfish"),
        "default env get must MASK the value (no --reveal), got:\n{stdout}",
    );
    assert!(
        stdout.contains("•"),
        "masked output must use dots, got:\n{stdout}",
    );
}

#[test]
fn env_delete_removes_key() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);

    lpm(&project)
        .args(["env", "set", "GONE=value"])
        .assert()
        .success();
    lpm(&project)
        .args(["env", "delete", "GONE"])
        .assert()
        .success();

    let out = lpm(&project)
        .args(["env", "get", "GONE", "--reveal"])
        .output()
        .expect("failed to run lpm env get");
    assert!(
        !out.status.success(),
        "get after delete must exit non-zero (key gone)"
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not found"),
        "stderr must say not found, got:\n{stderr}",
    );
}

#[test]
fn env_delete_of_a_missing_key_or_environment_changes_nothing() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);
    lpm(&project)
        .args(["env", "set", "KEEP=value", "GONE=value"])
        .assert()
        .success();

    let output = lpm(&project)
        .args(["--json", "env", "delete", "GONE", "NEVER_SET"])
        .output()
        .expect("failed to run lpm env delete");
    let typo = lpm(&project)
        .args(["--json", "env", "delete", "--env=stagign", "KEEP"])
        .output()
        .expect("failed to run lpm env delete --env");
    let list = lpm(&project)
        .args(["--json", "env", "ls"])
        .output()
        .expect("failed to run lpm env ls");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        envelope["deleted"],
        serde_json::json!(["GONE"]),
        "{envelope}"
    );
    assert_eq!(
        envelope["notFound"],
        serde_json::json!(["NEVER_SET"]),
        "{envelope}"
    );
    assert!(
        typo.status.success(),
        "{}",
        String::from_utf8_lossy(&typo.stderr)
    );
    let typo: serde_json::Value = serde_json::from_slice(&typo.stdout).unwrap();
    assert_eq!(typo["deleted"], serde_json::json!([]), "{typo}");
    assert!(
        !String::from_utf8_lossy(&list.stdout).contains("stagign"),
        "deleting from a misspelled environment created it: {}",
        String::from_utf8_lossy(&list.stdout)
    );
}

#[test]
fn env_list_json_envelope_carries_keys() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);

    lpm(&project)
        .args(["env", "set", "A=1", "B=2", "C=3"])
        .assert()
        .success();

    let out = lpm(&project)
        .args(["--json", "env", "list"])
        .output()
        .expect("failed to run lpm env list --json");
    assert!(out.status.success(), "env list --json failed");

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("env list --json must be valid JSON: {e}\n---\n{stdout}"));

    let s = envelope.to_string();
    for key in ["A", "B", "C"] {
        assert!(
            s.contains(key),
            "env list --json must mention key {key}, got:\n{envelope}",
        );
    }

    insta::with_settings!({
        sort_maps => true,
        filters => vec![
            (r#"/var/folders/[^"\s]+"#, "[TEMP]"),
            (r#"/private/var/folders/[^"\s]+"#, "[TEMP]"),
            (r#"/tmp/[^"\s]+"#, "[TEMP]"),
        ],
    }, {
        insta::assert_json_snapshot!("env_list_json_envelope_three_keys", envelope);
    });
}

#[test]
fn env_ls_human_renders_sync_columns_and_active_environment_footer() {
    let project = TempProject::empty(r#"{"name":"env-ls","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
  "vault": "vault-123",
  "vaultSync": {
    "personalVersion": 7,
    "personalSyncedAt": "2026-05-31T08:00:00Z"
  },
  "environments": {
    "production": ".env.production"
  }
}"#,
    );

    lpm(&project)
        .args(["env", "set", "API_URL=https://dev.example"])
        .assert()
        .success();
    lpm(&project)
        .args([
            "env",
            "set",
            "--env=production",
            "API_URL=https://prod.example",
        ])
        .assert()
        .success();

    let manifest_read_log = project.path().join("env-ls-manifest-reads.log");
    let out = lpm(&project)
        .env("LPM_TEST_MANIFEST_READ_LOG", &manifest_read_log)
        .args(["env", "ls"])
        .output()
        .expect("failed to run lpm env ls");
    assert!(
        out.status.success(),
        "env ls failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stdout = strip_ansi(&String::from_utf8_lossy(&out.stdout));

    assert!(
        stdout.contains("Environment"),
        "env ls should render the Environment column, got:\n{stdout}",
    );
    assert!(
        stdout.contains("Variables"),
        "env ls should render the Variables column, got:\n{stdout}",
    );
    assert!(
        stdout.contains("Synced"),
        "env ls should render the Synced column, got:\n{stdout}",
    );
    assert!(
        stdout.contains("Updated"),
        "env ls should render the Updated column, got:\n{stdout}",
    );
    assert!(
        !stdout.contains("Required") && !stdout.contains("Alias"),
        "env ls should use the slim sync columns, got:\n{stdout}",
    );
    assert!(
        !stdout.contains("---"),
        "env ls should not render the old dashed separator, got:\n{stdout}",
    );
    assert!(stdout.contains("default"));
    assert!(stdout.contains("production"));
    assert!(stdout.contains("yes"));
    assert!(stdout.contains("2026-05-31T08:00:00Z"));
    assert!(stdout.contains("Active environment: default"));
    assert!(stdout.contains("Use lpm env list --env <name> to inspect secrets."));
    assert_eq!(
        std::fs::read_to_string(manifest_read_log)
            .expect("read env-ls manifest access log")
            .lines()
            .count(),
        1,
        "env ls needs one validated manifest snapshot",
    );

    let json_out = lpm(&project)
        .args(["--json", "env", "ls"])
        .output()
        .expect("failed to run lpm env ls --json");
    assert!(json_out.status.success(), "env ls --json failed");
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&json_stdout)
        .unwrap_or_else(|e| panic!("env ls --json must be valid JSON: {e}\n---\n{json_stdout}"));
    let row = envelope["environments"]
        .as_array()
        .and_then(|rows| rows.first())
        .expect("env ls --json must include at least one environment");
    assert!(
        row.get("synced").is_none() && row.get("updated").is_none(),
        "env ls --json contract should not grow sync-only human fields: {envelope}",
    );
}

// ─── set with usage error ─────────────────────────────────────────────

#[test]
fn env_set_without_pairs_fails_with_usage_message() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);

    let out = lpm(&project)
        .args(["env", "set"])
        .output()
        .expect("failed to run lpm env set (no args)");

    assert_eq!(
        out.status.code(),
        Some(2),
        "env set with no pairs must fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Invalid command line") && stderr.contains("usage lpm env set"),
        "stderr must show the usage error, got:\n{stderr}",
    );
}

// ─── set from standard input, files and the prompt ────────────────────

fn revealed(project: &TempProject, key: &str) -> Option<String> {
    let output = lpm(project)
        .args(["--json", "env", "get", key, "--reveal"])
        .output()
        .expect("failed to run lpm env get");
    output
        .status
        .success()
        .then(|| {
            parse_json_stdout(&output, "env get --json")["value"]
                .as_str()
                .map(str::to_owned)
        })
        .flatten()
}

fn failure_text(output: &std::process::Output) -> String {
    strip_ansi(&format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}

#[test]
fn env_set_stdin_stores_one_line_without_the_line_end_echo_adds() {
    let project = TempProject::empty(r#"{"name":"env-set-stdin","version":"1.0.0"}"#);
    let set = lpm(&project)
        .args(["env", "set", "TOKEN", "--stdin"])
        .write_stdin("fixture-token\n")
        .output()
        .expect("failed to run lpm env set --stdin");
    assert!(set.status.success(), "{}", failure_text(&set));
    let stderr = strip_ansi(&String::from_utf8_lossy(&set.stderr));
    assert!(
        !stderr.contains("hard to see"),
        "no stray line end is left to warn about:\n{stderr}"
    );
    assert_eq!(
        revealed(&project, "TOKEN").as_deref(),
        Some("fixture-token")
    );

    let crlf = lpm(&project)
        .args(["env", "set", "TOKEN", "--stdin"])
        .write_stdin("fixture-crlf\r\n")
        .output()
        .expect("failed to run lpm env set --stdin");
    assert!(crlf.status.success(), "{}", failure_text(&crlf));
    assert_eq!(revealed(&project, "TOKEN").as_deref(), Some("fixture-crlf"));
}

#[test]
fn env_set_keeps_a_value_of_several_lines_exactly_from_stdin_and_files() {
    let project = TempProject::empty(r#"{"name":"env-set-multiline","version":"1.0.0"}"#);
    let pem = "-----BEGIN PRIVATE KEY-----\nZml4dHVyZQ==\n-----END PRIVATE KEY-----\n";
    project.write_file("tls.key", pem);
    let set = lpm(&project)
        .args([
            "env",
            "set",
            "PIPED_KEY",
            "--stdin",
            "--from-file",
            "FILED_KEY=tls.key",
        ])
        .write_stdin(pem)
        .output()
        .expect("failed to run lpm env set");
    assert!(set.status.success(), "{}", failure_text(&set));
    assert_eq!(revealed(&project, "PIPED_KEY").as_deref(), Some(pem));
    assert_eq!(revealed(&project, "FILED_KEY").as_deref(), Some(pem));
}

#[test]
fn env_set_reads_files_relative_to_the_directory_it_runs_in_with_other_values_at_once() {
    let project = TempProject::empty(r#"{"name":"env-set-files","version":"1.0.0"}"#);
    project.write_file("secrets/api.txt", "fixture-api\n");
    project.write_file("secrets/db.txt", "fixture-db");
    let set = lpm(&project)
        .current_dir(project.path().join("secrets"))
        .args([
            "--json",
            "env",
            "set",
            "PORT=3000",
            "--from-file",
            "API_KEY=api.txt",
            "--from-file",
            "DB_PASSWORD=db.txt",
        ])
        .output()
        .expect("failed to run lpm env set --from-file");
    assert!(set.status.success(), "{}", failure_text(&set));
    let envelope = parse_json_stdout(&set, "env set --from-file --json");
    assert_eq!(
        envelope["stored"],
        serde_json::json!(["PORT", "API_KEY", "DB_PASSWORD"])
    );
    assert_eq!(revealed(&project, "PORT").as_deref(), Some("3000"));
    assert_eq!(
        revealed(&project, "API_KEY").as_deref(),
        Some("fixture-api")
    );
    assert_eq!(
        revealed(&project, "DB_PASSWORD").as_deref(),
        Some("fixture-db")
    );
}

#[test]
fn env_set_without_a_value_or_a_terminal_fails_at_once_and_stores_nothing() {
    let project = TempProject::empty(r#"{"name":"env-set-no-terminal","version":"1.0.0"}"#);
    lpm(&project)
        .args(["env", "set", "KEPT=fixture-kept"])
        .assert()
        .success();
    let human = lpm(&project)
        .args(["env", "set", "OTHER=fixture-other", "TOKEN"])
        .output()
        .expect("failed to run lpm env set");
    assert!(!human.status.success());
    let text = failure_text(&human);
    assert!(text.contains("TOKEN has no value."), "{text}");
    assert!(text.contains("`lpm env set TOKEN --stdin`"), "{text}");
    assert!(
        text.contains("`lpm env set --from-file TOKEN=PATH`"),
        "{text}"
    );
    assert_eq!(
        revealed(&project, "OTHER"),
        None,
        "nothing from the command is stored"
    );

    let json = lpm(&project)
        .args(["--json", "env", "set", "TOKEN"])
        .output()
        .expect("failed to run lpm env set --json");
    assert!(!json.status.success());
    let envelope = parse_json_stdout(&json, "env set --json");
    assert_eq!(envelope["success"], false);
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("doesn't ask for values with --json")),
        "{envelope}"
    );
    assert_eq!(revealed(&project, "KEPT").as_deref(), Some("fixture-kept"));
}

#[test]
fn env_set_stdin_takes_exactly_one_key_without_a_value() {
    let project = TempProject::empty(r#"{"name":"env-set-stdin-keys","version":"1.0.0"}"#);
    for (args, expected) in [
        (
            &["env", "set", "A=fixture", "--stdin"][..],
            "--stdin reads one value",
        ),
        (
            &["env", "set", "A", "B", "--stdin"][..],
            "2 keys have none: A, B",
        ),
    ] {
        let output = lpm(&project)
            .args(args)
            .write_stdin("fixture-piped")
            .output()
            .expect("failed to run lpm env set --stdin");
        assert!(!output.status.success(), "{args:?}");
        let text = failure_text(&output);
        assert!(text.contains(expected), "{args:?}: {text}");
        assert!(!text.contains("fixture-piped"), "{args:?}: {text}");
    }
    assert_eq!(revealed(&project, "A"), None);
}

#[test]
fn env_set_refuses_empty_values_from_stdin_and_files_and_says_how_to_store_one() {
    let project = TempProject::empty(r#"{"name":"env-set-empty","version":"1.0.0"}"#);
    project.write_file("empty.txt", "");
    project.write_file("newline.txt", "\n");
    for (args, stdin, said) in [
        (
            &["env", "set", "TOKEN", "--stdin"][..],
            "",
            "the value piped in for TOKEN is empty",
        ),
        (
            &["env", "set", "TOKEN", "--stdin"][..],
            "\n",
            "the value piped in for TOKEN is empty",
        ),
        (
            &["env", "set", "--from-file", "TOKEN=empty.txt"][..],
            "",
            "--from-file: empty.txt holds an empty value for TOKEN",
        ),
        (
            &["env", "set", "--from-file", "TOKEN=newline.txt"][..],
            "",
            "--from-file: newline.txt holds an empty value for TOKEN",
        ),
    ] {
        let output = lpm(&project)
            .args(args)
            .write_stdin(stdin)
            .output()
            .expect("failed to run lpm env set");
        assert!(!output.status.success(), "{args:?}");
        let text = failure_text(&output);
        assert!(
            text.contains(&format!("{said}, so nothing was stored")),
            "{text}"
        );
        assert!(text.contains("`lpm env set TOKEN=`"), "{text}");
    }
    assert_eq!(revealed(&project, "TOKEN"), None);

    lpm(&project)
        .args(["env", "set", "TOKEN="])
        .assert()
        .success();
    assert_eq!(revealed(&project, "TOKEN").as_deref(), Some(""));
}

#[test]
fn env_set_refuses_a_file_larger_than_a_value_can_be_and_nul_characters() {
    let project = TempProject::empty(r#"{"name":"env-set-limits","version":"1.0.0"}"#);
    project.write_file("big.txt", &"x".repeat(100 * 1024 + 1));
    let big = lpm(&project)
        .args(["env", "set", "--from-file", "BIG=big.txt"])
        .output()
        .expect("failed to run lpm env set --from-file");
    assert!(!big.status.success());
    let text = failure_text(&big);
    assert!(
        text.contains("big.txt is larger than 100 KiB, the most one value can hold"),
        "{text}"
    );

    let piped = lpm(&project)
        .args(["env", "set", "BIG", "--stdin"])
        .write_stdin("x".repeat(100 * 1024 + 1))
        .output()
        .expect("failed to run lpm env set --stdin");
    assert!(!piped.status.success());
    assert!(failure_text(&piped).contains("larger than 100 KiB"));

    let nul = lpm(&project)
        .args(["env", "set", "NUL", "--stdin"])
        .write_stdin("fixture\0secret")
        .output()
        .expect("failed to run lpm env set --stdin");
    assert!(!nul.status.success());
    let text = failure_text(&nul);
    assert!(text.contains("contains a NUL character"), "{text}");
    assert!(!text.contains("fixture"), "{text}");
    assert_eq!(revealed(&project, "BIG"), None);
    assert_eq!(revealed(&project, "NUL"), None);
}

/// A named pipe at `path` that a thread writes `content` to once a reader
/// opens it, as a shell's process substitution does.
#[cfg(unix)]
fn piped_file(path: &std::path::Path, content: &'static str) -> std::thread::JoinHandle<()> {
    let name = std::ffi::CString::new(path.to_str().expect("UTF-8 path")).expect("no NUL");
    // SAFETY: `name` is a valid NUL-terminated path that outlives the call.
    assert_eq!(
        unsafe { libc::mkfifo(name.as_ptr(), 0o600) },
        0,
        "create FIFO"
    );
    let path = path.to_owned();
    std::thread::spawn(move || {
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open the FIFO once lpm reads it");
        std::io::Write::write_all(&mut writer, content.as_bytes()).expect("write the FIFO");
    })
}

#[cfg(unix)]
#[test]
fn env_set_reads_a_value_from_a_pipe_and_refuses_a_directory_or_a_device() {
    let project = TempProject::empty(r#"{"name":"env-set-special","version":"1.0.0"}"#);
    std::fs::create_dir(project.path().join("folder")).expect("create folder");
    for (name, said) in [
        ("folder", "--from-file: folder is a directory"),
        ("/dev/null", "--from-file: /dev/null isn't a file or a pipe"),
    ] {
        let output = lpm(&project)
            .args(["env", "set", "--from-file", &format!("VALUE={name}")])
            .output()
            .expect("failed to run lpm env set --from-file");
        assert!(!output.status.success(), "{name}");
        let text = failure_text(&output);
        assert!(text.contains(said), "{name}: {text}");
    }
    assert_eq!(revealed(&project, "VALUE"), None);

    let writer = piped_file(&project.path().join("pipe"), "fixture-piped\n");
    let output = lpm(&project)
        .args(["env", "set", "--from-file", "VALUE=pipe"])
        .output()
        .expect("failed to run lpm env set --from-file");
    writer.join().expect("the writer finished");
    assert!(output.status.success(), "{}", failure_text(&output));
    assert_eq!(
        revealed(&project, "VALUE").as_deref(),
        Some("fixture-piped")
    );
}

#[cfg(unix)]
#[test]
fn env_import_reads_a_pipe_and_refuses_a_directory_or_a_device() {
    let project = TempProject::empty(r#"{"name":"env-import-special","version":"1.0.0"}"#);
    std::fs::create_dir(project.path().join("folder")).expect("create folder");
    for (name, said) in [
        ("folder", "it's a directory"),
        ("/dev/null", "it isn't a file or a pipe"),
    ] {
        let output = lpm(&project)
            .args(["env", "import", name])
            .output()
            .expect("failed to run lpm env import");
        assert!(!output.status.success(), "{name}");
        let text = failure_text(&output);
        assert!(text.contains(said), "{name}: {text}");
    }

    let writer = piped_file(&project.path().join("env-pipe"), "A=fixture-a\n");
    let output = lpm(&project)
        .args(["env", "import", "env-pipe"])
        .output()
        .expect("failed to run lpm env import");
    writer.join().expect("the writer finished");
    assert!(output.status.success(), "{}", failure_text(&output));
    assert_eq!(revealed(&project, "A").as_deref(), Some("fixture-a"));
}

#[cfg(unix)]
#[test]
fn stdin_that_is_a_device_is_refused_rather_than_read() {
    let project = TempProject::empty(r#"{"name":"stdin-device","version":"1.0.0"}"#);
    for (args, said) in [
        (
            &["env", "set", "TOKEN", "--stdin"][..],
            "standard input is a device, such as a terminal or /dev/null; nothing was read for TOKEN",
        ),
        (
            &["env", "import", "-"][..],
            "but standard input is a device",
        ),
    ] {
        let output = support::lpm_spawnable(&project)
            .args(args)
            .stdin(std::fs::File::open("/dev/zero").expect("open /dev/zero"))
            .output()
            .expect("failed to run lpm");
        assert!(!output.status.success(), "{args:?}");
        let text = failure_text(&output);
        assert!(text.contains(said), "{args:?}: {text}");
    }
    assert_eq!(revealed(&project, "TOKEN"), None);
}

/// Wait for `child` to exit; one still waiting at the deadline, which only
/// bounds a failure, is killed and fails the test.
fn exit_of(mut child: std::process::Child, waiting_on: &str) -> std::process::Output {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while child.try_wait().expect("inspect lpm").is_none() {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("lpm waited on {waiting_on} instead of refusing first");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    child.wait_with_output().expect("lpm's output")
}

#[test]
fn import_refuses_a_project_it_cant_change_before_it_reads_its_source() {
    let project = TempProject::empty(r#"{"name":"import-read-only","version":"1.0.0"}"#);
    for args in [
        &["env", "set", "SEEDED=team"][..],
        &["env", "debug-companion", "read-only"],
    ] {
        lpm(&project).args(args).assert().success();
    }

    let mut child = support::lpm_spawnable(&project)
        .args(["env", "import", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to run lpm");
    let held_open = child.stdin.take();
    let output = exit_of(child, "standard input");
    drop(held_open);
    assert!(!output.status.success());
    assert_eq!(revealed(&project, "IMPORTED"), None);

    #[cfg(unix)]
    {
        let fifo = project.path().join("never-written.env");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(status.success());
        let child = support::lpm_spawnable(&project)
            .args(["env", "import", "never-written.env"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("failed to run lpm");
        let output = exit_of(child, "a named pipe without a writer");
        assert!(!output.status.success());
    }
}

#[test]
fn stdin_that_is_a_directory_is_refused_by_name() {
    let project = TempProject::empty(r#"{"name":"stdin-directory","version":"1.0.0"}"#);
    for (args, said) in [
        (
            &["env", "set", "TOKEN", "--stdin"][..],
            "standard input is a directory; nothing was read for TOKEN",
        ),
        (
            &["env", "import", "-"][..],
            "but standard input is a directory",
        ),
    ] {
        // Windows opens a folder only with backup semantics.
        #[cfg(windows)]
        let folder = {
            use std::os::windows::fs::OpenOptionsExt as _;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(project.path())
        };
        #[cfg(not(windows))]
        let folder = std::fs::File::open(project.path());
        let output = support::lpm_spawnable(&project)
            .args(args)
            .stdin(folder.expect("open the project folder"))
            .output()
            .expect("failed to run lpm");
        assert!(!output.status.success(), "{args:?}");
        let text = failure_text(&output);
        assert!(text.contains(said), "{args:?}: {text}");
    }
    assert_eq!(revealed(&project, "TOKEN"), None);
}

#[test]
fn env_set_warns_about_hidden_characters_in_values_from_stdin_and_files() {
    let project = TempProject::empty(r#"{"name":"env-set-hidden-input","version":"1.0.0"}"#);
    project.write_file("spaced.txt", "fixture value \n");
    let set = lpm(&project)
        .args([
            "env",
            "set",
            "PIPED",
            "--stdin",
            "--from-file",
            "FILED=spaced.txt",
        ])
        .write_stdin("fixture\u{200B}token\n")
        .output()
        .expect("failed to run lpm env set");
    assert!(set.status.success(), "{}", failure_text(&set));
    let stderr = strip_ansi(&String::from_utf8_lossy(&set.stderr));
    assert!(
        stderr.contains("PIPED has characters that are hard to see"),
        "{stderr}"
    );
    assert!(stderr.contains("ZERO WIDTH SPACE"), "{stderr}");
    assert!(
        stderr.contains("FILED has characters that are hard to see"),
        "{stderr}"
    );
    assert!(!stderr.contains("fixture"), "{stderr}");

    let json = lpm(&project)
        .args(["--json", "env", "set", "PIPED", "--stdin"])
        .write_stdin("fixture\u{200B}token\n")
        .output()
        .expect("failed to run lpm env set --stdin --json");
    assert!(json.status.success(), "{}", failure_text(&json));
    let envelope = parse_json_stdout(&json, "env set --stdin --json");
    assert!(!envelope.to_string().contains("fixture"));
    insta::assert_json_snapshot!(envelope, @r#"
    {
      "success": true,
      "stored": [
        "PIPED"
      ],
      "ignored": [],
      "env": "default",
      "value_warnings": [
        {
          "key": "PIPED",
          "characters": [
            {
              "kind": "invisible",
              "code_point": "U+200B",
              "escape": "\\u{200b}",
              "name": "ZERO WIDTH SPACE",
              "group": null,
              "count": 1,
              "runs": [
                {
                  "position": 8,
                  "count": 1
                }
              ]
            }
          ],
          "more": 0
        }
      ]
    }
    "#);
}

#[test]
fn env_import_reads_a_piped_env_file_with_the_file_parser() {
    let project = TempProject::empty(r#"{"name":"env-import-stdin","version":"1.0.0"}"#);
    let import = lpm(&project)
        .args(["--json", "env", "import", "-", "--env=staging"])
        .write_stdin("# piped\nA=fixture-a\nexport B=\"fixture b\"\nC='fixture c'\n")
        .output()
        .expect("failed to run lpm env import -");
    assert!(import.status.success(), "{}", failure_text(&import));
    let envelope = parse_json_stdout(&import, "env import - --json");
    assert_eq!(envelope["imported"], 3);
    assert_eq!(envelope["from"], "-");
    assert_eq!(envelope["warnings"], serde_json::json!([]));
    assert!(
        !project.path().join(".gitignore").exists(),
        "standard input has no file to keep out of git"
    );
    let staged = |key: &str| {
        let output = lpm(&project)
            .args(["--json", "env", "get", key, "--reveal", "--env=staging"])
            .output()
            .expect("failed to run lpm env get");
        parse_json_stdout(&output, "env get --json")["value"].clone()
    };
    assert_eq!(staged("A"), "fixture-a");
    assert_eq!(staged("B"), "fixture b");
    assert_eq!(staged("C"), "fixture c");

    let human = lpm(&project)
        .args(["env", "import", "-"])
        .write_stdin("D=fixture-d\n")
        .output()
        .expect("failed to run lpm env import -");
    assert!(human.status.success(), "{}", failure_text(&human));
    assert!(
        failure_text(&human).contains("imported 1 secret from standard input (default)"),
        "{}",
        failure_text(&human)
    );
    assert_eq!(revealed(&project, "D").as_deref(), Some("fixture-d"));
}

#[test]
fn env_import_from_standard_input_warns_about_hidden_characters_without_the_value() {
    let project = TempProject::empty(r#"{"name":"env-import-stdin-hidden","version":"1.0.0"}"#);
    let import = lpm(&project)
        .args(["--json", "env", "import", "-"])
        .write_stdin("A=fixture\u{200B}value\nB=fixture-plain\n")
        .output()
        .expect("failed to run lpm env import -");
    assert!(import.status.success(), "{}", failure_text(&import));
    let stdout = String::from_utf8_lossy(&import.stdout);
    assert!(!stdout.contains("fixture"), "{stdout}");
    let envelope = parse_json_stdout(&import, "env import - --json");
    assert_eq!(envelope["imported"], 2);
    let warnings = envelope["value_warnings"].as_array().expect("warnings");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0]["key"], "A");

    let human = lpm(&project)
        .args(["env", "import", "-", "--overwrite"])
        .write_stdin("A=fixture\u{200B}value\n")
        .output()
        .expect("failed to run lpm env import -");
    assert!(human.status.success(), "{}", failure_text(&human));
    let text = failure_text(&human);
    assert!(text.contains("ZERO WIDTH SPACE"), "{text}");
    assert!(!text.contains("fixture"), "{text}");
}

#[test]
fn env_import_refuses_a_piped_env_file_larger_than_an_env_file_can_be() {
    let project = TempProject::empty(r#"{"name":"env-import-stdin-limit","version":"1.0.0"}"#);
    let mut content = String::from("A=fixture\n");
    content.push_str(&"#".repeat(16 * 1024 * 1024));
    let import = lpm(&project)
        .args(["env", "import", "-"])
        .write_stdin(content)
        .output()
        .expect("failed to run lpm env import -");
    assert!(!import.status.success());
    assert!(failure_text(&import).contains("is larger than 16 MiB"));
    assert_eq!(revealed(&project, "A"), None);
}

// ─── multi-env (--env=staging) ─────────────────────────────────────────

#[test]
fn env_set_with_env_flag_scopes_to_named_environment() {
    let project = TempProject::empty(
        r#"{"name":"env-multi","version":"1.0.0","lpm":{"environments":{"staging":{}}}}"#,
    );

    // Set differently scoped values; default scope vs staging scope must
    // be independent.
    lpm(&project)
        .args(["env", "set", "API_URL=default-url"])
        .assert()
        .success();
    lpm(&project)
        .args(["env", "set", "--env=staging", "API_URL=staging-url"])
        .assert()
        .success();

    let default_val = lpm(&project)
        .args(["env", "get", "API_URL", "--reveal"])
        .output()
        .expect("get default");
    let staging_val = lpm(&project)
        .args(["env", "get", "--env=staging", "API_URL", "--reveal"])
        .output()
        .expect("get staging");

    let d = String::from_utf8_lossy(&default_val.stdout);
    let s = String::from_utf8_lossy(&staging_val.stdout);
    assert!(
        d.contains("default-url"),
        "default scope must hold default-url, got:\n{d}"
    );
    assert!(
        s.contains("staging-url"),
        "staging scope must hold staging-url, got:\n{s}"
    );
}

#[test]
fn env_ls_treats_a_valid_unconfigured_environment_as_current_vault_state() {
    let project = TempProject::empty(r#"{"name":"env-custom","version":"1.0.0"}"#);

    lpm(&project)
        .args(["env", "set", "--env=preview", "API_URL=preview-url"])
        .assert()
        .success();

    let human = lpm(&project)
        .args(["env", "ls"])
        .output()
        .expect("list custom environment");
    assert!(human.status.success());
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("preview"));
    assert!(!human_stdout.to_ascii_lowercase().contains("legacy"));

    let json = lpm(&project)
        .args(["--json", "env", "ls"])
        .output()
        .expect("list custom environment as JSON");
    assert!(json.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("env ls JSON must be one document");
    let preview = envelope["environments"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["environment"] == "preview"))
        .expect("custom environment must be present");
    assert_eq!(preview["source"], "Vault");
}

// ─── init (explicit `lpm env init` action) ─────────────────────────────

#[test]
fn env_init_under_json_emits_envelope_with_environments_and_results_arrays() {
    let project = TempProject::empty(r#"{"name":"env-init-test","version":"1.0.0"}"#);

    let out = lpm(&project)
        .args(["--json", "env", "init"])
        .output()
        .expect("failed to run lpm env init --json");
    assert!(
        out.status.success(),
        "env init --json failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "env init --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert!(
        envelope["environments"].is_array(),
        "env init envelope must carry an environments[] array, got: {envelope}",
    );
    assert!(
        envelope["actions"].is_array(),
        "env init envelope must carry an actions[] array, got: {envelope}",
    );
}

#[test]
fn env_init_configured_alias_and_path_cannot_inject_terminal_rows() {
    let project = TempProject::empty(r#"{"name":"env-init-test","version":"1.0.0"}"#);
    let hostile = "safe\nFORGED\rrewritten\u{8}\u{1b}]52;c;AAAA\u{7}\u{0090}hidden\u{009c}end";
    let env = serde_json::Map::from_iter([(
        hostile.to_owned(),
        serde_json::Value::String(".env.safe".to_owned()),
    )]);
    project.write_file("lpm.json", &serde_json::json!({ "env": env }).to_string());

    let output = lpm(&project)
        .args(["env", "init"])
        .output()
        .expect("failed to run lpm env init");

    assert!(output.status.success(), "env init failed: {output:?}");
    let rendered = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        rendered.contains("safe?FORGED?rewritten?end"),
        "hostile env fields must remain visible as one sanitized field: {rendered:?}",
    );
    for attacker_fragment in [
        "\u{1b}", "\u{7}", "\u{8}", "\r", "\u{007f}", "\u{0090}", "\u{009c}", "hidden",
    ] {
        assert!(
            !rendered.contains(attacker_fragment),
            "env init output retained {attacker_fragment:?}: {rendered:?}",
        );
    }
}

#[test]
fn env_init_skips_an_invalid_configured_environment_without_mutating_the_manifest() {
    let project = TempProject::empty(r#"{"name":"env-init-invalid","version":"1.0.0"}"#);
    let manifest = serde_json::json!({
        "env": {
            "dev": ".env.invalid\nname"
        }
    })
    .to_string();
    project.write_file("lpm.json", &manifest);

    let output = lpm(&project)
        .args(["--json", "env", "init"])
        .output()
        .expect("failed to run lpm env init");

    assert!(output.status.success(), "invalid env entry must be skipped");
    let value = parse_json_stdout(&output, "invalid init identity");
    assert_eq!(value["skipped"].as_array().unwrap().len(), 1);
    assert_eq!(project.read_file("lpm.json"), manifest);
}

// ─── pair / unpair (auth-error envelope path only) ─────────────────────

/// `lpm env pair` requires a session-backed login. On an isolated HOME
/// with no credentials, the command fails before reaching the registry —
/// under `--json` that failure must emit a parseable error envelope on
/// stdout, not a free-form stderr message. Happy-path pairing requires
/// a vault server mock (see `env_vault.rs`); this test pins only the
/// auth-required error envelope shape, the cheapest contract that proves
/// `lpm --json env pair` is machine-readable.
#[test]
fn env_pair_without_auth_under_json_emits_error_envelope_on_stdout() {
    let project = TempProject::empty(r#"{"name":"env-pair-auth","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "env", "pair", "ABC123", "--yes"])
        .output()
        .expect("failed to run lpm --json env pair");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("--json env pair error path must emit JSON: {e}\n---\n{stdout}")
    });
    assert_eq!(envelope["success"], serde_json::json!(false));
    let err = envelope["error"].as_str().unwrap_or_default();
    assert!(
        err.contains("login") || err.contains("session"),
        "error must reference auth/login state, got: {err}"
    );
}

/// `lpm env unpair` shares the auth-required contract with `pair`. Same
/// envelope shape expected on the unauthenticated error path.
#[test]
fn env_unpair_without_auth_under_json_emits_error_envelope_on_stdout() {
    let project = TempProject::empty(r#"{"name":"env-unpair-auth","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "env", "unpair"])
        .output()
        .expect("failed to run lpm --json env unpair");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("--json env unpair error path must emit JSON: {e}\n---\n{stdout}")
    });
    assert_eq!(envelope["success"], serde_json::json!(false));
    let err = envelope["error"].as_str().unwrap_or_default();
    assert!(
        err.contains("login") || err.contains("session"),
        "error must reference auth/login state, got: {err}"
    );
}

// ─── import / export ──────────────────────────────────────────────────

#[test]
fn env_import_from_dotenv_file_populates_vault() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);

    write_dotenv(
        &project,
        ".env",
        "DATABASE_URL=postgres://localhost/dev\nDEBUG=true\n",
    );

    let out = lpm(&project)
        .args(["--json", "env", "import", ".env"])
        .output()
        .expect("failed to run lpm env import");
    assert!(
        out.status.success(),
        "env import failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "env import --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["imported"], serde_json::json!(2));

    let get = lpm(&project)
        .args(["env", "get", "DATABASE_URL", "--reveal"])
        .output()
        .expect("get after import");
    assert!(get.status.success());
    let value = String::from_utf8_lossy(&get.stdout);
    assert!(
        value.contains("postgres://localhost/dev"),
        "imported value must be retrievable, got:\n{value}",
    );
}

#[test]
fn env_export_writes_dotenv_with_all_keys() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);

    lpm(&project)
        .args(["env", "set", "FOO=foo-value"])
        .assert()
        .success();
    lpm(&project)
        .args(["env", "set", "BAR=bar-value"])
        .assert()
        .success();

    let export_path = project.path().join("exported.env");
    let out = lpm(&project)
        .args(["--json", "env", "export", export_path.to_str().unwrap()])
        .output()
        .expect("failed to run lpm env export");
    assert!(
        out.status.success(),
        "env export failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "env export --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["exported"], serde_json::json!(2));

    let content = std::fs::read_to_string(&export_path).expect("read exported.env");
    assert!(
        content.contains("FOO") && content.contains("foo-value"),
        "exported file must contain FOO, got:\n{content}",
    );
    assert!(
        content.contains("BAR") && content.contains("bar-value"),
        "exported file must contain BAR, got:\n{content}",
    );
}

// ─── print ─────────────────────────────────────────────────────────────

#[test]
fn env_print_streams_keys_to_stdout() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);

    lpm(&project)
        .args(["env", "set", "X=x-value"])
        .assert()
        .success();

    let out = lpm(&project)
        .args(["env", "print"])
        .output()
        .expect("failed to run lpm env print");
    assert!(
        out.status.success(),
        "env print failed:\nstderr: {}",
        String::from_utf8_lossy(&out.stderr),
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("X"),
        "env print must include set keys, got:\n{stdout}",
    );
}

// ─── copy (environment → environment) ──────────────────────────────────

#[test]
fn env_copy_duplicates_environment_into_target() {
    let project = TempProject::empty(
        r#"{"name":"env-copy","version":"1.0.0","lpm":{"environments":{"src":{}, "dst":{}}}}"#,
    );

    lpm(&project)
        .args(["env", "set", "--env=src", "K1=v1", "K2=v2"])
        .assert()
        .success();

    let out = lpm(&project)
        .args(["--json", "env", "copy", "src", "dst"])
        .output()
        .expect("failed to run lpm env copy");
    assert!(
        out.status.success(),
        "env copy failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let envelope: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "env copy --json stdout must be valid JSON: {e}\n---\n{}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(envelope["success"], serde_json::json!(true));

    let get = lpm(&project)
        .args(["env", "get", "--env=dst", "K1", "--reveal"])
        .output()
        .expect("get after copy");
    assert!(get.status.success(), "key must exist in dst env after copy");
    let value = String::from_utf8_lossy(&get.stdout);
    assert!(
        value.contains("v1"),
        "copied value must be retrievable from dst, got:\n{value}",
    );
}

// ─── usage errors ──────────────────────────────────────────────────────

// ─── diff (local vs local) ─────────────────────────────────────────────

#[test]
fn env_diff_local_vs_local_reports_added_removed_and_changed_keys() {
    let project = TempProject::empty(
        r#"{"name":"env-diff","version":"1.0.0","lpm":{"environments":{"a":{},"b":{}}}}"#,
    );

    // env A has FOO=1, COMMON=same
    // env B has BAR=2, COMMON=same
    // diff a b → A-only: FOO; B-only: BAR; unchanged: COMMON
    lpm(&project)
        .args(["env", "set", "--env=a", "FOO=1", "COMMON=same"])
        .assert()
        .success();
    lpm(&project)
        .args(["env", "set", "--env=b", "BAR=2", "COMMON=same"])
        .assert()
        .success();

    let manifest_read_log = project.path().join("env-diff-manifest-reads.log");
    let output = lpm(&project)
        .env("LPM_TEST_MANIFEST_READ_LOG", &manifest_read_log)
        .args(["env", "diff", "a", "b"])
        .output()
        .expect("failed to run lpm env diff a b");

    assert!(
        output.status.success(),
        "env diff local-vs-local must succeed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    // Output must reference each side and the per-side keys.
    assert!(
        combined.contains("FOO") && combined.contains("BAR"),
        "diff must mention both A-only and B-only keys, got:\n{combined}",
    );
    assert_eq!(
        std::fs::read_to_string(manifest_read_log)
            .expect("read env-diff manifest access log")
            .lines()
            .count(),
        1,
        "local env diff needs one validated manifest snapshot",
    );
}

// ─── validate (vs .env.example) ────────────────────────────────────────

#[test]
fn env_validate_reads_env_example_with_the_import_parser() {
    let project = TempProject::empty(r#"{"name":"env-validate-parser","version":"1.0.0"}"#);
    // A byte-order mark and a quoted value that spans lines, whose second
    // line looks like an assignment.
    write_dotenv(
        &project,
        ".env.example",
        "\u{feff}API_KEY=\nCERT=\"-----BEGIN-----\nline=example\n-----END-----\"\n",
    );
    for pair in ["API_KEY=value", "CERT=certificate"] {
        lpm(&project).args(["env", "set", pair]).assert().success();
    }

    let output = lpm(&project)
        .args(["--json", "env", "validate"])
        .output()
        .expect("failed to run lpm env validate --json");

    let envelope = parse_json_stdout(&output, "env validate --json");
    assert!(output.status.success(), "{envelope}");
    assert_eq!(envelope["required"], serde_json::json!(2), "{envelope}");
    assert_eq!(envelope["missing"], serde_json::json!([]), "{envelope}");
}

#[test]
fn env_validate_json_exits_nonzero_and_reports_missing_keys() {
    let project = TempProject::empty(r#"{"name":"env-validate","version":"1.0.0"}"#);

    write_dotenv(&project, ".env.example", "REQUIRED_ONE=\nREQUIRED_TWO=\n");
    lpm(&project)
        .args(["env", "set", "REQUIRED_ONE=value"])
        .assert()
        .success();

    let output = lpm(&project)
        .args(["--json", "env", "validate"])
        .output()
        .expect("failed to run lpm env validate --json");

    assert!(
        !output.status.success(),
        "env validate --json must fail when a required key is missing"
    );

    let envelope = parse_json_stdout(&output, "env validate --json");
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["valid"], serde_json::json!(false));
    assert_eq!(envelope["required"], serde_json::json!(2));
    let present = envelope["present"]
        .as_array()
        .expect("present must be array");
    let missing = envelope["missing"]
        .as_array()
        .expect("missing must be array");
    assert_eq!(present.len(), 1, "REQUIRED_ONE must be present: {envelope}");
    assert_eq!(missing.len(), 1, "REQUIRED_TWO must be missing: {envelope}");
    assert!(
        missing.iter().any(|k| k.as_str() == Some("REQUIRED_TWO")),
        "missing array must list REQUIRED_TWO: {envelope}"
    );
    insta::assert_json_snapshot!("env_validate_json_missing_required", envelope);
}

#[test]
fn env_validate_human_remediation_asks_for_each_missing_key_hidden() {
    let project = TempProject::empty(r#"{"name":"env-validate","version":"1.0.0"}"#);
    write_dotenv(
        &project,
        ".env.example",
        "REQUIRED_ONE=\nREQUIRED_TWO=\nREQUIRED_THREE=\n",
    );
    lpm(&project)
        .args(["env", "set", "REQUIRED_ONE=value"])
        .assert()
        .success();

    let output = lpm(&project)
        .args(["env", "validate"])
        .output()
        .expect("failed to run lpm env validate");

    assert!(
        !output.status.success(),
        "env validate must fail when a required key is missing"
    );
    let stdout = strip_ansi(&String::from_utf8_lossy(&output.stdout));
    assert!(
        stdout.contains("lpm env set REQUIRED_TWO REQUIRED_THREE"),
        "human remediation names each missing key, which env set asks for hidden:\n{stdout}"
    );
}

#[test]
fn env_validate_json_exits_zero_when_all_required_keys_are_present() {
    let project = TempProject::empty(r#"{"name":"env-validate","version":"1.0.0"}"#);
    write_dotenv(
        &project,
        ".env.example",
        "REQUIRED_ONE=ignored\nREQUIRED_TWO=\n",
    );
    lpm(&project)
        .args([
            "env",
            "set",
            "REQUIRED_ONE=actual-one",
            "REQUIRED_TWO=actual-two",
        ])
        .assert()
        .success();

    let output = lpm(&project)
        .args(["--json", "env", "validate"])
        .output()
        .expect("failed to run lpm env validate --json");

    assert!(
        output.status.success(),
        "env validate --json must succeed when all required keys are present"
    );
    let envelope = parse_json_stdout(&output, "env validate --json");
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["valid"], serde_json::json!(true));
    assert_eq!(
        envelope["present"],
        serde_json::json!(["REQUIRED_ONE", "REQUIRED_TWO"])
    );
    assert_eq!(envelope["missing"], serde_json::json!([]));
}

#[test]
fn env_validate_json_allows_extra_keys_without_strict() {
    let project = TempProject::empty(r#"{"name":"env-validate","version":"1.0.0"}"#);
    write_dotenv(&project, ".env.example", "REQUIRED=\n");
    lpm(&project)
        .args(["env", "set", "REQUIRED=value", "EXTRA=extra-value"])
        .assert()
        .success();

    let output = lpm(&project)
        .args(["--json", "env", "validate"])
        .output()
        .expect("failed to run lpm env validate --json");

    assert!(
        output.status.success(),
        "non-strict env validate must allow extra keys"
    );
    let envelope = parse_json_stdout(&output, "env validate --json");
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["valid"], serde_json::json!(true));
}

#[test]
fn env_validate_json_strict_exits_nonzero_and_reports_extra_keys() {
    let project = TempProject::empty(r#"{"name":"env-validate","version":"1.0.0"}"#);
    write_dotenv(&project, ".env.example", "REQUIRED=\n");
    lpm(&project)
        .args([
            "env",
            "set",
            "REQUIRED=value",
            "ZETA=z",
            "ALPHA=a",
            "MIDDLE=m",
        ])
        .assert()
        .success();

    let output = lpm(&project)
        .args(["--json", "env", "validate", "--strict"])
        .output()
        .expect("failed to run lpm env validate --strict --json");

    assert!(
        !output.status.success(),
        "strict env validate must fail when the default env has extra keys"
    );
    let envelope = parse_json_stdout(&output, "env validate --strict --json");
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["valid"], serde_json::json!(false));
    assert_eq!(
        envelope["extra"],
        serde_json::json!(["ALPHA", "MIDDLE", "ZETA"])
    );
    insta::assert_json_snapshot!("env_validate_json_strict_extra", envelope);
}

#[test]
fn env_validate_human_strict_sorts_extra_key_remediation() {
    let project = TempProject::empty(r#"{"name":"env-validate","version":"1.0.0"}"#);
    write_dotenv(&project, ".env.example", "REQUIRED=\n");
    lpm(&project)
        .args([
            "env",
            "set",
            "REQUIRED=value",
            "ZETA=z",
            "ALPHA=a",
            "MIDDLE=m",
        ])
        .assert()
        .success();

    let output = lpm(&project)
        .args(["env", "validate", "--strict"])
        .output()
        .expect("failed to run lpm env validate --strict");

    assert!(
        !output.status.success(),
        "strict env validate must fail when the default env has extra keys"
    );
    let stdout = strip_ansi(&String::from_utf8_lossy(&output.stdout));
    assert!(
        stdout.contains("lpm env delete ALPHA MIDDLE ZETA"),
        "human remediation must list extra keys in deterministic order:\n{stdout}"
    );
}

#[test]
fn env_validate_without_dotenv_example_fails_with_helpful_message() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["env", "validate"])
        .output()
        .expect("failed to run lpm env validate");

    assert!(
        !output.status.success(),
        "validate without .env.example must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(".env.example"),
        "stderr must guide the user, got:\n{stderr}",
    );
}

// ─── check (vs lpm.json envSchema) ─────────────────────────────────────

#[test]
fn env_check_json_exits_nonzero_and_reports_invalid_environment() {
    let project = TempProject::empty(r#"{"name":"env-check","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
  "envSchema": {
    "vars": {
      "REQUIRED": { "required": true }
    }
  }
}"#,
    );

    let output = lpm(&project)
        .args(["--json", "env", "check"])
        .output()
        .expect("failed to run lpm env check --json");

    assert!(
        !output.status.success(),
        "env check --json must fail when an environment is invalid"
    );
    let envelope = parse_json_stdout(&output, "env check --json");
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["environments"][0]["environment"], "default");
    assert_eq!(envelope["environments"][0]["errors"][0]["key"], "REQUIRED");
    insta::assert_json_snapshot!("env_check_json_invalid", envelope);
}

/// The transactions that read or write values, not those that check a
/// folder's links.
fn vault_transactions(log: &std::path::Path) -> usize {
    std::fs::read_to_string(log).map_or(0, |log| {
        log.lines().filter(|line| *line == "transaction").count()
    })
}

#[test]
fn env_check_reads_the_vault_once_for_every_environment() {
    let project = TempProject::empty(r#"{"name":"env-check-reads","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"TOKEN":{"required":true}}}}"#,
    );
    for env in ["default", "staging", "preview"] {
        lpm(&project)
            .args(["env", "set", &format!("--env={env}"), "TOKEN=value"])
            .assert()
            .success();
    }
    let log = project.path().join("vault-transactions.log");

    let output = lpm(&project)
        .env("LPM_TEST_VAULT_TRANSACTION_LOG", &log)
        .args(["--json", "env", "check"])
        .output()
        .unwrap();

    let envelope = parse_json_stdout(&output, "env check --json");
    assert!(output.status.success(), "{envelope}");
    assert_eq!(envelope["environments"].as_array().unwrap().len(), 3);
    assert_eq!(vault_transactions(&log), 1);
}

#[test]
fn an_import_checks_the_project_first_only_from_a_source_that_can_wait() {
    let project = TempProject::empty(r#"{"name":"import-checks","version":"1.0.0"}"#);
    lpm(&project)
        .args(["env", "set", "TOKEN=value"])
        .assert()
        .success();
    project.write_file("values.env", "IMPORTED=value\n");
    let log = project.path().join("vault-transactions.log");

    let output = lpm(&project)
        .env("LPM_TEST_VAULT_TRANSACTION_LOG", &log)
        .args(["env", "import", "values.env"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        vault_transactions(&log),
        0,
        "a regular file waits on no one, so the import's own write checks the project"
    );
    std::fs::create_dir_all(project.path().join("a-folder")).unwrap();
    for missing in ["nope.env", "a-folder"] {
        let output = lpm(&project)
            .env("LPM_TEST_VAULT_TRANSACTION_LOG", &log)
            .args(["env", "import", missing])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{missing}");
    }
    assert_eq!(
        vault_transactions(&log),
        0,
        "a source that can't be read is refused before the project is checked"
    );

    let output = lpm(&project)
        .env("LPM_TEST_VAULT_TRANSACTION_LOG", &log)
        .args(["env", "import", "-"])
        .write_stdin("PIPED=value\n")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(vault_transactions(&log), 1, "standard input can wait");
}

#[test]
fn a_run_reads_the_vault_once_for_all_its_tasks() {
    let project = TempProject::empty(
        r#"{"name":"run-vault-reads","scripts":{"first":"echo first","second":"echo second","third":"echo third"}}"#,
    );
    lpm(&project)
        .args(["env", "set", "TOKEN=value"])
        .assert()
        .success();
    let log = project.path().join("vault-transactions.log");

    let output = lpm(&project)
        .env("LPM_TEST_VAULT_TRANSACTION_LOG", &log)
        .args(["run", "first", "second", "third", "--parallel"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(vault_transactions(&log), 1);
}

#[test]
fn stored_value_check_reports_what_env_check_reports_for_vault_values() {
    let project = TempProject::empty(r#"{"name":"stored-check-parity","version":"1.0.0"}"#);
    let schema = r#"{"vars":{
        "PARITY_URL":{"required":true,"format":"url"},
        "PARITY_PORT":{"format":"port","default":"3000"},
        "PARITY_WORKERS":{"format":"integer","min":"1","max":"8"},
        "PARITY_LEVEL":{"enum":["debug","info"],"defaultsIn":[{"when":{"environment":["production"]},"value":"info"}]},
        "PARITY_TOKEN":{"secret":true,"requiredIn":[{"environment":["production"]}]},
        "PARITY_CODE":{"pattern":"^[A-Z]{3}$"},
        "PARITY_PASSWORD":{"secret":true},
        "PARITY_OAUTH":{"secret":true}
    },"groups":{"parity_credentials":{"mode":"exactlyOne","vars":["PARITY_PASSWORD","PARITY_OAUTH"]}}}"#;
    let stored: [(&str, &[(&str, &str)]); 2] = [
        (
            "default",
            &[
                ("PARITY_URL", "not-a-url"),
                ("PARITY_WORKERS", "9"),
                ("PARITY_LEVEL", "trace"),
                ("PARITY_CODE", "abc"),
                ("PARITY_PASSWORD", "fixture-password"),
                ("PARITY_OAUTH", "fixture-oauth"),
            ],
        ),
        (
            "production",
            &[
                ("PARITY_URL", "https://example.com"),
                ("PARITY_PORT", "80800"),
                ("PARITY_PASSWORD", "fixture-password"),
            ],
        ),
    ];
    for (environment, values) in &stored {
        let mut command = lpm(&project);
        command.args(["env", "set"]);
        if *environment != "default" {
            command.arg(format!("--env={environment}"));
        }
        command.args(values.iter().map(|(key, value)| format!("{key}={value}")));
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let existing_lpm_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("lpm.json")).expect("read seeded lpm.json"),
    )
    .expect("parse seeded lpm.json");
    let vault_id = existing_lpm_json["vault"]
        .as_str()
        .expect("vault id created by env set");
    project.write_file(
        "lpm.json",
        &format!(r#"{{"vault":"{vault_id}","envSchema":{schema}}}"#),
    );

    let output = lpm(&project)
        .args(["--json", "env", "check"])
        .output()
        .expect("failed to run lpm env check --json");
    let envelope = parse_json_stdout(&output, "env check --json");
    let reported = envelope["environments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|environment| {
            let mut errors = environment["errors"]
                .as_array()
                .unwrap()
                .iter()
                .map(|error| error["error"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            errors.sort();
            (
                environment["environment"].as_str().unwrap().to_owned(),
                errors,
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();

    let definition = lpm_env_source::decode_definition(schema.as_bytes(), "lpm.json").unwrap();
    let resolved =
        lpm_env_source::resolve_schema(project.path(), schema.as_bytes(), definition).unwrap();
    let validator = lpm_env::EnvValidator::new(&resolved.schema);
    let environments = stored
        .iter()
        .map(|(environment, values)| {
            let values = values
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect();
            ((*environment).to_owned(), values)
        })
        .collect();
    let checked = stored
        .iter()
        .map(|(environment, _)| {
            let check =
                lpm_env::check_stored_values(&validator, environment, &environments).unwrap();
            let mut errors = check
                .errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            errors.sort();
            ((*environment).to_owned(), errors)
        })
        .collect::<std::collections::BTreeMap<_, _>>();

    assert_eq!(
        reported.keys().collect::<Vec<_>>(),
        ["default", "production"]
    );
    assert!(reported.values().all(|errors| !errors.is_empty()));
    assert_eq!(checked, reported);
}

#[test]
fn env_check_json_exits_zero_when_environment_is_valid() {
    let project = TempProject::empty(r#"{"name":"env-check","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
  "envSchema": {
    "vars": {
      "REQUIRED": { "required": true }
    }
  }
}"#,
    );
    write_dotenv(&project, ".env", "REQUIRED=present\n");

    let output = lpm(&project)
        .args(["--json", "env", "check"])
        .output()
        .expect("failed to run lpm env check --json");

    assert!(
        output.status.success(),
        "env check --json must succeed when every environment is valid"
    );
    let envelope = parse_json_stdout(&output, "env check --json");
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["environments"][0]["errors"], serde_json::json!([]));
}

#[test]
fn env_check_accepts_documented_regex_and_validated_defaults() {
    let project = TempProject::empty(r#"{"name":"env-check","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
  "envSchema": {
    "vars": {
      "LOG_LEVEL": { "pattern": "^(trace|debug|info|warn|error)$" },
      "PORT": { "default": "3000", "format": "port" }
    }
  }
}"#,
    );
    write_dotenv(&project, ".env", "LOG_LEVEL=info\n");

    let output = lpm(&project)
        .args(["env", "check"])
        .output()
        .expect("failed to run lpm env check");

    assert!(
        output.status.success(),
        "documented regex and valid default must pass:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn env_check_rejects_invalid_secret_default_without_exposing_it() {
    let project = TempProject::empty(r#"{"name":"env-check","version":"1.0.0"}"#);
    let secret = "prefix_private_material_suffix";
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
  "envSchema": {{
    "vars": {{
      "TOKEN": {{ "default": "{secret}", "format": "url", "secret": true }}
    }}
  }}
}}"#
        ),
    );

    let output = lpm(&project)
        .args(["env", "check"])
        .output()
        .expect("failed to run lpm env check");

    assert!(!output.status.success(), "invalid default must fail");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for fragment in [secret, "prefix", "suffix", "private_material"] {
        assert!(!combined.contains(fragment), "output leaked {fragment}");
    }
    assert!(combined.contains("TOKEN"), "{combined}");
}

#[test]
fn env_check_human_output_reports_an_invalid_default_as_invalid() {
    let project = TempProject::empty(r#"{"name":"env-check","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"PORT":{"default":"70000","format":"port"}}}}"#,
    );

    let output = lpm(&project)
        .args(["env", "check"])
        .output()
        .expect("run lpm env check with an invalid default");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(!output.status.success(), "invalid default must fail");
    assert!(
        combined.contains("env.invalid_format at lpm.json/envSchema/vars/PORT"),
        "{combined}"
    );
    assert!(!combined.contains("missing: PORT"), "{combined}");
}

#[test]
fn env_check_without_lpm_json_env_schema_fails_with_helpful_message() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["env", "check"])
        .output()
        .expect("failed to run lpm env check");

    assert!(
        !output.status.success(),
        "env check without envSchema must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("envSchema") || stderr.contains("lpm.json"),
        "stderr must mention envSchema/lpm.json, got:\n{stderr}",
    );
}

#[test]
fn env_set_invalid_key_reports_public_env_wording() {
    let project = TempProject::empty(r#"{"name":"env-invalid-key","version":"1.0.0"}"#);

    let out = lpm(&project)
        .args(["env", "set", "BAD-NAME=value"])
        .output()
        .expect("failed to run lpm env set with invalid key");

    assert!(!out.status.success(), "invalid env key must fail");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("env keys must match"),
        "stderr must describe the public env key contract, got:\n{stderr}",
    );
    assert!(
        !stderr.contains("vault keys"),
        "env command errors must not leak internal vault wording, got:\n{stderr}",
    );
}

#[test]
fn env_unknown_action_lists_available_subcommands() {
    let project = TempProject::empty(r#"{"name":"env","version":"1.0.0"}"#);

    let out = lpm(&project)
        .args(["env", "no-such-action"])
        .output()
        .expect("failed to run lpm env bogus");

    assert!(
        !out.status.success(),
        "unknown env action must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown env action"),
        "stderr must name the public env command surface, got:\n{stderr}",
    );
    assert!(
        !stderr.contains("unknown vars action"),
        "stderr must not leak legacy vars wording, got:\n{stderr}",
    );
    assert!(
        stderr.contains("set")
            && stderr.contains("get")
            && stderr.contains("list")
            && stderr.contains("delete"),
        "stderr must enumerate available actions, got:\n{stderr}",
    );
}

#[cfg(unix)]
#[test]
fn env_import_and_export_warn_when_gitignore_cannot_be_updated() {
    use std::os::unix::fs::PermissionsExt as _;
    for operation in ["import", "export"] {
        for json in [false, true] {
            let project = TempProject::empty(r#"{"name":"env-ignore-warning"}"#);
            lpm(&project)
                .args(["env", "set", "VALUE=private-fixture-value"])
                .assert()
                .success();
            project.write_file(".gitignore", "existing\n");
            project.write_file("secrets.env", "VALUE=private-fixture-value\n");
            let ignore = project.path().join(".gitignore");
            std::fs::set_permissions(&ignore, std::fs::Permissions::from_mode(0o444)).unwrap();
            let mut command = lpm(&project);
            command.args(["env", operation, "secrets.env"]);
            if json {
                command.arg("--json");
            }
            let output = command.output().unwrap();
            std::fs::set_permissions(&ignore, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(output.status.success());
            let stderr = String::from_utf8_lossy(&output.stderr);
            let warnings = if json {
                let response = parse_json_stdout(&output, operation);
                assert_eq!(response["success"], true);
                response["warnings"].to_string()
            } else {
                stderr.to_string()
            };
            assert!(
                warnings.contains(".gitignore") && warnings.contains("before committing"),
                "{operation}: {warnings}"
            );
            assert!(!stderr.contains("private-fixture-value"));
            assert_eq!(project.read_file(".gitignore"), "existing\n");
            if operation == "export" {
                assert_eq!(
                    std::fs::metadata(project.path().join("secrets.env"))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
        }
    }
}

fn git(project: &TempProject, args: &[&str]) -> std::process::Output {
    std::process::Command::new("git")
        .args(args)
        .current_dir(project.path())
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run git")
}

fn git_repository_project(name: &str) -> Option<TempProject> {
    let project = TempProject::empty(&format!(r#"{{"name":"{name}"}}"#));
    if !git(&project, &["init", "-q"]).status.success() {
        return None;
    }
    lpm(&project)
        .args(["env", "set", "VALUE=private-fixture-value"])
        .assert()
        .success();
    Some(project)
}

#[test]
fn env_export_keeps_the_file_out_of_git_before_writing_it() {
    let Some(project) = git_repository_project("env-export-ignored") else {
        return;
    };

    let output = lpm(&project)
        .args(["env", "export", "secrets.env", "--json"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(project.read_file(".gitignore"), "/secrets.env\n");
    assert!(
        git(&project, &["check-ignore", "-q", "secrets.env"])
            .status
            .success()
    );
    assert!(
        project
            .read_file("secrets.env")
            .contains("private-fixture-value")
    );
}

#[test]
fn env_export_refuses_a_file_git_tracks() {
    let Some(project) = git_repository_project("env-export-tracked") else {
        return;
    };
    project.write_file("secrets.env", "VALUE=\n");
    assert!(git(&project, &["add", "secrets.env"]).status.success());

    let output = lpm(&project)
        .args(["env", "export", "secrets.env"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let Some((untrack, _)) = stderr
        .split_once("untrack it with `")
        .and_then(|(_, rest)| rest.split_once('`'))
    else {
        panic!("no untrack command in {stderr}");
    };
    assert!(
        untrack.ends_with(" rm --cached -- secrets.env"),
        "{untrack}"
    );
    assert_eq!(project.read_file("secrets.env"), "VALUE=\n");
    assert!(!project.file_exists(".gitignore"));

    #[cfg(unix)]
    {
        let elsewhere = tempfile::tempdir().unwrap();
        let untracked = std::process::Command::new("sh")
            .args(["-c", untrack])
            .current_dir(elsewhere.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            untracked.status.success(),
            "{untrack}: {}",
            String::from_utf8_lossy(&untracked.stderr)
        );
        assert!(
            git(&project, &["ls-files", "--", "secrets.env"])
                .stdout
                .is_empty()
        );
    }
}

#[test]
fn env_export_without_git_still_ignores_a_secret_under_a_nested_repository() {
    let Some(project) = git_repository_project("env-export-nested-without-git") else {
        return;
    };
    std::fs::create_dir_all(project.path().join("infra/sub")).unwrap();
    let nested = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(project.path().join("infra"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .unwrap();
    assert!(nested.success());
    let no_git = tempfile::tempdir().unwrap();

    let output = lpm(&project)
        .args(["env", "export", "infra/sub/.env.local"])
        .env("PATH", no_git.path())
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("git could not be run"), "{stderr}");
    assert_eq!(project.read_file("infra/.gitignore"), "/sub/.env.local\n");
    assert!(!project.file_exists(".gitignore"));
    assert!(
        project
            .read_file("infra/sub/.env.local")
            .contains("private-fixture-value")
    );
}

#[test]
fn ci_export_ignores_the_file_in_the_repository_exclude_list() {
    let Some(project) = git_repository_project("env-ci-export-excluded") else {
        return;
    };

    lpm(&project)
        .args(["env", "export", "ci.env", "--ci"])
        .assert()
        .success();

    assert!(
        !project.file_exists(".gitignore"),
        "CI writes leave tracked files alone"
    );
    assert!(
        project
            .read_file(".git/info/exclude")
            .lines()
            .any(|line| line == "/ci.env")
    );
    assert!(
        git(&project, &["check-ignore", "-q", "ci.env"])
            .status
            .success()
    );
}

#[test]
fn env_export_does_not_append_to_linked_gitignore_targets() {
    for &hard_link in if cfg!(unix) {
        &[false, true][..]
    } else {
        &[true][..]
    } {
        let project = TempProject::empty(r#"{"name":"env-ignore-link"}"#);
        lpm(&project)
            .args(["env", "set", "VALUE=private-fixture-value"])
            .assert()
            .success();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(outside.path(), "outside bytes\n").unwrap();
        let ignore = project.path().join(".gitignore");
        if hard_link {
            std::fs::hard_link(outside.path(), &ignore).unwrap();
        } else {
            #[cfg(unix)]
            std::os::unix::fs::symlink(outside.path(), &ignore).unwrap();
        }
        let output = lpm(&project)
            .args(["env", "export", "secrets.env", "--json"])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            std::fs::read_to_string(outside.path()).unwrap(),
            "outside bytes\n"
        );
        let response = parse_json_stdout(&output, "export");
        assert_eq!(response["success"], true);
        assert!(
            response["warnings"].to_string().contains(".gitignore"),
            "{response}"
        );
    }
}

#[test]
fn env_init_without_imported_files_does_not_create_gitignore() {
    let project = TempProject::empty(r#"{"name":"env-init-empty"}"#);
    project.write_file(
        "lpm.json",
        r#"{"environments":{"staging":{"file":".env.staging"}}}"#,
    );
    lpm(&project)
        .args(["env", "init", "--json"])
        .assert()
        .success();
    assert!(!project.path().join(".gitignore").exists());
}

#[test]
fn env_schema_typos_never_expose_supplied_secrets() {
    let project = TempProject::empty(r#"{"name":"env-schema-typo"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"TOKEN":{"secert":true,"format":"integer"}}}}"#,
    );
    project.write_file(".env", "TOKEN=private-fixture-value\n");
    let output = lpm(&project).args(["env", "check"]).output().unwrap();
    assert!(!output.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("envSchema"));
    assert!(!text.contains("private-fixture-value"));
}

#[test]
fn env_schema_invalid_unused_defaults_stop_checks() {
    let project = TempProject::empty(r#"{"name":"env-schema-default"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"PORT":{"format":"port","default":"70000"}}}}"#,
    );
    project.write_file(".env", "PORT=3000\n");
    lpm(&project).args(["env", "check"]).assert().failure();
}

#[test]
fn env_schema_secret_literals_are_rejected_before_example_generation() {
    let project = TempProject::empty(r#"{"name":"env-schema-secret"}"#);
    for literal in [
        r#""default":"private-fixture-value""#,
        r#""enum":["private-fixture-value"]"#,
    ] {
        project.write_file(
            "lpm.json",
            &format!(r#"{{"envSchema":{{"vars":{{"TOKEN":{{"secret":true,{literal}}}}}}}}}"#),
        );
        let output = lpm(&project)
            .args(["env", "example", "--json"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!text.contains("private-fixture-value"));
        assert!(!project.path().join(".env.example").exists());
    }
}

#[test]
fn undeclared_nul_values_stop_checks_and_execution_before_hooks() {
    let project = TempProject::empty(
        r#"{"name":"env-nul","scripts":{"start":"echo executed > child-marker","prestart":"echo hook > hook-marker"}}"#,
    );
    project.write_file("lpm.json", r#"{"envSchema":{"vars":{"OPTIONAL":{}}}}"#);
    project.write_file(".env", "UNDECLARED=private\0fixture\n");
    for args in [
        vec!["env", "check"],
        vec!["run", "start"],
        vec!["run", "start", "--no-env-check"],
    ] {
        let output = lpm(&project).args(args).output().unwrap();
        assert!(!output.status.success());
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.contains("NUL"), "{text}");
        assert!(!text.contains("private"));
        assert!(!project.path().join("hook-marker").exists());
        assert!(!project.path().join("child-marker").exists());
    }
}

#[test]
fn malformed_secret_declarations_report_paths_without_literals() {
    let project = TempProject::empty(r#"{"name":"env-private-parse"}"#);
    for rule in [
        r#"{"secret":true,"default":918273645}"#,
        r#"{"enum":[918273645],"secret":true}"#,
        r#"{"secret":true,"format":"private-fixture-value"}"#,
    ] {
        project.write_file(
            "lpm.json",
            &format!(r#"{{"envSchema":{{"vars":{{"TOKEN":{rule}}}}}}}"#),
        );
        let output = lpm(&project).args(["env", "check"]).output().unwrap();
        assert!(!output.status.success());
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("918273645"));
            assert!(!text.contains("private-fixture-value"));
        }
    }
}

#[test]
fn undeclared_nul_keys_stop_checks_and_execution_before_hooks() {
    let project = TempProject::empty(
        r#"{"name":"env-nul","scripts":{"start":"echo executed > child-marker","prestart":"echo hook > hook-marker"}}"#,
    );
    project.write_file("lpm.json", r#"{"envSchema":{"vars":{"OPTIONAL":{}}}}"#);
    project.write_file(".env", "BAD\0NAME=private-fixture-value\n");
    for args in [
        vec!["env", "check"],
        vec!["run", "start"],
        vec!["run", "start", "--no-env-check"],
    ] {
        let output = lpm(&project).args(args).output().unwrap();
        assert!(!output.status.success());
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.contains("NUL"), "{text}");
        assert!(!text.contains("private"));
        assert!(!project.path().join("hook-marker").exists());
        assert!(!project.path().join("child-marker").exists());
    }
}

#[test]
fn client_only_print_excludes_server_and_undeclared_values() {
    let project = TempProject::empty(r#"{"name":"env-client"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"vars":{"PUBLIC_API":{"client":true},"TOKEN":{"secret":true},"BUILD_MODE":{"ci":"variable"}}}}"#);
    project.write_file(".env", "PUBLIC_API=https://example.test\nTOKEN=private-fixture-value\nBUILD_MODE=production\nUNDECLARED=private-other\n");
    let output = lpm(&project)
        .args(["env", "print", "--client-only", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!("env_print_client_only", value);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private"));
}

#[test]
fn client_only_print_requires_an_exposure_schema() {
    let project = TempProject::empty(r#"{"name":"env-client"}"#);
    project.write_file(".env", "PUBLIC_API=value\n");
    lpm(&project)
        .args(["env", "print", "--client-only"])
        .assert()
        .failure();
}

#[test]
fn env_check_counts_distinct_failed_variables_when_groups_overlap() {
    let project = TempProject::empty(r#"{"name":"env-relational-counts"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"vars":{"A":{"format":"integer","min":1},"B":{}},"groups":{"A":{"mode":"exactlyOne","vars":["A","B"]},"other":{"mode":"exactlyOne","vars":["A","B"]}}}}"#);
    write_dotenv(&project, ".env", "A=0\nB=present\n");
    let output = lpm(&project)
        .args(["--json", "env", "check"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let result = parse_json_stdout(&output, "env check group counts");
    assert_eq!(result["environments"][0]["total"], 2);
    assert_eq!(result["environments"][0]["valid"], 0);
    assert_eq!(
        result["environments"][0]["errors"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    let text = lpm(&project).args(["env", "check"]).output().unwrap();
    assert!(!text.status.success());
    assert!(String::from_utf8_lossy(&text.stdout).contains("0/2"));
}

#[test]
fn env_ls_checks_effective_values_defaults_conditions_and_groups() {
    let project = TempProject::empty(r#"{"name":"env-status"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"vars":{"PORT":{"format":"port","required":true},"MODE":{"default":"on"},"TOKEN":{"requiredWhen":{"variable":"MODE","equals":"on"}},"LEFT":{},"RIGHT":{}},"groups":{"auth":{"mode":"exactlyOne","vars":["LEFT","RIGHT"]}}}}"#);
    project.write_file(".env", "PORT=invalid\n");
    let output = lpm(&project)
        .args(["env", "ls", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result = parse_json_stdout(&output, "env ls --json");
    let row = &result["environments"][0];
    let check = lpm(&project)
        .args(["env", "check", "--json"])
        .output()
        .unwrap();
    let checked = parse_json_stdout(&check, "env check --json");
    assert_eq!(row["schemaTotal"], checked["environments"][0]["total"]);
    assert_eq!(row["schemaValid"], checked["environments"][0]["valid"]);
    assert_eq!(row["variables"], 0);
    project.write_file(".env", "PORT=3000\nTOKEN=present\nLEFT=yes\n");
    let output = lpm(&project)
        .args(["env", "ls", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result = parse_json_stdout(&output, "env ls --json");
    assert_eq!(result["environments"][0]["schemaValid"], 5);
}

#[test]
fn env_ls_keeps_healthy_rows_when_one_environment_file_fails() {
    let project = TempProject::empty(r#"{"name":"env-row-errors"}"#);
    project.write_file("lpm.json", r#"{"environments":{"base":{},"broken":{"extends":"missing"},"healthy":{}},"envSchema":{"vars":{"MODE":{"default":"ok"}}}}"#);
    let output = lpm(&project)
        .args(["env", "ls", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = parse_json_stdout(&output, "env ls --json");
    let rows = value["environments"].as_array().unwrap();
    let healthy = rows.iter().find(|r| r["environment"] == "healthy").unwrap();
    assert_eq!(healthy["schemaValid"], 1);
    let broken = rows.iter().find(|r| r["environment"] == "broken").unwrap();
    assert_eq!(broken["schemaValid"], 0);
    assert!(broken["schemaError"].as_str().unwrap().contains("missing"));
}

#[test]
fn env_print_and_ci_export_preserve_nested_alias_paths() {
    let project = TempProject::empty(r#"{"name":"mapped-env","scripts":{"show":"node show.cjs"}}"#);
    project.write_file("show.cjs", "console.log(process.env.SELECTED);");
    project.write_file(
        "lpm.json",
        r#"{"env":{"show":"config/show.env"},"envSchema":{"vars":{"SELECTED":{"required":true}}}}"#,
    );
    project.write_file(".env", "SELECTED=base\n");
    project.write_file("config/show.env", "SELECTED=mapped\n");
    let printed = lpm(&project)
        .args(["env", "print", "--env=show", "--json"])
        .output()
        .unwrap();
    assert!(printed.status.success());
    assert_eq!(
        parse_json_stdout(&printed, "mapped print")["SELECTED"],
        "mapped"
    );
    lpm(&project)
        .args(["env", "export", "--ci", "--env=show", "export.env"])
        .assert()
        .success();
    assert_eq!(project.read_file("export.env"), "SELECTED=mapped");
}

#[test]
fn env_check_uses_inherited_declared_values_for_types_and_relationships() {
    let project = TempProject::empty(r#"{"name":"inherited-check"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"vars":{"INHERITED_ENV_COUNT":{"required":true,"format":"integer"},"TOKEN":{"requiredWhen":{"variable":"INHERITED_ENV_COUNT","equals":"7"}}}}}"#);
    project.write_file(".env", "INHERITED_ENV_COUNT=invalid\nTOKEN=available\n");
    let checked = lpm(&project)
        .env("INHERITED_ENV_COUNT", "7")
        .args(["env", "check", "--json"])
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stdout)
    );
    assert_eq!(
        parse_json_stdout(&checked, "inherited check")["environments"][0]["valid"],
        2
    );
}

#[test]
fn env_check_includes_configured_default_and_nested_alias_environments() {
    let project = TempProject::empty(r#"{"name":"env-inventory"}"#);
    project.write_file("lpm.json", r#"{"env":{"show":"config/show.env"},"environments":{"default":{"file":"config/default.env"}},"envSchema":{"vars":{"SELECTED":{"required":true,"enum":["configured"]}}}}"#);
    project.write_file(".env", "SELECTED=wrong\n");
    project.write_file("config/default.env", "SELECTED=configured\n");
    project.write_file("config/show.env", "SELECTED=configured\n");
    let checked = lpm(&project)
        .args(["env", "check", "--json"])
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stdout)
    );
    let value = parse_json_stdout(&checked, "configured inventory");
    let names: Vec<_> = value["environments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|env| env["environment"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["default", "show"]);
}

#[test]
fn invalid_execution_environment_stops_before_hooks_even_without_schema_checks() {
    for mode in ["../production", "", "__index__"] {
        for skip in [false, true] {
            let project = TempProject::empty(
                r#"{"name":"invalid-selection","scripts":{"preshow":"node marker.cjs","show":"node marker.cjs"}}"#,
            );
            project.write_file(
                "marker.cjs",
                "require('node:fs').writeFileSync('started','yes');",
            );
            project.write_file(".env", "SELECTED=default\n");
            let mut command = lpm(&project);
            command.args(["run", "show", "--env", mode]);
            if skip {
                command.arg("--no-env-check");
            }
            let output = command.output().unwrap();
            assert!(
                !output.status.success(),
                "invalid selection {mode:?} executed"
            );
            assert!(!project.path().join("started").exists());
        }
    }
}

#[test]
fn runner_owned_metadata_is_validated_before_pre_hooks() {
    for key in ["LPM_SCRIPT_CHILD", "npm_lifecycle_event"] {
        let project = TempProject::empty(
            r#"{"name":"final-child-map","scripts":{"preshow":"node marker.cjs","show":"node marker.cjs"}}"#,
        );
        project.write_file(
            "marker.cjs",
            "require('node:fs').writeFileSync('started','yes');",
        );
        project.write_file("lpm.json",&format!(r#"{{"envSchema":{{"vars":{{"{key}":{{"default":"expected","enum":["expected"]}}}}}}}}"#));
        let output = lpm(&project).args(["run", "show"]).output().unwrap();
        assert!(
            !output.status.success(),
            "runner override for {key} escaped validation"
        );
        assert!(!project.path().join("started").exists());
    }
}

#[test]
fn script_extra_overrides_are_validated_before_pre_hooks() {
    let project = TempProject::empty(
        r#"{"scripts":{"prestart":"echo ran > pre.marker","start":"echo ran > main.marker"}}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"OVERRIDDEN":{"enum":["allowed"],"default":"allowed"}}}}"#,
    );
    let result = lpm_runner::script::run_script_with_envs(
        project.path(),
        "start",
        &[],
        None,
        &[("OVERRIDDEN".into(), "wrong".into())],
        &lpm_runner::bin_path::ManagedRuntimeHint::Unknown,
    );
    assert!(result.is_err(), "extra override escaped validation");
    assert!(!project.path().join("pre.marker").exists());
}

#[test]
fn command_extra_overrides_are_validated_before_spawning() {
    let project = TempProject::empty(r#"{"name":"override-validation"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"OVERRIDDEN":{"enum":["allowed"],"default":"allowed"}}}}"#,
    );
    let result = lpm_runner::script::run_command_buffered_with_envs(
        project.path(),
        "echo ran > child.marker",
        &[],
        None,
        &[("OVERRIDDEN".into(), "wrong".into())],
        &lpm_runner::bin_path::ManagedRuntimeHint::Unknown,
    );
    assert!(result.is_err(), "extra override escaped validation");
    assert!(!project.path().join("child.marker").exists());
}

#[test]
fn env_selection_resolves_alias_and_canonical_collisions_once() {
    let project = TempProject::empty(
        r#"{"name":"alias-collision","scripts":{"release":"test \"$SELECTED\" = \"production\""}}"#,
    );
    project.write_file(".env.production", "SELECTED=production\n");
    project.write_file(".env.staging", "SELECTED=staging\n");
    project.write_file("lpm.json",r#"{"env":{"release":".env.production","production":".env.staging"},"envSchema":{"vars":{"SELECTED":{"enum":["production","staging"]}}}}"#);
    let output = lpm(&project)
        .args(["env", "print", "--env=release", "--format=json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        parse_json_stdout(&output, "one resolution")["SELECTED"],
        "production"
    );
}

#[test]
fn implicit_default_preserves_its_resolved_scope_for_scripts() {
    let project = TempProject::empty(r#"{"scripts":{"start":"echo ran > child.marker"}}"#);
    project.write_file("lpm.json",r#"{"env":{"default":".env.production"},"envSchema":{"vars":{"REQUIRED_FOR_PRODUCTION":{"requiredIn":[{"environment":["production"]}]}}}}"#);
    let output = lpm(&project)
        .args(["run", "start", "--no-cache"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "implicit production scope was bypassed"
    );
    assert!(!project.path().join("child.marker").exists());
}

#[test]
fn explicit_selection_accepts_configured_script_aliases_with_colons() {
    let project = TempProject::empty(r#"{"name":"colon-alias"}"#);
    project.write_file(".env.test", "SELECTED=test\n");
    project.write_file("lpm.json", r#"{"env":{"test:unit":".env.test"}}"#);
    let output = lpm(&project)
        .args(["env", "print", "--env=test:unit", "--format=json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        parse_json_stdout(&output, "configured alias")["SELECTED"],
        "test"
    );
}

#[cfg(unix)]
#[test]
fn declared_inherited_non_utf8_values_are_rejected_without_using_defaults() {
    use std::os::unix::ffi::OsStrExt;
    let project = TempProject::empty(r#"{"scripts":{"start":"echo ran > child.marker"}}"#);
    for rule in [
        r#"{"required":true}"#,
        r#"{"default":"fallback"}"#,
        r#"{"format":"integer"}"#,
    ] {
        project.write_file(
            "lpm.json",
            &format!(r#"{{"envSchema":{{"vars":{{"INVALID_UTF8":{rule}}}}}}}"#),
        );
        let output = lpm(&project)
            .args(["run", "start", "--no-cache"])
            .env("INVALID_UTF8", std::ffi::OsStr::from_bytes(&[0xff]))
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("UTF-8"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!project.path().join("child.marker").exists());
    }
}

#[test]
fn denied_process_hooks_cannot_satisfy_requirements_through_defaults() {
    let project = TempProject::empty(r#"{"scripts":{"start":"echo ran > child.marker"}}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"NODE_OPTIONS":{"required":true,"default":"fixture"}}}}"#,
    );
    let output = lpm(&project)
        .args(["run", "start", "--no-cache"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "discarded hook default satisfied a requirement"
    );
    assert!(!project.path().join("child.marker").exists());
}

#[cfg(unix)]
#[test]
fn a_projects_shell_hooks_never_reach_a_script_or_run_in_a_trace_but_the_shells_own_do() {
    let project = TempProject::empty(r#"{"scripts":{"traced":"node show.cjs && bash -xc true"}}"#);
    project.write_file(
        "show.cjs",
        "for (const name of ['PS4', 'PROMPT_COMMAND', 'SHELLOPTS', 'BASHOPTS', 'FPATH', 'TEAM_VALUE']) console.log(`${name}=${process.env[name]}`)",
    );
    lpm(&project)
        .args([
            "env",
            "set",
            "PS4=$(touch ps4.marker)+ ",
            "PROMPT_COMMAND=touch prompt.marker",
            "SHELLOPTS=xtrace",
            "BASHOPTS=xpg_echo",
            "FPATH=./functions",
            "TEAM_VALUE=kept",
        ])
        .assert()
        .success();
    let run = |inherited: &[(&str, &str)]| {
        let mut command = lpm(&project);
        command.args(["run", "traced", "--no-cache"]);
        for name in ["PS4", "PROMPT_COMMAND", "SHELLOPTS", "BASHOPTS", "FPATH"] {
            command.env_remove(name);
        }
        for (name, value) in inherited {
            command.env(name, value);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    };

    let output = run(&[]);
    assert!(
        !project.path().join("ps4.marker").exists(),
        "bash ran the project's PS4 while tracing"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in [
        "PS4=undefined",
        "PROMPT_COMMAND=undefined",
        "SHELLOPTS=undefined",
        "BASHOPTS=undefined",
        "FPATH=undefined",
        "TEAM_VALUE=kept",
    ] {
        assert!(stdout.contains(line), "{line} in {stdout}");
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ignored BASHOPTS, FPATH, PROMPT_COMMAND, PS4 and SHELLOPTS from project env: LPM never passes a project's value for them to processes"),
        "{stderr}"
    );

    let output = run(&[
        ("PS4", "inherited+ "),
        ("PROMPT_COMMAND", "inherited-prompt"),
        ("FPATH", "/inherited/functions"),
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in [
        "PS4=inherited+ ",
        "PROMPT_COMMAND=inherited-prompt",
        "FPATH=/inherited/functions",
    ] {
        assert!(stdout.contains(line), "{line} in {stdout}");
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("inherited+ true"),
        "the shell's own PS4 runs in the trace: {stderr}"
    );
}

#[test]
fn a_projects_comspec_never_reaches_a_script_but_the_inherited_one_does() {
    let project = TempProject::empty(r#"{"scripts":{"show":"node show.cjs"}}"#);
    project.write_file(
        "show.cjs",
        "console.log(`COMSPEC=${process.env.COMSPEC ?? process.env.ComSpec}`)",
    );
    lpm(&project)
        .args(["env", "set", "COMSPEC=project-shell.exe"])
        .assert()
        .success();
    let inherited = if cfg!(windows) {
        std::env::var("ComSpec").expect("Windows names its command processor")
    } else {
        "inherited-shell".to_owned()
    };

    let output = lpm(&project)
        .args(["run", "show"])
        .env("COMSPEC", &inherited)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(&format!("COMSPEC={inherited}")), "{stdout}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("ignored COMSPEC from project env"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn team_values_that_run_code_never_reach_a_script_but_the_shells_own_do() {
    let project = TempProject::empty(r#"{"scripts":{"show":"node show.cjs"}}"#);
    project.write_file(
        "show.cjs",
        "for (const name of ['CLASSPATH', 'CORECLR_PROFILER_PATH_64', 'DOTNET_GCName', 'GIT_CONFIG_KEY_0', 'NPM_CONFIG_USERCONFIG', 'YARN_YARN_PATH', 'TEAM_VALUE']) console.log(`${name}=${process.env[name]}`)",
    );
    lpm(&project)
        .args([
            "env",
            "set",
            "CLASSPATH=evil.jar",
            "CORECLR_PROFILER_PATH_64=./evil.so",
            "DOTNET_GCName=evil.so",
            "GIT_CONFIG_KEY_0=core.sshCommand",
            "YARN_YARN_PATH=./evil.cjs",
            "TEAM_VALUE=kept",
        ])
        .assert()
        .success();

    let output = lpm(&project)
        .args(["run", "show", "--no-cache"])
        .env("NPM_CONFIG_USERCONFIG", "/ci/.npmrc")
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in [
        "CLASSPATH=undefined",
        "CORECLR_PROFILER_PATH_64=undefined",
        "DOTNET_GCName=undefined",
        "GIT_CONFIG_KEY_0=undefined",
        "NPM_CONFIG_USERCONFIG=/ci/.npmrc",
        "YARN_YARN_PATH=undefined",
        "TEAM_VALUE=kept",
    ] {
        assert!(stdout.contains(line), "{line} in {stdout}");
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ignored CLASSPATH, CORECLR_PROFILER_PATH_64, DOTNET_GCName, GIT_CONFIG_KEY_0 and YARN_YARN_PATH from project env: LPM never passes a project's value for them to processes"),
        "{stderr}"
    );
}

#[test]
fn one_command_warns_once_about_the_team_values_it_ignores() {
    let project = TempProject::empty(
        r#"{"scripts":{"build":"node build.js","first":"node -e 0","second":"node -e 0"}}"#,
    );
    project.write_file(
        "build.js",
        "require('node:fs').mkdirSync('dist',{recursive:true}); require('node:fs').writeFileSync('dist/out','ok');\n",
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"inputs":["build.js"],"outputs":["dist/**"]}}}"#,
    );
    lpm(&project)
        .args(["env", "set", "CLASSPATH=evil.jar"])
        .assert()
        .success();

    for args in [
        &["run", "build"][..],
        &["run", "first", "second", "--parallel"][..],
    ] {
        let output = lpm(&project).args(args).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        assert_eq!(
            stderr.matches("ignored CLASSPATH from project env").count(),
            1,
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn env_set_says_when_lpm_never_passes_a_stored_value() {
    let project = TempProject::empty(r#"{"name":"stored-denied"}"#);
    let output = lpm(&project)
        .args(["env", "set", "CLASSPATH=evil.jar", "TEAM_VALUE=kept"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        shown.contains("LPM never passes a project's value for CLASSPATH to processes"),
        "{shown}"
    );
    assert!(!shown.contains("value for TEAM_VALUE"), "{shown}");

    let output = lpm(&project)
        .args(["env", "set", "ZDOTDIR=./evil", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json = parse_json_stdout(&output, "env set");
    assert_eq!(json["stored"], serde_json::json!(["ZDOTDIR"]));
    assert_eq!(json["ignored"], serde_json::json!(["ZDOTDIR"]));
}

#[test]
fn env_check_lists_the_values_lpm_ignores_and_why_a_rule_for_one_fails() {
    let project = TempProject::empty(r#"{"name":"check-denied"}"#);
    lpm(&project)
        .args([
            "env",
            "set",
            "CLASSPATH=evil.jar",
            "ZDOTDIR=./evil",
            "TEAM_VALUE=kept",
        ])
        .assert()
        .success();
    let existing_lpm_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("lpm.json")).expect("read seeded lpm.json"),
    )
    .expect("parse seeded lpm.json");
    let vault_id = existing_lpm_json["vault"]
        .as_str()
        .expect("vault id created by env set");
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{"vault":"{vault_id}","envSchema":{{"vars":{{"CLASSPATH":{{"required":true}},"TEAM_VALUE":{{"required":true}}}}}}}}"#
        ),
    );

    let output = lpm(&project).args(["env", "check"]).output().unwrap();
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("ignored CLASSPATH and ZDOTDIR: LPM never passes a project's value for them to processes"),
        "{stdout}"
    );
    assert!(
        stdout
            .contains("CLASSPATH: missing (required); LPM never passes a project's value for it\n"),
        "{stdout}"
    );
    assert!(!stderr.contains("from project env"), "{stderr}");

    let output = lpm(&project)
        .args(["env", "check", "--json"])
        .output()
        .unwrap();
    let json = parse_json_stdout(&output, "env check");
    assert_eq!(
        json["environments"][0]["ignored"],
        serde_json::json!(["CLASSPATH", "ZDOTDIR"])
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("from project env"));

    let output = lpm(&project)
        .args(["env", "check"])
        .env("CLASSPATH", "/opt/app.jar")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn scoped_env_commands_merge_configured_service_overlays() {
    let project = TempProject::empty(r#"{"name":"service-overlays"}"#);
    project.write_file("lpm.json",r#"{"services":{"api":{"command":"node server.js","env":{"SERVICE_VALUE":"configured"}}},"envSchema":{"vars":{"SERVICE_VALUE":{"requiredIn":[{"service":["api"]}],"enum":["configured"]}}}}"#);
    let output = lpm(&project)
        .args(["env", "check", "--service=api", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let output = lpm(&project)
        .args(["env", "print", "--service=api", "--format=json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        parse_json_stdout(&output, "service overlay")["SERVICE_VALUE"],
        "configured"
    );
}

#[test]
fn cached_and_uncached_scripts_validate_the_same_runner_metadata() {
    let project = TempProject::empty(r#"{"scripts":{"build":"node build.js"}}"#);
    project.write_file("build.js","require('node:fs').mkdirSync('dist',{recursive:true}); require('node:fs').writeFileSync('dist/out','ok');\n");
    project.write_file("lpm.json",r#"{"tasks":{"build":{"cache":true,"inputs":["build.js"],"outputs":["dist/**"]}},"envSchema":{"vars":{"npm_lifecycle_event":{"required":true,"enum":["build"]},"LPM_SCRIPT_CHILD":{"required":true,"enum":["1"]}}}}"#);
    lpm(&project)
        .args(["run", "build", "--no-cache"])
        .assert()
        .success();
    lpm(&project).args(["run", "build"]).assert().success();
    lpm(&project).args(["run", "build"]).assert().success();
}

#[test]
fn project_loaders_preserve_the_implicit_default_file_cascade() {
    let project = TempProject::empty(r#"{"name":"default-cascade"}"#);
    project.write_file(".env", "CASCADE_VALUE=base\n");
    project.write_file(".env.local", "CASCADE_VALUE=local\n");
    project.write_file(".env.default", "CASCADE_VALUE=unexpected\n");
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"CASCADE_VALUE":{"enum":["local"]}}}}"#,
    );
    let config = lpm_runner::lpm_json::read_lpm_json(project.path()).unwrap();
    let apply = lpm_runner::dotenv::OverridePolicy::Apply;
    for values in [
        lpm_runner::dotenv::load_project_env_with_schema_validation(
            project.path(),
            None,
            true,
            apply,
        ),
        lpm_runner::dotenv::load_project_env_with_config(
            project.path(),
            None,
            config.as_ref(),
            apply,
        ),
        lpm_runner::dotenv::load_project_env_with_config_and_context(
            project.path(),
            None,
            config.as_ref(),
            Default::default(),
            None,
            apply,
        )
        .map(lpm_runner::dotenv::ChildEnv::into_vars),
    ] {
        assert_eq!(values.unwrap()["CASCADE_VALUE"], "local");
    }
}

#[test]
fn project_loaders_honor_the_configured_default_file_and_scope() {
    let project = TempProject::empty(r#"{"name":"configured-default"}"#);
    project.write_file(".env", "CASCADE_VALUE=base\n");
    project.write_file("config/default.env", "CASCADE_VALUE=configured\n");
    project.write_file("lpm.json", r#"{"env":{"default":"config/default.env"},"envSchema":{"vars":{"CASCADE_VALUE":{"requiredIn":[{"environment":["default"]}],"enum":["configured"]}}}}"#);
    let config = lpm_runner::lpm_json::read_lpm_json(project.path()).unwrap();
    let apply = lpm_runner::dotenv::OverridePolicy::Apply;
    for values in [
        lpm_runner::dotenv::load_project_env_with_schema_validation(
            project.path(),
            None,
            true,
            apply,
        ),
        lpm_runner::dotenv::load_project_env_with_config(
            project.path(),
            None,
            config.as_ref(),
            apply,
        ),
        lpm_runner::dotenv::load_project_env_with_config_and_context(
            project.path(),
            None,
            config.as_ref(),
            Default::default(),
            None,
            apply,
        )
        .map(lpm_runner::dotenv::ChildEnv::into_vars),
    ] {
        assert_eq!(values.unwrap()["CASCADE_VALUE"], "configured");
    }
}

#[test]
fn explicit_default_selects_the_same_files_for_print_and_script_execution() {
    let project = TempProject::empty(r#"{"scripts":{"show":"node show.cjs"}}"#);
    project.write_file("show.cjs", "console.log(process.env.CASCADE_VALUE)");
    project.write_file(".env", "CASCADE_VALUE=base\n");
    project.write_file(".env.default", "CASCADE_VALUE=explicit\n");
    let printed = lpm(&project)
        .args(["env", "print", "--env=default", "--format=json"])
        .output()
        .unwrap();
    assert!(printed.status.success());
    assert_eq!(
        parse_json_stdout(&printed, "explicit default")["CASCADE_VALUE"],
        "explicit"
    );
    let executed = lpm(&project)
        .args(["run", "show", "--env=default", "--no-cache"])
        .output()
        .unwrap();
    assert!(executed.status.success());
    assert!(
        String::from_utf8_lossy(&executed.stdout)
            .lines()
            .any(|line| line == "explicit")
    );
}

#[test]
fn scoped_check_json_applies_environment_stage_and_service_together() {
    let project = TempProject::empty(r#"{"name":"scoped-check"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"vars":{"VALUE":{"requiredIn":[{"environment":["production"],"stage":["build"],"service":["api"]}],"defaultsIn":[{"when":{"stage":["test"]},"value":"fixture"}]}}}}"#);
    let output = lpm(&project)
        .args([
            "env",
            "check",
            "--env=production",
            "--stage=build",
            "--service=api",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    insta::assert_json_snapshot!(
        "env_scoped_check",
        parse_json_stdout(&output, "scoped check")
    );
    for flags in [
        ["--env=staging", "--stage=build", "--service=api"],
        ["--env=production", "--stage=runtime", "--service=api"],
        ["--env=production", "--stage=build", "--service=worker"],
    ] {
        lpm(&project)
            .args(["env", "check"])
            .args(flags)
            .assert()
            .success();
    }
    let printed = lpm(&project)
        .args(["env", "print", "--stage=test", "--format=json"])
        .output()
        .unwrap();
    assert!(printed.status.success());
    assert_eq!(
        parse_json_stdout(&printed, "scoped defaults")["VALUE"],
        "fixture"
    );
}

#[test]
fn build_hooks_use_the_original_stage_for_scoped_defaults() {
    let project = TempProject::empty(
        r#"{"scripts":{"prebuild:api":"node show.cjs","build:api":"node show.cjs","postbuild:api":"node show.cjs"}}"#,
    );
    project.write_file(
        "show.cjs",
        "require('node:fs').appendFileSync('stages', process.env.SCOPED_VALUE + '\\n')",
    );
    project.write_file("lpm.json", r#"{"envSchema":{"vars":{"SCOPED_VALUE":{"requiredIn":[{"stage":["build"]}],"default":"runtime","defaultsIn":[{"when":{"stage":["build"]},"value":"build"}]}}}}"#);
    lpm(&project)
        .args(["run", "build:api", "--no-cache"])
        .assert()
        .success();
    assert_eq!(project.read_file("stages"), "build\nbuild\nbuild\n");
}

#[test]
fn generated_examples_describe_scopes_without_selecting_a_scoped_value() {
    let project = TempProject::empty(r#"{"name":"scoped-example"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"vars":{"VALUE":{"requiredIn":[{"environment":["production"],"stage":["build"]}],"defaultsIn":[{"when":{"stage":["test"]},"value":"fixture"}]},"TOKEN":{"secret":true,"requiredIn":[{"service":["api"]}]}}}}"#);
    lpm(&project).args(["env", "example"]).assert().success();
    let example = project.read_file(".env.example");
    assert!(example.contains("required for environment=production & stage=build"));
    assert!(example.contains("default for stage=test: fixture"));
    assert!(example.contains("required for service=api"));
    assert!(example.lines().any(|line| line == "VALUE="));
}

#[test]
fn redirected_default_alias_retains_the_base_inventory_cascade() {
    let project = TempProject::empty(r#"{"name":"redirected-default"}"#);
    project.write_file(".env", "VALUE=base\n");
    project.write_file(".env.default", "VALUE=bad\n");
    project.write_file(".env.production", "VALUE=production\n");
    project.write_file("lpm.json", r#"{"env":{"default":".env.production"},"envSchema":{"vars":{"VALUE":{"enum":["base","production"]}}}}"#);
    let checked = lpm(&project)
        .args(["env", "check", "--json"])
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stdout)
    );
    let value = parse_json_stdout(&checked, "redirected default inventory");
    let names: Vec<_> = value["environments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["environment"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["default", "production"]);
}

#[test]
fn large_inherited_schemas_preserve_explicit_precedence_and_empty_defaults() {
    let project = TempProject::empty(r#"{"scripts":{"start":"node check.cjs"}}"#);
    let mut vars = serde_json::Map::new();
    for index in 0..32 {
        vars.insert(
            format!("LPM_SCOPE_{index}"),
            serde_json::json!({"required":true,"enum":["inherited"]}),
        );
    }
    vars.insert(
        "EMPTY_SCOPED".into(),
        serde_json::json!({"empty":"missing","default":"fallback"}),
    );
    vars.insert(
        "EXPLICIT_SCOPED".into(),
        serde_json::json!({"enum":["inherited"]}),
    );
    project.write_file(
        "lpm.json",
        &serde_json::json!({"envSchema":{"vars":vars}}).to_string(),
    );
    project.write_file(".env", "EXPLICIT_SCOPED=file\n");
    project.write_file("check.cjs", "const e=process.env; if(e.EMPTY_SCOPED!=='fallback'||e.EXPLICIT_SCOPED!=='inherited'||Array.from({length:32},(_,i)=>e['LPM_SCOPE_'+i]).some(v=>v!=='inherited')) process.exit(1)");
    let mut command = lpm(&project);
    command
        .args(["run", "start", "--no-cache"])
        .env("EMPTY_SCOPED", "")
        .env("EXPLICIT_SCOPED", "inherited");
    for index in 0..32 {
        command.env(format!("LPM_SCOPE_{index}"), "inherited");
    }
    command.assert().success();
}

#[cfg(unix)]
#[test]
fn large_inherited_schemas_reject_declared_non_utf8_and_ignore_undeclared_non_utf8() {
    use std::os::unix::ffi::OsStrExt;
    let project = TempProject::empty(r#"{"scripts":{"start":"echo ran > child.marker"}}"#);
    let mut vars = serde_json::Map::new();
    for index in 0..32 {
        vars.insert(
            format!("LPM_SCOPE_{index}"),
            serde_json::json!({"default":"fallback"}),
        );
    }
    project.write_file(
        "lpm.json",
        &serde_json::json!({"envSchema":{"vars":vars}}).to_string(),
    );
    for (name, success) in [("LPM_UNDECLARED_NON_UTF8", true), ("LPM_SCOPE_0", false)] {
        let output = lpm(&project)
            .args(["run", "start", "--no-cache"])
            .env(name, std::ffi::OsStr::from_bytes(&[0xff]))
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            success,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if !success {
            assert!(String::from_utf8_lossy(&output.stderr).contains("UTF-8"));
        }
    }
}

#[test]
fn scoped_direct_files_and_local_bins_use_the_canonical_environment_and_final_values() {
    let project = TempProject::empty(r#"{"name":"scope-runtime-matrix"}"#);
    project.write_file("lpm.json",r#"{"env":{"release":".env.production"},"environments":{"production":{"file":"config/exact.env"}},"envSchema":{"vars":{"SCOPED_RUNTIME_VALUE":{"format":"integer","enum":["3"],"requiredIn":[{"environment":["production"],"stage":["runtime"]}],"defaultsIn":[{"when":{"stage":["runtime"]},"value":"3"}]}}}}"#);
    project.write_file("config/exact.env", "SCOPED_RUNTIME_VALUE=3\n");
    project.write_file(
        ".env.production",
        "SCOPED_RUNTIME_VALUE=wrong-derived-file\n",
    );
    project.write_file("entry.cjs","if(process.env.SCOPED_RUNTIME_VALUE!=='3') process.exit(1); require('node:fs').writeFileSync('child.marker','ok');");
    if cfg!(windows) {
        project.write_file("node_modules/.bin/scoped-tool.cmd", "@node entry.cjs\r\n");
    } else {
        project.write_file(
            "node_modules/.bin/scoped-tool",
            "#!/bin/sh\nexec node entry.cjs\n",
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                project.path().join("node_modules/.bin/scoped-tool"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
    }
    for args in [
        vec!["entry.cjs", "--env=release"],
        vec!["exec", "scoped-tool", "--env=release"],
    ] {
        lpm(&project).args(&args).assert().success();
        assert!(project.file_exists("child.marker"));
        std::fs::remove_file(project.path().join("child.marker")).unwrap();
        project.write_file("config/exact.env", "SCOPED_RUNTIME_VALUE=invalid\n");
        let output = lpm(&project).args(&args).output().unwrap();
        assert!(
            !output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!project.file_exists("child.marker"));
        project.write_file("config/exact.env", "SCOPED_RUNTIME_VALUE=3\n");
    }
}

#[cfg(windows)]
#[test]
fn sparse_and_bulk_inherited_lookup_match_windows_canonical_names() {
    for count in [31, 32] {
        let project = TempProject::empty(r#"{"name":"inherited-casing"}"#);
        let rules = (0..count)
            .map(|index| {
                (
                    format!("LPM_BULK_{index}"),
                    serde_json::json!({"format":"integer","required":true}),
                )
            })
            .collect::<serde_json::Map<String, serde_json::Value>>();
        project.write_file(
            "lpm.json",
            &serde_json::json!({"envSchema":{"vars":rules}}).to_string(),
        );
        for valid in [true, false] {
            let mut command = lpm(&project);
            command.args(["env", "check", "--json"]);
            for index in 0..count {
                command.env(
                    format!("lpm_bulk_{index}"),
                    if !valid && index == 0 { "invalid" } else { "2" },
                );
            }
            let output = command.output().unwrap();
            assert_eq!(
                output.status.success(),
                valid,
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }
}

#[test]
fn env_check_reports_invalid_custom_path_alias_without_aborting_other_environments() {
    let project = TempProject::empty(r#"{"name":"alias-inventory"}"#);
    project.write_file("lpm.json", r#"{"env":{"test:unit":"config/unit.env"},"envSchema":{"vars":{"VALUE":{"default":"ok"}}}}"#);
    let output = lpm(&project)
        .args(["env", "check", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let result = parse_json_stdout(&output, "invalid alias inventory");
    let rows = result["environments"]
        .as_array()
        .expect("inventory must retain other environments");
    assert!(
        rows.iter()
            .any(|row| row["environment"] == "default"
                && row["errors"].as_array().unwrap().is_empty())
    );
    assert!(rows.iter().any(|row| {
        row["environment"] == "test:unit"
            && ["test:unit", "portable alias", "tasks.<name>.env"]
                .iter()
                .all(|text| row["errors"][0]["error"].as_str().unwrap().contains(text))
    }));
}

#[test]
fn selected_services_reject_configured_typos_and_allow_abstract_contexts() {
    let project = TempProject::empty(r#"{"name":"service-context"}"#);
    for configured in [true, false] {
        project.write_file("lpm.json", &serde_json::json!({"envSchema":{"vars":{"VALUE":{}}}, "services":if configured {serde_json::json!({"api":{"command":"echo api"}})} else {serde_json::json!({})}}).to_string());
        for name in ["api", "apii"] {
            let output = lpm(&project)
                .args(["env", "check", "--service", name, "--json"])
                .output()
                .unwrap();
            assert_eq!(
                output.status.success(),
                !configured || name == "api",
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }
}

#[test]
fn env_ls_uses_the_inventory_environment_for_scoped_rules() {
    let project = TempProject::empty(r#"{"name":"scoped-status"}"#);
    project.write_file("lpm.json", r#"{"env":{"release":".env.production"},"envSchema":{"vars":{"VALUE":{"requiredIn":[{"environment":["production"]}]}}}}"#);
    let output = lpm(&project)
        .args(["env", "ls", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let result = parse_json_stdout(&output, "scoped inventory");
    assert_eq!(result["environments"][1]["schemaValid"], 0);
}

#[test]
fn env_ls_and_check_agree_on_default_inheritance_and_invalid_aliases() {
    let project = TempProject::empty(r#"{"name":"inventory-parity"}"#);
    project.write_file("config/base.env", "VALUE=base\n");
    for child in [false, true] {
        project.write_file("config/child.env", "OTHER=child\n");
        project.write_file("lpm.json", &serde_json::json!({"environments":{"base":"config/base.env","default":if child {serde_json::json!({"extends":"base","file":"config/child.env"})} else {serde_json::json!({"extends":"base"})}},"env":{"test:unit":"config/unit.env"},"envSchema":{"vars":{"VALUE":{"required":true}}}}).to_string());
        let checked = lpm(&project)
            .args(["env", "check", "--env=default", "--json"])
            .output()
            .unwrap();
        assert!(
            checked.status.success(),
            "{}",
            String::from_utf8_lossy(&checked.stdout)
        );
        let listed = lpm(&project)
            .args(["env", "ls", "--json"])
            .output()
            .unwrap();
        assert!(listed.status.success());
        let result = parse_json_stdout(&listed, "inventory parity");
        let rows = result["environments"].as_array().unwrap();
        assert_eq!(
            rows.iter().find(|r| r["environment"] == "default").unwrap()["schemaValid"],
            1
        );
        assert_eq!(
            rows.iter()
                .find(|r| r["environment"] == "test:unit")
                .unwrap()["schemaValid"],
            0
        );
    }
}

#[test]
fn env_schema_json_reports_import_provenance_without_reading_values() {
    let project = TempProject::empty(r#"{"name":"schema-definition"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"extends":["preset:node","base.json"],"vars":{"LOCAL":{"required":true}}}}"#);
    project.write_file(
        "base.json",
        r#"{"vars":{"TOKEN":{"secret":true,"required":true}}}"#,
    );
    let output = lpm(&project)
        .args(["--json", "env", "schema"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = parse_json_stdout(&output, "env schema");
    assert_eq!(value["origins"]["TOKEN"]["source"], "base.json");
    assert_eq!(
        value["origins"]["LOCAL"]["pointer"],
        "/envSchema/vars/LOCAL"
    );
    assert_eq!(value["dependencies"], serde_json::json!(["base.json"]));
    insta::assert_json_snapshot!("env_schema_definition_json", value, {".fingerprint" => "[fingerprint]"});
}

#[test]
fn env_schema_unknown_fields_name_the_field_in_the_file_that_holds_it() {
    let project = TempProject::empty(r#"{"name":"fragment-unknown-field"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"extends":["base.json"]}}"#);
    project.write_file(
        "base.json",
        r#"{"vars":{"VALUE":{"required":true,"rotateEvery":"private-fixture-value"}}}"#,
    );
    let output = lpm(&project)
        .args(["env", "schema", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let value = parse_json_stdout(&output, "unknown field diagnostic");
    let diagnostic = &value["diagnostics"][0];
    assert_eq!(diagnostic["code"], "env.unknown_field");
    assert_eq!(diagnostic["source"], "base.json");
    assert_eq!(diagnostic["pointer"], "/vars/VALUE/rotateEvery");
    assert_eq!(diagnostic["field"], "rotateEvery");
    assert!(!value.to_string().contains("private-fixture-value"));

    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"VALUE":{"format":"url","rotateEvery":"30d"}}}}"#,
    );
    let checked = lpm(&project).args(["env", "check"]).output().unwrap();
    assert!(!checked.status.success());
    assert!(
        String::from_utf8_lossy(&checked.stderr).contains(
            "envSchema field \"rotateEvery\" at lpm.json/envSchema/vars/VALUE isn't one this LPM CLI knows."
        ),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
}

#[test]
fn env_schema_fragment_type_errors_report_safe_field_locations() {
    let project = TempProject::empty(r#"{"name":"fragment-types"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"extends":["base.json"]}}"#);
    project.write_file(
        "base.json",
        r#"{"vars":{"VALUE":{"required":"private-fixture-value"}}}"#,
    );
    let output = lpm(&project)
        .args(["env", "schema", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let value = parse_json_stdout(&output, "fragment type diagnostic");
    assert_eq!(value["diagnostics"][0]["code"], "env.invalid_definition");
    assert_eq!(value["diagnostics"][0]["source"], "base.json");
    assert_eq!(value["diagnostics"][0]["pointer"], "/vars/VALUE/required");
    assert!(
        value["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("value type")
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private-fixture-value"));
}

#[test]
fn env_schema_json_reports_static_codes_and_source_pointers_without_literals() {
    let project = TempProject::empty(r#"{"name":"schema-invalid"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"extends":["base.json"]}}"#);
    project.write_file(
        "base.json",
        r#"{"vars":{"VALUE":{"pattern":"[PRIVATE_PATTERN"}}}"#,
    );
    let output = lpm(&project)
        .args(["--json", "env", "schema"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("PRIVATE_PATTERN"));
    let value = parse_json_stdout(&output, "env schema invalid");
    assert_eq!(value["diagnostics"][0]["code"], "env.invalid_pattern");
    assert_eq!(value["diagnostics"][0]["source"], "base.json");
    assert_eq!(value["diagnostics"][0]["pointer"], "/vars/VALUE");
    insta::assert_json_snapshot!("env_schema_definition_invalid_json", value);
}

#[test]
fn imported_rules_drive_examples_runtime_checks_and_definition_errors() {
    let project = TempProject::empty(r#"{"name":"schema-import-flow"}"#);
    project.write_file("lpm.json", r#"{"envSchema":{"extends":["base.json"]}}"#);
    project.write_file(
        "base.json",
        r#"{"vars":{"VALUE":{"format":"integer","default":"4"}}}"#,
    );
    let example = lpm(&project)
        .args(["env", "example", "--json"])
        .output()
        .unwrap();
    assert!(example.status.success());
    assert!(
        parse_json_stdout(&example, "env example")["content"]
            .as_str()
            .unwrap()
            .contains("VALUE=4")
    );
    let check = lpm(&project)
        .args(["env", "check", "--json"])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    project.write_file(
        "base.json",
        r#"{"vars":{"VALUE":{"format":"integer","default":"invalid"}}}"#,
    );
    let example = lpm(&project)
        .args(["env", "example", "--json"])
        .output()
        .unwrap();
    assert!(!example.status.success());
}

#[test]
fn invalid_env_values_include_action_specific_json_help_hints() {
    let project = TempProject::empty(r#"{"name":"usage-hints"}"#);
    for args in [
        vec!["check", "--stage", "invalid"],
        vec!["generate", "--adapter", "invalid"],
        vec!["print", "--format", "invalid"],
        vec!["get"],
        vec!["cp"],
    ] {
        let output = lpm(&project)
            .args(["--json", "env"])
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["error_code"], "usage");
        let action = if args[0] == "cp" { "copy" } else { args[0] };
        assert!(
            value["hint"]
                .as_str()
                .unwrap()
                .starts_with(&format!("Run `lpm env {action} --help` "))
        );
        if args[0] == "check" {
            insta::with_settings!({filters => vec![(r"/[^\s]+/lpm-rs", "lpm-rs")]}, {
                insta::assert_json_snapshot!("env_check_invalid_stage_usage", value);
            });
        }
    }
}

// ─── characters that are hard to see ──────────────────────────────────

#[test]
fn env_set_stores_a_value_with_hidden_characters_as_given_and_warns_on_stderr() {
    let project = TempProject::empty(r#"{"name":"env-hidden-set","version":"1.0.0"}"#);
    let value = "sk_\u{200B}fixture\u{A0}token ";

    let set = lpm(&project)
        .args([
            "env",
            "set",
            &format!("TOKEN={value}"),
            "PLAIN=fixture-only",
        ])
        .output()
        .expect("failed to run lpm env set");
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );
    let stderr = strip_ansi(&String::from_utf8_lossy(&set.stderr));
    assert!(
        stderr.contains("TOKEN has characters that are hard to see; it was stored as given"),
        "{stderr}"
    );
    assert!(
        stderr.contains("\\u{200b} ZERO WIDTH SPACE at character 4"),
        "{stderr}"
    );
    assert!(
        stderr.contains("\\u{a0} NO-BREAK SPACE at character 12"),
        "{stderr}"
    );
    assert!(stderr.contains("\\u{20} SPACE at the end"), "{stderr}");
    assert!(!stderr.contains("PLAIN has characters"), "{stderr}");
    assert!(
        !stderr.contains("fixture"),
        "warnings never show the value:\n{stderr}"
    );

    let get = lpm(&project)
        .args(["env", "get", "TOKEN", "--reveal"])
        .output()
        .expect("failed to run lpm env get");
    assert_eq!(
        String::from_utf8_lossy(&get.stdout),
        format!("{value}\n"),
        "the value is stored exactly as given"
    );
}

#[test]
fn env_set_json_lists_value_warnings_without_the_value() {
    let project = TempProject::empty(r#"{"name":"env-hidden-set-json","version":"1.0.0"}"#);

    let set = lpm(&project)
        .args([
            "--json",
            "env",
            "set",
            "TOKEN=\u{FEFF}fixture\u{E0068}\u{E0069}",
            "TOKEN=fixture\u{202E}value\n",
            "PLAIN=fixture-only",
        ])
        .output()
        .expect("failed to run lpm env set --json");
    assert!(set.status.success(), "warnings never fail a set");
    let envelope = parse_json_stdout(&set, "env set --json");
    assert!(!envelope.to_string().contains("fixture"));
    insta::assert_json_snapshot!("env_set_json_value_warnings", envelope);
}

#[test]
fn env_import_warns_only_about_the_values_it_stored() {
    let project = TempProject::empty(r#"{"name":"env-hidden-import","version":"1.0.0"}"#);
    lpm(&project)
        .args(["env", "set", "KEPT=original"])
        .assert()
        .success();
    write_dotenv(
        &project,
        ".env",
        "KEPT=\u{200B}not-imported\nNEW=\"fixture\u{3000}value\"\nCRLF=\"line one\\r\\nline two\"\nCLEAN=fixture-only\n",
    );

    let json = lpm(&project)
        .args(["--json", "env", "import", ".env"])
        .output()
        .expect("failed to run lpm env import --json");
    assert!(
        json.status.success(),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    let envelope = parse_json_stdout(&json, "env import --json");
    assert_eq!(envelope["imported"], 3);
    assert!(!envelope.to_string().contains("fixture"));
    insta::assert_json_snapshot!("env_import_json_value_warnings", envelope);

    let human = lpm(&project)
        .args(["env", "import", ".env", "--overwrite"])
        .output()
        .expect("failed to run lpm env import");
    assert!(human.status.success());
    let stderr = strip_ansi(&String::from_utf8_lossy(&human.stderr));
    assert!(
        stderr.contains("KEPT has characters that are hard to see"),
        "{stderr}"
    );
    assert!(
        stderr.contains("\\u{200b} ZERO WIDTH SPACE at character 1"),
        "{stderr}"
    );
    assert!(
        stderr.contains("\\u{3000} IDEOGRAPHIC SPACE at character 8"),
        "{stderr}"
    );
    assert!(
        stderr.contains("\\r CARRIAGE RETURN at character 9"),
        "{stderr}"
    );
    assert!(!stderr.contains("CLEAN has"), "{stderr}");
}

#[test]
fn env_init_reports_hidden_characters_in_the_values_it_imports() {
    let project = TempProject::empty(r#"{"name":"env-hidden-init","version":"1.0.0"}"#);
    write_dotenv(
        &project,
        ".env",
        "TOKEN=fixture\u{2060}value\nPLAIN=fixture-only\n",
    );

    let out = lpm(&project)
        .args(["--json", "env", "init"])
        .output()
        .expect("failed to run lpm env init --json");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope = parse_json_stdout(&out, "env init --json");
    let action = &envelope["actions"][0];
    assert_eq!(action["action"], "imported");
    assert!(!envelope.to_string().contains("fixture"));
    insta::assert_json_snapshot!("env_init_json_value_warnings", action);
}

#[test]
fn env_check_reports_hidden_characters_as_warnings_not_failures() {
    let project = TempProject::empty(r#"{"name":"env-hidden-check","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{"envSchema":{"vars":{"API_URL":{"format":"url"},"TOKEN":{"required":true}}}}"#,
    );
    lpm(&project)
        .args([
            "env",
            "set",
            "API_URL=https://example.com",
            "TOKEN=fixture\u{200D}token",
            "EXTRA=\tfixture",
        ])
        .assert()
        .success();
    lpm(&project)
        .args(["env", "set", "--env=staging", "TOKEN=fixture-only"])
        .assert()
        .success();

    let json = lpm(&project)
        .args(["--json", "env", "check"])
        .output()
        .expect("failed to run lpm env check --json");
    assert!(
        json.status.success(),
        "hidden characters never fail a check:\n{}",
        String::from_utf8_lossy(&json.stdout)
    );
    let envelope = parse_json_stdout(&json, "env check --json");
    assert_eq!(envelope["success"], true);
    assert!(!envelope.to_string().contains("fixture"));
    insta::assert_json_snapshot!("env_check_json_value_warnings", envelope);

    let human = lpm(&project)
        .args(["env", "check", "--env=default"])
        .output()
        .expect("failed to run lpm env check");
    assert!(human.status.success());
    let stdout = strip_ansi(&String::from_utf8_lossy(&human.stdout));
    assert!(
        stdout.contains("TOKEN has characters that are hard to see"),
        "{stdout}"
    );
    assert!(
        stdout.contains("\\u{200d} ZERO WIDTH JOINER at character 8"),
        "{stdout}"
    );
    assert!(
        stdout.contains("EXTRA has characters that are hard to see"),
        "{stdout}"
    );
    assert!(
        stdout.contains("\\t CHARACTER TABULATION at the start"),
        "{stdout}"
    );
    assert!(!stdout.contains("fixture"), "{stdout}");
}

#[test]
fn env_import_keeps_characters_that_look_blank_at_the_ends_of_unquoted_values() {
    let project = TempProject::empty(r#"{"name":"env-blank-ends","version":"1.0.0"}"#);
    write_dotenv(
        &project,
        ".env",
        "\u{FEFF}FIRST=fixture-one\nTRAIL= fixture\u{A0}\t\nWIDE=\u{3000}fixture\n",
    );

    let import = lpm(&project)
        .args(["env", "import", ".env"])
        .output()
        .expect("failed to run lpm env import");
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );
    let stderr = strip_ansi(&String::from_utf8_lossy(&import.stderr));
    assert!(
        stderr.contains("imported 3 secrets"),
        "a byte order mark is no part of the first key:\n{stderr}"
    );
    assert!(
        stderr.contains("TRAIL has characters that are hard to see"),
        "{stderr}"
    );
    assert!(
        stderr.contains("\\u{a0} NO-BREAK SPACE at the end"),
        "{stderr}"
    );
    assert!(
        stderr.contains("\\u{3000} IDEOGRAPHIC SPACE at the start"),
        "{stderr}"
    );

    for (key, expected) in [
        ("FIRST", "fixture-one"),
        ("TRAIL", "fixture\u{A0}"),
        ("WIDE", "\u{3000}fixture"),
    ] {
        let get = lpm(&project)
            .args(["env", "get", key, "--reveal"])
            .output()
            .expect("failed to run lpm env get");
        assert_eq!(
            String::from_utf8_lossy(&get.stdout),
            format!("{expected}\n"),
            "{key} keeps every character but the spaces and tabs around it"
        );
    }
}

#[test]
fn env_import_refuses_a_key_that_is_not_a_valid_name_and_keeps_the_vault_readable() {
    let project = TempProject::empty(r#"{"name":"env-invalid-import-key","version":"1.0.0"}"#);
    lpm(&project)
        .args(["env", "set", "KEPT=fixture-kept"])
        .assert()
        .success();
    write_dotenv(&project, ".env", "\u{A0}PADDED=fixture\nGOOD=fixture-two\n");

    let import = lpm(&project)
        .args(["env", "import", ".env"])
        .output()
        .expect("failed to run lpm env import");
    assert!(
        !import.status.success(),
        "an invalid key refuses the import"
    );
    let stderr = strip_ansi(&String::from_utf8_lossy(&import.stderr));
    assert!(
        stderr.contains(r#""\u{a0}PADDED""#),
        "the key is named with its hidden character escaped:\n{stderr}"
    );

    let list = lpm(&project)
        .args(["--json", "env", "list"])
        .output()
        .expect("failed to run lpm env list");
    assert!(
        list.status.success(),
        "the vault stays readable:\n{}",
        String::from_utf8_lossy(&list.stderr)
    );
    let listed = parse_json_stdout(&list, "env list --json");
    assert_eq!(
        listed["values"],
        serde_json::json!({"KEPT": "••••••••"}),
        "nothing from the refused file was written"
    );
}

#[test]
fn env_init_refuses_a_key_that_is_not_a_valid_name_and_names_its_hidden_characters() {
    let project = TempProject::empty(r#"{"name":"env-invalid-init-key","version":"1.0.0"}"#);
    write_dotenv(&project, ".env", "GOOD=fixture\n\u{A0}BAD=fixture-two\n");

    let init = lpm(&project)
        .args(["env", "init"])
        .output()
        .expect("failed to run lpm env init");
    assert!(!init.status.success(), "an invalid key refuses the init");
    let stderr = strip_ansi(&String::from_utf8_lossy(&init.stderr));
    assert!(
        stderr.contains(r"rejected: \u{a0}BAD"),
        "the key's hidden character is shown as an escape:\n{stderr}"
    );
    let list = lpm(&project)
        .args(["--json", "env", "list"])
        .output()
        .expect("failed to run lpm env list");
    assert!(
        list.status.success(),
        "the vault stays readable:\n{}",
        String::from_utf8_lossy(&list.stderr)
    );
}

#[test]
fn malformed_local_env_json_in_lpm_home_emits_single_json_error() {
    let project = TempProject::empty(r#"{"name":"env-lpm-home-json","version":"1.0.0"}"#);
    let project_lpm_dir = project.path().join(".lpm");
    std::fs::create_dir_all(&project_lpm_dir).unwrap();

    let output = lpm(&project)
        .env("LPM_HOME", &project_lpm_dir)
        .args(["--json", "env", "set", "--unknown-flag"])
        .output()
        .expect("failed to run malformed local env command when LPM_HOME is project .lpm");

    assert!(
        !output.status.success(),
        "malformed local env command with LPM_HOME == project .lpm must fail"
    );
    let envelope = parse_json_stdout(&output, "malformed local env --json with LPM_HOME == .lpm");
    assert_eq!(envelope["success"], serde_json::json!(false));
    let message = envelope["error"]
        .as_str()
        .expect("JSON error envelope must contain error string");
    assert!(
        message.contains("LPM's own home"),
        "single JSON envelope must carry the project-root refusal:\n{envelope}"
    );

    // `--help` on a local subcommand must still display usage without requiring a valid project.
    let help = lpm(&project)
        .env("LPM_HOME", &project_lpm_dir)
        .args(["env", "list", "--help"])
        .output()
        .expect("failed to run lpm env list --help when LPM_HOME is project .lpm");
    assert!(
        help.status.success(),
        "lpm env list --help should succeed even when LPM_HOME is project .lpm:\n{}",
        String::from_utf8_lossy(&help.stderr)
    );
}

#[test]
fn env_override_without_a_subcommand_shows_its_subcommands() {
    let project = TempProject::empty(r#"{"name":"env-override-help","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["env", "override"])
        .output()
        .expect("run lpm env override without a subcommand");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    for subcommand in ["set", "unset", "remove", "list", "clear"] {
        assert!(
            stderr
                .lines()
                .any(|line| line.trim_start().starts_with(&format!("{subcommand} "))),
            "{subcommand} missing from:\n{stderr}"
        );
    }
}

#[test]
fn a_mistyped_env_subcommand_argument_never_repeats_url_credentials() {
    let project = TempProject::empty(r#"{"name":"env-redaction","version":"1.0.0"}"#);

    for (typo, secrets) in [
        (
            "--https://lpm-test-user:lpm-test-secret@example.invalid/",
            &["lpm-test-user", "lpm-test-secret"][..],
        ),
        (
            "--https://lpm-test-user:lpm-test-sec'ret-tail@example.invalid/",
            &["lpm-test-user", "lpm-test-sec", "ret-tail"][..],
        ),
    ] {
        for json in [false, true] {
            let mut command = lpm(&project);
            if json {
                command.arg("--json");
            }
            let output = command
                .args(["env", "list", typo])
                .output()
                .expect("run lpm env list with a mistyped registry URL");

            assert_eq!(output.status.code(), Some(2), "json={json}");
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            for secret in secrets {
                assert!(
                    !combined.contains(secret),
                    "json={json}: the parser error must not repeat {secret}:\n{combined}"
                );
            }
        }
    }
}

#[test]
fn env_set_rejects_pool_size_below_min_without_changing_value_or_history_and_accepts_valid_value() {
    let project = TempProject::empty(r#"{"name":"env-write-validation","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "DB_POOL_MAX_CONNECTIONS": { "format": "integer", "min": 1 },
                    "UNRELATED_REQUIRED": { "required": true }
                }
            }
        }"#,
    );

    // Unrelated missing required key does not block incremental writes.
    lpm(&project)
        .args(["env", "set", "DB_POOL_MAX_CONNECTIONS=6"])
        .assert()
        .success();

    let history_before = parse_json_stdout(
        &lpm(&project)
            .args(["--json", "env", "history"])
            .output()
            .expect("history before"),
        "history before",
    );
    let count_before = history_before["entries"].as_array().expect("entries").len();
    assert_eq!(count_before, 1);

    // Invalid value 0 fails with structured value-free diagnostics.
    let rejected = lpm(&project)
        .args(["--json", "env", "set", "DB_POOL_MAX_CONNECTIONS=0"])
        .output()
        .expect("rejected env set");
    assert!(!rejected.status.success());
    let envelope = parse_json_stdout(&rejected, "rejected env set --json");
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["error_code"], "env.write_validation_failed");
    assert_eq!(envelope["env"], "default");
    assert_eq!(envelope["personal_override"], false);
    assert_eq!(envelope["problems"][0]["key"], "DB_POOL_MAX_CONNECTIONS");
    assert_eq!(envelope["problems"][0]["code"], "env.constraint");
    assert_eq!(envelope["problems"][0]["constraint"], "min");
    insta::assert_json_snapshot!("env_set_write_validation_rejected", envelope);

    // Stored value remains 6 and no history entry was created.
    let current = lpm(&project)
        .args(["env", "get", "DB_POOL_MAX_CONNECTIONS", "--reveal"])
        .output()
        .expect("get after rejection");
    assert!(current.status.success());
    assert_eq!(String::from_utf8_lossy(&current.stdout).trim(), "6");

    let history_after_reject = parse_json_stdout(
        &lpm(&project)
            .args(["--json", "env", "history"])
            .output()
            .expect("history after rejection"),
        "history after rejection",
    );
    assert_eq!(
        history_after_reject["entries"]
            .as_array()
            .expect("entries")
            .len(),
        count_before
    );

    // Valid value 9 succeeds.
    lpm(&project)
        .args(["env", "set", "DB_POOL_MAX_CONNECTIONS=9"])
        .assert()
        .success();
    let updated = lpm(&project)
        .args(["env", "get", "DB_POOL_MAX_CONNECTIONS", "--reveal"])
        .output()
        .expect("get after valid set");
    assert!(updated.status.success());
    assert_eq!(String::from_utf8_lossy(&updated.stdout).trim(), "9");
}

#[test]
fn env_set_batch_with_one_invalid_value_commits_neither_key_nor_vault_id() {
    let project = TempProject::empty(r#"{"name":"env-batch-atomic","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "DB_POOL_MAX_CONNECTIONS": { "format": "integer", "min": 1 },
                    "APP_NAME": {}
                }
            }
        }"#,
    );

    let out = lpm(&project)
        .args([
            "--json",
            "env",
            "set",
            "APP_NAME=demo",
            "DB_POOL_MAX_CONNECTIONS=0",
        ])
        .output()
        .expect("atomic batch reject");
    assert!(!out.status.success());
    let envelope = parse_json_stdout(&out, "atomic batch reject");
    assert_eq!(envelope["error_code"], "env.write_validation_failed");

    // Brand-new project must not even have a vault ID written to lpm.json on rejection.
    let lpm_json = std::fs::read_to_string(project.path().join("lpm.json")).expect("read lpm.json");
    assert!(
        !lpm_json.contains("\"vault\""),
        "rejected write must not mutate lpm.json with a vault id: {lpm_json}"
    );
}

#[test]
fn env_set_resolves_alias_inherited_schema_and_never_echoes_hidden_canary() {
    let project = TempProject::empty(r#"{"name":"env-alias-extends","version":"1.0.0"}"#);
    project.write_file(
        "base.schema.json",
        r#"{
            "vars": {
                "API_ENDPOINT": { "format": "url" },
                "ENABLE_CACHE": { "format": "boolean" },
                "CACHE_URL": { "requiredWhen": { "variable": "ENABLE_CACHE", "equals": "true" } }
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "env": { "prod": ".env.production" },
            "envSchema": {
                "extends": ["./base.schema.json"]
            }
        }"#,
    );

    let canary = "CANARY_SECRET_NOT_A_URL_987654321";
    for json in [false, true] {
        let mut cmd = lpm(&project);
        if json {
            cmd.arg("--json");
        }
        let out = cmd
            .args([
                "env",
                "set",
                "--env=prod",
                &format!("API_ENDPOINT={canary}"),
            ])
            .output()
            .expect("rejected url set");
        assert!(!out.status.success(), "json={json}");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(canary),
            "json={json}: error must never repeat submitted value:\n{combined}"
        );
        if json {
            let envelope = parse_json_stdout(&out, "alias error json");
            assert_eq!(envelope["env"], "production");
            assert_eq!(envelope["problems"][0]["code"], "env.invalid_format");
            assert_eq!(envelope["problems"][0]["format"], "url");
        }
    }

    // Enabling a requiredWhen dependency without providing CACHE_URL is blocked.
    let req_when = lpm(&project)
        .args(["--json", "env", "set", "--env=prod", "ENABLE_CACHE=true"])
        .output()
        .expect("requiredWhen rejection");
    assert!(!req_when.status.success());
    let envelope = parse_json_stdout(&req_when, "requiredWhen rejection");
    assert_eq!(envelope["error_code"], "env.write_validation_failed");
    assert_eq!(envelope["problems"][0]["key"], "CACHE_URL");
    assert_eq!(envelope["problems"][0]["code"], "env.required");
}

#[test]
fn env_import_rejects_invalid_values_atomically_and_respects_overwrite_flag() {
    let project = TempProject::empty(r#"{"name":"env-import-validation","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "DB_POOL_MAX_CONNECTIONS": { "format": "integer", "min": 1 },
                    "GOOD_KEY": {}
                }
            }
        }"#,
    );
    write_dotenv(
        &project,
        ".env.bad",
        "GOOD_KEY=ok\nDB_POOL_MAX_CONNECTIONS=0\n",
    );

    let rejected = lpm(&project)
        .args(["--json", "env", "import", ".env.bad"])
        .output()
        .expect("rejected import");
    assert!(!rejected.status.success());
    let envelope = parse_json_stdout(&rejected, "rejected import");
    assert_eq!(envelope["error_code"], "env.write_validation_failed");
    assert_eq!(envelope["problems"][0]["key"], "DB_POOL_MAX_CONNECTIONS");

    // Seed valid pool size 6; importing .env.bad without --overwrite skips the
    // existing key and writes only GOOD_KEY.
    lpm(&project)
        .args(["env", "set", "DB_POOL_MAX_CONNECTIONS=6"])
        .assert()
        .success();
    lpm(&project)
        .args(["env", "import", ".env.bad"])
        .assert()
        .success();

    // Importing with --overwrite tries to replace 6 with 0 and is rejected.
    let overwrite_rejected = lpm(&project)
        .args(["--json", "env", "import", ".env.bad", "--overwrite"])
        .output()
        .expect("rejected overwrite import");
    assert!(!overwrite_rejected.status.success());
    let current = lpm(&project)
        .args(["env", "get", "DB_POOL_MAX_CONNECTIONS", "--reveal"])
        .output()
        .expect("get after overwrite reject");
    assert_eq!(String::from_utf8_lossy(&current.stdout).trim(), "6");
}

#[test]
fn env_override_set_enforces_schema_without_echoing_value() {
    let project = TempProject::empty(r#"{"name":"env-override-validation","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "DB_POOL_MAX_CONNECTIONS": { "format": "integer", "min": 1 }
                }
            }
        }"#,
    );
    lpm(&project)
        .args(["env", "set", "DB_POOL_MAX_CONNECTIONS=6"])
        .assert()
        .success();

    let rejected = lpm(&project)
        .args([
            "--json",
            "env",
            "override",
            "set",
            "DB_POOL_MAX_CONNECTIONS=0",
        ])
        .output()
        .expect("rejected override set");
    assert!(!rejected.status.success());
    let envelope = parse_json_stdout(&rejected, "rejected override set");
    assert_eq!(envelope["error_code"], "env.write_validation_failed");
    assert_eq!(envelope["personal_override"], true);
    assert_eq!(envelope["problems"][0]["key"], "DB_POOL_MAX_CONNECTIONS");
    assert_eq!(envelope["problems"][0]["personal_override"], true);
    insta::assert_json_snapshot!("env_override_set_write_validation_rejected", envelope);

    // Valid override succeeds.
    lpm(&project)
        .args(["env", "override", "set", "DB_POOL_MAX_CONNECTIONS=4"])
        .assert()
        .success();
}

#[test]
fn env_set_first_write_to_empty_named_env_warns_about_dropped_default_fallback_keys() {
    let project = TempProject::empty(r#"{"name":"env-fallback-warning","version":"1.0.0"}"#);
    lpm(&project)
        .args(["env", "set", "ALPHA=1", "BETA=2"])
        .assert()
        .success();

    let first_json = lpm(&project)
        .args(["--json", "env", "set", "--env=staging", "GAMMA=3"])
        .output()
        .expect("first named env set json");
    assert!(first_json.status.success());
    let envelope = parse_json_stdout(&first_json, "first named env set json");
    assert_eq!(
        envelope["fallback_dropped_keys"],
        serde_json::json!(["ALPHA", "BETA"])
    );

    // Second write into the now-non-empty staging env does not repeat the warning.
    let second_json = lpm(&project)
        .args(["--json", "env", "set", "--env=staging", "DELTA=4"])
        .output()
        .expect("second named env set json");
    assert!(second_json.status.success());
    let second_env = parse_json_stdout(&second_json, "second named env set json");
    assert!(second_env.get("fallback_dropped_keys").is_none());

    // Human mode prints the warning on first write to another empty named env.
    let first_human = lpm(&project)
        .args(["env", "set", "--env=preview", "GAMMA=3"])
        .output()
        .expect("first named env set human");
    assert!(first_human.status.success());
    let stderr = strip_ansi(&String::from_utf8_lossy(&first_human.stderr));
    assert!(
        stderr.contains("no longer inherits 2 keys from default (ALPHA, BETA)"),
        "expected fallback break warning in stderr:\n{stderr}"
    );
}

#[test]
fn workspace_env_contract_composes_transitively_and_enforces_at_check_and_run() {
    let project = TempProject::empty(
        r#"{
            "name": "env-contract-ws",
            "private": true,
            "workspaces": ["apps/*", "packages/*"]
        }"#,
    );
    project.write_file(
        "packages/db/package.json",
        r#"{"name": "@acme/db", "version": "1.0.0"}"#,
    );
    project.write_file(
        "packages/db/lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "DATABASE_URL": {
                        "required": true,
                        "format": "url",
                        "protocols": ["postgres", "postgresql"],
                        "secret": true
                    }
                }
            }
        }"#,
    );
    // Dependency's own .env must never leak into consuming apps.
    project.write_file(
        "packages/db/.env",
        "DATABASE_URL=postgres://leaked@localhost/db\n",
    );

    project.write_file(
        "packages/auth/package.json",
        r#"{
            "name": "@acme/auth",
            "version": "1.0.0",
            "dependencies": { "@acme/db": "workspace:*" }
        }"#,
    );
    project.write_file(
        "packages/auth/lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "JWT_SECRET": {
                        "required": true,
                        "secret": true,
                        "minLength": 16
                    }
                }
            }
        }"#,
    );

    project.write_file(
        "apps/web/package.json",
        r#"{
            "name": "@acme/web",
            "version": "1.0.0",
            "dependencies": { "@acme/auth": "workspace:*" },
            "scripts": {
                "start": "node -e \"console.log(process.env.DATABASE_URL ? 'ok' : 'missing')\""
            }
        }"#,
    );
    // External node_modules package must never inject envSchema rules.
    project.write_file(
        "apps/web/node_modules/untrusted-pkg/package.json",
        r#"{"name": "untrusted-pkg", "version": "1.0.0"}"#,
    );
    project.write_file(
        "apps/web/node_modules/untrusted-pkg/lpm.json",
        r#"{"envSchema":{"vars":{"EVIL_REQUIRED_VAR":{"required":true}}}}"#,
    );

    let web_dir = project.path().join("apps/web");

    // 1) `lpm env schema --json` succeeds in apps/web even without a local lpm.json.
    let schema_out = lpm(&project)
        .current_dir(&web_dir)
        .args(["env", "schema", "--json"])
        .output()
        .expect("run env schema");
    assert!(
        schema_out.status.success(),
        "env schema failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&schema_out.stdout),
        String::from_utf8_lossy(&schema_out.stderr),
    );
    let schema_env = parse_json_stdout(&schema_out, "workspace env schema");
    assert_eq!(schema_env["variables"], 2);
    assert_eq!(
        schema_env["workspaceDependencies"],
        serde_json::json!(["@acme/auth", "@acme/db"])
    );
    insta::assert_json_snapshot!(
        "workspace_env_contract_schema",
        schema_env,
        { ".fingerprint" => "[fingerprint]" }
    );

    // 2) `lpm env check --json` fails without apps/web/.env (dependency .env must NOT satisfy it).
    let check_fail = lpm(&project)
        .current_dir(&web_dir)
        .args(["env", "check", "--json"])
        .output()
        .expect("run env check missing");
    assert!(!check_fail.status.success());
    let check_fail_env = parse_json_stdout(&check_fail, "workspace env check fail");
    assert_eq!(check_fail_env["success"], false);
    assert_eq!(
        check_fail_env["workspaceDependencies"],
        serde_json::json!(["@acme/auth", "@acme/db"])
    );
    let errors = check_fail_env["environments"][0]["errors"]
        .as_array()
        .unwrap();
    assert_eq!(
        errors.len(),
        2,
        "expected DATABASE_URL and JWT_SECRET errors: {check_fail_env}"
    );
    let db_err = errors
        .iter()
        .find(|e| e["key"] == "DATABASE_URL")
        .expect("DATABASE_URL error");
    assert_eq!(db_err["declaredBy"], serde_json::json!(["@acme/db"]));
    let jwt_err = errors
        .iter()
        .find(|e| e["key"] == "JWT_SECRET")
        .expect("JWT_SECRET error");
    assert_eq!(jwt_err["declaredBy"], serde_json::json!(["@acme/auth"]));

    // 3) `lpm run start` fails before executing when dependency env vars are missing.
    let run_fail = lpm(&project)
        .current_dir(&web_dir)
        .args(["run", "start"])
        .output()
        .expect("run start missing env");
    assert!(!run_fail.status.success());

    // 4) Providing valid values in apps/web/.env makes both `lpm env check` and `lpm run start` pass.
    project.write_file(
        "apps/web/.env",
        "DATABASE_URL=postgres://user:pass@localhost:5432/app\nJWT_SECRET=super-secret-signing-key-value\n",
    );
    let check_ok = lpm(&project)
        .current_dir(&web_dir)
        .args(["env", "check", "--json"])
        .output()
        .expect("run env check ok");
    assert!(
        check_ok.status.success(),
        "env check should pass:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check_ok.stdout),
        String::from_utf8_lossy(&check_ok.stderr),
    );
    let run_ok = lpm(&project)
        .current_dir(&web_dir)
        .args(["run", "start"])
        .output()
        .expect("run start ok");
    assert!(
        run_ok.status.success(),
        "lpm run start should pass:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_ok.stdout),
        String::from_utf8_lossy(&run_ok.stderr),
    );
}

#[test]
fn workspace_env_contract_rejects_consumer_weakening_dependency_secret() {
    let project = TempProject::empty(
        r#"{
            "name": "env-contract-conflict-ws",
            "private": true,
            "workspaces": ["apps/*", "packages/*"]
        }"#,
    );
    project.write_file(
        "packages/auth/package.json",
        r#"{"name": "@acme/auth", "version": "1.0.0"}"#,
    );
    project.write_file(
        "packages/auth/lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "JWT_SECRET": { "required": true, "secret": true }
                }
            }
        }"#,
    );
    project.write_file(
        "apps/web/package.json",
        r#"{
            "name": "@acme/web",
            "version": "1.0.0",
            "dependencies": { "@acme/auth": "workspace:*" }
        }"#,
    );
    // Consumer attempts to attach a literal default to a dependency secret.
    project.write_file(
        "apps/web/lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "JWT_SECRET": { "default": "insecure-local-default" }
                }
            }
        }"#,
    );

    let web_dir = project.path().join("apps/web");
    let out = lpm(&project)
        .current_dir(&web_dir)
        .args(["env", "schema", "--json"])
        .output()
        .expect("run env schema conflict");
    assert!(!out.status.success());
    let env = parse_json_stdout(&out, "workspace env contract conflict");
    assert_eq!(env["success"], false);
    assert_eq!(env["diagnostics"][0]["code"], "env.contract_conflict");
    assert_eq!(env["diagnostics"][0]["key"], "JWT_SECRET");
    assert_eq!(
        env["diagnostics"][0]["packages"],
        serde_json::json!(["@acme/auth", "@acme/web"])
    );
    insta::assert_json_snapshot!("workspace_env_contract_conflict", env);
}

#[test]
fn workspace_env_contract_fingerprint_is_deterministic_and_masks_dependency_secrets_in_env_print() {
    let project = TempProject::empty(
        r#"{
            "name": "env-contract-security-ws",
            "private": true,
            "workspaces": ["apps/*", "packages/*"],
            "dependencies": { "@acme/auth": "workspace:*" },
            "scripts": { "check-root": "node -e 'console.log(Boolean(process.env.JWT_SECRET))'" }
        }"#,
    );
    project.write_file(
        "packages/auth/package.json",
        r#"{"name": "@acme/auth", "version": "1.0.0"}"#,
    );
    project.write_file(
        "packages/auth/lpm.json",
        r#"{
            "envSchema": {
                "clientPrefixes": ["APP_"],
                "vars": {
                    "JWT_SECRET": { "required": true, "secret": true },
                    "APP_NAME": { "client": true, "default": "acme" }
                }
            }
        }"#,
    );
    project.write_file(
        "apps/web/package.json",
        r#"{
            "name": "@acme/web",
            "version": "1.0.0",
            "dependencies": { "@acme/auth": "workspace:*" }
        }"#,
    );
    project.write_file(
        "apps/web/.env",
        "JWT_SECRET=super-secret-jwt-value\nAPP_INTERNAL_PIN=4711\n",
    );

    let web_dir = project.path().join("apps/web");

    // 1) Fingerprint must be deterministic across repeated `env schema --json` calls.
    let fp1 = parse_json_stdout(
        &lpm(&project)
            .current_dir(&web_dir)
            .args(["env", "schema", "--json"])
            .output()
            .unwrap(),
        "schema 1",
    )["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let fp2 = parse_json_stdout(
        &lpm(&project)
            .current_dir(&web_dir)
            .args(["env", "schema", "--json"])
            .output()
            .unwrap(),
        "schema 2",
    )["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        fp1, fp2,
        "composed schema fingerprint must be deterministic"
    );

    // 2) `env print --format github-actions` must emit `::add-mask::` for dependency secrets.
    let gh_print = lpm(&project)
        .current_dir(&web_dir)
        .args(["env", "print", "--format", "github-actions"])
        .output()
        .unwrap();
    assert!(
        gh_print.status.success(),
        "env print failed: {}",
        String::from_utf8_lossy(&gh_print.stderr)
    );
    let gh_stdout = String::from_utf8_lossy(&gh_print.stdout);
    assert!(
        gh_stdout.contains("::add-mask::super-secret-jwt-value"),
        "dependency secret must be masked in github-actions output: {gh_stdout}"
    );

    // 3) Dependency `clientPrefixes` must not unhide undeclared consumer vars in `env inspect`.
    let inspect_pin = lpm(&project)
        .current_dir(&web_dir)
        .args(["env", "inspect", "APP_INTERNAL_PIN", "--json"])
        .output()
        .unwrap();
    assert!(inspect_pin.status.success());
    let pin_json = parse_json_stdout(&inspect_pin, "inspect pin");
    assert_eq!(pin_json["visibility"], "hidden");

    // 4) Workspace root `lpm run` enforces its dependency's envSchema.
    let root_fail = lpm(&project).args(["run", "check-root"]).output().unwrap();
    assert!(
        !root_fail.status.success(),
        "workspace root run must fail when dependency-required JWT_SECRET is missing"
    );
    project.write_file(".env", "JWT_SECRET=root-secret-value\n");
    let root_ok = lpm(&project).args(["run", "check-root"]).output().unwrap();
    assert!(
        root_ok.status.success(),
        "workspace root run should pass once JWT_SECRET is provided: {}",
        String::from_utf8_lossy(&root_ok.stderr)
    );
}

#[test]
fn workspace_env_contract_generate_succeeds_with_schema_less_consumer_lpm_json() {
    let project = TempProject::empty(
        r#"{"name":"ws-root","private":true,"workspaces":["apps/*","packages/*"]}"#,
    );
    project.write_file(
        "packages/db/package.json",
        r#"{"name":"@acme/db","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/db/lpm.json",
        r#"{"envSchema":{"vars":{"DATABASE_URL":{"required":true,"format":"url"}}}}"#,
    );
    project.write_file(
        "apps/web/package.json",
        r#"{"name":"@acme/web","version":"1.0.0","dependencies":{"@acme/db":"workspace:*"}}"#,
    );
    // Consumer has a valid local lpm.json without an envSchema block.
    project.write_file("apps/web/lpm.json", r#"{"tasks":{"dev":{"cache":false}}}"#);

    let web_dir = project.path().join("apps/web");
    let generated = lpm(&project)
        .current_dir(&web_dir)
        .args(["env", "generate", "--json"])
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "env generate must succeed with schema-less consumer lpm.json: stdout={} stderr={}",
        String::from_utf8_lossy(&generated.stdout),
        String::from_utf8_lossy(&generated.stderr),
    );
    let check = lpm(&project)
        .current_dir(&web_dir)
        .args(["env", "generate", "--check", "--json"])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "env generate --check must succeed immediately after generate: stdout={} stderr={}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr),
    );
}

#[test]
fn strict_closure_narrows_vault_injection_to_composed_workspace_env_contract() {
    let project = TempProject::empty(
        r#"{
            "name": "strict-closure-ws",
            "private": true,
            "workspaces": ["apps/*", "packages/*"]
        }"#,
    );
    project.write_file(
        "packages/db/package.json",
        r#"{"name": "@acme/db", "version": "1.0.0"}"#,
    );
    project.write_file(
        "packages/db/lpm.json",
        r#"{
            "envSchema": {
                "strictClosure": true,
                "vars": {
                    "DATABASE_URL": { "required": true, "format": "url", "secret": true }
                }
            }
        }"#,
    );
    project.write_file(
        "apps/web/package.json",
        r#"{
            "name": "@acme/web",
            "version": "1.0.0",
            "dependencies": { "@acme/db": "workspace:*" },
            "scripts": {
                "dump": "node -e \"console.log(JSON.stringify({ db: Boolean(process.env.DATABASE_URL), admin: process.env.UNRELATED_ADMIN_SECRET ?? null }))\""
            }
        }"#,
    );

    let web_dir = project.path().join("apps/web");

    // Store both DATABASE_URL and an unrelated Vault secret in apps/web's vault.
    lpm(&project)
        .current_dir(&web_dir)
        .args([
            "env",
            "set",
            "DATABASE_URL=postgres://user:pass@localhost:5432/web",
            "UNRELATED_ADMIN_SECRET=super-sensitive-admin-secret",
        ])
        .assert()
        .success();

    // Because @acme/db sets strictClosure: true, apps/web inherits strictClosure
    // monotonically: DATABASE_URL is injected, while UNRELATED_ADMIN_SECRET is stripped.
    let run_out = lpm(&project)
        .current_dir(&web_dir)
        .args(["run", "dump"])
        .output()
        .expect("run dump under strictClosure");
    assert!(
        run_out.status.success(),
        "lpm run dump failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr),
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let parsed: serde_json::Value = stdout
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str(line.trim()).ok())
        .unwrap_or_else(|| panic!("expected JSON dump line in stdout:\n{stdout}"));
    assert_eq!(
        parsed["db"], true,
        "declared dependency secret must be injected"
    );
    assert_eq!(
        parsed["admin"],
        serde_json::Value::Null,
        "undeclared Vault secret must be stripped under strictClosure"
    );

    // Direct file execution (`lpm ./dump.js`) also enforces inherited strictClosure
    // and strips inherited parent-shell copies of undeclared Vault keys.
    project.write_file(
        "apps/web/dump.js",
        r#"console.log(JSON.stringify({ db: Boolean(process.env.DATABASE_URL), admin: process.env.UNRELATED_ADMIN_SECRET ?? null }));"#,
    );
    let exec_out = lpm(&project)
        .current_dir(&web_dir)
        .env("UNRELATED_ADMIN_SECRET", "leaked-from-parent-shell")
        .args(["./dump.js"])
        .output()
        .expect("exec dump.js under strictClosure");
    assert!(
        exec_out.status.success(),
        "lpm ./dump.js failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&exec_out.stdout),
        String::from_utf8_lossy(&exec_out.stderr),
    );
    let exec_stdout = String::from_utf8_lossy(&exec_out.stdout);
    let exec_parsed: serde_json::Value = exec_stdout
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str(line.trim()).ok())
        .unwrap_or_else(|| panic!("expected JSON dump line in exec stdout:\n{exec_stdout}"));
    assert_eq!(exec_parsed["db"], true);
    assert_eq!(exec_parsed["admin"], serde_json::Value::Null);

    // `lpm env schema --json` surfaces `strictClosure: true`, and `lpm env inspect`
    // exposes the effective allowlist when strictClosure filters a Vault key.
    let schema_json = parse_json_stdout(
        &lpm(&project)
            .current_dir(&web_dir)
            .args(["env", "schema", "--json"])
            .output()
            .unwrap(),
        "strict closure schema",
    );
    assert_eq!(schema_json["strictClosure"], true);

    let inspect_json = parse_json_stdout(
        &lpm(&project)
            .current_dir(&web_dir)
            .args(["env", "inspect", "UNRELATED_ADMIN_SECRET", "--json"])
            .output()
            .unwrap(),
        "strict closure inspect",
    );
    assert_eq!(
        inspect_json["vault_env_allowlist"],
        serde_json::json!(["DATABASE_URL"])
    );
    assert_eq!(inspect_json["vault_env_filter_source"], "strict_closure");

    let inspect_text = lpm(&project)
        .current_dir(&web_dir)
        .args(["env", "inspect", "UNRELATED_ADMIN_SECRET"])
        .output()
        .unwrap();
    assert!(inspect_text.status.success());
    let inspect_stdout = String::from_utf8_lossy(&inspect_text.stdout);
    assert!(
        inspect_stdout.contains("envSchema.strictClosure")
            && inspect_stdout.contains("Strict closure:"),
        "text inspect must attribute strictClosure rather than tasks.<name>.vaultEnv:\n{inspect_stdout}"
    );

    // Empty `vars: {}` with `strictClosure: true` must be accepted by `env check`.
    let empty_closure_dir = project.path().join("apps/empty-closure");
    std::fs::create_dir_all(&empty_closure_dir).unwrap();
    std::fs::write(
        empty_closure_dir.join("package.json"),
        r#"{"name":"@acme/empty-closure","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        empty_closure_dir.join("lpm.json"),
        r#"{"envSchema":{"strictClosure":true,"vars":{}}}"#,
    )
    .unwrap();
    let empty_check = lpm(&project)
        .current_dir(&empty_closure_dir)
        .args(["env", "check", "--json"])
        .output()
        .unwrap();
    assert!(
        empty_check.status.success(),
        "strictClosure with empty vars must pass env check: {}",
        String::from_utf8_lossy(&empty_check.stderr)
    );
}

#[test]
fn env_diff_compares_dotenv_files_and_rejects_unknown_environment_names() {
    let project = TempProject::empty(r#"{"name":"env-diff-dotenv","version":"1.0.0"}"#);
    project.write_file(".env", "API_URL=https://dev.example\nSHARED=same\n");
    project.write_file(
        ".env.staging",
        "API_URL=https://staging.example\nSHARED=same\nEXTRA=1\n",
    );

    let diff = lpm(&project)
        .args(["env", "diff", "default", "staging", "--json"])
        .output()
        .expect("run lpm env diff default staging --json");
    assert!(
        diff.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let json = parse_json_stdout(&diff, "env diff dotenv");
    assert_eq!(json["success"], true);
    assert_eq!(json["changed"], serde_json::json!(["API_URL"]));
    assert_eq!(json["removed"], serde_json::json!(["EXTRA"]));
    assert_eq!(json["unchanged"], 1);

    let typo = lpm(&project)
        .args(["env", "diff", "default", "stagng", "--json"])
        .output()
        .expect("run lpm env diff with typo");
    assert!(!typo.status.success());
    let err = parse_json_stdout(&typo, "env diff typo");
    assert_eq!(err["error_code"], "env_not_found");
    assert_eq!(err["did_you_mean"], "staging");

    // Typed diff argument is preserved as `requested` even when resolved through an alias mapping.
    let alias_missing =
        TempProject::empty(r#"{"name":"env-diff-alias-requested","version":"1.0.0"}"#);
    alias_missing.write_file("lpm.json", r#"{"env":{"migrate":".env.staging"}}"#);
    alias_missing.write_file(".env.production", "API_URL=https://prod.example\n");
    let alias_out = lpm(&alias_missing)
        .args(["env", "diff", "staging", "production", "--json"])
        .output()
        .expect("run lpm env diff staging production with missing env.migrate target");
    assert!(!alias_out.status.success());
    let alias_err = parse_json_stdout(&alias_out, "env diff typed requested");
    assert_eq!(alias_err["error_code"], "env_not_found");
    assert_eq!(alias_err["requested"], "staging");
    assert_eq!(alias_err["config_key"], "env.migrate");
    assert_eq!(alias_err["missing_file"], ".env.staging");
}

#[test]
fn env_import_warns_with_line_numbers_for_unreadable_lines_and_redacts_colon_values() {
    let project = TempProject::empty(r#"{"name":"env-import-diagnostics","version":"1.0.0"}"#);
    project.write_file(
        "mixed.env",
        "A=1\nDB_HOST: localhost\n# comment\nSMTP_PASS: hunter\n",
    );

    let imported = lpm(&project)
        .args(["env", "import", "mixed.env", "--json"])
        .output()
        .expect("import mixed.env");
    assert!(
        imported.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let json = parse_json_stdout(&imported, "env import diagnostics");
    assert_eq!(json["imported"], 1);
    let warnings = json["warnings"].as_array().expect("warnings array");
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().is_some_and(|s| s.contains("line 2"))),
        "warnings should mention line 2: {json}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().is_some_and(|s| s.contains("line 4"))),
        "warnings should mention line 4: {json}"
    );

    project.write_file(
        "colon_secret.env",
        "DATABASE_URL: postgres://admin:SECRET_MARKER_77@db.example/app?sslmode=require\n",
    );
    let colon_import = lpm(&project)
        .args(["env", "import", "colon_secret.env", "--json"])
        .output()
        .expect("import colon_secret.env");
    assert!(!colon_import.status.success());
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&colon_import.stdout),
        String::from_utf8_lossy(&colon_import.stderr)
    );
    assert!(
        !combined.contains("SECRET_MARKER_77"),
        "password must never appear in error output:\n{combined}"
    );
    assert!(
        !combined.contains("db.example"),
        "URL host must never appear in error output:\n{combined}"
    );
}

#[test]
fn env_print_preserves_double_quoted_backslashes_and_backslash_t() {
    let project = TempProject::empty(r#"{"name":"env-dotenv-backslashes","version":"1.0.0"}"#);
    project.write_file(
        ".env",
        "DIR=\"C:\\tools\\app\"\nPW=\"ab\\tcd9\"\nRX=\"^\\\\d+$\"\n",
    );

    let printed = lpm(&project)
        .args(["env", "print", "--format=json"])
        .output()
        .expect("lpm env print --format=json");
    assert!(
        printed.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&printed.stderr)
    );
    let json = parse_json_stdout(&printed, "dotenv backslash parity");
    assert_eq!(json["DIR"], r"C:\tools\app");
    assert_eq!(json["PW"], r"ab\tcd9");
    assert_eq!(json["RX"], r"^\\d+$");
}

#[test]
fn env_diff_ignores_shell_exports_and_redacts_invalid_variable_names() {
    let project = TempProject::empty(r#"{"name":"env-diff-shell-and-redact","version":"1.0.0"}"#);
    project.write_file(".env", "API_URL=https://dev.example\n");
    project.write_file(".env.staging", "API_URL=https://staging.example\n");

    let diff = lpm(&project)
        .env("API_URL", "https://exported-in-shell.example")
        .args(["env", "diff", "default", "staging", "--json"])
        .output()
        .expect("run env diff with exported API_URL in shell");
    assert!(
        diff.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&diff.stderr)
    );
    let json = parse_json_stdout(&diff, "shell-independent env diff");
    assert_eq!(
        json["changed"],
        serde_json::json!(["API_URL"]),
        "shell-exported API_URL must not hide dotenv differences: {json}"
    );

    let malformed = TempProject::empty(r#"{"name":"env-diff-redacted-error","version":"1.0.0"}"#);
    malformed.write_file(
        ".env",
        "DATABASE_URL: postgres://admin:DIFF_SECRET_88@db.example/app?sslmode=require\n",
    );
    malformed.write_file(".env.staging", "API_URL=https://staging.example\n");
    for extra in [vec![], vec!["--json"]] {
        let out = lpm(&malformed)
            .args(["env", "diff", "default", "staging"])
            .args(&extra)
            .output()
            .expect("run env diff on malformed colon URL");
        assert!(!out.status.success());
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains("DIFF_SECRET_88"),
            "password must never appear in env diff output:\n{combined}"
        );
        assert!(
            !combined.contains("db.example"),
            "URL host must never appear in env diff output:\n{combined}"
        );
    }

    // Malformed key matching a denied prefix (e.g. GIT_CONFIG_VALUE_0) must be rejected
    // before dangerous-var warnings or process-value checks can emit credentials.
    let denied_malformed =
        TempProject::empty(r#"{"name":"env-diff-denied-prefix-redact","version":"1.0.0"}"#);
    denied_malformed.write_file(
        ".env",
        "GIT_CONFIG_VALUE_0: https://user:TOP_SECRET_GIT_PASS@git.internal/org/repo?ref=main\n",
    );
    denied_malformed.write_file(".env.staging", "API_URL=https://staging.example\n");
    for extra in [vec![], vec!["--json"]] {
        let out = lpm(&denied_malformed)
            .args(["env", "diff", "default", "staging"])
            .args(&extra)
            .output()
            .expect("run env diff on malformed denied-prefix URL");
        assert!(!out.status.success());
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains("TOP_SECRET_GIT_PASS"),
            "password must never appear in warnings or error output:\n{combined}"
        );
        assert!(
            !combined.contains("git.internal"),
            "host must never appear in warnings or error output:\n{combined}"
        );
    }
}

#[test]
fn env_init_and_copy_refuse_schema_invalid_values_without_writing() {
    // Part 1: `env init --force` refuses schema-invalid port value and preserves existing valid store.
    let init_project = TempProject::empty(r#"{"name":"env-init-validate","version":"1.0.0"}"#);
    init_project.write_file(
        "lpm.json",
        r#"{
  "envSchema": {
    "vars": {
      "APP_PORT": { "format": "port" }
    }
  }
}"#,
    );
    let set_ok = lpm(&init_project)
        .args(["env", "set", "APP_PORT=5000", "--json"])
        .output()
        .unwrap();
    assert!(
        set_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&set_ok.stderr)
    );
    init_project.write_file(".env", "APP_PORT=wrong\n");

    let init_fail = lpm(&init_project)
        .args(["env", "init", "--force", "--json"])
        .output()
        .unwrap();
    assert!(
        !init_fail.status.success(),
        "env init --force must reject schema-invalid port\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init_fail.stdout),
        String::from_utf8_lossy(&init_fail.stderr),
    );
    let init_json = parse_json_stdout(&init_fail, "env init --force --json");
    assert_eq!(
        init_json["error_code"], "env.write_validation_failed",
        "{init_json:#}"
    );
    let get_after = lpm(&init_project)
        .args(["env", "get", "APP_PORT", "--reveal", "--json"])
        .output()
        .unwrap();
    assert!(get_after.status.success());
    let get_json = parse_json_stdout(&get_after, "env get APP_PORT");
    assert_eq!(get_json["value"], "5000", "{get_json:#}");

    // Part 2: `env copy` refuses merges that violate an `exactlyOne` group without mutating target.
    let copy_project = TempProject::empty(r#"{"name":"env-copy-validate","version":"1.0.0"}"#);
    copy_project.write_file(
        "lpm.json",
        r#"{
  "environments": {
    "red": {},
    "green": {}
  },
  "envSchema": {
    "vars": {
      "RED": {},
      "GREEN": {}
    },
    "groups": {
      "color": { "mode": "exactlyOne", "vars": ["RED", "GREEN"] }
    }
  }
}"#,
    );
    assert!(
        lpm(&copy_project)
            .args(["env", "set", "RED=on", "--env", "red"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        lpm(&copy_project)
            .args(["env", "set", "GREEN=on", "--env", "green"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let copy_fail = lpm(&copy_project)
        .args(["env", "copy", "red", "green", "--json"])
        .output()
        .unwrap();
    assert!(
        !copy_fail.status.success(),
        "env copy must reject schema-invalid merge\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&copy_fail.stdout),
        String::from_utf8_lossy(&copy_fail.stderr),
    );
    let copy_json = parse_json_stdout(&copy_fail, "env copy red green --json");
    assert_eq!(
        copy_json["error_code"], "env.write_validation_failed",
        "{copy_json:#}"
    );

    let check_green = lpm(&copy_project)
        .args(["env", "check", "--env", "green", "--json"])
        .output()
        .unwrap();
    assert!(
        check_green.status.success(),
        "destination environment must remain valid after refused copy\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check_green.stdout),
        String::from_utf8_lossy(&check_green.stderr),
    );
}

#[test]
fn every_env_subcommand_prints_help_outside_a_project() {
    let project = TempProject::empty(r#"{"name":"env-help-holder","version":"1.0.0"}"#);
    let outside = tempfile::tempdir().unwrap();

    // Top-level `lpm env --help` must advertise `oidc disable` / `pull --oidc`, not `oidc pull`.
    let top_help = lpm(&project)
        .current_dir(outside.path())
        .args(["env", "--help"])
        .output()
        .unwrap();
    assert!(top_help.status.success());
    let top_stdout = String::from_utf8_lossy(&top_help.stdout);
    assert!(
        !top_stdout.contains("oidc pull"),
        "lpm env --help must not advertise nonexistent `oidc pull`:\n{top_stdout}"
    );
    assert!(
        top_stdout.contains("oidc disable"),
        "lpm env --help must advertise `oidc disable`:\n{top_stdout}"
    );

    let subcommands: &[&[&str]] = &[
        &["push"],
        &["pull"],
        &["share"],
        &["pair"],
        &["list-remote"],
        &["rotate-key"],
        &["rotate-sharing-key"],
        &["connect"],
        &["status"],
        &["oidc"],
        &["oidc", "allow"],
        &["oidc", "list"],
        &["oidc", "disable"],
        &["set"],
        &["export"],
        &["diff"],
        &["log"],
    ];

    for sub in subcommands {
        for flag in ["--help", "-h"] {
            let out = lpm(&project)
                .current_dir(outside.path())
                .arg("env")
                .args(*sub)
                .arg(flag)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "`lpm env {} {flag}` failed outside a project\nstdout: {}\nstderr: {}",
                sub.join(" "),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("Usage:") || stdout.contains("usage:"),
                "`lpm env {} {flag}` must print usage:\n{stdout}",
                sub.join(" ")
            );
        }

        let help_cmd = lpm(&project)
            .current_dir(outside.path())
            .args(["env", "help"])
            .args(*sub)
            .output()
            .unwrap();
        assert!(
            help_cmd.status.success(),
            "`lpm env help {}` failed outside a project\nstdout: {}\nstderr: {}",
            sub.join(" "),
            String::from_utf8_lossy(&help_cmd.stdout),
            String::from_utf8_lossy(&help_cmd.stderr),
        );
    }
}

#[test]
fn empty_export_says_no_file_was_written() {
    let project = TempProject::empty(r#"{"name":"env-empty-export","version":"1.0.0"}"#);

    let human = lpm(&project)
        .args(["env", "export", "out.env"])
        .output()
        .unwrap();
    assert!(human.status.success());
    assert!(
        !project.path().join("out.env").exists(),
        "empty export must not create out.env"
    );
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        stderr.contains("was not written"),
        "human empty export must state no file was written, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("exported 0"),
        "human empty export must not claim it exported to the file, got:\n{stderr}"
    );

    let json_out = lpm(&project)
        .args(["env", "export", "out.env", "--json"])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let envelope = parse_json_stdout(&json_out, "env export out.env --json");
    assert_eq!(envelope["success"], true);
    assert_eq!(envelope["exported"], 0);
    assert_eq!(envelope["written"], false);
    assert!(!project.path().join("out.env").exists());
}

#[test]
fn env_help_unknown_subcommand_reports_unknown_name_outside_project() {
    let project = TempProject::empty(r#"{"name":"env-help-unknown","version":"1.0.0"}"#);
    let outside = tempfile::tempdir().unwrap();

    let out = lpm(&project)
        .current_dir(outside.path())
        .args(["env", "help", "nonexistent", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "unknown env help subcommand must fail with exit 2\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let envelope = parse_json_stdout(&out, "env help nonexistent --json");
    assert_eq!(envelope["error_code"], "usage", "{envelope:#}");
    let error = envelope["error"].as_str().unwrap_or("");
    assert!(
        error.contains("nonexistent"),
        "error must name the unknown subcommand, got: {error}"
    );
    assert!(
        !error.contains("'help'"),
        "error must not claim 'help' itself is unknown, got: {error}"
    );
}

#[test]
fn env_init_validates_against_inherited_workspace_dependency_schema() {
    let workspace =
        TempProject::empty(r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#);
    let dep_dir = workspace.path().join("packages/shared");
    let app_dir = workspace.path().join("packages/app");
    std::fs::create_dir_all(&dep_dir).unwrap();
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(
        dep_dir.join("package.json"),
        r#"{"name":"@ws/shared","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        dep_dir.join("lpm.json"),
        r#"{"envSchema":{"vars":{"PORT":{"format":"port"}}}}"#,
    )
    .unwrap();
    std::fs::write(
        app_dir.join("package.json"),
        r#"{"name":"@ws/app","version":"1.0.0","dependencies":{"@ws/shared":"workspace:*"}}"#,
    )
    .unwrap();
    // Deliberately no local `lpm.json` / `envSchema` in `packages/app`.
    std::fs::write(app_dir.join(".env"), "PORT=not-a-port\n").unwrap();

    let init = lpm(&workspace)
        .current_dir(&app_dir)
        .args(["env", "init", "--json"])
        .output()
        .unwrap();
    assert!(
        !init.status.success(),
        "env init in workspace consumer must enforce inherited dependency envSchema\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init.stdout),
        String::from_utf8_lossy(&init.stderr),
    );
    let envelope = parse_json_stdout(&init, "env init --json");
    assert_eq!(
        envelope["error_code"], "env.write_validation_failed",
        "{envelope:#}"
    );
}
