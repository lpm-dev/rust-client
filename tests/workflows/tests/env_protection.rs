#![cfg(debug_assertions)]

//! Workflow tests for `lpm env` CLI surfaces when secret hiding (`protected` v1)
//! is enabled on a project or LPM home.

mod support;

use std::collections::BTreeSet;
use std::sync::Mutex;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use lpm_vault::protection_records::{PairingAllowance, write_pairing_allowance};
use lpm_vault::{
    ApprovedDestination, BrokeredKeyEntry, BrokeredMirror, DestinationKind, ProtectionRecord,
};
use p256::SecretKey as P256SecretKey;
use support::auth_state::{SessionSeed, seed_sessions};
use support::mock_registry::MockRegistry;
use support::{TempProject, lpm};

static VAULT_ENV_LOCK: Mutex<()> = Mutex::new(());

fn lpm_protected(project: &TempProject) -> assert_cmd::Command {
    lpm(project)
}

/// Runs `f` with `HOME`, `LPM_HOME`, and `LPM_FORCE_FILE_VAULT` pointing at
/// `project`'s isolated home so `lpm_vault::test_protection` writes to the
/// exact file store that `lpm(project)` reads.
fn with_project_vault_env<T>(project: &TempProject, f: impl FnOnce() -> T) -> T {
    let _guard = VAULT_ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev_home = std::env::var_os("HOME");
    let prev_lpm_home = std::env::var_os("LPM_HOME");
    let prev_force = std::env::var_os("LPM_FORCE_FILE_VAULT");
    // SAFETY: Serialized by `VAULT_ENV_LOCK` for in-process `lpm_vault` setup calls.
    unsafe {
        std::env::set_var("HOME", project.home());
        std::env::set_var("LPM_HOME", project.home().join(".lpm"));
        std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    unsafe {
        match prev_home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        match prev_lpm_home {
            Some(v) => std::env::set_var("LPM_HOME", v),
            None => std::env::remove_var("LPM_HOME"),
        }
        match prev_force {
            Some(v) => std::env::set_var("LPM_FORCE_FILE_VAULT", v),
            None => std::env::remove_var("LPM_FORCE_FILE_VAULT"),
        }
    }
    match result {
        Ok(val) => val,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

fn read_vault_id(project: &TempProject) -> String {
    lpm_vault::vault_id::read_vault_id(project.path()).expect("project must have a vault_id")
}

fn plant_protection(
    project: &TempProject,
    public: &[(&str, &[&str])],
    destinations: &[ApprovedDestination],
    brokered: Option<&BrokeredMirror>,
) {
    let vault_id = read_vault_id(project);
    let mut record = ProtectionRecord::empty(&vault_id);
    for (env_name, keys) in public {
        record.public.insert(
            (*env_name).to_owned(),
            keys.iter()
                .map(|k| (*k).to_owned())
                .collect::<BTreeSet<_>>(),
        );
    }
    for dest in destinations {
        record.destinations.insert(dest.clone());
    }
    with_project_vault_env(project, || {
        lpm_vault::test_protection::plant_protected_project(project.path(), &record, brokered)
            .expect("plant protected project")
    });
}

fn sample_stripe_key() -> String {
    format!("{}{}", concat!("sk_", "live_"), "51ABCdefGHIjklMNO9988")
}

fn sample_brokered_mirror() -> BrokeredMirror {
    let mut mirror = BrokeredMirror::default();
    mirror.0.entry("default".to_owned()).or_default().insert(
        "BROKERED_DB_URL".to_owned(),
        BrokeredKeyEntry {
            binding_id: "bind_pg_1".to_owned(),
            generation: 1,
            kind: "postgresql".to_owned(),
            label: "db.supabase.example:5432/postgres".to_owned(),
            hidden_form: "postgres://postgres:[hidden]@db.supabase.example:5432/postgres"
                .to_owned(),
            placeholder_shape: "lpm_pg_placeholder".to_owned(),
        },
    );
    mirror
}

fn parse_json_output(output: &std::process::Output, context: &str) -> serde_json::Value {
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("{context} failed:\nstdout: {stdout}\nstderr: {stderr}");
    }
    support::assertions::parse_json_output(&output.stdout)
}

fn parse_error_json(output: &std::process::Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let raw = if !stdout.trim().is_empty() {
        stdout.as_ref()
    } else {
        stderr.as_ref()
    };
    serde_json::from_str(raw).unwrap_or_else(|e| {
        panic!("expected JSON error output, parse failed: {e}\nstdout: {stdout}\nstderr: {stderr}")
    })
}

fn redact_vault_id(value: serde_json::Value, vault_id: &str) -> serde_json::Value {
    let text = serde_json::to_string(&value).expect("serialize");
    let redacted = text.replace(vault_id, "<VAULT_ID>");
    serde_json::from_str(&redacted).expect("reparse")
}

#[test]
fn protected_v1_marker_is_supported_natively_without_opt_in() {
    let project = TempProject::empty(r#"{"name":"active-protected-check"}"#);
    lpm(&project)
        .args(["env", "set", "API_KEY=secret_value_12345"])
        .assert()
        .success();
    plant_protection(&project, &[], &[], None);

    let get_out = lpm(&project)
        .args(["env", "get", "API_KEY"])
        .output()
        .expect("run env get");
    assert!(
        get_out.status.success(),
        "protected v1 must work natively without any opt-in env var"
    );
    let get_stdout = String::from_utf8_lossy(&get_out.stdout);
    assert!(
        !get_stdout.contains("secret_value_12345"),
        "protected v1 must hide secret value: {get_stdout}"
    );
    assert!(get_stdout.contains("[hidden"), "got: {get_stdout}");

    lpm(&project)
        .args(["env", "set", "OTHER=val"])
        .assert()
        .success();
}

#[test]
fn env_get_displays_hidden_forms_and_refuses_reveal_for_hidden_and_brokered_keys() {
    let project = TempProject::empty(r#"{"name":"protected-get"}"#);
    let stripe = sample_stripe_key();
    let db_url = "postgres://admin:super_secret_pw@db.example.com:5432/app";
    let generic_url = "https://user:pass_999@hooks.example.com/v1/secret-path?tok=xyz";

    lpm(&project)
        .args([
            "env",
            "set",
            &format!("STRIPE_LIVE={stripe}"),
            &format!("DATABASE_URL={db_url}"),
            &format!("WEBHOOK_URL={generic_url}"),
            "JWT_SECRET=ultra_secret_jwt_value",
            "NODE_ENV=production",
            "APP_NAME=acme-web",
            "NEXT_PUBLIC_SITE=https://acme.example.com",
        ])
        .assert()
        .success();

    let brokered = sample_brokered_mirror();
    plant_protection(
        &project,
        &[("default", &["APP_NAME"])],
        &[],
        Some(&brokered),
    );

    // Public key (explicitly listed in protection.public) shows raw and reveals.
    let public_get = lpm_protected(&project)
        .args(["env", "get", "APP_NAME", "--json"])
        .output()
        .unwrap();
    assert!(public_get.status.success());
    let public_json = parse_json_output(&public_get, "public env get");
    assert_eq!(public_json["value"], "acme-web");
    assert_eq!(public_json["hidden"], false);
    insta::assert_json_snapshot!("env_get_protected_public", public_json);

    let public_reveal = lpm_protected(&project)
        .args(["env", "get", "APP_NAME", "--reveal"])
        .output()
        .unwrap();
    assert!(public_reveal.status.success());
    assert_eq!(
        String::from_utf8_lossy(&public_reveal.stdout).trim(),
        "acme-web"
    );

    // Fixed framework client prefix (`NEXT_PUBLIC_`) is public without being in `public`.
    let client_reveal = lpm_protected(&project)
        .args(["env", "get", "NEXT_PUBLIC_SITE", "--reveal"])
        .output()
        .unwrap();
    assert!(client_reveal.status.success());
    assert_eq!(
        String::from_utf8_lossy(&client_reveal.stdout).trim(),
        "https://acme.example.com"
    );

    // Secret display forms: known prefix, DB URL, generic URL, generic secret, setting-shaped.
    let stripe_get = lpm_protected(&project)
        .args(["env", "get", "STRIPE_LIVE", "--json"])
        .output()
        .unwrap();
    assert!(stripe_get.status.success());
    let stripe_json = parse_json_output(&stripe_get, "stripe env get");
    assert_eq!(stripe_json["hidden"], true);
    assert_eq!(
        stripe_json["value"],
        format!("{}…[hidden]", concat!("sk_", "live_"))
    );
    assert!(!stripe_json.to_string().contains(&stripe));

    let db_get = lpm_protected(&project)
        .args(["env", "get", "DATABASE_URL", "--json"])
        .output()
        .unwrap();
    assert!(db_get.status.success());
    let db_json = parse_json_output(&db_get, "db env get");
    assert_eq!(db_json["hidden"], true);
    assert_eq!(
        db_json["value"],
        "postgres://admin:[hidden]@db.example.com:5432/app"
    );
    assert!(!db_json.to_string().contains("super_secret_pw"));
    insta::assert_json_snapshot!("env_get_protected_secret", db_json);

    let url_get = lpm_protected(&project)
        .args(["env", "get", "WEBHOOK_URL", "--json"])
        .output()
        .unwrap();
    assert!(url_get.status.success());
    let url_json = parse_json_output(&url_get, "url env get");
    assert_eq!(url_json["hidden"], true);
    assert_eq!(url_json["value"], "https://hooks.example.com/[hidden]");
    assert!(!url_json.to_string().contains("pass_999"));
    assert!(!url_json.to_string().contains("secret-path"));

    // Setting-shaped keys (`NODE_ENV=production`) stay hidden on CLI surfaces until marked public.
    let node_env_get = lpm_protected(&project)
        .args(["env", "get", "NODE_ENV", "--json"])
        .output()
        .unwrap();
    assert!(node_env_get.status.success());
    let node_env_json = parse_json_output(&node_env_get, "node_env get");
    assert_eq!(node_env_json["hidden"], true);
    assert_eq!(node_env_json["value"], "[hidden:NODE_ENV]");

    // Brokered key shows hidden form + brokered context.
    let brokered_get = lpm_protected(&project)
        .args(["env", "get", "BROKERED_DB_URL", "--json"])
        .output()
        .unwrap();
    assert!(brokered_get.status.success());
    let brokered_json = parse_json_output(&brokered_get, "brokered env get");
    assert_eq!(brokered_json["hidden"], true);
    assert_eq!(brokered_json["brokered"], true);
    assert_eq!(
        brokered_json["context"],
        "(hidden by LPM Vault · db.supabase.example:5432/postgres)"
    );
    insta::assert_json_snapshot!("env_get_protected_brokered", brokered_json);

    // `--reveal` fails with `env_hidden.reveal_unavailable` on every hidden / setting-shaped / brokered key.
    for key in ["JWT_SECRET", "DATABASE_URL", "NODE_ENV", "BROKERED_DB_URL"] {
        let out = lpm_protected(&project)
            .args(["env", "get", key, "--reveal", "--json"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{key} must refuse --reveal");
        let err = parse_error_json(&out);
        assert_eq!(err["error_code"], lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE);
        assert_eq!(
            err["error"],
            lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE_MESSAGE
        );
        assert_eq!(err["key"], key);
        if key == "JWT_SECRET" {
            insta::assert_json_snapshot!("env_hidden_reveal_unavailable", err);
        }
    }
}

#[test]
fn env_list_returns_hidden_forms_and_structured_json_envelope() {
    let project = TempProject::empty(r#"{"name":"protected-list"}"#);
    lpm(&project)
        .args([
            "env",
            "set",
            "APP_NAME=acme-web",
            "API_SECRET=super_secret_list_value",
            "DATABASE_URL=postgres://u:pw_hidden@db.internal:5432/mydb",
        ])
        .assert()
        .success();

    let brokered = sample_brokered_mirror();
    plant_protection(
        &project,
        &[("default", &["APP_NAME"])],
        &[],
        Some(&brokered),
    );

    let list_json_out = lpm_protected(&project)
        .args(["env", "list", "--json"])
        .output()
        .unwrap();
    assert!(list_json_out.status.success());
    let json = parse_json_output(&list_json_out, "protected env list --json");
    assert_eq!(json["success"], true);
    assert_eq!(json["env"], "default");
    assert_eq!(json["count"], 4);
    assert_eq!(json["values"]["APP_NAME"], "acme-web");
    assert_eq!(json["values"]["API_SECRET"], "[hidden:API_SECRET]");
    assert_eq!(
        json["values"]["DATABASE_URL"],
        "postgres://u:[hidden]@db.internal:5432/mydb"
    );
    assert!(!json.to_string().contains("super_secret_list_value"));
    assert!(!json.to_string().contains("pw_hidden"));
    insta::assert_json_snapshot!("env_list_protected_json", json);

    // `--reveal` on `env list` still never reveals hidden values and prints a stderr note.
    let reveal_out = lpm_protected(&project)
        .args(["env", "list", "--reveal"])
        .output()
        .unwrap();
    assert!(reveal_out.status.success());
    let stdout = String::from_utf8_lossy(&reveal_out.stdout);
    let stderr = String::from_utf8_lossy(&reveal_out.stderr);
    assert!(stdout.contains("acme-web"));
    assert!(stdout.contains("[hidden:API_SECRET]"));
    assert!(stdout.contains("db.supabase.example:5432/postgres"));
    assert!(!stdout.contains("super_secret_list_value"));
    assert!(!stdout.contains("pw_hidden"));
    assert!(stderr.contains("LPM Vault"));
}

#[test]
fn env_print_and_export_omit_hidden_keys_and_fail_on_required_hidden_key() {
    let project = TempProject::empty(r#"{"name":"protected-print-export"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "NEXT_PUBLIC_APP_NAME": { "required": true, "client": true },
                    "SERVER_SECRET": { "required": true },
                    "OPTIONAL_SECRET": { "required": false }
                }
            }
        }"#,
    );
    lpm(&project)
        .args([
            "env",
            "set",
            "NEXT_PUBLIC_APP_NAME=acme-web",
            "SERVER_SECRET=top_secret_server_val",
            "OPTIONAL_SECRET=top_secret_optional_val",
        ])
        .assert()
        .success();

    let brokered = sample_brokered_mirror();
    plant_protection(&project, &[], &[], Some(&brokered));

    // Full print fails because required `SERVER_SECRET` is hidden.
    let fail_print = lpm_protected(&project)
        .args(["env", "print", "--json"])
        .output()
        .unwrap();
    assert!(!fail_print.status.success());
    let err = parse_error_json(&fail_print);
    assert_eq!(
        err["error_code"],
        lpm_common::ENV_HIDDEN_REQUIRED_KEY_HIDDEN
    );
    assert_eq!(err["key"], "SERVER_SECRET");
    assert!(!err.to_string().contains("top_secret_server_val"));
    insta::assert_json_snapshot!("env_hidden_required_key_hidden", err);

    // `--client-only` succeeds because only public `NEXT_PUBLIC_APP_NAME` is in scope.
    let client_print = lpm_protected(&project)
        .args(["env", "print", "--client-only"])
        .output()
        .unwrap();
    assert!(
        client_print.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&client_print.stderr)
    );
    let client_stdout = String::from_utf8_lossy(&client_print.stdout);
    assert!(client_stdout.contains("NEXT_PUBLIC_APP_NAME=acme-web"));
    assert!(!client_stdout.contains("top_secret_server_val"));

    // Make `SERVER_SECRET` optional in schema so print/export/ci-print succeed while omitting hidden keys.
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
                "vault": "{}",
                "envSchema": {{
                    "vars": {{
                        "NEXT_PUBLIC_APP_NAME": {{ "required": true, "client": true }},
                        "SERVER_SECRET": {{ "required": false }},
                        "OPTIONAL_SECRET": {{ "required": false }}
                    }}
                }}
            }}"#,
            read_vault_id(&project)
        ),
    );

    // Dotenv print adds comment lines with hidden forms and stderr note.
    let dotenv_out = lpm_protected(&project)
        .args(["env", "print"])
        .output()
        .unwrap();
    assert!(
        dotenv_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dotenv_out.stderr)
    );
    let dotenv_stdout = String::from_utf8_lossy(&dotenv_out.stdout);
    let dotenv_stderr = String::from_utf8_lossy(&dotenv_out.stderr);
    assert!(dotenv_stdout.contains("NEXT_PUBLIC_APP_NAME=acme-web"));
    assert!(dotenv_stdout.contains("# SERVER_SECRET=[hidden:SERVER_SECRET]"));
    assert!(dotenv_stdout.contains("# BROKERED_DB_URL="));
    assert!(!dotenv_stdout.contains("top_secret_server_val"));
    assert!(!dotenv_stdout.contains("top_secret_optional_val"));
    assert!(dotenv_stderr.contains("omitted 3 hidden keys"));

    // `--format=json` stays a flat map of public keys only (no comments, no secret values).
    let json_print = lpm_protected(&project)
        .args(["env", "print", "--format=json"])
        .output()
        .unwrap();
    assert!(json_print.status.success());
    let flat_map: serde_json::Value =
        serde_json::from_slice(&json_print.stdout).expect("flat map json");
    assert_eq!(
        flat_map,
        serde_json::json!({"NEXT_PUBLIC_APP_NAME": "acme-web"})
    );

    // `env export` writes only public values + hidden comment lines to the file.
    let export_out = lpm_protected(&project)
        .args(["env", "export", ".env.exported", "--json"])
        .output()
        .unwrap();
    assert!(
        export_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let export_json: serde_json::Value = serde_json::from_slice(&export_out.stdout).unwrap();
    assert_eq!(export_json["written"], true, "{export_json:#}");
    let exported_file = project.read_file(".env.exported");
    assert!(exported_file.contains("NEXT_PUBLIC_APP_NAME=acme-web"));
    assert!(exported_file.contains("# SERVER_SECRET=[hidden:SERVER_SECRET]"));
    assert!(!exported_file.contains("top_secret_server_val"));

    // Exporting an empty protected environment must not create the file and must
    // report `written: false` in JSON and honest text in human mode.
    let empty_export_json_out = lpm_protected(&project)
        .args([
            "env",
            "export",
            ".env.empty-prot",
            "--env",
            "staging",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(empty_export_json_out.status.success());
    let empty_export_json: serde_json::Value =
        serde_json::from_slice(&empty_export_json_out.stdout).unwrap();
    assert_eq!(empty_export_json["exported"], 0, "{empty_export_json:#}");
    assert_eq!(empty_export_json["written"], false, "{empty_export_json:#}");
    assert!(!project.path().join(".env.empty-prot").exists());

    let empty_export_human = lpm_protected(&project)
        .args(["env", "export", ".env.empty-prot", "--env", "staging"])
        .output()
        .unwrap();
    assert!(empty_export_human.status.success());
    let empty_stderr = String::from_utf8_lossy(&empty_export_human.stderr);
    assert!(
        empty_stderr.contains("was not written"),
        "protected empty export must state file was not written: {empty_stderr}"
    );
    assert!(!project.path().join(".env.empty-prot").exists());

    // `env print --ci` and `env export --ci` follow where values live (protected Vault), never `CI=true`.
    let ci_print = lpm_protected(&project)
        .args(["env", "print", "--ci"])
        .output()
        .unwrap();
    assert!(
        ci_print.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ci_print.stderr)
    );
    let ci_stdout = String::from_utf8_lossy(&ci_print.stdout);
    assert!(ci_stdout.contains("NEXT_PUBLIC_APP_NAME=acme-web"));
    assert!(!ci_stdout.contains("top_secret_server_val"));

    let ci_export = lpm_protected(&project)
        .args(["env", "export", ".env.ci-exported", "--ci"])
        .output()
        .unwrap();
    assert!(ci_export.status.success());
    let ci_file = project.read_file(".env.ci-exported");
    assert!(ci_file.contains("NEXT_PUBLIC_APP_NAME=acme-web"));
    assert!(!ci_file.contains("top_secret_server_val"));

    // Unprotected project with `CI=true` keeps printing values unchanged.
    let plain = TempProject::empty(r#"{"name":"unprotected-ci"}"#);
    lpm(&plain)
        .args(["env", "set", "SERVER_SECRET=plain_ci_value"])
        .assert()
        .success();
    let plain_ci = lpm(&plain)
        .env("CI", "true")
        .args(["env", "print", "--ci"])
        .output()
        .unwrap();
    assert!(plain_ci.status.success());
    assert!(String::from_utf8_lossy(&plain_ci.stdout).contains("SERVER_SECRET=plain_ci_value"));
}

#[test]
fn validation_errors_follow_vault_classification_over_lpm_json_secret_flag() {
    let project = TempProject::empty(r#"{"name":"protected-validation"}"#);
    lpm(&project)
        .args([
            "env",
            "set",
            "HIDDEN_ENUM=super_secret_invalid_enum_val",
            "SCHEMA_SECRET_OVERRIDES_PUBLIC=must_stay_hidden_val",
        ])
        .assert()
        .success();
    let vault_id = read_vault_id(&project);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
                "vault": "{vault_id}",
                "envSchema": {{
                    "vars": {{
                        "HIDDEN_ENUM": {{ "enum": ["alpha", "beta"], "secret": false }},
                        "SCHEMA_SECRET_OVERRIDES_PUBLIC": {{ "secret": true }}
                    }}
                }}
            }}"#
        ),
    );
    plant_protection(
        &project,
        &[("default", &["SCHEMA_SECRET_OVERRIDES_PUBLIC"])],
        &[],
        None,
    );

    // `env check` fails validation without echoing the hidden enum value even though `secret: false`.
    let check_out = lpm_protected(&project)
        .args(["env", "check"])
        .output()
        .unwrap();
    assert!(!check_out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );
    assert!(combined.contains("HIDDEN_ENUM"));
    assert!(
        !combined.contains("super_secret_invalid_enum_val"),
        "validation error must not echo hidden Vault value even with lpm.json secret:false: {combined}"
    );

    // `lpm.json` `secret: true` keeps a key hidden even if `protection.public` lists it.
    let reveal_out = lpm_protected(&project)
        .args([
            "env",
            "get",
            "SCHEMA_SECRET_OVERRIDES_PUBLIC",
            "--reveal",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!reveal_out.status.success());
    let err = parse_error_json(&reveal_out);
    assert_eq!(err["error_code"], lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE);
    assert!(!err.to_string().contains("must_stay_hidden_val"));
}

#[test]
fn cross_environment_taint_hides_public_key_embedding_secret_from_another_env() {
    let project = TempProject::empty(r#"{"name":"protected-taint"}"#);
    lpm(&project)
        .args([
            "env",
            "set",
            "--env=production",
            "PROD_TOKEN=prod_only_secret_998877",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "env",
            "set",
            "NEXT_PUBLIC_EMBED=https://api.example.com?k=prod_only_secret_998877",
            "NEXT_PUBLIC_CLEAN=https://api.example.com",
        ])
        .assert()
        .success();
    plant_protection(&project, &[], &[], None);

    let get_out = lpm_protected(&project)
        .args(["env", "get", "NEXT_PUBLIC_EMBED", "--json"])
        .output()
        .unwrap();
    assert!(get_out.status.success());
    let json = parse_json_output(&get_out, "tainted env get");
    assert_eq!(json["hidden"], true);
    assert!(!json.to_string().contains("prod_only_secret_998877"));

    let reveal_out = lpm_protected(&project)
        .args(["env", "get", "NEXT_PUBLIC_EMBED", "--reveal", "--json"])
        .output()
        .unwrap();
    assert!(!reveal_out.status.success());
    assert_eq!(
        parse_error_json(&reveal_out)["error_code"],
        lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE
    );

    let list_out = lpm_protected(&project)
        .args(["env", "list", "--json"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    assert!(!String::from_utf8_lossy(&list_out.stdout).contains("prod_only_secret_998877"));

    let print_out = lpm_protected(&project)
        .args(["env", "print", "--format=json"])
        .output()
        .unwrap();
    assert!(print_out.status.success());
    let flat: serde_json::Value = serde_json::from_slice(&print_out.stdout).unwrap();
    assert_eq!(
        flat,
        serde_json::json!({"NEXT_PUBLIC_CLEAN": "https://api.example.com"})
    );
}

#[test]
fn writes_start_new_keys_hidden_and_refuse_converted_brokered_keys() {
    let project = TempProject::empty(r#"{"name":"protected-writes"}"#);
    lpm(&project)
        .args(["env", "set", "EXISTING=init_val"])
        .assert()
        .success();
    let brokered = sample_brokered_mirror();
    plant_protection(&project, &[], &[], Some(&brokered));

    // New key written via `env set` starts hidden immediately.
    lpm_protected(&project)
        .args(["env", "set", "BRAND_NEW=fresh_secret_42"])
        .assert()
        .success();
    let new_get = lpm_protected(&project)
        .args(["env", "get", "BRAND_NEW", "--json"])
        .output()
        .unwrap();
    assert!(new_get.status.success());
    let new_json = parse_json_output(&new_get, "new key get");
    assert_eq!(new_json["hidden"], true);
    assert_eq!(new_json["value"], "[hidden:BRAND_NEW]");

    // Writing a converted (brokered) key via `env set`, `env import`, or `env override set` fails with `env_hidden.weaken_refused`.
    let set_converted = lpm_protected(&project)
        .args(["env", "set", "BROKERED_DB_URL=attempted_override", "--json"])
        .output()
        .unwrap();
    assert!(!set_converted.status.success());
    let err = parse_error_json(&set_converted);
    assert_eq!(err["error_code"], lpm_common::ENV_HIDDEN_WEAKEN_REFUSED);
    assert_eq!(err["key"], "BROKERED_DB_URL");
    insta::assert_json_snapshot!("env_hidden_weaken_refused_converted_key", err);

    project.write_file(".env.try", "BROKERED_DB_URL=attempted_import\n");
    let import_converted = lpm_protected(&project)
        .args(["env", "import", ".env.try", "--overwrite", "--json"])
        .output()
        .unwrap();
    assert!(!import_converted.status.success());
    assert_eq!(
        parse_error_json(&import_converted)["error_code"],
        lpm_common::ENV_HIDDEN_WEAKEN_REFUSED
    );

    let override_converted = lpm_protected(&project)
        .args([
            "env",
            "override",
            "set",
            "BROKERED_DB_URL=attempted_override",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!override_converted.status.success());
    assert_eq!(
        parse_error_json(&override_converted)["error_code"],
        lpm_common::ENV_HIDDEN_WEAKEN_REFUSED
    );
}

#[test]
fn history_overrides_and_rollback_respect_protection_and_never_reveal_secrets() {
    let project = TempProject::empty(r#"{"name":"protected-history-overrides"}"#);
    lpm(&project)
        .args(["env", "set", "APP_NAME=v1", "API_SECRET=secret_v1_9988"])
        .assert()
        .success();
    lpm(&project)
        .args(["env", "set", "APP_NAME=v2", "API_SECRET=secret_v2_7766"])
        .assert()
        .success();
    lpm(&project)
        .args([
            "env",
            "override",
            "set",
            "APP_NAME=override_public",
            "API_SECRET=override_secret_5544",
        ])
        .assert()
        .success();

    plant_protection(&project, &[("default", &["APP_NAME"])], &[], None);

    // `env history --reveal APP_NAME` succeeds for public key.
    let pub_hist = lpm_protected(&project)
        .args(["env", "history", "--reveal", "APP_NAME"])
        .output()
        .unwrap();
    assert!(
        pub_hist.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&pub_hist.stderr)
    );
    let pub_hist_out = String::from_utf8_lossy(&pub_hist.stdout);
    assert!(pub_hist_out.contains("v1") || pub_hist_out.contains("v2"));
    assert!(!pub_hist_out.contains("secret_v1_9988"));
    assert!(!pub_hist_out.contains("secret_v2_7766"));

    // `env history --reveal` on hidden key fails with `env_hidden.reveal_unavailable`.
    let sec_hist = lpm_protected(&project)
        .args(["env", "history", "--reveal", "API_SECRET", "--json"])
        .output()
        .unwrap();
    assert!(!sec_hist.status.success());
    assert_eq!(
        parse_error_json(&sec_hist)["error_code"],
        lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE
    );
    assert!(!String::from_utf8_lossy(&sec_hist.stdout).contains("secret_v1_9988"));

    // `env override list` without `--reveal` hides `API_SECRET` and shows `APP_NAME` raw.
    let ov_list = lpm_protected(&project)
        .args(["env", "override", "list", "--json"])
        .output()
        .unwrap();
    assert!(ov_list.status.success());
    let ov_json = parse_json_output(&ov_list, "protected override list");
    let set_entries = ov_json["environments"][0]["set"]
        .as_array()
        .expect("override set array");
    let find_ov = |k: &str| {
        set_entries
            .iter()
            .find(|item| item["key"] == k)
            .and_then(|item| item["value"].as_str())
    };
    assert_eq!(find_ov("APP_NAME"), Some("override_public"));
    assert_eq!(find_ov("API_SECRET"), Some("[hidden:API_SECRET]"));
    assert!(!ov_json.to_string().contains("override_secret_5544"));

    // `env override list --reveal` fails with `env_hidden.reveal_unavailable` because `API_SECRET` is hidden.
    let ov_reveal = lpm_protected(&project)
        .args(["env", "override", "list", "--reveal", "--json"])
        .output()
        .unwrap();
    assert!(!ov_reveal.status.success());
    assert_eq!(
        parse_error_json(&ov_reveal)["error_code"],
        lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE
    );

    // `env rollback` names-only and keeps `API_SECRET` hidden afterward.
    let hist_list = lpm_protected(&project)
        .args(["env", "history", "--json"])
        .output()
        .unwrap();
    assert!(hist_list.status.success());
    let hist_json = parse_json_output(&hist_list, "history list json");
    let first_id = hist_json["entries"]
        .as_array()
        .and_then(|arr| arr.last())
        .and_then(|entry| entry["id"].as_str())
        .expect("at least one history entry id");

    let rollback = lpm_protected(&project)
        .args(["env", "rollback", "--to", first_id, "--yes", "--json"])
        .output()
        .unwrap();
    assert!(
        rollback.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&rollback.stdout),
        String::from_utf8_lossy(&rollback.stderr)
    );
    assert!(!String::from_utf8_lossy(&rollback.stdout).contains("secret_v1_9988"));
    let still_hidden = lpm_protected(&project)
        .args(["env", "get", "API_SECRET", "--reveal", "--json"])
        .output()
        .unwrap();
    assert!(!still_hidden.status.success());
    assert_eq!(
        parse_error_json(&still_hidden)["error_code"],
        lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE
    );

    // `env rollback` refuses writing over a converted (brokered) key.
    let mut brokered = BrokeredMirror::default();
    brokered.0.entry("default".to_owned()).or_default().insert(
        "API_SECRET".to_owned(),
        BrokeredKeyEntry {
            binding_id: "bind_api_1".to_owned(),
            generation: 1,
            kind: "http".to_owned(),
            label: "api.example.com".to_owned(),
            hidden_form: "[hidden:API_SECRET]".to_owned(),
            placeholder_shape: "lpm_http_placeholder".to_owned(),
        },
    );
    plant_protection(
        &project,
        &[("default", &["APP_NAME"])],
        &[],
        Some(&brokered),
    );
    let newest_id = hist_json["entries"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|entry| entry["id"].as_str())
        .expect("newest history entry id");
    let rollback_brokered = lpm_protected(&project)
        .args(["env", "rollback", "--to", newest_id, "--yes", "--json"])
        .output()
        .unwrap();
    assert!(!rollback_brokered.status.success());
    assert_eq!(
        parse_error_json(&rollback_brokered)["error_code"],
        lpm_common::ENV_HIDDEN_WEAKEN_REFUSED
    );
}

#[test]
fn env_diff_is_names_only_and_env_copy_refuses_hidden_over_public() {
    let project = TempProject::empty(r#"{"name":"protected-diff-copy"}"#);
    lpm(&project)
        .args([
            "env",
            "set",
            "SHARED_KEY=secret_from_default_8877",
            "PUBLIC_KEY=pub_default",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "env",
            "set",
            "--env=staging",
            "SHARED_KEY=public_in_staging",
            "PUBLIC_KEY=pub_staging",
        ])
        .assert()
        .success();

    // `SHARED_KEY` is hidden in `default` and public in `staging`!
    plant_protection(
        &project,
        &[
            ("default", &["PUBLIC_KEY"]),
            ("staging", &["SHARED_KEY", "PUBLIC_KEY"]),
        ],
        &[],
        None,
    );

    // `env diff` is names-only (never prints secret values).
    let diff_out = lpm_protected(&project)
        .args(["env", "diff", "default", "staging", "--json"])
        .output()
        .unwrap();
    assert!(diff_out.status.success());
    let diff_json = parse_json_output(&diff_out, "env diff json");
    assert_eq!(
        diff_json["changed"],
        serde_json::json!(["PUBLIC_KEY", "SHARED_KEY"])
    );
    assert!(!diff_json.to_string().contains("secret_from_default_8877"));

    // `env copy default staging --overwrite` refuses overwriting public `SHARED_KEY` with hidden `SHARED_KEY`.
    let copy_refused = lpm_protected(&project)
        .args(["env", "copy", "default", "staging", "--overwrite", "--json"])
        .output()
        .unwrap();
    assert!(!copy_refused.status.success());
    let err = parse_error_json(&copy_refused);
    assert_eq!(err["error_code"], lpm_common::ENV_HIDDEN_WEAKEN_REFUSED);
    assert_eq!(err["key"], "SHARED_KEY");

    // Verify `staging`'s `SHARED_KEY` is untouched.
    let staging_after = lpm_protected(&project)
        .args(["env", "get", "SHARED_KEY", "--env=staging", "--reveal"])
        .output()
        .unwrap();
    assert!(staging_after.status.success());
    assert_eq!(
        String::from_utf8_lossy(&staging_after.stdout).trim(),
        "public_in_staging"
    );

    // When `SHARED_KEY` is hidden in BOTH `default` and `staging`, copy succeeds.
    plant_protection(
        &project,
        &[("default", &["PUBLIC_KEY"]), ("staging", &["PUBLIC_KEY"])],
        &[],
        None,
    );
    lpm_protected(&project)
        .args(["env", "copy", "default", "staging", "--overwrite"])
        .assert()
        .success();
}

#[tokio::test]
async fn destination_gates_refuse_unapproved_without_prompt_and_allow_approved() {
    let project = TempProject::empty(r#"{"name":"protected-destinations"}"#);
    lpm(&project)
        .args(["env", "set", "API_KEY=secret_dest_value"])
        .assert()
        .success();
    let vault_id = read_vault_id(&project);
    let mock = MockRegistry::start().await;

    // Bind personal & org sync principals in lpm.json so commands reach the destination gate cleanly.
    lpm_vault::vault_id::write_personal_sync_version_for_principal(
        project.path(),
        1,
        lpm_vault::vault_id::SyncPrincipal {
            registry_url: &mock.url(),
            principal_id: "account-1",
        },
    )
    .expect("bind personal sync principal");
    lpm_vault::vault_id::write_org_sync_version_for_principal(
        project.path(),
        "acme",
        1,
        lpm_vault::vault_id::SyncPrincipal {
            registry_url: &mock.url(),
            principal_id: "org-1",
        },
    )
    .expect("bind org sync principal");

    // Protected with ZERO approved destinations.
    plant_protection(&project, &[], &[], None);

    // 1. `env connect vercel` fails immediately without prompting.
    let connect_out = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .args([
            "env",
            "connect",
            "vercel",
            "--project=prj_123",
            "--token=tok_fake",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!connect_out.status.success());
    let connect_err = parse_error_json(&connect_out);
    assert_eq!(
        connect_err["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );
    assert_eq!(
        connect_err["error"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED_MESSAGE
    );
    insta::assert_json_snapshot!("env_hidden_destination_not_approved", connect_err);

    // 2. `env push --to vercel` fails immediately without prompting.
    let plat_push_out = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "push", "--to", "vercel", "--json"])
        .output()
        .unwrap();
    assert!(!plat_push_out.status.success());
    assert_eq!(
        parse_error_json(&plat_push_out)["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );

    // 3. Personal cloud `env push` fails immediately without prompting (even without `--yes`!).
    let cloud_push_out = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "push", "--json"])
        .output()
        .unwrap();
    assert!(!cloud_push_out.status.success());
    assert_eq!(
        parse_error_json(&cloud_push_out)["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );
    let push_redacted = redact_vault_id(parse_error_json(&cloud_push_out), &vault_id);
    let canonical_origin =
        lpm_vault::crypto::personal::registry_origin(&mock.url()).expect("canonical origin");
    assert_eq!(
        push_redacted["target"],
        format!("lpm@{canonical_origin}/account-1/<VAULT_ID>/all")
    );

    // 4. `env share --org acme` fails immediately without prompting.
    let share_out = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "share", "--org", "acme", "--json"])
        .output()
        .unwrap();
    assert!(!share_out.status.success());
    assert_eq!(
        parse_error_json(&share_out)["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );

    // 5. `env oidc allow` fails immediately without prompting.
    let oidc_out = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .args([
            "env",
            "oidc",
            "allow",
            "--allow-server-decryption",
            "--provider=github",
            "--repo=acme/web",
            "--repository-id=12345",
            "--workflow=.github/workflows/deploy.yml",
            "--branch=main",
            "--env=production",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!oidc_out.status.success());
    assert_eq!(
        parse_error_json(&oidc_out)["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );

    // 6. `env oidc disable` (personal & org) fails immediately with `env_hidden.destination_not_approved`.
    let disable_personal = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "oidc", "disable", "--json"])
        .output()
        .unwrap();
    assert!(!disable_personal.status.success());
    assert_eq!(
        parse_error_json(&disable_personal)["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );

    let disable_org = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "oidc", "disable", "--org=acme", "--json"])
        .output()
        .unwrap();
    assert!(!disable_org.status.success());
    assert_eq!(
        parse_error_json(&disable_org)["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );

    // 7. Approving the exact CloudPush destination lets `env push` pass the destination gate
    //    (proceeding all the way to the confirmation check rather than `destination_not_approved`).
    plant_protection(
        &project,
        &[],
        &[ApprovedDestination::cloud_push(
            &canonical_origin,
            "account-1",
            &vault_id,
        )],
        None,
    );
    let approved_push = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "push", "--json"])
        .output()
        .unwrap();
    assert!(!approved_push.status.success());
    let approved_err = parse_error_json(&approved_push);
    assert_ne!(
        approved_err["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED,
        "approved CloudPush destination must pass the destination gate: {approved_err}"
    );
}

#[tokio::test]
async fn env_pair_is_blocked_while_hiding_is_on_and_single_use_allowance_authorizes_once() {
    use p256::elliptic_curve::{Generate, sec1::ToSec1Point};

    let project_a = TempProject::empty(r#"{"name":"protected-pair-a"}"#);
    lpm(&project_a)
        .args(["env", "set", "API_KEY=secret_pair_val"])
        .assert()
        .success();
    plant_protection(&project_a, &[], &[], None);

    // Create a second unrelated project directory sharing the SAME isolated LPM home.
    let project_b_dir = project_a.home().join("other-project");
    std::fs::create_dir_all(&project_b_dir).unwrap();
    std::fs::write(project_b_dir.join("package.json"), r#"{"name":"plain-b"}"#).unwrap();

    let mock = MockRegistry::start().await;
    let browser_secret = P256SecretKey::generate();
    let browser_public_key =
        BASE64.encode(browser_secret.public_key().to_sec1_point(false).as_bytes());
    mock.with_current_principal("session-access-token", "account-1", 1)
        .await;
    mock.with_pairing_session_with_metadata(
        "ALLOW1",
        "session-access-token",
        &browser_public_key,
        Some("Chrome on macOS"),
        Some("2026-12-15T00:00:00Z"),
        Some("198.51.100.1"),
    )
    .await;
    mock.with_pairing_approval("ALLOW1", "session-access-token")
        .await;
    seed_sessions(
        project_a.home(),
        &[SessionSeed {
            registry_url: &mock.url(),
            access_token: Some("session-access-token"),
            refresh_token: Some("refresh-token"),
            session_access_expires_at: Some("2030-01-01T00:00:00Z"),
        }],
    );

    // Without an allowance, `env pair` from unrelated `project_b_dir` is blocked immediately.
    let blocked = lpm_protected(&project_a)
        .current_dir(&project_b_dir)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "pair", "ALLOW1", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    let blocked_err = parse_error_json(&blocked);
    assert_eq!(
        blocked_err["error_code"],
        lpm_common::ENV_HIDDEN_WEAKEN_REFUSED
    );
    assert_eq!(blocked_err["target"], "browser-pairing");

    // Wrong code in allowance is still blocked.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let canonical_origin =
        lpm_vault::crypto::personal::registry_origin(&mock.url()).expect("canonical origin");
    with_project_vault_env(&project_a, || {
        write_pairing_allowance(
            &PairingAllowance {
                code: "OTHER9".to_owned().into(),
                principal: "account-1".to_owned(),
                origin: canonical_origin.clone(),
                expires_at: now_secs + 300,
            },
            now_secs,
        )
        .expect("write wrong-code allowance");
    });
    let wrong_code = lpm_protected(&project_a)
        .current_dir(&project_b_dir)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "pair", "ALLOW1", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(!wrong_code.status.success());
    assert_eq!(
        parse_error_json(&wrong_code)["error_code"],
        lpm_common::ENV_HIDDEN_WEAKEN_REFUSED
    );

    // Matching `(code, principal, origin)` allowance succeeds ONCE and is consumed atomically.
    with_project_vault_env(&project_a, || {
        write_pairing_allowance(
            &PairingAllowance {
                code: "ALLOW1".to_owned().into(),
                principal: "account-1".to_owned(),
                origin: canonical_origin.clone(),
                expires_at: now_secs + 300,
            },
            now_secs,
        )
        .expect("write matching allowance");
    });
    let allowed = lpm_protected(&project_a)
        .current_dir(&project_b_dir)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "pair", "allow1", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "matching pairing allowance must allow pairing once:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&allowed.stdout),
        String::from_utf8_lossy(&allowed.stderr)
    );

    // Replaying the same code immediately fails because the allowance was consumed.
    let replay = lpm_protected(&project_a)
        .current_dir(&project_b_dir)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "pair", "ALLOW1", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(!replay.status.success());
    assert_eq!(
        parse_error_json(&replay)["error_code"],
        lpm_common::ENV_HIDDEN_WEAKEN_REFUSED
    );
}

#[test]
fn env_repair_yes_never_deletes_protection_record_or_marker_on_damaged_protection() {
    let project = TempProject::empty(r#"{"name":"protected-repair"}"#);
    lpm(&project)
        .args(["env", "set", "API_KEY=secret_repair_val"])
        .assert()
        .success();

    with_project_vault_env(&project, || {
        lpm_vault::test_protection::plant_damaged_protection_record(
            project.path(),
            b"{corrupt-protection-record",
        )
        .expect("plant damaged protection record");
    });

    let _repair = lpm_protected(&project)
        .args(["env", "repair", "--yes", "--json"])
        .output()
        .unwrap();

    let (marker_present, protection_present) = with_project_vault_env(&project, || {
        lpm_vault::test_protection::marker_and_protection_present(project.path())
            .expect("inspect raw companion records")
    });
    assert!(
        marker_present,
        "env repair --yes must never delete the protected marker"
    );
    assert!(
        protection_present,
        "env repair --yes must never delete the protection record"
    );

    // After repair, the project still fails closed (reveal refused, secret never shown).
    let reveal_out = lpm_protected(&project)
        .args(["env", "get", "API_KEY", "--reveal", "--json"])
        .output()
        .unwrap();
    assert!(!reveal_out.status.success());
    assert_eq!(
        parse_error_json(&reveal_out)["error_code"],
        lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE
    );
    assert!(!String::from_utf8_lossy(&reveal_out.stdout).contains("secret_repair_val"));
}

#[test]
fn marker_loss_recovery_window_fails_closed_across_all_cli_read_surfaces() {
    let project = TempProject::empty(r#"{"name":"marker-loss-fail-closed"}"#);
    let secret = "marker_loss_secret_value_9911";
    lpm(&project)
        .args(["env", "set", &format!("API_KEY={secret}")])
        .assert()
        .success();
    plant_protection(&project, &[("default", &["API_KEY"])], &[], None);

    // Delete ONLY the companion marker while leaving `record.protection` intact.
    with_project_vault_env(&project, || {
        lpm_vault::test_protection::delete_marker_only(project.path()).expect("delete marker only")
    });

    // `env get --reveal` fails closed and never prints the secret.
    let get_out = lpm_protected(&project)
        .args(["env", "get", "API_KEY", "--reveal", "--json"])
        .output()
        .unwrap();
    assert!(!get_out.status.success());
    assert_eq!(
        parse_error_json(&get_out)["error_code"],
        lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE
    );
    assert!(!String::from_utf8_lossy(&get_out.stdout).contains(secret));

    // `env list --reveal` shows only generic hidden forms, never the secret.
    let list_out = lpm_protected(&project)
        .args(["env", "list", "--reveal", "--json"])
        .output()
        .unwrap();
    let list_json = parse_json_output(&list_out, "marker-loss env list");
    assert_eq!(list_json["values"]["API_KEY"], "[hidden:API_KEY]");
    assert!(!list_json.to_string().contains(secret));

    // `env print` omits the key (even though it was listed in protection.public before marker loss).
    let print_out = lpm_protected(&project)
        .args(["env", "print", "--format=json"])
        .output()
        .unwrap();
    assert!(
        print_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&print_out.stderr)
    );
    let flat: serde_json::Value = serde_json::from_slice(&print_out.stdout).unwrap();
    assert_eq!(flat, serde_json::json!({}));
    assert!(!String::from_utf8_lossy(&print_out.stdout).contains(secret));

    // `env export` omits the key and writes only the generic hidden comment.
    let export_out = lpm_protected(&project)
        .args(["env", "export", ".env.marker-loss", "--json"])
        .output()
        .unwrap();
    assert!(export_out.status.success());
    let exported = project.read_file(".env.marker-loss");
    assert!(exported.contains("# API_KEY=[hidden:API_KEY]"));
    assert!(!exported.contains(secret));

    // `env history --reveal` fails closed before printing any history values.
    let hist_out = lpm_protected(&project)
        .args(["env", "history", "--reveal", "API_KEY", "--json"])
        .output()
        .unwrap();
    assert!(!hist_out.status.success());
    assert_eq!(
        parse_error_json(&hist_out)["error_code"],
        lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE
    );
    assert!(!String::from_utf8_lossy(&hist_out.stdout).contains(secret));

    // Now test marker loss on a project that ALSO has personal overrides:
    // `env override list --reveal` and `env print` must fail closed without leaking.
    let ov_project = TempProject::empty(r#"{"name":"marker-loss-with-overrides"}"#);
    lpm(&ov_project)
        .args(["env", "set", &format!("API_KEY={secret}")])
        .assert()
        .success();
    lpm(&ov_project)
        .args(["env", "override", "set", &format!("API_KEY={secret}_ov")])
        .assert()
        .success();
    plant_protection(&ov_project, &[("default", &["API_KEY"])], &[], None);
    with_project_vault_env(&ov_project, || {
        lpm_vault::test_protection::delete_marker_only(ov_project.path())
            .expect("delete marker only")
    });
    let ov_out = lpm_protected(&ov_project)
        .args(["env", "override", "list", "--reveal", "--json"])
        .output()
        .unwrap();
    assert!(!ov_out.status.success());
    assert!(!String::from_utf8_lossy(&ov_out.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&ov_out.stderr).contains(secret));
    let ov_print = lpm_protected(&ov_project)
        .args(["env", "print", "--format=json"])
        .output()
        .unwrap();
    assert!(!ov_print.status.success());
    assert!(!String::from_utf8_lossy(&ov_print.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&ov_print.stderr).contains(secret));
}

#[tokio::test]
async fn registry_origin_binding_refuses_destination_approved_for_another_registry() {
    let project = TempProject::empty(r#"{"name":"origin-bound-dest"}"#);
    lpm(&project)
        .args(["env", "set", "API_KEY=secret_origin_val"])
        .assert()
        .success();
    let vault_id = read_vault_id(&project);
    let mock_a = MockRegistry::start().await;
    let mock_b = MockRegistry::start().await;

    for mock in [&mock_a, &mock_b] {
        lpm_vault::vault_id::write_personal_sync_version_for_principal(
            project.path(),
            1,
            lpm_vault::vault_id::SyncPrincipal {
                registry_url: &mock.url(),
                principal_id: "account-1",
            },
        )
        .expect("bind personal sync principal");
        lpm_vault::vault_id::write_org_sync_version_for_principal(
            project.path(),
            "acme",
            1,
            lpm_vault::vault_id::SyncPrincipal {
                registry_url: &mock.url(),
                principal_id: "org-1",
            },
        )
        .expect("bind org sync principal");
    }

    let origin_a = lpm_vault::crypto::personal::registry_origin(&mock_a.url()).expect("origin a");
    plant_protection(
        &project,
        &[],
        &[
            ApprovedDestination::cloud_push(&origin_a, "account-1", &vault_id),
            ApprovedDestination::cloud_share(&origin_a, "org-1", &vault_id),
            ApprovedDestination::oidc_github(&origin_a, "acme", "12345", "production"),
            ApprovedDestination::ci_policy(&origin_a, "account-1", &vault_id),
        ],
        None,
    );

    // Every destination approved ONLY for `mock_a` must be refused against `mock_b`
    // even though `mock_b` uses the identical principal / org / repository ID.
    let push_b = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock_b.url())
        .args(["env", "push", "--json"])
        .output()
        .unwrap();
    assert!(!push_b.status.success());
    assert_eq!(
        parse_error_json(&push_b)["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );

    let share_b = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock_b.url())
        .args(["env", "share", "--org", "acme", "--json"])
        .output()
        .unwrap();
    assert!(!share_b.status.success());
    assert_eq!(
        parse_error_json(&share_b)["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );

    let oidc_b = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock_b.url())
        .args([
            "env",
            "oidc",
            "allow",
            "--allow-server-decryption",
            "--provider=github",
            "--repo=acme/web",
            "--repository-id=12345",
            "--workflow=.github/workflows/deploy.yml",
            "--branch=main",
            "--env=production",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!oidc_b.status.success());
    assert_eq!(
        parse_error_json(&oidc_b)["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );

    let disable_b = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock_b.url())
        .args(["env", "oidc", "disable", "--json"])
        .output()
        .unwrap();
    assert!(!disable_b.status.success());
    assert_eq!(
        parse_error_json(&disable_b)["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );
}

#[test]
fn brokered_key_on_fallback_default_environment_and_leftover_dotenv_are_hidden_on_print() {
    let project = TempProject::empty(r#"{"name":"brokered-fallback-print"}"#);
    lpm(&project)
        .args(["env", "set", "NEXT_PUBLIC_APP=acme"])
        .assert()
        .success();
    let vault_id = read_vault_id(&project);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
                "vault": "{vault_id}",
                "envSchema": {{
                    "vars": {{
                        "NEXT_PUBLIC_APP": {{ "required": true, "client": true }},
                        "BROKERED_DB_URL": {{ "required": true }}
                    }}
                }}
            }}"#
        ),
    );
    let brokered = sample_brokered_mirror();
    plant_protection(&project, &[], &[], Some(&brokered));

    // `staging` has no values and falls back to `default`; required converted
    // key in `default` must still trigger `env_hidden.required_key_hidden`.
    let fail_staging = lpm_protected(&project)
        .args([
            "env",
            "print",
            "--env=staging",
            "--allow-missing-env",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!fail_staging.status.success());
    let err = parse_error_json(&fail_staging);
    assert_eq!(
        err["error_code"],
        lpm_common::ENV_HIDDEN_REQUIRED_KEY_HIDDEN
    );
    assert_eq!(err["key"], "BROKERED_DB_URL");

    // Make `BROKERED_DB_URL` optional and drop a leftover `.env` shadowing it.
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
                "vault": "{vault_id}",
                "envSchema": {{
                    "vars": {{
                        "NEXT_PUBLIC_APP": {{ "required": true, "client": true }},
                        "BROKERED_DB_URL": {{ "required": false }}
                    }}
                }}
            }}"#
        ),
    );
    project.write_file(".env", "BROKERED_DB_URL=leftover_plain_db_pw_4455\n");

    let print_staging = lpm_protected(&project)
        .args(["env", "print", "--env=staging", "--allow-missing-env"])
        .output()
        .unwrap();
    assert!(
        print_staging.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&print_staging.stderr)
    );
    let stdout = String::from_utf8_lossy(&print_staging.stdout);
    assert!(stdout.contains("NEXT_PUBLIC_APP=acme"));
    assert!(stdout.contains("# BROKERED_DB_URL="));
    assert!(
        !stdout.contains("leftover_plain_db_pw_4455"),
        "leftover .env shadowing a brokered key must never be printed: {stdout}"
    );
}

#[tokio::test]
async fn vercel_connect_enforces_server_canonical_account_and_project_id() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let project = TempProject::empty(r#"{"name":"vercel-canonical-identity"}"#);
    lpm(&project)
        .args(["env", "set", "API_KEY=secret_vercel_val"])
        .assert()
        .success();
    let vault_id = read_vault_id(&project);
    let mock_mallory = MockRegistry::start().await;
    let mock_alice = MockRegistry::start().await;
    let vercel_mock = MockServer::start().await;

    let bearer_token = "vercel-connect-session-token";
    seed_sessions(
        project.home(),
        &[
            SessionSeed {
                registry_url: &mock_mallory.url(),
                access_token: Some(bearer_token),
                refresh_token: Some("refresh-token"),
                session_access_expires_at: Some("2030-01-01T00:00:00Z"),
            },
            SessionSeed {
                registry_url: &mock_alice.url(),
                access_token: Some(bearer_token),
                refresh_token: Some("refresh-token"),
                session_access_expires_at: Some("2030-01-01T00:00:00Z"),
            },
        ],
    );
    // Mallory's registry only serves the platform context lookup (never connect).
    mock_mallory
        .with_platform_context_success(bearer_token, &vault_id, "vercel")
        .await;
    mock_alice
        .with_platform_connect_success(
            bearer_token,
            &vault_id,
            "vercel",
            "my-app",
            serde_json::json!({
                "status": "created",
                "connectionId": "10000000-0000-4000-8000-000000000099",
                "label": "default",
            }),
        )
        .await;

    // Two different Vercel tokens both own a project named `my-app` with ID `prj_123`,
    // under two distinct personal account IDs (`usr_alice` vs `usr_mallory`).
    Mock::given(method("GET"))
        .and(path("/v9/projects/my-app"))
        .and(header("authorization", "Bearer tok_alice"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "prj_123",
            "name": "my-app",
            "accountId": "usr_alice",
        })))
        .mount(&vercel_mock)
        .await;
    Mock::given(method("GET"))
        .and(path("/v9/projects/my-app"))
        .and(header("authorization", "Bearer tok_mallory"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "prj_123",
            "name": "my-app",
            "accountId": "usr_mallory",
        })))
        .mount(&vercel_mock)
        .await;
    // After resolving `my-app` -> `prj_123`, `VercelClient::list()` must use
    // the pinned canonical `prj_123` ID rather than the mutable project name.
    Mock::given(method("GET"))
        .and(path("/v10/projects/prj_123/env"))
        .and(header("authorization", "Bearer tok_alice"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "envs": [] })))
        .mount(&vercel_mock)
        .await;

    // Approve ONLY Alice's canonical `(usr_alice, prj_123)` destination.
    plant_protection(
        &project,
        &[],
        &[ApprovedDestination::platform_vercel(
            DestinationKind::Connect,
            "usr_alice",
            "prj_123",
            "default",
        )],
        None,
    );

    // Mallory's token for the same project name must be refused at the canonical check.
    let mallory_out = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock_mallory.url())
        .env("ACCEPTANCE_RUN_ID", "workflow-vercel-canonical")
        .env("LPM_ACCEPTANCE_VERCEL_API_BASE_URL", vercel_mock.uri())
        .args([
            "env",
            "connect",
            "vercel",
            "--project=my-app",
            "--token=tok_mallory",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!mallory_out.status.success());
    let mallory_err = parse_error_json(&mallory_out);
    assert_eq!(
        mallory_err["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );
    assert_eq!(mallory_err["target"], "vercel/usr_mallory/prj_123/default");

    // Alice's token resolves to the approved `(usr_alice, prj_123)` and succeeds.
    let alice_out = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock_alice.url())
        .env("ACCEPTANCE_RUN_ID", "workflow-vercel-canonical")
        .env("LPM_ACCEPTANCE_VERCEL_API_BASE_URL", vercel_mock.uri())
        .args([
            "env",
            "connect",
            "vercel",
            "--project=my-app",
            "--token=tok_alice",
            "--json",
        ])
        .output()
        .unwrap();
    let alice_json = parse_json_output(&alice_out, "alice canonical vercel connect");
    assert_eq!(alice_json["success"], true);
    assert_eq!(alice_json["platform"], "vercel");
}

#[test]
fn env_check_redacts_invisible_character_positions_and_runs_for_hidden_keys() {
    let project = TempProject::empty(r#"{"name":"protected-check-zwsp"}"#);
    lpm(&project)
        .args([
            "env",
            "set",
            "HIDDEN_ZWSP=abc\u{200B}def",
            "APP_ZWSP=xyz\u{200B}uvw",
        ])
        .assert()
        .success();
    let vault_id = read_vault_id(&project);
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
                "vault": "{vault_id}",
                "envSchema": {{
                    "vars": {{
                        "HIDDEN_ZWSP": {{ "required": true }},
                        "APP_ZWSP": {{ "required": true }}
                    }}
                }}
            }}"#
        ),
    );
    plant_protection(&project, &[("default", &["APP_ZWSP"])], &[], None);

    let out = lpm_protected(&project)
        .args(["env", "check", "--json"])
        .output()
        .unwrap();
    let json = parse_json_output(&out, "protected env check --json");
    let warnings = json["environments"][0]["value_warnings"]
        .as_array()
        .expect("value_warnings array");

    let hidden_warn = warnings
        .iter()
        .find(|w| w["key"] == "HIDDEN_ZWSP")
        .expect("HIDDEN_ZWSP warning");
    assert_eq!(hidden_warn["hidden"], true);
    assert_eq!(hidden_warn["has_invisible_characters"], true);
    assert!(
        hidden_warn.get("characters").is_none(),
        "hidden key warning must not expose character code-points or positions: {hidden_warn}"
    );

    let public_warn = warnings
        .iter()
        .find(|w| w["key"] == "APP_ZWSP")
        .expect("APP_ZWSP warning");
    assert!(
        public_warn.get("characters").is_some(),
        "public key warning keeps full character details: {public_warn}"
    );
}

#[test]
fn personal_override_secrets_taint_public_keys_across_get_list_export_and_ci_print() {
    let project = TempProject::empty(r#"{"name":"override-taint-all-surfaces"}"#);
    let override_secret = "override_only_secret_445566";
    lpm(&project)
        .args([
            "env",
            "set",
            "PERSONAL_TOKEN=team_placeholder_value_1",
            &format!("NEXT_PUBLIC_EMBED=x-{override_secret}"),
            "NEXT_PUBLIC_CLEAN=clean-public-value",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "env",
            "override",
            "set",
            &format!("PERSONAL_TOKEN={override_secret}"),
        ])
        .assert()
        .success();
    plant_protection(&project, &[], &[], None);

    // `env get --reveal` must refuse.
    let get_reveal = lpm_protected(&project)
        .args(["env", "get", "NEXT_PUBLIC_EMBED", "--reveal", "--json"])
        .output()
        .unwrap();
    assert!(!get_reveal.status.success());
    assert_eq!(
        parse_error_json(&get_reveal)["error_code"],
        lpm_common::ENV_HIDDEN_REVEAL_UNAVAILABLE
    );
    assert!(!String::from_utf8_lossy(&get_reveal.stdout).contains(override_secret));

    // `env get --json` must return `hidden: true` without the secret.
    let get_json = parse_json_output(
        &lpm_protected(&project)
            .args(["env", "get", "NEXT_PUBLIC_EMBED", "--json"])
            .output()
            .unwrap(),
        "override-tainted env get",
    );
    assert_eq!(get_json["hidden"], true);
    assert!(!get_json.to_string().contains(override_secret));

    // `env list --json` must hide `NEXT_PUBLIC_EMBED`.
    let list_json = parse_json_output(
        &lpm_protected(&project)
            .args(["env", "list", "--json"])
            .output()
            .unwrap(),
        "override-tainted env list",
    );
    assert_eq!(
        list_json["values"]["NEXT_PUBLIC_EMBED"],
        "[hidden:NEXT_PUBLIC_EMBED]"
    );
    assert!(!list_json.to_string().contains(override_secret));

    // `env export` must omit `NEXT_PUBLIC_EMBED` and never write the secret.
    let export_out = lpm_protected(&project)
        .args(["env", "export", ".env.override-taint", "--json"])
        .output()
        .unwrap();
    assert!(export_out.status.success());
    let exported = project.read_file(".env.override-taint");
    assert!(exported.contains("NEXT_PUBLIC_CLEAN=clean-public-value"));
    assert!(exported.contains("# NEXT_PUBLIC_EMBED=[hidden:NEXT_PUBLIC_EMBED]"));
    assert!(!exported.contains(override_secret));

    // `env print --ci` (overrides-excluded) must still taint-omit `NEXT_PUBLIC_EMBED`.
    let ci_print = lpm_protected(&project)
        .args(["env", "print", "--ci"])
        .output()
        .unwrap();
    assert!(
        ci_print.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ci_print.stderr)
    );
    let ci_stdout = String::from_utf8_lossy(&ci_print.stdout);
    assert!(ci_stdout.contains("NEXT_PUBLIC_CLEAN=clean-public-value"));
    assert!(!ci_stdout.contains(override_secret));
}

#[test]
fn env_pair_is_not_blocked_when_unprotected_project_folder_is_deleted() {
    let project = TempProject::empty(r#"{"name":"unprotected-deleted-pair"}"#);
    lpm(&project)
        .args(["env", "set", "API_KEY=plain_value"])
        .assert()
        .success();

    let other_dir = project.home().join("other-checkout");
    std::fs::create_dir_all(&other_dir).unwrap();
    std::fs::write(other_dir.join("package.json"), r#"{"name":"other"}"#).unwrap();

    // Remove the unprotected project's `lpm.json` and check that modern
    // `vaultId`-bearing `.links` does not block `env pair`.
    std::fs::remove_file(project.path().join("lpm.json")).unwrap();

    // `env pair` without `--yes` must reach confirmation_required (never `env_hidden.weaken_refused`).
    let pair_out = lpm(&project)
        .current_dir(&other_dir)
        .args(["env", "pair", "ABC123", "--json"])
        .output()
        .unwrap();
    assert!(!pair_out.status.success());
    let err = parse_error_json(&pair_out);
    assert_ne!(
        err["error_code"],
        lpm_common::ENV_HIDDEN_WEAKEN_REFUSED,
        "deleted unprotected project must never block env pair: {err}"
    );

    // Also simulate a legacy pre-`vaultId` `.links` file pointing to a deleted
    // checkout directory: `env pair` must still not be blocked.
    let vaults_dir = project.home().join(".lpm").join("vaults");
    for entry in std::fs::read_dir(&vaults_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("links") {
            std::fs::write(
                &path,
                br#"{"schemaVersion":1,"folders":["/nonexistent/deleted-checkout"]}"#,
            )
            .unwrap();
        }
    }
    let legacy_pair_out = lpm(&project)
        .current_dir(&other_dir)
        .args(["env", "pair", "ABC123", "--json"])
        .output()
        .unwrap();
    assert!(!legacy_pair_out.status.success());
    let legacy_err = parse_error_json(&legacy_pair_out);
    assert_ne!(
        legacy_err["error_code"],
        lpm_common::ENV_HIDDEN_WEAKEN_REFUSED,
        "legacy pre-vaultId .links for deleted unprotected project must not block env pair: {legacy_err}"
    );
}

#[tokio::test]
async fn env_rotate_key_org_enforces_cloud_share_destination_gate() {
    let project = TempProject::empty(r#"{"name":"protected-rotate-org"}"#);
    lpm(&project)
        .args(["env", "set", "API_KEY=secret_rotate_org_val"])
        .assert()
        .success();
    let mock = MockRegistry::start().await;
    lpm_vault::vault_id::write_org_sync_version_for_principal(
        project.path(),
        "acme",
        1,
        lpm_vault::vault_id::SyncPrincipal {
            registry_url: &mock.url(),
            principal_id: "org-1",
        },
    )
    .expect("bind org sync principal");
    plant_protection(&project, &[], &[], None);

    let out = lpm_protected(&project)
        .env("LPM_REGISTRY_URL", mock.url())
        .args(["env", "rotate-key", "--org", "acme", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = parse_error_json(&out);
    assert_eq!(
        err["error_code"],
        lpm_common::ENV_HIDDEN_DESTINATION_NOT_APPROVED
    );
}

#[test]
fn env_copy_under_override_marker_completes_without_deadlock_on_cold_hmac_key() {
    let project = TempProject::empty(r#"{"name":"protected-copy-marker"}"#);
    lpm(&project)
        .args(["env", "set", "NEXT_PUBLIC_SITE=https://example.com"])
        .assert()
        .success();
    plant_protection(
        &project,
        &[
            ("default", &["NEXT_PUBLIC_SITE"]),
            ("staging", &["NEXT_PUBLIC_SITE"]),
        ],
        &[],
        None,
    );

    let marker_dir = tempfile::tempdir().unwrap();
    let out = lpm_protected(&project)
        .env(
            lpm_vault::override_marker::MARKER_ENV,
            marker_dir.path().as_os_str(),
        )
        .args(["env", "copy", "default", "staging", "--json"])
        .output()
        .unwrap();
    let body = parse_json_output(&out, "env copy default staging with override marker");
    assert_eq!(body["success"], true);
    assert_eq!(
        std::fs::read_dir(marker_dir.path()).unwrap().count(),
        1,
        "env copy must record override access in the inherited marker directory"
    );
}
