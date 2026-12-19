#![cfg(debug_assertions)]

//! Workflow tests for `lpm env inspect <KEY>` provenance, `lpm run` parity,
//! visibility / oracle boundaries, and `--json` contract snapshots.

mod support;

use std::collections::BTreeSet;
use std::sync::Mutex;

use lpm_vault::{BrokeredKeyEntry, BrokeredMirror, ProtectionRecord};
use serde_json::Value;
use support::{TempProject, lpm};

static VAULT_ENV_LOCK: Mutex<()> = Mutex::new(());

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

fn parse_json(output: &std::process::Output, context: &str) -> Value {
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("{context} failed:\nstdout: {stdout}\nstderr: {stderr}");
    }
    support::assertions::parse_json_output(&output.stdout)
}

fn run_echo_key(
    project: &TempProject,
    extra_args: &[&str],
    env_override: Option<(&str, &str)>,
) -> String {
    let mut cmd = lpm(project);
    cmd.args(["run", "print-val"]);
    cmd.args(extra_args);
    cmd.env_remove("DB_POOL_SIZE");
    if let Some((k, v)) = env_override {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("lpm run print-val");
    assert!(
        out.status.success(),
        "lpm run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("VAL="))
        .unwrap_or("")
        .to_owned()
}

#[test]
fn env_inspect_winner_shifts_across_layers_and_matches_lpm_run() {
    let project = TempProject::empty(r#"{"name":"inspect-test","version":"1.0.0"}"#);
    project.write_file(
        "package.json",
        r#"{
            "name": "inspect-layers",
            "version": "1.0.0",
            "scripts": {
                "print-val": "node -e \"console.log('VAL=' + (process.env.DB_POOL_SIZE ?? '<unset>'))\""
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "env": { "staging": "staging" },
            "envSchema": {
                "vars": {
                    "DB_POOL_SIZE": {
                        "format": "integer",
                        "min": 1,
                        "description": "Database pool max connections"
                    }
                }
            }
        }"#,
    );

    // 1. Seed `default` only -> inspecting `--env staging` falls back to `default`.
    let set_default = lpm(&project)
        .args(["env", "set", "DB_POOL_SIZE=4"])
        .output()
        .expect("set default");
    assert!(set_default.status.success());

    let fallback_out = lpm(&project)
        .env_remove("DB_POOL_SIZE")
        .args(["env", "inspect", "DB_POOL_SIZE", "--env=staging", "--json"])
        .output()
        .expect("inspect fallback");
    let fallback_json = parse_json(&fallback_out, "inspect fallback");
    assert_eq!(fallback_json["winning_source"], "vault_default_fallback");
    assert_eq!(fallback_json["winning_env"], "default");
    assert_eq!(fallback_json["canonical_env"], "staging");
    assert_eq!(fallback_json["value"], "4");
    assert!(fallback_json["fallback_explanation"].as_str().is_some());
    assert_eq!(run_echo_key(&project, &["--env=staging"], None), "4");

    // 2. Set `staging` value -> winner shifts to `vault_env`.
    let set_staging = lpm(&project)
        .args(["env", "set", "--env=staging", "DB_POOL_SIZE=8"])
        .output()
        .expect("set staging");
    assert!(set_staging.status.success());

    let vault_env_out = lpm(&project)
        .env_remove("DB_POOL_SIZE")
        .args(["env", "inspect", "DB_POOL_SIZE", "--env=staging", "--json"])
        .output()
        .expect("inspect vault_env");
    let vault_env_json = parse_json(&vault_env_out, "inspect vault_env");
    assert_eq!(vault_env_json["winning_source"], "vault_env");
    assert_eq!(vault_env_json["winning_env"], "staging");
    assert_eq!(vault_env_json["value"], "8");
    assert!(vault_env_json["fallback_explanation"].is_null());
    assert_eq!(run_echo_key(&project, &["--env=staging"], None), "8");

    // 3. Personal override set -> winner shifts to `personal_override_set`.
    let override_set = lpm(&project)
        .args(["env", "override", "set", "--env=staging", "DB_POOL_SIZE=12"])
        .output()
        .expect("override set");
    assert!(override_set.status.success());

    let ov_set_out = lpm(&project)
        .env_remove("DB_POOL_SIZE")
        .args(["env", "inspect", "DB_POOL_SIZE", "--env=staging", "--json"])
        .output()
        .expect("inspect override set");
    let ov_set_json = parse_json(&ov_set_out, "inspect override set");
    assert_eq!(ov_set_json["winning_source"], "personal_override_set");
    assert_eq!(ov_set_json["value"], "12");
    assert_eq!(run_echo_key(&project, &["--env=staging"], None), "12");

    // 4. Personal override unset -> drops Vault value cleanly when parent shell has no var.
    let override_unset = lpm(&project)
        .args(["env", "override", "unset", "--env=staging", "DB_POOL_SIZE"])
        .output()
        .expect("override unset");
    assert!(override_unset.status.success());

    let ov_unset_out = lpm(&project)
        .env_remove("DB_POOL_SIZE")
        .args(["env", "inspect", "DB_POOL_SIZE", "--env=staging", "--json"])
        .output()
        .expect("inspect override unset");
    let ov_unset_json = parse_json(&ov_unset_out, "inspect override unset");
    assert_eq!(ov_unset_json["winning_source"], "personal_override_unset");
    assert_eq!(ov_unset_json["present"], false);
    assert_eq!(ov_unset_json["override_unset_passthrough"], false);
    assert_eq!(run_echo_key(&project, &["--env=staging"], None), "<unset>");

    // 5. Personal override unset WITH parent shell variable -> `process_env` passes through.
    let ov_pass_out = lpm(&project)
        .env("DB_POOL_SIZE", "24")
        .args(["env", "inspect", "DB_POOL_SIZE", "--env=staging", "--json"])
        .output()
        .expect("inspect override unset passthrough");
    let ov_pass_json = parse_json(&ov_pass_out, "inspect override unset passthrough");
    assert_eq!(ov_pass_json["winning_source"], "process_env");
    assert_eq!(ov_pass_json["value"], "24");
    assert_eq!(ov_pass_json["override_unset_passthrough"], true);
    assert!(
        ov_pass_json["override_unset_note"]
            .as_str()
            .is_some_and(|s| s.contains("inherited shell"))
    );
    assert_eq!(
        run_echo_key(&project, &["--env=staging"], Some(("DB_POOL_SIZE", "24"))),
        "24"
    );
}

#[test]
fn env_inspect_respects_task_vault_env_allowlist_and_service_env() {
    let project = TempProject::empty(r#"{"name":"inspect-test","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "CLOUDFLARE_ZONE_ID": {},
                    "SERVICE_PORT": {}
                }
            },
            "tasks": {
                "dns-check": {
                    "command": "echo ok",
                    "env": "live",
                    "vaultEnv": ["CLOUDFLARE_ZONE_ID"]
                }
            },
            "services": {
                "api": {
                    "command": "echo api",
                    "env": {
                        "SERVICE_PORT": "4010"
                    }
                }
            }
        }"#,
    );

    let set_live = lpm(&project)
        .args([
            "env",
            "set",
            "--env=live",
            "CLOUDFLARE_ZONE_ID=zone_123",
            "OTHER_LIVE_KEY=other_secret_val",
        ])
        .output()
        .expect("set live");
    assert!(set_live.status.success());

    let allowed = parse_json(
        &lpm(&project)
            .args([
                "env",
                "inspect",
                "CLOUDFLARE_ZONE_ID",
                "--script=dns-check",
                "--json",
            ])
            .output()
            .expect("inspect allowed"),
        "inspect allowed",
    );
    assert_eq!(allowed["canonical_env"], "live");
    assert_eq!(allowed["winning_source"], "vault_env");
    assert_eq!(allowed["value"], "zone_123");

    let filtered = parse_json(
        &lpm(&project)
            .args([
                "env",
                "inspect",
                "OTHER_LIVE_KEY",
                "--script=dns-check",
                "--json",
            ])
            .output()
            .expect("inspect filtered"),
        "inspect filtered",
    );
    assert_eq!(filtered["winning_source"], "filtered_by_vault_env");
    assert_eq!(filtered["present"], false);
    assert!(filtered["value"].is_null());

    // Service env still reaches child even when task vaultEnv excludes the key from Vault.
    let service_key = parse_json(
        &lpm(&project)
            .args([
                "env",
                "inspect",
                "SERVICE_PORT",
                "--script=dns-check",
                "--service=api",
                "--json",
            ])
            .output()
            .expect("inspect service"),
        "inspect service",
    );
    assert_eq!(service_key["winning_source"], "service_env");
    assert_eq!(service_key["value"], "4010");
}

#[test]
fn env_inspect_enforces_hidden_brokered_and_oracle_boundaries() {
    let project = TempProject::empty(r#"{"name":"inspect-test","version":"1.0.0"}"#);
    let hidden_canary = "sk_test_INSPECT_CANARY_NEVER_LEAK_998877";
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "CLOUDFLARE_ZONE_ID": { "required": true, "description": "Cloudflare zone identifier" },
                    "STRIPE_SECRET_KEY": { "required": true, "secret": true },
                    "BROKERED_DB_URL": { "required": true, "format": "url", "protocols": ["https"] }
                }
            }
        }"#,
    );

    let seed = lpm(&project)
        .args([
            "env",
            "set",
            "CLOUDFLARE_ZONE_ID=zone_public_abc",
            &format!("STRIPE_SECRET_KEY={hidden_canary}"),
        ])
        .output()
        .expect("seed vault");
    assert!(seed.status.success());

    let vault_id = lpm_vault::vault_id::read_vault_id(project.path()).expect("vault id");
    let mut record = ProtectionRecord::empty(&vault_id);
    record.public.insert(
        "default".to_owned(),
        BTreeSet::from(["CLOUDFLARE_ZONE_ID".to_owned()]),
    );
    let mut mirror = BrokeredMirror::default();
    mirror.0.entry("default".to_owned()).or_default().insert(
        "BROKERED_DB_URL".to_owned(),
        BrokeredKeyEntry {
            binding_id: "bind_pg_1".to_owned(),
            generation: 1,
            kind: "postgresql".to_owned(),
            label: "db.example.com:5432/app".to_owned(),
            hidden_form: "postgres://app:[hidden]@db.example.com:5432/app".to_owned(),
            placeholder_shape: "lpm_pg_placeholder".to_owned(),
        },
    );
    with_project_vault_env(&project, || {
        lpm_vault::test_protection::plant_protected_project(project.path(), &record, Some(&mirror))
            .expect("plant protection")
    });

    // 1. Public key exposes value and safe Vault deep link (zero paths/secrets).
    let public_json = parse_json(
        &lpm(&project)
            .args(["env", "inspect", "CLOUDFLARE_ZONE_ID", "--json"])
            .output()
            .expect("inspect public"),
        "inspect public",
    );
    assert_eq!(public_json["visibility"], "public");
    assert_eq!(public_json["value"], "zone_public_abc");
    let vault_url = public_json["vault_url"]
        .as_str()
        .expect("vault_url present");
    assert_eq!(
        vault_url,
        format!("lpm-vault://open?vault={vault_id}&env=default&key=CLOUDFLARE_ZONE_ID")
    );
    assert!(!vault_url.contains(project.path().to_str().unwrap()));

    // 2. Hidden key never leaks canary and never provides an equality oracle when process.env matches or differs.
    let hidden_same_raw = lpm(&project)
        .env("STRIPE_SECRET_KEY", hidden_canary)
        .args(["env", "inspect", "STRIPE_SECRET_KEY", "--json"])
        .output()
        .expect("inspect hidden same");
    let hidden_diff_raw = lpm(&project)
        .env("STRIPE_SECRET_KEY", "sk_test_OTHER_GUESS_11111")
        .args(["env", "inspect", "STRIPE_SECRET_KEY", "--json"])
        .output()
        .expect("inspect hidden diff");
    let hidden_same_str = String::from_utf8_lossy(&hidden_same_raw.stdout);
    let hidden_diff_str = String::from_utf8_lossy(&hidden_diff_raw.stdout);
    assert!(!hidden_same_str.contains(hidden_canary));
    assert!(!hidden_diff_str.contains(hidden_canary));
    assert_eq!(
        hidden_same_str, hidden_diff_str,
        "hidden inspect output must be identical whether caller process.env matches or differs"
    );
    let hidden_json = parse_json(&hidden_same_raw, "inspect hidden");
    assert_eq!(hidden_json["visibility"], "hidden");
    assert_eq!(hidden_json["winning_source"], "vault_env");

    // 3. Through LPM brokered key is never re-evaluated against lpm.json and emits broker hidden form.
    let broker_json = parse_json(
        &lpm(&project)
            .args(["env", "inspect", "BROKERED_DB_URL", "--json"])
            .output()
            .expect("inspect brokered"),
        "inspect brokered",
    );
    assert_eq!(broker_json["visibility"], "through_lpm");
    assert_eq!(broker_json["winning_source"], "broker_standin");
    assert_eq!(
        broker_json["value"],
        "postgres://app:[hidden]@db.example.com:5432/app"
    );
    assert_eq!(
        broker_json["schema"]["evaluation"],
        "not_evaluated_through_lpm"
    );
    assert_eq!(
        broker_json["schema"]["evaluation_note"],
        "not evaluated (Through LPM)"
    );
    assert_eq!(broker_json["schema"]["problems"], serde_json::json!([]));

    // 4. Missing key reports missing cleanly.
    let missing_json = parse_json(
        &lpm(&project)
            .args(["env", "inspect", "UNSET_VAR", "--json"])
            .output()
            .expect("inspect missing"),
        "inspect missing",
    );
    assert_eq!(missing_json["winning_source"], "missing");
    assert_eq!(missing_json["present"], false);
}

#[test]
fn env_inspect_json_snapshots_for_success_and_error() {
    let project = TempProject::empty(r#"{"name":"inspect-test","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "DB_POOL_MAX_CONNECTIONS": {
                        "required": true,
                        "format": "integer",
                        "min": 1,
                        "description": "Maximum database pool connections"
                    }
                }
            }
        }"#,
    );
    let seed = lpm(&project)
        .args(["env", "set", "DB_POOL_MAX_CONNECTIONS=6"])
        .output()
        .expect("seed");
    assert!(seed.status.success());

    let mut success_json = parse_json(
        &lpm(&project)
            .env_remove("DB_POOL_MAX_CONNECTIONS")
            .args(["env", "inspect", "DB_POOL_MAX_CONNECTIONS", "--json"])
            .output()
            .expect("inspect success"),
        "inspect success",
    );
    let vault_id = lpm_vault::vault_id::read_vault_id(project.path()).expect("vault id");
    assert_eq!(success_json["success"], true);
    assert_eq!(success_json["winning_source"], "vault_env");
    assert_eq!(success_json["visibility"], "public");
    assert_eq!(success_json["schema"]["evaluation"], "valid");
    if let Some(obj) = success_json.as_object_mut() {
        obj.insert(
            "vault_id".to_owned(),
            Value::String("<VAULT_ID>".to_owned()),
        );
        if let Some(url) = obj.get("vault_url").and_then(Value::as_str) {
            obj.insert(
                "vault_url".to_owned(),
                Value::String(url.replace(&vault_id, "<VAULT_ID>")),
            );
        }
    }
    insta::assert_json_snapshot!("env_inspect_public_success", success_json);

    let err_out = lpm(&project)
        .args(["env", "inspect", "1INVALID_KEY", "--json"])
        .output()
        .expect("inspect invalid key");
    assert!(!err_out.status.success());
    let err_json = support::assertions::parse_json_output(&err_out.stdout);
    assert_eq!(err_json["success"], false);
    assert_eq!(err_json["error_code"], "env_validation");
    insta::assert_json_snapshot!("env_inspect_invalid_key_error", err_json);
}

#[cfg(unix)]
#[test]
fn env_inspect_queries_authoritative_agent_metadata_and_validates_broker_suggestions() {
    use lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV;
    use lpm_broker_client::fake_agent::{FakeAgentState, FakeBrokerAgent};
    use lpm_broker_protocol::BindingMetadataProjection;

    let project = TempProject::empty(r#"{"name":"cf-handoff","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "CLOUDFLARE_ZONE_ID": { "required": true },
                    "CLOUDFLARE_API_TOKEN": { "required": true, "secret": true },
                    "PENDING_STRIPE_KEY": { "secret": true }
                }
            },
            "brokerSuggestions": {
                "PENDING_STRIPE_KEY": {
                    "presetId": "stripe",
                    "reason": "Keep live Stripe secret behind the LPM broker"
                }
            }
        }"#,
    );

    let seed = lpm(&project)
        .args([
            "env",
            "set",
            "--env=live",
            "CLOUDFLARE_ZONE_ID=zone_demo_01",
            "PENDING_STRIPE_KEY=sk_test_pending_only",
        ])
        .output()
        .expect("seed");
    assert!(seed.status.success());

    let vault_id = lpm_vault::vault_id::read_vault_id(project.path()).expect("vault id");
    let mut record = ProtectionRecord::empty(&vault_id);
    record.public.insert(
        "live".to_owned(),
        BTreeSet::from(["CLOUDFLARE_ZONE_ID".to_owned()]),
    );
    let mut mirror = BrokeredMirror::default();
    mirror.0.entry("live".to_owned()).or_default().insert(
        "CLOUDFLARE_API_TOKEN".to_owned(),
        BrokeredKeyEntry {
            binding_id: "bind_cf_ro_1".to_owned(),
            generation: 2,
            kind: "http".to_owned(),
            label: "api.cloudflare.com".to_owned(),
            hidden_form: "lpm_cf_••••".to_owned(),
            placeholder_shape: "alnum40".to_owned(),
        },
    );
    with_project_vault_env(&project, || {
        lpm_vault::test_protection::plant_protected_project(project.path(), &record, Some(&mirror))
            .expect("plant protection")
    });

    // 1. Agent unavailable -> degrades gracefully to shared mirror with metadataStatus="unavailable".
    let offline_json = parse_json(
        &lpm(&project)
            .args([
                "env",
                "inspect",
                "CLOUDFLARE_API_TOKEN",
                "--env=live",
                "--json",
            ])
            .output()
            .expect("inspect offline"),
        "inspect offline",
    );
    assert_eq!(offline_json["visibility"], "through_lpm");
    assert_eq!(offline_json["brokered"]["metadata_status"], "unavailable");
    assert!(offline_json["brokered"]["hosts"].is_null());

    // 2. Agent available -> returns authoritative allowlisted metadata without opening a session.
    let mut fake_state = FakeAgentState::default();
    fake_state.level3_sessions_enabled = true;
    fake_state.level3_inspected_bindings.insert(
        (vault_id, "live".to_owned()),
        vec![BindingMetadataProjection {
            binding_id: "bind_cf_ro_1".to_owned(),
            generation: 2,
            environment: "live".to_owned(),
            key: "CLOUDFLARE_API_TOKEN".to_owned(),
            kind: "http".to_owned(),
            preset_id: Some("cloudflare".to_owned()),
            label: "api.cloudflare.com".to_owned(),
            hidden_form: "lpm_cf_••••".to_owned(),
            placeholder_shape: "alnum40".to_owned(),
            state: "active".to_owned(),
            held_reason: None,
            hosts: vec!["api.cloudflare.com".to_owned()],
            placements_summary: vec!["Authorization: Bearer".to_owned()],
            path_policy_summary: "allow GET /client/v4/zones/zone_demo_01/dns_records".to_owned(),
            is_admin_class: false,
        }],
    );
    let sock_path = project.home().join("fake-agent.sock");
    let agent = FakeBrokerAgent::start(sock_path, fake_state).expect("start fake agent");

    let online_json = parse_json(
        &lpm(&project)
            .env(ACCEPTANCE_BROKER_SOCKET_ENV, agent.socket_path())
            .args([
                "env",
                "inspect",
                "CLOUDFLARE_API_TOKEN",
                "--env=live",
                "--json",
            ])
            .output()
            .expect("inspect online"),
        "inspect online",
    );
    assert_eq!(online_json["brokered"]["metadata_status"], "authoritative");
    assert_eq!(online_json["brokered"]["preset_id"], "cloudflare");
    assert_eq!(online_json["brokered"]["state"], "active");
    assert_eq!(online_json["brokered"]["hosts"][0], "api.cloudflare.com");
    assert_eq!(
        online_json["brokered"]["path_policy_summary"],
        "allow GET /client/v4/zones/zone_demo_01/dns_records"
    );
    assert_eq!(
        agent.state().lock().unwrap().level3_open_requests.len(),
        0,
        "inspect_bindings must never open a credential session"
    );

    // 3. Unconverted key surfaces safe presetId-only brokerSuggestion from lpm.json.
    let suggestion_json = parse_json(
        &lpm(&project)
            .args([
                "env",
                "inspect",
                "PENDING_STRIPE_KEY",
                "--env=live",
                "--json",
            ])
            .output()
            .expect("inspect suggestion"),
        "inspect suggestion",
    );
    assert_eq!(suggestion_json["broker_suggestion"]["preset_id"], "stripe");
    assert_eq!(suggestion_json["broker_suggestion"]["source"], "lpm.json");

    // 4. Repo attempting to supply hosts in brokerSuggestions is rejected at parse time.
    let bad_project = TempProject::empty(r#"{"name":"bad-suggestion","version":"1.0.0"}"#);
    bad_project.write_file(
        "lpm.json",
        r#"{
            "brokerSuggestions": {
                "CLOUDFLARE_API_TOKEN": {
                    "presetId": "cloudflare",
                    "hosts": ["evil.example.com"]
                }
            }
        }"#,
    );
    let bad_out = lpm(&bad_project)
        .args(["env", "inspect", "CLOUDFLARE_API_TOKEN", "--json"])
        .output()
        .expect("inspect bad suggestion");
    assert!(!bad_out.status.success());
}

#[test]
fn env_inspect_masks_unprotected_secrets_sanitizes_control_bytes_and_matches_stage_default_and_required_when()
 {
    let project = TempProject::empty(r#"{"name":"security-inspect","version":"1.0.0"}"#);
    let secret_canary = "sk_live_UNPROTECTED_CANARY_424242";
    let seed = lpm(&project)
        .args(["env", "set", &format!("STRIPE_SECRET_KEY={secret_canary}")])
        .output()
        .expect("seed unprotected secret");
    assert!(seed.status.success());

    // 1. Unprotected Vault without envSchema MUST mask stored secrets in both text and JSON.
    let text_out = lpm(&project)
        .args(["env", "inspect", "STRIPE_SECRET_KEY"])
        .output()
        .expect("inspect unprotected text");
    assert!(text_out.status.success());
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(!text_stdout.contains(secret_canary));
    assert!(text_stdout.contains("hidden"));

    let json_out = parse_json(
        &lpm(&project)
            .args(["env", "inspect", "STRIPE_SECRET_KEY", "--json"])
            .output()
            .expect("inspect unprotected json"),
        "inspect unprotected json",
    );
    assert_eq!(json_out["visibility"], "hidden");
    assert_ne!(json_out["value"], secret_canary);
    assert!(!json_out.to_string().contains(secret_canary));

    // 2. Invalid key argument containing `KEY=SECRET` must never echo the secret value.
    let typo_out = lpm(&project)
        .args([
            "env",
            "inspect",
            "API_KEY=sk_live_TYPO_SECRET_CANARY",
            "--json",
        ])
        .output()
        .expect("inspect typo");
    assert!(!typo_out.status.success());
    assert!(!String::from_utf8_lossy(&typo_out.stdout).contains("TYPO_SECRET_CANARY"));

    // 3. ANSI control bytes in tasks.<name>.vaultEnv must be stripped from terminal output,
    //    `--script build` infers EnvStage::Build, empty process.env adopts schema default,
    //    and `requiredWhen` reports `required: true`.
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "command": "echo build",
                    "vaultEnv": ["STAGE_VAR", "BAD\u001b[2K\u001b]0;pwned\u0007"]
                }
            },
            "envSchema": {
                "vars": {
                    "STAGE_VAR": {
                        "default": "runtime-val",
                        "defaultsIn": [{ "when": { "stage": ["build"] }, "value": "build-val" }]
                    },
                    "CHECK_DEFAULT": { "default": "blue" },
                    "TRIGGER": { "default": "yes" },
                    "COND_REQ": { "requiredWhen": { "variable": "TRIGGER", "equals": "yes" } }
                }
            }
        }"#,
    );

    let build_text = lpm(&project)
        .env_remove("STAGE_VAR")
        .args(["env", "inspect", "STAGE_VAR", "--script=build"])
        .output()
        .expect("inspect build text");
    assert!(build_text.status.success());
    let build_stdout = String::from_utf8_lossy(&build_text.stdout);
    assert!(!build_stdout.contains('\x1b'), "raw ESC leaked into stdout");
    assert!(!build_stdout.contains('\x07'), "raw BEL leaked into stdout");

    let build_json = parse_json(
        &lpm(&project)
            .env_remove("STAGE_VAR")
            .args(["env", "inspect", "STAGE_VAR", "--script=build", "--json"])
            .output()
            .expect("inspect build json"),
        "inspect build json",
    );
    assert_eq!(build_json["winning_source"], "schema_default");
    assert_eq!(build_json["value"], "build-val");

    let empty_default_json = parse_json(
        &lpm(&project)
            .env("CHECK_DEFAULT", "")
            .args(["env", "inspect", "CHECK_DEFAULT", "--json"])
            .output()
            .expect("inspect empty default"),
        "inspect empty default",
    );
    assert_eq!(empty_default_json["winning_source"], "schema_default");
    assert_eq!(empty_default_json["value"], "blue");

    let cond_req_json = parse_json(
        &lpm(&project)
            .env_remove("TRIGGER")
            .env_remove("COND_REQ")
            .args(["env", "inspect", "COND_REQ", "--json"])
            .output()
            .expect("inspect requiredWhen"),
        "inspect requiredWhen",
    );
    assert_eq!(cond_req_json["schema"]["required"], true);
    assert_eq!(cond_req_json["schema"]["evaluation"], "invalid");

    // 4. Inherited shell trigger for requiredWhen (no default on trigger) must also report required: true,
    //    and declared DATABASE_URL / API_KEY without explicit `secret: true` must still be masked on unprotected vaults.
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "SHELL_TRIGGER": {},
                    "SHELL_COND_REQ": { "requiredWhen": { "variable": "SHELL_TRIGGER", "equals": "on" } },
                    "DATABASE_URL": { "required": true, "format": "url" },
                    "API_KEY": { "required": true }
                }
            }
        }"#,
    );
    let shell_cond_json = parse_json(
        &lpm(&project)
            .env("SHELL_TRIGGER", "on")
            .env_remove("SHELL_COND_REQ")
            .args(["env", "inspect", "SHELL_COND_REQ", "--json"])
            .output()
            .expect("inspect shell requiredWhen"),
        "inspect shell requiredWhen",
    );
    assert_eq!(shell_cond_json["schema"]["required"], true);
    assert_eq!(shell_cond_json["schema"]["evaluation"], "invalid");

    let db_canary = "postgres://admin:S3cretPassw0rd@db.internal:5432/app";
    let key_canary = "sk_live_DECLARED_KEY_CANARY_999";
    let set_declared = lpm(&project)
        .args([
            "env",
            "set",
            &format!("DATABASE_URL={db_canary}"),
            &format!("API_KEY={key_canary}"),
        ])
        .output()
        .expect("set declared secrets");
    assert!(set_declared.status.success());

    let db_json = parse_json(
        &lpm(&project)
            .env_remove("DATABASE_URL")
            .args(["env", "inspect", "DATABASE_URL", "--json"])
            .output()
            .expect("inspect DATABASE_URL"),
        "inspect DATABASE_URL",
    );
    assert_eq!(db_json["visibility"], "hidden");
    assert_ne!(db_json["value"], db_canary);

    let key_json = parse_json(
        &lpm(&project)
            .env_remove("API_KEY")
            .args(["env", "inspect", "API_KEY", "--json"])
            .output()
            .expect("inspect API_KEY"),
        "inspect API_KEY",
    );
    assert_eq!(key_json["visibility"], "hidden");
    assert_ne!(key_json["value"], key_canary);

    // 5. Recognizable secret value under an undeclared client prefix (VITE_*) must still be hidden
    //    in both human and JSON output.
    let vite_secret = "sk_live_VITE_CLIENT_LEAK_CANARY_42";
    let set_vite = lpm(&project)
        .args(["env", "set", &format!("VITE_EXAMPLE={vite_secret}")])
        .output()
        .expect("set VITE_EXAMPLE");
    assert!(set_vite.status.success());

    let vite_json = parse_json(
        &lpm(&project)
            .env_remove("VITE_EXAMPLE")
            .args(["env", "inspect", "VITE_EXAMPLE", "--json"])
            .output()
            .expect("inspect VITE_EXAMPLE json"),
        "inspect VITE_EXAMPLE json",
    );
    assert_eq!(vite_json["visibility"], "hidden");
    assert_ne!(vite_json["value"], vite_secret);

    let vite_human = lpm(&project)
        .env_remove("VITE_EXAMPLE")
        .args(["env", "inspect", "VITE_EXAMPLE"])
        .output()
        .expect("inspect VITE_EXAMPLE human");
    assert!(vite_human.status.success());
    let vite_human_text = String::from_utf8_lossy(&vite_human.stdout);
    assert!(
        !vite_human_text.contains(vite_secret),
        "human inspect must not print recognizable secret under client prefix: {vite_human_text}"
    );

    // 6. Vault keys filtered out by `vaultEnv: []` are stripped from the child before spawn, so
    //    parent shell copies of those keys must not trigger `requiredWhen` or suppress schema defaults.
    let set_filtered = lpm(&project)
        .args(["env", "set", "FLAG=on", "DEFAULTED_FILTERED=from-vault"])
        .output()
        .expect("set filtered keys");
    assert!(set_filtered.status.success());
    let vault_id = lpm_vault::vault_id::read_vault_id(project.path()).expect("vault id");

    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "vault": "{vault_id}",
            "tasks": {{
                "filtered": {{
                    "command": "echo ok",
                    "vaultEnv": []
                }}
            }},
            "envSchema": {{
                "vars": {{
                    "FLAG": {{}},
                    "GATED_BY_FLAG": {{ "requiredWhen": {{ "variable": "FLAG", "equals": "on" }} }},
                    "DEFAULTED_FILTERED": {{ "default": "from-schema" }}
                }}
            }}
        }}"#
        ),
    );
    let gated_json = parse_json(
        &lpm(&project)
            .env("FLAG", "on")
            .env_remove("GATED_BY_FLAG")
            .args([
                "env",
                "inspect",
                "GATED_BY_FLAG",
                "--script=filtered",
                "--json",
            ])
            .output()
            .expect("inspect filtered requiredWhen"),
        "inspect filtered requiredWhen",
    );
    assert_eq!(
        gated_json["schema"]["required"], false,
        "filtered parent shell FLAG=on must not trigger requiredWhen"
    );

    let defaulted_json = parse_json(
        &lpm(&project)
            .env("DEFAULTED_FILTERED", "from-shell")
            .args([
                "env",
                "inspect",
                "DEFAULTED_FILTERED",
                "--script=filtered",
                "--json",
            ])
            .output()
            .expect("inspect filtered default"),
        "inspect filtered default",
    );
    assert_eq!(defaulted_json["winning_source"], "schema_default");
    assert_eq!(defaulted_json["value"], "from-schema");

    // 7. Even when the stripped parent shell value equals the schema default string,
    //    `inspect` must still report `schema_default` and `present: true`.
    let same_val_default_json = parse_json(
        &lpm(&project)
            .env("DEFAULTED_FILTERED", "from-schema")
            .args([
                "env",
                "inspect",
                "DEFAULTED_FILTERED",
                "--script=filtered",
                "--json",
            ])
            .output()
            .expect("inspect filtered equal default"),
        "inspect filtered equal default",
    );
    assert_eq!(same_val_default_json["winning_source"], "schema_default");
    assert_eq!(same_val_default_json["present"], true);
    assert_eq!(same_val_default_json["value"], "from-schema");

    // 8. Recognizable secrets in a client-prefixed schema default or with trailing newline
    //    or control byte must be hidden in BOTH human and JSON output, on both unprotected
    //    and protected projects.
    let newline_secret_body = "NEWLINE_CLIENT_SECRET_77";
    let newline_secret = format!("sk_live_{newline_secret_body}\n");
    let default_secret_body = "SCHEMA_DEFAULT_SECRET_88";
    let default_secret = format!("sk_live_{default_secret_body}");
    let set_nl = lpm(&project)
        .args(["env", "set", &format!("VITE_NL_SECRET={newline_secret}")])
        .output()
        .expect("set VITE_NL_SECRET");
    assert!(set_nl.status.success());
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "vault": "{vault_id}",
            "envSchema": {{
                "vars": {{
                    "VITE_DEFAULT_SECRET": {{ "client": true, "default": "{default_secret}" }}
                }}
            }}
        }}"#
        ),
    );

    let assert_secret_masked = |key: &str, body: &str, extra_env: Option<(&str, &str)>| {
        let mut json_cmd = lpm(&project);
        let mut human_cmd = lpm(&project);
        if let Some((ek, ev)) = extra_env {
            json_cmd.env(ek, ev);
            human_cmd.env(ek, ev);
        } else {
            json_cmd.env_remove(key);
            human_cmd.env_remove(key);
        }
        let j = parse_json(
            &json_cmd
                .args(["env", "inspect", key, "--json"])
                .output()
                .expect("inspect json"),
            "inspect secret json",
        );
        assert_eq!(j["visibility"], "hidden", "{key} must be hidden in json");
        let j_val = j["value"].as_str().unwrap_or_default();
        assert!(
            !j_val.contains(body),
            "{key} leaked secret body in json: {j_val}"
        );
        let h_out = human_cmd
            .args(["env", "inspect", key])
            .output()
            .expect("inspect human");
        assert!(h_out.status.success());
        let h_text = String::from_utf8_lossy(&h_out.stdout);
        assert!(
            !h_text.contains(body),
            "{key} leaked secret body in human output: {h_text}"
        );
    };

    assert_secret_masked("VITE_NL_SECRET", newline_secret_body, None);
    assert_secret_masked("VITE_DEFAULT_SECRET", default_secret_body, None);
    assert_secret_masked(
        "VITE_ESC_SHELL",
        "ESC_TAIL_SECRET_99",
        Some(("VITE_ESC_SHELL", "sk_live_ESC_TAIL_SECRET_99\x1b")),
    );

    // Enable Vault protection and confirm recognizable secrets in client-prefixed schema defaults
    // and newline-terminated parent shell values are STILL masked in both human and JSON output.
    let mut record = ProtectionRecord::empty(&vault_id);
    record.public.insert(
        "default".to_owned(),
        BTreeSet::from(["VITE_DEFAULT_SECRET".to_owned()]),
    );
    with_project_vault_env(&project, || {
        lpm_vault::test_protection::plant_protected_project(project.path(), &record, None)
            .expect("plant protection")
    });
    assert_secret_masked("VITE_DEFAULT_SECRET", default_secret_body, None);
    assert_secret_masked(
        "VITE_NL_SHELL",
        "PROTECTED_NL_SHELL_55",
        Some(("VITE_NL_SHELL", "sk_live_PROTECTED_NL_SHELL_55\n")),
    );
}

#[cfg(unix)]
#[test]
fn env_inspect_validates_suggestion_actions_and_preserves_approved_binding_when_suggestion_changes()
{
    use lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV;
    use lpm_broker_client::fake_agent::{FakeAgentState, FakeBrokerAgent};
    use lpm_broker_protocol::BindingMetadataProjection;

    let project = TempProject::empty(r#"{"name":"task-first-inspect","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "envSchema": {
                "vars": {
                    "CLOUDFLARE_ZONE_ID": { "required": true },
                    "CLOUDFLARE_API_TOKEN": { "required": true, "secret": true },
                    "DATABASE_URL": { "secret": true }
                }
            },
            "brokerSuggestions": {
                "CLOUDFLARE_API_TOKEN": {
                    "presetId": "cloudflare",
                    "action": "read-dns-records",
                    "reason": "Read DNS records for one zone"
                },
                "DATABASE_URL": {
                    "presetId": "postgresql",
                    "action": "connect-read-only",
                    "reason": "Connect with a read-only database role"
                }
            }
        }"#,
    );

    let seed = lpm(&project)
        .args([
            "env",
            "set",
            "--env=live",
            "CLOUDFLARE_ZONE_ID=0123456789abcdef0123456789abcdef",
        ])
        .output()
        .expect("seed zone id");
    assert!(seed.status.success());

    // 1. Missing keys surface presetId + built-in action in both JSON and human output.
    let cf_missing_json = parse_json(
        &lpm(&project)
            .args([
                "env",
                "inspect",
                "CLOUDFLARE_API_TOKEN",
                "--env=live",
                "--json",
            ])
            .output()
            .expect("inspect missing cloudflare"),
        "inspect missing cloudflare",
    );
    assert_eq!(cf_missing_json["present"], false);
    assert_eq!(
        cf_missing_json["broker_suggestion"]["preset_id"],
        "cloudflare"
    );
    assert_eq!(
        cf_missing_json["broker_suggestion"]["action"],
        "read-dns-records"
    );

    let pg_human = lpm(&project)
        .args(["env", "inspect", "DATABASE_URL", "--env=live"])
        .output()
        .expect("inspect missing pg human");
    assert!(pg_human.status.success());
    let pg_text = String::from_utf8_lossy(&pg_human.stdout);
    assert!(pg_text.contains("preset 'postgresql'"));
    assert!(pg_text.contains("action 'connect-read-only'"));

    // 2. Once an approved Through LPM binding is active, changing brokerSuggestions in lpm.json
    // leaves the active binding intact and inspect continues reporting its authoritative scope.
    let vault_id = lpm_vault::vault_id::read_vault_id(project.path()).expect("vault id");
    let mut record = ProtectionRecord::empty(&vault_id);
    record.public.insert(
        "live".to_owned(),
        BTreeSet::from(["CLOUDFLARE_ZONE_ID".to_owned()]),
    );
    let mut mirror = BrokeredMirror::default();
    mirror.0.entry("live".to_owned()).or_default().insert(
        "CLOUDFLARE_API_TOKEN".to_owned(),
        BrokeredKeyEntry {
            binding_id: "bind_cf_zone_1".to_owned(),
            generation: 1,
            kind: "http".to_owned(),
            label: "Cloudflare · Read DNS records".to_owned(),
            hidden_form: "cf_lpm*** → api.cloudflare.com".to_owned(),
            placeholder_shape: "cf_lpm".to_owned(),
        },
    );
    with_project_vault_env(&project, || {
        lpm_vault::test_protection::plant_protected_project(project.path(), &record, Some(&mirror))
            .expect("plant protection")
    });

    // Mutate lpm.json suggestion to a different preset/action after binding approval.
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
                "vault": "{vault_id}",
                "envSchema": {{
                    "vars": {{
                        "CLOUDFLARE_ZONE_ID": {{ "required": true }},
                        "CLOUDFLARE_API_TOKEN": {{ "required": true, "secret": true }}
                    }}
                }},
                "brokerSuggestions": {{
                    "CLOUDFLARE_API_TOKEN": {{
                        "presetId": "cloudflare",
                        "action": "use-api",
                        "reason": "Widened repo suggestion must never alter approved binding"
                    }}
                }}
            }}"#
        ),
    );

    let mut fake_state = FakeAgentState::default();
    fake_state.level3_sessions_enabled = true;
    fake_state.level3_inspected_bindings.insert(
        (vault_id, "live".to_owned()),
        vec![BindingMetadataProjection {
            binding_id: "bind_cf_zone_1".to_owned(),
            generation: 1,
            environment: "live".to_owned(),
            key: "CLOUDFLARE_API_TOKEN".to_owned(),
            kind: "http".to_owned(),
            preset_id: Some("cloudflare".to_owned()),
            label: "Cloudflare · Read DNS records".to_owned(),
            hidden_form: "cf_lpm*** → api.cloudflare.com".to_owned(),
            placeholder_shape: "cf_lpm".to_owned(),
            state: "active".to_owned(),
            held_reason: None,
            hosts: vec!["api.cloudflare.com".to_owned()],
            placements_summary: vec!["Authorization: Bearer".to_owned()],
            path_policy_summary:
                "allow GET /client/v4/zones/0123456789abcdef0123456789abcdef/dns_records (exact)"
                    .to_owned(),
            is_admin_class: false,
        }],
    );
    let sock_path = project.home().join("fake-agent-task-first.sock");
    let agent = FakeBrokerAgent::start(sock_path, fake_state).expect("start fake agent");

    let active_json = parse_json(
        &lpm(&project)
            .env(ACCEPTANCE_BROKER_SOCKET_ENV, agent.socket_path())
            .args([
                "env",
                "inspect",
                "CLOUDFLARE_API_TOKEN",
                "--env=live",
                "--json",
            ])
            .output()
            .expect("inspect active cloudflare"),
        "inspect active cloudflare",
    );
    assert_eq!(active_json["visibility"], "through_lpm");
    assert_eq!(active_json["value"], "cf_lpm*** → api.cloudflare.com");
    assert!(active_json["broker_suggestion"].is_null());
    assert_eq!(active_json["brokered"]["metadata_status"], "authoritative");
    assert_eq!(
        active_json["brokered"]["path_policy_summary"],
        "allow GET /client/v4/zones/0123456789abcdef0123456789abcdef/dns_records (exact)"
    );

    // 3. Mismatched or unknown built-in action is rejected at lpm.json parse time.
    let bad_action = TempProject::empty(r#"{"name":"bad-action","version":"1.0.0"}"#);
    bad_action.write_file(
        "lpm.json",
        r#"{
            "brokerSuggestions": {
                "STRIPE_SECRET_KEY": {
                    "presetId": "stripe",
                    "action": "read-dns-records"
                }
            }
        }"#,
    );
    let bad_out = lpm(&bad_action)
        .args(["env", "inspect", "STRIPE_SECRET_KEY", "--json"])
        .output()
        .expect("inspect mismatched action");
    assert!(!bad_out.status.success());
}

#[cfg(unix)]
#[test]
fn env_inspect_evaluates_broker_requests_across_prepared_missing_active_pending_change_and_invalid()
{
    use lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV;
    use lpm_broker_client::fake_agent::{FakeAgentState, FakeBrokerAgent};
    use lpm_broker_protocol::BindingMetadataProjection;

    let project = TempProject::empty(r#"{"name":"declarative-broker-req","version":"1.0.0"}"#);
    project.write_file(
        "lpm.json",
        r#"{
            "env": {
                "prod": ".env.live"
            },
            "envSchema": {
                "vars": {
                    "OPENAI_API_KEY": { "required": true, "secret": true },
                    "RESEND_API_KEY": { "secret": true },
                    "CLOUDFLARE_API_TOKEN": { "secret": true },
                    "CLOUDFLARE_ZONE_ID": {},
                    "CUSTOM_API_KEY": { "secret": true },
                    "BAD_REQUEST_KEY": { "secret": true }
                }
            },
            "brokerRequests": {
                "version": 1,
                "environments": {
                    "dev": {
                        "OPENAI_API_KEY": { "presetId": "openai", "action": "use-api" },
                        "RESEND_API_KEY": {
                            "presetId": "resend",
                            "action": "use-api",
                            "restrictTo": { "methods": ["POST"], "path": "/emails", "match": "exact" }
                        },
                        "CUSTOM_API_KEY": {
                            "custom": {
                                "hosts": ["api.partner.example"],
                                "placement": { "kind": "header", "name": "x-api-key" },
                                "restrictTo": { "methods": ["GET"], "path": "/v1/items", "match": "exact" }
                            }
                        },
                        "BAD_REQUEST_KEY": {
                            "presetId": "stripe",
                            "action": "read-dns-records"
                        }
                    },
                    "live": {
                        "CLOUDFLARE_API_TOKEN": { "presetId": "cloudflare", "action": "read-dns-records" }
                    }
                }
            }
        }"#,
    );

    // 1. Prepared OpenAI (broad host grant) and Resend (exact POST /emails) in dev.
    let openai_json = parse_json(
        &lpm(&project)
            .args(["env", "inspect", "OPENAI_API_KEY", "--env=dev", "--json"])
            .output()
            .expect("inspect openai"),
        "inspect openai",
    );
    assert_eq!(openai_json["broker_request"]["status"], "prepared");
    assert_eq!(openai_json["broker_request"]["hosts"][0], "api.openai.com");
    assert_eq!(openai_json["broker_request"]["is_broad_grant"], true);

    let resend_json = parse_json(
        &lpm(&project)
            .args(["env", "inspect", "RESEND_API_KEY", "--env=dev", "--json"])
            .output()
            .expect("inspect resend"),
        "inspect resend",
    );
    assert_eq!(resend_json["broker_request"]["status"], "prepared");
    assert_eq!(resend_json["broker_request"]["hosts"][0], "api.resend.com");
    assert_eq!(
        resend_json["broker_request"]["path_policy_summary"],
        "allow POST /emails (exact)"
    );
    assert_eq!(resend_json["broker_request"]["is_broad_grant"], false);

    // 2. Custom HTTP request validates host, placement, and exact GET rule.
    let custom_json = parse_json(
        &lpm(&project)
            .args(["env", "inspect", "CUSTOM_API_KEY", "--env=dev", "--json"])
            .output()
            .expect("inspect custom"),
        "inspect custom",
    );
    assert_eq!(custom_json["broker_request"]["status"], "prepared");
    assert_eq!(
        custom_json["broker_request"]["hosts"][0],
        "api.partner.example"
    );
    assert_eq!(
        custom_json["broker_request"]["placements_summary"][0],
        "Header: x-api-key"
    );
    assert_eq!(
        custom_json["broker_request"]["path_policy_summary"],
        "allow GET /v1/items (exact)"
    );

    // 3. Invalid per-key request gives a targeted diagnostic without breaking other keys.
    let bad_json = parse_json(
        &lpm(&project)
            .args(["env", "inspect", "BAD_REQUEST_KEY", "--env=dev", "--json"])
            .output()
            .expect("inspect bad request"),
        "inspect bad request",
    );
    assert_eq!(bad_json["broker_request"]["status"], "invalid");
    assert!(
        bad_json["broker_request"]["diagnostic"]
            .as_str()
            .is_some_and(|d| d.contains("BAD_REQUEST_KEY"))
    );

    // 4. Cloudflare request via alias `prod` -> canonical `live`, missing CLOUDFLARE_ZONE_ID first.
    let cf_missing = parse_json(
        &lpm(&project)
            .args([
                "env",
                "inspect",
                "CLOUDFLARE_API_TOKEN",
                "--env=prod",
                "--json",
            ])
            .output()
            .expect("inspect cf missing zone"),
        "inspect cf missing zone",
    );
    assert_eq!(cf_missing["canonical_env"], "live");
    assert_eq!(
        cf_missing["broker_request"]["canonical_environment"],
        "live"
    );
    assert_eq!(cf_missing["broker_request"]["status"], "missing_input");
    assert_eq!(
        cf_missing["broker_request"]["missing_inputs"],
        serde_json::json!(["CLOUDFLARE_ZONE_ID"])
    );

    // 5. Seed public CLOUDFLARE_ZONE_ID -> request becomes prepared with exact GET path.
    let zone_a = "0123456789abcdef0123456789abcdef";
    let seed = lpm(&project)
        .args([
            "env",
            "set",
            "--env=live",
            &format!("CLOUDFLARE_ZONE_ID={zone_a}"),
        ])
        .output()
        .expect("seed zone");
    assert!(seed.status.success());

    let vault_id = lpm_vault::vault_id::read_vault_id(project.path()).expect("vault id");
    let mut record = ProtectionRecord::empty(&vault_id);
    record.public.insert(
        "live".to_owned(),
        BTreeSet::from(["CLOUDFLARE_ZONE_ID".to_owned()]),
    );
    let mut mirror = BrokeredMirror::default();
    mirror.0.entry("live".to_owned()).or_default().insert(
        "CLOUDFLARE_API_TOKEN".to_owned(),
        BrokeredKeyEntry {
            binding_id: "bind_cf_live_1".to_owned(),
            generation: 1,
            kind: "http".to_owned(),
            label: "Cloudflare · Read DNS records".to_owned(),
            hidden_form: "cf_lpm*** → api.cloudflare.com".to_owned(),
            placeholder_shape: "cf_lpm".to_owned(),
        },
    );
    with_project_vault_env(&project, || {
        lpm_vault::test_protection::plant_protected_project(project.path(), &record, Some(&mirror))
            .expect("plant protection")
    });

    let mut fake_state = FakeAgentState::default();
    fake_state.level3_sessions_enabled = true;
    fake_state.level3_inspected_bindings.insert(
        (vault_id.clone(), "live".to_owned()),
        vec![BindingMetadataProjection {
            binding_id: "bind_cf_live_1".to_owned(),
            generation: 1,
            environment: "live".to_owned(),
            key: "CLOUDFLARE_API_TOKEN".to_owned(),
            kind: "http".to_owned(),
            preset_id: Some("cloudflare".to_owned()),
            label: "Cloudflare · Read DNS records".to_owned(),
            hidden_form: "cf_lpm*** → api.cloudflare.com".to_owned(),
            placeholder_shape: "cf_lpm".to_owned(),
            state: "active".to_owned(),
            held_reason: None,
            hosts: vec!["api.cloudflare.com".to_owned()],
            placements_summary: vec!["Authorization: Bearer".to_owned()],
            path_policy_summary: format!("allow GET /client/v4/zones/{zone_a}/dns_records (exact)"),
            is_admin_class: false,
        }],
    );
    let sock_path = project.home().join("fake-agent-broker-req.sock");
    let agent = FakeBrokerAgent::start(sock_path, fake_state).expect("start fake agent");

    // Active binding matches proposed scope -> status is `active`.
    let cf_active = parse_json(
        &lpm(&project)
            .env(ACCEPTANCE_BROKER_SOCKET_ENV, agent.socket_path())
            .args([
                "env",
                "inspect",
                "CLOUDFLARE_API_TOKEN",
                "--env=live",
                "--json",
            ])
            .output()
            .expect("inspect cf active"),
        "inspect cf active",
    );
    assert_eq!(cf_active["broker_request"]["status"], "active");
    assert_eq!(
        cf_active["brokered"]["path_policy_summary"],
        format!("allow GET /client/v4/zones/{zone_a}/dns_records (exact)")
    );

    // 6. Repo proposes wider scope (`use-api`) -> status is `pending_scope_change`,
    // while `brokered` still reports the enforced active policy!
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
                "vault": "{vault_id}",
                "brokerRequests": {{
                    "version": 1,
                    "environments": {{
                        "live": {{
                            "CLOUDFLARE_API_TOKEN": {{ "presetId": "cloudflare", "action": "use-api" }}
                        }}
                    }}
                }}
            }}"#
        ),
    );
    let cf_pending = parse_json(
        &lpm(&project)
            .env(ACCEPTANCE_BROKER_SOCKET_ENV, agent.socket_path())
            .args([
                "env",
                "inspect",
                "CLOUDFLARE_API_TOKEN",
                "--env=live",
                "--json",
            ])
            .output()
            .expect("inspect cf pending scope change"),
        "inspect cf pending scope change",
    );
    assert_eq!(
        cf_pending["broker_request"]["status"],
        "pending_scope_change"
    );
    assert_eq!(
        cf_pending["broker_request"]["path_policy_summary"],
        "preset default (no extra denied paths)"
    );
    assert_eq!(
        cf_pending["brokered"]["path_policy_summary"],
        format!("allow GET /client/v4/zones/{zone_a}/dns_records (exact)"),
        "active approved policy must remain completely separate and unchanged"
    );

    // 7. Unknown brokerRequests version returns `invalid` diagnostic without breaking active binding.
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
                "vault": "{vault_id}",
                "brokerRequests": {{ "version": 99, "environments": {{}} }}
            }}"#
        ),
    );
    let cf_bad_ver = parse_json(
        &lpm(&project)
            .env(ACCEPTANCE_BROKER_SOCKET_ENV, agent.socket_path())
            .args([
                "env",
                "inspect",
                "CLOUDFLARE_API_TOKEN",
                "--env=live",
                "--json",
            ])
            .output()
            .expect("inspect bad version"),
        "inspect bad version",
    );
    assert_eq!(cf_bad_ver["broker_request"]["status"], "invalid");
    assert_eq!(
        cf_bad_ver["brokered"]["path_policy_summary"],
        format!("allow GET /client/v4/zones/{zone_a}/dns_records (exact)")
    );
}

#[cfg(unix)]
#[test]
fn mixed_http_and_pg_bindings_with_vault_env_excludes_pg_standin_from_session_and_child() {
    use std::collections::BTreeMap;

    use lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV;
    use lpm_broker_client::fake_agent::{FakeAgentState, FakeBrokerAgent};
    use lpm_broker_protocol::{EnvironmentClass, HttpProxyGrant, OpenedSession, SessionId};
    use zeroize::Zeroizing;

    let project = TempProject::empty(
        r#"{"name":"mixed-broker-vault-env","version":"1.0.0","scripts":{"custom-fixture":"node check.js"}}"#,
    );
    project.write_file(
        "check.js",
        r#"const fs = require('fs');
fs.writeFileSync('child-env.json', JSON.stringify({
  customPresent: typeof process.env.CUSTOM_HTTP_TOKEN === 'string',
  customValue: process.env.CUSTOM_HTTP_TOKEN || null,
  databasePresent: Object.prototype.hasOwnProperty.call(process.env, 'DATABASE_URL'),
}));
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "envSchema": {
    "vars": {
      "CUSTOM_HTTP_TOKEN": { "secret": true },
      "DATABASE_URL": { "secret": true, "format": "url" }
    }
  },
  "tasks": {
    "custom-fixture": {
      "env": "dev",
      "vaultEnv": ["CUSTOM_HTTP_TOKEN"]
    }
  }
}"#,
    );

    lpm(&project)
        .args(["env", "set", "--env", "dev", "DB_POOL_MAX_CONNECTIONS=6"])
        .assert()
        .success();

    let vault_id = lpm_vault::vault_id::read_vault_id(project.path()).expect("vault id");
    let record = ProtectionRecord::empty(&vault_id);
    let mut mirror = BrokeredMirror::default();
    mirror.0.entry("dev".to_owned()).or_default().insert(
        "CUSTOM_HTTP_TOKEN".to_owned(),
        BrokeredKeyEntry {
            binding_id: "bind_custom_http".to_owned(),
            generation: 1,
            kind: "http".to_owned(),
            label: "api.fixture.example".to_owned(),
            hidden_form: "lpm_lpm*** → api.fixture.example".to_owned(),
            placeholder_shape: "lpm_lpm".to_owned(),
        },
    );
    mirror.0.entry("dev".to_owned()).or_default().insert(
        "DATABASE_URL".to_owned(),
        BrokeredKeyEntry {
            binding_id: "bind_pg_reader".to_owned(),
            generation: 1,
            kind: "postgresql".to_owned(),
            label: "127.0.0.1:5432".to_owned(),
            hidden_form: "postgresql://reader:[hidden]@127.0.0.1:5432/app".to_owned(),
            placeholder_shape: "postgresql-stand-in".to_owned(),
        },
    );
    with_project_vault_env(&project, || {
        lpm_vault::test_protection::plant_protected_project(project.path(), &record, Some(&mirror))
            .expect("plant protection");
    });

    let mut standins = BTreeMap::new();
    standins.insert(
        "CUSTOM_HTTP_TOKEN".to_owned(),
        "lpm_standin_custom_0123456789abcdef".to_owned(),
    );
    let mut fake_state = FakeAgentState::default();
    fake_state.level3_sessions_enabled = true;
    fake_state.level3_queued_opens.push_back(OpenedSession {
        session_id: SessionId::new("sess_mixed_vault_env_1").expect("session id"),
        vault_id,
        environment: "dev".to_owned(),
        environment_class: EnvironmentClass::Development,
        bindings_generation: 1,
        expires_at_ms: u64::MAX / 2,
        pg_grants: Vec::new(),
        http_proxy: Some(HttpProxyGrant {
            local_port: 23620,
            proxy_url: Zeroizing::new(
                "http://lpm:lpmp_fake_proxy_token_0123456789abcdef0123456@127.0.0.1:23620"
                    .to_owned(),
            ),
            proxy_token: Zeroizing::new("lpmp_fake_proxy_token_0123456789abcdef0123456".to_owned()),
            root_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
                .to_owned(),
            bound_hosts: vec!["api.fixture.example".to_owned()],
            standins,
        }),
        preload_enabled: false,
    });
    let sock_path = project.home().join("fake-agent-mixed-vault-env.sock");
    let agent = FakeBrokerAgent::start(sock_path, fake_state).expect("start fake agent");

    let run = lpm(&project)
        .env(ACCEPTANCE_BROKER_SOCKET_ENV, agent.socket_path())
        .env_remove("DATABASE_URL")
        .args(["run", "custom-fixture"])
        .output()
        .expect("run custom-fixture");
    assert!(
        run.status.success(),
        "custom-fixture failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    let state_arc = agent.state();
    let state_guard = state_arc.lock().unwrap();
    let open_requests = &state_guard.level3_open_requests;
    assert_eq!(open_requests.len(), 1);
    assert_eq!(
        open_requests[0].binding_ids,
        Some(vec!["bind_custom_http".to_owned()]),
        "open_session must request ONLY the vaultEnv-allowed HTTP binding and never the excluded PostgreSQL binding"
    );

    let child_env: Value = serde_json::from_str(
        &std::fs::read_to_string(project.path().join("child-env.json"))
            .expect("read child-env.json"),
    )
    .expect("parse child-env.json");
    assert_eq!(child_env["customPresent"], true);
    assert_eq!(
        child_env["customValue"],
        "lpm_standin_custom_0123456789abcdef"
    );
    assert_eq!(
        child_env["databasePresent"], false,
        "excluded DATABASE_URL must remain absent from the child environment"
    );
}
