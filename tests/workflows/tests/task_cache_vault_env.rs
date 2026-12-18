mod support;

use std::fs;
use support::{TempProject, lpm, lpm_binary};

#[test]
fn vault_env_strips_undeclared_vault_keys_from_child_and_cache_fingerprint() {
    let project = TempProject::empty(
        r#"{"name":"vault-env-app","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/out.txt', JSON.stringify({
  pub: process.env.PUBLIC_URL || null,
  secret: process.env.DB_SECRET || null,
}));
fs.appendFileSync('runs.txt', 'run\n');
console.log('built:' + (process.env.PUBLIC_URL || 'none'));
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "vault": "vault-env-strip-test",
  "tasks": {
    "build": {
      "cache": true,
      "cacheEnv": [],
      "vaultEnv": ["PUBLIC_URL"],
      "inputs": ["build.js"],
      "outputs": ["dist/**"]
    }
  }
}"#,
    );

    lpm(&project)
        .args([
            "env",
            "set",
            "PUBLIC_URL=https://a.example",
            "DB_SECRET=secret-v1",
        ])
        .assert()
        .success();

    lpm(&project).args(["run", "build"]).assert().success();
    let out: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(project.path().join("dist/out.txt")).unwrap())
            .unwrap();
    assert_eq!(out["pub"], "https://a.example");
    assert_eq!(
        out["secret"],
        serde_json::Value::Null,
        "undeclared Vault key must be stripped from child"
    );
    assert_eq!(
        fs::read_to_string(project.path().join("runs.txt"))
            .unwrap()
            .lines()
            .count(),
        1
    );

    // Changing an undeclared Vault key must NOT invalidate the cache key.
    lpm(&project)
        .args(["env", "set", "DB_SECRET=secret-v2"])
        .assert()
        .success();
    lpm(&project).args(["run", "build"]).assert().success();
    assert_eq!(
        fs::read_to_string(project.path().join("runs.txt"))
            .unwrap()
            .lines()
            .count(),
        1,
        "changing undeclared Vault key must keep cache hit"
    );

    // Changing a declared `vaultEnv` key MUST miss and rebuild.
    lpm(&project)
        .args(["env", "set", "PUBLIC_URL=https://b.example"])
        .assert()
        .success();
    lpm(&project).args(["run", "build"]).assert().success();
    assert_eq!(
        fs::read_to_string(project.path().join("runs.txt"))
            .unwrap()
            .lines()
            .count(),
        2,
        "changing declared vaultEnv key must invalidate cache"
    );
    let out3: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(project.path().join("dist/out.txt")).unwrap())
            .unwrap();
    assert_eq!(out3["pub"], "https://b.example");
    assert_eq!(out3["secret"], serde_json::Value::Null);
}

#[test]
fn vault_env_empty_list_strips_all_vault_keys_while_cache_env_keeps_inherited_meaning() {
    let project = TempProject::empty(
        r#"{"name":"vault-env-empty","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/out.txt', JSON.stringify({
  inherited: process.env.BUILD_MODE || null,
  vault: process.env.VAULT_ONLY || null,
}));
fs.appendFileSync('runs.txt', 'run\n');
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "vault": "vault-env-empty-test",
  "tasks": {
    "build": {
      "cache": true,
      "cacheEnv": ["BUILD_MODE"],
      "vaultEnv": [],
      "inputs": ["build.js"],
      "outputs": ["dist/**"]
    }
  }
}"#,
    );

    lpm(&project)
        .args(["env", "set", "VAULT_ONLY=should-not-pass"])
        .assert()
        .success();

    lpm(&project)
        .env("BUILD_MODE", "dev")
        .args(["run", "build"])
        .assert()
        .success();
    let out: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(project.path().join("dist/out.txt")).unwrap())
            .unwrap();
    assert_eq!(out["inherited"], "dev");
    assert_eq!(out["vault"], serde_json::Value::Null);

    // Changing inherited `cacheEnv` variable still misses.
    lpm(&project)
        .env("BUILD_MODE", "prod")
        .args(["run", "build"])
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(project.path().join("runs.txt"))
            .unwrap()
            .lines()
            .count(),
        2
    );
    let out2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(project.path().join("dist/out.txt")).unwrap())
            .unwrap();
    assert_eq!(out2["inherited"], "prod");
    assert_eq!(out2["vault"], serde_json::Value::Null);
}

#[test]
fn vault_env_refuses_caching_when_nested_lpm_reads_undeclared_vault_keys() {
    let project = TempProject::empty(
        r#"{"name":"vault-env-nested","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    let lpm_bin = lpm_binary();
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
const cp = require('child_process');
fs.mkdirSync('dist', { recursive: true });
const out = cp.execFileSync(process.env.LPM_BIN, ['env', 'print', '--format', 'json'], { encoding: 'utf8' });
fs.writeFileSync('dist/out.txt', out);
fs.appendFileSync('runs.txt', 'run\n');
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "vault": "vault-env-nested-test",
  "tasks": {
    "build": {
      "cache": true,
      "cacheEnv": [],
      "vaultEnv": ["PUBLIC_URL"],
      "inputs": ["build.js"],
      "outputs": ["dist/**"]
    }
  }
}"#,
    );

    lpm(&project)
        .args([
            "env",
            "set",
            "PUBLIC_URL=https://a.example",
            "DB_SECRET=secret-nested",
        ])
        .assert()
        .success();

    lpm(&project)
        .env("LPM_BIN", &lpm_bin)
        .args(["run", "build"])
        .assert()
        .success();
    // Run a second time — because the nested `lpm` read `DB_SECRET` which is
    // outside `vaultEnv`, the first run must NOT have been cached.
    lpm(&project)
        .env("LPM_BIN", &lpm_bin)
        .args(["run", "build"])
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(project.path().join("runs.txt"))
            .unwrap()
            .lines()
            .count(),
        2,
        "nested lpm reading undeclared Vault keys must refuse cache publication"
    );
}

#[test]
fn legacy_unversioned_task_cache_entries_are_purged_once_on_run() {
    let project = TempProject::empty(
        r#"{"name":"cache-purge-app","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/out.txt', 'ok');
console.log('built');
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"cacheEnv":[],"inputs":["build.js"],"outputs":["dist/**"]}}}"#,
    );

    let tasks_dir = project.home().join(".lpm").join("cache").join("tasks");
    let legacy_dir = tasks_dir.join("abcdef0123456789");
    fs::create_dir_all(&legacy_dir).unwrap();
    fs::write(legacy_dir.join("stdout.log"), "old-unmasked-secret").unwrap();
    fs::write(legacy_dir.join("stderr.log"), "").unwrap();
    fs::write(
        legacy_dir.join("meta.json"),
        r#"{"command":"build","cache_key":"abcdef0123456789","duration_ms":1,"output_file_count":0}"#,
    )
    .unwrap();

    lpm(&project).args(["run", "build"]).assert().success();
    assert!(
        !legacy_dir.exists(),
        "legacy unversioned task cache entry must be purged on first run"
    );
    assert!(
        tasks_dir.join(".format-version").exists(),
        ".format-version marker must exist after one-time purge"
    );

    // Every new cache entry carries `"version": 2`.
    let mut found_v2 = false;
    for entry in fs::read_dir(&tasks_dir).unwrap() {
        let entry = entry.unwrap();
        let meta_path = entry.path().join("meta.json");
        if meta_path.is_file() {
            let meta: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
            assert_eq!(meta["version"], 2);
            found_v2 = true;
        }
    }
    assert!(found_v2, "expected at least one versioned v2 cache entry");
}

#[test]
fn vault_env_preserves_personal_override_unsets_and_strips_dotenv_shadows() {
    let project = TempProject::empty(
        r#"{"name":"vault-env-unset-shadow","version":"1.0.0","scripts":{"build":"node build.js"}}"#,
    );
    project.write_file(
        ".env",
        "DOTENV_ONLY=from-dotenv\nSHADOWED_SECRET=from-dotenv-shadow\n",
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/out.txt', JSON.stringify({
  dotenvOnly: process.env.DOTENV_ONLY || null,
  shadowedSecret: process.env.SHADOWED_SECRET || null,
  publicUrl: process.env.PUBLIC_URL || null,
}));
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "vault": "vault-env-unset-shadow-test",
  "tasks": {
    "build": {
      "vaultEnv": ["PUBLIC_URL"]
    }
  }
}"#,
    );

    lpm(&project)
        .args([
            "env",
            "set",
            "PUBLIC_URL=https://pub.example",
            "SHADOWED_SECRET=from-vault-secret",
        ])
        .assert()
        .success();
    // Personally unset `DOTENV_ONLY` (not listed in `vaultEnv`).
    lpm(&project)
        .args(["env", "override", "unset", "DOTENV_ONLY"])
        .assert()
        .success();

    lpm(&project).args(["run", "build"]).assert().success();
    let out: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(project.path().join("dist/out.txt")).unwrap())
            .unwrap();
    assert_eq!(out["publicUrl"], "https://pub.example");
    assert_eq!(
        out["dotenvOnly"],
        serde_json::Value::Null,
        "personal override unset must stay effective even when vaultEnv omits the key"
    );
    assert_eq!(
        out["shadowedSecret"],
        serde_json::Value::Null,
        "stripping a Vault key via vaultEnv must not fall back to a .env shadow"
    );
}

#[cfg(unix)]
#[test]
fn local_bin_test_runner_respects_tasks_test_vault_env() {
    use std::os::unix::fs::PermissionsExt;

    let project = TempProject::empty(
        r#"{"name":"local-bin-vault-env","version":"1.0.0","devDependencies":{"vitest":"1.0.0"}}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "vault": "local-bin-vault-env-test",
  "tasks": {
    "test": {
      "vaultEnv": ["PUBLIC_TEST_VAR"]
    }
  }
}"#,
    );
    let bin_dir = project.path().join("node_modules/.bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let vitest_path = bin_dir.join("vitest");
    fs::write(
        &vitest_path,
        "#!/bin/sh\necho \"PUBLIC=$PUBLIC_TEST_VAR SECRET=$STRIPPED_TEST_SECRET\"\n",
    )
    .unwrap();
    fs::set_permissions(&vitest_path, fs::Permissions::from_mode(0o755)).unwrap();

    lpm(&project)
        .args([
            "env",
            "set",
            "PUBLIC_TEST_VAR=visible-ok",
            "STRIPPED_TEST_SECRET=must-not-appear-9988",
        ])
        .assert()
        .success();

    let output = lpm(&project).args(["test", "--json"]).output().unwrap();
    assert!(
        output.status.success(),
        "lpm test --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains("must-not-appear-9988") && !stderr.contains("must-not-appear-9988"),
        "undeclared Vault key leaked into local bin test runner: stdout={stdout} stderr={stderr}"
    );
}

#[test]
fn vault_env_strips_inherited_parent_copy_of_omitted_vault_key() {
    let project = TempProject::empty(
        r#"{
  "name": "vault-env-inherited-strip",
  "version": "1.0.0",
  "scripts": {
    "build": "node build.js"
  }
}"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/out.json', JSON.stringify({
  pub: process.env.PUBLIC_URL || null,
  sec: process.env.OMITTED_VAULT_SECRET || null,
}));
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "vault": "vault-env-inherited-strip-test",
  "tasks": {
    "build": {
      "vaultEnv": ["PUBLIC_URL"],
      "outputs": ["dist/**"]
    }
  }
}"#,
    );

    lpm(&project)
        .args([
            "env",
            "set",
            "PUBLIC_URL=https://pub.example",
            "OMITTED_VAULT_SECRET=vault-secret-value-1122",
        ])
        .assert()
        .success();

    // Parent process carries an inherited copy of the omitted Vault key;
    // `vaultEnv` must strip it so the child never observes it.
    lpm(&project)
        .env("OMITTED_VAULT_SECRET", "inherited-parent-secret-3344")
        .args(["run", "build"])
        .assert()
        .success();

    let out: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(project.path().join("dist/out.json")).unwrap())
            .unwrap();
    assert_eq!(out["pub"], "https://pub.example");
    assert_eq!(
        out["sec"],
        serde_json::Value::Null,
        "vaultEnv must strip inherited parent copies of omitted Vault keys"
    );
}

#[test]
fn vault_env_does_not_strip_dotenv_or_inherited_setting_stored_only_in_another_environment() {
    let project = TempProject::empty(
        r#"{
  "name": "vault-env-other-env-setting",
  "version": "1.0.0",
  "scripts": {
    "build": "node build.js"
  }
}"#,
    );
    project.write_file(
        "build.js",
        r#"const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/out.json', JSON.stringify({
  pub: process.env.PUBLIC_URL || null,
  nodeEnv: process.env.NODE_ENV || null,
  customFlag: process.env.CUSTOM_RUNTIME_FLAG || null,
}));
"#,
    );
    project.write_file(".env", "NODE_ENV=development\n");
    project.write_file(
        "lpm.json",
        r#"{
  "vault": "vault-env-other-env-setting-test",
  "tasks": {
    "build": {
      "vaultEnv": ["PUBLIC_URL"],
      "outputs": ["dist/**"]
    }
  }
}"#,
    );

    lpm(&project)
        .args(["env", "set", "PUBLIC_URL=https://pub.example"])
        .assert()
        .success();
    // `production` stores NODE_ENV and CUSTOM_RUNTIME_FLAG, neither of which
    // exists in `default`.
    lpm(&project)
        .args([
            "env",
            "set",
            "--env",
            "production",
            "NODE_ENV=production",
            "CUSTOM_RUNTIME_FLAG=prod-only",
        ])
        .assert()
        .success();

    lpm(&project)
        .env("CUSTOM_RUNTIME_FLAG", "from-parent-env")
        .args(["run", "build"])
        .assert()
        .success();

    let out: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(project.path().join("dist/out.json")).unwrap())
            .unwrap();
    assert_eq!(out["pub"], "https://pub.example");
    assert_eq!(
        out["nodeEnv"], "development",
        "NODE_ENV from .env must not be stripped just because another environment defines it"
    );
    assert_eq!(
        out["customFlag"], "from-parent-env",
        "inherited variables must not be stripped just because another environment defines the same name"
    );
}

#[test]
fn scoped_dns_task_with_vault_env_runs_despite_unrelated_required_app_keys() {
    let project = TempProject::empty(
        r#"{
  "name": "vault-env-scoped-dns-schema",
  "version": "1.0.0",
  "scripts": {
    "dns-fixture": "node dns.js",
    "app": "node dns.js"
  }
}"#,
    );
    project.write_file(
        "dns.js",
        r#"const fs = require('fs');
fs.writeFileSync('out.json', JSON.stringify({
  token: process.env.CLOUDFLARE_API_TOKEN || null,
  zone: process.env.CLOUDFLARE_ZONE_ID || null,
  db: process.env.DATABASE_URL_MIGRATIONS || null,
  pool: process.env.DB_POOL_MAX_CONNECTIONS || null,
  stripeDebug: process.env.NEXT_PUBLIC_STRIPE_DEBUG || null,
}));
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "vault": "vault-env-scoped-dns-schema-test",
  "tasks": {
    "dns-fixture": {
      "env": "live",
      "vaultEnv": ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ZONE_ID"]
    }
  },
  "envSchema": {
    "vars": {
      "DATABASE_URL_MIGRATIONS": {
        "required": true,
        "format": "url",
        "protocols": ["postgres", "postgresql"],
        "secret": true
      },
      "DB_POOL_MAX_CONNECTIONS": {
        "required": true,
        "format": "integer",
        "min": 1,
        "max": 100
      },
      "NEXT_PUBLIC_STRIPE_DEBUG": {
        "required": true,
        "format": "boolean",
        "client": true
      },
      "CLOUDFLARE_API_TOKEN": {
        "required": true,
        "secret": true
      },
      "CLOUDFLARE_ZONE_ID": {
        "required": true,
        "pattern": "^[a-f0-9]{32}$"
      }
    },
    "groups": {
      "db_group": {
        "mode": "atLeastOne",
        "vars": ["DATABASE_URL_MIGRATIONS", "DB_POOL_MAX_CONNECTIONS"]
      }
    }
  }
}"#,
    );

    // Dev holds the unrelated required app keys; live holds Cloudflare DNS keys plus one
    // unrelated live database URL that `vaultEnv` explicitly excludes from `dns-fixture`.
    lpm(&project)
        .args([
            "env",
            "set",
            "--env",
            "dev",
            "DATABASE_URL_MIGRATIONS=postgres://dev.example/app",
            "DB_POOL_MAX_CONNECTIONS=6",
            "NEXT_PUBLIC_STRIPE_DEBUG=false",
        ])
        .assert()
        .success();
    lpm(&project)
        .args([
            "env",
            "set",
            "--env",
            "live",
            "DATABASE_URL_MIGRATIONS=postgres://live.example/app",
            "CLOUDFLARE_API_TOKEN=cf_test_token_value_1234567890",
            "CLOUDFLARE_ZONE_ID=0123456789abcdef0123456789abcdef",
        ])
        .assert()
        .success();

    // Scoped DNS task must succeed without the unrelated required app keys.
    lpm(&project)
        .args(["run", "dns-fixture"])
        .assert()
        .success();
    let out: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(project.path().join("out.json")).unwrap())
            .unwrap();
    assert_eq!(out["token"], "cf_test_token_value_1234567890");
    assert_eq!(out["zone"], "0123456789abcdef0123456789abcdef");
    assert!(
        out["db"].is_null(),
        "excluded DATABASE_URL_MIGRATIONS must stay stripped"
    );
    assert!(out["pool"].is_null());
    assert!(out["stripeDebug"].is_null());

    // `env inspect` for the excluded key under `--script=dns-fixture` must agree:
    // filtered by `vaultEnv`, not marked required for this task, and no missing problem.
    let inspect_out = lpm(&project)
        .args([
            "env",
            "inspect",
            "DATABASE_URL_MIGRATIONS",
            "--script=dns-fixture",
            "--json",
        ])
        .output()
        .expect("inspect excluded db key");
    assert!(inspect_out.status.success());
    let inspect_json: serde_json::Value =
        serde_json::from_slice(&inspect_out.stdout).expect("parse inspect json");
    assert_eq!(inspect_json["winning_source"], "filtered_by_vault_env");
    assert_eq!(inspect_json["schema"]["required"], false);
    assert_eq!(inspect_json["schema"]["problems"], serde_json::json!([]));

    // Unscoped tasks on `live` must still fail when required app keys are missing.
    let unscoped = lpm(&project)
        .args(["run", "--env", "live", "app"])
        .output()
        .expect("run unscoped app");
    assert!(!unscoped.status.success());
    let unscoped_stderr = String::from_utf8_lossy(&unscoped.stderr);
    assert!(unscoped_stderr.contains("DB_POOL_MAX_CONNECTIONS"));
    assert!(unscoped_stderr.contains("NEXT_PUBLIC_STRIPE_DEBUG"));

    // An explicitly supplied invalid value for an excluded key (via .env) must still fail validation.
    project.write_file(".env.live", "DB_POOL_MAX_CONNECTIONS=0\n");
    let invalid_dotenv = lpm(&project)
        .args(["run", "dns-fixture"])
        .output()
        .expect("run dns-fixture with invalid dotenv");
    assert!(
        !invalid_dotenv.status.success(),
        "invalid supplied .env value must still be rejected even outside vaultEnv"
    );
    fs::remove_file(project.path().join(".env.live")).unwrap();

    // A required key listed inside `vaultEnv` must still fail when missing.
    lpm(&project)
        .args(["env", "delete", "--env", "live", "CLOUDFLARE_ZONE_ID"])
        .assert()
        .success();
    let missing_allowed = lpm(&project)
        .args(["run", "dns-fixture"])
        .output()
        .expect("run dns-fixture missing allowed key");
    assert!(
        !missing_allowed.status.success(),
        "missing required key inside vaultEnv must fail"
    );
    assert!(
        String::from_utf8_lossy(&missing_allowed.stderr).contains("CLOUDFLARE_ZONE_ID"),
        "error must name missing allowed key CLOUDFLARE_ZONE_ID"
    );
}

#[cfg(unix)]
#[test]
fn mixed_http_and_pg_bindings_with_vault_env_excludes_pg_standin_from_session_and_child() {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV;
    use lpm_broker_client::fake_agent::{FakeAgentState, FakeBrokerAgent};
    use lpm_broker_protocol::{EnvironmentClass, HttpProxyGrant, OpenedSession, SessionId};
    use lpm_vault::{BrokeredKeyEntry, BrokeredMirror, ProtectionRecord};
    use zeroize::Zeroizing;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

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
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev_home = std::env::var_os("LPM_HOME");
    let prev_file_vault = std::env::var_os("LPM_FORCE_FILE_VAULT");
    unsafe {
        std::env::set_var("LPM_HOME", project.home().join(".lpm"));
        std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
    }
    lpm_vault::test_protection::plant_protected_project(project.path(), &record, Some(&mirror))
        .expect("plant protection");
    unsafe {
        match prev_home {
            Some(v) => std::env::set_var("LPM_HOME", v),
            None => std::env::remove_var("LPM_HOME"),
        }
        match prev_file_vault {
            Some(v) => std::env::set_var("LPM_FORCE_FILE_VAULT", v),
            None => std::env::remove_var("LPM_FORCE_FILE_VAULT"),
        }
    }
    drop(_guard);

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

    let child_env: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(project.path().join("child-env.json")).expect("read child-env.json"),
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
