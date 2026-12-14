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
