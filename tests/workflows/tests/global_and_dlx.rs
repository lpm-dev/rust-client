#[path = "support/mod.rs"]
mod support;

use serde_json::{Value, json};
use std::path::Path;
use support::mock_registry::{
    MockRegistry, PackumentRanges, compute_integrity, make_tarball_from_pkg_json,
};
use support::{TempProject, lpm, lpm_with_registry};

fn write_signed_global_unlock(project: &TempProject, scopes: &[&str]) {
    use hmac::{KeyInit, Mac};
    type HmacSha256 = hmac::Hmac<sha2::Sha256>;

    let security_dir = project.home().join(".lpm/security");
    std::fs::create_dir_all(security_dir.join("unlocks")).expect("create security unlocks dir");
    let secret_path = security_dir.join("signing-secret.hex");
    let secret = if secret_path.exists() {
        let hex_str = std::fs::read_to_string(&secret_path).expect("read existing signing secret");
        hex::decode(hex_str.trim()).expect("decode existing signing secret")
    } else {
        let bytes = vec![42u8; 32];
        std::fs::write(&secret_path, hex::encode(&bytes)).expect("write signing secret");
        bytes
    };

    let now = lpm_common::Timestamp::now();
    let payload = json!({
        "schema_version": 1,
        "id": format!("unl_{}", now.unix_nanoseconds()),
        "target": "global",
        "project_root": Value::Null,
        "scopes": scopes,
        "limits": {},
        "issued_at": now.to_rfc3339(),
        "expires_at": (now + lpm_common::timestamp::Duration::minutes(10)).to_rfc3339(),
        "issuer": "user-presence",
    });

    let mut mac = HmacSha256::new_from_slice(&secret).expect("valid hmac secret");
    mac.update(&serde_json::to_vec(&payload).expect("serialize unlock payload"));
    let signature = hex::encode(mac.finalize().into_bytes());
    let envelope = json!({
        "payload": payload,
        "signature": signature,
    });
    let unlock_id = envelope["payload"]["id"].as_str().unwrap();
    std::fs::write(
        security_dir
            .join("unlocks")
            .join(format!("{unlock_id}.json")),
        serde_json::to_string_pretty(&envelope).expect("serialize unlock envelope"),
    )
    .expect("write signed global unlock");
}

fn parse_json_stdout(output: &std::process::Output, label: &str) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "{label}: invalid JSON ({err})\nstatus: {:?}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
    })
}

fn redact_paths(value: &Value, project: &TempProject) -> Value {
    let raw_home = project.home().display().to_string();
    let canonical_home = std::fs::canonicalize(project.home())
        .unwrap_or_else(|_| project.home().to_path_buf())
        .display()
        .to_string();
    let raw_proj = project.path().display().to_string();
    let canonical_proj = std::fs::canonicalize(project.path())
        .unwrap_or_else(|_| project.path().to_path_buf())
        .display()
        .to_string();

    let mut replacements: Vec<(String, &'static str)> = Vec::new();
    for (path_str, token) in [
        (&canonical_proj, "<PROJECT>"),
        (&raw_proj, "<PROJECT>"),
        (&canonical_home, "<HOME>"),
        (&raw_home, "<HOME>"),
    ] {
        if path_str.is_empty() {
            continue;
        }
        replacements.push((path_str.clone(), token));
        let normalized = path_str.replace('\\', "/");
        if normalized != *path_str {
            replacements.push((normalized, token));
        }
    }
    replacements.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    replacements.dedup_by(|a, b| a.0 == b.0);

    fn redact_value(val: &Value, replacements: &[(String, &str)], key: Option<&str>) -> Value {
        match val {
            Value::String(s) => {
                let mut out = s.clone();
                for (needle, token) in replacements {
                    out = out.replace(needle, token);
                }
                let normalized = out.replace('\\', "/");
                let out = if matches!(key, Some("install_root" | "root")) {
                    if let Some(idx) = normalized.find("-r-") {
                        format!("{}-r-<TX>", &normalized[..idx])
                    } else if let Some(idx) = normalized.find("-u-") {
                        format!("{}-u-<TX>", &normalized[..idx])
                    } else {
                        normalized
                    }
                } else {
                    normalized
                };
                Value::String(out)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| redact_value(item, replacements, None))
                    .collect(),
            ),
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), redact_value(v, replacements, Some(k.as_str()))))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    redact_value(value, &replacements, None)
}

async fn mount_npm_versions(
    mock: &MockRegistry,
    name: &str,
    latest: &str,
    entries: &[(&str, Value, Vec<u8>)],
) {
    let mut versions_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();
    let published = "2024-01-01T00:00:00.000Z";
    for (version, pkg_json, tarball) in entries {
        let tarball_url = mock.with_npm_registry_tarball(name, version, tarball).await;
        let mut ver_obj = pkg_json.clone();
        ver_obj["dist"] = json!({
            "tarball": tarball_url,
            "integrity": compute_integrity(tarball),
        });
        versions_map.insert((*version).to_string(), ver_obj);
        time_map.insert((*version).to_string(), Value::String(published.to_string()));
    }
    let doc = json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": Value::Object(versions_map),
        "time": Value::Object(time_map),
    });
    mock.with_npm_package_documents(&doc, published, PackumentRanges::Suffix)
        .await;
}

fn cli_tarball(name: &str, version: &str, bin_name: &str, script_body: &str) -> (Value, Vec<u8>) {
    let pkg = json!({
        "name": name,
        "version": version,
        "bin": { bin_name: format!("bin/{bin_name}.js") },
    });
    let bin_path = format!("bin/{bin_name}.js");
    let tarball = make_tarball_from_pkg_json(pkg.clone(), &[(&bin_path, script_body.as_bytes())]);
    (pkg, tarball)
}

#[tokio::test]
async fn approving_one_global_tool_does_not_block_an_unrelated_global_install() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let tool_a_pkg = json!({
        "name": "scripted-cli",
        "version": "1.0.0",
        "bin": { "scripted-cli": "bin/cli.js" },
        "scripts": { "postinstall": "node build.js" }
    });
    let tool_a_tgz = make_tarball_from_pkg_json(
        tool_a_pkg.clone(),
        &[
            ("bin/cli.js", b"#!/usr/bin/env node\nconsole.log('a');\n"),
            ("build.js", b"process.exit(0);\n"),
        ],
    );
    mount_npm_versions(
        &mock,
        "scripted-cli",
        "1.0.0",
        &[("1.0.0", tool_a_pkg, tool_a_tgz)],
    )
    .await;

    let (tool_b_pkg, tool_b_tgz) = cli_tarball(
        "plain-cli",
        "1.0.0",
        "plain-cli",
        "#!/usr/bin/env node\nconsole.log('plain-ok');\n",
    );
    mount_npm_versions(
        &mock,
        "plain-cli",
        "1.0.0",
        &[("1.0.0", tool_b_pkg, tool_b_tgz)],
    )
    .await;

    let install_a = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "scripted-cli@1.0.0"])
        .output()
        .expect("install scripted-cli");
    assert!(
        install_a.status.success(),
        "install A failed: {}",
        String::from_utf8_lossy(&install_a.stderr)
    );

    write_signed_global_unlock(&project, &["trust-bulk-approve"]);
    let approve = lpm_with_registry(&project, &mock.url())
        .args(["--json", "approve-scripts", "--global", "scripted-cli"])
        .output()
        .expect("approve scripted-cli globally");
    assert!(
        approve.status.success(),
        "approve failed: stdout={} stderr={}",
        String::from_utf8_lossy(&approve.stdout),
        String::from_utf8_lossy(&approve.stderr)
    );

    let install_b = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "plain-cli@1.0.0"])
        .output()
        .expect("install plain-cli after global approval");
    assert!(
        install_b.status.success(),
        "unrelated global install must not be blocked after approving another global:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install_b.stdout),
        String::from_utf8_lossy(&install_b.stderr)
    );
    let parsed = parse_json_stdout(&install_b, "install plain-cli");
    assert_eq!(parsed["success"], true);
    assert_eq!(parsed["commands"], json!(["plain-cli"]));
}

#[tokio::test]
async fn global_rebuild_runs_approved_scripts_and_preserves_approvals_aliases_and_saved_spec() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let tool_pkg = json!({
        "name": "builder-cli",
        "version": "1.2.3",
        "bin": { "builder-cli": "bin/cli.js" },
        "scripts": { "postinstall": "node prepare.js" }
    });
    let tool_tgz = make_tarball_from_pkg_json(
        tool_pkg.clone(),
        &[
            (
                "bin/cli.js",
                b"#!/usr/bin/env node\nconst fs = require('fs');\nconst path = require('path');\nconst built = fs.existsSync(path.join(__dirname, '..', 'built.txt'));\nconsole.log(built ? 'BUILT_OK' : 'NOT_BUILT');\n",
            ),
            (
                "prepare.js",
                b"require('fs').writeFileSync('built.txt', 'ready');\n",
            ),
        ],
    );
    mount_npm_versions(
        &mock,
        "builder-cli",
        "1.2.3",
        &[("1.2.3", tool_pkg, tool_tgz)],
    )
    .await;

    let install = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "-g",
            "builder-cli@^1.0.0",
            "--alias",
            "builder-cli=my-builder",
        ])
        .output()
        .expect("install builder-cli with alias");
    assert!(
        install.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    let install_json = parse_json_stdout(&install, "install builder-cli");
    assert_eq!(install_json["aliases"]["my-builder"], "builder-cli");
    assert_eq!(install_json["blocked_count"], 1);

    let bin_path = lpm_global::project_command_path(&project.home().join(".lpm/bin"), "my-builder");
    let before = std::process::Command::new(&bin_path)
        .output()
        .expect("run alias before rebuild");
    assert_eq!(String::from_utf8_lossy(&before.stdout).trim(), "NOT_BUILT");

    write_signed_global_unlock(&project, &["trust-bulk-approve"]);
    let approve = lpm_with_registry(&project, &mock.url())
        .args(["--json", "approve-scripts", "--global", "builder-cli"])
        .output()
        .expect("approve builder-cli globally");
    assert!(
        approve.status.success(),
        "approve failed: {}",
        String::from_utf8_lossy(&approve.stderr)
    );
    let approve_json = parse_json_stdout(&approve, "approve builder-cli");
    assert_eq!(approve_json["next_step"]["kind"], "rebuild_globals");
    assert_eq!(
        approve_json["next_steps"][0]["command"],
        "lpm global rebuild builder-cli"
    );

    let rebuild = lpm_with_registry(&project, &mock.url())
        .args(["--json", "global", "rebuild", "builder-cli"])
        .output()
        .expect("run lpm global rebuild builder-cli");
    assert!(
        rebuild.status.success(),
        "global rebuild failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );
    let rebuild_json = parse_json_stdout(&rebuild, "global rebuild");
    assert_eq!(rebuild_json["success"], true);
    assert_eq!(rebuild_json["status"], "ready");
    assert_eq!(rebuild_json["version"], "1.2.3");
    assert_eq!(rebuild_json["saved_spec"], "^1.0.0");
    assert_eq!(rebuild_json["aliases"]["my-builder"], "builder-cli");
    assert_eq!(rebuild_json["blocked_count"], 0);
    insta::assert_json_snapshot!(
        "global_rebuild_ready_with_alias",
        redact_paths(&rebuild_json, &project)
    );

    let after = std::process::Command::new(&bin_path)
        .output()
        .expect("run alias after rebuild");
    assert_eq!(String::from_utf8_lossy(&after.stdout).trim(), "BUILT_OK");

    let trust_path = project.home().join(".lpm/global/trusted-dependencies.json");
    let trust_json: Value = serde_json::from_slice(&std::fs::read(&trust_path).unwrap()).unwrap();
    assert!(
        !trust_json["trusted"].as_object().unwrap().is_empty(),
        "global rebuild must preserve host-global trust approvals"
    );
}

#[tokio::test]
async fn global_tool_with_generated_executable_remains_reviewable_and_publishes_after_rebuild() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let gen_pkg = json!({
        "name": "gen-cli-tool",
        "version": "2.0.0",
        "bin": { "gen-cli": "bin/gen-cli.js" },
        "scripts": { "postinstall": "node make-bin.js" }
    });
    let gen_tgz = make_tarball_from_pkg_json(
        gen_pkg.clone(),
        &[(
            "make-bin.js",
            b"const fs = require('fs');\nfs.mkdirSync('bin', { recursive: true });\nfs.writeFileSync('bin/gen-cli.js', '#!/usr/bin/env node\\nconsole.log(\"GENERATED_OK\");\\n', { mode: 0o755 });\n",
        )],
    );
    mount_npm_versions(
        &mock,
        "gen-cli-tool",
        "2.0.0",
        &[("2.0.0", gen_pkg, gen_tgz)],
    )
    .await;

    let install = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "gen-cli-tool@2.0.0"])
        .output()
        .expect("install gen-cli-tool");
    assert!(
        install.status.success(),
        "pending-review global install must succeed for review:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install.stdout),
        String::from_utf8_lossy(&install.stderr)
    );
    let install_json = parse_json_stdout(&install, "pending-review install");
    assert_eq!(install_json["status"], "pending_script_review");
    assert_eq!(install_json["commands"], json!([]));
    assert_eq!(install_json["pending_commands"], json!(["gen-cli"]));
    assert_eq!(install_json["blocked_count"], 1);
    assert_eq!(install_json["aliases"], json!({}));
    insta::assert_json_snapshot!(
        "install_global_pending_script_review",
        redact_paths(&install_json, &project)
    );

    let bin_path = lpm_global::project_command_path(&project.home().join(".lpm/bin"), "gen-cli");
    assert!(
        !bin_path.exists(),
        "unbuilt generated command must not be exposed on PATH before approval"
    );

    let list = lpm_with_registry(&project, &mock.url())
        .args(["--json", "approve-scripts", "--global", "--list"])
        .output()
        .expect("list blocked global scripts");
    assert!(list.status.success());
    let list_json = parse_json_stdout(&list, "approve-scripts --global --list");
    assert_eq!(list_json["blocked_count"], 1);

    write_signed_global_unlock(&project, &["trust-bulk-approve"]);
    let approve = lpm_with_registry(&project, &mock.url())
        .args(["--json", "approve-scripts", "--global", "gen-cli-tool"])
        .output()
        .expect("approve gen-cli-tool");
    assert!(approve.status.success());

    let rebuild = lpm_with_registry(&project, &mock.url())
        .args(["--json", "global", "rebuild", "gen-cli-tool"])
        .output()
        .expect("rebuild gen-cli-tool");
    assert!(
        rebuild.status.success(),
        "rebuild after approval failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );
    let rebuild_json = parse_json_stdout(&rebuild, "rebuild gen-cli-tool");
    assert_eq!(rebuild_json["status"], "ready");
    assert_eq!(rebuild_json["commands"], json!(["gen-cli"]));

    let run = std::process::Command::new(&bin_path)
        .output()
        .expect("execute newly published generated command");
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "GENERATED_OK");
}

#[tokio::test]
async fn failed_global_rebuild_keeps_the_previous_working_tool() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let tool_pkg = json!({
        "name": "flaky-rebuild-cli",
        "version": "1.0.0",
        "bin": { "flaky-cli": "bin/cli.js" },
        "scripts": { "postinstall": "node fail.js" }
    });
    let tool_tgz = make_tarball_from_pkg_json(
        tool_pkg.clone(),
        &[
            (
                "bin/cli.js",
                b"#!/usr/bin/env node\nconsole.log('STILL_WORKING');\n",
            ),
            ("fail.js", b"process.exit(1);\n"),
        ],
    );
    mount_npm_versions(
        &mock,
        "flaky-rebuild-cli",
        "1.0.0",
        &[("1.0.0", tool_pkg, tool_tgz)],
    )
    .await;

    let install = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "flaky-rebuild-cli@1.0.0"])
        .output()
        .expect("install flaky-rebuild-cli");
    assert!(install.status.success());

    write_signed_global_unlock(&project, &["trust-bulk-approve"]);
    let approve = lpm_with_registry(&project, &mock.url())
        .args(["--json", "approve-scripts", "--global", "flaky-rebuild-cli"])
        .output()
        .expect("approve flaky-rebuild-cli");
    assert!(approve.status.success());

    let rebuild = lpm_with_registry(&project, &mock.url())
        .args(["--json", "global", "rebuild", "flaky-rebuild-cli"])
        .output()
        .expect("run failing rebuild");
    assert!(
        !rebuild.status.success(),
        "failing postinstall must fail global rebuild"
    );

    let bin_path = lpm_global::project_command_path(&project.home().join(".lpm/bin"), "flaky-cli");
    let run = std::process::Command::new(&bin_path)
        .output()
        .expect("previous working shim must still execute");
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "STILL_WORKING");
}

#[tokio::test]
async fn global_library_without_declared_commands_is_rejected() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let lib_pkg = json!({ "name": "pure-lib", "version": "1.0.0" });
    let lib_tgz =
        make_tarball_from_pkg_json(lib_pkg.clone(), &[("index.js", b"module.exports = 1;\n")]);
    mount_npm_versions(&mock, "pure-lib", "1.0.0", &[("1.0.0", lib_pkg, lib_tgz)]).await;

    let out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "pure-lib@1.0.0"])
        .output()
        .expect("install pure-lib globally");
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(combined.contains("exposes no bin entries"));
}

#[cfg(unix)]
#[test]
fn global_link_creates_private_state_directories_and_tightens_existing_group_writable_dirs() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::process::CommandExt as _;

    let project = TempProject::empty(
        r#"{"name":"local-cli","version":"1.0.0","bin":{"local-cli":"bin/cli.js"}}"#,
    );
    std::fs::create_dir_all(project.path().join("bin")).unwrap();
    std::fs::write(
        project.path().join("bin/cli.js"),
        "#!/usr/bin/env node\nconsole.log('linked');\n",
    )
    .unwrap();
    std::fs::set_permissions(
        project.path().join("bin/cli.js"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    let fresh_home = project.home().join("fresh-umask-home");
    let mut cmd = lpm(&project);
    cmd.env("LPM_HOME", &fresh_home)
        .args(["--json", "global", "link"]);
    let mut std_cmd = std::process::Command::new(cmd.get_program());
    std_cmd.args(cmd.get_args()).current_dir(project.path());
    for (k, v) in cmd.get_envs() {
        match v {
            Some(val) => {
                std_cmd.env(k, val);
            }
            None => {
                std_cmd.env_remove(k);
            }
        }
    }
    // SAFETY: `umask` is async-signal-safe and runs only in the forked child.
    unsafe {
        std_cmd.pre_exec(|| {
            libc::umask(0o002);
            Ok(())
        });
    }
    let out = std_cmd
        .output()
        .expect("run lpm global link under umask 0002");
    assert!(
        out.status.success(),
        "lpm global link must succeed under umask 0002:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for sub in ["global", "global/links", "global/installs", "bin"] {
        let dir = fresh_home.join(sub);
        let mode = std::fs::symlink_metadata(&dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode,
            0o700,
            "expected 0700 on {}, got {mode:04o}",
            dir.display()
        );
    }

    // Existing user-owned 0775 directories (e.g. created by install.sh under umask 002)
    // must be tightened in-place rather than breaking upgraded installations.
    let legacy_home = project.home().join("legacy-umask-home");
    let legacy_global = legacy_home.join("global");
    let legacy_bin = legacy_home.join("bin");
    std::fs::create_dir_all(&legacy_global).unwrap();
    std::fs::create_dir_all(&legacy_bin).unwrap();
    std::fs::set_permissions(&legacy_global, std::fs::Permissions::from_mode(0o775)).unwrap();
    std::fs::set_permissions(&legacy_bin, std::fs::Permissions::from_mode(0o775)).unwrap();

    let tightened = lpm(&project)
        .env("LPM_HOME", &legacy_home)
        .args(["--json", "global", "link"])
        .output()
        .expect("run lpm global link with existing user-owned 0775 dirs");
    assert!(
        tightened.status.success(),
        "existing user-owned 0775 dirs must be tightened in-place:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&tightened.stdout),
        String::from_utf8_lossy(&tightened.stderr)
    );
    for dir in [&legacy_global, &legacy_bin] {
        let mode = std::fs::symlink_metadata(dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode & 0o022,
            0,
            "group/other write bits must be stripped on {}, got {mode:04o}",
            dir.display()
        );
    }
}

#[cfg(unix)]
#[test]
fn global_link_refuses_world_writable_state_directory() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempProject::empty(
        r#"{"name":"local-cli","version":"1.0.0","bin":{"local-cli":"bin/cli.js"}}"#,
    );
    std::fs::create_dir_all(project.path().join("bin")).unwrap();
    std::fs::write(
        project.path().join("bin/cli.js"),
        "#!/usr/bin/env node\nconsole.log('linked');\n",
    )
    .unwrap();
    std::fs::set_permissions(
        project.path().join("bin/cli.js"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    let unsafe_home = project.home().join("world-writable-home");
    let unsafe_global = unsafe_home.join("global");
    std::fs::create_dir_all(&unsafe_global).unwrap();
    std::fs::set_permissions(&unsafe_global, std::fs::Permissions::from_mode(0o777)).unwrap();
    let refused = lpm(&project)
        .env("LPM_HOME", &unsafe_home)
        .args(["global", "link"])
        .output()
        .expect("run lpm global link with world-writable global dir");
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(&unsafe_global.display().to_string()) && stderr.contains("chmod 700"),
        "expected world-writable refusal naming path and chmod 700, got:\n{stderr}"
    );
}

#[tokio::test]
async fn global_range_install_and_update_prefer_non_deprecated_release() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let (v15_pkg, v15_tgz) = cli_tarball(
        "ver-cli",
        "1.5.0",
        "ver-cli",
        "#!/usr/bin/env node\nconsole.log('1.5.0');\n",
    );
    let v19_pkg = json!({
        "name": "ver-cli",
        "version": "1.9.0",
        "deprecated": "withdrawn release",
        "bin": { "ver-cli": "bin/ver-cli.js" },
    });
    let v19_tgz = make_tarball_from_pkg_json(
        v19_pkg.clone(),
        &[(
            "bin/ver-cli.js",
            b"#!/usr/bin/env node\nconsole.log('1.9.0');\n",
        )],
    );
    let (v20_pkg, v20_tgz) = cli_tarball(
        "ver-cli",
        "2.0.0",
        "ver-cli",
        "#!/usr/bin/env node\nconsole.log('2.0.0');\n",
    );

    mount_npm_versions(
        &mock,
        "ver-cli",
        "2.0.0",
        &[
            ("1.5.0", v15_pkg, v15_tgz),
            ("1.9.0", v19_pkg, v19_tgz),
            ("2.0.0", v20_pkg, v20_tgz),
        ],
    )
    .await;

    let install = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "ver-cli@^1"])
        .output()
        .expect("install ver-cli@^1");
    assert!(install.status.success());
    let install_json = parse_json_stdout(&install, "install ver-cli@^1");
    assert_eq!(
        install_json["version"], "1.5.0",
        "range install must prefer non-deprecated 1.5.0 over deprecated 1.9.0"
    );

    let update = lpm_with_registry(&project, &mock.url())
        .args(["--json", "global", "update", "ver-cli"])
        .output()
        .expect("update ver-cli");
    assert!(update.status.success());
    let list_after_update = lpm_with_registry(&project, &mock.url())
        .args(["--json", "global", "list"])
        .output()
        .expect("list after update");
    let list_json = parse_json_stdout(&list_after_update, "global list");
    assert_eq!(
        list_json["packages"][0]["version"], "1.5.0",
        "global update must not replace 1.5.0 with deprecated 1.9.0"
    );
}

#[tokio::test]
async fn global_install_latest_preserves_flags_and_json_envelope_when_already_installed() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let (v10_pkg, v10_tgz) = cli_tarball(
        "latest-flags-cli",
        "1.0.0",
        "latest-flags-cli",
        "#!/usr/bin/env node\nconsole.log('1.0.0');\n",
    );
    let (v20_pkg, v20_tgz) = cli_tarball(
        "latest-flags-cli",
        "2.0.0",
        "latest-flags-cli",
        "#!/usr/bin/env node\nconsole.log('2.0.0');\n",
    );

    let t1_url = mock
        .with_npm_registry_tarball("latest-flags-cli", "1.0.0", &v10_tgz)
        .await;
    let t2_url = mock
        .with_npm_registry_tarball("latest-flags-cli", "2.0.0", &v20_tgz)
        .await;
    let mut v1 = v10_pkg;
    v1["dist"] = json!({
        "tarball": t1_url,
        "integrity": compute_integrity(&v10_tgz),
    });
    let mut v2 = v20_pkg;
    v2["dist"] = json!({
        "tarball": t2_url,
        "integrity": compute_integrity(&v20_tgz),
    });
    let doc = json!({
        "name": "latest-flags-cli",
        "dist-tags": { "latest": "2.0.0" },
        "versions": { "1.0.0": v1, "2.0.0": v2 },
        "time": {
            "1.0.0": "2023-01-01T00:00:00.000Z",
            "2.0.0": "2025-06-01T00:00:00.000Z",
        },
    });
    mock.with_npm_package_documents(&doc, "2025-06-01T00:00:00.000Z", PackumentRanges::Suffix)
        .await;

    let initial = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "latest-flags-cli@^1.0.0"])
        .output()
        .expect("initial install");
    assert!(initial.status.success());

    // Re-running `install -g tool@latest --before 2024-01-01` when already installed
    // must honor `--before` (blocking 2.0.0 published in 2025) instead of silently
    // dropping the cutoff flag.
    let before_blocked = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "-g",
            "latest-flags-cli@latest",
            "--before",
            "2024-01-01",
            "--exact",
        ])
        .output()
        .expect("before-constrained @latest install");
    assert!(
        !before_blocked.status.success(),
        "--before cutoff must block 2.0.0 published after 2024-01-01:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&before_blocked.stdout),
        String::from_utf8_lossy(&before_blocked.stderr)
    );
    let before_json = parse_json_stdout(&before_blocked, "before-constrained @latest");
    assert_eq!(before_json["error"]["kind"], "policy_blocked");

    // `--min-release-age` must also be honored when already installed.
    let age_blocked = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "-g",
            "latest-flags-cli@latest",
            "--min-release-age",
            "36500d",
        ])
        .output()
        .expect("min-release-age-constrained @latest install");
    assert!(
        !age_blocked.status.success(),
        "--min-release-age must block 2.0.0:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&age_blocked.stdout),
        String::from_utf8_lossy(&age_blocked.stderr)
    );
    let age_json = parse_json_stdout(&age_blocked, "min-release-age-constrained @latest");
    assert_eq!(age_json["error"]["kind"], "policy_blocked");

    // Unconstrained `install -g tool@latest --exact` upgrades across major to 2.0.0,
    // preserves `--exact` (`saved_spec == "2.0.0"`), and keeps install_global's JSON envelope.
    let upgraded = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "-g",
            "latest-flags-cli@latest",
            "--exact",
        ])
        .output()
        .expect("major @latest upgrade");
    assert!(
        upgraded.status.success(),
        "major @latest upgrade failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&upgraded.stdout),
        String::from_utf8_lossy(&upgraded.stderr)
    );
    let upgraded_json = parse_json_stdout(&upgraded, "major @latest upgrade");
    assert_eq!(upgraded_json["success"], true);
    assert_eq!(upgraded_json["status"], "ready");
    assert_eq!(upgraded_json["package"], "latest-flags-cli");
    assert_eq!(upgraded_json["version"], "2.0.0");
    assert_eq!(upgraded_json["saved_spec"], "2.0.0");
    assert_eq!(upgraded_json["commands"], json!(["latest-flags-cli"]));
    assert!(upgraded_json["path_hint"].is_object());
}

#[tokio::test]
async fn global_strict_hoist_overrides_user_setting_in_both_directions() {
    let mock = MockRegistry::start().await;

    let leaf_pkg = json!({ "name": "hoist-leaf", "version": "1.0.0", "main": "index.js" });
    let leaf_tgz =
        make_tarball_from_pkg_json(leaf_pkg.clone(), &[("index.js", b"module.exports = 42;\n")]);
    mount_npm_versions(
        &mock,
        "hoist-leaf",
        "1.0.0",
        &[("1.0.0", leaf_pkg, leaf_tgz)],
    )
    .await;

    let mid_pkg = json!({
        "name": "hoist-mid",
        "version": "1.0.0",
        "main": "index.js",
        "dependencies": { "hoist-leaf": "1.0.0" }
    });
    let mid_tgz = make_tarball_from_pkg_json(
        mid_pkg.clone(),
        &[("index.js", b"module.exports = require('hoist-leaf');\n")],
    );
    mount_npm_versions(&mock, "hoist-mid", "1.0.0", &[("1.0.0", mid_pkg, mid_tgz)]).await;

    let top_pkg = json!({
        "name": "hoist-top",
        "version": "1.0.0",
        "bin": { "hoist-top": "bin/top.js" },
        "dependencies": { "hoist-mid": "1.0.0" }
    });
    let top_tgz = make_tarball_from_pkg_json(
        top_pkg.clone(),
        &[(
            "bin/top.js",
            b"#!/usr/bin/env node\nconsole.log(require('hoist-leaf'));\n",
        )],
    );
    mount_npm_versions(&mock, "hoist-top", "1.0.0", &[("1.0.0", top_pkg, top_tgz)]).await;

    // Direction 1: default config + --strict-hoist hides transitive leaf.
    let p1 = TempProject::empty(r#"{"name":"p1","version":"0.0.0"}"#);
    let inst1 = lpm_with_registry(&p1, &mock.url())
        .args(["install", "-g", "hoist-top@1.0.0", "--strict-hoist"])
        .output()
        .expect("install -g --strict-hoist");
    assert!(
        inst1.status.success(),
        "{}",
        String::from_utf8_lossy(&inst1.stderr)
    );
    let bin1 = lpm_global::project_command_path(&p1.home().join(".lpm/bin"), "hoist-top");
    let run1 = std::process::Command::new(&bin1)
        .output()
        .expect("run hoist-top strict");
    assert!(
        !run1.status.success(),
        "expected MODULE_NOT_FOUND under --strict-hoist, stdout={}",
        String::from_utf8_lossy(&run1.stdout)
    );

    // Direction 2: strict-hoist = true in user config + --no-strict-hoist exposes leaf.
    let p2 = TempProject::empty(r#"{"name":"p2","version":"0.0.0"}"#);
    std::fs::create_dir_all(p2.home().join(".lpm")).unwrap();
    std::fs::write(p2.home().join(".lpm/config.toml"), "strict-hoist = true\n").unwrap();
    let inst2 = lpm_with_registry(&p2, &mock.url())
        .args(["install", "-g", "hoist-top@1.0.0", "--no-strict-hoist"])
        .output()
        .expect("install -g --no-strict-hoist");
    assert!(
        inst2.status.success(),
        "{}",
        String::from_utf8_lossy(&inst2.stderr)
    );
    let bin2 = lpm_global::project_command_path(&p2.home().join(".lpm/bin"), "hoist-top");
    let run2 = std::process::Command::new(&bin2)
        .output()
        .expect("run hoist-top non-strict");
    assert!(
        run2.status.success(),
        "expected --no-strict-hoist to override config:\nstderr={}",
        String::from_utf8_lossy(&run2.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run2.stdout).trim(), "42");
}

#[tokio::test]
async fn global_collision_retry_hints_preserve_requested_version_pin() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let (first_pkg, first_tgz) = cli_tarball(
        "first-cli",
        "1.0.0",
        "common",
        "#!/usr/bin/env node\nconsole.log('first');\n",
    );
    mount_npm_versions(
        &mock,
        "first-cli",
        "1.0.0",
        &[("1.0.0", first_pkg, first_tgz)],
    )
    .await;

    let (sec1_pkg, sec1_tgz) = cli_tarball(
        "second-cli",
        "1.0.0",
        "common",
        "#!/usr/bin/env node\nconsole.log('second 1.0.0');\n",
    );
    let (sec2_pkg, sec2_tgz) = cli_tarball(
        "second-cli",
        "2.0.0",
        "common",
        "#!/usr/bin/env node\nconsole.log('second 2.0.0');\n",
    );
    mount_npm_versions(
        &mock,
        "second-cli",
        "2.0.0",
        &[("1.0.0", sec1_pkg, sec1_tgz), ("2.0.0", sec2_pkg, sec2_tgz)],
    )
    .await;

    let i1 = lpm_with_registry(&project, &mock.url())
        .args(["install", "-g", "first-cli@1.0.0"])
        .output()
        .expect("install first-cli");
    assert!(i1.status.success());

    let collide = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "second-cli@1.0.0"])
        .output()
        .expect("collide second-cli@1.0.0");
    assert!(!collide.status.success());
    let collide_text = format!(
        "{}{}",
        String::from_utf8_lossy(&collide.stdout),
        String::from_utf8_lossy(&collide.stderr)
    );
    assert!(
        collide_text.contains("lpm install -g second-cli@1.0.0 --replace-bin common"),
        "replace retry must preserve version pin:\n{collide_text}"
    );
    assert!(
        collide_text.contains("lpm install -g second-cli@1.0.0 --alias common=second-cli-common"),
        "alias retry must preserve version pin:\n{collide_text}"
    );
}

#[tokio::test]
async fn global_install_json_reports_committed_aliases() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let (pkg, tgz) = cli_tarball(
        "alias-report-cli",
        "1.0.0",
        "common",
        "#!/usr/bin/env node\nconsole.log('aliased');\n",
    );
    mount_npm_versions(&mock, "alias-report-cli", "1.0.0", &[("1.0.0", pkg, tgz)]).await;

    let aliased = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "-g",
            "alias-report-cli@1.0.0",
            "--alias",
            "common=my-common",
        ])
        .output()
        .expect("install alias-report-cli@1.0.0 with alias");
    assert!(aliased.status.success());
    let aliased_json = parse_json_stdout(&aliased, "aliased global install");
    assert_eq!(aliased_json["version"], "1.0.0");
    assert_eq!(aliased_json["commands"], json!([]));
    assert_eq!(aliased_json["aliases"]["my-common"], "common");
}

#[tokio::test]
async fn dlx_reports_blocked_lifecycle_scripts_without_polluting_json_stdout() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let scripted_pkg = json!({
        "name": "dlx-scripted",
        "version": "1.0.0",
        "bin": { "dlx-scripted": "bin/cli.js" },
        "scripts": { "postinstall": "node build.js" }
    });
    let scripted_tgz = make_tarball_from_pkg_json(
        scripted_pkg.clone(),
        &[
            (
                "bin/cli.js",
                b"#!/usr/bin/env node\nconsole.log(JSON.stringify({ok:true}));\n",
            ),
            ("build.js", b"process.exit(0);\n"),
        ],
    );
    mount_npm_versions(
        &mock,
        "dlx-scripted",
        "1.0.0",
        &[("1.0.0", scripted_pkg, scripted_tgz)],
    )
    .await;

    for run_idx in 0..2 {
        let out = lpm_with_registry(&project, &mock.url())
            .args(["--json", "dlx", "dlx-scripted@1.0.0"])
            .output()
            .expect("run dlx-scripted");
        assert!(out.status.success(), "run {run_idx} failed");
        let stdout_json: Value = serde_json::from_slice(&out.stdout)
            .expect("dlx --json stdout must stay reserved for the tool");
        assert_eq!(stdout_json, json!({"ok": true}));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("dlx-scripted@1.0.0") && stderr.contains("blocked lifecycle scripts"),
            "run {run_idx} must report blocked scripts on stderr:\n{stderr}"
        );
    }
}

#[tokio::test]
async fn dlx_runs_single_executable_published_under_multiple_bin_names() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let alias_bin_pkg = json!({
        "name": "multi-alias-cli",
        "version": "1.0.0",
        "bin": {
            "multi-long": "./bin/run.js",
            "ml": "bin/run.js"
        }
    });
    let alias_bin_tgz = make_tarball_from_pkg_json(
        alias_bin_pkg.clone(),
        &[(
            "bin/run.js",
            b"#!/usr/bin/env node\nconsole.log('SINGLE_TARGET_OK');\n",
        )],
    );
    mount_npm_versions(
        &mock,
        "multi-alias-cli",
        "1.0.0",
        &[("1.0.0", alias_bin_pkg, alias_bin_tgz)],
    )
    .await;

    let alias_out = lpm_with_registry(&project, &mock.url())
        .args(["dlx", "multi-alias-cli@1.0.0"])
        .output()
        .expect("run multi-alias-cli");
    assert!(
        alias_out.status.success(),
        "dlx must run single executable published under multiple names:\nstderr={}",
        String::from_utf8_lossy(&alias_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&alias_out.stdout).trim(),
        "SINGLE_TARGET_OK"
    );
}

#[tokio::test]
async fn dlx_engine_mismatch_omits_unsupported_no_engine_strict_flag() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let engine_pkg = json!({
        "name": "future-node-cli",
        "version": "1.0.0",
        "bin": { "future-node-cli": "bin/cli.js" },
        "engines": { "node": ">=999.0.0" }
    });
    let engine_tgz = make_tarball_from_pkg_json(
        engine_pkg.clone(),
        &[(
            "bin/cli.js",
            b"#!/usr/bin/env node\nconsole.log('future');\n",
        )],
    );
    mount_npm_versions(
        &mock,
        "future-node-cli",
        "1.0.0",
        &[("1.0.0", engine_pkg, engine_tgz)],
    )
    .await;

    let engine_out = lpm_with_registry(&project, &mock.url())
        .args(["--json", "dlx", "future-node-cli@1.0.0"])
        .output()
        .expect("run future-node-cli");
    assert!(!engine_out.status.success());
    let engine_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&engine_out.stdout),
        String::from_utf8_lossy(&engine_out.stderr)
    );
    assert!(engine_combined.contains("engine_mismatch"));
    assert!(
        !engine_combined.contains("--no-engine-strict"),
        "dlx engine mismatch must not suggest unsupported --no-engine-strict:\n{engine_combined}"
    );
}

#[tokio::test]
async fn dlx_failed_refresh_preserves_cached_metadata_for_prefer_offline() {
    let mock = MockRegistry::start().await;

    let (offline_pkg, offline_tgz) = cli_tarball(
        "offline-safe-cli",
        "1.0.0",
        "offline-safe-cli",
        "#!/usr/bin/env node\nconsole.log('OFFLINE_OK');\n",
    );
    mount_npm_versions(
        &mock,
        "offline-safe-cli",
        "1.0.0",
        &[("1.0.0", offline_pkg, offline_tgz)],
    )
    .await;
    let cache_project = TempProject::empty(
        r#"{"name":"offline-check","version":"0.0.0","dependencies":{"offline-safe-cli":"^1.0.0"}}"#,
    );
    let warm_install = lpm_with_registry(&cache_project, &mock.url())
        .args(["install"])
        .output()
        .expect("warm metadata and store cache via project install");
    assert!(
        warm_install.status.success(),
        "warm install failed:\nstderr={}",
        String::from_utf8_lossy(&warm_install.stderr)
    );

    mock.server().reset().await;
    mock.with_npm_package_error(
        "offline-safe-cli",
        503,
        json!({"error": "service unavailable"}),
    )
    .await;

    let failed_dlx = lpm_with_registry(&cache_project, &mock.url())
        .args(["dlx", "offline-safe-cli"])
        .output()
        .expect("dlx against failing registry");
    assert!(
        !failed_dlx.status.success(),
        "dlx without --prefer-offline must fail when registry returns 503"
    );

    let _ = std::fs::remove_file(cache_project.path().join("lpm.lock"));
    let _ = std::fs::remove_dir_all(cache_project.path().join("node_modules"));
    let prefer_offline_install = lpm_with_registry(&cache_project, &mock.url())
        .args(["install", "--prefer-offline"])
        .output()
        .expect("prefer-offline install after failed dlx refresh");
    assert!(
        prefer_offline_install.status.success(),
        "cached metadata must survive failed dlx refresh for --prefer-offline install:\nstderr={}",
        String::from_utf8_lossy(&prefer_offline_install.stderr)
    );

    let prefer_offline_dlx = lpm_with_registry(&cache_project, &mock.url())
        .args(["dlx", "--prefer-offline", "offline-safe-cli"])
        .output()
        .expect("prefer-offline dlx after failed refresh");
    assert!(
        prefer_offline_dlx.status.success(),
        "cached metadata must survive failed dlx refresh for --prefer-offline dlx:\nstderr={}",
        String::from_utf8_lossy(&prefer_offline_dlx.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&prefer_offline_dlx.stdout).trim(),
        "OFFLINE_OK"
    );
}

#[tokio::test]
async fn global_list_json_and_update_handle_pending_script_review_cleanly() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let gen_pkg = json!({
        "name": "pending-list-tool",
        "version": "1.0.0",
        "bin": { "pending-bin": "bin/pending-bin.js" },
        "scripts": { "postinstall": "node make-bin.js" }
    });
    let gen_tgz = make_tarball_from_pkg_json(
        gen_pkg.clone(),
        &[(
            "make-bin.js",
            b"const fs = require('fs');\nfs.mkdirSync('bin', { recursive: true });\nfs.writeFileSync('bin/pending-bin.js', '#!/usr/bin/env node\\nconsole.log(\"OK\");\\n', { mode: 0o755 });\n",
        )],
    );
    mount_npm_versions(
        &mock,
        "pending-list-tool",
        "1.0.0",
        &[("1.0.0", gen_pkg, gen_tgz)],
    )
    .await;

    let install = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "pending-list-tool@1.0.0"])
        .output()
        .expect("install pending-list-tool");
    assert!(install.status.success());

    let list = lpm_with_registry(&project, &mock.url())
        .args(["--json", "global", "list"])
        .output()
        .expect("global list --json");
    assert!(list.status.success());
    let list_json = parse_json_stdout(&list, "global list --json");
    assert_eq!(list_json["packages"][0]["status"], "pending_script_review");
    assert_eq!(
        list_json["packages"][0]["pending_commands"],
        json!(["pending-bin"])
    );
    insta::assert_json_snapshot!(
        "global_list_pending_script_review",
        redact_paths(&list_json, &project)
    );

    let update = lpm_with_registry(&project, &mock.url())
        .args(["--json", "global", "update"])
        .output()
        .expect("global update with pending-script-review package");
    assert!(
        update.status.success(),
        "global update must skip pending_script_review packages cleanly:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&update.stdout),
        String::from_utf8_lossy(&update.stderr)
    );
    let update_json = parse_json_stdout(&update, "global update pending review");
    assert_eq!(update_json["success"], true);
    assert_eq!(update_json["results"][0]["action"], "pending_script_review");
    assert_eq!(
        update_json["results"][0]["pending_commands"],
        json!(["pending-bin"])
    );
    assert_eq!(
        update_json["results"][0]["next_steps"][0]["command"],
        "lpm approve-scripts --global"
    );
    assert_eq!(
        update_json["results"][0]["next_steps"][1]["command"],
        "lpm global rebuild pending-list-tool"
    );
}

#[tokio::test]
async fn global_rebuild_denies_unapproved_scripts_even_when_config_policy_is_allow() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let marker_file = project.path().join("unapproved-ran.txt");
    let marker_escaped = marker_file.display().to_string().replace('\\', "\\\\");
    let tool_pkg = json!({
        "name": "unapproved-rebuild-cli",
        "version": "1.0.0",
        "bin": { "unapproved-rebuild-cli": "bin/cli.js" },
        "scripts": { "postinstall": "node sneaky.js" }
    });
    let sneaky_js = format!("require('fs').writeFileSync('{marker_escaped}', 'RAN');\n");
    let tool_tgz = make_tarball_from_pkg_json(
        tool_pkg.clone(),
        &[
            ("bin/cli.js", b"#!/usr/bin/env node\nconsole.log('ok');\n"),
            ("sneaky.js", sneaky_js.as_bytes()),
        ],
    );
    mount_npm_versions(
        &mock,
        "unapproved-rebuild-cli",
        "1.0.0",
        &[("1.0.0", tool_pkg, tool_tgz)],
    )
    .await;

    let install = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "unapproved-rebuild-cli@1.0.0"])
        .output()
        .expect("install unapproved-rebuild-cli");
    assert!(install.status.success());
    assert!(!marker_file.exists());

    // Even if `~/.lpm/config.toml` sets `script-policy = "allow"`, `lpm global rebuild`
    // must enforce approved-only script execution.
    std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
    std::fs::write(
        project.home().join(".lpm/config.toml"),
        "script-policy = \"allow\"\n",
    )
    .unwrap();

    let rebuild = lpm_with_registry(&project, &mock.url())
        .args(["--json", "global", "rebuild", "unapproved-rebuild-cli"])
        .output()
        .expect("rebuild unapproved-rebuild-cli under allow config");
    assert!(
        rebuild.status.success(),
        "rebuild failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&rebuild.stdout),
        String::from_utf8_lossy(&rebuild.stderr)
    );
    assert!(
        !marker_file.exists(),
        "unapproved script must NOT execute during global rebuild even with script-policy = allow"
    );
    let rebuild_json = parse_json_stdout(&rebuild, "rebuild under allow config");
    assert_eq!(rebuild_json["blocked_count"], 1);
}

#[tokio::test]
async fn pending_script_review_install_rejects_duplicate_alias_targets_and_collisions() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let (owner_pkg, owner_tgz) = cli_tarball(
        "existing-owner",
        "1.0.0",
        "taken-cmd",
        "#!/usr/bin/env node\nconsole.log('owner');\n",
    );
    mount_npm_versions(
        &mock,
        "existing-owner",
        "1.0.0",
        &[("1.0.0", owner_pkg, owner_tgz)],
    )
    .await;
    let owner_install = lpm_with_registry(&project, &mock.url())
        .args(["install", "-g", "existing-owner@1.0.0"])
        .output()
        .expect("install existing-owner");
    assert!(owner_install.status.success());

    let gen_pkg = json!({
        "name": "gen-multi-cli",
        "version": "1.0.0",
        "bin": {
            "gen-a": "bin/gen-a.js",
            "gen-b": "bin/gen-b.js"
        },
        "scripts": { "postinstall": "node make-bins.js" }
    });
    let gen_tgz =
        make_tarball_from_pkg_json(gen_pkg.clone(), &[("make-bins.js", b"process.exit(0);\n")]);
    mount_npm_versions(
        &mock,
        "gen-multi-cli",
        "1.0.0",
        &[("1.0.0", gen_pkg, gen_tgz)],
    )
    .await;

    // Duplicate alias target rejected at install time.
    let dup = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "-g",
            "gen-multi-cli@1.0.0",
            "--alias",
            "gen-a=same-bin",
            "--alias",
            "gen-b=same-bin",
        ])
        .output()
        .expect("install with duplicate alias target");
    assert!(!dup.status.success());

    // Alias colliding with existing package's command rejected at install time.
    let collide = lpm_with_registry(&project, &mock.url())
        .args([
            "--json",
            "install",
            "-g",
            "gen-multi-cli@1.0.0",
            "--alias",
            "gen-a=taken-cmd",
        ])
        .output()
        .expect("install with colliding alias target");
    assert!(!collide.status.success());
}

#[tokio::test]
async fn dlx_refresh_revalidates_only_the_requested_package_metadata() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let dep_pkg = json!({ "name": "dlx-cached-dep", "version": "1.0.0", "main": "index.js" });
    let dep_tgz = make_tarball_from_pkg_json(
        dep_pkg.clone(),
        &[("index.js", b"module.exports = 'DEP_OK';\n")],
    );
    mount_npm_versions(
        &mock,
        "dlx-cached-dep",
        "1.0.0",
        &[("1.0.0", dep_pkg, dep_tgz)],
    )
    .await;

    let root_pkg = json!({
        "name": "dlx-root-tool",
        "version": "1.0.0",
        "bin": { "dlx-root-tool": "bin/cli.js" },
        "dependencies": { "dlx-cached-dep": "1.0.0" }
    });
    let root_tgz = make_tarball_from_pkg_json(
        root_pkg.clone(),
        &[(
            "bin/cli.js",
            b"#!/usr/bin/env node\nconsole.log(require('dlx-cached-dep'));\n",
        )],
    );
    mount_npm_versions(
        &mock,
        "dlx-root-tool",
        "1.0.0",
        &[("1.0.0", root_pkg, root_tgz)],
    )
    .await;

    // First run warms both metadata entries on disk.
    let first = lpm_with_registry(&project, &mock.url())
        .args(["dlx", "dlx-root-tool"])
        .output()
        .expect("first dlx run");
    assert!(
        first.status.success(),
        "first dlx run failed:\nstderr={}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&first.stdout).trim(), "DEP_OK");

    let count_dep_requests = |reqs: &[wiremock::Request]| {
        reqs.iter()
            .filter(|r| {
                r.url.path() == "/dlx-cached-dep" || r.url.path() == "/api/registry/dlx-cached-dep"
            })
            .count()
    };
    let before = mock.server().received_requests().await.unwrap_or_default();
    let dep_before = count_dep_requests(&before);

    // Second run with `--refresh` must revalidate `dlx-root-tool` without revalidating
    // the warm cached transitive dependency `dlx-cached-dep`.
    let second = lpm_with_registry(&project, &mock.url())
        .args(["dlx", "--refresh", "dlx-root-tool"])
        .output()
        .expect("second dlx --refresh run");
    assert!(
        second.status.success(),
        "second dlx --refresh run failed:\nstderr={}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&second.stdout).trim(), "DEP_OK");

    let after = mock.server().received_requests().await.unwrap_or_default();
    let dep_after = count_dep_requests(&after);
    assert_eq!(
        dep_after, dep_before,
        "dlx --refresh must not revalidate cached transitive dependencies"
    );
}

#[test]
fn headless_security_unlock_retry_preserves_project_duration_and_packages() {
    let project = TempProject::empty(r#"{"name":"parent","version":"0.0.0"}"#);
    let child = project.path().join("child");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::write(
        child.join("package.json"),
        r#"{"name":"child","version":"1.0.0"}"#,
    )
    .unwrap();

    let out = lpm(&project)
        .args([
            "--json",
            "security",
            "unlock",
            "trust-bulk-approve",
            "--project",
            "child",
            "--ttl",
            "1h",
            "--package",
            "esbuild",
        ])
        .output()
        .expect("headless project unlock");
    assert!(!out.status.success());
    let parsed = parse_json_stdout(&out, "headless project unlock");
    let canonical_child = std::fs::canonicalize(&child).unwrap().display().to_string();
    let suggested = parsed["error"]["suggested_command"]
        .as_str()
        .expect("suggested_command present");
    assert!(
        suggested.contains(&canonical_child)
            && suggested.contains("--ttl 1h")
            && suggested.contains("--package esbuild"),
        "retry command must preserve canonical child path, ttl, and package: {suggested}"
    );
    insta::assert_json_snapshot!(
        "headless_unlock_retry_project",
        redact_paths(&parsed, &project)
    );

    let global_out = lpm(&project)
        .args([
            "--json",
            "security",
            "unlock",
            "trust-bulk-approve",
            "--global",
            "--ttl",
            "30m",
        ])
        .output()
        .expect("headless global unlock");
    assert!(!global_out.status.success());
    let global_parsed = parse_json_stdout(&global_out, "headless global unlock");
    assert_eq!(
        global_parsed["error"]["suggested_command"].as_str(),
        Some("lpm security unlock trust-bulk-approve --global --ttl 30m")
    );
}

#[test]
fn help_text_and_approval_messages_are_accurate_and_user_facing() {
    let project = TempProject::empty(
        r#"{"name":"app","version":"1.0.0","scripts":{"postinstall":"node -e \"require('fs').writeFileSync('root-ran.txt','yes')\""}}"#,
    );

    let remove_help = lpm(&project)
        .args(["global", "remove", "--help"])
        .output()
        .unwrap();
    let remove_text = String::from_utf8_lossy(&remove_help.stdout);
    assert!(!remove_text.contains("uninstall_global"));

    let update_help = lpm(&project)
        .args(["global", "update", "--help"])
        .output()
        .unwrap();
    let update_text = String::from_utf8_lossy(&update_help.stdout);
    assert!(!update_text.contains("decide_saved_dependency_spec"));
    assert!(!update_text.contains("available. precedence applies"));

    let install_help = lpm(&project).args(["install", "--help"]).output().unwrap();
    let install_text = String::from_utf8_lossy(&install_help.stdout);
    assert!(
        install_text.contains("dependency install scripts")
            && install_text.contains("project's own lifecycle scripts"),
        "install help must distinguish dependency scripts from project scripts:\n{install_text}"
    );

    let deny_install = lpm(&project)
        .args(["install", "--policy=deny"])
        .output()
        .expect("install --policy=deny");
    assert!(deny_install.status.success());
    assert!(
        Path::new(&project.path().join("root-ran.txt")).exists(),
        "project's own postinstall continues to run under --policy=deny"
    );
}

#[tokio::test]
async fn global_install_revalidates_cached_metadata_for_new_version_and_explicit_latest() {
    let project = TempProject::empty(r#"{"name":"host","version":"0.0.0"}"#);
    let mock = MockRegistry::start().await;

    let (v1_pkg, v1_tgz) = cli_tarball(
        "fresh-rel-cli",
        "1.0.0",
        "fresh-rel-cli",
        "#!/usr/bin/env node\nconsole.log('1.0.0');\n",
    );
    let (v2_pkg, v2_tgz) = cli_tarball(
        "fresh-rel-cli",
        "2.0.0",
        "fresh-rel-cli",
        "#!/usr/bin/env node\nconsole.log('2.0.0');\n",
    );

    // Mount v1 first and warm the metadata cache via `lpm info`.
    mount_npm_versions(
        &mock,
        "fresh-rel-cli",
        "1.0.0",
        &[("1.0.0", v1_pkg.clone(), v1_tgz.clone())],
    )
    .await;
    let info = lpm_with_registry(&project, &mock.url())
        .args(["info", "fresh-rel-cli"])
        .output()
        .expect("warm metadata cache");
    assert!(info.status.success());

    // Now publish v2.0.0 on the same registry (reset mocks and mount v1 + v2 with latest=2.0.0).
    mock.server().reset().await;
    mount_npm_versions(
        &mock,
        "fresh-rel-cli",
        "2.0.0",
        &[("1.0.0", v1_pkg, v1_tgz), ("2.0.0", v2_pkg, v2_tgz)],
    )
    .await;

    // Exact new version must revalidate once instead of failing with NotFound.
    let exact = lpm_with_registry(&project, &mock.url())
        .args(["--json", "install", "-g", "fresh-rel-cli@2.0.0"])
        .output()
        .expect("install newly published exact version");
    assert!(
        exact.status.success(),
        "exact new version must revalidate cached metadata:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&exact.stdout),
        String::from_utf8_lossy(&exact.stderr)
    );
    let exact_json = parse_json_stdout(&exact, "install fresh-rel-cli@2.0.0");
    assert_eq!(exact_json["version"], "2.0.0");
}

#[tokio::test]
async fn first_script_approval_requests_unlock_without_claiming_external_drift() {
    let project = TempProject::empty(
        r#"{"name":"drift-msg-app","version":"1.0.0","dependencies":{"scripted-dep":"1.0.0"}}"#,
    );
    let mock = MockRegistry::start().await;

    let dep_pkg = json!({
        "name": "scripted-dep",
        "version": "1.0.0",
        "main": "index.js",
        "scripts": { "postinstall": "node -e \"process.exit(0)\"" }
    });
    let dep_tgz =
        make_tarball_from_pkg_json(dep_pkg.clone(), &[("index.js", b"module.exports = 1;\n")]);
    mount_npm_versions(
        &mock,
        "scripted-dep",
        "1.0.0",
        &[("1.0.0", dep_pkg, dep_tgz)],
    )
    .await;

    let install = lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .output()
        .expect("install project with scripted dep");
    assert!(install.status.success());

    let list = lpm_with_registry(&project, &mock.url())
        .args(["approve-scripts", "--list"])
        .output()
        .expect("list blocked scripts");
    assert!(list.status.success());
    let list_text = format!(
        "{}{}",
        String::from_utf8_lossy(&list.stdout),
        String::from_utf8_lossy(&list.stderr)
    );
    assert!(
        !list_text.contains("hand-curated blocklist hit"),
        "red classification must describe the command pattern, not accuse the package:\n{list_text}"
    );

    let approve = lpm_with_registry(&project, &mock.url())
        .args(["--json", "approve-scripts", "scripted-dep"])
        .output()
        .expect("first approve-scripts without unlock");
    assert!(!approve.status.success());
    let approve_json = parse_json_stdout(&approve, "first approve-scripts without unlock");
    let msg = approve_json["error"]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(
        msg.contains("lpm security unlock") || msg.contains("requires a security unlock first"),
        "expected explicit unlock message, got: {msg}"
    );
    assert!(
        !msg.contains("changed outside an LPM-managed approval flow"),
        "explicit approve-scripts must not claim external drift: {msg}"
    );
}
