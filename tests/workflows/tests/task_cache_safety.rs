#[allow(unused_imports)]
use crate::support;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use support::{TempProject, lpm, lpm_binary};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const TEST_TOKEN: &str = "vcp_cache_safety_token";
const TEST_TEAM_ID: &str = "team_cachesafety000000000000";

fn output_debug(output: &std::process::Output) -> String {
    format!(
        "status: {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn parse_json_stdout(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|err| panic!("invalid JSON stdout ({err}):\n{}", output_debug(output)))
}

fn scrub_caller_secret_env(cmd: &mut assert_cmd::Command) {
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper == "DATABASE_URL"
            || upper == "PASS"
            || upper == "AUTH"
            || upper.contains("TOKEN")
            || upper.contains("SECRET")
            || upper.contains("PASSWORD")
            || upper.contains("PASSWD")
            || upper.contains("PRIVATE_KEY")
            || upper.contains("API_KEY")
            || upper.contains("_PASS_")
            || upper.contains("_AUTH_")
            || upper.ends_with("_KEY")
            || upper.ends_with("_PASS")
            || upper.ends_with("_AUTH")
        {
            cmd.env_remove(&key);
        }
    }
}

#[derive(Clone)]
struct StoredRemoteArtifact {
    body: Vec<u8>,
    tag: Option<String>,
    sha: Option<String>,
}

#[derive(Clone, Default)]
struct MockRemoteCache {
    artifacts: Arc<Mutex<HashMap<String, StoredRemoteArtifact>>>,
    put_count: Arc<Mutex<usize>>,
}

impl MockRemoteCache {
    async fn start() -> (MockServer, Self) {
        let server = MockServer::start().await;
        let cache = Self::default();
        Mock::given(wiremock::matchers::path_regex(r"^/v8/artifacts/"))
            .respond_with(cache.clone())
            .mount(&server)
            .await;
        (server, cache)
    }

    fn puts(&self) -> usize {
        *self.put_count.lock().unwrap()
    }
}

impl Respond for MockRemoteCache {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let header = |name: &str| {
            request
                .headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned)
        };
        let path = request.url.path();
        if path == "/v8/artifacts/status" {
            return ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "status": "enabled" }));
        }
        let hash = path.trim_start_matches("/v8/artifacts/").to_owned();
        match request.method.as_str() {
            "PUT" => {
                *self.put_count.lock().unwrap() += 1;
                self.artifacts.lock().unwrap().insert(
                    hash.clone(),
                    StoredRemoteArtifact {
                        body: request.body.clone(),
                        tag: header("x-artifact-tag"),
                        sha: header("x-artifact-sha"),
                    },
                );
                ResponseTemplate::new(202).set_body_json(
                    serde_json::json!({ "urls": [format!("{TEST_TEAM_ID}/{hash}")] }),
                )
            }
            "GET" => match self.artifacts.lock().unwrap().get(&hash).cloned() {
                Some(stored) => {
                    let mut resp = ResponseTemplate::new(200)
                        .insert_header("content-type", "application/octet-stream")
                        .insert_header("x-artifact-duration", "1")
                        .set_body_bytes(stored.body);
                    if let Some(tag) = stored.tag {
                        resp = resp.insert_header("x-artifact-tag", tag);
                    }
                    if let Some(sha) = stored.sha {
                        resp = resp.insert_header("x-artifact-sha", sha);
                    }
                    resp
                }
                None => ResponseTemplate::new(404).set_body_json(serde_json::json!({
                    "error": { "code": "not_found", "message": "Artifact not found" }
                })),
            },
            _ => ResponseTemplate::new(405),
        }
    }
}

#[test]
fn lpm_run_rejects_unknown_config_key_with_structured_json_error_and_allows_extensions() {
    let project = TempProject::empty(
        r#"{
            "name": "strict-lpm-json",
            "version": "1.0.0",
            "customToolConfig": { "allowed": true },
            "scripts": { "build": "node -e \"console.log('ok')\"" }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "dependsOnn": ["^build"]
                }
            }
        }"#,
    );

    let bad = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "{}", output_debug(&bad));
    let json = parse_json_stdout(&bad);
    assert_eq!(json["success"], false);
    assert_eq!(json["error_code"], "unknown_config_key");
    assert_eq!(json["path"], "tasks.build.dependsOnn");
    assert_eq!(json["key"], "dependsOnn");
    assert_eq!(json["did_you_mean"], "dependsOn");

    project.write_file(
        "lpm.json",
        r#"{
            "$schema": "https://example.com/lpm.schema.json",
            "x-owner": "platform",
            "tasks": {
                "build": {
                    "x-note": "custom metadata",
                    "cache": false
                }
            }
        }"#,
    );
    let good = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(good.status.success(), "{}", output_debug(&good));
}

#[test]
fn lpm_run_rejects_cache_env_wildcard_pattern_with_structured_json_error() {
    let project = TempProject::empty(
        r#"{
            "name": "reject-cache-env-wildcard",
            "version": "1.0.0",
            "scripts": { "build": "node -e \"console.log('ok')\"" }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "outputs": ["dist/**"],
                    "cacheEnv": ["NEXT_PUBLIC_*"]
                }
            }
        }"#,
    );

    let bad = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "{}", output_debug(&bad));
    let json = parse_json_stdout(&bad);
    assert_eq!(json["success"], false);
    assert_eq!(json["error_code"], "invalid_cache_env");
    assert_eq!(json["path"], "tasks.build.cacheEnv");
    assert_eq!(json["pattern"], "NEXT_PUBLIC_*");
}

#[test]
fn cache_hit_preserves_untracked_user_file_and_aborts_on_overwrite_conflict() {
    let project = TempProject::empty(
        r#"{
            "name": "cache-output-safety",
            "version": "1.0.0",
            "scripts": {
                "build": "node build.js"
            }
        }"#,
    );
    project.write_file(
        ".gitignore",
        "runs.log\ngenerated/api.ts\ngenerated/extra.ts\n",
    );
    project.write_file("src/input.txt", "v1\n");
    project.write_file("generated/helpers.ts", "export const handWritten = 1;\n");
    project.write_file(
        "build.js",
        r#"
const fs = require('fs');
fs.mkdirSync('generated', { recursive: true });
const input = fs.readFileSync('src/input.txt', 'utf8').trim();
fs.writeFileSync('generated/api.ts', `export const version = "${input}";\n`);
if (input === 'v2') {
  fs.writeFileSync('generated/extra.ts', 'export const extra = true;\n');
}
fs.appendFileSync('runs.log', `${input}\n`);
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["src/**", "build.js"],
                    "outputs": ["generated/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );

    let unowned_run = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(
        unowned_run.status.success(),
        "{}",
        output_debug(&unowned_run)
    );
    let unowned_json = parse_json_stdout(&unowned_run);
    assert!(
        unowned_json["warnings"]
            .as_array()
            .expect("warnings array")
            .iter()
            .any(|w| w["code"] == "outputs_not_cached_unowned"
                && w["paths"]
                    .as_array()
                    .is_some_and(|p| p.iter().any(|x| x == "generated/helpers.ts"))),
        "pre-existing unowned file in outputs must emit outputs_not_cached_unowned: {unowned_json}"
    );
    assert!(
        !String::from_utf8_lossy(&unowned_run.stderr).contains("lpm: warning:"),
        "json mode must suppress human stderr warnings: {}",
        output_debug(&unowned_run)
    );
    assert_eq!(
        project.read_file("generated/helpers.ts"),
        "export const handWritten = 1;\n"
    );

    std::fs::remove_file(project.path().join("generated/helpers.ts")).unwrap();
    let run1 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(run1.status.success(), "{}", output_debug(&run1));

    project.write_file("src/input.txt", "v2\n");
    let run2 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--no-cache", "--json"])
        .output()
        .unwrap();
    assert!(run2.status.success(), "{}", output_debug(&run2));
    assert!(project.file_exists("generated/extra.ts"));

    project.write_file("generated/notes.txt", "my notes\n");
    project.write_file("src/input.txt", "v1\n");
    let hit = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(hit.status.success(), "{}", output_debug(&hit));
    let hit_json = parse_json_stdout(&hit);
    assert_eq!(hit_json["tasks"][0]["cached"], true, "{hit_json}");
    assert!(
        hit_json["tasks"][0]["untracked_outputs"]
            .as_array()
            .expect("untracked_outputs array")
            .iter()
            .filter_map(|v| v.as_str())
            .any(|path| path == "generated/notes.txt"),
        "expected untracked_outputs to list user file, got: {hit_json}"
    );
    assert_eq!(
        project.read_file("generated/notes.txt"),
        "my notes\n",
        "later untracked file must remain untouched on cache hit"
    );
    assert!(
        !project.file_exists("generated/extra.ts"),
        "stale owned output file must be removed on cache hit"
    );
    assert_eq!(project.read_file("runs.log").lines().count(), 3);

    project.write_file("generated/api.ts", "export const version = \"v1\";\n");
    let adopted = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(adopted.status.success(), "{}", output_debug(&adopted));
    let adopted_json = parse_json_stdout(&adopted);
    assert_eq!(
        adopted_json["tasks"][0]["cached"], true,
        "byte-identical rewrite outside LPM must be adopted as a cache hit: {adopted_json}"
    );
    assert_eq!(project.read_file("runs.log").lines().count(), 3);

    project.write_file("generated/api.ts", "// edited by user\n");
    let conflict = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(conflict.status.success(), "{}", output_debug(&conflict));
    let conflict_json = parse_json_stdout(&conflict);
    assert_eq!(
        conflict_json["tasks"][0]["cached"], false,
        "{conflict_json}"
    );
    assert_eq!(
        conflict_json["tasks"][0]["cache_hit"], false,
        "{conflict_json}"
    );
    assert_eq!(
        conflict_json["tasks"][0]["cache_miss_reason"], "output_conflict",
        "{conflict_json}"
    );
    assert!(
        conflict_json["tasks"][0]["conflict_outputs"]
            .as_array()
            .expect("conflict_outputs array")
            .iter()
            .filter_map(|v| v.as_str())
            .any(|path| path == "generated/api.ts"),
        "conflict_outputs must name generated/api.ts: {conflict_json}"
    );
    assert_eq!(
        project.read_file("runs.log").lines().count(),
        4,
        "conflict must run the task for real instead of overwriting from cache"
    );
}

#[test]
fn cache_hit_restores_empty_output_directories() {
    let project = TempProject::empty(
        r#"{
            "name": "empty-output-dirs",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist/uploads',{recursive:true});fs.writeFileSync('dist/app.js','1');\""
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "outputs": ["dist/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );

    let first = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(first.status.success(), "{}", output_debug(&first));
    assert!(project.path().join("dist/uploads").is_dir());

    std::fs::remove_dir_all(project.path().join("dist")).unwrap();
    let second = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(second.status.success(), "{}", output_debug(&second));
    let json = parse_json_stdout(&second);
    assert_eq!(json["tasks"][0]["cached"], true, "{json}");
    assert!(
        project.path().join("dist/uploads").is_dir(),
        "empty output directory must be restored on cache hit"
    );
}

#[test]
fn bare_folder_names_in_inputs_and_outputs_track_and_restore_subtrees() {
    let project = TempProject::empty(
        r#"{
            "name": "bare-folder-globs",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out.txt',fs.readFileSync('src/a.txt','utf8'));fs.appendFileSync('runs.log','1\\n');\""
            }
        }"#,
    );
    project.write_file(".gitignore", "runs.log\ndist\n");
    project.write_file("src/a.txt", "first");
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["src"],
                    "outputs": ["dist"],
                    "cacheEnv": []
                }
            }
        }"#,
    );

    let r1 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r1.status.success(), "{}", output_debug(&r1));
    assert_eq!(project.read_file("dist/out.txt"), "first");

    std::fs::remove_dir_all(project.path().join("dist")).unwrap();
    let r2 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r2.status.success(), "{}", output_debug(&r2));
    assert_eq!(parse_json_stdout(&r2)["tasks"][0]["cached"], true);
    assert_eq!(project.read_file("dist/out.txt"), "first");

    project.write_file("src/a.txt", "second");
    let r3 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r3.status.success(), "{}", output_debug(&r3));
    assert_eq!(parse_json_stdout(&r3)["tasks"][0]["cached"], false);
    assert_eq!(project.read_file("dist/out.txt"), "second");
}

#[test]
fn bare_directory_output_with_implicit_inputs_hits_cache_without_gitignore() {
    let project = TempProject::empty(
        r#"{
            "name": "bare-output-no-gitignore",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out.txt','built');\""
            }
        }"#,
    );
    project.write_file("src/index.ts", "export const x = 1;\n");
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "outputs": ["dist"],
                    "cacheEnv": []
                }
            }
        }"#,
    );

    let r1 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r1.status.success(), "{}", output_debug(&r1));
    assert_eq!(parse_json_stdout(&r1)["tasks"][0]["cached"], false);

    let r2 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r2.status.success(), "{}", output_debug(&r2));
    assert_eq!(
        parse_json_stdout(&r2)["tasks"][0]["cached"],
        true,
        "bare directory outputs with implicit inputs and no .gitignore must not self-invalidate"
    );
}

#[test]
fn shared_workspace_root_config_edit_invalidates_member_task_cache() {
    let project = TempProject::empty(
        r#"{
            "name": "root-config-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(".gitignore", "runs.log\ndist\n");
    std::fs::create_dir(project.path().join(".git")).unwrap();
    project.write_file(
        "tsconfig.base.json",
        r#"{"compilerOptions":{"strict":false}}"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"],"cacheEnv":[]}}}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{
            "name": "lib",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/o','1');fs.appendFileSync('runs.log','1\\n');\""
            }
        }"#,
    );

    let r1 = lpm(&project)
        .args(["run", "build", "--all", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r1.status.success(), "{}", output_debug(&r1));
    assert_eq!(
        project.read_file("packages/lib/runs.log").lines().count(),
        1
    );

    let r2 = lpm(&project)
        .args(["run", "build", "--all", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r2.status.success(), "{}", output_debug(&r2));
    assert_eq!(
        project.read_file("packages/lib/runs.log").lines().count(),
        1
    );

    project.write_file(
        "tsconfig.base.json",
        r#"{"compilerOptions":{"strict":true}}"#,
    );
    let r3 = lpm(&project)
        .args(["run", "build", "--all", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r3.status.success(), "{}", output_debug(&r3));
    assert_eq!(
        project.read_file("packages/lib/runs.log").lines().count(),
        2,
        "editing shared root tsconfig.base.json must invalidate member cache"
    );
}

#[test]
fn file_dependency_content_change_invalidates_task_cache() {
    let project = TempProject::empty(
        r#"{
            "name": "file-dep-app",
            "version": "1.0.0",
            "dependencies": { "local-lib": "file:../local-lib" },
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/out.txt',fs.readFileSync('node_modules/local-lib/index.js','utf8'));fs.appendFileSync('runs.log','1\\n');\""
            }
        }"#,
    );
    project.write_file(".gitignore", "runs.log\ndist\nnode_modules\n");
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"],"cacheEnv":[]}}}"#,
    );
    project.write_file(
        "node_modules/local-lib/package.json",
        r#"{"name":"local-lib","version":"1.0.0"}"#,
    );
    project.write_file(
        "node_modules/local-lib/index.js",
        "module.exports = 'v1';\n",
    );

    let r1 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r1.status.success(), "{}", output_debug(&r1));
    assert_eq!(project.read_file("runs.log").lines().count(), 1);

    let r2 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r2.status.success(), "{}", output_debug(&r2));
    assert_eq!(parse_json_stdout(&r2)["tasks"][0]["cached"], true);

    project.write_file(
        "node_modules/local-lib/index.js",
        "module.exports = 'v2';\n",
    );
    let r3 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r3.status.success(), "{}", output_debug(&r3));
    assert_eq!(parse_json_stdout(&r3)["tasks"][0]["cached"], false);
    assert_eq!(
        project.read_file("dist/out.txt"),
        "module.exports = 'v2';\n"
    );
}

#[cfg(unix)]
#[test]
fn source_only_upstream_with_external_symlink_keeps_dependent_caching_enabled() {
    let project = TempProject::empty(
        r#"{
            "name": "symlink-upstream-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(".gitignore", "runs.log\ndist\n");
    std::fs::create_dir(project.path().join(".git")).unwrap();
    project.write_file("LICENSE", "MIT\n");
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"dependsOn":["^build"],"cache":true,"outputs":["dist/**"],"cacheEnv":[]}}}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"lib","version":"1.0.0"}"#,
    );
    project.write_file("packages/lib/index.js", "module.exports = 1;\n");
    std::os::unix::fs::symlink("../../LICENSE", project.path().join("packages/lib/LICENSE"))
        .unwrap();
    std::os::unix::fs::symlink(
        "./does-not-exist",
        project.path().join("packages/lib/BROKEN"),
    )
    .unwrap();
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "lib": "workspace:*" },
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/o','ok');fs.appendFileSync('runs.log','1\\n');\""
            }
        }"#,
    );

    let r1 = lpm(&project)
        .args(["run", "build", "--all", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r1.status.success(), "{}", output_debug(&r1));
    assert_eq!(
        project.read_file("packages/app/runs.log").lines().count(),
        1
    );

    let r2 = lpm(&project)
        .args(["run", "build", "--all", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r2.status.success(), "{}", output_debug(&r2));
    assert_eq!(
        project.read_file("packages/app/runs.log").lines().count(),
        1,
        "external and broken symlinks in source-only upstream must not disable dependent caching"
    );
}

#[test]
fn root_workspace_fanout_build_script_always_restores_member_outputs() {
    let lpm_bin = lpm_binary();
    let root_build = format!("{} run build --all --no-verify-deps", lpm_bin.display());
    let root_pkg = serde_json::json!({
        "name": "fanout-root-ws",
        "private": true,
        "workspaces": ["packages/*"],
        "scripts": {
            "build": root_build
        }
    });
    let project = TempProject::empty(&root_pkg.to_string());
    project.write_file(".gitignore", "dist\n");
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"],"cacheEnv":[]}}}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{
            "name": "lib",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/o','lib-built');\""
            }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/o','app-built');\""
            }
        }"#,
    );

    let r1 = lpm(&project)
        .args(["run", "build", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(r1.status.success(), "{}", output_debug(&r1));
    assert_eq!(project.read_file("packages/lib/dist/o"), "lib-built");
    assert_eq!(project.read_file("packages/app/dist/o"), "app-built");

    std::fs::remove_dir_all(project.path().join("packages/lib/dist")).unwrap();
    std::fs::remove_dir_all(project.path().join("packages/app/dist")).unwrap();

    let r2 = lpm(&project)
        .args(["run", "build", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(r2.status.success(), "{}", output_debug(&r2));
    assert_eq!(
        project.read_file("packages/lib/dist/o"),
        "lib-built",
        "root delegating build must restore member outputs"
    );
    assert_eq!(
        project.read_file("packages/app/dist/o"),
        "app-built",
        "root delegating build must restore all member outputs"
    );
}

#[test]
fn parallel_workspace_dev_starts_dependent_members_concurrently() {
    let project = TempProject::empty(
        r#"{
            "name": "parallel-dev-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    let rendezvous = r#"
const fs = require('fs');
const path = require('path');
const mine = path.resolve(process.argv[2]);
const peer = path.resolve(process.argv[3]);
fs.writeFileSync(mine, 'ready');
const deadline = Date.now() + 15000;
while (!fs.existsSync(peer)) {
  if (Date.now() > deadline) {
    console.error('timed out waiting for peer');
    process.exit(1);
  }
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
}
console.log('both-up');
"#;
    project.write_file("rendezvous.js", rendezvous);
    project.write_file(
        "packages/lib/package.json",
        r#"{
            "name": "lib",
            "version": "1.0.0",
            "scripts": { "dev": "node ../../rendezvous.js ../../lib.ready ../../app.ready" }
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "lib": "workspace:*" },
            "scripts": { "dev": "node ../../rendezvous.js ../../app.ready ../../lib.ready" }
        }"#,
    );

    let output = lpm(&project)
        .args(["run", "dev", "--all", "--parallel", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "both lib and app dev scripts must start concurrently under --parallel:\n{}",
        output_debug(&output)
    );
}

#[test]
fn parallel_workspace_run_preserves_explicit_lpm_toml_concurrency_one() {
    let project = TempProject::empty(
        r#"{
            "name": "explicit-concurrency-one-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file("lpm.toml", "[workspace]\nconcurrency = 1\n");
    let serial_check = r#"
const fs = require('fs');
const path = require('path');
const lock = path.resolve('../../active.lock');
if (fs.existsSync(lock)) {
  console.error('concurrent overlap detected despite concurrency = 1');
  process.exit(1);
}
fs.writeFileSync(lock, process.argv[2]);
Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 150);
fs.unlinkSync(lock);
"#;
    project.write_file("serial.js", serial_check);
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"a","version":"1.0.0","scripts":{"work":"node ../../serial.js a"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0","scripts":{"work":"node ../../serial.js b"}}"#,
    );

    let output = lpm(&project)
        .args(["run", "work", "--all", "--parallel", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "explicit [workspace] concurrency = 1 in lpm.toml must be preserved under --parallel:\n{}",
        output_debug(&output)
    );
}

#[test]
fn direct_member_run_refuses_inherited_caret_prerequisite_when_upstream_defines_task() {
    let project = TempProject::empty(
        r#"{
            "name": "inherited-prereq-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"dependsOn":["^build"]}}}"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{"name":"lib","version":"1.0.0","scripts":{"build":"node -e \"console.log('lib')\""}}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"lib":"workspace:*"},"scripts":{"build":"node -e \"console.log('app')\""}}"#,
    );

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{}", output_debug(&output));
    let json = parse_json_stdout(&output);
    let err = json["error"].as_str().unwrap_or("");
    assert!(
        err.contains("^build") && err.contains("lib") && err.contains("--filter"),
        "expected refusal naming ^build, lib, and --filter: {json}"
    );
}

#[test]
fn cached_and_streamed_runs_preserve_tabs_and_ansi_colors_under_force_color() {
    let project = TempProject::empty(
        r#"{
            "name": "output-fidelity",
            "version": "1.0.0",
            "scripts": { "build": "node b.js" }
        }"#,
    );
    project.write_file(
        "b.js",
        r#"
const fs = require('fs');
console.log('\u001b[31mred\u001b[0m a\tb');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/o', '1');
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{"tasks":{"build":{"cache":true,"outputs":["dist/**"],"cacheEnv":[]}}}"#,
    );

    let miss = lpm(&project)
        .env("FORCE_COLOR", "1")
        .args(["run", "build", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(miss.status.success(), "{}", output_debug(&miss));
    let miss_out = String::from_utf8_lossy(&miss.stdout);
    assert!(
        miss_out.contains("\x1b[31mred\x1b[0m a\tb"),
        "cache miss must preserve ANSI color and tab:\n{miss_out:?}"
    );

    let hit = lpm(&project)
        .env("FORCE_COLOR", "1")
        .args(["run", "build", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(hit.status.success(), "{}", output_debug(&hit));
    let hit_out = String::from_utf8_lossy(&hit.stdout);
    assert!(
        hit_out.contains("\x1b[31mred\x1b[0m a\tb"),
        "cache hit replay must preserve ANSI color and tab:\n{hit_out:?}"
    );

    let streamed = lpm(&project)
        .env("FORCE_COLOR", "1")
        .args(["run", "build", "--stream", "--no-cache", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(streamed.status.success(), "{}", output_debug(&streamed));
    let streamed_out = String::from_utf8_lossy(&streamed.stdout);
    assert!(
        streamed_out.contains("\x1b[31mred\x1b[0m a\tb"),
        "--stream output must preserve ANSI color and tab:\n{streamed_out:?}"
    );

    let no_color = lpm(&project)
        .args(["--color", "never", "run", "build", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(no_color.status.success(), "{}", output_debug(&no_color));
    let plain_out = String::from_utf8_lossy(&no_color.stdout);
    assert!(
        plain_out.contains("red a\tb") && !plain_out.contains("\x1b[31m"),
        "--color never must strip ANSI color while keeping tabs:\n{plain_out:?}"
    );
}

#[tokio::test]
async fn workspace_member_inherits_root_remote_cache_readonly_policy() {
    let (server, cache) = MockRemoteCache::start().await;
    let project = TempProject::empty(
        r#"{
            "name": "remote-policy-ws",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "remoteCache": {
                "enabled": true,
                "provider": "vercel",
                "readOnly": true
            },
            "tasks": {
                "build": { "cache": true, "outputs": ["dist/**"], "cacheEnv": [] }
            }
        }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{
            "name": "lib",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/o','1');\""
            }
        }"#,
    );
    project.write_file(
        "packages/lib/lpm.json",
        r#"{
            "remoteCache": {
                "readOnly": false
            }
        }"#,
    );

    let build = lpm(&project)
        .current_dir(project.path().join("packages/lib"))
        .env("LPM_VERCEL_API_URL", server.uri())
        .env("TURBO_TOKEN", TEST_TOKEN)
        .env("TURBO_TEAMID", TEST_TEAM_ID)
        .args(["run", "build", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(build.status.success(), "{}", output_debug(&build));
    assert_eq!(
        cache.puts(),
        0,
        "member must inherit root readOnly=true and never upload"
    );

    let status = lpm(&project)
        .current_dir(project.path().join("packages/lib"))
        .env("LPM_VERCEL_API_URL", server.uri())
        .env("TURBO_TOKEN", TEST_TOKEN)
        .env("TURBO_TEAMID", TEST_TEAM_ID)
        .args(["cache", "status", "--json"])
        .output()
        .unwrap();
    assert!(status.status.success(), "{}", output_debug(&status));
    let json = parse_json_stdout(&status);
    assert_eq!(json["remote"]["enabled"], true, "{json}");
    assert_eq!(json["remote"]["read_only"], true, "{json}");
}

#[tokio::test]
async fn remote_cache_blocks_upload_when_env_schema_declares_secret_var() {
    let (server, cache) = MockRemoteCache::start().await;
    let project = TempProject::empty(
        r#"{
            "name": "declared-secret-upload",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/o','1');\""
            }
        }"#,
    );
    project.write_file(".env", "INTERNAL_WIDGET_VALUE=super-confidential-99\n");
    project.write_file(
        "lpm.json",
        r#"{
            "remoteCache": {
                "enabled": true,
                "provider": "vercel"
            },
            "envSchema": {
                "vars": {
                    "INTERNAL_WIDGET_VALUE": {
                        "secret": true
                    }
                }
            },
            "tasks": {
                "build": { "cache": true, "outputs": ["dist/**"], "cacheEnv": [] }
            }
        }"#,
    );

    let mut build_cmd = lpm(&project);
    scrub_caller_secret_env(&mut build_cmd);
    let build = build_cmd
        .env("LPM_VERCEL_API_URL", server.uri())
        .env("TURBO_TOKEN", TEST_TOKEN)
        .env("TURBO_TEAMID", TEST_TEAM_ID)
        .args(["run", "build", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(build.status.success(), "{}", output_debug(&build));
    assert_eq!(
        cache.puts(),
        0,
        "remote cache upload must be blocked when envSchema declares a loaded var as secret: true"
    );

    let _ = std::fs::remove_dir_all(project.cache_dir().join("tasks"));
    project.write_file(
        "lpm.json",
        r#"{
            "remoteCache": {
                "enabled": true,
                "provider": "vercel"
            },
            "envSchema": {
                "vars": {
                    "INTERNAL_WIDGET_VALUE": {
                        "secret": false
                    }
                }
            },
            "tasks": {
                "build": { "cache": true, "outputs": ["dist/**"], "cacheEnv": [] }
            }
        }"#,
    );
    let mut build_public_cmd = lpm(&project);
    scrub_caller_secret_env(&mut build_public_cmd);
    let build_public = build_public_cmd
        .env("LPM_VERCEL_API_URL", server.uri())
        .env("TURBO_TOKEN", TEST_TOKEN)
        .env("TURBO_TEAMID", TEST_TEAM_ID)
        .args(["run", "build", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(
        build_public.status.success(),
        "{}",
        output_debug(&build_public)
    );
    assert_eq!(
        cache.puts(),
        1,
        "control check: non-secret envSchema variable must allow remote cache upload"
    );
}

#[test]
fn cli_cache_clean_tasks_and_blanket_clean_preserve_owned_outputs_for_incremental_builds() {
    let project = TempProject::empty(
        r#"{
            "name": "incremental-cache-clean",
            "version": "1.0.0",
            "scripts": {
                "build": "node build.js"
            }
        }"#,
    );
    project.write_file(".gitignore", "dist\n");
    project.write_file("src/a.txt", "v1\n");
    project.write_file(
        "build.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
const out = 'dist/bundle.js';
const want = 'export const v = ' + JSON.stringify(fs.readFileSync('src/a.txt', 'utf8').trim()) + ';\n';
if (!fs.existsSync(out) || fs.readFileSync(out, 'utf8') !== want) {
  fs.writeFileSync(out, want);
}
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["src/**", "build.js"],
                    "outputs": ["dist/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );

    let first = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(first.status.success(), "{}", output_debug(&first));

    let clean_tasks = lpm(&project)
        .args(["cache", "clean", "tasks", "--json"])
        .output()
        .unwrap();
    assert!(
        clean_tasks.status.success(),
        "{}",
        output_debug(&clean_tasks)
    );

    let after_tasks_clean_miss = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(
        after_tasks_clean_miss.status.success(),
        "{}",
        output_debug(&after_tasks_clean_miss)
    );
    let after_tasks_clean_hit = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(
        after_tasks_clean_hit.status.success(),
        "{}",
        output_debug(&after_tasks_clean_hit)
    );
    assert_eq!(
        parse_json_stdout(&after_tasks_clean_hit)["tasks"][0]["cached"],
        true,
        "incremental build must still publish and hit cache after `lpm cache clean tasks`"
    );

    let clean_all = lpm(&project)
        .args(["cache", "clean", "--json"])
        .output()
        .unwrap();
    assert!(clean_all.status.success(), "{}", output_debug(&clean_all));

    let after_all_clean_miss = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(
        after_all_clean_miss.status.success(),
        "{}",
        output_debug(&after_all_clean_miss)
    );
    let after_all_clean_hit = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(
        after_all_clean_hit.status.success(),
        "{}",
        output_debug(&after_all_clean_hit)
    );
    assert_eq!(
        parse_json_stdout(&after_all_clean_hit)["tasks"][0]["cached"],
        true,
        "incremental build must still publish and hit cache after blanket `lpm cache clean`"
    );
}

#[test]
fn mid_run_input_edit_still_records_owned_outputs_so_next_run_caches_cleanly() {
    let project = TempProject::empty(
        r#"{
            "name": "mid-run-edit-owned",
            "version": "1.0.0",
            "scripts": {
                "build": "node build.js"
            }
        }"#,
    );
    project.write_file(".gitignore", "dist\n");
    project.write_file("src/input.txt", "first\n");
    project.write_file(
        "build.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
const input = fs.readFileSync('src/input.txt', 'utf8').trim();
if (input === 'first') {
  fs.writeFileSync('src/input.txt', 'mutated-mid-run\n');
}
if (!fs.existsSync('dist/out.js')) {
  fs.writeFileSync('dist/out.js', 'export const built = true;\n');
}
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": {
                    "cache": true,
                    "inputs": ["src/**", "build.js"],
                    "outputs": ["dist/**"],
                    "cacheEnv": []
                }
            }
        }"#,
    );

    let first = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(first.status.success(), "{}", output_debug(&first));

    let second = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(second.status.success(), "{}", output_debug(&second));
    let second_json = parse_json_stdout(&second);
    assert!(
        second_json.get("warnings").is_none(),
        "second run must recognize outputs recorded during unpublished first run: {second_json}"
    );

    let third = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(third.status.success(), "{}", output_debug(&third));
    assert_eq!(
        parse_json_stdout(&third)["tasks"][0]["cached"],
        true,
        "third run must hit cache cleanly after mid-run input edit"
    );
}

#[test]
fn env_ls_and_proxy_start_return_unknown_config_key_json_error() {
    let project = TempProject::empty(r#"{"name":"strict-other-cmds","version":"1.0.0"}"#);
    project.write_file("lpm.json", r#"{"proxy":{"httpRedirct":false}}"#);

    let env_ls = lpm(&project)
        .args(["env", "ls", "--json"])
        .output()
        .unwrap();
    assert!(!env_ls.status.success(), "{}", output_debug(&env_ls));
    let env_json = parse_json_stdout(&env_ls);
    assert_eq!(env_json["error_code"], "unknown_config_key", "{env_json}");
    assert_eq!(env_json["path"], "proxy.httpRedirct", "{env_json}");
    assert_eq!(env_json["did_you_mean"], "httpRedirect", "{env_json}");

    let proxy_start = lpm(&project)
        .args(["proxy", "start", "--json"])
        .output()
        .unwrap();
    assert!(
        !proxy_start.status.success(),
        "{}",
        output_debug(&proxy_start)
    );
    let proxy_json = parse_json_stdout(&proxy_start);
    assert_eq!(
        proxy_json["error_code"], "unknown_config_key",
        "{proxy_json}"
    );
    assert_eq!(proxy_json["path"], "proxy.httpRedirct", "{proxy_json}");

    let cert_project = TempProject::empty(r#"{"name":"cert-typo","version":"1.0.0"}"#);
    cert_project.write_file(
        "lpm.json",
        r#"{"cert":{"extraPermittedDnss":["*.example.test"]}}"#,
    );
    let cert_out = lpm(&cert_project)
        .args(["cert", "generate", "--json"])
        .output()
        .unwrap();
    assert!(!cert_out.status.success(), "{}", output_debug(&cert_out));
    let cert_json = parse_json_stdout(&cert_out);
    assert_eq!(cert_json["error_code"], "unknown_config_key", "{cert_json}");
    assert_eq!(cert_json["path"], "cert.extraPermittedDnss", "{cert_json}");
    assert_eq!(
        cert_json["did_you_mean"], "extraPermittedDns",
        "{cert_json}"
    );
}

#[tokio::test]
async fn remote_cache_missing_cache_env_warning_routes_to_json_without_stderr_warning() {
    let (server, _cache) = MockRemoteCache::start().await;
    let project = TempProject::empty(
        r#"{
            "name": "missing-cache-env-json",
            "version": "1.0.0",
            "scripts": {
                "build": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/o','1');\""
            }
        }"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "remoteCache": {
                "enabled": true,
                "provider": "vercel"
            },
            "tasks": {
                "build": { "cache": true, "outputs": ["dist/**"] }
            }
        }"#,
    );

    let mut cmd = lpm(&project);
    scrub_caller_secret_env(&mut cmd);
    let out = cmd
        .env("LPM_VERCEL_API_URL", server.uri())
        .env("TURBO_TOKEN", TEST_TOKEN)
        .env("TURBO_TEAMID", TEST_TEAM_ID)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", output_debug(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).trim().is_empty(),
        "json mode must keep stderr empty for missing_cache_env warning:\n{}",
        output_debug(&out)
    );
    let json = parse_json_stdout(&out);
    insta::assert_json_snapshot!(json["warnings"], @r###"
    [
      {
        "code": "missing_cache_env",
        "task": "build",
        "hint": "list the variables it reads in tasks.build.cacheEnv"
      }
    ]
    "###);
}

#[test]
fn nested_lpm_run_outer_task_owns_and_restores_child_outputs_across_noop_hits() {
    let bin = lpm_binary();
    let bin_quoted = bin.to_string_lossy().replace('\\', "/");
    let build_cmd = format!(
        "\"{bin_quoted}\" run js --no-verify-deps && \"{bin_quoted}\" run types --no-verify-deps"
    );
    let pkg = serde_json::json!({
        "name": "nested-run-ownership",
        "version": "1.0.0",
        "scripts": {
            "js": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/index.js','module.exports=1;');\"",
            "types": "node -e \"const fs=require('fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/index.d.ts','export declare const x: number;');\"",
            "build": build_cmd
        }
    });
    let project = TempProject::empty(&serde_json::to_string_pretty(&pkg).unwrap());
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "js": { "cache": true, "inputs": ["package.json"], "outputs": ["dist/*.js"], "cacheEnv": [] },
                "types": { "cache": true, "inputs": ["package.json"], "outputs": ["dist/*.d.ts"], "cacheEnv": [] },
                "build": { "cache": true, "inputs": ["package.json", "trigger.txt"], "outputs": ["dist/**"], "cacheEnv": [] }
            }
        }"#,
    );
    project.write_file("trigger.txt", "v1\n");

    // Run 1: cold execution of outer `build` -> nested `js` & `types` create dist/*.
    let r1 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r1.status.success(), "{}", output_debug(&r1));
    let j1 = parse_json_stdout(&r1);
    assert!(
        j1.get("warnings").is_none(),
        "nested build run 1 must publish without unowned warnings: {j1}"
    );

    // Run 2: edit `trigger.txt` so outer `build` misses cache while nested `js` & `types`
    // are fast-noop cache hits; `build` must STILL claim and archive BOTH files.
    project.write_file("trigger.txt", "v2\n");
    let r2 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r2.status.success(), "{}", output_debug(&r2));
    let j2 = parse_json_stdout(&r2);
    assert_eq!(j2["tasks"][0]["cached"], false, "{j2}");
    assert!(
        j2.get("warnings").is_none(),
        "nested build run 2 with noop child hits must publish cleanly: {j2}"
    );

    // Run 3: edit `trigger.txt` again (third run, child fast-noop hits) and then wipe `dist/`.
    project.write_file("trigger.txt", "v3\n");
    let r3 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r3.status.success(), "{}", output_debug(&r3));
    let j3 = parse_json_stdout(&r3);
    assert!(
        j3.get("warnings").is_none(),
        "nested build run 3 with noop child hits must publish cleanly: {j3}"
    );

    // Wipe dist/ and verify `lpm run build` hits cache AND restores BOTH files.
    std::fs::remove_dir_all(project.path().join("dist")).unwrap();
    let r4 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(r4.status.success(), "{}", output_debug(&r4));
    let j4 = parse_json_stdout(&r4);
    assert_eq!(j4["tasks"][0]["cached"], true, "{j4}");
    assert_eq!(
        std::fs::read_to_string(project.path().join("dist/index.js")).unwrap(),
        "module.exports=1;"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("dist/index.d.ts")).unwrap(),
        "export declare const x: number;"
    );
}

#[test]
fn parallel_overlapping_output_tasks_skip_ambiguous_publication_and_keep_json_stderr_empty() {
    let project = TempProject::empty(
        r#"{
            "name": "parallel-overlap-safety",
            "version": "1.0.0",
            "scripts": {
                "esm": "node esm.js",
                "cjs": "node cjs.js"
            }
        }"#,
    );
    project.write_file(
        "esm.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
const deadline = Date.now() + 8000;
while (!fs.existsSync('cjs-ready.flag') && Date.now() < deadline) {}
fs.writeFileSync('dist/index.mjs', 'export const a = 1;');
fs.writeFileSync('esm-done.flag', '1');
"#,
    );
    project.write_file(
        "cjs.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
if (!fs.existsSync('skip-early.flag')) {
  fs.writeFileSync('dist/index.cjs', 'exports.a = 1;');
}
fs.writeFileSync('cjs-ready.flag', '1');
const deadline = Date.now() + 8000;
while (!fs.existsSync('esm-done.flag') && Date.now() < deadline) {}
fs.writeFileSync('dist/late.cjs', 'exports.b = 2;');
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "esm": { "cache": true, "inputs": ["package.json", "esm.js"], "outputs": ["dist/**"], "cacheEnv": [] },
                "cjs": { "cache": true, "inputs": ["package.json", "cjs.js"], "outputs": ["dist/**"], "cacheEnv": [] }
            }
        }"#,
    );

    let par = lpm(&project)
        .args([
            "run",
            "--parallel",
            "esm",
            "cjs",
            "--no-verify-deps",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(par.status.success(), "{}", output_debug(&par));
    assert!(
        String::from_utf8_lossy(&par.stderr).trim().is_empty(),
        "lpm run --parallel --json must keep stderr empty:\n{}",
        output_debug(&par)
    );
    let par_json = parse_json_stdout(&par);
    let warnings = par_json["warnings"]
        .as_array()
        .expect("overlapping parallel tasks must emit outputs_not_cached_unowned warnings");
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "outputs_not_cached_unowned" && w["task"] == "esm"),
        "esm must refuse publishing ambiguous overlapping outputs: {par_json}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "outputs_not_cached_unowned" && w["task"] == "cjs"),
        "cjs must refuse publishing ambiguous overlapping outputs: {par_json}"
    );

    // Running `cjs` alone without rewriting `dist/index.cjs` must STILL refuse publishing
    // an incomplete archive containing only `dist/late.cjs`.
    project.write_file("skip-early.flag", "1");
    let rerun = lpm(&project)
        .args(["run", "cjs", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(rerun.status.success(), "{}", output_debug(&rerun));
    let rerun_json = parse_json_stdout(&rerun);
    assert_eq!(rerun_json["tasks"][0]["cached"], false, "{rerun_json}");
    assert!(
        rerun_json["warnings"]
            .as_array()
            .is_some_and(|ws| ws.iter().any(|w| w["code"] == "outputs_not_cached_unowned")),
        "subsequent cjs run without rewriting index.cjs must still skip incomplete publication: {rerun_json}"
    );

    // Wiping dist/ and running `esm` must miss (never resurrecting cjs's dist/index.cjs).
    std::fs::remove_dir_all(project.path().join("dist")).unwrap();
    let esm_clean = lpm(&project)
        .args(["run", "esm", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(esm_clean.status.success(), "{}", output_debug(&esm_clean));
    let esm_json = parse_json_stdout(&esm_clean);
    assert_eq!(esm_json["tasks"][0]["cached"], false, "{esm_json}");
    assert!(
        !project.path().join("dist/index.cjs").exists(),
        "running esm alone after clean dist must never resurrect cjs's dist/index.cjs"
    );
}

#[test]
fn separate_processes_and_nested_parallel_overlapping_tasks_do_not_publish_mixed_outputs() {
    let bin = lpm_binary();
    let bin_quoted = bin.to_string_lossy().replace('\\', "/");

    let project_proc = TempProject::empty(
        r#"{
            "name": "cross-process-overlap",
            "version": "1.0.0",
            "scripts": {
                "esm": "node esm.js",
                "cjs": "node cjs.js"
            }
        }"#,
    );
    project_proc.write_file(
        "esm.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
const deadline = Date.now() + 8000;
while (!fs.existsSync('cjs-ready.flag') && Date.now() < deadline) {}
fs.writeFileSync('dist/index.mjs', 'export const a = 1;');
fs.writeFileSync('esm-done.flag', '1');
"#,
    );
    project_proc.write_file(
        "cjs.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/index.cjs', 'exports.a = 1;');
fs.writeFileSync('cjs-ready.flag', '1');
const deadline = Date.now() + 8000;
while (!fs.existsSync('esm-done.flag') && Date.now() < deadline) {}
fs.writeFileSync('dist/late.cjs', 'exports.b = 2;');
"#,
    );
    project_proc.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "esm": { "cache": true, "inputs": ["package.json", "esm.js"], "outputs": ["dist/**"], "cacheEnv": [] },
                "cjs": { "cache": true, "inputs": ["package.json", "cjs.js"], "outputs": ["dist/**"], "cacheEnv": [] }
            }
        }"#,
    );

    let lpm_home = project_proc.home().join(".lpm");
    let esm_child = std::process::Command::new(&bin)
        .current_dir(project_proc.path())
        .env("HOME", project_proc.home())
        .env("LPM_HOME", &lpm_home)
        .args(["run", "esm", "--no-verify-deps", "--json"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let cjs_child = std::process::Command::new(&bin)
        .current_dir(project_proc.path())
        .env("HOME", project_proc.home())
        .env("LPM_HOME", &lpm_home)
        .args(["run", "cjs", "--no-verify-deps", "--json"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let esm_out = esm_child.wait_with_output().unwrap();
    let cjs_out = cjs_child.wait_with_output().unwrap();
    assert!(esm_out.status.success(), "{}", output_debug(&esm_out));
    assert!(cjs_out.status.success(), "{}", output_debug(&cjs_out));
    let esm_json = parse_json_stdout(&esm_out);
    let cjs_json = parse_json_stdout(&cjs_out);
    assert!(
        esm_json["warnings"]
            .as_array()
            .is_some_and(|ws| ws.iter().any(|w| w["code"] == "outputs_not_cached_unowned")),
        "separate-process esm must detect cross-process overlap and skip publication: {esm_json}"
    );
    assert!(
        cjs_json["warnings"]
            .as_array()
            .is_some_and(|ws| ws.iter().any(|w| w["code"] == "outputs_not_cached_unowned")),
        "separate-process cjs must detect cross-process overlap and skip publication: {cjs_json}"
    );

    let nested_pkg = serde_json::json!({
        "name": "nested-parallel-overlap",
        "version": "1.0.0",
        "scripts": {
            "a": format!("\"{bin_quoted}\" run esm --no-verify-deps"),
            "b": format!("\"{bin_quoted}\" run cjs --no-verify-deps"),
            "esm": "node esm.js",
            "cjs": "node cjs.js"
        }
    });
    let project_nested = TempProject::empty(&serde_json::to_string_pretty(&nested_pkg).unwrap());
    project_nested.write_file(
        "esm.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
const deadline = Date.now() + 8000;
while (!fs.existsSync('cjs-ready.flag') && Date.now() < deadline) {}
fs.writeFileSync('dist/index.mjs', 'export const a = 1;');
fs.writeFileSync('esm-done.flag', '1');
"#,
    );
    project_nested.write_file(
        "cjs.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/index.cjs', 'exports.a = 1;');
fs.writeFileSync('cjs-ready.flag', '1');
const deadline = Date.now() + 8000;
while (!fs.existsSync('esm-done.flag') && Date.now() < deadline) {}
fs.writeFileSync('dist/late.cjs', 'exports.b = 2;');
"#,
    );
    project_nested.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "a": { "cache": false },
                "b": { "cache": false },
                "esm": { "cache": true, "inputs": ["package.json", "esm.js"], "outputs": ["dist/**"], "cacheEnv": [] },
                "cjs": { "cache": true, "inputs": ["package.json", "cjs.js"], "outputs": ["dist/**"], "cacheEnv": [] }
            }
        }"#,
    );

    let nested_par = lpm(&project_nested)
        .args(["run", "--parallel", "a", "b", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(nested_par.status.success(), "{}", output_debug(&nested_par));

    std::fs::remove_dir_all(project_nested.path().join("dist")).unwrap();
    let esm_after = lpm(&project_nested)
        .args(["run", "esm", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(esm_after.status.success(), "{}", output_debug(&esm_after));
    let esm_after_json = parse_json_stdout(&esm_after);
    assert_eq!(
        esm_after_json["tasks"][0]["cached"], false,
        "{esm_after_json}"
    );
    assert!(
        !project_nested.path().join("dist/index.cjs").exists(),
        "nested parallel overlap must never publish mixed outputs into esm's cache"
    );
}

#[test]
fn no_cache_parent_with_nested_child_caches_child_and_subsequent_cached_parent() {
    let bin = support::lpm_binary();
    let bin_quoted = bin.display().to_string().replace('\\', "\\\\");
    let pkg = serde_json::json!({
        "name": "no-cache-nested-parent",
        "version": "1.0.0",
        "scripts": {
            "build": format!("\"{bin_quoted}\" run esm --no-verify-deps"),
            "esm": "node esm.js"
        }
    });
    let project = TempProject::empty(&serde_json::to_string_pretty(&pkg).unwrap());
    project.write_file(
        "esm.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/index.mjs', 'export const ok = true;');
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": { "cache": true, "inputs": ["package.json", "esm.js"], "outputs": ["dist/**"], "cacheEnv": [] },
                "esm": { "cache": true, "inputs": ["package.json", "esm.js"], "outputs": ["dist/*.mjs"], "cacheEnv": [] }
            }
        }"#,
    );

    let run1 = lpm(&project)
        .args(["run", "build", "--no-cache", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(run1.status.success(), "{}", output_debug(&run1));

    let child_hit = lpm(&project)
        .args(["run", "esm", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(child_hit.status.success(), "{}", output_debug(&child_hit));
    let child_json = parse_json_stdout(&child_hit);
    assert_eq!(
        child_json["tasks"][0]["cached"], true,
        "child esm must have cached cleanly during parent --no-cache run: {child_json}"
    );

    let run2 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(run2.status.success(), "{}", output_debug(&run2));
    let run2_json = parse_json_stdout(&run2);
    assert!(
        run2_json["warnings"]
            .as_array()
            .is_none_or(|ws| !ws.iter().any(|w| w["code"] == "outputs_not_cached_unowned")),
        "subsequent cached build must publish cleanly: {run2_json}"
    );

    std::fs::remove_dir_all(project.path().join("dist")).unwrap();
    let run3 = lpm(&project)
        .args(["run", "build", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(run3.status.success(), "{}", output_debug(&run3));
    let run3_json = parse_json_stdout(&run3);
    assert_eq!(run3_json["tasks"][0]["cached"], true, "{run3_json}");
    assert_eq!(
        std::fs::read_to_string(project.path().join("dist/index.mjs")).unwrap(),
        "export const ok = true;"
    );
}

#[test]
fn concurrent_uncached_writer_prevents_cached_task_from_archiving_its_outputs() {
    let project = TempProject::empty(
        r#"{
            "name": "uncached-writer-overlap",
            "version": "1.0.0",
            "scripts": {
                "cached_a": "node a.js",
                "uncached_b": "node b.js"
            }
        }"#,
    );
    project.write_file(
        "a.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
const deadline = Date.now() + 8000;
while (!fs.existsSync('b-ready.flag') && Date.now() < deadline) {}
fs.writeFileSync('dist/a.js', 'a');
fs.writeFileSync('a-done.flag', '1');
"#,
    );
    project.write_file(
        "b.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/b.js', 'b');
fs.writeFileSync('b-ready.flag', '1');
const deadline = Date.now() + 8000;
while (!fs.existsSync('a-done.flag') && Date.now() < deadline) {}
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "cached_a": { "cache": true, "inputs": ["package.json", "a.js"], "outputs": ["dist/**"], "cacheEnv": [] },
                "uncached_b": { "cache": false, "outputs": ["dist/**"] }
            }
        }"#,
    );

    let par = lpm(&project)
        .args([
            "run",
            "--parallel",
            "cached_a",
            "uncached_b",
            "--no-verify-deps",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(par.status.success(), "{}", output_debug(&par));

    std::fs::remove_dir_all(project.path().join("dist")).unwrap();
    let after = lpm(&project)
        .args(["run", "cached_a", "--no-verify-deps", "--json"])
        .output()
        .unwrap();
    assert!(after.status.success(), "{}", output_debug(&after));
    let after_json = parse_json_stdout(&after);
    assert_eq!(
        after_json["tasks"][0]["cached"], false,
        "cached_a must not have published while uncached_b was concurrently writing dist/**: {after_json}"
    );
    assert!(!project.path().join("dist/b.js").exists());
}

#[test]
fn switching_task_outputs_to_empty_and_running_no_cache_removes_stale_owned_manifest() {
    let project = TempProject::empty(
        r#"{
            "name": "empty-outputs-no-cache-cleanup",
            "version": "1.0.0",
            "scripts": {
                "build": "node build.js"
            }
        }"#,
    );
    project.write_file(
        "build.js",
        r#"
const fs = require('fs');
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/out.js', 'v1');
"#,
    );
    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": { "cache": true, "inputs": ["package.json", "build.js"], "outputs": ["dist/**"], "cacheEnv": [] }
            }
        }"#,
    );

    let first = lpm(&project)
        .args(["run", "build", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(first.status.success(), "{}", output_debug(&first));

    let owned_root = project.home().join(".lpm/cache/tasks/.owned-outputs");
    let count_bin_manifests = |root: &std::path::Path| -> usize {
        let Ok(dirs) = std::fs::read_dir(root) else {
            return 0;
        };
        dirs.flatten()
            .filter_map(|d| std::fs::read_dir(d.path()).ok())
            .flat_map(|entries| entries.flatten())
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.ends_with(".bin")))
            .count()
    };
    assert_eq!(count_bin_manifests(&owned_root), 1);

    project.write_file(
        "lpm.json",
        r#"{
            "tasks": {
                "build": { "cache": true, "inputs": ["package.json", "build.js"], "outputs": [], "cacheEnv": [] }
            }
        }"#,
    );
    let second = lpm(&project)
        .args(["run", "build", "--no-cache", "--no-verify-deps"])
        .output()
        .unwrap();
    assert!(second.status.success(), "{}", output_debug(&second));
    assert_eq!(
        count_bin_manifests(&owned_root),
        0,
        "running --no-cache with outputs: [] must remove the stale owned manifest"
    );
}
