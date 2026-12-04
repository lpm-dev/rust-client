//! Workflow tests for `remoteCache.provider: "github"`: `lpm run` storing and
//! restoring task outputs in the GitHub Actions cache with the credentials a
//! step such as setup-lpm exports, and `lpm cache status` reporting it. The
//! mock answers as the cache service and its Azure storage did when probed
//! from GitHub's runners.

mod support;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use support::{TempProject, lpm};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const SERVICE: &str = "/twirp/github.actions.results.api.v1.CacheService/";
/// Far enough ahead that no test sees the token expire.
const VALID_UNTIL: u64 = 4_102_444_800;

struct Entry {
    blob: u64,
    version: String,
    finalized: bool,
}

#[derive(Default)]
struct Blob {
    bytes: Vec<u8>,
    metadata: BTreeMap<String, String>,
    blocks: HashMap<String, Vec<u8>>,
}

#[derive(Default)]
struct State {
    /// The mock's own address, which the signed URLs point at.
    origin: String,
    entries: HashMap<String, Entry>,
    blobs: HashMap<u64, Blob>,
    calls: Vec<String>,
    deny_writes: bool,
    deny_reads: bool,
    lookups_limited_for: Option<u64>,
    single_puts: usize,
    block_puts: usize,
    block_lists: usize,
    bearers_to_storage: usize,
}

/// The cache service for one repository and its Azure storage. An entry can
/// be created once, is visible only once finalized with its blob's size, and
/// is found only under the version it was created with; storage keeps the
/// `x-ms-meta-*` headers an upload sends and returns them with the blob.
#[derive(Clone, Default)]
struct GithubCache(Arc<Mutex<State>>);

impl GithubCache {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    fn calls(&self, method: &str) -> usize {
        self.state()
            .calls
            .iter()
            .filter(|call| *call == method)
            .count()
    }

    fn stored(&self) -> usize {
        self.state()
            .entries
            .values()
            .filter(|entry| entry.finalized)
            .count()
    }

    /// Replaces a stored blob's bytes, as the job holding its upload URL can
    /// for an hour after creating it.
    fn tamper_with_every_blob(&self) {
        for blob in self.state().blobs.values_mut() {
            if let Some(last) = blob.bytes.last_mut() {
                *last ^= 0xff;
            }
        }
    }
}

fn twirp_error(status: u16, code: &str, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(serde_json::json!({ "code": code, "msg": message }))
}

impl Respond for GithubCache {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let header = |name: &str| {
            request
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(ToOwned::to_owned)
        };
        let path = request.url.path().to_owned();
        let mut state = self.state();
        let origin = state.origin.clone();

        if let Some(method) = path.strip_prefix(SERVICE) {
            state.calls.push(method.to_owned());
            if !header("authorization").is_some_and(|bearer| bearer.starts_with("Bearer ey")) {
                return twirp_error(401, "unauthenticated", "token is not valid");
            }
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let key = body["key"].as_str().unwrap_or_default().to_owned();
            let version = body["version"].as_str().unwrap_or_default().to_owned();
            return match method {
                "GetCacheEntryDownloadURL" => {
                    if state.deny_reads {
                        return twirp_error(
                            403,
                            "permission_denied",
                            "cache read denied: token has no readable scopes",
                        );
                    }
                    if let Some(seconds) = state.lookups_limited_for {
                        return twirp_error(429, "resource_exhausted", "rate limit exceeded")
                            .insert_header("retry-after", seconds.to_string().as_str());
                    }
                    match state.entries.get(&key) {
                        Some(entry) if entry.finalized && entry.version == version => {
                            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                                "ok": true,
                                "signed_download_url": format!("{origin}/blob/{}?sv=2025-11-05&sp=r&sig=read", entry.blob),
                                "matched_key": key,
                            }))
                        }
                        _ => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "ok": false, "signed_download_url": "", "matched_key": "",
                        })),
                    }
                }
                "CreateCacheEntry" => {
                    if state.deny_writes {
                        return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "ok": false,
                            "signed_upload_url": "",
                            "message": "cache write denied: token has no writable scopes",
                        }));
                    }
                    if state.entries.contains_key(&key) {
                        return twirp_error(
                            409,
                            "already_exists",
                            "cache entry with the same key, version, and scope already exists",
                        );
                    }
                    let blob = state.blobs.len() as u64;
                    state.blobs.insert(blob, Blob::default());
                    state.entries.insert(
                        key,
                        Entry {
                            blob,
                            version,
                            finalized: false,
                        },
                    );
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "ok": true,
                        "signed_upload_url": format!("{origin}/blob/{blob}?sv=2025-11-05&sp=cw&sig=write"),
                    }))
                }
                "FinalizeCacheEntryUpload" => {
                    let size = body["size_bytes"]
                        .as_str()
                        .and_then(|size| size.parse::<usize>().ok());
                    let State { entries, blobs, .. } = &mut *state;
                    match entries.get_mut(&key) {
                        Some(entry)
                            if !entry.finalized
                                && entry.version == version
                                && Some(blobs[&entry.blob].bytes.len()) == size =>
                        {
                            entry.finalized = true;
                            ResponseTemplate::new(200)
                                .set_body_json(serde_json::json!({ "ok": true, "entry_id": "1" }))
                        }
                        _ => twirp_error(404, "not_found", "cache entry not found"),
                    }
                }
                _ => twirp_error(404, "bad_route", "no such method"),
            };
        }

        let Some(blob) = path
            .strip_prefix("/blob/")
            .and_then(|id| id.parse::<u64>().ok())
        else {
            return ResponseTemplate::new(404);
        };
        if header("authorization").is_some() {
            state.bearers_to_storage += 1;
        }
        let query: HashMap<String, String> = request.url.query_pairs().into_owned().collect();
        let metadata: BTreeMap<String, String> = request
            .headers
            .iter()
            .filter(|(name, _)| name.as_str().starts_with("x-ms-meta-"))
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
            .collect();
        match request.method.as_str() {
            "PUT" => match query.get("comp").map(String::as_str) {
                Some("block") => {
                    state.block_puts += 1;
                    let id = query["blockid"].clone();
                    let Some(stored) = state.blobs.get_mut(&blob) else {
                        return ResponseTemplate::new(404);
                    };
                    stored.blocks.insert(id, request.body.clone());
                    ResponseTemplate::new(201)
                }
                Some("blocklist") => {
                    state.block_lists += 1;
                    let list = String::from_utf8(request.body.clone()).unwrap();
                    let ids: Vec<&str> = list
                        .split("<Latest>")
                        .skip(1)
                        .map(|part| part.split("</Latest>").next().unwrap())
                        .collect();
                    let Some(stored) = state.blobs.get_mut(&blob) else {
                        return ResponseTemplate::new(404);
                    };
                    let mut bytes = Vec::new();
                    for id in ids {
                        let Some(block) = stored.blocks.get(id) else {
                            return ResponseTemplate::new(400)
                                .insert_header("x-ms-error-code", "InvalidBlockList");
                        };
                        bytes.extend_from_slice(block);
                    }
                    stored.bytes = bytes;
                    stored.metadata = metadata;
                    ResponseTemplate::new(201)
                }
                _ => {
                    if header("x-ms-blob-type").as_deref() != Some("BlockBlob") {
                        return ResponseTemplate::new(400)
                            .insert_header("x-ms-error-code", "MissingRequiredHeader");
                    }
                    state.single_puts += 1;
                    let Some(stored) = state.blobs.get_mut(&blob) else {
                        return ResponseTemplate::new(404);
                    };
                    stored.bytes = request.body.clone();
                    stored.metadata = metadata;
                    ResponseTemplate::new(201)
                }
            },
            "GET" => match state.blobs.get(&blob) {
                Some(stored) => {
                    let mut response = ResponseTemplate::new(200)
                        .insert_header("content-type", "application/octet-stream")
                        .set_body_bytes(stored.bytes.clone());
                    for (name, value) in &stored.metadata {
                        response = response.insert_header(name.as_str(), value.as_str());
                    }
                    response
                }
                None => ResponseTemplate::new(404),
            },
            _ => ResponseTemplate::new(405),
        }
    }
}

async fn github_cache() -> (MockServer, GithubCache) {
    let server = MockServer::start().await;
    let cache = GithubCache::default();
    cache.state().origin = server.uri();
    Mock::given(wiremock::matchers::any())
        .respond_with(cache.clone())
        .mount(&server)
        .await;
    (server, cache)
}

/// A runtime token whose `ac` claim grants `permission` (1 read, 2 write)
/// on the branch, and reading on the default branch, as the runner's does.
fn runtime_token(permission: u8, expires: u64) -> String {
    let scopes = serde_json::json!([
        { "Scope": "refs/heads/topic", "Permission": permission },
        { "Scope": "refs/heads/main", "Permission": 1 },
    ]);
    let claims = serde_json::json!({ "ac": scopes.to_string(), "exp": expires });
    format!(
        "{}.{}.signature",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

fn github_project(build: &str, extra_remote_config: &str) -> TempProject {
    let package = serde_json::json!({
        "name": "github-actions-cache",
        "version": "1.0.0",
        "scripts": { "build": build },
    });
    let project = TempProject::empty(&package.to_string());
    project.write_file(
        "lpm.json",
        &format!(
            r#"{{
            "remoteCache": {{ "enabled": true, "provider": "github"{extra_remote_config} }},
            "tasks": {{ "build": {{ "cache": true, "outputs": ["dist/**"], "cacheEnv": [] }} }}
        }}"#
        ),
    );
    project
}

const SMALL_BUILD: &str = "node -e \"const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt','built'); fs.writeFileSync('executed-marker','ran'); console.log('github-build-output')\"";

fn incompressible_build(mib: u32) -> String {
    format!(
        "node -e \"const fs=require('fs'); fs.mkdirSync('dist',{{recursive:true}}); fs.writeFileSync('dist/asset.bin', require('crypto').randomBytes({mib}*1024*1024)); fs.writeFileSync('executed-marker','ran')\""
    )
}

/// `lpm` in a push job, with the credentials setup-lpm exports.
fn in_a_job(project: &TempProject, server: &MockServer, token: &str) -> assert_cmd::Command {
    let mut command = lpm(project);
    command
        .env("CI", "true")
        .env("ACTIONS_RUNTIME_TOKEN", token)
        .env("ACTIONS_RESULTS_URL", format!("{}/", server.uri()))
        .env("ACTIONS_CACHE_SERVICE_V2", "True")
        .env("GITHUB_SERVER_URL", "https://github.com")
        .env("GITHUB_EVENT_NAME", "push")
        .env("GITHUB_REPOSITORY", "lpm-dev/example");
    command
}

fn output_text(output: &std::process::Output) -> String {
    format!(
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn forget_the_local_build(project: &TempProject) {
    let _ = std::fs::remove_dir_all(project.cache_dir().join("tasks"));
    let _ = std::fs::remove_dir_all(project.path().join("dist"));
    let _ = std::fs::remove_file(project.path().join("executed-marker"));
}

fn build(project: &TempProject, server: &MockServer, token: &str) -> std::process::Output {
    let output = in_a_job(project, server, token)
        .args(["run", "build"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    output
}

#[tokio::test]
async fn a_build_stored_in_the_github_actions_cache_restores_in_a_later_job() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    let token = runtime_token(3, VALID_UNTIL);

    build(&project, &server, &token);
    assert_eq!(cache.stored(), 1, "the miss stores its outputs");

    forget_the_local_build(&project);
    let restore = build(&project, &server, &token);

    assert_eq!(project.read_file("dist/value.txt"), "built");
    assert!(
        !project.file_exists("executed-marker"),
        "the hit restores the outputs without running the script\n{}",
        output_text(&restore)
    );
    assert!(output_text(&restore).contains("github-build-output"));
    let state = cache.state();
    assert_eq!(
        state.single_puts, 1,
        "a small artifact goes up in one request"
    );
    assert_eq!(
        state.bearers_to_storage, 0,
        "the token goes only to the cache service"
    );
    let blob = state.blobs.values().next().unwrap();
    assert!(
        blob.metadata.contains_key("x-ms-meta-lpmsha256"),
        "{:?}",
        blob.metadata
    );
}

#[tokio::test]
async fn a_large_artifact_goes_to_storage_in_blocks_and_restores() {
    let (server, cache) = github_cache().await;
    let project = github_project(&incompressible_build(17), "");
    let token = runtime_token(3, VALID_UNTIL);

    build(&project, &server, &token);
    let built = std::fs::read(project.path().join("dist/asset.bin")).unwrap();
    {
        let state = cache.state();
        assert_eq!(state.single_puts, 0);
        assert_eq!(
            state.block_puts, 3,
            "17 MiB and more go up as three 8 MiB blocks"
        );
        assert_eq!(state.block_lists, 1);
    }
    assert_eq!(cache.stored(), 1);

    forget_the_local_build(&project);
    build(&project, &server, &token);

    assert!(!project.file_exists("executed-marker"));
    assert_eq!(
        std::fs::read(project.path().join("dist/asset.bin")).unwrap(),
        built
    );
}

#[tokio::test]
async fn a_job_whose_token_can_only_read_restores_but_never_uploads() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    build(&project, &server, &runtime_token(3, VALID_UNTIL));

    forget_the_local_build(&project);
    build(&project, &server, &runtime_token(1, VALID_UNTIL));
    assert!(
        !project.file_exists("executed-marker"),
        "a read-only job still restores"
    );

    project.write_file("src.txt", "changed");
    project.write_file(
        "lpm.json",
        r#"{
            "remoteCache": { "enabled": true, "provider": "github" },
            "tasks": { "build": { "cache": true, "inputs": ["src.txt"], "outputs": ["dist/**"], "cacheEnv": [] } }
        }"#,
    );
    forget_the_local_build(&project);
    build(&project, &server, &runtime_token(1, VALID_UNTIL));

    assert!(
        project.file_exists("executed-marker"),
        "the changed task runs"
    );
    assert_eq!(
        cache.calls("CreateCacheEntry"),
        1,
        "only the first job uploaded"
    );
}

#[tokio::test]
async fn a_write_only_job_uploads_without_looking_anything_up() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");

    let output = in_a_job(&project, &server, &runtime_token(3, VALID_UNTIL))
        .env("ACTIONS_CACHE_MODE", "write-only")
        .args(["run", "build"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(cache.calls("GetCacheEntryDownloadURL"), 0);
    assert_eq!(cache.stored(), 1);
}

#[tokio::test]
async fn a_merge_queue_run_uploads_nothing_no_later_run_could_read() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");

    let output = in_a_job(&project, &server, &runtime_token(3, VALID_UNTIL))
        .env("GITHUB_EVENT_NAME", "merge_group")
        .args(["run", "build"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        cache.calls("GetCacheEntryDownloadURL"),
        1,
        "it still looks up"
    );
    assert_eq!(cache.calls("CreateCacheEntry"), 0);
}

#[tokio::test]
async fn a_refused_write_stops_uploads_with_one_warning() {
    let (server, cache) = github_cache().await;
    cache.state().deny_writes = true;
    let project = github_project(SMALL_BUILD, "");

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    let text = output_text(&output);
    assert_eq!(
        text.matches("GitHub Actions cache refused this job's uploads (cache write denied: token has no writable scopes); skipping remote cache uploads for this run").count(),
        1,
        "{text}"
    );
    assert_eq!(cache.stored(), 0);
}

#[tokio::test]
async fn a_refused_lookup_stops_lookups_and_the_task_runs() {
    let (server, cache) = github_cache().await;
    cache.state().deny_reads = true;
    let project = github_project(SMALL_BUILD, "");

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    assert!(project.file_exists("executed-marker"));
    assert!(
        output_text(&output).contains("GitHub Actions cache refused this job's lookups (cache read denied: token has no readable scopes); skipping remote cache lookups for this run"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn a_rate_limited_lookup_runs_the_task_and_warns_once() {
    let (server, cache) = github_cache().await;
    cache.state().lookups_limited_for = Some(30);
    let project = github_project(SMALL_BUILD, "");

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    let text = output_text(&output);
    assert!(project.file_exists("executed-marker"));
    assert_eq!(
        text.matches("GitHub Actions cache: rate limit exceeded; skipping remote cache lookups and uploads for 30 seconds").count(),
        1,
        "{text}"
    );
    assert_eq!(
        cache.calls("CreateCacheEntry"),
        0,
        "a lookup's limit pauses uploads too"
    );
}

#[tokio::test]
async fn an_artifact_changed_in_storage_is_a_miss() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    let token = runtime_token(3, VALID_UNTIL);
    build(&project, &server, &token);
    cache.tamper_with_every_blob();

    forget_the_local_build(&project);
    build(&project, &server, &token);

    assert!(
        project.file_exists("executed-marker"),
        "the changed artifact isn't restored"
    );
}

#[tokio::test]
async fn an_artifact_signed_with_another_key_is_a_miss() {
    let (server, _cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    let token = runtime_token(3, VALID_UNTIL);
    let output = in_a_job(&project, &server, &token)
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "the-key-that-signed")
        .args(["run", "build"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));

    forget_the_local_build(&project);
    let same_key = in_a_job(&project, &server, &token)
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "the-key-that-signed")
        .args(["run", "build"])
        .output()
        .unwrap();
    assert!(same_key.status.success(), "{}", output_text(&same_key));
    assert!(
        !project.file_exists("executed-marker"),
        "the signature travels with the blob"
    );

    forget_the_local_build(&project);
    let other_key = in_a_job(&project, &server, &token)
        .env("LPM_REMOTE_CACHE_SIGNATURE_KEY", "another-key")
        .args(["run", "build"])
        .output()
        .unwrap();
    assert!(other_key.status.success(), "{}", output_text(&other_key));
    assert!(project.file_exists("executed-marker"));
}

#[tokio::test]
async fn an_artifact_over_max_artifact_mib_isn_t_uploaded() {
    let (server, cache) = github_cache().await;
    let project = github_project(&incompressible_build(2), r#", "maxArtifactMib": 1"#);

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    assert_eq!(cache.calls("CreateCacheEntry"), 0);
    assert!(
        output_text(&output).contains("upload limit; skipping upload"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn without_the_exported_credentials_the_warning_names_the_setup_step() {
    let project = github_project(SMALL_BUILD, "");

    let output = lpm(&project)
        .env("GITHUB_EVENT_NAME", "push")
        .args(["run", "build"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", output_text(&output));
    assert!(project.file_exists("executed-marker"));
    assert!(
        output_text(&output).contains("lpm-dev/setup-lpm with `remote-cache: github`"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn github_enterprise_server_is_skipped_with_a_reason() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");

    let output = in_a_job(&project, &server, &runtime_token(3, VALID_UNTIL))
        .env("GITHUB_SERVER_URL", "https://github.acme.example")
        .args(["run", "build"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", output_text(&output));
    assert!(output_text(&output).contains("doesn't support GitHub Enterprise Server"));
    assert!(cache.state().calls.is_empty());
}

#[tokio::test]
async fn an_expired_runtime_token_skips_the_remote_cache() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");

    let output = build(&project, &server, &runtime_token(3, 1_000_000));

    assert!(output_text(&output).contains("ACTIONS_RUNTIME_TOKEN has expired"));
    assert!(cache.state().calls.is_empty());
}

#[tokio::test]
async fn cache_status_reports_what_the_job_may_do_with_the_github_actions_cache() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");

    let output = in_a_job(&project, &server, &runtime_token(1, VALID_UNTIL))
        .args(["--json", "cache", "status"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        cache.state().calls.is_empty(),
        "the status comes from the token alone"
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let remote = &envelope["remote"];
    assert_eq!(remote["provider"], serde_json::json!("github"));
    assert_eq!(remote["url"], serde_json::json!(server.uri()));
    assert_eq!(remote["status"], serde_json::json!("enabled"));
    assert_eq!(remote["read_only"], serde_json::json!(true));
    assert_eq!(remote["error"], serde_json::Value::Null);
    insta::with_settings!({
        filters => vec![(r"http://127\.0\.0\.1:\d+", "[RESULTS_URL]")],
    }, {
        insta::assert_json_snapshot!("github_actions_cache_status", envelope, {
            ".local" => "[local]",
        });
    });
}
