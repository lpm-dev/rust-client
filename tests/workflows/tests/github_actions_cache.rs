//! Workflow tests for `remoteCache.provider: "github"`: `lpm run` storing and
//! restoring task outputs in the GitHub Actions cache with the credentials a
//! step such as setup-lpm exports, and `lpm cache status` reporting it. The
//! mock answers as the cache service and its Azure storage did when probed
//! from GitHub's runners.

#[allow(unused_imports)]
use crate::support;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use support::{TempProject, lpm};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const SERVICE: &str = "/twirp/github.actions.results.api.v1.CacheService/";
/// Far enough ahead that no test sees the token expire.
const VALID_UNTIL: u64 = 4_102_444_800;
const WRITE_DENIED: &str = "cache write denied: token has no writable scopes";

struct Entry {
    blob: u64,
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
    /// Entries by key and version, which together name one, as the service
    /// says when it refuses a second.
    entries: HashMap<(String, String), Entry>,
    blobs: HashMap<u64, Blob>,
    calls: Vec<String>,
    /// `CreateCacheEntry` answers `ok: false` with this message.
    create_refusal: Option<&'static str>,
    /// `CreateCacheEntry` answers 200 with a page that isn't JSON, as a proxy might.
    garbled_creates: bool,
    /// Every `CreateCacheEntry` finds its key taken by another job.
    creates_conflict: bool,
    creates_limited_for: Option<u64>,
    /// `GetCacheEntryDownloadURL` answers this Twirp error.
    lookup_refusal: Option<(u16, &'static str, &'static str)>,
    lookups_limited_for: Option<u64>,
    /// The next `FinalizeCacheEntryUpload` answers 429 with this wait.
    finalize_limited_once: Option<u64>,
    finalizes_refused: bool,
    /// The next this many uploads to storage answer 500.
    storage_failures: u32,
    /// A hit's download URL points at this origin instead of the mock.
    download_origin: Option<&'static str>,
    hits_name_another_key: bool,
    downloads_without_metadata: bool,
    single_puts: usize,
    block_puts: usize,
    block_lists: usize,
    blob_gets: usize,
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

    /// Gives blob `into` the bytes of blob `from` and keeps its metadata, as
    /// storage corruption, or a replacement through the upload URL that
    /// leaves the recorded hash, would.
    fn swap_bytes(&self, from: u64, into: u64) {
        let mut state = self.state();
        let bytes = state.blobs[&from].bytes.clone();
        state.blobs.get_mut(&into).unwrap().bytes = bytes;
    }

    /// Gives blob `into` the bytes and the content hash of blob `from`, as a
    /// job holding `into`'s upload URL can for an hour after creating it.
    fn replace_with_matching_hash(&self, from: u64, into: u64) {
        let mut state = self.state();
        let (bytes, sha) = {
            let source = &state.blobs[&from];
            (
                source.bytes.clone(),
                source.metadata["x-ms-meta-lpmsha256"].clone(),
            )
        };
        let target = state.blobs.get_mut(&into).unwrap();
        target.bytes = bytes;
        target.metadata.insert("x-ms-meta-lpmsha256".into(), sha);
    }
}

fn twirp_error(status: u16, code: &str, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(serde_json::json!({ "code": code, "msg": message }))
}

fn limited(seconds: u64) -> ResponseTemplate {
    twirp_error(429, "resource_exhausted", "rate limit exceeded")
        .insert_header("retry-after", seconds.to_string().as_str())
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
                    if let Some((status, code, message)) = state.lookup_refusal {
                        return twirp_error(status, code, message);
                    }
                    if let Some(seconds) = state.lookups_limited_for {
                        return limited(seconds);
                    }
                    let download_origin = state.download_origin.unwrap_or(&origin).to_owned();
                    let matched_key = if state.hits_name_another_key {
                        format!("{key}-other")
                    } else {
                        key.clone()
                    };
                    match state.entries.get(&(key, version)) {
                        Some(entry) if entry.finalized => {
                            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                                "ok": true,
                                "signed_download_url": format!("{download_origin}/blob/{}?sv=2025-11-05&sp=r&sig=read", entry.blob),
                                "matched_key": matched_key,
                            }))
                        }
                        _ => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "ok": false, "signed_download_url": "", "matched_key": "",
                        })),
                    }
                }
                "CreateCacheEntry" => {
                    if let Some(seconds) = state.creates_limited_for {
                        return limited(seconds);
                    }
                    if let Some(message) = state.create_refusal {
                        return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "ok": false, "signed_upload_url": "", "message": message,
                        }));
                    }
                    if state.garbled_creates {
                        return ResponseTemplate::new(200)
                            .insert_header("content-type", "text/html")
                            .set_body_string("<html>proxy</html>");
                    }
                    if state.creates_conflict
                        || state.entries.contains_key(&(key.clone(), version.clone()))
                    {
                        return twirp_error(
                            409,
                            "already_exists",
                            "cache entry with the same key, version, and scope already exists",
                        );
                    }
                    let blob = state.blobs.len() as u64;
                    state.blobs.insert(blob, Blob::default());
                    state.entries.insert(
                        (key, version),
                        Entry {
                            blob,
                            finalized: false,
                        },
                    );
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "ok": true,
                        "signed_upload_url": format!("{origin}/blob/{blob}?sv=2025-11-05&sp=cw&sig=write"),
                    }))
                }
                "FinalizeCacheEntryUpload" => {
                    if let Some(seconds) = state.finalize_limited_once.take() {
                        return limited(seconds);
                    }
                    if state.finalizes_refused {
                        return twirp_error(404, "not_found", "cache entry not found");
                    }
                    let size = body["size_bytes"]
                        .as_str()
                        .and_then(|size| size.parse::<usize>().ok());
                    let State { entries, blobs, .. } = &mut *state;
                    match entries.get_mut(&(key, version)) {
                        Some(entry)
                            if !entry.finalized && Some(blobs[&entry.blob].bytes.len()) == size =>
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
        let comp = query.get("comp").map(String::as_str);
        if request.method.as_str() == "PUT"
            && comp != Some("blocklist")
            && state.storage_failures > 0
        {
            state.storage_failures -= 1;
            return ResponseTemplate::new(500).insert_header("x-ms-error-code", "InternalError");
        }
        match request.method.as_str() {
            "PUT" => match comp {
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
            "GET" => {
                state.blob_gets += 1;
                let without_metadata = state.downloads_without_metadata;
                match state.blobs.get(&blob) {
                    Some(stored) => {
                        let mut response = ResponseTemplate::new(200)
                            .insert_header("content-type", "application/octet-stream")
                            .set_body_bytes(stored.bytes.clone());
                        if !without_metadata {
                            for (name, value) in &stored.metadata {
                                response = response.insert_header(name.as_str(), value.as_str());
                            }
                        }
                        response
                    }
                    None => ResponseTemplate::new(404),
                }
            }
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

/// A runtime token whose `ac` claim grants `scopes`, each a ref and its
/// permission (1 read, 2 write), as the runner's does.
fn token_with(scopes: &[(&str, u8)], expires: u64) -> String {
    let scopes: Vec<serde_json::Value> = scopes
        .iter()
        .map(|(scope, permission)| serde_json::json!({ "Scope": scope, "Permission": permission }))
        .collect();
    let claims =
        serde_json::json!({ "ac": serde_json::Value::Array(scopes).to_string(), "exp": expires });
    jwt(&claims)
}

fn jwt(claims: &serde_json::Value) -> String {
    format!(
        "{}.{}.signature",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

/// A branch job's token: `permission` on the branch, reading on the default
/// branch.
fn runtime_token(permission: u8, expires: u64) -> String {
    token_with(
        &[("refs/heads/topic", permission), ("refs/heads/main", 1)],
        expires,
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
            "tasks": {{ "build": {{ "cache": true, "inputs": ["src.txt"], "outputs": ["dist/**"], "cacheEnv": [] }} }}
        }}"#
        ),
    );
    project.write_file("src.txt", "first");
    project
}

/// Two cached tasks, each with its own key: `build` runs after `prepare`.
fn two_task_project() -> TempProject {
    let package = serde_json::json!({
        "name": "github-actions-cache-two-tasks",
        "version": "1.0.0",
        "scripts": {
            "prepare": "node -e \"require('fs').mkdirSync('prep',{recursive:true}); require('fs').writeFileSync('prep/value.txt','prepared'); require('fs').writeFileSync('prepare-marker','ran')\"",
            "build": SMALL_BUILD,
        },
    });
    let project = TempProject::empty(&package.to_string());
    project.write_file(".gitignore", "*-marker\n");
    project.write_file(
        "lpm.json",
        r#"{
            "remoteCache": { "enabled": true, "provider": "github" },
            "tasks": {
                "prepare": { "cache": true, "outputs": ["prep/**"], "cacheEnv": [] },
                "build": { "cache": true, "dependsOn": ["prepare"], "outputs": ["dist/**"], "cacheEnv": [] }
            }
        }"#,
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
        .env("GITHUB_ACTIONS", "true")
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
    for output in ["dist", "prep"] {
        let _ = std::fs::remove_dir_all(project.path().join(output));
    }
    for marker in ["executed-marker", "prepare-marker"] {
        let _ = std::fs::remove_file(project.path().join(marker));
    }
}

fn run_in_a_job(
    project: &TempProject,
    server: &MockServer,
    token: &str,
    env: &[(&str, &str)],
) -> std::process::Output {
    let mut command = in_a_job(project, server, token);
    for (name, value) in env {
        command.env(name, value);
    }
    let output = command.args(["run", "build"]).output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    output
}

fn build(project: &TempProject, server: &MockServer, token: &str) -> std::process::Output {
    run_in_a_job(project, server, token, &[])
}

fn ran(project: &TempProject) -> bool {
    project.file_exists("executed-marker")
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
        !ran(&project),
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

    assert!(!ran(&project));
    assert_eq!(
        std::fs::read(project.path().join("dist/asset.bin")).unwrap(),
        built
    );
}

#[tokio::test]
async fn a_storage_request_that_fails_once_is_sent_again() {
    let (server, cache) = github_cache().await;
    let project = github_project(&incompressible_build(17), "");
    cache.state().storage_failures = 2;

    build(&project, &server, &runtime_token(3, VALID_UNTIL));

    assert_eq!(
        cache.stored(),
        1,
        "two failed blocks went again and the entry was finalized"
    );
}

#[tokio::test]
async fn storage_that_keeps_failing_leaves_the_task_uncached_with_a_warning() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    cache.state().storage_failures = 100;

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    assert_eq!(cache.stored(), 0);
    assert!(
        output_text(&output)
            .contains("GitHub Actions cache storage refused the upload (HTTP 500, InternalError)"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn a_finalize_limited_for_a_moment_is_sent_again() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    cache.state().finalize_limited_once = Some(1);

    build(&project, &server, &runtime_token(3, VALID_UNTIL));

    assert_eq!(cache.calls("FinalizeCacheEntryUpload"), 2);
    assert_eq!(
        cache.stored(),
        1,
        "the uploaded blob isn't left without its entry"
    );
}

#[tokio::test]
async fn a_finalize_the_service_refuses_is_reported() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    cache.state().finalizes_refused = true;

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    assert!(
        output_text(&output).contains(
            "GitHub Actions cache didn't keep the upload (cache entry not found); continuing without it"
        ),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn an_entry_another_job_holds_is_not_an_error() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    cache.state().creates_conflict = true;

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    assert_eq!(cache.calls("CreateCacheEntry"), 1);
    assert!(
        !output_text(&output).contains("GitHub Actions cache"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn a_job_whose_token_can_only_read_restores_but_never_uploads() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    build(&project, &server, &runtime_token(3, VALID_UNTIL));

    forget_the_local_build(&project);
    build(&project, &server, &runtime_token(1, VALID_UNTIL));
    assert!(!ran(&project), "a read-only job still restores");

    project.write_file("src.txt", "changed");
    forget_the_local_build(&project);
    build(&project, &server, &runtime_token(1, VALID_UNTIL));

    assert!(ran(&project), "the changed task runs");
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

    run_in_a_job(
        &project,
        &server,
        &runtime_token(3, VALID_UNTIL),
        &[("ACTIONS_CACHE_MODE", "write-only")],
    );

    assert_eq!(cache.calls("GetCacheEntryDownloadURL"), 0);
    assert_eq!(cache.stored(), 1);
}

#[tokio::test]
async fn a_job_with_no_cache_access_runs_without_the_remote_cache_and_says_so() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");

    let output = build(
        &project,
        &server,
        &jwt(&serde_json::json!({ "exp": VALID_UNTIL })),
    );

    assert!(cache.state().calls.is_empty());
    assert!(
        output_text(&output).contains(
            "ACTIONS_RUNTIME_TOKEN allows neither reading nor writing the GitHub Actions cache"
        ),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn a_merge_queue_run_uploads_nothing_no_later_run_could_read() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");

    run_in_a_job(
        &project,
        &server,
        &runtime_token(3, VALID_UNTIL),
        &[("GITHUB_EVENT_NAME", "merge_group")],
    );

    assert_eq!(
        cache.calls("GetCacheEntryDownloadURL"),
        1,
        "it still looks up"
    );
    assert_eq!(cache.calls("CreateCacheEntry"), 0);
}

#[tokio::test]
async fn a_tag_or_merge_queue_scope_uploads_nothing() {
    for scope in [
        "refs/tags/v1.0.0",
        "refs/heads/gh-readonly-queue/main/pr-1-0123456789abcdef",
    ] {
        let (server, cache) = github_cache().await;
        let project = github_project(SMALL_BUILD, "");

        build(
            &project,
            &server,
            &token_with(&[(scope, 3), ("refs/heads/main", 1)], VALID_UNTIL),
        );

        assert_eq!(cache.calls("CreateCacheEntry"), 0, "{scope}");
        assert_eq!(cache.calls("GetCacheEntryDownloadURL"), 1, "{scope}");
    }
}

#[tokio::test]
async fn a_refused_write_stops_the_run_s_uploads_with_one_warning() {
    let (server, cache) = github_cache().await;
    cache.state().create_refusal = Some(WRITE_DENIED);
    let project = two_task_project();

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    let text = output_text(&output);
    assert_eq!(cache.calls("CreateCacheEntry"), 1, "{text}");
    assert_eq!(
        text.matches(&format!("GitHub Actions cache refused this job's uploads ({WRITE_DENIED}); skipping remote cache uploads for this run")).count(),
        1,
        "{text}"
    );
}

#[tokio::test]
async fn an_entry_the_service_won_t_create_skips_only_that_upload() {
    for refusal in ["refused", "garbled"] {
        let (server, cache) = github_cache().await;
        if refusal == "refused" {
            cache.state().create_refusal = Some("another job may be creating this cache");
        } else {
            cache.state().garbled_creates = true;
        }
        let project = two_task_project();

        let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

        let text = output_text(&output);
        assert_eq!(
            cache.calls("CreateCacheEntry"),
            2,
            "{refusal}: both tasks still try\n{text}"
        );
        assert!(!text.contains("refused this job's uploads"), "{text}");
    }
}

#[tokio::test]
async fn a_refused_lookup_stops_the_run_s_lookups() {
    let (server, cache) = github_cache().await;
    cache.state().lookup_refusal = Some((
        403,
        "permission_denied",
        "cache read denied: token has no readable scopes",
    ));
    let project = two_task_project();

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    let text = output_text(&output);
    assert!(ran(&project));
    assert_eq!(cache.calls("GetCacheEntryDownloadURL"), 1, "{text}");
    assert_eq!(
        text.matches("GitHub Actions cache refused this job's lookups (cache read denied: token has no readable scopes); skipping remote cache lookups for this run").count(),
        1,
        "{text}"
    );
}

#[tokio::test]
async fn an_unexpected_lookup_answer_stops_the_run_s_lookups() {
    let (server, cache) = github_cache().await;
    cache.state().lookup_refusal = Some((404, "bad_route", "no such method"));
    let project = two_task_project();

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    let text = output_text(&output);
    assert_eq!(cache.calls("GetCacheEntryDownloadURL"), 1, "{text}");
    assert!(
        text.contains(
            "GitHub Actions cache lookup failed (no such method); skipping remote cache lookups for this run"
        ),
        "{text}"
    );
}

#[tokio::test]
async fn a_rate_limited_lookup_pauses_lookups_and_uploads_with_one_warning() {
    let (server, cache) = github_cache().await;
    cache.state().lookups_limited_for = Some(30);
    let project = two_task_project();

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    let text = output_text(&output);
    assert!(ran(&project));
    assert_eq!(cache.calls("GetCacheEntryDownloadURL"), 1, "{text}");
    assert_eq!(cache.calls("CreateCacheEntry"), 0, "{text}");
    assert_eq!(
        text.matches("GitHub Actions cache: rate limit exceeded; skipping remote cache lookups and uploads for 30 seconds").count(),
        1,
        "{text}"
    );
}

#[tokio::test]
async fn a_rate_limited_upload_pauses_uploads_with_one_warning() {
    let (server, cache) = github_cache().await;
    cache.state().creates_limited_for = Some(30);
    let project = two_task_project();

    let output = build(&project, &server, &runtime_token(3, VALID_UNTIL));

    let text = output_text(&output);
    assert_eq!(cache.calls("CreateCacheEntry"), 1, "{text}");
    assert_eq!(
        text.matches("GitHub Actions cache: rate limit exceeded; skipping remote cache uploads for 30 seconds").count(),
        1,
        "{text}"
    );
}

#[tokio::test]
async fn a_rejected_token_stops_the_remote_cache_with_one_warning() {
    let (server, cache) = github_cache().await;
    let project = two_task_project();

    let output = build(&project, &server, "not-a-jwt");

    let text = output_text(&output);
    assert_eq!(cache.calls("GetCacheEntryDownloadURL"), 1, "{text}");
    assert_eq!(cache.calls("CreateCacheEntry"), 0, "{text}");
    assert_eq!(
        text.matches("the GitHub Actions cache rejected ACTIONS_RUNTIME_TOKEN; it may have expired; skipping the remote cache for the rest of this run").count(),
        1,
        "{text}"
    );
}

#[tokio::test]
async fn an_artifact_whose_bytes_changed_in_storage_is_a_miss() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    let token = runtime_token(3, VALID_UNTIL);
    build(&project, &server, &token);
    project.write_file("src.txt", "second");
    forget_the_local_build(&project);
    build(&project, &server, &token);
    cache.swap_bytes(1, 0);

    project.write_file("src.txt", "first");
    forget_the_local_build(&project);
    let output = build(&project, &server, &token);

    assert!(ran(&project), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("failed content-hash verification"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn a_signed_artifact_replaced_with_a_matching_hash_is_a_miss() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    let token = runtime_token(3, VALID_UNTIL);
    let signed = [("LPM_REMOTE_CACHE_SIGNATURE_KEY", "the-key-that-signed")];
    run_in_a_job(&project, &server, &token, &signed);
    project.write_file("src.txt", "second");
    forget_the_local_build(&project);
    run_in_a_job(&project, &server, &token, &signed);
    cache.replace_with_matching_hash(1, 0);

    project.write_file("src.txt", "first");
    forget_the_local_build(&project);
    let output = run_in_a_job(&project, &server, &token, &signed);

    assert!(ran(&project), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("signature is invalid"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn a_rotated_signing_key_stores_and_restores_new_entries() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    let token = runtime_token(3, VALID_UNTIL);
    run_in_a_job(
        &project,
        &server,
        &token,
        &[("LPM_REMOTE_CACHE_SIGNATURE_KEY", "the-old-key")],
    );

    let rotated = [("LPM_REMOTE_CACHE_SIGNATURE_KEY", "the-new-key")];
    forget_the_local_build(&project);
    run_in_a_job(&project, &server, &token, &rotated);
    assert!(ran(&project));
    assert_eq!(
        cache.state().blob_gets,
        0,
        "the old key's entry isn't downloaded"
    );
    assert_eq!(cache.stored(), 2, "the new key's entry is stored beside it");

    forget_the_local_build(&project);
    run_in_a_job(&project, &server, &token, &rotated);
    assert!(!ran(&project), "the new key's entry restores");
}

#[tokio::test]
async fn a_hit_without_its_content_hash_is_a_miss() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    let token = runtime_token(3, VALID_UNTIL);
    build(&project, &server, &token);
    cache.state().downloads_without_metadata = true;

    forget_the_local_build(&project);
    let output = build(&project, &server, &token);

    assert!(ran(&project));
    assert!(
        output_text(&output).contains("missing a content hash"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn a_hit_under_another_key_is_a_miss() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    let token = runtime_token(3, VALID_UNTIL);
    build(&project, &server, &token);
    cache.state().hits_name_another_key = true;

    forget_the_local_build(&project);
    build(&project, &server, &token);

    assert!(ran(&project));
    assert_eq!(cache.state().blob_gets, 0);
}

#[tokio::test]
async fn a_download_url_to_another_plain_http_host_is_refused() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    let token = runtime_token(3, VALID_UNTIL);
    build(&project, &server, &token);
    cache.state().download_origin = Some("http://storage.example");

    forget_the_local_build(&project);
    let output = build(&project, &server, &token);

    assert!(ran(&project));
    assert!(
        output_text(&output).contains("download URL must use HTTPS"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn an_oversized_download_is_a_miss() {
    let (server, _cache) = github_cache().await;
    let project = github_project(&incompressible_build(2), "");
    let token = runtime_token(3, VALID_UNTIL);
    build(&project, &server, &token);

    project.write_file(
        "lpm.json",
        r#"{
            "remoteCache": { "enabled": true, "provider": "github", "maxArtifactMib": 1 },
            "tasks": { "build": { "cache": true, "inputs": ["src.txt"], "outputs": ["dist/**"], "cacheEnv": [] } }
        }"#,
    );
    forget_the_local_build(&project);
    let output = build(&project, &server, &token);

    assert!(ran(&project), "{}", output_text(&output));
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
async fn a_job_with_oidc_still_uploads() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");

    let output = run_in_a_job(
        &project,
        &server,
        &runtime_token(3, VALID_UNTIL),
        &[
            (
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                "https://pipelines.actions.githubusercontent.com/oidc/token",
            ),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "oidc-request-token"),
        ],
    );

    assert_eq!(cache.stored(), 1, "{}", output_text(&output));
}

#[tokio::test]
async fn a_provider_from_the_environment_ignores_another_provider_s_fields() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");
    project.write_file(
        "lpm.json",
        r#"{
            "remoteCache": { "enabled": true, "team": "acme", "url": "https://cache.example/v8" },
            "tasks": { "build": { "cache": true, "inputs": ["src.txt"], "outputs": ["dist/**"], "cacheEnv": [] } }
        }"#,
    );

    run_in_a_job(
        &project,
        &server,
        &runtime_token(3, VALID_UNTIL),
        &[("LPM_REMOTE_CACHE_PROVIDER", "github")],
    );

    assert_eq!(cache.stored(), 1);
}

#[tokio::test]
async fn in_github_actions_without_the_credentials_the_warning_names_the_setup_step() {
    let project = github_project(SMALL_BUILD, "");

    let output = lpm(&project)
        .env("GITHUB_ACTIONS", "true")
        .env("GITHUB_EVENT_NAME", "push")
        .args(["run", "build"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", output_text(&output));
    assert!(ran(&project));
    assert!(
        output_text(&output).contains("lpm-dev/setup-lpm with `remote-cache: github`"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn outside_github_actions_the_provider_keeps_quiet() {
    let project = github_project(SMALL_BUILD, "");

    let output = lpm(&project).args(["run", "build"]).output().unwrap();

    assert!(output.status.success(), "{}", output_text(&output));
    assert!(ran(&project));
    assert!(
        !output_text(&output).contains("ACTIONS_RUNTIME_TOKEN"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn a_results_url_outside_github_is_refused_before_the_token_goes_there() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");

    let output = run_in_a_job(
        &project,
        &server,
        &runtime_token(3, VALID_UNTIL),
        &[("ACTIONS_RESULTS_URL", "https://results.example/")],
    );

    assert!(cache.state().calls.is_empty());
    assert!(
        output_text(&output).contains("ACTIONS_RESULTS_URL must be GitHub's cache service"),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn github_enterprise_server_is_skipped_with_a_reason() {
    let (server, cache) = github_cache().await;
    let project = github_project(SMALL_BUILD, "");

    let output = run_in_a_job(
        &project,
        &server,
        &runtime_token(3, VALID_UNTIL),
        &[("GITHUB_SERVER_URL", "https://github.acme.example")],
    );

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
