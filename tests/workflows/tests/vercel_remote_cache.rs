//! Workflow tests for `remoteCache.provider: "vercel"`: `lpm run` storing and
//! restoring task outputs in Vercel Remote Cache with the tokens CI and
//! Vercel builds provide, and `lpm cache status` reporting it, all without
//! Turborepo. The mock answers as Vercel's API did when probed live.

#[allow(unused_imports)]
use crate::support;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use support::{TempProject, lpm};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const TOKEN: &str = "vcp_workflow_token";
const TEAM_ID: &str = "team_workflow0000000000000000";

#[derive(Clone)]
struct StoredArtifact {
    body: Vec<u8>,
    tag: Option<String>,
    sha: Option<String>,
}

/// Vercel's Remote Cache API for one team: `TOKEN` reaches only `TEAM_ID`,
/// an upload without `Content-Type: application/octet-stream` is refused
/// with 415, or with an `x-artifact-client-ci` that reads as a number with
/// 400, and an upload's headers come back with the artifact.
#[derive(Clone, Default)]
struct VercelCache {
    artifacts: Arc<Mutex<HashMap<String, StoredArtifact>>>,
    status: Arc<Mutex<Option<serde_json::Value>>>,
}

impl VercelCache {
    fn stored(&self) -> usize {
        self.artifacts.lock().unwrap().len()
    }

    fn answer_status_with(&self, status: serde_json::Value) {
        *self.status.lock().unwrap() = Some(status);
    }
}

fn vercel_error(status: u16, error: serde_json::Value) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(serde_json::json!({ "error": error }))
}

impl Respond for VercelCache {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let header = |name: &str| {
            request
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(ToOwned::to_owned)
        };
        if request.method.as_str() == "PUT"
            && header("x-artifact-client-ci").is_some_and(|ci| ci.parse::<f64>().is_ok())
        {
            return vercel_error(
                400,
                serde_json::json!({ "code": "bad_request", "message": "Invalid request: `x-artifact-client-ci` should be string." }),
            );
        }
        if request.method.as_str() == "PUT"
            && header("content-type").as_deref() != Some("application/octet-stream")
        {
            return vercel_error(
                415,
                serde_json::json!({ "message": "Unsupported Media Type" }),
            );
        }
        if header("authorization").as_deref() != Some(&format!("Bearer {TOKEN}")) {
            return vercel_error(
                403,
                serde_json::json!({ "code": "forbidden", "message": "Not authorized", "invalidToken": true }),
            );
        }
        let team = request
            .url
            .query_pairs()
            .find(|(name, _)| name == "teamId")
            .map(|(_, value)| value.into_owned());
        if team.as_deref() != Some(TEAM_ID) {
            return vercel_error(
                403,
                serde_json::json!({ "code": "forbidden", "message": "Not authorized" }),
            );
        }

        let path = request.url.path();
        if path == "/v8/artifacts/status" {
            let status = self.status.lock().unwrap().clone();
            return ResponseTemplate::new(200).set_body_json(
                status.unwrap_or_else(|| serde_json::json!({ "status": "enabled" })),
            );
        }
        let hash = path.trim_start_matches("/v8/artifacts/").to_owned();
        match request.method.as_str() {
            "PUT" => {
                self.artifacts.lock().unwrap().insert(
                    hash.clone(),
                    StoredArtifact {
                        body: request.body.clone(),
                        tag: header("x-artifact-tag"),
                        sha: header("x-artifact-sha"),
                    },
                );
                ResponseTemplate::new(202)
                    .set_body_json(serde_json::json!({ "urls": [format!("{TEAM_ID}/{hash}")] }))
            }
            "GET" => match self.artifacts.lock().unwrap().get(&hash).cloned() {
                Some(stored) => {
                    let mut response = ResponseTemplate::new(200)
                        .insert_header("content-type", "application/octet-stream")
                        .insert_header("x-artifact-duration", "1")
                        .set_body_bytes(stored.body);
                    if let Some(tag) = stored.tag {
                        response = response.insert_header("x-artifact-tag", tag);
                    }
                    if let Some(sha) = stored.sha {
                        response = response.insert_header("x-artifact-sha", sha);
                    }
                    response
                }
                None => vercel_error(
                    404,
                    serde_json::json!({ "message": "Artifact not found", "code": "not_found" }),
                ),
            },
            _ => ResponseTemplate::new(405),
        }
    }
}

async fn vercel_api() -> (MockServer, VercelCache) {
    let server = MockServer::start().await;
    let cache = VercelCache::default();
    Mock::given(wiremock::matchers::path_regex(r"^/v8/artifacts/"))
        .respond_with(cache.clone())
        .mount(&server)
        .await;
    (server, cache)
}

fn vercel_project() -> TempProject {
    let project = TempProject::empty(
        r#"{
        "name": "vercel-remote-cache",
        "version": "1.0.0",
        "scripts": {
            "build": "node -e \"const fs=require('fs'); fs.mkdirSync('dist',{recursive:true}); fs.writeFileSync('dist/value.txt','built'); fs.writeFileSync('executed-marker','ran'); console.log('vercel-build-output')\""
        }
    }"#,
    );
    project.write_file(".gitignore", "executed-marker\n");
    project.write_file(
        "lpm.json",
        r#"{
            "remoteCache": { "enabled": true, "provider": "vercel" },
            "tasks": { "build": { "cache": true, "outputs": ["dist/**"], "cacheEnv": [] } }
        }"#,
    );
    project
}

/// `lpm` against the mock, as in CI, so uploads carry `x-artifact-client-ci`.
fn on_vercel(project: &TempProject, server: &MockServer) -> assert_cmd::Command {
    let mut command = lpm(project);
    command
        .env("LPM_VERCEL_API_URL", server.uri())
        .env("CI", "true");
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

#[tokio::test]
async fn a_build_stored_in_vercel_remote_cache_from_ci_restores_without_turbo() {
    let (server, cache) = vercel_api().await;
    let project = vercel_project();

    let build = on_vercel(&project, &server)
        .env("TURBO_TOKEN", TOKEN)
        .env("TURBO_TEAMID", TEAM_ID)
        .args(["run", "build"])
        .output()
        .unwrap();
    assert!(build.status.success(), "{}", output_text(&build));
    assert_eq!(cache.stored(), 1, "the miss uploads its outputs");

    forget_the_local_build(&project);
    let restore = on_vercel(&project, &server)
        .env("TURBO_TOKEN", TOKEN)
        .env("TURBO_TEAMID", TEAM_ID)
        .args(["run", "build"])
        .output()
        .unwrap();

    assert!(restore.status.success(), "{}", output_text(&restore));
    assert_eq!(project.read_file("dist/value.txt"), "built");
    assert!(
        !project.file_exists("executed-marker"),
        "the hit restores the outputs without running the script\n{}",
        output_text(&restore)
    );
    assert!(output_text(&restore).contains("vercel-build-output"));
    for request in server.received_requests().await.unwrap() {
        assert!(
            !request.headers.contains_key("x-lpm-download-redirect"),
            "{}",
            request.url
        );
        assert!(
            request
                .headers
                .get("user-agent")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|agent| agent.starts_with("lpm-rs/")),
            "{}",
            request.url
        );
    }
}

#[tokio::test]
async fn a_vercel_build_s_own_artifacts_token_reaches_its_owner_s_cache() {
    let (server, cache) = vercel_api().await;
    let project = vercel_project();

    let build = on_vercel(&project, &server)
        .env("VERCEL_ARTIFACTS_TOKEN", TOKEN)
        .env("VERCEL_ARTIFACTS_OWNER", TEAM_ID)
        .args(["run", "build"])
        .output()
        .unwrap();

    assert!(build.status.success(), "{}", output_text(&build));
    assert_eq!(cache.stored(), 1, "{}", output_text(&build));
}

#[tokio::test]
async fn a_token_vercel_rejects_warns_once_stops_the_cache_and_the_build_still_runs() {
    let (server, cache) = vercel_api().await;
    let project = vercel_project();

    let build = on_vercel(&project, &server)
        .env("TURBO_TOKEN", "vcp_revoked")
        .env("TURBO_TEAMID", TEAM_ID)
        .args(["run", "build"])
        .output()
        .unwrap();

    assert!(build.status.success(), "{}", output_text(&build));
    assert!(project.file_exists("executed-marker"));
    let text = output_text(&build);
    assert_eq!(
        text.matches("Vercel rejected TURBO_TOKEN; check that it is valid and hasn't expired")
            .count(),
        1,
        "{text}"
    );
    assert_eq!(cache.stored(), 0);
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "the rejected lookup stops the cache for the run, uploads included"
    );
}

#[tokio::test]
async fn cache_status_json_names_vercel_its_team_and_a_read_only_token() {
    let (server, cache) = vercel_api().await;
    cache.answer_status_with(serde_json::json!({ "status": "enabled", "readOnly": true }));
    let project = vercel_project();

    let output = on_vercel(&project, &server)
        .env("TURBO_TOKEN", TOKEN)
        .env("TURBO_TEAMID", TEAM_ID)
        .args(["--json", "cache", "status"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", output_text(&output));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let remote = &envelope["remote"];
    assert_eq!(remote["enabled"], serde_json::json!(true));
    assert_eq!(remote["provider"], serde_json::json!("vercel"));
    assert_eq!(
        remote["url"],
        serde_json::json!(format!("{}/v8", server.uri()))
    );
    assert_eq!(remote["team"], serde_json::json!(TEAM_ID));
    assert_eq!(remote["status"], serde_json::json!("enabled"));
    assert_eq!(remote["read_only"], serde_json::json!(true));
    assert_eq!(remote["error"], serde_json::Value::Null);
    insta::with_settings!({
        filters => vec![(r"http://127\.0\.0\.1:\d+", "[VERCEL_API]")],
    }, {
        insta::assert_json_snapshot!("vercel_cache_status", envelope, {
            ".local" => "[local]",
        });
    });
}

#[tokio::test]
async fn cache_status_says_which_team_vercel_refused_the_token() {
    let (server, _cache) = vercel_api().await;
    let project = vercel_project();

    let output = on_vercel(&project, &server)
        .env("TURBO_TOKEN", TOKEN)
        .env("TURBO_TEAM", "someone-elses-team")
        .args(["cache", "status"])
        .output()
        .unwrap();

    let text = output_text(&output);
    assert!(
        text.contains("provider vercel"),
        "the human status names the provider\n{text}"
    );
    assert!(
        text.contains(
            "Vercel refused TURBO_TOKEN access to team someone-elses-team's remote cache; check the team and the token's scope"
        ),
        "{text}"
    );
}

#[tokio::test]
async fn a_vercel_project_without_a_vercel_token_says_how_to_give_it_one() {
    let (server, _cache) = vercel_api().await;
    let project = vercel_project();

    let output = on_vercel(&project, &server)
        .env("LPM_REMOTE_CACHE_TOKEN", "lpm_token_never_sent_to_vercel")
        .args(["--json", "cache", "status"])
        .output()
        .unwrap();

    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "LPM_REMOTE_CACHE_TOKEN never goes to Vercel"
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["remote"]["provider"], serde_json::json!("vercel"));
    assert_eq!(
        envelope["remote"]["error"],
        serde_json::json!(
            "remote cache provider is vercel but no Vercel token is set; run `lpm login --vercel`, or set TURBO_TOKEN and TURBO_TEAM"
        )
    );
}

/// Vercel's account endpoints, as `lpm login --vercel` asks them about
/// `TOKEN`, a token scoped to `TEAM_ID` (slug `acme`).
async fn mount_account(server: &MockServer) {
    let answer = |route: &'static str, body: serde_json::Value| {
        Mock::given(wiremock::matchers::path(route))
            .and(wiremock::matchers::header(
                "authorization",
                format!("Bearer {TOKEN}").as_str(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
    };
    answer(
        "/v2/user",
        serde_json::json!({ "user": { "username": "ada", "defaultTeamId": TEAM_ID } }),
    )
    .mount(server)
    .await;
    answer(
        "/v2/teams",
        serde_json::json!({ "teams": [{ "id": TEAM_ID, "slug": "acme", "limited": false }] }),
    )
    .mount(server)
    .await;
    answer(
        "/v5/user/tokens/current",
        serde_json::json!({ "token": { "scopes": [{ "type": "team", "teamId": TEAM_ID }] } }),
    )
    .mount(server)
    .await;
    Mock::given(wiremock::matchers::any())
        .respond_with(vercel_error(
            403,
            serde_json::json!({ "code": "forbidden", "message": "Not authorized", "invalidToken": true }),
        ))
        .with_priority(10)
        .mount(server)
        .await;
}

fn cache_status_error(project: &TempProject, server: &MockServer) -> serde_json::Value {
    let output = on_vercel(project, server)
        .args(["--json", "cache", "status"])
        .output()
        .unwrap();
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    envelope["remote"]["error"].clone()
}

#[tokio::test]
async fn login_vercel_checks_the_token_with_vercel_and_logout_removes_it() {
    let (server, _cache) = vercel_api().await;
    mount_account(&server).await;
    let project = vercel_project();

    let login = on_vercel(&project, &server)
        .args(["--json", "login", "--vercel", "--token", TOKEN])
        .output()
        .unwrap();

    assert!(login.status.success(), "{}", output_text(&login));
    assert!(!output_text(&login).contains(TOKEN));
    let report: serde_json::Value = serde_json::from_slice(&login.stdout).unwrap();
    insta::assert_json_snapshot!("vercel_login", report, {
        ".storage_backend" => "[backend]",
        ".storage_degraded" => "[degraded]",
    });
    assert_eq!(
        cache_status_error(&project, &server),
        serde_json::json!(
            "LPM_VERCEL_API_URL points away from Vercel's API, and LPM sends the Vercel login it stores only to Vercel; set TURBO_TOKEN for that endpoint"
        ),
        "the stored login is found, and kept from a test API"
    );

    let logout = lpm(&project).args(["logout", "--vercel"]).output().unwrap();

    assert!(logout.status.success(), "{}", output_text(&logout));
    assert!(output_text(&logout).contains("Logged out from Vercel"));
    assert_eq!(
        cache_status_error(&project, &server),
        serde_json::json!(
            "remote cache provider is vercel but no Vercel token is set; run `lpm login --vercel`, or set TURBO_TOKEN and TURBO_TEAM"
        )
    );
}

#[tokio::test]
async fn login_vercel_with_a_token_vercel_refuses_is_forbidden_and_stores_nothing() {
    let (server, _cache) = vercel_api().await;
    mount_account(&server).await;
    let project = vercel_project();

    let login = on_vercel(&project, &server)
        .args(["--json", "login", "--vercel", "--token", "vcp_revoked"])
        .output()
        .unwrap();

    assert_eq!(login.status.code(), Some(1), "{}", output_text(&login));
    let envelope: serde_json::Value = serde_json::from_slice(&login.stdout).unwrap();
    assert_eq!(envelope["error_code"], "forbidden", "{envelope}");
    assert!(
        envelope["error"].as_str().is_some_and(|error| error
            .ends_with("Vercel refused the token: the token isn't valid or has expired")),
        "{envelope}"
    );
    assert!(!output_text(&login).contains("vcp_revoked"));
    assert_eq!(
        cache_status_error(&project, &server),
        serde_json::json!(
            "remote cache provider is vercel but no Vercel token is set; run `lpm login --vercel`, or set TURBO_TOKEN and TURBO_TEAM"
        )
    );
}

#[test]
fn login_vercel_without_a_token_outside_a_terminal_says_how_to_give_one() {
    let project = vercel_project();

    let output = lpm(&project)
        .args(["--json", "login", "--vercel"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
    assert_eq!(envelope["kind"], "missing_required_argument", "{envelope}");
    assert_eq!(
        envelope["error"],
        "pass a Vercel access token with `--token`, or set TURBO_TOKEN instead of storing one",
        "{envelope}"
    );
}

#[test]
fn config_vercel_outside_a_terminal_names_the_scripted_setup() {
    let project = vercel_project();

    let output = lpm(&project).args(["config", "vercel"]).output().unwrap();

    assert!(!output.status.success());
    assert!(
        output_text(&output).contains(
            "lpm config vercel requires a TTY; for scripts, set remoteCache.provider to \"vercel\" in lpm.json, and run `lpm login --vercel` or set TURBO_TOKEN"
        ),
        "{}",
        output_text(&output)
    );
}

#[tokio::test]
async fn whoami_lists_the_vercel_credential_remote_cache_requests_would_send() {
    use support::auth_state::{SessionSeed, seed_sessions};
    use support::mock_registry::MockRegistry;

    let (server, _cache) = vercel_api().await;
    mount_account(&server).await;
    let project = vercel_project();
    let registry = MockRegistry::start().await;
    registry
        .with_authenticated_whoami("lpm-access", "testuser", "test@example.com")
        .await;
    seed_sessions(
        project.home(),
        &[SessionSeed {
            registry_url: &registry.url(),
            access_token: Some("lpm-access"),
            refresh_token: None,
            session_access_expires_at: None,
        }],
    );
    let integrations = |turbo_token: Option<&str>| {
        let mut command = support::lpm_with_registry(&project, &registry.url());
        if let Some(token) = turbo_token {
            command.env("TURBO_TOKEN", token);
        }
        let output = command.args(["whoami", "--json"]).output().unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["integrations"].clone()
    };

    assert_eq!(integrations(None), serde_json::json!([]));
    assert_eq!(
        integrations(Some("vcp_env"))[0]["status"],
        serde_json::json!("configured (env: TURBO_TOKEN)")
    );
    let login = on_vercel(&project, &server)
        .args(["login", "--vercel", "--token", TOKEN])
        .output()
        .unwrap();
    assert!(login.status.success(), "{}", output_text(&login));
    let stored = integrations(None);
    insta::assert_json_snapshot!("whoami_vercel_integration", stored, {
        "[].storage_backend" => "[backend]",
        "[].storage_degraded" => "[degraded]",
    });
}
