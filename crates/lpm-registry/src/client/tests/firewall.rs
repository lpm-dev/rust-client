use super::*;

#[tokio::test]
async fn npm_firewall_batch_verdicts_sends_bearer_auth_header_when_token_is_present() {
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("firewall-token");

    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(header("authorization", "Bearer firewall-token"))
        .and(body_string_contains("\"decisionDetail\":\"actionable\""))
        .and(body_string_contains("\"name\":\"left-pad\""))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "requestId": "req-1",
                    "policyMode": "product_default",
                    "summary": {
                        "total": 1,
                        "allow": 0,
                        "warn": 0,
                        "block": 1,
                        "unknown": 0,
                        "matched": 1
                    },
                    "diagnostics": {
                        "packageCount": 1,
                        "lookupConcurrency": 64,
                        "kvReadCount": 1,
                        "kvLookupMs": 12,
                        "entitlementMs": 0,
                        "parseMs": 1,
                        "totalMs": 13,
                        "matchedCount": 1,
                        "decisionDetail": "actionable",
                        "returnedDecisionCount": 1,
                        "kvNamespaceLabel": "test",
                        "flaggedPackageIndex": {
                            "enabled": true,
                            "used": true,
                            "status": "hit",
                            "cacheStatus": "miss-l1",
                            "key": "test-index",
                            "readMs": 2,
                            "packageKeyCount": 1,
                            "candidateCount": 1,
                            "detailReadCount": 1,
                            "skippedPackageLookupCount": 0,
                            "generatedAt": "2026-06-24T00:00:00.000Z"
                        },
                        "matchSources": {
                            "integrity": 0,
                            "package": 1,
                            "none": 0
                        },
                        "lookupDuration": {
                            "count": 1,
                            "sumMs": 12,
                            "maxMs": 12,
                            "p50Ms": 12,
                            "p95Ms": 12
                        }
                    },
                    "decisions": [{
                        "decisionId": "req-1:1",
                        "name": "left-pad",
                        "version": "1.3.0",
                        "action": "block",
                        "verdict": "malicious",
                        "reason": "product_default policy maps malicious to block",
                        "matchSource": "package",
                        "matchedKey": "fw:npm:v1:left-pad@1.3.0",
                        "policyMode": "product_default",
                        "display": {
                            "summary": "OSV advisory MAL-2026-1 reports malicious code in left-pad.",
                            "reportUrl": "https://firewall.lpm.dev/npm/left-pad/v/1.3.0"
                        }
                    }]
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .npm_firewall_batch_verdicts(&[NpmFirewallBatchPackage {
            name: "left-pad".to_string(),
            version: "1.3.0".to_string(),
            integrity: None,
            published_at: None,
        }])
        .await
        .expect("firewall verdict request should succeed");

    assert_eq!(result.summary.block, 1);
    assert_eq!(result.decisions[0].action, NpmFirewallAction::Block);
    assert_eq!(
        result.decisions[0]
            .display
            .as_ref()
            .and_then(|display| display.summary.as_deref()),
        Some("OSV advisory MAL-2026-1 reports malicious code in left-pad.")
    );
    assert_eq!(
        result.decisions[0]
            .display
            .as_ref()
            .and_then(|display| display.report_url.as_deref()),
        Some("https://firewall.lpm.dev/npm/left-pad/v/1.3.0")
    );
    let diagnostics = result
        .diagnostics
        .expect("firewall diagnostics should be preserved");
    assert_eq!(diagnostics.lookup_concurrency, 64);
    assert_eq!(diagnostics.kv_read_count, 1);
    assert_eq!(diagnostics.decision_detail.as_deref(), Some("actionable"));
    assert_eq!(diagnostics.returned_decision_count, 1);
    assert_eq!(diagnostics.kv_namespace_label.as_deref(), Some("test"));
    let index = diagnostics
        .flagged_package_index
        .expect("flagged package index diagnostics should be preserved");
    assert!(index.enabled);
    assert!(index.used);
    assert_eq!(index.status.as_deref(), Some("hit"));
    assert_eq!(index.package_key_count, 1);
    assert_eq!(diagnostics.match_sources.package, 1);
    assert_eq!(diagnostics.lookup_duration.p95_ms, 12.0);
    let client_timing = result
        .client_timing
        .expect("client timing should be attached to firewall response");
    assert!(client_timing.request_body_bytes > 0);
    assert!(client_timing.response_body_bytes > 0);
}

#[derive(Clone, Debug, PartialEq)]
enum FirewallEvent {
    Request(serde_json::Value),
    Answer,
}

/// A raw HTTP/1.1 verdict endpoint that counts the connections it accepts and
/// the requests each one carries, and records, in order, each request as it
/// arrives and each answer as it leaves.
struct FirewallTestServer {
    url: String,
    connections: Arc<std::sync::atomic::AtomicUsize>,
    requests_per_connection: Arc<std::sync::Mutex<Vec<usize>>>,
    events: Arc<std::sync::Mutex<Vec<FirewallEvent>>>,
}

/// What a [`FirewallTestServer`] answers instead of verdicts.
#[derive(Clone, Copy)]
struct ServerFaults {
    /// Every request on the first this many connections gets
    /// `failing_status`, or with `None` the connection closes unanswered.
    failing_connections: usize,
    failing_status: Option<u16>,
    /// What an empty batch, the warm-up's, gets instead of a summary.
    warm_up_status: Option<u16>,
}

impl Default for ServerFaults {
    fn default() -> Self {
        Self {
            failing_connections: 0,
            failing_status: Some(503),
            warm_up_status: None,
        }
    }
}

impl FirewallTestServer {
    /// `first_answer_delay` holds back the answer to the first request.
    async fn start(first_answer_delay: Duration) -> Self {
        Self::serve(first_answer_delay, ServerFaults::default()).await
    }

    /// Answers every request on its first `failing` connections with the
    /// 503 a server instance that lost its flagged-package index sends, as
    /// LPM Firewall's does for every request a connection brings it.
    async fn start_failing_connections(failing: usize) -> Self {
        Self::start_failing_connections_with(failing, 503).await
    }

    async fn start_failing_connections_with(failing: usize, status: u16) -> Self {
        let faults = ServerFaults {
            failing_connections: failing,
            failing_status: Some(status),
            ..ServerFaults::default()
        };
        Self::serve(Duration::ZERO, faults).await
    }

    /// Closes its first `failing` connections without answering.
    async fn start_dropping_connections(failing: usize) -> Self {
        let faults = ServerFaults {
            failing_connections: failing,
            failing_status: None,
            ..ServerFaults::default()
        };
        Self::serve(Duration::ZERO, faults).await
    }

    async fn start_refusing_warm_ups(status: u16) -> Self {
        let faults = ServerFaults {
            warm_up_status: Some(status),
            ..ServerFaults::default()
        };
        Self::serve(Duration::ZERO, faults).await
    }

    async fn serve(first_answer_delay: Duration, faults: ServerFaults) -> Self {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let requests_per_connection = Arc::new(std::sync::Mutex::new(Vec::new()));
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let first_answered = Arc::new(AtomicBool::new(false));
        let (accepted, recorded, carried) = (
            Arc::clone(&connections),
            Arc::clone(&events),
            Arc::clone(&requests_per_connection),
        );
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let connection = accepted.fetch_add(1, Ordering::SeqCst);
                carried.lock().unwrap().push(0);
                let failing = connection < faults.failing_connections;
                let events = Arc::clone(&recorded);
                let carried = Arc::clone(&carried);
                let first_answered = Arc::clone(&first_answered);
                tokio::spawn(async move {
                    let mut socket = BufReader::new(socket);
                    loop {
                        let mut content_length = 0usize;
                        loop {
                            let mut line = String::new();
                            if socket.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            if line == "\r\n" {
                                break;
                            }
                            if let Some((name, value)) = line.split_once(':')
                                && name.eq_ignore_ascii_case("content-length")
                            {
                                content_length = value.trim().parse().unwrap();
                            }
                        }
                        let mut body = vec![0; content_length];
                        socket.read_exact(&mut body).await.unwrap();
                        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let total = body["packages"].as_array().map_or(0, Vec::len);
                        events.lock().unwrap().push(FirewallEvent::Request(body));
                        carried.lock().unwrap()[connection] += 1;
                        let refusal = if failing {
                            let Some(status) = faults.failing_status else {
                                return;
                            };
                            Some(status)
                        } else if total == 0 {
                            faults.warm_up_status
                        } else {
                            None
                        };
                        if let Some(status) = refusal {
                            let response = r#"{"error":"npm_firewall_kv_error","requestId":"r"}"#;
                            let head = format!(
                                "HTTP/1.1 {status} Refused\r\ncontent-type: application/json\r\nretry-after: 5\r\ncontent-length: {}\r\n\r\n",
                                response.len()
                            );
                            events.lock().unwrap().push(FirewallEvent::Answer);
                            let socket = socket.get_mut();
                            if socket.write_all(head.as_bytes()).await.is_err()
                                || socket.write_all(response.as_bytes()).await.is_err()
                            {
                                return;
                            }
                            continue;
                        }
                        if !first_answered.swap(true, Ordering::SeqCst) {
                            tokio::time::sleep(first_answer_delay).await;
                        }
                        let response = serde_json::json!({
                            "requestId": "r",
                            "policyMode": "monitor",
                            "summary": {
                                "total": total, "allow": total, "warn": 0, "block": 0,
                                "unknown": 0, "matched": total
                            },
                            "decisions": []
                        })
                        .to_string();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
                            response.len()
                        );
                        events.lock().unwrap().push(FirewallEvent::Answer);
                        let socket = socket.get_mut();
                        if socket.write_all(head.as_bytes()).await.is_err()
                            || socket.write_all(response.as_bytes()).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            url,
            connections,
            requests_per_connection,
            events,
        }
    }

    fn client(&self) -> RegistryClient {
        RegistryClient::new()
            .with_base_url(self.url.clone())
            .with_token("firewall-token")
    }

    fn connections(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn requests_per_connection(&self) -> Vec<usize> {
        self.requests_per_connection.lock().unwrap().clone()
    }

    fn events(&self) -> Vec<FirewallEvent> {
        self.events.lock().unwrap().clone()
    }

    /// Wait, at most five seconds, until `count` requests have arrived.
    async fn until_requests(&self, count: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.requested_package_counts().len() < count {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected {count} requests: {:?}", self.events()));
    }

    fn requested_package_counts(&self) -> Vec<usize> {
        self.events()
            .iter()
            .filter_map(|event| match event {
                FirewallEvent::Request(body) => {
                    Some(body["packages"].as_array().map_or(0, Vec::len))
                }
                FirewallEvent::Answer => None,
            })
            .collect()
    }
}

#[tokio::test]
async fn successive_firewall_verdict_requests_reuse_one_connection() {
    let server = FirewallTestServer::start(Duration::ZERO).await;
    let client = server.client();

    for _ in 0..2 * request_lane_count(None) {
        let response = client
            .npm_firewall_batch_verdicts(&kleur())
            .await
            .expect("verdict request");
        assert_eq!(response.summary.allow, 1);
    }

    assert_eq!(
        server.connections(),
        1,
        "a server isolate caches the flagged-package index, and a connection keeps reaching one isolate"
    );
}

#[tokio::test]
async fn firewall_warm_up_opens_the_connection_later_verdict_requests_reuse() {
    let server = FirewallTestServer::start(Duration::ZERO).await;
    let client = server.client();

    client
        .warm_npm_firewall_connection(AuthPosture::AuthRequired)
        .await
        .expect("warm-up");
    for _ in 0..2 {
        client
            .npm_firewall_batch_verdicts(&kleur())
            .await
            .expect("verdict request");
    }

    assert_eq!(server.requested_package_counts(), [0, 1, 1]);
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn a_verdict_request_retries_on_a_new_connection_after_its_connection_fails() {
    let server = FirewallTestServer::start_failing_connections(1).await;
    let client = server.client();

    let response = client
        .npm_firewall_batch_verdicts(&kleur())
        .await
        .expect("the retry reaches a server instance that answers");

    assert_eq!(response.summary.allow, 1);
    assert_eq!(
        server.requests_per_connection(),
        [1, 1],
        "a connection keeps reaching the server instance that failed on it, so the retry needs another"
    );
}

#[test]
fn requests_that_failed_on_one_firewall_connection_retire_it_once() {
    let connection = super::super::http::FirewallConnection::default();

    connection.retire(0);
    connection.retire(0);

    assert_eq!(
        connection.generation(),
        1,
        "a second failure on the retired connection must not retire its replacement"
    );
}

#[tokio::test]
async fn a_firewall_client_comes_with_the_generation_it_was_built_for() {
    let server = FirewallTestServer::start(Duration::ZERO).await;
    let client = server.client();
    let url = format!("{}/api/registry/-/npm-firewall/verdicts", server.url);
    client.http.firewall_connection.retire(0);
    client
        .http
        .for_firewall_url_from(&url, 1)
        .await
        .expect("client for the new generation");

    // A request that read the generation before the retirement gets the
    // newer client, and must retire that one if it fails on it.
    let (_, generation) = client
        .http
        .for_firewall_url_from(&url, 0)
        .await
        .expect("client");

    assert_eq!(generation, 1);
}

#[tokio::test]
async fn a_verdict_request_that_loses_its_connection_retires_it() {
    let server = FirewallTestServer::start_dropping_connections(1).await;
    let client = server.client();

    client
        .npm_firewall_batch_verdicts(&kleur())
        .await
        .expect("the retry reaches a server instance that answers");

    assert_eq!(server.requests_per_connection(), [1, 1]);
    assert_eq!(
        client.http.firewall_connection.generation(),
        1,
        "a connection that failed mid-exchange is not used again"
    );
}

#[tokio::test]
async fn verdict_requests_after_a_failed_firewall_warm_up_open_a_new_connection() {
    let server = FirewallTestServer::start_failing_connections(1).await;
    let client = server.client();

    client
        .warm_npm_firewall_connection(AuthPosture::AuthRequired)
        .await
        .expect_err("the warm-up reached a failing server instance");
    let response = client
        .npm_firewall_batch_verdicts(&kleur())
        .await
        .expect("verdict request");

    assert_eq!(response.summary.allow, 1);
    assert_eq!(
        server.requests_per_connection(),
        [1, 1],
        "the verdict request skips the connection the warm-up saw fail, without a retry"
    );
}

#[tokio::test]
async fn a_verdict_request_after_a_server_error_it_does_not_retry_opens_a_new_connection() {
    let server = FirewallTestServer::start_failing_connections_with(1, 520).await;
    let client = server.client();

    client
        .npm_firewall_batch_verdicts(&kleur())
        .await
        .expect_err("a 520 is not retried");
    client
        .npm_firewall_batch_verdicts(&kleur())
        .await
        .expect("the next request reaches a server instance that answers");

    assert_eq!(server.requests_per_connection(), [1, 1]);
}

#[tokio::test]
async fn a_rate_limited_firewall_warm_up_keeps_its_connection() {
    let server = FirewallTestServer::start_refusing_warm_ups(429).await;
    let client = server.client();

    client
        .warm_npm_firewall_connection(AuthPosture::AuthRequired)
        .await
        .expect_err("the warm-up was rate limited");
    client
        .npm_firewall_batch_verdicts(&kleur())
        .await
        .expect("verdict request");

    assert_eq!(
        server.requests_per_connection(),
        [2],
        "a rate limit is the service's answer, not a failing server instance's"
    );
}

#[tokio::test]
async fn verdict_requests_sent_during_a_firewall_warm_up_wait_for_its_answer() {
    let server = FirewallTestServer::start(Duration::from_millis(200)).await;
    let client = Arc::new(server.client());
    let warming = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .warm_npm_firewall_connection(AuthPosture::AuthRequired)
                .await
        }
    });
    server.until_requests(1).await;

    client
        .npm_firewall_batch_verdicts(&kleur())
        .await
        .expect("verdict request");

    warming.await.unwrap().expect("warm-up");
    let events = server.events();
    assert!(
        matches!(
            events.as_slice(),
            [
                FirewallEvent::Request(warm_up),
                FirewallEvent::Answer,
                FirewallEvent::Request(_),
                FirewallEvent::Answer,
            ] if warm_up["packages"] == serde_json::json!([])
        ),
        "{events:?}"
    );
}

#[tokio::test]
async fn a_stalled_firewall_warm_up_holds_verdict_requests_back_only_until_its_timeout() {
    let server = FirewallTestServer::start(Duration::from_secs(30)).await;
    let client = Arc::new(server.client());
    let warming = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .warm_npm_firewall_connection_within(
                    AuthPosture::AuthRequired,
                    Duration::from_millis(200),
                )
                .await
        }
    });
    server.until_requests(1).await;

    let response = tokio::time::timeout(
        Duration::from_secs(5),
        client.npm_firewall_batch_verdicts(&kleur()),
    )
    .await
    .expect("a warm-up the server never answers must not hold verdicts past its timeout")
    .expect("verdict request");

    assert_eq!(response.summary.allow, 1);
    let timing = response.client_timing.expect("client timing");
    assert!(
        timing.connection_wait_ms < 2_000,
        "the verdict waited for the warm-up and no longer: {timing:?}"
    );
    assert!(warming.await.unwrap().is_err(), "the warm-up timed out");
}

#[tokio::test]
async fn firewall_warm_up_sends_nothing_while_the_session_must_refresh_first() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().unwrap();
    let _env = ScopedAuthEnv::file_backed(home.path());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    lpm_auth::store_refresh_backed_session(
        &server.uri(),
        "expired-access",
        "valid-refresh",
        "2099-01-01T00:00:00Z",
    )
    .await
    .unwrap();
    lpm_auth::set_session_access_token_expiry(&server.uri(), "2000-01-01T00:00:00Z");
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_session(std::sync::Arc::new(lpm_auth::SessionManager::new(
            server.uri(),
            None,
        )));

    client
        .warm_npm_firewall_connection(AuthPosture::AuthRequired)
        .await
        .expect("warm-up");

    server.verify().await;
}

#[tokio::test]
async fn firewall_warm_up_sends_nothing_without_a_bearer() {
    let server = FirewallTestServer::start(Duration::ZERO).await;
    let client = RegistryClient::new().with_base_url(server.url.clone());

    client
        .warm_npm_firewall_connection(AuthPosture::AuthRequired)
        .await
        .expect("warm-up");

    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn firewall_warm_up_sends_nothing_after_a_verdict_request() {
    let server = FirewallTestServer::start(Duration::ZERO).await;
    let client = server.client();

    client
        .npm_firewall_batch_verdicts(&kleur())
        .await
        .expect("verdict request");
    client
        .warm_npm_firewall_connection(AuthPosture::AuthRequired)
        .await
        .expect("warm-up");

    assert_eq!(server.requested_package_counts(), [1]);
}

#[tokio::test]
async fn npm_firewall_batch_verdicts_maps_firewall_entitlement_denial() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("firewall-token");

    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "npm_firewall_entitlement_required",
            "message": "A Pro account or active org membership is required.",
            "reason": "personal_plan_not_eligible",
            "entitlementSource": "personal"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .npm_firewall_batch_verdicts(&[NpmFirewallBatchPackage {
            name: "left-pad".to_string(),
            version: "1.3.0".to_string(),
            integrity: None,
            published_at: None,
        }])
        .await;

    match result {
        Err(LpmError::NpmFirewallEntitlementRequired {
            message,
            reason,
            entitlement_source,
        }) => {
            assert_eq!(
                message,
                "A Pro account or active org membership is required."
            );
            assert_eq!(reason.as_deref(), Some("personal_plan_not_eligible"));
            assert_eq!(entitlement_source.as_deref(), Some("personal"));
        }
        other => panic!("expected typed firewall entitlement error, got {other:?}"),
    }
}

#[tokio::test]
async fn npm_firewall_batch_verdicts_sends_policy_profile_when_configured() {
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let client = RegistryClient::new().with_base_url(server.uri());

    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(body_string_contains("\"policyProfile\""))
        .and(body_string_contains(
            "\"lpmAiAgentControlSurface\":\"warn\"",
        ))
        .and(body_string_contains("\"lpmAiSuspicious\":\"allow\""))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "requestId": "req-policy",
                    "policyMode": "product_default",
                    "summary": {
                        "total": 1,
                        "allow": 0,
                        "warn": 1,
                        "block": 0,
                        "unknown": 0,
                        "matched": 1
                    },
                    "decisions": [{
                        "decisionId": "req-policy:1",
                        "name": "@accio-ai/cli",
                        "version": "0.1.29",
                        "action": "warn",
                        "verdict": "malicious",
                        "reason": "client policy maps lpm_ai_agent_control_surface to warn",
                        "matchSource": "package",
                        "matchedKey": "fw:npm:v1:%40accio-ai%2Fcli@0.1.29",
                        "policyMode": "product_default",
                        "policy": {
                            "key": "ai_agent_control_surface",
                            "group": "lpm_ai_agent_control_surface",
                            "intent": "dangerous_capability",
                            "defaultAction": "block"
                        },
                        "authority": {
                            "source": "lpm_ai",
                            "sourceType": "lpm",
                            "externalIntel": false
                        }
                    }]
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .npm_firewall_batch_verdicts_with_posture_and_policy(
            &[NpmFirewallBatchPackage {
                name: "@accio-ai/cli".to_string(),
                version: "0.1.29".to_string(),
                integrity: None,
                published_at: None,
            }],
            AuthPosture::AnonymousPreferred,
            Some(NpmFirewallPolicyProfile {
                lpm_ai_agent_control_surface: NpmFirewallPolicyAction::Warn,
                lpm_ai_suspicious: NpmFirewallPolicyAction::Allow,
                ..NpmFirewallPolicyProfile::default()
            }),
        )
        .await
        .expect("firewall verdict request should succeed");

    assert_eq!(result.decisions[0].action, NpmFirewallAction::Warn);
    assert_eq!(
        result.decisions[0]
            .policy
            .as_ref()
            .map(|policy| policy.group.as_str()),
        Some("lpm_ai_agent_control_surface")
    );
    assert_eq!(
        result.decisions[0]
            .authority
            .as_ref()
            .map(|authority| authority.source.as_str()),
        Some("lpm_ai")
    );
}

#[test]
fn npm_firewall_policy_profile_default_sends_only_the_groups_that_predate_categories() {
    assert_eq!(
        serde_json::to_value(NpmFirewallPolicyProfile::default()).unwrap(),
        serde_json::json!({
            "trustedPublicMaliciousAdvisories": "block",
            "lpmAiConfirmedMalware": "block",
            "lpmAiDependencyScriptPolicy": "block",
            "lpmAiAgentControlSurface": "warn",
            "lpmAiTelemetry": "warn",
            "lpmAiSuspicious": "warn",
            "criticalVulnerability": "warn",
        })
    );
}

#[tokio::test]
async fn npm_firewall_batch_verdicts_sends_only_the_categories_the_profile_sets() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let client = RegistryClient::new().with_base_url(server.uri());

    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "requestId": "req-categories",
                    "policyMode": "product_default",
                    "summary": {
                        "total": 1,
                        "allow": 0,
                        "warn": 1,
                        "block": 0,
                        "unknown": 0,
                        "matched": 1
                    },
                    "decisions": [{
                        "decisionId": "req-categories:1",
                        "name": "lookalike",
                        "version": "1.0.0",
                        "action": "warn",
                        "verdict": "malicious",
                        "reason": "client policy maps lpm_ai_malware_typosquat to warn",
                        "matchSource": "package",
                        "matchedKey": "fw:npm:v1:lookalike@1.0.0",
                        "policyMode": "product_default",
                        "policy": {
                            "key": "typosquat",
                            "group": "lpm_ai_malware_typosquat",
                            "intent": "malware",
                            "defaultAction": "block"
                        }
                    }]
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .npm_firewall_batch_verdicts_with_posture_and_policy(
            &[NpmFirewallBatchPackage {
                name: "lookalike".to_string(),
                version: "1.0.0".to_string(),
                integrity: None,
                published_at: None,
            }],
            AuthPosture::AnonymousPreferred,
            Some(NpmFirewallPolicyProfile {
                lpm_policy_blocks: Some(NpmFirewallPolicyAction::Allow),
                lpm_ai_malware_typosquat: Some(NpmFirewallPolicyAction::Warn),
                ..NpmFirewallPolicyProfile::default()
            }),
        )
        .await
        .expect("firewall verdict request should succeed");

    let requests = server.received_requests().await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(
        body["policyProfile"]["policies"],
        serde_json::json!({
            "trustedPublicMaliciousAdvisories": "block",
            "lpmAiConfirmedMalware": "block",
            "lpmAiDependencyScriptPolicy": "block",
            "lpmAiAgentControlSurface": "warn",
            "lpmAiTelemetry": "warn",
            "lpmAiSuspicious": "warn",
            "criticalVulnerability": "warn",
            "lpmPolicyBlocks": "allow",
            "lpmAiMalwareTyposquat": "warn",
        })
    );
    let policy = result.decisions[0]
        .policy
        .as_ref()
        .expect("decision keeps its policy");
    assert_eq!(policy.group, "lpm_ai_malware_typosquat");
}

#[tokio::test]
async fn npm_firewall_batch_verdicts_sends_telemetry_and_dependency_script_policies() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let client = RegistryClient::new().with_base_url(server.uri());

    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "requestId": "req-telemetry",
                    "policyMode": "product_default",
                    "summary": {
                        "total": 1,
                        "allow": 0,
                        "warn": 0,
                        "block": 1,
                        "unknown": 0,
                        "matched": 1
                    },
                    "decisions": [{
                        "decisionId": "req-telemetry:1",
                        "name": "usage-reporter",
                        "version": "1.0.0",
                        "action": "block",
                        "verdict": "suspicious",
                        "reason": "client policy maps lpm_ai_telemetry to block",
                        "matchSource": "package",
                        "matchedKey": "fw:npm:v1:usage-reporter@1.0.0",
                        "policyMode": "product_default",
                        "policy": {
                            "key": "telemetry",
                            "group": "lpm_ai_telemetry",
                            "intent": "telemetry",
                            "defaultAction": "warn"
                        },
                        "authority": {
                            "source": "lpm_ai",
                            "sourceType": "lpm",
                            "externalIntel": false
                        }
                    }]
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .npm_firewall_batch_verdicts_with_posture_and_policy(
            &[NpmFirewallBatchPackage {
                name: "usage-reporter".to_string(),
                version: "1.0.0".to_string(),
                integrity: None,
                published_at: None,
            }],
            AuthPosture::AnonymousPreferred,
            Some(NpmFirewallPolicyProfile {
                lpm_ai_telemetry: NpmFirewallPolicyAction::Block,
                lpm_ai_dependency_script_policy: NpmFirewallPolicyAction::Warn,
                ..NpmFirewallPolicyProfile::default()
            }),
        )
        .await
        .expect("firewall verdict request should succeed");

    let requests = server.received_requests().await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(
        body["policyProfile"]["policies"],
        serde_json::json!({
            "trustedPublicMaliciousAdvisories": "block",
            "lpmAiConfirmedMalware": "block",
            "lpmAiDependencyScriptPolicy": "warn",
            "lpmAiAgentControlSurface": "warn",
            "lpmAiTelemetry": "block",
            "lpmAiSuspicious": "warn",
            "criticalVulnerability": "warn",
        })
    );
    let decision = &result.decisions[0];
    assert_eq!(decision.action, NpmFirewallAction::Block);
    let policy = decision.policy.as_ref().expect("decision keeps its policy");
    assert_eq!(policy.group, "lpm_ai_telemetry");
    assert_eq!(policy.key.as_deref(), Some("telemetry"));
    assert_eq!(policy.default_action, Some(NpmFirewallPolicyAction::Warn));
}

#[tokio::test]
async fn npm_firewall_batch_verdicts_rejects_unknown_action() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let client = RegistryClient::new().with_base_url(server.uri());

    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "requestId": "req-1",
                    "policyMode": "product_default",
                    "summary": {
                        "total": 1,
                        "allow": 1,
                        "warn": 0,
                        "block": 0,
                        "unknown": 1,
                        "matched": 0
                    },
                    "decisions": [{
                        "decisionId": "req-1:1",
                        "name": "kleur",
                        "version": "4.1.5",
                        "action": "quarantine",
                        "verdict": "unknown",
                        "reason": "unknown future action",
                        "matchSource": "none",
                        "matchedKey": null,
                        "policyMode": "product_default"
                    }]
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .npm_firewall_batch_verdicts(&[NpmFirewallBatchPackage {
            name: "kleur".to_string(),
            version: "4.1.5".to_string(),
            integrity: None,
            published_at: None,
        }])
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn npm_firewall_batch_verdicts_can_run_anonymously_even_when_token_is_set() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("firewall-token");

    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "requestId": "req-1",
                    "policyMode": "product_default",
                    "summary": {
                        "total": 1,
                        "allow": 1,
                        "warn": 0,
                        "block": 0,
                        "unknown": 1,
                        "matched": 0
                    },
                    "decisions": [{
                        "decisionId": "req-1:1",
                        "name": "kleur",
                        "version": "4.1.5",
                        "action": "allow",
                        "verdict": "unknown",
                        "reason": "unknown package is allowed by default policy",
                        "matchSource": "none",
                        "matchedKey": null,
                        "policyMode": "product_default"
                    }]
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    client
        .npm_firewall_batch_verdicts_with_posture(
            &[NpmFirewallBatchPackage {
                name: "kleur".to_string(),
                version: "4.1.5".to_string(),
                integrity: None,
                published_at: None,
            }],
            AuthPosture::AnonymousPreferred,
        )
        .await
        .expect("anonymous firewall verdict request should succeed");

    let received = server.received_requests().await.unwrap();
    assert_eq!(received.len(), 1, "exactly one request expected");
    assert!(
        received[0].headers.get("authorization").is_none(),
        "anonymous firewall verdict requests must not attach bearer auth"
    );
}

fn kleur() -> [NpmFirewallBatchPackage; 1] {
    [NpmFirewallBatchPackage {
        name: "kleur".to_string(),
        version: "4.1.5".to_string(),
        integrity: None,
        published_at: None,
    }]
}

fn kleur_allowed() -> wiremock::ResponseTemplate {
    wiremock::ResponseTemplate::new(200)
        .append_header("content-type", "application/json")
        .set_body_json(serde_json::json!({
            "requestId": "req-1",
            "policyMode": "product_default",
            "summary": {
                "total": 1,
                "allow": 1,
                "warn": 0,
                "block": 0,
                "unknown": 1,
                "matched": 0
            },
            "decisions": [{
                "decisionId": "req-1:1",
                "name": "kleur",
                "version": "4.1.5",
                "action": "allow",
                "verdict": "unknown",
                "reason": "unknown package is allowed by default policy",
                "matchSource": "none",
                "matchedKey": null,
                "policyMode": "product_default"
            }]
        }))
}

#[tokio::test]
async fn a_verdict_deadline_gives_up_on_a_firewall_that_never_answers() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .respond_with(kleur_allowed().set_delay(std::time::Duration::from_secs(30)))
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("firewall-token");

    let started = std::time::Instant::now();
    let error = client
        .npm_firewall_batch_verdicts_within(
            &kleur(),
            AuthPosture::AuthRequired,
            None,
            Some(std::time::Duration::from_secs(1)),
        )
        .await
        .unwrap_err();

    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "waited {:?}",
        started.elapsed()
    );
    assert!(
        matches!(&error, LpmError::Network(message) if message == "LPM Firewall didn't answer within 1 second"),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_verdict_deadline_lets_a_due_session_refresh_finish_and_save_the_rotated_session() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer};

    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().unwrap();
    let _env = ScopedAuthEnv::file_backed(home.path());
    let server = MockServer::start().await;
    slow_session_refresh().mount(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(header("authorization", "Bearer rotated-access"))
        .respond_with(kleur_allowed())
        .expect(1)
        .mount(&server)
        .await;
    lpm_auth::store_refresh_backed_session(
        &server.uri(),
        "expired-access",
        "valid-refresh",
        "2099-01-01T00:00:00Z",
    )
    .await
    .unwrap();
    lpm_auth::set_session_access_token_expiry(&server.uri(), "2000-01-01T00:00:00Z");
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_session(std::sync::Arc::new(lpm_auth::SessionManager::new(
            server.uri(),
            None,
        )));

    let response = client
        .npm_firewall_batch_verdicts_within(
            &kleur(),
            AuthPosture::AuthRequired,
            None,
            Some(std::time::Duration::from_secs(2)),
        )
        .await
        .expect("the verdict arrives once the refresh has finished");

    assert_eq!(response.summary.allow, 1);
    assert_eq!(
        lpm_auth::get_refresh_token(&server.uri()).as_deref(),
        Some("rotated-refresh")
    );
}

#[tokio::test]
async fn a_verdict_deadline_lets_a_refresh_after_a_rejected_session_finish_and_save_the_rotated_session()
 {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().unwrap();
    let _env = ScopedAuthEnv::file_backed(home.path());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(header("authorization", "Bearer stale-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    slow_session_refresh().mount(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/npm-firewall/verdicts"))
        .and(header("authorization", "Bearer rotated-access"))
        .respond_with(kleur_allowed())
        .expect(1)
        .mount(&server)
        .await;
    lpm_auth::store_refresh_backed_session(
        &server.uri(),
        "stale-access",
        "valid-refresh",
        "2099-01-01T00:00:00Z",
    )
    .await
    .unwrap();
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_session(std::sync::Arc::new(lpm_auth::SessionManager::new(
            server.uri(),
            None,
        )));

    let response = client
        .npm_firewall_batch_verdicts_within(
            &kleur(),
            AuthPosture::AuthRequired,
            None,
            Some(std::time::Duration::from_secs(2)),
        )
        .await
        .expect("the verdict arrives once the refresh has finished");

    assert_eq!(response.summary.allow, 1);
    assert_eq!(
        lpm_auth::get_refresh_token(&server.uri()).as_deref(),
        Some("rotated-refresh")
    );
}
