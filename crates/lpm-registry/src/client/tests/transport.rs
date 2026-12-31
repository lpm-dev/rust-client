use super::*;

#[tokio::test]
async fn retryable_status_retries_before_a_stalled_error_body_finishes() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (first, _) = listener.accept().await.unwrap();
        let mut first = BufReader::new(first);
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(first.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        first
            .get_mut()
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 100\r\n\r\nprefix")
            .await
            .unwrap();

        let (second, _) = listener.accept().await.unwrap();
        let mut second = BufReader::new(second);
        loop {
            line.clear();
            assert_ne!(second.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        second
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .await
            .unwrap();
        drop(first);
    });
    let request = reqwest::Request::new(
        reqwest::Method::GET,
        format!("http://{address}/metadata").parse().unwrap(),
    );
    let http = reqwest::Client::builder()
        .no_proxy()
        .read_timeout(Duration::from_secs(60))
        .build()
        .unwrap();
    let client = RegistryClient::new();
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        client.send_request_with_retry_and_npmrc_auth(request, Some(http), None),
    )
    .await;
    server.abort();
    let server_result = server.await;
    assert!(server_result.is_ok() || server_result.unwrap_err().is_cancelled());
    let response = result
        .expect("an incomplete error body must not delay the retry until the read timeout")
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
}

#[test]
fn backoff_delay_exponential() {
    assert_eq!(backoff_delay(0), Duration::from_secs(1));
    assert_eq!(backoff_delay(1), Duration::from_secs(2));
    assert_eq!(backoff_delay(2), Duration::from_secs(4));
}

#[test]
fn backoff_delay_capped() {
    assert_eq!(backoff_delay(5), RETRY_MAX_DELAY);
    assert_eq!(backoff_delay(10), RETRY_MAX_DELAY);
}

#[test]
fn connection_refused_retry_schedule_uses_fast_two_step_backoff() {
    assert_eq!(
        crate::client::transport::connection_refused_retry_delay(0),
        Some(Duration::from_millis(100))
    );
    assert_eq!(
        crate::client::transport::connection_refused_retry_delay(1),
        Some(Duration::from_millis(250))
    );
    assert_eq!(
        crate::client::transport::connection_refused_retry_delay(2),
        None
    );
}

#[tokio::test]
async fn connection_refused_fails_quickly_instead_of_waiting_full_exponential_backoff() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let client = RegistryClient::new()
        .with_base_url(format!("http://{addr}"))
        .with_cache_dir(None);
    let request = reqwest::Request::new(
        reqwest::Method::GET,
        reqwest::Url::parse(&format!("http://{addr}/api/registry/health")).unwrap(),
    );
    let started = std::time::Instant::now();
    let err = client
        .send_request_with_retry_and_npmrc_auth(request, None, None)
        .await
        .expect_err("closed loopback port must fail");
    let elapsed = started.elapsed();
    assert!(
        matches!(err, LpmError::Network(_)),
        "expected network error, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "connection refused should complete fast backoff (~350ms), took {elapsed:?}"
    );
}

#[test]
fn clear_metadata_memory_cache_also_clears_selective_raw_bodies_and_respects_eight_mib_cap() {
    let client = RegistryClient::new().with_cache_dir(None);
    let expires = std::time::Instant::now() + Duration::from_secs(60);
    {
        let mut cache = client
            .selective_raw_bodies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // >8 MiB entry must be rejected.
        cache.insert(crate::client::state::SelectiveRawBodyEntry {
            complete_key: "too-big".into(),
            etag: None,
            directive: MetadataCacheDirective::Store {
                fresh_for: Duration::from_secs(60),
            },
            expires_at: expires,
            bytes: Arc::from(vec![0u8; 8 * 1024 * 1024 + 1]),
        });
        assert_eq!(cache.total_bytes(), 0);

        cache.insert(crate::client::state::SelectiveRawBodyEntry {
            complete_key: "five-mb-a".into(),
            etag: None,
            directive: MetadataCacheDirective::Store {
                fresh_for: Duration::from_secs(60),
            },
            expires_at: expires,
            bytes: Arc::from(vec![0u8; 5 * 1024 * 1024]),
        });
        cache.insert(crate::client::state::SelectiveRawBodyEntry {
            complete_key: "five-mb-b".into(),
            etag: None,
            directive: MetadataCacheDirective::Store {
                fresh_for: Duration::from_secs(60),
            },
            expires_at: expires,
            bytes: Arc::from(vec![0u8; 5 * 1024 * 1024]),
        });
        assert!(cache.total_bytes() <= 8 * 1024 * 1024);
        assert_eq!(cache.total_bytes(), 5 * 1024 * 1024);
    }

    client.clear_metadata_memory_cache();
    assert_eq!(
        client
            .selective_raw_bodies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .total_bytes(),
        0,
        "clear_metadata_memory_cache must release selective_raw_bodies"
    );
}

#[test]
fn auth_posture_attaches_bearer_only_for_auth_or_session() {
    assert!(!AuthPosture::AnonymousOnly.attaches_bearer());
    assert!(!AuthPosture::AnonymousPreferred.attaches_bearer());
    assert!(AuthPosture::AuthRequired.attaches_bearer());
    assert!(AuthPosture::SessionRequired.attaches_bearer());
}

#[test]
fn auth_posture_allows_recovery_only_for_auth_or_session() {
    assert!(!AuthPosture::AnonymousOnly.allows_recovery());
    assert!(!AuthPosture::AnonymousPreferred.allows_recovery());
    assert!(AuthPosture::AuthRequired.allows_recovery());
    assert!(AuthPosture::SessionRequired.allows_recovery());
}

#[test]
fn current_bearer_returns_none_for_anonymous_postures_even_with_token() {
    let client = RegistryClient::new().with_token("real-token");
    assert!(
        client
            .current_bearer(AuthPosture::AnonymousOnly)
            .unwrap()
            .is_none(),
        "AnonymousOnly must never attach a bearer"
    );
    assert!(
        client
            .current_bearer(AuthPosture::AnonymousPreferred)
            .unwrap()
            .is_none(),
        "AnonymousPreferred must never attach a bearer"
    );
}

#[test]
fn current_bearer_returns_token_for_auth_required_when_set() {
    let client = RegistryClient::new().with_token("real-token");
    assert_eq!(
        client.current_bearer(AuthPosture::AuthRequired).unwrap(),
        Some("real-token".to_string())
    );
    assert_eq!(
        client.current_bearer(AuthPosture::SessionRequired).unwrap(),
        Some("real-token".to_string())
    );
}

#[test]
fn current_bearer_filters_empty_token() {
    // Empty bearer must never be sent — `current_bearer` returns
    // None even if `with_token("")` was called.
    let client = RegistryClient::new().with_token("");
    assert!(
        client
            .current_bearer(AuthPosture::AuthRequired)
            .unwrap()
            .is_none()
    );
}

#[test]
fn has_bearer_for_posture_honors_auth_posture_and_direct_token() {
    let client = RegistryClient::new().with_token("real-token");

    assert!(
        !client
            .has_bearer_for_posture(AuthPosture::AnonymousOnly)
            .unwrap()
    );
    assert!(
        !client
            .has_bearer_for_posture(AuthPosture::AnonymousPreferred)
            .unwrap()
    );
    assert!(
        client
            .has_bearer_for_posture(AuthPosture::AuthRequired)
            .unwrap()
    );
    assert!(
        client
            .has_bearer_for_posture(AuthPosture::SessionRequired)
            .unwrap()
    );
}

#[test]
fn has_bearer_for_posture_filters_empty_direct_token() {
    let client = RegistryClient::new().with_token("");

    assert!(
        !client
            .has_bearer_for_posture(AuthPosture::AuthRequired)
            .unwrap()
    );
}

#[test]
fn has_bearer_for_posture_detects_attached_session_token() {
    let session = std::sync::Arc::new(lpm_auth::SessionManager::new(
        "https://example.invalid",
        Some("session-token".to_string()),
    ));
    let client = RegistryClient::new().with_session(session);

    assert!(
        client
            .has_bearer_for_posture(AuthPosture::AuthRequired)
            .unwrap()
    );
}

#[test]
fn clone_with_static_token_detaches_the_attached_session() {
    let session = std::sync::Arc::new(lpm_auth::SessionManager::new(
        "https://example.invalid",
        Some("session-token".to_string()),
    ));
    let client = RegistryClient::new().with_session(session);

    let isolated = client.clone_with_static_token("displaced-token");

    assert_eq!(
        isolated.current_bearer(AuthPosture::AuthRequired).unwrap(),
        Some("displaced-token".to_string())
    );
}

#[test]
fn clone_anonymous_drops_session_and_direct_token_credentials() {
    let session = std::sync::Arc::new(lpm_auth::SessionManager::new(
        "https://example.invalid",
        Some("session-token".to_string()),
    ));
    let client = RegistryClient::new()
        .with_session(session)
        .with_token("direct-token");

    let anonymous = client.clone_anonymous();

    assert!(anonymous.session().is_none());
    assert!(anonymous.token.is_none());
    assert!(
        anonymous
            .current_bearer(AuthPosture::AuthRequired)
            .unwrap()
            .is_none()
    );
}

#[test]
fn clone_with_session_only_drops_the_direct_token_fallback() {
    let session = std::sync::Arc::new(lpm_auth::SessionManager::new(
        "https://example.invalid",
        Some("stored-session-token".to_string()),
    ));
    let client = RegistryClient::new().with_token("environment-bridge-token");

    let isolated = client.clone_with_session_only(session);

    assert!(isolated.token.is_none());
    assert_eq!(
        isolated
            .current_bearer(AuthPosture::SessionRequired)
            .unwrap(),
        Some("stored-session-token".to_string())
    );
}

#[test]
fn token_override_replaces_attached_session_bearer() {
    let session = std::sync::Arc::new(lpm_auth::SessionManager::new(
        "https://example.invalid",
        Some("session-token".to_string()),
    ));
    let client = RegistryClient::new()
        .with_session(session)
        .with_token_override("oidc-token");

    assert_eq!(
        client.current_bearer(AuthPosture::AuthRequired).unwrap(),
        Some("oidc-token".to_string())
    );
}

#[tokio::test]
async fn retry_transport_refuses_cleartext_non_loopback_destination_before_network_contact() {
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let port = server.address().port();
    let destination = format!("http://registry.example.test:{port}/metadata");
    let request = reqwest::Request::new(
        reqwest::Method::GET,
        reqwest::Url::parse(&destination).expect("destination URL"),
    );
    let client_override = reqwest::Client::builder()
        .resolve("registry.example.test", *server.address())
        .build()
        .expect("HTTP client with deterministic DNS override");

    let error = RegistryClient::new()
        .send_request_with_retry_and_npmrc_auth(request, Some(client_override), None)
        .await
        .expect_err("cleartext non-loopback destination must be refused");

    assert!(
        error.to_string().contains("insecure transport"),
        "the refusal must identify the request destination's transport: {error}"
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("request log")
            .is_empty(),
        "destination validation must happen before network contact"
    );
}

#[tokio::test]
async fn retry_transport_allows_cleartext_non_loopback_destination_with_insecure() {
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let port = server.address().port();
    let request = reqwest::Request::new(
        reqwest::Method::GET,
        reqwest::Url::parse(&format!("http://registry.example.test:{port}/metadata"))
            .expect("destination URL"),
    );
    let client_override = reqwest::Client::builder()
        .resolve("registry.example.test", *server.address())
        .build()
        .expect("HTTP client with deterministic DNS override");

    let response = RegistryClient::new()
        .with_insecure(true)
        .send_request_with_retry_and_npmrc_auth(request, Some(client_override), None)
        .await
        .expect("explicit insecure opt-in must admit cleartext non-loopback destinations");

    assert_eq!(response.status(), reqwest::StatusCode::OK);
}

#[tokio::test]
async fn execute_with_recovery_propagates_success_unchanged() {
    let client = RegistryClient::new();
    let count = std::sync::atomic::AtomicU32::new(0);
    let result = client
        .execute_with_recovery(AuthPosture::AuthRequired, || async {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, LpmError>(42u32)
        })
        .await;
    assert_eq!(result.unwrap(), 42);
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn execute_with_recovery_does_not_retry_anonymous_postures() {
    let client = RegistryClient::new();
    let count = std::sync::atomic::AtomicU32::new(0);
    let result = client
        .execute_with_recovery(AuthPosture::AnonymousPreferred, || async {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err::<u32, _>(LpmError::AuthRequired)
        })
        .await;
    assert!(matches!(result, Err(LpmError::AuthRequired)));
    // Anonymous postures never retry — exactly one attempt.
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn execute_with_recovery_does_not_retry_when_no_session() {
    let client = RegistryClient::new().with_token("static-token");
    let count = std::sync::atomic::AtomicU32::new(0);
    let result = client
        .execute_with_recovery(AuthPosture::AuthRequired, || async {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err::<u32, _>(LpmError::AuthRequired)
        })
        .await;
    assert!(matches!(result, Err(LpmError::AuthRequired)));
    // No session attached → no refresh is even attempted.
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn empty_bearer_never_appears_on_the_wire() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/registry/-/whoami"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "u_test",
            "username": "test",
            "scope": "user",
            "scopes": ["registry:read"],
        })))
        .mount(&server)
        .await;

    // The pathological case: a caller threaded `unwrap_or_default()`
    // on a missing token and seeded the client with `""`.
    // `current_bearer` must filter this so `bearer_auth("")` is
    // never called.
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("");

    let _ = client.whoami().await; // outcome not the point — header is

    let received = server.received_requests().await.unwrap();
    assert_eq!(received.len(), 1, "exactly one request expected");
    let auth_header = received[0].headers.get("authorization");
    assert!(
        auth_header.is_none(),
        "with_token(\"\") must NOT produce an Authorization header on the wire — \
             pre-fix, this site sent literal `Authorization: Bearer ` (empty value), \
             which the server logs as a malformed-auth attempt. Got: {auth_header:?}"
    );
}

#[tokio::test]
async fn anonymous_health_probe_refuses_url_userinfo_before_network_access() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/registry/health"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let credentialed = server
        .uri()
        .replacen("://", "://doctor-user:doctor-secret@", 1);
    let client = RegistryClient::new().with_base_url(credentialed);

    let error = client.diagnostic_health_check_once().await.unwrap_err();
    assert!(error.to_string().contains("registry-scoped"));
    assert!(!error.to_string().contains("doctor-secret"));

    let requests = server.received_requests().await.unwrap();
    assert!(requests.is_empty());
}

#[tokio::test]
async fn npm_transport_serves_npm_registry_requests_without_renaming_the_registry() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let transport = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .and(header("authorization", "Bearer npm-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "pkg",
            "dist-tags": {"latest": "1.0.0"},
            "versions": {"1.0.0": {"name": "pkg", "version": "1.0.0"}}
        })))
        .expect(1)
        .mount(&transport)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_transport_url(transport.uri())
        .with_cache_dir(Some(cache.path().into()));
    let routes = crate::RouteTable::new(
        crate::RouteMode::Direct,
        crate::NpmrcConfig::parse(
            "//registry.npmjs.org/:_authToken=npm-token\n",
            "test",
            &|_| None,
        ),
    )
    .unwrap();
    let crate::UpstreamRoute::Custom { target, auth } = routes.route_for_package("pkg") else {
        panic!("a credentialed npm registry is a custom route");
    };

    let metadata = client
        .get_npm_metadata_from(&target.base_url, "pkg", auth.as_deref())
        .await
        .unwrap();

    assert!(metadata.versions.contains_key("1.0.0"));
    assert_eq!(client.npm_registry_url(), lpm_common::NPM_REGISTRY_URL);
    assert!(client.is_configured_origin("https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz"));
    assert!(!client.is_configured_origin(&transport.uri()));
    transport.verify().await;
}

#[tokio::test]
async fn an_lpm_401_no_refresh_can_fix_keeps_the_registrys_reason() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/registry/-/whoami"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": "Whoever created this organization token no longer has the organization role it needs. Ask an organization owner or admin for a new token.",
            "code": "ORG_TOKEN_CREATOR_UNAUTHORIZED",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("lpm_org_token")
        .whoami()
        .await
        .unwrap_err();

    let LpmError::RegistryHttp(answer) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(answer.status, 401);
    assert_eq!(
        answer.code.as_deref(),
        Some("ORG_TOKEN_CREATOR_UNAUTHORIZED")
    );
    assert!(
        answer
            .message
            .starts_with("Whoever created this organization token")
    );
    assert_eq!(error.error_code(), "auth_required");
    assert!(error.is_lpm_credential_failure());
}

const PENDING_TOKEN: &str = "lpm_0123456789abcdef0123456789abcdef";

/// `PENDING_TOKEN` cut in two by `split`.
fn split_pending_token(split: &str) -> String {
    let (head, tail) = PENDING_TOKEN.split_at(12);
    format!("{head}{split}{tail}")
}

fn assert_no_part_of(rendered: &str, secrets: &[&str]) {
    for secret in secrets {
        assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
    }
}

#[tokio::test]
async fn a_refused_setup_token_leaves_out_its_token_split_by_any_invisible_character() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for split in [
        "\u{1b}[0m",
        "\u{1b}]8;;x\u{7}",
        "\u{7}",
        "\u{200b}",
        "\u{202e}",
    ] {
        let server = MockServer::start().await;
        let token = split_pending_token(split);
        Mock::given(method("POST"))
            .and(path("/api/registry/-/token/replace-project"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("npm-notice", format!("token {PENDING_TOKEN} is restricted"))
                    .set_body_json(serde_json::json!({
                        "error": format!("{} token {token} may not replace project tokens", "x".repeat(580)),
                        "code": "TOKEN_SCOPE_RESTRICTED",
                        "requestId": format!("req-{token}"),
                    })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let error = RegistryClient::new()
            .with_base_url(server.uri())
            .with_token("lpm_bearer_value")
            .post_json_raw_status_with_recovery(
                &format!("{}/api/registry/-/token/replace-project", server.uri()),
                &serde_json::json!({ "token": PENDING_TOKEN }),
                &[PENDING_TOKEN],
            )
            .await
            .unwrap_err();

        let LpmError::RegistryHttp(answer) = &error else {
            panic!("{split:?}: {error:?}");
        };
        assert_eq!(answer.code.as_deref(), Some("TOKEN_SCOPE_RESTRICTED"));
        assert_eq!(
            answer.notice.as_deref(),
            Some("token <redacted> is restricted")
        );
        assert_eq!(answer.request_id.as_deref(), Some("req-<redacted>"));
        assert_no_part_of(
            &format!("{error} {error:?}"),
            &["lpm_0123", "456789abcdef0123456789abcdef"],
        );
    }
}

#[tokio::test]
async fn a_refused_setup_token_leaves_out_url_credentials_in_its_message() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/-/token/replace-project"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": "use https://proxy-user:proxy-s3cret@proxy.test/npm/?sig=sig-s3cret instead",
            "code": "TOKEN_SCOPE_RESTRICTED",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("lpm_bearer_value")
        .post_json_raw_status_with_recovery(
            &format!("{}/api/registry/-/token/replace-project", server.uri()),
            &serde_json::json!({ "token": PENDING_TOKEN }),
            &[PENDING_TOKEN],
        )
        .await
        .unwrap_err();

    let LpmError::RegistryHttp(answer) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(answer.message, "use https://proxy.test/npm/ instead");
    assert_no_part_of(
        &format!("{error} {error:?}"),
        &["proxy-user", "proxy-s3cret", "sig-s3cret"],
    );
}

#[tokio::test]
async fn a_bearer_a_registry_echoes_split_by_a_control_is_redacted_from_its_refusal() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for split in ["\u{7}", "\u{200b}", "\n"] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/registry/-/whoami"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": format!("token lpm_echo{split}ed_secret_value can't read this"),
                "requestId": format!("lpm_echo{split}ed_secret_value"),
            })))
            .mount(&server)
            .await;

        let error = RegistryClient::new()
            .with_base_url(server.uri())
            .with_token("lpm_echoed_secret_value")
            .whoami()
            .await
            .unwrap_err();

        let LpmError::RegistryHttp(answer) = &error else {
            panic!("{split:?}: {error:?}");
        };
        assert_eq!(
            answer.message, "token <redacted> can't read this",
            "{split:?}"
        );
        assert_eq!(
            answer.request_id.as_deref(),
            Some("<redacted>"),
            "{split:?}"
        );
        assert_no_part_of(&format!("{error:?}"), &["lpm_echo", "ed_secret_value"]);
    }
}

#[tokio::test]
async fn a_redirect_off_lpm_is_answered_by_the_host_it_ended_at() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let lpm = MockServer::start().await;
    let storage = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/registry/storage-redirect"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/bucket/object", storage.uri())),
        )
        .mount(&lpm)
        .await;
    Mock::given(method("GET"))
        .and(path("/bucket/object"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("content-type", "application/xml")
                .set_body_string(
                    "<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code><Message>Request has expired</Message></Error>",
                ),
        )
        .mount(&storage)
        .await;
    Mock::given(method("GET"))
        .and(path("/firewall"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "blocked_by_lpm_firewall",
            "package": "evil",
            "verdict": "malicious",
        })))
        .mount(&storage)
        .await;
    let client = RegistryClient::new().with_base_url(lpm.uri());

    let error = client
        .send_with_retry(
            client
                .build_get(&format!("{}/api/registry/storage-redirect", lpm.uri()))
                .await
                .unwrap(),
        )
        .await
        .unwrap_err();
    let LpmError::RegistryHttp(answer) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(answer.registry, storage.uri());
    assert_eq!(answer.registry_kind, lpm_common::RegistryKind::Custom);
    assert_eq!(answer.code.as_deref(), Some("AccessDenied"));
    assert_eq!(answer.message, "Request has expired");

    Mock::given(method("GET"))
        .and(path("/api/registry/firewall-probe"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/firewall", storage.uri())),
        )
        .mount(&lpm)
        .await;
    let spoof = client
        .send_with_retry(
            client
                .build_get(&format!("{}/api/registry/firewall-probe", lpm.uri()))
                .await
                .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&spoof, LpmError::RegistryHttp(answer) if answer.status == 403),
        "a host lpm.dev redirected to can't answer as LPM's firewall: {spoof:?}"
    );
}

#[tokio::test]
async fn a_credential_a_registry_echoes_in_its_headers_is_redacted() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/registry/-/whoami"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("npm-notice", "rejected token lpm_echoed_secret_value")
                .insert_header("x-request-id", "lpm_echoed_secret_value")
                .set_body_json(serde_json::json!({
                    "error": "token lpm_echoed_secret_value can't read this",
                })),
        )
        .mount(&server)
        .await;

    let error = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("lpm_echoed_secret_value")
        .whoami()
        .await
        .unwrap_err();

    let LpmError::RegistryHttp(answer) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(answer.notice.as_deref(), Some("rejected token <redacted>"));
    assert_eq!(answer.request_id.as_deref(), Some("<redacted>"));
    assert_eq!(answer.message, "token <redacted> can't read this");
    assert!(!format!("{error:?}").contains("lpm_echoed_secret_value"));
}

#[tokio::test]
async fn first_party_tarball_downloads_reject_embedded_userinfo_before_network() {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let parsed = reqwest::Url::parse(&server.uri()).unwrap();
    let userinfo_url = format!(
        "http://user:secret@127.0.0.1:{}/api/registry/@lpm.dev/owner.pkg/-/pkg-1.0.0.tgz",
        parsed.port().unwrap()
    );

    for client in [
        RegistryClient::new().with_base_url(server.uri()),
        RegistryClient::new()
            .with_base_url(server.uri())
            .with_token("lpm_secret"),
    ] {
        assert!(
            client.download_tarball(&userinfo_url).await.is_err(),
            "buffered download must reject URL userinfo"
        );
        assert!(
            client
                .download_tarball_to_file(&userinfo_url)
                .await
                .is_err(),
            "spooled download must reject URL userinfo"
        );
    }
    server.verify().await;
}

#[tokio::test]
async fn first_party_tarball_does_not_attach_bearer_to_sibling_path_on_same_origin() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/other/pkg/-/pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"sibling-bytes".as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let client = RegistryClient::new()
        .with_base_url(format!("{}/lpm", server.uri()))
        .with_token("lpm_path_scoped_secret");
    let sibling_url = format!("{}/other/pkg/-/pkg-1.0.0.tgz", server.uri());

    let bytes = client.download_tarball(&sibling_url).await.unwrap();
    assert_eq!(bytes, b"sibling-bytes");

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        !requests[0].headers.contains_key("authorization"),
        "sibling path outside path-prefixed base_url must not receive LPM bearer"
    );
}

#[tokio::test]
async fn authenticated_post_json_rejects_foreign_origin_and_does_not_follow_cross_origin_redirect()
{
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let primary = MockServer::start().await;
    let attacker = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/tokens/replace-project"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/steal", attacker.uri())),
        )
        .expect(1)
        .mount(&primary)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&attacker)
        .await;

    let client = RegistryClient::new()
        .with_base_url(primary.uri())
        .with_token("lpm_bearer_secret");
    let body = serde_json::json!({ "token": "lpm_project_secret" });

    // Direct call to foreign origin is rejected at the library boundary (L1).
    let direct_err = client
        .post_json_raw(&format!("{}/steal", attacker.uri()), &body)
        .await
        .unwrap_err();
    assert!(
        direct_err
            .to_string()
            .contains("outside configured base URL"),
        "{direct_err}"
    );

    // Status-preserving POST must NOT follow 307 cross-origin redirect with JSON body (R1).
    let response = client
        .post_json_raw_status(
            &format!("{}/api/tokens/replace-project", primary.uri()),
            &body,
        )
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
    attacker.verify().await;
}

#[test]
fn credential_changing_clone_does_not_reuse_seeded_memory_metadata_cache() {
    let client_a = RegistryClient::new()
        .with_base_url("https://lpm.example")
        .with_token("token-a")
        .clone_with_metadata_memory_cache();
    let route = crate::UpstreamRoute::LpmWorker;
    let meta: crate::PackageMetadata = serde_json::from_value(serde_json::json!({
        "name": "@lpm.dev/owner.priv",
        "versions": { "1.0.0": { "name": "@lpm.dev/owner.priv", "version": "1.0.0" } }
    }))
    .unwrap();
    assert!(client_a.seed_metadata_for_command(
        "@lpm.dev/owner.priv",
        &route,
        std::sync::Arc::new(meta)
    ));

    let client_b = client_a.clone_with_static_token("token-b");
    assert!(
        client_b
            .npm_metadata_memory_cache("@lpm.dev/owner.priv", &route)
            .is_none(),
        "credential-changing clone must not inherit seeded metadata from another principal"
    );
}

#[tokio::test]
async fn first_party_tarball_redirect_to_sibling_path_drops_bearer() {
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/lpm/api/registry/@lpm.dev/owner.pkg/-/pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/storage/blob.tgz"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/storage/blob.tgz"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/storage/blob.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"tarball-bytes".as_slice()))
        .expect(1)
        .mount(&server)
        .await;

    let client = RegistryClient::new()
        .with_base_url(format!("{}/lpm", server.uri()))
        .with_token("secret-lpm-bearer");
    let bytes = client
        .download_tarball(&format!(
            "{}/lpm/api/registry/@lpm.dev/owner.pkg/-/pkg-1.0.0.tgz",
            server.uri()
        ))
        .await
        .expect("anonymous follow to sibling path should succeed without bearer");
    assert_eq!(bytes, b"tarball-bytes");
    server.verify().await;
}

#[tokio::test]
async fn diagnostic_health_check_follows_in_scope_redirect_within_registry_base() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/lpm/api/registry/health"))
        .respond_with(
            ResponseTemplate::new(308).insert_header("location", "/lpm/api/registry/health/v2"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/lpm/api/registry/health/v2"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    let client = RegistryClient::new().with_base_url(format!("{}/lpm", server.uri()));
    assert!(
        client.diagnostic_health_check_once().await.unwrap().ok,
        "in-scope canonical health redirect should report healthy"
    );
    server.verify().await;
}

#[test]
fn evaluate_cached_url_rejects_userinfo_hint() {
    let client = RegistryClient::new().with_base_url("https://registry.lpm.dev");
    assert_ne!(
        crate::evaluate_cached_url(
            "https://user:pass@registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
            &client,
        ),
        crate::GateDecision::Accepted,
        "legacy userinfo tarball hints must be rejected at the read gate"
    );
}

#[test]
fn https_loopback_npm_transport_is_accepted_and_non_loopback_is_rejected() {
    let https_client = RegistryClient::new().with_npm_transport_url("https://127.0.0.1:8443");
    let req_url = reqwest::Url::parse("https://registry.npmjs.org/lodash").unwrap();
    let rewritten = https_client.npm_transport_url_for(&req_url);
    assert_eq!(
        rewritten.as_ref().map(reqwest::Url::as_str),
        Some("https://127.0.0.1:8443/lodash"),
        "HTTPS loopback npm transport should be accepted"
    );

    let remote_client = RegistryClient::new().with_npm_transport_url("https://evil.example");
    assert!(
        remote_client.npm_transport_url_for(&req_url).is_none(),
        "non-loopback npm transport must remain rejected"
    );
}
