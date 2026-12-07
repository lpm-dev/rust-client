use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PRIVATE: &str = "@lpm.dev/acme.secret";
const KEPT_FOR_PUBLISH: &str = "this job's own OIDC token is the one `lpm publish` needs";
const SPENT_UP_FRONT: &str = "this command exchanged the job's own OIDC token once already";

/// Refused reads that may not exchange, as in a job whose only OIDC token is
/// its own.
fn declined() -> CiRefusedReads {
    CiRefusedReads::Decline {
        refused: KEPT_FOR_PUBLISH.into(),
        renewal: SPENT_UP_FRONT.into(),
    }
}

use crate::client::transport::ReadRecovery;
const OTHER_PRIVATE: &str = "@lpm.dev/acme.other";

/// What a counting exchange answers on its `n`th call (from 0).
type Answer = fn(usize) -> Result<CiReadToken, &'static str>;

/// An exchange that counts its calls, records each purpose, yields before
/// answering so concurrent callers really overlap, and answers `answer`.
fn counting_exchange(
    answer: Answer,
) -> (
    CiReadExchange,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<CiReadPurpose>>>,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let purposes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (counted, recorded) = (Arc::clone(&calls), Arc::clone(&purposes));
    let exchange: CiReadExchange = Arc::new(move |_client, purpose| {
        let call = counted.fetch_add(1, Ordering::SeqCst);
        recorded.lock().unwrap().push(purpose);
        Box::pin(async move {
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            answer(call).map_err(|reason| LpmError::Registry(reason.to_owned()))
        })
    });
    (exchange, calls, purposes)
}

fn token(value: &str) -> CiReadToken {
    CiReadToken {
        token: value.to_owned(),
        expires_at: None,
    }
}

/// A registry that answers an anonymous read of each of `names` with 401
/// AUTH_REQUIRED, as lpm.dev does, and shows it to the bearer
/// `ci-read-token`.
async fn registry_hiding(names: &[&str]) -> MockServer {
    let server = MockServer::start().await;
    for name in names {
        Mock::given(method("GET"))
            .and(path(format!("/api/registry/{name}")))
            .and(header("authorization", "Bearer ci-read-token"))
            .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(name)))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/registry/{name}")))
            .respond_with(ResponseTemplate::new(401).set_body_json(
                serde_json::json!({ "error": "Authentication required", "code": "AUTH_REQUIRED" }),
            ))
            .with_priority(2)
            .mount(&server)
            .await;
    }
    server
}

/// A client for `server` that caches nothing: mock servers reuse ports, so a
/// shared metadata cache would answer one test with another's packages.
fn client_for(server: &MockServer) -> RegistryClient {
    let mut client = RegistryClient::new().with_base_url(server.uri());
    client.cache_dir = None;
    client
}

fn package(name: &str) -> PackageName {
    PackageName::parse(name).unwrap()
}

#[tokio::test]
async fn concurrent_reads_refused_without_a_credential_share_one_exchanged_token() {
    let server = registry_hiding(&[PRIVATE, OTHER_PRIVATE]).await;
    let (exchange, calls, purposes) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);
    let clone = client.clone_with_config();

    let (private, other) = (package(PRIVATE), package(OTHER_PRIVATE));
    let (first, second) = tokio::join!(
        client.get_package_metadata(&private),
        clone.get_package_metadata(&other),
    );

    assert_eq!(first.unwrap().name, PRIVATE);
    assert_eq!(second.unwrap().name, OTHER_PRIVATE);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(*purposes.lock().unwrap(), [CiReadPurpose::RefusedRead]);
}

#[tokio::test]
async fn a_public_package_is_read_without_an_exchange() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/acme.public"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json("@lpm.dev/acme.public")),
        )
        .mount(&server)
        .await;
    let (exchange, calls, _) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    client
        .get_package_metadata(&package("@lpm.dev/acme.public"))
        .await
        .unwrap();

    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_failed_exchange_says_why_and_is_not_tried_again() {
    let server = registry_hiding(&[PRIVATE]).await;
    let (exchange, calls, _) =
        counting_exchange(|_| Err("OIDC_READ_POLICY_DISABLED: the read policy is turned off"));
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    for _ in 0..2 {
        let error = client
            .get_package_metadata(&package(PRIVATE))
            .await
            .unwrap_err();
        assert!(
            matches!(error, LpmError::CiReadExchangeFailed(ref reason) if reason.contains("the read policy is turned off"))
                && error.error_code() == "auth_required",
            "{error:?}"
        );
    }

    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_credential_the_registry_refuses_is_never_swapped_for_an_exchanged_one() {
    let server = registry_hiding(&[PRIVATE]).await;
    let (exchange, calls, _) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server)
        .with_token("user-token")
        .with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap_err();

    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_refused_read_exchanges_nothing_when_only_up_front_exchanges_are_allowed() {
    let server = registry_hiding(&[PRIVATE]).await;
    let (exchange, calls, purposes) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server).with_ci_read_exchange(exchange, declined());

    let declined = client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap_err();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(
        matches!(declined, LpmError::CiReadExchangeFailed(ref reason) if reason == KEPT_FOR_PUBLISH),
        "{declined:?}"
    );

    assert!(client.obtain_ci_read_token_for_reads().await.unwrap());
    assert_eq!(*purposes.lock().unwrap(), [CiReadPurpose::Upfront]);
    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap();
}

#[tokio::test]
async fn an_up_front_exchange_that_fails_is_the_error() {
    let (exchange, _, _) = counting_exchange(|_| Err("OIDC_ACCOUNT_NOT_LINKED"));
    let client = RegistryClient::new()
        .with_base_url("http://127.0.0.1:1")
        .with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    let error = client.obtain_ci_read_token_for_reads().await.unwrap_err();

    assert!(
        matches!(error, LpmError::CiReadExchangeFailed(ref reason) if reason.contains("OIDC_ACCOUNT_NOT_LINKED")),
        "{error:?}"
    );
    assert_eq!(error.error_code(), "auth_required");
}

#[tokio::test]
async fn a_token_that_expires_too_soon_to_use_is_reported() {
    let server = registry_hiding(&[PRIVATE]).await;
    let (exchange, _, _) = counting_exchange(|_| {
        Ok(CiReadToken {
            token: "ci-read-token".into(),
            expires_at: Some(std::time::SystemTime::now()),
        })
    });
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    let error = client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap_err();

    assert!(
        error.to_string().contains("expires within a minute"),
        "{error}"
    );
    assert_eq!(
        client.current_bearer(AuthPosture::AuthRequired).unwrap(),
        None
    );
}

#[tokio::test]
async fn a_token_the_registry_stops_taking_is_renewed_on_the_next_refused_read() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .and(header("authorization", "Bearer ci-read-token-1"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(PRIVATE)))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            serde_json::json!({ "error": "Authentication required", "code": "AUTH_REQUIRED" }),
        ))
        .with_priority(2)
        .mount(&server)
        .await;
    let (exchange, calls, _) =
        counting_exchange(|call| Ok(token(&format!("ci-read-token-{call}"))));
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap_err();
    let renewed = client.get_package_metadata(&package(PRIVATE)).await;

    assert_eq!(renewed.unwrap().name, PRIVATE);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_token_the_registry_stops_taking_is_renewed_at_most_up_to_the_limit() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            serde_json::json!({ "error": "Authentication required", "code": "AUTH_REQUIRED" }),
        ))
        .mount(&server)
        .await;
    let (exchange, calls, _) =
        counting_exchange(|call| Ok(token(&format!("ci-read-token-{call}"))));
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    for _ in 0..5 {
        client
            .get_package_metadata(&package(PRIVATE))
            .await
            .unwrap_err();
    }

    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn the_exchanged_token_goes_only_to_the_registry_it_came_from() {
    let server = registry_hiding(&[PRIVATE]).await;
    let (exchange, _, _) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);
    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap();

    let elsewhere = client
        .clone_with_config()
        .with_base_url("https://registry.example.com");

    assert_eq!(
        client
            .current_bearer(AuthPosture::AuthRequired)
            .unwrap()
            .as_deref(),
        Some("ci-read-token")
    );
    assert_eq!(
        elsewhere.current_bearer(AuthPosture::AuthRequired).unwrap(),
        None
    );
    assert_eq!(
        client.current_bearer(AuthPosture::SessionRequired).unwrap(),
        None
    );
}

#[tokio::test]
async fn an_empty_exchanged_token_counts_as_a_failure() {
    let server = registry_hiding(&[PRIVATE]).await;
    let (exchange, _, _) = counting_exchange(|_| Ok(token("")));
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap_err();

    assert_eq!(
        client.current_bearer(AuthPosture::AuthRequired).unwrap(),
        None
    );
}

#[tokio::test]
async fn a_batch_that_leaves_out_a_private_package_is_asked_again_after_one_exchange() {
    let server = MockServer::start().await;
    let line = serde_json::json!({
        "name": PRIVATE,
        "metadata": serde_json::from_str::<serde_json::Value>(&test_metadata_json(PRIVATE)).unwrap(),
    })
    .to_string();
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(header("authorization", "Bearer ci-read-token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(format!("{line}\n"), "application/x-ndjson"),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("", "application/x-ndjson"))
        .with_priority(2)
        .mount(&server)
        .await;
    let (exchange, calls, _) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    let metadata = client.batch_metadata(&[PRIVATE.to_owned()]).await.unwrap();

    assert_eq!(metadata[PRIVATE].name, PRIVATE);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_exchanged_token_never_counts_as_the_client_s_own_bearer() {
    let server = registry_hiding(&[PRIVATE]).await;
    let (exchange, calls, _) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);
    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap();

    assert!(
        !client
            .has_bearer_for_posture(AuthPosture::AuthRequired)
            .unwrap()
    );
    assert!(client.obtain_ci_read_token_for_reads().await.unwrap());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// A registry that shows `PRIVATE` to the bearers `ci-read-token-0` and
/// `ci-read-token-1`, answers 404 for `@lpm.dev/acme.missing`, and 401 for
/// anything else.
async fn registry_taking_the_first_two_tokens() -> MockServer {
    let server = MockServer::start().await;
    for bearer in ["ci-read-token-0", "ci-read-token-1"] {
        Mock::given(method("GET"))
            .and(path(format!("/api/registry/{PRIVATE}")))
            .and(header("authorization", format!("Bearer {bearer}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(PRIVATE)))
            .with_priority(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/acme.missing"))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(serde_json::json!({ "error": "Not found" })),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("", "application/x-ndjson"))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            serde_json::json!({ "error": "Authentication required", "code": "AUTH_REQUIRED" }),
        ))
        .with_priority(5)
        .mount(&server)
        .await;
    server
}

fn numbered_tokens() -> (
    CiReadExchange,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<CiReadPurpose>>>,
) {
    counting_exchange(|call| Ok(token(&format!("ci-read-token-{call}"))))
}

#[tokio::test]
async fn a_refusal_of_one_package_leaves_a_working_token_alone() {
    let server = registry_taking_the_first_two_tokens().await;
    let (exchange, calls, _) = numbered_tokens();
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);
    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap();

    for _ in 0..3 {
        client
            .get_package_metadata(&package("@lpm.dev/acme.missing"))
            .await
            .unwrap_err();
    }
    let omitted = client
        .batch_metadata(&["@lpm.dev/acme.missing".to_owned()])
        .await;

    assert!(omitted.is_ok_and(|metadata| metadata.is_empty()));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_refusal_that_arrives_after_another_renewal_uses_the_renewed_token() {
    let server = registry_taking_the_first_two_tokens().await;
    let (exchange, calls, _) = numbered_tokens();
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);
    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap();
    // The registry stops taking the first token, and a read renews it.
    let renewed = client.recover_package_read_session(
        Some("ci-read-token-0"),
        crate::client::transport::PackageRefusal::Credential,
    );
    assert_eq!(renewed.await.unwrap(), ReadRecovery::Retry);

    let late = client
        .recover_package_read_session(
            Some("ci-read-token-0"),
            crate::client::transport::PackageRefusal::Credential,
        )
        .await
        .unwrap();

    assert_eq!(
        late,
        ReadRecovery::Retry,
        "a refusal of the old token must retry with the new one"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        client
            .current_bearer(AuthPosture::AuthRequired)
            .unwrap()
            .as_deref(),
        Some("ci-read-token-1")
    );
}

/// An exchange that answers `ci-read-token-<n>` on its `n`th call, each
/// valid for half an hour.
fn half_hour_tokens() -> (
    CiReadExchange,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<CiReadPurpose>>>,
) {
    counting_exchange(|call| {
        Ok(CiReadToken {
            token: format!("ci-read-token-{call}"),
            expires_at: Some(std::time::SystemTime::now() + std::time::Duration::from_secs(1800)),
        })
    })
}

fn lapse_held_token(client: &RegistryClient) {
    client.ci_read.as_ref().unwrap().lapse();
}

#[tokio::test]
async fn a_token_nearing_expiry_is_not_sent_and_the_next_refused_read_renews_it() {
    let server = registry_taking_the_first_two_tokens().await;
    let (exchange, calls, _) = half_hour_tokens();
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);
    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap();

    lapse_held_token(&client);
    assert_eq!(
        client.current_bearer(AuthPosture::AuthRequired).unwrap(),
        None
    );
    client
        .refetch_package_metadata(&package(PRIVATE))
        .await
        .unwrap();

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        client
            .current_bearer(AuthPosture::AuthRequired)
            .unwrap()
            .as_deref(),
        Some("ci-read-token-1")
    );
}

#[test]
fn a_client_with_the_ci_credential_is_pooled_apart_from_one_without() {
    let (exchange, _, _) = counting_exchange(|_| Ok(token("ci-read-token")));
    let plain = RegistryClient::new().with_base_url("https://lpm.dev");
    let with_credential = plain
        .clone_with_config()
        .with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    assert_ne!(
        plain.transport_cache_identity(),
        with_credential.transport_cache_identity()
    );
    assert_eq!(
        with_credential.transport_cache_identity(),
        with_credential
            .clone_with_config()
            .transport_cache_identity()
    );
}

#[tokio::test]
async fn a_token_nearing_expiry_is_renewed_even_when_the_client_has_a_session_without_a_login() {
    let _lock = super::auth_env_lock().await;
    let home = tempfile::tempdir().unwrap();
    let _env = super::ScopedAuthEnv::file_backed(home.path());
    let server = registry_taking_the_first_two_tokens().await;
    let (exchange, calls, _) = half_hour_tokens();
    let client = client_for(&server)
        .with_session(Arc::new(lpm_auth::SessionManager::new(server.uri(), None)))
        .with_ci_read_exchange(exchange, CiRefusedReads::Exchange);
    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap();
    lapse_held_token(&client);

    let renewed = client
        .recover_package_read_session(
            Some("ci-read-token-0"),
            crate::client::transport::PackageRefusal::Credential,
        )
        .await
        .unwrap();

    assert_eq!(renewed, ReadRecovery::Retry);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        client
            .current_bearer(AuthPosture::AuthRequired)
            .unwrap()
            .as_deref(),
        Some("ci-read-token-1")
    );
}

#[tokio::test]
async fn a_token_refused_with_a_coded_401_is_renewed_on_the_next_read() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .and(header("authorization", "Bearer ci-read-token-1"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(PRIVATE)))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .and(header("authorization", "Bearer ci-read-token-0"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": "The token's creator no longer has access",
            "code": "ORG_TOKEN_CREATOR_UNAUTHORIZED",
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            serde_json::json!({ "error": "Authentication required", "code": "AUTH_REQUIRED" }),
        ))
        .with_priority(2)
        .mount(&server)
        .await;
    let (exchange, calls, _) = numbered_tokens();
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    let refused = client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap_err();
    assert_eq!(refused.http_status(), Some(401), "{refused:?}");
    let renewed = client.get_package_metadata(&package(PRIVATE)).await;

    assert_eq!(renewed.unwrap().name, PRIVATE);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

fn ndjson_line(name: &str) -> String {
    let line = serde_json::json!({
        "name": name,
        "metadata": serde_json::from_str::<serde_json::Value>(&test_metadata_json(name)).unwrap(),
    });
    format!("{line}\n")
}

#[tokio::test]
async fn an_anonymous_batch_answered_after_another_task_s_exchange_is_asked_again_with_its_token() {
    let server = registry_hiding(&[PRIVATE]).await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(header("authorization", "Bearer ci-read-token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ndjson_line(OTHER_PRIVATE), "application/x-ndjson"),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(300))
                .set_body_raw("", "application/x-ndjson"),
        )
        .with_priority(2)
        .mount(&server)
        .await;
    let (exchange, calls, _) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);

    let (batched, read) = ([OTHER_PRIVATE.to_owned()], package(PRIVATE));
    let (batch, read) = tokio::join!(
        client.batch_metadata(&batched),
        client.get_package_metadata(&read),
    );

    read.unwrap();
    assert_eq!(batch.unwrap()[OTHER_PRIVATE].name, OTHER_PRIVATE);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_batch_sent_with_an_exchanged_token_renews_nothing_when_it_leaves_a_package_out() {
    let server = registry_taking_the_first_two_tokens().await;
    let (exchange, calls, _) = half_hour_tokens();
    let client = client_for(&server).with_ci_read_exchange(exchange, CiRefusedReads::Exchange);
    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap();
    server.reset().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(300))
                .set_body_raw("", "application/x-ndjson"),
        )
        .mount(&server)
        .await;

    let lapse = async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        lapse_held_token(&client);
    };
    let batched = [OTHER_PRIVATE.to_owned()];
    let (omitted, ()) = tokio::join!(client.batch_metadata(&batched), lapse);

    assert!(omitted.unwrap().is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_refusal_of_one_package_with_an_exchanged_token_never_blames_declined_reads() {
    let server = registry_taking_the_first_two_tokens().await;
    let (exchange, _, _) = numbered_tokens();
    let client = client_for(&server).with_ci_read_exchange(exchange, declined());
    assert!(client.obtain_ci_read_token_for_reads().await.unwrap());

    let missing = client
        .get_package_metadata(&package("@lpm.dev/acme.missing"))
        .await
        .unwrap_err();

    assert!(missing.is_not_found(), "{missing:?}");
    assert!(!missing.to_string().contains(KEPT_FOR_PUBLISH), "{missing}");
    assert_eq!(client.ci_read_failure(), None);
}

#[tokio::test]
async fn a_package_a_batch_left_out_that_its_own_read_shows_reports_no_decline() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("", "application/x-ndjson"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(PRIVATE)))
        .mount(&server)
        .await;
    let (exchange, calls, _) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server).with_ci_read_exchange(exchange, declined());

    let batch = client.batch_metadata(&[PRIVATE.to_owned()]).await.unwrap();
    client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap();

    assert!(batch.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(client.ci_read_failure(), None);
}

#[tokio::test]
async fn a_declined_read_never_taints_a_later_refusal_of_one_package() {
    let server = registry_taking_the_first_two_tokens().await;
    let (exchange, _, _) = numbered_tokens();
    let client = client_for(&server).with_ci_read_exchange(exchange, declined());

    let refused = client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap_err();
    assert!(client.obtain_ci_read_token_for_reads().await.unwrap());
    let missing = client
        .get_package_metadata(&package("@lpm.dev/acme.missing"))
        .await
        .unwrap_err();

    assert!(
        matches!(refused, LpmError::CiReadExchangeFailed(ref why) if why == KEPT_FOR_PUBLISH),
        "{refused:?}"
    );
    assert!(missing.is_not_found(), "{missing:?}");
    assert!(!missing.to_string().contains(KEPT_FOR_PUBLISH), "{missing}");
    assert_eq!(
        client.ci_read_failure().as_deref(),
        Some(KEPT_FOR_PUBLISH),
        "the read the command couldn't get past is reported, whatever came after"
    );
}

#[tokio::test]
async fn a_declined_read_takes_the_token_an_up_front_exchange_is_getting() {
    let server = registry_hiding(&[PRIVATE]).await;
    let (exchange, calls, _) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server).with_ci_read_exchange(exchange, declined());
    let clone = client.clone_with_config();
    let private = package(PRIVATE);

    let (upfront, read) = tokio::join!(
        client.obtain_ci_read_token_for_reads(),
        clone.get_package_metadata(&private),
    );

    assert!(upfront.unwrap());
    assert_eq!(read.unwrap().name, PRIVATE);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(client.ci_read_failure(), None);
}

#[tokio::test]
async fn a_404_without_a_credential_never_blames_declined_reads() {
    let server = MockServer::start().await;
    let (exchange, _, _) = counting_exchange(|_| Ok(token("ci-read-token")));
    let client = client_for(&server).with_ci_read_exchange(exchange, declined());

    let missing = client
        .get_package_metadata(&package("@lpm.dev/acme.typo"))
        .await
        .unwrap_err();

    assert!(!missing.to_string().contains(KEPT_FOR_PUBLISH), "{missing}");
    assert_eq!(client.ci_read_failure(), None);
}

#[tokio::test]
async fn a_token_from_an_up_front_exchange_that_may_not_renew_says_it_was_spent() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            serde_json::json!({ "error": "Authentication required", "code": "AUTH_REQUIRED" }),
        ))
        .mount(&server)
        .await;
    let (exchange, calls, _) = numbered_tokens();
    let client = client_for(&server).with_ci_read_exchange(exchange, declined());
    assert!(client.obtain_ci_read_token_for_reads().await.unwrap());

    let refused = client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap_err();

    assert!(
        matches!(refused, LpmError::CiReadExchangeFailed(ref why) if why == SPENT_UP_FRONT),
        "{refused:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_lapsed_up_front_token_that_may_not_renew_says_it_was_spent() {
    let server = registry_hiding(&[PRIVATE]).await;
    let (exchange, calls, _) = counting_exchange(|_| {
        Ok(CiReadToken {
            token: "ci-read-token".into(),
            expires_at: Some(std::time::SystemTime::now() + std::time::Duration::from_secs(1800)),
        })
    });
    let client = client_for(&server).with_ci_read_exchange(exchange, declined());
    assert!(client.obtain_ci_read_token_for_reads().await.unwrap());
    lapse_held_token(&client);

    let refused = client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap_err();

    assert!(
        matches!(refused, LpmError::CiReadExchangeFailed(ref why) if why == SPENT_UP_FRONT),
        "{refused:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_failed_exchange_outranks_a_decline_in_what_a_refused_read_reports() {
    let server = registry_hiding(&[PRIVATE]).await;
    let (exchange, _, _) = counting_exchange(|_| Err("OIDC_ACCOUNT_NOT_LINKED: link GitLab"));
    let client = client_for(&server).with_ci_read_exchange(exchange, declined());
    client.obtain_ci_read_token_for_reads().await.unwrap_err();

    let refused = client
        .get_package_metadata(&package(PRIVATE))
        .await
        .unwrap_err();

    assert!(
        matches!(refused, LpmError::CiReadExchangeFailed(ref why) if why.contains("OIDC_ACCOUNT_NOT_LINKED")),
        "{refused:?}"
    );
    assert!(
        client
            .ci_read_failure()
            .is_some_and(|why| why.contains("OIDC_ACCOUNT_NOT_LINKED"))
    );
}
