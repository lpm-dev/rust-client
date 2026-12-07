use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PRIVATE: &str = "@lpm.dev/acme.secret";

/// An exchange that counts its calls and answers `answer`.
fn counting_exchange(
    answer: Result<&'static str, &'static str>,
) -> (CiReadExchange, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let exchange: CiReadExchange = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            answer
                .map(ToOwned::to_owned)
                .map_err(|reason| LpmError::Registry(reason.to_owned()))
        })
    });
    (exchange, calls)
}

/// A registry that shows `PRIVATE` only to the bearer `ci-read-token`.
async fn registry_hiding_the_package() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .and(header("authorization", "Bearer ci-read-token"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(PRIVATE)))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{PRIVATE}")))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(serde_json::json!({ "error": "Not found" })),
        )
        .with_priority(2)
        .mount(&server)
        .await;
    server
}

fn client_for(server: &MockServer) -> RegistryClient {
    RegistryClient::new().with_base_url(server.uri())
}

#[tokio::test]
async fn a_private_package_refused_without_a_credential_is_read_with_one_exchanged_token() {
    let server = registry_hiding_the_package().await;
    let (exchange, calls) = counting_exchange(Ok("ci-read-token"));
    let client = client_for(&server).with_ci_read_exchange(exchange);
    let name = PackageName::parse(PRIVATE).unwrap();

    let clone = client.clone_with_config();
    let (first, second) = tokio::join!(
        client.get_package_metadata(&name),
        clone.get_package_metadata(&name),
    );

    assert_eq!(first.unwrap().name, PRIVATE);
    assert_eq!(second.unwrap().name, PRIVATE);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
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
    let (exchange, calls) = counting_exchange(Ok("ci-read-token"));
    let client = client_for(&server).with_ci_read_exchange(exchange);

    client
        .get_package_metadata(&PackageName::parse("@lpm.dev/acme.public").unwrap())
        .await
        .unwrap();

    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_failed_exchange_leaves_the_refusal_as_it_was_and_is_not_tried_again() {
    let server = registry_hiding_the_package().await;
    let (exchange, calls) = counting_exchange(Err("no read policy"));
    let client = client_for(&server).with_ci_read_exchange(exchange);
    let name = PackageName::parse(PRIVATE).unwrap();

    for _ in 0..2 {
        let error = client.get_package_metadata(&name).await.unwrap_err();
        assert!(error.is_not_found(), "{error:?}");
    }

    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_credential_the_registry_refuses_is_never_swapped_for_an_exchanged_one() {
    let server = registry_hiding_the_package().await;
    let (exchange, calls) = counting_exchange(Ok("ci-read-token"));
    let client = client_for(&server)
        .with_token("user-token")
        .with_ci_read_exchange(exchange);

    let error = client
        .get_package_metadata(&PackageName::parse(PRIVATE).unwrap())
        .await
        .unwrap_err();

    assert!(error.is_not_found(), "{error:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_exchanged_token_goes_only_to_the_registry_it_came_from() {
    let server = registry_hiding_the_package().await;
    let (exchange, _) = counting_exchange(Ok("ci-read-token"));
    let client = client_for(&server).with_ci_read_exchange(exchange);
    client
        .get_package_metadata(&PackageName::parse(PRIVATE).unwrap())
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
