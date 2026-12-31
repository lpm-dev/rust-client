use super::tests::{history, preferred_test_client};
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Longer than any test deadline, so a request that waits for it fails the deadline.
const STALLED: Duration = Duration::from_secs(30);
const DEADLINE: Duration = Duration::from_secs(10);

async fn within_deadline<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("resolution waited for a stalled response")
}

/// Serve history only after the returned gate opens, so a latest document
/// answers the race deterministically.
async fn mount_gated_history(server: &MockServer, body: &serde_json::Value) -> Arc<AtomicBool> {
    let stalled = Arc::new(AtomicBool::new(true));
    let gate = Arc::clone(&stalled);
    let body = body.clone();
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(move |_: &wiremock::Request| {
            let response = ResponseTemplate::new(200).set_body_json(&body);
            if gate.load(Ordering::SeqCst) {
                response.set_delay(STALLED)
            } else {
                response
            }
        })
        .mount(server)
        .await;
    stalled
}

/// Serve history after the latest document, so a rejected latest document is
/// observed before history answers.
async fn mount_trailing_history(server: &MockServer, body: &serde_json::Value) {
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(body)
                .set_delay(Duration::from_millis(100)),
        )
        .mount(server)
        .await;
}

/// Count `(latest, history)` requests; raced requests can arrive in either order.
async fn request_counts(server: &MockServer) -> (usize, usize) {
    let paths = request_paths(server).await;
    let latest = paths.iter().filter(|path| *path == "/pkg/latest").count();
    let history = paths.iter().filter(|path| *path == "/pkg").count();
    assert_eq!(latest + history, paths.len(), "{paths:?}");
    (latest, history)
}

fn downloadable_history(server: &MockServer) -> serde_json::Value {
    let mut body = history();
    for version in ["1.0.0", "2.0.0"] {
        body["versions"][version]["dist"] = serde_json::json!({
            "tarball": format!("{}/pkg/-/pkg-{version}.tgz", server.uri()),
            "integrity": format!("sha512-{}==", "A".repeat(86))
        });
    }
    body
}

async fn mount_history(server: &MockServer, body: &serde_json::Value) {
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

async fn request_paths(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| request.url.path().to_owned())
        .collect()
}

#[tokio::test]
async fn resolver_preference_answers_from_latest_without_waiting_for_history() {
    let server = MockServer::start().await;
    let mut body = history();
    let latest = &mut body["versions"]["2.0.0"];
    latest["dist"] = serde_json::json!({
        "tarball": format!("{}/pkg/-/pkg-2.0.0.tgz", server.uri()),
        "integrity": format!("sha512-{}==", "A".repeat(86))
    });
    latest["dependencies"] = serde_json::json!({"child": "^1.0.0"});
    latest["optionalDependencies"] = serde_json::json!({"optional": "^1.0.0"});
    latest["peerDependencies"] = serde_json::json!({"peer": "^1.0.0"});
    latest["engines"] = serde_json::json!({"node": ">=20"});
    latest["os"] = serde_json::json!(["linux"]);
    latest["cpu"] = serde_json::json!(["x64"]);
    latest["libc"] = serde_json::json!(["musl"]);
    latest["scripts"] = serde_json::json!({"install": "node install.js"});
    let expected: VersionMetadata = serde_json::from_value(latest.clone()).unwrap();
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .and(header("Accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(latest.clone()))
        .mount(&server)
        .await;
    mount_gated_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let (selected, complete) = within_deadline(
        client.get_npm_preferred_metadata_for_resolution_with_timings("pkg", |v| v == "2.0.0"),
    )
    .await
    .unwrap();
    assert!(!complete);
    assert_eq!(selected.metadata.versions.len(), 1);
    assert_eq!(
        serde_json::to_value(&selected.metadata.versions["2.0.0"]).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
    let (latest, history) = request_counts(&server).await;
    assert_eq!(latest, 1);
    assert!(history <= 1);
}

#[tokio::test]
async fn invalid_latest_documents_fall_back_to_history() {
    for case in [
        "missing",
        "name",
        "version",
        "tarball",
        "integrity",
        "invalid-integrity-with-shasum",
        "empty-integrity-with-shasum",
        "malformed",
        "oversized",
    ] {
        let server = MockServer::start().await;
        let body = downloadable_history(&server);
        let mut latest = body["versions"]["2.0.0"].clone();
        match case {
            "name" => latest["name"] = serde_json::json!("wrong-package"),
            "version" => latest["version"] = serde_json::json!("invalid"),
            "tarball" => latest["dist"]["tarball"] = serde_json::Value::Null,
            "integrity" => latest["dist"]["integrity"] = serde_json::Value::Null,
            "invalid-integrity-with-shasum" => {
                latest["dist"]["integrity"] = serde_json::json!("malformed");
                latest["dist"]["shasum"] = serde_json::json!("a".repeat(40));
            }
            "empty-integrity-with-shasum" => {
                latest["dist"]["integrity"] = serde_json::json!("");
                latest["dist"]["shasum"] = serde_json::json!("a".repeat(40));
            }
            _ => {}
        }
        let response = match case {
            "missing" => ResponseTemplate::new(404),
            "malformed" => ResponseTemplate::new(200).set_body_raw("{", "application/json"),
            "oversized" => {
                ResponseTemplate::new(200)
                    .set_body_bytes(vec![b' '; MAX_VERSION_METADATA_BYTES + 1])
            }
            _ => ResponseTemplate::new(200).set_body_json(latest),
        };
        Mock::given(method("GET"))
            .and(path("/pkg/latest"))
            .respond_with(response)
            .mount(&server)
            .await;
        mount_trailing_history(&server, &body).await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        let (result, _) = client
            .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true)
            .await
            .unwrap();
        assert!(result.metadata.versions.contains_key("2.0.0"), "{case}");
        assert_eq!(request_counts(&server).await, (1, 1), "{case}");
    }
}

#[tokio::test]
async fn latest_outside_the_range_falls_back_to_complete_history() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body["versions"]["2.0.0"]))
        .mount(&server)
        .await;
    mount_trailing_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let (result, complete) = client
        .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |v| v == "1.0.0")
        .await
        .unwrap();
    assert!(complete);
    assert!(result.metadata.versions.contains_key("1.0.0"));
    assert_eq!(request_counts(&server).await, (1, 1));
}

#[tokio::test]
async fn fresh_history_caches_precede_latest_documents() {
    for complete in [false, true] {
        let server = MockServer::start().await;
        let body = downloadable_history(&server);
        mount_history(&server, &body).await;
        Mock::given(method("GET"))
            .and(path("/pkg/latest"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        if complete {
            client.get_npm_metadata_direct("pkg").await.unwrap();
        } else {
            client
                .get_npm_preferred_metadata_direct_with_timings("pkg", |_| true)
                .await
                .unwrap();
        }
        let (result, versions_complete) = client
            .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true)
            .await
            .unwrap();
        assert!(result.timings.cache_hit);
        assert_eq!(versions_complete, complete);
        assert_eq!(request_paths(&server).await, ["/pkg"]);
    }
}

#[tokio::test]
async fn latest_cache_does_not_satisfy_complete_history_consumers() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body["versions"]["2.0.0"]))
        .mount(&server)
        .await;
    let history_stalled = mount_gated_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let (selected, complete) = within_deadline(
        client.get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true),
    )
    .await
    .unwrap();
    assert!(!complete);
    assert_eq!(selected.metadata.versions.len(), 1);
    history_stalled.store(false, Ordering::SeqCst);
    let full = client.get_npm_metadata_direct("pkg").await.unwrap();
    assert_eq!(full.versions.len(), 2);
    let (latest, history) = request_counts(&server).await;
    assert_eq!(latest, 1);
    assert!((1..=2).contains(&history));
}

#[tokio::test]
async fn concurrent_latest_requests_share_one_document() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&body["versions"]["2.0.0"])
                .set_delay(std::time::Duration::from_millis(25))
                .insert_header("Cache-Control", "max-age=300"),
        )
        .mount(&server)
        .await;
    mount_gated_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let (first, second) = within_deadline(async {
        tokio::join!(
            client.get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true),
            client.get_npm_preferred_metadata_for_resolution_with_timings("pkg", |v| v == "2.0.0")
        )
    })
    .await;
    assert!(!first.unwrap().1);
    assert!(!second.unwrap().1);
    // A caller queued behind the shared history flight can start a history
    // request before it reads the shared latest document; it abandons that transfer.
    let (latest, history) = request_counts(&server).await;
    assert_eq!(latest, 1);
    assert!(history <= 2);
}

#[tokio::test]
async fn package_cache_invalidation_refetches_the_latest_document() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&body["versions"]["2.0.0"])
                .insert_header("Cache-Control", "max-age=300"),
        )
        .mount(&server)
        .await;
    mount_gated_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    for invalidate in [false, false, true] {
        if invalidate {
            client.invalidate_metadata_cache("pkg");
        }
        let (result, complete) = within_deadline(
            client.get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true),
        )
        .await
        .unwrap();
        assert!(!complete);
        assert!(result.metadata.versions.contains_key("2.0.0"));
    }
    let (latest, history) = request_counts(&server).await;
    assert_eq!(latest, 2);
    assert!(history <= 2);
}

#[tokio::test]
async fn latest_no_store_responses_are_not_reused() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&body["versions"]["2.0.0"])
                .insert_header("Cache-Control", "no-store"),
        )
        .mount(&server)
        .await;
    mount_gated_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    for _ in 0..2 {
        let (result, _) = within_deadline(
            client.get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true),
        )
        .await
        .unwrap();
        assert!(!result.timings.cache_hit);
    }
    let (latest, history) = request_counts(&server).await;
    assert_eq!(latest, 2);
    assert!(history <= 2);
}

#[tokio::test]
async fn latest_failed_parse_bytes_are_counted_when_history_recovers() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    let malformed = format!("{{{}", " ".repeat(1024));
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(malformed.clone(), "application/json"),
        )
        .mount(&server)
        .await;
    mount_trailing_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let (result, _) = client
        .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true)
        .await
        .unwrap();
    assert_eq!(
        result.timings.body_bytes as usize,
        malformed.len() + serde_json::to_vec(&body).unwrap().len()
    );
    assert_eq!(request_counts(&server).await, (1, 1));
}

#[tokio::test]
#[expect(
    clippy::await_holding_lock,
    reason = "The fault injection deliberately blocks only background disk publication."
)]
async fn latest_document_is_reused_while_disk_publication_is_pending() {
    use crate::client::state::MetadataCacheMutation;
    use std::sync::Arc;
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&body["versions"]["2.0.0"])
                .insert_header("Cache-Control", "max-age=300"),
        )
        .mount(&server)
        .await;
    mount_gated_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path())
        .await
        .with_synchronous_cache_writes(false);
    let key = client.npm_latest_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
    let mutation = Arc::new(MetadataCacheMutation::new());
    client
        .metadata_cache_mutations
        .lock()
        .unwrap()
        .insert(client.cache_path(&key).unwrap(), Arc::downgrade(&mutation));
    let publication = mutation.operation.lock().unwrap();
    for _ in 0..2 {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            client.get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.0.metadata.versions.contains_key("2.0.0"));
    }
    drop(publication);
    let (latest, history) = request_counts(&server).await;
    assert_eq!(latest, 1);
    assert!(history <= 1);
}

#[tokio::test]
async fn latest_response_started_before_invalidation_cannot_repopulate_the_cache() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for version_only in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let latest = serde_json::json!({
            "name":"pkg", "version":"2.0.0", "dist": {
                "tarball":format!("{origin}/pkg.tgz"),
                "integrity":format!("sha512-{}==", "A".repeat(86))
            }
        });
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let serving = tokio::spawn(async move {
            // Raced history requests stay unanswered until the client abandons them.
            let mut stalled_history = Vec::new();
            let mut connection = loop {
                let (mut connection, _) = listener.accept().await.unwrap();
                let mut request = Vec::with_capacity(1024);
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    assert!(request.len() < 16 * 1024);
                    if connection.read_buf(&mut request).await.unwrap() == 0 {
                        break;
                    }
                }
                if request.starts_with(b"GET /pkg/latest ") {
                    break connection;
                }
                assert!(request.is_empty() || request.starts_with(b"GET /pkg "));
                stalled_history.push(connection);
            };
            started.send(()).unwrap();
            if released.await.is_err() {
                return;
            }
            let body = serde_json::to_vec(&latest).unwrap();
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: max-age=300\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            connection.write_all(headers.as_bytes()).await.unwrap();
            connection.write_all(&body).await.unwrap();
        });
        let cache = tempfile::tempdir().unwrap();
        let client = std::sync::Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(origin)
                .with_cache_dir(Some(cache.path().to_owned()))
                .with_synchronous_cache_writes(true),
        );
        let fetching = std::sync::Arc::clone(&client);
        let task = tokio::spawn(async move {
            fetching
                .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |_| true)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), observed)
            .await
            .unwrap()
            .unwrap();
        if version_only {
            client.invalidate_npm_version_metadata_cache("pkg", "2.0.0");
        } else {
            client.invalidate_metadata_cache("pkg");
        }
        release.send(()).unwrap();
        task.await.unwrap().unwrap();
        serving.await.unwrap();
        assert!(
            client
                .history_cache
                .lookup(&client.npm_latest_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS))
                .1
                .is_none()
        );
        assert!(
            !client
                .cache_path(
                    &client.npm_latest_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS)
                )
                .unwrap()
                .exists()
        );
    }
}

#[tokio::test]
async fn latest_revalidation_keeps_full_manifest_fields_and_updated_freshness() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let server = MockServer::start().await;
    let mut body = downloadable_history(&server)["versions"]["2.0.0"].clone();
    body["devDependencies"] = serde_json::json!({"compiler":"^1.0.0"});
    body["os"] = serde_json::json!(["linux"]);
    body["cpu"] = serde_json::json!(["arm64"]);
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(move |request: &wiremock::Request| {
            if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200)
                    .set_body_json(&body)
                    .insert_header("Cache-Control", "no-cache")
                    .insert_header("ETag", "\"first\"")
            } else {
                assert_eq!(request.headers.get("if-none-match").unwrap(), "\"first\"");
                ResponseTemplate::new(304)
                    .insert_header("Cache-Control", "max-age=300")
                    .insert_header("ETag", "\"second\"")
            }
        })
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    client
        .get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |_| true,
        )
        .await
        .unwrap();
    let second = client
        .get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |_| true,
        )
        .await
        .unwrap();
    assert!(second.fetched.timings.not_modified);
    assert!(second.platform_metadata_complete);
    assert!(!second.versions_complete);
    let third = client
        .get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |_| true,
        )
        .await
        .unwrap();
    assert!(third.fetched.timings.cache_hit);
    let manifest = &third.fetched.metadata.versions["2.0.0"];
    assert_eq!(manifest.dev_dependencies["compiler"], "^1.0.0");
    assert_eq!(manifest.os, ["linux"]);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unusable_latest_revalidation_refetches_without_a_validator() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    for corrupt in [false, true] {
        let server = MockServer::start().await;
        let body = downloadable_history(&server)["versions"]["2.0.0"].clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        Mock::given(method("GET"))
            .and(path("/pkg/latest"))
            .respond_with(move |request: &wiremock::Request| {
                if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(304)
                } else {
                    assert!(!request.headers.contains_key("if-none-match"));
                    ResponseTemplate::new(200).set_body_json(&body)
                }
            })
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        if corrupt {
            let mut invalid: VersionMetadata =
                serde_json::from_value(downloadable_history(&server)["versions"]["2.0.0"].clone())
                    .unwrap();
            invalid.name = "other-package".into();
            client.write_metadata_cache_with_directive(
                &client.npm_latest_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS),
                &invalid,
                Some("\"old\""),
                MetadataCacheDirective::Store {
                    fresh_for: std::time::Duration::ZERO,
                },
            );
        }
        let result = client
            .get_npm_preferred_resolution_metadata_with_timings(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                |_| true,
            )
            .await
            .unwrap();
        assert!(!result.fetched.timings.not_modified);
        assert!(result.fetched.metadata.versions.contains_key("2.0.0"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn latest_cache_is_isolated_between_registry_origins() {
    let cache = tempfile::tempdir().unwrap();
    let servers = [MockServer::start().await, MockServer::start().await];
    for (server, version) in servers.iter().zip(["1.0.0", "2.0.0"]) {
        let body = downloadable_history(server);
        Mock::given(method("GET"))
            .and(path("/pkg/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&body["versions"][version]))
            .mount(server)
            .await;
        mount_gated_history(server, &body).await;
        let client = preferred_test_client(server, cache.path()).await;
        let result = within_deadline(client.get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |_| true,
        ))
        .await
        .unwrap();
        assert!(!result.fetched.timings.cache_hit);
        assert!(result.fetched.metadata.versions.contains_key(version));
        let (latest, history) = request_counts(server).await;
        assert_eq!(latest, 1);
        assert!(history <= 1);
    }
}

#[tokio::test]
async fn latest_command_reuse_does_not_require_a_disk_cache() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body["versions"]["2.0.0"]))
        .mount(&server)
        .await;
    mount_gated_history(&server, &body).await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);
    for expected_hit in [false, true] {
        let result = within_deadline(client.get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |_| true,
        ))
        .await
        .unwrap();
        assert_eq!(result.fetched.timings.cache_hit, expected_hit);
    }
    let (latest, history) = request_counts(&server).await;
    assert_eq!(latest, 1);
    assert!(history <= 1);
}

#[tokio::test]
async fn different_ranges_share_latest_then_fall_back_to_history() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body["versions"]["2.0.0"]))
        .mount(&server)
        .await;
    mount_trailing_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let (latest, older) = tokio::join!(
        client.get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |v| v == "2.0.0"
        ),
        client.get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |v| v == "1.0.0"
        ),
    );
    let latest = latest.unwrap();
    assert!(!latest.versions_complete);
    assert!(latest.fetched.metadata.versions.contains_key("2.0.0"));
    let older = older.unwrap();
    assert!(older.versions_complete);
    assert!(older.fetched.metadata.versions.contains_key("1.0.0"));
    let (latest_requests, history_requests) = request_counts(&server).await;
    assert_eq!(latest_requests, 1);
    assert!((1..=2).contains(&history_requests));
}

#[tokio::test]
async fn latest_without_integrity_accepts_a_valid_shasum() {
    let server = MockServer::start().await;
    let history = downloadable_history(&server);
    let mut body = history["versions"]["2.0.0"].clone();
    body["dist"].as_object_mut().unwrap().remove("integrity");
    body["dist"]["shasum"] = serde_json::json!("a".repeat(40));
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;
    mount_gated_history(&server, &history).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let result = within_deadline(client.get_npm_preferred_resolution_metadata_with_timings(
        "pkg",
        PublicNpmAccess::ANONYMOUS,
        |_| true,
    ))
    .await
    .unwrap();
    assert!(result.platform_metadata_complete);
    let (latest, history) = request_counts(&server).await;
    assert_eq!(latest, 1);
    assert!(history <= 1);
}

#[tokio::test]
async fn a_fresh_complete_history_precedes_an_older_latest_memory_entry() {
    let server = MockServer::start().await;
    let mut body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body["versions"]["2.0.0"]))
        .mount(&server)
        .await;
    body["dist-tags"]["latest"] = serde_json::json!("1.0.0");
    let history_stalled = mount_gated_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let first = within_deadline(client.get_npm_preferred_resolution_metadata_with_timings(
        "pkg",
        PublicNpmAccess::ANONYMOUS,
        |_| true,
    ))
    .await
    .unwrap();
    assert!(!first.versions_complete);
    history_stalled.store(false, Ordering::SeqCst);
    client.get_npm_metadata_direct("pkg").await.unwrap();
    let result = client
        .get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |_| true,
        )
        .await
        .unwrap();
    assert!(result.versions_complete);
    assert_eq!(result.fetched.metadata.dist_tags["latest"], "1.0.0");
    let (latest, history) = request_counts(&server).await;
    assert_eq!(latest, 1);
    assert!((1..=2).contains(&history));
}

#[tokio::test]
async fn latest_zero_freshness_is_not_reused_in_memory() {
    for policy in ["no-cache", "max-age=0"] {
        let server = MockServer::start().await;
        let body = downloadable_history(&server);
        Mock::given(method("GET"))
            .and(path("/pkg/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(&body["versions"]["2.0.0"])
                    .insert_header("Cache-Control", policy),
            )
            .mount(&server)
            .await;
        mount_gated_history(&server, &body).await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        for _ in 0..2 {
            let result =
                within_deadline(client.get_npm_preferred_resolution_metadata_with_timings(
                    "pkg",
                    PublicNpmAccess::ANONYMOUS,
                    |_| true,
                ))
                .await
                .unwrap();
            assert!(!result.fetched.timings.cache_hit);
        }
        let (latest, history) = request_counts(&server).await;
        assert_eq!(latest, 2, "{policy}");
        assert!(history <= 2, "{policy}");
    }
}

#[tokio::test]
async fn latest_revalidation_does_not_override_uncacheable_directives() {
    for policy in ["no-store", "no-cache", "max-age=0"] {
        let server = MockServer::start().await;
        let body = downloadable_history(&server)["versions"]["2.0.0"].clone();
        Mock::given(method("GET"))
            .and(path("/pkg/latest"))
            .respond_with(ResponseTemplate::new(304).insert_header("Cache-Control", policy))
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        let key = client.npm_latest_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
        let manifest: VersionMetadata = serde_json::from_value(body).unwrap();
        client.write_metadata_cache_with_directive(
            &key,
            &manifest,
            Some("\"first\""),
            MetadataCacheDirective::Store {
                fresh_for: Duration::ZERO,
            },
        );
        let result = client
            .get_npm_preferred_resolution_metadata_with_timings(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                |_| true,
            )
            .await
            .unwrap();
        assert!(result.fetched.timings.not_modified);
        assert!(client.history_cache.lookup(&key).1.is_none());
        assert!(
            client
                .read_metadata_cache_entry_as_async::<VersionMetadata>(&key)
                .await
                .is_none()
        );
        if policy == "no-store" {
            assert!(!client.cache_path(&key).unwrap().exists());
        }
    }
}

#[tokio::test]
async fn small_latest_documents_fit_the_remaining_history_budget_without_http_buffer_slack() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let fixture_server = MockServer::start().await;
    let body =
        serde_json::to_vec(&downloadable_history(&fixture_server)["versions"]["2.0.0"]).unwrap();
    assert!(body.len() < 16 * 1024);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&requests);
    let server = tokio::spawn(async move {
        // Raced history requests stay unanswered until the client abandons them.
        let mut stalled_history = Vec::new();
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut request_line = String::new();
            let mut line = String::new();
            loop {
                line.clear();
                if socket.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if request_line.is_empty() {
                    request_line.clone_from(&line);
                }
            }
            if !request_line.starts_with("GET /pkg/latest ") {
                stalled_history.push(socket);
                continue;
            }
            seen.fetch_add(1, Ordering::SeqCst);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nCache-Control: public, max-age=300\r\nConnection: close\r\n\r\n{:x}\r\n",
                body.len()
            );
            socket
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
            socket.get_mut().write_all(&body).await.unwrap();
            socket.get_mut().write_all(b"\r\n0\r\n\r\n").await.unwrap();
            socket.get_mut().shutdown().await.unwrap();
        }
    });
    let client = RegistryClient::new()
        .with_npm_registry_url(format!("http://{address}"))
        .with_cache_dir(None);
    let mut held: Vec<_> = (0..15)
        .map(|_| client.history_cache.retain(vec![0; 512 * 1024]).unwrap())
        .collect();
    held.push(client.history_cache.retain(vec![0; 496 * 1024]).unwrap());
    for _ in 0..2 {
        let result = client
            .get_npm_preferred_resolution_metadata_with_timings(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                |_| true,
            )
            .await
            .unwrap();
        assert!(result.fetched.metadata.versions.contains_key("2.0.0"));
    }
    server.abort();
    let _ = server.await;
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    drop(held);
}

#[tokio::test]
async fn latest_retention_limits_allow_safe_refetch_without_disk_caching() {
    for exhaust_budget in [false, true] {
        let server = MockServer::start().await;
        let mut body = downloadable_history(&server)["versions"]["2.0.0"].clone();
        if !exhaust_budget {
            body["description"] = serde_json::json!("x".repeat(512 * 1024));
        }
        Mock::given(method("GET"))
            .and(path("/pkg/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        mount_gated_history(&server, &downloadable_history(&server)).await;
        let client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None);
        let _held: Vec<_> = if exhaust_budget {
            (0..16)
                .map(|_| client.history_cache.retain(vec![0; 512 * 1024]).unwrap())
                .collect()
        } else {
            Vec::new()
        };
        for _ in 0..2 {
            let result =
                within_deadline(client.get_npm_preferred_resolution_metadata_with_timings(
                    "pkg",
                    PublicNpmAccess::ANONYMOUS,
                    |_| true,
                ))
                .await
                .unwrap();
            assert!(result.fetched.metadata.versions.contains_key("2.0.0"));
            assert!(
                client
                    .history_cache
                    .lookup(
                        &client.npm_latest_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS)
                    )
                    .1
                    .is_none()
            );
        }
        let (latest, history) = request_counts(&server).await;
        assert_eq!(latest, 2, "{exhaust_budget}");
        assert!(history <= 2, "{exhaust_budget}");
    }
}

#[tokio::test]
async fn invalidated_latest_revalidation_cannot_modify_newer_cache_data() {
    for policy in ["max-age=300", "no-store"] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/pkg/latest"))
            .respond_with(ResponseTemplate::new(304).insert_header("Cache-Control", policy))
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = preferred_test_client(&server, cache.path()).await;
        let key = client.npm_latest_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
        let generation = client.history_cache.lookup(&key).0;
        client.invalidate_metadata_cache("pkg");
        let manifest: VersionMetadata =
            serde_json::from_value(downloadable_history(&server)["versions"]["2.0.0"].clone())
                .unwrap();
        client.write_metadata_cache_with_directive(
            &key,
            &manifest,
            Some("\"same\""),
            MetadataCacheDirective::Store {
                fresh_for: Duration::ZERO,
            },
        );
        let path = client.cache_path(&key).unwrap();
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        let validator = client.read_cache_validator(&key);
        let response = reqwest::get(format!("{}/pkg/latest", server.uri()))
            .await
            .unwrap();
        let cached = client
            .cached_metadata_after_304_at_generation::<VersionMetadata, _>(
                &key,
                &response,
                validator.as_ref(),
                |manifest| manifest.name == "pkg" && manifest.version == "2.0.0",
                Some(generation),
            )
            .await
            .unwrap();
        assert!(cached.remaining_freshness.is_zero());
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before
        );
        assert_eq!(cached.value.version, "2.0.0");
    }
}

#[tokio::test]
async fn latest_miss_continues_with_history_already_in_flight() {
    let transfer = Duration::from_millis(400);
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&body["versions"]["2.0.0"])
                .set_delay(transfer),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&body)
                .set_delay(transfer),
        )
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let started = std::time::Instant::now();
    let result = client
        .get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |v| v == "1.0.0",
        )
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert!(result.versions_complete);
    assert!(result.fetched.metadata.versions.contains_key("1.0.0"));
    // Sequential documents would need two full transfers.
    assert!(elapsed < transfer * 7 / 4, "{elapsed:?}");
    assert!(
        result.fetched.timings.http_ms < (transfer * 7 / 4).as_millis(),
        "overlapping transfers must not be reported as consecutive"
    );
    assert_eq!(request_counts(&server).await, (1, 1));
}

#[tokio::test]
async fn history_answers_without_waiting_for_a_stalled_latest_document() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&body["versions"]["2.0.0"])
                .set_delay(STALLED),
        )
        .mount(&server)
        .await;
    mount_history(&server, &body).await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    for (accepts_latest, versions_complete) in [(false, true), (true, false)] {
        client.invalidate_metadata_cache("pkg");
        let result = within_deadline(client.get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            move |v| v == "1.0.0" || (accepts_latest && v == "2.0.0"),
        ))
        .await
        .unwrap();
        assert_eq!(result.versions_complete, versions_complete);
        assert!(!result.platform_metadata_complete);
    }
}

#[tokio::test]
async fn latest_document_answers_when_history_fails_first() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&body["versions"]["2.0.0"])
                .set_delay(Duration::from_millis(100)),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let result = client
        .get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |_| true,
        )
        .await
        .unwrap();
    assert!(result.platform_metadata_complete);
    assert!(!result.versions_complete);
    assert!(result.fetched.metadata.versions.contains_key("2.0.0"));
    assert_eq!(request_counts(&server).await, (1, 1));
}

#[tokio::test]
async fn history_failure_is_reported_when_latest_is_outside_the_range() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&body["versions"]["2.0.0"])
                .set_delay(Duration::from_millis(100)),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let error = client
        .get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |v| v == "1.0.0",
        )
        .await
        .unwrap_err();
    let expected = client
        .get_npm_preferred_metadata_direct_with_timings("pkg", |v| v == "1.0.0")
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), expected.to_string());
}

#[tokio::test]
async fn a_stale_complete_history_is_revalidated_with_its_etag() {
    let server = MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let initial = Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(history())
                .insert_header("Cache-Control", "max-age=300")
                .insert_header("ETag", "\"complete\""),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let (_, complete) = client
        .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |version| version == "1.0.0")
        .await
        .unwrap();
    assert!(complete);
    drop(initial);
    let key = client.npm_direct_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
    std::fs::set_times(
        client.cache_path(&key).unwrap(),
        std::fs::FileTimes::new()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
    )
    .unwrap();
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .and(header("If-None-Match", "\"complete\""))
        .respond_with(
            ResponseTemplate::new(304)
                .insert_header("Cache-Control", "max-age=300")
                .insert_header("ETag", "\"complete\""),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (revalidated, complete) = client
        .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |version| version == "1.0.0")
        .await
        .unwrap();

    assert!(complete);
    assert!(revalidated.timings.not_modified);
    assert_eq!(revalidated.timings.body_bytes, 0);
    assert_eq!(revalidated.metadata.versions.len(), 2);
    let (fresh, _) = client
        .get_npm_preferred_metadata_for_resolution_with_timings("pkg", |version| version == "1.0.0")
        .await
        .unwrap();
    assert!(fresh.timings.cache_hit);
    server.verify().await;
}

#[tokio::test]
async fn stale_latest_with_etag_revalidates_before_fetching_packument() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server)["versions"]["2.0.0"].clone();
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let key = client.npm_latest_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
    let manifest: VersionMetadata = serde_json::from_value(body).unwrap();
    client.write_metadata_cache_with_directive(
        &key,
        &manifest,
        Some("\"latest-etag\""),
        MetadataCacheDirective::Store {
            fresh_for: Duration::from_secs(300),
        },
    );
    std::fs::set_times(
        client.cache_path(&key).unwrap(),
        std::fs::FileTimes::new()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
    )
    .unwrap();

    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .and(header("If-None-Match", "\"latest-etag\""))
        .respond_with(
            ResponseTemplate::new(304)
                .insert_header("Cache-Control", "max-age=300")
                .insert_header("ETag", "\"latest-etag\""),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(downloadable_history(&server)))
        .expect(0)
        .mount(&server)
        .await;

    let result = client
        .get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |version| version == "2.0.0",
        )
        .await
        .unwrap();
    assert!(result.fetched.timings.not_modified);
    assert_eq!(result.fetched.timings.body_bytes, 0);
    assert_eq!(result.fetched.metadata.dist_tags["latest"], "2.0.0");
    server.verify().await;
}

/// Cache `version`'s latest document for `pkg` without a validator, expired,
/// the way a cold install leaves a package whose `/latest` answered first:
/// npm sends no ETag for `/<pkg>/latest`.
fn cache_expired_latest_without_validator(
    client: &RegistryClient,
    server: &MockServer,
    version: &str,
) {
    let key = client.npm_latest_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
    let manifest: VersionMetadata =
        serde_json::from_value(downloadable_history(server)["versions"][version].clone()).unwrap();
    client.write_metadata_cache_with_directive(
        &key,
        &manifest,
        None,
        MetadataCacheDirective::Store {
            fresh_for: Duration::from_secs(300),
        },
    );
    std::fs::set_times(
        client.cache_path(&key).unwrap(),
        std::fs::FileTimes::new()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
    )
    .unwrap();
}

#[tokio::test]
async fn expired_latest_without_validator_asks_only_for_latest_while_it_satisfies_the_range() {
    let server = MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    cache_expired_latest_without_validator(&client, &server, "2.0.0");
    // A real round trip: long enough for a raced history request to go out.
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "max-age=300")
                .set_body_json(&downloadable_history(&server)["versions"]["2.0.0"])
                .set_delay(Duration::from_millis(200)),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(downloadable_history(&server)))
        .expect(0)
        .mount(&server)
        .await;

    let result = within_deadline(client.get_npm_preferred_resolution_metadata_with_timings(
        "pkg",
        PublicNpmAccess::ANONYMOUS,
        |version| version.starts_with("2."),
    ))
    .await
    .unwrap();

    assert_eq!(result.fetched.metadata.dist_tags["latest"], "2.0.0");
    server.verify().await;
}

#[tokio::test]
async fn expired_latest_without_validator_reads_history_once_latest_leaves_the_range() {
    let server = MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    cache_expired_latest_without_validator(&client, &server, "1.0.0");
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&downloadable_history(&server)["versions"]["2.0.0"]),
        )
        .expect(1)
        .mount(&server)
        .await;
    mount_history(&server, &downloadable_history(&server)).await;

    let result = within_deadline(client.get_npm_preferred_resolution_metadata_with_timings(
        "pkg",
        PublicNpmAccess::ANONYMOUS,
        |version| version.starts_with("1."),
    ))
    .await
    .unwrap();

    assert!(result.fetched.metadata.versions.contains_key("1.0.0"));
    assert_eq!(request_counts(&server).await, (1, 1));
    server.verify().await;
}

#[tokio::test]
async fn stale_partial_preferred_entry_skips_doomed_304_when_range_is_uncovered() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;

    let partial = parse_preferred(
        &serde_json::to_vec(&body).unwrap(),
        "pkg",
        None,
        &|version| version == "2.0.0",
    )
    .unwrap();
    assert!(!partial.versions_complete);
    let preferred_key = client.npm_preferred_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
    client.write_metadata_cache_with_directive(
        &preferred_key,
        &partial,
        Some("\"partial-etag\""),
        MetadataCacheDirective::Store {
            fresh_for: Duration::from_secs(300),
        },
    );
    std::fs::set_times(
        client.cache_path(&preferred_key).unwrap(),
        std::fs::FileTimes::new()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
    )
    .unwrap();

    // Must not send If-None-Match with the uncovered partial ETag, and must
    // satisfy the request in one unconditional packument GET.
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(move |request: &wiremock::Request| {
            assert!(
                !request.headers.contains_key("if-none-match"),
                "uncovered stale partial entry must not trigger a doomed conditional GET"
            );
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "max-age=300")
                .insert_header("ETag", "\"partial-etag\"")
                .set_body_json(&body)
        })
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .fetch_npm_preferred_history::<_, true, NoProjection>(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            None,
            |version| version == "1.0.0",
            PackageMetadataFetchTimings::default(),
        )
        .await
        .unwrap();
    assert!(result.versions_complete);
    assert!(!result.timings.not_modified);
    server.verify().await;
}

#[tokio::test]
async fn concurrent_complete_and_preferred_history_share_one_abbreviated_flight() {
    let server = MockServer::start().await;
    let body = downloadable_history(&server);
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;

    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(80))
                .insert_header("Cache-Control", "max-age=300")
                .set_body_json(&body),
        )
        .expect(1)
        .mount(&server)
        .await;

    let complete_fut = client.get_npm_metadata_direct_resolution_with_timings::<NoProjection>(
        "pkg",
        PublicNpmAccess::ANONYMOUS,
        MetadataFreshness::Registry,
    );
    let preferred_fut = async {
        tokio::time::sleep(Duration::from_millis(15)).await;
        client
            .fetch_npm_preferred_history::<_, true, NoProjection>(
                "pkg",
                PublicNpmAccess::ANONYMOUS,
                None,
                |version| version == "2.0.0",
                PackageMetadataFetchTimings::default(),
            )
            .await
    };
    let (complete, preferred) = tokio::join!(complete_fut, preferred_fut);
    complete.unwrap();
    let preferred = preferred.unwrap();
    assert!(preferred.timings.cache_hit);
    assert!(preferred.versions_complete);
    server.verify().await;
}

fn expire(client: &RegistryClient, key: &str) {
    std::fs::set_times(
        client.cache_path(key).unwrap(),
        std::fs::FileTimes::new()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
    )
    .unwrap();
}

#[tokio::test]
async fn stale_resolver_view_reads_an_expired_history_without_network() {
    let server = MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let key = client.npm_direct_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
    let history: PackageMetadata = serde_json::from_value(downloadable_history(&server)).unwrap();
    client.write_metadata_cache_with_directive(
        &key,
        &history,
        Some("\"history-etag\""),
        MetadataCacheDirective::Store {
            fresh_for: Duration::from_secs(300),
        },
    );

    assert!(
        client
            .npm_stale_resolver_view::<NoProjection>("pkg", PublicNpmAccess::ANONYMOUS)
            .await
            .is_none(),
        "a fresh entry answers the fetch itself"
    );
    expire(&client, &key);
    let Some(StaleResolverView::History {
        metadata,
        versions_complete,
    }) = client
        .npm_stale_resolver_view::<NoProjection>("pkg", PublicNpmAccess::ANONYMOUS)
        .await
    else {
        panic!("an expired history is read back");
    };
    assert!(versions_complete);
    assert!(metadata.into_document().versions.contains_key("2.0.0"));
    assert!(request_paths(&server).await.is_empty());
}

#[tokio::test]
async fn stale_resolver_view_falls_back_to_an_expired_latest_document() {
    let server = MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;

    assert!(
        client
            .npm_stale_resolver_view::<NoProjection>("pkg", PublicNpmAccess::ANONYMOUS)
            .await
            .is_none(),
        "nothing cached"
    );
    cache_expired_latest_without_validator(&client, &server, "2.0.0");
    let Some(StaleResolverView::Latest(manifest)) = client
        .npm_stale_resolver_view::<NoProjection>("pkg", PublicNpmAccess::ANONYMOUS)
        .await
    else {
        panic!("an expired latest document is read back");
    };
    assert_eq!(manifest.version, "2.0.0");
    assert!(request_paths(&server).await.is_empty());
}

#[tokio::test]
async fn stale_resolver_view_reads_an_expired_partial_history_and_yields_to_any_fresh_entry() {
    let server = MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let preferred_key = client.npm_preferred_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
    let partial = PreferredMetadata {
        metadata: serde_json::from_value(downloadable_history(&server)).unwrap(),
        versions_complete: false,
        covered_ranges: Vec::new(),
    };
    client.write_metadata_cache_with_directive(
        &preferred_key,
        &partial,
        Some("\"partial-etag\""),
        MetadataCacheDirective::Store {
            fresh_for: Duration::from_secs(300),
        },
    );
    let complete_key = client.npm_direct_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
    let history: PackageMetadata = serde_json::from_value(downloadable_history(&server)).unwrap();
    client.write_metadata_cache_with_directive(
        &complete_key,
        &history,
        Some("\"history-etag\""),
        MetadataCacheDirective::Store {
            fresh_for: Duration::from_secs(300),
        },
    );
    expire(&client, &complete_key);

    assert!(
        client
            .npm_stale_resolver_view::<NoProjection>("pkg", PublicNpmAccess::ANONYMOUS)
            .await
            .is_none(),
        "a fresh partial history answers demand while the complete one is expired"
    );
    expire(&client, &preferred_key);
    std::fs::remove_file(client.cache_path(&complete_key).unwrap()).unwrap();
    let Some(StaleResolverView::History {
        versions_complete, ..
    }) = client
        .npm_stale_resolver_view::<NoProjection>("pkg", PublicNpmAccess::ANONYMOUS)
        .await
    else {
        panic!("an expired partial history is read back");
    };
    assert!(!versions_complete);
}

#[tokio::test]
async fn stale_resolver_view_refuses_an_entry_naming_another_package() {
    let server = MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let client = preferred_test_client(&server, cache.path()).await;
    let key = client.npm_direct_metadata_cache_key("pkg", PublicNpmAccess::ANONYMOUS);
    let mut history = downloadable_history(&server);
    history["name"] = serde_json::json!("someone-else");
    let history: PackageMetadata = serde_json::from_value(history).unwrap();
    client.write_metadata_cache_with_directive(
        &key,
        &history,
        Some("\"history-etag\""),
        MetadataCacheDirective::Store {
            fresh_for: Duration::from_secs(300),
        },
    );
    expire(&client, &key);

    assert!(
        client
            .npm_stale_resolver_view::<NoProjection>("pkg", PublicNpmAccess::ANONYMOUS)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn fast_history_skips_hedged_latest_request_while_slow_history_fires_hedge() {
    let fast_server = MockServer::start().await;
    let fast_body = downloadable_history(&fast_server);
    mount_history(&fast_server, &fast_body).await;
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&fast_body["versions"]["2.0.0"]))
        .mount(&fast_server)
        .await;
    let fast_cache = tempfile::tempdir().unwrap();
    let fast_client = preferred_test_client(&fast_server, fast_cache.path()).await;
    let fast_res = fast_client
        .get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |_| true,
        )
        .await
        .unwrap();
    assert!(fast_res.fetched.metadata.versions.contains_key("2.0.0"));
    let (fast_latest, fast_history) = request_counts(&fast_server).await;
    assert_eq!(
        fast_latest, 0,
        "fast packument response (<80ms) must not fire hedged /latest request"
    );
    assert_eq!(fast_history, 1);

    let slow_server = MockServer::start().await;
    let slow_body = downloadable_history(&slow_server);
    mount_gated_history(&slow_server, &slow_body).await;
    Mock::given(method("GET"))
        .and(path("/pkg/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&slow_body["versions"]["2.0.0"]))
        .mount(&slow_server)
        .await;
    let slow_cache = tempfile::tempdir().unwrap();
    let slow_client = preferred_test_client(&slow_server, slow_cache.path()).await;
    let slow_res = within_deadline(
        slow_client.get_npm_preferred_resolution_metadata_with_timings(
            "pkg",
            PublicNpmAccess::ANONYMOUS,
            |_| true,
        ),
    )
    .await
    .unwrap();
    assert!(!slow_res.versions_complete);
    assert!(slow_res.fetched.metadata.versions.contains_key("2.0.0"));
    let (slow_latest, slow_history) = request_counts(&slow_server).await;
    assert_eq!(
        slow_latest, 1,
        "slow packument (>80ms) must trigger /latest hedge"
    );
    assert_eq!(slow_history, 1);
}
