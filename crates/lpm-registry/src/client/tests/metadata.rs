use super::*;

fn test_metadata_json_version(name: &str, version: &str) -> String {
    serde_json::json!({
        "name": name,
        "dist-tags": { "latest": version },
        "versions": {
            version: {
                "name": name,
                "version": version,
                "dist": {
                    "tarball": "https://example.com/pkg.tgz",
                    "integrity": "sha512-test"
                }
            }
        },
        "time": { version: "2025-01-01T00:00:00.000Z" }
    })
    .to_string()
}

async fn refreshable_metadata_client(
    worker: &wiremock::MockServer,
    npm: &wiremock::MockServer,
    cache_dir: &std::path::Path,
) -> RegistryClient {
    lpm_auth::store_refresh_backed_session(
        &worker.uri(),
        "stale-metadata-access",
        "valid-metadata-refresh",
        "2099-01-01T00:00:00Z",
    )
    .await
    .expect("store refresh-backed metadata session");
    let session = std::sync::Arc::new(lpm_auth::SessionManager::new(worker.uri(), None));
    let mut client = RegistryClient::new()
        .with_base_url(worker.uri())
        .with_npm_registry_url(npm.uri())
        .with_session(session)
        .with_synchronous_cache_writes(true);
    client.cache_dir = Some(cache_dir.to_path_buf());
    client
}

async fn mount_metadata_refresh(worker: &wiremock::MockServer) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    Mock::given(method("POST"))
        .and(path("/api/cli/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "rotated-metadata-access",
            "refreshToken": "rotated-metadata-refresh",
            "expiresAt": "2099-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(worker)
        .await;
}

#[tokio::test]
#[ignore = "requires network + auth — run with --ignored"]
async fn fetch_package_metadata() {
    let token = std::env::var("LPM_TOKEN").expect("LPM_TOKEN env var required");
    let client = RegistryClient::new().with_token(token);
    let name = PackageName::parse("@lpm.dev/tolgaergin.blocks").unwrap();
    let metadata = client.get_package_metadata(&name).await.unwrap();

    assert_eq!(metadata.name, "@lpm.dev/tolgaergin.blocks");
    assert!(metadata.latest_version_tag().is_some());
    assert!(!metadata.versions.is_empty());
}

#[tokio::test]
#[ignore = "requires network — run with --ignored"]
async fn nonexistent_package_returns_error() {
    let client = RegistryClient::new();
    let name = PackageName::parse("@lpm.dev/nonexistent-user.nonexistent-package-12345").unwrap();
    let result = client.get_package_metadata(&name).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn worker_metadata_http3_marks_lpm_dev_worker_requests_by_default_when_feature_is_enabled() {
    let client = RegistryClient::new().with_base_url("https://lpm.dev");
    let url = "https://lpm.dev/api/registry/batch-metadata";

    let request = client
        .build_worker_metadata_get(url)
        .await
        .expect("request builder should be created")
        .build()
        .expect("request should build");

    #[cfg(feature = "experimental-http3")]
    assert_eq!(request.version(), reqwest::Version::HTTP_3);
    #[cfg(not(feature = "experimental-http3"))]
    assert_eq!(request.version(), reqwest::Version::default());
}

#[tokio::test]
async fn worker_metadata_http3_can_be_disabled_for_lpm_dev_worker_requests() {
    let client = RegistryClient::new()
        .with_base_url("https://lpm.dev")
        .with_worker_metadata_http3_enabled(false);
    let url = "https://lpm.dev/api/registry/batch-metadata";

    let request = client
        .build_worker_metadata_get(url)
        .await
        .expect("request builder should be created")
        .build()
        .expect("request should build");

    assert_eq!(request.version(), reqwest::Version::default());
}

#[tokio::test]
async fn worker_metadata_http3_does_not_mark_direct_npm_origin() {
    let client = RegistryClient::new()
        .with_base_url("https://lpm.dev")
        .with_worker_metadata_http3_enabled(true);
    let url = "https://registry.npmjs.org/react";

    let request = client
        .build_worker_metadata_get(url)
        .await
        .expect("request builder should be created")
        .build()
        .expect("request should build");

    assert_eq!(request.version(), reqwest::Version::default());
}

#[tokio::test]
async fn worker_metadata_http3_does_not_mark_custom_https_worker_origin_by_default() {
    let client = RegistryClient::new()
        .with_base_url("https://registry.example.test")
        .with_worker_metadata_http3_enabled(true);
    let url = "https://registry.example.test/api/registry/batch-metadata";

    let request = client
        .build_worker_metadata_get(url)
        .await
        .expect("request builder should be created")
        .build()
        .expect("request should build");

    assert_eq!(request.version(), reqwest::Version::default());
}

#[tokio::test]
async fn worker_metadata_http3_does_not_mark_http_worker_origin() {
    let client = RegistryClient::new()
        .with_base_url("http://localhost:4873")
        .with_worker_metadata_http3_enabled(true);
    let url = "http://localhost:4873/api/registry/react";

    let request = client
        .build_worker_metadata_get(url)
        .await
        .expect("request builder should be created")
        .build()
        .expect("request should build");

    assert_eq!(request.version(), reqwest::Version::default());
}

#[test]
fn worker_metadata_http3_policy_prefers_h3_when_lpm_http_is_unset() {
    let enabled = RegistryClient::worker_metadata_http3_enabled_for_lpm_http(None);

    #[cfg(feature = "experimental-http3")]
    assert!(enabled);
    #[cfg(not(feature = "experimental-http3"))]
    assert!(!enabled);
}

#[test]
fn worker_metadata_http3_policy_honors_explicit_worker_h2_opt_out() {
    let enabled = RegistryClient::worker_metadata_http3_enabled_for_lpm_http(Some("h2-worker"));

    assert!(!enabled);
}

#[test]
fn worker_metadata_http3_policy_honors_explicit_worker_h3_mode() {
    let enabled = RegistryClient::worker_metadata_http3_enabled_for_lpm_http(Some("h3-worker"));

    #[cfg(feature = "experimental-http3")]
    assert!(enabled);
    #[cfg(not(feature = "experimental-http3"))]
    assert!(!enabled);
}

#[test]
fn worker_metadata_http3_policy_honors_default_transport_opt_out() {
    let enabled = RegistryClient::worker_metadata_http3_enabled_for_lpm_http(Some("default"));

    assert!(!enabled);
}

#[test]
fn worker_metadata_http3_policy_honors_h1_pool_transport_opt_out() {
    let enabled = RegistryClient::worker_metadata_http3_enabled_for_lpm_http(Some("h1-pool"));

    assert!(!enabled);
}

#[test]
fn worker_metadata_http3_fallback_request_resets_version_for_default_transport() {
    let request = reqwest::Client::new()
        .post("https://lpm.dev/api/registry/batch-metadata")
        .version(reqwest::Version::HTTP_3)
        .json(&serde_json::json!({ "packages": ["react"], "deep": true }))
        .build()
        .expect("request should build");

    let fallback = RegistryClient::worker_metadata_http3_fallback_request(&request)
        .expect("cloneable metadata request should build fallback")
        .expect("HTTP/3 request should have fallback");

    assert_eq!(fallback.version(), reqwest::Version::default());
    assert_eq!(fallback.url(), request.url());
}

#[test]
fn worker_metadata_http3_fallback_only_handles_network_errors() {
    assert!(RegistryClient::worker_metadata_http3_should_fallback(
        &LpmError::Network("quic handshake failed".into())
    ));
    assert!(!RegistryClient::worker_metadata_http3_should_fallback(
        &LpmError::Http {
            status: 403,
            message: "blocked".into(),
        }
    ));
    assert!(!RegistryClient::worker_metadata_http3_should_fallback(
        &LpmError::AuthRequired
    ));
}

#[tokio::test]
async fn npm_proxy_miss_falls_back_to_direct_npm_registry() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let proxy_server = MockServer::start().await;
    let npm_server = MockServer::start().await;
    let tmp = tempfile::tempdir().expect("failed to create temp dir");

    let npm_name = "express-proxy-miss";
    let mut client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri())
        .with_synchronous_cache_writes(true);
    client.cache_dir = Some(tmp.path().to_path_buf());

    Mock::given(method("GET"))
        .and(path("/api/registry/express-proxy-miss"))
        .respond_with(ResponseTemplate::new(404).set_body_string("proxy miss"))
        .expect(1)
        .mount(&proxy_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/express-proxy-miss"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(npm_name)))
        .expect(1)
        .mount(&npm_server)
        .await;

    let result = client.get_npm_package_metadata(npm_name).await;
    assert!(
        result.is_ok(),
        "proxy miss should fall back to direct npm registry"
    );
    assert_eq!(result.unwrap().name, npm_name);

    let cached = client
        .read_cache_content(
            &client.npm_direct_metadata_cache_key(npm_name, PublicNpmAccess::ANONYMOUS),
        )
        .expect("direct fallback result should be cached in the direct namespace");
    let metadata = RegistryClient::deserialize_cached_metadata(&cached.data)
        .expect("cached fallback metadata should deserialize");
    assert_eq!(metadata.name, npm_name);
}

#[tokio::test]
async fn npm_proxy_metadata_sends_bearer_when_token_is_available() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let proxy_server = MockServer::start().await;
    let npm_name = "authenticated-proxy-metadata";
    let saw_authorization = Arc::new(AtomicBool::new(false));

    Mock::given(method("GET"))
        .and(path("/api/registry/authenticated-proxy-metadata"))
        .respond_with(AuthorizationRecorder {
            saw_authorization: Arc::clone(&saw_authorization),
            body: test_metadata_json(npm_name).into_bytes(),
        })
        .expect(1)
        .mount(&proxy_server)
        .await;

    let (client, _tmp) = client_with_mock_server(&proxy_server.uri());
    let client = client.with_token("stored-lpm-token");

    let metadata = client
        .get_npm_package_metadata(npm_name)
        .await
        .expect("npm proxy metadata should succeed with LPM bearer auth");

    assert_eq!(metadata.name, npm_name);
    assert!(
        saw_authorization.load(Ordering::SeqCst),
        "npm metadata proxy requests must attach LPM bearer auth when available"
    );
}

#[tokio::test]
async fn npm_proxy_metadata_decodes_each_compression_the_client_accepts() {
    use std::io::Write;
    use wiremock::matchers::{header_regex, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_name = "compressed-proxy-metadata";
    let body = test_metadata_json(npm_name).into_bytes();
    let gzip = {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&body).unwrap();
        encoder.finish().unwrap()
    };
    let brotli = {
        let mut encoded = Vec::new();
        brotli::BrotliCompress(&mut body.as_slice(), &mut encoded, &Default::default()).unwrap();
        encoded
    };
    let zstd = zstd::encode_all(body.as_slice(), 0).unwrap();

    for (encoding, encoded) in [("gzip", gzip), ("br", brotli), ("zstd", zstd)] {
        let proxy_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/registry/{npm_name}")))
            .and(header_regex("accept-encoding", &format!(r"\b{encoding}\b")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-encoding", encoding)
                    .set_body_bytes(encoded),
            )
            .expect(1)
            .mount(&proxy_server)
            .await;

        let (client, _tmp) = client_with_mock_server(&proxy_server.uri());
        let metadata = client
            .get_npm_package_metadata(npm_name)
            .await
            .unwrap_or_else(|error| panic!("{encoding} metadata: {error}"));
        assert_eq!(metadata.name, npm_name, "{encoding}");
    }
}

#[tokio::test]
async fn npm_proxy_metadata_refreshes_rejected_stored_session_before_direct_fallback() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().expect("create auth home");
    let _env = ScopedAuthEnv::file_backed(home.path());
    let worker = MockServer::start().await;
    let npm = MockServer::start().await;
    let package = "refresh-abbreviated-metadata";

    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(header("authorization", "Bearer stale-metadata-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&worker)
        .await;
    mount_metadata_refresh(&worker).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(header("authorization", "Bearer rotated-metadata-access"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(package)))
        .expect(1)
        .mount(&worker)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(package)))
        .expect(0)
        .mount(&npm)
        .await;

    let cache = tempfile::tempdir().expect("create metadata cache");
    let client = refreshable_metadata_client(&worker, &npm, cache.path()).await;
    let metadata = client
        .get_npm_package_metadata(package)
        .await
        .expect("Worker metadata should refresh and retry before direct npm fallback");

    assert_eq!(metadata.name, package);
    worker.verify().await;
    npm.verify().await;
}

#[tokio::test]
async fn npm_proxy_metadata_caches_success_under_refreshed_bearer_principal() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().expect("create auth home");
    let _env = ScopedAuthEnv::file_backed(home.path());
    let worker = MockServer::start().await;
    let npm = MockServer::start().await;
    let package = "refresh-cache-principal";

    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(header("authorization", "Bearer stale-metadata-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&worker)
        .await;
    mount_metadata_refresh(&worker).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(header("authorization", "Bearer rotated-metadata-access"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(package)))
        .expect(1)
        .mount(&worker)
        .await;

    let cache = tempfile::tempdir().expect("create metadata cache");
    let client = refreshable_metadata_client(&worker, &npm, cache.path()).await;
    let stale_key = client.npm_worker_metadata_cache_key(package).unwrap();

    client
        .get_npm_package_metadata_proxy_only(package)
        .await
        .expect("proxy metadata should refresh and retry");

    let refreshed_key = client.npm_worker_metadata_cache_key(package).unwrap();
    assert_ne!(stale_key, refreshed_key);
    assert!(client.read_metadata_cache(&stale_key).is_none());
    assert!(client.read_metadata_cache(&refreshed_key).is_some());
}

#[tokio::test]
async fn batch_metadata_caches_success_under_refreshed_bearer_principal() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().expect("create auth home");
    let _env = ScopedAuthEnv::file_backed(home.path());
    let worker = MockServer::start().await;
    let npm = MockServer::start().await;
    let package = "refresh-batch-cache-principal";
    let metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(package)).expect("valid metadata JSON");

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(header("authorization", "Bearer stale-metadata-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&worker)
        .await;
    mount_metadata_refresh(&worker).await;
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(header("authorization", "Bearer rotated-metadata-access"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": { package: metadata },
                })),
        )
        .expect(1)
        .mount(&worker)
        .await;

    let cache = tempfile::tempdir().expect("create metadata cache");
    let client = refreshable_metadata_client(&worker, &npm, cache.path()).await;
    let stale_key = client.npm_worker_metadata_cache_key(package).unwrap();

    client
        .batch_metadata(&[package.to_string()])
        .await
        .expect("batch metadata should refresh and retry");

    let refreshed_key = client.npm_worker_metadata_cache_key(package).unwrap();
    assert_ne!(stale_key, refreshed_key);
    assert!(client.read_metadata_cache(&stale_key).is_none());
    assert!(client.read_metadata_cache(&refreshed_key).is_some());
}

#[tokio::test]
async fn npm_proxy_full_metadata_refreshes_rejected_stored_session_before_direct_fallback() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().expect("create auth home");
    let _env = ScopedAuthEnv::file_backed(home.path());
    let worker = MockServer::start().await;
    let npm = MockServer::start().await;
    let package = "refresh-full-metadata";
    let body = test_metadata_json_version(package, "1.0.0");

    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(header("authorization", "Bearer stale-metadata-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&worker)
        .await;
    mount_metadata_refresh(&worker).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(header("authorization", "Bearer rotated-metadata-access"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body.clone()))
        .expect(1)
        .mount(&worker)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .expect(0)
        .mount(&npm)
        .await;

    let cache = tempfile::tempdir().expect("create metadata cache");
    let client = refreshable_metadata_client(&worker, &npm, cache.path()).await;
    let metadata = client
        .get_npm_package_metadata_full(package)
        .await
        .expect("full Worker metadata should refresh and retry before direct npm fallback");

    assert_eq!(metadata.name, package);
    worker.verify().await;
    npm.verify().await;
}

#[tokio::test]
async fn npm_proxy_only_metadata_refreshes_rejected_stored_session() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().expect("create auth home");
    let _env = ScopedAuthEnv::file_backed(home.path());
    let worker = MockServer::start().await;
    let npm = MockServer::start().await;
    let package = "refresh-proxy-only-metadata";

    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(header("authorization", "Bearer stale-metadata-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&worker)
        .await;
    mount_metadata_refresh(&worker).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(header("authorization", "Bearer rotated-metadata-access"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(package)))
        .expect(1)
        .mount(&worker)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(package)))
        .expect(0)
        .mount(&npm)
        .await;

    let cache = tempfile::tempdir().expect("create metadata cache");
    let client = refreshable_metadata_client(&worker, &npm, cache.path()).await;
    let metadata = client
        .get_npm_package_metadata_proxy_only(package)
        .await
        .expect("proxy-only Worker metadata should refresh and retry");

    assert_eq!(metadata.name, package);
    worker.verify().await;
    npm.verify().await;
}

#[tokio::test]
async fn npm_proxy_release_times_refreshes_rejected_stored_session_before_direct_fallback() {
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().expect("create auth home");
    let _env = ScopedAuthEnv::file_backed(home.path());
    let worker = MockServer::start().await;
    let npm = MockServer::start().await;
    let package = "refresh-release-times";
    let release_times = serde_json::json!({
        "name": package,
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
    });

    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(query_param("release_times", "1"))
        .and(header("authorization", "Bearer stale-metadata-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&worker)
        .await;
    mount_metadata_refresh(&worker).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{package}")))
        .and(query_param("release_times", "1"))
        .and(header("authorization", "Bearer rotated-metadata-access"))
        .respond_with(ResponseTemplate::new(200).set_body_json(release_times.clone()))
        .expect(1)
        .mount(&worker)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(release_times))
        .expect(0)
        .mount(&npm)
        .await;

    let cache = tempfile::tempdir().expect("create metadata cache");
    let client = refreshable_metadata_client(&worker, &npm, cache.path()).await;
    let metadata = client
        .get_npm_release_times_routed_full(package, crate::UpstreamRoute::LpmWorker)
        .await
        .expect("Worker release times should refresh and retry before direct npm fallback");

    assert_eq!(metadata.name.as_deref(), Some(package));
    assert_eq!(
        metadata.time.get("1.0.0").map(String::as_str),
        Some("2025-01-01T00:00:00.000Z")
    );
    worker.verify().await;
    npm.verify().await;
}

#[tokio::test]
async fn npm_proxy_access_denial_falls_back_to_direct_npm_registry() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let proxy_server = MockServer::start().await;
    let npm_server = MockServer::start().await;
    let tmp = tempfile::tempdir().expect("failed to create temp dir");

    let npm_name = "express-proxy-access-denied";
    let mut client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri())
        .with_synchronous_cache_writes(true);
    client.cache_dir = Some(tmp.path().to_path_buf());

    Mock::given(method("GET"))
        .and(path("/api/registry/express-proxy-access-denied"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "upstream_proxy_entitlement_required",
            "message": "upstream proxy access required"
        })))
        .expect(1)
        .mount(&proxy_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/express-proxy-access-denied"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(npm_name)))
        .expect(1)
        .mount(&npm_server)
        .await;

    let result = client.get_npm_package_metadata(npm_name).await;
    assert!(
        result.is_ok(),
        "proxy access denial should fall back to direct npm registry"
    );
    assert_eq!(result.unwrap().name, npm_name);
}

#[tokio::test]
async fn npm_proxy_firewall_block_does_not_fallback_to_direct_npm_registry() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let proxy_server = MockServer::start().await;
    let npm_server = MockServer::start().await;
    let tmp = tempfile::tempdir().expect("failed to create temp dir");

    let npm_name = "blocked-by-firewall";
    let mut client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());

    Mock::given(method("GET"))
        .and(path("/api/registry/blocked-by-firewall"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "blocked_by_lpm_firewall",
            "package": npm_name,
            "verdict": "malicious",
            "reason": "test policy block",
            "decisionId": "decision-test"
        })))
        .expect(1)
        .mount(&proxy_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/blocked-by-firewall"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(npm_name)))
        .expect(0)
        .mount(&npm_server)
        .await;

    let result = client.get_npm_package_metadata(npm_name).await;
    assert!(matches!(
        result,
        Err(LpmError::NpmFirewallBlocked(blocked))
            if blocked.packages[0].name == npm_name
                && blocked.packages[0].version.is_none()
                && blocked.packages[0].verdict == "malicious"
                && blocked.packages[0].reason == "test policy block"
    ));
}

#[tokio::test]
async fn npm_proxy_wrong_package_body_returns_registry_error_without_fallback() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let proxy_server = MockServer::start().await;
    let npm_server = MockServer::start().await;
    let tmp = tempfile::tempdir().expect("failed to create temp dir");

    let npm_name = "express-proxy-wrong-body";
    let mut client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());

    Mock::given(method("GET"))
        .and(path("/api/registry/express-proxy-wrong-body"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(test_metadata_json("some-other-package"))
                .append_header("ETag", "\"proxy-v1\""),
        )
        .expect(1)
        .mount(&proxy_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/express-proxy-wrong-body"))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(npm_name)))
        .expect(0)
        .mount(&npm_server)
        .await;

    let result = client.get_npm_package_metadata(npm_name).await;
    assert!(matches!(
        result,
        Err(LpmError::Registry(message))
            if message.contains("unexpected package")
                && message.contains("some-other-package")
                && message.contains(npm_name)
    ));

    assert!(
        client
            .read_cache_content(&client.npm_worker_metadata_cache_key(npm_name).unwrap())
            .is_none(),
        "wrong-package proxy bodies should not be cached"
    );
}

#[tokio::test]
async fn batch_metadata_json_keeps_valid_entries_when_some_are_malformed() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let valid_name = "express";
    let valid_metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(valid_name)).expect("valid metadata json");

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        valid_name: valid_metadata,
                        "broken-package": {
                            "description": "missing required name"
                        }
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[valid_name.to_string(), "broken-package".to_string()])
        .await
        .expect("partial JSON batch response should still succeed");

    assert_eq!(result.len(), 1);
    assert_eq!(result[valid_name].name, valid_name);
    assert!(!result.contains_key("broken-package"));
}

#[tokio::test]
async fn batch_metadata_json_no_store_response_does_not_persist_entries() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let package_name = "json-no-store";
    let metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(package_name)).unwrap();

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .append_header("cache-control", "no-store")
                .set_body_json(serde_json::json!({
                    "packages": { package_name: metadata }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[package_name.to_string()])
        .await
        .unwrap();

    assert!(result.contains_key(package_name));
    assert!(
        client
            .read_metadata_cache(&client.npm_worker_metadata_cache_key(package_name).unwrap())
            .is_none()
    );
}

#[tokio::test]
async fn batch_metadata_ndjson_no_store_response_does_not_persist_entries() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let package_name = "ndjson-no-store";
    let metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(package_name)).unwrap();
    let body = format!(
        "{}\n",
        serde_json::json!({"name": package_name, "metadata": metadata})
    );

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("cache-control", "no-store")
                .set_body_raw(body, "application/x-ndjson"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[package_name.to_string()])
        .await
        .unwrap();

    assert!(result.contains_key(package_name));
    assert!(
        client
            .read_metadata_cache(&client.npm_worker_metadata_cache_key(package_name).unwrap())
            .is_none()
    );
}

#[tokio::test]
async fn non_deep_json_batch_ignores_and_does_not_cache_unrequested_packages() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let requested_name = "@lpm.dev/test.requested-json";
    let unsolicited_name = "unrequested-public-package";
    let requested: serde_json::Value =
        serde_json::from_str(&test_metadata_json(requested_name)).unwrap();
    let unsolicited: serde_json::Value =
        serde_json::from_str(&test_metadata_json(unsolicited_name)).unwrap();

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        requested_name: requested,
                        unsolicited_name: unsolicited,
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[requested_name.to_string()])
        .await
        .expect("requested batch entry should still succeed");

    assert_eq!(result.len(), 1);
    assert!(result.contains_key(requested_name));
    assert!(!result.contains_key(unsolicited_name));
    assert!(
        client
            .read_metadata_cache(
                &client
                    .npm_worker_metadata_cache_key(unsolicited_name)
                    .unwrap(),
            )
            .is_none(),
        "an unrequested entry must not cross into the public npm cache namespace"
    );
}

#[tokio::test]
async fn non_deep_ndjson_batch_ignores_and_does_not_cache_unrequested_packages() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let requested_name = "@lpm.dev/test.requested-ndjson";
    let unsolicited_name = "unrequested-ndjson-package";
    let requested: serde_json::Value =
        serde_json::from_str(&test_metadata_json(requested_name)).unwrap();
    let unsolicited: serde_json::Value =
        serde_json::from_str(&test_metadata_json(unsolicited_name)).unwrap();
    let body = format!(
        "{}\n{}\n",
        serde_json::json!({"name": requested_name, "metadata": requested}),
        serde_json::json!({"name": unsolicited_name, "metadata": unsolicited}),
    );

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/x-ndjson"))
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[requested_name.to_string()])
        .await
        .expect("requested batch entry should still succeed");

    assert_eq!(result.len(), 1);
    assert!(result.contains_key(requested_name));
    assert!(!result.contains_key(unsolicited_name));
    assert!(
        client
            .read_metadata_cache(
                &client
                    .npm_worker_metadata_cache_key(unsolicited_name)
                    .unwrap(),
            )
            .is_none(),
        "an unrequested entry must not cross into the public npm cache namespace"
    );
}

#[tokio::test]
async fn batch_metadata_sends_bearer_auth_header_when_token_is_present() {
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let client = client.with_token("batch-auth-token");
    let valid_name = "express";
    let valid_metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(valid_name)).expect("valid metadata json");

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(header("authorization", "Bearer batch-auth-token"))
        .and(body_string_contains("\"packages\":[\"express\"]"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        valid_name: valid_metadata,
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[valid_name.to_string()])
        .await
        .expect("batch metadata should succeed with bearer auth header");

    assert_eq!(result.len(), 1);
    assert_eq!(result[valid_name].name, valid_name);
}

#[tokio::test]
async fn batch_metadata_deep_sends_release_age_packages_when_present() {
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let valid_name = "vite";
    let valid_metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(valid_name)).expect("valid metadata json");

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(body_string_contains("\"packages\":[\"vite\",\"react\"]"))
        .and(body_string_contains("\"releaseAgePackages\":[\"vite\"]"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        valid_name: valid_metadata,
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata_deep_with_release_age_packages(
            &["vite".to_string(), "react".to_string()],
            &["vite".to_string()],
            false,
        )
        .await
        .expect("batch metadata with release-age hints should succeed");

    assert_eq!(result.len(), 1);
    assert_eq!(result[valid_name].name, valid_name);
}

#[tokio::test]
async fn batch_metadata_deep_sends_range_aware_package_specs_when_present() {
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let valid_name = "vite";
    let valid_metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(valid_name)).expect("valid metadata json");

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(body_string_contains("\"packages\":[\"vite\"]"))
        .and(body_string_contains("\"rangeAware\":true"))
        .and(body_string_contains("\"releaseAgeCutoffUnix\":1735689600"))
        .and(body_string_contains(
            "\"packageSpecs\":[{\"name\":\"vite\",\"range\":\"^5.0.0\"},{\"name\":\"vite\",\"range\":\"^4.0.0\"}]",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        valid_name: valid_metadata,
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata_deep_with_release_age_packages_and_package_specs(
            &["vite".to_string()],
            &[],
            false,
            &[
                ("vite".to_string(), "^5.0.0".to_string()),
                ("vite".to_string(), "^4.0.0".to_string()),
            ],
            Some(1_735_689_600),
        )
        .await
        .expect("batch metadata with range-aware specs should succeed");

    assert_eq!(result.len(), 1);
    assert_eq!(result[valid_name].name, valid_name);
    assert!(
        client
            .read_metadata_cache(&client.npm_worker_metadata_cache_key("vite").unwrap())
            .is_none(),
        "range-aware batch responses may be pruned and must not populate the full metadata cache"
    );
}

#[tokio::test]
async fn batch_metadata_range_aware_stream_does_not_cache_pruned_packuments() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let valid_name = "vite";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 4096];
        let read = stream.read(&mut request).await.unwrap();
        let request = String::from_utf8_lossy(&request[..read]);
        assert!(request.contains("\"rangeAware\":true"));

        let valid_metadata: serde_json::Value =
            serde_json::from_str(&test_metadata_json(valid_name)).expect("valid metadata json");
        let body = format!(
            "{}\n",
            serde_json::json!({
                "name": valid_name,
                "metadata": valid_metadata,
            })
        );
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(body.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
    });

    let (client, _tmp) = client_with_mock_server(&format!("http://{address}"));

    let mut stream = client
        .batch_metadata_deep_with_release_age_packages_and_package_specs_stream(
            &["vite".to_string()],
            &[],
            false,
            &[("vite".to_string(), "^5.0.0".to_string())],
            None,
        )
        .await
        .expect("range-aware stream should open");

    let entry = stream
        .next()
        .await
        .expect("range-aware stream entry should parse")
        .expect("range-aware stream should yield metadata");

    assert_eq!(entry.0, valid_name);
    assert!(
        stream
            .next()
            .await
            .expect("range-aware stream should finish")
            .is_none()
    );
    assert!(
        client
            .read_metadata_cache(&client.npm_worker_metadata_cache_key("vite").unwrap())
            .is_none(),
        "range-aware streamed responses may be pruned and must not populate the full metadata cache"
    );

    server.await.unwrap();
}

#[tokio::test]
async fn batch_metadata_range_aware_ndjson_merges_duplicate_package_entries() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 4096];
        let read = stream.read(&mut request).await.unwrap();
        let request = String::from_utf8_lossy(&request[..read]);
        assert!(request.contains("\"rangeAware\":true"));

        let chalk_5: serde_json::Value =
            serde_json::from_str(&test_metadata_json_version("chalk", "5.6.2"))
                .expect("valid metadata json");
        let chalk_4: serde_json::Value =
            serde_json::from_str(&test_metadata_json_version("chalk", "4.1.2"))
                .expect("valid metadata json");
        let body = format!(
            "{}\n{}\n",
            serde_json::json!({ "name": "chalk", "metadata": chalk_5 }),
            serde_json::json!({ "name": "chalk", "metadata": chalk_4 })
        );
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(body.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
    });

    let (client, _tmp) = client_with_mock_server(&format!("http://{address}"));
    let result = client
        .batch_metadata_deep_with_release_age_packages_and_package_specs(
            &["chalk".to_string()],
            &[],
            false,
            &[
                ("chalk".to_string(), "^5.0.0".to_string()),
                ("chalk".to_string(), "^4.0.0".to_string()),
            ],
            None,
        )
        .await
        .expect("range-aware NDJSON batch should merge duplicate package entries");

    let chalk = result
        .get("chalk")
        .expect("chalk metadata should be present");
    assert!(chalk.versions.contains_key("5.6.2"));
    assert!(chalk.versions.contains_key("4.1.2"));
    assert_eq!(
        chalk.dist_tags.get("latest").map(String::as_str),
        Some("5.6.2")
    );
    assert_eq!(chalk.latest_version_hint(), Some("4.1.2"));
    assert!(
        client
            .read_metadata_cache(&client.npm_worker_metadata_cache_key("chalk").unwrap())
            .is_none(),
        "range-aware duplicate entries are partial and should not populate the full metadata cache"
    );

    server.await.unwrap();
}

#[tokio::test]
async fn batch_metadata_omits_auth_header_when_token_is_absent() {
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    #[derive(Clone)]
    struct RejectAuthHeaderResponder {
        response_body: serde_json::Value,
    }

    impl Respond for RejectAuthHeaderResponder {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            if request.headers.contains_key("authorization") {
                ResponseTemplate::new(400).set_body_string("unexpected authorization header")
            } else {
                ResponseTemplate::new(200)
                    .append_header("content-type", "application/json")
                    .set_body_json(self.response_body.clone())
            }
        }
    }

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let valid_name = "express";
    let valid_metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(valid_name)).expect("valid metadata json");

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .and(body_string_contains("\"packages\":[\"express\"]"))
        .respond_with(RejectAuthHeaderResponder {
            response_body: serde_json::json!({
                "packages": {
                    valid_name: valid_metadata,
                }
            }),
        })
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[valid_name.to_string()])
        .await
        .expect("anonymous batch metadata should not send an authorization header");

    assert_eq!(result.len(), 1);
    assert_eq!(result[valid_name].name, valid_name);
}

#[tokio::test]
async fn batch_metadata_json_missing_packages_field_returns_parse_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "status": "ok"
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client.batch_metadata(&["express".to_string()]).await;

    assert!(matches!(
        result,
        Err(LpmError::Registry(message)) if message == "batch response missing packages"
    ));
}

#[tokio::test]
async fn batch_metadata_json_skips_mismatched_package_identity_and_does_not_cache_it() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let requested_name = "express";
    let wrong_name = "lodash";
    let wrong_metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(wrong_name)).expect("valid metadata json");

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_json(serde_json::json!({
                    "packages": {
                        requested_name: wrong_metadata,
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[requested_name.to_string()])
        .await
        .expect("mismatched JSON batch entries should be ignored, not fail the whole batch");

    assert!(
        result.is_empty(),
        "mismatched metadata should not be returned"
    );
    assert!(
        client
            .read_metadata_cache(
                &client
                    .npm_worker_metadata_cache_key(requested_name)
                    .unwrap(),
            )
            .is_none(),
        "mismatched metadata should not poison the requested package cache"
    );
}

#[tokio::test]
async fn batch_metadata_ndjson_keeps_valid_entries_when_some_lines_are_malformed() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let valid_name = "lodash";
    let valid_metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(valid_name)).expect("valid metadata json");
    let ndjson_body = format!(
        "{}\n{}\n{}\n",
        serde_json::json!({
            "name": valid_name,
            "metadata": valid_metadata,
        }),
        serde_json::json!({
            "name": "broken-line",
            "metadata": {
                "description": "missing required name"
            }
        }),
        "{not-json"
    );

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(ndjson_body, "application/x-ndjson"))
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[valid_name.to_string(), "broken-line".to_string()])
        .await
        .expect("partial NDJSON batch response should still succeed");

    assert_eq!(result.len(), 1);
    assert_eq!(result[valid_name].name, valid_name);
    assert!(!result.contains_key("broken-line"));
}

#[tokio::test]
async fn batch_metadata_ndjson_parses_final_line_without_trailing_newline() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let valid_name = "chalk";
    let valid_metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(valid_name)).expect("valid metadata json");
    let ndjson_body = serde_json::json!({
        "name": valid_name,
        "metadata": valid_metadata,
    })
    .to_string();

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(ndjson_body, "application/x-ndjson"))
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[valid_name.to_string()])
        .await
        .expect("NDJSON batch without trailing newline should still parse final line");

    assert_eq!(result.len(), 1);
    assert_eq!(result[valid_name].name, valid_name);
}

#[tokio::test]
async fn batch_metadata_ndjson_parses_line_split_across_http_chunks() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 4096];
        let _ = stream.read(&mut request).await.unwrap();

        let metadata_json = test_metadata_json("kleur");
        let line = format!("{{\"name\":\"kleur\",\"metadata\":{metadata_json}}}\n");
        let split_at = line.find("\"metadata\"").unwrap();
        let chunks = [
            &line[..split_at],
            &line[split_at..split_at + 17],
            &line[split_at + 17..],
        ];

        stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();

        for chunk in chunks {
            let header = format!("{:X}\r\n", chunk.len());
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(chunk.as_bytes()).await.unwrap();
            stream.write_all(b"\r\n").await.unwrap();
            stream.flush().await.unwrap();
            sleep(Duration::from_millis(10)).await;
        }

        stream.write_all(b"0\r\n\r\n").await.unwrap();
        stream.flush().await.unwrap();
    });

    let (client, _tmp) = client_with_mock_server(&format!("http://{address}"));
    let result = client
        .batch_metadata(&["kleur".to_string()])
        .await
        .expect("NDJSON parser should handle lines split across chunk boundaries");

    assert_eq!(result.len(), 1);
    assert_eq!(result["kleur"].name, "kleur");
    assert!(
        client
            .read_metadata_cache(&client.npm_worker_metadata_cache_key("kleur").unwrap())
            .is_some(),
        "chunk-split NDJSON entries should still warm the metadata cache"
    );

    server.await.unwrap();
}

#[tokio::test]
async fn batch_metadata_stream_yields_entry_before_response_finishes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 4096];
        let _ = stream.read(&mut request).await.unwrap();

        let first = format!(
            "{{\"name\":\"stream-first\",\"metadata\":{}}}\n",
            test_metadata_json("stream-first")
        );
        let second = format!(
            "{{\"name\":\"stream-second\",\"metadata\":{}}}\n",
            test_metadata_json("stream-second")
        );

        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();

        let first_header = format!("{:X}\r\n", first.len());
        stream.write_all(first_header.as_bytes()).await.unwrap();
        stream.write_all(first.as_bytes()).await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
        stream.flush().await.unwrap();

        sleep(Duration::from_millis(400)).await;

        let second_header = format!("{:X}\r\n", second.len());
        stream.write_all(second_header.as_bytes()).await.unwrap();
        stream.write_all(second.as_bytes()).await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
        stream.write_all(b"0\r\n\r\n").await.unwrap();
        stream.flush().await.unwrap();
    });

    let (client, _tmp) = client_with_mock_server(&format!("http://{address}"));
    let started = std::time::Instant::now();
    let mut entries = client
        .batch_metadata_deep_with_release_age_packages_and_package_specs_stream(
            &["stream-first".to_string(), "stream-second".to_string()],
            &[],
            false,
            &[],
            None,
        )
        .await
        .expect("stream should open");

    let first = entries
        .next()
        .await
        .expect("first stream entry should parse")
        .expect("first stream entry should be yielded");
    let first_elapsed = started.elapsed();
    assert_eq!(first.0, "stream-first");
    assert!(
        first_elapsed < Duration::from_millis(250),
        "first entry should arrive before the delayed second chunk; got {first_elapsed:?}"
    );

    let second = entries
        .next()
        .await
        .expect("second stream entry should parse")
        .expect("second stream entry should be yielded");
    assert_eq!(second.0, "stream-second");
    assert!(
        entries
            .next()
            .await
            .expect("stream should finish")
            .is_none(),
        "stream should be exhausted after two entries"
    );

    server.await.unwrap();
}

#[tokio::test]
async fn batch_metadata_ndjson_parses_utf8_split_across_http_chunks() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0u8; 4096];
        let _ = stream.read(&mut request).await.unwrap();

        let mut metadata: serde_json::Value =
            serde_json::from_str(&test_metadata_json("kleur")).unwrap();
        metadata["description"] = serde_json::json!("snowman ☃ package");
        let line = serde_json::json!({
            "name": "kleur",
            "metadata": metadata,
        })
        .to_string()
            + "\n";
        let bytes = line.as_bytes();
        let split_start = bytes
            .windows("☃".len())
            .position(|window| window == "☃".as_bytes())
            .unwrap();
        let chunks = [
            &bytes[..split_start + 1],
            &bytes[split_start + 1..split_start + 2],
            &bytes[split_start + 2..],
        ];

        stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();

        for chunk in chunks {
            let header = format!("{:X}\r\n", chunk.len());
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(chunk).await.unwrap();
            stream.write_all(b"\r\n").await.unwrap();
            stream.flush().await.unwrap();
            sleep(Duration::from_millis(10)).await;
        }

        stream.write_all(b"0\r\n\r\n").await.unwrap();
        stream.flush().await.unwrap();
    });

    let (client, _tmp) = client_with_mock_server(&format!("http://{address}"));
    let result = client
        .batch_metadata(&["kleur".to_string()])
        .await
        .expect("NDJSON parser should handle UTF-8 sequences split across chunk boundaries");

    assert_eq!(result.len(), 1);
    assert_eq!(result["kleur"].name, "kleur");
    assert_eq!(
        result["kleur"].description.as_deref(),
        Some("snowman ☃ package")
    );

    server.await.unwrap();
}

#[tokio::test]
async fn batch_metadata_ndjson_ignores_truncated_final_line_after_valid_entries() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let valid_name = "kleur";
    let valid_metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(valid_name)).expect("valid metadata json");
    let ndjson_body = format!(
        "{}\n{{\"name\":\"broken-final\",\"metadata\":",
        serde_json::json!({
            "name": valid_name,
            "metadata": valid_metadata,
        })
    );

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(ndjson_body, "application/x-ndjson"))
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[valid_name.to_string(), "broken-final".to_string()])
        .await
        .expect("truncated trailing NDJSON should preserve already parsed metadata");

    assert_eq!(result.len(), 1);
    assert_eq!(result[valid_name].name, valid_name);
    assert!(!result.contains_key("broken-final"));
}

#[tokio::test]
async fn batch_metadata_ndjson_skips_mismatched_package_identity_and_does_not_cache_it() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let requested_name = "express";
    let wrong_name = "lodash";
    let wrong_metadata: serde_json::Value =
        serde_json::from_str(&test_metadata_json(wrong_name)).expect("valid metadata json");
    let ndjson_body = serde_json::json!({
        "name": requested_name,
        "metadata": wrong_metadata,
    })
    .to_string();

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(ndjson_body, "application/x-ndjson"))
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .batch_metadata(&[requested_name.to_string()])
        .await
        .expect("mismatched NDJSON entries should be ignored, not fail the whole batch");

    assert!(
        result.is_empty(),
        "mismatched metadata should not be returned"
    );
    assert!(
        client
            .read_metadata_cache(
                &client
                    .npm_worker_metadata_cache_key(requested_name)
                    .unwrap(),
            )
            .is_none(),
        "mismatched metadata should not poison the requested package cache"
    );
}

#[tokio::test]
async fn batch_metadata_json_truncated_body_returns_parse_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());

    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("content-type", "application/json")
                .set_body_raw("{\"packages\":{\"express\":", "application/json"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client.batch_metadata(&["express".to_string()]).await;

    assert!(matches!(
        result,
        Err(LpmError::Registry(message)) if message.contains("batch metadata") && message.contains("failed to parse JSON")
    ));
}

#[tokio::test]
async fn lpm_metadata_rejects_a_response_for_another_package_without_caching_it() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let requested = "@lpm.dev/test.requested-identity";
    let unexpected = "@lpm.dev/test.unexpected-identity";

    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/test.requested-identity"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(unexpected)))
        .expect(1)
        .mount(&server)
        .await;

    let result = client
        .get_package_metadata(&PackageName::parse(requested).unwrap())
        .await;

    assert!(matches!(
        result,
        Err(LpmError::Registry(message))
            if message.contains("unexpected package")
                && message.contains(unexpected)
                && message.contains(requested)
    ));
}

#[tokio::test]
async fn direct_npm_metadata_rejects_a_response_for_another_package_without_caching_it() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let requested = "requested-direct-identity";
    let unexpected = "unexpected-direct-identity";

    Mock::given(method("GET"))
        .and(path("/requested-direct-identity"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(unexpected)))
        .expect(1)
        .mount(&server)
        .await;

    let result = client.get_npm_metadata_direct(requested).await;

    assert!(matches!(
        result,
        Err(LpmError::Registry(message))
            if message.contains("unexpected package")
                && message.contains(unexpected)
                && message.contains(requested)
    ));
    assert!(
        client
            .read_metadata_cache(
                &client.npm_direct_metadata_cache_key(requested, PublicNpmAccess::ANONYMOUS)
            )
            .is_none()
    );
}

#[tokio::test]
async fn direct_npm_metadata_empty_404_identifies_the_requested_package() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);
    let name = "missing-direct-package";

    Mock::given(method("GET"))
        .and(path("/missing-direct-package"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;

    let result = client.get_npm_metadata_direct(name).await;

    assert!(matches!(
        result,
        Err(LpmError::RegistryHttp(answer)) if answer.status == 404 && answer.message.contains(name)
    ));
}

#[tokio::test]
async fn public_and_proxy_only_metadata_caches_are_isolated() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let worker = MockServer::start().await;
    let npm = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_base_url(worker.uri())
        .with_npm_registry_url(npm.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let name = "route-isolated-package";

    Mock::given(method("GET"))
        .and(path("/route-isolated-package"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json_version(name, "1.0.0")),
        )
        .expect(1)
        .mount(&npm)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/registry/route-isolated-package"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json_version(name, "2.0.0")),
        )
        .expect(1)
        .mount(&worker)
        .await;

    let direct = client.get_npm_metadata_direct(name).await.unwrap();
    let proxy = client
        .get_npm_package_metadata_proxy_only(name)
        .await
        .unwrap();

    assert_eq!(direct.latest_version_tag(), Some("1.0.0"));
    assert_eq!(proxy.latest_version_tag(), Some("2.0.0"));
}

#[tokio::test]
async fn proxy_only_revalidation_does_not_accept_a_fresh_cached_packument() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let worker = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_base_url(worker.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let name = "proxy-revalidation";

    Mock::given(method("GET"))
        .and(path("/api/registry/proxy-revalidation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json_version(name, "1.0.0")),
        )
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&worker)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/registry/proxy-revalidation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json_version(name, "2.0.0")),
        )
        .with_priority(2)
        .expect(1)
        .mount(&worker)
        .await;

    let cached = client
        .get_npm_package_metadata_proxy_only(name)
        .await
        .unwrap();
    let refreshed = client
        .revalidate_npm_package_metadata_proxy_only(name)
        .await
        .unwrap();

    assert_eq!(cached.latest_version_tag(), Some("1.0.0"));
    assert_eq!(refreshed.latest_version_tag(), Some("2.0.0"));
}

#[tokio::test]
async fn direct_revalidation_does_not_accept_a_fresh_cached_packument() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(npm.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let name = "direct-revalidation";

    Mock::given(method("GET"))
        .and(path("/direct-revalidation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json_version(name, "1.0.0")),
        )
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&npm)
        .await;
    Mock::given(method("GET"))
        .and(path("/direct-revalidation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json_version(name, "2.0.0")),
        )
        .with_priority(2)
        .expect(1)
        .mount(&npm)
        .await;

    let cached = client.get_npm_metadata_direct(name).await.unwrap();
    let refreshed = client
        .revalidate_npm_metadata_direct_with_timings(name)
        .await
        .unwrap()
        .metadata;

    assert_eq!(cached.latest_version_tag(), Some("1.0.0"));
    assert_eq!(refreshed.latest_version_tag(), Some("2.0.0"));
}

#[tokio::test]
async fn proxy_only_release_times_never_fall_back_to_direct_npm() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let worker = MockServer::start().await;
    let npm = MockServer::start().await;
    let name = "private-release-times";
    Mock::given(method("GET"))
        .and(path("/api/registry/private-release-times"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&worker)
        .await;
    Mock::given(method("GET"))
        .and(path("/private-release-times"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": name,
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        })))
        .expect(0)
        .mount(&npm)
        .await;
    let client = RegistryClient::new()
        .with_base_url(worker.uri())
        .with_npm_registry_url(npm.uri())
        .with_cache_dir(None);

    let result = client.get_npm_release_times_proxy_only(name).await;

    assert!(result.is_err());
}

#[tokio::test]
async fn lpm_metadata_cache_is_isolated_by_bearer_principal() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let name = "@lpm.dev/test.principal-cache";

    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/test.principal-cache"))
        .and(header("authorization", "Bearer principal-a"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json_version(name, "1.0.0")),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/test.principal-cache"))
        .and(header("authorization", "Bearer principal-b"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json_version(name, "2.0.0")),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client_a = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("principal-a")
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let client_b = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("principal-b")
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let package = PackageName::parse(name).unwrap();

    let first = client_a.get_package_metadata(&package).await.unwrap();
    let second = client_b.get_package_metadata(&package).await.unwrap();

    assert_eq!(first.latest_version_tag(), Some("1.0.0"));
    assert_eq!(second.latest_version_tag(), Some("2.0.0"));
}

#[tokio::test]
async fn lpm_metadata_cache_is_isolated_by_registry_origin() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let first_server = MockServer::start().await;
    let second_server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let name = "@lpm.dev/test.origin-cache";

    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/test.origin-cache"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json_version(name, "1.0.0")),
        )
        .expect(1)
        .mount(&first_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/test.origin-cache"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(test_metadata_json_version(name, "2.0.0")),
        )
        .expect(1)
        .mount(&second_server)
        .await;

    let first_client = RegistryClient::new()
        .with_base_url(first_server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let second_client = RegistryClient::new()
        .with_base_url(second_server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let package = PackageName::parse(name).unwrap();

    let first = first_client.get_package_metadata(&package).await.unwrap();
    let second = second_client.get_package_metadata(&package).await.unwrap();

    assert_eq!(first.latest_version_tag(), Some("1.0.0"));
    assert_eq!(second.latest_version_tag(), Some("2.0.0"));
}

#[tokio::test]
async fn batch_metadata_deep_tolerates_slow_streaming_body_under_read_timeout() {
    // Client scoped tight: connect_timeout = read_timeout = 500 ms.
    // Any individual chunk gap > 500 ms would trip read_timeout and
    // fail the test — the stream server intentionally stays under
    // that bound by sending every 300 ms.
    let tmp = tempfile::tempdir().expect("temp dir");
    let short = std::time::Duration::from_millis(500);
    let http_default = RegistryClient::build_http_client(short, short);

    // Stream 4 NDJSON lines at 200 ms apart → 800 ms wall-clock
    // total. That's ~1.6× the 500 ms window a wall-clock
    // `.timeout()` would have enforced. With `read_timeout`, the
    // per-chunk window resets on each chunk so the full body arrives
    // intact. Kept short so the test itself stays under 1 s.
    let packages: Vec<String> = (0..4).map(|i| format!("slow-pkg-{i}")).collect();
    let (base_url, server_handle) =
        slow_streaming_ndjson_server(packages.clone(), std::time::Duration::from_millis(200)).await;

    let mut client = RegistryClient::new().with_base_url(&base_url);
    // `http` is `Arc<HttpClients>`. Wrap the short-timeout default
    // client in a fresh HttpClients shell.
    client.http = HttpClients::from_default_client(http_default);
    client.cache_dir = Some(tmp.path().to_path_buf());

    let started = std::time::Instant::now();
    let result = client.batch_metadata_deep(&packages).await;
    let elapsed = started.elapsed();

    server_handle.await.expect("server task completed");

    assert!(
        result.is_ok(),
        "slow-but-progressing stream must succeed with read_timeout; got {:?} after {elapsed:?}",
        result.err(),
    );
    let map = result.unwrap();
    assert_eq!(
        map.len(),
        4,
        "all 4 NDJSON entries should parse; got {}",
        map.len()
    );
    assert!(
        elapsed >= std::time::Duration::from_millis(700),
        "stream should take ~800 ms total (4 chunks × 200 ms); \
             got {elapsed:?}. If this is fast, the test isn't actually \
             exercising the long-stream case the fix targets."
    );
}

#[tokio::test]
async fn batch_metadata_deep_fails_under_old_wallclock_timeout() {
    // Regression guard written in reverse: same slow streaming server the
    // happy-path test uses, but the client is built with `.timeout()` — a
    // wall-clock cap. The stream takes ~3 s total, the wall-clock is 500 ms,
    // so the request dies mid-body with a reqwest body decode error sourced
    // from `operation timed out`. This test deliberately invokes the reqwest
    // builder directly with the old API shape so the wire-level failure mode
    // stays visible: if someone re-introduces `.timeout(N)` on the prod
    // builder, this test is the spec that says "that path fails for
    // legitimately slow streams."
    let tmp = tempfile::tempdir().expect("temp dir");
    let old_style_http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(500))
        .build()
        .expect("build client");

    // 4 chunks × 200 ms = 800 ms total stream, exceeding the
    // 500 ms wall-clock timeout by ~300 ms.
    let packages: Vec<String> = (0..4).map(|i| format!("wallclock-pkg-{i}")).collect();
    let (base_url, server_handle) =
        slow_streaming_ndjson_server(packages.clone(), std::time::Duration::from_millis(200)).await;

    let mut client = RegistryClient::new().with_base_url(&base_url);
    // Put the wall-clock-timeout client in every pool so the manual
    // redirect transport preserves the legacy timeout under test.
    client.http = HttpClients::from_default_clients(
        old_style_http.clone(),
        old_style_http.clone(),
        old_style_http,
    );
    client.cache_dir = Some(tmp.path().to_path_buf());

    let result = client.batch_metadata_deep(&packages).await;

    // Abort the server task — the client died mid-stream so the
    // server's `write_half.flush()` will return `BrokenPipe` on
    // some chunk. Abort prevents the spawned task from panicking
    // into the test harness with a misleading "write chunk" error
    // that looks like a test assertion failure.
    server_handle.abort();

    match result {
        Ok(map) => panic!(
            "wall-clock `.timeout()` should abort mid-body; \
                 instead got a successful map of {} entries. If this test \
                 now passes, either the reqwest API changed semantics \
                 (unlikely — `.timeout()` is still wall-clock in 0.12) \
                 or the streaming server finished faster than expected; \
                 re-check the timings.",
            map.len(),
        ),
        Err(LpmError::Network(msg)) => {
            assert!(
                msg.contains("timed out") || msg.contains("timeout"),
                "error should mention the timeout, but was: {msg}"
            );
        }
        Err(other) => panic!("expected Network timeout error, got {other:?}"),
    }
}

#[tokio::test]
async fn get_npm_metadata_direct_skips_proxy_tier_entirely() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Two mock servers: proxy (= base_url, LPM Worker) and direct
    // npm registry. direct-tier fetch must hit ONLY the npm server.
    // If the implementation ever silently falls back through the
    // proxy tier, the proxy server's `expect(0)` will fail.
    let proxy_server = MockServer::start().await;
    let npm_server = MockServer::start().await;

    let pkg = "lodash";
    let body = test_metadata_json(pkg);

    // Proxy mock configured to fail the test if hit. `expect(0)` is
    // verified when the server is dropped.
    Mock::given(method("GET"))
        .and(path(format!("/api/registry/{pkg}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(&body))
        .expect(0)
        .mount(&proxy_server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("/{pkg}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(&body))
        .expect(1)
        .mount(&npm_server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());

    let got = client
        .get_npm_metadata_direct(pkg)
        .await
        .expect("direct fetch should succeed");
    assert_eq!(got.name, pkg);
    // expectations verified when mocks are dropped — proxy must
    // have received 0 calls.
}

#[tokio::test]
async fn command_scoped_metadata_cache_single_flights_independent_resolvers_without_disk_cache() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let package = "shared-importer-package";
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(50))
                .set_body_string(test_metadata_json(package)),
        )
        .expect(1)
        .mount(&npm_server)
        .await;

    let mut client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .clone_with_metadata_memory_cache();
    client.cache_dir = None;
    let first = client.clone_with_config();
    let second = client.clone_with_config();

    let (first_result, second_result) = tokio::join!(
        first.get_npm_metadata_direct(package),
        second.get_npm_metadata_direct(package),
    );
    assert_eq!(first_result.unwrap().name, package);
    assert_eq!(second_result.unwrap().name, package);
}

#[tokio::test]
async fn command_scoped_metadata_cache_returns_the_same_arc_for_direct_registry_hits() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let package = "shared-arc-package";
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json(package)))
        .expect(1)
        .mount(&npm_server)
        .await;

    let mut client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .clone_with_metadata_memory_cache();
    client.cache_dir = None;
    client.get_npm_metadata_direct(package).await.unwrap();

    let first = client
        .npm_metadata_direct_memory_cache(package)
        .expect("first memory-cache hit");
    let second = client
        .npm_metadata_direct_memory_cache(package)
        .expect("second memory-cache hit");

    assert!(Arc::ptr_eq(&first, &second));
}

#[tokio::test]
async fn command_scoped_metadata_cache_single_flights_custom_registry_resolvers() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let registry = MockServer::start().await;
    let package = "shared-custom-importer-package";
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .and(header("Accept", "application/vnd.npm.install-v1+json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(50))
                .set_body_string(test_metadata_json(package)),
        )
        .expect(1)
        .mount(&registry)
        .await;

    let mut client = RegistryClient::new().clone_with_metadata_memory_cache();
    client.cache_dir = None;
    let first = client.clone_with_config();
    let second = client.clone_with_config();
    let base_url = registry.uri();

    let (first_result, second_result) = tokio::join!(
        first.get_npm_metadata_from(&base_url, package, None),
        second.get_npm_metadata_from(&base_url, package, None),
    );

    assert_eq!(first_result.unwrap().name, package);
    assert_eq!(second_result.unwrap().name, package);
}

#[tokio::test]
async fn command_scoped_release_time_cache_single_flights_independent_resolvers() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let package = "shared-release-time-package";
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .and(header("Accept", "application/json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(50))
                .set_body_json(serde_json::json!({
                    "name": package,
                    "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
                })),
        )
        .expect(1)
        .mount(&npm_server)
        .await;

    let mut client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .clone_with_metadata_memory_cache();
    client.cache_dir = None;
    let first = client.clone_with_config();
    let second = client.clone_with_config();

    let (first_result, second_result) = tokio::join!(
        first.get_npm_release_times_routed_full(package, crate::UpstreamRoute::NpmDirect),
        second.get_npm_release_times_routed_full(package, crate::UpstreamRoute::NpmDirect),
    );

    assert_eq!(
        first_result.unwrap().time,
        second_result.unwrap().time,
        "independent resolvers must observe the same cached publication times",
    );
}

#[tokio::test]
async fn command_scoped_release_time_cache_single_flights_custom_registry_resolvers() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let registry = MockServer::start().await;
    let package = "shared-custom-release-time-package";
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .and(header("Accept", "application/json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(50))
                .set_body_json(serde_json::json!({
                    "name": package,
                    "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
                })),
        )
        .expect(1)
        .mount(&registry)
        .await;

    let mut client = RegistryClient::new().clone_with_metadata_memory_cache();
    client.cache_dir = None;
    let first = client.clone_with_config();
    let second = client.clone_with_config();
    let base_url = registry.uri();

    let (first_result, second_result) = tokio::join!(
        first.get_npm_release_times_from_full(&base_url, package, None),
        second.get_npm_release_times_from_full(&base_url, package, None),
    );

    assert_eq!(
        first_result.unwrap().time,
        second_result.unwrap().time,
        "equivalent custom-registry resolvers must reuse one immutable response",
    );
}

#[tokio::test]
async fn command_scoped_metadata_cache_keeps_direct_registry_origins_isolated() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let first_registry = MockServer::start().await;
    let second_registry = MockServer::start().await;
    let package = "shared-route-package";
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(test_metadata_json_version(package, "1.0.0")),
        )
        .expect(1)
        .mount(&first_registry)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{package}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(test_metadata_json_version(package, "2.0.0")),
        )
        .expect(1)
        .mount(&second_registry)
        .await;

    let mut shared = RegistryClient::new().clone_with_metadata_memory_cache();
    shared.cache_dir = None;
    let first = shared
        .clone_with_config()
        .with_npm_registry_url(first_registry.uri());
    let second = shared
        .clone_with_config()
        .with_npm_registry_url(second_registry.uri());

    let first_result = first.get_npm_metadata_direct(package).await.unwrap();
    let second_result = second.get_npm_metadata_direct(package).await.unwrap();

    assert_eq!(first_result.latest_version_tag(), Some("1.0.0"));
    assert_eq!(second_result.latest_version_tag(), Some("2.0.0"));
}

#[tokio::test]
async fn selected_history_falls_back_for_missing_or_mismatched_version_identity() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for history in [
        serde_json::json!({"name": "selected", "versions": {}}),
        serde_json::json!({"name": "wrong", "versions": {"1.0.0": {"name": "selected", "version": "1.0.0"}}}),
        serde_json::json!({"name": "selected", "versions": {"1.0.0": {"name": "wrong", "version": "1.0.0"}}}),
        serde_json::json!({"name": "selected", "versions": {"1.0.0": {"name": "selected", "version": "2.0.0"}}}),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/selected"))
            .respond_with(ResponseTemplate::new(200).set_body_json(history))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/selected/1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "selected", "version": "1.0.0", "libc": ["musl"]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None);
        let selected = client
            .get_npm_version_from_history_with_timings("selected", "1.0.0")
            .await
            .unwrap();
        assert!(!selected.timings.selected_from_history);
        assert_eq!(selected.metadata.versions["1.0.0"].libc, vec!["musl"]);
        server.verify().await;
    }
}

#[tokio::test]
async fn selected_history_no_store_fetches_again_without_a_validator() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/selected"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "no-store")
                .insert_header("ETag", "\"history\"")
                .set_body_json(serde_json::json!({"name": "selected", "versions": {
                    "1.0.0": {"name": "selected", "version": "1.0.0"}
                }})),
        )
        .expect(2)
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(cache.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    for _ in 0..2 {
        let selected = client
            .get_npm_version_from_history_with_timings("selected", "1.0.0")
            .await
            .unwrap();
        assert!(!selected.timings.cache_hit);
    }
    for request in server.received_requests().await.unwrap() {
        assert!(!request.headers.contains_key("if-none-match"));
    }
    assert!(
        client
            .read_cache_validator(&client.npm_selected_history_cache_key(
                "selected",
                "1.0.0",
                PublicNpmAccess::ANONYMOUS
            ))
            .is_none()
    );
    server.verify().await;
}

#[tokio::test]
async fn selected_history_unusable_304_reports_the_unconditional_response() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let calls = AtomicUsize::new(0);
    Mock::given(method("GET"))
        .and(path("/selected"))
        .respond_with(move |_: &wiremock::Request| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(304)
            } else {
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"name": "selected", "versions": {
                        "1.0.0": {"name": "selected", "version": "1.0.0"}
                    }}),
                )
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);
    let selected = client
        .get_npm_version_from_history_with_timings("selected", "1.0.0")
        .await
        .unwrap();
    assert!(selected.timings.selected_from_history);
    assert!(
        !selected.timings.not_modified,
        "fresh 200 body must not be counted as cache revalidation"
    );
    assert!(selected.timings.body_bytes > 0);
    server.verify().await;
}

#[tokio::test]
async fn selected_history_caches_only_the_requested_version_and_invalidates_it() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let history = serde_json::json!({
        "name": "selected", "dist-tags": {"latest": "2.0.0"},
        "versions": {
            "1.0.0": {"name": "selected", "version": "1.0.0", "libc": ["glibc"], "bundleDependencies": ["vendored"], "bundledDependencies": ["ignored-alias"],
                "dist": {"tarball": "https://example.invalid/selected.tgz", "integrity": "sha512-selected"}},
            "2.0.0": {"name": "selected", "version": "2.0.0"}
        }
    });
    Mock::given(method("GET"))
        .and(path("/selected"))
        .and(header("accept", "application/json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(history)
                .insert_header("Cache-Control", "max-age=300"),
        )
        .expect(2)
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(cache.path().to_path_buf()))
        .with_synchronous_cache_writes(true);

    let first = client
        .get_npm_version_from_history_with_timings("selected", "1.0.0")
        .await
        .unwrap();
    let cached = client
        .get_npm_version_from_history_with_timings("selected", "1.0.0")
        .await
        .unwrap();
    assert!(first.timings.selected_from_history);
    assert!(cached.timings.cache_hit);
    assert_eq!(cached.metadata.versions.len(), 1);
    assert_eq!(cached.metadata.versions["1.0.0"].libc, vec!["glibc"]);
    assert_eq!(
        cached.metadata.versions["1.0.0"].bundle_dependencies,
        vec!["vendored"]
    );
    assert!(cached.metadata.dist_tags.is_empty());
    assert!(cached.metadata.time.is_empty());
    assert!(
        client
            .read_metadata_cache(
                &client.npm_direct_metadata_cache_key("selected", PublicNpmAccess::ANONYMOUS)
            )
            .is_none()
    );
    client.invalidate_npm_version_metadata_cache("selected", "1.0.0");
    let refreshed = client
        .get_npm_version_from_history_with_timings("selected", "1.0.0")
        .await
        .unwrap();
    assert!(!refreshed.timings.cache_hit);
    server.verify().await;
}

#[tokio::test]
async fn selected_history_reuses_a_valid_legacy_document_without_sending_its_validator() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/legacy/1.0.0"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({
                    "name": "legacy", "version": "1.0.0"
                }))
                .insert_header("ETag", "\"version-endpoint\"")
                .insert_header("Cache-Control", "max-age=300"),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/legacy"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(cache.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    client
        .get_npm_version_metadata_direct_with_timings("legacy", "1.0.0")
        .await
        .unwrap();
    let selected = client
        .get_npm_version_from_history_with_timings("legacy", "1.0.0")
        .await
        .unwrap();
    assert!(selected.timings.cache_hit);
    assert!(!selected.timings.selected_from_history);
    server.verify().await;
}

#[tokio::test]
async fn selected_history_falls_back_when_the_declared_body_exceeds_its_bound() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/large-history"))
        .respond_with(
            ResponseTemplate::new(200).set_body_bytes(vec![b' '; MAX_VERSION_METADATA_BYTES + 1]),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/large-history/1.0.0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "large-history", "version": "1.0.0"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);
    let selected = client
        .get_npm_version_from_history_with_timings("large-history", "1.0.0")
        .await
        .unwrap();
    assert!(!selected.timings.selected_from_history);
    assert_eq!(selected.metadata.versions.len(), 1);
    server.verify().await;
}

#[tokio::test]
async fn get_npm_version_metadata_full_routed_bypasses_warm_abbreviated_cache_on_npm_direct() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let pkg = "huge-direct-pkg";
    let version = "2.0.0";

    // Abbreviated packument lacks description, license, homepage, bin, devDependencies.
    Mock::given(method("GET"))
        .and(path(format!("/{pkg}")))
        .and(header("accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": pkg,
            "dist-tags": { "latest": version },
            "versions": {
                version: {
                    "name": pkg,
                    "version": version,
                    "dist": {
                        "tarball": format!("{}/{pkg}/-/{pkg}-{version}.tgz", npm_server.uri()),
                        "shasum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    }
                }
            }
        })))
        .expect(1)
        .mount(&npm_server)
        .await;

    // Single-version full document returns all display fields.
    Mock::given(method("GET"))
        .and(path(format!("/{pkg}/{version}")))
        .and(header("accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": pkg,
            "version": version,
            "description": "Direct full single-version description",
            "license": "MIT",
            "homepage": "https://direct.example.dev",
            "bin": { "huge-direct": "./bin/cli.js" },
            "devDependencies": { "vitest": "^3.0.0" },
            "dist": {
                "tarball": format!("{}/{pkg}/-/{pkg}-{version}.tgz", npm_server.uri()),
                "shasum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }
        })))
        .expect(1)
        .mount(&npm_server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .with_synchronous_cache_writes(true);
    client.cache_dir = Some(tmp.path().to_path_buf());

    // Warm both in-memory and on-disk abbreviated packument caches first.
    let abbrev = client
        .revalidate_npm_metadata_direct_with_timings(pkg)
        .await
        .expect("abbreviated packument fetch should succeed");
    assert!(abbrev.metadata.versions[version].display.is_none());

    // Full display single-version fetch must NOT project from the warm
    // abbreviated cache; it must fetch GET /<pkg>/<version> directly.
    let full = client
        .get_npm_version_metadata_full_routed(pkg, version, crate::UpstreamRoute::NpmDirect)
        .await
        .expect("full single-version fetch should succeed");
    let ver = full.versions.get(version).expect("version entry");
    assert_eq!(
        ver.description.as_deref(),
        Some("Direct full single-version description")
    );
    assert_eq!(ver.license(), Some("MIT"));
    assert_eq!(ver.homepage(), Some("https://direct.example.dev"));
    assert_eq!(
        ver.bin_entries()
            .and_then(|b| b.get("huge-direct"))
            .map(String::as_str),
        Some("./bin/cli.js")
    );
    assert_eq!(
        ver.dev_dependencies.get("vitest").map(String::as_str),
        Some("^3.0.0")
    );
}

#[tokio::test]
async fn get_npm_version_metadata_full_routed_encodes_scoped_custom_registry_and_enforces_version_cap()
 {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let custom_server = MockServer::start().await;
    let pkg = "@acme/custom-pkg";
    let version = "1.4.0";

    Mock::given(method("GET"))
        .and(path(format!("/{}/{version}", pkg.replacen('/', "%2f", 1))))
        .and(header("accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": pkg,
            "version": version,
            "description": "Scoped custom registry description",
            "license": "Apache-2.0",
            "homepage": "https://acme.example.dev",
            "bin": { "acme-cli": "./bin/acme.js" },
            "devDependencies": { "typescript": "^5.8.0" },
            "dist": {
                "tarball": format!("{}/{pkg}/-/custom-pkg-{version}.tgz", custom_server.uri()),
                "shasum": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }
        })))
        .expect(1)
        .mount(&custom_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/@acme%2foversized/1.0.0"))
        .and(header("accept", "application/json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_bytes(vec![b' '; MAX_VERSION_METADATA_BYTES + 1]),
        )
        .expect(1)
        .mount(&custom_server)
        .await;

    let client = RegistryClient::new();
    let route = crate::UpstreamRoute::Custom {
        target: crate::RegistryTarget::from_npmrc_url(&custom_server.uri()).expect("target"),
        auth: None,
    };

    let full = client
        .get_npm_version_metadata_full_routed(pkg, version, route.clone())
        .await
        .expect("scoped custom-registry single-version fetch should succeed");
    let ver = full.versions.get(version).expect("version entry");
    assert_eq!(
        ver.description.as_deref(),
        Some("Scoped custom registry description")
    );
    assert_eq!(ver.license(), Some("Apache-2.0"));
    assert_eq!(ver.homepage(), Some("https://acme.example.dev"));
    assert_eq!(
        ver.bin_entries()
            .and_then(|b| b.get("acme-cli"))
            .map(String::as_str),
        Some("./bin/acme.js")
    );
    assert_eq!(
        ver.dev_dependencies.get("typescript").map(String::as_str),
        Some("^5.8.0")
    );

    let oversized_err = client
        .get_npm_version_metadata_full_routed("@acme/oversized", "1.0.0", route)
        .await
        .expect_err("single-version response over 4 MiB must be rejected");
    assert!(
        oversized_err.to_string().contains("exceeds")
            || oversized_err.to_string().contains("limit")
            || oversized_err.to_string().contains("too large"),
        "expected size-cap error, got: {oversized_err}"
    );

    custom_server.verify().await;
}

#[tokio::test]
async fn get_npm_version_metadata_direct_fetches_and_caches_version_document() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let pkg = "exact-doc-pkg";
    let version = "1.2.3";
    let body = serde_json::json!({
        "name": pkg,
        "version": version,
        "dist": {
            "tarball": "https://example.com/exact-doc-pkg-1.2.3.tgz",
            "integrity": "sha512-test"
        },
        "dependencies": {
            "left-pad": "^1.3.0"
        }
    });

    Mock::given(method("GET"))
        .and(path(format!("/{pkg}/{version}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1)
        .mount(&npm_server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .with_synchronous_cache_writes(true);
    client.cache_dir = Some(tmp.path().to_path_buf());

    let first = client
        .get_npm_version_metadata_direct_with_timings(pkg, version)
        .await
        .expect("version document fetch should succeed");
    let second = client
        .get_npm_version_metadata_direct_with_timings(pkg, version)
        .await
        .expect("cached version document should succeed");

    assert!(first.metadata.versions.contains_key(version));
    assert!(second.timings.cache_hit);
    assert_eq!(
        second
            .metadata
            .versions
            .get(version)
            .and_then(|metadata| metadata.dependencies.get("left-pad"))
            .map(String::as_str),
        Some("^1.3.0")
    );
    assert!(
        client
            .read_metadata_cache(&client.npm_direct_version_metadata_cache_key(
                pkg,
                version,
                PublicNpmAccess::ANONYMOUS
            ))
            .is_some(),
        "version document should use a cache key separate from npm:{pkg}"
    );
}

#[tokio::test]
async fn get_npm_version_metadata_direct_reuses_stale_immutable_version_without_network() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let pkg = "stale-exact-immutable";
    let version = "1.2.3";
    let body = serde_json::json!({
        "name": pkg,
        "version": version,
        "dist": {
            "tarball": format!("{}/{pkg}/-/{pkg}-{version}.tgz", npm_server.uri()),
            "integrity": format!("sha512-{}==", "A".repeat(86)),
        }
    });

    Mock::given(method("GET"))
        .and(path(format!("/{pkg}/{version}")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "max-age=300")
                .set_body_json(body),
        )
        .expect(1)
        .mount(&npm_server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .with_synchronous_cache_writes(true);
    client.cache_dir = Some(tmp.path().to_path_buf());

    let first = client
        .get_npm_version_metadata_direct_with_timings(pkg, version)
        .await
        .expect("initial version document fetch should succeed");
    assert!(!first.timings.cache_hit);

    let key =
        client.npm_direct_version_metadata_cache_key(pkg, version, PublicNpmAccess::ANONYMOUS);
    let path = client.cache_path(&key).unwrap();
    std::fs::set_times(
        &path,
        std::fs::FileTimes::new()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
    )
    .unwrap();

    let second = client
        .get_npm_version_metadata_direct_with_timings(pkg, version)
        .await
        .expect("stale immutable version document should reuse cache without network");
    assert!(second.timings.cache_hit);
    assert!(second.metadata.versions.contains_key(version));
    npm_server.verify().await;
}

#[tokio::test]
async fn selected_history_reuses_stale_immutable_version_without_network() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let pkg = "stale-selected-history-immutable";
    let version = "1.2.3";
    let history = serde_json::json!({
        "name": pkg,
        "dist-tags": { "latest": version },
        "versions": {
            version: {
                "name": pkg,
                "version": version,
                "dist": {
                    "tarball": format!("{}/{pkg}/-/{pkg}-{version}.tgz", npm_server.uri()),
                    "integrity": format!("sha512-{}==", "A".repeat(86)),
                }
            }
        }
    });

    Mock::given(method("GET"))
        .and(path(format!("/{pkg}")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "max-age=300")
                .insert_header("ETag", "\"v1\"")
                .set_body_json(history),
        )
        .expect(1)
        .mount(&npm_server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .with_synchronous_cache_writes(true);
    client.cache_dir = Some(tmp.path().to_path_buf());

    let first = client
        .get_npm_version_from_history_with_timings(pkg, version)
        .await
        .expect("initial selected-history fetch should succeed");
    assert!(!first.timings.cache_hit);
    assert!(first.timings.selected_from_history);

    let key = client.npm_selected_history_cache_key(pkg, version, PublicNpmAccess::ANONYMOUS);
    let cache_path = client.cache_path(&key).unwrap();
    std::fs::set_times(
        &cache_path,
        std::fs::FileTimes::new()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
    )
    .unwrap();

    let second = client
        .get_npm_version_from_history_with_timings(pkg, version)
        .await
        .expect("stale immutable selected-history entry should reuse cache without network");
    assert!(second.timings.cache_hit);
    assert!(second.timings.selected_from_history);
    assert!(second.metadata.versions.contains_key(version));
    npm_server.verify().await;
}

#[tokio::test]
async fn get_npm_version_metadata_direct_rejects_wrong_network_version_document() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let pkg = "exact-doc-network-wrong";
    let version = "1.2.3";

    Mock::given(method("GET"))
        .and(path(format!("/{}/{version}", pkg.replacen('/', "%2f", 1))))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "some-other-package",
            "version": version,
            "dist": {
                "tarball": "https://example.com/some-other-package-1.2.3.tgz",
                "integrity": "sha512-test"
            },
            "dependencies": {}
        })))
        .expect(1)
        .mount(&npm_server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));
    let err = client
        .get_npm_version_metadata_direct_with_timings(pkg, version)
        .await
        .expect_err("wrong network version document should fail validation");

    assert!(
        err.to_string().contains("some-other-package")
            && err.to_string().contains(pkg)
            && err.to_string().contains(version),
        "error should name expected and actual package/version, got: {err}"
    );
}

#[tokio::test]
async fn get_npm_version_metadata_direct_rejects_oversized_version_document() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let pkg = "exact-doc-oversized";
    let version = "1.2.3";

    Mock::given(method("GET"))
        .and(path(format!("/{pkg}/{version}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_bytes(vec![b' '; MAX_VERSION_METADATA_BYTES + 1]),
        )
        .expect(1)
        .mount(&npm_server)
        .await;

    let client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .with_cache_dir(None);
    let error = client
        .get_npm_version_metadata_direct_with_timings(pkg, version)
        .await
        .expect_err("oversized version document must be rejected before parsing");

    assert!(
        error.to_string().contains("declared body length"),
        "expected pre-stream version-document rejection, got: {error}"
    );
}

#[tokio::test]
async fn get_npm_version_metadata_direct_uses_scoped_package_path() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let pkg = "@scope/exact-doc-pkg";
    let version = "2.0.0";

    Mock::given(method("GET"))
        .and(path(format!("/{}/{version}", pkg.replacen('/', "%2f", 1))))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": pkg,
            "version": version,
            "dist": {
                "tarball": "https://example.com/scope-exact-doc-pkg-2.0.0.tgz",
                "integrity": "sha512-test"
            },
            "dependencies": {}
        })))
        .expect(1)
        .mount(&npm_server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let got = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .get_npm_version_metadata_direct_with_timings(pkg, version)
        .await
        .expect("scoped package exact document fetch should succeed");

    assert!(got.metadata.versions.contains_key(version));
}

#[tokio::test]
async fn get_npm_version_metadata_direct_refetches_wrong_cached_version_document() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let pkg = "exact-doc-refetch";
    let version = "3.2.1";

    Mock::given(method("GET"))
        .and(path(format!("/{}/{version}", pkg.replacen('/', "%2f", 1))))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": pkg,
            "version": version,
            "dist": {
                "tarball": "https://example.com/exact-doc-refetch-3.2.1.tgz",
                "integrity": "sha512-test"
            },
            "dependencies": {}
        })))
        .expect(1)
        .mount(&npm_server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_npm_registry_url(npm_server.uri())
        .with_synchronous_cache_writes(true);
    client.cache_dir = Some(tmp.path().to_path_buf());
    client.write_metadata_cache(
        &client.npm_direct_version_metadata_cache_key(pkg, version, PublicNpmAccess::ANONYMOUS),
        &test_metadata("some-other-package"),
        None,
    );

    let fetched = client
        .get_npm_version_metadata_direct_with_timings(pkg, version)
        .await
        .expect("wrong cached version document should be refetched");

    assert!(!fetched.timings.cache_hit);
    assert!(fetched.metadata.versions.contains_key(version));
}

/// npm's abbreviated packument for a Linux native build: it keeps `os` and
/// `cpu` but has no `libc`, unlike the version document.
async fn mount_linux_native_documents(
    server: &wiremock::MockServer,
    pkg: &str,
    version_document_requests: u64,
) {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let dist = serde_json::json!({
        "tarball": format!("https://example.com/{pkg}-1.0.0.tgz"),
        "integrity": "sha512-native"
    });
    Mock::given(method("GET"))
        .and(path(format!("/{pkg}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": pkg,
            "dist-tags": { "latest": "1.0.0" },
            "modified": "2025-01-01T00:00:00.000Z",
            "versions": {
                "1.0.0": {
                    "name": pkg,
                    "version": "1.0.0",
                    "os": ["linux"],
                    "cpu": ["arm64"],
                    "dist": dist
                }
            }
        })))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{pkg}/1.0.0")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": pkg,
            "version": "1.0.0",
            "os": ["linux"],
            "cpu": ["arm64"],
            "libc": ["musl"],
            "dist": dist
        })))
        .expect(version_document_requests)
        .mount(server)
        .await;
}

#[tokio::test]
async fn selected_version_lookup_fetches_the_version_document_when_the_cached_abbreviated_entry_omits_libc()
 {
    let server = wiremock::MockServer::start().await;
    let pkg = "native-musl-disk";
    mount_linux_native_documents(&server, pkg, 1).await;
    let cache = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(cache.path().to_path_buf()))
        .with_synchronous_cache_writes(true);

    client.get_npm_metadata_direct(pkg).await.unwrap();
    let selected = client
        .get_npm_version_metadata_direct_with_timings(pkg, "1.0.0")
        .await
        .unwrap();

    assert_eq!(selected.metadata.versions["1.0.0"].libc, vec!["musl"]);
    server.verify().await;
}

#[tokio::test]
async fn selected_version_lookup_from_the_memory_cache_fetches_the_version_document_when_the_abbreviated_entry_omits_libc()
 {
    let server = wiremock::MockServer::start().await;
    let pkg = "native-musl-memory";
    mount_linux_native_documents(&server, pkg, 1).await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None)
        .clone_with_metadata_memory_cache();

    client.get_npm_metadata_direct(pkg).await.unwrap();
    let selected = client
        .get_npm_version_metadata_direct_with_timings(pkg, "1.0.0")
        .await
        .unwrap();

    assert_eq!(selected.metadata.versions["1.0.0"].libc, vec!["musl"]);
    server.verify().await;
}

#[tokio::test]
async fn selected_version_lookup_still_serves_a_pure_js_entry_from_the_cached_abbreviated_packument()
 {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let pkg = "pure-js-entry";
    Mock::given(method("GET"))
        .and(path(format!("/{pkg}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": pkg,
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": pkg,
                    "version": "1.0.0",
                    "dist": {
                        "tarball": "https://example.com/pure-js-entry-1.0.0.tgz",
                        "integrity": "sha512-pure"
                    }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{pkg}/1.0.0")))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(cache.path().to_path_buf()))
        .with_synchronous_cache_writes(true);

    client.get_npm_metadata_direct(pkg).await.unwrap();
    let selected = client
        .get_npm_version_metadata_direct_with_timings(pkg, "1.0.0")
        .await
        .unwrap();

    assert!(selected.timings.cache_hit);
    server.verify().await;
}

#[tokio::test]
async fn parallel_fetch_preserves_input_order_across_varying_latencies() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let proxy_server = MockServer::start().await;

    // Six packages. Configure inverted per-response delays so
    // package `aaa` (first input) is the slowest response — if the
    // fan-out returned in completion order, `aaa` would end up last.
    let names: Vec<String> = ["aaa", "bbb", "ccc", "ddd", "eee", "fff"]
        .into_iter()
        .map(String::from)
        .collect();

    for (i, name) in names.iter().enumerate() {
        let body = test_metadata_json(name);
        let delay = std::time::Duration::from_millis(50 * (names.len() - i) as u64);
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(&body)
                    .set_delay(delay),
            )
            .mount(&npm_server)
            .await;
    }

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());
    let client = Arc::new(client);

    let (results, stats) = client.parallel_fetch_npm_manifests(&names, 6).await;

    assert_eq!(results.len(), names.len());
    for (input_name, (out_name, out_result)) in names.iter().zip(results.iter()) {
        assert_eq!(
            input_name, out_name,
            "fan-out must return entries in input order regardless of completion order"
        );
        assert!(
            out_result.is_ok(),
            "all {input_name} fetches should succeed; got {out_result:?}"
        );
    }
    assert_eq!(stats.halve_events, 0, "no 429s, no halving");
    assert_eq!(
        stats.final_concurrency, stats.initial_concurrency,
        "clean run must not shrink the pool"
    );
}

#[tokio::test]
async fn parallel_fetch_trace_records_direct_npm_metadata_detail_rows() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _guard = crate::timing::metadata_fetch_detail_test_lock()
        .lock()
        .await;
    crate::timing::reset_metadata_detail();

    let npm_server = MockServer::start().await;
    let proxy_server = MockServer::start().await;
    let names: Vec<String> = ["trace-one", "trace-two"]
        .into_iter()
        .map(String::from)
        .collect();

    for name in &names {
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(test_metadata_json(name))
                    .set_delay(std::time::Duration::from_millis(5)),
            )
            .expect(1)
            .mount(&npm_server)
            .await;
    }

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());
    let client = Arc::new(client);

    let (results, _stats) = client
        .parallel_fetch_npm_manifests_inner(&names, 2, true)
        .await;
    let snapshot = crate::timing::snapshot_metadata_fetch_detail();
    crate::timing::reset_metadata_detail();

    assert!(results.iter().all(|(_, result)| result.is_ok()));
    assert_eq!(snapshot.calls, 2);
    assert_eq!(snapshot.route_npm_direct_count, 2);
    assert!(snapshot.body_bytes_sum > 0);
    assert_eq!(snapshot.version_count_sum, 2);
    assert!(snapshot.attribution.raw_fetch_sum_ms > 0);
    assert!(names.iter().all(|name| {
        snapshot
            .top_slow_packages
            .by_total
            .iter()
            .any(|row| row.package == *name && row.route == "npm_direct")
    }));
}

#[tokio::test]
async fn parallel_fetch_per_entry_failures_do_not_abort_batch() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let proxy_server = MockServer::start().await;

    // One name 404s, the rest succeed. The whole batch must still
    // return; the 404 surfaces as a per-entry Err, not a batch abort.
    Mock::given(method("GET"))
        .and(path("/exists-one"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json("exists-one")))
        .mount(&npm_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/missing"))
        .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
        .mount(&npm_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/exists-two"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json("exists-two")))
        .mount(&npm_server)
        .await;

    let names = vec![
        "exists-one".to_string(),
        "missing".to_string(),
        "exists-two".to_string(),
    ];
    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());
    let client = Arc::new(client);

    let (results, _stats) = client.parallel_fetch_npm_manifests(&names, 8).await;

    assert_eq!(results.len(), 3);
    assert!(results[0].1.is_ok(), "exists-one should succeed");
    match &results[1].1 {
        Err(error) if error.is_not_found() => {}
        other => panic!("missing should surface 404 as not found, got {other:?}"),
    }
    assert!(results[2].1.is_ok(), "exists-two should succeed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halve_on_429_ratchets_even_under_full_saturation() {
    // Regression test for the halve-on-429 ratchet bug: if the
    // implementation only forgets permits
    // it can `try_acquire_owned` synchronously, a fully-saturated
    // pool registers a halve event without any actual reduction —
    // the pool stays at `initial_concurrency`.
    //
    // The fix adds a deferred-forget debt counter paid by the next
    // task completions. This test pins the saturated moment by
    // making pkg-0 return a fast 429 while pkg-1..pkg-7 return
    // very slow 200s. When pkg-0's task enters the halving block,
    // the other 7 tasks are provably blocked inside send_with_retry
    // holding their permits — so immediate `try_acquire_owned`
    // forgets ZERO permits, and the whole halve must come from
    // the deferred-debt path.
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let proxy_server = MockServer::start().await;

    // pkg-0: fast 429. MAX_RETRIES=3 inside send_with_retry, with
    // Retry-After=0 → ~4 attempts, no sleep between them; surfaces
    // RateLimited quickly.
    Mock::given(method("GET"))
        .and(path("/pkg-0"))
        .respond_with(ResponseTemplate::new(429).append_header("Retry-After", "0"))
        .mount(&npm_server)
        .await;

    // pkg-1..pkg-7: slow 200s. The 2-second delay ensures they are
    // STILL IN-FLIGHT when pkg-0's task enters the halving code,
    // forcing every permit to be held and the `try_acquire_owned`
    // path to forget zero.
    for i in 1..8 {
        let name = format!("pkg-{i}");
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(test_metadata_json(&name))
                    .set_delay(std::time::Duration::from_secs(2)),
            )
            .mount(&npm_server)
            .await;
    }

    let names: Vec<String> = (0..8).map(|i| format!("pkg-{i}")).collect();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());
    let client = Arc::new(client);

    // initial=8 matches names.len() so every task immediately acquires
    // a permit — no permits sit idle. When pkg-0's 429 fires, every
    // other permit is held by a task still in its 2s delay.
    let (results, stats) = client.parallel_fetch_npm_manifests(&names, 8).await;

    // pkg-0 RateLimited; the rest successful.
    assert_eq!(results.len(), 8);
    match &results[0].1 {
        Err(LpmError::RateLimited { .. }) => {}
        other => panic!("pkg-0 should surface RateLimited; got {other:?}"),
    }
    for (i, (name, r)) in results.iter().enumerate().skip(1) {
        assert!(
            r.is_ok(),
            "pkg-{i} ({name}) should have succeeded; got {r:?}"
        );
    }

    // The core assertion: halving actually happened under a scenario
    // where the synchronous `try_acquire_owned` path could only have
    // forgotten ZERO permits. Any final_concurrency < initial proves
    // the deferred-debt path is carrying its weight.
    assert!(
        stats.final_concurrency < stats.initial_concurrency,
        "halve-on-429 must actually reduce final concurrency under saturation; \
             got initial={}, final={}, halve_events={}",
        stats.initial_concurrency,
        stats.final_concurrency,
        stats.halve_events,
    );
    assert_eq!(
        stats.halve_events, 1,
        "exactly one halve event should be recorded (got {})",
        stats.halve_events,
    );
    // Floor respected.
    assert!(
        stats.final_concurrency >= 4,
        "final concurrency must not drop below the floor of 4 (got {})",
        stats.final_concurrency,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn halve_on_429_multi_concurrent_races_respect_floor() {
    // Multi-429 ratchet race: when N concurrent tasks all observe 429 before any of them decrements
    // the ceiling, the old logic had each task independently compute
    // `want_forget` against the stale `current=8`, each enqueue 4
    // into debt, and the 8 subsequent completions drive effective
    // pool to 0 — below the floor of 4.
    //
    // Fix: CAS on `current_ceiling` at halving time, so at most one
    // handler per ceiling transition wins the halving decision.
    // Others see the new lower ceiling (or `<= floor`) and back off.
    //
    // This test forces the race by (a) saturating the pool with 8
    // in-flight requests, (b) delaying every 429 response by the
    // same amount so all 8 tasks enter the halving block within a
    // tight window. Under the broken algorithm the pool shrinks
    // past the floor; the fix holds it at >= floor.
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let npm_server = MockServer::start().await;
    let proxy_server = MockServer::start().await;

    // Every request: slow 429. Uniform 300ms delay keeps the 8
    // tasks' `RateLimited` surfacings bunched, maximising the race
    // window on the halving block.
    Mock::given(method("GET"))
        .and(path_regex(r"^/race-\d+$"))
        .respond_with(
            ResponseTemplate::new(429)
                .append_header("Retry-After", "0")
                .set_delay(std::time::Duration::from_millis(300)),
        )
        .mount(&npm_server)
        .await;

    let names: Vec<String> = (0..8).map(|i| format!("race-{i}")).collect();
    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_base_url(proxy_server.uri())
        .with_npm_registry_url(npm_server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());
    let client = Arc::new(client);

    let (_results, stats) = client.parallel_fetch_npm_manifests(&names, 8).await;

    // The core assertion: concurrent 429s must NOT drive final
    // ceiling below the floor. With the broken logic this goes to
    // 0; with the CAS fix it stops at 4.
    assert!(
        stats.final_concurrency >= 4,
        "multi-429 race must respect floor; got initial={} final={} halve_events={}",
        stats.initial_concurrency,
        stats.final_concurrency,
        stats.halve_events,
    );
    // With initial=8 and floor=4, exactly one halve step is
    // possible (8→4). More than one means a handler halved past
    // the floor.
    assert_eq!(
        stats.halve_events, 1,
        "with floor=4 and initial=8 only a single halve step is \
             representable; got {}",
        stats.halve_events,
    );
}

#[tokio::test]
async fn registry_signing_keys_are_singleflight_cached() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = serde_json::json!({
        "keys": [{
            "expires": null,
            "keyid": "SHA256:test-key",
            "keytype": "ecdsa-sha2-nistp256",
            "scheme": "ecdsa-sha2-nistp256",
            "key": "public-key"
        }]
    });
    Mock::given(method("GET"))
        .and(path("/-/npm/v1/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1)
        .mount(&server)
        .await;

    let server_uri = server.uri();
    let (client, _tmp) = client_with_mock_server(&server_uri);
    let (first, second) = tokio::join!(
        client.get_registry_signing_keys(&server_uri, None),
        client.get_registry_signing_keys(&server_uri, None)
    );

    let first = first.expect("first key lookup succeeds");
    let second = second.expect("second key lookup succeeds");
    assert_eq!(first, second);
    assert_eq!(first.len(), 1);

    let third = client
        .get_registry_signing_keys(&server_uri, None)
        .await
        .expect("warm key lookup succeeds");
    assert_eq!(third, first);
}

#[tokio::test]
async fn registry_signing_keys_ignore_unauthenticated_disk_cache_and_refresh_on_rotation() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let initial_body = serde_json::json!({
        "keys": [{
            "expires": null,
            "keyid": "SHA256:key-v1",
            "keytype": "ecdsa-sha2-nistp256",
            "scheme": "ecdsa-sha2-nistp256",
            "key": "public-key-v1"
        }]
    });
    Mock::given(method("GET"))
        .and(path("/-/npm/v1/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(initial_body))
        .expect(1)
        .mount(&server)
        .await;

    let server_uri = server.uri();
    let cache_dir = tempfile::tempdir().unwrap();
    let first_client = RegistryClient::new()
        .with_base_url(&server_uri)
        .with_cache_dir(Some(cache_dir.path().to_path_buf()))
        .with_synchronous_cache_writes(true);

    let fetched = first_client
        .get_registry_signing_keys_arc(&server_uri, None)
        .await
        .expect("initial signing key fetch succeeds");
    assert_eq!(fetched.len(), 1);
    assert_eq!(fetched[0].keyid, "SHA256:key-v1");
    assert!(
        std::fs::read_dir(cache_dir.path())
            .unwrap()
            .next()
            .is_none(),
        "signing keys must never be persisted to the unauthenticated metadata disk cache"
    );

    // Plant a poisoned signing-key entry directly in the metadata disk cache; a fresh
    // client must ignore it and fetch real keys over the network.
    let destination = RequestDestination::parse(&format!(
        "{}/-/npm/v1/keys",
        server_uri.trim_end_matches('/')
    ))
    .unwrap();
    let poisoned_key = format!(
        "registry-signing-keys:{}:{}",
        principal_fingerprint(
            None,
            first_client.http.identity_fp_for_destination(&destination)
        ),
        destination.as_str()
    );
    let poisoned_keys = vec![RegistrySigningKey {
        keyid: "SHA256:attacker-key".to_string(),
        keytype: "ecdsa-sha2-nistp256".to_string(),
        scheme: "ecdsa-sha2-nistp256".to_string(),
        key: "attacker-public-key".to_string(),
        expires: None,
    }];
    first_client.write_metadata_cache_with_directive(
        &poisoned_key,
        &poisoned_keys,
        None,
        crate::client::cache::MetadataCacheDirective::Unspecified,
    );

    server.reset().await;
    let rotated_body = serde_json::json!({
        "keys": [{
            "expires": null,
            "keyid": "SHA256:key-v2",
            "keytype": "ecdsa-sha2-nistp256",
            "scheme": "ecdsa-sha2-nistp256",
            "key": "public-key-v2"
        }]
    });
    Mock::given(method("GET"))
        .and(path("/-/npm/v1/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(rotated_body))
        .expect(2)
        .mount(&server)
        .await;

    let second_client = RegistryClient::new()
        .with_base_url(&server_uri)
        .with_cache_dir(Some(cache_dir.path().to_path_buf()))
        .with_synchronous_cache_writes(true);

    let from_network = second_client
        .get_registry_signing_keys_arc(&server_uri, None)
        .await
        .expect("network fetch ignores poisoned disk cache");
    assert_eq!(from_network[0].keyid, "SHA256:key-v2");

    // Repeated read on the same client hits process memory without an extra HTTP call.
    let cached_in_memory = second_client
        .get_registry_signing_keys_arc(&server_uri, None)
        .await
        .expect("in-memory cache hit succeeds");
    assert!(Arc::ptr_eq(&from_network, &cached_in_memory));

    // Explicit refresh bypasses process memory to pick up rotated/expired key updates.
    let refreshed = second_client
        .refresh_registry_signing_keys_arc(&server_uri, None)
        .await
        .expect("explicit refresh fetches live keys");
    assert_eq!(refreshed[0].keyid, "SHA256:key-v2");

    // Stale-bounded refresh skips the network when the cached keys are still fresh.
    let throttled = second_client
        .refresh_registry_signing_keys_arc_if_stale(
            &server_uri,
            None,
            std::time::Duration::from_secs(60),
        )
        .await
        .expect("fresh cache satisfies stale-bounded refresh without network call");
    assert!(Arc::ptr_eq(&refreshed, &throttled));
    server.verify().await;
}

#[tokio::test]
async fn registry_signing_keys_for_distinct_registries_fetch_concurrently() {
    use std::time::{Duration, Instant};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let slow_server = MockServer::start().await;
    let fast_server = MockServer::start().await;
    let body = serde_json::json!({
        "keys": [{
            "expires": null,
            "keyid": "SHA256:key",
            "keytype": "ecdsa-sha2-nistp256",
            "scheme": "ecdsa-sha2-nistp256",
            "key": "public-key"
        }]
    });
    Mock::given(method("GET"))
        .and(path("/-/npm/v1/keys"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(body.clone())
                .set_delay(Duration::from_millis(250)),
        )
        .expect(1)
        .mount(&slow_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/-/npm/v1/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1)
        .mount(&fast_server)
        .await;

    let cache_dir = tempfile::tempdir().unwrap();
    let client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().to_path_buf()));
    let slow_uri = slow_server.uri();
    let fast_uri = fast_server.uri();

    let started = Instant::now();
    let slow_fut = async {
        let keys = client
            .get_registry_signing_keys_arc(&slow_uri, None)
            .await
            .expect("slow fetch succeeds");
        (keys, started.elapsed())
    };
    let fast_fut = async {
        // Yield once so slow_fut starts first and would hold any shared lock.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let keys = client
            .get_registry_signing_keys_arc(&fast_uri, None)
            .await
            .expect("fast fetch succeeds");
        (keys, started.elapsed())
    };
    let ((slow_keys, slow_elapsed), (fast_keys, fast_elapsed)) = tokio::join!(slow_fut, fast_fut);
    assert_eq!(slow_keys.len(), 1);
    assert_eq!(fast_keys.len(), 1);
    assert!(
        fast_elapsed < slow_elapsed,
        "distinct registry signing-key fetch must not block behind slow server (fast={fast_elapsed:?}, slow={slow_elapsed:?})"
    );
}

#[tokio::test]
async fn get_npm_metadata_from_attaches_bearer_auth() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/some-pkg"))
        .and(header("Authorization", "Bearer SECRET-TOKEN-123"))
        .and(header("Accept", "application/vnd.npm.install-v1+json"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json("some-pkg")))
        .expect(1)
        .mount(&server)
        .await;

    let (client, _tmp) = client_with_mock_server(&server.uri());
    let auth = bearer_for(&server.uri(), "SECRET-TOKEN-123");
    let meta = client
        .get_npm_metadata_from(&server.uri(), "some-pkg", Some(&auth))
        .await
        .expect("auth-attached fetch should succeed");
    assert_eq!(meta.name, "some-pkg");
}

#[tokio::test]
async fn get_npm_metadata_from_attaches_basic_auth() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/some-pkg"))
        .and(header("Authorization", "Basic dXNlcjpwYXNz"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json("some-pkg")))
        .expect(1)
        .mount(&server)
        .await;

    let (client, _tmp) = client_with_mock_server(&server.uri());
    let auth = basic_for(&server.uri(), "dXNlcjpwYXNz");
    let meta = client
        .get_npm_metadata_from(&server.uri(), "some-pkg", Some(&auth))
        .await
        .expect("Basic auth fetch should succeed");
    assert_eq!(meta.name, "some-pkg");
}

#[tokio::test]
async fn get_npm_metadata_from_no_auth_sends_anonymous() {
    // No Authorization header sent when auth is None. We assert
    // the absence by setting up TWO mocks: the matched-no-auth one
    // returns 200; if the request had any Authorization header,
    // wiremock would route nowhere and 404.
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    // Reject any request that DOES carry Authorization.
    Mock::given(method("GET"))
        .and(path("/some-pkg"))
        .and(header_exists("Authorization"))
        .respond_with(ResponseTemplate::new(401))
        .expect(0) // never matched
        .mount(&server)
        .await;
    // Accept the no-auth request.
    Mock::given(method("GET"))
        .and(path("/some-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_string(test_metadata_json("some-pkg")))
        .mount(&server)
        .await;

    let (client, _tmp) = client_with_mock_server(&server.uri());
    let meta = client
        .get_npm_metadata_from(&server.uri(), "some-pkg", None)
        .await
        .expect("anonymous fetch should succeed");
    assert_eq!(meta.name, "some-pkg");
}

#[tokio::test]
async fn get_npm_metadata_from_origin_mismatch_returns_error() {
    // S2 defense: auth scoped to origin A, request to origin B.
    // The fetch site MUST refuse to send and surface a clear error
    // — no network call is made.
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());

    // Auth scoped to a DIFFERENT host than the server.
    let auth = bearer_for("https://attacker.example", "STOLEN");

    let result = client
        .get_npm_metadata_from(&server.uri(), "some-pkg", Some(&auth))
        .await;

    match result {
        Err(LpmError::Internal(msg)) => {
            assert!(
                msg.contains("scope mismatch"),
                "error must mention scope mismatch: {msg}"
            );
        }
        other => panic!("expected origin-mismatch Internal error, got {other:?}"),
    }
    // Bonus: the mock server received NO request, since we hard-
    // failed before the network. wiremock's default is "no
    // expectations set ⇒ no requests required", so this is
    // implicit — we just don't assert any mock was matched.
}

#[tokio::test]
async fn get_npm_metadata_from_uses_host_keyed_cache() {
    // Two distinct registries serving the same package name must
    // not collide in the cache.
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let registry_a = MockServer::start().await;
    let registry_b = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/colliding-name"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(test_metadata_json_with_version("colliding-name", "1.0.0")),
        )
        .mount(&registry_a)
        .await;
    Mock::given(method("GET"))
        .and(path("/colliding-name"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(test_metadata_json_with_version("colliding-name", "9.9.9")),
        )
        .mount(&registry_b)
        .await;

    let (client, _tmp) = client_with_mock_server(&registry_a.uri());

    let meta_a = client
        .get_npm_metadata_from(&registry_a.uri(), "colliding-name", None)
        .await
        .unwrap();
    let meta_b = client
        .get_npm_metadata_from(&registry_b.uri(), "colliding-name", None)
        .await
        .unwrap();

    // Each registry's response is preserved — no cross-talk.
    assert_eq!(meta_a.latest_version.as_deref(), Some("1.0.0"));
    assert_eq!(meta_b.latest_version.as_deref(), Some("9.9.9"));
}

#[tokio::test]
async fn get_npm_metadata_from_distinguishes_path_prefixed_registries_on_same_origin() {
    // Two npm-compatible registries on the same host:port but
    // different path prefixes — e.g., GitLab npm Package Registry
    // (`/api/v4/projects/<id>/packages/npm`). Earlier drafts keyed
    // the cache on (host, port); this test pins the regression.
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    // Project 1 path serves "1.0.0".
    Mock::given(method("GET"))
        .and(path("/api/v4/projects/1/packages/npm/colliding-name"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(test_metadata_json_with_version("colliding-name", "1.0.0")),
        )
        .mount(&server)
        .await;
    // Project 2 path serves "2.0.0".
    Mock::given(method("GET"))
        .and(path("/api/v4/projects/2/packages/npm/colliding-name"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(test_metadata_json_with_version("colliding-name", "2.0.0")),
        )
        .mount(&server)
        .await;

    let (client, _tmp) = client_with_mock_server(&server.uri());
    let base_a = format!("{}/api/v4/projects/1/packages/npm", server.uri());
    let base_b = format!("{}/api/v4/projects/2/packages/npm", server.uri());
    let meta_a = client
        .get_npm_metadata_from(&base_a, "colliding-name", None)
        .await
        .unwrap();
    let meta_b = client
        .get_npm_metadata_from(&base_b, "colliding-name", None)
        .await
        .unwrap();
    assert_eq!(
        meta_a.latest_version.as_deref(),
        Some("1.0.0"),
        "project 1 must see its own version"
    );
    assert_eq!(
        meta_b.latest_version.as_deref(),
        Some("2.0.0"),
        "project 2 must NOT inherit project 1's cache entry"
    );
}

#[test]
fn validate_pem_root_catches_malformed_second_block_in_multi_cert_bundle() {
    // Regression — pre-fix `validate_pem_root` only validated the
    // FIRST cert block in a PEM. A common cafile shape (root + intermediate
    // bundle, multi-CERT) where block 1 was valid but block 2 was malformed
    // would slip through validation and surface as a generic
    // "HTTP client build failed: builder error" without source citation.
    // Now every block is validated; the offending block's offset is cited.
    let valid = rcgen_pem();
    let mut bundle = Vec::with_capacity(valid.len() * 2 + 256);
    bundle.extend_from_slice(&valid);
    bundle.extend_from_slice(
        b"\n-----BEGIN CERTIFICATE-----\n@@@ not base64 @@@\n-----END CERTIFICATE-----\n",
    );
    let tls = TlsOverrides {
        extra_roots: vec![TaggedRoot {
            pem_bytes: bundle.into(),
            source: "/Users/me/.npmrc".into(),
            line: 12,
        }],
        strict_ssl: None,
        ..Default::default()
    };
    let client = RegistryClient::new();
    match client.with_tls_overrides(&tls) {
        Ok(_) => panic!("malformed 2nd block must fail validation, got Ok"),
        Err(LpmError::Cert(msg)) => {
            assert!(
                msg.contains("/Users/me/.npmrc:12"),
                "error must cite source:line — got: {msg}"
            );
            assert!(
                msg.contains("not valid base64"),
                "error must explain the failure mode — got: {msg}"
            );
        }
        Err(other) => panic!("expected Cert error, got: {other}"),
    }
}

#[test]
fn validate_pem_root_accepts_valid_multi_cert_bundle() {
    // Positive case for the loop: a root + intermediate where BOTH
    // are valid PEM blocks must pass. Two distinct rcgen certs
    // concatenated with a separator newline.
    let mut bundle = rcgen_pem();
    bundle.push(b'\n');
    bundle.extend_from_slice(&rcgen_pem());
    let tls = TlsOverrides {
        extra_roots: vec![TaggedRoot {
            pem_bytes: bundle.into(),
            source: "test".into(),
            line: 1,
        }],
        strict_ssl: None,
        ..Default::default()
    };
    let client = RegistryClient::new();
    assert!(
        client.with_tls_overrides(&tls).is_ok(),
        "two valid concatenated cert blocks must pass"
    );
}

#[tokio::test]
async fn forced_metadata_refetch_preserves_a_healthy_session() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().unwrap();
    let _env = ScopedAuthEnv::file_backed(home.path());
    let worker = MockServer::start().await;
    let npm = MockServer::start().await;
    let client = refreshable_metadata_client(&worker, &npm, home.path()).await;
    Mock::given(method("POST"))
        .and(path("/api/cli/refresh"))
        .respond_with(ResponseTemplate::new(503))
        .expect(0)
        .mount(&worker)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/alice.kit"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            test_metadata_json_version("@lpm.dev/alice.kit", "1.0.0"),
            "application/json",
        ))
        .mount(&worker)
        .await;
    let metadata = client
        .refetch_package_metadata(&PackageName::parse("@lpm.dev/alice.kit").unwrap())
        .await
        .unwrap();
    assert!(metadata.version("1.0.0").is_some());
}

#[tokio::test]
async fn selected_history_fallback_keeps_failed_attempt_bytes_and_http_time() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let broken = br#"{"name":"pkg","versions":invalid}"#;
    let exact = br#"{"name":"pkg","version":"1.0.0"}"#;
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(broken.to_vec())
                .set_delay(std::time::Duration::from_millis(50)),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg/1.0.0"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(exact.to_vec()))
        .expect(1)
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);
    let fetched = client
        .get_npm_version_from_history_with_timings("pkg", "1.0.0")
        .await
        .unwrap();
    assert_eq!(
        fetched.timings.body_bytes as usize,
        broken.len() + exact.len()
    );
    assert!(fetched.timings.http_ms >= 50);
    assert!(!fetched.timings.selected_from_history);
    assert!(fetched.metadata.versions.contains_key("1.0.0"));
}

#[tokio::test]
async fn blocked_enrichment_reuses_validated_selected_history_without_another_request() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let mut history: serde_json::Value =
        serde_json::from_str(&test_metadata_json_version("selected", "1.0.0")).unwrap();
    history["versions"]["1.0.0"]["_behavioralTags"] = serde_json::json!({"network":true});
    Mock::given(method("GET"))
        .and(path("/selected"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(history)
                .insert_header("Cache-Control", "max-age=300"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(cache.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let selected = client
        .get_npm_version_from_history_with_timings("selected", "1.0.0")
        .await
        .unwrap();
    assert_eq!(selected.metadata.time.len(), 1);
    let blocked = client
        .get_npm_blocked_set_meta_for_version("selected", "1.0.0", crate::UpstreamRoute::NpmDirect)
        .await
        .unwrap();
    assert_eq!(blocked.time["1.0.0"], "2025-01-01T00:00:00.000Z");
    assert_eq!(blocked.versions.len(), 1);
    assert_eq!(
        blocked.versions["1.0.0"]
            .dist
            .as_ref()
            .unwrap()
            .integrity_or_shasum()
            .as_deref(),
        Some("sha512-test")
    );
    assert!(
        blocked.versions["1.0.0"]
            .behavioral_tags
            .as_ref()
            .unwrap()
            .active_tag_names()
            .contains(&"network")
    );
    server.verify().await;
}

#[tokio::test]
async fn blocked_enrichment_rejects_incomplete_wrong_identity_and_invalidated_selected_caches() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    for case in [
        "time",
        "name",
        "manifest-name",
        "version",
        "invalidated",
        "no-store",
        "origin",
        "tls",
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/selected"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(test_metadata_json_version("selected", "1.0.0")),
            )
            .expect(1)
            .mount(&server)
            .await;
        let cache = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache.path().to_path_buf()))
            .with_synchronous_cache_writes(true);
        let mut metadata: PackageMetadata =
            serde_json::from_str(&test_metadata_json_version("selected", "1.0.0")).unwrap();
        match case {
            "time" => metadata.time.clear(),
            "name" => metadata.name = "wrong".into(),
            "manifest-name" => metadata.versions.get_mut("1.0.0").unwrap().name = "wrong".into(),
            "version" => metadata.versions.get_mut("1.0.0").unwrap().version = "2.0.0".into(),
            _ => {}
        }
        let writer = match case {
            "origin" => client
                .clone_with_config()
                .with_npm_registry_url("https://other.invalid"),
            "tls" => {
                let identity =
                    rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                let cert = cache.path().join("client-cert.pem");
                let key = cache.path().join("client-key.pem");
                std::fs::write(&cert, identity.cert.pem()).unwrap();
                std::fs::write(&key, identity.signing_key.serialize_pem()).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                let tagged = |path| crate::npmrc::TaggedPath {
                    path,
                    source: "test".into(),
                    line: 1,
                    source_dir: None,
                };
                client
                    .clone_with_config()
                    .with_tls_overrides(&TlsOverrides {
                        identity_certfile: Some(tagged(cert)),
                        identity_keyfile: Some(tagged(key)),
                        ..Default::default()
                    })
                    .unwrap()
            }
            _ => client.clone_with_config(),
        };
        let key =
            writer.npm_selected_history_cache_key("selected", "1.0.0", PublicNpmAccess::ANONYMOUS);
        writer.write_metadata_cache(&key, &metadata, None);
        if case == "invalidated" {
            client.invalidate_npm_version_metadata_cache("selected", "1.0.0");
        } else if case == "no-store" {
            writer.write_metadata_cache_with_directive(
                &key,
                &metadata,
                None,
                MetadataCacheDirective::NoStore,
            );
        }
        let blocked = client
            .get_npm_blocked_set_meta_for_version(
                "selected",
                "1.0.0",
                crate::UpstreamRoute::NpmDirect,
            )
            .await
            .unwrap();
        assert_eq!(blocked.time["1.0.0"], "2025-01-01T00:00:00.000Z", "{case}");
        assert_eq!(server.received_requests().await.unwrap().len(), 1, "{case}");
        server.verify().await;
    }
}

#[tokio::test]
async fn blocked_enrichment_batch_preserves_selected_bindings_and_shares_fallback() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let cache = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(cache.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let selected: PackageMetadata = serde_json::from_value(serde_json::json!({
        "name":"pkg", "time":{"1.0.0":"selected-time"}, "versions":{"1.0.0":{
            "name":"pkg", "version":"1.0.0", "dist":{"integrity":"sha512-selected"},
            "_behavioralTags":{"network":true}
        }}
    }))
    .unwrap();
    client.write_metadata_cache(
        &client.npm_selected_history_cache_key("pkg", "1.0.0", PublicNpmAccess::ANONYMOUS),
        &selected,
        None,
    );
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name":"pkg", "time":{"1.0.0":"fallback-time", "2.0.0":"second", "3.0.0":"third"},
            "versions":{
                "1.0.0":{"name":"pkg","version":"1.0.0","dist":{"integrity":"sha512-other"}},
                "2.0.0":{"name":"pkg","version":"2.0.0","dist":{"integrity":"sha512-second"}},
                "3.0.0":{"name":"pkg","version":"3.0.0","dist":{"integrity":"sha512-third"}},
                "4.0.0":{"name":"pkg","version":"4.0.0"}
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    let metadata = client
        .get_npm_blocked_set_meta_for_versions(
            "pkg",
            &["1.0.0", "2.0.0", "3.0.0", "3.0.0", "missing"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .unwrap();
    assert_eq!(metadata.versions.len(), 3);
    assert_eq!(metadata.time.len(), 3);
    assert_eq!(metadata.time["1.0.0"], "selected-time");
    assert_eq!(metadata.time["2.0.0"], "second");
    assert_eq!(metadata.time["3.0.0"], "third");
    assert_eq!(
        metadata.versions["1.0.0"]
            .dist
            .as_ref()
            .unwrap()
            .integrity_or_shasum()
            .as_deref(),
        Some("sha512-selected")
    );
    assert!(
        metadata.versions["1.0.0"]
            .behavioral_tags
            .as_ref()
            .unwrap()
            .active_tag_names()
            .contains(&"network")
    );
    server.verify().await;
}

#[tokio::test]
async fn selected_history_counts_http_wait_for_failed_retry_after_unusable_304() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let calls = AtomicUsize::new(0);
    Mock::given(method("GET"))
        .and(path("/retry-timing"))
        .respond_with(move |_: &wiremock::Request| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(304)
            } else {
                ResponseTemplate::new(400).set_delay(std::time::Duration::from_millis(60))
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/retry-timing/1.0.0"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"name":"retry-timing","version":"1.0.0"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);
    let fetched = client
        .get_npm_version_from_history_with_timings("retry-timing", "1.0.0")
        .await
        .unwrap();
    assert!(
        fetched.timings.http_ms >= 60,
        "failed retry HTTP wait was lost: {:?}",
        fetched.timings
    );
    assert!(!fetched.timings.not_modified);
}

#[tokio::test]
async fn duplicate_batch_cache_persists_raw_metadata_without_synthetic_hint_authority() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let client = client.with_synchronous_cache_writes(true);
    let first: serde_json::Value =
        serde_json::from_str(&test_metadata_json_version("pkg", "1.0.0")).unwrap();
    let mut second: serde_json::Value =
        serde_json::from_str(&test_metadata_json_version("pkg", "3.0.0")).unwrap();
    second["dist-tags"] = serde_json::json!({});
    let body = format!(
        "{}\n{}\n",
        serde_json::json!({"name":"pkg","metadata":first}),
        serde_json::json!({"name":"pkg","metadata":second})
    );
    Mock::given(method("POST"))
        .and(path("/api/registry/batch-metadata"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/x-ndjson"))
        .mount(&server)
        .await;
    let result = client.batch_metadata(&["pkg".to_owned()]).await.unwrap();
    assert_eq!(result["pkg"].latest_version_tag(), Some("3.0.0"));
    assert_eq!(result["pkg"].latest_version_hint(), Some("1.0.0"));
    let (cached, _) = client
        .read_metadata_cache(&client.npm_worker_metadata_cache_key("pkg").unwrap())
        .unwrap();
    assert_eq!(cached.versions.len(), 1);
    assert!(cached.versions.contains_key("3.0.0"));
    assert_eq!(cached.latest_version_tag(), None);
    assert_eq!(cached.latest_version_hint(), None);
}

#[tokio::test]
async fn selected_history_returns_a_firewall_refusal_without_trying_the_exact_document() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/pkg"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "blocked_by_lpm_firewall",
            "package": "pkg@1.0.0",
            "verdict": "malicious",
            "reason": "the registry policy refused this download"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg/1.0.0"))
        .respond_with(ResponseTemplate::new(404))
        .expect(0)
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    let error = client
        .get_npm_version_from_history_with_timings("pkg", "1.0.0")
        .await
        .unwrap_err();

    assert!(matches!(error, LpmError::NpmFirewallBlocked(_)), "{error}");
}

#[tokio::test]
async fn blocked_set_meta_caches_selected_version_bound_to_source_content_id() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);

    let initial_body = serde_json::json!({
        "name": "scripted-pkg",
        "time": { "1.0.0": "2026-01-01T00:00:00Z" },
        "versions": {
            "1.0.0": {
                "name": "scripted-pkg",
                "version": "1.0.0",
                "dist": { "integrity": "sha512-first" },
                "_behavioralTags": { "hasNetworkAccess": true }
            }
        }
    });
    Mock::given(method("GET"))
        .and(path("/scripted-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(initial_body))
        .expect(1)
        .mount(&server)
        .await;

    let first = client
        .get_npm_blocked_set_meta_for_versions(
            "scripted-pkg",
            &["1.0.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("initial blocked-set metadata");
    assert_eq!(
        first.time.get("1.0.0").map(String::as_str),
        Some("2026-01-01T00:00:00Z")
    );
    assert_eq!(
        first.versions["1.0.0"]
            .dist
            .as_ref()
            .and_then(|d| d.integrity.as_deref()),
        Some("sha512-first")
    );

    // Warm hit on a fresh client must use the content-id-bound per-version cache
    // without issuing a network request.
    let warm_client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);
    let warm = warm_client
        .get_npm_blocked_set_meta_for_versions(
            "scripted-pkg",
            &["1.0.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("warm blocked-set metadata");
    assert_eq!(
        warm.time.get("1.0.0").map(String::as_str),
        Some("2026-01-01T00:00:00Z")
    );
    assert!(warm.versions["1.0.0"].behavioral_tags.is_some());

    // Replacing the source packument changes its content_id and invalidates the sidecar.
    let updated: PackageMetadata = serde_json::from_value(serde_json::json!({
        "name": "scripted-pkg",
        "time": { "1.0.0": "2026-02-02T00:00:00Z" },
        "versions": {
            "1.0.0": {
                "name": "scripted-pkg",
                "version": "1.0.0",
                "dist": { "integrity": "sha512-second" }
            }
        }
    }))
    .unwrap();
    let source_key =
        warm_client.npm_direct_metadata_cache_key("scripted-pkg", PublicNpmAccess::ANONYMOUS);
    warm_client.write_metadata_cache_entry(
        &source_key,
        &updated,
        None,
        MetadataCacheDirective::Unspecified,
    );

    let refreshed = warm_client
        .get_npm_blocked_set_meta_for_versions(
            "scripted-pkg",
            &["1.0.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("refreshed blocked-set metadata");
    assert_eq!(
        refreshed.time.get("1.0.0").map(String::as_str),
        Some("2026-02-02T00:00:00Z")
    );
    assert_eq!(
        refreshed.versions["1.0.0"]
            .dist
            .as_ref()
            .and_then(|d| d.integrity.as_deref()),
        Some("sha512-second")
    );
}

#[tokio::test]
async fn blocked_set_meta_hydrates_missing_publish_time_via_suffix_range_and_caches_for_warm_reuse()
{
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let suffix_body = br#","time":{"created":"2020-01-01T00:00:00.000Z","modified":"2026-12-01T08:35:13.677Z","5.22.0":"2024-11-05T15:33:34.738Z"}}"#;
    let total_len: u64 = 68_698_557;
    let start = total_len - suffix_body.len() as u64;
    let end = total_len - 1;
    Mock::given(method("GET"))
        .and(path("/oversized-scripted"))
        .and(header("range", "bytes=-1048576"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-type", "application/json")
                .insert_header("content-range", format!("bytes {start}-{end}/{total_len}"))
                .insert_header("cache-control", "public, max-age=300")
                .set_body_bytes(suffix_body.as_slice()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let mut client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .clone_with_metadata_memory_cache();
    client.cache_dir = Some(tmp.path().to_path_buf());
    client.synchronous_cache_writes = true;

    // Seed an abbreviated packument without `time` (mirrors default npm resolution).
    let abbreviated: PackageMetadata = serde_json::from_value(serde_json::json!({
        "name": "oversized-scripted",
        "modified": "2026-12-01T08:35:13.677Z",
        "versions": {
            "5.22.0": {
                "name": "oversized-scripted",
                "version": "5.22.0",
                "dist": {
                    "tarball": format!("{}/oversized-scripted/-/oversized-scripted-5.22.0.tgz", server.uri()),
                    "integrity": "sha512-oversized"
                }
            }
        }
    }))
    .unwrap();
    let source_key =
        client.npm_direct_metadata_cache_key("oversized-scripted", PublicNpmAccess::ANONYMOUS);
    client.write_metadata_cache_entry(
        &source_key,
        &abbreviated,
        None,
        MetadataCacheDirective::Unspecified,
    );

    // Cold blocked-set lookup hydrates `time` via the 206 suffix Range fast path
    // and backfills both the release-time cache and npm-blocked-v1 sidecar.
    let first = client
        .get_npm_blocked_set_meta_for_versions(
            "oversized-scripted",
            &["5.22.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("cold blocked-set meta should succeed via suffix range");
    assert_eq!(
        first.time.get("5.22.0").map(String::as_str),
        Some("2024-11-05T15:33:34.738Z")
    );
    assert_eq!(
        first.versions["5.22.0"]
            .dist
            .as_ref()
            .and_then(|d| d.integrity.as_deref()),
        Some("sha512-oversized")
    );

    // A fresh process (new client, empty RAM cache) hitting the warm disk cache
    // must satisfy both version metadata and publish time with zero HTTP calls.
    let mut warm_client = RegistryClient::new().with_npm_registry_url(server.uri());
    warm_client.cache_dir = Some(tmp.path().to_path_buf());
    let second = warm_client
        .get_npm_blocked_set_meta_for_versions(
            "oversized-scripted",
            &["5.22.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("warm blocked-set meta should hit local cache");
    assert_eq!(
        second.time.get("5.22.0").map(String::as_str),
        Some("2024-11-05T15:33:34.738Z")
    );
    server.verify().await;
}

#[tokio::test]
async fn blocked_set_meta_reuses_expired_sidecars_bound_to_a_fresh_source_packument() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let suffix_body = br#","time":{"created":"2020-01-01T00:00:00.000Z","modified":"2026-12-01T08:35:13.677Z","5.22.0":"2024-11-05T15:33:34.738Z"}}"#;
    let total_len: u64 = 68_698_557;
    let start = total_len - suffix_body.len() as u64;
    Mock::given(method("GET"))
        .and(path("/scripted-stale"))
        .and(header("range", "bytes=-1048576"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-type", "application/json")
                .insert_header(
                    "content-range",
                    format!("bytes {start}-{}/{total_len}", total_len - 1),
                )
                .insert_header("cache-control", "public, max-age=300")
                .set_body_bytes(suffix_body.as_slice()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let mut client = RegistryClient::new().with_npm_registry_url(server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());
    client.synchronous_cache_writes = true;
    let abbreviated: PackageMetadata = serde_json::from_value(serde_json::json!({
        "name": "scripted-stale",
        "modified": "2026-12-01T08:35:13.677Z",
        "versions": {
            "5.22.0": {
                "name": "scripted-stale",
                "version": "5.22.0",
                "dist": {
                    "tarball": format!("{}/scripted-stale/-/scripted-stale-5.22.0.tgz", server.uri()),
                    "integrity": "sha512-scripted"
                }
            }
        }
    }))
    .unwrap();
    let source_key =
        client.npm_direct_metadata_cache_key("scripted-stale", PublicNpmAccess::ANONYMOUS);
    client.write_metadata_cache_entry(
        &source_key,
        &abbreviated,
        Some("\"source-etag\""),
        MetadataCacheDirective::Unspecified,
    );
    client
        .get_npm_blocked_set_meta_for_versions(
            "scripted-stale",
            &["5.22.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("the first lookup reads the publish time");

    // Hours later every entry has expired; the install has just revalidated
    // the source packument (304), which keeps its content.
    let source_path = client.cache_path(&source_key).unwrap();
    let expired = std::fs::FileTimes::new()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1));
    for entry in walkdir_files(tmp.path()) {
        if entry != source_path {
            std::fs::File::options()
                .write(true)
                .open(&entry)
                .and_then(|file| file.set_times(expired))
                .unwrap();
        }
    }

    let mut later = RegistryClient::new().with_npm_registry_url(server.uri());
    later.cache_dir = Some(tmp.path().to_path_buf());
    let meta = later
        .get_npm_blocked_set_meta_for_versions(
            "scripted-stale",
            &["5.22.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("the sidecar derived from the unchanged packument still answers");
    assert_eq!(
        meta.time.get("5.22.0").map(String::as_str),
        Some("2024-11-05T15:33:34.738Z")
    );
    assert_eq!(
        meta.versions["5.22.0"]
            .dist
            .as_ref()
            .and_then(|dist| dist.integrity.as_deref()),
        Some("sha512-scripted")
    );
    server.verify().await;
}

#[tokio::test]
async fn blocked_set_meta_takes_publish_times_from_expired_maps_but_dist_from_current_metadata() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/published-facts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "published-facts",
            "dist-tags": { "latest": "3.1.0" },
            "versions": {
                "3.1.0": {
                    "name": "published-facts",
                    "version": "3.1.0",
                    "dist": {
                        "tarball": format!("{}/published-facts/-/published-facts-3.1.0.tgz", server.uri()),
                        "integrity": "sha512-current"
                    }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut client = RegistryClient::new().with_npm_registry_url(server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());
    client.synchronous_cache_writes = true;
    // A cold install left the version's document and its package's
    // release-time map; both have since expired.
    let version_document: PackageMetadata = serde_json::from_value(serde_json::json!({
        "name": "published-facts",
        "versions": {
            "3.1.0": {
                "name": "published-facts",
                "version": "3.1.0",
                "dist": {
                    "tarball": format!("{}/published-facts/-/published-facts-3.1.0.tgz", server.uri()),
                    "integrity": "sha512-expired"
                }
            }
        }
    }))
    .unwrap();
    client.write_metadata_cache_entry(
        &client.npm_direct_version_metadata_cache_key(
            "published-facts",
            "3.1.0",
            PublicNpmAccess::ANONYMOUS,
        ),
        &version_document,
        None,
        MetadataCacheDirective::Unspecified,
    );
    client.write_metadata_cache_entry(
        &client.npm_direct_release_times_cache_key("published-facts"),
        &ReleaseTimeMetadata {
            name: Some("published-facts".to_owned()),
            time: HashMap::from([
                ("modified".to_owned(), "2025-03-01T00:00:00.000Z".to_owned()),
                ("3.1.0".to_owned(), "2025-02-01T00:00:00.000Z".to_owned()),
            ]),
            versions: None,
        },
        None,
        MetadataCacheDirective::Unspecified,
    );
    let hours_ago = std::fs::FileTimes::new()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600));
    for entry in walkdir_files(tmp.path()) {
        std::fs::File::options()
            .write(true)
            .open(&entry)
            .and_then(|file| file.set_times(hours_ago))
            .unwrap();
    }

    let mut later = RegistryClient::new().with_npm_registry_url(server.uri());
    later.cache_dir = Some(tmp.path().to_path_buf());
    let meta = later
        .get_npm_blocked_set_meta_for_versions(
            "published-facts",
            &["3.1.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("the registry answers the version's current metadata");

    assert_eq!(
        meta.versions["3.1.0"]
            .dist
            .as_ref()
            .and_then(|dist| dist.integrity.as_deref()),
        Some("sha512-current"),
        "an expired record can't speak for metadata the registry may have reclassified"
    );
    assert_eq!(
        meta.time.get("3.1.0").map(String::as_str),
        Some("2025-02-01T00:00:00.000Z"),
        "a publish time never changes, so the expired map still gives it"
    );
    server.verify().await;
}

#[tokio::test]
async fn blocked_set_meta_rejects_a_sidecar_once_its_source_packument_changes_or_expires() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let suffix_body = br#","time":{"created":"2020-01-01T00:00:00.000Z","modified":"2026-12-01T08:35:13.677Z","5.22.0":"2024-11-05T15:33:34.738Z"}}"#;
    let total_len: u64 = 68_698_557;
    let start = total_len - suffix_body.len() as u64;
    Mock::given(method("GET"))
        .and(path("/sidecar-source"))
        .and(header("range", "bytes=-1048576"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-type", "application/json")
                .insert_header(
                    "content-range",
                    format!("bytes {start}-{}/{total_len}", total_len - 1),
                )
                .set_body_bytes(suffix_body.as_slice()),
        )
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let mut client = RegistryClient::new().with_npm_registry_url(server.uri());
    client.cache_dir = Some(tmp.path().to_path_buf());
    client.synchronous_cache_writes = true;
    let source = |integrity: &str| -> PackageMetadata {
        serde_json::from_value(serde_json::json!({
            "name": "sidecar-source",
            "modified": "2026-12-01T08:35:13.677Z",
            "versions": {
                "5.22.0": {
                    "name": "sidecar-source",
                    "version": "5.22.0",
                    "dist": {
                        "tarball": format!("{}/sidecar-source/-/sidecar-source-5.22.0.tgz", server.uri()),
                        "integrity": integrity
                    }
                }
            }
        }))
        .unwrap()
    };
    let source_key =
        client.npm_direct_metadata_cache_key("sidecar-source", PublicNpmAccess::ANONYMOUS);
    let write_source = |client: &RegistryClient, integrity: &str| {
        client.write_metadata_cache_entry(
            &source_key,
            &source(integrity),
            Some("\"source-etag\""),
            MetadataCacheDirective::Unspecified,
        );
    };
    let suffix_reads = || async {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.headers.contains_key("range"))
            .count()
    };
    write_source(&client, "sha512-sidecar");
    client
        .get_npm_blocked_set_meta_for_versions(
            "sidecar-source",
            &["5.22.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("the first lookup writes the sidecar");
    assert_eq!(suffix_reads().await, 1);

    // The source is rewritten with new content: the sidecar no longer matches.
    write_source(&client, "sha512-rewritten");
    let mut rewritten = RegistryClient::new().with_npm_registry_url(server.uri());
    rewritten.cache_dir = Some(tmp.path().to_path_buf());
    rewritten.synchronous_cache_writes = true;
    let meta = rewritten
        .get_npm_blocked_set_meta_for_versions(
            "sidecar-source",
            &["5.22.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("the rewritten source answers");
    assert_eq!(
        meta.versions["5.22.0"]
            .dist
            .as_ref()
            .and_then(|dist| dist.integrity.as_deref()),
        Some("sha512-rewritten"),
        "a sidecar derived from other content doesn't answer"
    );

    // The source itself expires: nothing vouches for the sidecar.
    let hours_ago = std::fs::FileTimes::new()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600));
    for entry in walkdir_files(tmp.path()) {
        std::fs::File::options()
            .write(true)
            .open(&entry)
            .and_then(|file| file.set_times(hours_ago))
            .unwrap();
    }
    let mut later = RegistryClient::new().with_npm_registry_url(server.uri());
    later.cache_dir = Some(tmp.path().to_path_buf());
    let _ = later
        .get_npm_blocked_set_meta_for_versions(
            "sidecar-source",
            &["5.22.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await;
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|request| request.url.path() == "/sidecar-source"
                && !request.headers.contains_key("range")),
        "with its source expired, the sidecar is passed over for the registry"
    );
}

fn walkdir_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

#[tokio::test]
async fn direct_version_document_hits_in_memory_command_cache_without_re_reading_disk() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/exact-cached-pkg/1.2.3"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "public, max-age=300")
                .set_body_json(serde_json::json!({
                    "name": "exact-cached-pkg",
                    "version": "1.2.3",
                    "dist": {
                        "tarball": format!("{}/exact-cached-pkg/-/exact-cached-pkg-1.2.3.tgz", server.uri()),
                        "integrity": "sha512-exactcached"
                    }
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let mut client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .clone_with_metadata_memory_cache();
    client.cache_dir = Some(tmp.path().to_path_buf());
    client.synchronous_cache_writes = true;

    let (first, _) = client
        .get_npm_selected_version_with_timings(
            "exact-cached-pkg",
            "1.2.3",
            false,
            PublicNpmAccess::ANONYMOUS,
        )
        .await;
    assert!(first.is_ok(), "first fetch should succeed: {first:?}");

    // Remove the on-disk cache entry to prove the second call hits the
    // in-memory command cache without touching disk or network.
    let cache_key = client.npm_direct_version_metadata_cache_key(
        "exact-cached-pkg",
        "1.2.3",
        PublicNpmAccess::ANONYMOUS,
    );
    if let Some(cache_path) = client.cache_path(&cache_key) {
        let _ = std::fs::remove_file(cache_path);
    }

    let (second, second_timings) = client
        .get_npm_selected_version_with_timings(
            "exact-cached-pkg",
            "1.2.3",
            false,
            PublicNpmAccess::ANONYMOUS,
        )
        .await;
    let second = second.expect("second call should hit in-memory cache");
    assert!(second_timings.cache_hit);
    assert!(second.metadata.versions.contains_key("1.2.3"));
    server.verify().await;
}

/// npm's answer to the full packument: `206` with the last N bytes for
/// `Range: bytes=-N`, the whole document otherwise.
struct FullPackumentSuffixRanges {
    document: Vec<u8>,
}

impl wiremock::Respond for FullPackumentSuffixRanges {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        let total = self.document.len();
        let suffix_len = request
            .headers
            .get("range")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("bytes=-"))
            .and_then(|len| len.parse::<usize>().ok());
        let Some(suffix_len) = suffix_len else {
            return wiremock::ResponseTemplate::new(200)
                .insert_header("cache-control", "public, max-age=300")
                .set_body_raw(self.document.clone(), "application/json");
        };
        let start = total.saturating_sub(suffix_len);
        wiremock::ResponseTemplate::new(206)
            .insert_header("cache-control", "public, max-age=300")
            .insert_header(
                "content-range",
                format!("bytes {start}-{}/{total}", total - 1),
            )
            .set_body_raw(self.document[start..].to_vec(), "application/json")
    }
}

/// A full packument shaped like npm's: `versions`, then `time` listing
/// 1.0.0, then a README of `readme_bytes` the suffix must reach past.
fn full_packument_with_time(name: &str, readme_bytes: usize) -> Vec<u8> {
    format!(
        concat!(
            r#"{{"name":"{name}","versions":{{"1.0.0":{{"name":"{name}","version":"1.0.0","description":"{padding}"}}}},"#,
            r#""time":{{"created":"2024-12-31T00:00:00.000Z","modified":"2025-01-01T00:00:00.000Z","1.0.0":"2025-01-01T00:00:00.000Z"}},"#,
            r#""readme":"{readme}","readmeFilename":"README.md"}}"#
        ),
        name = name,
        padding = "p".repeat(64 * 1024),
        readme = "r".repeat(readme_bytes),
    )
    .into_bytes()
}

async fn ranges_requested(
    server: &wiremock::MockServer,
    package_path: &str,
) -> Vec<Option<String>> {
    server
        .received_requests()
        .await
        .expect("wiremock request log must be available")
        .iter()
        .filter(|request| request.url.path() == package_path)
        .map(|request| {
            request
                .headers
                .get("range")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        })
        .collect()
}

#[tokio::test]
async fn release_times_listing_version_reads_the_time_map_from_a_64_kib_suffix() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    Mock::given(method("GET"))
        .and(path("/listed"))
        .and(header("accept", "application/json"))
        .and(header("accept-encoding", "identity"))
        .respond_with(FullPackumentSuffixRanges {
            document: full_packument_with_time("listed", 8 * 1024),
        })
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));

    let listing = client
        .npm_release_times_listing_version("listed", "1.0.0")
        .await
        .expect("the time map lists 1.0.0");
    assert_eq!(listing.time["1.0.0"], "2025-01-01T00:00:00.000Z");
    assert_eq!(
        ranges_requested(&server, "/listed").await,
        [Some("bytes=-65536".to_owned())]
    );

    client.flush_pending_cache_writes().await;
    let warm = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));
    assert!(
        warm.npm_release_times_listing_version("listed", "1.0.0")
            .await
            .is_some()
    );
    assert_eq!(
        ranges_requested(&server, "/listed").await.len(),
        1,
        "a fresh cached map that lists the version answers without a request"
    );
}

#[tokio::test]
async fn release_times_listing_version_widens_the_suffix_until_it_reaches_the_time_map() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/long-readme"))
        .respond_with(FullPackumentSuffixRanges {
            document: full_packument_with_time("long-readme", 300 * 1024),
        })
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    let listing = client
        .npm_release_times_listing_version("long-readme", "1.0.0")
        .await;

    assert!(listing.is_some());
    assert_eq!(
        ranges_requested(&server, "/long-readme").await,
        [
            Some("bytes=-65536".to_owned()),
            Some("bytes=-262144".to_owned()),
            Some("bytes=-1048576".to_owned())
        ],
        "wider suffixes, not the whole document, follow suffixes that ended inside the README"
    );
}

#[tokio::test]
async fn release_times_listing_version_proves_nothing_for_a_version_the_time_map_omits() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/older-copy"))
        .respond_with(FullPackumentSuffixRanges {
            document: full_packument_with_time("older-copy", 1024),
        })
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    assert!(
        client
            .npm_release_times_listing_version("older-copy", "1.0.1")
            .await
            .is_none(),
        "a packument that doesn't list the version can't date it"
    );
    assert_eq!(
        ranges_requested(&server, "/older-copy").await,
        [Some("bytes=-65536".to_owned())],
        "the verified map settles it: no wider suffix, no whole document"
    );
}

#[tokio::test]
async fn release_times_listing_version_reads_the_whole_document_when_the_registry_ignores_ranges() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/no-ranges"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            full_packument_with_time("no-ranges", 1024),
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    let listing = client
        .npm_release_times_listing_version("no-ranges", "1.0.0")
        .await
        .expect("the whole document lists 1.0.0");

    assert_eq!(listing.time["1.0.0"], "2025-01-01T00:00:00.000Z");
    server.verify().await;
}

#[tokio::test]
async fn release_times_listing_version_refuses_a_whole_document_naming_another_package() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/asked-for"))
        .respond_with(FullPackumentSuffixRanges {
            // Shorter than the first suffix, so the 206 holds the whole document.
            document: br#"{"name":"served-instead","versions":{},"time":{"modified":"2025-01-01T00:00:00.000Z","1.0.0":"2025-01-01T00:00:00.000Z"}}"#.to_vec(),
        })
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    assert!(
        client
            .npm_release_times_listing_version("asked-for", "1.0.0")
            .await
            .is_none(),
        "another package's time map can't date this one"
    );
    assert_eq!(
        ranges_requested(&server, "/asked-for").await,
        [Some("bytes=-65536".to_owned())]
    );
}

#[tokio::test]
async fn release_times_listing_version_proves_nothing_with_an_unparseable_release_time() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    let document = String::from_utf8(full_packument_with_time("odd-time", 1024))
        .unwrap()
        .replace(
            r#""1.0.0":"2025-01-01T00:00:00.000Z""#,
            r#""1.0.0":"last tuesday""#,
        );
    Mock::given(method("GET"))
        .and(path("/odd-time"))
        .respond_with(FullPackumentSuffixRanges {
            document: document.into_bytes(),
        })
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    assert!(
        client
            .npm_release_times_listing_version("odd-time", "1.0.0")
            .await
            .is_none()
    );
}

#[tokio::test]
async fn release_times_listing_version_leaves_a_map_beyond_the_widest_suffix_to_the_history() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/huge-readme"))
        .respond_with(FullPackumentSuffixRanges {
            document: full_packument_with_time("huge-readme", 1100 * 1024),
        })
        .mount(&server)
        .await;
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    assert!(
        client
            .npm_release_times_listing_version("huge-readme", "1.0.0")
            .await
            .is_none()
    );
    assert_eq!(
        ranges_requested(&server, "/huge-readme").await,
        [
            Some("bytes=-65536".to_owned()),
            Some("bytes=-262144".to_owned()),
            Some("bytes=-1048576".to_owned())
        ],
        "the package's history, not the whole packument, follows the widest suffix"
    );
}

#[tokio::test]
async fn release_times_listing_version_answers_other_pins_of_the_package_from_one_read() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    let document = String::from_utf8(full_packument_with_time("two-pins", 1024))
        .unwrap()
        .replace(
            r#""1.0.0":"2025-01-01T00:00:00.000Z"}"#,
            r#""1.0.0":"2025-01-01T00:00:00.000Z","2.0.0":"2025-02-01T00:00:00.000Z"}"#,
        );
    Mock::given(method("GET"))
        .and(path("/two-pins"))
        .respond_with(FullPackumentSuffixRanges {
            document: document.into_bytes(),
        })
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));

    for version in ["1.0.0", "2.0.0"] {
        assert!(
            client
                .npm_release_times_listing_version("two-pins", version)
                .await
                .is_some(),
            "{version}"
        );
    }
    assert_eq!(ranges_requested(&server, "/two-pins").await.len(), 1);
}

#[tokio::test]
async fn force_revalidate_metadata_revalidates_selected_version_and_blocked_set_disk_caches() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let selected_phase = Arc::new(AtomicUsize::new(0));
    let selected_phase_mock = Arc::clone(&selected_phase);
    Mock::given(method("GET"))
        .and(path("/reval-ver/1.0.0"))
        .respond_with(move |req: &wiremock::Request| {
            let inm = req
                .headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok());
            match selected_phase_mock.load(Ordering::SeqCst) {
                0 => ResponseTemplate::new(200)
                    .insert_header("etag", "\"ver-v1\"")
                    .insert_header("cache-control", "public, max-age=300")
                    .set_body_json(serde_json::json!({
                        "name": "reval-ver",
                        "version": "1.0.0",
                        "dependencies": {},
                        "dist": {
                            "tarball": "https://example.invalid/reval-ver-1.0.0.tgz",
                            "integrity": "sha512-v1"
                        }
                    })),
                _ => {
                    assert_eq!(inm, Some("\"ver-v1\""));
                    ResponseTemplate::new(304)
                        .insert_header("etag", "\"ver-v1\"")
                        .insert_header("cache-control", "public, max-age=300")
                }
            }
        })
        .expect(2)
        .mount(&server)
        .await;

    let blocked_phase = Arc::new(AtomicUsize::new(0));
    let blocked_phase_mock = Arc::clone(&blocked_phase);
    Mock::given(method("GET"))
        .and(path("/reval-blocked"))
        .respond_with(move |req: &wiremock::Request| {
            let inm = req
                .headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok());
            match blocked_phase_mock.load(Ordering::SeqCst) {
                0 => ResponseTemplate::new(200)
                    .insert_header("etag", "\"blk-v1\"")
                    .insert_header("cache-control", "public, max-age=300")
                    .set_body_json(serde_json::json!({
                        "name": "reval-blocked",
                        "time": { "1.0.0": "2026-01-01T00:00:00Z" },
                        "versions": {
                            "1.0.0": {
                                "name": "reval-blocked",
                                "version": "1.0.0",
                                "dist": { "integrity": "sha512-blk1" },
                                "_behavioralTags": { "hasNetworkAccess": true }
                            }
                        }
                    })),
                _ => {
                    assert_eq!(inm, Some("\"blk-v1\""));
                    ResponseTemplate::new(304)
                        .insert_header("etag", "\"blk-v1\"")
                        .insert_header("cache-control", "public, max-age=300")
                }
            }
        })
        .expect(2)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let normal = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_synchronous_cache_writes(true);

    // 1. Selected version: prime disk cache, confirm warm hit uses disk, then
    //    confirm force_revalidate_metadata sends conditional ETag and accepts 304.
    let initial_ver = normal
        .get_npm_version_metadata_direct_with_timings("reval-ver", "1.0.0")
        .await
        .expect("initial selected version fetch");
    assert!(!initial_ver.timings.cache_hit);

    let warm_ver_client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));
    let warm_ver = warm_ver_client
        .get_npm_version_metadata_direct_with_timings("reval-ver", "1.0.0")
        .await
        .expect("warm selected version hit");
    assert!(warm_ver.timings.cache_hit);

    selected_phase.store(1, Ordering::SeqCst);
    let reval_ver_client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_force_revalidate_metadata(true);
    let reval_ver = reval_ver_client
        .get_npm_version_metadata_direct_with_timings("reval-ver", "1.0.0")
        .await
        .expect("revalidated selected version");
    assert!(reval_ver.timings.not_modified);

    // 2. Blocked-set metadata: prime disk cache + sidecar, confirm warm hit
    //    avoids HTTP, then confirm force_revalidate_metadata sends conditional ETag.
    let initial_blocked = normal
        .get_npm_blocked_set_meta_for_versions(
            "reval-blocked",
            &["1.0.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("initial blocked-set meta");
    assert_eq!(
        initial_blocked.versions["1.0.0"]
            .dist
            .as_ref()
            .and_then(|d| d.integrity.as_deref()),
        Some("sha512-blk1")
    );

    let warm_blocked_client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()));
    let _warm_blocked = warm_blocked_client
        .get_npm_blocked_set_meta_for_versions(
            "reval-blocked",
            &["1.0.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("warm blocked-set meta");

    blocked_phase.store(1, Ordering::SeqCst);
    let reval_blocked_client = RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(Some(tmp.path().to_path_buf()))
        .with_force_revalidate_metadata(true);
    let reval_blocked = reval_blocked_client
        .get_npm_blocked_set_meta_for_versions(
            "reval-blocked",
            &["1.0.0"],
            crate::UpstreamRoute::NpmDirect,
        )
        .await
        .expect("revalidated blocked-set meta");
    assert_eq!(
        reval_blocked.versions["1.0.0"]
            .dist
            .as_ref()
            .and_then(|d| d.integrity.as_deref()),
        Some("sha512-blk1")
    );

    server.verify().await;
}
