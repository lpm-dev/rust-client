use super::*;

async fn chunked_tarball_response(
    chunks: &'static [u8],
) -> (reqwest::Response, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        loop {
            line.clear();
            if socket.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        let mut response = Vec::with_capacity(128 + chunks.len());
        response.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        );
        response.extend_from_slice(chunks);
        socket.get_mut().write_all(&response).await.unwrap();
    });
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("http://{address}/package.tgz"))
        .send()
        .await
        .unwrap();
    (response, server)
}

#[tokio::test]
async fn buffered_tarball_accepts_chunked_bytes_exactly_at_the_limit() {
    let (response, server) = chunked_tarball_response(b"4\r\nabcd\r\n4\r\nefgh\r\n0\r\n\r\n").await;
    let bytes = crate::client::tarball::read_buffered_tarball_response(response, 8)
        .await
        .unwrap();
    server.await.unwrap();
    assert_eq!(bytes, b"abcdefgh");
}

#[tokio::test]
async fn buffered_tarball_rejects_chunked_bytes_over_the_limit() {
    let (response, server) = chunked_tarball_response(b"4\r\nabcd\r\n4\r\nefgh\r\n0\r\n\r\n").await;
    let error = crate::client::tarball::read_buffered_tarball_response(response, 7)
        .await
        .unwrap_err();
    server.await.unwrap();
    assert!(
        matches!(error, TarballBodyError::Fatal(LpmError::Archive(message)) if message.contains("maximum compressed size (7 bytes)"))
    );
}

#[tokio::test]
async fn buffered_tarball_preserves_body_read_errors() {
    let (response, server) = chunked_tarball_response(b"4\r\nab").await;
    let error = crate::client::tarball::read_buffered_tarball_response(response, 8)
        .await
        .unwrap_err();
    server.await.unwrap();
    assert!(
        matches!(error, TarballBodyError::Transport(LpmError::Network(message)) if message.contains("failed to read tarball bytes"))
    );
}

#[tokio::test]
async fn buffered_tarball_rejects_oversized_content_length_before_reading_body() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let declared = MAX_COMPRESSED_TARBALL_SIZE + 1;
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        loop {
            line.clear();
            if socket.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        socket
            .get_mut()
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    let client = RegistryClient::new().with_cache_dir(None);
    let error = client
        .download_tarball(&format!("http://{address}/oversized.tgz"))
        .await
        .unwrap_err();
    server.await.unwrap();

    let message = error.to_string();
    assert!(
        message.contains("Content-Length") && message.contains("exceeds maximum compressed size"),
        "declared overflow must be rejected before the absent body is read: {message}"
    );
}

#[tokio::test]
async fn authenticated_tarball_download_refreshes_rejected_stored_session() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().unwrap();
    let _env = ScopedAuthEnv::file_backed(home.path());
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/private.tgz"))
        .and(header("authorization", "Bearer stale-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/cli/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token": "rotated-access",
            "refreshToken": "rotated-refresh",
            "expiresAt": "2099-01-01T00:00:00Z",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/private.tgz"))
        .and(header("authorization", "Bearer rotated-access"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"private-package"))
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
    let session = std::sync::Arc::new(lpm_auth::SessionManager::new(server.uri(), None));
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_session(session);

    let bytes = client
        .download_tarball(&format!("{}/private.tgz", server.uri()))
        .await
        .expect("a rejected stored session should refresh before tarball retry");

    assert_eq!(bytes, b"private-package");
}

#[tokio::test]
async fn download_tarball_allows_https() {
    // We can't actually download, but we can verify HTTPS URLs pass validation.
    // The request will fail at the network level, not at URL validation.
    let client = RegistryClient::new();
    let result = client
        .download_tarball("https://registry.npmjs.org/express/-/express-4.22.1.tgz")
        .await;
    // Should NOT be a "must use HTTPS" error — it may fail for other reasons (network)
    if let Err(ref e) = result {
        let msg = e.to_string();
        assert!(
            !msg.contains("tarball URL must use HTTPS"),
            "HTTPS URL should be accepted"
        );
    }
}

#[tokio::test]
async fn download_tarball_rejects_http_without_insecure() {
    let client = RegistryClient::new();
    let result = client.download_tarball("http://evil.com/malware.tgz").await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("tarball URL must use HTTPS"),
        "HTTP URL should be rejected: {msg}"
    );
    assert!(
        msg.contains("--insecure"),
        "error should hint at --insecure flag: {msg}"
    );
}

#[tokio::test]
async fn download_tarball_rejects_file_scheme() {
    let client = RegistryClient::new();
    let result = client.download_tarball("file:///etc/passwd").await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("tarball URL must use HTTPS"),
        "file:// URL should be rejected: {msg}"
    );
}

#[tokio::test]
async fn download_tarball_allows_localhost() {
    let client = RegistryClient::new();
    let result = client
        .download_tarball("http://localhost:3000/pkg.tgz")
        .await;
    // Should NOT be a "must use HTTPS" error
    if let Err(ref e) = result {
        let msg = e.to_string();
        assert!(
            !msg.contains("tarball URL must use HTTPS"),
            "localhost URL should be accepted: {msg}"
        );
    }
}

#[tokio::test]
async fn download_tarball_allows_loopback_ipv4() {
    let client = RegistryClient::new();
    let result = client
        .download_tarball("http://127.0.0.1:3000/pkg.tgz")
        .await;
    if let Err(ref e) = result {
        let msg = e.to_string();
        assert!(
            !msg.contains("tarball URL must use HTTPS"),
            "127.0.0.1 URL should be accepted: {msg}"
        );
    }
}

#[tokio::test]
async fn download_tarball_allows_loopback_ipv6() {
    let client = RegistryClient::new();
    let result = client.download_tarball("http://[::1]:3000/pkg.tgz").await;
    if let Err(ref e) = result {
        let msg = e.to_string();
        assert!(
            !msg.contains("tarball URL must use HTTPS"),
            "[::1] URL should be accepted: {msg}"
        );
    }
}

#[tokio::test]
async fn download_tarball_with_integrity_trust_on_first_use() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = b"hello tarball content for trust-on-first-use";

    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .mount(&server)
        .await;

    let client = RegistryClient::new();
    let url = format!("{}/foo.tgz", server.uri());
    let (data, sri) = client
        .download_tarball_with_integrity(&url, None)
        .await
        .expect("trust-on-first-use must succeed");

    assert_eq!(data.as_slice(), body);
    // The returned SRI is canonical sha512 form computed from
    // the bytes — assert against an independent computation so
    // a regression in the streaming hasher would surface here.
    let expected = Integrity::from_bytes(HashAlgorithm::Sha512, body).to_string();
    assert_eq!(sri, expected);
}

#[tokio::test]
async fn download_tarball_with_integrity_match_succeeds() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = b"matching-integrity content";
    let expected_sri = Integrity::from_bytes(HashAlgorithm::Sha512, body).to_string();

    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .mount(&server)
        .await;

    let client = RegistryClient::new();
    let url = format!("{}/foo.tgz", server.uri());
    let (data, sri) = client
        .download_tarball_with_integrity(&url, Some(&expected_sri))
        .await
        .expect("matching SRI must succeed");

    assert_eq!(data.as_slice(), body);
    assert_eq!(sri, expected_sri);
}

#[tokio::test]
async fn download_tarball_to_file_with_integrity_preserves_verified_file_and_algorithm() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = b"file-backed sha256 content";
    let expected_sri = Integrity::from_bytes(HashAlgorithm::Sha256, body).to_string();
    Mock::given(method("GET"))
        .and(path("/file-backed.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let client = RegistryClient::new();
    let downloaded = client
        .download_tarball_to_file_with_integrity(
            &format!("{}/file-backed.tgz", server.uri()),
            &expected_sri,
        )
        .await
        .expect("matching file-backed SRI must succeed");

    assert_eq!(downloaded.sri, expected_sri);
    assert_eq!(downloaded.compressed_size, body.len() as u64);
    assert_eq!(std::fs::read(downloaded.file.path()).unwrap(), body);
}

#[tokio::test]
async fn download_tarball_to_file_with_integrity_rejects_mismatch() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = b"file-backed actual content";
    let expected_sri =
        Integrity::from_bytes(HashAlgorithm::Sha512, b"different expected content").to_string();
    Mock::given(method("GET"))
        .and(path("/tampered-file-backed.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let client = RegistryClient::new();
    let error = client
        .download_tarball_to_file_with_integrity(
            &format!("{}/tampered-file-backed.tgz", server.uri()),
            &expected_sri,
        )
        .await
        .expect_err("mismatched file-backed SRI must fail");

    assert!(matches!(error, LpmError::IntegrityMismatch { .. }));
}

#[tokio::test]
async fn download_tarball_with_integrity_sha256_match_succeeds() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = b"sha256-declared content";
    let expected_sri = Integrity::from_bytes(HashAlgorithm::Sha256, body).to_string();
    assert!(
        expected_sri.starts_with("sha256-"),
        "test fixture must declare sha256: {expected_sri}"
    );

    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .mount(&server)
        .await;

    let client = RegistryClient::new();
    let url = format!("{}/foo.tgz", server.uri());
    let (data, sri) = client
        .download_tarball_with_integrity(&url, Some(&expected_sri))
        .await
        .expect("sha256 match must succeed");

    assert_eq!(data.as_slice(), body);
    // Returned SRI is in the algorithm the caller declared.
    assert_eq!(sri, expected_sri);
    assert!(sri.starts_with("sha256-"));
}

#[tokio::test]
async fn download_tarball_with_integrity_sha256_mismatch_returns_sha256_actual() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = b"actual content not matching declared hash";
    // Valid sha256 SRI of *different* content — the algo-aware
    // verifier parses, recomputes with sha256, and surfaces
    // mismatch with `actual` in the same algorithm.
    let wrong_sha256 =
        Integrity::from_bytes(HashAlgorithm::Sha256, b"wrong content bytes").to_string();

    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .mount(&server)
        .await;

    let client = RegistryClient::new();
    let url = format!("{}/foo.tgz", server.uri());
    let result = client
        .download_tarball_with_integrity(&url, Some(&wrong_sha256))
        .await;

    match result {
        Err(LpmError::IntegrityMismatch {
            expected, actual, ..
        }) => {
            assert_eq!(expected, wrong_sha256);
            // Diagnostic surfaces the actual in the SAME algorithm
            // the user declared — they can compare bytes-vs-bytes
            // without recomputing.
            assert!(
                actual.starts_with("sha256-"),
                "actual must be in declared algorithm for direct comparison: {actual}"
            );
            assert_ne!(actual, wrong_sha256);
        }
        other => panic!("expected IntegrityMismatch, got {other:?}"),
    }
}

#[tokio::test]
async fn download_tarball_with_integrity_mismatch_returns_error() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = b"some content";
    // The algo-aware path parses the expected SRI before comparing,
    // so use a valid sha512 SRI of *different* bytes — the realistic
    // threat model (lockfile/manifest drifted, content changed).
    let wrong_sri = Integrity::from_bytes(
        HashAlgorithm::Sha512,
        b"different content bytes; declared hash will not match",
    )
    .to_string();

    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .mount(&server)
        .await;

    let client = RegistryClient::new();
    let url = format!("{}/foo.tgz", server.uri());
    let result = client
        .download_tarball_with_integrity(&url, Some(&wrong_sri))
        .await;

    match result {
        Err(LpmError::IntegrityMismatch {
            expected, actual, ..
        }) => {
            assert_eq!(expected, wrong_sri);
            assert!(
                actual.starts_with("sha512-"),
                "actual SRI must surface so users can update their lockfile: {actual:?}"
            );
            assert_ne!(actual, wrong_sri);
        }
        other => panic!("expected IntegrityMismatch, got {other:?}"),
    }
}

#[tokio::test]
async fn download_tarball_with_integrity_inherits_scheme_guard() {
    // Reusing download_tarball_with_hash → download_tarball_to_file
    // means the scheme guard fires for non-loopback http://.
    // This locks that inheritance — a regression that bypassed
    // the guard would let a tarball dep fetch from
    // `http://evil.com/...` silently.
    let client = RegistryClient::new();
    let result = client
        .download_tarball_with_integrity("http://evil.example.com/x.tgz", None)
        .await;
    match result {
        Err(LpmError::Registry(msg)) => {
            assert!(
                msg.contains("tarball URL must use HTTPS"),
                "scheme guard should reject non-loopback http: {msg}"
            );
        }
        // Some build envs map the scheme guard through other
        // error variants — accept any Err that mentions HTTPS.
        Err(other) => {
            let msg = other.to_string();
            assert!(
                msg.contains("HTTPS") || msg.contains("https"),
                "expected scheme-guard error mentioning HTTPS, got {msg}"
            );
        }
        Ok(_) => panic!("non-loopback http:// must be rejected"),
    }
}

#[tokio::test]
async fn download_tarball_maps_firewall_block_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    // The firewall answers from the LPM registry; no other host can.
    let client = RegistryClient::new().with_base_url(server.uri());

    Mock::given(method("GET"))
        .and(path("/is-number/-/is-number-7.0.0.tgz"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "blocked_by_lpm_firewall",
            "decisionId": "decision-1",
            "package": "is-number@7.0.0",
            "verdict": "malicious",
            "reason": "product_default policy maps malicious to block",
            "matchSource": "package"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let url = format!("{}/is-number/-/is-number-7.0.0.tgz", server.uri());
    let result = client.download_tarball_to_file(&url).await;

    match result {
        Err(LpmError::NpmFirewallBlocked(blocked)) => assert_eq!(
            *blocked,
            lpm_common::NpmFirewallBlockedErrorContext::registry(
                lpm_common::NpmFirewallBlockedPackage {
                    name: "is-number".into(),
                    version: Some("7.0.0".into()),
                    verdict: "malicious".into(),
                    reason: "product_default policy maps malicious to block".into(),
                    decision_id: Some("decision-1".into()),
                    match_source: Some("package".into()),
                    policy_group: None,
                    summary: None,
                    report_url: None,
                    block_class: None,
                    bypassable: false,
                }
            )
        ),
        other => panic!("expected typed firewall block error, got {other:?}"),
    }
}

#[tokio::test]
async fn download_to_file_streams_and_hashes() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());

    // Small "tarball" body (doesn't need to be valid gzip for this test)
    let body = b"fake-tarball-content-for-hash-test";

    Mock::given(method("GET"))
        .and(path("/tarball/pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let url = format!("{}/tarball/pkg-1.0.0.tgz", server.uri());
    let downloaded = client.download_tarball_to_file(&url).await.unwrap();

    // Verify file exists and has correct size
    assert_eq!(downloaded.compressed_size, body.len() as u64);

    // Verify file content matches
    let file_content = std::fs::read(downloaded.file.path()).unwrap();
    assert_eq!(file_content, body);

    // Verify SRI hash is correct
    use base64::Engine;
    use sha2::{Digest, Sha512};
    let mut hasher = Sha512::new();
    hasher.update(body);
    let expected_sri = format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
    );
    assert_eq!(downloaded.sri, expected_sri);
}

#[tokio::test]
async fn file_spools_share_an_aggregate_compressed_size_budget() {
    use std::sync::Arc;

    use super::super::tarball::CompressedTarballSpoolBudget;

    let reservation_size = super::super::tarball::COMPRESSED_TARBALL_SPOOL_PERMIT_BYTES;
    let budget = Arc::new(CompressedTarballSpoolBudget::new(4 * reservation_size));
    let mut retained = Vec::with_capacity(4);
    for _ in 0..4 {
        let reservation = budget.reserve(None, reservation_size).await.unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, b"data").unwrap();
        retained.push(
            DownloadedTarball::new(
                file,
                "sha512-fixture".to_string(),
                "sha512-fixture".to_string(),
                4,
                reservation,
            )
            .unwrap(),
        );
    }

    let waiting_budget = Arc::clone(&budget);
    let mut waiting =
        tokio::spawn(async move { waiting_budget.reserve(None, reservation_size).await });
    tokio::time::timeout(std::time::Duration::from_millis(100), &mut waiting)
        .await
        .expect_err("a fifth unknown-size spool must wait for aggregate capacity");

    drop(retained.pop());
    tokio::time::timeout(std::time::Duration::from_secs(2), waiting)
        .await
        .expect("releasing one spool must unblock the waiting download")
        .expect("reservation task must not panic")
        .expect("reservation must succeed");
}

#[tokio::test]
async fn cancelled_file_consumer_retains_spool_budget_until_worker_finishes() {
    use super::super::tarball::CompressedTarballSpoolBudget;

    let budget = CompressedTarballSpoolBudget::new(4);
    let reservation = budget.reserve(Some(4), 4).await.unwrap();
    let downloaded = DownloadedTarball::new(
        tempfile::NamedTempFile::new().unwrap(),
        "sha512-fixture".into(),
        "sha512-fixture".into(),
        4,
        reservation,
    )
    .unwrap();
    let path = downloaded.file.path().to_path_buf();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let downloaded = downloaded;
        tokio::task::spawn_blocking(move || {
            started_tx.send(()).unwrap();
            let _ = resume_rx.recv();
            assert!(downloaded.file.path().exists());
            let _ = done_tx.send(());
        })
        .await
        .unwrap();
    });
    started_rx.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(path.exists());
    let early_reservation = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        budget.reserve(Some(4), 4),
    )
    .await;
    let retained = early_reservation.is_err();
    drop(early_reservation);
    resume_tx.send(()).unwrap();
    done_rx.await.unwrap();
    let _reservation = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        budget.reserve(Some(4), 4),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        retained,
        "the worker's temporary file must retain its spool budget"
    );
    assert!(!path.exists());
}

#[tokio::test]
async fn file_spool_rejects_retention_larger_than_its_reservation() {
    use super::super::tarball::CompressedTarballSpoolBudget;

    let budget = CompressedTarballSpoolBudget::new(4);
    let reservation = budget.reserve(Some(4), 4).await.unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    let error = DownloadedTarball::new(
        file,
        "sha512-fixture".to_string(),
        "sha512-fixture".to_string(),
        5,
        reservation,
    )
    .expect_err("the retained spool must not exceed its reserved capacity");

    assert!(
        error.to_string().contains("reserved spool size"),
        "error must explain the aggregate spool invariant: {error}"
    );
}

#[tokio::test]
async fn download_to_file_rejects_oversized_tarball() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());

    // Send 2KB body but set limit to 1KB — exercises the real rejection path
    let body = vec![0u8; 2048];

    Mock::given(method("GET"))
        .and(path("/tarball/oversized.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;

    let url = format!("{}/tarball/oversized.tgz", server.uri());
    let result = client.download_tarball_to_file_with_limit(&url, 1024).await;

    assert!(result.is_err(), "oversized tarball should be rejected");
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("exceeds maximum compressed size"),
        "error should mention size limit: {msg}"
    );
    assert!(
        msg.contains("1024"),
        "error should mention the limit value: {msg}"
    );
}

#[tokio::test]
async fn download_to_file_rejects_oversized_content_length_before_streaming() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let body = vec![7u8; 2048];

    Mock::given(method("GET"))
        .and(path("/tarball/header-oversized.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;

    let url = format!("{}/tarball/header-oversized.tgz", server.uri());
    let result = client.download_tarball_to_file_with_limit(&url, 1024).await;

    assert!(
        result.is_err(),
        "oversized content-length should be rejected before streaming"
    );
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("Content-Length"),
        "error should mention Content-Length preflight enforcement: {msg}"
    );
    assert!(
        msg.contains("2048"),
        "error should mention the announced size: {msg}"
    );
    assert!(
        msg.contains("1024"),
        "error should mention the configured limit: {msg}"
    );
}

#[tokio::test]
async fn download_to_file_maps_404_to_not_found_with_body() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());

    Mock::given(method("GET"))
        .and(path("/tarball/missing.tgz"))
        .respond_with(ResponseTemplate::new(404).set_body_string("missing tarball"))
        .expect(1)
        .mount(&server)
        .await;

    let url = format!("{}/tarball/missing.tgz", server.uri());
    let result = client.download_tarball_to_file(&url).await;

    assert!(
        matches!(result, Err(LpmError::RegistryHttp(answer)) if answer.status == 404 && answer.message == "missing tarball")
    );
}

#[tokio::test]
async fn download_to_file_retries_429_and_sends_bearer_auth_header() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let client = client.with_token("download-auth-token");

    Mock::given(method("GET"))
        .and(path("/tarball/rate-limited.tgz"))
        .and(header("authorization", "Bearer download-auth-token"))
        .respond_with(ResponseTemplate::new(429).append_header("retry-after", "0"))
        .expect(4)
        .mount(&server)
        .await;

    let url = format!("{}/tarball/rate-limited.tgz", server.uri());
    let result = client.download_tarball_to_file(&url).await;

    assert!(matches!(
        result,
        Err(LpmError::RateLimited {
            retry_after_secs: 0
        })
    ));
}

#[tokio::test]
async fn download_to_file_retries_503_then_succeeds() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    #[derive(Clone)]
    struct DownloadRetryResponder {
        calls: Arc<AtomicUsize>,
    }

    impl Respond for DownloadRetryResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let call_index = self.calls.fetch_add(1, Ordering::SeqCst);
            if call_index == 0 {
                ResponseTemplate::new(503).set_body_string("temporary tarball outage")
            } else {
                ResponseTemplate::new(200).set_body_bytes(b"retry-success-body".to_vec())
            }
        }
    }

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let calls = Arc::new(AtomicUsize::new(0));

    Mock::given(method("GET"))
        .and(path("/tarball/retry-503.tgz"))
        .respond_with(DownloadRetryResponder {
            calls: Arc::clone(&calls),
        })
        .expect(2)
        .mount(&server)
        .await;

    let url = format!("{}/tarball/retry-503.tgz", server.uri());
    let downloaded = client
        .download_tarball_to_file(&url)
        .await
        .expect("download should succeed after retrying 503");

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        downloaded.compressed_size,
        b"retry-success-body".len() as u64
    );
    let file_content = std::fs::read(downloaded.file.path()).unwrap();
    assert_eq!(file_content, b"retry-success-body");
}

#[tokio::test]
async fn download_to_file_retries_500_then_succeeds() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    #[derive(Clone)]
    struct Download500RetryResponder {
        calls: Arc<AtomicUsize>,
    }

    impl Respond for Download500RetryResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let call_index = self.calls.fetch_add(1, Ordering::SeqCst);
            if call_index == 0 {
                ResponseTemplate::new(500).set_body_string("temporary tarball 500")
            } else {
                ResponseTemplate::new(200).set_body_bytes(b"retry-500-success".to_vec())
            }
        }
    }

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let calls = Arc::new(AtomicUsize::new(0));

    Mock::given(method("GET"))
        .and(path("/tarball/retry-500.tgz"))
        .respond_with(Download500RetryResponder {
            calls: Arc::clone(&calls),
        })
        .expect(2)
        .mount(&server)
        .await;

    let url = format!("{}/tarball/retry-500.tgz", server.uri());
    let downloaded = client
        .download_tarball_to_file(&url)
        .await
        .expect("download should succeed after retrying a transient 500");

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        downloaded.compressed_size,
        b"retry-500-success".len() as u64
    );
    let file_content = std::fs::read(downloaded.file.path()).unwrap();
    assert_eq!(file_content, b"retry-500-success");
}

const MALFORMED_CHUNKED_BODY: &[u8] =
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\nZZZ\r\n";
const TRUNCATED_CONTENT_LENGTH_BODY: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello";
const COMPLETE_BODY: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhelloworld";

#[tokio::test]
async fn download_to_file_retries_a_body_interrupted_mid_stream() {
    for interrupted in [MALFORMED_CHUNKED_BODY, TRUNCATED_CONTENT_LENGTH_BODY] {
        let mut server =
            ScriptedHttpServer::start(vec![interrupted.to_vec(), COMPLETE_BODY.to_vec()]).await;

        let downloaded = RegistryClient::new()
            .download_tarball_to_file(&format!("{}/tarball/flaky.tgz", server.url()))
            .await
            .expect("a body interrupted mid-stream must be downloaded again");
        server.finish().await;

        assert_eq!(server.served(), 2);
        assert_eq!(
            std::fs::read(downloaded.file.path()).unwrap(),
            b"helloworld"
        );
        assert_eq!(downloaded.compressed_size, 10);
    }
}

#[tokio::test]
async fn download_to_file_gives_up_after_three_interrupted_bodies() {
    for interrupted in [MALFORMED_CHUNKED_BODY, TRUNCATED_CONTENT_LENGTH_BODY] {
        let server = ScriptedHttpServer::start(vec![interrupted.to_vec(); 3]).await;

        let error = RegistryClient::new()
            .download_tarball_to_file(&format!("{}/tarball/broken.tgz", server.url()))
            .await
            .expect_err("a body that keeps failing must eventually fail the download");
        assert_eq!(server.served(), 3);
        let message = error.to_string();
        assert!(
            message.contains("failed to read tarball chunk"),
            "the last body failure must surface: {message}"
        );
    }
}

#[tokio::test]
async fn buffered_download_retries_a_body_interrupted_mid_stream() {
    let mut server = ScriptedHttpServer::start(vec![
        TRUNCATED_CONTENT_LENGTH_BODY.to_vec(),
        COMPLETE_BODY.to_vec(),
    ])
    .await;

    let bytes = RegistryClient::new()
        .download_tarball(&format!("{}/tarball/flaky.tgz", server.url()))
        .await
        .expect("a buffered body interrupted mid-stream must be downloaded again");
    server.finish().await;

    assert_eq!(server.served(), 2);
    assert_eq!(bytes, b"helloworld");
}

#[tokio::test]
async fn caller_owned_spool_classifies_interrupted_bodies_as_retryable() {
    let (response, server) = chunked_tarball_response(b"4\r\nab").await;
    let error = RegistryClient::new()
        .spool_tarball_response(response)
        .await
        .expect_err("a truncated body must fail the spool");
    server.await.unwrap();
    assert!(error.is_retryable(), "{error:?}");

    let (response, server) = chunked_tarball_response(b"4\r\nabcd\r\n0\r\n\r\n").await;
    let error = RegistryClient::new()
        .spool_tarball_response_with_limit(response, 3)
        .await
        .expect_err("an oversized body must fail the spool");
    server.await.unwrap();
    assert!(!error.is_retryable(), "{error:?}");
}

#[tokio::test]
async fn tarball_body_retry_allows_two_retries_for_transport_failures_only() {
    let transport = || TarballBodyError::Transport(LpmError::Network("reset".into()));

    let mut retry = TarballBodyRetry::default();
    retry.before_retry(transport()).await.unwrap();
    retry.before_retry(transport()).await.unwrap();
    let error = retry.before_retry(transport()).await.unwrap_err();
    assert!(matches!(error, LpmError::Network(message) if message == "reset"));

    let error = TarballBodyRetry::default()
        .before_retry(TarballBodyError::Fatal(LpmError::Registry(
            "too big".into(),
        )))
        .await
        .unwrap_err();
    assert!(matches!(error, LpmError::Registry(message) if message == "too big"));
}

#[test]
fn write_tarball_chunk_maps_io_failures() {
    struct FailingWriter;

    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "disk full in test",
            ))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let result = write_tarball_chunk(&mut FailingWriter, b"chunk-data");

    assert!(matches!(
        result,
        Err(LpmError::Io(error))
            if error.kind() == std::io::ErrorKind::PermissionDenied
                && error
                    .to_string()
                    .contains("failed to write tarball chunk to temp file: disk full in test")
    ));
}

#[test]
fn flush_tarball_file_maps_io_failures() {
    struct FlushFailingWriter;

    impl std::io::Write for FlushFailingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "flush failed in test",
            ))
        }
    }

    let result = flush_tarball_file(&mut FlushFailingWriter);

    assert!(matches!(
        result,
        Err(LpmError::Io(error))
            if error.kind() == std::io::ErrorKind::BrokenPipe
                && error
                    .to_string()
                    .contains("failed to flush tarball temp file: flush failed in test")
    ));
}

#[tokio::test]
async fn download_to_file_accepts_within_limit() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());

    let body = vec![0u8; 512];

    Mock::given(method("GET"))
        .and(path("/tarball/small.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;

    let url = format!("{}/tarball/small.tgz", server.uri());
    let result = client.download_tarball_to_file_with_limit(&url, 1024).await;

    assert!(result.is_ok(), "tarball within limit should succeed");
    assert_eq!(result.unwrap().compressed_size, 512);
}

#[tokio::test]
async fn download_to_file_temp_file_cleaned_on_drop() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());

    Mock::given(method("GET"))
        .and(path("/tarball/cleanup.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"data".to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let url = format!("{}/tarball/cleanup.tgz", server.uri());
    let temp_path;
    {
        let downloaded = client.download_tarball_to_file(&url).await.unwrap();
        temp_path = downloaded.file.path().to_path_buf();
        assert!(temp_path.exists(), "temp file should exist during download");
    }
    // DownloadedTarball dropped — NamedTempFile auto-deletes
    assert!(
        !temp_path.exists(),
        "temp file should be cleaned up after drop"
    );
}

#[tokio::test]
async fn adaptive_download_keeps_small_tarballs_in_memory_and_spills_oversized_to_file() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);
    let routes = crate::route::RouteTable::from_mode_only(crate::route::RouteMode::Direct);

    let small_body = b"small-tarball-payload".to_vec();
    let large_body = vec![
        0xAB;
        (crate::client::tarball::effective_large_slot_in_memory_tarball_bytes()
            as usize)
            + 1024
    ];

    Mock::given(method("GET"))
        .and(path("/small.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(small_body.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/large.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(large_body.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let small = client
        .download_tarball_routed_managed_adaptive(
            &routes,
            "small-pkg",
            &format!("{}/small.tgz", server.uri()),
            ManagedInstallAccounting,
        )
        .await
        .expect("small adaptive download succeeds");
    match small {
        AdaptiveDownloadedTarball::InMemory(buffered) => {
            assert_eq!(buffered.bytes, small_body);
            assert!(buffered.sha512_sri.starts_with("sha512-"));
        }
        AdaptiveDownloadedTarball::File(_) => {
            panic!("small tarball should stay in memory under the adaptive budget");
        }
    }

    let large = client
        .download_tarball_routed_managed_adaptive(
            &routes,
            "large-pkg",
            &format!("{}/large.tgz", server.uri()),
            ManagedInstallAccounting,
        )
        .await
        .expect("large adaptive download succeeds");
    match large {
        AdaptiveDownloadedTarball::File(file) => {
            assert_eq!(file.compressed_size, large_body.len() as u64);
            assert_eq!(std::fs::read(file.file.path()).unwrap(), large_body);
        }
        AdaptiveDownloadedTarball::InMemory(_) => {
            panic!("oversized tarball must spill to a temporary file");
        }
    }
    server.verify().await;
}

#[tokio::test]
async fn download_to_file_hash_mismatch_detected_by_caller() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());

    Mock::given(method("GET"))
        .and(path("/tarball/tampered.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"real-content".to_vec()))
        .expect(1)
        .mount(&server)
        .await;

    let url = format!("{}/tarball/tampered.tgz", server.uri());
    let downloaded = client.download_tarball_to_file(&url).await.unwrap();

    // The download itself always succeeds — hash mismatch is detected by
    // the caller comparing downloaded.sri against expected integrity.
    let wrong_integrity = "sha512-AAAAAAAAAA==";
    assert_ne!(
        downloaded.sri, wrong_integrity,
        "hash should not match tampered expectation"
    );
}

#[tokio::test]
async fn download_to_file_rejects_http_non_localhost_without_insecure() {
    let client = RegistryClient::new();
    let result = client
        .download_tarball_to_file("http://evil.com/pkg.tgz")
        .await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("HTTPS"), "should mention HTTPS requirement");
    assert!(
        msg.contains("--insecure"),
        "error should hint at --insecure flag: {msg}"
    );
}

#[tokio::test]
async fn download_tarball_streaming_rejects_http_without_insecure() {
    let client = RegistryClient::new();
    let result = client
        .download_tarball_streaming("http://evil.com/pkg.tgz")
        .await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("HTTPS"), "should mention HTTPS requirement");
    assert!(
        msg.contains("--insecure"),
        "error should hint at --insecure flag: {msg}"
    );
}

#[tokio::test]
async fn download_to_file_rejects_localhost_prefix_attack_domain() {
    let client = RegistryClient::new();
    let result = client
        .download_tarball_to_file("http://localhost.evil.com/pkg.tgz")
        .await;
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("HTTPS"), "should mention HTTPS requirement");
}

#[tokio::test]
async fn download_tarball_with_auth_attaches_bearer() {
    // A custom-registry tarball download must carry the `.npmrc`
    // Authorization header. The auth-aware download method attaches the
    // Bearer token to the request.
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo/-/foo-1.0.0.tgz"))
        .and(header("Authorization", "Bearer SECRET-TOKEN"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"fake-tarball-bytes"))
        .expect(1)
        .mount(&server)
        .await;

    let (client, _tmp) = client_with_mock_server(&server.uri());
    let auth = bearer_for(&server.uri(), "SECRET-TOKEN");
    let url = format!("{}/foo/-/foo-1.0.0.tgz", server.uri());
    let downloaded = client
        .download_tarball_to_file_with_auth(&url, Some(&auth))
        .await
        .expect("auth-attached tarball download must succeed");
    assert_eq!(downloaded.compressed_size, 18); // "fake-tarball-bytes".len()
}

#[tokio::test]
async fn download_tarball_with_auth_strips_authorization_on_cross_origin_redirect() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let redirector = MockServer::start().await;
    let target = MockServer::start().await;
    let saw_authorization = Arc::new(AtomicBool::new(false));
    let body = b"redirected-tarball-body".to_vec();
    let target_url = format!("{}/target.tgz", target.uri());

    Mock::given(method("GET"))
        .and(path("/target.tgz"))
        .respond_with(AuthorizationRecorder {
            saw_authorization: Arc::clone(&saw_authorization),
            body: body.clone(),
        })
        .expect(1)
        .mount(&target)
        .await;

    Mock::given(method("GET"))
        .and(path("/foo/-/foo-1.0.0.tgz"))
        .and(header("Authorization", "Bearer SECRET-TOKEN"))
        .respond_with(ResponseTemplate::new(302).append_header("Location", target_url.as_str()))
        .expect(1)
        .mount(&redirector)
        .await;

    let (client, _tmp) = client_with_mock_server(&redirector.uri());
    let auth = bearer_for(&redirector.uri(), "SECRET-TOKEN");
    let url = format!("{}/foo/-/foo-1.0.0.tgz", redirector.uri());

    let downloaded = client
        .download_tarball_to_file_with_auth(&url, Some(&auth))
        .await
        .expect("redirected tarball download must succeed");

    assert_eq!(downloaded.compressed_size, body.len() as u64);
    assert!(
        !saw_authorization.load(Ordering::SeqCst),
        "Authorization must not follow a cross-origin tarball redirect"
    );
}

#[tokio::test]
async fn path_scoped_auth_is_stripped_from_a_same_origin_redirect_outside_its_prefix() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let saw_authorization = Arc::new(AtomicBool::new(false));
    let body = b"redirected-tarball-body".to_vec();

    Mock::given(method("GET"))
        .and(path("/outside/target.tgz"))
        .respond_with(AuthorizationRecorder {
            saw_authorization: Arc::clone(&saw_authorization),
            body: body.clone(),
        })
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/foo.tgz"))
        .and(header("Authorization", "Bearer PATH-TOKEN"))
        .respond_with(ResponseTemplate::new(302).append_header("Location", "/outside/target.tgz"))
        .expect(1)
        .mount(&server)
        .await;

    let origin = crate::npmrc::OriginKey::from_request_url(&format!("{}/_", server.uri()))
        .expect("mock server origin");
    let auth = crate::npmrc::RegistryAuth::Bearer {
        scope: crate::npmrc::AuthScope {
            origin,
            path_prefix: std::sync::Arc::from("/api/"),
        },
        token: secrecy::SecretString::from("PATH-TOKEN".to_string()),
    };
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let downloaded = client
        .download_tarball_to_file_with_auth(&format!("{}/api/foo.tgz", server.uri()), Some(&auth))
        .await
        .expect("same-origin redirect should complete without leaking scoped auth");

    assert_eq!(downloaded.compressed_size, body.len() as u64);
    assert!(
        !saw_authorization.load(Ordering::SeqCst),
        "path-scoped Authorization escaped its configured prefix"
    );
}

#[tokio::test]
async fn download_tarball_with_auth_anon_when_none() {
    // No npmrc auth for this URL → request goes anonymous (no
    // Authorization header). Importantly, the LPM session bearer
    // is NOT leaked — that's the bug the new method exists to
    // prevent.
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    // Reject any request that DOES carry Authorization.
    Mock::given(method("GET"))
        .and(path("/foo/-/foo-1.0.0.tgz"))
        .and(header_exists("Authorization"))
        .respond_with(ResponseTemplate::new(401))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/foo/-/foo-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x"))
        .mount(&server)
        .await;

    // Even if the client has a session bearer, the auth-aware path
    // must NOT attach it.
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let client = client.with_token("LPM-SESSION-BEARER");
    let url = format!("{}/foo/-/foo-1.0.0.tgz", server.uri());
    client
        .download_tarball_to_file_with_auth(&url, None)
        .await
        .expect("anonymous download must succeed");
}

#[tokio::test]
async fn routed_npm_tarball_download_does_not_attach_lpm_bearer() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    let saw_authorization = Arc::new(AtomicBool::new(false));

    Mock::given(method("GET"))
        .and(path("/foo/-/foo-1.0.0.tgz"))
        .respond_with(AuthorizationRecorder {
            saw_authorization: Arc::clone(&saw_authorization),
            body: b"fake-routed-tarball".to_vec(),
        })
        .expect(1)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_base_url("https://lpm.dev")
        .with_npm_registry_url(server.uri())
        .with_token("LPM-SESSION-BEARER");
    client.cache_dir = Some(tmp.path().to_path_buf());
    let route_table = crate::route::RouteTable::from_mode_only(crate::route::RouteMode::Direct);
    let url = format!("{}/foo/-/foo-1.0.0.tgz", server.uri());

    let downloaded = client
        .download_tarball_routed(&route_table, "foo", &url)
        .await
        .expect("routed npm tarball download should succeed anonymously");

    assert_eq!(downloaded.compressed_size, 19);
    assert!(
        !saw_authorization.load(Ordering::SeqCst),
        "routed npm tarballs must not receive the LPM session bearer"
    );
}

#[tokio::test]
async fn routed_npm_file_spool_refuses_unconfigured_tarball_origin_before_request() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let configured_registry = MockServer::start().await;
    let unconfigured_origin = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo/-/foo-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"poisoned-tarball"))
        .mount(&unconfigured_origin)
        .await;

    let client = RegistryClient::new()
        .with_base_url("https://lpm.dev")
        .with_npm_registry_url(configured_registry.uri());
    let route_table = crate::route::RouteTable::from_mode_only(crate::route::RouteMode::Direct);
    let poisoned_url = format!("{}/foo/-/foo-1.0.0.tgz", unconfigured_origin.uri());

    let error = client
        .download_tarball_routed(&route_table, "foo", &poisoned_url)
        .await
        .expect_err("an unconfigured tarball origin must be rejected");

    assert!(
        error
            .to_string()
            .contains("origin is not in the configured set")
    );
    assert!(
        unconfigured_origin
            .received_requests()
            .await
            .expect("received requests")
            .is_empty(),
        "origin validation must run before starting the request"
    );
}

#[test]
fn configured_origin_rejection_redacts_url_credentials_and_resource_details() {
    let client = RegistryClient::new()
        .with_base_url("https://lpm.dev")
        .with_npm_registry_url("https://registry.npmjs.org");
    let error = client
        .ensure_configured_tarball_origin(
            "https://user:secret@attacker.example/private/archive.tgz?token=query-secret",
        )
        .unwrap_err()
        .to_string();

    assert!(error.contains("https://attacker.example"));
    for secret in ["user", "secret", "private", "archive.tgz", "query-secret"] {
        assert!(!error.contains(secret), "error leaked {secret:?}: {error}");
    }
}

#[tokio::test]
async fn routed_npm_tarball_streaming_does_not_attach_lpm_bearer() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let server = MockServer::start().await;
    let saw_authorization = Arc::new(AtomicBool::new(false));

    Mock::given(method("GET"))
        .and(path("/foo/-/foo-1.0.0.tgz"))
        .respond_with(AuthorizationRecorder {
            saw_authorization: Arc::clone(&saw_authorization),
            body: b"fake-streamed-tarball".to_vec(),
        })
        .expect(1)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_base_url("https://lpm.dev")
        .with_npm_registry_url(server.uri())
        .with_token("LPM-SESSION-BEARER");
    client.cache_dir = Some(tmp.path().to_path_buf());
    let route_table = crate::route::RouteTable::from_mode_only(crate::route::RouteMode::Direct);
    let url = format!("{}/foo/-/foo-1.0.0.tgz", server.uri());

    let response = client
        .download_tarball_streaming_routed(&route_table, "foo", &url)
        .await
        .expect("routed npm streaming tarball download should succeed anonymously");
    let body = response.bytes().await.expect("stream body should read");

    assert_eq!(body.as_ref(), b"fake-streamed-tarball");
    assert!(
        !saw_authorization.load(Ordering::SeqCst),
        "routed npm streaming tarballs must not receive the LPM session bearer"
    );
}

#[tokio::test]
async fn routed_lpm_tarball_download_keeps_lpm_bearer() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/lpm-tarball.tgz"))
        .and(header("authorization", "Bearer LPM-SESSION-BEARER"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"fake-lpm-tarball"))
        .expect(1)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_npm_registry_url("https://registry.npmjs.org")
        .with_token("LPM-SESSION-BEARER");
    client.cache_dir = Some(tmp.path().to_path_buf());
    let route_table = crate::route::RouteTable::from_mode_only(crate::route::RouteMode::Direct);
    let url = format!("{}/lpm-tarball.tgz", server.uri());

    let downloaded = client
        .download_tarball_routed(&route_table, "@lpm.dev/acme.pkg", &url)
        .await
        .expect("routed LPM tarball download should carry the LPM bearer");

    assert_eq!(downloaded.compressed_size, 16);
}

#[tokio::test]
async fn routed_lpm_tarball_download_refuses_the_configured_npm_origin() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let lpm_server = MockServer::start().await;
    let npm_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/lpm-tarball.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"wrong-origin"))
        .mount(&npm_server)
        .await;

    let client = RegistryClient::new()
        .with_base_url(lpm_server.uri())
        .with_npm_registry_url(npm_server.uri())
        .with_token("LPM-SESSION-BEARER");
    let route_table = crate::route::RouteTable::from_mode_only(crate::route::RouteMode::Direct);
    let url = format!("{}/lpm-tarball.tgz", npm_server.uri());

    let error = client
        .download_tarball_routed(&route_table, "@lpm.dev/acme.pkg", &url)
        .await
        .expect_err("LPM tarballs must stay on the configured LPM origin");

    assert!(error.to_string().contains("configured LPM registry"));
    assert!(
        npm_server
            .received_requests()
            .await
            .expect("received requests")
            .is_empty(),
        "the origin gate must run before attaching the LPM bearer"
    );
}

#[tokio::test]
async fn managed_lpm_file_spool_download_sends_accounting_marker() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/lpm-tarball.tgz"))
        .and(header(
            MANAGED_INSTALL_ACCOUNTING_HEADER,
            MANAGED_INSTALL_ACCOUNTING_VERSION,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"managed-file-spool"))
        .expect(1)
        .mount(&server)
        .await;

    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("LPM-SESSION-BEARER");
    let route_table = crate::route::RouteTable::from_mode_only(crate::route::RouteMode::Direct);
    let url = format!("{}/lpm-tarball.tgz", server.uri());

    let downloaded = client
        .download_tarball_routed_managed(
            &route_table,
            "@lpm.dev/acme.pkg",
            &url,
            ManagedInstallAccounting,
        )
        .await
        .expect("managed file-spool download should succeed");

    assert_eq!(downloaded.compressed_size, 18);
}

#[tokio::test]
async fn managed_lpm_streaming_download_sends_accounting_marker() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/lpm-tarball.tgz"))
        .and(header(
            MANAGED_INSTALL_ACCOUNTING_HEADER,
            MANAGED_INSTALL_ACCOUNTING_VERSION,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"managed-stream"))
        .expect(1)
        .mount(&server)
        .await;

    let client = RegistryClient::new()
        .with_base_url(server.uri())
        .with_token("LPM-SESSION-BEARER");
    let route_table = crate::route::RouteTable::from_mode_only(crate::route::RouteMode::Direct);
    let url = format!("{}/lpm-tarball.tgz", server.uri());

    let response = client
        .download_tarball_streaming_routed_managed(
            &route_table,
            "@lpm.dev/acme.pkg",
            &url,
            ManagedInstallAccounting,
        )
        .await
        .expect("managed streaming download should succeed");

    assert_eq!(
        response.bytes().await.expect("read managed stream"),
        b"managed-stream".as_slice()
    );
}

#[tokio::test]
async fn managed_npm_download_sends_neither_accounting_marker_nor_lpm_bearer() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo/-/foo-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"managed-npm"))
        .expect(1)
        .mount(&server)
        .await;

    let client = RegistryClient::new()
        .with_base_url("https://lpm.dev")
        .with_npm_registry_url(server.uri())
        .with_token("LPM-SESSION-BEARER");
    let route_table = crate::route::RouteTable::from_mode_only(crate::route::RouteMode::Direct);
    let url = format!("{}/foo/-/foo-1.0.0.tgz", server.uri());

    client
        .download_tarball_routed_managed(&route_table, "foo", &url, ManagedInstallAccounting)
        .await
        .expect("managed install context must not alter npm request isolation");

    let requests = server.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].headers.get("authorization").is_none());
    assert!(
        requests[0]
            .headers
            .get(MANAGED_INSTALL_ACCOUNTING_HEADER)
            .is_none()
    );
}

#[tokio::test]
async fn managed_custom_registry_download_sends_custom_auth_but_no_lpm_marker_or_bearer() {
    use crate::npmrc::NpmrcConfig;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo/-/foo-1.0.0.tgz"))
        .and(header("authorization", "Bearer CUSTOM-TOKEN"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"managed-custom"))
        .expect(1)
        .mount(&server)
        .await;

    let registry_url = server.uri();
    let registry_authority = registry_url
        .strip_prefix("http://")
        .expect("wiremock server uses http");
    let npmrc = NpmrcConfig::parse(
        &format!(
            "registry={}/\n//{registry_authority}/:_authToken=CUSTOM-TOKEN\n",
            registry_url
        ),
        "test",
        &|_| None,
    );
    let route_table = crate::route::RouteTable::new(crate::route::RouteMode::Direct, npmrc)
        .expect("mock npmrc should be valid");
    let client = RegistryClient::new()
        .with_base_url("https://lpm.dev")
        .with_token("LPM-SESSION-BEARER");
    let url = format!("{}/foo/-/foo-1.0.0.tgz", server.uri());

    client
        .download_tarball_routed_managed(&route_table, "foo", &url, ManagedInstallAccounting)
        .await
        .expect("managed install context should preserve custom Registry auth");

    let requests = server.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0]
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok()),
        Some("Bearer CUSTOM-TOKEN")
    );
    assert!(
        requests[0]
            .headers
            .get(MANAGED_INSTALL_ACCOUNTING_HEADER)
            .is_none()
    );
}

#[tokio::test]
async fn download_tarball_with_auth_origin_mismatch_returns_error() {
    // S2 defense parity with `get_npm_metadata_from`: auth scoped
    // to origin A, request to origin B → hard-fail before the
    // network. The auth-mismatch must surface as Registry error,
    // not silently drop or leak.
    use wiremock::MockServer;

    let server = MockServer::start().await;
    let (client, _tmp) = client_with_mock_server(&server.uri());
    let auth = bearer_for("https://attacker.example", "STOLEN");
    let url = format!("{}/foo/-/foo-1.0.0.tgz", server.uri());

    let result = client
        .download_tarball_to_file_with_auth(&url, Some(&auth))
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
}

#[tokio::test]
async fn denied_tarball_after_auth_recovery_does_not_refresh_twice() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().unwrap();
    let _env = ScopedAuthEnv::file_backed(home.path());
    let server = MockServer::start().await;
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
    Mock::given(method("GET"))
        .and(path("/private.tgz"))
        .and(header("authorization", "Bearer stale-access"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST")).and(path("/api/cli/refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"token":"rotated-access","refreshToken":"rotated-refresh","expiresAt":"2099-01-01T00:00:00Z"}))).expect(1).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/private.tgz"))
        .and(header("authorization", "Bearer rotated-access"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        client
            .download_tarball(&format!("{}/private.tgz", server.uri()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn third_party_tarball_not_found_does_not_refresh_lpm_session() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let _lock = auth_env_lock().await;
    let home = tempfile::tempdir().unwrap();
    let _env = ScopedAuthEnv::file_backed(home.path());
    let registry = MockServer::start().await;
    let third_party = MockServer::start().await;
    lpm_auth::store_refresh_backed_session(
        &registry.uri(),
        "stored-lpm-access",
        "stored-lpm-refresh",
        "2099-01-01T00:00:00Z",
    )
    .await
    .unwrap();
    Mock::given(method("POST"))
        .and(path("/api/cli/refresh"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&registry)
        .await;
    Mock::given(method("GET"))
        .and(path("/package.tgz"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&third_party)
        .await;
    let client = RegistryClient::new()
        .with_base_url(registry.uri())
        .with_session(std::sync::Arc::new(lpm_auth::SessionManager::new(
            registry.uri(),
            None,
        )));
    assert!(matches!(
        client
            .download_tarball(&format!("{}/package.tgz", third_party.uri()))
            .await,
        Err(error) if error.is_not_found()
    ));
    let requests = third_party.received_requests().await.unwrap();
    assert!(!requests[0].headers.contains_key("authorization"));
}

#[test]
fn adaptive_in_memory_tarball_tiers_follow_host_memory_limit() {
    const GIB: u64 = 1024 * 1024 * 1024;
    assert_eq!(
        crate::client::tarball::effective_max_in_memory_tarball_bytes_for_memory_limit(Some(
            2 * GIB
        )),
        MAX_IN_MEMORY_TARBALL_BYTES
    );
    assert_eq!(
        crate::client::tarball::effective_max_in_memory_tarball_bytes_for_memory_limit(Some(
            4 * GIB
        )),
        8 * 1024 * 1024
    );
    assert_eq!(
        crate::client::tarball::effective_max_in_memory_tarball_bytes_for_memory_limit(None),
        8 * 1024 * 1024
    );
    assert_eq!(
        crate::client::tarball::effective_in_memory_tarball_budget_bytes_for_memory_limit(Some(
            2 * GIB
        )),
        16 * 1024 * 1024
    );
    assert_eq!(
        crate::client::tarball::effective_in_memory_tarball_budget_bytes_for_memory_limit(Some(
            4 * GIB
        )),
        16 * 1024 * 1024
    );
    assert_eq!(
        crate::client::tarball::effective_in_memory_tarball_budget_bytes_for_memory_limit(None),
        16 * 1024 * 1024
    );
}

#[tokio::test]
async fn replace_registry_host_rewrites_tarballs_with_prefix_and_reevaluates_auth() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let origin_a = MockServer::start().await;
    let mirror_b = MockServer::start().await;

    let origin_a_host = origin_a.uri().strip_prefix("http://").unwrap().to_string();
    let mirror_b_host = mirror_b.uri().strip_prefix("http://").unwrap().to_string();

    let npmrc = crate::npmrc::NpmrcConfig::parse(
        &format!(
            "registry={}/artifactory/api/npm/virtual/\n\
             replace-registry-host=always\n\
             //{origin_a_host}/:_authToken=TOKEN_A\n\
             //{mirror_b_host}/artifactory/api/npm/virtual/:_authToken=TOKEN_B\n",
            mirror_b.uri()
        ),
        "test",
        &|_| None,
    );
    assert!(npmrc.errors.is_empty(), "errors: {:?}", npmrc.errors);
    let route_table =
        crate::route::RouteTable::new(crate::route::RouteMode::Direct, npmrc).expect("route table");
    let client = RegistryClient::new();

    Mock::given(method("GET"))
        .and(path("/artifactory/api/npm/virtual/pkg/-/pkg-1.0.0.tgz"))
        .and(header("authorization", "Bearer TOKEN_B"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"tarball-bytes".to_vec()))
        .expect(2)
        .mount(&mirror_b)
        .await;
    Mock::given(method("GET"))
        .and(path("/pkg/-/pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"wrong-origin".to_vec()))
        .expect(0)
        .mount(&origin_a)
        .await;

    let source_url = format!("{}/pkg/-/pkg-1.0.0.tgz", origin_a.uri());
    let downloaded = client
        .download_tarball_routed(&route_table, "pkg", &source_url)
        .await
        .expect("file download should rewrite to mirror_b");
    assert_eq!(
        std::fs::read(downloaded.file.path()).unwrap(),
        b"tarball-bytes"
    );

    let streamed = client
        .download_tarball_streaming_routed(&route_table, "pkg", &source_url)
        .await
        .expect("streaming download should rewrite to mirror_b");
    assert_eq!(streamed.bytes().await.unwrap().as_ref(), b"tarball-bytes");

    // Signed external URLs must NOT be rewritten and must NOT receive mirror_b's token.
    Mock::given(method("GET"))
        .and(path("/signed/pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"signed-bytes".to_vec()))
        .expect(1)
        .mount(&origin_a)
        .await;
    let signed_url = format!(
        "{}/signed/pkg-1.0.0.tgz?X-Amz-Signature=abc",
        origin_a.uri()
    );
    let signed = client
        .download_tarball_routed(&route_table, "pkg", &signed_url)
        .await
        .expect("signed URL stays unrewritten");
    assert_eq!(std::fs::read(signed.file.path()).unwrap(), b"signed-bytes");
    let origin_reqs = origin_a.received_requests().await.unwrap();
    assert_eq!(origin_reqs.len(), 1);
    assert!(
        !origin_reqs[0].headers.contains_key("authorization"),
        "signed external URL must not receive mirror auth"
    );

    // Unsafe URLs must be rejected before rewriting.
    for unsafe_url in [
        format!("{}/pkg/../../admin/secret.tgz", origin_a.uri()),
        format!("http://user:s3cr3t-pw@{origin_a_host}/pkg/-/pkg-1.0.0.tgz"),
        "file:///etc/passwd".to_string(),
    ] {
        let err = client
            .download_tarball_routed(&route_table, "pkg", &unsafe_url)
            .await
            .expect_err("unsafe tarball URL must be rejected");
        assert!(
            !err.to_string().contains("s3cr3t-pw"),
            "error must not leak credentials: {err}"
        );
    }
}

#[tokio::test]
async fn replace_registry_host_never_leaks_origin_a_token_and_respects_npmjs_mode() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let origin_a = MockServer::start().await;
    let mirror_b = MockServer::start().await;
    let origin_a_host = origin_a.uri().strip_prefix("http://").unwrap().to_string();

    // Always mode: origin A has a token, mirror B has NO token.
    let npmrc = crate::npmrc::NpmrcConfig::parse(
        &format!(
            "registry={}/npm/\n\
             replace-registry-host=always\n\
             //{origin_a_host}/:_authToken=ORIGIN_A_SECRET\n",
            mirror_b.uri()
        ),
        "test",
        &|_| None,
    );
    let route_table =
        crate::route::RouteTable::new(crate::route::RouteMode::Direct, npmrc).unwrap();
    let client = RegistryClient::new();

    Mock::given(method("GET"))
        .and(path("/npm/pkg/-/pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".to_vec()))
        .expect(2)
        .mount(&mirror_b)
        .await;

    // Without prefix -> adds /npm prefix; with /npm prefix -> does not double-prefix.
    for src in [
        format!("{}/pkg/-/pkg-1.0.0.tgz", origin_a.uri()),
        format!("{}/npm/pkg/-/pkg-1.0.0.tgz", origin_a.uri()),
    ] {
        client
            .download_tarball_routed(&route_table, "pkg", &src)
            .await
            .expect("rewritten download succeeds");
    }
    let mirror_reqs = mirror_b.received_requests().await.unwrap();
    assert_eq!(mirror_reqs.len(), 2);
    for req in &mirror_reqs {
        assert!(
            !req.headers.contains_key("authorization"),
            "origin A token must NEVER be sent to mirror B"
        );
    }

    // Npmjs mode: only rewrites registry.npmjs.org, leaving non-npmjs origin_a untouched.
    let npmjs_npmrc = crate::npmrc::NpmrcConfig::parse(
        &format!(
            "registry={}/npm/\n\
             replace-registry-host=npmjs\n",
            mirror_b.uri()
        ),
        "test",
        &|_| None,
    );
    let npmjs_routes =
        crate::route::RouteTable::new(crate::route::RouteMode::Direct, npmjs_npmrc).unwrap();
    Mock::given(method("GET"))
        .and(path("/npm/other/-/other-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"from-mirror".to_vec()))
        .expect(1)
        .mount(&mirror_b)
        .await;
    Mock::given(method("GET"))
        .and(path("/third/-/third-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"from-origin-a".to_vec()))
        .expect(1)
        .mount(&origin_a)
        .await;

    let from_npmjs = client
        .download_tarball_routed(
            &npmjs_routes,
            "other",
            "https://registry.npmjs.org/other/-/other-1.0.0.tgz",
        )
        .await
        .expect("npmjs URL should rewrite in npmjs mode");
    assert_eq!(
        std::fs::read(from_npmjs.file.path()).unwrap(),
        b"from-mirror"
    );

    let from_other = client
        .download_tarball_routed(
            &npmjs_routes,
            "third",
            &format!("{}/third/-/third-1.0.0.tgz", origin_a.uri()),
        )
        .await
        .expect("non-npmjs URL should stay unrewritten in npmjs mode");
    assert_eq!(
        std::fs::read(from_other.file.path()).unwrap(),
        b"from-origin-a"
    );
}

#[tokio::test]
async fn replace_registry_host_blocks_backslash_traversal_upgrades_http_handles_prefix_collision_and_exact_host()
 {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mirror_b = MockServer::start().await;
    let origin_a = MockServer::start().await;
    let client = RegistryClient::new();

    // 1. WHATWG backslash traversal without any forward slash before authority must be rejected.
    let always_npmrc = crate::npmrc::NpmrcConfig::parse(
        &format!(
            "registry={}/npm/\nreplace-registry-host=always\n",
            mirror_b.uri()
        ),
        "test",
        &|_| None,
    );
    let always_routes =
        crate::route::RouteTable::new(crate::route::RouteMode::Direct, always_npmrc).unwrap();
    let backslash_err = client
        .download_tarball_routed(
            &always_routes,
            "pkg",
            r"https://origin.example\pkg\..\..\admin\secret.tgz",
        )
        .await
        .expect_err("WHATWG backslash traversal must be rejected");
    assert!(
        backslash_err.to_string().contains("unsafe path"),
        "expected unsafe path error, got: {backslash_err}"
    );

    // 2. Non-loopback http:// tarball is allowed to rewrite to the trusted mirror, AND
    //    a package named `npm` (`/npm/-/npm-1.0.0.tgz`) must not collide with prefix `/npm`!
    Mock::given(method("GET"))
        .and(path("/npm/npm/-/npm-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"npm-pkg".to_vec()))
        .expect(1)
        .mount(&mirror_b)
        .await;
    let downloaded = client
        .download_tarball_routed(
            &always_routes,
            "npm",
            "http://legacy.registry.example/npm/-/npm-1.0.0.tgz",
        )
        .await
        .expect("http tarball should rewrite to trusted mirror with preserved /npm prefix");
    assert_eq!(std::fs::read(downloaded.file.path()).unwrap(), b"npm-pkg");

    // 3. Exact hostname mode rewrites ONLY matching hostname.
    let origin_a_authority = origin_a.uri().strip_prefix("http://").unwrap().to_string();
    let host_npmrc = crate::npmrc::NpmrcConfig::parse(
        &format!(
            "registry={}/npm/\nreplace-registry-host={origin_a_authority}\n",
            mirror_b.uri()
        ),
        "test",
        &|_| None,
    );
    assert!(host_npmrc.errors.is_empty(), "{:?}", host_npmrc.errors);
    let host_routes =
        crate::route::RouteTable::new(crate::route::RouteMode::Direct, host_npmrc).unwrap();
    Mock::given(method("GET"))
        .and(path("/npm/only-match/-/only-match-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"matched-host".to_vec()))
        .expect(1)
        .mount(&mirror_b)
        .await;
    let matched = client
        .download_tarball_routed(
            &host_routes,
            "only-match",
            &format!("{}/only-match/-/only-match-1.0.0.tgz", origin_a.uri()),
        )
        .await
        .expect("matching hostname should rewrite");
    assert_eq!(std::fs::read(matched.file.path()).unwrap(), b"matched-host");

    // 4. Already-served GitLab group -> project download URL stays intact without double prefix.
    let gitlab_npmrc = crate::npmrc::NpmrcConfig::parse(
        &format!(
            "registry={}/api/v4/groups/123/-/packages/npm/\nreplace-registry-host=always\n",
            mirror_b.uri()
        ),
        "test",
        &|_| None,
    );
    let gitlab_routes =
        crate::route::RouteTable::new(crate::route::RouteMode::Direct, gitlab_npmrc).unwrap();
    Mock::given(method("GET"))
        .and(path(
            "/api/v4/projects/456/packages/npm/@corp/pkg/-/@corp/pkg-1.0.0.tgz",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"gitlab-ok".to_vec()))
        .expect(1)
        .mount(&mirror_b)
        .await;
    let gitlab_dl = client
        .download_tarball_routed(
            &gitlab_routes,
            "@corp/pkg",
            &format!(
                "{}/api/v4/projects/456/packages/npm/@corp/pkg/-/@corp/pkg-1.0.0.tgz",
                mirror_b.uri()
            ),
        )
        .await
        .expect("already-served GitLab project URL must stay intact");
    assert_eq!(std::fs::read(gitlab_dl.file.path()).unwrap(), b"gitlab-ok");
}
