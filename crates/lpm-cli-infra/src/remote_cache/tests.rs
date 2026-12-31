use super::*;
use std::io::Read as _;

fn test_digests() -> ArtifactDigests {
    ArtifactDigests {
        sha256_hex: hex::encode(Sha256::digest(b"artifact")),
        hmac_tag: None,
    }
}

#[test]
fn remote_io_runs_outside_the_runtime_and_on_its_threads() {
    assert_eq!(block_on_remote(async { Ok(7) }), Ok(7));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let on_block_on_thread = runtime.block_on(async {
        block_on_remote(async {
            tokio::task::yield_now().await;
            Ok(8)
        })
    });
    let on_worker = runtime.block_on(async {
        tokio::spawn(async { block_on_remote(async { Ok(9) }) })
            .await
            .unwrap()
    });
    let on_current_thread = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { block_on_remote(async { Ok(10) }) });

    assert_eq!(
        (on_block_on_thread, on_worker, on_current_thread),
        (Ok(8), Ok(9), Ok(10))
    );
}

#[test]
fn a_lookup_limit_pauses_uploads_too_but_an_upload_limit_pauses_only_uploads() {
    let lookups = RequestLimits::default();
    lookups.pause(LimitedRequest::Lookup, Duration::from_secs(60));
    assert!(lookups.lookups_paused() && lookups.uploads_paused());

    let uploads = RequestLimits::default();
    uploads.pause(LimitedRequest::Upload, Duration::from_secs(60));
    assert!(!uploads.lookups_paused() && uploads.uploads_paused());
}

#[test]
fn a_pause_ends_when_its_wait_does_and_a_shorter_one_never_cuts_it() {
    let limits = RequestLimits::default();
    limits.pause(LimitedRequest::Lookup, Duration::ZERO);
    assert!(!limits.lookups_paused());

    limits.pause(LimitedRequest::Lookup, Duration::from_secs(60));
    limits.pause(LimitedRequest::Lookup, Duration::ZERO);
    assert!(limits.lookups_paused());
}

#[test]
fn each_kind_of_limit_warns_once() {
    let limits = RequestLimits::default();

    assert!(limits.first_warning(LimitedRequest::Lookup));
    assert!(!limits.first_warning(LimitedRequest::Lookup));
    assert!(limits.first_warning(LimitedRequest::Upload));
    assert!(!limits.first_warning(LimitedRequest::Upload));
}

#[test]
fn clients_share_limits_per_cache_server_and_team() {
    let url = "https://limits-test.example/v8";
    let shared = RequestLimits::for_cache(url, Some("team-a"), UPLOAD_SLOTS);

    assert!(Arc::ptr_eq(
        &shared,
        &RequestLimits::for_cache(url, Some("team-a"), UPLOAD_SLOTS)
    ));
    assert!(!Arc::ptr_eq(
        &shared,
        &RequestLimits::for_cache(url, Some("team-b"), UPLOAD_SLOTS)
    ));
    assert!(!Arc::ptr_eq(
        &shared,
        &RequestLimits::for_cache(url, None, UPLOAD_SLOTS)
    ));
    assert!(!Arc::ptr_eq(
        &shared,
        &RequestLimits::for_cache("https://other.example/v8", Some("team-a"), UPLOAD_SLOTS)
    ));
}

const MIB: u64 = 1024 * 1024;

fn test_client(base_url: &str, max_artifact_bytes: u64) -> RemoteCacheClient {
    RemoteCacheClient {
        provider: RemoteCacheProvider::Lpm,
        base_url: base_url.to_owned(),
        auth: RemoteCacheAuth::Static("remote-token".into()),
        credential: "LPM_REMOTE_CACHE_TOKEN",
        team: None,
        team_by_id: false,
        signature_key: None,
        read_only: false,
        env_policy: lpm_runner::lpm_json::RemoteCacheEnvConfig::default(),
        max_artifact_bytes,
        idle_timeout: REMOTE_CACHE_IDLE_TIMEOUT,
        limits: Arc::new(RequestLimits::default()),
        github: None,
    }
}

/// A cache server that answers every lookup with 404 on kept-alive
/// connections, counting the connections it accepts.
fn counting_miss_server() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted = Arc::clone(&connections);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            accepted.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while matches!(stream.read(&mut byte), Ok(1)) {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        head.clear();
                        if stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n")
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            });
        }
    });
    (url, connections)
}

#[test]
fn remote_cache_lookups_reuse_one_connection() {
    let (url, connections) = counting_miss_server();
    let client = test_client(&format!("{url}/v8"), MIB);
    let project = tempfile::tempdir().unwrap();

    for key in ["a", "b", "c"] {
        let restored = client.restore(
            &key.repeat(64),
            project.path(),
            &[],
            |_| Applies::Yes,
            |_| Ok(true),
        );
        assert!(matches!(restored, Ok(None)), "lookup {key} was not a miss");
    }

    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[test]
fn uploads_only_artifacts_within_the_cache_servers_cap() {
    let client = test_client("http://127.0.0.1:9/v8", MIB);

    assert_eq!(client.check_upload_size(MIB), Ok(()));
    assert_eq!(
        client.check_upload_size(MIB + 1),
        Err("remote cache artifact exceeds the 1 MiB upload limit; skipping upload".into())
    );
}

/// A cache server that streams `bytes` of every artifact in chunks, with
/// no Content-Length, so only the streaming check can stop a large one.
fn chunked_artifact_server(bytes: u64) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
                head.push(byte[0]);
            }
            let chunk = vec![0u8; 64 * 1024];
            let mut sent = 0;
            let mut send = |data: &[u8]| stream.write_all(data).is_ok();
            if !send(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n")
            {
                continue;
            }
            while sent < bytes
                && send(format!("{:x}\r\n", chunk.len()).as_bytes())
                && send(&chunk)
                && send(b"\r\n")
            {
                sent += chunk.len() as u64;
            }
            send(b"0\r\n\r\n");
        }
    });
    url
}

#[tokio::test]
async fn treats_a_streamed_artifact_past_the_cache_servers_cap_as_a_miss() {
    let url = chunked_artifact_server(2 * MIB);
    let client = test_client(&format!("{url}/v8"), MIB);

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    match restored {
        Err(error) => assert_eq!(
            error,
            "remote cache artifact exceeds the 1 MiB limit; treating it as a miss"
        ),
        Ok(_) => panic!("an artifact past the cap was restored"),
    }
}

fn idle_after(client: RemoteCacheClient, idle: Duration) -> RemoteCacheClient {
    RemoteCacheClient {
        idle_timeout: idle,
        ..client
    }
}

fn read_request_head(stream: &mut std::net::TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
        head.push(byte[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

fn request_content_length(head: &str) -> usize {
    head.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .unwrap_or(0)
}

/// A cache server that reads each upload's body `piece` bytes at a time,
/// `pause` apart, then accepts it.
fn slow_reading_upload_server(piece: usize, pause: Duration) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let head = read_request_head(&mut stream);
            let mut left = request_content_length(&head);
            let mut buffer = vec![0u8; piece];
            while left > 0 {
                std::thread::sleep(pause);
                let mut read = 0;
                while read < piece.min(left) {
                    match stream.read(&mut buffer[read..piece.min(left)]) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => read += n,
                    }
                }
                left -= read;
            }
            let _ = stream.write_all(
                b"HTTP/1.1 202 Accepted\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"urls\":[]}",
            );
        }
    });
    url
}

/// A cache server that reads each request's head, then neither reads nor
/// answers anything more while the connection stays open.
fn silent_server() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            read_request_head(&mut stream);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(10));
                drop(stream);
            });
        }
    });
    url
}

/// A cache server that answers each lookup with an artifact of `chunks`
/// 64 KiB pieces of zeros, `pause` apart, going silent for good after
/// `stall_after` of them when given.
fn paced_artifact_server(chunks: usize, pause: Duration, stall_after: Option<usize>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let chunk = vec![0u8; 64 * 1024];
    let sha = hex::encode(Sha256::digest(chunk.repeat(chunks)));
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            read_request_head(&mut stream);
            let head = format!(
                "HTTP/1.1 200 OK\r\n{ARTIFACT_SHA_HEADER}: {sha}\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
            );
            if stream.write_all(head.as_bytes()).is_err() {
                continue;
            }
            for sent in 0..chunks {
                if stall_after == Some(sent) {
                    std::thread::sleep(Duration::from_secs(10));
                    break;
                }
                std::thread::sleep(pause);
                let piece = [format!("{:x}\r\n", chunk.len()).as_bytes(), &chunk, b"\r\n"].concat();
                if stream.write_all(&piece).is_err() {
                    break;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n");
        }
    });
    url
}

fn artifact_of(bytes: u64) -> File {
    let artifact = tempfile::tempfile().unwrap();
    artifact.set_len(bytes).unwrap();
    artifact
}

#[tokio::test]
async fn an_upload_slower_than_the_idle_timeout_overall_still_finishes() {
    // Ten times each pause, so a busy machine's scheduling can't stall it.
    let idle = Duration::from_millis(600);
    let url = slow_reading_upload_server(MIB as usize, Duration::from_millis(60));
    let client = idle_after(test_client(&format!("{url}/v8"), 64 * MIB), idle);
    let artifact = artifact_of(48 * MIB);
    let started = Instant::now();

    let uploaded = client
        .upload_artifact(&"a".repeat(64), &artifact, 48 * MIB, &test_digests(), 10)
        .await;

    assert_eq!(uploaded, Ok(()));
    assert!(started.elapsed() > 2 * idle, "{:?}", started.elapsed());
    assert!(!client.limits.uploads_refused());
}

#[tokio::test]
async fn an_upload_the_server_stops_reading_stops_uploads_after_the_idle_timeout() {
    let idle = Duration::from_millis(300);
    let client = idle_after(
        test_client(&format!("{}/v8", silent_server()), 128 * MIB),
        idle,
    );
    let artifact = artifact_of(64 * MIB);
    let started = Instant::now();

    let uploaded = client
        .upload_artifact(&"a".repeat(64), &artifact, 64 * MIB, &test_digests(), 10)
        .await;

    let message = uploaded.expect_err("a stalled upload is reported");
    assert!(
        message.starts_with("remote cache upload stalled: nothing moved for 1 second"),
        "{message}"
    );
    assert!(
        message.ends_with("skipping remote cache uploads for the rest of this run"),
        "{message}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(client.limits.uploads_refused() && !client.limits.lookups_refused());
}

#[tokio::test]
async fn a_download_slower_than_the_idle_timeout_overall_still_restores() {
    let idle = Duration::from_millis(500);
    let url = paced_artifact_server(40, Duration::from_millis(50), None);
    let client = idle_after(test_client(&format!("{url}/v8"), MIB * 4), idle);
    let started = Instant::now();

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    assert!(matches!(restored, Ok(Some(_))), "{:?}", restored.err());
    assert!(started.elapsed() > 2 * idle, "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_download_that_stops_arriving_is_a_miss_after_the_idle_timeout() {
    let idle = Duration::from_millis(300);
    let url = paced_artifact_server(20, Duration::ZERO, Some(2));
    let client = idle_after(test_client(&format!("{url}/v8"), MIB * 4), idle);
    let started = Instant::now();

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    assert_eq!(
        restored.err().as_deref(),
        Some("remote cache download stalled: nothing arrived for 1 second; treating it as a miss")
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(
        !client.limits.lookups_refused(),
        "one stalled artifact leaves the cache on"
    );

    // The first server still holds its stalled connection; the second
    // stall comes from another, under the same run's limits.
    let second = RemoteCacheClient {
        base_url: format!("{}/v8", paced_artifact_server(20, Duration::ZERO, Some(2))),
        ..client.clone()
    };
    let again = second.fetch_verified_artifact("b".repeat(64)).await;

    assert_eq!(
        again.err().as_deref(),
        Some(
            "remote cache download stalled: nothing arrived for 1 second; treating it as a miss; skipping remote cache lookups for the rest of this run"
        )
    );
    assert!(
        client.limits.lookups_refused(),
        "a second would make every later hit wait as long"
    );
}

#[tokio::test]
async fn a_lookup_the_server_never_answers_stops_the_cache_after_the_idle_timeout() {
    let idle = Duration::from_millis(300);
    let client = idle_after(test_client(&format!("{}/v8", silent_server()), MIB), idle);
    let started = Instant::now();

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    assert_eq!(
        restored.err().as_deref(),
        Some(
            "remote cache lookup failed: no answer for 1 second; skipping the remote cache for the rest of this run"
        )
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(client.limits.lookups_refused());
}

async fn upload_to(server: &wiremock::MockServer) -> (RemoteCacheClient, Result<(), String>) {
    let client = test_client(&format!("{}/v8", server.uri()), MIB);
    let mut artifact = tempfile::tempfile().unwrap();
    artifact.write_all(b"artifact").unwrap();
    let uploaded = client
        .upload_artifact(&"a".repeat(64), &artifact, 8, &test_digests(), 10)
        .await;
    (client, uploaded)
}

fn upload_refused(retry_after: &str) -> wiremock::ResponseTemplate {
    wiremock::ResponseTemplate::new(429)
        .insert_header("retry-after", retry_after)
        .set_body_json(serde_json::json!({
            "error": "Remote cache limit reached: 8 uploads at once",
        }))
}

#[tokio::test]
async fn an_upload_the_token_may_not_make_stops_uploads_for_the_run() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(
            wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": "Token does not have remote cache write permissions",
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (client, uploaded) = upload_to(&server).await;

    assert_eq!(uploaded, Ok(()));
    assert!(client.limits.uploads_refused());
    assert!(!client.limits.lookups_refused());
    assert!(!client.limits.uploads_paused());
    let client = client.clone();
    tokio::task::spawn_blocking(move || store_with(&client))
        .await
        .unwrap();
    server.verify().await;
}

fn closed_local_port() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{address}/v8")
}

#[tokio::test]
async fn an_unreachable_cache_server_stops_the_cache_for_the_run() {
    let client = test_client(&closed_local_port(), MIB);

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    let Err(message) = restored else {
        panic!("an unreachable lookup is reported");
    };
    assert!(
        message.starts_with("remote cache lookup failed"),
        "{message}"
    );
    assert!(
        message.ends_with("skipping the remote cache for the rest of this run"),
        "{message}"
    );
    assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
}

#[tokio::test]
async fn an_unreachable_upload_stops_uploads_but_leaves_lookups_on() {
    let client = test_client(&closed_local_port(), MIB);
    let mut artifact = tempfile::tempfile().unwrap();
    artifact.write_all(b"artifact").unwrap();

    let uploaded = client
        .upload_artifact(&"a".repeat(64), &artifact, 8, &test_digests(), 10)
        .await;

    let message = uploaded.expect_err("an unreachable upload is reported");
    assert!(
        message.ends_with("skipping remote cache uploads for the rest of this run"),
        "{message}"
    );
    assert!(client.limits.uploads_refused());
    assert!(!client.limits.lookups_refused());
}

#[tokio::test]
async fn a_token_the_cache_server_rejects_stops_the_cache_for_the_run() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    let Err(message) = restored else {
        panic!("a rejected token is reported");
    };
    assert!(
        message.starts_with("remote cache authorization failed"),
        "{message}"
    );
    assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
    let client = client.clone();
    tokio::task::spawn_blocking(move || {
        let project = tempfile::tempdir().unwrap();
        let restored = try_restore(
            &client,
            &"b".repeat(64),
            project.path(),
            &[],
            |_| Applies::Yes,
            |_| Ok(true),
        );
        assert!(restored.is_none());
    })
    .await
    .unwrap();
}

#[test]
fn each_distinct_remote_cache_warning_is_shown_once() {
    let first = format!("remote cache test warning {}", std::process::id());
    let second = format!("{first} (another)");
    let shown = |message: &str| {
        REMOTE_CACHE_WARNINGS_SHOWN
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(message)
    };

    warn_once(&first);
    warn_once(&first);
    warn_once(&second);

    assert!(shown(&first) && shown(&second));
}

#[tokio::test]
async fn a_lookup_the_token_may_not_make_stops_the_cache_for_the_run() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(
            wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": "Token does not have remote cache read permissions",
            })),
        )
        .expect(1)
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    assert!(matches!(restored, Ok(None)));
    assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
    let client = client.clone();
    tokio::task::spawn_blocking(move || {
        let project = tempfile::tempdir().unwrap();
        let restored = try_restore(
            &client,
            &"b".repeat(64),
            project.path(),
            &[],
            |_| Applies::Yes,
            |_| Ok(true),
        );
        assert!(restored.is_none());
        store_with(&client);
    })
    .await
    .unwrap();
    server.verify().await;
}

fn billing_lapsed() -> wiremock::ResponseTemplate {
    wiremock::ResponseTemplate::new(402).set_body_json(serde_json::json!({
        "error": "Organization billing requires attention.",
        "code": "ORG_BILLING_LAPSED",
        "status": "paused",
    }))
}

#[tokio::test]
async fn an_upload_the_token_may_not_make_leaves_lookups_on() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(wiremock::ResponseTemplate::new(403).set_body_json(
            serde_json::json!({ "error": "Token does not have remote cache write permissions" }),
        ))
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    let (client, _) = upload_to(&server).await;

    let restored = client.clone().fetch_verified_artifact("b".repeat(64)).await;

    assert!(matches!(restored, Ok(None)));
    server.verify().await;
}

#[tokio::test]
async fn a_lapsed_bill_on_a_lookup_stops_the_cache_for_the_run() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(billing_lapsed())
        .expect(1)
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    assert!(matches!(restored, Ok(None)));
    assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
    let client = client.clone();
    tokio::task::spawn_blocking(move || {
        let project = tempfile::tempdir().unwrap();
        assert!(
            try_restore(
                &client,
                &"b".repeat(64),
                project.path(),
                &[],
                |_| Applies::Yes,
                |_| Ok(true)
            )
            .is_none()
        );
        store_with(&client);
    })
    .await
    .unwrap();
    server.verify().await;
}

#[tokio::test]
async fn a_lapsed_bill_on_an_upload_stops_the_cache_for_the_run() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(billing_lapsed())
        .expect(1)
        .mount(&server)
        .await;

    let (client, uploaded) = upload_to(&server).await;

    assert_eq!(uploaded, Ok(()));
    assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
    server.verify().await;
}

#[tokio::test]
async fn an_upload_the_cache_has_no_room_for_leaves_uploads_on() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(
            wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": "Remote cache quota exceeded",
                "status": "over_limit",
                "code": "REMOTE_CACHE_QUOTA_EXCEEDED",
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (client, uploaded) = upload_to(&server).await;

    assert_eq!(
        uploaded,
        Err("remote cache quota was exceeded; free cache space or enable overage; continuing without it".to_string())
    );
    assert!(!client.limits.uploads_refused());
    server.verify().await;
}

#[tokio::test]
async fn an_upload_of_an_account_over_its_limit_stops_uploads_for_the_run() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(wiremock::ResponseTemplate::new(403).set_body_json(
            serde_json::json!({ "error": "Remote cache is not enabled", "status": "over_limit" }),
        ))
        .mount(&server)
        .await;

    let (client, uploaded) = upload_to(&server).await;

    assert_eq!(uploaded, Ok(()));
    assert!(client.limits.uploads_refused());
}

#[tokio::test]
async fn an_upload_waiting_to_go_again_is_dropped_once_the_run_stops_uploads() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(upload_refused("1"))
        .expect(1)
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);
    let limits = client.limits.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        limits.refuse_uploads();
    });
    let mut artifact = tempfile::tempfile().unwrap();
    artifact.write_all(b"artifact").unwrap();

    let uploaded = client
        .upload_artifact(&"a".repeat(64), &artifact, 8, &test_digests(), 10)
        .await;

    assert_eq!(uploaded, Ok(()));
    server.verify().await;
}

#[tokio::test]
async fn a_lookup_waiting_to_go_again_is_dropped_once_the_run_stops_lookups() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(upload_refused("1"))
        .expect(1)
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);
    let limits = client.limits.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        limits.refuse_lookups();
    });

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    assert!(matches!(restored, Ok(None)));
    server.verify().await;
}

#[test]
fn says_once_that_the_run_stops_each_kind_of_request() {
    let limits = RequestLimits::default();

    assert!(limits.refuse_uploads());
    assert!(!limits.refuse_uploads());
    assert!(limits.refuse_lookups());
    assert!(!limits.refuse_lookups());
    assert!(!limits.refuse_uploads());
}

#[tokio::test]
async fn an_upload_refused_for_another_reason_leaves_uploads_on() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(wiremock::ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let (client, uploaded) = upload_to(&server).await;

    assert!(uploaded.is_err());
    assert!(!client.limits.uploads_refused());
}

#[tokio::test]
async fn an_upload_refused_for_a_moment_goes_once_more_and_pauses_nothing() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(upload_refused("1"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "urls": [] })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (client, uploaded) = upload_to(&server).await;

    assert_eq!(uploaded, Ok(()));
    assert!(!client.limits.uploads_paused());
    server.verify().await;
}

#[tokio::test]
async fn an_upload_another_is_storing_is_left_to_it_quietly() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(wiremock::ResponseTemplate::new(409).set_body_json(
            serde_json::json!({ "error": "Remote cache artifact upload already in progress" }),
        ))
        .expect(1)
        .mount(&server)
        .await;

    let (client, uploaded) = upload_to(&server).await;

    assert_eq!(uploaded, Ok(()));
    assert!(!client.limits.uploads_paused());
    server.verify().await;
}

/// Vercel's cache refuses an upload whose `x-artifact-client-ci` reads
/// as a number (HTTP 400, "should be string").
struct RefusesNumericCiHeader;

impl wiremock::Respond for RefusesNumericCiHeader {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        let ci = request
            .headers
            .get(ARTIFACT_CLIENT_CI_HEADER)
            .and_then(|value| value.to_str().ok());
        if ci.is_some_and(|ci| ci.parse::<f64>().is_ok()) {
            return wiremock::ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": { "code": "bad_request", "message": "Invalid request: `x-artifact-client-ci` should be string." }
            }));
        }
        wiremock::ResponseTemplate::new(202).set_body_json(serde_json::json!({ "urls": [] }))
    }
}

#[test]
fn an_upload_names_the_ci_it_runs_in_and_leaves_the_header_out_elsewhere() {
    for (set, expected) in [
        (vec![], None),
        (vec![("CI", "true")], Some("CI")),
        (
            vec![("CI", "true"), ("GITHUB_ACTIONS", "true")],
            Some("GITHUB_ACTIONS"),
        ),
        (vec![("VERCEL", "1")], Some("VERCEL")),
    ] {
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update(
            [
                "CI",
                "GITHUB_ACTIONS",
                "GITLAB_CI",
                "BUILDKITE",
                "CIRCLECI",
                "VERCEL",
            ]
            .into_iter()
            .map(|name| {
                let value = set
                    .iter()
                    .find(|(set_name, _)| *set_name == name)
                    .map(|(_, value)| std::ffi::OsString::from(value));
                (name, value)
            }),
        );
        let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
        REMOTE_RUNTIME.block_on(
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .respond_with(RefusesNumericCiHeader)
                .mount(&server),
        );

        let (_, uploaded) = REMOTE_RUNTIME.block_on(upload_to(&server));

        assert_eq!(uploaded, Ok(()), "{set:?}");
        let requests = REMOTE_RUNTIME.block_on(server.received_requests()).unwrap();
        let sent = requests[0]
            .headers
            .get(ARTIFACT_CLIENT_CI_HEADER)
            .and_then(|value| value.to_str().ok());
        assert_eq!(sent, expected, "{set:?}");
    }
}

#[tokio::test]
async fn an_upload_declares_its_artifact_as_an_octet_stream() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .and(wiremock::matchers::header(
            "content-type",
            "application/octet-stream",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(202).set_body_json(serde_json::json!({ "urls": [] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    // Vercel's cache answers an upload without a Content-Type this way.
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(
            wiremock::ResponseTemplate::new(415).set_body_json(
                serde_json::json!({ "error": { "message": "Unsupported Media Type" } }),
            ),
        )
        .mount(&server)
        .await;

    let (client, uploaded) = upload_to(&server).await;

    assert_eq!(uploaded, Ok(()));
    assert!(!client.limits.uploads_refused());
    server.verify().await;
}

#[tokio::test]
async fn a_lookup_and_its_redirect_ask_for_the_artifact_as_stored() {
    let server = wiremock::MockServer::start().await;
    let artifact = b"gzip-compressed artifact bytes".to_vec();
    let sha = hex::encode(Sha256::digest(&artifact));
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(format!(
            "/v8/artifacts/{}",
            "a".repeat(64)
        )))
        .respond_with(
            wiremock::ResponseTemplate::new(302)
                .insert_header("location", "/download/a")
                .insert_header(ARTIFACT_SHA_HEADER, sha.as_str()),
        )
        .expect(1)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/download/a"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(artifact))
        .expect(1)
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    assert!(matches!(restored, Ok(Some(_))));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert_eq!(
            request
                .headers
                .get("accept-encoding")
                .and_then(|value| value.to_str().ok()),
            Some("identity"),
            "{}",
            request.url
        );
    }
}

#[tokio::test]
async fn uploads_pause_once_a_retry_is_refused_too_or_the_wait_is_a_spent_limit() {
    for (retry_after, attempts) in [("1", 2), ("6", 1), ("60", 1)] {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(upload_refused(retry_after))
            .expect(attempts)
            .mount(&server)
            .await;

        let (client, uploaded) = upload_to(&server).await;

        assert_eq!(uploaded, Ok(()));
        assert!(client.limits.uploads_paused(), "Retry-After {retry_after}");
        server.verify().await;
    }
}

#[tokio::test]
async fn an_upload_refused_for_five_seconds_still_goes_once_more() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(upload_refused("5"))
        .expect(2)
        .mount(&server)
        .await;

    let (client, uploaded) = upload_to(&server).await;

    assert_eq!(uploaded, Ok(()));
    assert!(client.limits.uploads_paused());
    server.verify().await;
}

#[tokio::test]
async fn an_upload_doesnt_go_again_once_uploads_or_lookups_were_paused_while_it_waited() {
    for paused in [LimitedRequest::Upload, LimitedRequest::Lookup] {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(upload_refused("1"))
            .expect(1)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);
        let mut artifact = tempfile::tempfile().unwrap();
        artifact.write_all(b"artifact").unwrap();
        let limits = client.limits.clone();
        let pause = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            limits.spend(paused, Duration::from_secs(60));
        });

        let uploaded = client
            .upload_artifact(&"a".repeat(64), &artifact, 8, &test_digests(), 10)
            .await;

        pause.await.unwrap();
        assert_eq!(uploaded, Ok(()));
        server.verify().await;
        // A minute's pause is a spent limit, whose warning covers the
        // dropped upload, so the busy notice stays unspent.
        assert!(client.limits.first_busy_notice(LimitedRequest::Upload));
    }
}

/// Publishes the local cache entry for `key` from `project`'s `dist`, as
/// a task's run does. The caller sets `LPM_HOME`.
fn publish_entry(project: &Path, key: &str, output: &str) -> lpm_task::cache::StoredCacheEntry {
    std::fs::create_dir_all(project.join("dist")).unwrap();
    std::fs::write(project.join("dist/out.txt"), output).unwrap();
    lpm_task::cache::store_cache(key, project, "build", &["dist/**".to_owned()], "", "", 1).unwrap()
}

fn published(stored: lpm_task::cache::StoredCacheEntry) -> lpm_task::cache::PublishedCacheEntry {
    match stored {
        lpm_task::cache::StoredCacheEntry::Published(published) => published,
        lpm_task::cache::StoredCacheEntry::KeptExisting
        | lpm_task::cache::StoredCacheEntry::Withdrawn
        | lpm_task::cache::StoredCacheEntry::SkippedUnowned(_) => {
            panic!("expected the store to publish the entry")
        }
    }
}

fn scoped_lpm_home(path: &Path) -> lpm_cli_test_support::test_env::ScopedEnv {
    lpm_cli_test_support::test_env::ScopedEnv::set([("LPM_HOME", path.as_os_str().to_owned())])
}

fn uploads_received(server: &wiremock::MockServer) -> usize {
    REMOTE_RUNTIME
        .block_on(server.received_requests())
        .unwrap()
        .iter()
        .filter(|request| request.method == wiremock::http::Method::PUT)
        .count()
}

fn store_with(client: &RemoteCacheClient) {
    let (lpm_home, project) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let _env = scoped_lpm_home(lpm_home.path());
    let entry = published(publish_entry(project.path(), "abc123", "output"));
    try_store(client, entry, "", "", 1, &HashMap::new(), &HashMap::new());
}

#[test]
fn an_upload_sends_the_cache_entry_its_run_published() {
    let (lpm_home, project) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let _env = scoped_lpm_home(lpm_home.path());
    let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
    REMOTE_RUNTIME.block_on(
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&server),
    );
    let client = test_client(&format!("{}/v8", server.uri()), MIB);
    let key = "d".repeat(64);
    let entry = published(publish_entry(project.path(), &key, "this run's output"));

    try_store(&client, entry, "", "", 1, &HashMap::new(), &HashMap::new());
    REMOTE_RUNTIME.block_on(finish_background_work(true));

    assert_eq!(uploads_received(&server), 1);
}

#[test]
fn an_upload_skips_a_cache_entry_another_run_published() {
    let (lpm_home, project) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let _env = scoped_lpm_home(lpm_home.path());
    let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
    let client = test_client(&format!("{}/v8", server.uri()), MIB);
    let key = "c".repeat(64);
    let entry = published(publish_entry(project.path(), &key, "this run's output"));
    // Another run publishes under the key once this run's entry is gone,
    // and a run after that keeps its entry.
    let entries = LpmRoot::from_env().unwrap().cache_tasks();
    std::fs::rename(entries.join(&key), entries.join(format!("{key}-moved"))).unwrap();
    let refused = "written by a run whose upload was refused";
    published(publish_entry(project.path(), &key, refused));
    assert!(matches!(
        publish_entry(project.path(), &key, "a later run's output"),
        lpm_task::cache::StoredCacheEntry::KeptExisting
    ));

    try_store(&client, entry, "", "", 1, &HashMap::new(), &HashMap::new());
    REMOTE_RUNTIME.block_on(finish_background_work(true));

    assert_eq!(
        uploads_received(&server),
        0,
        "uploaded an entry another run published"
    );
}

#[test]
fn an_upload_skipped_while_a_lookup_waits_on_a_busy_server_gets_the_busy_notice() {
    let client = test_client("http://127.0.0.1:9/v8", MIB);
    client
        .limits
        .pause(LimitedRequest::Lookup, Duration::from_secs(3));

    store_with(&client);

    assert!(!client.limits.first_busy_notice(LimitedRequest::Upload));
}

#[test]
fn an_upload_skipped_for_a_spent_lookup_limit_has_that_limit_s_warning_instead() {
    let client = test_client("http://127.0.0.1:9/v8", MIB);
    client
        .limits
        .spend(LimitedRequest::Lookup, Duration::from_secs(60));

    store_with(&client);

    assert!(client.limits.first_busy_notice(LimitedRequest::Upload));
}

#[test]
fn a_read_only_client_skips_uploads_without_a_notice() {
    let mut client = test_client("http://127.0.0.1:9/v8", MIB);
    client.read_only = true;
    client
        .limits
        .pause(LimitedRequest::Upload, Duration::from_secs(3));

    store_with(&client);

    assert!(client.limits.first_busy_notice(LimitedRequest::Upload));
}

#[test]
fn a_lookup_skipped_while_the_server_is_busy_gets_the_busy_notice() {
    let client = test_client("http://127.0.0.1:9/v8", MIB);
    client
        .limits
        .pause(LimitedRequest::Lookup, Duration::from_secs(3));
    let project = tempfile::tempdir().unwrap();

    let hit = try_restore(
        &client,
        "abc123",
        project.path(),
        &[],
        |_| Applies::Yes,
        |_| Ok(true),
    );

    assert!(hit.is_none());
    assert!(!client.limits.first_busy_notice(LimitedRequest::Lookup));
}

#[test]
fn a_key_s_retry_jitter_holds_for_the_whole_run() {
    let wait = Duration::from_secs(2);
    for index in 0..32 {
        let key = format!("{index:064x}");
        let jitter = retry_jitter(&key, wait);
        assert_eq!(retry_jitter(&key, wait), jitter);
        assert!(jitter < wait / 2, "{jitter:?}");
    }
}

#[test]
fn the_busy_notice_names_what_it_skips_in_lpm_s_own_words() {
    assert_eq!(
        busy_notice(LimitedRequest::Lookup),
        "remote cache is busy; skipping some lookups for a moment"
    );
    assert_eq!(
        busy_notice(LimitedRequest::Upload),
        "remote cache is busy; skipping some uploads for a moment"
    );
}

#[test]
fn a_short_refusal_during_a_spent_limit_leaves_the_busy_notice_unspent() {
    let client = test_client("http://127.0.0.1:9/v8", MIB);
    client
        .limits
        .spend(LimitedRequest::Lookup, Duration::from_secs(60));

    client.limit_reached(
        LimitedRequest::Upload,
        LimitReached {
            message: "Remote cache limit reached: 8 uploads at once".into(),
            wait: Duration::from_secs(1),
        },
    );

    assert!(client.limits.first_busy_notice(LimitedRequest::Upload));
}

fn lookup_refused(retry_after: &str) -> wiremock::ResponseTemplate {
    wiremock::ResponseTemplate::new(429)
        .insert_header("retry-after", retry_after)
        .set_body_json(serde_json::json!({
            "error": "Remote cache limit reached: 32 uploads and downloads at once",
        }))
}

async fn look_up_at(client: &RemoteCacheClient) {
    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;
    assert!(matches!(restored, Ok(None)));
}

#[tokio::test]
async fn a_lookup_refused_for_a_moment_goes_once_more_and_pauses_nothing() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(lookup_refused("1"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);
    let limits = client.limits.clone();
    let during = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        limits.lookups_paused() || limits.uploads_paused()
    });

    look_up_at(&client).await;

    assert!(!during.await.unwrap(), "nothing pauses while it waits");
    assert!(!client.limits.lookups_paused());
    server.verify().await;
}

#[tokio::test]
async fn a_lookup_pauses_lookups_once_its_retry_is_refused_too() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(lookup_refused("1"))
        .expect(2)
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);

    look_up_at(&client).await;

    assert!(client.limits.lookups_paused());
    assert!(!client.limits.first_busy_notice(LimitedRequest::Lookup));
    server.verify().await;
}

#[tokio::test]
async fn a_lookup_doesnt_go_again_once_lookups_were_paused_while_it_waited() {
    // A spent limit's warning covers the skipped lookup; a busy server's
    // pause gets the busy notice.
    for (spent, noted) in [(true, false), (false, true)] {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(lookup_refused("1"))
            .expect(1)
            .mount(&server)
            .await;
        let client = test_client(&format!("{}/v8", server.uri()), MIB);
        let limits = client.limits.clone();
        let pause = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if spent {
                limits.spend(LimitedRequest::Lookup, Duration::from_secs(60));
            } else {
                limits.pause(LimitedRequest::Lookup, Duration::from_secs(3));
            }
        });

        look_up_at(&client).await;

        pause.await.unwrap();
        server.verify().await;
        assert_eq!(
            !client.limits.first_busy_notice(LimitedRequest::Lookup),
            noted,
            "spent limit: {spent}"
        );
    }
}

#[tokio::test]
async fn a_lookup_refused_for_five_seconds_still_goes_once_more() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(lookup_refused("5"))
        .expect(2)
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);

    look_up_at(&client).await;

    assert!(client.limits.lookups_paused());
    assert!(!client.limits.paused_by_a_limit(LimitedRequest::Lookup));
    server.verify().await;
}

#[tokio::test]
async fn a_lookup_goes_again_after_the_wait_and_its_share_of_the_spread() {
    let wait = Duration::from_secs(1);
    let key = (0u32..)
        .map(|index| format!("{index:064x}"))
        .find(|key| retry_jitter(key, wait) >= Duration::from_millis(300))
        .unwrap();
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(lookup_refused("1"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);

    let started = Instant::now();
    let restored = client.clone().fetch_verified_artifact(key.clone()).await;

    assert!(matches!(restored, Ok(None)));
    assert!(started.elapsed() >= wait + retry_jitter(&key, wait));
}

#[test]
fn a_spent_limit_is_told_from_a_busy_server_however_little_of_it_is_left() {
    let limits = RequestLimits::default();
    limits.spend(LimitedRequest::Lookup, Duration::from_millis(5_500));
    std::thread::sleep(Duration::from_millis(600));
    assert!(limits.paused_by_a_limit(LimitedRequest::Lookup));
    assert!(limits.paused_by_a_limit(LimitedRequest::Upload));

    let busy = RequestLimits::default();
    busy.pause(LimitedRequest::Lookup, Duration::from_secs(60));
    assert!(busy.lookups_paused());
    assert!(!busy.paused_by_a_limit(LimitedRequest::Lookup));

    let uploads = RequestLimits::default();
    uploads.spend(LimitedRequest::Upload, Duration::from_secs(60));
    assert!(!uploads.paused_by_a_limit(LimitedRequest::Lookup));
}

#[tokio::test]
async fn an_upload_goes_again_after_the_wait_and_its_share_of_the_spread() {
    let wait = Duration::from_secs(1);
    let key = (0u32..)
        .map(|index| format!("{index:064x}"))
        .find(|key| retry_jitter(key, wait) >= Duration::from_millis(300))
        .unwrap();
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(upload_refused("1"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "urls": [] })),
        )
        .mount(&server)
        .await;
    let client = test_client(&format!("{}/v8", server.uri()), MIB);
    let mut artifact = tempfile::tempfile().unwrap();
    artifact.write_all(b"artifact").unwrap();

    let started = Instant::now();
    let uploaded = client
        .upload_artifact(&key, &artifact, 8, &test_digests(), 10)
        .await;

    assert_eq!(uploaded, Ok(()));
    assert!(started.elapsed() >= wait + retry_jitter(&key, wait));
}

#[test]
fn retries_spread_over_up_to_half_the_wait_again() {
    let wait = Duration::from_secs(1);
    let spreads: std::collections::BTreeSet<_> = (0..50)
        .map(|index| retry_jitter(&format!("{index:064x}"), wait))
        .collect();

    assert!(spreads.iter().all(|spread| *spread <= wait / 2));
    assert!(spreads.len() > 10, "{spreads:?}");
}

#[test]
fn a_pause_of_up_to_five_seconds_gets_its_own_notice_and_leaves_the_warning_for_a_longer_limit() {
    let limit = |seconds| LimitReached {
        message: "Remote cache limit reached: 8 uploads at once".into(),
        wait: Duration::from_secs(seconds),
    };
    for request in [LimitedRequest::Upload, LimitedRequest::Lookup] {
        let client = test_client("http://127.0.0.1:9/v8", MIB);

        client.limit_reached(request, limit(5));
        assert!(client.limits.paused(request));
        assert!(!client.limits.paused_by_a_limit(request));
        assert!(!client.limits.first_busy_notice(request));
        assert!(client.limits.first_warning(request));

        let client = test_client("http://127.0.0.1:9/v8", MIB);
        client.limit_reached(request, limit(6));
        assert!(client.limits.paused_by_a_limit(request));
        assert!(!client.limits.first_warning(request));
        assert!(client.limits.first_busy_notice(request));
    }
}

const PROVIDER_VARIABLES: [&str; 18] = [
    "LPM_REMOTE_CACHE",
    "LPM_REMOTE_CACHE_PROVIDER",
    "LPM_REMOTE_CACHE_URL",
    "LPM_REMOTE_CACHE_TOKEN",
    "LPM_REMOTE_CACHE_TEAM",
    "LPM_REMOTE_CACHE_SIGNATURE_KEY",
    "LPM_VERCEL_API_URL",
    "TURBO_TOKEN",
    "TURBO_TEAM",
    "TURBO_TEAMID",
    "VERCEL_ARTIFACTS_TOKEN",
    "VERCEL_ARTIFACTS_OWNER",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_RESULTS_URL",
    "ACTIONS_CACHE_MODE",
    "GITHUB_SERVER_URL",
    "GITHUB_EVENT_NAME",
    "GITHUB_REPOSITORY",
];

/// Every variable the providers read cleared, then `set`, with logins
/// stored in a home of their own.
struct ProviderEnv {
    _env: lpm_cli_test_support::test_env::ScopedEnv,
    _home: tempfile::TempDir,
}

fn provider_env(set: &[(&'static str, &str)]) -> ProviderEnv {
    let home = tempfile::tempdir().unwrap();
    let isolated = [
        ("LPM_HOME", Some(home.path().as_os_str().to_owned())),
        ("LPM_FORCE_FILE_AUTH", Some("1".into())),
    ];
    let env = lpm_cli_test_support::test_env::ScopedEnv::update(
        PROVIDER_VARIABLES
            .iter()
            .map(|name| {
                let value = set
                    .iter()
                    .find(|(set_name, _)| set_name == name)
                    .map(|(_, value)| std::ffi::OsString::from(value));
                (*name, value)
            })
            .chain(isolated),
    );
    ProviderEnv {
        _env: env,
        _home: home,
    }
}

fn store_vercel_login(login: &crate::vercel::StoredLogin) {
    crate::vercel::store_login(login).unwrap();
}

fn vercel_account(team: Option<(&str, &str)>) -> crate::vercel::Account {
    crate::vercel::Account {
        username: "ada".into(),
        team: team.map(|(id, slug)| crate::vercel::Team {
            id: id.into(),
            slug: slug.into(),
        }),
    }
}

#[test]
fn a_stored_vercel_login_comes_after_the_environment_and_names_its_own_team() {
    let _env = provider_env(&[]);
    store_vercel_login(&crate::vercel::StoredLogin::Token {
        token: "vcp_stored".into(),
        account: vercel_account(Some(("team_scoped", "acme"))),
    });

    let client = resolve_client(Some(&vercel_config(None)), None)
        .unwrap()
        .unwrap();
    assert_eq!(bearer_of(&client), "vcp_stored");
    assert_eq!(client.credential, STORED_VERCEL_LOGIN);
    assert_eq!(client.team.as_deref(), Some("team_scoped"));
    assert_eq!(client.base_url, "https://api.vercel.com/v8");

    let configured = resolve_client(Some(&vercel_config(Some("other"))), None)
        .unwrap()
        .unwrap();
    assert_eq!(configured.team.as_deref(), Some("other"));

    drop(_env);
    let _env = provider_env(&[("TURBO_TOKEN", "turbo")]);
    store_vercel_login(&crate::vercel::StoredLogin::Token {
        token: "vcp_stored".into(),
        account: vercel_account(None),
    });
    let client = resolve_client(Some(&vercel_config(None)), None)
        .unwrap()
        .unwrap();
    assert_eq!(bearer_of(&client), "turbo");
}

#[test]
fn a_stored_vercel_login_is_never_sent_to_an_overriding_api() {
    let _env = provider_env(&[("LPM_VERCEL_API_URL", "https://vercel.example")]);
    store_vercel_login(&crate::vercel::StoredLogin::Token {
        token: "vcp_stored".into(),
        account: vercel_account(None),
    });

    let error = resolve_client(Some(&vercel_config(None)), None)
        .err()
        .unwrap();

    assert_eq!(
        error,
        "LPM_VERCEL_API_URL points away from Vercel's API, and LPM sends the Vercel login it stores only to Vercel; set TURBO_TOKEN for that endpoint"
    );
}

#[test]
fn a_stored_browser_login_sends_its_fresh_access_token() {
    let _env = provider_env(&[]);
    let fresh_until = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    store_vercel_login(&crate::vercel::StoredLogin::Oauth {
        access_token: "vca_access".into(),
        expires_at: fresh_until,
        refresh_token: "vcr_refresh".into(),
        client_id: "cl_test".into(),
        account: vercel_account(None),
    });

    let client = resolve_client(Some(&vercel_config(Some("acme"))), None)
        .unwrap()
        .unwrap();

    assert!(matches!(
        client.auth,
        RemoteCacheAuth::VercelBrowserLogin(_)
    ));
    assert_eq!(
        REMOTE_RUNTIME.block_on(client.auth.bearer()).as_deref(),
        Ok("vca_access")
    );
}

fn vercel_config(team: Option<&str>) -> lpm_runner::lpm_json::LpmJsonConfig {
    lpm_runner::lpm_json::LpmJsonConfig {
        remote_cache: Some(lpm_runner::lpm_json::RemoteCacheConfig {
            enabled: true,
            provider: RemoteCacheProvider::Vercel,
            team: team.map(ToOwned::to_owned),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn bearer_of(client: &RemoteCacheClient) -> &str {
    match &client.auth {
        RemoteCacheAuth::Static(token) => token,
        RemoteCacheAuth::Session(_) | RemoteCacheAuth::VercelBrowserLogin(_) => {
            panic!("not a token")
        }
    }
}

#[test]
fn the_vercel_provider_sends_turbo_token_only_to_vercel_naming_its_team() {
    let _env = provider_env(&[
        ("TURBO_TOKEN", " vercel-token\n"),
        ("TURBO_TEAM", "acme"),
        ("LPM_REMOTE_CACHE_TOKEN", "lpm-token"),
        ("LPM_REMOTE_CACHE_URL", "https://cache.example"),
    ]);

    let client = resolve_client(Some(&vercel_config(None)), None)
        .unwrap()
        .unwrap();

    assert_eq!(client.provider, RemoteCacheProvider::Vercel);
    assert_eq!(client.base_url, "https://api.vercel.com/v8");
    assert_eq!(bearer_of(&client), "vercel-token");
    assert_eq!(client.credential, "TURBO_TOKEN");
    assert_eq!(client.max_artifact_bytes, 100 * MIB);
    assert_eq!(
        client.artifact_url(&"a".repeat(64)).unwrap().as_str(),
        format!(
            "https://api.vercel.com/v8/artifacts/{}?slug=acme",
            "a".repeat(64)
        )
    );
}

#[test]
fn a_vercel_team_id_is_sent_as_team_id_and_a_slug_as_slug() {
    let mut client = test_client("https://api.vercel.com/v8", MIB);
    client.provider = RemoteCacheProvider::Vercel;
    client.team = Some("team_tw7zZQRJeq2PTJ5bkMUXUDQX".into());
    assert_eq!(
        client.status_url().unwrap().query(),
        Some("teamId=team_tw7zZQRJeq2PTJ5bkMUXUDQX")
    );
    client.team = Some("acme".into());
    assert_eq!(client.status_url().unwrap().query(), Some("slug=acme"));
    client.team = None;
    assert_eq!(client.status_url().unwrap().query(), None);

    // The LPM.dev Registry takes either as a slug.
    let mut lpm = test_client("https://lpm.dev/v8", MIB);
    lpm.team = Some("team_acme".into());
    assert_eq!(lpm.status_url().unwrap().query(), Some("slug=team_acme"));
}

#[test]
fn a_team_named_by_an_id_variable_is_sent_as_team_id_whatever_its_form() {
    for (set, query) in [
        (
            [("TURBO_TOKEN", "turbo"), ("TURBO_TEAMID", "legacyOwner1")],
            "teamId=legacyOwner1",
        ),
        (
            [
                ("VERCEL_ARTIFACTS_TOKEN", "artifacts"),
                ("VERCEL_ARTIFACTS_OWNER", "legacyOwner1"),
            ],
            "teamId=legacyOwner1",
        ),
        (
            [("TURBO_TOKEN", "turbo"), ("TURBO_TEAM", "legacyOwner1")],
            "slug=legacyOwner1",
        ),
    ] {
        let _env = provider_env(&set);
        let client = resolve_client(Some(&vercel_config(None)), None)
            .unwrap()
            .unwrap();
        assert_eq!(client.status_url().unwrap().query(), Some(query), "{set:?}");
    }
}

#[test]
fn each_vercel_token_names_the_team_it_comes_with() {
    let team_of = |set: &[(&'static str, &str)], config_team: Option<&str>| {
        let _env = provider_env(set);
        let client = resolve_client(Some(&vercel_config(config_team)), None)
            .unwrap()
            .unwrap();
        (
            bearer_of(&client).to_owned(),
            client.credential,
            client.team,
        )
    };

    assert_eq!(
        team_of(
            &[
                ("TURBO_TOKEN", "turbo"),
                ("TURBO_TEAM", "slug"),
                ("TURBO_TEAMID", "team_id"),
                ("VERCEL_ARTIFACTS_TOKEN", "artifacts"),
                ("VERCEL_ARTIFACTS_OWNER", "team_owner"),
            ],
            Some("configured"),
        ),
        ("turbo".into(), "TURBO_TOKEN", Some("team_id".into()))
    );
    assert_eq!(
        team_of(
            &[
                ("TURBO_TOKEN", "turbo"),
                ("VERCEL_ARTIFACTS_OWNER", "team_owner"),
            ],
            Some("configured"),
        ),
        ("turbo".into(), "TURBO_TOKEN", Some("configured".into())),
        "the Vercel build's owner names only its own token's team"
    );
    assert_eq!(
        team_of(
            &[
                ("VERCEL_ARTIFACTS_TOKEN", "artifacts"),
                ("VERCEL_ARTIFACTS_OWNER", "team_owner"),
            ],
            Some("configured"),
        ),
        (
            "artifacts".into(),
            "VERCEL_ARTIFACTS_TOKEN",
            Some("team_owner".into())
        )
    );
    assert_eq!(
        team_of(
            &[
                ("TURBO_TOKEN", "turbo"),
                ("TURBO_TEAM", "slug"),
                ("LPM_REMOTE_CACHE_TEAM", "override"),
            ],
            None,
        ),
        ("turbo".into(), "TURBO_TOKEN", Some("override".into()))
    );
    assert_eq!(
        team_of(&[("TURBO_TOKEN", "turbo")], None),
        ("turbo".into(), "TURBO_TOKEN", None)
    );
}

#[test]
fn the_vercel_provider_never_sends_lpm_credentials() {
    let _env = provider_env(&[("LPM_REMOTE_CACHE_TOKEN", "lpm-token")]);

    let error = resolve_client(Some(&vercel_config(Some("acme"))), None)
        .err()
        .expect("an LPM token is not a Vercel token");

    assert_eq!(
        error,
        "remote cache provider is vercel but no Vercel token is set; run `lpm login --vercel`, or set TURBO_TOKEN and TURBO_TEAM"
    );
}

#[test]
fn turbo_variables_never_move_a_cache_on_the_lpm_provider() {
    let _env = provider_env(&[
        ("TURBO_TOKEN", "turbo"),
        ("TURBO_TEAM", "acme"),
        ("LPM_REMOTE_CACHE_TOKEN", "lpm-token"),
        ("LPM_REMOTE_CACHE_URL", "https://cache.example"),
        ("LPM_REMOTE_CACHE_SIGNATURE_KEY", "key"),
    ]);
    let config = lpm_runner::lpm_json::LpmJsonConfig {
        remote_cache: Some(lpm_runner::lpm_json::RemoteCacheConfig {
            enabled: true,
            ..Default::default()
        }),
        ..Default::default()
    };

    let client = resolve_client(Some(&config), None).unwrap().unwrap();

    assert_eq!(client.provider, RemoteCacheProvider::Lpm);
    assert_eq!(client.base_url, "https://cache.example/v8");
    assert_eq!(bearer_of(&client), "lpm-token");
    assert_eq!(client.team, None);
}

#[test]
fn the_vercel_provider_takes_no_cache_url_and_needs_no_signature_key() {
    let _env = provider_env(&[("TURBO_TOKEN", "turbo")]);
    let mut config = vercel_config(None);
    assert!(resolve_client(Some(&config), None).unwrap().is_some());

    config.remote_cache.as_mut().unwrap().url = Some("https://cache.example".into());
    let error = resolve_client(Some(&config), None).err().unwrap();
    assert!(
        error.starts_with("remoteCache.url doesn't apply to the vercel provider"),
        "{error}"
    );

    config.remote_cache.as_mut().unwrap().url = None;
    config.remote_cache.as_mut().unwrap().signature = true;
    let error = resolve_client(Some(&config), None).err().unwrap();
    assert_eq!(
        error,
        "remoteCache.signature is true but LPM_REMOTE_CACHE_SIGNATURE_KEY is not set"
    );
}

#[test]
fn a_github_status_shows_the_checkout_s_read_only_setting_but_records_only_the_token_s_limit() {
    let _env = provider_env(&[
        ("LPM_REMOTE_CACHE_PROVIDER", "github"),
        ("ACTIONS_RUNTIME_TOKEN", "runtime-token"),
        (
            "ACTIONS_RESULTS_URL",
            "https://results-receiver.actions.githubusercontent.com/",
        ),
    ]);
    let read_only_checkout = lpm_runner::lpm_json::LpmJsonConfig {
        remote_cache: Some(lpm_runner::lpm_json::RemoteCacheConfig {
            enabled: true,
            read_only: true,
            ..Default::default()
        }),
        ..Default::default()
    };

    let client = resolve_client(Some(&read_only_checkout), None)
        .unwrap()
        .unwrap();
    let status = client.fetch_status().unwrap();

    assert!(client.read_only);
    assert!(
        status.read_only,
        "lpm cache status hid the checkout's readOnly setting"
    );
    assert!(
        !status.credential_read_only,
        "one checkout's readOnly setting was recorded as the repository's token limit"
    );
}

#[test]
fn lpm_remote_cache_provider_overrides_the_project_and_names_only_known_providers() {
    let lpm_project = lpm_runner::lpm_json::LpmJsonConfig {
        remote_cache: Some(lpm_runner::lpm_json::RemoteCacheConfig {
            enabled: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    {
        let _env = provider_env(&[
            ("LPM_REMOTE_CACHE_PROVIDER", "vercel"),
            ("TURBO_TOKEN", "turbo"),
        ]);
        let client = resolve_client(Some(&lpm_project), None).unwrap().unwrap();
        assert_eq!(client.provider, RemoteCacheProvider::Vercel);
    }
    {
        let _env = provider_env(&[
            ("LPM_REMOTE_CACHE_PROVIDER", "github"),
            ("ACTIONS_RUNTIME_TOKEN", "runtime-token"),
            (
                "ACTIONS_RESULTS_URL",
                "https://results-receiver.actions.githubusercontent.com/",
            ),
        ]);
        let client = resolve_client(Some(&lpm_project), None).unwrap().unwrap();
        assert_eq!(client.provider, RemoteCacheProvider::Github);
    }
    let _env = provider_env(&[("LPM_REMOTE_CACHE_PROVIDER", "turbo")]);
    assert_eq!(
        resolve_client(Some(&lpm_project), None).err().as_deref(),
        Some("LPM_REMOTE_CACHE_PROVIDER must be \"lpm\", \"vercel\" or \"github\", not \"turbo\"")
    );
}

#[test]
fn a_vercel_api_override_must_be_https_or_loopback() {
    for (url, base) in [
        ("http://127.0.0.1:4010/", Some("http://127.0.0.1:4010")),
        (
            "https://vercel.example/api",
            Some("https://vercel.example/api"),
        ),
        ("http://vercel.example", None),
        ("https://user:pass@vercel.example", None),
        ("https://vercel.example?x=1", None),
    ] {
        let _env = provider_env(&[("LPM_VERCEL_API_URL", url)]);
        assert_eq!(crate::vercel::api_base().ok().as_deref(), base, "{url}");
    }
}

fn vercel_test_client(server: &wiremock::MockServer, team: Option<&str>) -> RemoteCacheClient {
    RemoteCacheClient {
        provider: RemoteCacheProvider::Vercel,
        credential: "TURBO_TOKEN",
        team: team.map(ToOwned::to_owned),
        ..test_client(&format!("{}/v8", server.uri()), MIB)
    }
}

fn vercel_refusal_body(code: &str, invalid_token: bool) -> wiremock::ResponseTemplate {
    let mut error = serde_json::json!({ "code": code, "message": "Not authorized" });
    if invalid_token {
        error["invalidToken"] = serde_json::json!(true);
    }
    wiremock::ResponseTemplate::new(403).set_body_json(serde_json::json!({ "error": error }))
}

#[tokio::test]
async fn a_token_vercel_rejects_stops_the_cache_for_the_run_from_an_upload_too() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .respond_with(vercel_refusal_body("forbidden", true))
        .expect(1)
        .mount(&server)
        .await;
    let client = vercel_test_client(&server, Some("acme"));
    let artifact = artifact_of(8);

    let uploaded = client
        .upload_artifact(&"a".repeat(64), &artifact, 8, &test_digests(), 10)
        .await;

    assert_eq!(uploaded, Ok(()));
    assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
    server.verify().await;
}

#[tokio::test]
async fn vercel_refusals_say_what_vercel_refused() {
    for (response, team, expected) in [
        (
            vercel_refusal_body("forbidden", true),
            Some("acme"),
            "Vercel rejected TURBO_TOKEN; check that it is valid and hasn't expired",
        ),
        (
            vercel_refusal_body("forbidden", false),
            Some("acme"),
            "Vercel refused TURBO_TOKEN access to team acme's remote cache; check the team and the token's scope",
        ),
        (
            vercel_refusal_body("forbidden", false),
            None,
            "Vercel refused TURBO_TOKEN access to the remote cache; set remoteCache.team to the team the token belongs to",
        ),
        (
            vercel_refusal_body("remote_caching_disabled", false),
            None,
            "Vercel Remote Cache is disabled for this team; turn it on in the team's settings",
        ),
        (
            vercel_refusal_body("remote_caching_paused", false),
            None,
            "Vercel Remote Cache is paused because the team reached its spend cap",
        ),
        (
            wiremock::ResponseTemplate::new(402),
            None,
            "Vercel Remote Cache needs a payment method for this team; update it in the team's billing settings",
        ),
    ] {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(response)
            .mount(&server)
            .await;
        let client = vercel_test_client(&server, team);

        let status = client.clone().fetch_status_async().await;

        assert_eq!(status.err().as_deref(), Some(expected));
    }
}

#[tokio::test]
async fn a_vercel_lookup_names_lpm_and_asks_for_no_lpm_redirect() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .respond_with(wiremock::ResponseTemplate::new(404).set_body_json(
            serde_json::json!({ "error": { "message": "Artifact not found", "code": "not_found" } }),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let client = vercel_test_client(&server, None);

    let restored = client.clone().fetch_verified_artifact("a".repeat(64)).await;

    assert!(matches!(restored, Ok(None)));
    let request = &server.received_requests().await.unwrap()[0];
    assert!(!request.headers.contains_key(DOWNLOAD_REDIRECT_HEADER));
    assert_eq!(
        request
            .headers
            .get("user-agent")
            .and_then(|value| value.to_str().ok()),
        Some(USER_AGENT)
    );
    assert!(USER_AGENT.starts_with("lpm-rs/"));
}

fn vercel_status(body: serde_json::Value) -> wiremock::Mock {
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/v8/artifacts/status"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_json(body)
                .set_delay(Duration::from_millis(300)),
        )
}

#[test]
fn a_vercel_status_shows_uploads_off_for_the_run_but_records_only_the_token_s_limit() {
    let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
    REMOTE_RUNTIME.block_on(
        vercel_status(serde_json::json!({ "status": "enabled", "readOnly": false })).mount(&server),
    );
    let client = RemoteCacheClient {
        read_only: true,
        ..vercel_test_client(&server, None)
    };

    let status = client.fetch_status().unwrap();

    assert!(
        status.read_only,
        "lpm cache status hid uploads the project or environment turned off"
    );
    assert!(!status.credential_read_only);
}

#[test]
fn a_read_only_vercel_token_skips_every_upload_vercel_would_drop() {
    let (lpm_home, project) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let _env = scoped_lpm_home(lpm_home.path());
    let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
    REMOTE_RUNTIME.block_on(
        vercel_status(serde_json::json!({ "status": "enabled", "readOnly": true }))
            .expect(1)
            .mount(&server),
    );
    REMOTE_RUNTIME.block_on(
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(wiremock::ResponseTemplate::new(202))
            .expect(0)
            .mount(&server),
    );
    let client = vercel_test_client(&server, None);

    // Both uploads start before either finishes, and the status answer
    // waits, so both reach the check while it is still being asked.
    for key in ["e", "f"] {
        let entry = published(publish_entry(project.path(), &key.repeat(64), "output"));
        try_store(&client, entry, "", "", 1, &HashMap::new(), &HashMap::new());
    }
    REMOTE_RUNTIME.block_on(finish_background_work(true));

    assert!(client.limits.uploads_refused() && !client.limits.lookups_refused());
    REMOTE_RUNTIME.block_on(server.verify());
}

#[test]
fn concurrent_uploads_ask_a_vercel_cache_s_status_once_a_run() {
    let (lpm_home, project) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let _env = scoped_lpm_home(lpm_home.path());
    let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
    REMOTE_RUNTIME.block_on(
        vercel_status(serde_json::json!({ "status": "enabled" }))
            .expect(1)
            .mount(&server),
    );
    REMOTE_RUNTIME.block_on(
        wiremock::Mock::given(wiremock::matchers::method("PUT"))
            .respond_with(wiremock::ResponseTemplate::new(202))
            .expect(2)
            .mount(&server),
    );
    let client = vercel_test_client(&server, None);

    // Both uploads start before either finishes, and the status answer
    // waits, so both reach the check while it is still being asked.
    for key in ["e", "f"] {
        let entry = published(publish_entry(project.path(), &key.repeat(64), "output"));
        try_store(&client, entry, "", "", 1, &HashMap::new(), &HashMap::new());
    }
    REMOTE_RUNTIME.block_on(finish_background_work(true));

    assert!(!client.limits.uploads_refused());
    REMOTE_RUNTIME.block_on(server.verify());
}

/// A Vercel client whose browser login, stored in the isolated home,
/// holds `access`, refreshed at `server`.
fn vercel_browser_client(server: &wiremock::MockServer, access: &str) -> RemoteCacheClient {
    let fresh_until = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    store_vercel_login(&crate::vercel::StoredLogin::Oauth {
        access_token: access.into(),
        expires_at: fresh_until,
        refresh_token: "vcr_old".into(),
        client_id: "cl_test".into(),
        account: vercel_account(None),
    });
    RemoteCacheClient {
        auth: RemoteCacheAuth::VercelBrowserLogin(Arc::new(
            crate::vercel::oauth::OauthSession::new(server.uri(), access.into(), fresh_until),
        )),
        credential: STORED_VERCEL_LOGIN,
        ..vercel_test_client(server, Some("acme"))
    }
}

async fn vercel_token_endpoint(server: &wiremock::MockServer, access: &str) {
    wiremock::Mock::given(wiremock::matchers::path("/login/oauth/token"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": access,
                "refresh_token": "vcr_new",
                "expires_in": 3600,
            })),
        )
        .mount(server)
        .await;
}

fn token_requests(requests: &[wiremock::Request]) -> usize {
    requests
        .iter()
        .filter(|request| request.url.path() == "/login/oauth/token")
        .count()
}

#[test]
fn a_browser_login_vercel_calls_invalid_is_refreshed_and_the_lookup_sent_again() {
    let _env = provider_env(&[]);
    let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
    REMOTE_RUNTIME.block_on(async {
        wiremock::Mock::given(wiremock::matchers::header(
            "authorization",
            "Bearer vca_old",
        ))
        .respond_with(vercel_refusal_body("forbidden", true))
        .expect(1)
        .mount(&server)
        .await;
        wiremock::Mock::given(wiremock::matchers::header(
            "authorization",
            "Bearer vca_new",
        ))
        .respond_with(wiremock::ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
        vercel_token_endpoint(&server, "vca_new").await;
    });
    let client = vercel_browser_client(&server, "vca_old");

    let restored = REMOTE_RUNTIME.block_on(client.clone().fetch_verified_artifact("a".repeat(64)));

    assert!(matches!(restored, Ok(None)), "{:?}", restored.err());
    assert!(!client.limits.lookups_refused());
    let requests = REMOTE_RUNTIME.block_on(server.received_requests()).unwrap();
    assert_eq!(token_requests(&requests), 1);
    REMOTE_RUNTIME.block_on(server.verify());
}

#[test]
fn a_browser_login_s_team_refusal_is_reported_without_a_refresh() {
    let _env = provider_env(&[]);
    let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
    REMOTE_RUNTIME.block_on(async {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path_regex("^/v8/"))
            .respond_with(vercel_refusal_body("forbidden", false))
            .expect(1)
            .mount(&server)
            .await;
        vercel_token_endpoint(&server, "vca_new").await;
    });
    let client = vercel_browser_client(&server, "vca_old");

    let status = REMOTE_RUNTIME.block_on(client.fetch_status_async());

    assert_eq!(
        status.err().as_deref(),
        Some(
            "Vercel refused your `lpm login --vercel` login access to team acme's remote cache; check the team and the token's scope"
        )
    );
    let requests = REMOTE_RUNTIME.block_on(server.received_requests()).unwrap();
    assert_eq!(token_requests(&requests), 0);
}

#[test]
fn a_browser_login_vercel_still_refuses_after_a_refresh_names_the_login() {
    let _env = provider_env(&[]);
    let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
    REMOTE_RUNTIME.block_on(async {
        wiremock::Mock::given(wiremock::matchers::path_regex("^/v8/"))
            .respond_with(vercel_refusal_body("forbidden", true))
            .expect(2)
            .mount(&server)
            .await;
        vercel_token_endpoint(&server, "vca_new").await;
    });
    let client = vercel_browser_client(&server, "vca_old");

    let restored = REMOTE_RUNTIME.block_on(client.clone().fetch_verified_artifact("a".repeat(64)));

    assert_eq!(
        restored.err().as_deref(),
        Some(
            "Vercel rejected your `lpm login --vercel` login; run `lpm login --vercel` again; skipping the remote cache for the rest of this run"
        )
    );
    assert!(client.limits.lookups_refused());
    REMOTE_RUNTIME.block_on(server.verify());
}

fn store_browser_login(access: &str, expires_at: u64) {
    store_vercel_login(&crate::vercel::StoredLogin::Oauth {
        access_token: access.into(),
        expires_at,
        refresh_token: "vcr_old".into(),
        client_id: "cl_test".into(),
        account: vercel_account(None),
    });
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn a_browser_login_that_cant_be_refreshed_stops_the_cache_after_one_try() {
    let _env = provider_env(&[]);
    let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
    REMOTE_RUNTIME.block_on(
        wiremock::Mock::given(wiremock::matchers::path("/login/oauth/token"))
            .respond_with(
                wiremock::ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({ "error": "invalid_grant" })),
            )
            .expect(1)
            .mount(&server),
    );
    store_browser_login("vca_expired", unix_now());
    let client = RemoteCacheClient {
        auth: RemoteCacheAuth::VercelBrowserLogin(Arc::new(
            crate::vercel::oauth::OauthSession::new(server.uri(), "vca_expired".into(), unix_now()),
        )),
        credential: STORED_VERCEL_LOGIN,
        ..vercel_test_client(&server, None)
    };
    let project = tempfile::tempdir().unwrap();

    for key in ["a", "b"] {
        let restored = try_restore(
            &client,
            &key.repeat(64),
            project.path(),
            &[],
            |_| Applies::Yes,
            |_| Ok(true),
        );
        assert!(restored.is_none());
    }

    assert!(client.limits.lookups_refused() && client.limits.uploads_refused());
    REMOTE_RUNTIME.block_on(server.verify());
}

#[test]
fn the_stored_vercel_login_is_read_once_a_process_and_its_session_shared() {
    let _env = provider_env(&[]);
    store_browser_login("vca_access", unix_now() + 3600);
    let session = || match resolve_client(Some(&vercel_config(None)), None)
        .unwrap()
        .unwrap()
        .auth
    {
        RemoteCacheAuth::VercelBrowserLogin(session) => session,
        _ => panic!("a browser login"),
    };

    let first = session();
    let second = session();
    lpm_auth::clear_vercel_login().unwrap();
    let after_clearing = session();

    assert!(Arc::ptr_eq(&first, &second));
    assert!(
        Arc::ptr_eq(&first, &after_clearing),
        "no task reads the store again"
    );
}

#[test]
fn a_stored_token_goes_to_vercel_as_its_bearer_naming_its_team_by_id() {
    let _env = provider_env(&[]);
    store_vercel_login(&crate::vercel::StoredLogin::Token {
        token: "vcp_stored".into(),
        account: vercel_account(Some(("legacyOwner1", "acme"))),
    });
    let server = REMOTE_RUNTIME.block_on(wiremock::MockServer::start());
    REMOTE_RUNTIME.block_on(
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer vcp_stored",
            ))
            .and(wiremock::matchers::query_param("teamId", "legacyOwner1"))
            .respond_with(wiremock::ResponseTemplate::new(404))
            .expect(1)
            .mount(&server),
    );
    let client = RemoteCacheClient {
        base_url: format!("{}/v8", server.uri()),
        ..resolve_client(Some(&vercel_config(None)), None)
            .unwrap()
            .unwrap()
    };

    let restored = REMOTE_RUNTIME.block_on(client.fetch_verified_artifact("a".repeat(64)));

    assert!(matches!(restored, Ok(None)), "{:?}", restored.err());
    REMOTE_RUNTIME.block_on(server.verify());
}

#[tokio::test]
async fn a_large_upload_takes_two_slots_and_a_small_one_takes_one() {
    let limits = RequestLimits::for_cache("https://upload-weights.example/v8", None, UPLOAD_SLOTS);

    let large =
        futures::future::join_all((0..4).map(|_| limits.uploads.take(LARGE_UPLOAD_BYTES + 1)))
            .await;
    assert_eq!(
        limits.uploads.permits.available_permits(),
        0,
        "four large uploads fill the slots"
    );
    drop(large);

    let small =
        futures::future::join_all((0..8).map(|_| limits.uploads.take(LARGE_UPLOAD_BYTES))).await;
    assert_eq!(
        limits.uploads.permits.available_permits(),
        0,
        "eight small uploads fill them"
    );
    drop(small);
}

#[tokio::test]
async fn the_first_refusal_for_uploads_at_once_halves_a_runs_uploads() {
    let limits = RequestLimits::for_cache("https://upload-halving.example/v8", None, UPLOAD_SLOTS);
    let held = limits.uploads.take(0).await;

    RequestLimits::halve_uploads(&limits);
    RequestLimits::halve_uploads(&limits);
    drop(held);
    for _ in 0..200 {
        if limits.uploads.permits.available_permits() == UPLOAD_SLOTS as usize / 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        limits.uploads.permits.available_permits(),
        UPLOAD_SLOTS as usize / 2,
        "halved once, by slots uploads gave back"
    );
}

/// A TLS server on 127.0.0.1 that offers HTTP/2 before HTTP/1.1, as
/// Cloudflare does. It answers HTTP/1.1 requests, holding each upload's
/// answer until `uploads_at_once` uploads are open together, and records the
/// protocol every connection settled on.
async fn server_preferring_http2(
    uploads_at_once: usize,
) -> (u16, reqwest::Certificate, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certified.cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into()),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let protocols = Arc::new(Mutex::new(Vec::new()));
    let uploads_open = Arc::new(tokio::sync::Barrier::new(uploads_at_once));
    let recorded = Arc::clone(&protocols);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, recorded, uploads_open) = (
                acceptor.clone(),
                Arc::clone(&recorded),
                Arc::clone(&uploads_open),
            );
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let protocol = tls
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map_or_else(String::new, |p| String::from_utf8_lossy(p).into_owned());
                recorded.lock().unwrap().push(protocol.clone());
                if protocol != "http/1.1" {
                    return;
                }
                let mut buffered = Vec::new();
                loop {
                    let mut chunk = [0u8; 16 * 1024];
                    let head_end = loop {
                        if let Some(end) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
                            break end + 4;
                        }
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => buffered.extend_from_slice(&chunk[..read]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buffered[..head_end]).to_ascii_lowercase();
                    let body_len = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .map_or(0, |value| value.trim().parse::<usize>().unwrap());
                    while buffered.len() < head_end + body_len {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => buffered.extend_from_slice(&chunk[..read]),
                        }
                    }
                    buffered.drain(..head_end + body_len);
                    if head.starts_with("put ") {
                        uploads_open.wait().await;
                    }
                    let answered = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}",
                        )
                        .await;
                    if answered.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let certificate = reqwest::Certificate::from_der(certified.cert.der()).unwrap();
    (port, certificate, protocols)
}

#[tokio::test]
async fn uploads_at_once_each_get_a_connection_of_their_own_from_a_server_preferring_http2() {
    let (port, certificate, protocols) = server_preferring_http2(4).await;
    let client = upload_client_settings(
        reqwest::Client::builder()
            .tls_certs_only([certificate])
            .resolve(
                "localhost",
                std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            ),
    )
    .build()
    .unwrap();
    let base = format!("https://localhost:{port}/v8/artifacts");
    let status = match client.get(format!("{base}/status")).send().await {
        Ok(answer) => answer.text().await.is_ok(),
        Err(_) => false,
    };
    let artifacts: Vec<File> = (0..4)
        .map(|_| {
            let artifact = tempfile::tempfile().unwrap();
            std::io::Write::write_all(&mut &artifact, &[7u8; 64 * 1024]).unwrap();
            artifact
        })
        .collect();
    let queued = Arc::new(AtomicU64::new(0));
    let digests = test_digests();
    let uploads = artifacts.iter().enumerate().map(|(index, artifact)| {
        let (request, _progress) = upload_request(
            &client,
            &reqwest::Url::parse(&format!("{base}/{index:064x}")).unwrap(),
            "lpm_token".into(),
            &ArtifactUpload {
                file: artifact,
                len: 64 * 1024,
                digests: &digests,
                duration_ms: 1,
            },
            &queued,
        )
        .unwrap_or_else(|_| panic!("upload {index}'s request"));
        request.send()
    });
    let answers =
        tokio::time::timeout(Duration::from_secs(20), futures::future::join_all(uploads)).await;

    let protocols = protocols.lock().unwrap().clone();
    assert_eq!(
        protocols,
        vec!["http/1.1"; 4],
        "the status read's connection and three more, one per upload"
    );
    assert!(status, "the status read was answered");
    let answers = answers.expect("the uploads were open together");
    assert!(answers.iter().all(|answer| {
        answer
            .as_ref()
            .is_ok_and(|answer| answer.status().is_success())
    }));
}

#[test]
fn only_the_github_provider_takes_an_artifact_size_cap() {
    let capped = |provider| lpm_runner::lpm_json::LpmJsonConfig {
        remote_cache: Some(lpm_runner::lpm_json::RemoteCacheConfig {
            enabled: true,
            provider,
            max_artifact_mib: Some(250),
            ..Default::default()
        }),
        ..Default::default()
    };
    let refused = "remoteCache.maxArtifactMib applies only to the github provider; remove it";
    {
        let _env = provider_env(&[
            ("LPM_REMOTE_CACHE_TOKEN", "lpm-token"),
            ("TURBO_TOKEN", "turbo"),
        ]);
        for provider in [RemoteCacheProvider::Lpm, RemoteCacheProvider::Vercel] {
            assert_eq!(
                resolve_client(Some(&capped(provider)), None)
                    .err()
                    .as_deref(),
                Some(refused),
                "{provider:?}"
            );
        }
    }
    let _env = provider_env(&[
        ("ACTIONS_RUNTIME_TOKEN", "runtime-token"),
        (
            "ACTIONS_RESULTS_URL",
            "https://results-receiver.actions.githubusercontent.com/",
        ),
    ]);
    let client = resolve_client(Some(&capped(RemoteCacheProvider::Github)), None)
        .unwrap()
        .unwrap();
    assert_eq!(client.max_artifact_bytes, 250 * MIB);
}
