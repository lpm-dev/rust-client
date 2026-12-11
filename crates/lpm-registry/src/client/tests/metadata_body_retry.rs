use super::*;

const NPM_HISTORY: &str = r#"{"name":"pkg","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"pkg","version":"1.0.0"}}}"#;
const NPM_PACKUMENT: &str = r#"{"name":"pkg","time":{"1.0.0":"2020-01-01T00:00:00.000Z"},"versions":{"1.0.0":{"name":"pkg","version":"1.0.0"}}}"#;
const NPM_VERSION: &str = r#"{"name":"pkg","version":"1.0.0"}"#;
const NPM_HISTORY_V2: &str = r#"{"name":"pkg","dist-tags":{"latest":"2.0.0"},"versions":{"1.0.0":{"name":"pkg","version":"1.0.0"},"2.0.0":{"name":"pkg","version":"2.0.0"}}}"#;
const SIGNING_KEYS: &str = r#"{"keys":[{"expires":null,"keyid":"SHA256:abc","keytype":"ecdsa-sha2-nistp256","scheme":"ecdsa-sha2-nistp256","key":"AAAA"}]}"#;
const LPM_HISTORY: &str = r#"{"name":"@lpm.dev/acme.pkg","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"@lpm.dev/acme.pkg","version":"1.0.0"}}}"#;

/// A 200 that declares the whole body, sends `sent` bytes of it and closes
/// the connection.
fn cut_off(body: &str, sent: usize, headers: &str) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(&body.as_bytes()[..sent]);
    response
}

fn whole(body: &str, headers: &str) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body.as_bytes());
    response
}

fn npm_client(server: &ScriptedHttpServer, cache: &tempfile::TempDir) -> RegistryClient {
    RegistryClient::new()
        .with_npm_registry_url(server.url())
        .with_cache_dir(Some(cache.path().to_path_buf()))
        .with_synchronous_cache_writes(true)
}

#[tokio::test]
async fn every_metadata_read_requests_a_body_cut_off_mid_stream_again() {
    let name = PackageName::parse("@lpm.dev/acme.pkg").unwrap();
    let mut failed = Vec::new();
    for (read, body) in [
        ("preferred npm history", NPM_HISTORY),
        ("complete npm history", NPM_HISTORY),
        ("one npm version", NPM_VERSION),
        ("one npm version from its history", NPM_HISTORY),
        ("custom registry history", NPM_HISTORY),
        ("custom registry release times", NPM_PACKUMENT),
        ("public npm release times", NPM_PACKUMENT),
        ("npm history through the LPM registry", NPM_HISTORY),
        ("LPM registry history", LPM_HISTORY),
        ("registry signing keys", SIGNING_KEYS),
    ] {
        let mut server =
            ScriptedHttpServer::start(vec![cut_off(body, body.len() / 2, ""), whole(body, "")])
                .await;
        let cache = tempfile::tempdir().unwrap();
        let client = match read {
            "LPM registry history" | "npm history through the LPM registry" => {
                npm_client(&server, &cache).with_base_url(server.url())
            }
            "custom registry history" | "custom registry release times" => RegistryClient::new()
                .with_cache_dir(Some(cache.path().to_path_buf()))
                .with_synchronous_cache_writes(true),
            _ => npm_client(&server, &cache),
        };

        let entries = match read {
            "preferred npm history" => client
                .get_npm_preferred_metadata_direct_with_timings("pkg", |_| true)
                .await
                .map(|(fetched, _)| fetched.metadata.versions.len()),
            "complete npm history" => client
                .get_npm_metadata_direct("pkg")
                .await
                .map(|metadata| metadata.versions.len()),
            "one npm version" => client
                .get_npm_version_metadata_direct_with_timings("pkg", "1.0.0")
                .await
                .map(|fetched| fetched.metadata.versions.len()),
            "one npm version from its history" => client
                .get_npm_version_from_history_with_timings("pkg", "1.0.0")
                .await
                .map(|fetched| fetched.metadata.versions.len()),
            "custom registry history" => client
                .get_npm_metadata_from(&server.url(), "pkg", None)
                .await
                .map(|metadata| metadata.versions.len()),
            "custom registry release times" => client
                .get_npm_release_times_from_full(&server.url(), "pkg", None)
                .await
                .map(|metadata| metadata.time.len()),
            "public npm release times" => client
                .get_npm_release_times_routed_full("pkg", crate::UpstreamRoute::NpmDirect)
                .await
                .map(|metadata| metadata.time.len()),
            "npm history through the LPM registry" => client
                .get_npm_package_metadata("pkg")
                .await
                .map(|metadata| metadata.versions.len()),
            "LPM registry history" => client
                .get_package_metadata(&name)
                .await
                .map(|metadata| metadata.versions.len()),
            "registry signing keys" => client
                .get_registry_signing_keys(&server.url(), None)
                .await
                .map(|keys| keys.len()),
            other => unreachable!("{other}"),
        };
        match entries {
            Ok(1) => {
                server.finish().await;
                assert_eq!(server.served(), 2, "{read}");
            }
            other => failed.push(format!("{read}: {other:?}")),
        }
    }
    assert!(
        failed.is_empty(),
        "a cut-off body must be read again:\n{}",
        failed.join("\n")
    );
}

#[tokio::test]
async fn a_metadata_body_that_keeps_breaking_off_fails_after_three_reads() {
    let server = ScriptedHttpServer::start(vec![cut_off(NPM_HISTORY, 10, ""); 4]).await;
    let cache = tempfile::tempdir().unwrap();

    let error = npm_client(&server, &cache)
        .get_npm_preferred_metadata_direct_with_timings("pkg", |_| true)
        .await
        .expect_err("a body that keeps breaking off must fail the read");

    assert_eq!(server.served(), 3);
    assert!(matches!(error, LpmError::Network(_)), "{error:?}");
    let message = error.to_string();
    assert!(
        message.contains("preferred npm history pkg") && message.contains("body read error"),
        "the last failure must surface with its context: {message}"
    );
}

#[tokio::test]
async fn a_metadata_body_read_again_is_requested_without_the_cached_validator() {
    let mut server = ScriptedHttpServer::start(vec![
        whole(NPM_HISTORY, "ETag: \"v1\"\r\nCache-Control: max-age=0\r\n"),
        cut_off(NPM_HISTORY, 20, "ETag: \"v2\"\r\n"),
        whole(NPM_HISTORY, "ETag: \"v2\"\r\n"),
    ])
    .await;
    let cache = tempfile::tempdir().unwrap();
    let client = npm_client(&server, &cache);

    client.get_npm_metadata_direct("pkg").await.unwrap();
    let stale = npm_client(&server, &cache);
    stale.get_npm_metadata_direct("pkg").await.unwrap();
    server.finish().await;

    assert!(
        server.request(1).contains("if-none-match: \"v1\""),
        "the stale copy must be revalidated: {}",
        server.request(1)
    );
    assert!(
        !server.request(2).contains("if-none-match"),
        "a 304 can't answer a body that broke off, so the second request must be unconditional: {}",
        server.request(2)
    );
}

#[tokio::test]
async fn a_replay_that_answers_another_document_is_requested_again_until_it_answers_the_first() {
    let mut server = ScriptedHttpServer::start(vec![
        cut_off(
            NPM_HISTORY_V2,
            30,
            "ETag: \"v2\"\r\nCache-Control: max-age=0\r\n",
        ),
        whole(NPM_HISTORY, "ETag: \"v1\"\r\nCache-Control: max-age=0\r\n"),
        whole(
            NPM_HISTORY_V2,
            "ETag: \"v2\"\r\nCache-Control: max-age=0\r\n",
        ),
        b"HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\nConnection: close\r\n\r\n".to_vec(),
    ])
    .await;
    let cache = tempfile::tempdir().unwrap();

    let read = npm_client(&server, &cache)
        .get_npm_metadata_direct("pkg")
        .await
        .unwrap();
    let revalidated = npm_client(&server, &cache)
        .get_npm_metadata_direct("pkg")
        .await
        .unwrap();
    server.finish().await;

    assert_eq!(
        read.versions.len(),
        2,
        "the body read is the first answer's document"
    );
    assert_eq!(
        revalidated.versions.len(),
        2,
        "the cache pairs the first answer's validator with its own document"
    );
}

#[tokio::test]
async fn a_replay_that_never_answers_the_first_document_fails_and_caches_nothing() {
    let mut server = ScriptedHttpServer::start(vec![
        cut_off(
            NPM_HISTORY,
            30,
            "ETag: \"v1\"\r\nCache-Control: max-age=300\r\n",
        ),
        whole(NPM_HISTORY, "ETag: \"v1\"\r\nCache-Control: no-store\r\n"),
        whole(NPM_HISTORY, "ETag: \"v1\"\r\nCache-Control: no-store\r\n"),
        whole(
            NPM_HISTORY,
            "ETag: \"v1\"\r\nCache-Control: max-age=300\r\n",
        ),
    ])
    .await;
    let cache = tempfile::tempdir().unwrap();

    let error = npm_client(&server, &cache)
        .get_npm_metadata_direct("pkg")
        .await
        .expect_err("answers whose caching differs from the first's are never used for it");
    npm_client(&server, &cache)
        .get_npm_metadata_direct("pkg")
        .await
        .unwrap();
    server.finish().await;

    assert!(matches!(error, LpmError::Network(_)), "{error:?}");
    assert!(
        !server.request(3).contains("if-none-match"),
        "nothing was cached, so the next read asks for the whole document: {}",
        server.request(3)
    );
}

#[tokio::test]
async fn a_replay_the_registry_refuses_fails_with_the_registrys_answer() {
    let server = ScriptedHttpServer::start(vec![
        cut_off(NPM_HISTORY, 30, ""),
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    ])
    .await;
    let cache = tempfile::tempdir().unwrap();

    let error = npm_client(&server, &cache)
        .get_npm_metadata_direct("pkg")
        .await
        .expect_err("the package is gone by the time it is requested again");

    assert!(error.is_not_found(), "{error:?}");
}
