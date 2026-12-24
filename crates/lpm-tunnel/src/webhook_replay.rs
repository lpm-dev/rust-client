//! Webhook replay mechanism.
//!
//! Re-sends a previously captured webhook to the local dev server,
//! preserving the original headers (including signatures) so the
//! handler processes it identically to the original request.

use crate::webhook::CapturedWebhook;
use futures_util::StreamExt;
use lpm_common::LpmError;

/// Cap on replay response bodies. Matches the proxy's
/// `MAX_RESPONSE_BODY_SIZE` so replay can't accept anything the
/// tunnel itself would already have refused.
const MAX_REPLAY_RESPONSE_BYTES: usize = 50 * 1024 * 1024;

/// Result of replaying a webhook against the local server.
#[derive(Debug)]
pub struct ReplayResult {
    /// HTTP status code from the local server.
    pub status: u16,
    /// Round-trip time in milliseconds.
    pub duration_ms: u64,
    /// Response body from the local server.
    pub response_body: Vec<u8>,
    /// Raw `Content-Encoding` header from the local server response, if any.
    pub response_content_encoding: Option<String>,
}

/// Validate that a path is safe to use in a replay URL.
///
/// Prevents SSRF attacks where a crafted path like `@evil.com/path` could turn
/// the verified loopback authority into URL userinfo. Also rejects `//`, which
/// could be interpreted as an authority.
fn is_safe_replay_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('@')
        && !path.contains('\n')
        && !path.contains('\r')
}

/// Replay a captured webhook against the local dev server.
///
/// Sends the original request (method, path, headers, body) to the complete
/// verified loopback endpoint. Headers like `host`, `content-length`, and
/// `transfer-encoding` are excluded since they are hop-by-hop or will be set by
/// the HTTP client automatically.
///
/// Accepts a shared `reqwest::Client` to avoid creating a new client per replay
/// (connection pool reuse, TLS session caching, etc.).
pub fn replay_webhook<'fut>(
    client: &'fut reqwest::Client,
    webhook: &'fut CapturedWebhook,
    local_target: &'fut lpm_common::LocalTarget,
) -> lpm_common::BoxFuture<'fut, Result<ReplayResult, LpmError>> {
    Box::pin(async move {
        crate::validate_forward_target(local_target)?;
        if !is_safe_replay_path(&webhook.path) {
            return Err(LpmError::Tunnel(format!(
                "unsafe replay path rejected: {:?}",
                webhook.path
            )));
        }

        let method: reqwest::Method = webhook
            .method
            .parse()
            .map_err(|e| LpmError::Tunnel(format!("invalid method '{}': {e}", webhook.method)))?;

        let start = std::time::Instant::now();
        // A refused connection never reached the server, so the replay is safe to
        // retry on the other loopback family.
        let resp = match replay_request(client, webhook, local_target, &method)
            .send()
            .await
        {
            Err(error) if error.is_connect() => match local_target.loopback_sibling() {
                Some(sibling) => {
                    replay_request(client, webhook, &sibling, &method)
                        .send()
                        .await
                }
                None => Err(error),
            },
            sent => sent,
        }
        .map_err(|e| LpmError::Tunnel(format!("replay failed: {}", lpm_http::display_error(&e))))?;

        let status = resp.status().as_u16();
        let response_content_encoding = resp
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = read_capped_replay_body(resp).await?;

        Ok(ReplayResult {
            status,
            duration_ms: start.elapsed().as_millis() as u64,
            response_body: body,
            response_content_encoding,
        })
    })
}

fn replay_request(
    client: &reqwest::Client,
    webhook: &CapturedWebhook,
    target: &lpm_common::LocalTarget,
    method: &reqwest::Method,
) -> reqwest::RequestBuilder {
    let url = format!(
        "{}://{}{}",
        target.scheme,
        target.authority(),
        target.upstream_path(&webhook.path)
    );
    let mut builder = client.request(method.clone(), &url);

    // Preserve original headers (including signatures) — skip hop-by-hop
    // headers that would conflict with the new connection.
    for (key, value) in &webhook.request_headers {
        let k = key.to_lowercase();
        if k != "host" && k != "content-length" && k != "transfer-encoding" {
            builder = builder.header(key.as_str(), value.as_bytes());
        }
    }

    if !webhook.request_body.is_empty() {
        builder = builder.body(webhook.request_body.clone());
    }
    builder
}

/// Two-stage size cap on the local server's replay response.
///
/// Stage 1 rejects pre-stream when the server's declared
/// `Content-Length` exceeds `MAX_REPLAY_RESPONSE_BYTES`. Stage 2
/// streams `bytes_stream()` and aborts the moment another chunk
/// would cross the cap, so a chunked / undeclared-length response
/// cannot exhaust CLI memory.
async fn read_capped_replay_body(resp: reqwest::Response) -> Result<Vec<u8>, LpmError> {
    if let Some(declared) = resp.content_length()
        && declared > MAX_REPLAY_RESPONSE_BYTES as u64
    {
        return Err(LpmError::Tunnel(format!(
            "replay response too large: declared body length {declared} exceeds cap {MAX_REPLAY_RESPONSE_BYTES}"
        )));
    }

    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk =
            chunk.map_err(|e| LpmError::Tunnel(format!("failed to read replay response: {e}")))?;
        if buf.len().saturating_add(chunk.len()) > MAX_REPLAY_RESPONSE_BYTES {
            return Err(LpmError::Tunnel(format!(
                "replay response too large: streamed body exceeded cap {MAX_REPLAY_RESPONSE_BYTES}"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_result_fields() {
        let result = ReplayResult {
            status: 200,
            duration_ms: 42,
            response_body: b"ok".to_vec(),
            response_content_encoding: None,
        };
        assert_eq!(result.status, 200);
        assert_eq!(result.duration_ms, 42);
        assert_eq!(result.response_body, b"ok");
    }

    #[test]
    fn safe_replay_path_validation() {
        // Valid paths
        assert!(is_safe_replay_path("/api/webhook"));
        assert!(is_safe_replay_path("/callback?url=https://example.com"));
        assert!(is_safe_replay_path("/a/b/c"));
        assert!(is_safe_replay_path("/"));

        // SSRF vectors
        assert!(!is_safe_replay_path("@evil.com/path"));
        assert!(!is_safe_replay_path("//evil.com/path"));
        assert!(!is_safe_replay_path(""));
        assert!(!is_safe_replay_path("/path\nX-Injected: true"));
        assert!(!is_safe_replay_path("/path\r\nX-Injected: true"));
        assert!(!is_safe_replay_path("/api@evil.com"));
    }

    #[test]
    fn replay_result_error_status() {
        let result = ReplayResult {
            status: 500,
            duration_ms: 100,
            response_body: b"internal server error".to_vec(),
            response_content_encoding: None,
        };
        assert_eq!(result.status, 500);
        assert!(result.status >= 400);
    }

    #[tokio::test]
    async fn replay_rejects_an_https_child_without_disabling_certificate_verification() {
        let captured = CapturedWebhook {
            id: "test".into(),
            timestamp: lpm_common::Timestamp::now().to_rfc3339(),
            method: "POST".into(),
            path: "/api/webhook".into(),
            request_headers: std::collections::HashMap::new(),
            request_body: vec![],
            response_status: 0,
            response_headers: std::collections::HashMap::new(),
            response_body: vec![],
            duration_ms: 0,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        };
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Https, 5173);

        let error = replay_webhook(&reqwest::Client::new(), &captured, &target)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("plain HTTP child"));
    }

    /// Replay against a local listener whose `Content-Length` header
    /// claims more bytes than the cap allows. The stage-1 pre-stream
    /// check rejects before any body bytes are read.
    #[tokio::test]
    async fn replay_rejects_oversized_declared_content_length() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request_buf = [0u8; 1024];
            let _ = stream.read(&mut request_buf).await;
            let oversized = MAX_REPLAY_RESPONSE_BYTES as u64 + 1;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {oversized}\r\n\r\n"
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let captured = CapturedWebhook {
            id: "test".into(),
            timestamp: lpm_common::Timestamp::now().to_rfc3339(),
            method: "POST".into(),
            path: "/api/webhook".into(),
            request_headers: std::collections::HashMap::new(),
            request_body: vec![],
            response_status: 0,
            response_headers: std::collections::HashMap::new(),
            response_body: vec![],
            duration_ms: 0,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        };

        let client = reqwest::Client::new();
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, port);
        let result = replay_webhook(&client, &captured, &target).await;
        server.await.unwrap();

        let err = result.expect_err("oversized declared length must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("declared body length"),
            "expected pre-stream rejection, got: {msg}"
        );
    }

    /// Replay against a local listener that sends no `Content-Length`
    /// (chunked-style) and streams body bytes past the cap. The
    /// stage-2 mid-stream check aborts before the body finishes.
    #[tokio::test]
    async fn replay_rejects_streamed_body_exceeding_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request_buf = [0u8; 1024];
            let _ = stream.read(&mut request_buf).await;
            let header = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(header).await;
            let chunk_size = 1024 * 1024;
            let payload = vec![b'x'; chunk_size];
            let chunk_header = format!("{:x}\r\n", chunk_size);
            let total_chunks = (MAX_REPLAY_RESPONSE_BYTES / chunk_size) + 2;
            for _ in 0..total_chunks {
                if stream.write_all(chunk_header.as_bytes()).await.is_err() {
                    break;
                }
                if stream.write_all(&payload).await.is_err() {
                    break;
                }
                if stream.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = stream.shutdown().await;
        });

        let captured = CapturedWebhook {
            id: "test".into(),
            timestamp: lpm_common::Timestamp::now().to_rfc3339(),
            method: "POST".into(),
            path: "/api/webhook".into(),
            request_headers: std::collections::HashMap::new(),
            request_body: vec![],
            response_status: 0,
            response_headers: std::collections::HashMap::new(),
            response_body: vec![],
            duration_ms: 0,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        };

        let client = reqwest::Client::new();
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, port);
        let result = replay_webhook(&client, &captured, &target).await;
        let _ = server.await;

        let err = result.expect_err("streamed body past cap must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("streamed body exceeded cap"),
            "expected mid-stream rejection, got: {msg}"
        );
    }

    #[tokio::test]
    async fn replay_keeps_a_non_ascii_header_value_byte_for_byte() {
        use tokio::io::AsyncWriteExt;

        const NON_ASCII_COOKIE: &str = "name=Jürgen; city=Köln";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = crate::read_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            request
        });
        let captured = CapturedWebhook {
            id: "replay-non-ascii".into(),
            timestamp: lpm_common::Timestamp::now().to_rfc3339(),
            method: "POST".into(),
            path: "/hooks/stripe".into(),
            request_headers: std::collections::HashMap::from([(
                "cookie".to_string(),
                NON_ASCII_COOKIE.to_string(),
            )]),
            request_body: br#"{"id":"evt_1"}"#.to_vec(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: vec![],
            duration_ms: 0,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        };
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, port);

        let result = replay_webhook(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &captured,
            &target,
        )
        .await
        .unwrap();

        assert_eq!(result.status, 204);
        let raw_request = server.await.unwrap();
        let expected = format!("cookie: {NON_ASCII_COOKIE}\r\n");
        assert!(
            raw_request
                .windows(expected.len())
                .any(|window| window == expected.as_bytes()),
            "the replayed request must carry the captured cookie unchanged, got:\n{}",
            String::from_utf8_lossy(&raw_request)
        );
    }

    #[tokio::test]
    async fn replay_rejects_a_header_value_with_a_control_character() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = CapturedWebhook {
            id: "replay-control-character".into(),
            timestamp: lpm_common::Timestamp::now().to_rfc3339(),
            method: "POST".into(),
            path: "/hooks/stripe".into(),
            request_headers: std::collections::HashMap::from([(
                "x-note".to_string(),
                "line\r\nx-injected: 1".to_string(),
            )]),
            request_body: br#"{"id":"evt_1"}"#.to_vec(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: vec![],
            duration_ms: 0,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        };
        let target = lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, port);

        let error = replay_webhook(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &captured,
            &target,
        )
        .await
        .expect_err("a header value with CR LF must not be replayed");

        assert!(error.to_string().contains("replay failed"), "{error}");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "nothing may reach the local server"
        );
    }

    #[tokio::test]
    async fn port_only_replay_reaches_a_server_listening_only_on_ipv6_loopback() {
        use tokio::io::AsyncWriteExt;

        let (listener, port, _refused) = loop {
            let listener = tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            let refused = tokio::net::TcpSocket::new_v4().unwrap();
            if refused
                .bind((std::net::Ipv4Addr::LOCALHOST, port).into())
                .is_ok()
            {
                break (listener, port, refused);
            }
        };
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = crate::read_request_head(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 202 Accepted\r\nContent-Length: 4\r\nConnection: close\r\n\r\nv6ok",
                )
                .await
                .unwrap();
            String::from_utf8_lossy(&request).into_owned()
        });
        let captured = CapturedWebhook {
            id: "replay-ipv6".into(),
            timestamp: lpm_common::Timestamp::now().to_rfc3339(),
            method: "POST".into(),
            path: "/hooks/stripe".into(),
            request_headers: std::collections::HashMap::from([(
                "stripe-signature".to_string(),
                "t=1,v1=sig".to_string(),
            )]),
            request_body: br#"{"id":"evt_1"}"#.to_vec(),
            response_status: 502,
            response_headers: std::collections::HashMap::new(),
            response_body: vec![],
            duration_ms: 0,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        };
        let target = lpm_common::LocalTarget::loopback_port(lpm_common::LocalScheme::Http, port);

        let result = replay_webhook(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &captured,
            &target,
        )
        .await
        .unwrap();

        let request = server.await.unwrap();
        assert_eq!(
            (result.status, result.response_body.as_slice()),
            (202, b"v6ok".as_slice())
        );
        assert!(
            request.starts_with("POST /hooks/stripe HTTP/1.1"),
            "{request}"
        );
        assert!(request.ends_with(r#"{"id":"evt_1"}"#), "{request}");
    }
}
