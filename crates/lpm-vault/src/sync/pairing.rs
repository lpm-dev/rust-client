use super::SyncError;
use super::http::{read_capped_error_text, read_capped_json, sync_http_client, url_path_segment};

/// Response from GET /api/vault/pair/:code (pending session).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingSession {
    pub status: String,
    pub protocol_version: u8,
    pub browser_public_key: Option<String>,
    pub device_label: Option<String>,
    pub created_at: Option<String>,
    pub created_from_ip: Option<String>,
}

/// Fetch a pending pairing session to get the browser's P-256 public key.
pub fn get_pairing_session<'fut>(
    registry_url: &'fut str,
    auth_token: &'fut str,
    code: &'fut str,
) -> lpm_common::BoxFuture<'fut, Result<PairingSession, SyncError>> {
    Box::pin(async move {
        let client = sync_http_client()?;
        let url = format!("{registry_url}/api/vault/pair/{}", url_path_segment(code));

        let response = client
            .get(&url)
            .bearer_auth(auth_token)
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await
            .map_err(super::http::network_error)?;

        if !response.status().is_success() {
            let status = response.status();
            let body = read_capped_error_text(response).await;
            return Err(SyncError::http(status, format!("pairing error: {body}")));
        }

        let session: PairingSession = read_capped_json(response).await?;
        if !matches!(session.protocol_version, 4 | 5) {
            return Err(format!(
                "pairing protocol 4 or 5 is required; server returned protocol {}",
                session.protocol_version
            )
            .into());
        }
        Ok(session)
    })
}

/// Identity and protocol confirmed before approving a browser pairing.
pub struct PairingRequest<'a> {
    pub code: &'a str,
    pub expected_principal_id: &'a str,
    pub protocol_version: u8,
}

/// Stage the CLI public key before displaying the ECDH-derived SAS.
pub fn stage_pairing<'fut>(
    registry_url: &'fut str,
    auth_token: &'fut str,
    pairing: &'fut PairingRequest<'fut>,
    ephemeral_public_key: &'fut str,
) -> lpm_common::BoxFuture<'fut, Result<(), SyncError>> {
    Box::pin(async move {
        post_pairing(
            registry_url,
            auth_token,
            pairing.code,
            serde_json::json!({
                "action": "stage",
                "expectedPrincipalId": pairing.expected_principal_id,
                "protocolVersion": pairing.protocol_version,
                "ephemeralPublicKey": ephemeral_public_key,
            }),
            "staging",
        )
        .await
    })
}

/// Release encrypted key material only after user SAS confirmation.
pub fn approve_pairing<'fut>(
    registry_url: &'fut str,
    auth_token: &'fut str,
    pairing: &'fut PairingRequest<'fut>,
    encrypted_wrapping_key: &'fut str,
    ephemeral_public_key: &'fut str,
) -> lpm_common::BoxFuture<'fut, Result<(), SyncError>> {
    Box::pin(async move {
        post_pairing(
            registry_url,
            auth_token,
            pairing.code,
            serde_json::json!({
                "action": "approve",
                "expectedPrincipalId": pairing.expected_principal_id,
                "protocolVersion": pairing.protocol_version,
                "encryptedWrappingKey": encrypted_wrapping_key,
                "ephemeralPublicKey": ephemeral_public_key,
            }),
            "approval",
        )
        .await
    })
}

async fn post_pairing(
    registry_url: &str,
    auth_token: &str,
    code: &str,
    body: serde_json::Value,
    operation: &str,
) -> Result<(), SyncError> {
    let client = sync_http_client()?;
    let url = format!("{registry_url}/api/vault/pair/{}", url_path_segment(code));

    let response = client
        .post(&url)
        .bearer_auth(auth_token)
        .json(&body)
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await
        .map_err(super::http::network_error)?;

    if !response.status().is_success() {
        let status = response.status();
        let body = read_capped_error_text(response).await;
        return Err(SyncError::http(
            status,
            format!("{operation} failed: {body}"),
        ));
    }

    Ok(())
}

/// Revoke all browser pairings for the authenticated user.
pub fn unpair_all<'fut>(
    registry_url: &'fut str,
    auth_token: &'fut str,
    expected_principal_id: &'fut str,
) -> lpm_common::BoxFuture<'fut, Result<(), SyncError>> {
    Box::pin(async move {
        unpair_all_with_client(
            sync_http_client()?,
            registry_url,
            auth_token,
            expected_principal_id,
        )
        .await
    })
}

/// [`unpair_all`] over `client`, for a caller that builds its own client,
/// such as one with `.npmrc` TLS settings.
pub fn unpair_all_with_client<'fut>(
    client: &'fut reqwest::Client,
    registry_url: &'fut str,
    auth_token: &'fut str,
    expected_principal_id: &'fut str,
) -> lpm_common::BoxFuture<'fut, Result<(), SyncError>> {
    Box::pin(async move {
        let url = format!("{registry_url}/api/vault/pair/revoke-all");

        let response = client
            .post(&url)
            .bearer_auth(auth_token)
            .json(&serde_json::json!({
                "expectedPrincipalId": expected_principal_id,
            }))
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await
            .map_err(super::http::network_error)?;

        if !response.status().is_success() {
            let status = response.status();
            let body = read_capped_error_text(response).await;
            return Err(SyncError::http(status, format!("unpair failed: {body}")));
        }

        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn get_pairing_session_returns_pending_session_with_browser_key() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/api/vault/pair/ABC123"))
            .and(header("authorization", "Bearer auth-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "pending",
                "protocolVersion": 5,
                "browserPublicKey": "browser-key"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = get_pairing_session(&server.uri(), "auth-token", "ABC123")
            .await
            .expect("pairing session should parse");

        assert_eq!(result.status, "pending");
        assert_eq!(result.protocol_version, 5);
        assert_eq!(result.browser_public_key.as_deref(), Some("browser-key"));
    }

    #[tokio::test]
    async fn get_pairing_session_rejects_retired_or_missing_protocol_versions() {
        for (case, body) in [
            (
                "retired",
                serde_json::json!({
                    "status": "pending",
                    "protocolVersion": 2,
                    "browserPublicKey": "browser-key"
                }),
            ),
            (
                "retired",
                serde_json::json!({
                    "status": "pending",
                    "protocolVersion": 3,
                    "browserPublicKey": "browser-key"
                }),
            ),
            (
                "missing",
                serde_json::json!({
                    "status": "pending",
                    "browserPublicKey": "browser-key"
                }),
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/api/vault/pair/ABC123"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;

            let result = get_pairing_session(&server.uri(), "auth-token", "ABC123").await;

            let error = result.err().expect("retired pairing protocol must fail");
            if case == "retired" {
                assert!(error.to_string().contains("pairing protocol 4 or 5"));
            } else {
                assert!(error.to_string().contains("protocolVersion"));
            }
        }
    }

    #[tokio::test]
    async fn get_pairing_session_returns_body_on_non_success() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/api/vault/pair/EXPIRED"))
            .respond_with(ResponseTemplate::new(410).set_body_string("pairing expired"))
            .expect(1)
            .mount(&server)
            .await;

        let result = get_pairing_session(&server.uri(), "auth-token", "EXPIRED").await;

        assert!(
            matches!(result, Err(message) if message.to_string() == "pairing error: pairing expired")
        );
    }

    #[tokio::test]
    async fn approve_pairing_posts_wrapped_key_payload() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/api/vault/pair/ABC123"))
            .and(header("authorization", "Bearer auth-token"))
            .and(body_string_contains("\"action\":\"approve\""))
            .and(body_string_contains(
                "\"encryptedWrappingKey\":\"wrapped-key\"",
            ))
            .and(body_string_contains(
                "\"ephemeralPublicKey\":\"ephemeral-key\"",
            ))
            .and(body_string_contains("\"expectedPrincipalId\":\"user-123\""))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "success": true
            })))
            .expect(1)
            .mount(&server)
            .await;

        approve_pairing(
            &server.uri(),
            "auth-token",
            &PairingRequest {
                code: "ABC123",
                expected_principal_id: "user-123",
                protocol_version: 5,
            },
            "wrapped-key",
            "ephemeral-key",
        )
        .await
        .expect("approve pairing should succeed");
    }

    #[tokio::test]
    async fn stage_pairing_posts_only_the_cli_public_key() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/api/vault/pair/ABC123"))
            .and(header("authorization", "Bearer auth-token"))
            .and(body_string_contains("\"action\":\"stage\""))
            .and(body_string_contains(
                "\"ephemeralPublicKey\":\"ephemeral-key\"",
            ))
            .and(body_string_contains("\"expectedPrincipalId\":\"user-123\""))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "confirming"
            })))
            .expect(1)
            .mount(&server)
            .await;

        stage_pairing(
            &server.uri(),
            "auth-token",
            &PairingRequest {
                code: "ABC123",
                expected_principal_id: "user-123",
                protocol_version: 5,
            },
            "ephemeral-key",
        )
        .await
        .expect("stage pairing should succeed");
    }

    #[tokio::test]
    async fn pairing_workflow_reuses_one_http_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let server_connections = Arc::clone(&accepted_connections);

        let server = tokio::spawn(async move {
            let mut handled_requests = 0;
            while handled_requests < 3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                server_connections.fetch_add(1, Ordering::SeqCst);
                loop {
                    let mut request = Vec::new();
                    let header_end = loop {
                        let mut chunk = [0_u8; 4096];
                        let read = socket.read(&mut chunk).await.unwrap();
                        if read == 0 {
                            break None;
                        }
                        request.extend_from_slice(&chunk[..read]);
                        if let Some(offset) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(offset + 4);
                        }
                    };
                    let Some(header_end) = header_end else {
                        break;
                    };
                    let headers = String::from_utf8_lossy(&request[..header_end]);
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    while request.len() < header_end + content_length {
                        let mut chunk = [0_u8; 4096];
                        let read = socket.read(&mut chunk).await.unwrap();
                        assert_ne!(read, 0, "request body ended early");
                        request.extend_from_slice(&chunk[..read]);
                    }

                    let body = if handled_requests == 0 {
                        r#"{"status":"pending","protocolVersion":5,"browserPublicKey":"browser-key"}"#
                    } else {
                        "{}"
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                    handled_requests += 1;
                    if handled_requests == 3 {
                        return;
                    }
                }
            }
        });

        let registry_url = format!("http://{address}");
        get_pairing_session(&registry_url, "auth-token", "ABC123")
            .await
            .expect("pairing lookup should succeed");
        stage_pairing(
            &registry_url,
            "auth-token",
            &PairingRequest {
                code: "ABC123",
                expected_principal_id: "user-123",
                protocol_version: 5,
            },
            "ephemeral-key",
        )
        .await
        .expect("pairing stage should succeed");
        approve_pairing(
            &registry_url,
            "auth-token",
            &PairingRequest {
                code: "ABC123",
                expected_principal_id: "user-123",
                protocol_version: 5,
            },
            "wrapped-key",
            "ephemeral-key",
        )
        .await
        .expect("pairing approval should succeed");

        server.await.unwrap();
        assert_eq!(accepted_connections.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn unpair_all_returns_body_on_failure() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/api/vault/pair/revoke-all"))
            .and(header("authorization", "Bearer auth-token"))
            .and(body_string_contains("\"expectedPrincipalId\":\"user-123\""))
            .respond_with(ResponseTemplate::new(500).set_body_string("vault revoke failed"))
            .expect(1)
            .mount(&server)
            .await;

        let result = unpair_all(&server.uri(), "auth-token", "user-123").await;

        assert!(
            matches!(result, Err(message) if message.to_string() == "unpair failed: vault revoke failed")
        );
    }
}
