//! Reading a cache server's answers: bounded bodies, limits, and refusals.

use super::*;

pub(super) const MAX_REMOTE_STATUS_BYTES: u64 = 64 * 1024;
/// Read a status or error body of at most `MAX_REMOTE_STATUS_BYTES`, giving
/// up once it stops arriving for `idle`.
pub(super) async fn read_remote_status_body(
    response: reqwest::Response,
    idle: Duration,
) -> Result<serde_json::Value, String> {
    let bytes = read_remote_status_bytes(response, idle).await?;
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("remote cache status returned invalid JSON: {error}"))
}

/// The cache server's answer, or the token's rejection: HTTP 401, or, for a
/// Vercel browser login (`browser_login`), Vercel's 403 with `invalidToken`,
/// which a refresh can get past. Any other 403 comes back as it was, read.
pub(super) async fn answer_or_rejection(
    response: reqwest::Response,
    browser_login: bool,
    idle: Duration,
) -> Result<reqwest::Response, RemoteCacheRequestError> {
    let status = response.status();
    if status == StatusCode::UNAUTHORIZED {
        return Err(RemoteCacheRequestError::Unauthorized);
    }
    if status != StatusCode::FORBIDDEN || !browser_login {
        return Ok(response);
    }
    let headers = response.headers().clone();
    let body = read_remote_status_bytes(response, idle)
        .await
        .map_err(RemoteCacheRequestError::Message)?;
    let token_rejected = serde_json::from_slice::<serde_json::Value>(&body)
        .is_ok_and(|body| body["error"]["invalidToken"].as_bool() == Some(true));
    if token_rejected {
        return Err(RemoteCacheRequestError::Unauthorized);
    }
    let mut read = http::Response::new(body);
    *read.status_mut() = status;
    *read.headers_mut() = headers;
    Ok(reqwest::Response::from(read))
}

pub(super) async fn read_remote_status_bytes(
    mut response: reqwest::Response,
    idle: Duration,
) -> Result<Vec<u8>, String> {
    let limit = MAX_REMOTE_STATUS_BYTES as usize;
    let content_length = response.content_length();
    if content_length.is_some_and(|length| length > MAX_REMOTE_STATUS_BYTES) {
        return Err(status_body_too_large());
    }
    let mut bytes = Vec::with_capacity(content_length.unwrap_or(0) as usize);
    while let Some(chunk) = tokio::time::timeout(idle, response.chunk())
        .await
        .map_err(|_| {
            format!(
                "remote cache response stalled: nothing arrived for {}",
                format_wait(idle)
            )
        })?
        .map_err(|error| format!("failed to read remote cache status response: {error}"))?
    {
        if bytes.len() + chunk.len() > limit {
            return Err(status_body_too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) fn status_body_too_large() -> String {
    format!(
        "remote cache status response exceeds the {} limit",
        format_bytes(MAX_REMOTE_STATUS_BYTES)
    )
}

/// Reads a 429's message and wait: `Retry-After`, in seconds or as a date,
/// else the body's `retryAfter` seconds, else a minute; at least a second and
/// at most a day.
pub(super) async fn read_limit_reached(
    response: reqwest::Response,
    idle: Duration,
) -> LimitReached {
    let header_wait = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| parse_retry_after(value, SystemTime::now()));
    let body = read_remote_status_body(response, idle).await.ok();
    // The LPM.dev Registry's error is a string, Vercel's an object with a
    // message, and the GitHub Actions cache's a Twirp error's `msg`.
    let message = body
        .as_ref()
        .and_then(|body| {
            body.get("error")
                .and_then(|error| error.as_str().or_else(|| error.get("message")?.as_str()))
                .or_else(|| body.get("msg")?.as_str())
        })
        .unwrap_or("remote cache limit reached")
        .to_owned();
    let wait = header_wait
        .or_else(|| {
            body.as_ref()
                .and_then(|body| body.get("retryAfter"))
                .and_then(serde_json::Value::as_f64)
                .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
        })
        .unwrap_or(DEFAULT_LIMIT_PAUSE)
        .clamp(Duration::from_secs(1), MAX_LIMIT_PAUSE);
    LimitReached { message, wait }
}

pub(super) fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or(Duration::ZERO))
}

/// A wait in the largest whole unit that fits, rounded up.
pub(super) fn format_wait(wait: Duration) -> String {
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    let (count, unit) = if seconds < 60 {
        (seconds, "second")
    } else if seconds < 60 * 60 {
        (seconds.div_ceil(60), "minute")
    } else {
        (seconds.div_ceil(60 * 60), "hour")
    };
    if count == 1 {
        format!("1 {unit}")
    } else {
        format!("{count} {unit}s")
    }
}

impl RemoteCacheClient {
    pub(super) async fn http_error(&self, response: reqwest::Response, operation: &str) -> String {
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            let limit = read_limit_reached(response, self.idle_timeout).await;
            return format!(
                "{}; try again in {}",
                limit.message,
                format_wait(limit.wait)
            );
        }
        let refusal = self.read_refusal(response, operation).await;
        if operation == "status" {
            refusal.detail
        } else {
            format!("{}; continuing without it", refusal.detail)
        }
    }

    pub(super) async fn read_refusal(
        &self,
        response: reqwest::Response,
        operation: &str,
    ) -> Refusal {
        let status = response.status();
        let body = if matches!(status, StatusCode::FORBIDDEN | StatusCode::PAYMENT_REQUIRED) {
            read_remote_status_body(response, self.idle_timeout)
                .await
                .ok()
        } else {
            None
        };
        match self.provider {
            RemoteCacheProvider::Lpm => lpm_refusal(status, body.as_ref(), operation),
            RemoteCacheProvider::Vercel => self.vercel_refusal(status, body.as_ref(), operation),
            RemoteCacheProvider::Github => Refusal {
                detail: format!(
                    "GitHub Actions cache {operation} returned HTTP {}",
                    status.as_u16()
                ),
                code: None,
                token_rejected: false,
            },
        }
    }

    /// Whether a refresh may follow Vercel's 403 with `invalidToken`, which
    /// is how it refuses an expired or revoked token: only a browser login
    /// has anything to refresh.
    pub(super) fn refreshes_on_vercel_rejection(&self) -> bool {
        matches!(self.auth, RemoteCacheAuth::VercelBrowserLogin(_))
    }

    /// What a token the server still refuses after any refresh is called:
    /// `lpm_message` for the `lpm` provider, Vercel's own words for Vercel.
    pub(super) fn token_refused(&self, lpm_message: &'static str) -> String {
        match self.provider {
            RemoteCacheProvider::Lpm => lpm_message.to_string(),
            RemoteCacheProvider::Vercel => self.vercel_rejection(),
            RemoteCacheProvider::Github => format!(
                "the GitHub Actions cache rejected {}; it may have expired",
                self.credential
            ),
        }
    }

    pub(super) fn vercel_rejection(&self) -> String {
        if self.credential == STORED_VERCEL_LOGIN {
            format!(
                "Vercel rejected {}; run `lpm login --vercel` again",
                self.credential
            )
        } else {
            format!(
                "Vercel rejected {}; check that it is valid and hasn't expired",
                self.credential
            )
        }
    }

    /// Vercel's refusals: `{"error": {"code", "message"}}`, with
    /// `invalidToken` set when the token itself is no good.
    pub(super) fn vercel_refusal(
        &self,
        status: StatusCode,
        body: Option<&serde_json::Value>,
        operation: &str,
    ) -> Refusal {
        let error = body.and_then(|body| body.get("error"));
        let code = error
            .and_then(|error| error.get("code"))
            .and_then(serde_json::Value::as_str);
        let token_rejected = error
            .and_then(|error| error.get("invalidToken"))
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        let credential = self.credential;
        let detail = if token_rejected {
            self.vercel_rejection()
        } else if status == StatusCode::PAYMENT_REQUIRED {
            "Vercel Remote Cache needs a payment method for this team; update it in the team's billing settings".to_string()
        } else {
            match code {
                Some("remote_caching_disabled") => {
                    "Vercel Remote Cache is disabled for this team; turn it on in the team's settings".to_string()
                }
                Some("remote_caching_over_limit") => {
                    "Vercel Remote Cache reached the team's usage limit".to_string()
                }
                Some("remote_caching_paused") => {
                    "Vercel Remote Cache is paused because the team reached its spend cap".to_string()
                }
                _ if status == StatusCode::FORBIDDEN => match &self.team {
                    Some(team) => format!(
                        "Vercel refused {credential} access to team {team}'s remote cache; check the team and the token's scope"
                    ),
                    None => format!(
                        "Vercel refused {credential} access to the remote cache; set remoteCache.team to the team the token belongs to"
                    ),
                },
                _ => format!("remote cache {operation} returned HTTP {}", status.as_u16()),
            }
        };
        Refusal {
            detail,
            code: code.map(ToOwned::to_owned),
            token_rejected,
        }
    }
}

/// The code the cache server gives an upload it couldn't make room for:
/// a smaller or later upload may still fit.
pub(super) const QUOTA_EXCEEDED_CODE: &str = "REMOTE_CACHE_QUOTA_EXCEEDED";

/// A refused remote cache request: what to tell the user, the server's code
/// for it, if any, and whether the token itself was refused, which no later
/// request can get past.
pub(super) struct Refusal {
    pub(super) detail: String,
    pub(super) code: Option<String>,
    pub(super) token_rejected: bool,
}

/// The LPM.dev Registry's refusals: `{"error", "code", "status"}`.
pub(super) fn lpm_refusal(
    status: StatusCode,
    body: Option<&serde_json::Value>,
    operation: &str,
) -> Refusal {
    let code = body
        .and_then(|body| body.get("code"))
        .and_then(serde_json::Value::as_str);
    let cache_status = body
        .and_then(|body| body.get("status"))
        .and_then(serde_json::Value::as_str);
    let detail = if status == StatusCode::PAYMENT_REQUIRED && code == Some("ORG_BILLING_LAPSED") {
        "remote cache is unavailable because organization billing requires attention; restore the subscription".to_string()
    } else if status == StatusCode::FORBIDDEN {
        match cache_status {
            Some("paused") => "remote cache is paused; check the cache settings".to_string(),
            Some("disabled") => {
                "remote cache is disabled; check the plan and cache settings".to_string()
            }
            Some("over_limit") => {
                "remote cache quota was exceeded; free cache space or enable overage".to_string()
            }
            _ => "remote cache authorization failed; check the token permissions".to_string(),
        }
    } else {
        format!("remote cache {operation} returned HTTP {}", status.as_u16())
    };
    Refusal {
        detail,
        code: code.map(ToOwned::to_owned),
        token_rejected: false,
    }
}

/// The value of an artifact header, if it's text.
pub(super) fn artifact_header(response: &reqwest::Response, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response whose body arrives as the given chunks, without a
    /// `Content-Length`.
    async fn chunked_status_response(chunks: Vec<Vec<u8>>) -> reqwest::Response {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            while socket.read_line(&mut line).await.unwrap() > 2 {
                line.clear();
            }
            let socket = socket.get_mut();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            for chunk in chunks {
                socket
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                socket.write_all(&chunk).await.unwrap();
                socket.write_all(b"\r\n").await.unwrap();
            }
            socket.write_all(b"0\r\n\r\n").await.unwrap();
        });
        reqwest::Client::new()
            .get(format!("http://{address}/status"))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn remote_status_body_accepts_valid_json_at_the_exact_size_limit() {
        let prefix = br#"{"padding":""#;
        let suffix = br#""}"#;
        let padding = MAX_REMOTE_STATUS_BYTES as usize - prefix.len() - suffix.len();
        let mut body = Vec::with_capacity(MAX_REMOTE_STATUS_BYTES as usize);
        body.extend_from_slice(prefix);
        body.resize(body.len() + padding, b'x');
        body.extend_from_slice(suffix);
        let chunks = body.chunks(16 * 1024).map(<[u8]>::to_vec).collect();

        let decoded = read_remote_status_body(
            chunked_status_response(chunks).await,
            REMOTE_CACHE_IDLE_TIMEOUT,
        )
        .await
        .unwrap();

        assert_eq!(decoded["padding"].as_str().unwrap().len(), padding);
    }

    #[tokio::test]
    async fn remote_status_body_rejects_a_chunk_that_crosses_the_size_limit() {
        let chunks = vec![b"{".to_vec(), vec![b'x'; MAX_REMOTE_STATUS_BYTES as usize]];

        let error = read_remote_status_body(
            chunked_status_response(chunks).await,
            REMOTE_CACHE_IDLE_TIMEOUT,
        )
        .await
        .unwrap_err();

        assert!(error.contains("exceeds"), "{error}");
    }

    #[test]
    fn retry_after_reads_seconds_and_dates() {
        let now = httpdate::parse_http_date("Sun, 11 Oct 2026 12:00:00 GMT").unwrap();

        assert_eq!(
            parse_retry_after(" 42 ", now),
            Some(Duration::from_secs(42))
        );
        assert_eq!(
            parse_retry_after("Sun, 11 Oct 2026 12:01:30 GMT", now),
            Some(Duration::from_secs(90))
        );
        assert_eq!(
            parse_retry_after("Sun, 11 Oct 2026 11:59:00 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("soon", now), None);
        assert_eq!(parse_retry_after("-5", now), None);
    }

    #[test]
    fn waits_read_in_their_largest_unit_rounded_up() {
        for (seconds, expected) in [
            (0.5, "1 second"),
            (1.0, "1 second"),
            (42.0, "42 seconds"),
            (60.0, "1 minute"),
            (61.0, "2 minutes"),
            (3_600.0, "1 hour"),
            (86_339.0, "24 hours"),
        ] {
            assert_eq!(format_wait(Duration::from_secs_f64(seconds)), expected);
        }
    }

    async fn limit_from(response: wiremock::ResponseTemplate) -> LimitReached {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(response)
            .mount(&server)
            .await;
        let response = reqwest::get(server.uri()).await.unwrap();
        read_limit_reached(response, REMOTE_CACHE_IDLE_TIMEOUT).await
    }

    #[tokio::test]
    async fn a_limit_waits_as_long_as_the_server_asks_within_a_second_and_a_day() {
        let limited = || {
            wiremock::ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "error": "Remote cache limit reached: 300 uploads a minute",
                "retryAfter": 30,
            }))
        };

        let from_header = limit_from(limited().insert_header("retry-after", "42")).await;
        assert_eq!(
            from_header.message,
            "Remote cache limit reached: 300 uploads a minute"
        );
        assert_eq!(from_header.wait, Duration::from_secs(42));
        assert_eq!(
            limit_from(limited()).await.wait,
            Duration::from_secs(30),
            "without the header, the body's retryAfter"
        );
        assert_eq!(
            limit_from(limited().insert_header("retry-after", "0"))
                .await
                .wait,
            Duration::from_secs(1)
        );
        assert_eq!(
            limit_from(limited().insert_header("retry-after", "604800"))
                .await
                .wait,
            MAX_LIMIT_PAUSE
        );

        let bare = limit_from(wiremock::ResponseTemplate::new(429)).await;
        assert_eq!(bare.message, "remote cache limit reached");
        assert_eq!(bare.wait, DEFAULT_LIMIT_PAUSE);
    }
}
