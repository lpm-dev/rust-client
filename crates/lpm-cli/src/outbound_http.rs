//! The errors of requests LPM sends itself rather than through
//! `lpm_registry::RegistryClient`: npm publishing and staging, OIDC
//! exchanges and Sigstore signing.

use lpm_common::LpmError;
use std::borrow::Cow;

/// The most of a server's answer a message looks at. A message shows at
/// most [`SERVER_TEXT_MAX_CHARS`] of it, so the rest is never needed.
const SERVER_TEXT_SCANNED_BYTES: usize = 64 * 1024;
const SERVER_TEXT_MAX_CHARS: usize = 600;

/// A request that got no answer, as the error a command reports. A client
/// LPM couldn't prepare, such as one whose `.npmrc` certificate doesn't
/// load, keeps its own error; anything else is the network's, with
/// `context` naming what was sent.
pub(crate) fn request_error(
    context: &str,
    error: lpm_http::ReplayableRequestError<LpmError>,
) -> LpmError {
    match error {
        lpm_http::ReplayableRequestError::Client(error) => error,
        other => LpmError::Network(format!("{context}: {other}")),
    }
}

/// A capped read of an answer that failed, as `{prefix}` and what went
/// wrong. An answer over its cap is the server's, and one LPM can't use;
/// a read that broke off is the network's.
pub(crate) fn body_error(prefix: &str, error: &lpm_http::ResponseBodyError) -> LpmError {
    match error {
        lpm_http::ResponseBodyError::Read(read) => LpmError::Network(format!(
            "{prefix}body read error: {}",
            lpm_http::display_error(read)
        )),
        too_large => LpmError::Registry(format!("{prefix}{too_large}")),
    }
}

/// A registry's refusal, under the code its status means: a 401 is a
/// credential the registry didn't take, a 403 one that may not do this, a
/// 404 something the registry doesn't have, a 429 a rate limit with the
/// wait `Retry-After` asks for, and any other status the registry's own.
pub(crate) fn refusal_error(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    message: String,
) -> LpmError {
    match status.as_u16() {
        401 => LpmError::CredentialRequired(message),
        403 => LpmError::Forbidden(message),
        404 => LpmError::NotFound(message),
        429 => LpmError::RateLimited {
            retry_after_secs: retry_after_secs(headers),
        },
        _ => LpmError::Registry(message),
    }
}

/// The seconds a 429's `Retry-After` asks to wait, given in seconds or as
/// an HTTP date, and 1 when it says neither.
pub(crate) fn retry_after_secs(headers: &reqwest::header::HeaderMap) -> u64 {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            let value = value.trim();
            value.parse::<u64>().ok().or_else(|| {
                let at = httpdate::parse_http_date(value).ok()?;
                Some(
                    at.duration_since(std::time::SystemTime::now())
                        .map_or(1, |wait| wait.as_secs().max(1)),
                )
            })
        })
        .unwrap_or(1)
}

/// What a server said about a request, fit for an error message: without
/// the credentials the request carried (`secrets`), as sent or as a server
/// may quote them back (percent-encoded or JSON-escaped), without any URL's
/// userinfo or query, and on one terminal row of at most 600 characters.
pub(crate) fn server_text(raw: &str, secrets: &[&str]) -> String {
    let scanned = scanned_prefix(raw);
    let redacted = redact_secret_forms(scanned, secrets);
    let redacted = lpm_http::redact_urls_in_text(&redacted);
    let shown = lpm_common::sanitize_server_text(&redacted, SERVER_TEXT_MAX_CHARS);
    // Sanitizing drops control characters, which can join a secret a
    // server split with them.
    redact_secret_forms(&shown, secrets).into_owned()
}

/// The start of `raw` a message can show. A longer answer is cut where
/// whitespace starts, never inside a token, so a secret that runs past the
/// cut can't be left half there for the redaction to miss.
fn scanned_prefix(raw: &str) -> &str {
    if raw.len() <= SERVER_TEXT_SCANNED_BYTES {
        return raw;
    }
    let cut = &raw[..raw.floor_char_boundary(SERVER_TEXT_SCANNED_BYTES)];
    cut.rfind(char::is_whitespace)
        .map_or(cut, |end| &cut[..end])
}

fn redact_secret_forms<'a>(text: &'a str, secrets: &[&str]) -> Cow<'a, str> {
    let mut redacted = Cow::Borrowed(text);
    for secret in secrets.iter().copied().filter(|secret| !secret.is_empty()) {
        redacted = redact_owned(redacted, secret);
        let percent_encoded = urlencoding::encode(secret);
        if percent_encoded != secret {
            redacted = redact_owned(redacted, &percent_encoded);
        }
        if secret
            .bytes()
            .any(|byte| byte == b'"' || byte == b'\\' || byte < 0x20)
            && let Ok(quoted) = serde_json::to_string(secret)
        {
            redacted = redact_owned(redacted, &quoted[1..quoted.len() - 1]);
        }
    }
    redacted
}

fn redact_owned<'a>(text: Cow<'a, str>, secret: &str) -> Cow<'a, str> {
    match lpm_common::redact_exact_secret(&text, secret) {
        Cow::Borrowed(_) => text,
        Cow::Owned(redacted) => Cow::Owned(redacted),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_text_leaves_out_secrets_quoted_back_in_any_encoding() {
        let secret = "tok+en/with \"quote\"";
        let percent = urlencoding::encode(secret).into_owned();
        let json = serde_json::to_string(secret).unwrap();
        let raw = format!("exact {secret} percent {percent} json {json}");

        let shown = server_text(&raw, &[secret]);

        assert!(!shown.contains("tok+en"), "{shown}");
        assert!(!shown.contains(&percent), "{shown}");
        assert!(!shown.contains("with \\\"quote"), "{shown}");
        assert!(shown.contains("exact <redacted>"), "{shown}");
    }

    #[test]
    fn server_text_leaves_out_url_userinfo_and_query() {
        let shown = server_text(
            "see https://user:hunter2@proxy.example/debug?sig=abc123 for details",
            &[],
        );

        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(!shown.contains("sig=abc123"), "{shown}");
        assert!(shown.contains("proxy.example/debug"), "{shown}");
    }

    #[test]
    fn server_text_is_one_bounded_row() {
        let shown = server_text(
            &format!("first\nsecond\u{1b}[2J {}", "x".repeat(10_000)),
            &[],
        );

        assert!(!shown.contains('\n'), "{shown}");
        assert!(!shown.contains('\u{1b}'), "{shown}");
        assert!(shown.chars().count() <= SERVER_TEXT_MAX_CHARS, "{shown}");
    }

    #[test]
    fn server_text_redacts_a_secret_a_control_character_split() {
        let shown = server_text("token npm_se\u{7}cret here", &["npm_secret"]);

        assert!(!shown.contains("npm_secret"), "{shown}");
    }

    #[test]
    fn server_text_never_shows_half_a_secret_cut_at_the_scan_limit() {
        let secret = "npm_0123456789abcdef";
        let padding = " ".repeat(SERVER_TEXT_SCANNED_BYTES - 6);
        let raw = format!("{padding}{secret} trailing");

        let shown = server_text(&raw, &[secret]);

        assert!(!shown.contains("npm_01"), "{shown}");
    }

    #[test]
    fn a_refusal_takes_the_code_its_status_means() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::RETRY_AFTER, "7".parse().unwrap());
        let code = |status: u16| {
            refusal_error(
                reqwest::StatusCode::from_u16(status).unwrap(),
                &headers,
                "refused".into(),
            )
        };

        assert_eq!(code(401).error_code(), "auth_required");
        assert_eq!(code(403).error_code(), "forbidden");
        assert_eq!(code(404).error_code(), "not_found");
        assert!(matches!(
            code(429),
            LpmError::RateLimited {
                retry_after_secs: 7
            }
        ));
        assert_eq!(code(409).error_code(), "registry");
        assert_eq!(code(500).error_code(), "registry");
    }

    #[test]
    fn retry_after_reads_seconds_or_an_http_date_and_defaults_to_one() {
        let mut headers = reqwest::header::HeaderMap::new();
        assert_eq!(retry_after_secs(&headers), 1);
        headers.insert(reqwest::header::RETRY_AFTER, "42".parse().unwrap());
        assert_eq!(retry_after_secs(&headers), 42);
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(120);
        headers.insert(
            reqwest::header::RETRY_AFTER,
            httpdate::fmt_http_date(later).parse().unwrap(),
        );
        assert!((100..=120).contains(&retry_after_secs(&headers)));
    }

    #[test]
    fn a_body_over_its_cap_is_the_servers_and_keeps_its_prefix() {
        let error = body_error(
            "npm publish response ",
            &lpm_http::ResponseBodyError::StreamedTooLarge { cap: 10 },
        );

        assert!(matches!(&error, LpmError::Registry(_)), "{error:?}");
        assert_eq!(
            error.to_string(),
            "registry error: npm publish response streamed body exceeds cap 10"
        );
    }

    #[test]
    fn a_request_whose_client_failed_keeps_the_clients_error() {
        let error = request_error(
            "npm publish request failed",
            lpm_http::ReplayableRequestError::Client(LpmError::Cert("bad CA".into())),
        );
        assert!(matches!(error, LpmError::Cert(_)), "{error:?}");

        let error = request_error(
            "npm publish request failed",
            lpm_http::ReplayableRequestError::<LpmError>::Timeout,
        );
        assert_eq!(
            error.to_string(),
            "network error: npm publish request failed: request timed out"
        );
    }
}
