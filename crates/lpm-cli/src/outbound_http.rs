//! The errors of requests LPM sends itself rather than through
//! `lpm_registry::RegistryClient`: npm publishing and staging, OIDC
//! exchanges and Sigstore signing.

use lpm_common::LpmError;
use std::borrow::Cow;

/// The most of a server's answer a message looks at. A message shows at
/// most 600 characters of it, so the rest is never needed.
const SERVER_TEXT_SCANNED_BYTES: usize = 64 * 1024;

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
/// 404 something the registry doesn't have, a 429 the rate limit
/// [`rate_limit_error`] describes, and any other status the registry's own.
pub(crate) fn refusal_error(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    message: String,
) -> LpmError {
    match status.as_u16() {
        401 => LpmError::CredentialRequired(message),
        403 => LpmError::Forbidden(message),
        404 => LpmError::NotFound(message),
        429 => rate_limit_error(retry_after_secs(headers), message),
        _ => LpmError::Registry(message),
    }
}

/// A 429 that `message` describes. With the wait a `Retry-After` gave, it's
/// a rate limit, whose error carries the wait and no message, so `message`
/// is shown as a warning; without one it's an HTTP 429 that says
/// `message`, since LPM can't name a wait the server didn't.
pub(crate) fn rate_limit_error(retry_after_secs: Option<u64>, message: String) -> LpmError {
    match retry_after_secs {
        Some(retry_after_secs) => {
            crate::output::warn(&message);
            LpmError::RateLimited { retry_after_secs }
        }
        None => LpmError::Http {
            status: 429,
            message,
        },
    }
}

/// The seconds a 429's `Retry-After` asks to wait, given in seconds or as
/// an HTTP date, or None when it has neither.
pub(crate) fn retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let value = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    value.parse::<u64>().ok().or_else(|| {
        let at = httpdate::parse_http_date(value).ok()?;
        Some(
            at.duration_since(std::time::SystemTime::now())
                .map_or(1, |wait| wait.as_secs().max(1)),
        )
    })
}

/// What a server said about a request, fit for an error message: without
/// the credentials the request carried (`secrets`) in any form
/// [`SecretForms`] knows, without any URL's userinfo or query, and on one
/// terminal row of at most 600 characters. The order is
/// [`lpm_registry::registry_text_without_secrets`]'s, the one that can't
/// leave part of a secret behind.
pub(crate) fn server_text(raw: &str, secrets: &[&str]) -> String {
    let forms = SecretForms::new(secrets);
    let forms: Vec<&str> = forms.0.iter().map(String::as_str).collect();
    lpm_registry::registry_text_without_secrets(scanned_prefix(raw), &forms)
}

/// The start of `raw` a message can show. A longer answer is cut where
/// whitespace starts, never inside a token, and one with no whitespace
/// before the cut is dropped whole: what's left of a secret that runs past
/// the cut is no longer one the redaction can find.
fn scanned_prefix(raw: &str) -> &str {
    if raw.len() <= SERVER_TEXT_SCANNED_BYTES {
        return raw;
    }
    let cut = &raw[..raw.floor_char_boundary(SERVER_TEXT_SCANNED_BYTES)];
    cut.rfind(char::is_whitespace).map_or("", |end| &cut[..end])
}

/// `value`, a successful answer LPM shows as data, with the request's
/// credentials (`secrets`) taken out of every string and key in it, in any
/// form [`SecretForms`] knows.
pub(crate) fn redact_secrets_in_json(value: &mut serde_json::Value, secrets: &[&str]) {
    let forms = SecretForms::new(secrets);
    if !forms.is_empty() {
        forms.redact_json(value);
    }
}

/// The ways a server may quote a request's credentials back: as sent;
/// percent-encoded with upper- or lowercase hex, a space as `%20` or `+`;
/// and JSON-escaped, a `/` as is or as `\/`.
struct SecretForms(Vec<String>);

impl SecretForms {
    fn new(secrets: &[&str]) -> Self {
        let mut forms: Vec<String> = Vec::with_capacity(secrets.len() * 4);
        let mut add = |form: String| {
            if !forms.contains(&form) {
                forms.push(form);
            }
        };
        for &secret in secrets.iter().filter(|secret| !secret.is_empty()) {
            add(secret.to_owned());
            let upper = urlencoding::encode(secret);
            if upper != secret {
                let lower = lowercase_percent_hex(&upper);
                for encoded in [upper.into_owned(), lower] {
                    if encoded.contains("%20") {
                        add(encoded.replace("%20", "+"));
                    }
                    add(encoded);
                }
            }
            if let Ok(quoted) = serde_json::to_string(secret) {
                let escaped = &quoted[1..quoted.len() - 1];
                if escaped.contains('/') {
                    add(escaped.replace('/', "\\/"));
                }
                add(escaped.to_owned());
            }
        }
        Self(forms)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn redact<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut redacted = Cow::Borrowed(text);
        for form in &self.0 {
            if let Cow::Owned(replaced) = lpm_common::redact_exact_secret(&redacted, form) {
                redacted = Cow::Owned(replaced);
            }
        }
        redacted
    }

    fn redact_json(&self, value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(text) => {
                if let Cow::Owned(redacted) = self.redact(text) {
                    *text = redacted;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    self.redact_json(item);
                }
            }
            serde_json::Value::Object(map) => {
                if map
                    .keys()
                    .any(|key| matches!(self.redact(key), Cow::Owned(_)))
                {
                    *map = std::mem::take(map)
                        .into_iter()
                        .map(|(key, value)| (self.redact(&key).into_owned(), value))
                        .collect();
                }
                for item in map.values_mut() {
                    self.redact_json(item);
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
        }
    }
}

/// `encoded` with each `%XX` escape's hex digits in lowercase.
fn lowercase_percent_hex(encoded: &str) -> String {
    let mut lower = String::with_capacity(encoded.len());
    let mut digits_left = 0_u8;
    for ch in encoded.chars() {
        if digits_left > 0 {
            lower.push(ch.to_ascii_lowercase());
            digits_left -= 1;
        } else {
            digits_left = if ch == '%' { 2 } else { 0 };
            lower.push(ch);
        }
    }
    lower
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
        assert!(shown.chars().count() <= 600, "{shown}");
    }

    #[test]
    fn server_text_leaves_out_a_secret_quoted_back_with_lowercase_hex_plus_for_space_or_escaped_slashes()
     {
        let secret = "tok/en with:space";
        let upper = urlencoding::encode(secret).into_owned();
        let lower = upper
            .split('%')
            .enumerate()
            .map(|(index, part)| {
                if index == 0 {
                    part.to_owned()
                } else {
                    let (hex, rest) = part.split_at(2);
                    format!("%{}{rest}", hex.to_ascii_lowercase())
                }
            })
            .collect::<String>();
        let plus = upper.replace("%20", "+");
        let lower_plus = lower.replace("%20", "+");
        let escaped_slash = secret.replace('/', "\\/");

        for quoted in [lower, plus, lower_plus, escaped_slash] {
            let shown = server_text(&format!("echo {quoted} end"), &[secret]);

            assert_eq!(shown, "echo <redacted> end", "{quoted}");
        }
    }

    #[test]
    fn server_text_redacts_a_secret_split_by_a_zero_width_space() {
        let shown = server_text("token npm_se\u{200b}cret here", &["npm_secret"]);

        assert_eq!(shown, "token <redacted> here");
    }

    #[test]
    fn server_text_never_shows_part_of_a_secret_an_escape_sequence_split_where_the_message_is_cut()
    {
        let secret = "npm_0123456789abcdef";
        let (head, tail) = secret.split_at(9);
        // 118 words put the secret at character 590, inside the 600 shown.
        let padding = "word ".repeat(118);

        let shown = server_text(&format!("{padding}{head}\u{1b}[31m{tail} end"), &[secret]);

        assert!(!shown.contains("npm_0"), "{shown}");
    }

    #[test]
    fn server_text_leaves_out_a_bearer_in_a_url_path_and_the_query_after_it() {
        let shown = server_text(
            "see https://proxy.example/debug/npm_secret?sig=abc123 now",
            &["npm_secret"],
        );

        assert!(!shown.contains("npm_secret"), "{shown}");
        assert!(!shown.contains("abc123"), "{shown}");
        assert!(shown.contains("https://proxy.example/debug/"), "{shown}");
    }

    #[test]
    fn server_text_drops_a_token_the_scan_limit_cuts_when_no_whitespace_comes_before_it() {
        let secret = "npm_0123456789abcdef";
        let reset = "\u{1b}[0m";
        let padding = reset.repeat((SERVER_TEXT_SCANNED_BYTES - 6) / reset.len());
        let padding = format!(
            "{padding}{}",
            "x".repeat(SERVER_TEXT_SCANNED_BYTES - 6 - padding.len())
        );

        let shown = server_text(&format!("{padding}{secret} trailing"), &[secret]);

        assert!(!shown.contains("npm_01"), "{shown}");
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
    fn a_rate_limit_without_retry_after_is_http_429_with_its_context() {
        let error = refusal_error(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            &reqwest::header::HeaderMap::new(),
            "npm stage list failed: npm rate limit exceeded. Wait and try again.".into(),
        );

        assert_eq!(error.error_code(), "http", "{error:?}");
        assert_eq!(error.http_status(), Some(429), "{error:?}");
        assert!(
            error.to_string().contains("npm rate limit exceeded"),
            "{error}"
        );
    }

    #[test]
    fn a_rate_limit_whose_retry_after_is_unreadable_invents_no_wait() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::RETRY_AFTER, "soon".parse().unwrap());

        let error = refusal_error(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            &headers,
            "npm metadata preflight failed with HTTP 429".into(),
        );

        assert_eq!(error.error_code(), "http", "{error:?}");
    }

    #[test]
    fn retry_after_reads_seconds_or_an_http_date_and_nothing_else() {
        let mut headers = reqwest::header::HeaderMap::new();
        assert_eq!(retry_after_secs(&headers), None);
        headers.insert(reqwest::header::RETRY_AFTER, "soon".parse().unwrap());
        assert_eq!(retry_after_secs(&headers), None);
        headers.insert(reqwest::header::RETRY_AFTER, "42".parse().unwrap());
        assert_eq!(retry_after_secs(&headers), Some(42));
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(120);
        headers.insert(
            reqwest::header::RETRY_AFTER,
            httpdate::fmt_http_date(later).parse().unwrap(),
        );
        assert!(retry_after_secs(&headers).is_some_and(|secs| (100..=120).contains(&secs)));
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
