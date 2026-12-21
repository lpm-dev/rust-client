//! What LPM shows of the answers to requests it sends itself rather than
//! through `lpm_registry::RegistryClient`, for npm publishing and staging,
//! OIDC exchanges and Sigstore signing: their errors, and the fields of a
//! successful answer a command documents.

use lpm_common::LpmError;
#[cfg(test)]
use lpm_registry::SERVER_TEXT_SCANNED_BYTES;
pub(crate) use lpm_registry::{KnownSecrets, scanned_text, server_text};
use std::borrow::Cow;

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

/// The seconds `Retry-After` asks to wait, given in seconds or as
/// an HTTP date, rounded up so a wait never ends before the time it names,
/// or None when it has neither.
pub(crate) fn retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    retry_after_secs_at(headers, std::time::SystemTime::now())
}

fn retry_after_secs_at(
    headers: &reqwest::header::HeaderMap,
    now: std::time::SystemTime,
) -> Option<u64> {
    let value = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    value.parse::<u64>().ok().or_else(|| {
        let at = httpdate::parse_http_date(value).ok()?;
        Some(at.duration_since(now).map_or(1, |wait| {
            (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1)
        }))
    })
}

/// Why a server refused a request, in its own words: the first of the
/// answer's `error`, `message`, `detail`, `reason` and `title` that holds
/// text, or the answer itself when it isn't JSON. What a refusal is read
/// as and what a message shows of it both come from here, so they can't
/// disagree.
pub(crate) fn refusal_reason<'a>(
    answer: Option<&'a serde_json::Value>,
    body: &'a [u8],
) -> Cow<'a, str> {
    match answer {
        Some(answer) => Cow::Borrowed(lpm_registry::registry_error_message(answer).unwrap_or("")),
        None => String::from_utf8_lossy(lpm_common::strip_utf8_bom_bytes(body)),
    }
}

/// The fields of a successful answer that a command documents, `fields`,
/// with each one fit to show: a string as [`KnownSecrets::server_text`]
/// leaves it, a number as it is unless its digits are one of the secrets.
/// Anything else the answer holds, and a documented field of another
/// type, is left out, so nothing the command doesn't describe reaches its
/// output.
pub(crate) fn documented_fields(
    answer: &serde_json::Value,
    fields: &[&str],
    secrets: &KnownSecrets,
) -> serde_json::Value {
    let mut kept = serde_json::Map::new();
    let Some(answer) = answer.as_object() else {
        return serde_json::Value::Object(kept);
    };
    for &field in fields {
        let value = match answer.get(field) {
            Some(serde_json::Value::String(text)) => {
                serde_json::Value::String(secrets.server_text(text))
            }
            Some(serde_json::Value::Number(number)) if secrets.is_one(&number.to_string()) => {
                serde_json::Value::String(REDACTED.to_owned())
            }
            Some(serde_json::Value::Number(number)) => serde_json::Value::Number(number.clone()),
            _ => continue,
        };
        kept.insert(field.to_owned(), value);
    }
    serde_json::Value::Object(kept)
}

const REDACTED: &str = "<redacted>";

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
    fn server_text_leaves_out_a_secret_percent_encoded_with_mixed_case_hex() {
        let shown = server_text("echo tok%2fen%3Ax end", &["tok/en:x"]);

        assert_eq!(shown, "echo <redacted> end");
    }

    #[test]
    fn server_text_leaves_out_a_base64_token_with_only_some_characters_encoded() {
        let shown = server_text("echo ab+cd%2Bef/gh%2F%3D end", &["ab+cd+ef/gh/="]);

        assert_eq!(shown, "echo <redacted> end");
    }

    #[test]
    fn server_text_leaves_out_a_secret_quoted_back_with_html_entities_or_json_unicode_escapes() {
        for quoted in [
            "npm&#95;secret",
            "&#x6E;pm_secret",
            "&#X6e;pm&#x5F;secret",
            "npm\\u005fsecret",
            "npm\\u005Fs\\u0065cret",
        ] {
            let shown = server_text(&format!("echo {quoted} end"), &["npm_secret"]);

            assert_eq!(shown, "echo <redacted> end", "{quoted}");
        }
    }

    #[test]
    fn server_text_leaves_out_all_of_a_proof_that_holds_the_otp() {
        let shown = server_text(
            "proof proofA123456Z sent",
            &["npm_token", "123456", "proofA123456Z"],
        );

        assert_eq!(shown, "proof <redacted> sent");
    }

    /// `len` bytes of terminal escapes, which redaction's preparation
    /// removes, so what follows them is shown from the first column.
    fn escape_padding(len: usize) -> String {
        let mut padding = String::with_capacity(len);
        while len - padding.len() > 5 {
            padding.push_str("\u{1b}[0m");
        }
        padding.push_str(match len - padding.len() {
            0 => "",
            2 => "\u{1b}7",
            3 => "\u{1b}[m",
            4 => "\u{1b}[0m",
            5 => "\u{1b}7\u{1b}[m",
            _ => unreachable!("escape padding is at least 2 bytes"),
        });
        padding
    }

    /// An answer whose scan limit falls four bytes into the part of
    /// `npm_0123456789abcdef` after `separator`, behind escape-only padding.
    fn secret_split_at_the_scan_limit(separator: &str) -> String {
        let (head, tail) = ("word npm_0123", "456789abcdef trailing");
        let padding = escape_padding(SERVER_TEXT_SCANNED_BYTES - 4 - head.len() - separator.len());
        let raw = format!("{padding}{head}{separator}{tail}");
        assert_eq!(
            &raw[SERVER_TEXT_SCANNED_BYTES - 4..SERVER_TEXT_SCANNED_BYTES],
            "4567"
        );
        raw
    }

    #[test]
    fn server_text_keeps_no_start_of_a_secret_a_vertical_tab_splits_at_the_scan_limit() {
        let raw = secret_split_at_the_scan_limit("\u{0b}");

        let shown = server_text(&raw, &["npm_0123456789abcdef"]);

        assert!(!shown.contains("npm_0"), "{shown}");
        assert_eq!(shown, "word");
    }

    #[test]
    fn server_text_keeps_no_start_of_a_secret_an_osc_holding_a_space_splits_at_the_scan_limit() {
        let raw = secret_split_at_the_scan_limit("\u{1b}]0;a b\u{7}");

        let shown = server_text(&raw, &["npm_0123456789abcdef"]);

        assert!(!shown.contains("npm_0"), "{shown}");
        assert_eq!(shown, "word");
    }

    #[test]
    fn server_text_keeps_no_start_of_a_secret_a_line_break_splits_at_the_scan_limit() {
        let raw = secret_split_at_the_scan_limit("\n");

        let shown = server_text(&raw, &["npm_0123456789abcdef"]);

        assert!(!shown.contains("npm_0"), "{shown}");
    }

    #[test]
    fn server_text_shows_nothing_of_an_answer_cut_at_the_scan_limit_whose_text_has_no_space() {
        let secret = "npm_0123456789abcdef";
        let raw = format!(
            "{}{secret} trailing",
            escape_padding(SERVER_TEXT_SCANNED_BYTES - 6)
        );

        let shown = server_text(&raw, &[secret]);

        assert_eq!(shown, "");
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
    fn retry_after_rounds_an_http_date_up_to_the_second_it_names() {
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_120);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::RETRY_AFTER,
            httpdate::fmt_http_date(at).parse().unwrap(),
        );
        let seconds_before = |seconds: u64, nanos: u32| {
            at - std::time::Duration::new(seconds, 0)
                + std::time::Duration::from_nanos(u64::from(nanos))
        };

        assert_eq!(
            retry_after_secs_at(&headers, seconds_before(120, 0)),
            Some(120)
        );
        assert_eq!(
            retry_after_secs_at(&headers, seconds_before(120, 1)),
            Some(120),
            "a wait of 119.999999999 s rounds up"
        );
        assert_eq!(
            retry_after_secs_at(&headers, seconds_before(2, 500_000_000)),
            Some(2)
        );
        assert_eq!(
            retry_after_secs_at(&headers, at),
            Some(1),
            "a date that is now still waits a second"
        );
        assert_eq!(
            retry_after_secs_at(&headers, at + std::time::Duration::from_secs(30)),
            Some(1),
            "a date in the past still waits a second"
        );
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
