//! The errors of requests LPM sends itself rather than through
//! `lpm_registry::RegistryClient`: npm publishing and staging, OIDC
//! exchanges and Sigstore signing.

use std::borrow::Cow;

/// The most of a server's answer a message looks at. A message shows at
/// most [`SERVER_TEXT_MAX_CHARS`] of it, so the rest is never needed.
const SERVER_TEXT_SCANNED_BYTES: usize = 64 * 1024;
const SERVER_TEXT_MAX_CHARS: usize = 600;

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
}
