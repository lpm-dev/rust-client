//! What LPM shows of the answers to requests it sends itself rather than
//! through `lpm_registry::RegistryClient`, for npm publishing and staging,
//! OIDC exchanges and Sigstore signing: their errors, and the fields of a
//! successful answer a command documents.

use lpm_common::LpmError;
use std::borrow::Cow;

/// The most of a server's answer a message looks at. A message shows at
/// most 600 characters of it, so the rest is never needed.
const SERVER_TEXT_SCANNED_BYTES: usize = 64 * 1024;

/// The most characters of a server's text a message shows, as many as
/// [`lpm_registry::registry_text_without_secrets`] shows of a registry's.
const SERVER_TEXT_SHOWN_CHARS: usize = 600;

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

/// What a server said about a request, fit for an error message: without
/// the credentials the request carried (`secrets`) in any encoding
/// [`KnownSecrets`] reads, without any URL's userinfo or query, and on one
/// terminal row of at most 600 characters. The order is
/// [`lpm_registry::registry_text_without_secrets`]'s, the one that can't
/// leave part of a secret behind.
pub(crate) fn server_text(raw: &str, secrets: &[&str]) -> String {
    KnownSecrets::new(secrets).server_text(raw)
}

/// The part of `raw` a message looks at, made ready for redaction as
/// [`lpm_common::untrusted_text_for_redaction`] makes it. An answer longer
/// than the scan limit is prepared before it's cut, since an escape or
/// control can hide a space or join a secret's halves, and the cut is at
/// the last space of the prepared text, dropping the token after it: what's
/// left of a secret that runs past the limit is no longer one the
/// redaction can find. Without a space, nothing is left.
pub(crate) fn scanned_text(raw: &str) -> Cow<'_, str> {
    if raw.len() <= SERVER_TEXT_SCANNED_BYTES {
        return lpm_common::untrusted_text_for_redaction(raw);
    }
    let scanned = &raw[..raw.floor_char_boundary(SERVER_TEXT_SCANNED_BYTES)];
    let prepared = lpm_common::untrusted_text_for_redaction(scanned);
    let Some(end) = prepared.rfind(' ') else {
        return Cow::Borrowed("");
    };
    match prepared {
        Cow::Borrowed(text) => Cow::Borrowed(&text[..end]),
        Cow::Owned(mut text) => {
            text.truncate(end);
            Cow::Owned(text)
        }
    }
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

/// The credentials a request carried, found in what a server sent back
/// however it spelled them: each character as itself, as `%XX` for each of
/// its UTF-8 bytes with hex digits in either case, as an HTML character
/// reference (`&#xXX;`, `&#NN;`, or `&amp;` and the other XML names), as a
/// JSON escape (`\uXXXX`, a surrogate pair beyond the BMP, or `\"`, `\/`
/// and the other short ones), or a space as `+`. Each character may be
/// spelled its own way, and tabs and line breaks between characters are
/// skipped, as text a server wrapped carries them.
pub(crate) struct KnownSecrets {
    /// Each secret's characters without its tabs and line breaks, longest
    /// first.
    secrets: Vec<Vec<char>>,
    /// The same secrets as text, which a server's text may also spell with
    /// any whitespace between their characters.
    sent: Vec<String>,
}

impl KnownSecrets {
    pub(crate) fn new(secrets: &[&str]) -> Self {
        let mut chars: Vec<Vec<char>> = secrets
            .iter()
            .map(|secret| secret.chars().filter(|&ch| !is_break(ch)).collect())
            .filter(|chars: &Vec<char>| !chars.is_empty())
            .collect();
        chars.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        chars.dedup();
        let sent = chars.iter().map(|chars| chars.iter().collect()).collect();
        Self {
            secrets: chars,
            sent,
        }
    }

    /// [`server_text`] for these secrets. The URLs' secrets, every spelling
    /// of these secrets, and these secrets as sent with any whitespace
    /// between their characters are found in the same prepared text and cut
    /// out at once, as [`lpm_registry::registry_text_without_secrets`] cuts
    /// a registry's, so no search misses what another cut. Sanitizing and
    /// the bound go last.
    pub(crate) fn server_text(&self, raw: &str) -> String {
        let prepared = scanned_text(raw);
        let urls = lpm_http::url_secret_spans_in_text(&prepared);
        let sent: Vec<&str> = self.sent.iter().map(String::as_str).collect();
        let mut known = self.spans(&prepared);
        known.extend(lpm_common::secret_spans(&prepared, &sent));
        let cut = lpm_common::cut_secret_spans(&prepared, urls, known);
        lpm_common::sanitize_server_text(&cut, SERVER_TEXT_SHOWN_CHARS)
    }

    /// Whether `text` is one of the secrets, spelled as it was sent.
    fn is_one(&self, text: &str) -> bool {
        self.secrets
            .iter()
            .any(|secret| secret.iter().copied().eq(text.chars()))
    }

    /// The spans of `text` that spell a secret, in order. The spans of every
    /// secret are found in `text` as it came and joined where they overlap
    /// or touch, so a secret inside a longer one, as an OTP inside a proof
    /// can be, or two that overlap go as one span and leave no part of
    /// either.
    fn spans(&self, text: &str) -> Vec<std::ops::Range<usize>> {
        let mut found: Vec<(usize, usize)> = Vec::new();
        for secret in &self.secrets {
            find_spans(text, secret, &mut found);
        }
        found.sort_unstable();
        let mut joined: Vec<std::ops::Range<usize>> = Vec::with_capacity(found.len());
        for (start, end) in found {
            match joined.last_mut() {
                Some(last) if start <= last.end => last.end = last.end.max(end),
                _ => joined.push(start..end),
            }
        }
        joined
    }
}

#[inline]
fn is_break(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r')
}

/// Adds to `spans` each span of `text` that spells `secret`, scanning on
/// from the end of each one found.
fn find_spans(text: &str, secret: &[char], spans: &mut Vec<(usize, usize)>) {
    let Some(&first) = secret.first() else {
        return;
    };
    let mut first_utf8 = [0_u8; 4];
    let first_byte = first.encode_utf8(&mut first_utf8).as_bytes()[0];
    let may_start = |byte: u8| {
        byte == first_byte || matches!(byte, b'%' | b'&' | b'\\') || (first == ' ' && byte == b'+')
    };
    let bytes = text.as_bytes();
    let mut ends = Vec::with_capacity(4);
    let mut next = Vec::with_capacity(4);
    let mut start = 0;
    while start < bytes.len() {
        if may_start(bytes[start])
            && text.is_char_boundary(start)
            && let Some(end) = spelled_at(text, start, secret, &mut ends, &mut next)
        {
            spans.push((start, end));
            start = end;
        } else {
            start += 1;
        }
    }
}

/// Where a spelling of `secret` that starts at `start` ends, the furthest
/// one when several spellings fit, or None when none does. Every spelling
/// a character may have is followed, so one that reads as another
/// character's start, such as a literal `%` before `25`, can't hide the
/// one that fits. `ends` and `next` are scratch space the caller reuses.
fn spelled_at(
    text: &str,
    start: usize,
    secret: &[char],
    ends: &mut Vec<usize>,
    next: &mut Vec<usize>,
) -> Option<usize> {
    ends.clear();
    ends.push(start);
    for (index, &ch) in secret.iter().enumerate() {
        next.clear();
        for &at in ends.iter() {
            let at = if index == 0 {
                at
            } else {
                after_breaks(text, at)
            };
            spellings_end(text, at, ch, next);
        }
        if next.is_empty() {
            return None;
        }
        next.sort_unstable();
        next.dedup();
        std::mem::swap(ends, next);
    }
    ends.last().copied()
}

fn after_breaks(text: &str, at: usize) -> usize {
    at + text[at..]
        .bytes()
        .take_while(|&byte| matches!(byte, b'\t' | b'\n' | b'\r'))
        .count()
}

/// Adds to `ends` where each spelling of `ch` that starts at `at` ends.
fn spellings_end(text: &str, at: usize, ch: char, ends: &mut Vec<usize>) {
    let rest = &text[at..];
    if rest.starts_with(ch) {
        ends.push(at + ch.len_utf8());
    }
    if ch == ' ' && rest.starts_with('+') {
        ends.push(at + 1);
    }
    if let Some(len) = percent_encoded_len(rest, ch) {
        ends.push(at + len);
    }
    if let Some(len) = character_reference_len(rest, ch) {
        ends.push(at + len);
    }
    if let Some(len) = json_escape_len(rest, ch) {
        ends.push(at + len);
    }
}

/// The length of `%XX` for each of `ch`'s UTF-8 bytes at the start of
/// `rest`, with hex digits in either case.
fn percent_encoded_len(rest: &str, ch: char) -> Option<usize> {
    let mut utf8 = [0_u8; 4];
    let bytes = rest.as_bytes();
    let mut len = 0;
    for &byte in ch.encode_utf8(&mut utf8).as_bytes() {
        let escape = bytes.get(len..len + 3)?;
        if escape[0] != b'%' || hex_pair(escape[1], escape[2]) != Some(byte) {
            return None;
        }
        len += 3;
    }
    Some(len)
}

fn hex_pair(high: u8, low: u8) -> Option<u8> {
    Some((hex_digit(high)? << 4) | hex_digit(low)?)
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// The length of an HTML character reference to `ch` at the start of
/// `rest`: `&#x` and hex digits, `&#` and decimal ones, or one of the XML
/// names, each ending in `;`.
fn character_reference_len(rest: &str, ch: char) -> Option<usize> {
    let reference = rest.strip_prefix('&')?;
    let end = reference.bytes().take(12).position(|byte| byte == b';')?;
    let body = &reference[..end];
    let named = match ch {
        '&' => "amp",
        '<' => "lt",
        '>' => "gt",
        '"' => "quot",
        '\'' => "apos",
        _ => "",
    };
    let matches = if let Some(number) = body.strip_prefix('#') {
        let (digits, radix) = match number.strip_prefix(['x', 'X']) {
            Some(hex) => (hex, 16),
            None => (number, 10),
        };
        !digits.is_empty()
            && digits.bytes().all(|byte| char::from(byte).is_digit(radix))
            && u32::from_str_radix(digits, radix).ok() == Some(u32::from(ch))
    } else {
        !named.is_empty() && body.eq_ignore_ascii_case(named)
    };
    matches.then_some(1 + end + 1)
}

/// The length of a JSON escape of `ch` at the start of `rest`: `\uXXXX`
/// in either case, a surrogate pair of them beyond the BMP, or one of the
/// short escapes.
fn json_escape_len(rest: &str, ch: char) -> Option<usize> {
    let escape = rest.strip_prefix('\\')?;
    let short = match ch {
        '"' => Some('"'),
        '\\' => Some('\\'),
        '/' => Some('/'),
        '\u{8}' => Some('b'),
        '\u{c}' => Some('f'),
        '\n' => Some('n'),
        '\r' => Some('r'),
        '\t' => Some('t'),
        _ => None,
    };
    if short.is_some_and(|short| escape.starts_with(short)) {
        return Some(2);
    }
    let mut units = [0_u16; 2];
    let mut len = 0;
    for &unit in ch.encode_utf16(&mut units).iter() {
        let digits = rest.get(len..len + 6)?.strip_prefix("\\u")?;
        if u16::from_str_radix(digits, 16).ok() != Some(unit)
            || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
        len += 6;
    }
    Some(len)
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
