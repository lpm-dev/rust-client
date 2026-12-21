//! Secret-aware redaction and bounding of arbitrary outbound HTTP server text
//! (used by npm publishing/staging, OIDC exchanges, and Sigstore signing).

use std::borrow::Cow;

/// The most of a server's answer a message looks at. A message shows at
/// most 600 characters of it, so the rest is never needed.
pub const SERVER_TEXT_SCANNED_BYTES: usize = 64 * 1024;

/// The most characters of a server's text a message shows, as many as
/// [`crate::registry_text_without_secrets`] shows of a registry's.
pub const SERVER_TEXT_SHOWN_CHARS: usize = 600;

/// What a server said about a request, fit for an error message: without
/// the credentials the request carried (`secrets`) in any encoding
/// [`KnownSecrets`] reads, without any URL's userinfo or query, and on one
/// terminal row of at most 600 characters.
pub fn server_text(raw: &str, secrets: &[&str]) -> String {
    KnownSecrets::new(secrets).server_text(raw)
}

/// The part of `raw` a message looks at, made ready for redaction as
/// [`lpm_common::untrusted_text_for_redaction`] makes it. An answer longer
/// than the scan limit is prepared before it's cut, since an escape or
/// control can hide a space or join a secret's halves, and the cut is at
/// the last space of the prepared text, dropping the token after it: what's
/// left of a secret that runs past the limit is no longer one the
/// redaction can find. Without a space, nothing is left.
pub fn scanned_text(raw: &str) -> Cow<'_, str> {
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

/// The credentials a request carried, found in what a server sent back
/// however it spelled them: each character as itself, as `%XX` for each of
/// its UTF-8 bytes with hex digits in either case, as an HTML character
/// reference (`&#xXX;`, `&#NN;`, or `&amp;` and the other XML names), as a
/// JSON escape (`\uXXXX`, a surrogate pair beyond the BMP, or `\"`, `\/`
/// and the other short ones), or a space as `+`. Each character may be
/// spelled its own way, and tabs and line breaks between characters are
/// skipped, as text a server wrapped carries them.
pub struct KnownSecrets {
    /// Each secret's characters without its tabs and line breaks, longest
    /// first.
    secrets: Vec<Vec<char>>,
    /// The same secrets as text, which a server's text may also spell with
    /// any whitespace between their characters.
    sent: Vec<String>,
}

impl KnownSecrets {
    pub fn new(secrets: &[&str]) -> Self {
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
    /// out at once, as [`crate::registry_text_without_secrets`] cuts
    /// a registry's, so no search misses what another cut. Sanitizing and
    /// the bound go last.
    pub fn server_text(&self, raw: &str) -> String {
        let prepared = scanned_text(raw);
        let urls = lpm_http::url_secret_spans_in_text(&prepared);
        let sent: Vec<&str> = self.sent.iter().map(String::as_str).collect();
        let mut known = self.spans(&prepared);
        known.extend(lpm_common::secret_spans(&prepared, &sent));
        let cut = lpm_common::cut_secret_spans(&prepared, urls, known);
        lpm_common::sanitize_server_text(&cut, SERVER_TEXT_SHOWN_CHARS)
    }

    /// Whether `text` is one of the secrets, spelled as it was sent.
    pub fn is_one(&self, text: &str) -> bool {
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
