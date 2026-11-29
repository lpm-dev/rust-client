//! Secret & PII Redaction Engine.
//!
//! Every export path (`.lpm-webhook` files, shareable links, cURL copies,
//! test fixtures) must pass through this module before serialization.
//!
//! # Design
//!
//! - **Automatic scrubbing**: detects known sensitive patterns in headers and bodies
//! - **Never redacts local storage**: raw data stays intact in SQLite/buffer
//! - **Redaction only at the export boundary**: applied when data leaves the system
//! - **Configurable profiles**: rules can be customized per project (future)
//!
//! # Detected patterns
//!
//! **Headers**: Authorization, Cookie, X-API-Key, stripe-signature (the secret
//! portion), any header containing "secret", "token", "key", "password"
//!
//! **Body fields**: API keys matching known formats (sk_live_*, sk_test_*,
//! ghp_*, whsec_*), credit card PANs, email addresses

use crate::export::{ExportBody, WebhookExport};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;

/// Marker used to replace redacted values.
const REDACTED_MARKER: &str = "[REDACTED]";

/// Default redaction rules applied to all exports.
pub fn default_rules() -> RedactionRules {
    RedactionRules {
        redact_headers: true,
        redact_body_secrets: true,
        redact_emails: false, // Off by default — too many false positives
        redact_card_numbers: true,
        custom_header_patterns: Vec::new(),
        custom_body_patterns: Vec::new(),
        allow_headers: Vec::new(),
    }
}

/// Redaction configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionRules {
    /// Redact known sensitive headers (Authorization, Cookie, etc.).
    pub redact_headers: bool,
    /// Redact API keys and secrets found in request/response bodies.
    pub redact_body_secrets: bool,
    /// Redact email addresses in bodies (high false-positive rate).
    pub redact_emails: bool,
    /// Redact credit card numbers (Luhn-valid 13-19 digit sequences).
    pub redact_card_numbers: bool,
    /// Additional header name patterns to redact (case-insensitive substrings).
    pub custom_header_patterns: Vec<String>,
    /// Additional body patterns to redact (literal strings).
    pub custom_body_patterns: Vec<String>,
    /// Headers to explicitly allow even if they match a sensitive pattern.
    /// Useful for test API keys that are safe to share.
    pub allow_headers: Vec<String>,
}

/// Result of redaction — the redacted export plus a report of what was changed.
#[derive(Debug, Serialize)]
pub struct RedactionResult {
    /// The redacted export data.
    pub export: WebhookExport,
    /// Summary of what was redacted.
    pub report: RedactionReport,
}

/// Summary of redaction actions taken.
#[derive(Debug, Serialize)]
pub struct RedactionReport {
    /// Number of headers redacted.
    pub headers_redacted: usize,
    /// Names of headers that were redacted.
    pub redacted_header_names: Vec<String>,
    /// Number of body patterns redacted.
    pub body_patterns_redacted: usize,
    /// Types of patterns found (e.g., "api_key", "card_number").
    pub pattern_types: Vec<String>,
}

// ── Header names known to contain secrets ─────────────────────────────

/// Headers that are always redacted (exact match, case-insensitive).
const SENSITIVE_HEADERS_EXACT: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "proxy-authorization",
];

/// If a header name contains any of these substrings (case-insensitive),
/// the value is redacted.
const SENSITIVE_HEADER_SUBSTRINGS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "credential",
    "api-key",
    "api_key",
    "apikey",
    "private",
    "signing",
];

// ── API key patterns ──────────────────────────────────────────────────

/// Known API key prefixes and their report categories.
const SECRET_PREFIX_ENTRIES: [(&str, &str); 15] = [
    ("sk_live_", "stripe_key"),
    ("sk_test_", "stripe_key"),
    ("rk_live_", "stripe_key"),
    ("rk_test_", "stripe_key"),
    ("whsec_", "stripe_webhook_secret"),
    ("ghp_", "github_token"),
    ("gho_", "github_token"),
    ("ghs_", "github_token"),
    ("github_pat_", "github_token"),
    ("sk-", "openai_key"),
    ("xoxb-", "slack_token"),
    ("xoxp-", "slack_token"),
    ("SG.", "sendgrid_key"),
    ("key-", "mailgun_key"),
    ("Bearer ", "bearer_token"),
];

/// First-byte bitmask over [`SECRET_PREFIX_ENTRIES`] for single-pass body scanning.
const SECRET_PREFIX_FIRST_BYTE_MASK: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut idx = 0usize;
    while idx < SECRET_PREFIX_ENTRIES.len() {
        let first = SECRET_PREFIX_ENTRIES[idx].0.as_bytes()[0];
        table[first as usize] |= 1u16 << idx;
        // Bearer scheme is matched case-insensitively per RFC 6750 / RFC 9110.
        if first == b'B' {
            table[b'b' as usize] |= 1u16 << idx;
        }
        idx += 1;
    }
    table
};

/// Apply redaction rules to a webhook export.
///
/// Returns the redacted export and a report of what was changed.
pub fn redact(export: &WebhookExport, rules: &RedactionRules) -> RedactionResult {
    let mut request_headers = export.request_headers.clone();
    let mut response_headers = export.response_headers.clone();
    let mut report = RedactionReport {
        headers_redacted: 0,
        redacted_header_names: Vec::new(),
        body_patterns_redacted: 0,
        pattern_types: Vec::new(),
    };

    if rules.redact_headers {
        redact_headers(&mut request_headers, rules, &mut report);
        redact_headers(&mut response_headers, rules, &mut report);
    }

    let (request_body, response_body) = if rules.redact_body_secrets {
        (
            redact_body(&export.request_body, rules, &mut report),
            redact_body(&export.response_body, rules, &mut report),
        )
    } else {
        (export.request_body.clone(), export.response_body.clone())
    };

    RedactionResult {
        export: WebhookExport {
            version: export.version,
            id: export.id.clone(),
            timestamp: export.timestamp.clone(),
            method: export.method.clone(),
            path: export.path.clone(),
            request_headers,
            request_body,
            response_status: export.response_status,
            response_headers,
            response_body,
            duration_ms: export.duration_ms,
            provider: export.provider.clone(),
            summary: export.summary.clone(),
        },
        report,
    }
}

fn redact_headers(
    headers: &mut HashMap<String, String>,
    rules: &RedactionRules,
    report: &mut RedactionReport,
) {
    let allow_lower: Vec<String> = rules
        .allow_headers
        .iter()
        .map(|h| h.to_lowercase())
        .collect();
    let custom_lower: Vec<String> = rules
        .custom_header_patterns
        .iter()
        .map(|p| p.to_lowercase())
        .collect();

    for (key, value) in headers.iter_mut() {
        let lower = key.to_lowercase();

        if allow_lower.contains(&lower) {
            continue;
        }

        let should_redact = SENSITIVE_HEADERS_EXACT.iter().any(|h| lower == *h)
            || SENSITIVE_HEADER_SUBSTRINGS
                .iter()
                .any(|sub| lower.contains(sub))
            || custom_lower.iter().any(|p| lower.contains(p.as_str()));

        if should_redact {
            *value = REDACTED_MARKER.to_string();
            report.headers_redacted += 1;
            if !report.redacted_header_names.contains(key) {
                report.redacted_header_names.push(key.clone());
            }
        }
    }
}

fn redact_body(
    body: &ExportBody,
    rules: &RedactionRules,
    report: &mut RedactionReport,
) -> ExportBody {
    match body {
        ExportBody::Utf8 { data } => ExportBody::Utf8 {
            data: redact_string(data, rules, report).into_owned(),
        },
        ExportBody::Base64 { data } => ExportBody::Base64 { data: data.clone() },
        ExportBody::Empty => ExportBody::Empty,
    }
}

fn redact_string<'a>(
    input: &'a str,
    rules: &RedactionRules,
    report: &mut RedactionReport,
) -> Cow<'a, str> {
    let mut current = redact_secret_prefixes(input, report);

    if rules.redact_card_numbers
        && let Cow::Owned(card_redacted) = redact_card_numbers(current.as_ref())
    {
        report.body_patterns_redacted += 1;
        if !report.pattern_types.iter().any(|t| t == "card_number") {
            report.pattern_types.push("card_number".to_string());
        }
        current = Cow::Owned(card_redacted);
    }

    if rules.redact_emails
        && let Cow::Owned(email_redacted) = redact_emails(current.as_ref())
    {
        report.body_patterns_redacted += 1;
        if !report.pattern_types.iter().any(|t| t == "email") {
            report.pattern_types.push("email".to_string());
        }
        current = Cow::Owned(email_redacted);
    }

    for pattern in &rules.custom_body_patterns {
        if !pattern.is_empty() && current.contains(pattern.as_str()) {
            let replaced = current.replace(pattern.as_str(), REDACTED_MARKER);
            report.body_patterns_redacted += 1;
            current = Cow::Owned(replaced);
        }
    }

    current
}

#[inline]
fn is_secret_token_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/' | '=' | '~')
}

/// Advance past secret token characters, including JSON escape sequences
/// (`\/` and `\uXXXX`) whose decoded character belongs to the token alphabet
/// (e.g. PHP's `\/` or .NET's `\u002B`/`\u003D` inside base64 bearer tokens),
/// stopping before quotes, whitespace, or structural JSON escapes like `\"`.
/// Returns `(end_byte_offset, decoded_char_count, has_non_ascii_letter)`.
fn scan_secret_token(input: &str, start: usize) -> (usize, usize, bool) {
    let bytes = input.as_bytes();
    let mut idx = start;
    let mut decoded_len = 0usize;
    let mut has_non_ascii_letter = false;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'\\' {
            if idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
                idx += 2;
                decoded_len += 1;
                has_non_ascii_letter = true;
                continue;
            }
            if idx + 6 <= bytes.len()
                && bytes[idx + 1] == b'u'
                && let Ok(hex) = std::str::from_utf8(&bytes[idx + 2..idx + 6])
                && let Ok(code) = u32::from_str_radix(hex, 16)
                && let Some(ch) = char::from_u32(code)
                && is_secret_token_char(ch)
            {
                idx += 6;
                decoded_len += 1;
                if !ch.is_ascii_alphabetic() {
                    has_non_ascii_letter = true;
                }
                continue;
            }
            break;
        }
        let Some(ch) = input[idx..].chars().next() else {
            break;
        };
        if !is_secret_token_char(ch) {
            break;
        }
        idx += ch.len_utf8();
        decoded_len += 1;
        if !ch.is_ascii_alphabetic() {
            has_non_ascii_letter = true;
        }
    }
    (idx, decoded_len, has_non_ascii_letter)
}

fn find_secret_token_end(input: &str, start: usize) -> usize {
    scan_secret_token(input, start).0
}

/// Match `"Bearer"` case-insensitively on a word boundary followed by one or
/// more horizontal spaces/tabs (including JSON `\t`, `\u0020`, `\u0009`) and
/// a bearer token, returning the end byte offset of the matched credential in
/// one pass. For non-title-case `"bearer"`, requires a plausible token shape
/// (at least 8 decoded characters or a non-letter token character) so ordinary
/// prose like `"the bearer of this note"` is not over-redacted.
fn match_bearer_token_end(input: &str, pos: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if pos > 0 && bytes[pos - 1].is_ascii_alphanumeric() {
        return None;
    }
    let rest = bytes.get(pos..)?;
    if rest.len() < 7 || !rest[..6].eq_ignore_ascii_case(b"bearer") {
        return None;
    }
    let canonical_case = &rest[..6] == b"Bearer";
    let mut ws_end = 6usize;
    while ws_end < rest.len() {
        if matches!(rest[ws_end], b' ' | b'\t') {
            ws_end += 1;
        } else if rest[ws_end] == b'\\' && ws_end + 1 < rest.len() && rest[ws_end + 1] == b't' {
            ws_end += 2;
        } else if rest[ws_end] == b'\\'
            && ws_end + 6 <= rest.len()
            && rest[ws_end + 1] == b'u'
            && (rest[ws_end + 2..ws_end + 6].eq_ignore_ascii_case(b"0020")
                || rest[ws_end + 2..ws_end + 6].eq_ignore_ascii_case(b"0009"))
        {
            ws_end += 6;
        } else {
            break;
        }
    }
    if ws_end == 6 {
        return None;
    }
    let after = pos + ws_end;
    let (key_end, decoded_len, has_non_ascii_letter) = scan_secret_token(input, after);
    if decoded_len == 0 {
        return None;
    }
    if !canonical_case && decoded_len < 8 && !has_non_ascii_letter {
        return None;
    }
    Some(key_end)
}

fn redact_secret_prefixes<'a>(input: &'a str, report: &mut RedactionReport) -> Cow<'a, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let mut mask = SECRET_PREFIX_FIRST_BYTE_MASK[bytes[i] as usize];
        if mask != 0 {
            let rest = &bytes[i..];
            let mut matched: Option<(usize, &'static str)> = None;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let (prefix, key_type) = SECRET_PREFIX_ENTRIES[idx];
                if key_type == "bearer_token" {
                    if let Some(key_end) = match_bearer_token_end(input, i) {
                        matched = Some((key_end, key_type));
                        break;
                    }
                } else if rest.starts_with(prefix.as_bytes()) {
                    let key_end = find_secret_token_end(input, i + prefix.len());
                    matched = Some((key_end, key_type));
                    break;
                }
            }
            if let Some((key_end, key_type)) = matched {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[cursor..i]);
                buf.push_str("[REDACTED:");
                buf.push_str(key_type);
                buf.push(']');
                report.body_patterns_redacted += 1;
                if !report.pattern_types.iter().any(|t| t == key_type) {
                    report.pattern_types.push(key_type.to_string());
                }
                cursor = key_end;
                i = key_end;
                continue;
            }
        }
        i += 1;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&input[cursor..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

const MIN_CARD_DIGITS: usize = 13;
const MAX_CARD_DIGITS: usize = 19;
const MIN_PREFIXED_FIRST_GROUP_DIGITS: usize = 4;
const MAX_CONSECUTIVE_CARD_SEPARATORS: usize = 4;

fn match_card_at(bytes: &[u8], start: usize) -> Option<usize> {
    let mut digits = [0u8; MAX_CARD_DIGITS];
    let mut ends = [0usize; MAX_CARD_DIGITS];
    let mut count = 0usize;
    let mut j = start;
    let mut sep_run = 0usize;

    while j < bytes.len() && count < MAX_CARD_DIGITS {
        let b = bytes[j];
        if b.is_ascii_digit() {
            digits[count] = b - b'0';
            ends[count] = j + 1;
            count += 1;
            sep_run = 0;
            j += 1;
        } else if b == b' ' || b == b'-' {
            sep_run += 1;
            if sep_run > MAX_CONSECUTIVE_CARD_SEPARATORS {
                break;
            }
            j += 1;
        } else {
            break;
        }
    }

    if count < MIN_CARD_DIGITS {
        return None;
    }
    for len in (MIN_CARD_DIGITS..=count).rev() {
        let end = ends[len - 1];
        let at_non_digit_boundary = end == bytes.len() || !bytes[end].is_ascii_digit();
        if at_non_digit_boundary && luhn_check_digits(&digits[..len]) {
            return Some(end);
        }
    }
    None
}

/// If `token_end` is followed by `1..=MAX_CONSECUTIVE_CARD_SEPARATORS` space/dash
/// separators and another ASCII digit, returns the byte offset of that next group.
fn next_separated_digit_group(bytes: &[u8], token_end: usize) -> Option<usize> {
    let mut j = token_end;
    let mut sep_run = 0usize;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'-') {
        sep_run += 1;
        if sep_run > MAX_CONSECUTIVE_CARD_SEPARATORS {
            return None;
        }
        j += 1;
    }
    (sep_run > 0 && j < bytes.len() && bytes[j].is_ascii_digit()).then_some(j)
}

/// Checks interior suffixes of a standalone 14..=19-digit token directly on its
/// bounded digit slice without re-scanning separators.
fn find_standalone_card_suffix(
    bytes: &[u8],
    token_start: usize,
    token_end: usize,
) -> Option<usize> {
    let token_len = token_end - token_start;
    if token_len <= MIN_CARD_DIGITS {
        return None;
    }
    let mut digits = [0u8; MAX_CARD_DIGITS];
    for (dst, &src) in digits[..token_len]
        .iter_mut()
        .zip(&bytes[token_start..token_end])
    {
        *dst = src - b'0';
    }
    for offset in 1..=(token_len - MIN_CARD_DIGITS) {
        if luhn_check_digits(&digits[offset..token_len]) {
            return Some(token_start + offset);
        }
    }
    None
}

/// Redact sequences of 13-19 digits that pass the Luhn check.
///
/// Handles continuous digits, repeated space/dash separators, trailing CVV or
/// expiry groups, and joined numeric prefixes before contiguous or formatted
/// card groups while staying strictly O(n). Prefers group-boundary alignments
/// over interior prefix splits when the next group itself begins a valid card,
/// and extends overlapping shifted group matches so trailing card digits never
/// survive. Contiguous digit runs longer than 19 digits, separators other than
/// space/dash, and cards glued directly to trailing digits without a separator
/// are intentionally left unredacted to avoid corrupting long numeric
/// identifiers and hashes.
fn redact_card_numbers(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut last_emitted = 0usize;
    let mut i = 0usize;
    let mut cached_match: Option<(usize, Option<usize>)> = None;

    let mut match_card_cached = |start: usize| -> Option<usize> {
        if let Some((cached_start, cached_end)) = cached_match
            && cached_start == start
        {
            return cached_end;
        }
        let end = match_card_at(bytes, start);
        cached_match = Some((start, end));
        end
    };

    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }

        let token_start = i;
        let mut token_end = token_start;
        while token_end < bytes.len() && bytes[token_end].is_ascii_digit() {
            token_end += 1;
        }
        let token_len = token_end - token_start;
        if token_len > MAX_CARD_DIGITS {
            i = token_end;
            continue;
        }

        let mut matched: Option<(usize, usize)> =
            match_card_cached(token_start).map(|end| (token_start, end));

        if matched.is_none() {
            // Check whether this token already ends in a standalone card before
            // looking ahead to the next group (e.g. `ref994111111111111111 4111 ...`).
            if let Some(suffix_start) = find_standalone_card_suffix(bytes, token_start, token_end) {
                matched = Some((suffix_start, token_end));
            } else if let Some(next_group) = next_separated_digit_group(bytes, token_end) {
                if match_card_cached(next_group).is_some() {
                    // Prefer the group-aligned card over an accidental interior
                    // prefix alignment, and advance to `next_group` so it runs
                    // full overlap extension on the next iteration (using the cache).
                    i = next_group;
                    continue;
                } else if token_len > MIN_PREFIXED_FIRST_GROUP_DIGITS {
                    let max_offset = token_len - MIN_PREFIXED_FIRST_GROUP_DIGITS;
                    for offset in 1..=max_offset {
                        if let Some(end) = match_card_at(bytes, token_start + offset) {
                            matched = Some((token_start + offset, end));
                            break;
                        }
                    }
                }
            }
        }

        if let Some((match_start, mut match_end)) = matched {
            if match_end > token_end {
                // If an interior group inside a multi-group match starts another
                // valid card extending further (e.g. `1004 4111 1111 1111 1111`),
                // extend the redacted span over the union so no tail digits leak.
                let mut probe_end = token_end;
                while let Some(next_g) = next_separated_digit_group(bytes, probe_end) {
                    if next_g >= match_end {
                        break;
                    }
                    if let Some(next_e) = match_card_cached(next_g)
                        && next_e > match_end
                    {
                        match_end = next_e;
                    }
                    probe_end = next_g;
                    while probe_end < bytes.len() && bytes[probe_end].is_ascii_digit() {
                        probe_end += 1;
                    }
                }
            }
            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
            buf.push_str(&input[last_emitted..match_start]);
            buf.push_str("[REDACTED:card_number]");
            last_emitted = match_end;
            i = match_end;
        } else {
            i = token_end;
        }
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&input[last_emitted..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

fn luhn_check_digits(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;

    for &digit in digits.iter().rev() {
        let mut d = u32::from(digit);
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }

    sum.is_multiple_of(10)
}

/// Luhn algorithm for credit card number validation.
#[cfg(test)]
fn luhn_check(digits: &str) -> bool {
    let mut buf = [0u8; 32];
    let mut count = 0usize;
    for ch in digits.chars() {
        if count == buf.len() {
            return false;
        }
        buf[count] = ch.to_digit(10).unwrap_or(0) as u8;
        count += 1;
    }
    luhn_check_digits(&buf[..count])
}

/// Simple email redaction — matches word@word.tld patterns.
fn redact_emails(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut last_emitted = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'@' && i > last_emitted {
            let mut local_start = i;
            while local_start > last_emitted
                && (bytes[local_start - 1].is_ascii_alphanumeric()
                    || matches!(bytes[local_start - 1], b'.' | b'+' | b'_' | b'-'))
            {
                local_start -= 1;
            }

            let mut domain_end = i + 1;
            let mut has_dot = false;
            while domain_end < bytes.len()
                && (bytes[domain_end].is_ascii_alphanumeric()
                    || matches!(bytes[domain_end], b'.' | b'-'))
            {
                if bytes[domain_end] == b'.' {
                    has_dot = true;
                }
                domain_end += 1;
            }

            if local_start < i && has_dot && domain_end > i + 2 {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[last_emitted..local_start]);
                buf.push_str("[REDACTED:email]");
                last_emitted = domain_end;
                i = domain_end;
                continue;
            }
        }
        i += 1;
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&input[last_emitted..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

impl Clone for ExportBody {
    fn clone(&self) -> Self {
        match self {
            Self::Utf8 { data } => Self::Utf8 { data: data.clone() },
            Self::Base64 { data } => Self::Base64 { data: data.clone() },
            Self::Empty => Self::Empty,
        }
    }
}

impl Clone for WebhookExport {
    fn clone(&self) -> Self {
        Self {
            version: self.version,
            id: self.id.clone(),
            timestamp: self.timestamp.clone(),
            method: self.method.clone(),
            path: self.path.clone(),
            request_headers: self.request_headers.clone(),
            request_body: self.request_body.clone(),
            response_status: self.response_status,
            response_headers: self.response_headers.clone(),
            response_body: self.response_body.clone(),
            duration_ms: self.duration_ms,
            provider: self.provider.clone(),
            summary: self.summary.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_export() -> WebhookExport {
        WebhookExport {
            version: 1,
            id: "test".to_string(),
            timestamp: "2026-04-06T12:00:00Z".to_string(),
            method: "POST".to_string(),
            path: "/api/webhook".to_string(),
            request_headers: HashMap::from([
                ("content-type".to_string(), "application/json".to_string()),
                (
                    "authorization".to_string(),
                    "Bearer sk_live_abc123".to_string(),
                ),
                ("stripe-signature".to_string(), "t=123,v1=abc".to_string()),
                ("x-custom".to_string(), "safe_value".to_string()),
            ]),
            request_body: ExportBody::Utf8 {
                data: r#"{"type":"charge.succeeded","key":"sk_test_12345abc"}"#.to_string(),
            },
            response_status: 200,
            response_headers: HashMap::from([(
                "set-cookie".to_string(),
                "session=secret123".to_string(),
            )]),
            response_body: ExportBody::Utf8 {
                data: r#"{"ok":true}"#.to_string(),
            },
            duration_ms: 42,
            provider: Some("Stripe".to_string()),
            summary: "Stripe: charge.succeeded".to_string(),
        }
    }

    // ── Header redaction ────────────────────────────────────

    #[test]
    fn redacts_authorization_header() {
        let export = make_export();
        let result = redact(&export, &default_rules());
        assert_eq!(
            result.export.request_headers.get("authorization").unwrap(),
            REDACTED_MARKER
        );
    }

    #[test]
    fn redacts_set_cookie_header() {
        let export = make_export();
        let result = redact(&export, &default_rules());
        assert_eq!(
            result.export.response_headers.get("set-cookie").unwrap(),
            REDACTED_MARKER
        );
    }

    #[test]
    fn preserves_safe_headers() {
        let export = make_export();
        let result = redact(&export, &default_rules());
        assert_eq!(
            result.export.request_headers.get("content-type").unwrap(),
            "application/json"
        );
        assert_eq!(
            result.export.request_headers.get("x-custom").unwrap(),
            "safe_value"
        );
    }

    #[test]
    fn redacts_headers_with_secret_substring() {
        let mut export = make_export();
        export
            .request_headers
            .insert("x-webhook-secret".to_string(), "mysecret".to_string());
        let result = redact(&export, &default_rules());
        assert_eq!(
            result
                .export
                .request_headers
                .get("x-webhook-secret")
                .unwrap(),
            REDACTED_MARKER
        );
    }

    #[test]
    fn allow_header_overrides_redaction() {
        let export = make_export();
        let mut rules = default_rules();
        rules.allow_headers = vec!["authorization".to_string()];
        let result = redact(&export, &rules);
        // Should NOT be redacted because it's in the allow list
        assert_ne!(
            result.export.request_headers.get("authorization").unwrap(),
            REDACTED_MARKER
        );
    }

    #[test]
    fn custom_header_pattern() {
        let mut export = make_export();
        export
            .request_headers
            .insert("x-internal-id".to_string(), "int_123".to_string());
        let mut rules = default_rules();
        rules.custom_header_patterns = vec!["internal".to_string()];
        let result = redact(&export, &rules);
        assert_eq!(
            result.export.request_headers.get("x-internal-id").unwrap(),
            REDACTED_MARKER
        );
    }

    // ── Body secret redaction ───────────────────────────────

    #[test]
    fn redacts_stripe_key_in_body() {
        let export = make_export();
        let result = redact(&export, &default_rules());
        match &result.export.request_body {
            ExportBody::Utf8 { data } => {
                assert!(!data.contains("sk_test_12345abc"));
                assert!(data.contains("[REDACTED:stripe_key]"));
            }
            _ => panic!("expected utf8 body"),
        }
    }

    #[test]
    fn redacts_github_token_in_body() {
        let mut export = make_export();
        export.request_body = ExportBody::Utf8 {
            data: r#"{"token":"ghp_abcdef123456789012345678901234567890"}"#.to_string(),
        };
        let result = redact(&export, &default_rules());
        match &result.export.request_body {
            ExportBody::Utf8 { data } => {
                assert!(!data.contains("ghp_"));
                assert!(data.contains("[REDACTED:github_token]"));
            }
            _ => panic!("expected utf8 body"),
        }
    }

    #[test]
    fn redacts_card_number() {
        let mut export = make_export();
        export.request_body = ExportBody::Utf8 {
            data: r#"{"card":"4111111111111111"}"#.to_string(),
        };
        let mut rules = default_rules();
        rules.redact_card_numbers = true;
        let result = redact(&export, &rules);
        match &result.export.request_body {
            ExportBody::Utf8 { data } => {
                assert!(!data.contains("4111111111111111"));
                assert!(data.contains("[REDACTED:card_number]"));
            }
            _ => panic!("expected utf8 body"),
        }
    }

    #[test]
    fn card_number_with_separators() {
        let mut export = make_export();
        export.request_body = ExportBody::Utf8 {
            data: r#"{"card":"4111 1111 1111 1111"}"#.to_string(),
        };
        let result = redact(&export, &default_rules());
        match &result.export.request_body {
            ExportBody::Utf8 { data } => {
                assert!(data.contains("[REDACTED:card_number]"));
            }
            _ => panic!("expected utf8 body"),
        }
    }

    #[test]
    fn does_not_redact_short_numbers() {
        let mut export = make_export();
        export.request_body = ExportBody::Utf8 {
            data: r#"{"amount":123456789012}"#.to_string(),
        };
        let result = redact(&export, &default_rules());
        match &result.export.request_body {
            ExportBody::Utf8 { data } => {
                // 12 digits — too short for a card number
                assert!(data.contains("123456789012"));
            }
            _ => panic!("expected utf8 body"),
        }
    }

    #[test]
    fn redacts_email_when_enabled() {
        let mut export = make_export();
        export.request_body = ExportBody::Utf8 {
            data: r#"{"email":"user@example.com"}"#.to_string(),
        };
        let mut rules = default_rules();
        rules.redact_emails = true;
        let result = redact(&export, &rules);
        match &result.export.request_body {
            ExportBody::Utf8 { data } => {
                assert!(!data.contains("user@example.com"));
                assert!(data.contains("[REDACTED:email]"));
            }
            _ => panic!("expected utf8 body"),
        }
    }

    #[test]
    fn does_not_redact_email_by_default() {
        let mut export = make_export();
        export.request_body = ExportBody::Utf8 {
            data: r#"{"email":"user@example.com"}"#.to_string(),
        };
        let result = redact(&export, &default_rules());
        match &result.export.request_body {
            ExportBody::Utf8 { data } => {
                assert!(data.contains("user@example.com"));
            }
            _ => panic!("expected utf8 body"),
        }
    }

    #[test]
    fn binary_body_untouched() {
        let mut export = make_export();
        export.request_body = ExportBody::Base64 {
            data: "AQID".to_string(),
        };
        let result = redact(&export, &default_rules());
        match &result.export.request_body {
            ExportBody::Base64 { data } => assert_eq!(data, "AQID"),
            _ => panic!("expected base64 body"),
        }
    }

    #[test]
    fn custom_body_pattern() {
        let mut export = make_export();
        export.request_body = ExportBody::Utf8 {
            data: r#"{"internal":"CORP-SECRET-42"}"#.to_string(),
        };
        let mut rules = default_rules();
        rules.custom_body_patterns = vec!["CORP-SECRET-42".to_string()];
        let result = redact(&export, &rules);
        match &result.export.request_body {
            ExportBody::Utf8 { data } => {
                assert!(!data.contains("CORP-SECRET-42"));
            }
            _ => panic!("expected utf8 body"),
        }
    }

    // ── Report ──────────────────────────────────────────────

    #[test]
    fn report_tracks_redactions() {
        let export = make_export();
        let result = redact(&export, &default_rules());
        assert!(result.report.headers_redacted > 0);
        assert!(!result.report.redacted_header_names.is_empty());
        assert!(result.report.body_patterns_redacted > 0);
        assert!(!result.report.pattern_types.is_empty());
    }

    #[test]
    fn no_redaction_when_disabled() {
        let export = make_export();
        let rules = RedactionRules {
            redact_headers: false,
            redact_body_secrets: false,
            redact_emails: false,
            redact_card_numbers: false,
            custom_header_patterns: Vec::new(),
            custom_body_patterns: Vec::new(),
            allow_headers: Vec::new(),
        };
        let result = redact(&export, &rules);
        assert_eq!(result.report.headers_redacted, 0);
        assert_eq!(result.report.body_patterns_redacted, 0);
    }

    // ── Luhn algorithm ──────────────────────────────────────

    #[test]
    fn luhn_valid_cards() {
        assert!(luhn_check("4111111111111111")); // Visa test
        assert!(luhn_check("5500000000000004")); // Mastercard test
        assert!(luhn_check("378282246310005")); // Amex test
    }

    #[test]
    fn luhn_invalid_numbers() {
        assert!(!luhn_check("4111111111111112")); // Off by one
        assert!(!luhn_check("1234567890123456")); // Random
    }

    #[test]
    fn redact_body_scrubs_every_occurrence_of_a_secret_prefix() {
        let mut export = make_export();
        export.request_body = ExportBody::Utf8 {
            data: r#"{"primary":"sk_test_firstSecret111","backup":"sk_test_secondSecret222","third":"sk_test_thirdSecret333"}"#
                .to_string(),
        };
        let result = redact(&export, &default_rules());
        match &result.export.request_body {
            ExportBody::Utf8 { data } => {
                assert!(
                    !data.contains("sk_test_firstSecret111"),
                    "first key leaked: {data}"
                );
                assert!(
                    !data.contains("sk_test_secondSecret222"),
                    "second key leaked: {data}"
                );
                assert!(
                    !data.contains("sk_test_thirdSecret333"),
                    "third key leaked: {data}"
                );
                assert_eq!(data.matches("[REDACTED:stripe_key]").count(), 3);
            }
            _ => panic!("expected utf8 body"),
        }
        assert!(result.report.body_patterns_redacted >= 3);
    }

    #[test]
    fn redact_emails_preserves_multibyte_utf8_text() {
        let mut export = make_export();
        export.request_body = ExportBody::Utf8 {
            data: r#"{"note":"café — 日本語","email":"user@example.com"}"#.to_string(),
        };
        let mut rules = default_rules();
        rules.redact_emails = true;
        let result = redact(&export, &rules);
        match &result.export.request_body {
            ExportBody::Utf8 { data } => {
                assert_eq!(
                    data,
                    r#"{"note":"café — 日本語","email":"[REDACTED:email]"}"#
                );
            }
            _ => panic!("expected utf8 body"),
        }
    }

    #[test]
    fn redact_card_numbers_ignores_long_numeric_ids_and_scrubs_card_after_prefix_number() {
        let long_id = "9".repeat(10_000);
        let input = format!("id={long_id} order 1234 4111 1111 1111 1111 ok");
        let redacted = redact_card_numbers(&input);
        assert!(redacted.starts_with(&format!("id={long_id} order 1234 ")));
        assert!(redacted.ends_with("[REDACTED:card_number] ok"));
        assert!(!redacted.contains("4111 1111 1111 1111"));
    }

    #[test]
    fn redact_card_numbers_covers_repeated_separators_prefix_embedded_and_trailing_cvv_or_expiry() {
        for (label, input, raw_pan) in [
            (
                "double spaces",
                r#"{"card":"4111  1111  1111  1111"}"#,
                "4111  1111  1111  1111",
            ),
            (
                "mixed space dash",
                r#"{"card":"4111 - 1111 - 1111 - 1111"}"#,
                "4111 - 1111 - 1111 - 1111",
            ),
            (
                "prefix embedded",
                r#"{"ref":"ref994111111111111111"}"#,
                "4111111111111111",
            ),
            (
                "trailing cvv",
                r#"{"raw":"4111 1111 1111 1111 123"}"#,
                "4111 1111 1111 1111",
            ),
            (
                "trailing expiry",
                r#"{"raw":"4111111111111111 12/26"}"#,
                "4111111111111111",
            ),
            (
                "joined numeric prefix before formatted groups",
                r#"{"raw":"994111 1111 1111 1111"}"#,
                "4111 1111 1111 1111",
            ),
            (
                "preceding 5-digit group must not misalign into card and leave tail digits",
                r#"{"raw":"10345 4111 1111 1111 1111"}"#,
                "1111",
            ),
            (
                "preceding 4-digit group forming shifted Luhn window must not leak trailing card digits",
                r#"{"raw":"1004 4111 1111 1111 1111"}"#,
                "1111",
            ),
            (
                "preceding 5-digit group forming 13-digit shifted Luhn window must not leak last 8 digits",
                r#"{"raw":"10001 4111 1111 1111 1111"}"#,
                "1111",
            ),
            (
                "multi-group prefix before shifted Luhn window must not leak trailing card digits",
                r#"{"raw":"9999 1004 4111 1111 1111 1111"}"#,
                "1111",
            ),
        ] {
            let redacted = redact_card_numbers(input);
            assert!(
                !redacted.contains(raw_pan) && redacted.contains("[REDACTED:card_number]"),
                "card number leaked in case `{label}`: {redacted}"
            );
        }

        // Prefix-embedded card immediately followed by a second formatted card:
        // both cards must be redacted while preserving `ref99`.
        assert_eq!(
            redact_card_numbers("ref994111111111111111 4111 1111 1111 1111"),
            "ref99[REDACTED:card_number] [REDACTED:card_number]"
        );
    }

    #[test]
    fn redact_body_scrubs_base64_bearer_token_tails() {
        for (label, data, expected) in [
            (
                "plain base64",
                r#"{"auth":"Bearer abc+def/ghi== next"}"#,
                r#"{"auth":"[REDACTED:bearer_token] next"}"#,
            ),
            (
                "json escaped slash",
                r#"{"auth":"Bearer abc+def\/ghi=="}"#,
                r#"{"auth":"[REDACTED:bearer_token]"}"#,
            ),
            (
                "json unicode escaped base64 chars",
                r#"{"auth":"Bearer abc\u002Bdef\u002Fghi\u003D\u003D"}"#,
                r#"{"auth":"[REDACTED:bearer_token]"}"#,
            ),
            (
                "double space after scheme",
                r#"{"auth":"Bearer  abc+def/ghi=="}"#,
                r#"{"auth":"[REDACTED:bearer_token]"}"#,
            ),
            (
                "lowercase bearer scheme",
                r#"{"auth":"bearer abc+def/ghi=="}"#,
                r#"{"auth":"[REDACTED:bearer_token]"}"#,
            ),
            (
                "json unicode escaped space separator",
                r#"{"auth":"Bearer\u0020abc+def\/ghi=="}"#,
                r#"{"auth":"[REDACTED:bearer_token]"}"#,
            ),
            (
                "json escaped tab separator",
                r#"{"auth":"Bearer\tabc+def/ghi=="}"#,
                r#"{"auth":"[REDACTED:bearer_token]"}"#,
            ),
            (
                "json unicode escaped tab separator",
                r#"{"auth":"Bearer\u0009abc+def/ghi=="}"#,
                r#"{"auth":"[REDACTED:bearer_token]"}"#,
            ),
            (
                "ordinary prose mentioning bearer is not over-redacted",
                r#"{"note":"the bearer of this note holds no token"}"#,
                r#"{"note":"the bearer of this note holds no token"}"#,
            ),
            (
                "lowercase bearer short all-letter prose boundary kept",
                r#"{"note":"bearer abcdefg"}"#,
                r#"{"note":"bearer abcdefg"}"#,
            ),
            (
                "lowercase bearer 8-letter token boundary redacted",
                r#"{"auth":"bearer abcdefgh"}"#,
                r#"{"auth":"[REDACTED:bearer_token]"}"#,
            ),
            (
                "lowercase bearer short alphanumeric token with digit redacted",
                r#"{"auth":"bearer abc1"}"#,
                r#"{"auth":"[REDACTED:bearer_token]"}"#,
            ),
        ] {
            let mut export = make_export();
            export.request_body = ExportBody::Utf8 {
                data: data.to_string(),
            };
            let result = redact(&export, &default_rules());
            match &result.export.request_body {
                ExportBody::Utf8 { data: actual } => {
                    assert_eq!(actual, expected, "case `{label}` failed");
                }
                _ => panic!("expected utf8 body"),
            }
        }
    }
}
