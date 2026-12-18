//! Pattern variant expansion and caps for streaming secret masking.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::fmt;
use std::ops::Range;

use zeroize::{Zeroize, Zeroizing};

use super::display::{
    SESSION_TOKEN_MASK, format_generic_mask, is_setting_shaped_bytes, known_key_prefix,
    username_looks_like_secret,
};

/// Maximum length of a single automaton pattern. Longer variants are split into
/// segments so per-stream hold-back stays bounded by this constant.
pub const MAX_PATTERN_BYTES: usize = 512;

/// Segment size used when cutting patterns longer than [`MAX_PATTERN_BYTES`].
pub const SEGMENT_BYTES: usize = 256;

/// Shortest secret value or pattern indexed by the streaming masker.
pub const MIN_PATTERN_BYTES: usize = 4;

/// Values of this many characters or fewer match only at word boundaries so
/// short ordinary words (such as `postgres`) do not mask inside identifiers.
pub const WORD_BOUNDARY_MAX_CHARS: usize = 8;

/// Shortest value that gets 3-alignment base64 / base64url core variants.
const MIN_BASE64_VALUE_BYTES: usize = 12;

/// Minimum secret-part prefix length required to trigger truncated-value prefix
/// masking.
const MIN_PREFIX_SECRET_BYTES: usize = 12;

/// Minimum raw length for prefix masking when a token has no known public
/// prefix.
const MIN_UNPREFIXED_TOKEN_LEN: usize = 17;

/// Upper bounds on compiled pattern-set size to prevent pathological huge
/// secrets from blowing up automaton build time or RAM.
const MAX_TOTAL_PATTERNS: usize = 4_096;
const MAX_TOTAL_PATTERN_BYTES: usize = 256 * 1024;
const MAX_PATTERN_BYTES_PER_SECRET: usize = 64 * 1024;
const MAX_LINES_PER_SECRET: usize = 1_024;
const MAX_LONG_VARIANT_BYTES: usize = 4_096;

/// Known public metadata keys inside JSON credential documents (such as GCP
/// service-account files). All other string leaves are indexed fail-closed.
const JSON_PUBLIC_METADATA_KEYS: &[&str] = &[
    "type",
    "project_id",
    "client_email",
    "client_id",
    "auth_uri",
    "token_uri",
    "universe_domain",
];

/// Final name segments of URL query parameters treated as secrets (split on
/// `_`, `-`, and camelCase boundaries). Keeps `authSource`, `authMechanism`,
/// and `keyspace` excluded while matching `auth_token`, `private_token`,
/// `x-api-key`, `access-token`, `X-Amz-Signature`, and `code`.
const SECRET_QUERY_PARAM_SEGMENTS: &[&str] = &[
    "token",
    "key",
    "secret",
    "password",
    "pass",
    "pwd",
    "passwd",
    "sig",
    "signature",
    "auth",
    "apikey",
    "code",
    "jwt",
    "session",
    "bearer",
];

/// Mundane structural/identifier keys in YAML or dotenv blobs whose short
/// values (such as `- name: admin` or `namespace: default`) are not standalone
/// secrets.
const MUNDANE_KV_KEYS: &[&str] = &[
    "name",
    "cluster",
    "server",
    "namespace",
    "context",
    "current-context",
    "user",
    "kind",
    "apiversion",
    "host",
    "hostname",
    "region",
    "env",
    "environment",
    "stage",
    "mode",
    "level",
    "log_level",
    "port",
];

/// Classification of an input secret fed into [`super::PatternSet::build`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SecretKind {
    /// Ordinary hidden environment variable. Set `force_secret` when `lpm.json`
    /// explicitly marks the key `secret: true`, overriding the setting-shaped
    /// skip.
    Value { force_secret: bool },
    /// Ephemeral session or proxy token; renders as `[lpm-session]`.
    SessionToken,
}

/// One secret value to include in a [`super::PatternSet`].
///
/// The `Debug` implementation intentionally omits the secret bytes.
#[derive(Clone)]
pub struct SecretInput {
    pub key: String,
    pub value: Zeroizing<Vec<u8>>,
    pub kind: SecretKind,
}

impl SecretInput {
    /// Creates a regular hidden secret entry.
    pub fn value(key: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            key: key.into(),
            value: Zeroizing::new(value.into()),
            kind: SecretKind::Value {
                force_secret: false,
            },
        }
    }

    /// Creates a hidden secret entry with `secret: true` override, masking even
    /// setting-shaped values.
    pub fn forced_value(key: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            key: key.into(),
            value: Zeroizing::new(value.into()),
            kind: SecretKind::Value { force_secret: true },
        }
    }

    /// Creates an ephemeral session or proxy token entry masked as
    /// `[lpm-session]`.
    pub fn session_token(value: impl Into<Vec<u8>>) -> Self {
        Self {
            key: String::new(),
            value: Zeroizing::new(value.into()),
            kind: SecretKind::SessionToken,
        }
    }
}

impl fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretInput")
            .field("key", &self.key)
            .field("value_len", &self.value.len())
            .field("kind", &self.kind)
            .finish()
    }
}

#[derive(Clone)]
pub(crate) struct PrefixTarget {
    pub(crate) key: u32,
    pub(crate) full: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct PatternInfo {
    pub(crate) key: u32,
    pub(crate) has_direct_match: bool,
    pub(crate) word_boundary: bool,
    pub(crate) b64_left: u8,
    pub(crate) b64_right: u8,
    pub(crate) b64_pad: u8,
    pub(crate) b64_std: bool,
    pub(crate) b64_url: bool,
    pub(crate) right_context: u8,
    pub(crate) leaf: bool,
    pub(crate) prefix_targets: Range<u32>,
}

#[derive(Default)]
pub(crate) struct BuiltPatterns {
    pub(crate) patterns: Vec<Zeroizing<Vec<u8>>>,
    pub(crate) infos: Vec<PatternInfo>,
    pub(crate) masks: Vec<Vec<u8>>,
    pub(crate) prefix_pool: Vec<PrefixTarget>,
    pub(crate) skipped_setting: usize,
    pub(crate) skipped_short: usize,
    pub(crate) skipped_budget: usize,
    pub(crate) truncated_secrets: usize,
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[inline]
pub(crate) fn is_b64_char(byte: u8, std: bool, url: bool) -> bool {
    byte.is_ascii_alphanumeric()
        || (std && (byte == b'+' || byte == b'/'))
        || (url && (byte == b'-' || byte == b'_'))
}

#[inline]
pub(crate) fn is_any_b64_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_')
}

fn b64_encode(data: &[u8], url: bool, pad: bool) -> Zeroizing<Vec<u8>> {
    let alpha = if url { B64_URL } else { B64_STD };
    let mut out = Zeroizing::new(Vec::with_capacity(data.len().div_ceil(3) * 4));
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let packed = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let chars = chunk.len() + 1;
        for i in 0..4 {
            if i < chars {
                out.push(alpha[((packed >> (18 - 6 * i)) & 63) as usize]);
            } else if pad {
                out.push(b'=');
            }
        }
    }
    out
}

const B64_DECODE_TABLE: [u8; 256] = {
    let mut table = [255u8; 256];
    let mut i = 0;
    while i < 64 {
        table[B64_STD[i] as usize] = i as u8;
        i += 1;
    }
    table[b'-' as usize] = 62;
    table[b'_' as usize] = 63;
    table
};

fn b64_decode(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len() * 3 / 4));
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &byte in input {
        if matches!(byte, b'=' | b'\n' | b'\r') {
            continue;
        }
        let val = B64_DECODE_TABLE[byte as usize];
        if val == 255 {
            return None;
        }
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Extracts the base64 core of `value` when positioned `align` bytes into a
/// 3-byte group: only characters whose 6 bits come strictly from `value`.
fn b64_core(value: &[u8], align: usize, url: bool) -> (Zeroizing<Vec<u8>>, u8, u8, u8) {
    let mut data = Zeroizing::new(Vec::with_capacity(align + value.len()));
    data.resize(align, 0);
    data.extend_from_slice(value);
    let encoded = b64_encode(&data, url, false);
    let start_bit = 8 * align;
    let end_bit = 8 * (align + value.len());
    let first = start_bit.div_ceil(6);
    let last = end_bit / 6;
    let core = Zeroizing::new(encoded[first..last].to_vec());
    let left_widen = u8::from(!start_bit.is_multiple_of(6));
    let rem = (align + value.len()) % 3;
    let right_widen = u8::from(!end_bit.is_multiple_of(6));
    let pad = if rem == 0 { 0 } else { (3 - rem) as u8 };
    (core, left_widen, right_widen, pad)
}

fn push_hex_escape(out: &mut Vec<u8>, byte: u8, lowercase: bool) {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if lowercase { HEX_LOWER } else { HEX_UPPER };
    out.push(b'%');
    out.push(hex[(byte >> 4) as usize]);
    out.push(hex[(byte & 0x0f) as usize]);
}

#[inline]
fn is_url_component_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte)
}

#[inline]
fn is_url_rfc3986_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
}

#[inline]
fn is_url_python_quote_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte)
}

#[inline]
fn is_url_form_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"*-._".contains(&byte)
}

fn url_component_encode_if_changed(value: &[u8], lowercase: bool) -> Option<Zeroizing<Vec<u8>>> {
    if value.iter().all(|&b| is_url_component_safe(b)) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(value.len().saturating_mul(3)));
    for &byte in value {
        if is_url_component_safe(byte) {
            out.push(byte);
        } else {
            push_hex_escape(&mut out, byte, lowercase);
        }
    }
    Some(out)
}

/// Strict RFC 3986 percent-encoding (Python `urllib.parse.quote(safe='')`,
/// PHP `rawurlencode`).
fn url_rfc3986_encode_if_changed(value: &[u8], lowercase: bool) -> Option<Zeroizing<Vec<u8>>> {
    if value.iter().all(|&b| is_url_rfc3986_safe(b)) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(value.len().saturating_mul(3)));
    for &byte in value {
        if is_url_rfc3986_safe(byte) {
            out.push(byte);
        } else {
            push_hex_escape(&mut out, byte, lowercase);
        }
    }
    Some(out)
}

/// Python `urllib.parse.quote(s)` default encoding (keeps `/` unescaped).
fn url_python_quote_encode_if_changed(value: &[u8], lowercase: bool) -> Option<Zeroizing<Vec<u8>>> {
    if value.iter().all(|&b| is_url_python_quote_safe(b)) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(value.len().saturating_mul(3)));
    for &byte in value {
        if is_url_python_quote_safe(byte) {
            out.push(byte);
        } else {
            push_hex_escape(&mut out, byte, lowercase);
        }
    }
    Some(out)
}

fn url_form_encode_if_changed(value: &[u8], lowercase: bool) -> Option<Zeroizing<Vec<u8>>> {
    if value.iter().all(|&b| is_url_form_safe(b)) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(value.len().saturating_mul(3)));
    for &byte in value {
        if is_url_form_safe(byte) {
            out.push(byte);
        } else if byte == b' ' {
            out.push(b'+');
        } else {
            push_hex_escape(&mut out, byte, lowercase);
        }
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(value: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(value.len()));
    let mut i = 0;
    while i < value.len() {
        if value[i] == b'%'
            && i + 2 < value.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(value[i + 1]), hex_nibble(value[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(value[i]);
        i += 1;
    }
    out
}

#[inline]
fn push_u_escape(out: &mut Vec<u8>, unit: u16, uppercase_hex: bool) {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase_hex { HEX_UPPER } else { HEX_LOWER };
    out.extend_from_slice(&[
        b'\\',
        b'u',
        hex[((unit >> 12) & 0xf) as usize],
        hex[((unit >> 8) & 0xf) as usize],
        hex[((unit >> 4) & 0xf) as usize],
        hex[(unit & 0xf) as usize],
    ]);
}

fn json_escape_if_changed(
    text: &str,
    escape_slash: bool,
    escape_non_ascii: bool,
    escape_html: bool,
    escape_dotnet_extra: bool,
    uppercase_hex: bool,
) -> Option<Zeroizing<Vec<u8>>> {
    let needs_escape = text.chars().any(|ch| {
        matches!(ch, '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}')
            || (ch as u32) < 0x20
            || (escape_slash && ch == '/')
            || (escape_html && matches!(ch, '&' | '<' | '>' | '\u{2028}' | '\u{2029}'))
            || (escape_dotnet_extra && matches!(ch, '+' | '\''))
            || (escape_non_ascii && (ch as u32) > 0x7e)
    });
    if !needs_escape {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() + 8));
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '/' if escape_slash => out.extend_from_slice(b"\\/"),
            '&' if escape_html => out.extend_from_slice(b"\\u0026"),
            '<' if escape_html => out.extend_from_slice(if uppercase_hex {
                b"\\u003C"
            } else {
                b"\\u003c"
            }),
            '>' if escape_html => out.extend_from_slice(if uppercase_hex {
                b"\\u003E"
            } else {
                b"\\u003e"
            }),
            '+' if escape_dotnet_extra => out.extend_from_slice(if uppercase_hex {
                b"\\u002B"
            } else {
                b"\\u002b"
            }),
            '\'' if escape_dotnet_extra => out.extend_from_slice(b"\\u0027"),
            '\u{2028}' if escape_html => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' if escape_html => out.extend_from_slice(b"\\u2029"),
            c if (c as u32) < 0x20 => {
                push_u_escape(&mut out, c as u16, uppercase_hex);
            }
            c if escape_non_ascii && (c as u32) > 0x7e => {
                let mut utf16 = [0u16; 2];
                for unit in c.encode_utf16(&mut utf16) {
                    push_u_escape(&mut out, *unit, uppercase_hex);
                }
            }
            c => {
                let mut utf8 = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes());
            }
        }
    }
    Some(out)
}

fn is_json_public_metadata_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    JSON_PUBLIC_METADATA_KEYS
        .iter()
        .any(|candidate| key.eq_ignore_ascii_case(candidate))
        || (bytes.len() >= 9 && bytes[bytes.len() - 9..].eq_ignore_ascii_case(b"_cert_url"))
}

fn is_secret_like_json_key(key: &str) -> bool {
    if known_key_prefix(key).is_some() {
        return true;
    }
    let bytes = key.as_bytes();
    bytes.len() >= 20
        && bytes.iter().any(u8::is_ascii_digit)
        && bytes.iter().any(u8::is_ascii_uppercase)
        && bytes.iter().any(u8::is_ascii_lowercase)
        && looks_high_entropy_prefix(&bytes[..MIN_PREFIX_SECRET_BYTES])
}

fn collect_json_secret_leaves(
    json: &serde_json::Value,
    out: &mut Vec<Zeroizing<Vec<u8>>>,
    has_metadata_key: &mut bool,
) {
    match json {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if is_secret_like_json_key(k) {
                    out.push(Zeroizing::new(k.as_bytes().to_vec()));
                }
                if is_json_public_metadata_key(k) {
                    *has_metadata_key = true;
                    if matches!(
                        v,
                        serde_json::Value::Object(_) | serde_json::Value::Array(_)
                    ) {
                        collect_json_secret_leaves(v, out, has_metadata_key);
                    }
                    continue;
                }
                match v {
                    serde_json::Value::String(s) => {
                        out.push(Zeroizing::new(s.as_bytes().to_vec()));
                    }
                    serde_json::Value::Number(n) => {
                        let s = n.to_string();
                        if !is_setting_shaped_bytes(s.as_bytes()) {
                            out.push(Zeroizing::new(s.into_bytes()));
                        }
                    }
                    _ => collect_json_secret_leaves(v, out, has_metadata_key),
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                match item {
                    serde_json::Value::String(s) => {
                        out.push(Zeroizing::new(s.as_bytes().to_vec()));
                    }
                    serde_json::Value::Number(n) => {
                        let s = n.to_string();
                        if !is_setting_shaped_bytes(s.as_bytes()) {
                            out.push(Zeroizing::new(s.into_bytes()));
                        }
                    }
                    _ => collect_json_secret_leaves(item, out, has_metadata_key),
                }
            }
        }
        _ => {}
    }
}

/// Parses `value` as JSON and returns `Some((secret_leaves, has_metadata_key))`
/// when `value` is a valid JSON object or array, failing closed by collecting
/// every string leaf except known public metadata keys.
fn parse_json_secret_leaves(value: &[u8]) -> Option<(Vec<Zeroizing<Vec<u8>>>, bool)> {
    let trimmed = trim_ascii(value);
    if !matches!(trimmed.first(), Some(b'{' | b'[')) {
        return None;
    }
    let parsed = serde_json::from_slice::<serde_json::Value>(trimmed).ok()?;
    let mut leaves = Vec::new();
    let mut has_metadata_key = false;
    collect_json_secret_leaves(&parsed, &mut leaves, &mut has_metadata_key);
    Some((leaves, has_metadata_key))
}

fn char_count(value: &[u8]) -> usize {
    match std::str::from_utf8(value) {
        Ok(s) => s.chars().count(),
        Err(_) => value.len(),
    }
}

fn needs_word_boundary(value: &[u8]) -> bool {
    char_count(value) <= WORD_BOUNDARY_MAX_CHARS
}

fn is_pem_armor(line: &[u8]) -> bool {
    line.starts_with(b"-----BEGIN ") || line.starts_with(b"-----END ")
}

fn strip_optional_quotes(value: &[u8]) -> &[u8] {
    if value.len() >= 2
        && ((value[0] == b'"' && value[value.len() - 1] == b'"')
            || (value[0] == b'\'' && value[value.len() - 1] == b'\''))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn is_kv_identifier(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_mundane_kv_key(key: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(key) else {
        return false;
    };
    MUNDANE_KV_KEYS
        .iter()
        .any(|candidate| s.eq_ignore_ascii_case(candidate))
}

/// Extracts `(key, value)` from a trimmed `KEY=VALUE`, `export KEY=VALUE`, or
/// YAML `key: value` line.
fn extract_kv_line(trimmed: &[u8]) -> Option<(&[u8], &[u8])> {
    let line = trimmed.strip_prefix(b"- ").map_or(trimmed, trim_ascii);
    let line = line.strip_prefix(b"export ").map_or(line, trim_ascii);
    if let Some(eq) = line.iter().position(|&b| b == b'=') {
        let key = trim_ascii(&line[..eq]);
        let raw_val = trim_ascii(&line[eq + 1..]);
        // Base64 / PEM final lines ending in `==` or single `=` padding
        // (total length a multiple of 4, mixed case or digits, no KV separators)
        // are secret payload lines, not `KEY=VALUE` assignments.
        let has_upper = key.iter().any(u8::is_ascii_uppercase);
        let has_lower = key.iter().any(u8::is_ascii_lowercase);
        let has_digit = key.iter().any(u8::is_ascii_digit);
        let is_b64_padding = raw_val == b"="
            || (raw_val.is_empty()
                && !key.contains(&b'_')
                && !key.contains(&b'.')
                && !key.contains(&b'-')
                && ((key.len() >= 12 && (has_lower || has_digit))
                    || (key.len() >= 3
                        && (key.len() + 1).is_multiple_of(4)
                        && ((has_upper && (has_lower || has_digit)) || (has_lower && has_digit)))));
        if !is_b64_padding && is_kv_identifier(key) {
            let val = strip_optional_quotes(raw_val);
            return Some((key, val));
        }
    }
    if let Some(colon) = line.windows(2).position(|w| w == b": ") {
        let key = trim_ascii(&line[..colon]);
        if is_kv_identifier(key) {
            let val = strip_optional_quotes(trim_ascii(&line[colon + 2..]));
            return Some((key, val));
        }
    }
    None
}

fn is_ignorable_multiline_line(line: &[u8]) -> bool {
    let trimmed = trim_ascii(line);
    if trimmed.len() < MIN_PATTERN_BYTES
        || is_pem_armor(trimmed)
        || is_setting_shaped_bytes(trimmed)
    {
        return true;
    }
    // Skip bare YAML section headers like `users:`, `clusters:`, or `- user:`.
    if trimmed.ends_with(b":") {
        let head = trimmed[..trimmed.len() - 1]
            .strip_prefix(b"- ")
            .map_or(&trimmed[..trimmed.len() - 1], trim_ascii);
        if is_kv_identifier(head) {
            return true;
        }
    }
    // Skip structural lines such as `},`, `],`, or `----`.
    let alnum = trimmed.iter().filter(|b| b.is_ascii_alphanumeric()).count();
    if alnum < MIN_PATTERN_BYTES {
        return true;
    }
    // Skip `KEY=VALUE` or `key: value` lines whose value is short, setting-shaped,
    // or a mundane identifier (such as `- name: admin`).
    if let Some((key, val)) = extract_kv_line(trimmed)
        && (val.len() < MIN_PATTERN_BYTES
            || is_setting_shaped_bytes(val)
            || (is_mundane_kv_key(key) && !val.windows(3).any(|w| w == b"://")))
    {
        return true;
    }
    false
}

fn trim_ascii(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &value[start..end]
}

fn extract_url_credentials(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let Ok(s) = std::str::from_utf8(value) else {
        return Vec::new();
    };
    let Some(scheme_pos) = s.find("://") else {
        return Vec::new();
    };
    let rest = &s[scheme_pos + 3..];
    let mut out = Vec::new();

    // Standard authority slice (before first `/`, `?`, `#`).
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut found_standard = false;
    if let Some(at) = rest[..auth_end].rfind('@') {
        collect_userinfo_credentials(&rest[..at], &mut out);
        found_standard = true;
    }

    // Last-`@` fallback handles passwords containing unencoded `/`, `?`, or `#`
    // (for example `postgresql://user:pa/ssWord99zz@host/db`), while rejecting
    // `@` in path/query segments such as `https://host:443/@scope/pkg` or
    // `http://localhost:3000/?contact=a@b.c`.
    if !found_standard
        && let Some(last_at) = rest.rfind('@')
        && last_at >= auth_end
        && last_at > 0
        && rest.as_bytes()[last_at - 1] != b'/'
    {
        let before_at = &rest[..last_at];
        let after_at = &rest[last_at + 1..];
        let host_part = &after_at[..after_at.find(['/', '?', '#']).unwrap_or(after_at.len())];
        if !host_part.is_empty()
            && !host_part.bytes().any(|b| b.is_ascii_whitespace())
            && let Some(colon) = before_at.find(':')
            && colon < auth_end
        {
            let user = &before_at[..colon];
            let first_after_colon = &rest[colon + 1..auth_end];
            let looks_like_host_port = user.contains('.')
                || user.eq_ignore_ascii_case("localhost")
                || ((1..=5).contains(&first_after_colon.len())
                    && first_after_colon.bytes().all(|b| b.is_ascii_digit()));
            if !user.is_empty() && !user.contains(['/', '?', '#']) && !looks_like_host_port {
                collect_userinfo_credentials(before_at, &mut out);
            }
        }
    }

    out
}

fn collect_userinfo_credentials(userinfo: &str, out: &mut Vec<Zeroizing<Vec<u8>>>) {
    if let Some(colon) = userinfo.find(':') {
        let user = &userinfo[..colon];
        let password = &userinfo[colon + 1..];
        if !password.is_empty() {
            out.push(Zeroizing::new(password.as_bytes().to_vec()));
        }
        if !user.is_empty() && username_looks_like_secret(user) {
            out.push(Zeroizing::new(user.as_bytes().to_vec()));
        }
    } else if !userinfo.is_empty() {
        // Username with no password: index when it looks like a token/secret
        // (such as `https://ghp_...@github.com/...` or `redis://token@host`).
        let is_mundane_user = matches!(
            userinfo.to_ascii_lowercase().as_str(),
            "git" | "root" | "admin" | "postgres" | "mysql" | "user" | "default" | "anonymous"
        );
        if username_looks_like_secret(userinfo) || (!is_mundane_user && userinfo.len() >= 12) {
            out.push(Zeroizing::new(userinfo.as_bytes().to_vec()));
        }
    }
}

fn last_param_segment(name: &str) -> &str {
    let bytes = name.as_bytes();
    let mut start = 0;
    for i in 1..bytes.len() {
        if matches!(bytes[i - 1], b'_' | b'-')
            || (bytes[i].is_ascii_uppercase() && bytes[i - 1].is_ascii_lowercase())
        {
            start = i;
        }
    }
    &name[start..]
}

fn is_secret_query_param(name: &str) -> bool {
    let seg = last_param_segment(name);
    SECRET_QUERY_PARAM_SEGMENTS
        .iter()
        .any(|allowed| seg.eq_ignore_ascii_case(allowed))
}

fn url_secret_query_values(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let Ok(s) = std::str::from_utf8(value) else {
        return Vec::new();
    };
    if !s.contains("://") {
        return Vec::new();
    }
    let Some(q) = s.find('?') else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for pair in s[q + 1..].split(['&', '#']) {
        if let Some((k, val)) = pair.split_once('=')
            && is_secret_query_param(k)
            && val.len() >= MIN_PATTERN_BYTES
        {
            out.push(Zeroizing::new(val.as_bytes().to_vec()));
        }
    }
    out
}

/// Returns `true` when `prefix` looks like a high-entropy secret token prefix
/// rather than a common identifier, email, hostname, path, or JWT header.
fn looks_high_entropy_prefix(prefix: &[u8]) -> bool {
    looks_high_entropy_prefix_inner(prefix, false)
}

fn looks_high_entropy_prefix_inner(prefix: &[u8], allow_slash: bool) -> bool {
    if prefix.len() < MIN_PREFIX_SECRET_BYTES {
        return false;
    }
    if prefix.starts_with(b"eyJ") || prefix.starts_with(b"/") {
        return false;
    }
    if prefix.iter().any(|&b| {
        matches!(b, b'@' | b'.' | b':' | b'\\')
            || (!allow_slash && b == b'/')
            || b.is_ascii_whitespace()
            || b < 0x20
    }) {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    for &b in prefix {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
        has_upper |= b.is_ascii_uppercase();
        has_lower |= b.is_ascii_lowercase();
        has_digit |= b.is_ascii_digit();
    }
    let classes = usize::from(has_upper) + usize::from(has_lower) + usize::from(has_digit);
    let min_classes = if allow_slash && prefix.contains(&b'/') {
        3
    } else {
        2
    };
    distinct >= 8 && classes >= min_classes
}

fn is_path_like_slash_value(value: &[u8]) -> bool {
    value.starts_with(b"/") || value.starts_with(b"./") || value.starts_with(b"../")
}

/// Snaps `end` forward past UTF-8 continuation bytes when `bytes` is valid
/// UTF-8 so 256-byte segmentation never cuts a multi-byte character in half.
fn snap_segment_end(bytes: &[u8], is_utf8: bool, mut end: usize) -> usize {
    if is_utf8 {
        while end < bytes.len() && (0x80..=0xbf).contains(&bytes[end]) {
            end += 1;
        }
    }
    if bytes.len().saturating_sub(end) < SEGMENT_BYTES / 2 {
        end = bytes.len();
    }
    end
}

/// Computes `(trigger_bytes, full_extension_target)` pairs for truncated-value
/// prefix masking when `value` is eligible.
type PrefixTriggerEntry = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

fn prefix_triggers_for_value(value: &[u8]) -> Vec<PrefixTriggerEntry> {
    if value.contains(&b'\n')
        || value.contains(&b'\r')
        || value.iter().any(|b| b.is_ascii_whitespace() || *b < 0x20)
    {
        return Vec::new();
    }
    if value.windows(3).any(|w| w == b"://")
        || matches!(value.first(), Some(b'{' | b'['))
        || is_pem_armor(value)
    {
        return Vec::new();
    }
    if value.len() <= MAX_PATTERN_BYTES {
        if let Ok(text) = std::str::from_utf8(value)
            && let Some(prefix) = known_key_prefix(text)
        {
            let trigger_len = prefix.len() + MIN_PREFIX_SECRET_BYTES;
            if value.len() > trigger_len && trigger_len <= MAX_PATTERN_BYTES {
                return vec![(
                    Zeroizing::new(value[..trigger_len].to_vec()),
                    Zeroizing::new(value.to_vec()),
                )];
            }
            return Vec::new();
        }
        let has_slash = value.contains(&b'/');
        let slash_token_ok = !has_slash
            || (!is_path_like_slash_value(value)
                && value.iter().any(u8::is_ascii_uppercase)
                && value.iter().any(u8::is_ascii_lowercase)
                && value.iter().any(u8::is_ascii_digit));
        if value.len() >= MIN_UNPREFIXED_TOKEN_LEN
            && slash_token_ok
            && !value
                .iter()
                .any(|&b| matches!(b, b'@' | b'.' | b':' | b'\\'))
            && looks_high_entropy_prefix_inner(&value[..MIN_PREFIX_SECRET_BYTES], has_slash)
        {
            return vec![(
                Zeroizing::new(value[..MIN_PREFIX_SECRET_BYTES].to_vec()),
                Zeroizing::new(value.to_vec()),
            )];
        }
        return Vec::new();
    }

    // Long single-line token (> MAX_PATTERN_BYTES): attach a prefix trigger at
    // every segment boundary so truncations at any offset past byte 512 still
    // mask the trailing partial segment.
    let eligible_long = !value.starts_with(b"eyJ")
        && !value
            .iter()
            .any(|&b| matches!(b, b'@' | b'.' | b'/' | b':'))
        && looks_high_entropy_prefix(&value[..MIN_PREFIX_SECRET_BYTES]);
    if !eligible_long {
        return Vec::new();
    }
    let is_utf8 = std::str::from_utf8(value).is_ok();
    let mut triggers = Vec::new();
    let mut start = 0;
    while start < value.len() {
        let end = snap_segment_end(value, is_utf8, (start + SEGMENT_BYTES).min(value.len()));
        let seg = &value[start..end];
        if seg.len() > MIN_PREFIX_SECRET_BYTES
            && looks_high_entropy_prefix(&seg[..MIN_PREFIX_SECRET_BYTES])
        {
            triggers.push((
                Zeroizing::new(seg[..MIN_PREFIX_SECRET_BYTES].to_vec()),
                Zeroizing::new(seg.to_vec()),
            ));
        }
        start = end;
    }
    triggers
}

#[derive(PartialEq, Eq, Hash)]
struct ZeroizedKey(Vec<u8>);

impl Borrow<[u8]> for ZeroizedKey {
    #[inline]
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizedKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

struct BuilderCtx<'a> {
    out: &'a mut BuiltPatterns,
    seen: HashMap<ZeroizedKey, usize>,
    pending_prefixes: Vec<Vec<PrefixTarget>>,
    total_pattern_bytes: usize,
    secret_pattern_bytes: usize,
    secret_truncated: bool,
    raw_priority_pass: bool,
}

impl BuilderCtx<'_> {
    #[inline]
    fn within_budget(&self, added_bytes: usize) -> bool {
        let global_cap = if self.raw_priority_pass {
            MAX_TOTAL_PATTERN_BYTES.saturating_mul(2)
        } else {
            MAX_TOTAL_PATTERN_BYTES
        };
        let pattern_cap = if self.raw_priority_pass {
            MAX_TOTAL_PATTERNS.saturating_mul(2)
        } else {
            MAX_TOTAL_PATTERNS
        };
        self.out.patterns.len() < pattern_cap
            && self.total_pattern_bytes.saturating_add(added_bytes) <= global_cap
            && self.secret_pattern_bytes.saturating_add(added_bytes) <= MAX_PATTERN_BYTES_PER_SECRET
    }

    fn note_budget_skip(&mut self) {
        self.out.skipped_budget += 1;
        self.secret_truncated = true;
    }

    fn push_direct(
        &mut self,
        key: u32,
        word_boundary: bool,
        pattern: Zeroizing<Vec<u8>>,
        b64: Option<(u8, u8, u8, bool)>,
    ) {
        if pattern.len() < MIN_PATTERN_BYTES {
            if !self.raw_priority_pass {
                self.out.skipped_short += 1;
            }
            return;
        }
        if pattern.len() > MAX_PATTERN_BYTES {
            let is_utf8 = std::str::from_utf8(pattern.as_slice()).is_ok();
            let mut start = 0;
            while start < pattern.len() {
                let end = snap_segment_end(
                    pattern.as_slice(),
                    is_utf8,
                    (start + SEGMENT_BYTES).min(pattern.len()),
                );
                self.push_direct(
                    key,
                    false,
                    Zeroizing::new(pattern[start..end].to_vec()),
                    None,
                );
                start = end;
            }
            return;
        }
        let needs_right_wb = pattern_needs_right_wb(pattern.as_slice());
        if let Some(&existing_idx) = self.seen.get(pattern.as_slice()) {
            let info = &mut self.out.infos[existing_idx];
            if !info.has_direct_match {
                info.has_direct_match = true;
                info.key = key;
                info.word_boundary = word_boundary;
            } else {
                info.word_boundary &= word_boundary;
            }
            if let Some((l, r, pad, url)) = b64 {
                info.b64_left = info.b64_left.max(l);
                info.b64_right = info.b64_right.max(r);
                info.b64_pad = info.b64_pad.max(pad);
                if url {
                    info.b64_url = true;
                } else {
                    info.b64_std = true;
                }
            }
            info.right_context =
                (info.b64_right + info.b64_pad).max(u8::from(info.word_boundary && needs_right_wb));
            return;
        }
        if !self.within_budget(pattern.len()) {
            self.note_budget_skip();
            return;
        }
        let idx = self.out.patterns.len();
        self.total_pattern_bytes += pattern.len();
        self.secret_pattern_bytes += pattern.len();
        self.seen.insert(ZeroizedKey(pattern.to_vec()), idx);
        let mut info = PatternInfo {
            key,
            has_direct_match: true,
            word_boundary,
            ..PatternInfo::default()
        };
        if let Some((l, r, pad, url)) = b64 {
            info.b64_left = l;
            info.b64_right = r;
            info.b64_pad = pad;
            if url {
                info.b64_url = true;
            } else {
                info.b64_std = true;
            }
        }
        info.right_context =
            (info.b64_right + info.b64_pad).max(u8::from(word_boundary && needs_right_wb));
        self.out.patterns.push(pattern);
        self.out.infos.push(info);
        self.pending_prefixes.push(Vec::new());
    }

    fn push_prefix_trigger(
        &mut self,
        key: u32,
        trigger: Zeroizing<Vec<u8>>,
        full: Zeroizing<Vec<u8>>,
    ) {
        if trigger.len() < MIN_PATTERN_BYTES || trigger.len() > MAX_PATTERN_BYTES {
            return;
        }
        let idx = if let Some(&existing_idx) = self.seen.get(trigger.as_slice()) {
            existing_idx
        } else {
            if !self.within_budget(trigger.len()) {
                self.note_budget_skip();
                return;
            }
            let idx = self.out.patterns.len();
            self.total_pattern_bytes += trigger.len();
            self.secret_pattern_bytes += trigger.len();
            self.seen.insert(ZeroizedKey(trigger.to_vec()), idx);
            self.out.patterns.push(trigger);
            self.out.infos.push(PatternInfo {
                key,
                has_direct_match: false,
                ..PatternInfo::default()
            });
            self.pending_prefixes.push(Vec::new());
            idx
        };
        if !self.pending_prefixes[idx]
            .iter()
            .any(|existing| existing.full.as_slice() == full.as_slice())
        {
            self.pending_prefixes[idx].push(PrefixTarget { key, full });
        }
    }

    fn push_json_variants(
        &mut self,
        key: u32,
        value: &[u8],
        word_boundary: bool,
        include_non_ascii: bool,
    ) {
        let Ok(text) = std::str::from_utf8(value) else {
            return;
        };
        if let Some(std_json) = json_escape_if_changed(text, false, false, false, false, false) {
            self.push_direct(key, word_boundary, std_json, None);
        }
        if let Some(v) = json_escape_if_changed(text, true, false, false, false, false) {
            self.push_direct(key, word_boundary, v, None);
        }
        if include_non_ascii {
            if let Some(v) = json_escape_if_changed(text, false, true, false, false, false) {
                self.push_direct(key, word_boundary, v, None);
            }
            if let Some(v) = json_escape_if_changed(text, true, true, false, false, false) {
                self.push_direct(key, word_boundary, v, None);
            }
            if let Some(v) = json_escape_if_changed(text, false, true, false, false, true) {
                self.push_direct(key, word_boundary, v, None);
            }
            if let Some(v) = json_escape_if_changed(text, false, true, true, true, true) {
                self.push_direct(key, word_boundary, v, None);
            }
        }
        if let Some(v) = json_escape_if_changed(text, false, false, true, false, false) {
            self.push_direct(key, word_boundary, v, None);
        }
        if let Some(v) = json_escape_if_changed(text, false, false, true, true, true) {
            self.push_direct(key, word_boundary, v, None);
        }
    }

    fn push_full_variants(&mut self, key: u32, value: &[u8], word_boundary: bool) {
        self.push_direct(key, word_boundary, Zeroizing::new(value.to_vec()), None);
        if let Some(v) = url_component_encode_if_changed(value, false) {
            self.push_direct(key, word_boundary, v, None);
        }
        if let Some(v) = url_component_encode_if_changed(value, true) {
            self.push_direct(key, word_boundary, v, None);
        }
        if let Some(v) = url_rfc3986_encode_if_changed(value, false) {
            self.push_direct(key, word_boundary, v, None);
        }
        if let Some(v) = url_rfc3986_encode_if_changed(value, true) {
            self.push_direct(key, word_boundary, v, None);
        }
        if let Some(v) = url_python_quote_encode_if_changed(value, false) {
            self.push_direct(key, word_boundary, v, None);
        }
        if let Some(v) = url_python_quote_encode_if_changed(value, true) {
            self.push_direct(key, word_boundary, v, None);
        }
        if let Some(v) = url_form_encode_if_changed(value, false) {
            self.push_direct(key, word_boundary, v, None);
        }
        if let Some(v) = url_form_encode_if_changed(value, true) {
            self.push_direct(key, word_boundary, v, None);
        }
        self.push_json_variants(key, value, word_boundary, true);
        if value.len() >= MIN_BASE64_VALUE_BYTES {
            for url in [false, true] {
                for align in 0..3 {
                    let (core, l, r, pad) = b64_core(value, align, url);
                    self.push_direct(key, false, core, Some((l, r, pad, url)));
                }
            }
        }
    }

    fn push_exact_and_json(&mut self, key: u32, value: &[u8], word_boundary: bool) {
        self.push_direct(key, word_boundary, Zeroizing::new(value.to_vec()), None);
        self.push_json_variants(key, value, word_boundary, false);
    }

    fn index_raw_value(&mut self, key: u32, value: &[u8], force_secret: bool) {
        if value.len() < MIN_PATTERN_BYTES {
            return;
        }
        if !force_secret && is_setting_shaped_bytes(value) {
            return;
        }
        if let Some((leaves, has_metadata_key)) = parse_json_secret_leaves(value) {
            let mut any_leaf_qualified = false;
            for leaf in &leaves {
                if leaf.len() >= MIN_PATTERN_BYTES
                    && (force_secret || !is_setting_shaped_bytes(leaf))
                {
                    any_leaf_qualified = true;
                }
                self.index_raw_value(key, leaf, force_secret);
                for cred in extract_url_credentials(leaf) {
                    self.index_raw_value(key, &cred, force_secret);
                }
            }
            if value.len() <= MAX_PATTERN_BYTES && (!any_leaf_qualified || !has_metadata_key) {
                self.push_direct(
                    key,
                    needs_word_boundary(value),
                    Zeroizing::new(value.to_vec()),
                    None,
                );
            }
            return;
        }
        let mut lines: Vec<&[u8]> = value
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .collect();
        while lines.last().is_some_and(|line| line.is_empty()) {
            lines.pop();
        }
        if lines.len() <= 1 {
            let effective = lines.first().copied().unwrap_or(value);
            if effective.len() >= MIN_PATTERN_BYTES
                && (force_secret || !is_setting_shaped_bytes(effective))
            {
                self.push_direct(
                    key,
                    needs_word_boundary(effective),
                    Zeroizing::new(effective.to_vec()),
                    None,
                );
            }
            let cleaned = trim_ascii(strip_optional_quotes(trim_ascii(effective)));
            if cleaned != effective
                && cleaned.len() >= MIN_PATTERN_BYTES
                && (force_secret || !is_setting_shaped_bytes(cleaned))
            {
                self.push_direct(
                    key,
                    needs_word_boundary(cleaned),
                    Zeroizing::new(cleaned.to_vec()),
                    None,
                );
            }
            return;
        }
        if lines.len() > MAX_LINES_PER_SECRET {
            self.secret_truncated = true;
        }
        let mut indexed_lines = 0usize;
        for line in lines.iter().take(MAX_LINES_PER_SECRET) {
            let trimmed = trim_ascii(line);
            if is_ignorable_multiline_line(trimmed) {
                continue;
            }
            indexed_lines += 1;
            self.push_direct(
                key,
                needs_word_boundary(trimmed),
                Zeroizing::new(trimmed.to_vec()),
                None,
            );
            if let Some((_, val)) = extract_kv_line(trimmed)
                && val.len() >= MIN_PATTERN_BYTES
                && (force_secret || !is_setting_shaped_bytes(val))
            {
                self.push_direct(
                    key,
                    needs_word_boundary(val),
                    Zeroizing::new(val.to_vec()),
                    None,
                );
            }
        }
        if value.len() <= MAX_PATTERN_BYTES
            && (indexed_lines == 0 || !is_ignorable_multiline_line(trim_ascii(lines[0])))
        {
            self.push_direct(
                key,
                needs_word_boundary(value),
                Zeroizing::new(value.to_vec()),
                None,
            );
        }
    }

    fn index_json_leaves(
        &mut self,
        key: u32,
        value: &[u8],
        leaves: &[Zeroizing<Vec<u8>>],
        has_metadata_key: bool,
        force_secret: bool,
    ) {
        let mut any_leaf_qualified = false;
        for leaf in leaves {
            if leaf.len() >= MIN_PATTERN_BYTES && (force_secret || !is_setting_shaped_bytes(leaf)) {
                any_leaf_qualified = true;
            }
            self.index_value(key, leaf, force_secret, 1);
            for cred in extract_url_credentials(leaf) {
                self.index_value(key, &cred, force_secret, 2);
                let decoded = percent_decode(&cred);
                if decoded.as_slice() != cred.as_slice() {
                    self.index_value(key, &decoded, force_secret, 2);
                }
            }
            for query_val in url_secret_query_values(leaf) {
                self.index_value(key, &query_val, force_secret, 2);
                let decoded = percent_decode(&query_val);
                if decoded.as_slice() != query_val.as_slice() {
                    self.index_value(key, &decoded, force_secret, 2);
                }
            }
        }
        if value.len() <= MAX_PATTERN_BYTES && (!any_leaf_qualified || !has_metadata_key) {
            self.push_exact_and_json(key, value, needs_word_boundary(value));
        }
    }

    fn index_value(&mut self, key: u32, value: &[u8], force_secret: bool, depth: u8) {
        if value.len() < MIN_PATTERN_BYTES {
            self.out.skipped_short += 1;
            return;
        }
        if !force_secret && is_setting_shaped_bytes(value) {
            self.out.skipped_setting += 1;
            return;
        }

        // JSON objects/arrays fail closed: collect every non-metadata string
        // and long numeric leaf, extract embedded URL credentials, and fall
        // back to whole-blob variants whenever no leaf qualified or no public
        // metadata keys are present.
        if depth == 0
            && let Some((leaves, has_metadata_key)) = parse_json_secret_leaves(value)
        {
            self.index_json_leaves(key, value, &leaves, has_metadata_key, force_secret);
            return;
        }

        let mut lines: Vec<&[u8]> = value
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .collect();
        while lines.last().is_some_and(|line| line.is_empty()) {
            lines.pop();
        }
        let multi_line = lines.len() > 1;
        let effective = if !multi_line {
            lines.first().copied().unwrap_or(value)
        } else {
            value
        };
        if !multi_line {
            if effective.len() < MIN_PATTERN_BYTES {
                self.out.skipped_short += 1;
                return;
            }
            if !force_secret && is_setting_shaped_bytes(effective) {
                self.out.skipped_setting += 1;
                return;
            }
        }
        let wb = needs_word_boundary(effective);

        if !multi_line {
            if effective.len() <= MAX_PATTERN_BYTES {
                self.push_full_variants(key, effective, wb);
            } else {
                self.push_exact_and_json(key, effective, false);
                if effective.len() <= MAX_LONG_VARIANT_BYTES {
                    if let Some(v) = url_component_encode_if_changed(effective, false) {
                        self.push_direct(key, false, v, None);
                    }
                    if let Some(v) = url_rfc3986_encode_if_changed(effective, false) {
                        self.push_direct(key, false, v, None);
                    }
                    for url in [false, true] {
                        for align in 0..3 {
                            let (core, _, _, _) = b64_core(effective, align, url);
                            self.push_direct(key, false, core, None);
                        }
                    }
                }
            }
            for (trigger, full) in prefix_triggers_for_value(effective) {
                self.push_prefix_trigger(key, trigger, full);
            }
            if depth < 2 {
                let cleaned = trim_ascii(strip_optional_quotes(trim_ascii(effective)));
                if cleaned != effective
                    && cleaned.len() >= MIN_PATTERN_BYTES
                    && (force_secret || !is_setting_shaped_bytes(cleaned))
                {
                    self.index_value(key, cleaned, force_secret, depth + 1);
                }
            }
        } else {
            if lines.len() > MAX_LINES_PER_SECRET {
                self.secret_truncated = true;
            }
            let mut indexed_lines = 0usize;
            for line in lines.iter().take(MAX_LINES_PER_SECRET) {
                let trimmed = trim_ascii(line);
                if is_ignorable_multiline_line(trimmed) {
                    continue;
                }
                indexed_lines += 1;
                let line_wb = needs_word_boundary(trimmed);
                if lines.len() > 5 {
                    self.push_exact_and_json(key, trimmed, line_wb);
                } else {
                    self.push_full_variants(key, trimmed, line_wb);
                }
                if depth == 0
                    && let Some((_, val)) = extract_kv_line(trimmed)
                {
                    self.index_value(key, val, force_secret, 1);
                }
            }
            // Index the whole multi-line value only if either no individual
            // line qualified or the opening line is not ignorable structure,
            // so structural prefixes like `  },` never trigger EOF masking.
            if value.len() <= MAX_PATTERN_BYTES
                && (indexed_lines == 0 || !is_ignorable_multiline_line(trim_ascii(lines[0])))
            {
                if lines.len() <= 5 {
                    self.push_full_variants(key, value, wb);
                } else {
                    self.push_exact_and_json(key, value, wb);
                }
            }
        }

        if depth <= 1 {
            for cred in extract_url_credentials(effective) {
                self.index_value(key, &cred, force_secret, 2);
                let decoded = percent_decode(&cred);
                if decoded.as_slice() != cred.as_slice() {
                    self.index_value(key, &decoded, force_secret, 2);
                }
            }

            for query_val in url_secret_query_values(effective) {
                self.index_value(key, &query_val, force_secret, 2);
                let decoded = percent_decode(&query_val);
                if decoded.as_slice() != query_val.as_slice() {
                    self.index_value(key, &decoded, force_secret, 2);
                }
            }
        }

        if depth > 0 {
            return;
        }

        if effective.windows(2).any(|w| w == b"\\n")
            && effective.windows(11).any(|w| w == b"-----BEGIN ")
        {
            let unescaped = Zeroizing::new(
                String::from_utf8_lossy(effective)
                    .replace("\\n", "\n")
                    .into_bytes(),
            );
            self.index_value(key, &unescaped, force_secret, 1);
        }

        if effective.len() >= 16
            && !multi_line
            && effective.iter().all(|&b| is_any_b64_char(b) || b == b'=')
            && let Some(decoded) = b64_decode(effective)
        {
            let printable = decoded
                .iter()
                .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
                .count();
            if decoded.len() >= 8 && printable * 10 >= decoded.len() * 9 {
                if let Some((leaves, has_metadata_key)) = parse_json_secret_leaves(&decoded) {
                    self.index_json_leaves(key, &decoded, &leaves, has_metadata_key, force_secret);
                } else {
                    self.index_value(key, &decoded, force_secret, 1);
                }
            }
        }
    }
}

pub(crate) fn build_variants(secrets: &[SecretInput]) -> BuiltPatterns {
    let mut built = BuiltPatterns::default();
    let mut key_ids: HashMap<(&str, bool), u32> = HashMap::with_capacity(secrets.len());
    let mut secret_meta: Vec<(u32, bool)> = Vec::with_capacity(secrets.len());
    for secret in secrets {
        let is_session = matches!(secret.kind, SecretKind::SessionToken);
        let force_secret = match secret.kind {
            SecretKind::Value { force_secret } => force_secret,
            SecretKind::SessionToken => true,
        };
        let key_slot = (
            if is_session { "" } else { secret.key.as_str() },
            is_session,
        );
        let id = *key_ids.entry(key_slot).or_insert_with(|| {
            let id = built.masks.len() as u32;
            let mask = if is_session {
                SESSION_TOKEN_MASK.as_bytes().to_vec()
            } else {
                format_generic_mask(&secret.key).into_bytes()
            };
            built.masks.push(mask);
            id
        });
        secret_meta.push((id, force_secret));
    }

    let pending_prefixes = {
        let mut ctx = BuilderCtx {
            out: &mut built,
            seen: HashMap::with_capacity(secrets.len().saturating_mul(16)),
            pending_prefixes: Vec::new(),
            total_pattern_bytes: 0,
            secret_pattern_bytes: 0,
            secret_truncated: false,
            raw_priority_pass: true,
        };
        let mut truncated_flags = vec![false; secrets.len()];

        // Pass 1: index every secret's raw primary patterns first so large
        // values or variant expansion cannot starve later secrets.
        for (idx, (secret, &(id, force_secret))) in secrets.iter().zip(&secret_meta).enumerate() {
            ctx.secret_pattern_bytes = 0;
            ctx.secret_truncated = false;
            ctx.index_raw_value(id, &secret.value, force_secret);
            if ctx.secret_truncated {
                truncated_flags[idx] = true;
            }
        }

        // Pass 2: spend the remaining budget on encodings, prefix triggers,
        // URL credentials, query parameters, and decoded payloads.
        ctx.raw_priority_pass = false;
        for (idx, (secret, &(id, force_secret))) in secrets.iter().zip(&secret_meta).enumerate() {
            ctx.secret_pattern_bytes = 0;
            ctx.secret_truncated = false;
            ctx.index_value(id, &secret.value, force_secret, 0);
            if ctx.secret_truncated {
                truncated_flags[idx] = true;
            }
        }

        ctx.out.truncated_secrets = truncated_flags.into_iter().filter(|&t| t).count();
        ctx.pending_prefixes
    };

    // Sort targets per trigger lexicographically so prefix extension runs in
    // O(log K + match_len) even when many secrets share a trigger.
    for (info, mut targets) in built.infos.iter_mut().zip(pending_prefixes) {
        targets.sort_unstable_by(|a, b| {
            a.full
                .as_slice()
                .cmp(b.full.as_slice())
                .then(a.key.cmp(&b.key))
        });
        let start = built.prefix_pool.len() as u32;
        built.prefix_pool.extend(targets);
        let end = built.prefix_pool.len() as u32;
        info.prefix_targets = start..end;
    }

    // Mark leaf patterns (those no other pattern extends as a proper prefix).
    let mut order: Vec<usize> = (0..built.patterns.len()).collect();
    order.sort_unstable_by(|&a, &b| {
        built.patterns[a]
            .as_slice()
            .cmp(built.patterns[b].as_slice())
    });
    for (pos, &idx) in order.iter().enumerate() {
        let leaf = match order.get(pos + 1) {
            Some(&next) => !built.patterns[next].starts_with(&built.patterns[idx]),
            None => true,
        };
        built.infos[idx].leaf = leaf;
    }

    built
}

#[inline]
fn pattern_needs_right_wb(bytes: &[u8]) -> bool {
    let Some(&last) = bytes.last() else {
        return false;
    };
    let last_char = if last < 0x80 {
        Some(last as char)
    } else {
        let floor = bytes.len().saturating_sub(4);
        let mut found = None;
        for start in (floor..bytes.len()).rev() {
            if !(0x80..=0xbf).contains(&bytes[start]) {
                found = std::str::from_utf8(&bytes[start..])
                    .ok()
                    .and_then(|s| s.chars().next_back());
                break;
            }
        }
        found
    };
    last_char.is_none_or(|ch| ch.is_alphanumeric() || ch == '_')
}
