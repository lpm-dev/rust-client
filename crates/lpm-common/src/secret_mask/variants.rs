//! Pattern variant expansion and caps for streaming secret masking.

use std::collections::HashMap;
use std::fmt;
use std::ops::Range;

use zeroize::Zeroizing;

use super::display::{
    SESSION_TOKEN_MASK, format_generic_mask, is_setting_shaped_bytes, known_key_prefix,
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

/// Private leaf field names extracted from JSON credential blobs such as
/// service-account files. Non-secret metadata fields (`type`, `project_id`,
/// `client_email`, etc.) are left unindexed.
const JSON_PRIVATE_LEAF_KEYS: &[&str] = &["private_key", "private_key_id", "client_secret"];

/// Classification of an input secret fed into [`super::PatternSet::build`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    pub(crate) b64_url: bool,
    pub(crate) right_context: u8,
    pub(crate) leaf: bool,
    pub(crate) prefix_targets: Range<u32>,
}

#[derive(Default)]
pub(crate) struct BuiltPatterns {
    pub(crate) patterns: Vec<Vec<u8>>,
    pub(crate) infos: Vec<PatternInfo>,
    pub(crate) masks: Vec<Vec<u8>>,
    pub(crate) prefix_pool: Vec<PrefixTarget>,
    pub(crate) skipped_setting: usize,
    pub(crate) skipped_short: usize,
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[inline]
pub(crate) fn is_b64_char(byte: u8, url: bool) -> bool {
    byte.is_ascii_alphanumeric()
        || if url {
            byte == b'-' || byte == b'_'
        } else {
            byte == b'+' || byte == b'/'
        }
}

#[inline]
pub(crate) fn is_any_b64_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_')
}

fn b64_encode(data: &[u8], url: bool, pad: bool) -> Vec<u8> {
    let alpha = if url { B64_URL } else { B64_STD };
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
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

fn b64_decode(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut table = [255u8; 256];
    for (i, &c) in B64_STD.iter().enumerate() {
        table[c as usize] = i as u8;
    }
    table[b'-' as usize] = 62;
    table[b'_' as usize] = 63;

    let mut out = Zeroizing::new(Vec::with_capacity(input.len() * 3 / 4));
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &byte in input {
        if matches!(byte, b'=' | b'\n' | b'\r') {
            continue;
        }
        let val = table[byte as usize];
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
fn b64_core(value: &[u8], align: usize, url: bool) -> (Vec<u8>, u8, u8, u8) {
    let mut data = Zeroizing::new(Vec::with_capacity(align + value.len()));
    data.resize(align, 0);
    data.extend_from_slice(value);
    let encoded = b64_encode(&data, url, false);
    let start_bit = 8 * align;
    let end_bit = 8 * (align + value.len());
    let first = start_bit.div_ceil(6);
    let last = end_bit / 6;
    let core = encoded[first..last].to_vec();
    let left_widen = u8::from(!start_bit.is_multiple_of(6));
    let rem = (align + value.len()) % 3;
    let right_widen = u8::from(!end_bit.is_multiple_of(6));
    let pad = if url || rem == 0 { 0 } else { (3 - rem) as u8 };
    (core, left_widen, right_widen, pad)
}

fn push_hex_escape(out: &mut Vec<u8>, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push(b'%');
    out.push(HEX[(byte >> 4) as usize]);
    out.push(HEX[(byte & 0x0f) as usize]);
}

fn url_component_encode(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len().saturating_mul(3));
    for &byte in value {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(byte);
        } else {
            push_hex_escape(&mut out, byte);
        }
    }
    out
}

fn url_form_encode(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len().saturating_mul(3));
    for &byte in value {
        if byte.is_ascii_alphanumeric() || b"*-._".contains(&byte) {
            out.push(byte);
        } else if byte == b' ' {
            out.push(b'+');
        } else {
            push_hex_escape(&mut out, byte);
        }
    }
    out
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

fn json_escape(value: &[u8], escape_slash: bool, escape_non_ascii: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 8);
    let text = String::from_utf8_lossy(value);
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
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c if escape_non_ascii && (c as u32) > 0x7e => {
                let mut utf16 = [0u16; 2];
                for unit in c.encode_utf16(&mut utf16) {
                    out.extend_from_slice(format!("\\u{unit:04x}").as_bytes());
                }
            }
            c => {
                let mut utf8 = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes());
            }
        }
    }
    out
}

fn collect_json_private_leaves(json: &serde_json::Value, out: &mut Vec<Zeroizing<Vec<u8>>>) {
    match json {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if JSON_PRIVATE_LEAF_KEYS
                    .iter()
                    .any(|candidate| k.eq_ignore_ascii_case(candidate))
                {
                    if let Some(s) = v.as_str() {
                        out.push(Zeroizing::new(s.as_bytes().to_vec()));
                    }
                } else {
                    collect_json_private_leaves(v, out);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_private_leaves(item, out);
            }
        }
        _ => {}
    }
}

fn json_private_leaves(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let trimmed = trim_ascii(value);
    if !matches!(trimmed.first(), Some(b'{' | b'[')) {
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let mut leaves = Vec::new();
    collect_json_private_leaves(&parsed, &mut leaves);
    leaves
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

fn url_password(value: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let s = std::str::from_utf8(value).ok()?;
    let rest = &s[s.find("://")? + 3..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..auth_end];
    let at = auth.rfind('@')?;
    let userinfo = &auth[..at];
    let colon = userinfo.find(':')?;
    let password = &userinfo[colon + 1..];
    (!password.is_empty()).then(|| Zeroizing::new(password.as_bytes().to_vec()))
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
        if let Some((k, val)) = pair.split_once('=') {
            let k_lower = k.to_ascii_lowercase();
            let looks_secret = [
                "token",
                "key",
                "secret",
                "password",
                "pass",
                "sig",
                "signature",
                "auth",
                "apikey",
                "api_key",
                "access_token",
            ]
            .iter()
            .any(|needle| k_lower.contains(needle));
            if looks_secret && val.len() >= MIN_PATTERN_BYTES {
                out.push(Zeroizing::new(val.as_bytes().to_vec()));
            }
        }
    }
    out
}

/// Computes the `(trigger_bytes, full_extension_target)` for truncated-value
/// prefix masking when `value` is eligible.
fn prefix_trigger_and_target(value: &[u8]) -> Option<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    if value.contains(&b'\n')
        || value.contains(&b'\r')
        || value.iter().any(|b| b.is_ascii_whitespace() || *b < 0x20)
    {
        return None;
    }
    if value.windows(3).any(|w| w == b"://")
        || matches!(value.first(), Some(b'{' | b'['))
        || is_pem_armor(value)
    {
        return None;
    }
    let max_len = value.len().min(MAX_PATTERN_BYTES);
    if let Ok(text) = std::str::from_utf8(value)
        && let Some(prefix) = known_key_prefix(text)
    {
        let trigger_len = prefix.len() + MIN_PREFIX_SECRET_BYTES;
        if value.len() > trigger_len && trigger_len <= MAX_PATTERN_BYTES {
            return Some((
                value[..trigger_len].to_vec(),
                Zeroizing::new(value[..max_len].to_vec()),
            ));
        }
        return None;
    }
    if value.len() >= MIN_UNPREFIXED_TOKEN_LEN {
        return Some((
            value[..MIN_PREFIX_SECRET_BYTES].to_vec(),
            Zeroizing::new(value[..max_len].to_vec()),
        ));
    }
    None
}

struct BuilderCtx<'a> {
    out: &'a mut BuiltPatterns,
    seen: HashMap<Vec<u8>, usize>,
    pending_prefixes: Vec<Vec<PrefixTarget>>,
}

impl BuilderCtx<'_> {
    fn push_direct(
        &mut self,
        key: u32,
        word_boundary: bool,
        pattern: Vec<u8>,
        b64: Option<(u8, u8, u8, bool)>,
    ) {
        if pattern.len() < MIN_PATTERN_BYTES {
            self.out.skipped_short += 1;
            return;
        }
        if pattern.len() > MAX_PATTERN_BYTES {
            let mut start = 0;
            while start < pattern.len() {
                let mut end = (start + SEGMENT_BYTES).min(pattern.len());
                if pattern.len() - end < SEGMENT_BYTES / 2 {
                    end = pattern.len();
                }
                self.push_direct(key, false, pattern[start..end].to_vec(), None);
                start = end;
            }
            return;
        }
        if let Some(&existing_idx) = self.seen.get(&pattern) {
            let info = &mut self.out.infos[existing_idx];
            if !info.has_direct_match {
                info.has_direct_match = true;
                info.key = key;
                info.word_boundary = word_boundary;
                if word_boundary {
                    info.right_context = info.right_context.max(1);
                }
                if let Some((l, r, pad, url)) = b64 {
                    info.b64_left = l;
                    info.b64_right = r;
                    info.b64_pad = pad;
                    info.b64_url = url;
                    info.right_context = info.right_context.max(r + pad);
                }
            }
            return;
        }
        let idx = self.out.patterns.len();
        self.seen.insert(pattern.clone(), idx);
        let mut info = PatternInfo {
            key,
            has_direct_match: true,
            word_boundary,
            ..PatternInfo::default()
        };
        if word_boundary {
            info.right_context = 1;
        }
        if let Some((l, r, pad, url)) = b64 {
            info.b64_left = l;
            info.b64_right = r;
            info.b64_pad = pad;
            info.b64_url = url;
            info.right_context = r + pad;
        }
        self.out.patterns.push(pattern);
        self.out.infos.push(info);
        self.pending_prefixes.push(Vec::new());
    }

    fn push_prefix_trigger(&mut self, key: u32, trigger: Vec<u8>, full: Zeroizing<Vec<u8>>) {
        if trigger.len() < MIN_PATTERN_BYTES || trigger.len() > MAX_PATTERN_BYTES {
            return;
        }
        let idx = if let Some(&existing_idx) = self.seen.get(&trigger) {
            existing_idx
        } else {
            let idx = self.out.patterns.len();
            self.seen.insert(trigger.clone(), idx);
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

    fn push_full_variants(&mut self, key: u32, value: &[u8], word_boundary: bool) {
        self.push_direct(key, word_boundary, value.to_vec(), None);
        self.push_direct(key, word_boundary, url_component_encode(value), None);
        self.push_direct(key, word_boundary, url_form_encode(value), None);
        self.push_direct(key, word_boundary, json_escape(value, false, false), None);
        self.push_direct(key, word_boundary, json_escape(value, true, false), None);
        self.push_direct(key, word_boundary, json_escape(value, false, true), None);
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
        self.push_direct(key, word_boundary, value.to_vec(), None);
        self.push_direct(key, word_boundary, json_escape(value, false, false), None);
        self.push_direct(key, word_boundary, json_escape(value, true, false), None);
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

        let wb = needs_word_boundary(value);
        let mut lines: Vec<&[u8]> = value
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .collect();
        while lines.last().is_some_and(|line| line.is_empty()) {
            lines.pop();
        }
        let multi_line = lines.len() > 1;

        if !multi_line {
            if value.len() <= MAX_PATTERN_BYTES {
                self.push_full_variants(key, value, wb);
            } else {
                self.push_exact_and_json(key, value, false);
            }
            if let Some((trigger, full)) = prefix_trigger_and_target(value) {
                self.push_prefix_trigger(key, trigger, full);
            }
        } else {
            if value.len() <= MAX_PATTERN_BYTES {
                if lines.len() <= 5 {
                    self.push_full_variants(key, value, wb);
                } else {
                    self.push_exact_and_json(key, value, wb);
                }
            }
            for line in &lines {
                if is_pem_armor(line) || line.len() < MIN_PATTERN_BYTES {
                    continue;
                }
                let line_wb = needs_word_boundary(line);
                if lines.len() > 5 {
                    self.push_exact_and_json(key, line, line_wb);
                } else {
                    self.push_full_variants(key, line, line_wb);
                }
            }
        }

        if depth > 0 {
            return;
        }

        if let Some(password) = url_password(value) {
            self.index_value(key, &password, force_secret, 1);
            let decoded = percent_decode(&password);
            if decoded.as_slice() != password.as_slice() {
                self.index_value(key, &decoded, force_secret, 1);
            }
        }

        for query_val in url_secret_query_values(value) {
            self.index_value(key, &query_val, force_secret, 1);
            let decoded = percent_decode(&query_val);
            if decoded.as_slice() != query_val.as_slice() {
                self.index_value(key, &decoded, force_secret, 1);
            }
        }

        for leaf in json_private_leaves(value) {
            self.index_value(key, &leaf, force_secret, 1);
        }

        if value.windows(2).any(|w| w == b"\\n") && value.windows(11).any(|w| w == b"-----BEGIN ") {
            let unescaped = Zeroizing::new(
                String::from_utf8_lossy(value)
                    .replace("\\n", "\n")
                    .into_bytes(),
            );
            self.index_value(key, &unescaped, force_secret, 1);
        }

        if value.len() >= 16
            && !multi_line
            && value.iter().all(|&b| is_any_b64_char(b) || b == b'=')
            && let Some(decoded) = b64_decode(value)
        {
            let printable = decoded
                .iter()
                .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
                .count();
            if decoded.len() >= 8 && printable * 10 >= decoded.len() * 9 {
                self.index_value(key, &decoded, force_secret, 1);
                for leaf in json_private_leaves(&decoded) {
                    self.index_value(key, &leaf, force_secret, 1);
                }
            }
        }
    }
}

pub(crate) fn build_variants(secrets: &[SecretInput]) -> BuiltPatterns {
    let mut built = BuiltPatterns::default();
    let mut key_ids: HashMap<(&str, bool), u32> = HashMap::with_capacity(secrets.len());
    let pending_prefixes = {
        let mut ctx = BuilderCtx {
            out: &mut built,
            seen: HashMap::with_capacity(secrets.len().saturating_mul(16)),
            pending_prefixes: Vec::new(),
        };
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
                let id = ctx.out.masks.len() as u32;
                let mask = if is_session {
                    SESSION_TOKEN_MASK.as_bytes().to_vec()
                } else {
                    format_generic_mask(&secret.key).into_bytes()
                };
                ctx.out.masks.push(mask);
                id
            });
            ctx.index_value(id, &secret.value, force_secret, 0);
        }
        ctx.pending_prefixes
    };

    // Flatten per-pattern prefix targets into one contiguous pool.
    for (info, targets) in built.infos.iter_mut().zip(pending_prefixes) {
        let start = built.prefix_pool.len() as u32;
        built.prefix_pool.extend(targets);
        let end = built.prefix_pool.len() as u32;
        info.prefix_targets = start..end;
    }

    // Mark leaf patterns (those no other pattern extends as a proper prefix).
    let mut order: Vec<usize> = (0..built.patterns.len()).collect();
    order.sort_unstable_by(|&a, &b| built.patterns[a].cmp(&built.patterns[b]));
    for (pos, &idx) in order.iter().enumerate() {
        let leaf = match order.get(pos + 1) {
            Some(&next) => !built.patterns[next].starts_with(&built.patterns[idx]),
            None => true,
        };
        built.infos[idx].leaf = leaf;
    }

    built
}
