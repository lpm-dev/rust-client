//! High-speed streaming response scrubber with rare 4-byte window prefiltering
//! (SIMD Teddy <= 64 windows, DFA beyond), prefix-only hold-back, header/trailer
//! scrubbing, and JSON response field redaction.

use std::collections::HashMap;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use http::HeaderMap;
use http::header::HeaderValue;
use serde_json::Value;
use zeroize::Zeroizing;

pub const REDACTED_MARKER: &[u8] = b"[redacted]";
pub const REDACTED_STR: &str = "[redacted]";
const PREFILTER_WINDOW_LEN: usize = 4;
const TEDDY_MAX_WINDOWS: usize = 64;

/// Compiled immutable scrubber shared across all connections in a session.
pub struct ResponseScrubber {
    forms: Vec<Zeroizing<Vec<u8>>>,
    max_form_len: usize,
    /// When every form has length >= 4, we use the rare 4-byte window prefilter
    /// (Teddy <= 64 windows, DFA beyond) and verify full matches on hit.
    /// Otherwise we fall back to direct Aho-Corasick over the full forms.
    engine: MatchEngine,
    /// Fast lookup of whether any form begins with byte `b`.
    starts_with_byte: [bool; 256],
    /// Form indices grouped by their first byte, for exact prefix-only hold-back.
    forms_by_first_byte: Vec<Vec<usize>>,
}

enum MatchEngine {
    Empty,
    Prefilter {
        ac: AhoCorasick,
        /// For each prefilter pattern ID, the list of `(form_index, offset_in_form)`.
        candidates: Vec<Vec<(usize, usize)>>,
    },
    Direct {
        ac: AhoCorasick,
    },
}

impl std::fmt::Debug for ResponseScrubber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseScrubber")
            .field("form_count", &self.forms.len())
            .field("max_form_len", &self.max_form_len)
            .finish()
    }
}

impl ResponseScrubber {
    /// Compiles a scrubber for all injected secret forms.
    pub fn new(raw_forms: Vec<Zeroizing<Vec<u8>>>) -> Self {
        let mut forms: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for f in raw_forms {
            if !f.is_empty()
                && !forms
                    .iter()
                    .any(|existing| existing.as_slice() == f.as_slice())
            {
                forms.push(f);
            }
        }
        if forms.is_empty() {
            return Self {
                forms,
                max_form_len: 0,
                engine: MatchEngine::Empty,
                starts_with_byte: [false; 256],
                forms_by_first_byte: vec![Vec::new(); 256],
            };
        }

        // Sort longest-first so verification prefers longest match at a position.
        forms.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| a.as_slice().cmp(b.as_slice()))
        });
        let max_form_len = forms.iter().map(|f| f.len()).max().unwrap_or(0);

        let mut starts_with_byte = [false; 256];
        let mut forms_by_first_byte = vec![Vec::new(); 256];
        for (idx, f) in forms.iter().enumerate() {
            let b = f[0] as usize;
            starts_with_byte[b] = true;
            forms_by_first_byte[b].push(idx);
        }

        let all_long_enough = forms.iter().all(|f| f.len() >= PREFILTER_WINDOW_LEN);
        let engine = if all_long_enough {
            let mut window_to_id: HashMap<[u8; PREFILTER_WINDOW_LEN], usize> = HashMap::new();
            let mut windows: Vec<[u8; PREFILTER_WINDOW_LEN]> = Vec::new();
            let mut candidates: Vec<Vec<(usize, usize)>> = Vec::new();

            for (form_idx, form) in forms.iter().enumerate() {
                let (off, win) = select_rarest_window(form.as_slice());
                let pat_id = if let Some(&id) = window_to_id.get(&win) {
                    id
                } else {
                    let id = windows.len();
                    window_to_id.insert(win, id);
                    windows.push(win);
                    candidates.push(Vec::new());
                    id
                };
                candidates[pat_id].push((form_idx, off));
            }

            // aho-corasick automatically engages SIMD Teddy as its prefilter for
            // <= 64 4-byte patterns; beyond 64 windows we force a DFA.
            let mut builder = AhoCorasickBuilder::new();
            builder.match_kind(MatchKind::Standard).prefilter(true);
            if windows.len() > TEDDY_MAX_WINDOWS {
                builder.kind(Some(AhoCorasickKind::DFA));
            }
            let ac = builder
                .build(&windows)
                .or_else(|_| {
                    AhoCorasickBuilder::new()
                        .match_kind(MatchKind::Standard)
                        .kind(Some(AhoCorasickKind::DFA))
                        .build(&windows)
                })
                .expect("valid prefilter windows");

            MatchEngine::Prefilter { ac, candidates }
        } else {
            let slices: Vec<&[u8]> = forms.iter().map(|f| f.as_slice()).collect();
            let ac = AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .kind(Some(AhoCorasickKind::DFA))
                .build(&slices)
                .expect("valid direct forms");
            MatchEngine::Direct { ac }
        };

        Self {
            forms,
            max_form_len,
            engine,
            starts_with_byte,
            forms_by_first_byte,
        }
    }

    /// Returns a new scrubber that includes `extra` forms alongside the existing ones.
    pub fn with_extra_forms(&self, extra: &[Zeroizing<Vec<u8>>]) -> Self {
        let mut combined = self.forms.clone();
        combined.extend(extra.iter().cloned());
        Self::new(combined)
    }

    pub fn is_empty(&self) -> bool {
        self.forms.is_empty()
    }

    /// Scrubs a complete byte buffer in one shot. Returns `(scrubbed_bytes, any_redacted)`.
    pub fn scrub_slice(&self, input: &[u8]) -> (Vec<u8>, bool) {
        if self.forms.is_empty() || input.is_empty() {
            return (input.to_vec(), false);
        }
        let matches = self.find_all_matches(input);
        if matches.is_empty() {
            return (input.to_vec(), false);
        }
        let mut out = Vec::with_capacity(input.len());
        let mut cursor = 0usize;
        for (start, end) in matches {
            if start < cursor {
                continue;
            }
            out.extend_from_slice(&input[cursor..start]);
            out.extend_from_slice(REDACTED_MARKER);
            cursor = end;
        }
        out.extend_from_slice(&input[cursor..]);
        (out, true)
    }

    /// Scrubs all header values in `headers` in-place. Returns true if any header changed.
    pub fn scrub_headers(&self, headers: &mut HeaderMap) -> bool {
        if self.forms.is_empty() {
            return false;
        }
        let mut changed = false;
        let keys: Vec<_> = headers.keys().cloned().collect();
        for key in keys {
            let orig_vals: Vec<Vec<u8>> = headers
                .get_all(&key)
                .iter()
                .map(|v| v.as_bytes().to_vec())
                .collect();
            let mut any_val_changed = false;
            let mut new_vals = Vec::with_capacity(orig_vals.len());
            for bytes in orig_vals {
                let (scrubbed, hit) = self.scrub_slice(&bytes);
                if hit {
                    any_val_changed = true;
                }
                new_vals.push(scrubbed);
            }
            if any_val_changed {
                changed = true;
                headers.remove(&key);
                for bytes in new_vals {
                    let hv = HeaderValue::from_bytes(&bytes)
                        .unwrap_or_else(|_| HeaderValue::from_static(REDACTED_STR));
                    headers.append(&key, hv);
                }
            }
        }
        changed
    }

    /// Starts a stateful streaming scrubber with prefix-only hold-back.
    pub fn stream(self: &Arc<Self>) -> StreamScrubber {
        StreamScrubber {
            scrubber: Arc::clone(self),
            holdback: Vec::new(),
            scratch: Vec::new(),
            any_redacted: false,
        }
    }

    /// Finds all non-overlapping leftmost-longest full-form matches in `buf`.
    fn find_all_matches(&self, buf: &[u8]) -> Vec<(usize, usize)> {
        match &self.engine {
            MatchEngine::Empty => Vec::new(),
            MatchEngine::Direct { ac } => ac.find_iter(buf).map(|m| (m.start(), m.end())).collect(),
            MatchEngine::Prefilter { ac, candidates } => {
                // Fast check: no prefilter window appears anywhere in `buf`.
                let mut iter = ac.find_overlapping_iter(buf);
                let Some(first) = iter.next() else {
                    return Vec::new();
                };
                let mut raw_hits: Vec<(usize, usize)> = Vec::new();
                self.verify_window_hit(
                    buf,
                    first.pattern().as_usize(),
                    first.start(),
                    candidates,
                    &mut raw_hits,
                );
                for m in iter {
                    self.verify_window_hit(
                        buf,
                        m.pattern().as_usize(),
                        m.start(),
                        candidates,
                        &mut raw_hits,
                    );
                }
                if raw_hits.is_empty() {
                    return Vec::new();
                }
                // Sort by start ascending, then length descending (leftmost-longest).
                raw_hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
                let mut resolved = Vec::with_capacity(raw_hits.len());
                let mut cursor = 0usize;
                for (start, end) in raw_hits {
                    if start >= cursor {
                        resolved.push((start, end));
                        cursor = end;
                    }
                }
                resolved
            }
        }
    }

    fn verify_window_hit(
        &self,
        buf: &[u8],
        pat_id: usize,
        win_start: usize,
        candidates: &[Vec<(usize, usize)>],
        out: &mut Vec<(usize, usize)>,
    ) {
        for &(form_idx, offset) in &candidates[pat_id] {
            let Some(start) = win_start.checked_sub(offset) else {
                continue;
            };
            let form = self.forms[form_idx].as_slice();
            let end = start + form.len();
            if end <= buf.len() && &buf[start..end] == form {
                out.push((start, end));
            }
        }
    }

    /// Returns the length of the longest suffix of `buf` that is a strict prefix
    /// of at least one form (always `< max_form_len`).
    #[inline]
    fn longest_prefix_tail(&self, buf: &[u8]) -> usize {
        if self.max_form_len <= 1 || buf.is_empty() {
            return 0;
        }
        let max_tail = (self.max_form_len - 1).min(buf.len());
        let search_start = buf.len() - max_tail;
        for pos in search_start..buf.len() {
            let b = buf[pos] as usize;
            if !self.starts_with_byte[b] {
                continue;
            }
            let suffix = &buf[pos..];
            for &form_idx in &self.forms_by_first_byte[b] {
                let form = self.forms[form_idx].as_slice();
                if suffix.len() < form.len() && form.starts_with(suffix) {
                    return suffix.len();
                }
            }
        }
        0
    }
}

/// Stateful streaming scrubber with exact prefix-only hold-back.
pub struct StreamScrubber {
    scrubber: Arc<ResponseScrubber>,
    holdback: Vec<u8>,
    scratch: Vec<u8>,
    any_redacted: bool,
}

impl StreamScrubber {
    pub fn any_redacted(&self) -> bool {
        self.any_redacted
    }

    /// Processes `chunk`, appending immediately flushable scrubbed bytes to `out`
    /// and holding back ONLY the longest suffix that is a prefix of an injected form.
    pub fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        if chunk.is_empty() {
            return;
        }
        if self.scrubber.forms.is_empty() {
            out.extend_from_slice(chunk);
            return;
        }

        // Zero-copy fast path: empty holdback + no match in chunk.
        if self.holdback.is_empty() {
            let fast_no_hit = match &self.scrubber.engine {
                MatchEngine::Empty => true,
                MatchEngine::Prefilter { ac, .. } => ac.find(chunk).is_none(),
                MatchEngine::Direct { ac } => ac.find(chunk).is_none(),
            };
            if fast_no_hit {
                let tail = self.scrubber.longest_prefix_tail(chunk);
                let emit_end = chunk.len() - tail;
                out.extend_from_slice(&chunk[..emit_end]);
                if tail > 0 {
                    self.holdback.extend_from_slice(&chunk[emit_end..]);
                }
                return;
            }
        }

        // Slow path: holdback present or prefilter hit in chunk.
        self.scratch.clear();
        self.scratch.extend_from_slice(&self.holdback);
        self.scratch.extend_from_slice(chunk);
        self.holdback.clear();

        let matches = self.scrubber.find_all_matches(&self.scratch);
        let mut cursor = 0usize;
        if !matches.is_empty() {
            self.any_redacted = true;
            for (start, end) in matches {
                if start < cursor {
                    continue;
                }
                out.extend_from_slice(&self.scratch[cursor..start]);
                out.extend_from_slice(REDACTED_MARKER);
                cursor = end;
            }
        }
        let remainder = &self.scratch[cursor..];
        let tail = self.scrubber.longest_prefix_tail(remainder);
        let emit_end = remainder.len() - tail;
        out.extend_from_slice(&remainder[..emit_end]);
        if tail > 0 {
            self.holdback.extend_from_slice(&remainder[emit_end..]);
        }
    }

    /// Flushes any held-back partial prefix bytes at end-of-stream.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if !self.holdback.is_empty() {
            out.extend_from_slice(&self.holdback);
            self.holdback.clear();
        }
    }
}

/// Selects the rarest 4-byte window inside `form` (preferring digits, uppercase
/// ASCII, and punctuation over common lowercase letters) for SIMD Teddy prefiltering.
fn select_rarest_window(form: &[u8]) -> (usize, [u8; PREFILTER_WINDOW_LEN]) {
    let mut best_off = 0usize;
    let mut best_score = i32::MIN;
    for off in 0..=(form.len() - PREFILTER_WINDOW_LEN) {
        let win = &form[off..off + PREFILTER_WINDOW_LEN];
        let mut score = 0i32;
        for &b in win {
            score += byte_rarity_score(b);
        }
        // Mild preference for distinct bytes inside the 4-byte window.
        if win[0] != win[1] && win[1] != win[2] && win[2] != win[3] && win[0] != win[2] {
            score += 4;
        }
        if score > best_score {
            best_score = score;
            best_off = off;
        }
    }
    let mut arr = [0u8; PREFILTER_WINDOW_LEN];
    arr.copy_from_slice(&form[best_off..best_off + PREFILTER_WINDOW_LEN]);
    (best_off, arr)
}

#[inline]
fn byte_rarity_score(b: u8) -> i32 {
    match b {
        b'0'..=b'9' => 12,
        b'Q' | b'X' | b'Z' | b'J' | b'K' | b'V' | b'W' | b'Y' => 15,
        b'A'..=b'Z' => 11,
        b'%' | b'\\' | b'+' | b'/' | b'=' | b'_' | b'-' => 10,
        b'q' | b'x' | b'z' | b'j' | b'k' => 9,
        b'a'..=b'z' => 2,
        b' ' | b'"' | b':' | b',' | b'{' | b'}' => -10,
        0x80..=0xff => 14,
        _ => 7,
    }
}

/// Recursively redacts any JSON object field matching `redact_fields` (case-exact
/// or case-insensitive match on field name) to `"[redacted]"`.
///
/// Returns `Some((redacted_json_bytes, changed))` if `body` parses as JSON, or
/// `None` if `body` is not valid JSON.
pub fn redact_json_fields(body: &[u8], redact_fields: &[String]) -> Option<(Vec<u8>, bool)> {
    if redact_fields.is_empty() || body.is_empty() {
        return None;
    }
    let mut val: Value = serde_json::from_slice(body).ok()?;
    let changed = redact_value(&mut val, redact_fields);
    if !changed {
        return Some((body.to_vec(), false));
    }
    let bytes = serde_json::to_vec(&val).ok()?;
    Some((bytes, true))
}

fn redact_value(val: &mut Value, redact_fields: &[String]) -> bool {
    match val {
        Value::Object(map) => {
            let mut changed = false;
            for (k, v) in map.iter_mut() {
                if redact_fields
                    .iter()
                    .any(|target| target == k || target.eq_ignore_ascii_case(k))
                {
                    if !matches!(v, Value::Null) {
                        *v = Value::String(REDACTED_STR.to_owned());
                        changed = true;
                    }
                } else if redact_value(v, redact_fields) {
                    changed = true;
                }
            }
            changed
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items.iter_mut() {
                if redact_value(item, redact_fields) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_scrubber_holds_only_matching_prefix_and_catches_chunk_splits() {
        let secret = b"SuperSecret9Z8X7W6V5U";
        let scrubber = Arc::new(ResponseScrubber::new(vec![Zeroizing::new(secret.to_vec())]));
        let mut stream = scrubber.stream();
        let mut out = Vec::new();

        // Plain SSE event with no prefix match flushes immediately with zero holdback.
        stream.push(b"data: {\"delta\":\"hello\"}\n\n", &mut out);
        assert_eq!(out, b"data: {\"delta\":\"hello\"}\n\n");
        out.clear();

        // Split the secret across 3 arbitrary chunks.
        stream.push(b"prefix SuperSec", &mut out);
        assert_eq!(out, b"prefix ");
        out.clear();

        stream.push(b"ret9Z8X", &mut out);
        assert!(out.is_empty(), "middle of secret stays held back");

        stream.push(b"7W6V5U suffix", &mut out);
        assert_eq!(out, b"[redacted] suffix");
        assert!(stream.any_redacted());

        out.clear();
        stream.finish(&mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn scrubber_redacts_headers_and_json_fields() {
        let scrubber = ResponseScrubber::new(vec![Zeroizing::new(b"tok_9A8B7C6D5E4F".to_vec())]);
        let mut headers = HeaderMap::new();
        headers.insert(
            "set-cookie",
            HeaderValue::from_static("sid=tok_9A8B7C6D5E4F; HttpOnly"),
        );
        headers.insert(
            "location",
            HeaderValue::from_static("https://example.com/?k=tok_9A8B7C6D5E4F"),
        );
        assert!(scrubber.scrub_headers(&mut headers));
        assert_eq!(
            headers.get("set-cookie").unwrap().to_str().unwrap(),
            "sid=[redacted]; HttpOnly"
        );
        assert_eq!(
            headers.get("location").unwrap().to_str().unwrap(),
            "https://example.com/?k=[redacted]"
        );

        let body =
            br#"{"sid":"AC1","auth_token":"real_twilio_auth_token","nested":{"secret":"s1"}}"#;
        let (redacted, changed) =
            redact_json_fields(body, &["auth_token".to_owned(), "secret".to_owned()]).unwrap();
        assert!(changed);
        let v: Value = serde_json::from_slice(&redacted).unwrap();
        assert_eq!(v["sid"], "AC1");
        assert_eq!(v["auth_token"], "[redacted]");
        assert_eq!(v["nested"]["secret"], "[redacted]");
    }
}
