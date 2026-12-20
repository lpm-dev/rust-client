//! High-speed streaming response scrubber with rare 4-byte window prefiltering
//! (SIMD Teddy <= 64 windows, DFA beyond), prefix-only hold-back, overlapping
//! match merging, zero-copy `Bytes` fast path, header/trailer scrubbing, and
//! fail-closed JSON response field redaction.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use bytes::Bytes;
use http::HeaderMap;
use http::header::HeaderValue;
use serde_json::Value;
use zeroize::Zeroizing;

pub const REDACTED_MARKER: &[u8] = b"[redacted]";
pub const REDACTED_STR: &str = "[redacted]";
const PREFILTER_WINDOW_LEN: usize = 4;
const TEDDY_MAX_WINDOWS: usize = 64;
const SCRATCH_SHRINK_THRESHOLD: usize = 64 * 1024;

/// Compiled immutable scrubber shared across all connections in a session.
pub struct ResponseScrubber {
    forms: Vec<Zeroizing<Vec<u8>>>,
    max_form_len: usize,
    /// Rare 4-byte window prefilter for all forms of length >= 4.
    long_prefilter: Option<PrefilterEngine>,
    /// Direct DFA for any rare `< 4`-byte forms so they never disable the
    /// 4-byte prefilter for normal secrets in the same session.
    short_ac: Option<AhoCorasick>,
    /// Fast lookup of whether any form begins with byte `b`.
    starts_with_byte: [bool; 256],
    /// Form indices grouped by their first byte, for exact prefix-only hold-back.
    forms_by_first_byte: Vec<Vec<usize>>,
}

struct PrefilterEngine {
    ac: AhoCorasick,
    /// For each prefilter pattern ID, the list of `(form_index, offset_in_form)`.
    candidates: Vec<Vec<(usize, usize)>>,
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
                long_prefilter: None,
                short_ac: None,
                starts_with_byte: [false; 256],
                forms_by_first_byte: vec![Vec::new(); 256],
            };
        }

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

        let mut window_to_id: HashMap<[u8; PREFILTER_WINDOW_LEN], usize> = HashMap::new();
        let mut windows: Vec<[u8; PREFILTER_WINDOW_LEN]> = Vec::new();
        let mut candidates: Vec<Vec<(usize, usize)>> = Vec::new();
        let mut short_slices: Vec<&[u8]> = Vec::new();

        for (form_idx, form) in forms.iter().enumerate() {
            if form.len() >= PREFILTER_WINDOW_LEN {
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
            } else {
                short_slices.push(form.as_slice());
            }
        }

        let long_prefilter = if windows.is_empty() {
            None
        } else {
            // aho-corasick engages SIMD Teddy automatically for <= 64 4-byte patterns;
            // beyond 64 windows we select a DFA.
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
            Some(PrefilterEngine { ac, candidates })
        };

        let short_ac = if short_slices.is_empty() {
            None
        } else {
            // `find_overlapping_iter` requires `MatchKind::Standard`; interval
            // merging in `find_merged_matches` resolves overlapping/longest spans.
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .kind(Some(AhoCorasickKind::DFA))
                    .build(&short_slices)
                    .expect("valid short forms"),
            )
        };

        Self {
            forms,
            max_form_len,
            long_prefilter,
            short_ac,
            starts_with_byte,
            forms_by_first_byte,
        }
    }

    pub fn form_count(&self) -> usize {
        self.forms.len()
    }

    pub fn contains_form(&self, form: &[u8]) -> bool {
        self.forms
            .iter()
            .any(|existing| existing.as_slice() == form)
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

    /// Returns true if `buf` has NO possible match according to the prefilter(s).
    #[inline]
    fn fast_no_hit(&self, buf: &[u8]) -> bool {
        if let Some(ref pre) = self.long_prefilter
            && pre.ac.find(buf).is_some()
        {
            return false;
        }
        if let Some(ref short) = self.short_ac
            && short.find(buf).is_some()
        {
            return false;
        }
        true
    }

    /// Returns true if `buf` contains at least one complete injected form.
    pub fn has_match(&self, buf: &[u8]) -> bool {
        if self.forms.is_empty() || buf.is_empty() || self.fast_no_hit(buf) {
            return false;
        }
        !self.find_merged_matches(buf).is_empty()
    }

    /// Scrubs `input` without allocating when no injected form is present.
    pub fn scrub_slice_cow<'a>(&self, input: &'a [u8]) -> (Cow<'a, [u8]>, bool) {
        if self.forms.is_empty() || input.is_empty() || self.fast_no_hit(input) {
            return (Cow::Borrowed(input), false);
        }
        let matches = self.find_merged_matches(input);
        if matches.is_empty() {
            return (Cow::Borrowed(input), false);
        }
        let mut out = Vec::with_capacity(input.len());
        let mut cursor = 0usize;
        for (start, end) in matches {
            out.extend_from_slice(&input[cursor..start]);
            out.extend_from_slice(REDACTED_MARKER);
            cursor = end;
        }
        out.extend_from_slice(&input[cursor..]);
        (Cow::Owned(out), true)
    }

    /// Scrubs a complete byte buffer in one shot. Returns `(scrubbed_bytes, any_redacted)`.
    pub fn scrub_slice(&self, input: &[u8]) -> (Vec<u8>, bool) {
        let (cow, hit) = self.scrub_slice_cow(input);
        (cow.into_owned(), hit)
    }

    /// Scrubs all header values in `headers` in-place. Zero allocations when no
    /// header matches any secret form.
    pub fn scrub_headers(&self, headers: &mut HeaderMap) -> bool {
        if self.forms.is_empty() || headers.is_empty() {
            return false;
        }
        // Read-only scan first: zero heap allocations on clean responses.
        let mut dirty_keys = Vec::new();
        for (name, val) in headers.iter() {
            if self.has_match(val.as_bytes()) && !dirty_keys.iter().any(|existing| existing == name)
            {
                dirty_keys.push(name.clone());
            }
        }
        if dirty_keys.is_empty() {
            return false;
        }
        for key in dirty_keys {
            let new_vals: Vec<HeaderValue> = headers
                .get_all(&key)
                .iter()
                .map(|v| {
                    let (cow, _) = self.scrub_slice_cow(v.as_bytes());
                    HeaderValue::from_bytes(cow.as_ref())
                        .unwrap_or_else(|_| HeaderValue::from_static(REDACTED_STR))
                })
                .collect();
            headers.remove(&key);
            for hv in new_vals {
                headers.append(&key, hv);
            }
        }
        true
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

    /// Finds all full-form matches in `buf` and MERGES overlapping intervals so
    /// the non-overlapping tail of a second overlapping form can never leak.
    fn find_merged_matches(&self, buf: &[u8]) -> Vec<(usize, usize)> {
        let mut raw_hits: Vec<(usize, usize)> = Vec::new();
        if let Some(ref pre) = self.long_prefilter {
            for m in pre.ac.find_overlapping_iter(buf) {
                self.verify_window_hit(
                    buf,
                    m.pattern().as_usize(),
                    m.start(),
                    &pre.candidates,
                    &mut raw_hits,
                );
            }
        }
        if let Some(ref short) = self.short_ac {
            for m in short.find_overlapping_iter(buf) {
                raw_hits.push((m.start(), m.end()));
            }
        }
        if raw_hits.is_empty() {
            return Vec::new();
        }
        raw_hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(raw_hits.len());
        for (start, end) in raw_hits {
            if let Some(last) = merged.last_mut()
                && start <= last.1
            {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
            merged.push((start, end));
        }
        merged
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

/// Stateful streaming scrubber with exact prefix-only hold-back and a zero-copy
/// `Bytes` fast path for identity streams.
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

    /// Zero-copy fast path for `Bytes` chunks on identity streams: when holdback
    /// is empty and no prefilter window hits, returns `chunk` directly (or
    /// `chunk.split_to(...)` if a short prefix tail must be held) without copying.
    pub fn push_bytes(&mut self, mut chunk: Bytes) -> Option<Bytes> {
        if chunk.is_empty() {
            return None;
        }
        if self.scrubber.forms.is_empty() {
            return Some(chunk);
        }
        if self.holdback.is_empty() && self.scrubber.fast_no_hit(&chunk) {
            let tail = self.scrubber.longest_prefix_tail(&chunk);
            if tail == 0 {
                return Some(chunk);
            }
            let emit_end = chunk.len() - tail;
            let emit = chunk.split_to(emit_end);
            self.holdback.extend_from_slice(&chunk);
            return if emit.is_empty() { None } else { Some(emit) };
        }
        let mut out = Vec::with_capacity(self.holdback.len() + chunk.len());
        self.push(&chunk, &mut out);
        if out.is_empty() {
            None
        } else {
            Some(Bytes::from(out))
        }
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

        if self.holdback.is_empty() && self.scrubber.fast_no_hit(chunk) {
            let tail = self.scrubber.longest_prefix_tail(chunk);
            let emit_end = chunk.len() - tail;
            out.extend_from_slice(&chunk[..emit_end]);
            if tail > 0 {
                self.holdback.extend_from_slice(&chunk[emit_end..]);
            }
            return;
        }

        self.scratch.clear();
        self.scratch.extend_from_slice(&self.holdback);
        self.scratch.extend_from_slice(chunk);
        self.holdback.clear();

        let matches = self.scrubber.find_merged_matches(&self.scratch);
        // If a suffix starting inside the final match is a strict prefix of
        // another form, hold from that match's start until the next chunk or
        // finish() so cross-chunk overlapping forms merge cleanly into one
        // `[redacted]` without leaking the second form's tail.
        let mut emit_matches = matches.as_slice();
        let mut defer_from: Option<usize> = None;
        if let Some(&(last_start, last_end)) = matches.last() {
            let check_from = last_start + 1;
            if check_from < self.scratch.len() {
                let overlap_tail = self
                    .scrubber
                    .longest_prefix_tail(&self.scratch[check_from..]);
                let tail_start = self.scratch.len() - overlap_tail;
                if overlap_tail > 0 && tail_start < last_end {
                    emit_matches = &matches[..matches.len() - 1];
                    defer_from = Some(last_start);
                }
            }
        }

        let mut cursor = 0usize;
        if !emit_matches.is_empty() {
            self.any_redacted = true;
            for &(start, end) in emit_matches {
                out.extend_from_slice(&self.scratch[cursor..start]);
                out.extend_from_slice(REDACTED_MARKER);
                cursor = end;
            }
        }

        if let Some(hold_start) = defer_from {
            out.extend_from_slice(&self.scratch[cursor..hold_start]);
            self.holdback.extend_from_slice(&self.scratch[hold_start..]);
        } else {
            let remainder = &self.scratch[cursor..];
            let tail = self.scrubber.longest_prefix_tail(remainder);
            let emit_end = remainder.len() - tail;
            out.extend_from_slice(&remainder[..emit_end]);
            if tail > 0 {
                self.holdback.extend_from_slice(&remainder[emit_end..]);
            }
        }
        if self.scratch.capacity() > SCRATCH_SHRINK_THRESHOLD {
            self.scratch.clear();
            self.scratch.shrink_to(16 * 1024);
        }
    }

    /// Flushes any held-back partial prefix or deferred overlapping match at end-of-stream.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if !self.holdback.is_empty() {
            let (cow, hit) = self.scrubber.scrub_slice_cow(&self.holdback);
            if hit {
                self.any_redacted = true;
            }
            out.extend_from_slice(cow.as_ref());
            self.holdback.clear();
        }
    }

    pub fn finish_bytes(&mut self) -> Option<Bytes> {
        if self.holdback.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(self.holdback.len());
        self.finish(&mut out);
        (!out.is_empty()).then(|| Bytes::from(out))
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

const REDACTED_JSON_LITERAL: &[u8] = b"\"[redacted]\"";
// Matches serde_json's recursion limit (127 nested containers accepted; 128 rejected).
const MAX_JSON_DEPTH: usize = 127;
const SMALL_OBJECT_KEY_LIMIT: usize = 16;
const MAX_POOLED_KEY_SET_CAPACITY: usize = 256;

const STRING_SPECIAL_BYTES: [bool; 256] = {
    let mut table = [false; 256];
    let mut i = 0usize;
    while i < 0x20 {
        table[i] = true;
        i += 1;
    }
    table[b'"' as usize] = true;
    table[b'\\' as usize] = true;
    table
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonRedactError {
    /// Body was not a single valid JSON value (e.g., NDJSON, BOM, JSONP, or malformed).
    InvalidJson,
    SerializeFailed,
}

/// Precompiled JSON field redactor that normalizes target field names once
/// per session/host instead of allocating per response or NDJSON/SSE line.
#[derive(Debug, Clone)]
pub struct CompiledJsonRedactor {
    normalized_targets: Vec<Vec<u8>>,
    min_target_len: usize,
    first_byte_mask: [bool; 256],
    has_empty_target: bool,
}

impl CompiledJsonRedactor {
    pub fn new(fields: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        let normalized_targets: Vec<Vec<u8>> = fields
            .into_iter()
            .map(|f| normalize_field_key_bytes(f.as_ref()))
            .collect();
        let mut min_target_len = usize::MAX;
        let mut first_byte_mask = [false; 256];
        let mut has_empty_target = false;
        for target in &normalized_targets {
            min_target_len = min_target_len.min(target.len());
            if let Some(&first) = target.first() {
                first_byte_mask[first as usize] = true;
            } else {
                has_empty_target = true;
            }
        }
        Self {
            normalized_targets,
            min_target_len,
            first_byte_mask,
            has_empty_target,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.normalized_targets.is_empty()
    }

    #[inline]
    fn matches_key(&self, key: &str) -> bool {
        if key.len() < self.min_target_len {
            return false;
        }
        let first = key
            .bytes()
            .find(|&b| b != b'_' && b != b'-')
            .map(|b| b.to_ascii_lowercase());
        match first {
            Some(b) if !self.first_byte_mask[b as usize] => return false,
            None => return self.has_empty_target,
            Some(_) => {}
        }
        self.normalized_targets
            .iter()
            .any(|t| key_matches_normalized(key, t))
    }

    pub fn redact(&self, body: &[u8]) -> Result<Option<Vec<u8>>, JsonRedactError> {
        if self.normalized_targets.is_empty() || body.is_empty() {
            return Ok(None);
        }
        let src = std::str::from_utf8(body).map_err(|_| JsonRedactError::InvalidJson)?;
        let mut scanner = JsonRedactionScanner::new(src, self);
        match scanner.scan_document() {
            Ok(()) => {
                if scanner.redactions.is_empty() {
                    return Ok(None);
                }
                let removed: usize = scanner
                    .redactions
                    .iter()
                    .map(|(start, end)| end - start)
                    .sum();
                let exact_len = body
                    .len()
                    .saturating_sub(removed)
                    .saturating_add(scanner.redactions.len() * REDACTED_JSON_LITERAL.len());
                let mut out = Vec::with_capacity(exact_len);
                let mut cursor = 0usize;
                for (start, end) in scanner.redactions {
                    out.extend_from_slice(&body[cursor..start]);
                    out.extend_from_slice(REDACTED_JSON_LITERAL);
                    cursor = end;
                }
                out.extend_from_slice(&body[cursor..]);
                Ok(Some(out))
            }
            Err(ScanError::InvalidJson) => Err(JsonRedactError::InvalidJson),
            Err(ScanError::DuplicateKey) => self.redact_via_serde_dom(body),
        }
    }

    fn redact_via_serde_dom(&self, body: &[u8]) -> Result<Option<Vec<u8>>, JsonRedactError> {
        let mut val: Value =
            serde_json::from_slice(body).map_err(|_| JsonRedactError::InvalidJson)?;
        let _ = redact_value(&mut val, &self.normalized_targets);
        // Re-serialize when any object contains duplicate keys so shadowed
        // entries (`{"data":{"auth_token":"REAL"},"data":null}`) are stripped
        // from the emitted wire bytes using serde_json's last-key-wins semantics.
        let bytes = serde_json::to_vec(&val).map_err(|_| JsonRedactError::SerializeFailed)?;
        Ok(Some(bytes))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanError {
    InvalidJson,
    DuplicateKey,
}

struct JsonRedactionScanner<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    redactor: &'a CompiledJsonRedactor,
    key_stack: Vec<Cow<'a, str>>,
    key_set_pool: Vec<HashSet<Cow<'a, str>>>,
    redactions: Vec<(usize, usize)>,
}

impl<'a> JsonRedactionScanner<'a> {
    fn new(src: &'a str, redactor: &'a CompiledJsonRedactor) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
            redactor,
            key_stack: Vec::new(),
            key_set_pool: Vec::new(),
            redactions: Vec::new(),
        }
    }

    fn scan_document(&mut self) -> Result<(), ScanError> {
        self.skip_ws();
        self.parse_value(false)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(ScanError::InvalidJson);
        }
        Ok(())
    }

    #[inline]
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    /// Parses one JSON value and returns `true` iff the value is the `null` literal.
    fn parse_value(&mut self, suppress_spans: bool) -> Result<bool, ScanError> {
        let &b = self.bytes.get(self.pos).ok_or(ScanError::InvalidJson)?;
        match b {
            b'{' => {
                self.parse_object(suppress_spans)?;
                Ok(false)
            }
            b'[' => {
                self.parse_array(suppress_spans)?;
                Ok(false)
            }
            b'"' => {
                self.scan_string()?;
                Ok(false)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok(false)
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(false)
            }
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(true)
            }
            b'-' | b'0'..=b'9' => {
                self.scan_number()?;
                Ok(false)
            }
            _ => Err(ScanError::InvalidJson),
        }
    }

    fn parse_object(&mut self, suppress_spans: bool) -> Result<(), ScanError> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(ScanError::InvalidJson);
        }
        self.depth += 1;
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }

        let key_base = self.key_stack.len();
        let mut key_set: Option<HashSet<Cow<'a, str>>> = None;

        let result = (|| -> Result<(), ScanError> {
            loop {
                if self.bytes.get(self.pos) != Some(&b'"') {
                    return Err(ScanError::InvalidJson);
                }
                let (content_start, content_end, has_escape) = self.scan_string()?;
                let matches = if suppress_spans {
                    false
                } else {
                    let key: Cow<'a, str> = if !has_escape {
                        Cow::Borrowed(&self.src[content_start..content_end])
                    } else {
                        Cow::Owned(unescape_json_string(
                            &self.bytes[content_start..content_end],
                        )?)
                    };
                    let matched = self.redactor.matches_key(key.as_ref());
                    if let Some(set) = key_set.as_mut() {
                        if !set.insert(key) {
                            return Err(ScanError::DuplicateKey);
                        }
                    } else {
                        if self.key_stack[key_base..]
                            .iter()
                            .any(|existing| existing.as_ref() == key.as_ref())
                        {
                            return Err(ScanError::DuplicateKey);
                        }
                        if self.key_stack.len() - key_base >= SMALL_OBJECT_KEY_LIMIT {
                            let mut set = self.key_set_pool.pop().unwrap_or_else(|| {
                                HashSet::with_capacity(SMALL_OBJECT_KEY_LIMIT * 2)
                            });
                            set.clear();
                            for existing in self.key_stack.drain(key_base..) {
                                set.insert(existing);
                            }
                            set.insert(key);
                            key_set = Some(set);
                        } else {
                            self.key_stack.push(key);
                        }
                    }
                    matched
                };

                self.skip_ws();
                if self.bytes.get(self.pos) != Some(&b':') {
                    return Err(ScanError::InvalidJson);
                }
                self.pos += 1;
                self.skip_ws();

                let val_start = self.pos;
                let is_null = self.parse_value(suppress_spans || matches)?;
                let val_end = self.pos;
                if matches && !is_null {
                    self.redactions.push((val_start, val_end));
                }

                self.skip_ws();
                match self.bytes.get(self.pos) {
                    Some(&b',') => {
                        self.pos += 1;
                        self.skip_ws();
                    }
                    Some(&b'}') => {
                        self.pos += 1;
                        break;
                    }
                    _ => return Err(ScanError::InvalidJson),
                }
            }
            Ok(())
        })();

        if let Some(mut set) = key_set
            && set.capacity() <= MAX_POOLED_KEY_SET_CAPACITY
        {
            set.clear();
            self.key_set_pool.push(set);
        }
        self.key_stack.truncate(key_base);
        self.depth -= 1;
        result
    }

    fn parse_array(&mut self, suppress_spans: bool) -> Result<(), ScanError> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(ScanError::InvalidJson);
        }
        self.depth += 1;
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }

        loop {
            self.parse_value(suppress_spans)?;
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(&b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(ScanError::InvalidJson),
            }
        }

        self.depth -= 1;
        Ok(())
    }

    #[inline]
    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ScanError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(ScanError::InvalidJson)
        }
    }

    fn scan_string(&mut self) -> Result<(usize, usize, bool), ScanError> {
        self.pos += 1;
        let content_start = self.pos;
        let mut has_escape = false;
        let bytes = self.bytes;
        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            if !STRING_SPECIAL_BYTES[b as usize] {
                self.pos += 1;
                continue;
            }
            if b == b'"' {
                let content_end = self.pos;
                self.pos += 1;
                return Ok((content_start, content_end, has_escape));
            }
            if b == b'\\' {
                has_escape = true;
                self.scan_escape()?;
                continue;
            }
            return Err(ScanError::InvalidJson);
        }
        Err(ScanError::InvalidJson)
    }

    fn scan_escape(&mut self) -> Result<(), ScanError> {
        self.pos += 1;
        let &esc = self.bytes.get(self.pos).ok_or(ScanError::InvalidJson)?;
        match esc {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                self.pos += 1;
                Ok(())
            }
            b'u' => {
                self.pos += 1;
                let code = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&code) {
                    if self.bytes.get(self.pos) != Some(&b'\\')
                        || self.bytes.get(self.pos + 1) != Some(&b'u')
                    {
                        return Err(ScanError::InvalidJson);
                    }
                    self.pos += 2;
                    let low = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(ScanError::InvalidJson);
                    }
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    return Err(ScanError::InvalidJson);
                }
                Ok(())
            }
            _ => Err(ScanError::InvalidJson),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, ScanError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(ScanError::InvalidJson);
        }
        let mut val = 0u16;
        for _ in 0..4 {
            let d = hex_digit_value(self.bytes[self.pos]).ok_or(ScanError::InvalidJson)?;
            val = (val << 4) | u16::from(d);
            self.pos += 1;
        }
        Ok(val)
    }

    fn scan_number(&mut self) -> Result<(), ScanError> {
        let start = self.pos;
        let bytes = self.bytes;
        if self.pos < bytes.len() && bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        match bytes.get(self.pos) {
            Some(&b'0') => {
                self.pos += 1;
                if matches!(bytes.get(self.pos), Some(b'0'..=b'9')) {
                    return Err(ScanError::InvalidJson);
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.pos < bytes.len() && bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err(ScanError::InvalidJson),
        }

        if bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(ScanError::InvalidJson);
            }
            while self.pos < bytes.len() && bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }

        let mut has_exp = false;
        if matches!(bytes.get(self.pos), Some(b'e' | b'E')) {
            has_exp = true;
            self.pos += 1;
            if matches!(bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(ScanError::InvalidJson);
            }
            while self.pos < bytes.len() && bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }

        let num_len = self.pos - start;
        // Any exponent-free JSON number under 300 characters is strictly below
        // f64::MAX (~1.797e308), avoiding float parsing on 64-bit integer IDs.
        // Near f64::MAX, Rust's exact f64 rounding can differ from serde_json
        // without `float_roundtrip`; neither affects secret redaction.
        if has_exp || num_len > 300 {
            let num_str = &self.src[start..self.pos];
            if !num_str.parse::<f64>().is_ok_and(f64::is_finite) {
                return Err(ScanError::InvalidJson);
            }
        }
        Ok(())
    }
}

#[inline]
fn hex_digit_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unescape_json_string(raw: &[u8]) -> Result<String, ScanError> {
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b != b'\\' {
            let start = i;
            while i < raw.len() && raw[i] != b'\\' {
                i += 1;
            }
            let chunk = std::str::from_utf8(&raw[start..i]).map_err(|_| ScanError::InvalidJson)?;
            out.push_str(chunk);
            continue;
        }
        i += 1;
        let &esc = raw.get(i).ok_or(ScanError::InvalidJson)?;
        i += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let code = parse_hex4_slice(raw, &mut i)?;
                if (0xD800..=0xDBFF).contains(&code) {
                    if raw.get(i) != Some(&b'\\') || raw.get(i + 1) != Some(&b'u') {
                        return Err(ScanError::InvalidJson);
                    }
                    i += 2;
                    let low = parse_hex4_slice(raw, &mut i)?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(ScanError::InvalidJson);
                    }
                    let cp = 0x10000 + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
                    let ch = char::from_u32(cp).ok_or(ScanError::InvalidJson)?;
                    out.push(ch);
                } else {
                    let ch = char::from_u32(u32::from(code)).ok_or(ScanError::InvalidJson)?;
                    out.push(ch);
                }
            }
            _ => return Err(ScanError::InvalidJson),
        }
    }
    Ok(out)
}

fn parse_hex4_slice(raw: &[u8], i: &mut usize) -> Result<u16, ScanError> {
    if *i + 4 > raw.len() {
        return Err(ScanError::InvalidJson);
    }
    let mut val = 0u16;
    for _ in 0..4 {
        let d = hex_digit_value(raw[*i]).ok_or(ScanError::InvalidJson)?;
        val = (val << 4) | u16::from(d);
        *i += 1;
    }
    Ok(val)
}

/// Recursively redacts any JSON object field matching `redact_fields` (exact,
/// case-insensitive, or underscore-stripped camelCase/snake_case match such as
/// `auth_token` / `authToken`) to `"[redacted]"`.
///
/// Fails closed (`Err(JsonRedactError::InvalidJson)`) if `body` is non-empty and
/// does not parse as a single valid RFC 8259 JSON value. Returns `Ok(None)` when
/// no fields require redaction and no object contains duplicate keys; otherwise
/// splices redacted spans in place or falls back to DOM re-serialization when
/// duplicate keys must be stripped from the wire bytes.
pub fn redact_json_fields(
    body: &[u8],
    redact_fields: &[String],
) -> Result<Option<Vec<u8>>, JsonRedactError> {
    if redact_fields.is_empty() || body.is_empty() {
        return Ok(None);
    }
    CompiledJsonRedactor::new(redact_fields).redact(body)
}

fn normalize_field_key_bytes(name: &str) -> Vec<u8> {
    name.bytes()
        .filter(|&b| b != b'_' && b != b'-')
        .map(|b| b.to_ascii_lowercase())
        .collect()
}

/// Zero-allocation comparison of `key` against a pre-normalized (lowercase,
/// `_`/`-` stripped) target byte slice.
#[inline]
fn key_matches_normalized(key: &str, normalized_target: &[u8]) -> bool {
    let mut key_iter = key
        .bytes()
        .filter(|&b| b != b'_' && b != b'-')
        .map(|b| b.to_ascii_lowercase());
    let mut target_iter = normalized_target.iter().copied();
    loop {
        match (key_iter.next(), target_iter.next()) {
            (Some(a), Some(b)) if a == b => continue,
            (None, None) => return true,
            _ => return false,
        }
    }
}

fn redact_value(val: &mut Value, normalized_targets: &[Vec<u8>]) -> bool {
    match val {
        Value::Object(map) => {
            let mut changed = false;
            for (k, v) in map.iter_mut() {
                let matches_field = normalized_targets
                    .iter()
                    .any(|t| key_matches_normalized(k, t));
                if matches_field {
                    if !matches!(v, Value::Null) {
                        *v = Value::String(REDACTED_STR.to_owned());
                    }
                    // Always re-serialize when a target key appears (even if `null`)
                    // so shadowed duplicate keys (`{"auth_token":"REAL","auth_token":null}`)
                    // are stripped from the wire bytes.
                    changed = true;
                } else if redact_value(v, normalized_targets) {
                    changed = true;
                }
            }
            changed
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items.iter_mut() {
                if redact_value(item, normalized_targets) {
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

        stream.push(b"data: {\"delta\":\"hello\"}\n\n", &mut out);
        assert_eq!(out, b"data: {\"delta\":\"hello\"}\n\n");
        out.clear();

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
    fn scrubber_merges_overlapping_forms_without_leaking_tail() {
        let f1 = b"abcdefQ1Z2X3";
        let f2 = b"Q1Z2X3KJWV98YYTT";
        let scrubber = Arc::new(ResponseScrubber::new(vec![
            Zeroizing::new(f1.to_vec()),
            Zeroizing::new(f2.to_vec()),
        ]));
        let input = b"before abcdefQ1Z2X3KJWV98YYTT after";
        let (oneshot, hit) = scrubber.scrub_slice(input);
        assert!(hit);
        assert_eq!(oneshot, b"before [redacted] after");

        let mut stream = scrubber.stream();
        let mut streamed = Vec::new();
        for ch in input.chunks(5) {
            stream.push(ch, &mut streamed);
        }
        stream.finish(&mut streamed);
        assert_eq!(streamed, b"before [redacted] after");
    }

    #[test]
    fn scrubber_redacts_headers_and_json_fields_and_fails_closed_on_malformed_json() {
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
            br#"{"sid":"AC1","auth_token":"real1","authToken":"real2","nested":{"secret":"s1"}}"#;
        let redacted = redact_json_fields(body, &["auth_token".to_owned(), "secret".to_owned()])
            .unwrap()
            .expect("should redact");
        let v: Value = serde_json::from_slice(&redacted).unwrap();
        assert_eq!(v["sid"], "AC1");
        assert_eq!(v["auth_token"], "[redacted]");
        assert_eq!(v["authToken"], "[redacted]");
        assert_eq!(v["nested"]["secret"], "[redacted]");

        // NDJSON / BOM / JSONP fail closed instead of returning unredacted bytes.
        let ndjson = b"{\"auth_token\":\"s1\"}\n{\"auth_token\":\"s2\"}\n";
        assert_eq!(
            redact_json_fields(ndjson, &["auth_token".to_owned()]),
            Err(JsonRedactError::InvalidJson)
        );
        let bom_json = b"\xEF\xBB\xBF{\"auth_token\":\"s1\"}";
        assert_eq!(
            redact_json_fields(bom_json, &["auth_token".to_owned()]),
            Err(JsonRedactError::InvalidJson)
        );
    }

    #[test]
    fn short_forms_under_four_bytes_scrub_without_panicking_and_merge_overlaps() {
        let scrubber = Arc::new(ResponseScrubber::new(vec![
            Zeroizing::new(b"abc".to_vec()),
            Zeroizing::new(b"bcd".to_vec()),
            Zeroizing::new(b"ab".to_vec()),
        ]));
        let input = b"prefix abcd suffix";
        let (oneshot, hit) = scrubber.scrub_slice(input);
        assert!(hit);
        assert_eq!(oneshot, b"prefix [redacted] suffix");

        let mut stream = scrubber.stream();
        let mut streamed = Vec::new();
        for byte in input.chunks(1) {
            stream.push(byte, &mut streamed);
        }
        stream.finish(&mut streamed);
        assert_eq!(streamed, b"prefix [redacted] suffix");
    }

    #[test]
    fn json_redactor_strips_shadowed_duplicate_keys_even_when_last_value_is_null() {
        let dup_raw = br#"{"auth_token":"REAL_DUP_SECRET","auth_token":null,"ok":1}"#;
        let out = redact_json_fields(dup_raw, &["auth_token".to_owned()])
            .unwrap()
            .expect("must re-serialize to strip shadowed duplicate");
        let text = std::str::from_utf8(&out).unwrap();
        assert!(!text.contains("REAL_DUP_SECRET"));
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert!(v["auth_token"].is_null());
        assert_eq!(v["ok"], 1);

        let dup_escaped = br#"{"\u0061uth_token":"REAL_ESC_SECRET","auth_token":null}"#;
        let out2 = redact_json_fields(dup_escaped, &["auth_token".to_owned()])
            .unwrap()
            .expect("must re-serialize unicode-escaped duplicate");
        assert!(
            !std::str::from_utf8(&out2)
                .unwrap()
                .contains("REAL_ESC_SECRET")
        );

        let dup_parent = br#"{"data":{"auth_token":"REAL_PARENT_SECRET"},"data":null}"#;
        let out3 = redact_json_fields(dup_parent, &["auth_token".to_owned()])
            .unwrap()
            .expect("must re-serialize shadowed parent duplicate");
        assert!(
            !std::str::from_utf8(&out3)
                .unwrap()
                .contains("REAL_PARENT_SECRET")
        );

        let dup_parent_obj = br#"{"data":{"auth_token":"REAL_PARENT_OBJ"},"data":{"x":1}}"#;
        let out4 = redact_json_fields(dup_parent_obj, &["auth_token".to_owned()])
            .unwrap()
            .expect("must re-serialize shadowed parent object duplicate");
        assert!(
            !std::str::from_utf8(&out4)
                .unwrap()
                .contains("REAL_PARENT_OBJ")
        );
    }

    #[test]
    fn json_redactor_returns_none_for_clean_and_null_only_bodies() {
        let redactor = CompiledJsonRedactor::new(["auth_token", "client_secret"]);
        let clean = br#"{"id":42,"ok":true,"tags":["a","b"],"nested":{"empty":{},"arr":[]}}"#;
        assert_eq!(redactor.redact(clean).unwrap(), None);

        let null_only = br#"{"auth_token":null,"ok":true}"#;
        assert_eq!(redactor.redact(null_only).unwrap(), None);
    }

    #[test]
    fn json_redactor_splices_non_null_matching_spans_in_place() {
        let redactor = CompiledJsonRedactor::new(["auth_token", "client_secret"]);
        let mixed = br#"{"a":1,"auth_token":"s1","\u0063lient_secret":{"nested":"s2","auth_token":"s3"},"AUTH-TOKEN":999,"keep":false}"#;
        let out = redactor.redact(mixed).unwrap().expect("must splice spans");
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["a"], 1);
        assert_eq!(parsed["auth_token"], "[redacted]");
        assert_eq!(parsed["client_secret"], "[redacted]");
        assert_eq!(parsed["AUTH-TOKEN"], "[redacted]");
        assert_eq!(parsed["keep"], false);
        let text = std::str::from_utf8(&out).unwrap();
        assert!(!text.contains("s1"));
        assert!(!text.contains("s2"));
        assert!(!text.contains("s3"));
        assert!(!text.contains("999"));
    }

    #[test]
    fn json_redactor_rejects_malformed_rfc8259_inputs_and_depth_128() {
        let redactor = CompiledJsonRedactor::new(["auth_token"]);
        for invalid in [
            br#"{"a":01}"#.as_slice(),
            br#"{"a":1,}"#.as_slice(),
            b"{\"a\":\"raw\nnewline\"}".as_slice(),
            br#"{"a":"\uD800"}"#.as_slice(),
            br#"{"a":"\uDC00"}"#.as_slice(),
            br#"{"a":1e400}"#.as_slice(),
            br#"{"a":1} trailing"#.as_slice(),
            b"\xff\xfe".as_slice(),
        ] {
            assert_eq!(
                redactor.redact(invalid),
                Err(JsonRedactError::InvalidJson),
                "expected InvalidJson for {:?}",
                String::from_utf8_lossy(invalid)
            );
        }

        let mut depth_127 = vec![b'['; 127];
        depth_127.push(b'1');
        depth_127.extend(std::iter::repeat_n(b']', 127));
        assert_eq!(redactor.redact(&depth_127).unwrap(), None);

        let mut depth_128 = vec![b'['; 128];
        depth_128.push(b'1');
        depth_128.extend(std::iter::repeat_n(b']', 128));
        assert_eq!(
            redactor.redact(&depth_128),
            Err(JsonRedactError::InvalidJson)
        );
    }

    #[test]
    fn json_redactor_strips_duplicate_keys_in_objects_exceeding_inline_key_limit() {
        let redactor = CompiledJsonRedactor::new(["auth_token"]);
        let mut large = String::from("{");
        for i in 0..24 {
            large.push_str(&format!("\"k{i}\":{i},"));
        }
        large.push_str("\"auth_token\":\"REAL_BIG_DUP\",\"auth_token\":null}");
        let out = redactor
            .redact(large.as_bytes())
            .unwrap()
            .expect("must fall back and strip duplicate key in large object");
        assert!(!std::str::from_utf8(&out).unwrap().contains("REAL_BIG_DUP"));
    }

    #[test]
    fn json_redactor_replaces_entire_matched_subtree_containing_duplicate_and_escaped_keys() {
        let redactor = CompiledJsonRedactor::new(["auth_token"]);
        let body = br#"{"auth_token":{"x":1,"x":2,"\u0061":3},"ok":1}"#;
        let out = redactor.redact(body).unwrap().expect("must splice span");
        assert_eq!(out, br#"{"auth_token":"[redacted]","ok":1}"#);
    }
}
