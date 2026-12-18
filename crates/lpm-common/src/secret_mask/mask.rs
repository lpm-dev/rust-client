//! Streaming secret masker built on a single Standard `ContiguousNFA`.
//!
//! Uses union semantics across all matching variants and up to three terminal
//! escape readings (ESC-only, + UTF-8 C1, + raw 8-bit C1), with hold-back
//! computed in one linear pass from a compact proper-prefix trie depth table.
//!
//! Security note: temporary buffers in `Masker` and pattern inputs are zeroized
//! on drop/finish, while the compiled `ContiguousNFA` retains pattern bytes in
//! memory for the lifetime of the `PatternSet`.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use aho_corasick::automaton::{Automaton, OverlappingState};
use aho_corasick::nfa::contiguous;
use aho_corasick::{Anchored, Input, MatchKind};
use zeroize::Zeroize;

use super::display::GENERIC_HIDDEN_MASK;
use super::escape::{
    ByteClass, EscapeState, EscapeView, has_esc, has_escape_activity, has_raw_c1, has_utf8_c1,
    has_utf8_escape_activity, is_validated_csi_sgr,
};
use super::variants::{
    MIN_PATTERN_BYTES, PatternInfo, PrefixTarget, SecretInput, build_variants, is_any_b64_char,
    is_b64_char,
};

/// Bytes of already-emitted context retained before the hold point for
/// word-boundary checks, base64 left widening, and UTF-8 / C2 continuity.
const CONTEXT_KEEP_BYTES: usize = 4;

/// Maximum extra raw escape bytes an escape reading may hold beyond `max_len`.
/// Prevents an unterminated string control (`ESC ]`, stray cp1252 `0x9e`/`0x9f`)
/// from stalling output or growing memory unboundedly.
const MAX_ESCAPE_HOLD_BYTES: usize = 2048;

/// Chunk size used by [`Masker::feed`] and [`mask_bytes`] so large inputs
/// stay bounded in peak memory, avoid alloc/shrink churn above retained buffer
/// caps, and never overflow 32-bit view offsets.
const FEED_CHUNK_BYTES: usize = 16 * 1024;

const MAX_RETAINED_BUF_CAP: usize = 24 * 1024;
const TARGET_RETAINED_BUF_CAP: usize = 16 * 1024 + 64;
const MAX_RETAINED_SCRATCH_CAP: usize = 256;
const TARGET_RETAINED_SCRATCH_CAP: usize = 64;

/// Sentinel commit key emitted as generic `[hidden]` (used when an escape hold
/// cap forces masking an unresolved partial prefix).
const GENERIC_MASK_KEY: u32 = u32::MAX;

/// Common public URL scheme prefixes whose bare presence at EOF or idle reveals
/// zero secret material.
const PUBLIC_URL_SCHEMES: &[&[u8]] = &[
    b"http://",
    b"https://",
    b"postgres://",
    b"postgresql://",
    b"mysql://",
    b"mongodb://",
    b"mongodb+srv://",
    b"redis://",
    b"rediss://",
];

/// Diagnostics recorded when building a [`PatternSet`].
#[derive(Clone, Debug, Default)]
pub struct PatternBuildStats {
    pub secrets: usize,
    pub patterns: usize,
    pub pattern_bytes: usize,
    pub max_pattern_len: usize,
    pub nfa_bytes: usize,
    pub depth_table_bytes: usize,
    pub skipped_setting: usize,
    pub skipped_short: usize,
    pub skipped_budget: usize,
    pub truncated_secrets: usize,
}

/// Up to 4 trailing bytes kept before a buffer trim so Unicode word-boundary
/// checks decode the exact neighbouring character across read boundaries.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct LeftTail {
    bytes: [u8; 4],
    len: u8,
}

impl LeftTail {
    #[inline]
    fn update_from_slice(&mut self, slice: &[u8]) {
        if slice.is_empty() {
            return;
        }
        let n = slice.len().min(4);
        let tail = &slice[slice.len() - n..];
        if n == 4 {
            self.bytes.copy_from_slice(tail);
            self.len = 4;
        } else {
            let keep = usize::from(self.len).min(4 - n);
            let old_start = usize::from(self.len) - keep;
            let mut merged = [0u8; 4];
            merged[..keep].copy_from_slice(&self.bytes[old_start..usize::from(self.len)]);
            merged[keep..keep + n].copy_from_slice(tail);
            self.bytes = merged;
            self.len = (keep + n) as u8;
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    #[inline]
    fn clear(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

#[derive(Clone, Copy, Debug)]
struct CollectOutcome {
    /// Earliest byte offset that must not be emitted yet (may sit 1 byte before
    /// `mask_hold` for base64 left widening).
    emit_hold: usize,
    /// True start of the earliest undecided partial match (used for
    /// `partial_len`, `min_hold`, and `Release::Masked` replacement).
    mask_hold: usize,
}

/// Compiled, immutable secret pattern set shared across streams via `Arc`.
pub struct PatternSet {
    nfa: contiguous::NFA,
    /// Sorted `(state_id, depth)` entries for every proper-prefix trie node
    /// (and leaf states whose proper suffix is a proper prefix of another
    /// pattern). Looked up once per chunk in `partial_start`.
    depth_table: Vec<(u32, u16)>,
    infos: Vec<PatternInfo>,
    masks: Vec<Vec<u8>>,
    prefix_pool: Vec<PrefixTarget>,
    max_len: usize,
    has_b64: bool,
    /// Bit `i` is set when no indexed pattern shares a 4+ byte prefix with
    /// `PUBLIC_URL_SCHEMES[i]` without starting with a full public URL scheme.
    public_scheme_safe: u16,
    /// Per-process keyed digest of compiled patterns and masks for O(1)
    /// content deduplication in the active-masking registry.
    content_fingerprint: [u8; 32],
    /// Original inputs retained (with `Zeroizing` values) so multiple active
    /// sets can be merged into a single union automaton without chaining leaks.
    sources: Vec<SecretInput>,
    stats: PatternBuildStats,
}

impl fmt::Debug for PatternSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PatternSet")
            .field("patterns", &self.infos.len())
            .field("max_len", &self.max_len)
            .field("memory_usage", &self.memory_usage())
            .finish()
    }
}

impl PatternSet {
    /// Builds a compiled [`PatternSet`] from `secrets`.
    pub fn build(secrets: &[SecretInput]) -> Arc<Self> {
        let built = build_variants(secrets);
        let nfa = contiguous::NFA::builder()
            .match_kind(MatchKind::Standard)
            .prefilter(true)
            .build(built.patterns.iter().map(|p| p.as_slice()))
            .expect("building standard ContiguousNFA from bounded secret patterns");

        let total_pattern_bytes: usize = built.patterns.iter().map(|p| p.len()).sum();
        let mut pairs: Vec<(u32, u16)> = Vec::with_capacity(total_pattern_bytes);
        if !built.patterns.is_empty() {
            let anchored = nfa
                .start_state(Anchored::Yes)
                .expect("ContiguousNFA supports anchored start");
            let unanchored = nfa
                .start_state(Anchored::No)
                .expect("ContiguousNFA supports unanchored start");

            let mut leaf_states: Vec<(u32, usize)> = Vec::new();
            for (pat_idx, pattern) in built.patterns.iter().enumerate() {
                let mut sid = anchored;
                let last = pattern.len() - 1;
                for (i, &byte) in pattern.iter().enumerate() {
                    sid = nfa.next_state(Anchored::Yes, sid, byte);
                    let id = sid.as_u32();
                    if i < last || !built.infos[pat_idx].leaf {
                        pairs.push((id, (i + 1) as u16));
                    } else {
                        leaf_states.push((id, pat_idx));
                    }
                }
            }
            pairs.sort_unstable_by_key(|&(id, _)| id);
            pairs.dedup_by_key(|entry| entry.0);

            // For each leaf state, find the longest proper prefix of any
            // pattern that is a proper suffix of this leaf pattern. Feeding
            // `&pattern[1..]` from the unanchored start follows Aho-Corasick
            // failure links directly in one linear pass; only if that suffix is
            // itself another leaf do we step past its start byte and repeat.
            let mut leaf_lens: Vec<(u32, u16)> = leaf_states
                .iter()
                .map(|&(id, pat_idx)| (id, built.patterns[pat_idx].len() as u16))
                .collect();
            leaf_lens.sort_unstable_by_key(|&(id, _)| id);
            leaf_lens.dedup_by_key(|entry| entry.0);

            let mut leaf_depths: Vec<(u32, u16)> = Vec::new();
            for (leaf_id, pat_idx) in leaf_states {
                if pairs.binary_search_by_key(&leaf_id, |&(id, _)| id).is_ok() {
                    continue;
                }
                let pattern = built.patterns[pat_idx].as_slice();
                let mut best = 0u16;
                let mut start = 1usize;
                while start < pattern.len() {
                    let mut sid = unanchored;
                    for &byte in &pattern[start..] {
                        sid = nfa.next_state(Anchored::No, sid, byte);
                    }
                    let id = sid.as_u32();
                    if let Ok(pos) = pairs.binary_search_by_key(&id, |&(k, _)| k) {
                        let d = pairs[pos].1;
                        if usize::from(d) <= pattern.len() - start {
                            best = d;
                        }
                        break;
                    }
                    match leaf_lens.binary_search_by_key(&id, |&(k, _)| k) {
                        Ok(pos) => {
                            let matched_len = usize::from(leaf_lens[pos].1);
                            let next_start =
                                pattern.len().saturating_sub(matched_len).saturating_add(1);
                            if next_start <= start {
                                break;
                            }
                            start = next_start;
                        }
                        Err(_) => break,
                    }
                }
                if best > 0 {
                    leaf_depths.push((leaf_id, best));
                }
            }
            if !leaf_depths.is_empty() {
                pairs.extend(leaf_depths);
                pairs.sort_unstable_by_key(|&(id, _)| id);
                pairs.dedup_by_key(|entry| entry.0);
            }
            pairs.shrink_to_fit();
        }

        let max_pat_len = built.patterns.iter().map(|p| p.len()).max().unwrap_or(0);
        let max_prefix_len = built
            .prefix_pool
            .iter()
            .map(|target| target.full.len())
            .max()
            .unwrap_or(0);
        let max_len = max_pat_len.max(max_prefix_len);

        let has_b64 = built
            .infos
            .iter()
            .any(|info| info.b64_left > 0 || info.b64_right > 0 || info.b64_pad > 0);

        let mut public_scheme_safe: u16 = 0;
        for (scheme_idx, scheme) in PUBLIC_URL_SCHEMES.iter().enumerate() {
            let prefix4 = &scheme[..4];
            let has_non_scheme_conflict = built.patterns.iter().any(|pat| {
                if !pat.starts_with(prefix4) {
                    return false;
                }
                !PUBLIC_URL_SCHEMES.iter().any(|s| {
                    let stem = &s[..s.len() - 3];
                    pat.starts_with(s)
                        || (pat.starts_with(stem)
                            && (pat[stem.len()..].starts_with(b"%3A%2F%2F")
                                || pat[stem.len()..].starts_with(b"%3a%2f%2f")
                                || pat[stem.len()..].starts_with(b"%3A//")
                                || pat[stem.len()..].starts_with(b"%3a//")
                                || pat[stem.len()..].starts_with(b":\\/\\/")))
                })
            });
            if !has_non_scheme_conflict {
                public_scheme_safe |= 1u16 << scheme_idx;
            }
        }

        let nfa_bytes = nfa.memory_usage();
        let depth_table_bytes = pairs.len() * std::mem::size_of::<(u32, u16)>();
        let stats = PatternBuildStats {
            secrets: secrets.len(),
            patterns: built.patterns.len(),
            pattern_bytes: total_pattern_bytes,
            max_pattern_len: max_len,
            nfa_bytes,
            depth_table_bytes,
            skipped_setting: built.skipped_setting,
            skipped_short: built.skipped_short,
            skipped_budget: built.skipped_budget,
            truncated_secrets: built.truncated_secrets,
        };

        let content_fingerprint = compute_pattern_content_fingerprint(&built);

        // `built.patterns` holds `Zeroizing<Vec<u8>>` entries, wiped on drop here.
        Arc::new(Self {
            nfa,
            depth_table: pairs,
            infos: built.infos,
            masks: built.masks,
            prefix_pool: built.prefix_pool,
            max_len,
            has_b64,
            public_scheme_safe,
            content_fingerprint,
            sources: secrets.to_vec(),
            stats,
        })
    }

    /// Merges zero or more compiled [`PatternSet`]s into a single union
    /// automaton. Zero-cost (`Arc::clone`) when zero or one non-empty set is
    /// present; rebuilds one combined automaton when multiple distinct sets are
    /// active so streaming idle releases and overlapping substrings never suffer
    /// from chained-masker leaks or registration-order dependence.
    pub fn merge(sets: &[Arc<Self>]) -> Arc<Self> {
        static EMPTY_MERGED: std::sync::OnceLock<Arc<PatternSet>> = std::sync::OnceLock::new();

        let mut non_empty: Vec<&Arc<Self>> = Vec::with_capacity(sets.len());
        for set in sets {
            if !set.is_empty()
                && !non_empty.iter().any(|existing| {
                    Arc::ptr_eq(existing, set)
                        || existing.content_fingerprint() == set.content_fingerprint()
                })
            {
                non_empty.push(set);
            }
        }
        match non_empty.len() {
            0 => Arc::clone(EMPTY_MERGED.get_or_init(|| Self::build(&[]))),
            1 => Arc::clone(non_empty[0]),
            _ => {
                let total: usize = non_empty.iter().map(|s| s.sources.len()).sum();
                let mut combined: Vec<SecretInput> = Vec::with_capacity(total);
                let mut seen: std::collections::HashSet<(&str, super::SecretKind, &[u8])> =
                    std::collections::HashSet::with_capacity(total);
                for set in non_empty {
                    for input in &set.sources {
                        if seen.insert((input.key.as_str(), input.kind, input.value.as_slice())) {
                            combined.push(input.clone());
                        }
                    }
                }
                Self::build(&combined)
            }
        }
    }

    /// Process-local content fingerprint used to deduplicate identical compiled
    /// pattern sets in the active registry.
    #[inline]
    pub(crate) fn content_fingerprint(&self) -> &[u8; 32] {
        &self.content_fingerprint
    }

    #[inline]
    fn is_public_scheme_only(&self, tail: &[u8]) -> bool {
        if tail.len() < MIN_PATTERN_BYTES || tail.len() > 14 {
            return false;
        }
        for (idx, scheme) in PUBLIC_URL_SCHEMES.iter().enumerate() {
            if (self.public_scheme_safe & (1u16 << idx)) != 0 && scheme.starts_with(tail) {
                return true;
            }
        }
        false
    }

    /// Returns `true` when no maskable patterns were indexed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.infos.is_empty()
    }

    /// Returns the number of indexed automaton patterns.
    #[inline]
    pub fn pattern_count(&self) -> usize {
        self.infos.len()
    }

    /// Returns the maximum byte length any single pattern or prefix match can
    /// hold back.
    #[inline]
    pub fn max_pattern_len(&self) -> usize {
        self.max_len
    }

    /// Approximate heap memory used by the compiled automaton and depth table.
    #[inline]
    pub fn memory_usage(&self) -> usize {
        self.stats.nfa_bytes + self.stats.depth_table_bytes
    }

    /// Returns build diagnostics for tests and benchmarks.
    #[inline]
    pub fn stats(&self) -> &PatternBuildStats {
        &self.stats
    }

    /// Returns `true` if `haystack` contains any direct secret pattern under
    /// the same word-boundary and variant rules as streaming masking.
    ///
    /// Truncated-value prefix triggers are intentionally excluded so a public
    /// value sharing a leading prefix (such as a public JWT) is not falsely
    /// tainted.
    pub fn contains_secret(&self, haystack: &[u8]) -> bool {
        if self.is_empty() || haystack.len() < MIN_PATTERN_BYTES {
            return false;
        }
        let mut commits = Vec::new();
        self.collect_commits(
            haystack,
            LeftTail::default(),
            true,
            false,
            None,
            &mut commits,
        );
        !commits.is_empty()
    }

    #[inline]
    fn state_depth(&self, sid: u32) -> usize {
        self.depth_table
            .binary_search_by_key(&sid, |&(id, _)| id)
            .map_or(0, |idx| usize::from(self.depth_table[idx].1))
    }

    /// Earliest offset `q >= from` such that `view[q..]` begins some pattern.
    #[inline]
    fn partial_start(&self, view: &[u8], from: usize) -> usize {
        let len = view.len();
        if self.max_len == 0 || from >= len {
            return len;
        }
        let start = from.max(len.saturating_sub(self.max_len));
        let mut sid = self
            .nfa
            .start_state(Anchored::No)
            .expect("ContiguousNFA supports unanchored start");
        for &byte in &view[start..len] {
            sid = self.nfa.next_state(Anchored::No, sid, byte);
        }
        let depth = self.state_depth(sid.as_u32());
        len - depth.min(len - start)
    }

    #[inline]
    fn is_word_char(ch: char) -> bool {
        ch.is_alphanumeric() || ch == '_'
    }

    #[inline]
    fn utf8_lead_len(byte: u8) -> usize {
        match byte {
            0x00..=0x7f => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 1,
        }
    }

    #[inline]
    fn first_char(bytes: &[u8]) -> Option<char> {
        if bytes.is_empty() {
            return None;
        }
        let b0 = bytes[0];
        if b0 < 0x80 {
            return Some(b0 as char);
        }
        let width = Self::utf8_lead_len(b0).min(bytes.len());
        std::str::from_utf8(&bytes[..width])
            .ok()
            .and_then(|s| s.chars().next())
    }

    #[inline]
    fn last_char(bytes: &[u8]) -> Option<char> {
        if bytes.is_empty() {
            return None;
        }
        let last = bytes[bytes.len() - 1];
        if last < 0x80 {
            return Some(last as char);
        }
        let floor = bytes.len().saturating_sub(4);
        for start in (floor..bytes.len()).rev() {
            if !(0x80..=0xbf).contains(&bytes[start]) {
                return std::str::from_utf8(&bytes[start..])
                    .ok()
                    .and_then(|s| s.chars().next_back());
            }
        }
        None
    }

    fn prev_char(view: &[u8], left: LeftTail, start: usize) -> Option<char> {
        if start == 0 {
            return Self::last_char(left.as_slice());
        }
        let avail = &view[..start];
        if avail[avail.len() - 1] < 0x80 {
            return Some(avail[avail.len() - 1] as char);
        }
        if let Some(ch) = Self::last_char(avail) {
            return Some(ch);
        }
        // Handle a multi-byte UTF-8 character straddling the trim boundary.
        let mut combined = [0u8; 8];
        let l = left.as_slice();
        let take_v = avail.len().min(4);
        combined[..l.len()].copy_from_slice(l);
        combined[l.len()..l.len() + take_v].copy_from_slice(&avail[avail.len() - take_v..]);
        Self::last_char(&combined[..l.len() + take_v])
    }

    fn boundary_ok(view: &[u8], left: LeftTail, start: usize, end: usize, eof: bool) -> bool {
        let pat = &view[start..end];
        let pat_first_word = Self::first_char(pat).is_none_or(Self::is_word_char);
        let pat_last_word = Self::last_char(pat).is_none_or(Self::is_word_char);

        // Undecodable non-UTF-8 bytes (such as cp1252 punctuation or raw 0xff)
        // are treated as non-word neighbours so short secrets fail closed.
        let left_ok = !pat_first_word
            || Self::prev_char(view, left, start).is_none_or(|ch| !Self::is_word_char(ch));
        let right_ok = !pat_last_word
            || if end >= view.len() {
                eof
            } else {
                Self::first_char(&view[end..]).is_none_or(|ch| !Self::is_word_char(ch))
            };
        left_ok && right_ok
    }

    /// Collects all decided matches in `view` using union semantics and returns
    /// both the emission hold point and the true partial-match start offset.
    fn collect_commits(
        &self,
        view: &[u8],
        left: LeftTail,
        flush: bool,
        include_prefixes: bool,
        esc_view: Option<&EscapeView>,
        out: &mut Vec<Commit>,
    ) -> CollectOutcome {
        out.clear();
        let len = view.len();
        if self.is_empty() || len == 0 {
            return CollectOutcome {
                emit_hold: len,
                mask_hold: len,
            };
        }
        let mut mask_hold = self.partial_start(view, 0);
        let input = Input::new(view);
        let mut state = OverlappingState::start();

        loop {
            self.nfa
                .try_find_overlapping(&input, &mut state)
                .expect("standard NFA overlapping search");
            let Some(m) = state.get_match() else {
                break;
            };
            let start = m.start();
            let end = m.end();
            let info = &self.infos[m.pattern().as_usize()];

            if info.has_direct_match {
                let need_utf8_right = info.word_boundary
                    && info.right_context > 0
                    && end < len
                    && view[end] >= 0x80
                    && Self::utf8_lead_len(view[end]) > len - end;
                let pending_right = end + usize::from(info.right_context) > len
                    || (end == len && !info.leaf)
                    || need_utf8_right;
                if !flush && pending_right {
                    mask_hold = mask_hold.min(start);
                } else if !info.word_boundary || Self::boundary_ok(view, left, start, end, flush) {
                    let mut s = start;
                    let mut e = end;
                    if info.b64_left > 0
                        && s > 0
                        && is_b64_char(view[s - 1], info.b64_std, info.b64_url)
                    {
                        s -= 1;
                    }
                    if info.b64_right > 0
                        && e < len
                        && is_b64_char(view[e], info.b64_std, info.b64_url)
                    {
                        e += 1;
                        let mut pad = 0;
                        while pad < info.b64_pad && e < len && view[e] == b'=' {
                            e += 1;
                            pad += 1;
                        }
                    }
                    push_merged_commit(
                        out,
                        Commit {
                            start: s,
                            end: e,
                            win_end: e,
                            key: info.key,
                            is_direct: true,
                            source_mode: 3,
                        },
                        esc_view,
                    );
                }
            }

            if include_prefixes {
                let target_range =
                    info.prefix_targets.start as usize..info.prefix_targets.end as usize;
                if !target_range.is_empty() {
                    self.extend_prefix_targets(
                        &self.prefix_pool[target_range],
                        view,
                        start,
                        end,
                        flush,
                        esc_view,
                        &mut mask_hold,
                        out,
                    );
                }
            }
        }

        let mut emit_hold = mask_hold;
        if self.has_b64 && emit_hold < len && emit_hold > 0 && is_any_b64_char(view[emit_hold - 1])
        {
            emit_hold -= 1;
        }
        CollectOutcome {
            emit_hold,
            mask_hold,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn extend_prefix_targets(
        &self,
        targets: &[PrefixTarget],
        view: &[u8],
        start: usize,
        trigger_end: usize,
        flush: bool,
        esc_view: Option<&EscapeView>,
        mask_hold: &mut usize,
        out: &mut Vec<Commit>,
    ) {
        let tail = &view[start..];
        let trigger_len = trigger_end - start;
        let pos = targets.partition_point(|t| t.full.as_slice() < tail);

        // In a lexicographically sorted target slice, any target that can still
        // extend past `tail` must lie at `pos` (or immediately after an exact
        // equality match at `pos`).
        if !flush {
            for candidate in targets[pos..].iter().take(2) {
                let full = candidate.full.as_slice();
                if full.len() > tail.len() && full.starts_with(tail) {
                    *mask_hold = (*mask_hold).min(start);
                    return;
                }
                if full != tail {
                    break;
                }
            }
        }

        let mut best_len = trigger_len;
        let mut best_key = u32::MAX;
        for idx in [pos.checked_sub(1), Some(pos)].into_iter().flatten() {
            if let Some(target) = targets.get(idx) {
                let full = target.full.as_slice();
                let limit = tail.len().min(full.len());
                let mut lcp = trigger_len;
                while lcp < limit && tail[lcp] == full[lcp] {
                    lcp += 1;
                }
                if lcp > best_len || (lcp == best_len && target.key < best_key) {
                    best_len = lcp;
                    best_key = target.key;
                }
            }
        }
        if best_key == u32::MAX {
            best_key = targets[0].key;
        }
        push_merged_commit(
            out,
            Commit {
                start,
                end: start + best_len,
                win_end: start + best_len,
                key: best_key,
                is_direct: false,
                source_mode: 3,
            },
            esc_view,
        );
    }
}

#[derive(Clone, Copy, Debug)]
struct Commit {
    start: usize,
    end: usize,
    /// Original end of the winning commit for deterministic label ties when
    /// overlapping commits are merged on the fly.
    win_end: usize,
    key: u32,
    is_direct: bool,
    /// `0..=2` for escape-stripped reading slots; `3` for raw or cap commits.
    source_mode: u8,
}

#[inline]
fn commit_rank(c: &Commit) -> (usize, std::cmp::Reverse<usize>, bool, u32) {
    (c.start, std::cmp::Reverse(c.win_end), !c.is_direct, c.key)
}

#[inline]
fn merge_two_commits(a: Commit, b: Commit) -> Commit {
    let winner = if commit_rank(&a) <= commit_rank(&b) {
        a
    } else {
        b
    };
    Commit {
        start: a.start.min(b.start),
        end: a.end.max(b.end),
        win_end: winner.win_end,
        key: winner.key,
        is_direct: winner.is_direct,
        source_mode: if a.source_mode == 3 || b.source_mode == 3 {
            3
        } else {
            winner.source_mode
        },
    }
}

#[inline]
fn separated_by_escape(ev: Option<&EscapeView>, a_end: usize, b_end: usize) -> bool {
    let Some(ev) = ev else {
        return false;
    };
    if a_end == b_end || a_end <= ev.prefix_len() || b_end <= ev.prefix_len() {
        return false;
    }
    let (lo, hi) = if a_end < b_end {
        (a_end, b_end)
    } else {
        (b_end, a_end)
    };
    let raw_lo = ev.raw_of_text(lo - 1);
    let raw_hi = ev.raw_of_text(hi - 1);
    raw_hi - raw_lo > hi - lo
}

/// Inserts `commit` into a start-sorted list of commits, merging overlaps
/// immediately unless an escape-stripped view separates the endpoints across
/// stripped escape bytes (preserving causal divergence boundaries).
fn push_merged_commit(out: &mut Vec<Commit>, mut commit: Commit, esc_view: Option<&EscapeView>) {
    if out.is_empty() {
        out.push(commit);
        return;
    }
    let last = out[out.len() - 1];
    if commit.start >= last.end {
        out.push(commit);
        return;
    }
    if separated_by_escape(esc_view, last.end, commit.end) {
        out.push(commit);
        return;
    }
    if commit.end > last.start {
        while let Some(&prev) = out.last() {
            if commit.start < prev.end
                && prev.start < commit.end
                && !separated_by_escape(esc_view, prev.end, commit.end)
            {
                out.pop();
                commit = merge_two_commits(commit, prev);
            } else {
                break;
            }
        }
        if out.last().is_none_or(|prev| {
            commit.start >= prev.end || separated_by_escape(esc_view, prev.end, commit.end)
        }) {
            out.push(commit);
            return;
        }
    }
    if esc_view.is_some() {
        out.push(commit);
        return;
    }
    // Rare out-of-order case (when an earlier match was widened or prefix-extended
    // past a later shorter match): insert in sorted position and coalesce overlaps.
    let pos = out.partition_point(|c| c.end <= commit.start);
    let mut end_pos = pos;
    while end_pos < out.len() && out[end_pos].start < commit.end {
        commit = merge_two_commits(commit, out[end_pos]);
        end_pos += 1;
    }
    out.splice(pos..end_pos, std::iter::once(commit));
}

/// How an idle or end-of-stream release emits bytes still held in the buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// Emit held bytes verbatim when the active partial match is under 4
    /// visible text bytes. Automatically upgraded to [`Self::Masked`] if the
    /// active partial has reached 4 or more visible text bytes.
    Raw,
    /// Replace the held partial tail with `[hidden]`.
    Masked,
}

struct EscapeSlot {
    view: EscapeView,
    carried_state: Option<EscapeState>,
    left: LeftTail,
    /// Visible text prefix bytes retained when a partial match precedes a
    /// `> max_escape_raw_hold` escape payload, so completion after the escape
    /// closes still masks without buffering unbounded payloads.
    carried_prefix: Vec<u8>,
    utf8_c1: bool,
    raw_c1: bool,
    live: bool,
    commits: Vec<Commit>,
}

impl EscapeSlot {
    fn new(utf8_c1: bool, raw_c1: bool) -> Self {
        Self {
            view: EscapeView::default(),
            carried_state: None,
            left: LeftTail::default(),
            carried_prefix: Vec::new(),
            utf8_c1,
            raw_c1,
            live: false,
            commits: Vec::new(),
        }
    }

    #[inline]
    fn initial_state(&self) -> EscapeState {
        self.carried_state
            .unwrap_or_else(|| EscapeState::reading(self.utf8_c1, self.raw_c1))
    }

    #[inline]
    fn set_carried_prefix(&mut self, prefix: &[u8], max_len: usize) {
        let cap = max_len.max(1);
        let tail = if prefix.len() > cap {
            &prefix[prefix.len() - cap..]
        } else {
            prefix
        };
        self.carried_prefix.zeroize();
        self.carried_prefix.clear();
        self.carried_prefix.extend_from_slice(tail);
    }

    #[inline]
    fn clear_carried_prefix(&mut self) {
        if !self.carried_prefix.is_empty() {
            self.carried_prefix.zeroize();
            self.carried_prefix.clear();
        }
        if self.carried_prefix.capacity() > TARGET_RETAINED_SCRATCH_CAP {
            self.carried_prefix.shrink_to(0);
        }
    }

    #[inline]
    fn shrink_scratch_if_oversized(&mut self) {
        if self.commits.capacity() > MAX_RETAINED_SCRATCH_CAP {
            self.commits.clear();
            self.commits.shrink_to(TARGET_RETAINED_SCRATCH_CAP);
        }
        if self.carried_prefix.is_empty()
            && self.carried_prefix.capacity() > TARGET_RETAINED_SCRATCH_CAP
        {
            self.carried_prefix.shrink_to(0);
        }
    }
}

/// Reusable scratch buffers kept separate from `PatternSet` so `Masker` can
/// borrow `PatternSet` without cloning its `Arc` on every chunk.
#[derive(Clone, Copy, Debug)]
struct PlannedRegion {
    commit: Commit,
    raw_end_states: [EscapeState; 3],
    out_end_states: [EscapeState; 3],
    diverged: bool,
}

#[derive(Clone)]
struct EmittedDivAnchor {
    pos: usize,
    states: [EscapeState; 3],
    lefts: [LeftTail; 3],
    prefixes: [Vec<u8>; 3],
}

#[derive(Clone, Copy)]
struct SlotHold {
    emit_hold: usize,
    mask_hold: usize,
    raw_text_partial: usize,
    text_partial: usize,
    partial_raw_end: usize,
    text_mask_hold: usize,
    end_state: EscapeState,
}

struct SegmentScan {
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    any_slot_in_escape_header_at_end: bool,
    any_slot_in_string_control_at_end: bool,
    min_trailing_header_start: usize,
    slot_holds: [Option<SlotHold>; 3],
}

enum SegmentDecision {
    AllNonDiverging(Vec<PlannedRegion>),
    Diverged {
        before: Vec<PlannedRegion>,
        region: PlannedRegion,
        diverged_mask: [bool; 3],
    },
}

struct MaskerState {
    buf: Vec<u8>,
    partial_text_len: usize,
    emitted: usize,
    masked_upto: usize,
    tail_masked_active: bool,
    /// When an already-emitted diverging mask ended at `pos > 0` inside the
    /// retained portion of `buf`, stores the exact post-mask per-reading state
    /// at `pos` so subsequent calls start escape scanning cleanly at `pos`.
    emitted_div_anchor: Option<EmittedDivAnchor>,
    left: LeftTail,
    min_hold: usize,
    slots: [EscapeSlot; 3],
    /// Exact terminal escape states of the bytes already written to `out` up to
    /// `self.emitted` across all three readings.
    out_states: [EscapeState; 3],
    raw_commits: Vec<Commit>,
    all_commits: Vec<Commit>,
    regions: Vec<PlannedRegion>,
}

impl Drop for MaskerState {
    fn drop(&mut self) {
        self.buf.zeroize();
        self.left.clear();
        if let Some(anchor) = &mut self.emitted_div_anchor {
            for left in &mut anchor.lefts {
                left.clear();
            }
            for pfx in &mut anchor.prefixes {
                pfx.zeroize();
                pfx.clear();
            }
        }
        for slot in &mut self.slots {
            slot.view.text.zeroize();
            slot.left.clear();
            slot.clear_carried_prefix();
        }
    }
}

/// Stateful streaming masker for a single byte stream (stdout, stderr, or pty).
///
/// Zeroizes internal scratch buffers on finish and drop.
pub struct Masker {
    patterns: Arc<PatternSet>,
    state: MaskerState,
}

impl fmt::Debug for Masker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Masker")
            .field("patterns", &self.patterns)
            .field("pending", &self.pending())
            .field("partial_len", &self.partial_len())
            .finish()
    }
}

impl Masker {
    /// Creates a new streaming masker with default buffer capacity.
    pub fn new(patterns: Arc<PatternSet>) -> Self {
        Self::with_capacity(patterns, TARGET_RETAINED_BUF_CAP)
    }

    /// Creates a new streaming masker with an explicit initial buffer capacity.
    pub fn with_capacity(patterns: Arc<PatternSet>, capacity: usize) -> Self {
        Self {
            patterns,
            state: MaskerState {
                buf: Vec::with_capacity(capacity),
                partial_text_len: 0,
                emitted: 0,
                masked_upto: 0,
                tail_masked_active: false,
                emitted_div_anchor: None,
                left: LeftTail::default(),
                min_hold: 0,
                slots: [
                    EscapeSlot::new(false, false),
                    EscapeSlot::new(true, false),
                    EscapeSlot::new(true, true),
                ],
                out_states: [
                    EscapeState::reading(false, false),
                    EscapeState::reading(true, false),
                    EscapeState::reading(true, true),
                ],
                raw_commits: Vec::new(),
                all_commits: Vec::new(),
                regions: Vec::new(),
            },
        }
    }

    /// Configures the minimum visible-text partial-match length held back
    /// during active typing. Setting this to `4` while the user is typing lets
    /// 1–3 byte keystroke echoes pass through immediately while keeping
    /// continuation masking intact.
    #[inline]
    pub fn set_min_hold(&mut self, bytes: usize) {
        self.state.min_hold = bytes;
    }

    /// Bytes received that have not yet been emitted.
    #[inline]
    pub fn pending(&self) -> usize {
        self.state.buf.len().saturating_sub(self.state.emitted)
    }

    /// Visible-text length of the active partial match, including any leading
    /// bytes already emitted by an earlier idle release and excluding escape
    /// sequence bytes, base64 look-behind bytes, and bare public URL schemes.
    #[inline]
    pub fn partial_len(&self) -> usize {
        self.state.partial_text_len
    }

    #[cfg(test)]
    pub(crate) fn retained_capacity(&self) -> usize {
        let mut total = self.state.buf.capacity()
            + self.state.raw_commits.capacity() * std::mem::size_of::<Commit>()
            + self.state.all_commits.capacity() * std::mem::size_of::<Commit>()
            + self.state.regions.capacity() * std::mem::size_of::<PlannedRegion>();
        for slot in &self.state.slots {
            total += slot.view.retained_capacity()
                + slot.commits.capacity() * std::mem::size_of::<Commit>()
                + slot.carried_prefix.capacity();
        }
        total
    }

    /// Feeds the next chunk of raw stream bytes and appends masked output to
    /// `out`. Large slices are processed in bounded chunks so scratch memory
    /// stays bounded and 32-bit escape view offsets never overflow.
    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        if chunk.is_empty() {
            return;
        }
        if self.patterns.is_empty() {
            out.extend_from_slice(chunk);
            return;
        }
        for slice in chunk.chunks(FEED_CHUNK_BYTES) {
            let needed = self.state.buf.len().saturating_add(slice.len());
            if self.state.buf.capacity() < needed {
                let target = needed.max(TARGET_RETAINED_BUF_CAP);
                self.state.buf.reserve_exact(target - self.state.buf.len());
            }
            self.state.buf.extend_from_slice(slice);
            self.process(None, false, out);
        }
    }

    /// Releases bytes currently held for an unresolved partial match without
    /// discarding matching context, so a secret that completes later is still
    /// masked.
    ///
    /// [`Release::Raw`] is automatically upgraded to [`Release::Masked`] once
    /// [`Self::partial_len`] reaches 4 bytes so callers cannot accidentally
    /// trickle out a secret.
    pub fn release(&mut self, how: Release, out: &mut Vec<u8>) {
        if self.patterns.is_empty() || self.pending() == 0 {
            return;
        }
        let effective = match how {
            Release::Raw if self.partial_len() >= MIN_PATTERN_BYTES => Release::Masked,
            Release::Masked if self.partial_len() == 0 => Release::Raw,
            other => other,
        };
        self.process(Some(effective), false, out);
    }

    /// Finishes the stream, flushing any remaining bytes. Held partials of 4 or
    /// more visible text bytes are released as `[hidden]`; shorter tails go out
    /// raw.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if self.patterns.is_empty() {
            return;
        }
        self.process(None, false, out);
        if self.pending() > 0 {
            self.process(Some(Release::Raw), true, out);
        }
        self.state.buf.zeroize();
        self.state.buf.clear();
        if self.state.buf.capacity() > MAX_RETAINED_BUF_CAP {
            self.state.buf.shrink_to(TARGET_RETAINED_BUF_CAP);
        }
        self.state.emitted = 0;
        self.state.partial_text_len = 0;
        self.state.masked_upto = 0;
        self.state.tail_masked_active = false;
        self.state.emitted_div_anchor = None;
        self.state.left.clear();
        self.state.out_states = [
            EscapeState::reading(false, false),
            EscapeState::reading(true, false),
            EscapeState::reading(true, true),
        ];
        for slot in &mut self.state.slots {
            slot.carried_state = None;
            slot.left.clear();
            slot.clear_carried_prefix();
            slot.view.text.zeroize();
            slot.view.shrink_if_oversized();
            slot.commits.clear();
            slot.shrink_scratch_if_oversized();
        }
        self.state.raw_commits.clear();
        if self.state.raw_commits.capacity() > MAX_RETAINED_SCRATCH_CAP {
            self.state
                .raw_commits
                .shrink_to(TARGET_RETAINED_SCRATCH_CAP);
        }
        self.state.all_commits.clear();
        if self.state.all_commits.capacity() > MAX_RETAINED_SCRATCH_CAP {
            self.state
                .all_commits
                .shrink_to(TARGET_RETAINED_SCRATCH_CAP);
        }
        self.state.regions.clear();
        if self.state.regions.capacity() > MAX_RETAINED_SCRATCH_CAP {
            self.state.regions.shrink_to(TARGET_RETAINED_SCRATCH_CAP);
        }
    }

    fn process(&mut self, release: Option<Release>, eof: bool, out: &mut Vec<u8>) {
        let ps = &*self.patterns;
        let st = &mut self.state;
        let flush = release.is_some();
        let len = st.buf.len();
        if len == st.emitted {
            return;
        }

        let raw_outcome =
            ps.collect_commits(&st.buf, st.left, flush, true, None, &mut st.raw_commits);
        for c in &mut st.raw_commits {
            c.source_mode = 3;
        }
        let raw_has_partial = raw_outcome.mask_hold < len;
        let raw_text_partial =
            if raw_has_partial && ps.is_public_scheme_only(&st.buf[raw_outcome.mask_hold..]) {
                0
            } else {
                len.saturating_sub(raw_outcome.mask_hold)
            };
        let max_escape_raw_hold = ps.max_len + MAX_ESCAPE_HOLD_BYTES;

        let raw_split_utf8 = st
            .raw_commits
            .iter()
            .any(|c| c.end < len && (0x80..=0xbf).contains(&st.buf[c.end]))
            || (release == Some(Release::Masked)
                && raw_outcome.mask_hold < len
                && st.buf[raw_outcome.mask_hold..]
                    .iter()
                    .any(|&b| (0x80..=0xbf).contains(&b)));
        let any_escape_activity = has_escape_activity(&st.buf)
            || raw_split_utf8
            || st.slots.iter().any(|s| {
                s.carried_state.is_some() || !s.carried_prefix.is_empty() || s.left != st.left
            })
            || st.out_states.iter().any(|s| !s.is_ground())
            || st.emitted_div_anchor.is_some();

        st.regions.clear();
        let mut emit_hold = raw_outcome.emit_hold;
        let mut mask_hold = raw_outcome.mask_hold;
        let mut max_text_partial = raw_text_partial;
        let mut mask_hold_4plus = if raw_text_partial >= MIN_PATTERN_BYTES {
            raw_outcome.mask_hold
        } else {
            len
        };
        let mut max_slot_partial_raw_end = 0usize;
        let mut any_slot_in_escape_header_at_end = false;
        let mut any_slot_in_string_control_at_end = false;
        let mut min_trailing_header_start = len;
        let mut final_slot_holds: [Option<SlotHold>; 3] = [None; 3];
        let mut carry_from_text: [Option<usize>; 3] = [None; 3];

        let mut final_seg_start = 0usize;
        let mut final_seg_states = [
            st.slots[0].initial_state(),
            st.slots[1].initial_state(),
            st.slots[2].initial_state(),
        ];
        let mut final_seg_lefts = [st.slots[0].left, st.slots[1].left, st.slots[2].left];
        let mut final_synced_1_with_0 = true;
        let mut final_synced_2_with_1 = true;

        if !any_escape_activity {
            let ground = [
                EscapeState::reading(false, false),
                EscapeState::reading(true, false),
                EscapeState::reading(true, true),
            ];
            for &commit in &st.raw_commits {
                st.regions.push(PlannedRegion {
                    commit,
                    raw_end_states: ground,
                    out_end_states: ground,
                    diverged: false,
                });
            }
            for slot in &mut st.slots {
                slot.live = false;
            }
        } else {
            let (mut seg_start, mut seg_states, mut seg_lefts, mut seg_prefixes) =
                if let Some(anchor) = &st.emitted_div_anchor {
                    (
                        anchor.pos,
                        anchor.states,
                        anchor.lefts,
                        anchor.prefixes.clone(),
                    )
                } else {
                    (
                        0,
                        [
                            st.slots[0].initial_state(),
                            st.slots[1].initial_state(),
                            st.slots[2].initial_state(),
                        ],
                        [st.slots[0].left, st.slots[1].left, st.slots[2].left],
                        [
                            st.slots[0].carried_prefix.clone(),
                            st.slots[1].carried_prefix.clone(),
                            st.slots[2].carried_prefix.clone(),
                        ],
                    )
                };

            let mut restarts = 0usize;
            let mut probe_window = 0usize;
            let mut last_advance = 0usize;
            loop {
                let scan_end = if restarts < 2 && probe_window == 0 {
                    len
                } else {
                    let next_raw_end = st
                        .raw_commits
                        .iter()
                        .find(|rc| rc.end > seg_start)
                        .map(|rc| rc.end);
                    if probe_window > 0 {
                        next_raw_end
                            .map_or(seg_start.saturating_add(probe_window), |e| {
                                e.max(seg_start.saturating_add(probe_window))
                            })
                            .min(len)
                    } else if let Some(next_end) = next_raw_end {
                        next_end.min(len)
                    } else {
                        let adaptive = last_advance.saturating_mul(2).clamp(64, 512);
                        seg_start.saturating_add(adaptive).min(len)
                    }
                };
                let is_full_suffix = scan_end == len;

                let scan = scan_segment(
                    ps,
                    &st.buf,
                    seg_start,
                    scan_end,
                    st.left,
                    seg_states,
                    seg_lefts,
                    &seg_prefixes,
                    flush && is_full_suffix,
                    &mut st.slots,
                );

                // Collect all commits for this segment: raw commits ending past
                // `seg_start` (within `scan_end`), active slot commits, and any
                // cap commits when scanning to `len`.
                st.all_commits.clear();
                for &rc in &st.raw_commits {
                    if rc.end <= seg_start {
                        continue;
                    }
                    if !is_full_suffix && rc.end > scan_end {
                        break;
                    }
                    st.all_commits.push(rc);
                }
                for (idx, slot) in st.slots.iter().enumerate() {
                    if !slot.live {
                        continue;
                    }
                    for &c in &slot.commits {
                        st.all_commits.push(Commit {
                            source_mode: idx as u8,
                            ..c
                        });
                    }
                }
                if is_full_suffix {
                    for hold in scan.slot_holds.into_iter().flatten() {
                        if len.saturating_sub(hold.mask_hold) > max_escape_raw_hold
                            && hold.text_partial >= MIN_PATTERN_BYTES
                            && hold.partial_raw_end > hold.mask_hold
                        {
                            st.all_commits.push(Commit {
                                start: hold.mask_hold,
                                end: hold.partial_raw_end,
                                win_end: hold.partial_raw_end,
                                key: GENERIC_MASK_KEY,
                                is_direct: false,
                                source_mode: 3,
                            });
                        }
                    }
                }

                let prev_emitted_floor = st
                    .regions
                    .last()
                    .map_or(st.emitted.max(seg_start), |r| r.commit.end.max(st.emitted));
                let decision = find_first_diverging_region(
                    ps,
                    &st.buf,
                    prev_emitted_floor,
                    seg_start,
                    seg_states,
                    seg_lefts,
                    &st.slots,
                    scan.synced_1_with_0,
                    scan.synced_2_with_1,
                    &mut st.all_commits,
                );

                match decision {
                    SegmentDecision::AllNonDiverging(seg_regions) => {
                        if !is_full_suffix {
                            probe_window = if probe_window == 0 {
                                (scan_end - seg_start).saturating_mul(2).max(512)
                            } else {
                                probe_window.saturating_mul(2)
                            };
                            continue;
                        }
                        st.regions.extend(seg_regions);
                        final_seg_start = seg_start;
                        final_seg_states = seg_states;
                        final_seg_lefts = seg_lefts;
                        final_synced_1_with_0 = scan.synced_1_with_0;
                        final_synced_2_with_1 = scan.synced_2_with_1;
                        any_slot_in_escape_header_at_end = scan.any_slot_in_escape_header_at_end;
                        any_slot_in_string_control_at_end = scan.any_slot_in_string_control_at_end;
                        min_trailing_header_start = scan.min_trailing_header_start;
                        final_slot_holds = scan.slot_holds;
                        apply_final_slot_holds(
                            &scan.slot_holds,
                            scan.synced_1_with_0,
                            scan.synced_2_with_1,
                            len,
                            max_escape_raw_hold,
                            &mut emit_hold,
                            &mut mask_hold,
                            &mut mask_hold_4plus,
                            &mut max_text_partial,
                            &mut max_slot_partial_raw_end,
                            &mut carry_from_text,
                        );
                        break;
                    }
                    SegmentDecision::Diverged {
                        before,
                        region,
                        diverged_mask,
                    } => {
                        // When probing a bounded prefix (`!is_full_suffix`), only
                        // accept early if no partial straddles `region`. Otherwise
                        // widen the probe window and re-scan.
                        let seg_max_partial = scan
                            .slot_holds
                            .iter()
                            .flatten()
                            .filter(|h| scan_end.saturating_sub(h.mask_hold) <= max_escape_raw_hold)
                            .map(|h| h.text_partial)
                            .max()
                            .unwrap_or(0);
                        let will_min_hold_override = !flush
                            && is_full_suffix
                            && st.min_hold > 0
                            && raw_text_partial < st.min_hold
                            && seg_max_partial < st.min_hold;

                        let causal_partial_holds_region = if (flush && is_full_suffix)
                            || will_min_hold_override
                        {
                            false
                        } else {
                            let raw_holds = raw_outcome.emit_hold < region.commit.end;
                            let trailing_esc_holds = region.commit.end == scan_end
                                && scan_end > 0
                                && matches!(st.buf[scan_end - 1], 0x1b | 0xc2);
                            let slot_holds_region = (0..3).any(|m| {
                                let src = effective_slot_idx(
                                    m,
                                    scan.synced_1_with_0,
                                    scan.synced_2_with_1,
                                );
                                let Some(hold) = scan.slot_holds[src] else {
                                    return false;
                                };
                                if scan_end.saturating_sub(hold.mask_hold) > max_escape_raw_hold {
                                    return false;
                                }
                                if hold.emit_hold < region.commit.start
                                    || (!diverged_mask[m] && hold.emit_hold < region.commit.end)
                                {
                                    return true;
                                }
                                // When `region` ended inside an escape header
                                // (such as `ESC` or a C0 byte inside CSI/ESC)
                                // and this reading still has an active partial
                                // starting before `region.commit.end`, hold
                                // `region` so a longer match continuing past
                                // the escape header is not truncated.
                                if hold.emit_hold < region.commit.end
                                    && region.raw_end_states[m].is_in_escape_header()
                                {
                                    return true;
                                }
                                // If this reading still has a deferred match or
                                // partial reaching into contiguous text bytes
                                // immediately at `region.commit.end` (with no
                                // stripped escape byte in between), hold `region`
                                // until that contiguous run resolves so chunking
                                // matches one-shot.
                                if hold.emit_hold < region.commit.end
                                    && hold.partial_raw_end > region.commit.end
                                {
                                    let slot = &st.slots[src];
                                    if slot.live {
                                        let rel_end = region.commit.end.saturating_sub(seg_start);
                                        let t_idx = slot.view.prefix_len()
                                            + slot.view.raw_text_before_cut(rel_end);
                                        if t_idx < slot.view.text.len()
                                            && seg_start + slot.view.raw_of_text(t_idx)
                                                == region.commit.end
                                        {
                                            return true;
                                        }
                                    }
                                }
                                false
                            });
                            raw_holds || trailing_esc_holds || slot_holds_region
                        };

                        if causal_partial_holds_region {
                            if !is_full_suffix {
                                probe_window = if probe_window == 0 {
                                    (scan_end - seg_start).saturating_mul(2).max(128)
                                } else {
                                    probe_window.saturating_mul(2)
                                };
                                continue;
                            }
                            st.regions.extend(before);
                            st.regions.push(region);
                            final_seg_start = seg_start;
                            final_seg_states = seg_states;
                            final_seg_lefts = seg_lefts;
                            final_synced_1_with_0 = scan.synced_1_with_0;
                            final_synced_2_with_1 = scan.synced_2_with_1;
                            any_slot_in_escape_header_at_end =
                                scan.any_slot_in_escape_header_at_end;
                            any_slot_in_string_control_at_end =
                                scan.any_slot_in_string_control_at_end;
                            min_trailing_header_start = scan.min_trailing_header_start;
                            final_slot_holds = scan.slot_holds;
                            apply_final_slot_holds(
                                &scan.slot_holds,
                                scan.synced_1_with_0,
                                scan.synced_2_with_1,
                                len,
                                max_escape_raw_hold,
                                &mut emit_hold,
                                &mut mask_hold,
                                &mut mask_hold_4plus,
                                &mut max_text_partial,
                                &mut max_slot_partial_raw_end,
                                &mut carry_from_text,
                            );
                            break;
                        }

                        // Accept all causal regions up through `region` and advance
                        // the causal frontier to `region.commit.end`.
                        st.regions.extend(before);
                        st.regions.push(region);

                        let next_start = region.commit.end;
                        let mut next_lefts = [LeftTail::default(); 3];
                        let mut next_prefixes: [Vec<u8>; 3] = Default::default();
                        for m in 0..3 {
                            if region.out_end_states[m].is_mode_ground()
                                && !region.raw_end_states[m].is_mode_ground()
                            {
                                next_lefts[m].update_from_slice(b"]");
                            } else if region.out_end_states[m].is_mode_ground() {
                                let (left_at_end, _) = seg_reading_left_at(
                                    &st.buf,
                                    seg_start,
                                    seg_lefts,
                                    &st.slots,
                                    scan.synced_1_with_0,
                                    scan.synced_2_with_1,
                                    m,
                                    next_start,
                                );
                                next_lefts[m] = left_at_end;
                            } else {
                                let (left_at_start, saw_raw_text) = seg_reading_left_at(
                                    &st.buf,
                                    seg_start,
                                    seg_lefts,
                                    &st.slots,
                                    scan.synced_1_with_0,
                                    scan.synced_2_with_1,
                                    m,
                                    region.commit.start.max(seg_start),
                                );
                                next_lefts[m] = left_at_start;
                                if !saw_raw_text {
                                    next_prefixes[m] = std::mem::take(&mut seg_prefixes[m]);
                                }
                            }
                        }

                        last_advance = next_start.saturating_sub(seg_start);
                        seg_start = next_start;
                        seg_states = region.out_end_states;
                        seg_lefts = next_lefts;
                        for pfx in &mut seg_prefixes {
                            pfx.zeroize();
                        }
                        seg_prefixes = next_prefixes;
                        restarts += 1;
                        probe_window = 0;

                        if seg_start >= len {
                            // Segment reached end of buffer cleanly.
                            for slot in &mut st.slots {
                                slot.live = false;
                            }
                            final_seg_start = seg_start;
                            final_seg_states = seg_states;
                            final_seg_lefts = seg_lefts;
                            final_synced_1_with_0 = seg_states[1].same_mode_as(&seg_states[0])
                                && seg_lefts[1] == seg_lefts[0]
                                && seg_prefixes[1] == seg_prefixes[0];
                            final_synced_2_with_1 = seg_states[2].same_mode_as(&seg_states[1])
                                && seg_lefts[2] == seg_lefts[1]
                                && seg_prefixes[2] == seg_prefixes[1];
                            any_slot_in_escape_header_at_end = seg_states
                                .iter()
                                .any(|s| s.is_in_escape_header() || s.has_pending_c2());
                            any_slot_in_string_control_at_end =
                                seg_states.iter().any(|s| s.is_in_string_control());
                            min_trailing_header_start = len;
                            final_slot_holds = [None; 3];
                            break;
                        }
                    }
                }
            }
            for pfx in &mut seg_prefixes {
                pfx.zeroize();
            }
        }

        // Preserve the true partial-match start for `trim_anchor` before
        // `min_hold` overrides `emit_hold`, so short keystrokes and public URL
        // schemes are echoed immediately without discarding match context.
        let mut context_hold = emit_hold;
        if !flush && st.min_hold > 0 && max_text_partial < st.min_hold {
            emit_hold = len;
            mask_hold = len;
            mask_hold_4plus = len;
        }
        // Never split right after a trailing `ESC` or `0xc2` byte: holding that
        // single byte until the next byte arrives keeps `ESC`/`0xc2`-prefixed
        // matches and escape boundaries identical across chunkings.
        if !flush && matches!(st.buf.last(), Some(0x1b | 0xc2)) {
            emit_hold = emit_hold.min(len - 1);
        }
        if !flush
            && emit_hold < len
            && emit_hold > final_seg_start
            && matches!(st.buf[emit_hold - 1], 0x1b | 0xc2)
        {
            emit_hold -= 1;
            context_hold = context_hold.min(emit_hold);
        }

        let release = if eof {
            if max_text_partial >= MIN_PATTERN_BYTES {
                Some(Release::Masked)
            } else {
                Some(Release::Raw)
            }
        } else {
            release
        };
        let mut emit_boundary = emit_hold;
        let mut mask_boundary = if flush && mask_hold_4plus < len {
            mask_hold_4plus
        } else {
            mask_hold
        };
        if !flush {
            let max_region_hold = if any_escape_activity {
                max_escape_raw_hold
            } else {
                ps.max_len
            };
            let mut keep = st.regions.len();
            for (i, planned) in st.regions.iter().enumerate() {
                let region = planned.commit;
                if region.end <= emit_hold {
                    continue;
                }
                if region.start > emit_hold {
                    keep = i;
                    break;
                }
                if emit_hold - region.start <= max_region_hold {
                    emit_boundary = region.start;
                    mask_boundary = mask_boundary.min(region.start);
                    keep = i;
                    break;
                }
                emit_boundary = emit_boundary.max(region.end);
                mask_boundary = mask_boundary.max(region.end);
            }
            st.regions.truncate(keep);
        } else {
            for planned in &st.regions {
                let region = planned.commit;
                if region.start <= mask_boundary && region.end > mask_boundary {
                    if !raw_has_partial && max_slot_partial_raw_end <= region.end {
                        mask_boundary = len;
                    } else {
                        mask_boundary = region.end;
                    }
                }
                if region.start <= emit_boundary && region.end > emit_boundary {
                    emit_boundary = region.end;
                }
            }
        }

        let trim_anchor = context_hold.min(emit_hold).min(emit_boundary);
        let emit_boundary = emit_boundary.max(st.emitted).min(len);
        let mask_boundary = mask_boundary.max(emit_boundary).min(len);

        // On non-EOF masked release, avoid slicing an incomplete UTF-8
        // character or trailing escape header, and keep an open string-control
        // payload unmasked past the partial's visible text so idle release
        // makes progress without losing pre-escape partial context.
        let mut end = if flush { len } else { emit_boundary };
        let mut tail_mask_limit = end;
        if release == Some(Release::Masked) {
            if !eof {
                let utf8_safe = utf8_complete_prefix_len(&st.buf).max(st.emitted);
                end = end.min(utf8_safe);
                tail_mask_limit = end;
            }
            if !eof
                && any_slot_in_escape_header_at_end
                && len.saturating_sub(min_trailing_header_start) <= MAX_ESCAPE_HOLD_BYTES
            {
                let header_cut = if max_slot_partial_raw_end > 0 {
                    max_slot_partial_raw_end.min(min_trailing_header_start)
                } else {
                    min_trailing_header_start
                }
                .max(st.emitted)
                .min(end);
                let raw_started_before_header =
                    raw_has_partial && raw_outcome.mask_hold < min_trailing_header_start;
                if !raw_started_before_header {
                    end = header_cut;
                    tail_mask_limit = end;
                }
            } else if any_slot_in_string_control_at_end
                && !any_slot_in_escape_header_at_end
                && max_slot_partial_raw_end > 0
                && max_slot_partial_raw_end < end
                && raw_text_partial < MIN_PATTERN_BYTES
            {
                tail_mask_limit = max_slot_partial_raw_end.max(st.emitted).min(end);
            } else if eof
                && !raw_has_partial
                && mask_boundary < len
                && max_slot_partial_raw_end >= mask_boundary
                && max_slot_partial_raw_end < len
            {
                tail_mask_limit = max_slot_partial_raw_end;
            }
        }

        let continuing_masked_tail =
            st.tail_masked_active && st.emitted > 0 && mask_hold < st.emitted;
        if !continuing_masked_tail {
            st.tail_masked_active = false;
        }

        let mut pos = st.emitted;
        let mut tail_masked = false;
        let mut latest_div_anchor = st.emitted_div_anchor.take();
        // When no bytes in `st.buf` have been masked yet and the causal scan
        // stayed in segment 0, every emitted plain byte matches the segment's
        // `EscapeView`, avoiding redundant 3-reading byte stepping on ANSI/UTF-8
        // passthrough streams.
        let mut out_synced_with_slots = st.masked_upto == 0 && final_seg_start == 0;

        let out_start_len = out.len();
        for region_idx in 0..st.regions.len() {
            let planned = st.regions[region_idx];
            let region = planned.commit;
            if region.end <= st.emitted {
                continue;
            }
            if region.start >= end {
                break;
            }
            if region.start > pos {
                emit_plain(
                    &st.buf,
                    ps.max_len,
                    final_seg_start,
                    final_seg_states,
                    final_seg_lefts,
                    &st.slots,
                    &final_slot_holds,
                    final_synced_1_with_0,
                    final_synced_2_with_1,
                    st.emitted,
                    pos,
                    region.start,
                    mask_boundary,
                    tail_mask_limit,
                    release,
                    continuing_masked_tail,
                    &mut tail_masked,
                    &mut st.masked_upto,
                    &mut st.tail_masked_active,
                    &mut latest_div_anchor,
                    &mut st.out_states,
                    &mut out_synced_with_slots,
                    any_escape_activity,
                    out,
                );
            }
            let from = region.start.max(st.emitted);
            if out_synced_with_slots && any_escape_activity {
                sync_out_states_from_seg(
                    &mut st.out_states,
                    &st.buf,
                    final_seg_start,
                    final_seg_states,
                    &st.slots,
                    final_synced_1_with_0,
                    final_synced_2_with_1,
                    from,
                );
            }
            out_synced_with_slots = false;
            let already_covered = (region.start < st.emitted && st.masked_upto >= st.emitted)
                || (region.start < st.masked_upto
                    && st.masked_upto <= st.emitted
                    && is_only_validated_sgr(&st.buf[st.masked_upto..st.emitted]));
            let covered_by_tail =
                tail_masked && region.start >= mask_boundary && region.end <= tail_mask_limit;
            let out_before = out.len();
            let needs_reset = any_escape_activity
                && needs_ground_reset_from_states(&st.out_states, &planned.raw_end_states);
            if !already_covered && !covered_by_tail {
                if needs_reset {
                    out.extend_from_slice(b"\x1b\\");
                }
                if region.key == GENERIC_MASK_KEY {
                    out.extend_from_slice(GENERIC_HIDDEN_MASK.as_bytes());
                } else {
                    out.extend_from_slice(&ps.masks[region.key as usize]);
                }
            } else if needs_reset {
                out.extend_from_slice(b"\x1b\\");
            }
            step_out_states(&mut st.out_states, &out[out_before..], any_escape_activity);

            // Re-emit strictly validated 7-bit CSI SGR sequences inside the
            // masked range so terminal colours survive without ever exposing
            // string control payloads in any reading.
            let sgr_before = out.len();
            reemit_validated_sgr(&st.buf, st.out_states[0], from, region.end, out);
            step_out_states(&mut st.out_states, &out[sgr_before..], any_escape_activity);

            let actual_diverged = planned.diverged
                || (0..3).any(|m| !st.out_states[m].same_mode_as(&planned.raw_end_states[m]));
            if any_escape_activity && actual_diverged {
                let mut anchor_lefts = [LeftTail::default(); 3];
                for (m, left) in anchor_lefts.iter_mut().enumerate() {
                    if st.out_states[m].is_mode_ground()
                        && !planned.raw_end_states[m].is_mode_ground()
                    {
                        left.update_from_slice(b"]");
                    } else if region.end >= final_seg_start {
                        let at = if st.out_states[m].is_mode_ground() {
                            region.end
                        } else {
                            region.start.max(final_seg_start)
                        };
                        let (l, _) = seg_reading_left_at(
                            &st.buf,
                            final_seg_start,
                            final_seg_lefts,
                            &st.slots,
                            final_synced_1_with_0,
                            final_synced_2_with_1,
                            m,
                            at,
                        );
                        *left = l;
                    } else {
                        left.update_from_slice(b"]");
                    }
                }
                latest_div_anchor = Some(EmittedDivAnchor {
                    pos: region.end,
                    states: st.out_states,
                    lefts: anchor_lefts,
                    prefixes: Default::default(),
                });
            }

            st.masked_upto = st.masked_upto.max(region.end);
            st.tail_masked_active = false;
            pos = region.end;
        }

        if pos < end {
            emit_plain(
                &st.buf,
                ps.max_len,
                final_seg_start,
                final_seg_states,
                final_seg_lefts,
                &st.slots,
                &final_slot_holds,
                final_synced_1_with_0,
                final_synced_2_with_1,
                st.emitted,
                pos,
                end,
                mask_boundary,
                tail_mask_limit,
                release,
                continuing_masked_tail,
                &mut tail_masked,
                &mut st.masked_upto,
                &mut st.tail_masked_active,
                &mut latest_div_anchor,
                &mut st.out_states,
                &mut out_synced_with_slots,
                any_escape_activity,
                out,
            );
            pos = end;
        }
        if out_synced_with_slots && any_escape_activity {
            sync_out_states_from_seg(
                &mut st.out_states,
                &st.buf,
                final_seg_start,
                final_seg_states,
                &st.slots,
                final_synced_1_with_0,
                final_synced_2_with_1,
                pos,
            );
        }

        if !any_escape_activity && out.len() > out_start_len {
            let written = &out[out_start_len..];
            if written.last().is_some_and(|&b| b >= 0x80) {
                for state in &mut st.out_states {
                    *state = step_plain_utf8_tail(*state, written);
                }
            }
        }

        st.emitted = st.emitted.max(pos).max(emit_boundary.min(end));
        st.partial_text_len = max_text_partial;
        st.emitted_div_anchor = latest_div_anchor;

        let anchor = trim_anchor.min(len);
        let mut cut = anchor.saturating_sub(CONTEXT_KEEP_BYTES).min(st.emitted);
        while cut > 0
            && (0x80..=0xbf).contains(&st.buf[cut])
            && anchor - cut < CONTEXT_KEEP_BYTES + 3
        {
            cut -= 1;
        }
        // Only advance `cut` past an already-masked escape region when doing so
        // stays within `anchor`, so overlapping plain matches never lose tail
        // context bytes.
        if any_escape_activity {
            for planned in &st.regions {
                let region = planned.commit;
                if region.start < cut
                    && cut < region.end
                    && region.end <= anchor
                    && region.end <= st.emitted
                {
                    cut = region.end;
                }
            }
        }
        if cut > 0 {
            trim_buffer(
                st,
                ps.max_len,
                cut,
                any_escape_activity,
                final_seg_start,
                final_seg_states,
                final_seg_lefts,
                final_synced_1_with_0,
                final_synced_2_with_1,
                &carry_from_text,
            );
        }
        if st.raw_commits.capacity() > MAX_RETAINED_SCRATCH_CAP {
            st.raw_commits.clear();
            st.raw_commits.shrink_to(TARGET_RETAINED_SCRATCH_CAP);
        }
        if st.all_commits.capacity() > MAX_RETAINED_SCRATCH_CAP {
            st.all_commits.clear();
            st.all_commits.shrink_to(TARGET_RETAINED_SCRATCH_CAP);
        }
        if st.regions.capacity() > MAX_RETAINED_SCRATCH_CAP {
            st.regions.clear();
            st.regions.shrink_to(TARGET_RETAINED_SCRATCH_CAP);
        }
        for slot in &mut st.slots {
            slot.shrink_scratch_if_oversized();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_segment(
    ps: &PatternSet,
    buf: &[u8],
    seg_start: usize,
    scan_end: usize,
    raw_left: LeftTail,
    seg_states: [EscapeState; 3],
    seg_lefts: [LeftTail; 3],
    seg_prefixes: &[Vec<u8>; 3],
    flush: bool,
    slots: &mut [EscapeSlot; 3],
) -> SegmentScan {
    let slice = &buf[seg_start..scan_end];
    let slice_len = slice.len();
    let esc_present = has_esc(slice);
    let needs_reading = [esc_present, has_utf8_c1(slice), has_raw_c1(slice)];

    let synced_1_with_0 = seg_states[1].same_mode_as(&seg_states[0])
        && seg_lefts[1] == seg_lefts[0]
        && seg_prefixes[1] == seg_prefixes[0]
        && !needs_reading[1];
    let synced_2_with_1 = seg_states[2].same_mode_as(&seg_states[1])
        && seg_lefts[2] == seg_lefts[1]
        && seg_prefixes[2] == seg_prefixes[1]
        && !needs_reading[2];

    let mut any_slot_in_escape_header_at_end = false;
    let mut any_slot_in_string_control_at_end = false;
    let mut min_trailing_header_start = scan_end;
    let mut slot_holds: [Option<SlotHold>; 3] = [None; 3];

    for (idx, slot) in slots.iter_mut().enumerate() {
        slot.live = false;
        slot.commits.clear();
        if (idx == 1 && synced_1_with_0) || (idx == 2 && synced_2_with_1) {
            continue;
        }
        let initial = seg_states[idx];
        let mode_differs = match idx {
            0 => false,
            1 => {
                !seg_states[1].same_mode_as(&seg_states[0])
                    || seg_lefts[1] != seg_lefts[0]
                    || seg_prefixes[1] != seg_prefixes[0]
            }
            _ => {
                !seg_states[2].same_mode_as(&seg_states[1])
                    || seg_lefts[2] != seg_lefts[1]
                    || seg_prefixes[2] != seg_prefixes[1]
            }
        };
        let left_differs_from_raw = seg_start == 0 && seg_lefts[idx] != raw_left;
        let prefix_len = seg_prefixes[idx].len();
        let should_run = match idx {
            0 => {
                needs_reading[0]
                    || !initial.is_ground()
                    || prefix_len > 0
                    || seg_start > 0
                    || left_differs_from_raw
            }
            1 => {
                needs_reading[1]
                    || !initial.is_ground()
                    || prefix_len > 0
                    || (mode_differs && (esc_present || seg_start > 0 || left_differs_from_raw))
            }
            _ => {
                needs_reading[2]
                    || !initial.is_ground()
                    || prefix_len > 0
                    || (mode_differs
                        && (esc_present
                            || needs_reading[1]
                            || seg_start > 0
                            || left_differs_from_raw))
            }
        };
        if !should_run {
            continue;
        }
        slot.view
            .build_with_prefix(slice, initial, &seg_prefixes[idx]);
        if slot.view.segs.is_empty()
            && !mode_differs
            && !left_differs_from_raw
            && prefix_len == 0
            && seg_start == 0
        {
            continue;
        }
        slot.live = true;
        let end_state = slot.view.state_at(slice, initial, slice_len);
        if end_state.is_in_escape_header() || end_state.has_pending_c2() {
            any_slot_in_escape_header_at_end = true;
            if let Some(open_start) = slot.view.last_open_seg_start() {
                min_trailing_header_start = min_trailing_header_start.min(seg_start + open_start);
            }
        } else if end_state.is_in_string_control() {
            any_slot_in_string_control_at_end = true;
        }
        let text_outcome = ps.collect_commits(
            &slot.view.text,
            seg_lefts[idx],
            flush,
            true,
            Some(&slot.view),
            &mut slot.commits,
        );
        let text_len = slot.view.text.len();

        let only_carried_prefix = text_len == prefix_len && prefix_len > 0;
        let (slot_emit_hold, slot_mask_hold, raw_slot_text_partial) = if only_carried_prefix {
            (scan_end, scan_end, 0)
        } else {
            let emit_h = if text_outcome.emit_hold >= text_len {
                scan_end
            } else {
                seg_start
                    + slot
                        .view
                        .raw_of_text(text_outcome.emit_hold.max(prefix_len))
            };
            let mask_h = if text_outcome.mask_hold >= text_len {
                scan_end
            } else {
                seg_start
                    + slot
                        .view
                        .raw_of_text(text_outcome.mask_hold.max(prefix_len))
            };
            (
                emit_h,
                mask_h,
                text_len.saturating_sub(text_outcome.mask_hold),
            )
        };
        let slot_text_partial = if raw_slot_text_partial > 0
            && ps.is_public_scheme_only(&slot.view.text[text_outcome.mask_hold..])
        {
            0
        } else {
            raw_slot_text_partial
        };
        let slot_partial_raw_end = if raw_slot_text_partial > 0 && text_len > prefix_len {
            seg_start + slot.view.raw_of_text(text_len - 1) + 1
        } else {
            0
        };

        slot_holds[idx] = Some(SlotHold {
            emit_hold: slot_emit_hold,
            mask_hold: slot_mask_hold,
            raw_text_partial: raw_slot_text_partial,
            text_partial: slot_text_partial,
            partial_raw_end: slot_partial_raw_end,
            text_mask_hold: text_outcome.mask_hold,
            end_state,
        });

        let mut write_c = 0usize;
        for read_c in 0..slot.commits.len() {
            let mut commit = slot.commits[read_c];
            if commit.end <= prefix_len {
                continue;
            }
            commit.start = seg_start + slot.view.raw_of_text(commit.start.max(prefix_len));
            commit.end = seg_start + slot.view.raw_of_text(commit.end - 1) + 1;
            commit.win_end = commit.end;
            slot.commits[write_c] = commit;
            write_c += 1;
        }
        slot.commits.truncate(write_c);
    }

    SegmentScan {
        synced_1_with_0,
        synced_2_with_1,
        any_slot_in_escape_header_at_end,
        any_slot_in_string_control_at_end,
        min_trailing_header_start,
        slot_holds,
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_final_slot_holds(
    slot_holds: &[Option<SlotHold>; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    len: usize,
    max_escape_raw_hold: usize,
    emit_hold: &mut usize,
    mask_hold: &mut usize,
    mask_hold_4plus: &mut usize,
    max_text_partial: &mut usize,
    max_slot_partial_raw_end: &mut usize,
    carry_from_text: &mut [Option<usize>; 3],
) {
    for (idx, carry_slot) in carry_from_text.iter_mut().enumerate() {
        let src = effective_slot_idx(idx, synced_1_with_0, synced_2_with_1);
        let Some(hold) = slot_holds[src] else {
            continue;
        };
        if len.saturating_sub(hold.mask_hold) <= max_escape_raw_hold {
            if src == idx {
                *mask_hold = (*mask_hold).min(hold.mask_hold);
                if hold.text_partial >= MIN_PATTERN_BYTES {
                    *mask_hold_4plus = (*mask_hold_4plus).min(hold.mask_hold);
                }
                *emit_hold = (*emit_hold).min(hold.emit_hold);
                *max_text_partial = (*max_text_partial).max(hold.text_partial);
                if hold.raw_text_partial > 0 {
                    *max_slot_partial_raw_end =
                        (*max_slot_partial_raw_end).max(hold.partial_raw_end);
                }
            }
        } else if hold.raw_text_partial > 0 && !hold.end_state.is_mode_ground() {
            *carry_slot = Some(hold.text_mask_hold);
        }
    }
}

#[inline]
fn effective_slot_idx(idx: usize, synced_1_with_0: bool, synced_2_with_1: bool) -> usize {
    match idx {
        0 => 0,
        1 => usize::from(!synced_1_with_0),
        _ => {
            if synced_2_with_1 {
                usize::from(!synced_1_with_0)
            } else {
                2
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn seg_reading_state_at(
    buf: &[u8],
    seg_start: usize,
    seg_states: [EscapeState; 3],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    idx: usize,
    abs_pos: usize,
) -> EscapeState {
    let rel = abs_pos.saturating_sub(seg_start);
    let src = effective_slot_idx(idx, synced_1_with_0, synced_2_with_1);
    let slot = &slots[src];
    let target = &slots[idx];
    let slice = &buf[seg_start..];
    if idx >= 1 && synced_1_with_0 && rel > 0 && slice[rel - 1] == 0xc2 {
        let prev = if slot.live {
            slot.view.state_at(slice, seg_states[src], rel - 1)
        } else {
            seg_states[src]
        };
        let mut st = prev.with_flags(target.utf8_c1, target.raw_c1);
        let mut resolved = false;
        st.step(0xc2, &mut resolved);
        return st;
    }
    if slot.live {
        slot.view
            .state_at(slice, seg_states[src], rel)
            .with_flags(target.utf8_c1, target.raw_c1)
    } else if rel > 0 && slice[rel - 1] >= 0x80 {
        step_plain_utf8_tail(seg_states[idx], &slice[..rel])
    } else {
        seg_states[idx]
    }
}

#[allow(clippy::too_many_arguments)]
fn seg_reading_left_at(
    buf: &[u8],
    seg_start: usize,
    seg_lefts: [LeftTail; 3],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    idx: usize,
    abs_pos: usize,
) -> (LeftTail, bool) {
    let rel = abs_pos.saturating_sub(seg_start);
    let src = effective_slot_idx(idx, synced_1_with_0, synced_2_with_1);
    let slot = &slots[src];
    let mut left = seg_lefts[idx];
    if rel == 0 {
        return (left, false);
    }
    if slot.live {
        let raw_text_before = slot.view.raw_text_before_cut(rel);
        let pfx = slot.view.prefix_len();
        left.update_from_slice(&slot.view.text[pfx..pfx + raw_text_before]);
        (left, raw_text_before > 0)
    } else {
        left.update_from_slice(&buf[seg_start..seg_start + rel]);
        (left, true)
    }
}

#[inline]
fn needs_ground_reset_from_states(
    out_states: &[EscapeState; 3],
    raw_end_states: &[EscapeState; 3],
) -> bool {
    (0..3).any(|idx| {
        out_states[idx].is_in_escape_header()
            || (out_states[idx].string_control_kind().is_some()
                && out_states[idx].string_control_kind()
                    != raw_end_states[idx].string_control_kind())
    })
}

fn has_validated_sgr(buf: &[u8], from: usize, to: usize) -> bool {
    if from >= to {
        return false;
    }
    let slice = &buf[from..to];
    if !has_esc(slice) {
        return false;
    }
    let mut state = EscapeState::reading(false, false);
    let mut resolved = false;
    let mut seq_start: Option<usize> = None;
    for (i, &byte) in slice.iter().enumerate() {
        let was_ground = state.is_mode_ground();
        let class = state.step(byte, &mut resolved);
        match class {
            ByteClass::Seq => {
                if was_ground && seq_start.is_none() {
                    seq_start = Some(i);
                }
                if state.is_mode_ground()
                    && let Some(start) = seq_start.take()
                    && is_validated_csi_sgr(&slice[start..=i])
                {
                    return true;
                }
            }
            ByteClass::Text | ByteClass::PendingC2 => {
                if state.is_mode_ground() {
                    seq_start = None;
                }
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn compute_region_transition(
    buf: &[u8],
    seg_start: usize,
    seg_states: [EscapeState; 3],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    r_start: usize,
    r_end: usize,
) -> ([EscapeState; 3], [EscapeState; 3], [bool; 3]) {
    let mut in_states = [EscapeState::reading(false, false); 3];
    let mut raw_end_states = [EscapeState::reading(false, false); 3];
    for idx in 0..3 {
        in_states[idx] = seg_reading_state_at(
            buf,
            seg_start,
            seg_states,
            slots,
            synced_1_with_0,
            synced_2_with_1,
            idx,
            r_start.max(seg_start),
        );
        raw_end_states[idx] = seg_reading_state_at(
            buf,
            seg_start,
            seg_states,
            slots,
            synced_1_with_0,
            synced_2_with_1,
            idx,
            r_end,
        );
    }
    let needs_reset = needs_ground_reset_from_states(&in_states, &raw_end_states);
    let mut out_end_states = in_states;
    if needs_reset {
        step_out_states(&mut out_end_states, b"\x1b\\", true);
    }
    step_out_states(&mut out_end_states, b"[hidden]", true);
    if out_end_states[0].is_ground_after_ascii_mask()
        && !out_end_states.iter().all(|s| s.is_mode_ground())
        && has_validated_sgr(buf, r_start.max(seg_start), r_end)
    {
        step_out_states(&mut out_end_states, b"\x1b[0m", true);
    }
    let diverged_mask = [
        !out_end_states[0].same_mode_as(&raw_end_states[0]),
        !out_end_states[1].same_mode_as(&raw_end_states[1]),
        !out_end_states[2].same_mode_as(&raw_end_states[2]),
    ];
    (raw_end_states, out_end_states, diverged_mask)
}

#[allow(clippy::too_many_arguments)]
fn coalesce_commits_with_esc_absorb(
    buf: &[u8],
    prev_floor: usize,
    seg_start: usize,
    seg_states: [EscapeState; 3],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    commits: &mut [Commit],
) -> Vec<Commit> {
    commits.sort_unstable_by_key(commit_rank);
    let mut merged: Vec<Commit> = Vec::with_capacity(commits.len());
    for &commit in commits.iter() {
        match merged.last_mut() {
            Some(last) if commit.start < last.end => {
                last.end = last.end.max(commit.end);
            }
            _ => merged.push(commit),
        }
    }
    let mut absorbed = false;
    let mut prev_end = prev_floor.max(seg_start);
    for region in &mut merged {
        let r_start = region.start;
        let r_end = region.end;
        if r_start > prev_end && buf[r_start - 1] == 0x1b {
            let ground_before_esc = (0..3).all(|idx| {
                seg_reading_state_at(
                    buf,
                    seg_start,
                    seg_states,
                    slots,
                    synced_1_with_0,
                    synced_2_with_1,
                    idx,
                    r_start - 1,
                )
                .is_mode_ground()
            });
            if ground_before_esc {
                region.start -= 1;
                absorbed = true;
            }
        } else if r_start > prev_end && buf[r_start - 1] == 0xc2 && r_start < buf.len() {
            let c2_state = seg_reading_state_at(
                buf,
                seg_start,
                seg_states,
                slots,
                synced_1_with_0,
                synced_2_with_1,
                1,
                r_start,
            );
            if c2_state.resolves_pending_c2_to_c1(buf[r_start]) {
                region.start -= 1;
                absorbed = true;
            }
        }
        prev_end = prev_end.max(r_end);
    }
    if absorbed && merged.len() > 1 {
        let mut write = 0usize;
        for read in 1..merged.len() {
            if merged[read].start < merged[write].end {
                merged[write].end = merged[write].end.max(merged[read].end);
            } else {
                write += 1;
                merged[write] = merged[read];
            }
        }
        merged.truncate(write + 1);
    }
    merged
}

/// Simulates reading `mode_idx` truncated at `abs_pos` (`r.end`) and returns
/// `(emit_hold_raw, effective_r_start)`, where `effective_r_start` pulls
/// `r_start` left across any commit in `mode_idx` that already completed on
/// `buf[seg_start..abs_pos]` and overlaps `[r_start..abs_pos)`.
#[allow(clippy::too_many_arguments)]
fn reading_partial_start_at(
    ps: &PatternSet,
    seg_start: usize,
    seg_lefts: [LeftTail; 3],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    mode_idx: usize,
    r_start: usize,
    abs_pos: usize,
) -> (usize, usize) {
    let src = effective_slot_idx(mode_idx, synced_1_with_0, synced_2_with_1);
    let slot = &slots[src];
    if !slot.live {
        return (abs_pos, r_start);
    }
    let rel = abs_pos.saturating_sub(seg_start);
    let pfx = slot.view.prefix_len();
    let text_end = pfx + slot.view.raw_text_before_cut(rel);
    if text_end == 0 {
        return (abs_pos, r_start);
    }
    let slice = &slot.view.text[..text_end];
    let mut tmp = Vec::new();
    let outcome = ps.collect_commits(slice, seg_lefts[mode_idx], false, true, None, &mut tmp);
    let mut eff_start = r_start;
    for c in &tmp {
        if c.end <= pfx {
            continue;
        }
        let c_start = seg_start + slot.view.raw_of_text(c.start.max(pfx));
        let c_end = seg_start + slot.view.raw_of_text(c.end - 1) + 1;
        if c_start < abs_pos && c_end > r_start {
            eff_start = eff_start.min(c_start);
        }
    }
    let emit_hold_raw = if outcome.emit_hold >= text_end {
        abs_pos
    } else {
        seg_start + slot.view.raw_of_text(outcome.emit_hold.max(pfx))
    };
    (emit_hold_raw, eff_start)
}

#[allow(clippy::too_many_arguments)]
fn find_first_diverging_region(
    ps: &PatternSet,
    buf: &[u8],
    prev_floor: usize,
    seg_start: usize,
    seg_states: [EscapeState; 3],
    seg_lefts: [LeftTail; 3],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    seg_commits: &mut [Commit],
) -> SegmentDecision {
    if seg_commits.is_empty() {
        return SegmentDecision::AllNonDiverging(Vec::new());
    }

    let merged_all = coalesce_commits_with_esc_absorb(
        buf,
        prev_floor,
        seg_start,
        seg_states,
        slots,
        synced_1_with_0,
        synced_2_with_1,
        seg_commits,
    );

    let mut safe_before: Vec<PlannedRegion> = Vec::with_capacity(merged_all.len());
    let mut commit_cursor = 0usize;
    let mut ends: Vec<usize> = Vec::new();
    let mut subset: Vec<Commit> = Vec::new();
    let mut causal_ext: Vec<Commit> = Vec::new();

    for &mr in &merged_all {
        let comp_lo = commit_cursor;
        while commit_cursor < seg_commits.len() && seg_commits[commit_cursor].start < mr.end {
            commit_cursor += 1;
        }
        let comp_commits = &seg_commits[comp_lo..commit_cursor];
        let (mr_raw, mr_out, mr_div) = compute_region_transition(
            buf,
            seg_start,
            seg_states,
            slots,
            synced_1_with_0,
            synced_2_with_1,
            mr.start,
            mr.end,
        );
        let mr_diverged = mr_div.iter().any(|&b| b);
        let any_sub_suspect = mr_diverged
            || (comp_commits.len() > 1
                && comp_commits.iter().any(|c| {
                    let (c_raw, _, c_div) = compute_region_transition(
                        buf,
                        seg_start,
                        seg_states,
                        slots,
                        synced_1_with_0,
                        synced_2_with_1,
                        c.start,
                        c.end,
                    );
                    c_div.iter().any(|&b| b) || !c_raw.iter().all(|s| s.is_mode_ground())
                }));

        if !any_sub_suspect {
            safe_before.push(PlannedRegion {
                commit: mr,
                raw_end_states: mr_raw,
                out_end_states: mr_out,
                diverged: false,
            });
            continue;
        }

        // Causal discovery scoped strictly to this connected component so
        // earlier non-diverging regions stay O(1) and later components are
        // never touched once the first diverging region is found.
        let comp_prev_floor = safe_before.last().map_or(prev_floor, |r| r.commit.end);
        ends.clear();
        ends.extend(comp_commits.iter().map(|c| c.end));
        ends.sort_unstable();
        ends.dedup();

        let mut min_search_end = 0usize;
        let mut comp_idx = 0usize;
        while comp_idx < ends.len() {
            let cutoff_end = ends[comp_idx];
            comp_idx += 1;
            if cutoff_end <= min_search_end {
                continue;
            }
            subset.clear();
            subset.extend(comp_commits.iter().copied().filter(|c| c.end <= cutoff_end));
            let pre_regions = coalesce_commits_with_esc_absorb(
                buf,
                comp_prev_floor,
                seg_start,
                seg_states,
                slots,
                synced_1_with_0,
                synced_2_with_1,
                &mut subset,
            );

            let mut div_idx = None;
            for (i, r) in pre_regions.iter().enumerate() {
                if r.end <= min_search_end {
                    continue;
                }
                let (_, _, div) = compute_region_transition(
                    buf,
                    seg_start,
                    seg_states,
                    slots,
                    synced_1_with_0,
                    synced_2_with_1,
                    r.start,
                    r.end,
                );
                if div.iter().any(|&b| b) {
                    div_idx = Some(i);
                    break;
                }
            }
            let Some(first_idx) = div_idx else {
                min_search_end = cutoff_end;
                continue;
            };

            // Expand `R` to a causal fixed point by absorbing only overlapping
            // commits that do not rely on a reading that diverged at `R`.
            let mut active_commits: Vec<Commit> = comp_commits
                .iter()
                .copied()
                .filter(|c| c.end <= cutoff_end)
                .collect();
            let mut cur_regions = pre_regions;
            let mut cur_idx = first_idx;
            let healed = loop {
                let r = cur_regions[cur_idx];
                let (raw_end_states, out_end_states, diverged_mask) = compute_region_transition(
                    buf,
                    seg_start,
                    seg_states,
                    slots,
                    synced_1_with_0,
                    synced_2_with_1,
                    r.start,
                    r.end,
                );
                if !diverged_mask.iter().any(|&b| b) {
                    min_search_end = min_search_end.max(r.end);
                    break true;
                }

                let mut min_ext_end = usize::MAX;
                let mut truncated_left = false;
                causal_ext.clear();
                for &other in comp_commits.iter() {
                    if other.start >= r.end || other.end <= r.end {
                        continue;
                    }
                    let is_causal = if other.source_mode == 3
                        || (other.source_mode < 3 && !diverged_mask[other.source_mode as usize])
                    {
                        true
                    } else if other.start < r.start {
                        let (partial_at_r_end, eff_r_start) = reading_partial_start_at(
                            ps,
                            seg_start,
                            seg_lefts,
                            slots,
                            synced_1_with_0,
                            synced_2_with_1,
                            other.source_mode as usize,
                            r.start,
                            r.end,
                        );
                        if partial_at_r_end < eff_r_start {
                            true
                        } else {
                            // A merged commit from a diverged reading started before
                            // `r.start`, but its active partial at `r.end` no longer
                            // reaches before the effective region start: include its
                            // pre-`r.end` prefix without extending past `r.end`.
                            active_commits.push(Commit {
                                end: r.end,
                                win_end: r.end,
                                ..other
                            });
                            truncated_left = true;
                            false
                        }
                    } else if raw_end_states[other.source_mode as usize].is_in_escape_header() {
                        let (partial_at_r_end, _) = reading_partial_start_at(
                            ps,
                            seg_start,
                            seg_lefts,
                            slots,
                            synced_1_with_0,
                            synced_2_with_1,
                            other.source_mode as usize,
                            r.start,
                            r.end,
                        );
                        partial_at_r_end <= other.start
                    } else {
                        false
                    };
                    if is_causal {
                        min_ext_end = min_ext_end.min(other.end);
                        causal_ext.push(other);
                    }
                }
                let extended = min_ext_end != usize::MAX;
                if !extended && !truncated_left {
                    for &commit in &cur_regions[..cur_idx] {
                        let (re, oe, _) = compute_region_transition(
                            buf,
                            seg_start,
                            seg_states,
                            slots,
                            synced_1_with_0,
                            synced_2_with_1,
                            commit.start,
                            commit.end,
                        );
                        safe_before.push(PlannedRegion {
                            commit,
                            raw_end_states: re,
                            out_end_states: oe,
                            diverged: false,
                        });
                    }
                    return SegmentDecision::Diverged {
                        before: safe_before,
                        region: PlannedRegion {
                            commit: r,
                            raw_end_states,
                            out_end_states,
                            diverged: true,
                        },
                        diverged_mask,
                    };
                }

                // Advance only to the earliest causal extension endpoint
                // `min_ext_end` so intermediate divergence points are never
                // leaped over, reusing the exact causal set computed above.
                let target_end = if extended { min_ext_end } else { r.end };
                if extended {
                    for &other in &causal_ext {
                        if other.end <= target_end {
                            active_commits.push(other);
                        }
                    }
                }
                cur_regions = coalesce_commits_with_esc_absorb(
                    buf,
                    comp_prev_floor,
                    seg_start,
                    seg_states,
                    slots,
                    synced_1_with_0,
                    synced_2_with_1,
                    &mut active_commits,
                );
                cur_idx = cur_regions
                    .iter()
                    .position(|cr| cr.end >= target_end)
                    .unwrap_or(cur_regions.len() - 1);
            };
            if healed {
                continue;
            }
        }

        safe_before.push(PlannedRegion {
            commit: mr,
            raw_end_states: mr_raw,
            out_end_states: mr_out,
            diverged: false,
        });
    }

    SegmentDecision::AllNonDiverging(safe_before)
}

#[allow(clippy::too_many_arguments)]
fn trim_buffer(
    st: &mut MaskerState,
    max_pattern_len: usize,
    cut: usize,
    any_escape_activity: bool,
    final_seg_start: usize,
    final_seg_states: [EscapeState; 3],
    final_seg_lefts: [LeftTail; 3],
    final_synced_1_with_0: bool,
    final_synced_2_with_1: bool,
    carry_from_text: &[Option<usize>; 3],
) {
    if !any_escape_activity {
        let trailing_high = cut > st.masked_upto && st.buf[cut - 1] >= 0x80;
        let plain_slice = if trailing_high {
            &st.buf[st.masked_upto..cut]
        } else {
            &[]
        };
        for slot in &mut st.slots {
            slot.left.update_from_slice(&st.buf[..cut]);
            slot.carried_state = if trailing_high {
                let next = step_plain_utf8_tail(
                    EscapeState::reading(slot.utf8_c1, slot.raw_c1),
                    plain_slice,
                );
                (!next.is_ground()).then_some(next)
            } else {
                None
            };
            slot.clear_carried_prefix();
            slot.view.shrink_if_oversized();
        }
        st.emitted_div_anchor = None;
    } else if cut >= final_seg_start
        && st
            .emitted_div_anchor
            .as_ref()
            .is_none_or(|a| a.pos <= final_seg_start)
    {
        let mut next_states = [EscapeState::reading(false, false); 3];
        let mut next_lefts = [LeftTail::default(); 3];
        let mut saw_raw = [false; 3];
        let mut carried_data: [Option<(Vec<u8>, LeftTail)>; 3] = Default::default();
        for idx in 0..3 {
            next_states[idx] = seg_reading_state_at(
                &st.buf,
                final_seg_start,
                final_seg_states,
                &st.slots,
                final_synced_1_with_0,
                final_synced_2_with_1,
                idx,
                cut,
            );
            let (nl, sr) = seg_reading_left_at(
                &st.buf,
                final_seg_start,
                final_seg_lefts,
                &st.slots,
                final_synced_1_with_0,
                final_synced_2_with_1,
                idx,
                cut,
            );
            next_lefts[idx] = nl;
            saw_raw[idx] = sr;
            if let Some(text_from) = carry_from_text[idx] {
                let src = effective_slot_idx(idx, final_synced_1_with_0, final_synced_2_with_1);
                let slot = &st.slots[src];
                if slot.live {
                    let pfx = slot.view.prefix_len();
                    let text_before_cut = pfx
                        + slot
                            .view
                            .raw_text_before_cut(cut.saturating_sub(final_seg_start));
                    if text_from < text_before_cut {
                        let slice = &slot.view.text[text_from..text_before_cut];
                        let mut left_before = final_seg_lefts[idx];
                        if text_from > pfx {
                            left_before.update_from_slice(&slot.view.text[pfx..text_from]);
                        }
                        carried_data[idx] = Some((slice.to_vec(), left_before));
                    }
                }
            }
        }
        for (idx, slot) in st.slots.iter_mut().enumerate() {
            slot.carried_state = (!next_states[idx].is_ground()).then_some(next_states[idx]);
            if let Some((mut saved, left_before)) = carried_data[idx].take() {
                slot.left = left_before;
                slot.set_carried_prefix(&saved, max_pattern_len);
                saved.zeroize();
            } else {
                slot.left = next_lefts[idx];
                if saw_raw[idx] || final_seg_start > 0 {
                    slot.clear_carried_prefix();
                }
            }
            slot.view.shrink_if_oversized();
        }
        st.emitted_div_anchor = None;
    } else if let Some(anchor) = st.emitted_div_anchor.take() {
        if cut >= anchor.pos {
            let mut anchor_prefixes = anchor.prefixes;
            for (idx, slot) in st.slots.iter_mut().enumerate() {
                let mut next = anchor.states[idx];
                let mut left = anchor.lefts[idx];
                let mut resolved = false;
                let mut pending_c2 = next.has_pending_c2();
                let mut saw_text = false;
                for &byte in &st.buf[anchor.pos..cut] {
                    let had_c2 = pending_c2;
                    pending_c2 = false;
                    let class = next.step(byte, &mut resolved);
                    if had_c2 && !resolved {
                        left.update_from_slice(&[0xc2]);
                        saw_text = true;
                    }
                    match class {
                        ByteClass::Text => {
                            left.update_from_slice(&[byte]);
                            saw_text = true;
                        }
                        ByteClass::PendingC2 => {
                            pending_c2 = true;
                        }
                        ByteClass::Seq => {}
                    }
                }
                slot.carried_state = (!next.is_ground()).then_some(next);
                slot.left = left;
                if !saw_text && !anchor_prefixes[idx].is_empty() {
                    slot.set_carried_prefix(&anchor_prefixes[idx], max_pattern_len);
                } else {
                    slot.clear_carried_prefix();
                }
                anchor_prefixes[idx].zeroize();
                slot.view.shrink_if_oversized();
            }
            st.emitted_div_anchor = None;
        } else {
            st.emitted_div_anchor = Some(EmittedDivAnchor {
                pos: anchor.pos - cut,
                ..anchor
            });
            for slot in &mut st.slots {
                slot.view.shrink_if_oversized();
            }
        }
    } else {
        for slot in st.slots.iter_mut() {
            let mut next = slot.initial_state();
            let mut resolved = false;
            let mut pending_c2 = next.has_pending_c2();
            let mut saw_text = false;
            for &byte in &st.buf[..cut] {
                let had_c2 = pending_c2;
                pending_c2 = false;
                let class = next.step(byte, &mut resolved);
                if had_c2 && !resolved {
                    slot.left.update_from_slice(&[0xc2]);
                    saw_text = true;
                }
                match class {
                    ByteClass::Text => {
                        slot.left.update_from_slice(&[byte]);
                        saw_text = true;
                    }
                    ByteClass::PendingC2 => {
                        pending_c2 = true;
                    }
                    ByteClass::Seq => {}
                }
            }
            slot.carried_state = (!next.is_ground()).then_some(next);
            if saw_text {
                slot.clear_carried_prefix();
            }
            slot.view.shrink_if_oversized();
        }
    }

    st.left.update_from_slice(&st.buf[..cut]);
    st.buf.drain(..cut);
    st.emitted -= cut;
    st.masked_upto = st.masked_upto.saturating_sub(cut);
    if st.buf.len() <= 4096 && st.buf.capacity() > MAX_RETAINED_BUF_CAP {
        st.buf.shrink_to(TARGET_RETAINED_BUF_CAP);
    }
}

/// Returns the length of `bytes` excluding any trailing incomplete valid UTF-8
/// sequence (1–3 bytes), so non-EOF idle releases never split a multi-byte
/// UTF-8 character across the mask boundary.
#[inline]
fn utf8_complete_prefix_len(bytes: &[u8]) -> usize {
    let len = bytes.len();
    let mut cont = 0usize;
    while cont < 3 && cont < len && (0x80..=0xbf).contains(&bytes[len - 1 - cont]) {
        cont += 1;
    }
    if cont >= len {
        return len;
    }
    let lead_idx = len - 1 - cont;
    let need = match bytes[lead_idx] {
        0xc2..=0xdf => 1,
        0xe0..=0xef => 2,
        0xf0..=0xf4 => 3,
        _ => 0,
    };
    if need > cont { lead_idx } else { len }
}

/// Steps only trailing UTF-8 / `0xc2` continuity on a slice already known to
/// contain no escape sequences, backing up past continuation bytes so a raw-C1
/// byte in the middle of a valid UTF-8 sequence cannot falsely enter a string
/// control.
#[inline]
fn step_plain_utf8_tail(initial: EscapeState, bytes: &[u8]) -> EscapeState {
    let len = bytes.len();
    if len == 0 {
        return initial;
    }
    if bytes[len - 1] < 0x80 {
        return initial.fresh();
    }
    let mut start = len.saturating_sub(3);
    while start > 0 && (0x80..=0xbf).contains(&bytes[start]) && len - start < 6 {
        start -= 1;
    }
    let mut st = if start > 0 {
        EscapeState::reading(initial.is_utf8_c1_flag(), false)
    } else {
        initial.with_flags(initial.is_utf8_c1_flag(), false)
    };
    let mut resolved = false;
    for &byte in &bytes[start..] {
        st.step(byte, &mut resolved);
    }
    st.with_flags(initial.is_utf8_c1_flag(), initial.is_raw_c1_flag())
}

#[inline]
fn step_out_states(states: &mut [EscapeState; 3], bytes: &[u8], any_escape_activity: bool) {
    if !any_escape_activity || bytes.is_empty() {
        return;
    }
    // Fast path: when no reading is in an escape header or mid-UTF-8/C2
    // sequence and `bytes` is pure printable ASCII / newline / tab, neither
    // Ground nor StringControl state can change.
    if states
        .iter()
        .all(|s| (s.is_mode_ground() || s.is_in_string_control()) && s.is_clean_byte_boundary())
        && bytes
            .iter()
            .all(|&b| matches!(b, 0x20..=0x7e | b'\n' | b'\r' | b'\t'))
    {
        return;
    }
    for state in states.iter_mut() {
        let mut resolved = false;
        for &byte in bytes {
            state.step(byte, &mut resolved);
        }
    }
}

/// Returns `true` when `bytes` is empty or consists solely of self-contained
/// 7-bit CSI SGR sequences (`ESC [ ... m`).
fn is_only_validated_sgr(mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        if !bytes.starts_with(b"\x1b[") {
            return false;
        }
        let Some(end) = bytes[2..].iter().position(|&b| (0x40..=0x7e).contains(&b)) else {
            return false;
        };
        let seq_len = 2 + end + 1;
        if !is_validated_csi_sgr(&bytes[..seq_len]) {
            return false;
        }
        bytes = &bytes[seq_len..];
    }
    true
}

/// Re-emits strictly validated 7-bit CSI SGR sequences (`ESC [ ... m`) wholly
/// contained in `buf[from..to]` as seen from `start_state` (the ESC-only
/// output state immediately after the mask label).
fn reemit_validated_sgr(
    buf: &[u8],
    start_state: EscapeState,
    from: usize,
    to: usize,
    out: &mut Vec<u8>,
) {
    if from >= to || !start_state.is_ground_after_ascii_mask() {
        return;
    }
    let slice = &buf[from..to];
    if !has_esc(slice) {
        return;
    }
    let mut state = EscapeState::reading(false, false);
    let mut resolved = false;
    let mut seq_start: Option<usize> = None;
    for (i, &byte) in slice.iter().enumerate() {
        let was_ground = state.is_mode_ground();
        let class = state.step(byte, &mut resolved);
        match class {
            ByteClass::Seq => {
                if was_ground && seq_start.is_none() {
                    seq_start = Some(i);
                }
                if state.is_mode_ground()
                    && let Some(start) = seq_start.take()
                {
                    let seq = &slice[start..=i];
                    if is_validated_csi_sgr(seq) {
                        out.extend_from_slice(seq);
                    }
                }
            }
            ByteClass::Text | ByteClass::PendingC2 => {
                if state.is_mode_ground() {
                    seq_start = None;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn sync_out_states_from_seg(
    out_states: &mut [EscapeState; 3],
    buf: &[u8],
    seg_start: usize,
    seg_states: [EscapeState; 3],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    abs_pos: usize,
) {
    let s0 = seg_reading_state_at(
        buf,
        seg_start,
        seg_states,
        slots,
        synced_1_with_0,
        synced_2_with_1,
        0,
        abs_pos,
    );
    out_states[0] = s0.with_flags(false, false);
    let s1 = if synced_1_with_0 && !(abs_pos > seg_start && buf[abs_pos - 1] == 0xc2) {
        s0
    } else {
        seg_reading_state_at(
            buf,
            seg_start,
            seg_states,
            slots,
            synced_1_with_0,
            synced_2_with_1,
            1,
            abs_pos,
        )
    };
    out_states[1] = s1.with_flags(true, false);
    let s2 = if synced_2_with_1 {
        s1
    } else {
        seg_reading_state_at(
            buf,
            seg_start,
            seg_states,
            slots,
            synced_1_with_0,
            synced_2_with_1,
            2,
            abs_pos,
        )
    };
    out_states[2] = s2.with_flags(true, true);
}

#[allow(clippy::too_many_arguments)]
fn emit_plain(
    buf: &[u8],
    max_pattern_len: usize,
    final_seg_start: usize,
    final_seg_states: [EscapeState; 3],
    final_seg_lefts: [LeftTail; 3],
    slots: &[EscapeSlot; 3],
    slot_holds: &[Option<SlotHold>; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    emitted: usize,
    start: usize,
    end: usize,
    mask_boundary: usize,
    tail_mask_limit: usize,
    release: Option<Release>,
    continuing_masked_tail: bool,
    tail_masked: &mut bool,
    masked_upto: &mut usize,
    tail_masked_active: &mut bool,
    latest_div_anchor: &mut Option<EmittedDivAnchor>,
    out_states: &mut [EscapeState; 3],
    out_synced_with_slots: &mut bool,
    any_escape_activity: bool,
    out: &mut Vec<u8>,
) {
    if end <= mask_boundary || release != Some(Release::Masked) {
        out.extend_from_slice(&buf[start..end]);
        if !*out_synced_with_slots {
            step_out_states(out_states, &buf[start..end], any_escape_activity);
        }
        return;
    }
    if start < mask_boundary {
        out.extend_from_slice(&buf[start..mask_boundary]);
        if !*out_synced_with_slots {
            step_out_states(out_states, &buf[start..mask_boundary], any_escape_activity);
        }
    }
    let mask_from = start.max(mask_boundary);
    let mask_to = end.min(tail_mask_limit).max(mask_from);
    if mask_from < mask_to {
        if *out_synced_with_slots && any_escape_activity {
            sync_out_states_from_seg(
                out_states,
                buf,
                final_seg_start,
                final_seg_states,
                slots,
                synced_1_with_0,
                synced_2_with_1,
                mask_from,
            );
        }
        *out_synced_with_slots = false;
        let mut raw_end_states = [EscapeState::reading(false, false); 3];
        if any_escape_activity {
            for (idx, dst) in raw_end_states.iter_mut().enumerate() {
                *dst = if mask_to >= final_seg_start {
                    seg_reading_state_at(
                        buf,
                        final_seg_start,
                        final_seg_states,
                        slots,
                        synced_1_with_0,
                        synced_2_with_1,
                        idx,
                        mask_to,
                    )
                } else {
                    let mut st = out_states[idx];
                    let mut resolved = false;
                    for &b in &buf[mask_from..mask_to] {
                        st.step(b, &mut resolved);
                    }
                    st
                };
            }
        }
        let out_before = out.len();
        let needs_reset =
            any_escape_activity && needs_ground_reset_from_states(out_states, &raw_end_states);
        if !*tail_masked {
            if !(continuing_masked_tail && start <= emitted) {
                if needs_reset {
                    out.extend_from_slice(b"\x1b\\");
                }
                out.extend_from_slice(GENERIC_HIDDEN_MASK.as_bytes());
            } else if needs_reset {
                out.extend_from_slice(b"\x1b\\");
            }
            *tail_masked = true;
        } else if needs_reset {
            out.extend_from_slice(b"\x1b\\");
        }
        step_out_states(out_states, &out[out_before..], any_escape_activity);
        // Preserve trailing validated SGR sequences (such as `\x1b[0m`) inside the
        // masked tail so colour state does not bleed.
        let sgr_before = out.len();
        reemit_validated_sgr(buf, out_states[0], mask_from, mask_to, out);
        step_out_states(out_states, &out[sgr_before..], any_escape_activity);

        *masked_upto = (*masked_upto).max(mask_to);
        *tail_masked_active = true;
        if any_escape_activity {
            let diverged = (0..3).any(|i| !out_states[i].same_mode_as(&raw_end_states[i]));
            if diverged {
                let mut anchor_lefts = [LeftTail::default(); 3];
                let mut anchor_prefixes: [Vec<u8>; 3] = Default::default();
                let cap = max_pattern_len.max(1);
                for m in 0..3 {
                    let src = effective_slot_idx(m, synced_1_with_0, synced_2_with_1);
                    if let Some(hold) = slot_holds[src]
                        && hold.raw_text_partial > 0
                        && slots[src].live
                        && mask_to >= final_seg_start
                    {
                        let slot = &slots[src];
                        let pfx = slot.view.prefix_len();
                        let text_before_to = pfx
                            + slot
                                .view
                                .raw_text_before_cut(mask_to.saturating_sub(final_seg_start));
                        if hold.text_mask_hold < text_before_to {
                            let slice = &slot.view.text[hold.text_mask_hold..text_before_to];
                            let tail = if slice.len() > cap {
                                &slice[slice.len() - cap..]
                            } else {
                                slice
                            };
                            anchor_prefixes[m].extend_from_slice(tail);
                            let mut left_before = final_seg_lefts[m];
                            if hold.text_mask_hold > pfx {
                                left_before
                                    .update_from_slice(&slot.view.text[pfx..hold.text_mask_hold]);
                            }
                            anchor_lefts[m] = left_before;
                            continue;
                        }
                    }
                    if out_states[m].is_mode_ground() {
                        anchor_lefts[m].update_from_slice(b"]");
                    } else if mask_from >= final_seg_start {
                        let (l, _) = seg_reading_left_at(
                            buf,
                            final_seg_start,
                            final_seg_lefts,
                            slots,
                            synced_1_with_0,
                            synced_2_with_1,
                            m,
                            mask_from,
                        );
                        anchor_lefts[m] = l;
                    } else {
                        anchor_lefts[m].update_from_slice(b"]");
                    }
                }
                *latest_div_anchor = Some(EmittedDivAnchor {
                    pos: mask_to,
                    states: *out_states,
                    lefts: anchor_lefts,
                    prefixes: anchor_prefixes,
                });
            }
        }
    }
    if mask_to < end {
        out.extend_from_slice(&buf[mask_to..end]);
        if !*out_synced_with_slots {
            step_out_states(out_states, &buf[mask_to..end], any_escape_activity);
        }
    }
}

impl PatternSet {
    /// Zero-allocation exact fast-miss check for one-shot masking: returns
    /// `true` only when `input` is guaranteed to pass through [`mask_bytes`]
    /// byte-for-byte unchanged.
    #[inline]
    pub(crate) fn fast_miss(&self, input: &[u8]) -> bool {
        if self.is_empty() || input.is_empty() {
            return true;
        }
        if has_escape_activity(input) {
            return false;
        }
        self.fast_miss_plain(input)
    }

    #[inline]
    pub(crate) fn fast_miss_utf8(&self, input: &str) -> bool {
        let bytes = input.as_bytes();
        if self.is_empty() || bytes.is_empty() {
            return true;
        }
        if has_utf8_escape_activity(bytes) {
            return false;
        }
        self.fast_miss_plain(bytes)
    }

    #[inline]
    fn fast_miss_plain(&self, input: &[u8]) -> bool {
        let mut state = OverlappingState::start();
        self.nfa
            .try_find_overlapping(&Input::new(input), &mut state)
            .expect("standard NFA overlapping search");
        if state.get_match().is_some() {
            return false;
        }
        let tail_start = self.partial_start(input, 0);
        input.len().saturating_sub(tail_start) < MIN_PATTERN_BYTES
    }
}

/// One-shot masking over an arbitrary byte slice, borrowing with zero heap
/// allocations when nothing matches.
pub fn mask_bytes_cow<'a>(patterns: &Arc<PatternSet>, input: &'a [u8]) -> Cow<'a, [u8]> {
    if patterns.fast_miss(input) {
        return Cow::Borrowed(input);
    }
    mask_bytes_slow(patterns, input)
}

fn mask_bytes_slow<'a>(patterns: &Arc<PatternSet>, input: &'a [u8]) -> Cow<'a, [u8]> {
    let mut masker = Masker::with_capacity(
        Arc::clone(patterns),
        input.len().min(TARGET_RETAINED_BUF_CAP),
    );
    let mut out = Vec::with_capacity(input.len());
    masker.feed(input, &mut out);
    masker.finish(&mut out);
    if out.as_slice() == input {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(out)
    }
}

/// One-shot masking over an arbitrary byte slice, fed in bounded chunks so
/// peak heap stays low even on large inputs.
pub fn mask_bytes(patterns: &Arc<PatternSet>, input: &[u8]) -> Vec<u8> {
    mask_bytes_cow(patterns, input).into_owned()
}

/// One-shot masking over a UTF-8 string, borrowing with zero heap allocations
/// when nothing is masked and transferring ownership without re-copying when
/// the masked bytes are valid UTF-8.
pub fn mask_str<'a>(patterns: &Arc<PatternSet>, input: &'a str) -> Cow<'a, str> {
    if patterns.fast_miss_utf8(input) {
        return Cow::Borrowed(input);
    }
    match mask_bytes_slow(patterns, input.as_bytes()) {
        Cow::Borrowed(_) => Cow::Borrowed(input),
        Cow::Owned(masked) => Cow::Owned(
            String::from_utf8(masked)
                .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()),
        ),
    }
}

fn compute_pattern_content_fingerprint(built: &super::variants::BuiltPatterns) -> [u8; 32] {
    use sha2::Digest as _;
    use std::sync::LazyLock;

    static PROCESS_SALT: LazyLock<[u8; 32]> = LazyLock::new(|| {
        let mut salt = [0u8; 32];
        let _ = getrandom::fill(&mut salt);
        salt
    });

    let mask_of = |key: u32| -> &[u8] { built.masks.get(key as usize).map_or(&[], Vec::as_slice) };

    let mut order: Vec<usize> = (0..built.patterns.len()).collect();
    order.sort_unstable_by(|&a, &b| {
        built.patterns[a]
            .as_slice()
            .cmp(built.patterns[b].as_slice())
            .then_with(|| mask_of(built.infos[a].key).cmp(mask_of(built.infos[b].key)))
    });

    let mut hasher = sha2::Sha256::new();
    hasher.update(*PROCESS_SALT);
    hasher.update((order.len() as u64).to_le_bytes());

    let mut target_order: Vec<usize> = Vec::new();
    for idx in order {
        let pattern = &built.patterns[idx];
        let info = &built.infos[idx];
        let mask = mask_of(info.key);
        hasher.update((pattern.len() as u64).to_le_bytes());
        hasher.update(pattern.as_slice());
        hasher.update((mask.len() as u64).to_le_bytes());
        hasher.update(mask);
        hasher.update([
            u8::from(info.has_direct_match),
            u8::from(info.word_boundary),
            info.b64_left,
            info.b64_right,
            info.b64_pad,
            u8::from(info.b64_std),
            u8::from(info.b64_url),
            info.right_context,
            u8::from(info.leaf),
        ]);

        let start = info.prefix_targets.start as usize;
        let end = info.prefix_targets.end as usize;
        let targets = &built.prefix_pool[start..end];
        hasher.update((targets.len() as u64).to_le_bytes());
        if !targets.is_empty() {
            target_order.clear();
            target_order.extend(0..targets.len());
            target_order.sort_unstable_by(|&a, &b| {
                targets[a]
                    .full
                    .as_slice()
                    .cmp(targets[b].full.as_slice())
                    .then_with(|| mask_of(targets[a].key).cmp(mask_of(targets[b].key)))
            });
            for t_idx in &target_order {
                let target = &targets[*t_idx];
                let t_mask = mask_of(target.key);
                hasher.update((target.full.len() as u64).to_le_bytes());
                hasher.update(target.full.as_slice());
                hasher.update((t_mask.len() as u64).to_le_bytes());
                hasher.update(t_mask);
            }
        }
    }
    hasher.finalize().into()
}

/// Returns `true` when `input` matches at least one pattern in `patterns`
/// under the exact same rules (word boundaries, encodings, escapes) used by
/// [`mask_bytes`].
pub fn matches_any(patterns: &Arc<PatternSet>, input: &[u8]) -> bool {
    matches!(mask_bytes_cow(patterns, input), Cow::Owned(_))
}

#[cfg(test)]
mod fingerprint_tests {
    use super::*;

    #[test]
    fn content_fingerprint_is_order_invariant_and_hashes_non_empty_prefix_pool() {
        let secret_a = "AbCdEfGh1234567890XyZwVuTsRqPoNmAlpha11";
        let secret_b = "AbCdEfGh1234567890XyZwVuTsRqPoNmBeta222";
        let secret_c = "MnOpQrSt9876543210UvWxYzAbCdEfGhGamma33";

        let set_ab = PatternSet::build(&[
            SecretInput::value("KEY_A", secret_a),
            SecretInput::value("KEY_C", secret_c),
        ]);
        let set_ba = PatternSet::build(&[
            SecretInput::value("KEY_C", secret_c),
            SecretInput::value("KEY_A", secret_a),
        ]);
        assert_eq!(set_ab.content_fingerprint(), set_ba.content_fingerprint());

        // High-entropy values populate `prefix_pool`; verify two sets sharing
        // the exact same prefix trigger with different tails have non-empty
        // `prefix_pool` and distinct fingerprints.
        let prefix_a = PatternSet::build(&[SecretInput::value("TOKEN", secret_a)]);
        let prefix_b = PatternSet::build(&[SecretInput::value("TOKEN", secret_b)]);
        assert!(
            !prefix_a.prefix_pool.is_empty() && !prefix_b.prefix_pool.is_empty(),
            "high-entropy secrets must exercise non-empty prefix_pool"
        );
        assert_ne!(
            prefix_a.content_fingerprint(),
            prefix_b.content_fingerprint()
        );
    }
}
