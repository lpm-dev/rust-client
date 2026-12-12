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
    EscapeState, EscapeView, has_esc, has_raw_c1, has_utf8_c1, is_validated_csi_sgr,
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
/// stay bounded in peak memory and never overflow 32-bit view offsets.
const FEED_CHUNK_BYTES: usize = 64 * 1024;

const MAX_RETAINED_BUF_CAP: usize = 64 * 1024;
const TARGET_RETAINED_BUF_CAP: usize = 16 * 1024;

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
#[derive(Clone, Copy, Default)]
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
            stats,
        })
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
        self.collect_commits(haystack, LeftTail::default(), true, false, &mut commits);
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
                    if info.b64_left > 0 && s > 0 && is_b64_char(view[s - 1], info.b64_url) {
                        s -= 1;
                    }
                    if info.b64_right > 0 && e < len && is_b64_char(view[e], info.b64_url) {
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
                        },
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
            },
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
    }
}

/// Inserts `commit` into a disjoint, start-sorted list of commits, merging
/// overlaps immediately so nested overlapping secrets stay O(output) in memory.
fn push_merged_commit(out: &mut Vec<Commit>, mut commit: Commit) {
    if out.is_empty() {
        out.push(commit);
        return;
    }
    let last = out[out.len() - 1];
    if commit.start >= last.end {
        out.push(commit);
        return;
    }
    if commit.end > last.start {
        while let Some(&prev) = out.last() {
            if commit.start < prev.end && prev.start < commit.end {
                out.pop();
                commit = merge_two_commits(commit, prev);
            } else {
                break;
            }
        }
        if out.last().is_none_or(|prev| commit.start >= prev.end) {
            out.push(commit);
            return;
        }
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
}

/// Reusable scratch buffers kept separate from `PatternSet` so `Masker` can
/// borrow `PatternSet` without cloning its `Arc` on every chunk.
struct MaskerState {
    buf: Vec<u8>,
    partial_text_len: usize,
    emitted: usize,
    masked_upto: usize,
    tail_masked_active: bool,
    masked_non_ground_end: Option<usize>,
    /// Exact `(buf_offset, out_states, diverged)` recorded whenever a region or
    /// tail mask is emitted, persisted across calls so a later trim resets each
    /// reading's carried state accurately even after `already_covered`.
    last_emitted_mask: Option<(usize, [EscapeState; 3], bool)>,
    left: LeftTail,
    min_hold: usize,
    slots: [EscapeSlot; 3],
    /// Reusable escape view for post-region Ground gap scans.
    ground_view: EscapeView,
    /// Exact terminal escape states of the bytes already written to `out` up to
    /// `self.emitted` across all three readings.
    out_states: [EscapeState; 3],
    raw_commits: Vec<Commit>,
    all_commits: Vec<Commit>,
    regions: Vec<Commit>,
}

impl Drop for MaskerState {
    fn drop(&mut self) {
        self.buf.zeroize();
        self.left.clear();
        for slot in &mut self.slots {
            slot.view.text.zeroize();
            slot.left.clear();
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
                masked_non_ground_end: None,
                last_emitted_mask: None,
                left: LeftTail::default(),
                min_hold: 0,
                slots: [
                    EscapeSlot::new(false, false),
                    EscapeSlot::new(true, false),
                    EscapeSlot::new(true, true),
                ],
                ground_view: EscapeView::default(),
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
        let mut total = self.state.buf.capacity();
        for slot in &self.state.slots {
            total += slot.view.text.capacity()
                + slot.view.map.capacity() * std::mem::size_of::<u32>()
                + slot.view.segs.capacity() * std::mem::size_of::<(u32, u32)>();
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
            let how = if self.partial_len() < MIN_PATTERN_BYTES {
                Release::Raw
            } else {
                Release::Masked
            };
            self.process(Some(how), true, out);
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
        self.state.masked_non_ground_end = None;
        self.state.last_emitted_mask = None;
        self.state.left.clear();
        self.state.out_states = [
            EscapeState::reading(false, false),
            EscapeState::reading(true, false),
            EscapeState::reading(true, true),
        ];
        for slot in &mut self.state.slots {
            slot.carried_state = None;
            slot.left.clear();
            slot.view.text.zeroize();
            slot.view.shrink_if_oversized();
        }
        self.state.ground_view.text.zeroize();
        self.state.ground_view.shrink_if_oversized();
    }

    fn process(&mut self, release: Option<Release>, eof: bool, out: &mut Vec<u8>) {
        let ps = &*self.patterns;
        let st = &mut self.state;
        let flush = release.is_some();
        let len = st.buf.len();
        if len == st.emitted {
            return;
        }

        let raw_outcome = ps.collect_commits(&st.buf, st.left, flush, true, &mut st.raw_commits);
        let mut emit_hold = raw_outcome.emit_hold;
        let mut mask_hold = raw_outcome.mask_hold;
        let raw_has_partial = raw_outcome.mask_hold < len;
        let mut max_text_partial =
            if raw_has_partial && ps.is_public_scheme_only(&st.buf[raw_outcome.mask_hold..]) {
                0
            } else {
                len.saturating_sub(raw_outcome.mask_hold)
            };
        let mut max_slot_partial_raw_end: usize = 0;
        let max_escape_raw_hold = ps.max_len + MAX_ESCAPE_HOLD_BYTES;
        let mut cap_commits: Vec<Commit> = Vec::new();

        let esc_present = has_esc(&st.buf);
        let needs_reading = [esc_present, has_utf8_c1(&st.buf), has_raw_c1(&st.buf)];
        let slot0_initial = st.slots[0].initial_state();
        let slot1_initial = st.slots[1].initial_state();
        let slot2_initial = st.slots[2].initial_state();
        // Slot 1 syncs with Slot 0 when there are no UTF-8 C1 bytes; Slot 2
        // syncs with Slot 1 (which also honours UTF-8 C1) when there are no
        // raw C1 bytes.
        let synced_1_with_0 = slot1_initial.same_mode_as(&slot0_initial) && !needs_reading[1];
        let synced_2_with_1 = slot2_initial.same_mode_as(&slot1_initial) && !needs_reading[2];
        let mut any_slot_mid_escape_at_end = false;

        // Defer applying stalled escape-slot holds (`slot_partial_raw_end < len`)
        // until after initial regions are built, so an unterminated string control
        // in one reading cannot stall `emit_hold` behind a region another reading
        // has already completely matched.
        let mut deferred_slot_holds: [(usize, usize, usize, usize, bool); 3] =
            [(0, 0, 0, 0, false); 3];
        let mut deferred_slot_hold_count = 0usize;

        for (idx, slot) in st.slots.iter_mut().enumerate() {
            slot.live = false;
            slot.commits.clear();
            if (idx == 1 && synced_1_with_0) || (idx == 2 && synced_2_with_1) {
                continue;
            }
            let mode_differs = match idx {
                0 => false,
                1 => !slot1_initial.same_mode_as(&slot0_initial),
                _ => !slot2_initial.same_mode_as(&slot1_initial),
            };
            let should_run = match idx {
                0 => needs_reading[0] || slot.carried_state.is_some(),
                1 => {
                    needs_reading[1]
                        || slot.carried_state.is_some()
                        || (mode_differs && esc_present)
                }
                _ => {
                    needs_reading[2]
                        || slot.carried_state.is_some()
                        || (mode_differs && (esc_present || needs_reading[1]))
                }
            };
            if !should_run {
                continue;
            }
            let initial = slot.initial_state();
            slot.view.build(&st.buf, initial);
            if slot.view.segs.is_empty() && !mode_differs {
                continue;
            }
            slot.live = true;
            if !slot.view.state_at(&st.buf, initial, len).is_ground() {
                any_slot_mid_escape_at_end = true;
            }
            let text_outcome =
                ps.collect_commits(&slot.view.text, slot.left, flush, true, &mut slot.commits);
            let map = &slot.view.map;
            let slot_emit_hold = if text_outcome.emit_hold >= map.len() {
                len
            } else {
                map[text_outcome.emit_hold] as usize
            };
            let slot_mask_hold = if text_outcome.mask_hold >= map.len() {
                len
            } else {
                map[text_outcome.mask_hold] as usize
            };
            let raw_slot_text_partial = slot.view.text.len().saturating_sub(text_outcome.mask_hold);
            let slot_text_partial = if raw_slot_text_partial > 0
                && ps.is_public_scheme_only(&slot.view.text[text_outcome.mask_hold..])
            {
                0
            } else {
                raw_slot_text_partial
            };
            let slot_partial_raw_end = if raw_slot_text_partial > 0 && !map.is_empty() {
                map[slot.view.text.len() - 1] as usize + 1
            } else {
                0
            };

            // Cap how far back an unterminated escape/string control may pin
            // the stream. If the held visible partial is >= 4 bytes, mask its
            // visible prefix instead of releasing it raw.
            if len.saturating_sub(slot_mask_hold) <= max_escape_raw_hold {
                if !flush && raw_slot_text_partial > 0 && slot_partial_raw_end < len {
                    deferred_slot_holds[deferred_slot_hold_count] = (
                        slot_emit_hold,
                        slot_mask_hold,
                        slot_text_partial,
                        slot_partial_raw_end,
                        true,
                    );
                    deferred_slot_hold_count += 1;
                } else {
                    mask_hold = mask_hold.min(slot_mask_hold);
                    emit_hold = emit_hold.min(slot_emit_hold);
                    max_text_partial = max_text_partial.max(slot_text_partial);
                    if raw_slot_text_partial > 0 {
                        max_slot_partial_raw_end =
                            max_slot_partial_raw_end.max(slot_partial_raw_end);
                    }
                }
            } else if slot_text_partial >= MIN_PATTERN_BYTES
                && slot_partial_raw_end > slot_mask_hold
            {
                cap_commits.push(Commit {
                    start: slot_mask_hold,
                    end: slot_partial_raw_end,
                    win_end: slot_partial_raw_end,
                    key: GENERIC_MASK_KEY,
                    is_direct: false,
                });
            }

            for commit in &mut slot.commits {
                commit.start = map[commit.start] as usize;
                commit.end = map[commit.end - 1] as usize + 1;
                commit.win_end = commit.end;
            }
        }

        st.all_commits.clear();
        st.all_commits.extend_from_slice(&st.raw_commits);
        for slot in &st.slots {
            st.all_commits.extend_from_slice(&slot.commits);
        }
        st.all_commits.extend_from_slice(&cap_commits);

        let any_escape_activity = esc_present
            || needs_reading[1]
            || needs_reading[2]
            || st.slots.iter().any(|s| s.carried_state.is_some())
            || st.out_states.iter().any(|s| !s.is_ground())
            || st.masked_non_ground_end.is_some()
            || st.last_emitted_mask.is_some();

        rebuild_regions(
            &st.buf,
            st.emitted,
            &mut st.all_commits,
            &mut st.regions,
            &st.slots,
            synced_1_with_0,
            synced_2_with_1,
            any_escape_activity,
        );

        for &(s_emit, s_mask, s_text_partial, s_raw_end, _) in
            &deferred_slot_holds[..deferred_slot_hold_count]
        {
            let superseded_by_region = st
                .regions
                .iter()
                .any(|r| r.start <= s_mask && s_raw_end <= r.end && r.end < len);
            if !superseded_by_region {
                mask_hold = mask_hold.min(s_mask);
                emit_hold = emit_hold.min(s_emit);
                max_text_partial = max_text_partial.max(s_text_partial);
                max_slot_partial_raw_end = max_slot_partial_raw_end.max(s_raw_end);
            }
        }

        // Preserve the true partial-match start for `trim_anchor` before
        // `min_hold` overrides `emit_hold`, so short keystrokes and public URL
        // schemes are echoed immediately without discarding match context.
        let context_hold = emit_hold;
        if !flush && st.min_hold > 0 && max_text_partial < st.min_hold {
            emit_hold = len;
            mask_hold = len;
        }
        // Never split right after a trailing `ESC` byte: holding that single
        // byte until the next byte arrives keeps `ESC`-prefixed matches and
        // escape boundaries identical across chunkings and prevents emitting a
        // stray `ESC` immediately before `[hidden]`.
        if !flush && st.buf.last() == Some(&0x1b) {
            emit_hold = emit_hold.min(len - 1);
        }
        if !flush && emit_hold < len && emit_hold > 0 && st.buf[emit_hold - 1] == 0x1b {
            emit_hold -= 1;
        }

        // Whenever a masked region (or an earlier masked tail) leaves any
        // reading in a non-Ground input state while the actual emitted output
        // is in Ground, scan the inter-region gaps linearly in O(N) across all
        // needed readings. Skipping already-committed regions avoids re-parsing
        // escape openers those regions already removed and prevents O(R * N)
        // rescanning when many secrets swallow openers in one buffer.
        let mut ground_sgr_segs: Vec<(u32, u32)> = Vec::new();
        let mut last_diverged_ground_end: Option<usize> = None;
        if any_escape_activity {
            let ground_view = &mut st.ground_view;
            for _ in 0..4 {
                let first_div = st.masked_non_ground_end.filter(|&p| p < len).or_else(|| {
                    st.regions
                        .iter()
                        .find(|r| {
                            r.end < len
                                && region_diverged_to_ground(
                                    &st.buf,
                                    &st.slots,
                                    synced_1_with_0,
                                    synced_2_with_1,
                                    r.start,
                                    r.end,
                                )
                        })
                        .map(|r| r.end)
                });
                let Some(start_pos) = first_div else {
                    break;
                };
                last_diverged_ground_end = Some(start_pos);

                let mut extra_all: Vec<Commit> = Vec::new();
                let mut gap_states = [
                    EscapeState::reading(false, false),
                    EscapeState::reading(true, false),
                    EscapeState::reading(true, true),
                ];
                let mut gap_start = start_pos;
                let mut reg_idx = st.regions.partition_point(|r| r.end <= gap_start);
                let mut left_at_gap = LeftTail::default();
                left_at_gap.update_from_slice(b"]");

                loop {
                    let next_region = st.regions.get(reg_idx).copied();
                    let gap_end = next_region.map_or(len, |r| r.start.min(len));
                    let is_final_gap = next_region.is_none() || gap_end >= len;

                    if gap_start < gap_end {
                        let gap = &st.buf[gap_start..gap_end];
                        let gap_esc = has_esc(gap);
                        let gap_utf8 = has_utf8_c1(gap);
                        let gap_raw = has_raw_c1(gap);
                        let all_ground = gap_states.iter().all(|s| s.is_mode_ground());

                        if !all_ground || gap_esc || gap_utf8 || gap_raw {
                            let sync1 = gap_states[1].same_mode_as(&gap_states[0]) && !gap_utf8;
                            let sync2 = gap_states[2].same_mode_as(&gap_states[1]) && !gap_raw;
                            let run_flags = [
                                gap_esc || !gap_states[0].is_mode_ground(),
                                !sync1
                                    && (gap_utf8
                                        || !gap_states[1].is_mode_ground()
                                        || (!gap_states[1].same_mode_as(&gap_states[0])
                                            && gap_esc)),
                                !sync2
                                    && (gap_raw
                                        || !gap_states[2].is_mode_ground()
                                        || (!gap_states[2].same_mode_as(&gap_states[1])
                                            && (gap_esc || gap_utf8))),
                            ];
                            let mut next_gap_states = gap_states;
                            for mode_idx in 0..3 {
                                if !run_flags[mode_idx] {
                                    continue;
                                }
                                let initial = gap_states[mode_idx];
                                ground_view.build(gap, initial);
                                next_gap_states[mode_idx] =
                                    ground_view.state_at(gap, initial, gap.len());
                                if ground_view.segs.is_empty() && initial.is_mode_ground() {
                                    continue;
                                }
                                if is_final_gap && !next_gap_states[mode_idx].is_mode_ground() {
                                    any_slot_mid_escape_at_end = true;
                                }
                                let mut extra = Vec::new();
                                let outcome = ps.collect_commits(
                                    &ground_view.text,
                                    left_at_gap,
                                    flush || !is_final_gap,
                                    true,
                                    &mut extra,
                                );
                                let map = &ground_view.map;
                                if is_final_gap {
                                    let extra_emit = if outcome.emit_hold >= map.len() {
                                        len
                                    } else {
                                        gap_start + map[outcome.emit_hold] as usize
                                    };
                                    let extra_mask = if outcome.mask_hold >= map.len() {
                                        len
                                    } else {
                                        gap_start + map[outcome.mask_hold] as usize
                                    };
                                    let raw_extra_partial =
                                        ground_view.text.len().saturating_sub(outcome.mask_hold);
                                    let extra_partial = if raw_extra_partial > 0
                                        && ps.is_public_scheme_only(
                                            &ground_view.text[outcome.mask_hold..],
                                        ) {
                                        0
                                    } else {
                                        raw_extra_partial
                                    };
                                    let extra_partial_raw_end =
                                        if raw_extra_partial > 0 && !map.is_empty() {
                                            gap_start + map[ground_view.text.len() - 1] as usize + 1
                                        } else {
                                            0
                                        };
                                    if len.saturating_sub(extra_mask) <= max_escape_raw_hold {
                                        emit_hold = emit_hold.min(extra_emit);
                                        mask_hold = mask_hold.min(extra_mask);
                                        max_text_partial = max_text_partial.max(extra_partial);
                                        if raw_extra_partial > 0 {
                                            max_slot_partial_raw_end =
                                                max_slot_partial_raw_end.max(extra_partial_raw_end);
                                        }
                                    } else if extra_partial >= MIN_PATTERN_BYTES
                                        && extra_partial_raw_end > extra_mask
                                    {
                                        extra_all.push(Commit {
                                            start: extra_mask,
                                            end: extra_partial_raw_end,
                                            win_end: extra_partial_raw_end,
                                            key: GENERIC_MASK_KEY,
                                            is_direct: false,
                                        });
                                    }
                                }
                                for mut c in extra {
                                    c.start = gap_start + map[c.start] as usize;
                                    c.end = gap_start + map[c.end - 1] as usize + 1;
                                    c.win_end = c.end;
                                    extra_all.push(c);
                                }
                                if mode_idx == 0 && !ground_view.segs.is_empty() {
                                    let shift = gap_start as u32;
                                    ground_sgr_segs.extend(
                                        ground_view
                                            .segs
                                            .iter()
                                            .map(|&(s, e)| (s + shift, e + shift)),
                                    );
                                }
                            }
                            if sync1 {
                                next_gap_states[1] = next_gap_states[0].with_flags(true, false);
                            }
                            if sync2 {
                                next_gap_states[2] = next_gap_states[1].with_flags(true, true);
                            }
                            gap_states = next_gap_states;
                        }
                    }

                    let Some(reg) = next_region else {
                        break;
                    };
                    if reg.end >= len {
                        break;
                    }
                    // Step over `reg` according to what emitting `[hidden:...]`
                    // leaves in `gap_states`.
                    let forces_st = needs_ground_reset_before_mask(
                        &gap_states,
                        &st.buf,
                        &st.slots,
                        synced_1_with_0,
                        synced_2_with_1,
                        reg.end,
                    );
                    if forces_st {
                        gap_states = [
                            EscapeState::reading(false, false),
                            EscapeState::reading(true, false),
                            EscapeState::reading(true, true),
                        ];
                    } else {
                        for state in &mut gap_states {
                            if state.is_mode_ground() {
                                *state =
                                    EscapeState::reading(state.is_utf8_c1(), state.is_raw_c1());
                            }
                        }
                    }
                    if gap_states.iter().all(|s| s.is_mode_ground())
                        && !all_readings_ground_at(
                            &st.buf,
                            &st.slots,
                            synced_1_with_0,
                            synced_2_with_1,
                            reg.end,
                        )
                    {
                        last_diverged_ground_end = Some(reg.end);
                    }
                    gap_start = reg.end;
                    reg_idx += 1;
                    left_at_gap.clear();
                    left_at_gap.update_from_slice(b"]");
                }

                if extra_all.is_empty() {
                    break;
                }
                let prev_region_count = st.regions.len();
                let prev_total_covered: usize = st.regions.iter().map(|r| r.end - r.start).sum();
                st.all_commits.extend_from_slice(&extra_all);
                rebuild_regions(
                    &st.buf,
                    st.emitted,
                    &mut st.all_commits,
                    &mut st.regions,
                    &st.slots,
                    synced_1_with_0,
                    synced_2_with_1,
                    any_escape_activity,
                );
                let new_total_covered: usize = st.regions.iter().map(|r| r.end - r.start).sum();
                if st.regions.len() == prev_region_count && new_total_covered == prev_total_covered
                {
                    break;
                }
            }
            if !ground_sgr_segs.is_empty() {
                ground_sgr_segs.sort_unstable();
                ground_sgr_segs.dedup();
            }
        }

        let mut emit_boundary = emit_hold;
        let mut mask_boundary = mask_hold;
        if !flush {
            let mut keep = st.regions.len();
            for (i, region) in st.regions.iter().enumerate() {
                if region.end <= emit_hold {
                    continue;
                }
                if region.start > emit_hold {
                    keep = i;
                    break;
                }
                if emit_hold - region.start <= ps.max_len {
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
            for region in &st.regions {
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

        // When a masked release fires purely because an escape reading held a
        // partial before a trailing escape/string-control, stop masking right
        // after the partial's visible text so incomplete CSI sequences are not
        // sliced on idle release and ordinary text after an unterminated
        // string control is not erased at EOF.
        let mut end = if flush { len } else { emit_boundary };
        let mut tail_mask_limit = end;
        if release == Some(Release::Masked)
            && !raw_has_partial
            && mask_boundary < len
            && max_slot_partial_raw_end >= mask_boundary
            && max_slot_partial_raw_end < len
        {
            if !eof && any_slot_mid_escape_at_end {
                end = max_slot_partial_raw_end.max(st.emitted);
                tail_mask_limit = end;
            } else if eof {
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
        let mut tail_masked_end: usize = 0;
        // When no bytes currently in `st.buf` have been masked (`st.masked_upto == 0`),
        // every byte in `st.buf[..pos]` was emitted verbatim, so `st.out_states`
        // matches `reading_state_at(..., pos)` in O(log segs) with zero extra scan.
        let mut out_synced_with_slots = st.masked_upto == 0;

        for region_idx in 0..st.regions.len() {
            let region = st.regions[region_idx];
            if region.end <= st.emitted {
                continue;
            }
            if region.start >= end {
                break;
            }
            if region.start > pos {
                emit_plain(
                    &st.buf,
                    &st.slots,
                    synced_1_with_0,
                    synced_2_with_1,
                    &ground_sgr_segs,
                    st.emitted,
                    pos,
                    region.start,
                    mask_boundary,
                    tail_mask_limit,
                    release,
                    continuing_masked_tail,
                    &mut tail_masked,
                    &mut tail_masked_end,
                    &mut st.out_states,
                    &mut out_synced_with_slots,
                    any_escape_activity,
                    out,
                );
            }
            let from = region.start.max(st.emitted);
            if out_synced_with_slots && any_escape_activity {
                sync_out_states_from_slots(
                    &mut st.out_states,
                    &st.buf,
                    &st.slots,
                    synced_1_with_0,
                    synced_2_with_1,
                    from,
                );
            }
            out_synced_with_slots = false;
            let already_covered = region.start < st.emitted && st.masked_upto >= st.emitted;
            let covered_by_tail =
                tail_masked && region.start >= mask_boundary && region.end <= tail_mask_limit;
            let out_before = out.len();
            if !already_covered && !covered_by_tail {
                if any_escape_activity
                    && needs_ground_reset_before_mask(
                        &st.out_states,
                        &st.buf,
                        &st.slots,
                        synced_1_with_0,
                        synced_2_with_1,
                        region.end,
                    )
                {
                    // Reset terminal readings to Ground before emitting the
                    // mask label when an incomplete escape header or a
                    // swallowed string terminator would otherwise corrupt or
                    // hide `[hidden:...]`.
                    out.extend_from_slice(b"\x1b\\");
                }
                if region.key == GENERIC_MASK_KEY {
                    out.extend_from_slice(GENERIC_HIDDEN_MASK.as_bytes());
                } else {
                    out.extend_from_slice(&ps.masks[region.key as usize]);
                }
            }

            // Re-emit strictly validated CSI SGR sequences inside the masked
            // range so terminal colours survive without ever exposing string
            // control payloads in any reading.
            reemit_validated_sgr(&st.buf, &st.slots, &ground_sgr_segs, from, region.end, out);
            step_out_states(&mut st.out_states, &out[out_before..], any_escape_activity);
            if any_escape_activity {
                let diverged = last_diverged_ground_end == Some(region.end)
                    || region_diverged_to_ground(
                        &st.buf,
                        &st.slots,
                        synced_1_with_0,
                        synced_2_with_1,
                        region.start,
                        region.end,
                    );
                st.last_emitted_mask = Some((region.end, st.out_states, diverged));
                if st.out_states.iter().all(|s| s.is_mode_ground()) && diverged {
                    st.masked_non_ground_end = Some(region.end);
                }
            }

            st.masked_upto = st.masked_upto.max(region.end);
            st.tail_masked_active = false;
            pos = region.end;
        }

        if pos < end {
            emit_plain(
                &st.buf,
                &st.slots,
                synced_1_with_0,
                synced_2_with_1,
                &ground_sgr_segs,
                st.emitted,
                pos,
                end,
                mask_boundary,
                tail_mask_limit,
                release,
                continuing_masked_tail,
                &mut tail_masked,
                &mut tail_masked_end,
                &mut st.out_states,
                &mut out_synced_with_slots,
                any_escape_activity,
                out,
            );
            pos = end;
        }
        if out_synced_with_slots && any_escape_activity {
            sync_out_states_from_slots(
                &mut st.out_states,
                &st.buf,
                &st.slots,
                synced_1_with_0,
                synced_2_with_1,
                pos,
            );
        }
        if tail_masked {
            let masked_to = tail_masked_end.max(mask_boundary).min(end);
            st.masked_upto = st.masked_upto.max(masked_to);
            st.tail_masked_active = true;
            if any_escape_activity {
                let diverged = !all_readings_ground_at(
                    &st.buf,
                    &st.slots,
                    synced_1_with_0,
                    synced_2_with_1,
                    masked_to,
                );
                st.last_emitted_mask = Some((masked_to, st.out_states, diverged));
                if diverged {
                    st.masked_non_ground_end = Some(masked_to);
                }
            }
        }

        st.emitted = st.emitted.max(pos).max(emit_boundary.min(end));
        st.partial_text_len = max_text_partial;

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
            for region in &st.regions {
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
            let cut_u32 = cut as u32;
            let persisted_reset = st
                .last_emitted_mask
                .filter(|&(reset_at, _, _)| reset_at <= cut);

            if let Some((reset_at, reset_states, diverged_at_reset)) = persisted_reset {
                // Step plain bytes after the last emitted mask up to `cut` from
                // the exact per-reading output states recorded when that mask
                // was written, even if a later call saw `already_covered`.
                for (idx, slot) in st.slots.iter_mut().enumerate() {
                    if diverged_at_reset {
                        slot.left.clear();
                        slot.left.update_from_slice(b"]");
                    } else if slot.live {
                        let text_before_cut =
                            slot.view.map.partition_point(|&raw_pos| raw_pos < cut_u32);
                        slot.left
                            .update_from_slice(&slot.view.text[..text_before_cut]);
                    } else {
                        slot.left.update_from_slice(&st.buf[..cut]);
                    }
                    let mut next = reset_states[idx];
                    if cut > reset_at {
                        let mut resolved = false;
                        for &byte in &st.buf[reset_at..cut] {
                            let class = next.step(byte, &mut resolved);
                            if matches!(class, super::escape::ByteClass::Text)
                                && (diverged_at_reset || !slot.live)
                            {
                                slot.left.update_from_slice(&[byte]);
                            }
                        }
                    }
                    slot.carried_state = (!next.is_ground()).then_some(next);
                    slot.view.shrink_if_oversized();
                }
                st.left.update_from_slice(&st.buf[..cut]);
            } else {
                for (idx, slot) in st.slots.iter_mut().enumerate() {
                    if (idx == 1 && synced_1_with_0) || (idx == 2 && synced_2_with_1) {
                        continue;
                    }
                    if slot.live {
                        let text_before_cut =
                            slot.view.map.partition_point(|&raw_pos| raw_pos < cut_u32);
                        slot.left
                            .update_from_slice(&slot.view.text[..text_before_cut]);
                        let next = slot.view.state_at(&st.buf, slot.initial_state(), cut);
                        slot.carried_state = (!next.is_ground()).then_some(next);
                    } else if let Some(initial) = slot.carried_state {
                        let mut next = initial;
                        let mut resolved = false;
                        for &byte in &st.buf[..cut] {
                            let class = next.step(byte, &mut resolved);
                            if matches!(class, super::escape::ByteClass::Text) {
                                slot.left.update_from_slice(&[byte]);
                            }
                        }
                        slot.carried_state = (!next.is_ground()).then_some(next);
                    } else {
                        slot.left.update_from_slice(&st.buf[..cut]);
                    }
                    slot.view.shrink_if_oversized();
                }
                if synced_1_with_0 {
                    let carried = st.slots[0].carried_state;
                    let left = st.slots[0].left;
                    st.slots[1].carried_state = carried.map(|s| s.with_flags(true, false));
                    st.slots[1].left = left;
                }
                if synced_2_with_1 {
                    let carried = st.slots[1].carried_state;
                    let left = st.slots[1].left;
                    st.slots[2].carried_state = carried.map(|s| s.with_flags(true, true));
                    st.slots[2].left = left;
                }
                st.left.update_from_slice(&st.buf[..cut]);
            }

            st.buf.drain(..cut);
            st.emitted -= cut;
            st.masked_upto = st.masked_upto.saturating_sub(cut);
            st.masked_non_ground_end = st
                .masked_non_ground_end
                .and_then(|pos| pos.checked_sub(cut).filter(|&p| p > 0));
            st.last_emitted_mask = st.last_emitted_mask.and_then(|(pos, states, div)| {
                pos.checked_sub(cut)
                    .filter(|&p| p > 0)
                    .map(|p| (p, states, div))
            });
            if st.buf.len() <= 4096 && st.buf.capacity() > MAX_RETAINED_BUF_CAP {
                st.buf.shrink_to(TARGET_RETAINED_BUF_CAP);
            }
        }
    }
}

fn needs_ground_reset_before_mask(
    out_states: &[EscapeState; 3],
    buf: &[u8],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    region_end: usize,
) -> bool {
    for (idx, st) in out_states.iter().enumerate() {
        if st.is_in_escape_header() {
            return true;
        }
        if st.is_in_string_control() {
            let src = effective_slot_idx(idx, synced_1_with_0, synced_2_with_1);
            let slot = &slots[src];
            let end_state = if slot.live {
                slot.view.state_at(buf, slot.initial_state(), region_end)
            } else {
                slot.initial_state()
            };
            if !end_state.is_in_string_control() {
                return true;
            }
        }
    }
    false
}

#[inline]
fn sync_out_states_from_slots(
    out_states: &mut [EscapeState; 3],
    buf: &[u8],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    pos: usize,
) {
    let s0 = reading_state_at(buf, slots, synced_1_with_0, synced_2_with_1, 0, pos);
    out_states[0] = s0.with_flags(false, false);
    let s1 = if synced_1_with_0 {
        s0
    } else {
        reading_state_at(buf, slots, synced_1_with_0, synced_2_with_1, 1, pos)
    };
    out_states[1] = s1.with_flags(true, false);
    let s2 = if synced_2_with_1 {
        s1
    } else {
        reading_state_at(buf, slots, synced_1_with_0, synced_2_with_1, 2, pos)
    };
    out_states[2] = s2.with_flags(true, true);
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
        .all(|s| !s.is_in_escape_header() && s.is_clean_byte_boundary())
        && bytes
            .iter()
            .all(|&b| (0x20..0x7f).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
    {
        return;
    }
    let mut resolved = false;
    for state in states.iter_mut() {
        for &byte in bytes {
            state.step(byte, &mut resolved);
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

fn reading_state_at(
    buf: &[u8],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    idx: usize,
    pos: usize,
) -> EscapeState {
    let src = effective_slot_idx(idx, synced_1_with_0, synced_2_with_1);
    let slot = &slots[src];
    if slot.live {
        slot.view.state_at(buf, slot.initial_state(), pos)
    } else {
        slot.initial_state()
    }
}

/// Returns `true` when replacing `buf[start..end]` with `[hidden:...]` (plus an
/// optional `\x1b\\` Ground reset) leaves at least one reading in Ground mode
/// in the output even though the raw input left that reading in a non-Ground
/// mode.
fn region_diverged_to_ground(
    buf: &[u8],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    start: usize,
    end: usize,
) -> bool {
    let mut start_states = [EscapeState::reading(false, false); 3];
    let mut end_states = [EscapeState::reading(false, false); 3];
    let mut any_forces_st = false;
    for idx in 0..3 {
        let s = reading_state_at(buf, slots, synced_1_with_0, synced_2_with_1, idx, start);
        let e = reading_state_at(buf, slots, synced_1_with_0, synced_2_with_1, idx, end);
        if s.is_in_escape_header() || (s.is_in_string_control() && !e.is_in_string_control()) {
            any_forces_st = true;
        }
        start_states[idx] = s;
        end_states[idx] = e;
    }
    for idx in 0..3 {
        let out_is_ground = any_forces_st || start_states[idx].is_mode_ground();
        if out_is_ground && !end_states[idx].is_mode_ground() {
            return true;
        }
    }
    false
}

fn all_readings_ground_at(
    buf: &[u8],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    pos: usize,
) -> bool {
    (0..3).all(|idx| {
        reading_state_at(buf, slots, synced_1_with_0, synced_2_with_1, idx, pos).is_mode_ground()
    })
}

#[allow(clippy::too_many_arguments)]
fn rebuild_regions(
    buf: &[u8],
    emitted: usize,
    all_commits: &mut [Commit],
    regions: &mut Vec<Commit>,
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    any_escape_activity: bool,
) {
    all_commits.sort_unstable_by_key(commit_rank);
    regions.clear();
    for &commit in all_commits.iter() {
        match regions.last_mut() {
            Some(last) if commit.start < last.end => {
                last.end = last.end.max(commit.end);
            }
            _ => regions.push(commit),
        }
    }
    if any_escape_activity {
        let mut absorbed = false;
        for region in regions.iter_mut() {
            if region.start > emitted
                && buf[region.start - 1] == 0x1b
                && all_readings_ground_at(
                    buf,
                    slots,
                    synced_1_with_0,
                    synced_2_with_1,
                    region.start - 1,
                )
            {
                region.start -= 1;
                absorbed = true;
            }
        }
        if absorbed && regions.len() > 1 {
            let mut write = 0usize;
            for read in 1..regions.len() {
                if regions[read].start < regions[write].end {
                    regions[write].end = regions[write].end.max(regions[read].end);
                } else {
                    write += 1;
                    regions[write] = regions[read];
                }
            }
            regions.truncate(write + 1);
        }
    }
}

/// Re-emits strictly validated 7-bit CSI SGR sequences (`ESC [ ... m`) wholly
/// contained in `buf[from..to]`.
fn reemit_validated_sgr(
    buf: &[u8],
    slots: &[EscapeSlot; 3],
    ground_sgr_segs: &[(u32, u32)],
    from: usize,
    to: usize,
    out: &mut Vec<u8>,
) {
    let a: &[(u32, u32)] = if slots[1].live {
        &slots[1].view.segs
    } else if slots[0].live {
        &slots[0].view.segs
    } else {
        &[]
    };
    let b = ground_sgr_segs;

    let mut ia = a.partition_point(|&(s, _)| (s as usize) < from);
    let mut ib = b.partition_point(|&(s, _)| (s as usize) < from);
    let mut last_end = from;

    loop {
        let next_a = a.get(ia).copied().filter(|&(s, _)| (s as usize) < to);
        let next_b = b.get(ib).copied().filter(|&(s, _)| (s as usize) < to);
        let (seg_start, seg_end) = match (next_a, next_b) {
            (Some(sa), Some(sb)) => {
                if sa <= sb {
                    ia += 1;
                    if sa == sb {
                        ib += 1;
                    }
                    sa
                } else {
                    ib += 1;
                    sb
                }
            }
            (Some(sa), None) => {
                ia += 1;
                sa
            }
            (None, Some(sb)) => {
                ib += 1;
                sb
            }
            (None, None) => break,
        };
        let (s, e) = (seg_start as usize, seg_end as usize);
        if s >= last_end && e <= to && is_validated_csi_sgr(&buf[s..e]) {
            out.extend_from_slice(&buf[s..e]);
            last_end = e;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_plain(
    buf: &[u8],
    slots: &[EscapeSlot; 3],
    synced_1_with_0: bool,
    synced_2_with_1: bool,
    ground_sgr_segs: &[(u32, u32)],
    emitted: usize,
    start: usize,
    end: usize,
    mask_boundary: usize,
    tail_mask_limit: usize,
    release: Option<Release>,
    continuing_masked_tail: bool,
    tail_masked: &mut bool,
    tail_masked_end: &mut usize,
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
            sync_out_states_from_slots(
                out_states,
                buf,
                slots,
                synced_1_with_0,
                synced_2_with_1,
                mask_from,
            );
        }
        *out_synced_with_slots = false;
        let out_before = out.len();
        if !*tail_masked {
            let needs_reset = any_escape_activity
                && needs_ground_reset_before_mask(
                    out_states,
                    buf,
                    slots,
                    synced_1_with_0,
                    synced_2_with_1,
                    mask_to,
                );
            if !(continuing_masked_tail && start <= emitted) {
                if needs_reset {
                    out.extend_from_slice(b"\x1b\\");
                }
                out.extend_from_slice(GENERIC_HIDDEN_MASK.as_bytes());
            } else if needs_reset {
                out.extend_from_slice(b"\x1b\\");
            }
            *tail_masked = true;
        }
        // Preserve trailing validated SGR sequences (such as `\x1b[0m`) inside the
        // masked tail so colour state does not bleed.
        reemit_validated_sgr(buf, slots, ground_sgr_segs, mask_from, mask_to, out);
        step_out_states(out_states, &out[out_before..], any_escape_activity);
        *tail_masked_end = (*tail_masked_end).max(mask_to);
    }
    if mask_to < end {
        out.extend_from_slice(&buf[mask_to..end]);
        if !*out_synced_with_slots {
            step_out_states(out_states, &buf[mask_to..end], any_escape_activity);
        }
    }
}

/// One-shot masking over an arbitrary byte slice, fed in bounded chunks so
/// peak heap stays low even on large inputs.
pub fn mask_bytes(patterns: &Arc<PatternSet>, input: &[u8]) -> Vec<u8> {
    if patterns.is_empty() || input.is_empty() {
        return input.to_vec();
    }
    let mut masker = Masker::with_capacity(
        Arc::clone(patterns),
        input.len().min(TARGET_RETAINED_BUF_CAP),
    );
    let mut out = Vec::with_capacity(input.len());
    masker.feed(input, &mut out);
    masker.finish(&mut out);
    out
}

/// One-shot masking over a UTF-8 string, borrowing when nothing is masked.
pub fn mask_str<'a>(patterns: &Arc<PatternSet>, input: &'a str) -> Cow<'a, str> {
    if patterns.is_empty() || input.is_empty() {
        return Cow::Borrowed(input);
    }
    let masked = mask_bytes(patterns, input.as_bytes());
    if masked == input.as_bytes() {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(String::from_utf8_lossy(&masked).into_owned())
    }
}
