//! Streaming secret masker built on a single Standard `ContiguousNFA`.
//!
//! Uses union semantics across all matching variants and up to three terminal
//! escape readings (ESC-only, + UTF-8 C1, + raw 8-bit C1), with hold-back
//! computed in one linear pass from a compact trie-node depth table.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use aho_corasick::automaton::{Automaton, OverlappingState};
use aho_corasick::nfa::contiguous;
use aho_corasick::{Anchored, Input, MatchKind};
use zeroize::Zeroize;

use super::display::GENERIC_HIDDEN_MASK;
use super::escape::{EscapeState, EscapeView, has_esc, has_raw_c1, has_utf8_c1};
use super::variants::{
    MIN_PATTERN_BYTES, PatternInfo, PrefixTarget, SecretInput, build_variants, is_any_b64_char,
    is_b64_char,
};

/// Bytes of already-emitted context retained before the hold point for
/// word-boundary checks, base64 left widening, and UTF-8 / C2 continuity.
const CONTEXT_KEEP_BYTES: usize = 4;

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
}

/// Compiled, immutable secret pattern set shared across streams via `Arc`.
pub struct PatternSet {
    nfa: contiguous::NFA,
    /// Sorted `(state_id, depth)` entries for every trie node reached from the
    /// anchored start state. Looked up once per chunk in `partial_start`.
    depth_table: Vec<(u32, u16)>,
    infos: Vec<PatternInfo>,
    masks: Vec<Vec<u8>>,
    prefix_pool: Vec<PrefixTarget>,
    max_len: usize,
    has_b64: bool,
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
            .build(&built.patterns)
            .expect("building standard ContiguousNFA from bounded secret patterns");

        let total_pattern_bytes: usize = built.patterns.iter().map(Vec::len).sum();
        let mut pairs: Vec<(u32, u16)> = Vec::with_capacity(total_pattern_bytes);
        if !built.patterns.is_empty() {
            let anchored = nfa
                .start_state(Anchored::Yes)
                .expect("ContiguousNFA supports anchored start");
            let unanchored = nfa
                .start_state(Anchored::No)
                .expect("ContiguousNFA supports unanchored start");

            // Record the depth of every proper-prefix trie node first. A leaf
            // state cannot extend into a longer pattern itself; its hold-back
            // depth is the depth of its longest proper-prefix suffix.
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
            // failure links directly to the longest matching proper suffix in
            // one linear pass; only if that suffix is itself another leaf do we
            // step past its start byte and repeat.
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
                let pattern = &built.patterns[pat_idx];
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

        let max_pat_len = built.patterns.iter().map(Vec::len).max().unwrap_or(0);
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
        };

        Arc::new(Self {
            nfa,
            depth_table: pairs,
            infos: built.infos,
            masks: built.masks,
            prefix_pool: built.prefix_pool,
            max_len,
            has_b64,
            stats,
        })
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

    /// Returns `true` if `haystack` contains any indexed secret pattern under
    /// the same word-boundary and variant rules as streaming masking.
    ///
    /// Used for the public-key taint check so a public variable holding a
    /// hidden secret is treated as hidden.
    pub fn contains_secret(&self, haystack: &[u8]) -> bool {
        if self.is_empty() || haystack.len() < MIN_PATTERN_BYTES {
            return false;
        }
        let mut commits = Vec::new();
        self.collect_commits(haystack, None, true, &mut commits);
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
    fn is_word_byte(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
    }

    fn boundary_ok(view: &[u8], left: Option<u8>, start: usize, end: usize, eof: bool) -> bool {
        let pat_first = view[start];
        let pat_last = view[end - 1];
        let left_byte = if start == 0 {
            left
        } else {
            Some(view[start - 1])
        };
        let left_ok =
            !Self::is_word_byte(pat_first) || left_byte.is_none_or(|b| !Self::is_word_byte(b));
        let right_ok = !Self::is_word_byte(pat_last)
            || match view.get(end) {
                Some(&b) => !Self::is_word_byte(b),
                None => eof,
            };
        left_ok && right_ok
    }

    /// Collects all decided matches in `view` using union semantics and returns
    /// the earliest byte offset where an undecided partial match begins.
    fn collect_commits(
        &self,
        view: &[u8],
        left: Option<u8>,
        flush: bool,
        out: &mut Vec<Commit>,
    ) -> usize {
        out.clear();
        let len = view.len();
        if self.is_empty() || len == 0 {
            return len;
        }
        let mut hold = self.partial_start(view, 0);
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
                let pending_right =
                    end + usize::from(info.right_context) > len || (end == len && !info.leaf);
                if !flush && pending_right {
                    hold = hold.min(start);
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
                    out.push(Commit {
                        start: s,
                        end: e,
                        key: info.key,
                    });
                }
            }

            let target_range = info.prefix_targets.start as usize..info.prefix_targets.end as usize;
            if !target_range.is_empty() {
                for target in &self.prefix_pool[target_range] {
                    let mut e = end;
                    let target_bytes = target.full.as_slice();
                    while e < len
                        && (e - start) < target_bytes.len()
                        && view[e] == target_bytes[e - start]
                    {
                        e += 1;
                    }
                    if !flush && e == len && (e - start) < target_bytes.len() {
                        hold = hold.min(start);
                    } else {
                        out.push(Commit {
                            start,
                            end: e,
                            key: target.key,
                        });
                    }
                }
            }
        }

        if self.has_b64 && hold < len && hold > 0 && is_any_b64_char(view[hold - 1]) {
            hold -= 1;
        }
        hold
    }
}

#[derive(Clone, Copy, Debug)]
struct Commit {
    start: usize,
    end: usize,
    key: u32,
}

/// How an idle or end-of-stream release emits bytes still held in the buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// Emit held bytes verbatim (fresh keystroke echo or `< 4`-byte partial).
    Raw,
    /// Replace the held partial tail with `[hidden]`.
    Masked,
}

struct EscapeSlot {
    view: EscapeView,
    carried_state: Option<EscapeState>,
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
    partial_at: usize,
    emitted: usize,
    masked_upto: usize,
    left: Option<u8>,
    min_hold: usize,
    slots: [EscapeSlot; 3],
    raw_commits: Vec<Commit>,
    all_commits: Vec<Commit>,
    regions: Vec<Commit>,
}

impl Drop for MaskerState {
    fn drop(&mut self) {
        self.buf.zeroize();
        for slot in &mut self.slots {
            slot.view.text.zeroize();
        }
    }
}

/// Stateful streaming masker for a single byte stream (stdout, stderr, or pty).
///
/// Zeroizes internal buffers on drop so partial secret bytes do not remain on
/// the heap.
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
        Self::with_capacity(patterns, 16 * 1024)
    }

    /// Creates a new streaming masker with an explicit initial buffer capacity.
    pub fn with_capacity(patterns: Arc<PatternSet>, capacity: usize) -> Self {
        Self {
            patterns,
            state: MaskerState {
                buf: Vec::with_capacity(capacity),
                partial_at: 0,
                emitted: 0,
                masked_upto: 0,
                left: None,
                min_hold: 0,
                slots: [
                    EscapeSlot::new(false, false),
                    EscapeSlot::new(true, false),
                    EscapeSlot::new(true, true),
                ],
                raw_commits: Vec::new(),
                all_commits: Vec::new(),
                regions: Vec::new(),
            },
        }
    }

    /// Configures the minimum partial-match length held back during active
    /// typing. Setting this to `4` while the user is typing lets 1–3 byte
    /// keystroke echoes pass through immediately while keeping continuation
    /// masking intact.
    #[inline]
    pub fn set_min_hold(&mut self, bytes: usize) {
        self.state.min_hold = bytes;
    }

    /// Bytes received that have not yet been emitted.
    #[inline]
    pub fn pending(&self) -> usize {
        self.state.buf.len().saturating_sub(self.state.emitted)
    }

    /// Total byte length of the active partial match, including any leading
    /// bytes already emitted by an earlier idle release.
    ///
    /// Callers deciding between [`Release::Raw`] and [`Release::Masked`] must
    /// check this value (not [`Self::pending`]) so a value trickling out one
    /// byte per timer tick cannot bypass the 4-byte threshold.
    #[inline]
    pub fn partial_len(&self) -> usize {
        let len = self.state.buf.len();
        len.saturating_sub(self.state.partial_at.min(len))
    }

    /// Feeds the next chunk of raw stream bytes and appends masked output to
    /// `out`.
    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        if chunk.is_empty() {
            return;
        }
        if self.patterns.is_empty() {
            out.extend_from_slice(chunk);
            return;
        }
        self.state.buf.extend_from_slice(chunk);
        self.process(None, out);
    }

    /// Releases bytes currently held for an unresolved partial match without
    /// discarding matching context, so a secret that completes later is still
    /// masked.
    pub fn release(&mut self, how: Release, out: &mut Vec<u8>) {
        if self.patterns.is_empty() || self.pending() == 0 {
            return;
        }
        self.process(Some(how), out);
    }

    /// Finishes the stream, flushing any remaining bytes. Held partials of 4 or
    /// more total bytes are released as `[hidden]`; shorter tails go out raw.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if self.patterns.is_empty() {
            return;
        }
        self.process(None, out);
        if self.pending() > 0 {
            let how = if self.partial_len() < MIN_PATTERN_BYTES {
                Release::Raw
            } else {
                Release::Masked
            };
            self.process(Some(how), out);
        }
        self.state.buf.zeroize();
        self.state.buf.clear();
        self.state.emitted = 0;
        self.state.partial_at = 0;
        self.state.masked_upto = 0;
        self.state.left = None;
        for slot in &mut self.state.slots {
            slot.carried_state = None;
        }
    }

    fn process(&mut self, release: Option<Release>, out: &mut Vec<u8>) {
        let ps = &*self.patterns;
        let st = &mut self.state;
        let flush = release.is_some();
        let len = st.buf.len();
        if len == st.emitted {
            return;
        }

        let mut hold = ps.collect_commits(&st.buf, st.left, flush, &mut st.raw_commits);

        let needs_reading = [has_esc(&st.buf), has_utf8_c1(&st.buf), has_raw_c1(&st.buf)];

        for (idx, slot) in st.slots.iter_mut().enumerate() {
            slot.live = false;
            slot.commits.clear();
            if !(needs_reading[idx] || slot.carried_state.is_some()) {
                continue;
            }
            let initial = slot.initial_state();
            slot.view.build(&st.buf, initial);
            if slot.view.segs.is_empty() {
                continue;
            }
            slot.live = true;
            let text_hold = ps.collect_commits(&slot.view.text, st.left, flush, &mut slot.commits);
            let map = &slot.view.map;
            let raw_hold = if text_hold >= map.len() {
                len
            } else {
                map[text_hold] as usize
            };
            hold = hold.min(raw_hold);
            for commit in &mut slot.commits {
                commit.start = map[commit.start] as usize;
                commit.end = map[commit.end - 1] as usize + 1;
            }
        }

        if !flush && st.min_hold > 0 && len.saturating_sub(hold.min(len)) < st.min_hold {
            hold = len;
        }

        st.all_commits.clear();
        st.all_commits.extend_from_slice(&st.raw_commits);
        for slot in &st.slots {
            st.all_commits.extend_from_slice(&slot.commits);
        }
        st.all_commits
            .sort_unstable_by_key(|c| (c.start, std::cmp::Reverse(c.end)));

        st.regions.clear();
        for &commit in &st.all_commits {
            match st.regions.last_mut() {
                Some(last) if commit.start < last.end => {
                    last.end = last.end.max(commit.end);
                }
                _ => st.regions.push(commit),
            }
        }

        let mut emit_boundary = hold;
        if !flush {
            let mut keep = st.regions.len();
            for (i, region) in st.regions.iter().enumerate() {
                if region.end <= hold {
                    continue;
                }
                if region.start > hold {
                    keep = i;
                    break;
                }
                if hold - region.start <= ps.max_len {
                    emit_boundary = region.start;
                    keep = i;
                    break;
                }
                emit_boundary = emit_boundary.max(region.end);
            }
            st.regions.truncate(keep);
        } else {
            for region in &st.regions {
                if region.start <= emit_boundary && region.end > emit_boundary {
                    emit_boundary = region.end;
                }
            }
        }

        let trim_anchor = hold.min(emit_boundary);
        let emit_boundary = emit_boundary.max(st.emitted).min(len);
        let end = if flush { len } else { emit_boundary };

        let continuing_masked_partial =
            st.masked_upto >= st.emitted && st.emitted > 0 && hold < st.emitted;

        let mut pos = st.emitted;
        let mut tail_masked = false;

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
                    st.emitted,
                    pos,
                    region.start,
                    emit_boundary,
                    release,
                    continuing_masked_partial,
                    &mut tail_masked,
                    out,
                );
            }
            let from = region.start.max(st.emitted);
            let already_covered = region.start < st.emitted && st.masked_upto >= st.emitted;
            let covered_by_tail = tail_masked && region.start >= emit_boundary;
            if !already_covered && !covered_by_tail {
                out.extend_from_slice(&ps.masks[region.key as usize]);
            }

            if st.slots[0].live {
                // Re-emit ESC-reading escape sequences swallowed by the mask so
                // terminal colours stay intact, masking any value inside their
                // payload (such as OSC 8 links or window titles).
                let segs = &st.slots[0].view.segs;
                let first = segs.partition_point(|&(s, _)| (s as usize) < from);
                for &(seg_start, seg_end) in &segs[first..] {
                    let (seg_start, seg_end) = (seg_start as usize, seg_end as usize);
                    if seg_start >= region.end {
                        break;
                    }
                    if seg_end > region.end {
                        continue;
                    }
                    let mut cursor = seg_start;
                    for raw_commit in st
                        .raw_commits
                        .iter()
                        .filter(|c| c.start >= seg_start && c.end <= seg_end)
                    {
                        if raw_commit.start >= cursor {
                            out.extend_from_slice(&st.buf[cursor..raw_commit.start]);
                            out.extend_from_slice(&ps.masks[raw_commit.key as usize]);
                            cursor = raw_commit.end;
                        }
                    }
                    out.extend_from_slice(&st.buf[cursor..seg_end]);
                }
            }

            st.masked_upto = st.masked_upto.max(region.end);
            pos = region.end;
        }

        if pos < end {
            emit_plain(
                &st.buf,
                st.emitted,
                pos,
                end,
                emit_boundary,
                release,
                continuing_masked_partial,
                &mut tail_masked,
                out,
            );
            pos = end;
        }
        if tail_masked {
            st.masked_upto = len;
        }

        st.emitted = st.emitted.max(pos).max(emit_boundary.min(end));
        st.partial_at = hold.min(len);

        let anchor = trim_anchor.min(len);
        let mut cut = anchor.saturating_sub(CONTEXT_KEEP_BYTES).min(st.emitted);
        while cut > 0
            && (0x80..=0xbf).contains(&st.buf[cut])
            && anchor - cut < CONTEXT_KEEP_BYTES + 3
        {
            cut -= 1;
        }
        if cut > 0 {
            for slot in &mut st.slots {
                slot.carried_state = if slot.live {
                    let next = slot.view.state_at(&st.buf, slot.initial_state(), cut);
                    (!next.is_ground()).then_some(next)
                } else if let Some(initial) = slot.carried_state {
                    let mut next = initial;
                    let mut resolved = false;
                    for &byte in &st.buf[..cut] {
                        next.step(byte, &mut resolved);
                    }
                    (!next.is_ground()).then_some(next)
                } else {
                    None
                };
            }
            st.left = Some(st.buf[cut - 1]);
            st.buf.drain(..cut);
            st.emitted -= cut;
            st.partial_at = st.partial_at.saturating_sub(cut);
            st.masked_upto = st.masked_upto.saturating_sub(cut);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_plain(
    buf: &[u8],
    emitted: usize,
    start: usize,
    end: usize,
    emit_boundary: usize,
    release: Option<Release>,
    continuing_masked_partial: bool,
    tail_masked: &mut bool,
    out: &mut Vec<u8>,
) {
    if end <= emit_boundary || release != Some(Release::Masked) {
        out.extend_from_slice(&buf[start..end]);
        return;
    }
    if start < emit_boundary {
        out.extend_from_slice(&buf[start..emit_boundary]);
    }
    if !*tail_masked {
        if !(continuing_masked_partial && start <= emitted) {
            out.extend_from_slice(GENERIC_HIDDEN_MASK.as_bytes());
        }
        *tail_masked = true;
    }
}

/// One-shot masking over an arbitrary byte slice.
pub fn mask_bytes(patterns: &Arc<PatternSet>, input: &[u8]) -> Vec<u8> {
    if patterns.is_empty() || input.is_empty() {
        return input.to_vec();
    }
    let mut masker = Masker::with_capacity(Arc::clone(patterns), input.len().min(64 * 1024));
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
