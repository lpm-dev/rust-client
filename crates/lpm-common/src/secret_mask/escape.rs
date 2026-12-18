//! Byte-level VT500 terminal escape scanner for streaming secret masking.
//!
//! Operates directly over raw bytes so binary data and UTF-8 sequences split
//! across reads preserve exact byte offsets. Supports three terminal readings
//! (ESC-only, ESC + UTF-8 C1, and ESC + UTF-8 C1 + raw 8-bit C1) so escape
//! splits cannot smuggle a value past any terminal emulator.

use zeroize::Zeroize;

const BEL: u8 = 0x07;
const CAN: u8 = 0x18;
const SUB: u8 = 0x1a;
const ESC: u8 = 0x1b;
const DEL: u8 = 0x7f;

const MAX_RETAINED_VIEW_CAP: usize = 24 * 1024;
const TARGET_RETAINED_VIEW_CAP: usize = 16 * 1024;
const STATE_CHECKPOINT_STRIDE: u32 = 256;

const SEG_SC_MASK: u8 = 0x03;
const SEG_SC_NON_OSC: u8 = 1;
const SEG_SC_OSC: u8 = 2;
const SEG_OPEN_AT_EOF: u8 = 0x04;
const SEG_INITIAL_SC: u8 = 0x08;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum ParserMode {
    #[default]
    Ground,
    Esc,
    EscIntermediate,
    Csi,
    /// `true` for OSC (which BEL also terminates).
    StringControl(bool),
    /// ESC seen inside a string control; `\` finishes ST, anything else ends
    /// the string and begins a new ESC sequence.
    StringEscape(bool),
}

/// Byte-level escape parser state carried across buffer trims.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct EscapeState {
    mode: ParserMode,
    utf8_need: u8,
    pending_c2: bool,
    /// `true` when the pending `0xC2` arrived in `Esc` or `EscIntermediate`,
    /// where a non-C1 second byte breaks the escape sequence and emits text.
    pending_c2_breaks_esc: bool,
    utf8_c1: bool,
    raw_c1: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ByteClass {
    Text,
    Seq,
    PendingC2,
}

#[inline]
const fn c1_start(byte: u8) -> Option<ParserMode> {
    match byte {
        0x9b => Some(ParserMode::Csi),
        0x9d => Some(ParserMode::StringControl(true)),
        0x90 | 0x98 | 0x9e | 0x9f => Some(ParserMode::StringControl(false)),
        _ => None,
    }
}

#[inline]
fn utf8_continuations(byte: u8) -> u8 {
    match byte {
        0xc2..=0xdf => 1,
        0xe0..=0xef => 2,
        0xf0..=0xf4 => 3,
        _ => 0,
    }
}

impl EscapeState {
    #[inline]
    pub(crate) const fn reading(utf8_c1: bool, raw_c1: bool) -> Self {
        Self {
            mode: ParserMode::Ground,
            utf8_need: 0,
            pending_c2: false,
            pending_c2_breaks_esc: false,
            utf8_c1,
            raw_c1,
        }
    }

    #[inline]
    pub(crate) const fn is_ground(&self) -> bool {
        matches!(self.mode, ParserMode::Ground) && !self.pending_c2 && self.utf8_need == 0
    }

    /// Returns `true` when the parser is in `Ground` mode (not inside an escape
    /// header or string control), ignoring any in-progress multi-byte UTF-8
    /// text character.
    #[inline]
    pub(crate) const fn is_mode_ground(&self) -> bool {
        matches!(self.mode, ParserMode::Ground) && !self.pending_c2
    }

    /// Returns `true` when emitting an ASCII byte (such as `[` in `[hidden]`)
    /// from this state leaves the parser in `Ground` mode.
    #[inline]
    pub(crate) const fn is_ground_after_ascii_mask(&self) -> bool {
        matches!(self.mode, ParserMode::Ground)
    }

    #[inline]
    pub(crate) const fn is_in_escape_header(&self) -> bool {
        matches!(
            self.mode,
            ParserMode::Esc
                | ParserMode::EscIntermediate
                | ParserMode::Csi
                | ParserMode::StringEscape(_)
        )
    }

    #[inline]
    pub(crate) const fn string_control_kind(&self) -> Option<bool> {
        match self.mode {
            ParserMode::StringControl(is_osc) => Some(is_osc),
            _ => None,
        }
    }

    #[inline]
    pub(crate) const fn is_in_string_control(&self) -> bool {
        matches!(self.mode, ParserMode::StringControl(_))
    }

    #[inline]
    pub(crate) const fn has_pending_c2(&self) -> bool {
        self.pending_c2
    }

    #[inline]
    pub(crate) const fn resolves_pending_c2_to_c1(&self, byte: u8) -> bool {
        self.pending_c2
            && (c1_start(byte).is_some()
                || (byte == 0x9c && matches!(self.mode, ParserMode::StringControl(_))))
    }

    #[inline]
    pub(crate) const fn is_clean_byte_boundary(&self) -> bool {
        !self.pending_c2 && self.utf8_need == 0
    }

    #[inline]
    pub(crate) const fn is_utf8_c1_flag(&self) -> bool {
        self.utf8_c1
    }

    #[inline]
    pub(crate) const fn is_raw_c1_flag(&self) -> bool {
        self.raw_c1
    }

    /// Returns a copy of this state with different C1 reading flags, used when
    /// a C1 reading activates lazily after an ESC-only state was already
    /// carried across a buffer trim.
    #[inline]
    pub(crate) const fn with_flags(self, utf8_c1: bool, raw_c1: bool) -> Self {
        Self {
            utf8_c1,
            raw_c1,
            ..self
        }
    }

    #[inline]
    pub(crate) const fn same_mode_as(&self, other: &Self) -> bool {
        matches!(
            (self.mode, other.mode),
            (ParserMode::Ground, ParserMode::Ground)
                | (ParserMode::Esc, ParserMode::Esc)
                | (ParserMode::EscIntermediate, ParserMode::EscIntermediate)
                | (ParserMode::Csi, ParserMode::Csi)
                | (
                    ParserMode::StringControl(true),
                    ParserMode::StringControl(true)
                )
                | (
                    ParserMode::StringControl(false),
                    ParserMode::StringControl(false)
                )
                | (
                    ParserMode::StringEscape(true),
                    ParserMode::StringEscape(true)
                )
                | (
                    ParserMode::StringEscape(false),
                    ParserMode::StringEscape(false)
                )
        ) && self.pending_c2 == other.pending_c2
            && self.utf8_need == other.utf8_need
    }

    #[inline]
    pub(crate) const fn fresh(&self) -> Self {
        Self::reading(self.utf8_c1, self.raw_c1)
    }

    #[inline]
    fn in_state_class(&self) -> ByteClass {
        match self.mode {
            ParserMode::Ground => ByteClass::Text,
            _ => ByteClass::Seq,
        }
    }

    #[inline]
    fn after_esc(&mut self, byte: u8) -> ByteClass {
        match byte {
            b'[' => {
                self.mode = ParserMode::Csi;
                ByteClass::Seq
            }
            b']' => {
                self.mode = ParserMode::StringControl(true);
                ByteClass::Seq
            }
            b'P' | b'X' | b'^' | b'_' => {
                self.mode = ParserMode::StringControl(false);
                ByteClass::Seq
            }
            ESC | DEL => ByteClass::Seq,
            0x20..=0x2f => {
                self.mode = ParserMode::EscIntermediate;
                ByteClass::Seq
            }
            0x30..=0x7e => {
                self.mode = ParserMode::Ground;
                ByteClass::Seq
            }
            CAN | SUB => {
                self.mode = ParserMode::Ground;
                ByteClass::Seq
            }
            0x00..=0x1f => ByteClass::Text,
            _ => {
                if self.raw_c1
                    && let Some(next) = c1_start(byte)
                {
                    self.mode = next;
                    return ByteClass::Seq;
                }
                if byte == 0xc2 && self.utf8_c1 {
                    self.pending_c2 = true;
                    self.pending_c2_breaks_esc = true;
                    return ByteClass::PendingC2;
                }
                self.mode = ParserMode::Ground;
                self.utf8_need = utf8_continuations(byte);
                ByteClass::Text
            }
        }
    }

    #[inline]
    pub(crate) fn step(&mut self, byte: u8, resolved_c1: &mut bool) -> ByteClass {
        *resolved_c1 = false;
        if self.pending_c2 {
            let breaks_esc = self.pending_c2_breaks_esc;
            self.pending_c2 = false;
            self.pending_c2_breaks_esc = false;
            if let Some(next) = c1_start(byte) {
                *resolved_c1 = true;
                self.utf8_need = 0;
                self.mode = next;
                return ByteClass::Seq;
            }
            if byte == 0x9c && matches!(self.mode, ParserMode::StringControl(_)) {
                *resolved_c1 = true;
                self.utf8_need = 0;
                self.mode = ParserMode::Ground;
                return ByteClass::Seq;
            }
            if (0x80..=0xbf).contains(&byte) {
                self.utf8_need = 0;
                if breaks_esc {
                    self.mode = ParserMode::Ground;
                }
                return self.in_state_class();
            }
            if breaks_esc {
                self.mode = ParserMode::Ground;
            }
            self.utf8_need = 0;
        }
        if self.utf8_need > 0 {
            if (0x80..=0xbf).contains(&byte) {
                self.utf8_need -= 1;
                return self.in_state_class();
            }
            self.utf8_need = 0;
        }
        match self.mode {
            ParserMode::Ground => {
                if byte == ESC {
                    self.mode = ParserMode::Esc;
                    return ByteClass::Seq;
                }
                if self.raw_c1
                    && let Some(next) = c1_start(byte)
                {
                    self.mode = next;
                    return ByteClass::Seq;
                }
                if byte == 0xc2 && self.utf8_c1 {
                    self.pending_c2 = true;
                    return ByteClass::PendingC2;
                }
                self.utf8_need = utf8_continuations(byte);
                ByteClass::Text
            }
            ParserMode::Esc => self.after_esc(byte),
            ParserMode::EscIntermediate => match byte {
                0x20..=0x2f | DEL => ByteClass::Seq,
                0x30..=0x7e => {
                    self.mode = ParserMode::Ground;
                    ByteClass::Seq
                }
                ESC => {
                    self.mode = ParserMode::Esc;
                    ByteClass::Seq
                }
                CAN | SUB => {
                    self.mode = ParserMode::Ground;
                    ByteClass::Seq
                }
                0x00..=0x1f => ByteClass::Text,
                _ => {
                    if self.raw_c1
                        && let Some(next) = c1_start(byte)
                    {
                        self.mode = next;
                        return ByteClass::Seq;
                    }
                    if byte == 0xc2 && self.utf8_c1 {
                        self.pending_c2 = true;
                        self.pending_c2_breaks_esc = true;
                        return ByteClass::PendingC2;
                    }
                    self.mode = ParserMode::Ground;
                    self.utf8_need = utf8_continuations(byte);
                    ByteClass::Text
                }
            },
            ParserMode::Csi => match byte {
                0x40..=0x7e => {
                    self.mode = ParserMode::Ground;
                    ByteClass::Seq
                }
                0x20..=0x3f | DEL => ByteClass::Seq,
                ESC => {
                    self.mode = ParserMode::Esc;
                    ByteClass::Seq
                }
                CAN | SUB => {
                    self.mode = ParserMode::Ground;
                    ByteClass::Seq
                }
                0x00..=0x1f => ByteClass::Text,
                _ => {
                    if self.raw_c1
                        && let Some(next) = c1_start(byte)
                    {
                        self.mode = next;
                    } else if byte == 0xc2 && self.utf8_c1 {
                        self.pending_c2 = true;
                    } else {
                        self.utf8_need = utf8_continuations(byte);
                    }
                    ByteClass::Seq
                }
            },
            ParserMode::StringControl(osc) => match byte {
                ESC => {
                    self.mode = ParserMode::StringEscape(osc);
                    ByteClass::Seq
                }
                BEL if osc => {
                    self.mode = ParserMode::Ground;
                    ByteClass::Seq
                }
                0x9c if self.raw_c1 => {
                    self.mode = ParserMode::Ground;
                    ByteClass::Seq
                }
                CAN | SUB => {
                    self.mode = ParserMode::Ground;
                    ByteClass::Seq
                }
                0xc2 if self.utf8_c1 => {
                    self.pending_c2 = true;
                    ByteClass::Seq
                }
                _ => {
                    if self.raw_c1
                        && let Some(next) = c1_start(byte)
                    {
                        self.mode = next;
                        return ByteClass::Seq;
                    }
                    self.utf8_need = utf8_continuations(byte);
                    ByteClass::Seq
                }
            },
            ParserMode::StringEscape(_) => {
                if byte == b'\\' {
                    self.mode = ParserMode::Ground;
                    ByteClass::Seq
                } else {
                    self.mode = ParserMode::Esc;
                    self.after_esc(byte)
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct NonTextSpan {
    start: u32,
    end: u32,
    text_before: u32,
}

#[inline]
fn record_non_text(spans: &mut Vec<NonTextSpan>, offset: u32, text_before: u32) {
    if let Some(last) = spans.last_mut()
        && last.end == offset
    {
        last.end = offset + 1;
        return;
    }
    spans.push(NonTextSpan {
        start: offset,
        end: offset + 1,
        text_before,
    });
}

/// Escape-free projection of a raw byte buffer with an O(log escapes) reverse
/// offset map and exact `state_at` queries.
#[derive(Default)]
pub(crate) struct EscapeView {
    pub(crate) text: Vec<u8>,
    prefix_len: usize,
    /// Maximal contiguous spans of non-text (escape/control) bytes in `raw`,
    /// tagged with the count of `raw` text bytes emitted before each span.
    non_text_spans: Vec<NonTextSpan>,
    /// Closed/open non-Ground parser segments `(start, end)` where every closed
    /// segment leaves the parser in `initial.fresh()` (`is_ground()`) at `end`.
    pub(crate) segs: Vec<(u32, u32)>,
    seg_state: Vec<EscapeState>,
    /// Per-segment bitfield: low 2 bits encode uniform `StringControl` kind
    /// (`SEG_SC_NON_OSC` / `SEG_SC_OSC`), `SEG_OPEN_AT_EOF` marks an open final
    /// segment, and `SEG_INITIAL_SC` marks a segment that started in string
    /// control at offset 0.
    seg_flags: Vec<u8>,
    /// Periodic `(offset, state_at_offset)` checkpoints recorded inside long
    /// open escape/string segments so `state_at` stays O(1) even inside a
    /// 64 KiB unterminated string control.
    checkpoints: Vec<(u32, EscapeState)>,
}

impl Drop for EscapeView {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl EscapeView {
    pub(crate) fn build(&mut self, raw: &[u8], initial: EscapeState) {
        self.build_with_prefix(raw, initial, &[]);
    }

    pub(crate) fn build_with_prefix(
        &mut self,
        raw: &[u8],
        initial: EscapeState,
        carried_prefix: &[u8],
    ) {
        self.text.clear();
        self.prefix_len = carried_prefix.len();
        self.non_text_spans.clear();
        self.segs.clear();
        self.seg_state.clear();
        self.seg_flags.clear();
        self.checkpoints.clear();

        let needed_text = if initial.is_in_string_control() {
            self.prefix_len
        } else {
            raw.len().saturating_add(self.prefix_len)
        };
        if self.text.capacity() < needed_text {
            self.text.reserve_exact(needed_text - self.text.len());
        }
        if !carried_prefix.is_empty() {
            self.text.extend_from_slice(carried_prefix);
        }

        let mut state = initial;
        let mut open_seg: Option<u32> = None;
        let mut cur_uniform_sc: u8 = 0;
        let mut cur_initial_sc: u8 = 0;
        let mut last_cp: u32 = 0;
        if !initial.is_ground() {
            open_seg = Some(0);
            self.seg_state.push(initial);
            if initial.is_clean_byte_boundary() {
                match initial.mode {
                    ParserMode::StringControl(false) => {
                        cur_uniform_sc = SEG_SC_NON_OSC;
                        cur_initial_sc = SEG_INITIAL_SC;
                    }
                    ParserMode::StringControl(true) => {
                        cur_uniform_sc = SEG_SC_OSC;
                        cur_initial_sc = SEG_INITIAL_SC;
                    }
                    _ => {}
                }
            }
        }
        let mut pending_c2: Option<(u32, EscapeState)> = None;
        let mut resolved_c1 = false;

        let mut index = 0usize;
        while index < raw.len() {
            if !state.raw_c1 && open_seg.is_none() && pending_c2.is_none() && state.is_ground() {
                let next = if state.utf8_c1 {
                    memchr::memchr2(ESC, 0xc2, &raw[index..])
                } else {
                    memchr::memchr(ESC, &raw[index..])
                };
                let end = match next {
                    Some(rel) => index + rel,
                    None => raw.len(),
                };
                if end > index {
                    self.text.extend_from_slice(&raw[index..end]);
                    if raw[end - 1] >= 0x80 {
                        let mut lead_pos = end - 1;
                        while lead_pos > index
                            && (0x80..=0xbf).contains(&raw[lead_pos])
                            && (end - 1 - lead_pos) < 3
                        {
                            lead_pos -= 1;
                        }
                        let conts = (end - 1 - lead_pos) as u8;
                        state.utf8_need = utf8_continuations(raw[lead_pos]).saturating_sub(conts);
                    }
                    index = end;
                    if index == raw.len() {
                        break;
                    }
                }
            }
            loop {
                let byte = raw[index];
                let offset = index as u32;
                index += 1;
                let prev_state = state;
                let class = state.step(byte, &mut resolved_c1);

                if let Some((c2_pos, state_before_c2)) = pending_c2.take() {
                    let raw_text_len = (self.text.len() - self.prefix_len) as u32;
                    if resolved_c1 {
                        record_non_text(&mut self.non_text_spans, c2_pos, raw_text_len);
                        if open_seg.is_none() {
                            open_seg = Some(c2_pos);
                            last_cp = c2_pos;
                            self.seg_state.push(state_before_c2);
                            cur_initial_sc = 0;
                            cur_uniform_sc = match state.mode {
                                ParserMode::StringControl(false) => SEG_SC_NON_OSC,
                                ParserMode::StringControl(true) => SEG_SC_OSC,
                                _ => 0,
                            };
                        } else {
                            cur_uniform_sc = 0;
                        }
                    } else {
                        self.text.push(0xc2);
                        if open_seg.is_some() {
                            cur_uniform_sc = 0;
                        }
                    }
                }

                match class {
                    ByteClass::PendingC2 => {
                        pending_c2 = Some((offset, prev_state));
                    }
                    ByteClass::Seq => {
                        let raw_text_len = (self.text.len() - self.prefix_len) as u32;
                        record_non_text(&mut self.non_text_spans, offset, raw_text_len);
                        if let Some(start) = open_seg {
                            if cur_uniform_sc == 3 {
                                cur_uniform_sc = if offset == start + 1 {
                                    match state.mode {
                                        ParserMode::StringControl(false) => SEG_SC_NON_OSC,
                                        ParserMode::StringControl(true) => SEG_SC_OSC,
                                        _ => 0,
                                    }
                                } else {
                                    0
                                };
                            } else if cur_uniform_sc == SEG_SC_NON_OSC
                                || cur_uniform_sc == SEG_SC_OSC
                            {
                                let expected_osc = cur_uniform_sc == SEG_SC_OSC;
                                if !matches!(
                                    state.mode,
                                    ParserMode::StringControl(o) | ParserMode::StringEscape(o) if o == expected_osc
                                ) {
                                    cur_uniform_sc = 0;
                                }
                            }
                        } else {
                            open_seg = Some(offset);
                            last_cp = offset;
                            self.seg_state.push(prev_state);
                            cur_initial_sc = 0;
                            cur_uniform_sc = match state.mode {
                                ParserMode::StringControl(false) => SEG_SC_NON_OSC,
                                ParserMode::StringControl(true) => SEG_SC_OSC,
                                ParserMode::Esc => 3, // awaiting 2nd byte at `offset + 1`
                                _ => 0,
                            };
                        }

                        if state.is_ground()
                            && let Some(start) = open_seg.take()
                        {
                            let tag = if cur_uniform_sc <= SEG_SC_OSC {
                                cur_uniform_sc | cur_initial_sc
                            } else {
                                0
                            };
                            self.segs.push((start, offset + 1));
                            self.seg_flags.push(tag);
                            cur_uniform_sc = 0;
                            cur_initial_sc = 0;
                            break;
                        } else if open_seg.is_some()
                            && pending_c2.is_none()
                            && offset + 1 >= last_cp + STATE_CHECKPOINT_STRIDE
                        {
                            let next_off = offset + 1;
                            self.checkpoints.push((next_off, state));
                            last_cp = next_off;
                        }
                    }
                    ByteClass::Text => {
                        self.text.push(byte);
                        if let Some(start) = open_seg {
                            cur_uniform_sc = 0;
                            if state.is_ground() {
                                open_seg = None;
                                self.segs.push((start, offset + 1));
                                self.seg_flags.push(0);
                                cur_initial_sc = 0;
                                break;
                            } else if pending_c2.is_none()
                                && offset + 1 >= last_cp + STATE_CHECKPOINT_STRIDE
                            {
                                let next_off = offset + 1;
                                self.checkpoints.push((next_off, state));
                                last_cp = next_off;
                            }
                        } else if !state.raw_c1 && state.is_ground() {
                            break;
                        }
                    }
                }
                if index >= raw.len() {
                    break;
                }
            }
        }

        let len = raw.len() as u32;
        if let Some((c2_pos, state_before_c2)) = pending_c2 {
            let raw_text_len = (self.text.len() - self.prefix_len) as u32;
            record_non_text(&mut self.non_text_spans, c2_pos, raw_text_len);
            if open_seg.is_none() {
                open_seg = Some(c2_pos);
                self.seg_state.push(state_before_c2);
                cur_uniform_sc = 0;
                cur_initial_sc = 0;
            } else {
                cur_uniform_sc = 0;
            }
        }
        if let Some(start) = open_seg {
            let tag = if cur_uniform_sc <= SEG_SC_OSC {
                cur_uniform_sc | cur_initial_sc | SEG_OPEN_AT_EOF
            } else {
                SEG_OPEN_AT_EOF
            };
            self.segs.push((start, len));
            self.seg_flags.push(tag);
        }
        debug_assert_eq!(self.segs.len(), self.seg_state.len());
        debug_assert_eq!(self.segs.len(), self.seg_flags.len());
    }

    #[inline]
    pub(crate) const fn prefix_len(&self) -> usize {
        self.prefix_len
    }

    /// Returns the raw start offset of the trailing open escape segment if one
    /// reaches the end of `raw`.
    #[inline]
    pub(crate) fn last_open_seg_start(&self) -> Option<usize> {
        let last_flags = *self.seg_flags.last()?;
        if (last_flags & SEG_OPEN_AT_EOF) != 0 {
            Some(self.segs.last()?.0 as usize)
        } else {
            None
        }
    }

    /// Maps an index in `self.text` back to its byte offset in `raw` (returning
    /// `0` for carried prefix bytes before `self.prefix_len`).
    #[inline]
    pub(crate) fn raw_of_text(&self, text_idx: usize) -> usize {
        if text_idx < self.prefix_len {
            return 0;
        }
        let rel = (text_idx - self.prefix_len) as u32;
        let k = self
            .non_text_spans
            .partition_point(|s| s.text_before <= rel);
        if k == 0 {
            rel as usize
        } else {
            let prev = self.non_text_spans[k - 1];
            (prev.end + (rel - prev.text_before)) as usize
        }
    }

    /// Returns the number of `raw` text bytes (excluding any carried prefix)
    /// that originated before raw offset `raw_cut`.
    #[inline]
    pub(crate) fn raw_text_before_cut(&self, raw_cut: usize) -> usize {
        let cut = raw_cut as u32;
        let k = self.non_text_spans.partition_point(|s| s.start < cut);
        if k == 0 {
            raw_cut
        } else {
            let prev = self.non_text_spans[k - 1];
            if cut <= prev.end {
                prev.text_before as usize
            } else {
                (prev.text_before + (cut - prev.end)) as usize
            }
        }
    }

    pub(crate) fn state_at(&self, raw: &[u8], initial: EscapeState, pos: usize) -> EscapeState {
        if pos == 0 {
            return initial;
        }
        let target = pos as u32;
        let idx = self.segs.partition_point(|&(start, _)| start < target);
        if idx > 0 {
            let seg_idx = idx - 1;
            let (start, end) = self.segs[seg_idx];
            let flags = self.seg_flags[seg_idx];
            if target < end || (target == end && (flags & SEG_OPEN_AT_EOF) != 0) {
                let sc_tag = flags & SEG_SC_MASK;
                let min_pos = if (flags & SEG_INITIAL_SC) != 0 {
                    1
                } else {
                    start as usize + 2
                };
                if (sc_tag == SEG_SC_NON_OSC || sc_tag == SEG_SC_OSC)
                    && pos >= min_pos
                    && (0x20..0x7f).contains(&raw[pos - 1])
                {
                    return EscapeState {
                        mode: ParserMode::StringControl(sc_tag == SEG_SC_OSC),
                        utf8_need: 0,
                        pending_c2: false,
                        pending_c2_breaks_esc: false,
                        utf8_c1: initial.utf8_c1,
                        raw_c1: initial.raw_c1,
                    };
                }
                let mut replay_from = start as usize;
                let mut state = self.seg_state[seg_idx];
                if pos - replay_from > STATE_CHECKPOINT_STRIDE as usize
                    && !self.checkpoints.is_empty()
                {
                    let cp_idx = self.checkpoints.partition_point(|&(off, _)| off <= target);
                    if cp_idx > 0 {
                        let (cp_off, cp_state) = self.checkpoints[cp_idx - 1];
                        if cp_off >= start {
                            replay_from = cp_off as usize;
                            state = cp_state;
                        }
                    }
                }
                let mut resolved = false;
                for &byte in &raw[replay_from..pos] {
                    state.step(byte, &mut resolved);
                }
                return state;
            }
        }
        // Outside escape segments the parser is guaranteed to be in `Ground`
        // mode (every closed segment ends in `initial.fresh()`), so only the
        // trailing 1..=3 bytes can leave `pending_c2` or `utf8_need` non-zero.
        let mut state = initial.fresh();
        let last = raw[pos - 1];
        if last >= 0x80 {
            let seg_floor = if idx > 0 {
                self.segs[idx - 1].1 as usize
            } else {
                0
            };
            if last == 0xc2 && initial.utf8_c1 {
                state.pending_c2 = true;
            } else if (0xc2..=0xf4).contains(&last) {
                state.utf8_need = utf8_continuations(last);
            } else if (0x80..=0xbf).contains(&last) {
                let mut lead_pos = pos - 1;
                let floor = pos.saturating_sub(3).max(seg_floor);
                while lead_pos > floor && (0x80..=0xbf).contains(&raw[lead_pos]) {
                    lead_pos -= 1;
                }
                let lead = raw[lead_pos];
                if (0xc2..=0xf4).contains(&lead) && !(lead == 0xc2 && initial.utf8_c1) {
                    let conts = (pos - 1 - lead_pos) as u8;
                    state.utf8_need = utf8_continuations(lead).saturating_sub(conts);
                }
            }
        }
        state
    }

    #[cfg(test)]
    pub(crate) fn retained_capacity(&self) -> usize {
        self.text.capacity()
            + self.non_text_spans.capacity() * std::mem::size_of::<NonTextSpan>()
            + self.segs.capacity() * std::mem::size_of::<(u32, u32)>()
            + self.seg_state.capacity() * std::mem::size_of::<EscapeState>()
            + self.seg_flags.capacity()
            + self.checkpoints.capacity() * std::mem::size_of::<(u32, EscapeState)>()
    }

    pub(crate) fn shrink_if_oversized(&mut self) {
        if self.text.capacity() > MAX_RETAINED_VIEW_CAP {
            self.text.zeroize();
            self.text.clear();
            self.text.shrink_to(TARGET_RETAINED_VIEW_CAP);
        }
        if self.non_text_spans.capacity() > 512 {
            self.non_text_spans.clear();
            self.non_text_spans.shrink_to(128);
        }
        if self.segs.capacity() > 512 {
            self.segs.clear();
            self.segs.shrink_to(128);
        }
        if self.seg_state.capacity() > 512 {
            self.seg_state.clear();
            self.seg_state.shrink_to(128);
        }
        if self.seg_flags.capacity() > 512 {
            self.seg_flags.clear();
            self.seg_flags.shrink_to(128);
        }
        if self.checkpoints.capacity() > 256 {
            self.checkpoints.clear();
            self.checkpoints.shrink_to(64);
        }
    }
}

/// Returns `true` strictly for self-contained 7-bit CSI SGR colour/style
/// sequences (`ESC [ <params> m`) that carry no payload text and cannot render
/// visible text or open/terminate a string control in any reading.
#[inline]
pub(crate) fn is_validated_csi_sgr(seq: &[u8]) -> bool {
    let Some(rest) = seq.strip_prefix(b"\x1b[") else {
        return false;
    };
    let Some(params) = rest.strip_suffix(b"m") else {
        return false;
    };
    params.len() <= 64
        && params
            .iter()
            .all(|&b| b.is_ascii_digit() || b == b';' || b == b':')
}

/// Returns `true` when `buf` contains any escape introducer or C1 control
/// byte that requires escape-aware scanning. Pure ASCII buffers short-circuit
/// after a single `ESC` scan via SIMD `is_ascii()`.
#[inline]
pub(crate) fn has_escape_activity(buf: &[u8]) -> bool {
    if has_esc(buf) {
        return true;
    }
    if buf.is_ascii() {
        return false;
    }
    has_utf8_c1(buf) || has_raw_c1(buf)
}

/// Single-pass escape check for valid UTF-8 buffers: valid UTF-8 cannot contain
/// unpaired raw 8-bit C1 bytes, so only `ESC` (`0x1b`) and UTF-8 C1 (`0xc2`
/// followed by `0x80..=0x9f` or EOF) can trigger escape handling.
#[inline]
pub(crate) fn has_utf8_escape_activity(buf: &[u8]) -> bool {
    let mut at = 0;
    while let Some(rel) = memchr::memchr2(ESC, 0xc2, &buf[at..]) {
        let idx = at + rel;
        if buf[idx] == ESC {
            return true;
        }
        match buf.get(idx + 1) {
            None => return true,
            Some(&next) if (0x80..=0x9f).contains(&next) => return true,
            _ => at = idx + 1,
        }
    }
    false
}

/// Returns `true` when `buf` contains an ASCII ESC introducer (`0x1b`).
#[inline]
pub(crate) fn has_esc(buf: &[u8]) -> bool {
    memchr::memchr(ESC, buf).is_some()
}

/// Returns `true` when `buf` contains a UTF-8 C1 control (`C2 80..=9F`) or
/// ends on a trailing `0xC2` whose next byte might form one.
#[inline]
pub(crate) fn has_utf8_c1(buf: &[u8]) -> bool {
    let mut at = 0;
    while let Some(rel) = memchr::memchr(0xc2, &buf[at..]) {
        let idx = at + rel;
        match buf.get(idx + 1) {
            None => return true,
            Some(&next) if (0x80..=0x9f).contains(&next) => return true,
            _ => at = idx + 1,
        }
    }
    false
}

/// Returns `true` when `buf` contains a raw 8-bit C1 introducer or terminator
/// (`0x90`, `0x98`, `0x9b`, `0x9c`, `0x9d`, `0x9e`, `0x9f`) outside valid
/// UTF-8.
///
/// Validates only the 2–4 byte UTF-8 window around each matching byte instead
/// of re-scanning the whole buffer so non-ASCII UTF-8 text stays fast.
#[inline]
pub(crate) fn has_raw_c1(buf: &[u8]) -> bool {
    has_unpaired_raw_c1_in_set(buf, 0x9b, 0x9d, 0x90)
        || has_unpaired_raw_c1_in_set(buf, 0x98, 0x9e, 0x9f)
        || has_unpaired_raw_c1_byte(buf, 0x9c)
}

#[inline]
fn has_unpaired_raw_c1_in_set(buf: &[u8], a: u8, b: u8, c: u8) -> bool {
    let mut at = 0;
    while let Some(rel) = memchr::memchr3(a, b, c, &buf[at..]) {
        let idx = at + rel;
        if !is_valid_utf8_continuation(buf, idx) {
            return true;
        }
        at = idx + 1;
    }
    false
}

#[inline]
fn has_unpaired_raw_c1_byte(buf: &[u8], needle: u8) -> bool {
    let mut at = 0;
    while let Some(rel) = memchr::memchr(needle, &buf[at..]) {
        let idx = at + rel;
        if !is_valid_utf8_continuation(buf, idx) {
            return true;
        }
        at = idx + 1;
    }
    false
}

#[inline]
fn is_valid_utf8_continuation(buf: &[u8], idx: usize) -> bool {
    let mut start = idx;
    let floor = idx.saturating_sub(3);
    while start > floor {
        start -= 1;
        let lead = buf[start];
        if !(0x80..=0xbf).contains(&lead) {
            let expected = match lead {
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => return false,
            };
            if idx - start >= expected {
                return false;
            }
            let end = start + expected;
            if let Some(slice) = buf.get(start..end) {
                return std::str::from_utf8(slice).is_ok();
            }
            return match std::str::from_utf8(&buf[start..]) {
                Ok(_) => true,
                Err(err) => err.error_len().is_none(),
            };
        }
    }
    false
}
