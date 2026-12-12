//! Byte-level VT500 terminal escape scanner for streaming secret masking.
//!
//! Operates directly over raw bytes so binary data and UTF-8 sequences split
//! across reads preserve exact byte offsets. Supports three terminal readings
//! (ESC-only, ESC + UTF-8 C1, and ESC + UTF-8 C1 + raw 8-bit C1) so escape
//! splits cannot smuggle a value past any terminal emulator.

const BEL: u8 = 0x07;
const CAN: u8 = 0x18;
const SUB: u8 = 0x1a;
const ESC: u8 = 0x1b;
const DEL: u8 = 0x7f;

const MAX_RETAINED_VIEW_CAP: usize = 32 * 1024;
const TARGET_RETAINED_VIEW_CAP: usize = 16 * 1024;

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
fn c1_start(byte: u8) -> Option<ParserMode> {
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
    pub(crate) const fn is_in_string_control(&self) -> bool {
        matches!(self.mode, ParserMode::StringControl(_))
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
    const fn fresh(&self) -> Self {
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

/// Escape-free projection of a raw byte buffer with a byte-exact reverse map.
#[derive(Default)]
pub(crate) struct EscapeView {
    pub(crate) text: Vec<u8>,
    pub(crate) map: Vec<u32>,
    pub(crate) segs: Vec<(u32, u32)>,
    seg_state: Vec<EscapeState>,
}

impl EscapeView {
    pub(crate) fn build(&mut self, raw: &[u8], initial: EscapeState) {
        self.text.clear();
        self.map.clear();
        self.segs.clear();
        self.seg_state.clear();
        self.text.reserve(raw.len());
        self.map.reserve(raw.len());

        let mut state = initial;
        let mut open_seg: Option<u32> = None;
        if !initial.is_ground() {
            open_seg = Some(0);
            self.seg_state.push(initial);
        }
        let mut pending_c2: Option<u32> = None;
        let mut resolved_c1 = false;

        for (index, &byte) in raw.iter().enumerate() {
            let offset = index as u32;
            let was_ground = matches!(state.mode, ParserMode::Ground);
            let class = state.step(byte, &mut resolved_c1);

            if let Some(c2_pos) = pending_c2.take() {
                if resolved_c1 {
                    if open_seg.is_none() {
                        open_seg = Some(c2_pos);
                        self.seg_state.push(initial.fresh());
                    }
                } else {
                    if let Some(start) = open_seg.take() {
                        self.segs.push((start, c2_pos));
                    }
                    self.text.push(0xc2);
                    self.map.push(c2_pos);
                }
            }

            match class {
                ByteClass::PendingC2 => {
                    pending_c2 = Some(offset);
                }
                ByteClass::Seq => {
                    if open_seg.is_none() {
                        open_seg = Some(offset);
                        self.seg_state.push(initial.fresh());
                    }
                    if state.is_ground()
                        && let Some(start) = open_seg.take()
                    {
                        self.segs.push((start, offset + 1));
                    }
                }
                ByteClass::Text => {
                    if was_ground && let Some(start) = open_seg.take() {
                        self.segs.push((start, offset));
                    }
                    self.text.push(byte);
                    self.map.push(offset);
                    if state.is_ground()
                        && let Some(start) = open_seg.take()
                    {
                        self.segs.push((start, offset));
                    }
                }
            }
        }

        let len = raw.len() as u32;
        if let Some(c2_pos) = pending_c2
            && open_seg.is_none()
        {
            open_seg = Some(c2_pos);
            self.seg_state.push(initial.fresh());
        }
        if let Some(start) = open_seg {
            self.segs.push((start, len));
        }
        debug_assert_eq!(self.segs.len(), self.seg_state.len());
    }

    pub(crate) fn state_at(&self, raw: &[u8], initial: EscapeState, pos: usize) -> EscapeState {
        if pos == 0 {
            return initial;
        }
        let target = pos as u32;
        let idx = self.segs.partition_point(|&(start, _)| start < target);
        if idx > 0 {
            let (start, end) = self.segs[idx - 1];
            if target < end || (end == raw.len() as u32 && target == end) {
                let mut state = if start == 0 {
                    initial
                } else {
                    self.seg_state[idx - 1]
                };
                let mut resolved = false;
                for &byte in &raw[start as usize..pos] {
                    state.step(byte, &mut resolved);
                }
                return state;
            }
        }
        initial.fresh()
    }

    pub(crate) fn shrink_if_oversized(&mut self) {
        if self.text.capacity() > MAX_RETAINED_VIEW_CAP {
            self.text.clear();
            self.text.shrink_to(TARGET_RETAINED_VIEW_CAP);
        }
        if self.map.capacity() > MAX_RETAINED_VIEW_CAP {
            self.map.clear();
            self.map.shrink_to(TARGET_RETAINED_VIEW_CAP);
        }
        if self.segs.capacity() > 1024 {
            self.segs.clear();
            self.segs.shrink_to(256);
        }
        if self.seg_state.capacity() > 1024 {
            self.seg_state.clear();
            self.seg_state.shrink_to(256);
        }
    }
}

/// Returns `true` strictly for self-contained CSI SGR colour/style sequences
/// (`ESC [ <params> m` or `\xc2\x9b <params> m`) that carry no payload text
/// and cannot open or terminate a string control in any reading.
#[inline]
pub(crate) fn is_validated_csi_sgr(seq: &[u8]) -> bool {
    let params = if let Some(rest) = seq.strip_prefix(b"\x1b[") {
        rest
    } else if let Some(rest) = seq.strip_prefix(b"\xc2\x9b") {
        rest
    } else {
        return false;
    };
    let Some(params) = params.strip_suffix(b"m") else {
        return false;
    };
    params.len() <= 64
        && params
            .iter()
            .all(|&b| b.is_ascii_digit() || b == b';' || b == b':')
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
