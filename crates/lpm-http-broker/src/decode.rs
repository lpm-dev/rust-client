//! Streaming response Content-Encoding decoders with incremental output caps
//! (`CappedWriter`), brotli `WBITS <= 22` header inspection, zstd `window_log_max(23)`
//! with exact frame-completion verification, multi-member gzip, and a fail-fast
//! memory/concurrency budget for unsolicited heavy decoders.

use std::io::{self, Write};
use std::sync::Arc;

use brotli_decompressor::DecompressorWriter;
use flate2::write::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use parking_lot::Mutex;
use thiserror::Error;
use zstd_safe::{DCtx, InBuffer, OutBuffer};

/// Maximum permitted brotli window log (lgwin 22 = 4 MiB window, ~12 MiB peak decoder RAM).
pub const MAX_BROTLI_LGWIN: u8 = 22;
/// Maximum permitted zstd window log per RFC 9659 (window 23 = 8 MiB window buffer).
pub const MAX_ZSTD_WINDOW_LOG: u32 = 23;
/// Default cap on concurrent unsolicited brotli / zstd decoders.
pub const DEFAULT_MAX_HEAVY_DECODERS: usize = 4;
/// Default heavy decoder memory budget (40 MiB total: ~12 MiB per br, ~8 MiB per zstd).
pub const DEFAULT_HEAVY_DECODER_MEMORY_BUDGET: usize = 40 * 1024 * 1024;
const BROTLI_ESTIMATED_MEM: usize = 12 * 1024 * 1024;
const ZSTD_ESTIMATED_MEM: usize = 8 * 1024 * 1024;

/// Default maximum decompressed bytes per single response stream (64 MiB).
pub const DEFAULT_MAX_DECODED_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum decompression ratio once output exceeds `RATIO_CHECK_MIN_OUTPUT`.
pub const DEFAULT_MAX_EXPANSION_RATIO: u64 = 100;
/// Minimum decoded bytes before expansion-ratio cap applies (avoids false positives on tiny JSON).
pub const RATIO_CHECK_MIN_OUTPUT: u64 = 1024 * 1024;
/// Scratch output chunk size for zstd incremental streaming.
const ZSTD_STEP_BUF_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentEncoding {
    Identity,
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("unsupported or chained Content-Encoding: {0:?}")]
    UnsupportedEncoding(String),
    #[error("brotli/zstd decoder budget exhausted")]
    BudgetExhausted,
    #[error("brotli window lgwin {0} exceeds maximum permitted {MAX_BROTLI_LGWIN}")]
    BrotliWindowTooLarge(u8),
    #[error("decompressed response exceeded size cap ({0} bytes)")]
    SizeCapExceeded(u64),
    #[error("decompressed response exceeded expansion ratio cap")]
    RatioCapExceeded,
    #[error("failed to decompress upstream response: {0}")]
    CorruptStream(String),
}

/// Parses a `Content-Encoding` header value list.
///
/// Chained encodings (e.g. `gzip, br`) or unknown encodings are refused so the
/// proxy fails closed with `502 Bad Gateway`.
pub fn parse_content_encoding<'a>(
    header_values: impl Iterator<Item = &'a [u8]>,
) -> Result<ContentEncoding, DecodeError> {
    let mut chosen: Option<ContentEncoding> = None;
    for raw in header_values {
        let s = std::str::from_utf8(raw)
            .map_err(|_| DecodeError::UnsupportedEncoding("<non-utf8>".to_owned()))?;
        for part in s.split(',') {
            let token = part.trim().to_ascii_lowercase();
            if token.is_empty() || token == "identity" {
                continue;
            }
            let enc = match token.as_str() {
                "gzip" | "x-gzip" => ContentEncoding::Gzip,
                "deflate" => ContentEncoding::Deflate,
                "br" => ContentEncoding::Brotli,
                "zstd" => ContentEncoding::Zstd,
                other => return Err(DecodeError::UnsupportedEncoding(other.to_owned())),
            };
            if chosen.is_some() {
                return Err(DecodeError::UnsupportedEncoding(format!(
                    "chained encoding containing {token}"
                )));
            }
            chosen = Some(enc);
        }
    }
    Ok(chosen.unwrap_or(ContentEncoding::Identity))
}

/// Inspects the first byte of an RFC 7932 brotli stream to extract `WBITS` (lgwin)
/// BEFORE allocating a brotli decoder state.
///
/// RFC 7932 Section 9.1 bit layout (LSB-first):
/// - `bit0 == 0` -> `WBITS = 16`
/// - `bit0 == 1`, `bits[1..=3] = n != 0` -> `WBITS = 17 + n` (`18..=24`)
/// - `bit0 == 1`, `bits[1..=3] == 0`, `bits[4..=6] = m == 1` (`0x11`) -> Large Window
///   Brotli escape marker (window up to 30 bits in next byte) -> rejected!
/// - `bit0 == 1`, `bits[1..=3] == 0`, `bits[4..=6] = m in 2..=7` -> `WBITS = 8 + m` (`10..=15`)
/// - `bit0 == 1`, `bits[1..=6] == 0` -> `WBITS = 17` (bit 7 is the first meta-block bit)
pub fn parse_brotli_wbits(first_byte: u8) -> Result<u8, DecodeError> {
    if (first_byte & 1) == 0 {
        return Ok(16);
    }
    let n = (first_byte >> 1) & 0x07;
    if n != 0 {
        return Ok(17 + n);
    }
    let m = (first_byte >> 4) & 0x07;
    if m == 1 {
        return Err(DecodeError::BrotliWindowTooLarge(25));
    }
    if m != 0 {
        return Ok(8 + m);
    }
    Ok(17)
}

/// Shared non-blocking memory & concurrency budget for unsolicited `br` and `zstd`
/// response decoders. Fails fast (`BudgetExhausted` -> `502`) rather than queueing.
#[derive(Debug)]
pub struct DecoderBudget {
    max_concurrent: usize,
    max_memory_bytes: usize,
    state: Mutex<BudgetState>,
}

#[derive(Debug, Default)]
struct BudgetState {
    active_count: usize,
    used_memory_bytes: usize,
}

impl Default for DecoderBudget {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_HEAVY_DECODERS,
            DEFAULT_HEAVY_DECODER_MEMORY_BUDGET,
        )
    }
}

impl DecoderBudget {
    pub fn new(max_concurrent: usize, max_memory_bytes: usize) -> Self {
        Self {
            max_concurrent,
            max_memory_bytes,
            state: Mutex::new(BudgetState::default()),
        }
    }

    pub fn try_acquire(
        self: &Arc<Self>,
        encoding: ContentEncoding,
    ) -> Result<Option<DecoderPermit>, DecodeError> {
        let mem = match encoding {
            ContentEncoding::Brotli => BROTLI_ESTIMATED_MEM,
            ContentEncoding::Zstd => ZSTD_ESTIMATED_MEM,
            ContentEncoding::Identity | ContentEncoding::Gzip | ContentEncoding::Deflate => {
                return Ok(None);
            }
        };
        let mut guard = self.state.lock();
        if guard.active_count >= self.max_concurrent
            || guard.used_memory_bytes.saturating_add(mem) > self.max_memory_bytes
        {
            return Err(DecodeError::BudgetExhausted);
        }
        guard.active_count += 1;
        guard.used_memory_bytes += mem;
        Ok(Some(DecoderPermit {
            budget: Arc::clone(self),
            reserved_bytes: mem,
        }))
    }
}

/// RAII permit releasing a heavy decoder's concurrency slot and memory reservation.
pub struct DecoderPermit {
    budget: Arc<DecoderBudget>,
    reserved_bytes: usize,
}

impl Drop for DecoderPermit {
    fn drop(&mut self) {
        let mut guard = self.budget.state.lock();
        guard.active_count = guard.active_count.saturating_sub(1);
        guard.used_memory_bytes = guard.used_memory_bytes.saturating_sub(self.reserved_bytes);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DecodeCaps {
    pub max_decoded_bytes: u64,
    pub max_expansion_ratio: u64,
}

impl Default for DecodeCaps {
    fn default() -> Self {
        Self {
            max_decoded_bytes: DEFAULT_MAX_DECODED_BYTES,
            max_expansion_ratio: DEFAULT_MAX_EXPANSION_RATIO,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CapBreach {
    Size(u64),
    Ratio,
}

/// Incremental `std::io::Write` sink enforcing `max_decoded_bytes` and
/// `max_expansion_ratio` BEFORE extending its reusable buffer, preventing a
/// single compressed bomb chunk from allocating past the cap.
struct CappedWriter {
    buf: Vec<u8>,
    caps: DecodeCaps,
    compressed_in: u64,
    decoded_out: u64,
    breach: Option<CapBreach>,
}

impl CappedWriter {
    fn new(caps: DecodeCaps) -> Self {
        Self {
            buf: Vec::new(),
            caps,
            compressed_in: 0,
            decoded_out: 0,
            breach: None,
        }
    }

    fn record_input(&mut self, len: usize) {
        self.compressed_in = self.compressed_in.saturating_add(len as u64);
    }

    fn drain_into(&mut self, out: &mut Vec<u8>) {
        if self.buf.is_empty() {
            return;
        }
        if out.is_empty() {
            std::mem::swap(&mut self.buf, out);
        } else {
            out.extend_from_slice(&self.buf);
            self.buf.clear();
        }
        if self.buf.capacity() > 64 * 1024 {
            self.buf.shrink_to(16 * 1024);
        }
    }

    fn take_breach_error(&mut self) -> Option<DecodeError> {
        self.breach.take().map(|b| match b {
            CapBreach::Size(cap) => DecodeError::SizeCapExceeded(cap),
            CapBreach::Ratio => DecodeError::RatioCapExceeded,
        })
    }

    fn check_increment(&mut self, add_len: usize) -> Result<(), CapBreach> {
        let next = self.decoded_out.saturating_add(add_len as u64);
        if next > self.caps.max_decoded_bytes {
            return Err(CapBreach::Size(self.caps.max_decoded_bytes));
        }
        if next >= RATIO_CHECK_MIN_OUTPUT
            && self.compressed_in > 0
            && next / self.compressed_in > self.caps.max_expansion_ratio
        {
            return Err(CapBreach::Ratio);
        }
        self.decoded_out = next;
        Ok(())
    }
}

impl Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(breach) = self.breach {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cap breached: {breach:?}"),
            ));
        }
        if data.is_empty() {
            return Ok(0);
        }
        if let Err(breach) = self.check_increment(data.len()) {
            self.breach = Some(breach);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompression cap exceeded",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ZstdStreamDecoder {
    dctx: DCtx<'static>,
    caps: DecodeCaps,
    compressed_in: u64,
    decoded_out: u64,
    saw_input: bool,
    frame_complete: bool,
    step_buf: Vec<u8>,
}

impl ZstdStreamDecoder {
    fn new(caps: DecodeCaps) -> Result<Self, DecodeError> {
        let mut dctx = DCtx::create();
        dctx.set_parameter(zstd_safe::DParameter::WindowLogMax(MAX_ZSTD_WINDOW_LOG))
            .map_err(|code| {
                DecodeError::CorruptStream(zstd_safe::get_error_name(code).to_owned())
            })?;
        Ok(Self {
            dctx,
            caps,
            compressed_in: 0,
            decoded_out: 0,
            saw_input: false,
            frame_complete: true,
            step_buf: vec![0u8; ZSTD_STEP_BUF_BYTES],
        })
    }

    fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.saw_input = true;
        self.compressed_in = self.compressed_in.saturating_add(chunk.len() as u64);

        let mut in_buf = InBuffer::around(chunk);
        loop {
            let prev_pos = in_buf.pos();
            let mut out_buf = OutBuffer::around(self.step_buf.as_mut_slice());
            let hint = self
                .dctx
                .decompress_stream(&mut out_buf, &mut in_buf)
                .map_err(|code| {
                    DecodeError::CorruptStream(zstd_safe::get_error_name(code).to_owned())
                })?;
            let produced_len = out_buf.as_slice().len();
            if produced_len > 0 {
                let next = self.decoded_out.saturating_add(produced_len as u64);
                if next > self.caps.max_decoded_bytes {
                    return Err(DecodeError::SizeCapExceeded(self.caps.max_decoded_bytes));
                }
                if next >= RATIO_CHECK_MIN_OUTPUT
                    && self.compressed_in > 0
                    && next / self.compressed_in > self.caps.max_expansion_ratio
                {
                    return Err(DecodeError::RatioCapExceeded);
                }
                self.decoded_out = next;
                out.extend_from_slice(out_buf.as_slice());
            }
            let made_progress = in_buf.pos() > prev_pos || produced_len > 0;
            if made_progress {
                self.frame_complete = hint == 0;
            }
            // Stop once all bytes in `chunk` are consumed and either libzstd
            // finished the frame (`hint == 0`) or did not fill `step_buf`.
            // Avoiding an extra empty-input call after `hint == 0` prevents
            // libzstd from resetting to the next frame header and returning a
            // nonzero hint that would falsely mark a complete 16 KiB-aligned
            // frame as truncated.
            if !made_progress
                || (in_buf.pos() >= chunk.len()
                    && (hint == 0 || produced_len < ZSTD_STEP_BUF_BYTES))
            {
                break;
            }
        }
        Ok(())
    }

    fn finish(mut self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        if !self.saw_input {
            return Ok(());
        }
        while !self.frame_complete {
            let mut empty_in = InBuffer::around(&[]);
            let mut out_buf = OutBuffer::around(self.step_buf.as_mut_slice());
            let hint = self
                .dctx
                .decompress_stream(&mut out_buf, &mut empty_in)
                .map_err(|code| {
                    DecodeError::CorruptStream(zstd_safe::get_error_name(code).to_owned())
                })?;
            let produced_len = out_buf.as_slice().len();
            if produced_len > 0 {
                let next = self.decoded_out.saturating_add(produced_len as u64);
                if next > self.caps.max_decoded_bytes {
                    return Err(DecodeError::SizeCapExceeded(self.caps.max_decoded_bytes));
                }
                if next >= RATIO_CHECK_MIN_OUTPUT
                    && self.compressed_in > 0
                    && next / self.compressed_in > self.caps.max_expansion_ratio
                {
                    return Err(DecodeError::RatioCapExceeded);
                }
                self.decoded_out = next;
                out.extend_from_slice(out_buf.as_slice());
            }
            if produced_len > 0 || hint == 0 {
                self.frame_complete = hint == 0;
            }
            if produced_len == 0 {
                break;
            }
        }
        if !self.frame_complete {
            return Err(DecodeError::CorruptStream(
                "truncated zstd frame".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Streaming decoder wrapper enforcing window caps, concurrency/memory budgets,
/// incremental maximum output size, and expansion ratio.
pub struct ResponseDecoder {
    inner: DecoderKind,
    _permit: Option<DecoderPermit>,
    caps: DecodeCaps,
    saw_input: bool,
}

enum DecoderKind {
    Identity,
    Gzip(MultiGzDecoder<CappedWriter>),
    DeflatePending,
    DeflateZlib(ZlibDecoder<CappedWriter>),
    DeflateRaw(DeflateDecoder<CappedWriter>),
    BrotliPending,
    Brotli(Box<DecompressorWriter<CappedWriter>>),
    Zstd(Box<ZstdStreamDecoder>),
}

impl ResponseDecoder {
    pub fn new(
        encoding: ContentEncoding,
        budget: &Arc<DecoderBudget>,
        caps: DecodeCaps,
    ) -> Result<Self, DecodeError> {
        let permit = budget.try_acquire(encoding)?;
        let inner = match encoding {
            ContentEncoding::Identity => DecoderKind::Identity,
            ContentEncoding::Gzip => {
                DecoderKind::Gzip(MultiGzDecoder::new(CappedWriter::new(caps)))
            }
            ContentEncoding::Deflate => DecoderKind::DeflatePending,
            ContentEncoding::Brotli => DecoderKind::BrotliPending,
            ContentEncoding::Zstd => DecoderKind::Zstd(Box::new(ZstdStreamDecoder::new(caps)?)),
        };
        Ok(Self {
            inner,
            _permit: permit,
            caps,
            saw_input: false,
        })
    }

    pub fn is_identity(&self) -> bool {
        matches!(self.inner, DecoderKind::Identity)
    }

    /// Feeds compressed input bytes and appends decoded bytes to `out`, enforcing
    /// size and expansion-ratio caps incrementally before allocation grows.
    pub fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.saw_input = true;

        if matches!(self.inner, DecoderKind::Identity) {
            out.extend_from_slice(chunk);
            return Ok(());
        }

        // Lazy initialization for Deflate (zlib vs raw) and Brotli (WBITS header check).
        if matches!(self.inner, DecoderKind::DeflatePending) {
            let mut z = ZlibDecoder::new(CappedWriter::new(self.caps));
            z.get_mut().record_input(chunk.len());
            match z.write_all(chunk).and_then(|()| z.flush()) {
                Ok(()) => {
                    z.get_mut().drain_into(out);
                    self.inner = DecoderKind::DeflateZlib(z);
                    return Ok(());
                }
                Err(_) => {
                    if let Some(cap_err) = z.get_mut().take_breach_error() {
                        return Err(cap_err);
                    }
                }
            }
            let mut raw = DeflateDecoder::new(CappedWriter::new(self.caps));
            raw.get_mut().record_input(chunk.len());
            let res = raw.write_all(chunk).and_then(|()| raw.flush());
            if let Some(cap_err) = raw.get_mut().take_breach_error() {
                return Err(cap_err);
            }
            res.map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
            raw.get_mut().drain_into(out);
            self.inner = DecoderKind::DeflateRaw(raw);
            return Ok(());
        }

        if matches!(self.inner, DecoderKind::BrotliPending) {
            let wbits = parse_brotli_wbits(chunk[0])?;
            if wbits > MAX_BROTLI_LGWIN {
                return Err(DecodeError::BrotliWindowTooLarge(wbits));
            }
            let dec = DecompressorWriter::new(CappedWriter::new(self.caps), 4096);
            self.inner = DecoderKind::Brotli(Box::new(dec));
        }

        match &mut self.inner {
            DecoderKind::Identity | DecoderKind::DeflatePending | DecoderKind::BrotliPending => {
                unreachable!()
            }
            DecoderKind::Gzip(dec) => {
                dec.get_mut().record_input(chunk.len());
                let res = dec.write_all(chunk).and_then(|()| dec.flush());
                if let Some(cap_err) = dec.get_mut().take_breach_error() {
                    return Err(cap_err);
                }
                res.map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.get_mut().drain_into(out);
                Ok(())
            }
            DecoderKind::DeflateZlib(dec) => {
                dec.get_mut().record_input(chunk.len());
                let res = dec.write_all(chunk).and_then(|()| dec.flush());
                if let Some(cap_err) = dec.get_mut().take_breach_error() {
                    return Err(cap_err);
                }
                res.map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.get_mut().drain_into(out);
                Ok(())
            }
            DecoderKind::DeflateRaw(dec) => {
                dec.get_mut().record_input(chunk.len());
                let res = dec.write_all(chunk).and_then(|()| dec.flush());
                if let Some(cap_err) = dec.get_mut().take_breach_error() {
                    return Err(cap_err);
                }
                res.map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.get_mut().drain_into(out);
                Ok(())
            }
            DecoderKind::Brotli(dec) => {
                dec.get_mut().record_input(chunk.len());
                let res = dec.write_all(chunk).and_then(|()| dec.flush());
                if let Some(cap_err) = dec.get_mut().take_breach_error() {
                    return Err(cap_err);
                }
                res.map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.get_mut().drain_into(out);
                Ok(())
            }
            DecoderKind::Zstd(dec) => dec.push(chunk, out),
        }
    }

    /// Finalizes the stream and emits any remaining decoded tail bytes.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        let inner = std::mem::replace(&mut self.inner, DecoderKind::Identity);
        if !self.saw_input {
            return Ok(());
        }
        match inner {
            DecoderKind::Identity | DecoderKind::DeflatePending | DecoderKind::BrotliPending => {
                Ok(())
            }
            DecoderKind::Gzip(mut dec) => {
                let res = dec.try_finish();
                if let Some(cap_err) = dec.get_mut().take_breach_error() {
                    return Err(cap_err);
                }
                res.map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.get_mut().drain_into(out);
                Ok(())
            }
            DecoderKind::DeflateZlib(mut dec) => {
                let res = dec.try_finish();
                if let Some(cap_err) = dec.get_mut().take_breach_error() {
                    return Err(cap_err);
                }
                res.map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.get_mut().drain_into(out);
                Ok(())
            }
            DecoderKind::DeflateRaw(mut dec) => {
                let res = dec.try_finish();
                if let Some(cap_err) = dec.get_mut().take_breach_error() {
                    return Err(cap_err);
                }
                res.map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.get_mut().drain_into(out);
                Ok(())
            }
            DecoderKind::Brotli(mut dec) => {
                let flush_res = dec.flush();
                if let Some(cap_err) = dec.get_mut().take_breach_error() {
                    return Err(cap_err);
                }
                flush_res.map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                let mut writer = dec.into_inner().map_err(|_| {
                    DecodeError::CorruptStream("truncated brotli stream".to_owned())
                })?;
                if let Some(cap_err) = writer.take_breach_error() {
                    return Err(cap_err);
                }
                writer.drain_into(out);
                Ok(())
            }
            DecoderKind::Zstd(dec) => dec.finish(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    #[test]
    fn content_encoding_parser_rejects_chained_and_unknown_encodings() {
        assert_eq!(
            parse_content_encoding([b"gzip".as_slice()].into_iter()).unwrap(),
            ContentEncoding::Gzip
        );
        assert_eq!(
            parse_content_encoding([b"br".as_slice()].into_iter()).unwrap(),
            ContentEncoding::Brotli
        );
        assert!(matches!(
            parse_content_encoding([b"gzip, br".as_slice()].into_iter()),
            Err(DecodeError::UnsupportedEncoding(_))
        ));
        assert!(matches!(
            parse_content_encoding([b"lz4".as_slice()].into_iter()),
            Err(DecodeError::UnsupportedEncoding(_))
        ));
    }

    #[test]
    fn brotli_decoder_accepts_lgwin_17_and_22_and_rejects_above_22() {
        let budget = Arc::new(DecoderBudget::default());

        // RFC 7932 lgwin=17 has bits[0..7] = 0b0000001; bit 7 is ISLAST so 0x81 is valid lgwin=17!
        assert_eq!(parse_brotli_wbits(0x01).unwrap(), 17);
        assert_eq!(parse_brotli_wbits(0x81).unwrap(), 17);
        let mut br17 = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut br17, 4096, 4, 17);
            enc.write_all(b"hello brotli window 17").unwrap();
        }
        assert_eq!(parse_brotli_wbits(br17[0]).unwrap(), 17);
        let mut dec17 =
            ResponseDecoder::new(ContentEncoding::Brotli, &budget, DecodeCaps::default()).unwrap();
        let mut out17 = Vec::new();
        dec17.push(&br17, &mut out17).unwrap();
        dec17.finish(&mut out17).unwrap();
        assert_eq!(out17, b"hello brotli window 17");

        // lgwin=22 -> accepted.
        let mut br22 = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut br22, 4096, 4, 22);
            enc.write_all(b"hello brotli window 22 payload").unwrap();
        }
        assert_eq!(parse_brotli_wbits(br22[0]).unwrap(), 22);
        let mut dec =
            ResponseDecoder::new(ContentEncoding::Brotli, &budget, DecodeCaps::default()).unwrap();
        let mut out = Vec::new();
        dec.push(&br22, &mut out).unwrap();
        dec.finish(&mut out).unwrap();
        assert_eq!(out, b"hello brotli window 22 payload");

        // lgwin=24 -> rejected before allocating brotli decoder.
        let mut br24 = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut br24, 4096, 4, 24);
            enc.write_all(b"hello brotli window 24 payload").unwrap();
        }
        assert_eq!(parse_brotli_wbits(br24[0]).unwrap(), 24);
        let mut dec24 =
            ResponseDecoder::new(ContentEncoding::Brotli, &budget, DecodeCaps::default()).unwrap();
        let mut out24 = Vec::new();
        assert!(matches!(
            dec24.push(&br24, &mut out24),
            Err(DecodeError::BrotliWindowTooLarge(24))
        ));
    }

    #[test]
    fn decoder_budget_fails_fast_when_heavy_slots_or_memory_exhausted() {
        let budget = Arc::new(DecoderBudget::new(4, 36 * 1024 * 1024));
        let p1 = budget
            .try_acquire(ContentEncoding::Brotli)
            .unwrap()
            .unwrap();
        let p2 = budget
            .try_acquire(ContentEncoding::Brotli)
            .unwrap()
            .unwrap();
        let p3 = budget
            .try_acquire(ContentEncoding::Brotli)
            .unwrap()
            .unwrap();
        assert!(matches!(
            budget.try_acquire(ContentEncoding::Brotli),
            Err(DecodeError::BudgetExhausted)
        ));
        drop(p3);
        let _p4 = budget.try_acquire(ContentEncoding::Zstd).unwrap().unwrap();
        drop((p1, p2));
    }

    #[test]
    fn decoders_enforce_caps_incrementally_and_handle_multi_gzip_and_truncated_zstd() {
        let budget = Arc::new(DecoderBudget::default());

        // 1. 32 MiB zero bomb compressed with zstd (~100 bytes) under 1 MiB cap must fail
        // incrementally with out.len() strictly <= 1 MiB (never expands to 32 MiB!).
        let zeros = vec![0u8; 32 * 1024 * 1024];
        let zstd_bomb = zstd::stream::encode_all(&zeros[..], 3).unwrap();
        let ratio_caps = DecodeCaps {
            max_decoded_bytes: 2 * 1024 * 1024,
            max_expansion_ratio: 100,
        };
        let mut zdec = ResponseDecoder::new(ContentEncoding::Zstd, &budget, ratio_caps).unwrap();
        let mut zout = Vec::new();
        assert!(matches!(
            zdec.push(&zstd_bomb, &mut zout),
            Err(DecodeError::RatioCapExceeded)
        ));
        assert!(zout.len() <= 1024 * 1024);

        let size_caps = DecodeCaps {
            max_decoded_bytes: 512 * 1024,
            max_expansion_ratio: 100,
        };
        let mut zdec2 = ResponseDecoder::new(ContentEncoding::Zstd, &budget, size_caps).unwrap();
        let mut zout2 = Vec::new();
        assert!(matches!(
            zdec2.push(&zstd_bomb, &mut zout2),
            Err(DecodeError::SizeCapExceeded(524_288))
        ));
        assert!(zout2.len() <= 512 * 1024);

        // 2. Gzip bomb under 512 KiB size cap aborts incrementally inside CappedWriter.
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&zeros[..4 * 1024 * 1024]).unwrap();
        let gz_bomb = gz.finish().unwrap();
        let mut gdec = ResponseDecoder::new(ContentEncoding::Gzip, &budget, size_caps).unwrap();
        let mut gout = Vec::new();
        assert!(matches!(
            gdec.push(&gz_bomb, &mut gout),
            Err(DecodeError::SizeCapExceeded(524_288))
        ));
        assert!(gout.is_empty());

        // 3. Multi-member gzip decodes all members cleanly.
        let mut multi_gz = Vec::new();
        for part in [b"member-one-".as_slice(), b"member-two".as_slice()] {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(part).unwrap();
            multi_gz.extend_from_slice(&enc.finish().unwrap());
        }
        let mut mdec =
            ResponseDecoder::new(ContentEncoding::Gzip, &budget, DecodeCaps::default()).unwrap();
        let mut mout = Vec::new();
        mdec.push(&multi_gz, &mut mout).unwrap();
        mdec.finish(&mut mout).unwrap();
        assert_eq!(mout, b"member-one-member-two");

        // 4. Truncated zstd frame is rejected at finish().
        let valid_zstd =
            zstd::stream::encode_all(&b"hello zstd streaming payload".repeat(32)[..], 3).unwrap();
        let truncated = &valid_zstd[..valid_zstd.len() - 4];
        let mut tdec =
            ResponseDecoder::new(ContentEncoding::Zstd, &budget, DecodeCaps::default()).unwrap();
        let mut tout = Vec::new();
        let push_res = tdec.push(truncated, &mut tout);
        if push_res.is_ok() {
            assert!(matches!(
                tdec.finish(&mut tout),
                Err(DecodeError::CorruptStream(_))
            ));
        }
    }

    #[test]
    fn brotli_large_window_escape_marker_is_rejected_before_decompression() {
        let params = brotli::enc::BrotliEncoderParams {
            large_window: true,
            lgwin: 30,
            quality: 1,
            ..Default::default()
        };
        let mut compressed = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::with_params(&mut compressed, 4096, &params);
            writer
                .write_all(&b"large window brotli test payload ".repeat(64))
                .unwrap();
        }
        assert_eq!(
            compressed[0] & 0x7f,
            0x11,
            "expected Large Window Brotli escape marker 0x11"
        );
        assert!(matches!(
            parse_brotli_wbits(compressed[0]),
            Err(DecodeError::BrotliWindowTooLarge(_))
        ));
        let budget = Arc::new(DecoderBudget::default());
        let mut dec =
            ResponseDecoder::new(ContentEncoding::Brotli, &budget, DecodeCaps::default()).unwrap();
        let mut out = Vec::new();
        assert!(matches!(
            dec.push(&compressed, &mut out),
            Err(DecodeError::BrotliWindowTooLarge(_))
        ));
    }

    #[test]
    fn zstd_flushed_block_exceeding_step_buffer_drains_completely_on_single_push() {
        let payload = b"streaming-zstd-block-data-0123456789abcdef\n".repeat(1024);
        assert!(payload.len() > ZSTD_STEP_BUF_BYTES * 2);

        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        enc.write_all(&payload).unwrap();
        enc.flush().unwrap();
        let flushed_chunk = enc.get_ref().clone();

        let budget = Arc::new(DecoderBudget::default());
        let mut dec =
            ResponseDecoder::new(ContentEncoding::Zstd, &budget, DecodeCaps::default()).unwrap();
        let mut out = Vec::new();
        dec.push(&flushed_chunk, &mut out).unwrap();
        assert_eq!(
            out.len(),
            payload.len(),
            "single push must drain entire flushed zstd block even when larger than 16 KiB"
        );
        assert_eq!(out, payload);

        let full = enc.finish().unwrap();
        let trailing = &full[flushed_chunk.len()..];
        let mut tail_out = Vec::new();
        dec.push(trailing, &mut tail_out).unwrap();
        dec.finish(&mut tail_out).unwrap();
    }

    #[test]
    fn empty_compressed_bodies_finish_without_error() {
        let budget = Arc::new(DecoderBudget::default());
        for enc in [
            ContentEncoding::Identity,
            ContentEncoding::Gzip,
            ContentEncoding::Deflate,
            ContentEncoding::Brotli,
            ContentEncoding::Zstd,
        ] {
            let dec = ResponseDecoder::new(enc, &budget, DecodeCaps::default()).unwrap();
            let mut out = Vec::new();
            dec.finish(&mut out)
                .unwrap_or_else(|e| panic!("empty body for {enc:?} must finish cleanly: {e}"));
            assert!(out.is_empty());
        }
    }

    #[test]
    fn zstd_exact_16kib_multiples_decode_without_false_truncation() {
        let budget = Arc::new(DecoderBudget::default());
        for size in [16 * 1024usize, 32 * 1024, 64 * 1024, 128 * 1024] {
            // Non-repetitive byte pattern so expansion ratio stays well below cap.
            let payload: Vec<u8> = (0..size)
                .map(|i| ((i.wrapping_mul(31) ^ (i >> 5)) & 0xff) as u8)
                .collect();
            let compressed = zstd::stream::encode_all(payload.as_slice(), 3).unwrap();

            // 1. Single-push decode.
            let mut dec =
                ResponseDecoder::new(ContentEncoding::Zstd, &budget, DecodeCaps::default())
                    .unwrap();
            let mut out = Vec::new();
            dec.push(&compressed, &mut out).unwrap();
            dec.finish(&mut out)
                .unwrap_or_else(|e| panic!("single push failed for {size} bytes: {e}"));
            assert_eq!(out, payload);

            // 2. Multi-chunk push decode (1 KiB compressed chunks).
            let mut dec2 =
                ResponseDecoder::new(ContentEncoding::Zstd, &budget, DecodeCaps::default())
                    .unwrap();
            let mut out2 = Vec::new();
            for ch in compressed.chunks(1024) {
                dec2.push(ch, &mut out2).unwrap();
            }
            dec2.finish(&mut out2)
                .unwrap_or_else(|e| panic!("chunked push failed for {size} bytes: {e}"));
            assert_eq!(out2, payload);
        }
    }
}
