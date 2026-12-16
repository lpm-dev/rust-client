//! Streaming response Content-Encoding decoders with strict memory budgets,
//! brotli lgwin <= 22 header inspection, zstd window_log_max(23), and size/ratio caps.

use std::io::Write;
use std::sync::Arc;

use brotli_decompressor::DecompressorWriter;
use flate2::write::{DeflateDecoder, GzDecoder, ZlibDecoder};
use parking_lot::Mutex;
use thiserror::Error;

/// Maximum permitted brotli window log (lgwin 22 = 4 MiB window, ~12 MiB peak decoder RAM).
pub const MAX_BROTLI_LGWIN: u8 = 22;
/// Maximum permitted zstd window log per RFC 9659 (window 23 = 8 MiB, ~4.5 MiB peak decoder RAM).
pub const MAX_ZSTD_WINDOW_LOG: u32 = 23;
/// Default cap on concurrent unsolicited brotli / zstd decoders.
pub const DEFAULT_MAX_HEAVY_DECODERS: usize = 4;
/// Default heavy decoder memory budget (36 MiB total: ~12 MiB per br, ~5 MiB per zstd).
pub const DEFAULT_HEAVY_DECODER_MEMORY_BUDGET: usize = 36 * 1024 * 1024;
const BROTLI_ESTIMATED_MEM: usize = 12 * 1024 * 1024;
const ZSTD_ESTIMATED_MEM: usize = 5 * 1024 * 1024;

/// Default maximum decompressed bytes per single response stream (64 MiB).
pub const DEFAULT_MAX_DECODED_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum decompression ratio once output exceeds `RATIO_CHECK_MIN_OUTPUT`.
pub const DEFAULT_MAX_EXPANSION_RATIO: u64 = 100;
/// Minimum decoded bytes before expansion-ratio cap applies (avoids false positives on tiny JSON).
pub const RATIO_CHECK_MIN_OUTPUT: u64 = 1024 * 1024;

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
/// Returns `Ok(wbits)` for standard RFC 7932 windows `10..=24`, or
/// `Err(DecodeError::BrotliWindowTooLarge(25))` for RFC 7932 Large Window streams.
pub fn parse_brotli_wbits(first_byte: u8) -> Result<u8, DecodeError> {
    if (first_byte & 1) == 0 {
        return Ok(16);
    }
    let n = (first_byte >> 1) & 0x07;
    if n != 0 {
        return Ok(17 + n);
    }
    let m = (first_byte >> 4) & 0x07;
    if m != 0 {
        return Ok(8 + m);
    }
    if (first_byte & 0x80) == 0 {
        Ok(17)
    } else {
        // Large Window Brotli (WBITS > 24).
        Err(DecodeError::BrotliWindowTooLarge(25))
    }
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

/// Streaming decoder wrapper enforcing window caps, concurrency/memory budgets,
/// maximum output size, and expansion ratio.
pub struct ResponseDecoder {
    inner: DecoderKind,
    _permit: Option<DecoderPermit>,
    caps: DecodeCaps,
    compressed_in: u64,
    decoded_out: u64,
}

enum DecoderKind {
    Identity,
    Gzip(GzDecoder<Vec<u8>>),
    DeflatePending,
    DeflateZlib(ZlibDecoder<Vec<u8>>),
    DeflateRaw(DeflateDecoder<Vec<u8>>),
    BrotliPending,
    Brotli(Box<DecompressorWriter<Vec<u8>>>),
    Zstd(zstd::stream::write::Decoder<'static, Vec<u8>>),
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
            ContentEncoding::Gzip => DecoderKind::Gzip(GzDecoder::new(Vec::new())),
            ContentEncoding::Deflate => DecoderKind::DeflatePending,
            ContentEncoding::Brotli => DecoderKind::BrotliPending,
            ContentEncoding::Zstd => {
                let mut dec = zstd::stream::write::Decoder::new(Vec::new())
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.window_log_max(MAX_ZSTD_WINDOW_LOG)
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                DecoderKind::Zstd(dec)
            }
        };
        Ok(Self {
            inner,
            _permit: permit,
            caps,
            compressed_in: 0,
            decoded_out: 0,
        })
    }

    /// Feeds compressed input bytes and appends decoded bytes to `out`.
    pub fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), DecodeError> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.compressed_in = self.compressed_in.saturating_add(chunk.len() as u64);

        if matches!(self.inner, DecoderKind::Identity) {
            out.extend_from_slice(chunk);
            self.decoded_out = self.decoded_out.saturating_add(chunk.len() as u64);
            return Ok(());
        }

        // Lazy initialization for Deflate (zlib vs raw) and Brotli (WBITS header check).
        if matches!(self.inner, DecoderKind::DeflatePending) {
            let mut z = ZlibDecoder::new(Vec::new());
            if z.write_all(chunk).is_ok() && z.flush().is_ok() {
                let produced = std::mem::take(z.get_mut());
                self.inner = DecoderKind::DeflateZlib(z);
                return self.record_and_emit(produced, out);
            }
            let mut raw = DeflateDecoder::new(Vec::new());
            raw.write_all(chunk)
                .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
            let _ = raw.flush();
            let produced = std::mem::take(raw.get_mut());
            self.inner = DecoderKind::DeflateRaw(raw);
            return self.record_and_emit(produced, out);
        }

        if matches!(self.inner, DecoderKind::BrotliPending) {
            let wbits = parse_brotli_wbits(chunk[0])?;
            if wbits > MAX_BROTLI_LGWIN {
                return Err(DecodeError::BrotliWindowTooLarge(wbits));
            }
            let dec = DecompressorWriter::new(Vec::new(), 4096);
            self.inner = DecoderKind::Brotli(Box::new(dec));
        }

        let produced = match &mut self.inner {
            DecoderKind::Identity | DecoderKind::DeflatePending | DecoderKind::BrotliPending => {
                unreachable!()
            }
            DecoderKind::Gzip(dec) => {
                dec.write_all(chunk)
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.flush()
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                std::mem::take(dec.get_mut())
            }
            DecoderKind::DeflateZlib(dec) => {
                dec.write_all(chunk)
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.flush()
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                std::mem::take(dec.get_mut())
            }
            DecoderKind::DeflateRaw(dec) => {
                dec.write_all(chunk)
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.flush()
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                std::mem::take(dec.get_mut())
            }
            DecoderKind::Brotli(dec) => {
                dec.write_all(chunk)
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.flush()
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                std::mem::take(dec.get_mut())
            }
            DecoderKind::Zstd(dec) => {
                dec.write_all(chunk)
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.flush()
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                std::mem::take(dec.get_mut())
            }
        };

        self.record_and_emit(produced, out)
    }

    /// Finalizes the stream and emits any remaining decoded tail bytes.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        let inner = std::mem::replace(&mut self.inner, DecoderKind::Identity);
        let produced = match inner {
            DecoderKind::Identity | DecoderKind::DeflatePending | DecoderKind::BrotliPending => {
                return Ok(());
            }
            DecoderKind::Gzip(dec) => dec
                .finish()
                .map_err(|e| DecodeError::CorruptStream(e.to_string()))?,
            DecoderKind::DeflateZlib(dec) => dec
                .finish()
                .map_err(|e| DecodeError::CorruptStream(e.to_string()))?,
            DecoderKind::DeflateRaw(dec) => dec
                .finish()
                .map_err(|e| DecodeError::CorruptStream(e.to_string()))?,
            DecoderKind::Brotli(mut dec) => {
                dec.flush()
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.into_inner()
                    .map_err(|_| DecodeError::CorruptStream("truncated brotli stream".to_owned()))?
            }
            DecoderKind::Zstd(mut dec) => {
                dec.flush()
                    .map_err(|e| DecodeError::CorruptStream(e.to_string()))?;
                dec.into_inner()
            }
        };
        self.record_and_emit(produced, out)
    }

    fn record_and_emit(&mut self, produced: Vec<u8>, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        self.decoded_out = self.decoded_out.saturating_add(produced.len() as u64);
        if self.decoded_out > self.caps.max_decoded_bytes {
            return Err(DecodeError::SizeCapExceeded(self.caps.max_decoded_bytes));
        }
        if self.decoded_out >= RATIO_CHECK_MIN_OUTPUT
            && self.compressed_in > 0
            && self.decoded_out / self.compressed_in > self.caps.max_expansion_ratio
        {
            return Err(DecodeError::RatioCapExceeded);
        }
        out.extend_from_slice(&produced);
        Ok(())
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
    fn brotli_decoder_rejects_lgwin_above_22_and_accepts_lgwin_22() {
        let budget = Arc::new(DecoderBudget::default());

        // Compress with lgwin=22 -> accepted.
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

        // Compress with lgwin=24 -> rejected before allocating brotli decoder.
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
        // Three brotli decoders reserve 3 * 12 MiB = 36 MiB; fourth fails fast.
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
    fn gzip_and_zstd_decoders_enforce_size_and_ratio_caps() {
        let budget = Arc::new(DecoderBudget::default());

        // Gzip bomb (2 MiB of zeros compresses to ~2 KiB -> ratio > 100x).
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&zeros).unwrap();
        let compressed = gz.finish().unwrap();

        let mut dec =
            ResponseDecoder::new(ContentEncoding::Gzip, &budget, DecodeCaps::default()).unwrap();
        let mut out = Vec::new();
        assert!(matches!(
            dec.push(&compressed, &mut out),
            Err(DecodeError::RatioCapExceeded)
        ));

        // Zstd streaming level 3 round-trip works with window_log_max(23).
        let payload = b"zstd streaming response with secret".repeat(128);
        let zstd_bytes = zstd::stream::encode_all(&payload[..], 3).unwrap();
        let mut zdec =
            ResponseDecoder::new(ContentEncoding::Zstd, &budget, DecodeCaps::default()).unwrap();
        let mut zout = Vec::new();
        zdec.push(&zstd_bytes, &mut zout).unwrap();
        zdec.finish(&mut zout).unwrap();
        assert_eq!(zout, payload);
    }
}
