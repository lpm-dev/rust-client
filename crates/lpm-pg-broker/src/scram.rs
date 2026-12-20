//! Hand-written RFC 5802 / RFC 7677 SCRAM-SHA-256 and SCRAM-SHA-256-PLUS
//! server (local stand-in side) and client (upstream PostgreSQL side) built
//! directly on `aws-lc-rs`, with RFC 4013 `pg_saslprep` normalization,
//! constant-time proof checks, and `Zeroizing` secret buffers.

use std::num::NonZeroU32;

use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::hmac;
use aws_lc_rs::pbkdf2;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::Rng as _;
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization as _;
use zeroize::Zeroizing;

/// RFC 7677 / Appendix D default local SCRAM iteration count (<= 1.1 ms native).
pub const DEFAULT_LOCAL_SCRAM_ITERATIONS: u32 = 4096;
/// Maximum server iteration count accepted from upstream (guards CPU DoS).
pub const MAX_UPSTREAM_SCRAM_ITERATIONS: u32 = 1_000_000;
pub const MIN_UPSTREAM_SCRAM_ITERATIONS: u32 = 4096;

pub const MECH_SCRAM_SHA_256: &str = "SCRAM-SHA-256";
pub const MECH_SCRAM_SHA_256_PLUS: &str = "SCRAM-SHA-256-PLUS";

#[derive(Debug, Error)]
pub enum ScramError {
    #[error("malformed SCRAM message: {0}")]
    Malformed(String),
    #[error("SCRAM authentication failed")]
    AuthFailed,
    #[error("server signature verification failed")]
    InvalidServerSignature,
    #[error("unsupported SCRAM channel binding or mechanism: {0}")]
    Unsupported(String),
    #[error("SCRAM iteration count {0} is out of allowed range")]
    InvalidIterations(u32),
}

/// RFC 4013 SASLprep matching PostgreSQL / libpq `pg_saslprep`:
/// - Printable ASCII (`0x20..=0x7e`) is returned verbatim.
/// - Valid UTF-8 with non-ASCII maps non-ASCII spaces (C.1.2) to ASCII space,
///   strips RFC 3454 B.1 commonly-mapped-to-nothing code points, applies NFKC,
///   and checks prohibited characters & bidi rules.
/// - On invalid UTF-8 or SASLprep failure (prohibited characters / bidi error),
///   falls back to the raw password bytes verbatim, matching `libpq` & PostgreSQL.
pub fn pg_saslprep(raw: &[u8]) -> Zeroizing<Vec<u8>> {
    if raw.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return Zeroizing::new(raw.to_vec());
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return Zeroizing::new(raw.to_vec());
    };
    let mut mapped = Zeroizing::new(String::with_capacity(text.len()));
    for ch in text.chars() {
        if is_rfc3454_b1_mapped_to_nothing(ch) {
            continue;
        }
        if is_rfc3454_c12_non_ascii_space(ch) {
            mapped.push(' ');
        } else {
            mapped.push(ch);
        }
    }
    if mapped.is_empty()
        || mapped.chars().any(is_saslprep_prohibited)
        || !check_rfc3454_bidi(&mapped)
    {
        return Zeroizing::new(raw.to_vec());
    }
    let normalized = Zeroizing::new(mapped.nfkc().collect::<String>());
    Zeroizing::new(normalized.as_bytes().to_vec())
}

fn is_rfc3454_b1_mapped_to_nothing(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x034F
            | 0x1806
            | 0x180B..=0x180D
            | 0x200B..=0x200D
            | 0x2060
            | 0xFE00..=0xFE0F
            | 0xFEFF
    )
}

fn is_rfc3454_c12_non_ascii_space(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00A0 | 0x1680 | 0x2000..=0x200B | 0x202F | 0x205F | 0x3000
    )
}

fn is_saslprep_prohibited(ch: char) -> bool {
    let cp = ch as u32;
    // A.1 Unassigned code points in Unicode 3.2 (matches PostgreSQL `pg_saslprep`).
    if is_rfc3454_a1_unassigned(cp) {
        return true;
    }
    // C.1.2 (any remaining non-ASCII space after NFKC)
    if is_rfc3454_c12_non_ascii_space(ch) {
        return true;
    }
    // C.2.1 ASCII control characters
    if cp <= 0x001F || cp == 0x007F {
        return true;
    }
    // C.2.2 Non-ASCII control characters
    if matches!(
        cp,
        0x0080..=0x009F
            | 0x06DD
            | 0x070F
            | 0x180E
            | 0x200C..=0x200D
            | 0x2028..=0x2029
            | 0x2060..=0x2063
            | 0x206A..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFC
            | 0x1D173..=0x1D17A
    ) {
        return true;
    }
    // C.3 Private use
    if matches!(cp, 0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD) {
        return true;
    }
    // C.4 Non-character code points
    if matches!(
        cp,
        0xFDD0..=0xFDEF
            | 0xFFFE..=0xFFFF
            | 0x1FFFE..=0x1FFFF
            | 0x2FFFE..=0x2FFFF
            | 0x3FFFE..=0x3FFFF
            | 0x4FFFE..=0x4FFFF
            | 0x5FFFE..=0x5FFFF
            | 0x6FFFE..=0x6FFFF
            | 0x7FFFE..=0x7FFFF
            | 0x8FFFE..=0x8FFFF
            | 0x9FFFE..=0x9FFFF
            | 0xAFFFE..=0xAFFFF
            | 0xBFFFE..=0xBFFFF
            | 0xCFFFE..=0xCFFFF
            | 0xDFFFE..=0xDFFFF
            | 0xEFFFE..=0xEFFFF
            | 0xFFFFE..=0xFFFFF
            | 0x10FFFE..=0x10FFFF
    ) {
        return true;
    }
    // C.6 Inappropriate for plain text, C.7 canonical representation, C.8 display, C.9 tagging
    matches!(
        cp,
        0xFFF9..=0xFFFD
            | 0x2FF0..=0x2FFB
            | 0x0340..=0x0341
            | 0x200E..=0x200F
            | 0x202A..=0x202E
            | 0x206A..=0x206F
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// RFC 3454 Table A.1 — complete set of 396 unassigned code point ranges in
/// Unicode 3.2. Ensures `pg_saslprep` falls back to raw bytes identically to
/// PostgreSQL / libpq for passwords containing post-Unicode-3.2 characters.
fn is_rfc3454_a1_unassigned(cp: u32) -> bool {
    const RANGES: &[(u32, u32)] = &[
        (0x0221, 0x0221),
        (0x0234, 0x024F),
        (0x02AE, 0x02AF),
        (0x02EF, 0x02FF),
        (0x0350, 0x035F),
        (0x0370, 0x0373),
        (0x0376, 0x0379),
        (0x037B, 0x037D),
        (0x037F, 0x0383),
        (0x038B, 0x038B),
        (0x038D, 0x038D),
        (0x03A2, 0x03A2),
        (0x03CF, 0x03CF),
        (0x03F7, 0x03FF),
        (0x0487, 0x0487),
        (0x04CF, 0x04CF),
        (0x04F6, 0x04F7),
        (0x04FA, 0x04FF),
        (0x0510, 0x0530),
        (0x0557, 0x0558),
        (0x0560, 0x0560),
        (0x0588, 0x0588),
        (0x058B, 0x0590),
        (0x05A2, 0x05A2),
        (0x05BA, 0x05BA),
        (0x05C5, 0x05CF),
        (0x05EB, 0x05EF),
        (0x05F5, 0x060B),
        (0x060D, 0x061A),
        (0x061C, 0x061E),
        (0x0620, 0x0620),
        (0x063B, 0x063F),
        (0x0656, 0x065F),
        (0x06EE, 0x06EF),
        (0x06FF, 0x06FF),
        (0x070E, 0x070E),
        (0x072D, 0x072F),
        (0x074B, 0x077F),
        (0x07B2, 0x0900),
        (0x0904, 0x0904),
        (0x093A, 0x093B),
        (0x094E, 0x094F),
        (0x0955, 0x0957),
        (0x0971, 0x0980),
        (0x0984, 0x0984),
        (0x098D, 0x098E),
        (0x0991, 0x0992),
        (0x09A9, 0x09A9),
        (0x09B1, 0x09B1),
        (0x09B3, 0x09B5),
        (0x09BA, 0x09BB),
        (0x09BD, 0x09BD),
        (0x09C5, 0x09C6),
        (0x09C9, 0x09CA),
        (0x09CE, 0x09D6),
        (0x09D8, 0x09DB),
        (0x09DE, 0x09DE),
        (0x09E4, 0x09E5),
        (0x09FB, 0x0A01),
        (0x0A03, 0x0A04),
        (0x0A0B, 0x0A0E),
        (0x0A11, 0x0A12),
        (0x0A29, 0x0A29),
        (0x0A31, 0x0A31),
        (0x0A34, 0x0A34),
        (0x0A37, 0x0A37),
        (0x0A3A, 0x0A3B),
        (0x0A3D, 0x0A3D),
        (0x0A43, 0x0A46),
        (0x0A49, 0x0A4A),
        (0x0A4E, 0x0A58),
        (0x0A5D, 0x0A5D),
        (0x0A5F, 0x0A65),
        (0x0A75, 0x0A80),
        (0x0A84, 0x0A84),
        (0x0A8C, 0x0A8C),
        (0x0A8E, 0x0A8E),
        (0x0A92, 0x0A92),
        (0x0AA9, 0x0AA9),
        (0x0AB1, 0x0AB1),
        (0x0AB4, 0x0AB4),
        (0x0ABA, 0x0ABB),
        (0x0AC6, 0x0AC6),
        (0x0ACA, 0x0ACA),
        (0x0ACE, 0x0ACF),
        (0x0AD1, 0x0ADF),
        (0x0AE1, 0x0AE5),
        (0x0AF0, 0x0B00),
        (0x0B04, 0x0B04),
        (0x0B0D, 0x0B0E),
        (0x0B11, 0x0B12),
        (0x0B29, 0x0B29),
        (0x0B31, 0x0B31),
        (0x0B34, 0x0B35),
        (0x0B3A, 0x0B3B),
        (0x0B44, 0x0B46),
        (0x0B49, 0x0B4A),
        (0x0B4E, 0x0B55),
        (0x0B58, 0x0B5B),
        (0x0B5E, 0x0B5E),
        (0x0B62, 0x0B65),
        (0x0B71, 0x0B81),
        (0x0B84, 0x0B84),
        (0x0B8B, 0x0B8D),
        (0x0B91, 0x0B91),
        (0x0B96, 0x0B98),
        (0x0B9B, 0x0B9B),
        (0x0B9D, 0x0B9D),
        (0x0BA0, 0x0BA2),
        (0x0BA5, 0x0BA7),
        (0x0BAB, 0x0BAD),
        (0x0BB6, 0x0BB6),
        (0x0BBA, 0x0BBD),
        (0x0BC3, 0x0BC5),
        (0x0BC9, 0x0BC9),
        (0x0BCE, 0x0BD6),
        (0x0BD8, 0x0BE6),
        (0x0BF3, 0x0C00),
        (0x0C04, 0x0C04),
        (0x0C0D, 0x0C0D),
        (0x0C11, 0x0C11),
        (0x0C29, 0x0C29),
        (0x0C34, 0x0C34),
        (0x0C3A, 0x0C3D),
        (0x0C45, 0x0C45),
        (0x0C49, 0x0C49),
        (0x0C4E, 0x0C54),
        (0x0C57, 0x0C5F),
        (0x0C62, 0x0C65),
        (0x0C70, 0x0C81),
        (0x0C84, 0x0C84),
        (0x0C8D, 0x0C8D),
        (0x0C91, 0x0C91),
        (0x0CA9, 0x0CA9),
        (0x0CB4, 0x0CB4),
        (0x0CBA, 0x0CBD),
        (0x0CC5, 0x0CC5),
        (0x0CC9, 0x0CC9),
        (0x0CCE, 0x0CD4),
        (0x0CD7, 0x0CDD),
        (0x0CDF, 0x0CDF),
        (0x0CE2, 0x0CE5),
        (0x0CF0, 0x0D01),
        (0x0D04, 0x0D04),
        (0x0D0D, 0x0D0D),
        (0x0D11, 0x0D11),
        (0x0D29, 0x0D29),
        (0x0D3A, 0x0D3D),
        (0x0D44, 0x0D45),
        (0x0D49, 0x0D49),
        (0x0D4E, 0x0D56),
        (0x0D58, 0x0D5F),
        (0x0D62, 0x0D65),
        (0x0D70, 0x0D81),
        (0x0D84, 0x0D84),
        (0x0D97, 0x0D99),
        (0x0DB2, 0x0DB2),
        (0x0DBC, 0x0DBC),
        (0x0DBE, 0x0DBF),
        (0x0DC7, 0x0DC9),
        (0x0DCB, 0x0DCE),
        (0x0DD5, 0x0DD5),
        (0x0DD7, 0x0DD7),
        (0x0DE0, 0x0DF1),
        (0x0DF5, 0x0E00),
        (0x0E3B, 0x0E3E),
        (0x0E5C, 0x0E80),
        (0x0E83, 0x0E83),
        (0x0E85, 0x0E86),
        (0x0E89, 0x0E89),
        (0x0E8B, 0x0E8C),
        (0x0E8E, 0x0E93),
        (0x0E98, 0x0E98),
        (0x0EA0, 0x0EA0),
        (0x0EA4, 0x0EA4),
        (0x0EA6, 0x0EA6),
        (0x0EA8, 0x0EA9),
        (0x0EAC, 0x0EAC),
        (0x0EBA, 0x0EBA),
        (0x0EBE, 0x0EBF),
        (0x0EC5, 0x0EC5),
        (0x0EC7, 0x0EC7),
        (0x0ECE, 0x0ECF),
        (0x0EDA, 0x0EDB),
        (0x0EDE, 0x0EFF),
        (0x0F48, 0x0F48),
        (0x0F6B, 0x0F70),
        (0x0F8C, 0x0F8F),
        (0x0F98, 0x0F98),
        (0x0FBD, 0x0FBD),
        (0x0FCD, 0x0FCE),
        (0x0FD0, 0x0FFF),
        (0x1022, 0x1022),
        (0x1028, 0x1028),
        (0x102B, 0x102B),
        (0x1033, 0x1035),
        (0x103A, 0x103F),
        (0x105A, 0x109F),
        (0x10C6, 0x10CF),
        (0x10F9, 0x10FA),
        (0x10FC, 0x10FF),
        (0x115A, 0x115E),
        (0x11A3, 0x11A7),
        (0x11FA, 0x11FF),
        (0x1207, 0x1207),
        (0x1247, 0x1247),
        (0x1249, 0x1249),
        (0x124E, 0x124F),
        (0x1257, 0x1257),
        (0x1259, 0x1259),
        (0x125E, 0x125F),
        (0x1287, 0x1287),
        (0x1289, 0x1289),
        (0x128E, 0x128F),
        (0x12AF, 0x12AF),
        (0x12B1, 0x12B1),
        (0x12B6, 0x12B7),
        (0x12BF, 0x12BF),
        (0x12C1, 0x12C1),
        (0x12C6, 0x12C7),
        (0x12CF, 0x12CF),
        (0x12D7, 0x12D7),
        (0x12EF, 0x12EF),
        (0x130F, 0x130F),
        (0x1311, 0x1311),
        (0x1316, 0x1317),
        (0x131F, 0x131F),
        (0x1347, 0x1347),
        (0x135B, 0x1360),
        (0x137D, 0x139F),
        (0x13F5, 0x1400),
        (0x1677, 0x167F),
        (0x169D, 0x169F),
        (0x16F1, 0x16FF),
        (0x170D, 0x170D),
        (0x1715, 0x171F),
        (0x1737, 0x173F),
        (0x1754, 0x175F),
        (0x176D, 0x176D),
        (0x1771, 0x1771),
        (0x1774, 0x177F),
        (0x17DD, 0x17DF),
        (0x17EA, 0x17FF),
        (0x180F, 0x180F),
        (0x181A, 0x181F),
        (0x1878, 0x187F),
        (0x18AA, 0x1DFF),
        (0x1E9C, 0x1E9F),
        (0x1EFA, 0x1EFF),
        (0x1F16, 0x1F17),
        (0x1F1E, 0x1F1F),
        (0x1F46, 0x1F47),
        (0x1F4E, 0x1F4F),
        (0x1F58, 0x1F58),
        (0x1F5A, 0x1F5A),
        (0x1F5C, 0x1F5C),
        (0x1F5E, 0x1F5E),
        (0x1F7E, 0x1F7F),
        (0x1FB5, 0x1FB5),
        (0x1FC5, 0x1FC5),
        (0x1FD4, 0x1FD5),
        (0x1FDC, 0x1FDC),
        (0x1FF0, 0x1FF1),
        (0x1FF5, 0x1FF5),
        (0x1FFF, 0x1FFF),
        (0x2053, 0x2056),
        (0x2058, 0x205E),
        (0x2064, 0x2069),
        (0x2072, 0x2073),
        (0x208F, 0x209F),
        (0x20B2, 0x20CF),
        (0x20EB, 0x20FF),
        (0x213B, 0x213C),
        (0x214C, 0x2152),
        (0x2184, 0x218F),
        (0x23CF, 0x23FF),
        (0x2427, 0x243F),
        (0x244B, 0x245F),
        (0x24FF, 0x24FF),
        (0x2614, 0x2615),
        (0x2618, 0x2618),
        (0x267E, 0x267F),
        (0x268A, 0x2700),
        (0x2705, 0x2705),
        (0x270A, 0x270B),
        (0x2728, 0x2728),
        (0x274C, 0x274C),
        (0x274E, 0x274E),
        (0x2753, 0x2755),
        (0x2757, 0x2757),
        (0x275F, 0x2760),
        (0x2795, 0x2797),
        (0x27B0, 0x27B0),
        (0x27BF, 0x27CF),
        (0x27EC, 0x27EF),
        (0x2B00, 0x2E7F),
        (0x2E9A, 0x2E9A),
        (0x2EF4, 0x2EFF),
        (0x2FD6, 0x2FEF),
        (0x2FFC, 0x2FFF),
        (0x3040, 0x3040),
        (0x3097, 0x3098),
        (0x3100, 0x3104),
        (0x312D, 0x3130),
        (0x318F, 0x318F),
        (0x31B8, 0x31EF),
        (0x321D, 0x321F),
        (0x3244, 0x3250),
        (0x327C, 0x327E),
        (0x32CC, 0x32CF),
        (0x32FF, 0x32FF),
        (0x3377, 0x337A),
        (0x33DE, 0x33DF),
        (0x33FF, 0x33FF),
        (0x4DB6, 0x4DFF),
        (0x9FA6, 0x9FFF),
        (0xA48D, 0xA48F),
        (0xA4C7, 0xABFF),
        (0xD7A4, 0xD7FF),
        (0xFA2E, 0xFA2F),
        (0xFA6B, 0xFAFF),
        (0xFB07, 0xFB12),
        (0xFB18, 0xFB1C),
        (0xFB37, 0xFB37),
        (0xFB3D, 0xFB3D),
        (0xFB3F, 0xFB3F),
        (0xFB42, 0xFB42),
        (0xFB45, 0xFB45),
        (0xFBB2, 0xFBD2),
        (0xFD40, 0xFD4F),
        (0xFD90, 0xFD91),
        (0xFDC8, 0xFDCF),
        (0xFDFD, 0xFDFF),
        (0xFE10, 0xFE1F),
        (0xFE24, 0xFE2F),
        (0xFE47, 0xFE48),
        (0xFE53, 0xFE53),
        (0xFE67, 0xFE67),
        (0xFE6C, 0xFE6F),
        (0xFE75, 0xFE75),
        (0xFEFD, 0xFEFE),
        (0xFF00, 0xFF00),
        (0xFFBF, 0xFFC1),
        (0xFFC8, 0xFFC9),
        (0xFFD0, 0xFFD1),
        (0xFFD8, 0xFFD9),
        (0xFFDD, 0xFFDF),
        (0xFFE7, 0xFFE7),
        (0xFFEF, 0xFFF8),
        (0x10000, 0x102FF),
        (0x1031F, 0x1031F),
        (0x10324, 0x1032F),
        (0x1034B, 0x103FF),
        (0x10426, 0x10427),
        (0x1044E, 0x1CFFF),
        (0x1D0F6, 0x1D0FF),
        (0x1D127, 0x1D129),
        (0x1D1DE, 0x1D3FF),
        (0x1D455, 0x1D455),
        (0x1D49D, 0x1D49D),
        (0x1D4A0, 0x1D4A1),
        (0x1D4A3, 0x1D4A4),
        (0x1D4A7, 0x1D4A8),
        (0x1D4AD, 0x1D4AD),
        (0x1D4BA, 0x1D4BA),
        (0x1D4BC, 0x1D4BC),
        (0x1D4C1, 0x1D4C1),
        (0x1D4C4, 0x1D4C4),
        (0x1D506, 0x1D506),
        (0x1D50B, 0x1D50C),
        (0x1D515, 0x1D515),
        (0x1D51D, 0x1D51D),
        (0x1D53A, 0x1D53A),
        (0x1D53F, 0x1D53F),
        (0x1D545, 0x1D545),
        (0x1D547, 0x1D549),
        (0x1D551, 0x1D551),
        (0x1D6A4, 0x1D6A7),
        (0x1D7CA, 0x1D7CD),
        (0x1D800, 0x1FFFD),
        (0x2A6D7, 0x2F7FF),
        (0x2FA1E, 0x2FFFD),
        (0x30000, 0x3FFFD),
        (0x40000, 0x4FFFD),
        (0x50000, 0x5FFFD),
        (0x60000, 0x6FFFD),
        (0x70000, 0x7FFFD),
        (0x80000, 0x8FFFD),
        (0x90000, 0x9FFFD),
        (0xA0000, 0xAFFFD),
        (0xB0000, 0xBFFFD),
        (0xC0000, 0xCFFFD),
        (0xD0000, 0xDFFFD),
        (0xE0000, 0xE0000),
        (0xE0002, 0xE001F),
        (0xE0080, 0xEFFFD),
    ];
    RANGES
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn check_rfc3454_bidi(s: &str) -> bool {
    let mut has_randalcat = false;
    let mut has_lcat = false;
    let mut first_randalcat = false;
    let mut last_randalcat = false;
    for (idx, ch) in s.chars().enumerate() {
        let cp = ch as u32;
        let is_r = matches!(cp, 0x05BE..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFC);
        let is_l = ch.is_ascii_alphabetic()
            || matches!(cp, 0x00C0..=0x02AF | 0x0370..=0x058F | 0x0900..=0x1FFF);
        if is_r {
            has_randalcat = true;
            if idx == 0 {
                first_randalcat = true;
            }
            last_randalcat = true;
        } else {
            last_randalcat = false;
            if is_l {
                has_lcat = true;
            }
        }
    }
    if has_randalcat && (has_lcat || !first_randalcat || !last_randalcat) {
        return false;
    }
    true
}

/// Precomputed SCRAM-SHA-256 verifier for a session's local stand-in token.
#[derive(Clone)]
pub struct ScramVerifier {
    salt: Vec<u8>,
    iterations: u32,
    stored_key: Zeroizing<[u8; 32]>,
    server_key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for ScramVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScramVerifier")
            .field("iterations", &self.iterations)
            .field("salt_len", &self.salt.len())
            .finish()
    }
}

impl ScramVerifier {
    /// Derives a new random-salted SCRAM-SHA-256 verifier for `token`.
    pub fn from_token(token: &str, iterations: u32) -> Result<Self, ScramError> {
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        Self::from_token_and_salt(token, &salt, iterations)
    }

    pub fn from_token_and_salt(
        token: &str,
        salt: &[u8],
        iterations: u32,
    ) -> Result<Self, ScramError> {
        let iters = NonZeroU32::new(iterations)
            .filter(|&n| n.get() >= 1 && n.get() <= MAX_UPSTREAM_SCRAM_ITERATIONS)
            .ok_or(ScramError::InvalidIterations(iterations))?;
        let prepped = pg_saslprep(token.as_bytes());
        let salted = hi_sha256(&prepped, salt, iters);
        let client_key = hmac_sha256(&*salted, b"Client Key");
        let stored_key = sha256_bytes(&*client_key);
        let server_key = hmac_sha256(&*salted, b"Server Key");
        Ok(Self {
            salt: salt.to_vec(),
            iterations,
            stored_key,
            server_key,
        })
    }
}

/// Local-side SCRAM-SHA-256 server state machine.
///
/// Offers `SCRAM-SHA-256` only (never `-PLUS` locally, per v1 §6) and verifies
/// exact GS2 header parity between `client-first` and `client-final`.
pub struct ScramServer {
    verifier: ScramVerifier,
    gs2_header: &'static [u8],
    combined_nonce: String,
    client_first_bare: String,
    server_first: String,
}

impl ScramServer {
    pub fn accept_client_first(
        verifier: ScramVerifier,
        client_first: &[u8],
    ) -> Result<(Self, String), ScramError> {
        let mut server_nonce_raw = [0u8; 18];
        rand::rng().fill_bytes(&mut server_nonce_raw);
        let server_nonce = STANDARD.encode(server_nonce_raw);
        Self::accept_client_first_with_nonce(verifier, client_first, &server_nonce)
    }

    pub fn accept_client_first_with_nonce(
        verifier: ScramVerifier,
        client_first: &[u8],
        server_nonce: &str,
    ) -> Result<(Self, String), ScramError> {
        let text = std::str::from_utf8(client_first)
            .map_err(|_| ScramError::Malformed("non-UTF-8 client-first-message".to_owned()))?;
        let (gs2_flag, rest) = text
            .split_once(',')
            .ok_or_else(|| ScramError::Malformed("missing GS2 header".to_owned()))?;
        let gs2_header: &'static [u8] = match gs2_flag {
            "n" => b"n,,",
            "y" => b"y,,",
            _ => {
                return Err(ScramError::Unsupported(format!(
                    "local SCRAM does not support GS2 flag `{gs2_flag}`"
                )));
            }
        };
        let (authzid, client_first_bare) = rest
            .split_once(',')
            .ok_or_else(|| ScramError::Malformed("missing GS2 authzid separator".to_owned()))?;
        if !authzid.is_empty() {
            return Err(ScramError::Unsupported(
                "local SCRAM does not support non-empty authzid".to_owned(),
            ));
        }

        let mut client_nonce = None;
        for attr in client_first_bare.split(',') {
            if let Some(r) = attr.strip_prefix("r=") {
                client_nonce = Some(r);
            } else if attr.starts_with("n=") {
                // Username is validated separately against the binding.
            } else if attr.starts_with("m=") {
                return Err(ScramError::Unsupported(
                    "mandatory SCRAM extension not supported".to_owned(),
                ));
            }
        }
        let Some(c_nonce) = client_nonce else {
            return Err(ScramError::Malformed(
                "missing client nonce `r=`".to_owned(),
            ));
        };
        if c_nonce.is_empty() || c_nonce.len() > 256 || c_nonce.contains(',') {
            return Err(ScramError::Malformed("invalid client nonce".to_owned()));
        }

        let combined_nonce = format!("{c_nonce}{server_nonce}");
        let salt_b64 = STANDARD.encode(&verifier.salt);
        let server_first = format!("r={combined_nonce},s={salt_b64},i={}", verifier.iterations);
        Ok((
            Self {
                verifier,
                gs2_header,
                combined_nonce,
                client_first_bare: client_first_bare.to_owned(),
                server_first: server_first.clone(),
            },
            server_first,
        ))
    }

    /// Verifies `client-final-message` in constant time and returns `server-final-message`.
    pub fn finish(&self, client_final: &[u8]) -> Result<String, ScramError> {
        let text = std::str::from_utf8(client_final)
            .map_err(|_| ScramError::Malformed("non-UTF-8 client-final-message".to_owned()))?;
        let (without_proof, proof_part) = text
            .rsplit_once(",p=")
            .ok_or_else(|| ScramError::Malformed("missing client proof `p=`".to_owned()))?;

        let mut c_attr = None;
        let mut r_attr = None;
        for attr in without_proof.split(',') {
            if let Some(c) = attr.strip_prefix("c=") {
                c_attr = Some(c);
            } else if let Some(r) = attr.strip_prefix("r=") {
                r_attr = Some(r);
            }
        }
        let Some(c_b64) = c_attr else {
            return Err(ScramError::Malformed("missing `c=` attribute".to_owned()));
        };
        let gs2_bytes = STANDARD
            .decode(c_b64)
            .map_err(|_| ScramError::Malformed("invalid base64 in `c=`".to_owned()))?;
        if gs2_bytes.as_slice() != self.gs2_header {
            return Err(ScramError::AuthFailed);
        }
        if r_attr != Some(self.combined_nonce.as_str()) {
            return Err(ScramError::AuthFailed);
        }

        let proof_bytes = Zeroizing::new(
            STANDARD
                .decode(proof_part)
                .map_err(|_| ScramError::Malformed("invalid base64 in `p=`".to_owned()))?,
        );
        if proof_bytes.len() != 32 {
            return Err(ScramError::AuthFailed);
        }

        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, self.server_first, without_proof
        );
        let client_sig = hmac_sha256(&*self.verifier.stored_key, auth_message.as_bytes());
        let mut recovered_client_key = Zeroizing::new([0u8; 32]);
        for i in 0..32 {
            recovered_client_key[i] = proof_bytes[i] ^ client_sig[i];
        }
        let computed_stored_key = sha256_bytes(&*recovered_client_key);
        if computed_stored_key
            .as_slice()
            .ct_eq(self.verifier.stored_key.as_slice())
            .unwrap_u8()
            != 1
        {
            return Err(ScramError::AuthFailed);
        }

        let server_sig = hmac_sha256(&*self.verifier.server_key, auth_message.as_bytes());
        Ok(format!("v={}", STANDARD.encode(server_sig.as_slice())))
    }
}

/// Channel binding mode for upstream SCRAM client authentication.
#[derive(Debug, Clone)]
pub enum ChannelBinding {
    /// Plain `SCRAM-SHA-256` without TLS (gs2 header `n,,`).
    None,
    /// Plain `SCRAM-SHA-256` over TLS when server did not advertise `-PLUS` (gs2 header `y,,`).
    SupportedNotUsed,
    /// `SCRAM-SHA-256-PLUS` with `tls-server-end-point` certificate hash.
    TlsServerEndPoint(Vec<u8>),
}

const SCRAM_KEY_CACHE_MAX_ENTRIES: usize = 4;
const SCRAM_KEY_CACHE_MAX_SALT_BYTES: usize = 256;

/// Session-scoped bounded cache of verified SCRAM-SHA-256 `(client_key, server_key)`
/// pairs keyed by `(HMAC(cache_key, password), salt, iterations)`, avoiding
/// repeated PBKDF2-HMAC-SHA256 derivations across pooled connections.
/// Heap-boxed key material is zeroized on eviction and drop.
pub struct ScramKeyCache {
    hmac_key: Zeroizing<[u8; 32]>,
    inner: parking_lot::Mutex<Vec<CachedScramKeys>>,
}

struct CachedScramKeys {
    password_mac: Box<Zeroizing<[u8; 32]>>,
    salt: Vec<u8>,
    iterations: u32,
    client_key: Box<Zeroizing<[u8; 32]>>,
    server_key: Box<Zeroizing<[u8; 32]>>,
}

struct PendingScramCacheEntry {
    salt: Vec<u8>,
    iterations: u32,
    client_key: Box<Zeroizing<[u8; 32]>>,
    server_key: Box<Zeroizing<[u8; 32]>>,
}

pub type ScramKeyPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

impl Default for ScramKeyCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ScramKeyCache {
    pub fn new() -> Self {
        let mut hmac_key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *hmac_key);
        Self {
            hmac_key,
            inner: parking_lot::Mutex::new(Vec::with_capacity(SCRAM_KEY_CACHE_MAX_ENTRIES)),
        }
    }

    fn password_mac(&self, password: &[u8]) -> Zeroizing<[u8; 32]> {
        hmac_sha256(&*self.hmac_key, password)
    }

    pub(crate) fn get(
        &self,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
    ) -> Option<ScramKeyPair> {
        if salt.len() > SCRAM_KEY_CACHE_MAX_SALT_BYTES {
            return None;
        }
        let mac = self.password_mac(password);
        let mut guard = self.inner.lock();
        let pos = guard.iter().position(|entry| {
            entry.iterations == iterations
                && entry.salt.as_slice() == salt
                && entry
                    .password_mac
                    .as_slice()
                    .ct_eq(mac.as_slice())
                    .unwrap_u8()
                    == 1
        })?;
        let pair = (
            Zeroizing::new(**guard[pos].client_key),
            Zeroizing::new(**guard[pos].server_key),
        );
        guard[pos..].rotate_left(1);
        Some(pair)
    }

    pub(crate) fn insert(
        &self,
        password: &[u8],
        salt: Vec<u8>,
        iterations: u32,
        client_key: Box<Zeroizing<[u8; 32]>>,
        server_key: Box<Zeroizing<[u8; 32]>>,
    ) {
        if salt.len() > SCRAM_KEY_CACHE_MAX_SALT_BYTES {
            return;
        }
        let mac = self.password_mac(password);
        let mut guard = self.inner.lock();
        if let Some(pos) = guard.iter().position(|entry| {
            entry.iterations == iterations
                && entry.salt.as_slice() == salt.as_slice()
                && entry
                    .password_mac
                    .as_slice()
                    .ct_eq(mac.as_slice())
                    .unwrap_u8()
                    == 1
        }) {
            guard.remove(pos);
        } else if guard.len() >= SCRAM_KEY_CACHE_MAX_ENTRIES {
            guard.remove(0);
        }
        guard.push(CachedScramKeys {
            password_mac: Box::new(mac),
            salt,
            iterations,
            client_key,
            server_key,
        });
    }
}

/// Upstream SCRAM-SHA-256 / SCRAM-SHA-256-PLUS client state machine.
pub struct ScramClient {
    password: Zeroizing<Vec<u8>>,
    channel_binding: ChannelBinding,
    client_nonce: String,
    client_first_bare: String,
    expected_server_sig: Option<Zeroizing<[u8; 32]>>,
    pending_cache_entry: Option<PendingScramCacheEntry>,
}

impl ScramClient {
    pub fn start(password: Zeroizing<Vec<u8>>, channel_binding: ChannelBinding) -> (Self, String) {
        let mut nonce_raw = [0u8; 18];
        rand::rng().fill_bytes(&mut nonce_raw);
        let client_nonce = STANDARD.encode(nonce_raw);
        Self::start_with_nonce(password, channel_binding, client_nonce)
    }

    pub fn start_with_nonce(
        password: Zeroizing<Vec<u8>>,
        channel_binding: ChannelBinding,
        client_nonce: String,
    ) -> (Self, String) {
        let gs2_header = match &channel_binding {
            ChannelBinding::None => "n,,",
            ChannelBinding::SupportedNotUsed => "y,,",
            ChannelBinding::TlsServerEndPoint(_) => "p=tls-server-end-point,,",
        };
        let client_first_bare = format!("n=,r={client_nonce}");
        let client_first = format!("{gs2_header}{client_first_bare}");
        (
            Self {
                password,
                channel_binding,
                client_nonce,
                client_first_bare,
                expected_server_sig: None,
                pending_cache_entry: None,
            },
            client_first,
        )
    }

    pub fn mechanism(&self) -> &'static str {
        match self.channel_binding {
            ChannelBinding::TlsServerEndPoint(_) => MECH_SCRAM_SHA_256_PLUS,
            ChannelBinding::None | ChannelBinding::SupportedNotUsed => MECH_SCRAM_SHA_256,
        }
    }

    /// Processes `server-first-message` (applying RFC 4013 `pg_saslprep` and
    /// PBKDF2-HMAC-SHA256) and returns `client-final-message`.
    /// Callers on an async runtime should execute this inside `spawn_blocking`.
    pub fn handle_server_first(&mut self, server_first: &[u8]) -> Result<String, ScramError> {
        self.handle_server_first_cached(server_first, None)
    }

    /// Fast-path attempt using `cache` without running PBKDF2 or blocking a
    /// thread pool worker. Returns `Ok(Some(client_final))` on cache hit, or
    /// `Ok(None)` on cache miss (caller should then invoke
    /// [`Self::handle_server_first_cached`] on a blocking thread).
    pub fn try_handle_server_first_from_cache(
        &mut self,
        server_first: &[u8],
        cache: &ScramKeyCache,
    ) -> Result<Option<String>, ScramError> {
        let parsed = self.parse_server_first(server_first)?;
        let Some((client_key, server_key)) =
            cache.get(&self.password, &parsed.salt, parsed.iterations.get())
        else {
            return Ok(None);
        };
        self.pending_cache_entry = None;
        Ok(Some(self.finish_server_first(
            &parsed.client_final_without_proof,
            &parsed.auth_message,
            &client_key,
            &server_key,
        )))
    }

    /// Like [`Self::handle_server_first`], reusing `cache` on hit or staging
    /// the newly derived `(client_key, server_key)` pair to be committed via
    /// [`Self::commit_cached_keys`] only after [`Self::verify_server_final`] succeeds.
    pub fn handle_server_first_cached(
        &mut self,
        server_first: &[u8],
        cache: Option<&ScramKeyCache>,
    ) -> Result<String, ScramError> {
        let parsed = self.parse_server_first(server_first)?;
        let (client_key, server_key) = if let Some(c) = cache
            && let Some((ck, sk)) = c.get(&self.password, &parsed.salt, parsed.iterations.get())
        {
            self.pending_cache_entry = None;
            (ck, sk)
        } else {
            let prepped = pg_saslprep(&self.password);
            let salted = hi_sha256(&prepped, &parsed.salt, parsed.iterations);
            let ck = hmac_sha256(&*salted, b"Client Key");
            let sk = hmac_sha256(&*salted, b"Server Key");
            self.pending_cache_entry =
                if cache.is_some() && parsed.salt.len() <= SCRAM_KEY_CACHE_MAX_SALT_BYTES {
                    Some(PendingScramCacheEntry {
                        salt: parsed.salt,
                        iterations: parsed.iterations.get(),
                        client_key: Box::new(ck.clone()),
                        server_key: Box::new(sk.clone()),
                    })
                } else {
                    None
                };
            (ck, sk)
        };
        Ok(self.finish_server_first(
            &parsed.client_final_without_proof,
            &parsed.auth_message,
            &client_key,
            &server_key,
        ))
    }

    /// Commits staged derived SCRAM keys into `cache`. Call only after
    /// [`Self::verify_server_final`] succeeds so failed or aborted handshakes
    /// cannot evict verified entries.
    pub fn commit_cached_keys(&mut self, cache: &ScramKeyCache) {
        if let Some(entry) = self.pending_cache_entry.take() {
            cache.insert(
                &self.password,
                entry.salt,
                entry.iterations,
                entry.client_key,
                entry.server_key,
            );
        }
    }

    fn parse_server_first(&self, server_first: &[u8]) -> Result<ParsedServerFirst, ScramError> {
        let text = std::str::from_utf8(server_first)
            .map_err(|_| ScramError::Malformed("non-UTF-8 server-first-message".to_owned()))?;
        let mut combined_nonce = None;
        let mut salt_b64 = None;
        let mut iterations = None;

        for attr in text.split(',') {
            if let Some(r) = attr.strip_prefix("r=") {
                combined_nonce = Some(r);
            } else if let Some(s) = attr.strip_prefix("s=") {
                salt_b64 = Some(s);
            } else if let Some(i) = attr.strip_prefix("i=") {
                let parsed = i
                    .parse::<u32>()
                    .map_err(|_| ScramError::Malformed("invalid iteration count".to_owned()))?;
                iterations = Some(parsed);
            } else if attr.starts_with("m=") {
                return Err(ScramError::Unsupported(
                    "mandatory SCRAM extension from server not supported".to_owned(),
                ));
            }
        }

        let Some(r) = combined_nonce else {
            return Err(ScramError::Malformed(
                "missing server nonce `r=`".to_owned(),
            ));
        };
        if !r.starts_with(&self.client_nonce) || r.len() <= self.client_nonce.len() {
            return Err(ScramError::Malformed(
                "server nonce does not extend client nonce".to_owned(),
            ));
        }
        let Some(s_b64) = salt_b64 else {
            return Err(ScramError::Malformed("missing server salt `s=`".to_owned()));
        };
        let salt = STANDARD
            .decode(s_b64)
            .map_err(|_| ScramError::Malformed("invalid base64 salt".to_owned()))?;
        let Some(iters) = iterations else {
            return Err(ScramError::Malformed(
                "missing server iteration count `i=`".to_owned(),
            ));
        };
        if !(MIN_UPSTREAM_SCRAM_ITERATIONS..=MAX_UPSTREAM_SCRAM_ITERATIONS).contains(&iters) {
            return Err(ScramError::InvalidIterations(iters));
        }
        let iters_nz = NonZeroU32::new(iters).ok_or(ScramError::InvalidIterations(iters))?;

        let mut cb_input = Vec::new();
        match &self.channel_binding {
            ChannelBinding::None => cb_input.extend_from_slice(b"n,,"),
            ChannelBinding::SupportedNotUsed => cb_input.extend_from_slice(b"y,,"),
            ChannelBinding::TlsServerEndPoint(hash) => {
                cb_input.extend_from_slice(b"p=tls-server-end-point,,");
                cb_input.extend_from_slice(hash);
            }
        }
        let c_b64 = STANDARD.encode(&cb_input);
        let client_final_without_proof = format!("c={c_b64},r={r}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, text, client_final_without_proof
        );
        Ok(ParsedServerFirst {
            salt,
            iterations: iters_nz,
            client_final_without_proof,
            auth_message,
        })
    }

    fn finish_server_first(
        &mut self,
        client_final_without_proof: &str,
        auth_message: &str,
        client_key: &Zeroizing<[u8; 32]>,
        server_key: &Zeroizing<[u8; 32]>,
    ) -> String {
        let stored_key = sha256_bytes(&**client_key);
        let client_sig = hmac_sha256(&*stored_key, auth_message.as_bytes());
        let mut proof = Zeroizing::new([0u8; 32]);
        for idx in 0..32 {
            proof[idx] = client_key[idx] ^ client_sig[idx];
        }

        let server_sig = hmac_sha256(&**server_key, auth_message.as_bytes());
        self.expected_server_sig = Some(server_sig);

        format!(
            "{client_final_without_proof},p={}",
            STANDARD.encode(proof.as_slice())
        )
    }

    /// Verifies `server-final-message` (`v=<base64>`) in constant time.
    pub fn verify_server_final(&self, server_final: &[u8]) -> Result<(), ScramError> {
        let Some(expected) = &self.expected_server_sig else {
            return Err(ScramError::Malformed(
                "verify_server_final called before handle_server_first".to_owned(),
            ));
        };
        let text = std::str::from_utf8(server_final)
            .map_err(|_| ScramError::Malformed("non-UTF-8 server-final-message".to_owned()))?;
        let mut verifier_b64 = None;
        for attr in text.split(',') {
            if let Some(v) = attr.strip_prefix("v=") {
                verifier_b64 = Some(v);
            } else if attr.starts_with("e=") {
                return Err(ScramError::AuthFailed);
            }
        }
        let Some(v_b64) = verifier_b64 else {
            return Err(ScramError::Malformed(
                "missing server signature `v=`".to_owned(),
            ));
        };
        let got = STANDARD
            .decode(v_b64)
            .map_err(|_| ScramError::Malformed("invalid base64 in `v=`".to_owned()))?;
        if got.len() != 32 || got.as_slice().ct_eq(expected.as_slice()).unwrap_u8() != 1 {
            return Err(ScramError::InvalidServerSignature);
        }
        Ok(())
    }
}

fn hi_sha256(password: &[u8], salt: &[u8], iterations: NonZeroU32) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        password,
        &mut *out,
    );
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(tag.as_ref());
    out
}

fn sha256_bytes(data: &[u8]) -> Zeroizing<[u8; 32]> {
    let d = digest::digest(&SHA256, data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(d.as_ref());
    out
}

struct ParsedServerFirst {
    salt: Vec<u8>,
    iterations: NonZeroU32,
    client_final_without_proof: String,
    auth_message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4013 Section 3 SASLprep test vectors + libpq raw-bytes fallback.
    #[test]
    fn pg_saslprep_normalizes_rfc4013_vectors_and_falls_back_on_prohibited_or_non_utf8() {
        // Soft hyphen mapped to nothing: "I\u{00AD}X" -> "IX"
        assert_eq!(pg_saslprep("I\u{00AD}X".as_bytes()).as_slice(), b"IX");
        // Non-breaking space mapped to ASCII space
        assert_eq!(pg_saslprep("a\u{00A0}b".as_bytes()).as_slice(), b"a b");
        // NFKC ligature and decomposed accent
        assert_eq!(pg_saslprep("\u{FB01}".as_bytes()).as_slice(), b"fi");
        assert_eq!(
            pg_saslprep("e\u{0301}".as_bytes()).as_slice(),
            "é".as_bytes()
        );
        // Prohibited ASCII control character -> falls back to raw bytes like libpq
        assert_eq!(pg_saslprep(b"abc\x07def").as_slice(), b"abc\x07def");
        // Post-Unicode-3.2 unassigned code points (RFC 3454 Table A.1) -> fall back to raw bytes like PostgreSQL/libpq
        assert_eq!(pg_saslprep("ｆ😀".as_bytes()).as_slice(), "ｆ😀".as_bytes());
        assert_eq!(pg_saslprep("ｆ✅".as_bytes()).as_slice(), "ｆ✅".as_bytes());
        assert_eq!(pg_saslprep("™ẞ".as_bytes()).as_slice(), "™ẞ".as_bytes());
        // Pre-NFKC prohibited/unassigned and empty-after-mapping match PostgreSQL saslprep.c
        assert_eq!(
            pg_saslprep("\u{1F130}bc".as_bytes()).as_slice(),
            "\u{1F130}bc".as_bytes()
        );
        assert_eq!(
            pg_saslprep("a\u{0340}".as_bytes()).as_slice(),
            "a\u{0340}".as_bytes()
        );
        assert_eq!(
            pg_saslprep("\u{00AD}".as_bytes()).as_slice(),
            "\u{00AD}".as_bytes()
        );
        // Invalid UTF-8 -> falls back to raw bytes like libpq
        assert_eq!(pg_saslprep(b"\xff\xfe").as_slice(), b"\xff\xfe");
    }

    /// RFC 7677 Section 3 official SCRAM-SHA-256 test vector.
    #[test]
    fn scram_client_and_server_match_rfc_7677_test_vector() {
        let password = Zeroizing::new(b"pencil".to_vec());
        let client_nonce = "rOprNGfwEbeRWgbNEkqO".to_owned();
        let (mut client, c_first) =
            ScramClient::start_with_nonce(password, ChannelBinding::None, client_nonce);
        assert_eq!(c_first, "n,,n=,r=rOprNGfwEbeRWgbNEkqO");

        let salt = STANDARD.decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
        let verifier = ScramVerifier::from_token_and_salt("pencil", &salt, 4096).unwrap();
        let (server, s_first) = ScramServer::accept_client_first_with_nonce(
            verifier,
            b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO",
            "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        )
        .unwrap();
        assert_eq!(
            s_first,
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
        );
        let rfc_client_final = b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
        let s_final = server.finish(rfc_client_final).expect("RFC proof verifies");
        assert_eq!(s_final, "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");

        let verifier2 = ScramVerifier::from_token("pencil", 4096).unwrap();
        let (server2, s_first2) =
            ScramServer::accept_client_first(verifier2, c_first.as_bytes()).unwrap();
        let c_final2 = client.handle_server_first(s_first2.as_bytes()).unwrap();
        let s_final2 = server2.finish(c_final2.as_bytes()).unwrap();
        client.verify_server_final(s_final2.as_bytes()).unwrap();
    }

    #[test]
    fn scram_server_enforces_exact_gs2_header_match_and_rejects_wrong_token() {
        let verifier = ScramVerifier::from_token("lpms_real_token", 4096).unwrap();
        assert!(
            ScramServer::accept_client_first(verifier.clone(), b"p=tls-server-end-point,,n=,r=abc")
                .is_err()
        );
        // Client sent `n,,` in client-first; sending `y,,` (eSws) in client-final must fail.
        let (server, s_first) =
            ScramServer::accept_client_first(verifier.clone(), b"n,,n=,r=clientnonce").unwrap();
        let (mut mismatched_gs2_client, _) = ScramClient::start_with_nonce(
            Zeroizing::new(b"lpms_real_token".to_vec()),
            ChannelBinding::SupportedNotUsed,
            "clientnonce".to_owned(),
        );
        let mismatched_final = mismatched_gs2_client
            .handle_server_first(s_first.as_bytes())
            .unwrap();
        assert!(matches!(
            server.finish(mismatched_final.as_bytes()),
            Err(ScramError::AuthFailed)
        ));

        let (server2, s_first2) =
            ScramServer::accept_client_first(verifier, b"n,,n=,r=clientnonce").unwrap();
        let (mut wrong_client, _) = ScramClient::start_with_nonce(
            Zeroizing::new(b"lpms_wrong_token".to_vec()),
            ChannelBinding::None,
            "clientnonce".to_owned(),
        );
        let bad_final = wrong_client
            .handle_server_first(s_first2.as_bytes())
            .unwrap();
        assert!(matches!(
            server2.finish(bad_final.as_bytes()),
            Err(ScramError::AuthFailed)
        ));
    }

    #[test]
    fn scram_client_rejects_out_of_range_iterations_and_tampered_server_signature() {
        let (mut client, _) = ScramClient::start_with_nonce(
            Zeroizing::new(b"secret".to_vec()),
            ChannelBinding::TlsServerEndPoint(vec![0x11; 32]),
            "cnonce".to_owned(),
        );
        assert_eq!(client.mechanism(), MECH_SCRAM_SHA_256_PLUS);
        assert!(matches!(
            client.handle_server_first(b"r=cnoncesnonce,s=AAAA,i=100"),
            Err(ScramError::InvalidIterations(100))
        ));
        let _c_final = client
            .handle_server_first(b"r=cnoncesnonce,s=AAAA,i=4096")
            .unwrap();
        let bad_v = format!("v={}", STANDARD.encode([0u8; 32]));
        assert!(matches!(
            client.verify_server_final(bad_v.as_bytes()),
            Err(ScramError::InvalidServerSignature)
        ));
    }

    #[test]
    fn scram_key_cache_commits_only_after_verification_and_misses_on_password_salt_or_iterations() {
        let verifier = ScramVerifier::from_token("correct-password", 4096).unwrap();
        let diff_salt_verifier = ScramVerifier::from_token("correct-password", 4096).unwrap();
        let cache = ScramKeyCache::new();

        let (mut c1, c1_first) = ScramClient::start_with_nonce(
            Zeroizing::new(b"correct-password".to_vec()),
            ChannelBinding::None,
            "nonce-one".to_owned(),
        );
        let (s1, s1_first) =
            ScramServer::accept_client_first(verifier.clone(), c1_first.as_bytes()).unwrap();
        assert!(
            c1.try_handle_server_first_from_cache(s1_first.as_bytes(), &cache)
                .unwrap()
                .is_none()
        );
        let c1_final = c1
            .handle_server_first_cached(s1_first.as_bytes(), Some(&cache))
            .unwrap();
        let (mut pre_commit, pre_first) = ScramClient::start_with_nonce(
            Zeroizing::new(b"correct-password".to_vec()),
            ChannelBinding::None,
            "nonce-pre".to_owned(),
        );
        let (_sp, sp_first) =
            ScramServer::accept_client_first(verifier.clone(), pre_first.as_bytes()).unwrap();
        assert!(
            pre_commit
                .try_handle_server_first_from_cache(sp_first.as_bytes(), &cache)
                .unwrap()
                .is_none(),
            "cache must remain empty until verify_server_final succeeds and commits"
        );
        let s1_final = s1.finish(c1_final.as_bytes()).unwrap();
        c1.verify_server_final(s1_final.as_bytes()).unwrap();
        c1.commit_cached_keys(&cache);

        let (mut c2, c2_first) = ScramClient::start_with_nonce(
            Zeroizing::new(b"correct-password".to_vec()),
            ChannelBinding::None,
            "nonce-two".to_owned(),
        );
        let (s2, s2_first) =
            ScramServer::accept_client_first(verifier.clone(), c2_first.as_bytes()).unwrap();
        let c2_final = c2
            .try_handle_server_first_from_cache(s2_first.as_bytes(), &cache)
            .unwrap()
            .expect("second handshake with same password/salt/iterations must hit cache");
        let s2_final = s2.finish(c2_final.as_bytes()).unwrap();
        c2.verify_server_final(s2_final.as_bytes()).unwrap();

        let (mut wrong_pw, wrong_first) = ScramClient::start_with_nonce(
            Zeroizing::new(b"rotated-password".to_vec()),
            ChannelBinding::None,
            "nonce-three".to_owned(),
        );
        let (_s3, s3_first) =
            ScramServer::accept_client_first(verifier, wrong_first.as_bytes()).unwrap();
        assert!(
            wrong_pw
                .try_handle_server_first_from_cache(s3_first.as_bytes(), &cache)
                .unwrap()
                .is_none(),
            "cache must miss when password changes"
        );

        let (mut diff_salt_client, diff_salt_first) = ScramClient::start_with_nonce(
            Zeroizing::new(b"correct-password".to_vec()),
            ChannelBinding::None,
            "nonce-four".to_owned(),
        );
        let (_s4, s4_first) =
            ScramServer::accept_client_first(diff_salt_verifier, diff_salt_first.as_bytes())
                .unwrap();
        assert!(
            diff_salt_client
                .try_handle_server_first_from_cache(s4_first.as_bytes(), &cache)
                .unwrap()
                .is_none(),
            "cache must miss when salt changes"
        );

        let (mut diff_iters_client, _diff_iters_first) = ScramClient::start_with_nonce(
            Zeroizing::new(b"correct-password".to_vec()),
            ChannelBinding::None,
            "nonce-five".to_owned(),
        );
        // Reuse the exact cached salt with a different iteration count to prove
        // iteration count is checked independently of salt.
        let same_salt_b64 = s1_first
            .split(',')
            .find_map(|part| part.strip_prefix("s="))
            .expect("server-first must contain salt");
        let same_salt_diff_iters = format!("r=nonce-five-srv,s={same_salt_b64},i=8192");
        assert!(
            diff_iters_client
                .try_handle_server_first_from_cache(same_salt_diff_iters.as_bytes(), &cache)
                .unwrap()
                .is_none(),
            "cache must miss when iteration count changes for the same salt"
        );
    }

    #[test]
    fn scram_key_cache_enforces_lru_eviction_and_ignores_oversized_salts() {
        let cache = ScramKeyCache::new();
        for idx in 0..SCRAM_KEY_CACHE_MAX_ENTRIES {
            cache.insert(
                b"pw",
                vec![idx as u8; 16],
                4096,
                Box::new(Zeroizing::new([idx as u8; 32])),
                Box::new(Zeroizing::new([idx as u8; 32])),
            );
        }

        // Oversized salt insert into a full cache must not store or evict any entry.
        let oversize = vec![0xAB; SCRAM_KEY_CACHE_MAX_SALT_BYTES + 1];
        cache.insert(
            b"pw",
            oversize.clone(),
            4096,
            Box::new(Zeroizing::new([0xAA; 32])),
            Box::new(Zeroizing::new([0xBB; 32])),
        );
        assert_eq!(cache.inner.lock().len(), SCRAM_KEY_CACHE_MAX_ENTRIES);
        assert!(cache.get(b"pw", &oversize, 4096).is_none());

        // Touch slot 0 so it becomes most-recently-used, then insert a 5th entry:
        // slot 0 must survive while slot 1 (now least-recently-used) is evicted.
        assert!(cache.get(b"pw", &[0u8; 16], 4096).is_some());
        cache.insert(
            b"pw",
            vec![SCRAM_KEY_CACHE_MAX_ENTRIES as u8; 16],
            4096,
            Box::new(Zeroizing::new([99u8; 32])),
            Box::new(Zeroizing::new([99u8; 32])),
        );
        assert!(
            cache.get(b"pw", &[0u8; 16], 4096).is_some(),
            "recently accessed entry must survive LRU eviction"
        );
        assert!(
            cache.get(b"pw", &[1u8; 16], 4096).is_none(),
            "least-recently-used entry must be evicted"
        );
        assert!(
            cache
                .get(b"pw", &[SCRAM_KEY_CACHE_MAX_ENTRIES as u8; 16], 4096)
                .is_some()
        );
    }
}
