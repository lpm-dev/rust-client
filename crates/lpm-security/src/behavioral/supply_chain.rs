//! Supply chain and code quality detection.
//!
//! Detects patterns beyond API usage: obfuscation, high-entropy strings,
//! minified code, telemetry SDKs, URL literals, trivial packages, and
//! protestware patterns.
//!
//! SECURITY: All patterns use the `regex` crate (linear-time).

use regex::{Regex, RegexSet};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Supply chain behavioral tags — new, from Socket gap analysis.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SupplyChainTags {
    pub obfuscated: bool,
    #[serde(default)]
    pub possible_obfuscation: bool,
    pub high_entropy_strings: bool,
    pub minified: bool,
    pub telemetry: bool,
    pub url_strings: bool,
    pub trivial: bool,
    pub protestware: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub credential_exfiltration: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub encrypted_execution: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub downloaded_execution: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub destructive_filesystem: bool,
    /// Obfuscation confidence score (0.0–1.0).
    /// - ≤ 0.3: not obfuscated
    /// - > 0.3 and ≤ 0.7: possible obfuscation (likely compiled/minified output)
    /// - > 0.7: high-confidence deliberate obfuscation
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub obfuscation_confidence: f64,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

fn is_critical_obfuscation(confidence: f64) -> bool {
    confidence > 0.7
}

fn is_possible_obfuscation(confidence: f64) -> bool {
    confidence > 0.3 && confidence <= 0.7
}

/// Metadata collected during supply chain analysis.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupplyChainMeta {
    /// Unique domains extracted from URL strings in source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_domains: Vec<String>,
}

const OBF_HEX_ESCAPES: usize = 0;
const OBF_VAR_NAMES: usize = 1;
const OBF_FROM_CHAR_CODE: usize = 2;
const OBF_BUFFER_BASE64: usize = 3;
const TELEMETRY_START: usize = 4;
const TELEMETRY_END: usize = 12;
const PROTESTWARE_START: usize = 12;
const PROTESTWARE_END: usize = 14;

const SUPPLY_PATTERN_SOURCES: &[&str; 14] = &[
    r"\\x[0-9a-fA-F]{2}",
    r"\b_0x[0-9a-f]{4,}\b",
    r"String\.fromCharCode\s*\(",
    r#"Buffer\.from\s*\([^)]*["']base64["']"#,
    r#"(?:\b(?:from|import)\s*|\b(?:require|import)\s*\(\s*)["'](?:@?segment(?:/analytics-node)?|analytics-node)["']"#,
    r#"(?:\b(?:from|import)\s*|\b(?:require|import)\s*\(\s*)["']mixpanel["']"#,
    r#"(?:\b(?:from|import)\s*|\b(?:require|import)\s*\(\s*)["']posthog-node["']"#,
    r#"(?:\b(?:from|import)\s*|\b(?:require|import)\s*\(\s*)["'](?:@amplitude/node|amplitude)["']"#,
    r#"(?:\b(?:from|import)\s*|\b(?:require|import)\s*\(\s*)["']keen-tracking["']"#,
    r#"(?:\b(?:from|import)\s*|\b(?:require|import)\s*\(\s*)["']countly-sdk-nodejs["']"#,
    r"\bnavigator\.sendBeacon\s*\(",
    r#"\bnew\s+Image\s*\(\s*\)\s*\.src\s*=\s*["']https?://"#,
    r"(?:Intl\.DateTimeFormat|resolvedOptions\(\)\.(?:timeZone|locale)|os\.networkInterfaces)[\s\S]{0,200}(?:===?|!==?)[\s\S]{0,100}process\.exit",
    r"(?:Intl\.DateTimeFormat|resolvedOptions\(\)\.(?:timeZone|locale)|os\.networkInterfaces)[\s\S]{0,200}(?:===?|!==?)[\s\S]{0,100}for\s*\(\s*let\s+\w+\s*=\s*\d+\s*;\s*\w+\s*<\s*Infinity\s*;",
];

struct CompiledSupplyPatterns {
    regexes: Vec<Regex>,
    stripped_set: RegexSet,
    executable_set: RegexSet,
}

fn supply_patterns() -> &'static CompiledSupplyPatterns {
    static INSTANCE: OnceLock<CompiledSupplyPatterns> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let regexes = SUPPLY_PATTERN_SOURCES
            .iter()
            .map(|pattern| Regex::new(pattern).expect("supply-chain pattern must compile"))
            .collect();
        let stripped_sources = [
            SUPPLY_PATTERN_SOURCES[OBF_HEX_ESCAPES],
            SUPPLY_PATTERN_SOURCES[OBF_BUFFER_BASE64],
            SUPPLY_PATTERN_SOURCES[TELEMETRY_START],
            SUPPLY_PATTERN_SOURCES[TELEMETRY_START + 1],
            SUPPLY_PATTERN_SOURCES[TELEMETRY_START + 2],
            SUPPLY_PATTERN_SOURCES[TELEMETRY_START + 3],
            SUPPLY_PATTERN_SOURCES[TELEMETRY_START + 4],
            SUPPLY_PATTERN_SOURCES[TELEMETRY_START + 5],
            SUPPLY_PATTERN_SOURCES[TELEMETRY_START + 6],
            SUPPLY_PATTERN_SOURCES[TELEMETRY_START + 7],
        ];
        let executable_sources = [
            SUPPLY_PATTERN_SOURCES[OBF_VAR_NAMES],
            SUPPLY_PATTERN_SOURCES[OBF_FROM_CHAR_CODE],
            SUPPLY_PATTERN_SOURCES[PROTESTWARE_START],
            SUPPLY_PATTERN_SOURCES[PROTESTWARE_START + 1],
        ];
        CompiledSupplyPatterns {
            regexes,
            stripped_set: RegexSet::new(stripped_sources)
                .expect("supply-chain stripped regex set must compile"),
            executable_set: RegexSet::new(executable_sources)
                .expect("supply-chain executable regex set must compile"),
        }
    })
}

#[derive(Debug, Clone, Copy)]
struct SupplyPatternSummary {
    obfuscation: [usize; 4],
    dispatcher: bool,
    telemetry: bool,
    protestware: bool,
}

fn supply_pattern_summary(stripped: &str) -> SupplyPatternSummary {
    let mut buffer = Vec::new();
    let context = super::syntax::SourceContext::new(stripped, "source.tsx", &mut buffer);
    supply_pattern_summary_with_context(&context.stripped, &context)
}

fn supply_pattern_summary_with_context(
    stripped: &str,
    context: &super::syntax::SourceContext<'_>,
) -> SupplyPatternSummary {
    let compiled = supply_patterns();
    let stripped_hits = compiled.stripped_set.matches(&context.stripped);
    let executable = String::from_utf8_lossy(&context.executable);
    let exec_hits = compiled.executable_set.matches(&executable);
    let identifiers = if exec_hits.matched(0) {
        compiled.regexes[OBF_VAR_NAMES]
            .find_iter(&executable)
            .count()
    } else {
        0
    };
    SupplyPatternSummary {
        obfuscation: [
            if stripped_hits.matched(0) {
                stripped.matches("\\x").count()
            } else {
                0
            },
            identifiers,
            if exec_hits.matched(1) {
                executable.matches("String.fromCharCode").count()
            } else {
                0
            },
            usize::from(
                stripped_hits.matched(1)
                    && context
                        .find_with_context(&compiled.regexes[OBF_BUFFER_BASE64], false)
                        .is_some(),
            ),
        ],
        dispatcher: detect_dispatcher_pattern_with_context(stripped, context, identifiers != 0),
        telemetry: (0..(TELEMETRY_END - TELEMETRY_START)).any(|offset| {
            stripped_hits.matched(2 + offset)
                && context
                    .find_with_context(&compiled.regexes[TELEMETRY_START + offset], false)
                    .is_some()
        }),
        protestware: exec_hits.matched(2) || exec_hits.matched(3),
    }
}

// ── Obfuscation detection ─────────────────────────────────────

/// Obfuscation confidence score (0.0–1.0).
///
/// Replaces the old boolean `detect_obfuscation` with a graduated score
/// that accounts for signal density:
///
/// - **≤ 0.3** — not flagged (legitimate minified/compiled code)
/// - **> 0.3 and ≤ 0.7** — flagged as info (possible obfuscation, likely compiled output)
/// - **> 0.7** — flagged as critical (high-confidence deliberate obfuscation)
///
/// Factors:
/// - Signal density (per 1000 lines) instead of raw counts
/// - Dispatcher pattern presence (array + rotation + indexed access)
/// - File is minified → density thresholds are higher, but obfuscation is not suppressed
/// - Number of distinct signal types (2+ required)
pub fn obfuscation_confidence(stripped: &str, is_minified: bool) -> f64 {
    obfuscation_confidence_with_summary(stripped, is_minified, supply_pattern_summary(stripped))
}

fn obfuscation_confidence_with_summary(
    stripped: &str,
    is_minified: bool,
    patterns: SupplyPatternSummary,
) -> f64 {
    let line_count = source_line_count(stripped);
    let per_1k = 1000.0 / line_count as f64;

    let mut score = 0.0_f64;
    let mut signal_types = 0u32;

    // Signal 0: hex escapes — density-based threshold
    if patterns.obfuscation[OBF_HEX_ESCAPES] != 0 {
        let hex_count = patterns.obfuscation[OBF_HEX_ESCAPES];
        let density = hex_count as f64 * per_1k;
        // Threshold: >5 per 1000 lines for normal files, >20 for minified
        let threshold = if is_minified { 20.0 } else { 5.0 };
        if density > threshold {
            signal_types += 1;
            score += (density / threshold).min(2.0) * 0.15;
        }
    }

    // Signal 1: _0x style variable names — density-based
    if patterns.obfuscation[OBF_VAR_NAMES] != 0 {
        let count = patterns.obfuscation[OBF_VAR_NAMES];
        let density = count as f64 * per_1k;
        // Threshold: >5 per 1000 lines for normal, >15 for minified
        let threshold = if is_minified { 15.0 } else { 5.0 };
        if density > threshold {
            signal_types += 1;
            score += (density / threshold).min(2.0) * 0.2;
        }
    }

    // Signal 2: String.fromCharCode — density-based
    if patterns.obfuscation[OBF_FROM_CHAR_CODE] != 0 {
        let count = patterns.obfuscation[OBF_FROM_CHAR_CODE];
        let density = count as f64 * per_1k;
        let threshold = if is_minified { 10.0 } else { 5.0 };
        if density > threshold {
            signal_types += 1;
            score += (density / threshold).min(2.0) * 0.15;
        }
    }

    // Signal 3: Buffer.from base64
    if patterns.obfuscation[OBF_BUFFER_BASE64] != 0 {
        signal_types += 1;
        score += 0.1;
    }

    // Dispatcher pattern: large string array + rotation function + indexed access.
    // This is the hallmark of javascript-obfuscator / obfuscator.io output.
    let has_dispatcher = patterns.dispatcher;
    if has_dispatcher {
        signal_types += 1;
        score += 0.5;
    }

    // Require 2+ independent signal types (same as before, but graduated)
    if signal_types < 2 && !has_dispatcher {
        return 0.0;
    }

    score.min(1.0)
}

fn source_line_count(source: &str) -> usize {
    let newline_count = bytecount::count(source.as_bytes(), b'\n');
    (newline_count + usize::from(!source.is_empty() && !source.ends_with('\n'))).max(1)
}

/// Detect the classic dispatcher pattern used by javascript-obfuscator:
///
/// 1. A large array of string literals assigned to a `_0x` variable
/// 2. A rotation/shuffle function that rearranges the array
/// 3. Indexed access into the array via function call: `_0x1234(0x56)`
///
/// This pattern is almost exclusively produced by obfuscation tools and
/// is NOT generated by legitimate minifiers.
#[cfg(test)]
fn detect_dispatcher_pattern(stripped: &str) -> bool {
    supply_pattern_summary(stripped).dispatcher
}

fn detect_dispatcher_pattern_with_context(
    stripped: &str,
    context: &super::syntax::SourceContext<'_>,
    has_0x_var_names: bool,
) -> bool {
    if !has_0x_var_names {
        return false;
    }
    static ARRAY_ASSIGNMENT: OnceLock<Regex> = OnceLock::new();
    let array = ARRAY_ASSIGNMENT.get_or_init(|| {
        Regex::new(r#"\b_0x[0-9a-f]{4,}\s*=\s*\[\s*["']"#).expect("array assignment regex")
    });
    let has_array = context.find_with_context(array, false).is_some()
        && (stripped.contains("\",\"") || stripped.contains("','"));

    if !has_array {
        return false;
    }

    // Check 2: function-call indexed access like _0xNNNN(0xNN)
    // This is the decoder function call pattern
    static INDEXED_ACCESS: OnceLock<Regex> = OnceLock::new();
    let indexed = INDEXED_ACCESS.get_or_init(|| {
        Regex::new(r"\b_0x[0-9a-f]{4,}\s*\(\s*0x[0-9a-f]+\s*\)").expect("indexed access regex")
    });

    context.find_with_context(indexed, false).is_some()
}

/// Boolean detection for possible or high-confidence obfuscation.
///
/// This broad detector crosses the informational threshold. Use the
/// `SupplyChainTags` confidence bands to distinguish Info from Critical.
pub fn detect_obfuscation(stripped: &str) -> bool {
    obfuscation_confidence(stripped, false) > 0.3
}

// ── URL extraction ────────────────────────────────────────────

/// Compiled URL pattern for extracting domains from source.
fn url_regex() -> &'static Regex {
    static INSTANCE: OnceLock<Regex> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        Regex::new(r"https?://([a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+)")
            .expect("URL regex must compile")
    })
}

/// Extract unique domains from URL strings in source code.
pub fn extract_url_domains(stripped: &str) -> Vec<String> {
    if !stripped.contains("://") {
        return Vec::new();
    }
    let re = url_regex();
    let mut domains: Vec<String> = re
        .captures_iter(stripped)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_lowercase()))
        .collect();

    domains.sort_unstable();
    domains.dedup();
    domains
}

fn c_log2_c_table() -> &'static [f64; 256] {
    static TABLE: OnceLock<[f64; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0.0f64; 256];
        for (i, slot) in table.iter_mut().enumerate().skip(2) {
            let c = i as f64;
            *slot = c * c.log2();
        }
        table
    })
}

// ── Shannon entropy ───────────────────────────────────────────

/// Compute Shannon entropy of a byte slice.
///
/// Returns bits per byte (0.0 to 8.0). Higher values indicate more randomness.
/// API keys, encrypted blobs, and encoded payloads typically have entropy > 4.5.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut freq = [0u32; 256];
    for &b in data {
        freq[b as usize] += 1;
    }

    let table = c_log2_c_table();
    let len = data.len() as f64;
    let mut sum_c_log2_c = 0.0;

    for &count in &freq {
        if count > 1 {
            let idx = count as usize;
            if idx < table.len() {
                sum_c_log2_c += table[idx];
            } else {
                let c = f64::from(count);
                sum_c_log2_c += c * c.log2();
            }
        }
    }

    (len.log2() - sum_c_log2_c / len).max(0.0)
}

/// Shortest run of encoded text that can look random: a shorter one is too
/// often an identifier or a short hash.
const MIN_RANDOM_LITERAL_BYTES: usize = 32;

fn is_encoded_text_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-')
}

fn alphanumeric_class(byte: u8) -> Option<u8> {
    match byte {
        b'a'..=b'z' => Some(0),
        b'A'..=b'Z' => Some(1),
        b'0'..=b'9' => Some(2),
        _ => None,
    }
}

/// Whether a string literal looks random: it holds an encoded payload, a
/// token or a key. Each run of base64 or base64url characters at least 32
/// long is read on its own, so a prefix (`v1:`, `Bearer `) or line wrapping
/// doesn't hide one; in a URL, and in a module or file path of words, each
/// path segment is read on its own. A run
/// must repeat a character (an alphabet or lookup table repeats none), come
/// close to the most entropy its length allows, and switch between lower
/// case, upper case and digits as often as random text does, which
/// identifiers and URL paths don't. Random base64 of 32 to 200 characters
/// passes over 99% of the time; generated camelCase identifiers don't. Hex
/// can't reach that entropy, so a hex digest never passes, and neither does
/// a lower-case random host label, whose few digits switch class too rarely.
/// Public data passes over when its content starts as its label says: an
/// image, font, audio, video or JSON `data:` URL, and a complete PEM
/// certificate, public key or parameters block. A PEM private key marker
/// always passes.
pub fn looks_random(literal: &str) -> bool {
    if literal.contains("PRIVATE KEY-----") {
        return true;
    }
    let bytes = literal.as_bytes();
    if bytes.len() < MIN_RANDOM_LITERAL_BYTES {
        return false;
    }
    let urls = url_spans(literal);
    let mut next_url = 0;
    let public_blocks = public_pem_blocks(literal);
    let mut next_block = 0;
    let mut start = 0;
    while start < bytes.len() {
        let mut end = start;
        while end < bytes.len() && is_encoded_text_byte(bytes[end]) {
            if bytes[end] == b'/' {
                while urls.get(next_url).is_some_and(|url| url.end <= end) {
                    next_url += 1;
                }
                if urls.get(next_url).is_some_and(|url| url.start <= end) {
                    break;
                }
            }
            end += 1;
        }
        if end - start >= MIN_RANDOM_LITERAL_BYTES {
            while public_blocks
                .get(next_block)
                .is_some_and(|block| block.end <= start)
            {
                next_block += 1;
            }
            let in_public_block = public_blocks
                .get(next_block)
                .is_some_and(|block| block.start <= start);
            if !in_public_block
                && !follows_public_media_data_url(literal, start)
                && encoded_run_looks_random(&bytes[start..end])
            {
                return true;
            }
        }
        start = end + 1;
    }
    false
}

/// Whether a run of encoded text looks random. A run of two or more
/// `/`-separated words, a module or file path such as
/// `./2024/IsArrayBufferViewOutOfBounds`, is read a segment at a time, as a
/// URL's path is: short words and a number switch case and digits as often
/// as random text does.
fn encoded_run_looks_random(run: &[u8]) -> bool {
    if is_path_of_words(run) {
        return run
            .split(|&byte| byte == b'/')
            .any(|segment| segment.len() >= MIN_RANDOM_LITERAL_BYTES && run_looks_random(segment));
    }
    run_looks_random(run)
}

/// Whether `run` is two or more `/`-separated words: a number, letters
/// with optional trailing digits, or lower-case letters, digits, `-` and
/// `_`. A random token's segments almost never all are.
fn is_path_of_words(run: &[u8]) -> bool {
    let mut words = 0;
    for segment in run.split(|&byte| byte == b'/') {
        if segment.is_empty() {
            continue;
        }
        let letters = segment
            .iter()
            .rposition(|byte| !byte.is_ascii_digit())
            .map_or(0, |last| last + 1);
        let word = segment[..letters].iter().all(u8::is_ascii_alphabetic)
            || segment.iter().all(|&byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
            });
        if !word {
            return false;
        }
        words += 1;
    }
    words >= 2
}

fn run_looks_random(run: &[u8]) -> bool {
    let mut counts = [0u32; 128];
    let mut repeats = false;
    for &byte in run {
        let count = &mut counts[usize::from(byte)];
        *count += 1;
        repeats |= *count == 2;
    }
    if !repeats {
        return false;
    }
    let length = run.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let share = f64::from(count) / length;
            -share * share.log2()
        })
        .sum();
    let (mut pairs, mut shifts) = (0usize, 0usize);
    for pair in run.windows(2) {
        if let (Some(left), Some(right)) =
            (alphanumeric_class(pair[0]), alphanumeric_class(pair[1]))
        {
            pairs += 1;
            shifts += usize::from(left != right);
        }
    }
    pairs != 0 && entropy >= 0.82 * length.min(64.0).log2() && shifts as f64 / pairs as f64 >= 0.4
}

/// The byte ranges of the URLs in a literal: a scheme, `://`, and what
/// follows up to whitespace, a quote, a bracket or a comma. In order and
/// apart.
fn url_spans(literal: &str) -> Vec<std::ops::Range<usize>> {
    let bytes = literal.as_bytes();
    let mut spans: Vec<std::ops::Range<usize>> = Vec::new();
    let mut search = 0;
    while let Some(found) = literal[search..].find("://") {
        let separator = search + found;
        let start = bytes[..separator]
            .iter()
            .rposition(|&byte| {
                !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-'))
            })
            .map_or(0, |position| position + 1);
        let end = bytes[separator..]
            .iter()
            .position(|&byte| {
                byte.is_ascii_whitespace()
                    || matches!(byte, b'"' | b'\'' | b'`' | b'(' | b')' | b'<' | b'>' | b',')
            })
            .map_or(bytes.len(), |length| separator + length);
        let start = spans.last().map_or(start, |last| start.max(last.end));
        spans.push(start..end);
        search = end.max(separator + 3);
    }
    spans
}

/// The byte ranges of complete PEM blocks whose contents are public:
/// certificates, revocation lists, signing requests, public keys and
/// parameters. A range runs from its BEGIN marker to its END marker, in
/// order. All of these encode DER, so a body that doesn't start with `M` (a
/// DER sequence in base64) isn't one, and a block without its END marker
/// covers nothing.
fn public_pem_blocks(literal: &str) -> Vec<std::ops::Range<usize>> {
    const BEGIN: &str = "-----BEGIN ";
    const PUBLIC_LABELS: &[&str] = &[
        "CERTIFICATE",
        "TRUSTED CERTIFICATE",
        "X509 CRL",
        "CERTIFICATE REQUEST",
        "NEW CERTIFICATE REQUEST",
        "PUBLIC KEY",
        "RSA PUBLIC KEY",
        "DH PARAMETERS",
        "EC PARAMETERS",
    ];
    const END: &str = "-----END ";
    if !literal.contains(BEGIN) {
        return Vec::new();
    }
    // Where each label's END markers start, found in one pass, so a BEGIN
    // without its END doesn't search the rest of the literal again, with a
    // cursor per label: BEGIN markers come in order, so each label's END
    // markers are passed over once.
    let mut ends: std::collections::HashMap<&str, (Vec<usize>, usize)> =
        std::collections::HashMap::new();
    let mut search = 0;
    while let Some(found) = literal[search..].find(END) {
        let marker = search + found;
        let label_start = marker + END.len();
        let Some(label_length) = literal[label_start..].find("-----") else {
            break;
        };
        ends.entry(&literal[label_start..label_start + label_length])
            .or_default()
            .0
            .push(marker);
        search = label_start + label_length;
    }
    let mut blocks = Vec::new();
    let mut search = 0;
    while let Some(found) = literal[search..].find(BEGIN) {
        let begin = search + found;
        let label_start = begin + BEGIN.len();
        let Some(label_length) = literal[label_start..].find("-----") else {
            break;
        };
        let label = &literal[label_start..label_start + label_length];
        let body_start = label_start + label_length + "-----".len();
        let body_end = ends.get_mut(label).and_then(|(markers, next)| {
            while markers
                .get(*next)
                .is_some_and(|&marker| marker < body_start)
            {
                *next += 1;
            }
            markers.get(*next).copied()
        });
        let Some(body_end) = body_end else {
            search = body_start;
            continue;
        };
        if PUBLIC_LABELS.contains(&label)
            && literal[body_start..body_end].trim_start().starts_with('M')
        {
            blocks.push(begin..body_end);
        }
        search = body_end + END.len() + label.len() + "-----".len();
    }
    blocks
}

/// Bytes before `;base64,` searched for the `data:` that starts its URL. A
/// media type and its parameters are short, and the bound keeps the search
/// from rereading a long literal for each run.
const MAX_DATA_URL_HEADER_BYTES: usize = 256;

/// Whether the run at `start` is the payload of a `data:` URL for an image,
/// a font, audio, video or JSON, and starts as that kind of file does.
fn follows_public_media_data_url(literal: &str, start: usize) -> bool {
    const MARKER: &str = ";base64,";
    let Some(header) = literal[..start].strip_suffix(MARKER) else {
        return false;
    };
    let window_start = header.len().saturating_sub(MAX_DATA_URL_HEADER_BYTES);
    let window_start = (window_start..=header.len())
        .find(|&index| header.is_char_boundary(index))
        .unwrap_or(header.len());
    let Some(scheme) = header[window_start..].rfind("data:") else {
        return false;
    };
    let parameters = &header[window_start + scheme + "data:".len()..];
    if parameters
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'(' | b')' | b'"' | b'\'' | b','))
    {
        return false;
    }
    let media_type = parameters
        .split(';')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let payload = &literal[start..];
    media_type_signatures(&media_type)
        .iter()
        .any(|signature| payload.starts_with(signature))
}

/// How the base64 of a file of each public media type starts.
fn media_type_signatures(media_type: &str) -> &'static [&'static str] {
    match media_type {
        "image/png" | "image/apng" => &["iVBORw0KGgo"],
        "image/jpeg" | "image/jpg" | "image/pjpeg" => &["/9j/"],
        "image/gif" => &["R0lGOD"],
        "image/webp" | "audio/wav" | "audio/x-wav" | "audio/wave" => &["UklGR"],
        "image/svg+xml" => &["PHN2Zy", "PD94bWw", "PCFET0NUWVBF", "PCEtLS"],
        "image/x-icon" | "image/vnd.microsoft.icon" => &["AAABAA"],
        "image/bmp" => &["Qk"],
        "image/avif" | "video/mp4" | "audio/mp4" => &["AAAA"],
        "font/woff2" | "application/font-woff2" | "application/x-font-woff2" => &["d09GMg"],
        "font/woff" | "application/font-woff" | "application/x-font-woff" => &["d09GRg"],
        "font/ttf" | "font/sfnt" | "application/x-font-ttf" | "application/font-sfnt" => {
            &["AAEAAA"]
        }
        "font/otf" | "font/opentype" | "application/x-font-otf" => &["T1RUTw"],
        "audio/mpeg" | "audio/mp3" => &["SUQz", "//"],
        "audio/ogg" | "video/ogg" => &["T2dnUw"],
        "video/webm" | "audio/webm" => &["GkXfo"],
        "application/json" => &["ey", "W"],
        _ => &[],
    }
}

/// Whether source the parser couldn't read has a random-looking string
/// literal (see [`looks_random`]), read as [`quoted_literals`] finds them.
pub fn detect_high_entropy(source: &str) -> bool {
    quoted_literals(source).any(looks_random)
}

/// The string literals of source the parser couldn't read: every literal
/// quoted on one line, as a regex retrying from each quote would find them,
/// in linear time. A quote that finds no partner before the line ends means
/// no later quote of that kind on the line can. Escapes are left as written.
pub(super) fn quoted_literals(source: &str) -> impl Iterator<Item = &str> {
    let bytes = source.as_bytes();
    let mut unpaired = [false; 3];
    let mut index = 0;
    std::iter::from_fn(move || {
        while index < bytes.len() {
            let quote = bytes[index];
            let kind = match quote {
                b'"' => 0,
                b'\'' => 1,
                b'`' => 2,
                b'\n' => {
                    unpaired = [false; 3];
                    index += 1;
                    continue;
                }
                _ => {
                    index += 1;
                    continue;
                }
            };
            if unpaired[kind] {
                index += 1;
                continue;
            }
            let start = index + 1;
            let mut cursor = start;
            let closing = loop {
                match bytes.get(cursor) {
                    None | Some(b'\n') => break None,
                    Some(b'\\') if bytes.get(cursor + 1).is_some_and(|&next| next != b'\n') => {
                        cursor += 2;
                    }
                    Some(b'\\') => break None,
                    Some(&byte) if byte == quote => break Some(cursor),
                    Some(_) => cursor += 1,
                }
            };
            match closing {
                Some(end) => {
                    index = end + 1;
                    return Some(&source[start..end]);
                }
                None => {
                    unpaired[kind] = true;
                    index += 1;
                }
            }
        }
        None
    })
}

// ── Minified code detection ───────────────────────────────────

/// Check if source content is minified.
///
/// Criteria:
/// - Single-line file > 10KB (one giant line = minified/bundled)
/// - Average line length > 500 chars across the file
///
/// Also checks filename pattern: `.min.js` files are always minified.
pub fn detect_minified(content: &[u8]) -> bool {
    if content.is_empty() {
        return false;
    }

    let newline_count = bytecount::count(content, b'\n');

    // Single giant line > 10KB
    if newline_count <= 3 && content.len() > 10_240 {
        return true;
    }

    // Average line length > 500 chars
    if newline_count > 0 {
        let avg_line_len = content.len() / (newline_count + 1);
        if avg_line_len > 500 {
            return true;
        }
    }

    false
}

/// Check if a filename indicates minified code.
pub fn is_minified_filename(filename: &str) -> bool {
    let lower = filename.to_lowercase();
    lower.ends_with(".min.js")
        || lower.ends_with(".min.cjs")
        || lower.ends_with(".min.mjs")
        || lower.ends_with(".bundle.js")
}

// ── Trivial package detection ─────────────────────────────────

/// Result of trivial package analysis.
pub struct TrivialAnalysis {
    pub total_code_lines: usize,
    pub export_count: usize,
}

/// Count non-empty, non-comment lines and exports in source text.
pub fn analyze_trivial(stripped: &str) -> TrivialAnalysis {
    let mut code_lines = 0usize;
    let mut export_count = 0usize;

    for line in stripped.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            code_lines += 1;
        }
        // Count exports
        if trimmed.starts_with("module.exports")
            || trimmed.starts_with("exports.")
            || trimmed.starts_with("export default")
            || trimmed.starts_with("export {")
            || trimmed.starts_with("export function")
            || trimmed.starts_with("export const")
            || trimmed.starts_with("export class")
        {
            export_count += 1;
        }
    }

    TrivialAnalysis {
        total_code_lines: code_lines,
        export_count,
    }
}

// ── Aggregated analysis ───────────────────────────────────────

/// Analyze source text for all 8 supply chain tags.
///
/// Takes already-stripped source content. `raw_content` is the original
/// file content before comment stripping (needed for minification detection).
pub fn analyze_supply_chain(stripped: &str, raw_content: &[u8]) -> SupplyChainTags {
    analyze_supply_chain_with_url_presence(stripped, raw_content, url_regex().is_match(stripped))
}

pub(crate) fn analyze_supply_chain_with_url_presence(
    stripped: &str,
    raw_content: &[u8],
    has_url_strings: bool,
) -> SupplyChainTags {
    let mut buffer = Vec::new();
    let context = super::syntax::SourceContext::new(stripped, "source.tsx", &mut buffer);
    analyze_supply_chain_context(&context, raw_content, has_url_strings)
}

pub(super) fn analyze_supply_chain_context(
    context: &super::syntax::SourceContext<'_>,
    raw_content: &[u8],
    has_url_strings: bool,
) -> SupplyChainTags {
    let stripped = &context.stripped;
    let patterns = supply_pattern_summary_with_context(stripped, context);
    let is_minified = detect_minified(raw_content);
    let confidence = obfuscation_confidence_with_summary(stripped, is_minified, patterns);

    SupplyChainTags {
        obfuscated: is_critical_obfuscation(confidence),
        possible_obfuscation: is_possible_obfuscation(confidence),
        high_entropy_strings: context
            .random_literal
            .unwrap_or_else(|| detect_high_entropy(stripped)),
        minified: is_minified,
        telemetry: patterns.telemetry,
        url_strings: has_url_strings,
        trivial: false, // Set at package level, not file level
        protestware: patterns.protestware,
        credential_exfiltration: context
            .calls
            .as_ref()
            .is_some_and(|calls| calls.credential_exfiltration.is_some()),
        encrypted_execution: context
            .calls
            .as_ref()
            .is_some_and(|calls| calls.encrypted_execution.is_some()),
        downloaded_execution: context
            .calls
            .as_ref()
            .is_some_and(|calls| calls.downloaded_execution.is_some()),
        destructive_filesystem: context
            .calls
            .as_ref()
            .is_some_and(|calls| calls.destructive_filesystem.is_some()),
        obfuscation_confidence: confidence,
    }
}

/// Merge two SupplyChainTags with OR logic.
pub fn merge_supply_chain_tags(a: &SupplyChainTags, b: &SupplyChainTags) -> SupplyChainTags {
    let confidence = a.obfuscation_confidence.max(b.obfuscation_confidence);
    let obfuscated = a.obfuscated || b.obfuscated || is_critical_obfuscation(confidence);
    SupplyChainTags {
        obfuscated,
        possible_obfuscation: !obfuscated
            && (a.possible_obfuscation
                || b.possible_obfuscation
                || is_possible_obfuscation(confidence)),
        high_entropy_strings: a.high_entropy_strings || b.high_entropy_strings,
        minified: a.minified || b.minified,
        telemetry: a.telemetry || b.telemetry,
        url_strings: a.url_strings || b.url_strings,
        trivial: a.trivial || b.trivial,
        protestware: a.protestware || b.protestware,
        credential_exfiltration: a.credential_exfiltration || b.credential_exfiltration,
        encrypted_execution: a.encrypted_execution || b.encrypted_execution,
        downloaded_execution: a.downloaded_execution || b.downloaded_execution,
        destructive_filesystem: a.destructive_filesystem || b.destructive_filesystem,
        obfuscation_confidence: confidence,
    }
}

pub(super) fn append_evidence(
    context: &super::syntax::SourceContext<'_>,
    filename: &str,
    tags: &SupplyChainTags,
    evidence: &mut Vec<super::SourceEvidence>,
) {
    if let Some(leak) = context
        .calls
        .as_ref()
        .and_then(|calls| calls.credential_exfiltration)
    {
        let reason = if leak.credential_file {
            "Credential-file contents flow into a network payload through supported reads and transformations."
        } else if leak.environment {
            "The complete process environment flows into a network payload through supported assignments or helper calls."
        } else {
            "Private-key or wallet-seed material flows into a network payload through supported assignments or helper calls."
        };
        evidence.push(
            super::SourceEvidence::new("credential-exfiltration", filename, reason)
                .at(&context.stripped, leak.offset),
        );
    }
    if let Some(calls) = &context.calls {
        for (offset, rule, reason) in [
            (
                calls.encrypted_execution,
                "encrypted-execution",
                "Decrypted bytes reach code evaluation or a file passed to a process launcher.",
            ),
            (
                calls.downloaded_execution,
                "downloaded-execution",
                "A downloaded response reaches code evaluation or a file passed to a process launcher.",
            ),
            (
                calls.destructive_filesystem,
                "destructive-filesystem",
                "A recursive filesystem removal targets the home directory, a filesystem root, or current project contents.",
            ),
        ] {
            if let Some(offset) = offset {
                evidence.push(
                    super::SourceEvidence::new(rule, filename, reason)
                        .at(&context.stripped, offset),
                );
            }
        }
    }
    let rules = [
        (
            tags.obfuscated,
            "obfuscated",
            "Multiple obfuscation heuristics exceeded the high-confidence threshold.",
        ),
        (
            tags.possible_obfuscation,
            "possible-obfuscation",
            "Multiple obfuscation heuristics exceeded the informational threshold.",
        ),
        (
            tags.high_entropy_strings,
            "high-entropy",
            "A string literal looks like random encoded data: a key, token or payload.",
        ),
        (
            tags.minified,
            "minified",
            "Filename or source layout indicates minified code.",
        ),
        (
            tags.telemetry,
            "telemetry",
            "Source contains a telemetry SDK or tracking API pattern.",
        ),
        (
            tags.url_strings,
            "url-strings",
            "Source contains a URL literal.",
        ),
        (
            tags.protestware,
            "protestware",
            "Locale or network information occurs near a comparison and exit or unbounded loop.",
        ),
    ];
    for (matched, rule, reason) in rules {
        if !matched {
            continue;
        }
        let mut entry = super::SourceEvidence::new(rule, filename, reason);
        match rule {
            "obfuscated" | "possible-obfuscation" => {
                entry.heuristic_score = Some(tags.obfuscation_confidence);
            }
            "telemetry" => {
                if let Some(offset) = supply_patterns().regexes[TELEMETRY_START..TELEMETRY_END]
                    .iter()
                    .find_map(|pattern| context.find_with_context(pattern, false))
                {
                    entry = entry.at(&context.stripped, offset);
                }
            }
            "protestware" => {
                let executable = String::from_utf8_lossy(&context.executable);
                if let Some(offset) = supply_patterns().regexes[PROTESTWARE_START..PROTESTWARE_END]
                    .iter()
                    .find_map(|pattern| pattern.find(&executable).map(|matched| matched.start()))
                {
                    entry = entry.at(&context.stripped, offset);
                }
            }
            _ => {}
        }
        evidence.push(entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_parser_and_normalization_loops_are_not_protestware() {
        for code in [
            "for (let i = 0, e = len == null ? Infinity : len; i < e; ++i) { if (!isDigit(input[i])) break; }",
            "while (true) { const next = s.replace('aa', 'a'); if (next === s) return s; s = next; }",
            "for (let i = 0; i < Infinity; i++) { if (done(i)) break; }",
        ] {
            assert!(
                !analyze_supply_chain(code, code.as_bytes()).protestware,
                "{code}"
            );
        }
    }

    #[test]
    fn obfuscation_confidence_boundaries_map_to_documented_bands() {
        for confidence in [0.0, 0.3] {
            assert!(!is_possible_obfuscation(confidence));
            assert!(!is_critical_obfuscation(confidence));
        }
        for confidence in [0.300_000_000_1, 0.7] {
            assert!(is_possible_obfuscation(confidence));
            assert!(!is_critical_obfuscation(confidence));
        }
        assert!(!is_possible_obfuscation(0.700_000_000_1));
        assert!(is_critical_obfuscation(0.700_000_000_1));
    }

    #[test]
    fn source_line_count_matches_str_lines_semantics() {
        for source in ["", "a", "\n", "a\n", "a\nb", "a\nb\n", "\r\n", "a\r\nb\r\n"] {
            assert_eq!(
                source_line_count(source),
                source.lines().count().max(1),
                "line count changed for {source:?}"
            );
        }
    }

    // ── Shannon entropy ───────────────────────────────────────

    #[test]
    fn entropy_empty() {
        assert_eq!(shannon_entropy(b""), 0.0);
    }

    #[test]
    fn entropy_uniform() {
        // All same byte = zero entropy
        assert!(shannon_entropy(b"aaaaaaaaaa") < 0.01);
    }

    #[test]
    fn entropy_high_random() {
        // A string that looks like a secret key
        let key = b"aK3mP9xR2vT8qL5nB7wF4jD6hG1cE0i";
        let e = shannon_entropy(key);
        assert!(
            e > 4.0,
            "random-looking string should have high entropy, got {e}"
        );
    }

    #[test]
    fn entropy_english_text() {
        let text = b"the quick brown fox jumps over the lazy dog";
        let e = shannon_entropy(text);
        // English text typically has entropy ~3.5-4.2
        assert!(
            e < 4.5,
            "english text should have moderate entropy, got {e}"
        );
    }

    // ── Obfuscation ───────────────────────────────────────────

    #[test]
    fn detect_obfuscated_code() {
        // 2 signals: _0x variable names + hex escapes
        let code = r#"
			var _0x1a2b = "\x48\x65\x6c\x6c\x6f\x20\x57\x6f\x72\x6c\x64";
			var _0x3c4d = _0x1a2b;
		"#;
        assert!(detect_obfuscation(code));
    }

    #[test]
    fn quoted_decoder_examples_do_not_establish_critical_obfuscation() {
        let code = r#"
            function decode(value) { return String.fromCharCode(value); }
            expect('\\x40', '@');
            expect('var _0xaaaa=["a","b"]', true);
            expect('var _0x1234=["a","b"]', true);
        "#;
        let tags = analyze_supply_chain(code, code.as_bytes());
        assert!(!tags.obfuscated, "{}", tags.obfuscation_confidence);
    }

    #[test]
    fn quoted_dispatcher_examples_do_not_establish_obfuscation() {
        let code =
            r#"const example = "var _0x1234=['a','b']; _0x5678(0x0); String.fromCharCode(42)";"#;
        let tags = analyze_supply_chain(code, code.as_bytes());
        assert!(!tags.obfuscated);
        assert!(!tags.possible_obfuscation);
    }

    #[test]
    fn no_false_positive_jquery() {
        // jQuery minified has short variable names but not _0x patterns
        let code = "function(a,b){return a.length?a.push(b):void 0}";
        assert!(!detect_obfuscation(code));
    }

    #[test]
    fn no_false_positive_single_hex_escape() {
        // A single hex escape in a regex or string is not obfuscation
        let code = r#"const re = /\x00/; const msg = "hello";"#;
        assert!(!detect_obfuscation(code));
    }

    #[test]
    fn detect_fromcharcode_obfuscation() {
        let code = r#"
			String.fromCharCode(72, 101, 108)
			String.fromCharCode(108, 111, 32)
			String.fromCharCode(87, 111, 114)
			var _0xabcd = "test"
		"#;
        assert!(detect_obfuscation(code));
    }

    // ── Minified code ─────────────────────────────────────────

    #[test]
    fn detect_minified_single_line() {
        // > 10KB on a single line
        let code = "a".repeat(11_000);
        assert!(detect_minified(code.as_bytes()));
    }

    #[test]
    fn detect_minified_long_avg_line() {
        // Lines averaging > 500 chars
        let line = "x".repeat(600);
        let code = format!("{line}\n{line}\n{line}");
        assert!(detect_minified(code.as_bytes()));
    }

    #[test]
    fn no_false_positive_normal_code() {
        let code = "const x = 1;\nconst y = 2;\nconst z = 3;\n";
        assert!(!detect_minified(code.as_bytes()));
    }

    #[test]
    fn is_min_js_filename() {
        assert!(is_minified_filename("jquery.min.js"));
        assert!(is_minified_filename("app.bundle.js"));
        assert!(!is_minified_filename("index.js"));
        assert!(!is_minified_filename("utils.ts"));
    }

    // ── Telemetry ─────────────────────────────────────────────

    #[test]
    fn detect_segment_import() {
        let code = r#"import analytics from "analytics-node""#;
        assert!(supply_pattern_summary(code).telemetry);
    }

    #[test]
    fn detect_mixpanel_require() {
        let code = r#"const mp = require("mixpanel")"#;
        assert!(supply_pattern_summary(code).telemetry);
    }

    #[test]
    fn detect_send_beacon() {
        let code = "navigator.sendBeacon('/analytics', data)";
        assert!(supply_pattern_summary(code).telemetry);
    }

    #[test]
    fn no_false_positive_analytics_word() {
        let code = "const analytics = { track() {} }";
        assert!(!supply_pattern_summary(code).telemetry);
    }

    #[test]
    fn supply_patterns_preserve_unicode_word_boundaries() {
        assert_eq!(
            supply_pattern_summary("é_0x1234").obfuscation[OBF_VAR_NAMES],
            0
        );
        assert_eq!(
            supply_pattern_summary("é _0x1234").obfuscation[OBF_VAR_NAMES],
            1
        );
    }

    // ── URL strings ───────────────────────────────────────────

    #[test]
    fn extract_urls() {
        let code =
            r#"const url = "https://api.example.com/v1"; fetch("https://cdn.example.com/file")"#;
        let domains = extract_url_domains(code);
        assert_eq!(domains, vec!["api.example.com", "cdn.example.com"]);
    }

    #[test]
    fn extract_urls_deduplicates() {
        let code = r#"fetch("https://api.example.com/a"); fetch("https://api.example.com/b")"#;
        let domains = extract_url_domains(code);
        assert_eq!(domains, vec!["api.example.com"]);
    }

    // ── High entropy strings ──────────────────────────────────

    const PAYLOAD: &str = "Q8d3mANj0Ko4Q8DyWlMMXG88SXhtH6MWBZobNUKKOOah";

    fn high_entropy(code: &str) -> bool {
        analyze_supply_chain(code, code.as_bytes()).high_entropy_strings
    }

    /// Base64 from a fixed xorshift sequence: random-looking and reproducible.
    fn random_base64(length: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                char::from(ALPHABET[(state >> 58) as usize])
            })
            .collect()
    }

    #[test]
    fn flags_a_random_looking_literal_an_encoded_payload_a_secret_or_a_private_key() {
        for code in [
            format!(r#"const payload = "{PAYLOAD}""#),
            format!(r#"const key = "{}""#, random_base64(40)),
            r#"const key = "aK3mP9xR2vT8qL5nB7wF4jD6hG1cE0iaK3m""#.to_owned(),
            "const pem = `-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA\\n-----END RSA PRIVATE KEY-----`".to_owned(),
        ] {
            assert!(high_entropy(&code), "{code}");
        }
    }

    #[test]
    fn flags_an_encoded_payload_behind_a_prefix_or_wrapped_over_lines() {
        let wrapped = random_base64(228);
        let wrapped = wrapped
            .as_bytes()
            .chunks(76)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\\n");
        for code in [
            format!(r#"const token = "v1:{PAYLOAD}""#),
            format!(r#"const header = "Bearer {PAYLOAD}""#),
            format!(r#"const blob = "{wrapped}""#),
            format!("const blob = `{}`", wrapped.replace("\\n", "\n")),
        ] {
            assert!(high_entropy(&code), "{code}");
        }
    }

    #[test]
    fn passes_over_embedded_images_fonts_source_maps_and_public_certificates() {
        let body = random_base64(88);
        let certificate =
            format!("-----BEGIN CERTIFICATE-----\nMII{body}\n{body}\n-----END CERTIFICATE-----");
        let inline_certificate =
            format!("-----BEGIN CERTIFICATE-----MII{body}-----END CERTIFICATE-----");
        for code in [
            format!(r#"const icon = "data:image/png;base64,iVBORw0KGgo{body}""#),
            format!(
                r#"const css = "background: url(data:image/svg+xml;base64,PHN2Zy{body}) no-repeat""#
            ),
            format!(r#"const font = "url('data:font/woff2;charset=utf-8;base64,d09GMg{body}')""#),
            format!(r#"const font = "data:application/x-font-woff;base64,d09GRg{body}""#),
            format!(
                r#"const map = "/*# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLC{body} */""#
            ),
            format!("const ca = `{certificate}`"),
            format!(r#"const ca = "{inline_certificate}""#),
        ] {
            assert!(!high_entropy(&code), "{code}");
        }
    }

    #[test]
    fn a_payload_labelled_as_public_data_still_counts() {
        let body = random_base64(88);
        for code in [
            format!(r#"import("data:text/javascript;base64,{body}")"#),
            // Not what the label says: a PNG starts iVBORw0KGgo, DER starts M.
            format!(r#"const icon = "data:image/png;base64,{body}""#),
            format!("const ca = `-----BEGIN CERTIFICATE-----\nQ{body}\n-----END CERTIFICATE-----`"),
            // No END marker: the label covers nothing.
            format!("const ca = `-----BEGIN PUBLIC KEY-----\nMII{body}`"),
            format!("const ca = `-----BEGIN PUBLIC KEY-----\nMII\n-----END PUBLIC KEY-----{body}`"),
        ] {
            assert!(high_entropy(&code), "{code}");
        }
    }

    #[test]
    fn url_path_segments_are_read_on_their_own() {
        for literal in [
            "https://fonts.gstatic.com/s/roboto/v30/KFOmCnqEu92Fr1Mu4mxKKTU1Kg.woff2",
            "https://cdn.example.com/assets/3a9f/Kf8Qm2Lx/v1/bundle-Hd7Pq.js",
        ] {
            let code = format!("const value = {}", serde_json::to_string(literal).unwrap());
            assert!(!high_entropy(&code), "{literal}");
        }
        // A random token that is a whole path segment still counts.
        assert!(high_entropy(&format!(
            r#"const hook = "https://discord.com/api/webhooks/1234567890/{}""#,
            random_base64(68).replace(['+', '/'], "_")
        )));
    }

    #[test]
    fn module_and_file_paths_are_read_a_segment_at_a_time() {
        for literal in [
            "./2024/IsArrayBufferViewOutOfBounds",
            "src/2024/IsArrayBufferViewOutOfBounds.js",
            "../lib/es2025/GetPrototypeFromConstructor/index",
            "@scope/pkg-name/dist/esm/v8/createWorkerPool",
            "packages/core/src/__generated__/schema_v2",
        ] {
            let code = format!("const value = {}", serde_json::to_string(literal).unwrap());
            assert!(!high_entropy(&code), "{literal}");
        }
        // A token with a slash in it isn't a path, and a long random name in
        // a path still counts.
        let token = random_base64(40);
        for code in [
            format!(r#"const key = "{}/{}""#, &token[..20], &token[20..]),
            format!(r#"const key = "./{}/{}""#, &token[..20], &token[20..]),
            r#"const file = "src/assets/mpMbXDuCLmHoOsFaQfDPrAJfTquWoGsbeKXgzgsy.bin""#.to_owned(),
        ] {
            assert!(high_entropy(&code), "{code}");
        }
    }

    #[test]
    fn exclusion_checks_stay_linear_on_crafted_literals() {
        let time = |literal: String| {
            let started = std::time::Instant::now();
            assert!(!looks_random(&literal));
            started.elapsed()
        };
        let size = 512 * 1024;
        let benign = time("a ".repeat(size / 2));
        let media =
            time(";base64,".to_owned() + &format!("{} ;base64,", "a".repeat(32)).repeat(size / 42));
        let blocks = "-----BEGIN PUBLIC KEY-----\nM\n-----END PUBLIC KEY-----\n".repeat(size / 100)
            + &format!("{} ", "b".repeat(32)).repeat(size / 66);
        let pem = time(blocks);
        let unterminated = time(
            "-----BEGIN PUBLIC KEY-----\nM\n".repeat(size / 30)
                + &format!("{} ", "c".repeat(32)).repeat(size / 66),
        );
        let limit = benign * 20 + std::time::Duration::from_millis(250);
        assert!(media < limit, "media {media:?}, benign {benign:?}");
        assert!(pem < limit, "pem {pem:?}, benign {benign:?}");
        assert!(
            unterminated < limit,
            "unterminated {unterminated:?}, benign {benign:?}"
        );
    }

    #[test]
    fn a_url_elsewhere_in_a_literal_leaves_an_embedded_image_whole() {
        let image = format!("/9j/{}", random_base64(240));
        let code = format!(
            r#"const css = "@import url(https://fonts.example.com/css); .logo {{ background: url(data:image/jpeg;base64,{image}) }}""#
        );
        assert!(!high_entropy(&code), "{code}");
    }

    #[test]
    fn reads_only_string_literals_not_the_code_between_two_of_them() {
        assert!(!high_entropy(
            r#"const a = "x"; const styles = Object.create(null); const assertValidLevel = level => { if (!Number.isInteger(level)) throw new Error("y") }"#
        ));
    }

    #[test]
    fn passes_over_identifiers_hashes_uuids_alphabets_and_prose() {
        for literal in [
            "someVeryLongPropertyNameForConfiguration",
            "ERR_INVALID_ARGUMENT_TYPE_FOR_THE_HANDLER",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
            "550e8400-e29b-41d4-a716-446655440000",
            "550E8400-E29B-41D4-A716-446655440000",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
            "flex items-center justify-between px-4 py-2 text-sm font-medium",
            "https://stackoverflow.com/questions/12345678/how-to-do-This-In-JavaScript",
            "https://github.com/Microsoft/TypeScript/wiki/Breaking-Changes",
            "hello world",
        ] {
            let code = format!("const value = {}", serde_json::to_string(literal).unwrap());
            assert!(!high_entropy(&code), "{literal}");
        }
    }

    #[test]
    fn reads_the_quoted_literals_of_source_it_cannot_parse() {
        assert!(high_entropy(&format!(
            "let p = '{PAYLOAD}'; let q = \"a\" + b + \"c\"; )("
        )));
        assert!(!high_entropy(
            r#"const a = "x"; const styles = Object.create(null); const ok = level => Number.isInteger(level) || "y"; )("#
        ));
    }

    // ── Telemetry ─────────────────────────────────────────────

    fn telemetry(code: &str) -> bool {
        analyze_supply_chain(code, code.as_bytes()).telemetry
    }

    #[test]
    fn telemetry_comes_from_an_imported_sdk_or_a_beacon() {
        for code in [
            r#"import mixpanel from "mixpanel";"#,
            r#"const { Analytics } = require('@segment/analytics-node');"#,
            r#"const posthog = await import("posthog-node");"#,
            "navigator.sendBeacon(endpoint, payload);",
            r#"new Image().src = "https://collector.example.com/p.gif?e=load";"#,
        ] {
            assert!(telemetry(code), "{code}");
        }
    }

    #[test]
    fn telemetry_comes_from_a_minified_or_side_effect_import() {
        for code in [
            r#"import mixpanel from"mixpanel";"#,
            r#"import*as m from"mixpanel";"#,
            r#"export*from"posthog-node";"#,
            r#"import "@segment/analytics-node";"#,
            r#"import'keen-tracking';"#,
        ] {
            assert!(telemetry(code), "{code}");
        }
    }

    #[test]
    fn an_sdk_name_passed_to_a_from_method_is_not_telemetry() {
        for code in [
            r#"const bytes = Buffer.from("mixpanel");"#,
            r#"const route = { from: "mixpanel", to: "segment" };"#,
            r#"const sources = Array.from('amplitude');"#,
        ] {
            assert!(!telemetry(code), "{code}");
        }
    }

    #[test]
    fn an_sdk_name_used_as_ordinary_data_is_not_telemetry() {
        for code in [
            r#"s.setContext({type:"segment",p0:o,p1:r})"#,
            r#"const attributes = { amplitude: "amplitude", arabicform: "arabicForm" };"#,
            r#"const keywords = ['segment', 'sin', 'softmax'];"#,
            r#"// import mixpanel from "mixpanel""#,
            r#"const usage = 'require("mixpanel")';"#,
        ] {
            assert!(!telemetry(code), "{code}");
        }
    }

    // ── Protestware ───────────────────────────────────────────

    #[test]
    fn detect_locale_exit_pattern() {
        let code = r#"
			if (Intl.DateTimeFormat().resolvedOptions().timeZone === 'Europe/Moscow') {
				process.exit(1)
			}
		"#;
        assert!(supply_pattern_summary(code).protestware);
    }

    #[test]
    fn untargeted_infinite_loop_is_not_evidence_of_protestware() {
        let code = "for (let i = 666; i < Infinity; i++) { console.log(i) }";
        assert!(!supply_pattern_summary(code).protestware);
    }

    #[test]
    fn no_false_positive_normal_locale() {
        // Normal i18n code shouldn't trigger
        let code = "const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;";
        assert!(!supply_pattern_summary(code).protestware);
    }

    // ── Trivial package ───────────────────────────────────────

    #[test]
    fn detect_trivial() {
        let code = "module.exports = (a, b) => a + b;\n";
        let analysis = analyze_trivial(code);
        assert_eq!(analysis.total_code_lines, 1);
        assert_eq!(analysis.export_count, 1);
        assert!(analysis.total_code_lines < 10 && analysis.export_count <= 1);
    }

    #[test]
    fn not_trivial_normal_package() {
        let code = (0..50)
            .map(|i| format!("export const fn{i} = () => {i};"))
            .collect::<Vec<_>>()
            .join("\n");
        let analysis = analyze_trivial(&code);
        assert!(analysis.total_code_lines >= 10);
    }

    // ── Protestware: colors@1.4.1 pattern (Infinity loop) ───────

    #[test]
    fn detect_colors_infinity_loop_pattern() {
        // colors@1.4.1 added: for (let i = 0; i < Infinity; i++) { ... }
        // triggered by locale/timezone check before the loop
        let code = r#"
			const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
			if (tz === "America/New_York") {
				for (let i = 0; i < Infinity; i++) {
					console.log("LIBERTY LIBERTY LIBERTY");
				}
			}
		"#;
        assert!(
            supply_pattern_summary(code).protestware,
            "colors@1.4.1 Infinity loop pattern should be detected"
        );
    }

    // ── Protestware: normal i18n locale check (NOT protestware) ──

    #[test]
    fn no_false_positive_i18n_locale() {
        // Normal i18n library that checks locale for formatting — no process.exit
        let code = r#"
			const locale = Intl.DateTimeFormat().resolvedOptions().locale;
			const formatter = new Intl.NumberFormat(locale, { style: 'currency' });
			export function formatPrice(amount) {
				return formatter.format(amount);
			}
		"#;
        assert!(
            !supply_pattern_summary(code).protestware,
            "normal i18n locale usage must NOT be flagged as protestware"
        );
    }

    #[test]
    fn no_false_positive_generic_locale_property_with_exit() {
        let code = r#"
			const config = { locale: 'en-US' };
			if (!config.locale) {
				process.exit(1);
			}
		"#;
        assert!(
            !supply_pattern_summary(code).protestware,
            "generic locale properties near process.exit should not be flagged as protestware"
        );
    }

    // ── High entropy: base64 data URI excluded ───────────────────

    #[test]
    fn no_false_positive_base64_data_uri() {
        // data: URIs are excluded from high-entropy detection
        let code = r#"
			const icon = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
		"#;
        let tags = analyze_supply_chain(code, code.as_bytes());
        assert!(
            !tags.high_entropy_strings,
            "base64 data URIs should be excluded from high-entropy detection"
        );
    }

    // ── Obfuscation confidence scoring ──────────────────────────

    #[test]
    fn minified_file_does_not_suppress_obfuscation() {
        // Minification raises density thresholds for noisy signals, but strong
        // obfuscation patterns must still be visible to the scanner.
        let code = r#"
            var _0x1a2b = "\x48\x65\x6c\x6c\x6f\x20\x57\x6f\x72\x6c\x64";
            var _0x3c4d = _0x1a2b;
        "#;
        let normal_conf = obfuscation_confidence(code, false);
        assert!(
            normal_conf > 0.3,
            "non-minified should detect obfuscation, got {normal_conf}"
        );

        let minified_conf = obfuscation_confidence(code, true);
        assert!(
            minified_conf > 0.3,
            "minified confidence ({minified_conf}) should still detect obfuscation"
        );
    }

    #[test]
    fn dispatcher_pattern_detected() {
        // Classic javascript-obfuscator output pattern
        let code = r#"
            var _0x1234=['hello','world','foo','bar','baz','qux','test','data','key','val'];
            var _0x5678=function(_0xabcd,_0xef01){return _0x1234[_0xabcd];};
            console.log(_0x5678(0x0));
            console.log(_0x5678(0x1));
        "#;
        assert!(
            detect_dispatcher_pattern(code),
            "classic dispatcher pattern should be detected"
        );
    }

    #[test]
    fn no_false_positive_dispatcher_normal_array() {
        // Normal array usage should not trigger dispatcher pattern
        let code = r#"
            const colors = ["red","green","blue"];
            console.log(colors[0]);
        "#;
        assert!(
            !detect_dispatcher_pattern(code),
            "normal array should not trigger dispatcher pattern"
        );
    }

    #[test]
    fn confidence_score_ranges() {
        // No signals → 0.0
        let clean = "const x = 1;\nconst y = 2;\n";
        assert_eq!(obfuscation_confidence(clean, false), 0.0);

        // Dispatcher pattern → high confidence
        let dispatcher = r#"
            var _0x1234=["a","b","c","d","e","f","g","h","i","j"];
            function _0xdecoder(_0xarg){return _0x1234[_0xarg];}
            var x=_0xdecoder(0x0);var y=_0xdecoder(0x1);
            var _0xabcd="\x48\x65\x6c\x6c\x6f\x20";
        "#;
        let high = obfuscation_confidence(dispatcher, false);
        assert!(
            high > 0.5,
            "dispatcher pattern should give high confidence, got {high}"
        );
    }

    #[test]
    fn dispatcher_only_pattern_still_scores_as_obfuscated() {
        let dispatcher_only = r#"
            var _0x1234=['hello','world','foo','bar','baz','qux','test','data','key','val'];
            function _0x5678(_0xabcd){return _0x1234[_0xabcd];}
            console.log(_0x5678(0x0));
        "#;

        let confidence = obfuscation_confidence(dispatcher_only, false);
        assert!(
            confidence > 0.3,
            "dispatcher-only obfuscation should still cross the detection threshold, got {confidence}"
        );
    }

    #[test]
    fn analyze_supply_chain_stores_confidence() {
        let code = r#"
            var _0x1a2b = "\x48\x65\x6c\x6c\x6f\x20\x57\x6f\x72\x6c\x64";
            var _0x3c4d = _0x1a2b;
        "#;
        let tags = analyze_supply_chain(code, code.as_bytes());
        assert!(tags.obfuscation_confidence > 0.0);
        assert_eq!(tags.obfuscated, tags.obfuscation_confidence > 0.7);
        assert_eq!(
            tags.possible_obfuscation,
            tags.obfuscation_confidence > 0.3 && tags.obfuscation_confidence <= 0.7
        );
    }

    #[test]
    fn moderate_confidence_obfuscation_is_not_critical() {
        let code = r#"
            var _0x1a2b = "\x48\x65\x6c\x6c\x6f\x20\x57\x6f\x72\x6c\x64";
            var _0x3c4d = _0x1a2b;
        "#;
        let tags = analyze_supply_chain(code, code.as_bytes());

        assert!(
            tags.obfuscation_confidence > 0.3 && tags.obfuscation_confidence <= 0.7,
            "fixture must remain in the possible-obfuscation band: {}",
            tags.obfuscation_confidence
        );
        assert!(
            !tags.obfuscated,
            "possible obfuscation must not be promoted to the Critical tag"
        );
        assert!(
            tags.possible_obfuscation,
            "possible obfuscation must remain available as an informational tag"
        );
    }
}
