//! Secret masking for HTTP and WebSocket captures entering the local inspector.
//!
//! When masking patterns are active, compressed HTTP bodies (`gzip`, `x-gzip`,
//! `deflate`, `br`, `zstd`, including stacked encodings) are decompressed under
//! strict output, window, and concurrency caps before masking. If a compressed
//! body cannot be decompressed within those caps (corrupt, truncated,
//! oversized window, unsupported encoding, or decompression bomb), it fails
//! closed to a redacted placeholder so secrets inside compressed payloads never
//! reach SQLite, the ring buffer, SSE, or exports.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use lpm_common::secret_mask::{
    PatternSet, apply_pattern_sets_bytes, apply_pattern_sets_str, collect_effective_pattern_sets,
    has_active_patterns, matches_any,
};
use lpm_tunnel::webhook::CapturedWebhook;
use lpm_tunnel::ws_capture::WsEvent;

/// Maximum decompressed size inspected per HTTP capture body (4 MiB).
pub const MAX_DECOMPRESSED_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum stacked `Content-Encoding` layers decoded per body.
pub const MAX_CONTENT_ENCODING_LAYERS: usize = 3;

/// Maximum zstd window log accepted during inspector decompression (RFC 9659,
/// 8 MiB ceiling, blocking 128 MiB default window bombs).
pub const MAX_ZSTD_WINDOW_LOG: u32 = 23;

/// Maximum brotli `WBITS` accepted during inspector decompression (4 MiB).
pub const MAX_BROTLI_WINDOW_BITS: u8 = 22;

/// Maximum concurrent compressed-body decompression operations across the
/// inspector; excess concurrent decodes fail closed rather than amplifying RAM.
pub const MAX_CONCURRENT_COMPRESSED_DECODES: usize = 4;

/// Fail-closed replacement stored when a compressed capture body cannot be
/// safely decompressed within bounds.
pub const UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER: &[u8] =
    b"[hidden: compressed body could not be inspected]";

/// Fail-closed replacement stored when a protected project's masking patterns
/// could not be loaded or masking failed unexpectedly.
pub const FAIL_CLOSED_CAPTURE_PLACEHOLDER: &str = "[hidden: masking unavailable]";

/// Constructs a fully redacted [`CapturedWebhook`] without cloning any original
/// headers or body bytes (strips `content-encoding` and redacts path, summary,
/// headers, signature diagnostic, and bodies).
pub fn redact_webhook_fail_closed(webhook: &CapturedWebhook) -> CapturedWebhook {
    let redacted_body = |present: bool| {
        if present {
            FAIL_CLOSED_CAPTURE_PLACEHOLDER.as_bytes().to_vec()
        } else {
            Vec::new()
        }
    };
    let redact_headers = |headers: &HashMap<String, String>| {
        let mut out = HashMap::with_capacity(headers.len());
        for key in headers.keys() {
            if key.eq_ignore_ascii_case("content-encoding") {
                continue;
            }
            out.insert(key.clone(), FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned());
        }
        out
    };
    CapturedWebhook {
        id: webhook.id.clone(),
        timestamp: webhook.timestamp.clone(),
        method: webhook.method.clone(),
        path: FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned(),
        request_headers: redact_headers(&webhook.request_headers),
        request_body: redacted_body(!webhook.request_body.is_empty()),
        response_status: webhook.response_status,
        response_headers: redact_headers(&webhook.response_headers),
        response_body: redacted_body(!webhook.response_body.is_empty()),
        duration_ms: webhook.duration_ms,
        provider: webhook.provider,
        summary: FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned(),
        signature_diagnostic: webhook
            .signature_diagnostic
            .as_ref()
            .map(|_| FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned()),
        auto_acked: webhook.auto_acked,
        response_body_incomplete: webhook.response_body_incomplete,
    }
}

/// Redacts all sensitive fields of a [`WsEvent`] without cloning raw frame
/// payloads when masking fails closed.
pub fn redact_ws_event_fail_closed(event: &WsEvent) -> WsEvent {
    match event {
        WsEvent::Connected {
            connection_id,
            headers,
            timestamp,
            ..
        } => WsEvent::Connected {
            connection_id: connection_id.clone(),
            url: FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned(),
            headers: headers
                .keys()
                .map(|k| (k.clone(), FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned()))
                .collect(),
            timestamp: timestamp.clone(),
        },
        WsEvent::Frame {
            connection_id,
            direction,
            size,
            truncated,
            timestamp,
            ..
        } => WsEvent::Frame {
            connection_id: connection_id.clone(),
            direction: *direction,
            data: FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned(),
            is_binary: false,
            size: *size,
            truncated: *truncated,
            timestamp: timestamp.clone(),
        },
        WsEvent::Closed {
            connection_id,
            reason,
            timestamp,
        } => WsEvent::Closed {
            connection_id: connection_id.clone(),
            reason: reason
                .as_ref()
                .map(|_| FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned()),
            timestamp: timestamp.clone(),
        },
    }
}

/// Masks a live replay response body under the same bounded decompression and
/// fail-closed policy used for captured traffic, transferring `body` with zero
/// clones when unprotected or unchanged.
pub fn mask_replay_response_body(
    body: Vec<u8>,
    content_encoding: Option<&str>,
    extra: Option<&Arc<PatternSet>>,
    fail_closed: bool,
) -> Vec<u8> {
    if fail_closed {
        return if body.is_empty() {
            Vec::new()
        } else {
            FAIL_CLOSED_CAPTURE_PLACEHOLDER.as_bytes().to_vec()
        };
    }
    if body.is_empty() || !patterns_active(extra) {
        return body;
    }
    let sets = collect_effective_pattern_sets(extra);
    if sets.is_empty() {
        return body;
    }
    let encodings = content_encoding
        .map(parse_content_encodings)
        .unwrap_or_default();
    if encodings.is_empty() {
        return match apply_pattern_sets_bytes(&sets, &body) {
            Cow::Owned(masked) => masked,
            Cow::Borrowed(_) => body,
        };
    }
    match decompress_bounded(&body, &encodings, MAX_DECOMPRESSED_CAPTURE_BYTES) {
        Ok(decompressed) => match apply_pattern_sets_bytes(&sets, &decompressed) {
            Cow::Owned(masked) => masked,
            Cow::Borrowed(_) => {
                if sets.iter().any(|s| matches_any(s, &body)) {
                    decompressed
                } else {
                    body
                }
            }
        },
        Err(_) => UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER.to_vec(),
    }
}

const DECODE_CHUNK_BYTES: usize = 16 * 1024;

static IN_FLIGHT_COMPRESSED_DECODES: AtomicUsize = AtomicUsize::new(0);

struct DecodePermit;

impl DecodePermit {
    fn try_acquire() -> Option<Self> {
        let mut current = IN_FLIGHT_COMPRESSED_DECODES.load(Ordering::Acquire);
        loop {
            if current >= MAX_CONCURRENT_COMPRESSED_DECODES {
                return None;
            }
            match IN_FLIGHT_COMPRESSED_DECODES.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for DecodePermit {
    fn drop(&mut self) {
        IN_FLIGHT_COMPRESSED_DECODES.fetch_sub(1, Ordering::Release);
    }
}

fn patterns_active(extra: Option<&Arc<PatternSet>>) -> bool {
    extra.is_some_and(|p| !p.is_empty()) || has_active_patterns()
}

/// Returns `true` when `webhook` has a non-identity `Content-Encoding` header
/// on a non-empty request or response body (so callers can offload bounded
/// decompression off async worker threads).
pub fn webhook_needs_decompression(webhook: &CapturedWebhook) -> bool {
    let has_enc = |body: &[u8], headers: &HashMap<String, String>| {
        !body.is_empty()
            && header_value_ignore_case(headers, "content-encoding")
                .is_some_and(|val| !parse_content_encodings(val).is_empty())
    };
    has_enc(&webhook.request_body, &webhook.request_headers)
        || has_enc(&webhook.response_body, &webhook.response_headers)
}

/// Returns a masked copy of `webhook` if any patterns are active and any field
/// changed, or `None` when no masking was needed (performing zero body or
/// header clones on the unchanged path).
pub fn mask_captured_webhook(
    webhook: &CapturedWebhook,
    extra: Option<&Arc<PatternSet>>,
) -> Option<CapturedWebhook> {
    if !patterns_active(extra) {
        return None;
    }
    let sets = collect_effective_pattern_sets(extra);
    if sets.is_empty() {
        return None;
    }

    let mut changed = false;

    let path = apply_pattern_sets_str(&sets, &webhook.path);
    changed |= matches!(path, Cow::Owned(_));

    let summary = apply_pattern_sets_str(&sets, &webhook.summary);
    changed |= matches!(summary, Cow::Owned(_));

    let signature_diagnostic = webhook.signature_diagnostic.as_deref().map(|diag| {
        let masked = apply_pattern_sets_str(&sets, diag);
        if matches!(masked, Cow::Owned(_)) {
            changed = true;
        }
        masked
    });

    let mut request_headers_owned = mask_headers_lazy(&webhook.request_headers, &sets);
    changed |= request_headers_owned.is_some();

    let mut response_headers_owned = mask_headers_lazy(&webhook.response_headers, &sets);
    changed |= response_headers_owned.is_some();

    let req_body = mask_http_body_lazy(
        &webhook.request_body,
        &webhook.request_headers,
        &mut request_headers_owned,
        false,
        &sets,
    );
    changed |= req_body.is_some();

    let resp_body = mask_http_body_lazy(
        &webhook.response_body,
        &webhook.response_headers,
        &mut response_headers_owned,
        webhook.response_body_incomplete,
        &sets,
    );
    changed |= resp_body.is_some();

    if !changed {
        return None;
    }

    Some(CapturedWebhook {
        id: webhook.id.clone(),
        timestamp: webhook.timestamp.clone(),
        method: webhook.method.clone(),
        path: path.into_owned(),
        request_headers: request_headers_owned.unwrap_or_else(|| webhook.request_headers.clone()),
        request_body: req_body.unwrap_or_else(|| webhook.request_body.clone()),
        response_status: webhook.response_status,
        response_headers: response_headers_owned
            .unwrap_or_else(|| webhook.response_headers.clone()),
        response_body: resp_body.unwrap_or_else(|| webhook.response_body.clone()),
        duration_ms: webhook.duration_ms,
        provider: webhook.provider,
        summary: summary.into_owned(),
        signature_diagnostic: signature_diagnostic.map(Cow::into_owned),
        auto_acked: webhook.auto_acked,
        response_body_incomplete: webhook.response_body_incomplete,
    })
}

/// Masks a WebSocket capture event when patterns are active, avoiding clones
/// on unchanged fields.
pub fn mask_ws_event(event: WsEvent, extra: Option<&Arc<PatternSet>>) -> WsEvent {
    if !patterns_active(extra) {
        return event;
    }
    let sets = collect_effective_pattern_sets(extra);
    if sets.is_empty() {
        return event;
    }
    mask_ws_event_with_sets(event, &sets)
}

/// Masks a WebSocket capture event using a pre-snapshotted slice of active
/// [`PatternSet`]s (amortizing registry lock acquisition across batches).
pub fn mask_ws_event_with_sets(event: WsEvent, sets: &[Arc<PatternSet>]) -> WsEvent {
    if sets.is_empty() {
        return event;
    }
    match event {
        WsEvent::Connected {
            connection_id,
            url,
            headers,
            timestamp,
        } => {
            let url = match apply_pattern_sets_str(sets, &url) {
                Cow::Borrowed(_) => url,
                Cow::Owned(masked) => masked,
            };
            let headers = mask_headers_lazy(&headers, sets).unwrap_or(headers);
            WsEvent::Connected {
                connection_id,
                url,
                headers,
                timestamp,
            }
        }
        WsEvent::Frame {
            connection_id,
            direction,
            data,
            is_binary,
            size,
            truncated,
            timestamp,
        } => {
            let masked_data = if is_binary {
                match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &data) {
                    Ok(raw) => match apply_pattern_sets_bytes(sets, &raw) {
                        Cow::Borrowed(_) => data,
                        Cow::Owned(masked_raw) => base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            &masked_raw,
                        ),
                    },
                    Err(_) => match apply_pattern_sets_str(sets, &data) {
                        Cow::Borrowed(_) => data,
                        Cow::Owned(masked) => masked,
                    },
                }
            } else {
                match apply_pattern_sets_str(sets, &data) {
                    Cow::Borrowed(_) => data,
                    Cow::Owned(masked) => masked,
                }
            };
            WsEvent::Frame {
                connection_id,
                direction,
                data: masked_data,
                is_binary,
                size,
                truncated,
                timestamp,
            }
        }
        WsEvent::Closed {
            connection_id,
            reason,
            timestamp,
        } => WsEvent::Closed {
            connection_id,
            reason: reason.map(|r| match apply_pattern_sets_str(sets, &r) {
                Cow::Borrowed(_) => r,
                Cow::Owned(masked) => masked,
            }),
            timestamp,
        },
    }
}

/// Scans `headers` without allocating until a header name or value actually
/// changes; returns `None` when all headers are untouched.
fn mask_headers_lazy(
    headers: &HashMap<String, String>,
    sets: &[Arc<PatternSet>],
) -> Option<HashMap<String, String>> {
    let any_changed = headers.iter().any(|(name, value)| {
        sets.iter().any(|s| matches_any(s, name.as_bytes()))
            || sets.iter().any(|s| matches_any(s, value.as_bytes()))
    });
    if !any_changed {
        return None;
    }
    let mut out = HashMap::with_capacity(headers.len());
    for (name, value) in headers {
        let masked_name = apply_pattern_sets_str(sets, name).into_owned();
        let masked_value = apply_pattern_sets_str(sets, value).into_owned();
        out.insert(masked_name, masked_value);
    }
    Some(out)
}

fn header_value_ignore_case<'a>(
    headers: &'a HashMap<String, String>,
    target_lower: &str,
) -> Option<&'a str> {
    if let Some(value) = headers.get(target_lower) {
        return Some(value.as_str());
    }
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target_lower))
        .map(|(_, v)| v.as_str())
}

fn remove_header_ignore_case(headers: &mut HashMap<String, String>, target_lower: &str) {
    headers.retain(|k, _| !k.eq_ignore_ascii_case(target_lower));
}

fn update_content_length_if_present(headers: &mut HashMap<String, String>, new_len: usize) {
    let key = headers
        .keys()
        .find(|k| k.eq_ignore_ascii_case("content-length"))
        .cloned();
    if let Some(key) = key {
        headers.insert(key, new_len.to_string());
    }
}

fn parse_content_encodings(header: &str) -> Vec<String> {
    header
        .split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty() && part != "identity")
        .collect()
}

fn mask_http_body_lazy(
    body: &[u8],
    original_headers: &HashMap<String, String>,
    out_headers: &mut Option<HashMap<String, String>>,
    incomplete: bool,
    sets: &[Arc<PatternSet>],
) -> Option<Vec<u8>> {
    if body.is_empty() {
        return None;
    }

    let encodings = header_value_ignore_case(original_headers, "content-encoding")
        .map(parse_content_encodings)
        .unwrap_or_default();

    if encodings.is_empty() {
        return match apply_pattern_sets_bytes(sets, body) {
            Cow::Borrowed(_) => None,
            Cow::Owned(masked) => {
                let headers = out_headers.get_or_insert_with(|| original_headers.clone());
                update_content_length_if_present(headers, masked.len());
                Some(masked)
            }
        };
    }

    if incomplete {
        let headers = out_headers.get_or_insert_with(|| original_headers.clone());
        remove_header_ignore_case(headers, "content-encoding");
        update_content_length_if_present(headers, UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER.len());
        return Some(UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER.to_vec());
    }

    match decompress_bounded(body, &encodings, MAX_DECOMPRESSED_CAPTURE_BYTES) {
        Ok(decompressed) => {
            let masked_plain = apply_pattern_sets_bytes(sets, &decompressed);
            let plain_changed = matches!(masked_plain, Cow::Owned(_));
            let raw_changed = !plain_changed && sets.iter().any(|s| matches_any(s, body));
            if plain_changed || raw_changed {
                let bytes = match masked_plain {
                    Cow::Owned(masked) => masked,
                    Cow::Borrowed(_) => decompressed,
                };
                let headers = out_headers.get_or_insert_with(|| original_headers.clone());
                remove_header_ignore_case(headers, "content-encoding");
                update_content_length_if_present(headers, bytes.len());
                Some(bytes)
            } else {
                None
            }
        }
        Err(_) => {
            let headers = out_headers.get_or_insert_with(|| original_headers.clone());
            remove_header_ignore_case(headers, "content-encoding");
            update_content_length_if_present(
                headers,
                UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER.len(),
            );
            Some(UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER.to_vec())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecompressError {
    TooManyLayers,
    UnsupportedEncoding,
    LimitExceeded,
    ConcurrencyLimitExceeded,
    InvalidStream,
}

/// Reads at most `cap` bytes without ever growing `out` past `cap` capacity,
/// then probes one sentinel byte on the stack to detect overflow.
fn read_bounded(mut reader: impl Read, cap: usize) -> Result<Vec<u8>, DecompressError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; DECODE_CHUNK_BYTES];
    loop {
        let remaining = cap.saturating_sub(out.len());
        if remaining == 0 {
            let mut sentinel = [0u8; 1];
            match reader.read(&mut sentinel) {
                Ok(0) => return Ok(out),
                Ok(_) => return Err(DecompressError::LimitExceeded),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(DecompressError::InvalidStream),
            }
        }
        let to_read = remaining.min(chunk.len());
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                // Grow conservatively so `out` never doubles past `cap`.
                if out.capacity() < out.len() + n {
                    let target = (out.len() + n)
                        .max(out.capacity().saturating_mul(2))
                        .min(cap);
                    out.reserve_exact(target.saturating_sub(out.len()));
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(DecompressError::InvalidStream),
        }
    }
}

/// Parses RFC 7932 §9.1 `WBITS` from the start of a brotli stream.
/// Returns `None` on empty input, or `Some(wbits)` (values > 24 denote the
/// large-window brotli extension, which always exceeds [`MAX_BROTLI_WINDOW_BITS`]).
fn brotli_window_bits(data: &[u8]) -> Option<u8> {
    let first = *data.first()?;
    if first & 0x01 == 0 {
        return Some(16);
    }
    let n = (first >> 1) & 0x07;
    if n != 0 {
        return Some(17 + n);
    }
    let m = (first >> 4) & 0x07;
    match m {
        0 => Some(17),
        // `0010001` is reserved in RFC 7932 (large-window brotli > 24 bits).
        1 => Some(25),
        _ => Some(8 + m),
    }
}

fn decompress_layer(data: &[u8], encoding: &str, cap: usize) -> Result<Vec<u8>, DecompressError> {
    match encoding {
        "gzip" | "x-gzip" => read_bounded(flate2::read::MultiGzDecoder::new(data), cap),
        "deflate" => match read_bounded(flate2::read::ZlibDecoder::new(data), cap) {
            Ok(bytes) => Ok(bytes),
            Err(DecompressError::LimitExceeded) => Err(DecompressError::LimitExceeded),
            Err(_) => read_bounded(flate2::read::DeflateDecoder::new(data), cap),
        },
        "br" => {
            let wbits = brotli_window_bits(data).ok_or(DecompressError::InvalidStream)?;
            if wbits > MAX_BROTLI_WINDOW_BITS {
                return Err(DecompressError::LimitExceeded);
            }
            read_bounded(brotli::Decompressor::new(data, 4096), cap)
        }
        "zstd" => {
            let mut decoder = zstd::stream::read::Decoder::new(data)
                .map_err(|_| DecompressError::InvalidStream)?;
            decoder
                .window_log_max(MAX_ZSTD_WINDOW_LOG)
                .map_err(|_| DecompressError::InvalidStream)?;
            read_bounded(decoder, cap)
        }
        _ => Err(DecompressError::UnsupportedEncoding),
    }
}

fn decompress_bounded(
    input: &[u8],
    encodings: &[String],
    cap: usize,
) -> Result<Vec<u8>, DecompressError> {
    if encodings.len() > MAX_CONTENT_ENCODING_LAYERS {
        return Err(DecompressError::TooManyLayers);
    }
    let _permit = DecodePermit::try_acquire().ok_or(DecompressError::ConcurrencyLimitExceeded)?;
    let mut current: Cow<'_, [u8]> = Cow::Borrowed(input);
    // HTTP applies Content-Encoding left-to-right; decode in reverse order.
    for encoding in encodings.iter().rev() {
        let decoded = decompress_layer(current.as_ref(), encoding, cap)?;
        current = Cow::Owned(decoded);
    }
    Ok(current.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use lpm_common::secret_mask::SecretInput;
    use std::io::Write;

    fn sample_webhook(headers: HashMap<String, String>, body: Vec<u8>) -> CapturedWebhook {
        CapturedWebhook {
            id: "req-1".into(),
            timestamp: "2026-12-14T00:00:00Z".into(),
            method: "POST".into(),
            path: "/webhook".into(),
            request_headers: HashMap::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: headers,
            response_body: body,
            duration_ms: 12,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        }
    }

    #[test]
    fn compressed_bodies_are_decompressed_and_masked_across_all_http_encodings() {
        let secret = "inspect-secret-token-774411";
        let patterns = PatternSet::build(&[SecretInput::value("WEBHOOK_SECRET", secret)]);
        let plain = format!(r#"{{"token":"{secret}"}}"#).into_bytes();

        // gzip
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&plain).unwrap();
        let gz_bytes = gz.finish().unwrap();

        // multi-member gzip (secret smuggled in second member)
        let mut gz_m1 = GzEncoder::new(Vec::new(), Compression::default());
        gz_m1.write_all(br#"{"ok":true}"#).unwrap();
        let mut multi_gz_bytes = gz_m1.finish().unwrap();
        let mut gz_m2 = GzEncoder::new(Vec::new(), Compression::default());
        gz_m2.write_all(&plain).unwrap();
        multi_gz_bytes.extend_from_slice(&gz_m2.finish().unwrap());

        // deflate (zlib-wrapped)
        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(&plain).unwrap();
        let zl_bytes = zl.finish().unwrap();

        // brotli (within 4 MiB window)
        let mut br_bytes = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut br_bytes, 4096, 4, 22);
            enc.write_all(&plain).unwrap();
        }

        // zstd
        let zstd_bytes = zstd::stream::encode_all(plain.as_slice(), 3).unwrap();

        // stacked: gzip then zstd (`Content-Encoding: gzip, zstd`)
        let stacked = zstd::stream::encode_all(gz_bytes.as_slice(), 3).unwrap();

        for (encoding, bytes) in [
            ("gzip", gz_bytes),
            ("gzip", multi_gz_bytes),
            ("deflate", zl_bytes),
            ("br", br_bytes),
            ("zstd", zstd_bytes),
            ("gzip, zstd", stacked),
        ] {
            let headers = HashMap::from([
                ("content-encoding".into(), encoding.into()),
                ("content-length".into(), bytes.len().to_string()),
            ]);
            let webhook = sample_webhook(headers, bytes);
            let masked = mask_captured_webhook(&webhook, Some(&patterns))
                .unwrap_or_else(|| panic!("expected masking for encoding {encoding}"));
            let body_str = String::from_utf8(masked.response_body).unwrap();
            assert!(
                !body_str.contains(secret),
                "raw secret leaked for {encoding}: {body_str}"
            );
            assert!(
                body_str.contains("[hidden:WEBHOOK_SECRET]"),
                "expected hidden marker for {encoding}: {body_str}"
            );
            assert!(
                !masked
                    .response_headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-encoding")),
                "content-encoding must be stripped once body is stored decompressed"
            );
            assert_eq!(
                masked
                    .response_headers
                    .get("content-length")
                    .map(String::as_str),
                Some(body_str.len().to_string().as_str())
            );
        }
    }

    #[test]
    fn decompression_bomb_corrupt_and_unsupported_encodings_fail_closed() {
        let secret = "inspect-fail-closed-secret-552211";
        let patterns = PatternSet::build(&[SecretInput::value("FAIL_CLOSED_SECRET", secret)]);

        // Oversized gzip bomb (> MAX_DECOMPRESSED_CAPTURE_BYTES)
        let bomb_plain = vec![b'A'; MAX_DECOMPRESSED_CAPTURE_BYTES + 1024];
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&bomb_plain).unwrap();
        let bomb_gz = gz.finish().unwrap();

        for (label, encoding, body, incomplete) in [
            ("bomb", "gzip", bomb_gz, false),
            (
                "corrupt",
                "gzip",
                b"not-a-valid-gzip-stream".to_vec(),
                false,
            ),
            ("unsupported", "lz4", b"arbitrary-bytes".to_vec(), false),
            (
                "too-many-layers",
                "gzip, gzip, gzip, gzip",
                b"x".to_vec(),
                false,
            ),
            ("incomplete", "gzip", b"truncated".to_vec(), true),
        ] {
            let headers = HashMap::from([("content-encoding".into(), encoding.into())]);
            let mut webhook = sample_webhook(headers, body);
            webhook.response_body_incomplete = incomplete;
            let masked = mask_captured_webhook(&webhook, Some(&patterns))
                .unwrap_or_else(|| panic!("{label} must fail closed"));
            assert_eq!(
                masked.response_body.as_slice(),
                UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER,
                "{label} did not replace with fail-closed placeholder"
            );
        }
    }

    #[test]
    fn brotli_window_bits_parser_matches_encoder_and_rejects_windows_over_4_mib() {
        let patterns =
            PatternSet::build(&[SecretInput::value("BR_SECRET", "brotli-window-secret-1122")]);

        // Direct RFC 7932 §9.1 header bit encodings for every WBITS value.
        assert_eq!(brotli_window_bits(&[0b0000_0000]), Some(16));
        assert_eq!(brotli_window_bits(&[0b0000_0001]), Some(17));
        assert_eq!(brotli_window_bits(&[0b0001_0001]), Some(25)); // reserved / large-window
        for m in 2u8..=7 {
            assert_eq!(brotli_window_bits(&[(m << 4) | 1]), Some(8 + m));
        }
        for n in 1u8..=7 {
            assert_eq!(brotli_window_bits(&[(n << 1) | 1]), Some(17 + n));
        }

        // Real brotli encoder outputs for lgwin 20..=24 (payload large enough
        // to avoid small-input window shrinking).
        let payload = vec![b'x'; 2 * 1024 * 1024];
        for lgwin in [20u32, 22, 23, 24] {
            let mut encoded = Vec::new();
            {
                let mut enc = brotli::CompressorWriter::new(&mut encoded, 4096, 1, lgwin);
                enc.write_all(&payload).unwrap();
            }
            assert_eq!(
                brotli_window_bits(&encoded),
                Some(lgwin as u8),
                "WBITS mismatch for lgwin={lgwin}"
            );
        }

        // lgwin = 24 (16 MiB) must fail closed even for a small compressed stream.
        let mut big_br = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut big_br, 4096, 1, 24);
            enc.write_all(b"tiny payload with 16 MiB brotli window")
                .unwrap();
        }
        let headers = HashMap::from([("content-encoding".into(), "br".into())]);
        let webhook = sample_webhook(headers, big_br);
        let masked =
            mask_captured_webhook(&webhook, Some(&patterns)).expect("lgwin=24 must fail closed");
        assert_eq!(
            masked.response_body.as_slice(),
            UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER
        );
    }

    #[test]
    fn zstd_window_over_cap_fails_closed() {
        let patterns =
            PatternSet::build(&[SecretInput::value("ZSTD_SECRET", "zstd-window-secret-3344")]);
        // Craft a minimal valid zstd frame declaring window_log = 27 (128 MiB):
        // magic = 0xFD2FB528 (LE), FHD = 0x00 (single_segment=0 -> Window_Descriptor present),
        // Window_Descriptor = ((27 - 10) << 3) = 17 << 3 = 0x88,
        // last raw empty block header = 0x01 0x00 0x00.
        let crafted_zstd_128m: Vec<u8> = vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x88, 0x01, 0x00, 0x00];
        let headers = HashMap::from([("content-encoding".into(), "zstd".into())]);
        let webhook = sample_webhook(headers, crafted_zstd_128m);
        let masked = mask_captured_webhook(&webhook, Some(&patterns))
            .expect("zstd 128 MiB window frame must fail closed");
        assert_eq!(
            masked.response_body.as_slice(),
            UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER
        );
    }

    #[test]
    fn clean_webhook_returns_none_without_modifying_compressed_or_plain_bodies() {
        let patterns = PatternSet::build(&[SecretInput::value("ONLY_SECRET", "never-in-body-999")]);
        let webhook = sample_webhook(
            HashMap::from([("x-custom".into(), "clean-value".into())]),
            b"ordinary clean body".to_vec(),
        );
        assert!(mask_captured_webhook(&webhook, Some(&patterns)).is_none());
    }

    #[test]
    fn websocket_text_binary_and_header_events_are_masked() {
        let secret = "ws-secret-value-991122";
        let patterns = PatternSet::build(&[SecretInput::value("WS_SECRET", secret)]);

        let connected = WsEvent::Connected {
            connection_id: "c1".into(),
            url: format!("wss://api.example.com?token={secret}"),
            headers: HashMap::from([("authorization".into(), format!("Bearer {secret}"))]),
            timestamp: "2026-12-14T00:00:00Z".into(),
        };
        let WsEvent::Connected { url, headers, .. } = mask_ws_event(connected, Some(&patterns))
        else {
            panic!("expected Connected");
        };
        assert!(!url.contains(secret));
        assert!(url.contains("[hidden:WS_SECRET]"));
        assert_eq!(headers["authorization"], "Bearer [hidden:WS_SECRET]");

        let binary_payload = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            secret.as_bytes(),
        );
        let frame = WsEvent::Frame {
            connection_id: "c1".into(),
            direction: lpm_tunnel::ws_capture::FrameDirection::Outbound,
            data: binary_payload,
            is_binary: true,
            size: secret.len(),
            truncated: false,
            timestamp: "2026-12-14T00:00:00Z".into(),
        };
        let WsEvent::Frame { data, .. } = mask_ws_event(frame, Some(&patterns)) else {
            panic!("expected Frame");
        };
        let decoded =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, data).unwrap();
        assert_eq!(decoded, b"[hidden:WS_SECRET]");
    }

    #[test]
    fn replay_response_masking_decompresses_deflate_and_respects_fail_closed() {
        use std::io::Write as _;

        let secret = "replay-deflate-secret-5566";
        let patterns = PatternSet::build(&[SecretInput::value("REPLAY_SECRET", secret)]);
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(format!("payload={secret}").as_bytes())
            .unwrap();
        let deflated = enc.finish().unwrap();

        let masked =
            mask_replay_response_body(deflated.clone(), Some("deflate"), Some(&patterns), false);
        assert_eq!(masked, b"payload=[hidden:REPLAY_SECRET]");

        let redacted = mask_replay_response_body(deflated, Some("deflate"), None, true);
        assert_eq!(redacted, FAIL_CLOSED_CAPTURE_PLACEHOLDER.as_bytes());
    }

    #[tokio::test]
    async fn inspector_read_side_masks_preexisting_captures_and_fails_closed() {
        let secret = "preexisting-db-secret-7788";
        let patterns = PatternSet::build(&[SecretInput::value("DB_KEY", secret)]);
        let state = crate::state::InspectorState::new(3000);
        let mut webhook = sample_webhook(
            HashMap::from([("x-secret".into(), secret.into())]),
            format!("body={secret}").into_bytes(),
        );
        webhook.id = "req-read-mask".into();
        webhook.path = format!("/hook?token={secret}");
        state.push(webhook).await;

        // Attach patterns AFTER the capture was stored (simulating pre-existing
        // captures opened by an observer on a protected project).
        state.set_mask_patterns(Some(patterns));
        let loaded = state.get_by_id("req-read-mask").await.expect("stored");
        assert!(!loaded.path.contains(secret));
        assert!(loaded.path.contains("[hidden:DB_KEY]"));
        assert_eq!(loaded.response_headers["x-secret"], "[hidden:DB_KEY]");
        assert_eq!(loaded.response_body, b"body=[hidden:DB_KEY]");

        let all = state.get_all().await;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].response_body, b"body=[hidden:DB_KEY]");

        // Fail-closed redacts everything without returning raw secrets.
        state.set_fail_closed_masking();
        let redacted = state.get_by_id("req-read-mask").await.expect("stored");
        assert_eq!(redacted.path, FAIL_CLOSED_CAPTURE_PLACEHOLDER);
        assert_eq!(
            redacted.response_body,
            FAIL_CLOSED_CAPTURE_PLACEHOLDER.as_bytes()
        );
    }

    #[tokio::test]
    async fn failure_patterns_mask_and_fail_closed_redact_fingerprint_and_error_type() {
        let secret = "failure-fingerprint-secret-6677";
        let patterns = PatternSet::build(&[SecretInput::value("ERR_SECRET", secret)]);
        let state = crate::state::InspectorState::new(3000);
        let mut webhook = sample_webhook(
            HashMap::new(),
            format!(r#"{{"type":"AuthError_{secret}","message":"bad token {secret}"}}"#)
                .into_bytes(),
        );
        webhook.id = "req-fail-pattern".into();
        webhook.path = format!("/webhook?k={secret}");
        webhook.response_status = 500;
        state.push(webhook).await;

        state.set_mask_patterns(Some(patterns));
        let masked_patterns = state.detect_failure_patterns_persisted().await.unwrap();
        assert_eq!(masked_patterns.len(), 1);
        assert!(
            !masked_patterns[0].fingerprint.contains(secret),
            "fingerprint must not leak raw secret: {}",
            masked_patterns[0].fingerprint
        );
        assert!(
            masked_patterns[0]
                .fingerprint
                .contains("[hidden:ERR_SECRET]")
        );
        let extract = masked_patterns[0]
            .error_extract
            .as_ref()
            .expect("error extract");
        assert!(!extract.message.contains(secret));
        assert!(
            extract
                .error_type
                .as_deref()
                .is_some_and(|t| !t.contains(secret) && t.contains("[hidden:ERR_SECRET]"))
        );

        state.set_fail_closed_masking();
        let redacted_patterns = state.detect_failure_patterns_persisted().await.unwrap();
        assert_eq!(redacted_patterns.len(), 1);
        assert!(!redacted_patterns[0].fingerprint.contains(secret));
        assert!(
            redacted_patterns[0]
                .fingerprint
                .contains(FAIL_CLOSED_CAPTURE_PLACEHOLDER)
        );
        let redacted_extract = redacted_patterns[0]
            .error_extract
            .as_ref()
            .expect("error extract");
        assert_eq!(redacted_extract.message, FAIL_CLOSED_CAPTURE_PLACEHOLDER);
        assert_eq!(
            redacted_extract.error_type.as_deref(),
            Some(FAIL_CLOSED_CAPTURE_PLACEHOLDER)
        );
    }
}
