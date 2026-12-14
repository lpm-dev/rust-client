//! Secret masking for HTTP and WebSocket captures entering the local inspector.
//!
//! When masking patterns are active, compressed HTTP bodies (`gzip`, `x-gzip`,
//! `deflate`, `br`, `zstd`, including stacked encodings) are decompressed under
//! a strict byte cap before masking. If a compressed body cannot be
//! decompressed within the cap (corrupt, truncated, unsupported encoding, or
//! decompression bomb), it fails closed to a redacted placeholder so secrets
//! inside compressed payloads never reach SQLite, the ring buffer, SSE, or
//! exports.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;

use lpm_common::secret_mask::{
    PatternSet, has_active_patterns, mask_bytes_with_active, mask_str_with_active,
};
use lpm_tunnel::webhook::CapturedWebhook;
use lpm_tunnel::ws_capture::WsEvent;

/// Maximum decompressed size inspected per HTTP capture body (4 MiB).
pub const MAX_DECOMPRESSED_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum stacked `Content-Encoding` layers decoded per body.
pub const MAX_CONTENT_ENCODING_LAYERS: usize = 3;

/// Fail-closed replacement stored when a compressed capture body cannot be
/// safely decompressed within [`MAX_DECOMPRESSED_CAPTURE_BYTES`].
pub const UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER: &[u8] =
    b"[hidden: compressed body could not be inspected]";

fn patterns_active(extra: Option<&Arc<PatternSet>>) -> bool {
    extra.is_some_and(|p| !p.is_empty()) || has_active_patterns()
}

/// Returns a masked copy of `webhook` if any patterns are active and any field
/// changed, or `None` when no masking was needed.
pub fn mask_captured_webhook(
    webhook: &CapturedWebhook,
    extra: Option<&Arc<PatternSet>>,
) -> Option<CapturedWebhook> {
    if !patterns_active(extra) {
        return None;
    }

    let mut changed = false;

    let path = match mask_str_with_active(extra, &webhook.path) {
        Cow::Borrowed(_) => webhook.path.clone(),
        Cow::Owned(masked) => {
            changed = true;
            masked
        }
    };

    let summary = match mask_str_with_active(extra, &webhook.summary) {
        Cow::Borrowed(_) => webhook.summary.clone(),
        Cow::Owned(masked) => {
            changed = true;
            masked
        }
    };

    let signature_diagnostic = match &webhook.signature_diagnostic {
        Some(diag) => match mask_str_with_active(extra, diag) {
            Cow::Borrowed(_) => Some(diag.clone()),
            Cow::Owned(masked) => {
                changed = true;
                Some(masked)
            }
        },
        None => None,
    };

    let (mut request_headers, req_headers_changed) = mask_headers(&webhook.request_headers, extra);
    changed |= req_headers_changed;
    let (mut response_headers, resp_headers_changed) =
        mask_headers(&webhook.response_headers, extra);
    changed |= resp_headers_changed;

    let (request_body, req_body_changed) = mask_http_body(
        &webhook.request_body,
        &webhook.request_headers,
        &mut request_headers,
        false,
        extra,
    );
    changed |= req_body_changed;

    let (response_body, resp_body_changed) = mask_http_body(
        &webhook.response_body,
        &webhook.response_headers,
        &mut response_headers,
        webhook.response_body_incomplete,
        extra,
    );
    changed |= resp_body_changed;

    if !changed {
        return None;
    }

    Some(CapturedWebhook {
        id: webhook.id.clone(),
        timestamp: webhook.timestamp.clone(),
        method: webhook.method.clone(),
        path,
        request_headers,
        request_body,
        response_status: webhook.response_status,
        response_headers,
        response_body,
        duration_ms: webhook.duration_ms,
        provider: webhook.provider,
        summary,
        signature_diagnostic,
        auto_acked: webhook.auto_acked,
        response_body_incomplete: webhook.response_body_incomplete,
    })
}

/// Masks a WebSocket capture event when patterns are active.
pub fn mask_ws_event(event: WsEvent, extra: Option<&Arc<PatternSet>>) -> WsEvent {
    if !patterns_active(extra) {
        return event;
    }
    match event {
        WsEvent::Connected {
            connection_id,
            url,
            headers,
            timestamp,
        } => {
            let url = mask_str_with_active(extra, &url).into_owned();
            let (headers, _) = mask_headers(&headers, extra);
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
                    Ok(raw) => match mask_bytes_with_active(extra, &raw) {
                        Cow::Borrowed(_) => data,
                        Cow::Owned(masked_raw) => base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            &masked_raw,
                        ),
                    },
                    Err(_) => mask_str_with_active(extra, &data).into_owned(),
                }
            } else {
                mask_str_with_active(extra, &data).into_owned()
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
            reason: reason.map(|r| mask_str_with_active(extra, &r).into_owned()),
            timestamp,
        },
    }
}

fn mask_headers(
    headers: &HashMap<String, String>,
    extra: Option<&Arc<PatternSet>>,
) -> (HashMap<String, String>, bool) {
    let mut out = HashMap::with_capacity(headers.len());
    let mut changed = false;
    for (name, value) in headers {
        let masked_name = match mask_str_with_active(extra, name) {
            Cow::Borrowed(_) => name.clone(),
            Cow::Owned(m) => {
                changed = true;
                m
            }
        };
        let masked_value = match mask_str_with_active(extra, value) {
            Cow::Borrowed(_) => value.clone(),
            Cow::Owned(m) => {
                changed = true;
                m
            }
        };
        out.insert(masked_name, masked_value);
    }
    (out, changed)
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

fn mask_http_body(
    body: &[u8],
    original_headers: &HashMap<String, String>,
    out_headers: &mut HashMap<String, String>,
    incomplete: bool,
    extra: Option<&Arc<PatternSet>>,
) -> (Vec<u8>, bool) {
    if body.is_empty() {
        return (Vec::new(), false);
    }

    let encodings = header_value_ignore_case(original_headers, "content-encoding")
        .map(parse_content_encodings)
        .unwrap_or_default();

    if encodings.is_empty() {
        return match mask_bytes_with_active(extra, body) {
            Cow::Borrowed(_) => (body.to_vec(), false),
            Cow::Owned(masked) => {
                update_content_length_if_present(out_headers, masked.len());
                (masked, true)
            }
        };
    }

    if incomplete {
        remove_header_ignore_case(out_headers, "content-encoding");
        update_content_length_if_present(
            out_headers,
            UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER.len(),
        );
        return (UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER.to_vec(), true);
    }

    match decompress_bounded(body, &encodings, MAX_DECOMPRESSED_CAPTURE_BYTES) {
        Ok(decompressed) => {
            let masked_plain = mask_bytes_with_active(extra, &decompressed);
            let plain_changed = matches!(masked_plain, Cow::Owned(_));
            let raw_changed = matches!(mask_bytes_with_active(extra, body), Cow::Owned(_));
            if plain_changed || raw_changed {
                let bytes = masked_plain.into_owned();
                remove_header_ignore_case(out_headers, "content-encoding");
                update_content_length_if_present(out_headers, bytes.len());
                (bytes, true)
            } else {
                (body.to_vec(), false)
            }
        }
        Err(_) => {
            remove_header_ignore_case(out_headers, "content-encoding");
            update_content_length_if_present(
                out_headers,
                UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER.len(),
            );
            (UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER.to_vec(), true)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecompressError {
    TooManyLayers,
    UnsupportedEncoding,
    LimitExceeded,
    InvalidStream,
}

fn read_bounded(mut reader: impl Read, cap: usize) -> Result<Vec<u8>, DecompressError> {
    let mut out = Vec::new();
    let mut limited = reader.by_ref().take((cap as u64).saturating_add(1));
    limited
        .read_to_end(&mut out)
        .map_err(|_| DecompressError::InvalidStream)?;
    if out.len() > cap {
        return Err(DecompressError::LimitExceeded);
    }
    Ok(out)
}

fn decompress_layer(data: &[u8], encoding: &str, cap: usize) -> Result<Vec<u8>, DecompressError> {
    match encoding {
        "gzip" | "x-gzip" => read_bounded(flate2::read::GzDecoder::new(data), cap),
        "deflate" => match read_bounded(flate2::read::ZlibDecoder::new(data), cap) {
            Ok(bytes) => Ok(bytes),
            Err(DecompressError::LimitExceeded) => Err(DecompressError::LimitExceeded),
            Err(_) => read_bounded(flate2::read::DeflateDecoder::new(data), cap),
        },
        "br" => read_bounded(brotli::Decompressor::new(data, 4096), cap),
        "zstd" => {
            let decoder = zstd::stream::read::Decoder::new(data)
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

    fn gzip_bytes(input: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(input).unwrap();
        enc.finish().unwrap()
    }

    fn zlib_bytes(input: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(input).unwrap();
        enc.finish().unwrap()
    }

    fn brotli_bytes(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
            enc.write_all(input).unwrap();
        }
        out
    }

    fn zstd_bytes(input: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(input, 1).unwrap()
    }

    #[test]
    fn compressed_bodies_are_decompressed_and_masked_across_all_http_encodings() {
        let secret = "inspector-secret-value-987654";
        let patterns = PatternSet::build(&[SecretInput::value("API_SECRET", secret)]);
        let plain = format!(r#"{{"token":"{secret}"}}"#);

        for (encoding, encoded) in [
            ("gzip", gzip_bytes(plain.as_bytes())),
            ("deflate", zlib_bytes(plain.as_bytes())),
            ("br", brotli_bytes(plain.as_bytes())),
            ("zstd", zstd_bytes(plain.as_bytes())),
        ] {
            let mut headers = HashMap::new();
            headers.insert("Content-Encoding".into(), encoding.into());
            headers.insert("Content-Length".into(), encoded.len().to_string());
            let wh = sample_webhook(headers, encoded);

            let masked = mask_captured_webhook(&wh, Some(&patterns))
                .expect("compressed secret must be masked");
            let body_text = String::from_utf8(masked.response_body.clone()).unwrap();
            assert_eq!(
                body_text, r#"{"token":"[hidden:API_SECRET]"}"#,
                "{encoding}"
            );
            assert!(
                !masked
                    .response_headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-encoding")),
                "content-encoding must be stripped after replacing with masked plaintext ({encoding})"
            );
            assert_eq!(
                masked
                    .response_headers
                    .get("Content-Length")
                    .map(String::as_str),
                Some(body_text.len().to_string().as_str())
            );
        }
    }

    #[test]
    fn decompression_cap_and_corrupt_streams_fail_closed() {
        let secret = "cap-secret-123456";
        let patterns = PatternSet::build(&[SecretInput::value("API_SECRET", secret)]);

        // Oversized gzip bomb (> 4 MiB decompressed)
        let mut bomb = vec![b'A'; MAX_DECOMPRESSED_CAPTURE_BYTES + 1024];
        bomb.extend_from_slice(secret.as_bytes());
        let gz_bomb = gzip_bytes(&bomb);
        let mut headers = HashMap::new();
        headers.insert("content-encoding".into(), "gzip".into());
        let wh = sample_webhook(headers, gz_bomb);
        let masked = mask_captured_webhook(&wh, Some(&patterns)).expect("bomb must fail closed");
        assert_eq!(
            masked.response_body,
            UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER
        );

        // Corrupt gzip bytes fail closed
        let mut headers = HashMap::new();
        headers.insert("content-encoding".into(), "gzip".into());
        let corrupt = sample_webhook(headers, b"not-valid-gzip".to_vec());
        let masked = mask_captured_webhook(&corrupt, Some(&patterns))
            .expect("corrupt gzip must fail closed");
        assert_eq!(
            masked.response_body,
            UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER
        );

        // Unknown encoding fails closed
        let mut headers = HashMap::new();
        headers.insert("content-encoding".into(), "lz4".into());
        let unknown = sample_webhook(headers, b"opaque-lz4-payload".to_vec());
        let masked = mask_captured_webhook(&unknown, Some(&patterns))
            .expect("unknown encoding must fail closed");
        assert_eq!(
            masked.response_body,
            UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER
        );

        // Incomplete compressed stream fails closed
        let mut headers = HashMap::new();
        headers.insert("content-encoding".into(), "gzip".into());
        let mut incomplete = sample_webhook(headers, gzip_bytes(secret.as_bytes()));
        incomplete.response_body_incomplete = true;
        let masked = mask_captured_webhook(&incomplete, Some(&patterns))
            .expect("incomplete compressed response must fail closed");
        assert_eq!(
            masked.response_body,
            UNINSPECTABLE_COMPRESSED_BODY_PLACEHOLDER
        );

        // Stacked Content-Encoding: gzip, br decodes right-to-left and masks
        let stacked = brotli_bytes(&gzip_bytes(format!("secret={secret}").as_bytes()));
        let mut headers = HashMap::new();
        headers.insert("content-encoding".into(), "gzip, br".into());
        let stacked_wh = sample_webhook(headers, stacked);
        let masked = mask_captured_webhook(&stacked_wh, Some(&patterns))
            .expect("stacked encoding secret must be masked");
        assert_eq!(masked.response_body, b"secret=[hidden:API_SECRET]");
    }

    #[test]
    fn masks_webhook_path_headers_summary_diagnostic_and_ws_events() {
        let secret = "ws-and-header-secret-776655";
        let patterns = PatternSet::build(&[SecretInput::value("WEBHOOK_SECRET", secret)]);
        let mut wh = sample_webhook(HashMap::new(), format!("body={secret}").into_bytes());
        wh.path = format!("/hook?key={secret}");
        wh.summary = format!("event {secret}");
        wh.signature_diagnostic = Some(format!("bad sig {secret}"));
        wh.request_headers
            .insert("X-Token".into(), format!("Bearer {secret}"));

        let masked = mask_captured_webhook(&wh, Some(&patterns)).expect("should mask");
        assert_eq!(masked.path, "/hook?key=[hidden:WEBHOOK_SECRET]");
        assert_eq!(masked.summary, "event [hidden:WEBHOOK_SECRET]");
        assert_eq!(
            masked.signature_diagnostic.as_deref(),
            Some("bad sig [hidden:WEBHOOK_SECRET]")
        );
        assert_eq!(
            masked.request_headers.get("X-Token").map(String::as_str),
            Some("Bearer [hidden:WEBHOOK_SECRET]")
        );
        assert_eq!(masked.response_body, b"body=[hidden:WEBHOOK_SECRET]");

        let ws_text = WsEvent::captured_frame(
            "conn-1".into(),
            lpm_tunnel::ws_capture::FrameDirection::Outbound,
            format!("msg:{secret}").as_bytes(),
            false,
            "2026-12-14T00:00:00Z".into(),
        );
        let WsEvent::Frame { data, .. } = mask_ws_event(ws_text, Some(&patterns)) else {
            panic!("expected frame");
        };
        assert_eq!(data, "msg:[hidden:WEBHOOK_SECRET]");

        let ws_bin = WsEvent::captured_frame(
            "conn-1".into(),
            lpm_tunnel::ws_capture::FrameDirection::Outbound,
            format!("bin:{secret}").as_bytes(),
            true,
            "2026-12-14T00:00:00Z".into(),
        );
        let WsEvent::Frame { data, .. } = mask_ws_event(ws_bin, Some(&patterns)) else {
            panic!("expected binary frame");
        };
        let decoded =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &data).unwrap();
        assert_eq!(decoded, b"bin:[hidden:WEBHOOK_SECRET]");
    }
}
