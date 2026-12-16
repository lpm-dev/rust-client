//! Deterministic property-based fuzz targets for the HTTP credential broker's
//! untrusted-input parsers and streaming transforms:
//! - TLS ClientHello parser & GREASE-stripped fingerprinting
//! - Path canonicalization, folding, and smuggling rejection
//! - Prefiltered streaming response scrubber across arbitrary chunk boundaries
//! - Content-Encoding parser & compressed response decoders
//! - WebSocket Phoenix JSON frame substitution

use std::sync::Arc;

use lpm_env_companion::brokered::{
    HttpBinding, HttpPathPolicy, HttpPathRule, HttpPlaceholderKind, HttpUpstreamTrust,
    PlaceholderCharset,
};
use lpm_http_broker::client_hello::{ClientHelloParseResult, parse_client_hello};
use lpm_http_broker::decode::{
    ContentEncoding, DecodeCaps, DecoderBudget, ResponseDecoder, parse_brotli_wbits,
    parse_content_encoding,
};
use lpm_http_broker::matching::{ActiveHttpBinding, canonicalize_and_fold_path};
use lpm_http_broker::scrub::ResponseScrubber;
use lpm_http_broker::ws::{WsFrameAction, rewrite_client_ws_text_frame};
use proptest::prelude::*;
use zeroize::Zeroizing;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn fuzz_client_hello_parser_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_client_hello(&data);
    }

    #[test]
    fn fuzz_path_canonicalizer_never_panics_and_never_admits_forbidden_segments(raw in "(/|[a-zA-Z0-9._;%\\\\-]){1,64}") {
        let candidate = if raw.starts_with('/') { raw } else { format!("/{raw}") };
        if let Ok(parsed) = canonicalize_and_fold_path(&candidate) {
            for seg in &parsed.canonical_segments {
                prop_assert!(!seg.contains('/'));
                prop_assert!(!seg.contains('\\'));
                prop_assert!(!seg.contains('\0'));
                let before_semi = seg.split(';').next().unwrap_or(seg);
                prop_assert_ne!(before_semi, ".");
                prop_assert_ne!(before_semi, "..");
            }
            for seg in &parsed.folded_segments {
                prop_assert!(!seg.is_empty());
                prop_assert!(!seg.contains(';'));
                prop_assert_eq!(seg, &seg.to_ascii_lowercase());
            }
        }
    }

    #[test]
    fn fuzz_streaming_scrubber_never_leaks_secret_across_arbitrary_chunk_splits(
        prefix in proptest::collection::vec(any::<u8>(), 0..48),
        suffix in proptest::collection::vec(any::<u8>(), 0..48),
        split_points in proptest::collection::vec(0usize..160, 1..12),
    ) {
        let secret = b"FuzzSecret_9X8Y7Z6W5V4U";
        let scrubber = Arc::new(ResponseScrubber::new(vec![Zeroizing::new(secret.to_vec())]));
        let mut full = Vec::with_capacity(prefix.len() + secret.len() + suffix.len());
        full.extend_from_slice(&prefix);
        full.extend_from_slice(secret);
        full.extend_from_slice(&suffix);

        let mut cuts = split_points;
        cuts.retain(|&p| p < full.len());
        cuts.sort_unstable();
        cuts.dedup();

        let mut stream = scrubber.stream();
        let mut out = Vec::new();
        let mut prev = 0;
        for cut in cuts {
            stream.push(&full[prev..cut], &mut out);
            prev = cut;
        }
        stream.push(&full[prev..], &mut out);
        stream.finish(&mut out);

        prop_assert!(
            !out.windows(secret.len()).any(|w| w == secret),
            "secret leaked across chunk boundary"
        );
        prop_assert!(stream.any_redacted());
    }

    #[test]
    fn fuzz_decoders_never_panic_on_corrupted_streams(
        data in proptest::collection::vec(any::<u8>(), 0..256),
        first_byte in any::<u8>(),
    ) {
        let _ = parse_brotli_wbits(first_byte);
        let _ = parse_content_encoding([data.as_slice()].into_iter());
        let budget = Arc::new(DecoderBudget::default());
        let caps = DecodeCaps {
            max_decoded_bytes: 64 * 1024,
            max_expansion_ratio: 100,
        };
        for enc in [
            ContentEncoding::Gzip,
            ContentEncoding::Deflate,
            ContentEncoding::Brotli,
            ContentEncoding::Zstd,
        ] {
            if let Ok(mut dec) = ResponseDecoder::new(enc, &budget, caps) {
                let mut out = Vec::new();
                if dec.push(&data, &mut out).is_ok() {
                    let _ = dec.finish(&mut out);
                }
                prop_assert!(out.len() as u64 <= caps.max_decoded_bytes);
            }
        }
    }

    #[test]
    fn fuzz_ws_frame_rewriter_never_panics_and_never_substitutes_arbitrary_frames(
        payload in "[^\r\n]{0,128}",
    ) {
        let standin = "sb_secret_lpm123456789012345678";
        let real = "sb_secret_realvalue987654321098";
        let bindings = vec![ActiveHttpBinding {
            env_key: "SUPABASE_KEY".to_owned(),
            binding: HttpBinding {
                hosts: vec!["proj.supabase.co".to_owned()],
                placements: vec![lpm_env_companion::brokered::HttpPlacement::WebsocketJsonField {
                    path_prefix: "/realtime/v1/".to_owned(),
                    events: vec!["phx_join".to_owned(), "access_token".to_owned()],
                    field_path: vec!["payload".to_owned(), "access_token".to_owned()],
                }],
                path_policy: HttpPathPolicy::DenyList {
                    denied: vec![HttpPathRule {
                        methods: vec![],
                        path_prefix: "/functions/v1".to_owned(),
                        exact: false,
                    }],
                },
                preset_id: Some("supabase".to_owned()),
                placeholder: HttpPlaceholderKind::SameClassRandom {
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 32,
                },
                upstream_trust: HttpUpstreamTrust::BundledRoots {},
                redact_response_fields: vec![],
                is_admin_class: false,
            },
            standin: standin.to_owned(),
            real_secret: Zeroizing::new(real.as_bytes().to_vec()),
        }];

        let res = rewrite_client_ws_text_frame(
            &payload,
            "proj.supabase.co",
            "/realtime/v1/websocket",
            &bindings,
        );
        if !payload.contains(standin) {
            prop_assert!(matches!(res, WsFrameAction::Forward(_)));
        }
    }
}

#[test]
fn client_hello_fragmented_across_two_tls_records_parses_identically() {
    // Minimal TLS ClientHello body split across 2 handshake records (type 0x16).
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x01; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&0u16.to_be_bytes());

    let mut hs = vec![0x01, 0, 0, body.len() as u8];
    hs.extend_from_slice(&body);

    let mut single = vec![0x16, 0x03, 0x01];
    single.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    single.extend_from_slice(&hs);

    let mid = hs.len() / 2;
    let mut split = vec![0x16, 0x03, 0x01];
    split.extend_from_slice(&(mid as u16).to_be_bytes());
    split.extend_from_slice(&hs[..mid]);
    split.extend_from_slice(&[0x16, 0x03, 0x01]);
    split.extend_from_slice(&((hs.len() - mid) as u16).to_be_bytes());
    split.extend_from_slice(&hs[mid..]);

    let ClientHelloParseResult::Parsed(p1) = parse_client_hello(&single) else {
        panic!("expected parsed single-record ClientHello");
    };
    let ClientHelloParseResult::Parsed(p2) = parse_client_hello(&split) else {
        panic!("expected parsed fragmented ClientHello");
    };
    assert_eq!(p1.fingerprint, p2.fingerprint);
}
