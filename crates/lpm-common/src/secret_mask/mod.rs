//! Streaming secret masking engine and hidden display forms.
//!
//! Masks raw values, common encodings (URL, RFC 3986, form, JSON including Go
//! HTML-safe and PHP variants, and 3-alignment base64 / base64url), multi-line
//! PEM bodies, private JSON service-account leaves, URL credentials, and
//! truncated prefixes across arbitrary read boundaries and terminal escape
//! sequences.
//!
//! Documented stream-masking limits:
//! - Full-screen terminal programs that repaint wrapped values with cursor
//!   addressing cannot be reconstructed at the byte-stream layer.
//! - The raw-C1 escape reading models UTF-8-capable terminals that also accept
//!   unpaired raw 8-bit C1 controls outside valid UTF-8 sequences; pure legacy
//!   8-bit ISO-8859-1 terminals are not modelled separately.
//! - Invisible non-escape bytes (such as NUL or SO/SI) splitting a value are
//!   not stripped, and 76-column line-wrapped base64 encodings are not joined.
//! - Single-line secrets longer than 512 bytes are matched via 256-byte
//!   segments and per-segment prefix triggers (with segmented URL and base64
//!   variants up to 4 KiB).
//! - Webhook URLs are masked as full URLs (and by extracted userinfo/query
//!   credentials), not by standalone path segments.
//! - At end of stream, an unresolved partial match of 4 or more visible text
//!   bytes (beyond bare public URL scheme prefixes) is emitted as `[hidden]`.
//! - Base64 left-widening across alignment 1 or 2 is best-effort when a read
//!   boundary falls immediately before the base64 core (at most 1 mixed base64
//!   character may precede the mask).

mod display;
mod escape;
mod mask;
mod variants;

pub use display::{
    GENERIC_HIDDEN_MASK, SESSION_TOKEN_MASK, format_brokered_context, format_generic_mask,
    format_hidden_display, is_setting_shaped, is_setting_shaped_bytes, known_key_prefix,
};
pub use mask::{Masker, PatternBuildStats, PatternSet, Release, mask_bytes, mask_str};
pub use variants::{
    MAX_PATTERN_BYTES, MIN_PATTERN_BYTES, SEGMENT_BYTES, SecretInput, SecretKind,
    WORD_BOUNDARY_MAX_CHARS,
};

/// Renders visible text under a given terminal escape reading (ESC-only,
/// UTF-8 C1, or raw 8-bit C1) for fuzz targets and verification harnesses.
#[doc(hidden)]
pub fn render_reading_text(input: &[u8], utf8_c1: bool, raw_c1: bool) -> Vec<u8> {
    let mut view = escape::EscapeView::default();
    view.build(input, escape::EscapeState::reading(utf8_c1, raw_c1));
    std::mem::take(&mut view.text)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::*;
    use crate::secret_mask::escape::{EscapeState, EscapeView};

    fn synthetic_stripe_key() -> String {
        format!("{}4ogYBGjcvDNOsMInmFJAueUR", concat!("sk_", "live_"))
    }

    fn synthetic_github_token() -> String {
        format!(
            "{}5ObQknju5saic2DrwDyoxikrh4TLRitjrLDr",
            concat!("gh", "p_")
        )
    }

    fn synthetic_anthropic_key() -> String {
        format!("{}abcdefgh12345678", concat!("sk-", "ant-", "api03-"))
    }

    fn stream_with_chunks(ps: &Arc<PatternSet>, input: &[u8], sizes: &[usize]) -> Vec<u8> {
        let mut masker = Masker::new(Arc::clone(ps));
        let mut out = Vec::with_capacity(input.len());
        let mut pos = 0;
        let mut idx = 0;
        while pos < input.len() {
            let step = sizes[idx % sizes.len()].max(1);
            let end = (pos + step).min(input.len());
            masker.feed(&input[pos..end], &mut out);
            pos = end;
            idx += 1;
        }
        masker.finish(&mut out);
        out
    }

    fn text_in_reading(raw: &[u8], utf8_c1: bool, raw_c1: bool) -> Vec<u8> {
        let mut view = EscapeView::default();
        view.build(raw, EscapeState::reading(utf8_c1, raw_c1));
        std::mem::take(&mut view.text)
    }

    #[test]
    fn display_forms_cover_database_urls_generic_urls_known_keys_and_fallback() {
        assert_eq!(
            format_hidden_display(
                "DATABASE_URL",
                "postgresql://postgres:s3cr3tP4ss@db.abc.supabase.co:5432/postgres?sslmode=require&options=endpoint%3Dfoo&pgbouncer=true"
            ),
            "postgresql://postgres:[hidden]@db.abc.supabase.co:5432/postgres?sslmode=require&pgbouncer=true&…"
        );
        assert_eq!(
            format_hidden_display(
                "DATABASE_URL",
                "postgresql://postgres:s3cr3tP4ss@db.abc.supabase.co:5432/postgres?custom=secret"
            ),
            "postgresql://postgres:[hidden]@db.abc.supabase.co:5432/postgres?…"
        );
        assert_eq!(
            format_hidden_display(
                "REDIS_URL",
                "rediss://:my-redis-secret@cache.example.com:6379/0"
            ),
            "rediss://:[hidden]@cache.example.com:6379/0"
        );
        assert_eq!(
            format_hidden_display(
                "REDIS_URL",
                &format!(
                    "redis://{}:pw@cache.example.com:6379/0",
                    synthetic_stripe_key()
                )
            ),
            "redis://[hidden]:[hidden]@cache.example.com:6379/0"
        );
        assert_eq!(
            format_hidden_display(
                "REDIS_URL",
                "redis://secret-token-as-user@cache.example.com:6379"
            ),
            "redis://cache.example.com:6379/[hidden]"
        );
        assert_eq!(
            format_hidden_display(
                "SLACK_WEBHOOK",
                "https://hooks.slack.com/services/T000/B000/secret12345"
            ),
            "https://hooks.slack.com/[hidden]"
        );
        assert_eq!(
            format_hidden_display("STRIPE_SECRET_KEY", &synthetic_stripe_key()),
            "sk_live_…[hidden]"
        );
        assert_eq!(
            format_hidden_display("GITHUB_TOKEN", &synthetic_github_token()),
            "ghp_…[hidden]"
        );
        assert_eq!(
            format_hidden_display("ANTHROPIC_API_KEY", &synthetic_anthropic_key()),
            "sk-ant-api03-…[hidden]"
        );
        assert_eq!(
            format_hidden_display("SESSION_SECRET", "random-opaque-secret-value"),
            "[hidden:SESSION_SECRET]"
        );
        assert_eq!(
            format_hidden_display("BAD_URL", "postgresql://user:p@ss#word@host/db"),
            "[hidden:BAD_URL]"
        );
        assert_eq!(
            format_brokered_context("Supabase transaction pooler · role postgres"),
            "(hidden by LPM Vault · Supabase transaction pooler · role postgres)"
        );
    }

    #[test]
    fn setting_shaped_values_stay_unmasked_unless_forced() {
        for setting in [
            "true",
            "FALSE",
            "null",
            "yes",
            "no",
            "on",
            "off",
            "6",
            "3000",
            "100000",
            "development",
            "PRODUCTION",
            "staging",
            "test",
            "preview",
            "info",
            "debug",
            "warn",
            "error",
            "localhost",
            "127.0.0.1",
            "0.0.0.0",
            "::1",
        ] {
            assert!(
                is_setting_shaped(setting),
                "expected setting-shaped: {setting}"
            );
        }
        for secret in ["1234567", "postgres", "sk_live_1234", "my-secret"] {
            assert!(
                !is_setting_shaped(secret),
                "expected not setting-shaped: {secret}"
            );
        }

        let unforced = PatternSet::build(&[
            SecretInput::value("PORT", "3000"),
            SecretInput::value("NODE_ENV", "development"),
        ]);
        assert!(unforced.is_empty());
        assert_eq!(
            mask_str(&unforced, "NODE_ENV=development PORT=3000"),
            "NODE_ENV=development PORT=3000"
        );

        let forced = PatternSet::build(&[SecretInput::forced_value("PIN_CODE", "3000")]);
        assert!(!forced.is_empty());
        assert_eq!(
            mask_str(&forced, "pin is 3000 here"),
            "pin is [hidden:PIN_CODE] here"
        );
    }

    #[test]
    fn eight_character_secrets_respect_word_boundaries() {
        let ps = PatternSet::build(&[SecretInput::value("DB_USER", "postgres")]);
        let masked = mask_str(&ps, "url=postgresql://localhost/app user=postgres end");
        assert_eq!(
            masked,
            "url=postgresql://localhost/app user=[hidden:DB_USER] end"
        );
        // Chunked 1 byte at a time gives the same result.
        let input = b"url=postgresql://localhost/app user=postgres";
        assert_eq!(stream_with_chunks(&ps, input, &[1]), mask_bytes(&ps, input));
    }

    #[test]
    fn masks_exact_url_json_base64_and_session_token_variants() {
        let secret = "my/secret+val ue=12345";
        let session = "lpms_9a8b7c6d5e4f3a2b1c0d";
        let ps = PatternSet::build(&[
            SecretInput::value("API_SECRET", secret),
            SecretInput::session_token(session),
        ]);

        let b64_a0 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, secret);
        let b64_a1 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("x{secret}y"),
        );
        let b64_a2 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("xy{secret}z"),
        );
        let b64url = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            format!("x{secret}y"),
        );

        let line = format!(
            "raw={secret} url=my%2Fsecret%2Bval%20ue%3D12345 form=my%2Fsecret%2Bval+ue%3D12345 \
             json=my\\/secret+val ue=12345 a0={b64_a0} a1={b64_a1} a2={b64_a2} u={b64url} \
             tok={session}"
        );
        let masked = mask_str(&ps, &line);
        assert!(!masked.contains(secret), "{masked}");
        assert!(!masked.contains("my%2Fsecret"), "{masked}");
        assert!(!masked.contains(session), "{masked}");
        assert!(masked.contains("[hidden:API_SECRET]"), "{masked}");
        assert!(masked.contains("[lpm-session]"), "{masked}");
        // 1-byte chunking never leaks any core bytes; alignment-0 and all
        // non-base64 variants match one-shot output byte for byte.
        let chunked_all =
            String::from_utf8(stream_with_chunks(&ps, line.as_bytes(), &[1])).unwrap();
        assert!(!chunked_all.contains(secret), "{chunked_all}");
        assert!(!chunked_all.contains(&b64_a0[4..16]), "{chunked_all}");
        assert!(!chunked_all.contains(&b64_a1[4..16]), "{chunked_all}");
        assert!(!chunked_all.contains(&b64_a2[4..16]), "{chunked_all}");
        assert!(!chunked_all.contains(&b64url[4..16]), "{chunked_all}");
        let exact_line = format!(
            "raw={secret} url=my%2Fsecret%2Bval%20ue%3D12345 form=my%2Fsecret%2Bval+ue%3D12345 \
             json=my\\/secret+val ue=12345 a0={b64_a0} tok={session}"
        );
        assert_eq!(
            stream_with_chunks(&ps, exact_line.as_bytes(), &[1]),
            mask_bytes(&ps, exact_line.as_bytes())
        );
    }

    #[test]
    fn masks_service_account_private_leaves_without_masking_metadata() {
        let pem_lines: Vec<String> = (0..10)
            .map(|i| {
                format!("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC{i:02}LineSecretBody")
            })
            .collect();
        let pem_escaped = format!(
            "-----BEGIN PRIVATE KEY-----\\n{}\\n-----END PRIVATE KEY-----\\n",
            pem_lines.join("\\n")
        );
        let sa = format!(
            "{{\n  \"type\": \"service_account\",\n  \"project_id\": \"acme-prod-12345\",\n  \"private_key_id\": \"keyid9f8e7d6c5b4a3210\",\n  \"private_key\": \"{pem_escaped}\",\n  \"client_email\": \"bot@acme-prod-12345.iam.gserviceaccount.com\"\n}}"
        );
        let ps = PatternSet::build(&[SecretInput::value("GCP_SA", sa.as_bytes())]);

        let log = format!(
            "type=service_account project_id=acme-prod-12345 \
             client_email=bot@acme-prod-12345.iam.gserviceaccount.com \
             key_id=keyid9f8e7d6c5b4a3210\n\
             -----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            pem_lines.join("\n")
        );
        let output = mask_str(&ps, &log);
        assert!(output.contains("type=service_account"), "{output}");
        assert!(output.contains("project_id=acme-prod-12345"), "{output}");
        assert!(
            output.contains("client_email=bot@acme-prod-12345.iam.gserviceaccount.com"),
            "{output}"
        );
        assert!(!output.contains("keyid9f8e7d6c5b4a3210"), "{output}");
        for line in &pem_lines {
            assert!(!output.contains(line), "leaked PEM line {line}: {output}");
        }
        assert!(output.contains("-----BEGIN PRIVATE KEY-----"), "{output}");
        assert!(output.contains("-----END PRIVATE KEY-----"), "{output}");
        assert_eq!(
            stream_with_chunks(&ps, log.as_bytes(), &[1]),
            output.as_bytes()
        );
    }

    #[test]
    fn masks_truncated_values_and_long_single_line_tokens() {
        let gh = synthetic_github_token();
        let long_tok: String = (0..1500)
            .map(|i| b"abcdefghijklmnopqrstuvwxyz0123456789"[(i * 7 + 3) % 36] as char)
            .collect();
        let ps = PatternSet::build(&[
            SecretInput::value("GITHUB_TOKEN", gh.as_bytes()),
            SecretInput::value("LONG_TOKEN", long_tok.as_bytes()),
        ]);

        let vitest_line = format!(
            "AssertionError: expected 'token={}…' to be 'nope'",
            &gh[..31]
        );
        let masked_vitest = mask_str(&ps, &vitest_line);
        assert_eq!(
            masked_vitest,
            "AssertionError: expected 'token=[hidden:GITHUB_TOKEN]…' to be 'nope'"
        );
        assert_eq!(
            stream_with_chunks(&ps, vitest_line.as_bytes(), &[1]),
            masked_vitest.as_bytes()
        );

        let truncated_long = format!("trunc={}...", &long_tok[..300]);
        let masked_long = mask_str(&ps, &truncated_long);
        assert_eq!(masked_long, "trunc=[hidden:LONG_TOKEN]...");
        assert_eq!(
            stream_with_chunks(&ps, truncated_long.as_bytes(), &[1]),
            masked_long.as_bytes()
        );
    }

    #[test]
    fn masks_secrets_split_by_esc_utf8_c1_and_raw_c1_preserving_sgr() {
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[SecretInput::value("STRIPE_SECRET_KEY", key.as_bytes())]);

        let sgr_split = format!("val={}\x1b[31m{}\x1b[39m ok", &key[..3], &key[3..]);
        let out_sgr = mask_bytes(&ps, sgr_split.as_bytes());
        assert_eq!(
            out_sgr,
            b"val=[hidden:STRIPE_SECRET_KEY]\x1b[31m\x1b[39m ok"
        );
        assert_eq!(stream_with_chunks(&ps, sgr_split.as_bytes(), &[1]), out_sgr);

        let osc8 = format!("\x1b]8;;https://example.test/?k={key}\x1b\\{key}\x1b]8;;\x1b\\");
        let out_osc8 = mask_bytes(&ps, osc8.as_bytes());
        assert_eq!(
            out_osc8,
            b"\x1b]8;;https://example.test/?k=[hidden:STRIPE_SECRET_KEY]\x1b\\[hidden:STRIPE_SECRET_KEY]\x1b]8;;\x1b\\"
        );
        assert_eq!(stream_with_chunks(&ps, osc8.as_bytes(), &[1]), out_osc8);

        // UTF-8 C1 OSC split across chunks right after 0xC2.
        let mut utf8_c1_osc = Vec::new();
        utf8_c1_osc.extend_from_slice(&key.as_bytes()[..6]);
        utf8_c1_osc.extend_from_slice(b"\xc2\x9d0;title\xc2\x9c");
        utf8_c1_osc.extend_from_slice(&key.as_bytes()[6..]);
        let out_utf8_c1 = stream_with_chunks(&ps, &utf8_c1_osc, &[7, 1, 100]);
        assert!(!out_utf8_c1.windows(8).any(|w| w == b"4ogYBGjc"));
        assert_eq!(out_utf8_c1, mask_bytes(&ps, &utf8_c1_osc));

        // Raw 8-bit C1 CSI split.
        let mut raw_c1 = Vec::new();
        raw_c1.extend_from_slice(&key.as_bytes()[..8]);
        raw_c1.extend_from_slice(b"\x9b31m");
        raw_c1.extend_from_slice(&key.as_bytes()[8..]);
        let out_raw_c1 = stream_with_chunks(&ps, &raw_c1, &[1]);
        assert!(!out_raw_c1.windows(8).any(|w| w == b"4ogYBGjc"));
        assert_eq!(out_raw_c1, mask_bytes(&ps, &raw_c1));
    }

    #[test]
    fn trickle_release_counts_whole_partial_and_avoids_duplicate_hidden() {
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[SecretInput::value("STRIPE_SECRET_KEY", key.as_bytes())]);
        let mut masker = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();

        // Trickle 1 byte at a time, firing an idle release after every byte.
        let stream = format!("key={key}");
        for &byte in stream.as_bytes() {
            masker.feed(&[byte], &mut out);
            if masker.pending() > 0 {
                let how = if masker.partial_len() < MIN_PATTERN_BYTES {
                    Release::Raw
                } else {
                    Release::Masked
                };
                masker.release(how, &mut out);
            }
        }
        masker.finish(&mut out);

        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("key=sk_"), "{text}");
        assert!(!text.contains("sk_l"), "leaked 4th byte: {text}");
        assert!(!text.contains("4ogYBGjc"), "leaked body: {text}");
        assert!(
            !text.contains("[hidden][hidden]"),
            "emitted duplicate generic mask: {text}"
        );
    }

    #[test]
    fn finish_masks_eof_partial_when_total_partial_reaches_four_bytes() {
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[SecretInput::value("STRIPE_SECRET_KEY", key.as_bytes())]);
        let mut masker = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();

        masker.feed(b"k=sk_", &mut out);
        assert_eq!(masker.partial_len(), 3);
        masker.release(Release::Raw, &mut out);
        assert_eq!(out, b"k=sk_");

        // One more byte makes total partial_len == 4 while pending == 1.
        masker.feed(b"l", &mut out);
        assert_eq!(masker.pending(), 1);
        assert_eq!(masker.partial_len(), 4);
        masker.finish(&mut out);

        assert_eq!(out, b"k=sk_[hidden]");
    }

    #[test]
    fn min_hold_releases_short_keystrokes_immediately_while_masking_completion() {
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[SecretInput::value("STRIPE_SECRET_KEY", key.as_bytes())]);
        let mut masker = Masker::new(Arc::clone(&ps));
        masker.set_min_hold(MIN_PATTERN_BYTES);
        let mut out = Vec::new();

        masker.feed(b"s", &mut out);
        assert_eq!(out, b"s");
        masker.feed(b"k", &mut out);
        assert_eq!(out, b"sk");
        masker.feed(b"_", &mut out);
        assert_eq!(out, b"sk_");
        masker.feed(b"l", &mut out);
        assert_eq!(out, b"sk_");
        let tail = format!("{}!", &key[4..]);
        masker.feed(tail.as_bytes(), &mut out);
        masker.finish(&mut out);

        assert_eq!(out, b"sk_[hidden:STRIPE_SECRET_KEY]!");
    }

    #[test]
    fn contains_secret_matches_taint_rules() {
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[
            SecretInput::value("DB_USER", "postgres"),
            SecretInput::value("API_KEY", key.as_bytes()),
            SecretInput::value("PORT", "3000"),
        ]);
        assert!(!ps.contains_secret(b"http://localhost:3000"));
        assert!(!ps.contains_secret(b"postgresql://localhost/app"));
        assert!(ps.contains_secret(b"user=postgres"));
        assert!(ps.contains_secret(format!("prefix {key} suffix").as_bytes()));
    }

    #[test]
    fn debug_impls_never_print_secret_values() {
        let secret = format!("{}NEVER_SHOW_IN_DEBUG_9999", concat!("sk_", "live_"));
        let input = SecretInput::value("STRIPE", secret.as_bytes());
        let ps = PatternSet::build(std::slice::from_ref(&input));
        let masker = Masker::new(Arc::clone(&ps));
        assert!(!format!("{input:?}").contains(&secret));
        assert!(!format!("{ps:?}").contains(&secret));
        assert!(!format!("{masker:?}").contains(&secret));
    }

    #[test]
    fn reemitted_escapes_never_leak_secret_text_in_any_reading() {
        let secret = "Zq7XkP2mVb9LwR4tYc6NhJ3d";
        let ps = PatternSet::build(&[SecretInput::value("K", secret)]);

        // UTF-8 C1 ST inside an ESC-started OSC must not be re-emitted with secret text.
        let mut utf8_case = Vec::new();
        utf8_case.extend_from_slice(&secret.as_bytes()[..1]);
        utf8_case.extend_from_slice(b"\x1b]0;\xc2\x9c");
        utf8_case.extend_from_slice(&secret.as_bytes()[1..23]);
        utf8_case.extend_from_slice(b"\x1b\\");
        utf8_case.extend_from_slice(&secret.as_bytes()[23..]);
        let out = mask_bytes(&ps, &utf8_case);
        assert!(!out.windows(8).any(|w| w == b"q7XkP2mV"), "{out:?}");
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&out, u, r);
            assert!(
                !rendered.windows(8).any(|w| w == b"q7XkP2mV"),
                "leaked in reading ({u}, {r}): {rendered:?}"
            );
        }

        // Raw 0x9c ST ending an ESC-started OSC must activate raw C1 reading.
        let mut raw_st_case = Vec::new();
        raw_st_case.extend_from_slice(&secret.as_bytes()[..2]);
        raw_st_case.extend_from_slice(b"\x1b]0;\x9c");
        raw_st_case.extend_from_slice(&secret.as_bytes()[2..]);
        raw_st_case.extend_from_slice(b"\x1b\\ tail\n");
        let out_raw_st = mask_bytes(&ps, &raw_st_case);
        let raw_rendered = text_in_reading(&out_raw_st, true, true);
        assert!(
            !raw_rendered.windows(8).any(|w| w == b"7XkP2mVb"),
            "raw 0x9c bypass leaked: {raw_rendered:?}"
        );
    }

    #[test]
    fn unterminated_string_control_caps_hold_back_and_preserves_logs() {
        let ps = PatternSet::build(&[SecretInput::value("DB_USER", "postgres")]);
        for introducer in [b"\x1b]" as &[u8], b"\x9f", b"\x9e", b"\xc2\x9d"] {
            let mut masker = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            let mut start = b"connecting as post".to_vec();
            start.extend_from_slice(introducer);
            masker.feed(&start, &mut out);
            let line = b"2026-12-12 INFO normal log line payload=ok\n";
            for _ in 0..400 {
                masker.feed(line, &mut out);
            }
            assert!(
                masker.pending() <= 8192,
                "pending grew unbounded ({}) for {introducer:?}",
                masker.pending()
            );
            masker.finish(&mut out);
            assert!(
                out.windows(line.len()).any(|w| w == line),
                "logs were erased for {introducer:?}"
            );
        }
    }

    #[test]
    fn word_boundary_survives_chunk_splits_inside_preceding_escapes() {
        let ps = PatternSet::build(&[
            SecretInput::value("DB_USER", "postgres"),
            SecretInput::value("DB_PASS", "hunter2x"),
        ]);
        for input in [
            b"user= \x1b[38;2;255;128;0mpostgres\x1b[0m end" as &[u8],
            b"k=\x1b[1;32mhunter2x \n",
            b"\x1b]0;title\x07po\x1b(Bstgres\n",
        ] {
            let expected = mask_bytes(&ps, input);
            assert!(
                !expected
                    .windows(8)
                    .any(|w| w == b"postgres" || w == b"hunter2x"),
                "one-shot leaked on {input:?}: {expected:?}"
            );
            for split in 1..input.len() {
                let mut masker = Masker::new(Arc::clone(&ps));
                let mut out = Vec::new();
                masker.feed(&input[..split], &mut out);
                masker.feed(&input[split..], &mut out);
                masker.finish(&mut out);
                assert_eq!(out, expected, "split at {split} diverged on {input:?}");
            }
        }
    }

    #[test]
    fn url_display_fails_closed_on_ambiguous_authorities_and_opaque_schemes() {
        for (key, value) in [
            ("DB1", "postgresql://user:p@ss/word@host/db"),
            ("DB2", "postgresql://user:p@ss?word@host/db"),
            ("DB3", "postgresql://user:1234/SECRETREST@host/db"),
            ("DB4", "postgresql://admin:1234?xyz@db.example.com/app"),
            ("WEB1", "https://user:8443/SECRETREST@host/x"),
            ("WEB2", "https://admin:4321\\pw@example.com/api"),
            ("OPAQUE", "p4ss://w0rd-secret-value"),
        ] {
            assert_eq!(
                format_hidden_display(key, value),
                format!("[hidden:{key}]"),
                "URL display leaked for {value}"
            );
        }
    }

    #[test]
    fn jwt_and_email_prefixes_do_not_overmask_or_taint_public_values() {
        let service_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.REALsigAAAA123456";
        let anon_jwt =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.PUBLICsigBBBB9876";
        let ps = PatternSet::build(&[
            SecretInput::value("SUPABASE_SERVICE_ROLE_KEY", service_jwt),
            SecretInput::value("ADMIN_EMAIL", "admin@example-company.com"),
        ]);
        assert!(!ps.contains_secret(anon_jwt.as_bytes()));
        assert_eq!(mask_str(&ps, anon_jwt), anon_jwt);
        assert_eq!(
            mask_str(&ps, "contact admin@example-org.net"),
            "contact admin@example-org.net"
        );
    }

    #[test]
    fn vt500_del_and_c1_after_esc_do_not_bypass_masking() {
        let secret = "Zq7XkP2mVb9LwR4tYc6NhJ3d";
        let ps = PatternSet::build(&[SecretInput::value("K", secret)]);
        for sep in [b"\x1b\x7f[31m" as &[u8], b"\x1b\x9b31m", b"\x1b\xc2\x9b31m"] {
            let mut input = Vec::new();
            input.extend_from_slice(&secret.as_bytes()[..3]);
            input.extend_from_slice(sep);
            input.extend_from_slice(&secret.as_bytes()[3..]);
            let out = mask_bytes(&ps, &input);
            assert!(
                !out.windows(10).any(|w| w == &secret.as_bytes()[3..13]),
                "bypassed with {sep:?}: {out:?}"
            );
        }
    }

    #[test]
    fn long_random_token_truncations_past_512_leak_no_long_runs() {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut tok = String::with_capacity(1500);
        for _ in 0..1500 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            tok.push(alphabet[((state >> 33) as usize) % alphabet.len()] as char);
        }
        let ps = PatternSet::build(&[SecretInput::value("LONG_TOKEN", tok.as_bytes())]);
        for cut in [300usize, 513, 600, 700, 760, 767, 1000] {
            let line = format!("trunc={}...", &tok[..cut]);
            let masked = mask_str(&ps, &line);
            for offset in 0..cut.saturating_sub(12) {
                assert!(
                    !masked.contains(&tok[offset..offset + 12]),
                    "leaked 12-byte run at offset {offset} for cut {cut}: {masked}"
                );
            }
        }
    }

    #[test]
    fn masks_rfc3986_go_and_php_encoding_variants() {
        let secret = "Ab3!def~ghi&jkl*mn/ö";
        let ps = PatternSet::build(&[SecretInput::value("ENC", secret)]);
        for encoded in [
            "Ab3%21def~ghi%26jkl%2Amn%2F%C3%B6",
            "Ab3%21def~ghi%26jkl%2amn%2f%c3%b6",
            "Ab3!def~ghi\\u0026jkl*mn/ö",
            "Ab3!def~ghi&jkl*mn\\/\\u00f6",
        ] {
            let out = mask_str(&ps, encoded);
            assert_eq!(out, "[hidden:ENC]", "missed encoding {encoded}");
        }
    }

    #[test]
    fn json_and_query_heuristics_do_not_mask_ordinary_metadata_or_structure() {
        let sa = r#"{
  "type": "service_account",
  "project_id": "acme-prod-12345",
  "token_uri": "https://oauth2.googleapis.com/token",
  "private_key_id": "keyid9f8e7d6c5b4a3210",
  "client_email": "bot@acme-prod-12345.iam.gserviceaccount.com"
}"#;
        let mongo = "mongodb://app:s3cr3tP4ssW0rd@db.example.com/prod?authSource=admin&authMechanism=SCRAM-SHA-256&keyspace=main";
        let yaml_blob = "  },\n  ],\nNODE_ENV=production\n----\nsecret_value=Zx9Qp3Lm7Kr2Nv8W\n";
        let ps = PatternSet::build(&[
            SecretInput::value("GCP_SA", sa),
            SecretInput::value("MONGO_URL", mongo),
            SecretInput::value("YAML_CFG", yaml_blob),
        ]);
        assert!(!ps.contains_secret(b"  \"type\": \"service_account\","));
        assert!(!ps.contains_secret(b"\"token_uri\": \"https://oauth2.googleapis.com/token\""));
        assert!(!ps.contains_secret(b"admin"));
        assert_eq!(
            mask_str(&ps, "Logged in as admin with SCRAM-SHA-256 in main"),
            "Logged in as admin with SCRAM-SHA-256 in main"
        );
        assert_eq!(
            mask_str(&ps, "  },\n  ],\nNODE_ENV=production\n----\n"),
            "  },\n  ],\nNODE_ENV=production\n----\n"
        );
        assert!(mask_str(&ps, "secret_value=Zx9Qp3Lm7Kr2Nv8W").contains("[hidden:YAML_CFG]"));
    }

    #[test]
    fn masks_url_secret_usernames_and_oddly_delimited_passwords() {
        let gh = synthetic_github_token();
        let ps = PatternSet::build(&[
            SecretInput::value("GIT_URL", format!("https://{gh}@github.com/acme/repo.git")),
            SecretInput::value(
                "REDIS_URL",
                "redis://tok3nAsUserNameSecret99@cache.example.com:6379",
            ),
            SecretInput::value("DB1", "postgresql://user:pa/ssWord99zz@host/db"),
            SecretInput::value("DB2", "postgresql://user:pa#ssWord99yy@host/db"),
        ]);
        assert_eq!(mask_str(&ps, &gh), "[hidden:GIT_URL]");
        assert_eq!(
            mask_str(&ps, "tok3nAsUserNameSecret99"),
            "[hidden:REDIS_URL]"
        );
        assert_eq!(mask_str(&ps, "pa/ssWord99zz"), "[hidden:DB1]");
        assert_eq!(mask_str(&ps, "pa#ssWord99yy"), "[hidden:DB2]");
    }

    #[test]
    fn short_secrets_adjacent_to_unicode_punctuation_are_masked() {
        let ps = PatternSet::build(&[SecretInput::value("PIN", "hunter2")]);
        for sample in [
            "“hunter2”",
            "hunter2…",
            "→hunter2",
            "「hunter2」",
            "hunter2。",
            "✓hunter2",
        ] {
            let masked = mask_str(&ps, sample);
            assert!(
                !masked.contains("hunter2"),
                "failed to mask next to Unicode punctuation in {sample}: {masked}"
            );
        }
    }

    #[test]
    fn lookbehind_and_escapes_never_corrupt_plain_or_coloured_tails() {
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[
            SecretInput::value("DB_USER", "postgres"),
            SecretInput::value("STRIPE", key.as_bytes()),
            SecretInput::value(
                "WEBHOOK",
                "https://hooks.slack.com/services/T0/B0/XYZ123456",
            ),
        ]);
        // Separator `/` before a complete match must not be swallowed.
        assert_eq!(mask_str(&ps, "host/postgres"), "host/[hidden:DB_USER]");
        // CSI final byte `m` must not be swallowed into `[hidden]`.
        assert_eq!(
            mask_str(&ps, "\x1b[32mhttps://hooks.sl"),
            "\x1b[32m[hidden]"
        );
        // Trailing SGR reset after a masked partial must be preserved.
        assert_eq!(
            mask_str(&ps, "\x1b[31mred sk_liv\x1b[0m"),
            "\x1b[31mred [hidden]\x1b[0m"
        );
        // Short visible text wrapped in SGR must not count escape bytes toward partial_len.
        let mut masker = Masker::new(Arc::clone(&ps));
        masker.set_min_hold(MIN_PATTERN_BYTES);
        let mut out = Vec::new();
        masker.feed(b"\x1b[1ms\x1b[0m", &mut out);
        assert_eq!(out, b"\x1b[1ms\x1b[0m");
    }

    #[test]
    fn release_raw_enforces_four_byte_partial_ceiling() {
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[SecretInput::value("STRIPE", key.as_bytes())]);
        let mut masker = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();
        for &byte in key.as_bytes() {
            masker.feed(&[byte], &mut out);
            if masker.pending() > 0 {
                masker.release(Release::Raw, &mut out);
            }
        }
        masker.finish(&mut out);
        let text = String::from_utf8(out).unwrap();
        assert!(
            !text.contains("sk_l"),
            "raw release leaked >=4 bytes: {text}"
        );
    }

    #[test]
    fn pattern_set_caps_pathological_huge_secrets() {
        let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut state = 0x243f_6a88_85a3_08d3u64;
        let mut huge_single = Vec::with_capacity(512 * 1024);
        for _ in 0..(512 * 1024) {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            huge_single.push(alpha[((state >> 33) as usize) % alpha.len()]);
        }
        let huge_lines = (0..10_000)
            .map(|i| format!("line-{i:05}-secret-payload-value"))
            .collect::<Vec<_>>()
            .join("\n");
        let normal_key = synthetic_stripe_key();
        let ps = PatternSet::build(&[
            SecretInput::value("HUGE_SINGLE", huge_single),
            SecretInput::value("HUGE_LINES", huge_lines.as_bytes()),
            SecretInput::value("STRIPE", normal_key.as_bytes()),
        ]);
        assert!(
            ps.memory_usage() <= 6 * 1024 * 1024,
            "pathological memory too high: {}",
            ps.memory_usage()
        );
        assert_eq!(mask_str(&ps, &normal_key), "[hidden:STRIPE]");
    }

    #[test]
    fn masker_shrinks_oversized_scratch_after_large_ansi_chunks() {
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[SecretInput::value("STRIPE", key.as_bytes())]);
        let mut masker = Masker::new(Arc::clone(&ps));
        let mut big = Vec::with_capacity(200 * 1024);
        for _ in 0..4_000 {
            big.extend_from_slice(b"\x1b[32mordinary log output line\x1b[0m\n");
        }
        let mut out = Vec::new();
        masker.feed(&big, &mut out);
        assert_eq!(out, big);
        assert!(
            masker.retained_capacity() <= 256 * 1024,
            "retained scratch capacity stayed oversized after drain: {}",
            masker.retained_capacity()
        );
        masker.finish(&mut out);
        assert!(
            masker.retained_capacity() <= 256 * 1024,
            "retained scratch capacity stayed oversized after finish: {}",
            masker.retained_capacity()
        );
    }

    #[test]
    fn equal_span_matches_choose_deterministic_label_across_chunkings() {
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[
            SecretInput::value("K1", key.as_bytes()),
            SecretInput::value("K2", format!("{key}_EXTRA")),
            SecretInput::value("K3", key.as_bytes()),
        ]);
        let input = format!("token={key} tail\n");
        let expected = "token=[hidden:K1] tail\n";
        assert_eq!(mask_str(&ps, &input), expected);
        for split in 1..input.len() {
            let mut masker = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            masker.feed(&input.as_bytes()[..split], &mut out);
            masker.feed(&input.as_bytes()[split..], &mut out);
            masker.finish(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                expected,
                "label differed at split {split}"
            );
        }
    }

    #[test]
    fn json_hidden_values_mask_every_non_metadata_leaf() {
        let cases = [
            (
                "CAMEL",
                r#"{"apiKey":"Zq7XkP2mVb9LwR4tYc6NhJ3d"}"#,
                "Zq7XkP2mVb9LwR4tYc6NhJ3d",
            ),
            (
                "CLIENT",
                r#"{"clientId":"cid-12345","clientSecret":"Km9Qp4Wr7Vx2Nb6Hj8Tz3Lc5"}"#,
                "Km9Qp4Wr7Vx2Nb6Hj8Tz3Lc5",
            ),
            (
                "AWS",
                r#"{"aws_secret_access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY"}"#,
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY",
            ),
            (
                "NESTED",
                r#"{"token":{"value":"Np4Lx8Qv2Km9Wr6Tz3Hj7Bc1"}}"#,
                "Np4Lx8Qv2Km9Wr6Tz3Hj7Bc1",
            ),
            (
                "ARR",
                r#"["Rp8Vm2Kx6Qt9Lw3Nj5Hz7Yc4"]"#,
                "Rp8Vm2Kx6Qt9Lw3Nj5Hz7Yc4",
            ),
            (
                "DOCKER",
                r#"{"auths":{"ghcr.io":{"auth":"dXNlcjpnaHBfc2VjcmV0X3Rva2VuXzk5ODg3Nw=="}}}"#,
                "dXNlcjpnaHBfc2VjcmV0X3Rva2VuXzk5ODg3Nw==",
            ),
        ];
        for (key, blob, leaf) in cases {
            let ps = PatternSet::build(&[SecretInput::value(key, blob)]);
            assert!(!ps.is_empty(), "JSON secret {key} produced 0 patterns");
            assert!(!mask_str(&ps, leaf).contains(leaf), "leaf for {key} leaked");
            assert!(!mask_str(&ps, blob).contains(leaf), "blob for {key} leaked");
        }
    }

    #[test]
    fn escape_hold_cap_releases_split_partial_masked_not_raw() {
        let secret = "Zq7XkP2mVb9LwR4tYc6NhJ3d";
        let ps = PatternSet::build(&[SecretInput::value("K", secret)]);
        let mut input = Vec::new();
        input.extend_from_slice(&secret.as_bytes()[..6]);
        input.extend_from_slice(b"\x1b]0;");
        input.extend_from_slice(&vec![b'A'; 3000]);
        input.push(0x07);
        input.extend_from_slice(&secret.as_bytes()[6..]);
        input.extend_from_slice(b" tail\n");

        for step in [1usize, 64, 1024] {
            let out = stream_with_chunks(&ps, &input, &[step]);
            for (u, r) in [(false, false), (true, false), (true, true)] {
                let rendered = text_in_reading(&out, u, r);
                assert!(
                    !rendered
                        .windows(secret.len())
                        .any(|w| w == secret.as_bytes()),
                    "split secret leaked at chunk={step} reading=({u},{r})"
                );
            }
        }
    }

    #[test]
    fn masked_region_boundaries_never_change_tail_rendering_in_any_reading() {
        // (a) Opener inside region found by raw C1, terminator disagrees with ESC-only.
        let s_a = "X]y01zPA0]0]1yB";
        let ps_a = PatternSet::build(&[SecretInput::value("K", s_a)]);
        let in_a = b"X]y01zPA\x1b_\x9c0]0]1yB\x9cX]y01\x1b]\x07zPA0]0]1yB";
        let out_a = mask_bytes(&ps_a, in_a);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&out_a, u, r);
            assert!(
                !rendered.windows(s_a.len()).any(|w| w == s_a.as_bytes()),
                "case (a) leaked in reading ({u},{r}): {out_a:?}"
            );
        }

        // (b) ESC + C0 + region: C0 executes inside Esc state in VT500.
        let s_b = "P_^1B_^zAy]0";
        let ps_b = PatternSet::build(&[SecretInput::value("K", s_b)]);
        let in_b = b"\x1b\x07P_^1B_^zAy]0[_P_^1B_^\x1bmzAy]0";
        let out_b = mask_bytes(&ps_b, in_b);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&out_b, u, r);
            assert!(
                !rendered.windows(s_b.len()).any(|w| w == s_b.as_bytes()),
                "case (b) leaked in reading ({u},{r}): {out_b:?}"
            );
        }

        // (c) Destroyed opener followed by raw-C1 split secret.
        let s_c1 = "_Zq7XkP2mVb9LwR4";
        let s_c2 = "Mn8Bv5Cx2Lk9Jh4G";
        let ps_c =
            PatternSet::build(&[SecretInput::value("A", s_c1), SecretInput::value("B", s_c2)]);
        let in_c = b"\x1b_Zq7XkP2mVb9LwR4Mn8Bv5Cx\x9b1m2Lk9Jh4G";
        let out_c = mask_bytes(&ps_c, in_c);
        let rendered_c = text_in_reading(&out_c, true, true);
        assert!(
            !rendered_c.windows(s_c2.len()).any(|w| w == s_c2.as_bytes()),
            "case (c) leaked B in raw-C1 reading: {out_c:?}"
        );

        // (d) Two destroyed openers in one buffer (7-bit only).
        let s_d = "Pq7XkP2mVb9LwR4tYc6NhJ3d";
        let ps_d = PatternSet::build(&[SecretInput::value("K", s_d)]);
        let mut in_d = Vec::new();
        in_d.push(0x1b);
        in_d.extend_from_slice(s_d.as_bytes());
        in_d.extend_from_slice(b" \x1b");
        in_d.extend_from_slice(s_d.as_bytes());
        in_d.push(b' ');
        in_d.extend_from_slice(&s_d.as_bytes()[..9]);
        in_d.extend_from_slice(b"\x1b[31m");
        in_d.extend_from_slice(&s_d.as_bytes()[9..]);
        let out_d = mask_bytes(&ps_d, &in_d);
        let rendered_d = text_in_reading(&out_d, false, false);
        assert!(
            !rendered_d.windows(s_d.len()).any(|w| w == s_d.as_bytes()),
            "case (d) leaked third copy: {out_d:?}"
        );

        // (e) `[hidden]` tail swallowing an opener on idle release.
        let s_e = "f19Zc8h73c";
        let ps_e = PatternSet::build(&[SecretInput::value("K", s_e)]);
        let in_e = b"f19Zc8h\x1bPhf19Zc8h73c:f\x1b719Zc8h73c";
        let mut masker = Masker::new(Arc::clone(&ps_e));
        let mut out_e = Vec::new();
        let mut pos = 0;
        let steps = [6usize, 11, 1, 3];
        let mut step_idx = 0;
        while pos < in_e.len() {
            let step = steps[step_idx % steps.len()];
            let end = (pos + step).min(in_e.len());
            masker.feed(&in_e[pos..end], &mut out_e);
            masker.release(Release::Raw, &mut out_e);
            pos = end;
            step_idx += 1;
        }
        masker.finish(&mut out_e);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&out_e, u, r);
            assert!(
                !rendered.windows(s_e.len()).any(|w| w == s_e.as_bytes()),
                "case (e) leaked on idle release in reading ({u},{r}): {out_e:?}"
            );
        }
    }

    #[test]
    fn raw_c1_reading_stays_correct_after_utf8_c1_terminator_across_chunks() {
        let s = "Zq7XkP2mVb9LwR4tYc6NhJ3d";
        let ps = PatternSet::build(&[SecretInput::value("K", s)]);
        let input = b"\x1b]0;t\xc2\x9c some padding text Zq7XkP2mVb\x9b31m9LwR4tYc6NhJ3d";
        let expected = mask_bytes(&ps, input);
        assert!(
            !text_in_reading(&expected, true, true)
                .windows(s.len())
                .any(|w| w == s.as_bytes()),
            "one-shot leaked: {expected:?}"
        );
        for step in [1usize, 3, 7, 13] {
            let chunked = stream_with_chunks(&ps, input, &[step]);
            assert_eq!(chunked, expected, "chunk step {step} diverged");
        }

        let s2 = "Y7e36Yhda";
        let ps2 = PatternSet::build(&[SecretInput::value("K", s2)]);
        let in2 = b"\x1bP\x9beYhdaY7e\xc2\x9d\xc2\x9c36Yhda";
        let exp2 = mask_bytes(&ps2, in2);
        let chk2 = stream_with_chunks(&ps2, in2, &[3, 4, 1, 3]);
        assert_eq!(chk2, exp2, "diverged on UTF-8 C1 + raw C1 mixed chunks");
    }

    #[test]
    fn short_secrets_adjacent_to_non_utf8_bytes_are_masked() {
        let ps = PatternSet::build(&[
            SecretInput::value("PIN", "hunter2"),
            SecretInput::value("PW", "hunter2x"),
        ]);
        for sample in [
            b"Password: \x93hunter2\x94" as &[u8],
            b"\xffhunter2x",
            b"x\xc3hunter2x",
            b"\xb3hunter2\xb3",
            b"pin hunter2\xe2",
        ] {
            let out = mask_bytes(&ps, sample);
            assert!(
                !out.windows(7).any(|w| w == b"hunter2"),
                "failed to mask short secret next to non-UTF-8 in {sample:?}: {out:?}"
            );
        }
    }

    #[test]
    fn every_secret_keeps_its_raw_pattern_when_variant_budget_is_exhausted() {
        let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!$&*=+/:";
        let mut state = 0x1337_beef_cafe_0001u64;
        let mut secrets = Vec::with_capacity(200);
        for i in 0..200 {
            let mut val = Vec::with_capacity(120);
            for _ in 0..120 {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                val.push(alpha[((state >> 33) as usize) % alpha.len()]);
            }
            secrets.push(SecretInput::value(format!("S{i:03}"), val));
        }
        let ps = PatternSet::build(&secrets);
        assert!(
            ps.stats().skipped_budget > 0 && ps.stats().truncated_secrets > 0,
            "expected budget exhaustion stats to be recorded: {:?}",
            ps.stats()
        );
        for s in &secrets {
            let out = mask_bytes(&ps, &s.value);
            assert!(
                !out.windows(s.value.len()).any(|w| w == s.value.as_slice()),
                "secret {} lost its raw pattern under budget pressure",
                s.key
            );
        }
    }

    #[test]
    fn multiline_env_and_yaml_blobs_mask_standalone_trimmed_values() {
        let tok = "Zq7XkP2mVb9LwR4tYc6NhJ3d";
        let yaml_pw = "Km9Qp4Wr7Vx2Nb6Hj8Tz3Lc5";
        let env_blob = format!("NODE_ENV=production\nAPI_KEY={tok}\n");
        let yaml_blob =
            format!("apiVersion: v1\nusers:\n  - name: admin\n    user:\n      token: {yaml_pw}\n");
        let ps = PatternSet::build(&[
            SecretInput::value("ENV_FILE", env_blob),
            SecretInput::value("YAML_CFG", yaml_blob),
        ]);
        assert_eq!(
            mask_str(&ps, &format!("Authorization: Bearer {tok}")),
            "Authorization: Bearer [hidden:ENV_FILE]"
        );
        assert_eq!(
            mask_str(&ps, &format!("password={yaml_pw}")),
            "password=[hidden:YAML_CFG]"
        );
        assert_eq!(
            mask_str(&ps, "list of users: alice"),
            "list of users: alice"
        );
    }

    #[test]
    fn query_params_match_final_segment_and_url_at_after_authority_does_not_overmask() {
        let ps = PatternSet::build(&[
            SecretInput::value(
                "Q",
                "https://api.example.com/v1?auth_token=TokAuth1111&private_token=TokPriv2222&x-api-key=TokApiKey3333&X-Amz-Signature=TokAmzSig4444&authSource=admin&keyspace=main",
            ),
            SecretInput::value("NPM", "https://registry.example.com:443/@scope/pkg"),
            SecretInput::value("LOCAL", "http://localhost:3000/?contact=a@b.c"),
        ]);
        for tok in [
            "TokAuth1111",
            "TokPriv2222",
            "TokApiKey3333",
            "TokAmzSig4444",
        ] {
            assert_eq!(
                mask_str(&ps, tok),
                "[hidden:Q]",
                "missed query secret {tok}"
            );
        }
        assert_eq!(mask_str(&ps, "admin main"), "admin main");
        assert_eq!(mask_str(&ps, "open :443/ now"), "open :443/ now");
        assert_eq!(
            mask_str(&ps, "port 3000/?contact=a ok"),
            "port 3000/?contact=a ok"
        );
    }

    #[test]
    fn common_url_scheme_prefixes_do_not_mask_at_eof_or_idle() {
        let ps = PatternSet::build(&[
            SecretInput::value("DB", "postgresql://user:s3cr3tP4ss@db.example.com/prod"),
            SecretInput::value("HOOK", "https://hooks.slack.com/services/T0/B0/Secret999"),
        ]);
        assert_eq!(mask_str(&ps, "Listening on http"), "Listening on http");
        let mut masker = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();
        masker.feed(b"Server at http", &mut out);
        masker.release(Release::Masked, &mut out);
        masker.feed(b"://localhost:3000\n", &mut out);
        masker.finish(&mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Server at http://localhost:3000\n"
        );
    }

    #[test]
    fn idle_release_preserves_incomplete_csi_and_eof_preserves_text_after_unterminated_osc() {
        let secret = "Zq7XkP2mVb9LwR4tYc6NhJ3d";
        let ps = PatternSet::build(&[SecretInput::value("K", secret)]);

        // Benign idle release right after partial + incomplete CSI `\x1b[3`
        // must not slice the CSI sequence before `1m rest` arrives.
        let mut masker = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();
        masker.feed(b"token Zq7Xk\x1b[3", &mut out);
        masker.release(Release::Masked, &mut out);
        masker.feed(b"1m rest\n", &mut out);
        masker.finish(&mut out);
        assert_eq!(out, b"token [hidden]\x1b[31m rest\n");

        // Unterminated string control under 2 KiB after a >=4-byte partial at
        // EOF must mask the partial without erasing trailing ordinary text.
        let sample = b"next: Zq7XkP2mV\x1b[\x9dmb9LwR4tYc6NhJ3d and more ordinary output\n";
        let masked = mask_bytes(&ps, sample);
        assert!(
            masked
                .windows(b" and more ordinary output\n".len())
                .any(|w| w == b" and more ordinary output\n"),
            "ordinary tail was erased: {masked:?}"
        );
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&masked, u, r);
            assert!(
                !rendered
                    .windows(secret.len())
                    .any(|w| w == secret.as_bytes()),
                "secret leaked in reading ({u},{r}): {masked:?}"
            );
        }
    }

    #[test]
    fn nested_overlapping_secrets_stay_fast_and_bounded() {
        let secrets: Vec<SecretInput> = (9..=200)
            .map(|n| SecretInput::value(format!("A{n}"), "a".repeat(n)))
            .collect();
        let ps = PatternSet::build(&secrets);
        let input = vec![b'a'; 32 * 1024];
        let out = mask_bytes(&ps, &input);
        assert_eq!(out, b"[hidden:A200]");
    }

    #[test]
    fn fuzz_discovered_dcs_word_boundary_input_is_chunk_invariant() {
        let ps = PatternSet::build(&[SecretInput::value("S0", "Pa]0")]);
        let stream = b"\x1bPa]0\x1b[1mPa]0";
        let oneshot = mask_bytes(&ps, stream);
        for split in 1..stream.len() {
            let mut masker = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            masker.feed(&stream[..split], &mut out);
            masker.feed(&stream[split..], &mut out);
            masker.finish(&mut out);
            assert_eq!(out, oneshot, "split at {split} diverged on {stream:?}");
        }
        let chunked = stream_with_chunks(&ps, stream, &[5, 7, 1]);
        assert_eq!(chunked, oneshot);
    }

    fn strip_mask_labels_for_check(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i..].starts_with(b"[hidden")
                && let Some(close) = bytes[i..].iter().position(|&b| b == b']')
            {
                out.push(0);
                i += close + 1;
                continue;
            }
            if bytes[i..].starts_with(b"[lpm-session]") {
                out.push(0);
                i += b"[lpm-session]".len();
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        out
    }

    #[test]
    fn url_with_colon_and_at_after_authority_and_multibyte_json_keys_never_panic() {
        let urls = [
            "https://example.com/oauth?redirect_uri=https://app.example.com/cb&login_hint=user@example.com",
            "https://example.com/api?filter=owner:me@example.com",
            "https://storage.example.com/bucket/2026-12-12T10:00:00Z/report@v2.csv",
            "https://ghcr.io/org/img:1.2.3@sha256",
            "redis://cache.example.com/0?note=x:y@z",
        ];
        let jsons = [
            r#"{"passwörd_value":"Zq7XkP2mVb9LwR4tYc6NhJ3d"}"#,
            r#"{"ключ_доступа":"Km9Qp4Wr7Vx2Nb6Hj8Tz3Lc5"}"#,
        ];
        let mut inputs = Vec::new();
        for (i, u) in urls.iter().enumerate() {
            inputs.push(SecretInput::value(format!("U{i}"), *u));
        }
        for (i, j) in jsons.iter().enumerate() {
            inputs.push(SecretInput::value(format!("J{i}"), *j));
        }
        let ps = PatternSet::build(&inputs);
        assert!(!ps.is_empty());
        assert_eq!(mask_str(&ps, "Zq7XkP2mVb9LwR4tYc6NhJ3d"), "[hidden:J0]");
        assert_eq!(mask_str(&ps, "Km9Qp4Wr7Vx2Nb6Hj8Tz3Lc5"), "[hidden:J1]");
    }

    #[test]
    fn min_hold_keeps_match_context_across_escapes_and_public_url_schemes() {
        // SGR-coloured keystroke echo of an API key.
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[
            SecretInput::value("STRIPE", key.as_bytes()),
            SecretInput::value("HOOK", "https://hooks.slack.com/services/T0/B0/Secret999"),
            SecretInput::value("PIN", "hunter2"),
        ]);

        let coloured = format!(
            "$ \x1b[32m{}\x1b[0m\x1b[32m{}\x1b[0m\x1b[32m{}\x1b[0m\x1b[32m{}\x1b[0m\x1b[32m{}\x1b[0m\n",
            &key[0..1],
            &key[1..2],
            &key[2..3],
            &key[3..4],
            &key[4..]
        );
        let mut masker = Masker::new(Arc::clone(&ps));
        masker.set_min_hold(MIN_PATTERN_BYTES);
        let mut out = Vec::new();
        for chunk in coloured.as_bytes().chunks(9) {
            masker.feed(chunk, &mut out);
        }
        masker.finish(&mut out);
        let rendered = text_in_reading(&out, false, false);
        assert!(
            !rendered.windows(key.len()).any(|w| w == key.as_bytes()),
            "min_hold leaked SGR-split key: {:?}",
            String::from_utf8_lossy(&rendered)
        );

        // Public URL scheme split across chunks with min_hold=4.
        let mut masker_url = Masker::new(Arc::clone(&ps));
        masker_url.set_min_hold(MIN_PATTERN_BYTES);
        let mut out_url = Vec::new();
        masker_url.feed(b"POST https://", &mut out_url);
        masker_url.feed(b"hooks.slack.com/services/T0/B0/Secret999\n", &mut out_url);
        masker_url.finish(&mut out_url);
        let url_text = String::from_utf8(out_url).unwrap();
        assert!(
            !url_text.contains("Secret999"),
            "min_hold leaked URL secret after public scheme: {url_text}"
        );

        // Short word-boundary secret split by SGR with min_hold=4.
        let mut masker_pin = Masker::new(Arc::clone(&ps));
        masker_pin.set_min_hold(MIN_PATTERN_BYTES);
        let mut out_pin = Vec::new();
        masker_pin.feed(b"pw: hu\x1b[0m", &mut out_pin);
        masker_pin.feed(b"nter2\n", &mut out_pin);
        masker_pin.finish(&mut out_pin);
        assert!(
            !text_in_reading(&out_pin, false, false)
                .windows(7)
                .any(|w| w == b"hunter2"),
            "min_hold leaked SGR-split short secret: {out_pin:?}"
        );
    }

    #[test]
    fn persistent_ground_reset_and_tail_swallowed_st_never_leak() {
        // Case 1: region emitted early, then later call trims past it.
        let ps1 = PatternSet::build(&[
            SecretInput::value("S0", "ABCDEFGHIJKLMNOPQRSTUVW"),
            SecretInput::value("S1", "fwylPN0v4DF"),
        ]);
        let in1 = b"ABCDEFGHIJK\x1b^x\x9cLMNOPQRSTUVWm\x9d\x90x_fwylPN\x1b[1m0v4DF";
        let mut m1 = Masker::new(Arc::clone(&ps1));
        let mut o1 = Vec::new();
        m1.feed(&in1[..3], &mut o1);
        m1.release(Release::Masked, &mut o1);
        m1.feed(&in1[3..29], &mut o1);
        m1.release(Release::Masked, &mut o1);
        m1.feed(&in1[29..], &mut o1);
        m1.finish(&mut o1);
        assert!(
            !text_in_reading(&o1, false, false)
                .windows(11)
                .any(|w| w == b"fwylPN0v4DF"),
            "case 1 leaked S1 in ESC reading: {o1:?}"
        );

        // Case 2: min_hold + diverging region reset across calls.
        let s3 = "1pGCnthQbl0F0qHFPOlc36Uu";
        let ps3 = PatternSet::build(&[SecretInput::value("S0", s3)]);
        let in3 = b"1\x1b^\x9cpGCnthQbl0FX\x981pG\x1b]\x07CnthQbl0F0qHFPOlc36Uu";
        let mut m3 = Masker::new(Arc::clone(&ps3));
        m3.set_min_hold(MIN_PATTERN_BYTES);
        let mut o3 = Vec::new();
        m3.feed(&in3[..13], &mut o3);
        m3.feed(&in3[13..21], &mut o3);
        m3.feed(&in3[21..], &mut o3);
        m3.finish(&mut o3);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            assert!(
                !text_in_reading(&o3, u, r)
                    .windows(s3.len())
                    .any(|w| w == s3.as_bytes()),
                "case 3 leaked in reading ({u},{r}): {o3:?}"
            );
        }

        // Case 4: dangling 0xC2 inside UTF-8 C1 OSC followed by tail mask swallowing 0x9C.
        let s4 = "apUmEvKAqNvXzwdF9bpvc";
        let ps4 = PatternSet::build(&[SecretInput::value("S0", s4)]);
        let mut m4 = Masker::new(Arc::clone(&ps4));
        let mut o4 = Vec::new();
        m4.feed(b"apU\xc2\x9d0;x\xc2", &mut o4);
        m4.release(Release::Raw, &mut o4);
        m4.feed(b"\x9cmEvKA", &mut o4);
        m4.release(Release::Raw, &mut o4);
        m4.feed(b"qNvXzwdF9bpvc\n", &mut o4);
        m4.finish(&mut o4);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            assert!(
                !text_in_reading(&o4, u, r)
                    .windows(s4.len())
                    .any(|w| w == s4.as_bytes()),
                "tail-swallowed ST leaked in reading ({u},{r}): {o4:?}"
            );
        }

        // Case 5: partial secret split across an OSC with idle release on each chunk
        // closes the OSC cleanly when masking the tail so following text renders in Ground.
        let s5 = "Zq7XkP2mVb9LwR4tYc6NhJ3d";
        let ps5 = PatternSet::build(&[SecretInput::value("K", s5)]);
        for release_mode in [Release::Masked, Release::Raw] {
            let mut m5 = Masker::new(Arc::clone(&ps5));
            let mut o5 = Vec::new();
            for chunk in [
                &b"tok Zq7"[..],
                &b"\x1b]0;my ti"[..],
                &b"tle\x07XkP2"[..],
                &b" and more\n"[..],
            ] {
                m5.feed(chunk, &mut o5);
                if m5.pending() > 0 {
                    m5.release(release_mode, &mut o5);
                }
            }
            m5.finish(&mut o5);
            for (u, r) in [(false, false), (true, false), (true, true)] {
                let rendered = text_in_reading(&o5, u, r);
                assert!(
                    rendered.ends_with(b" and more\n"),
                    "tail release ({release_mode:?}) left OSC open in reading ({u},{r}): {o5:?} -> {rendered:?}"
                );
            }
        }
    }

    #[test]
    fn repeated_overlap_runs_stay_chunk_invariant() {
        let ps = PatternSet::build(&[SecretInput::value("S0", "----")]);
        let input = vec![b'-'; 43];
        let oneshot = mask_bytes(&ps, &input);
        let by_one = stream_with_chunks(&ps, &input, &[1]);
        assert_eq!(by_one, oneshot, "---- overlap diverged");
        assert_eq!(oneshot, b"[hidden:S0]");

        let ps2 = PatternSet::build(&[SecretInput::value("K0", "X]bPPb0+]X")]);
        let in2 = b"X;X]bPPb0+]\x1bX]bPPb\x1aX]bPPb0+]X";
        let one2 = mask_bytes(&ps2, in2);
        let chk2 = stream_with_chunks(&ps2, in2, &[3, 11]);
        assert_eq!(chk2, one2, "overlapping X]bPPb0+]X diverged");
    }

    #[test]
    fn csi_utf8_continuations_utf8_lead_and_c1_sgr_never_leak() {
        // Valid UTF-8 `\xe2\x9d\x80` inside CSI must not trigger raw-C1 OSC.
        let s1 = "ABCDEFGHIJKLMNOP";
        let ps1 = PatternSet::build(&[SecretInput::value("S0", s1)]);
        let in1 = b"ABCDEFGH\x1b[\xe2\x9d\x80Zjunk\x1b\\IJKLMNOP";
        let out1 = mask_bytes(&ps1, in1);
        assert!(
            !text_in_reading(&out1, true, true)
                .windows(s1.len())
                .any(|w| w == s1.as_bytes()),
            "CSI UTF-8 continuation leaked: {out1:?}"
        );

        // Stray UTF-8 lead byte `\xe2` before a diverging region must not hide divergence.
        let s2 = "+1XbaX;-x/y";
        let ps2 = PatternSet::build(&[SecretInput::value("S0", s2)]);
        let in2 = b"+1Xba\x1b_\x9cX;-x/y\xe2+1XbaX;-\x1b_\x9cx/y\x98+1XbaX\x1bm;-x/y";
        let out2 = mask_bytes(&ps2, in2);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            assert!(
                !text_in_reading(&out2, u, r)
                    .windows(s2.len())
                    .any(|w| w == s2.as_bytes()),
                "stray UTF-8 lead hid divergence in ({u},{r}): {out2:?}"
            );
        }

        // UTF-8 C1 SGR `\xc2\x9bm` must not be re-emitted where ESC-only sees `m`.
        let s3 = "m[ma[;BzBzx";
        let ps3 = PatternSet::build(&[
            SecretInput::value("S0", "1_b0"),
            SecretInput::value("S1", s3),
        ]);
        let in3 = b"1_b\xc2\x9bm0[ma[;\x1bmBzBzx";
        let out3 = mask_bytes(&ps3, in3);
        assert!(
            !text_in_reading(&out3, false, false)
                .windows(s3.len())
                .any(|w| w == s3.as_bytes()),
            "re-emitted UTF-8 C1 SGR leaked in ESC reading: {out3:?}"
        );
    }

    #[test]
    fn diverging_regions_and_capped_eof_tails_preserve_labels_and_plain_text() {
        let ps1 = PatternSet::build(&[
            SecretInput::value("K0", "ABCDEFGHIJKL"),
            SecretInput::value("K1", "fwylPN0v4DF"),
        ]);
        let in1 = b"ABCDEF\x1b^x\x9cGHIJKL0 ABCDEF\x1b^x\x9cGHIJKL1 fwylPN0v4DF\n";
        let out1 = mask_bytes(&ps1, in1);
        assert_eq!(out1, b"[hidden:K0]0 [hidden:K0]1 [hidden:K1]\n");

        let sec = "Zq7XkP2mVb9LwR4tYc6NhJ3d";
        let ps2 = PatternSet::build(&[SecretInput::value("K", sec)]);
        let mut in2 = b"tok Zq7XkP\x9e and then ".to_vec();
        in2.extend_from_slice(sec.as_bytes());
        in2.extend_from_slice(b" again\n");
        let out2 = mask_bytes(&ps2, &in2);
        assert_eq!(out2, b"tok [hidden]\x9e and then [hidden:K] again\n");
    }

    #[test]
    fn json_numeric_url_fallback_and_yaml_export_rules() {
        let ps = PatternSet::build(&[
            SecretInput::value("BASIC_PIN", r#"{"type":"basic","pin":"123456"}"#),
            SecretInput::value("NUM_PW", r#"{"password":8675309123456}"#),
            SecretInput::value(
                "JSON_DB",
                r#"{"DATABASE_URL":"postgres://app:s3cr3tP4ssW0rd@db.example.com/app"}"#,
            ),
            SecretInput::value(
                "EXPORT_ENV",
                "export API_TOKEN=\"Zq7XkP2mVb9LwR4tYc6NhJ3d\"\nNODE_ENV=production\n",
            ),
            SecretInput::value(
                "KUBE",
                "apiVersion: v1\nusers:\n  - name: admin\n    user:\n      token: Km9Qp4Wr7Vx2Nb6Hj8Tz3Lc5\n",
            ),
            SecretInput::value(
                "Q",
                "https://api.example.com/cb?jwt=JwtVal99887766&session=SessVal55443322&bearer=BearVal11223344",
            ),
        ]);
        assert!(mask_str(&ps, r#"{"type":"basic","pin":"123456"}"#).contains("[hidden:BASIC_PIN]"));
        assert_eq!(mask_str(&ps, "pin=8675309123456"), "pin=[hidden:NUM_PW]");
        assert_eq!(mask_str(&ps, "s3cr3tP4ssW0rd"), "[hidden:JSON_DB]");
        assert_eq!(
            mask_str(&ps, "Zq7XkP2mVb9LwR4tYc6NhJ3d"),
            "[hidden:EXPORT_ENV]"
        );
        assert_eq!(mask_str(&ps, "logged in as admin"), "logged in as admin");
        assert_eq!(mask_str(&ps, "JwtVal99887766"), "[hidden:Q]");
        assert_eq!(mask_str(&ps, "SessVal55443322"), "[hidden:Q]");
        assert_eq!(mask_str(&ps, "BearVal11223344"), "[hidden:Q]");
    }

    #[test]
    fn hostile_alphabet_differential_finds_zero_leaks_or_chunk_divergences() {
        // Exercises VT500 ESC/DCS/SOS/PM/APC/OSC, C0, DEL, UTF-8 C1, raw C1,
        // invalid high bytes, multibyte UTF-8, EOF partials, and idle releases
        // across 2,500 random documents and varied chunking plans.
        let mut rng = 0x517c_c1b7_2722_0a95u64;
        let mut next_u64 = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let secret_alpha = b"abAB01_-+/xyzPX^]";
        let doc_alpha =
            b"abAB01_-+/=%:PX^_\x1b[]m;\x07\x08\x18\x1a\x7f\\\xc2\x90\x98\x9b\x9c\x9d\x9e\x9f\x80\xff \n";

        for case in 0..2_500 {
            let num_secrets = ((next_u64() % 3) + 1) as usize;
            let mut secrets = Vec::with_capacity(num_secrets);
            for idx in 0..num_secrets {
                let len = ((next_u64() % 18) + 4) as usize;
                let mut val = Vec::with_capacity(len);
                for _ in 0..len {
                    val.push(secret_alpha[(next_u64() as usize) % secret_alpha.len()]);
                }
                secrets.push(SecretInput::value(format!("K{idx}"), val));
            }
            let ps = PatternSet::build(&secrets);

            let doc_len = ((next_u64() % 140) + 10) as usize;
            let mut doc = Vec::with_capacity(doc_len + 64);
            while doc.len() < doc_len {
                match next_u64() % 7 {
                    0 => {
                        let s = &secrets[(next_u64() as usize) % secrets.len()];
                        doc.extend_from_slice(s.value.as_slice());
                    }
                    1 => {
                        let s = &secrets[(next_u64() as usize) % secrets.len()];
                        let v = s.value.as_slice();
                        let cut = ((next_u64() as usize) % (v.len() - 1)) + 1;
                        doc.extend_from_slice(&v[..cut]);
                        let sep: &[u8] = match next_u64() % 4 {
                            0 => b"\x1b[31m",
                            1 => b"\xc2\x9b31m",
                            2 => b"\x9b31m",
                            _ => b"\x1b]0;\x07",
                        };
                        doc.extend_from_slice(sep);
                        doc.extend_from_slice(&v[cut..]);
                    }
                    2 => {
                        let s = &secrets[(next_u64() as usize) % secrets.len()];
                        let v = s.value.as_slice();
                        let take = ((next_u64() as usize) % v.len()).max(1);
                        doc.extend_from_slice(&v[..take]);
                    }
                    3 => {
                        doc.extend_from_slice("\u{2014}".as_bytes());
                    }
                    _ => {
                        doc.push(doc_alpha[(next_u64() as usize) % doc_alpha.len()]);
                    }
                }
            }

            let oneshot = mask_bytes(&ps, &doc);
            let step_a = ((next_u64() % 7) + 1) as usize;
            let step_b = ((next_u64() % 19) + 1) as usize;
            let chunked = stream_with_chunks(&ps, &doc, &[step_a, step_b, 1, 3]);

            // Also run with Release::Raw on alternating chunks to verify no
            // release path can leak across any terminal reading.
            let mut masker_rel = Masker::new(Arc::clone(&ps));
            let mut rel_out = Vec::with_capacity(doc.len());
            let mut rpos = 0;
            let mut ridx = 0;
            let steps = [step_a, step_b, 1, 3];
            while rpos < doc.len() {
                let step = steps[ridx % steps.len()];
                let end = (rpos + step).min(doc.len());
                masker_rel.feed(&doc[rpos..end], &mut rel_out);
                if ridx % 2 == 0 && masker_rel.pending() > 0 {
                    masker_rel.release(Release::Raw, &mut rel_out);
                }
                rpos = end;
                ridx += 1;
            }
            masker_rel.finish(&mut rel_out);

            // Also run with interactive `min_hold = 4` to verify echoed short
            // keystrokes never drop match context across escapes.
            let mut masker_min = Masker::new(Arc::clone(&ps));
            masker_min.set_min_hold(MIN_PATTERN_BYTES);
            let mut min_out = Vec::with_capacity(doc.len());
            let mut mpos = 0;
            let mut midx = 0;
            while mpos < doc.len() {
                let step = steps[midx % steps.len()];
                let end = (mpos + step).min(doc.len());
                masker_min.feed(&doc[mpos..end], &mut min_out);
                mpos = end;
                midx += 1;
            }
            masker_min.finish(&mut min_out);

            for secret in &secrets {
                let bytes = secret.value.as_slice();
                if bytes.len() > WORD_BOUNDARY_MAX_CHARS && !is_setting_shaped_bytes(bytes) {
                    for (label, output) in [
                        ("oneshot", &oneshot),
                        ("chunked", &chunked),
                        ("release", &rel_out),
                        ("min_hold", &min_out),
                    ] {
                        let stripped_raw = strip_mask_labels_for_check(output);
                        assert!(
                            !stripped_raw.windows(bytes.len()).any(|w| w == bytes),
                            "case {case} {label} leaked raw secret {bytes:?}\ndoc={doc:?}\noutput={output:?}"
                        );
                        for (u, r) in [(false, false), (true, false), (true, true)] {
                            let rendered = text_in_reading(output, u, r);
                            let stripped = strip_mask_labels_for_check(&rendered);
                            assert!(
                                !stripped.windows(bytes.len()).any(|w| w == bytes),
                                "case {case} {label} leaked in reading ({u},{r}) secret {bytes:?}\ndoc={doc:?}\noutput={output:?}\nrendered={rendered:?}"
                            );
                        }
                    }
                }
            }

            if secrets.iter().all(|s| s.value.len() < 12) {
                assert_eq!(
                    chunked,
                    oneshot,
                    "case {case} chunked diverged from oneshot\ndoc={doc:?}\nsecrets={:?}",
                    secrets
                        .iter()
                        .map(|s| s.value.as_slice())
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn arbitrary_chunking_matches_single_pass_and_never_leaks(
            prefix in "[a-zA-Z0-9 _:=/-]{0,20}",
            middle in "[a-zA-Z0-9 _:=/-]{0,20}",
            suffix in "[a-zA-Z0-9 _:=/-]{0,20}",
            split_idx in 1usize..12,
            escape_kind in 0u8..4,
            chunk_sizes in prop::collection::vec(1usize..17, 1..16),
        ) {
            let s1 = synthetic_stripe_key();
            let s2 = format!("{s1}_EXTRA");
            let s3 = "postgres";
            let ps = PatternSet::build(&[
                SecretInput::value("K1", s1.as_bytes()),
                SecretInput::value("K2", s2.as_bytes()),
                SecretInput::value("DB_USER", s3),
            ]);

            let esc: &[u8] = match escape_kind {
                0 => b"",
                1 => b"\x1b[31m",
                2 => b"\xc2\x9b31m",
                _ => b"\x9b31m",
            };
            let cut = split_idx.min(s1.len() - 1);
            let mut doc = Vec::new();
            doc.extend_from_slice(prefix.as_bytes());
            doc.extend_from_slice(&s1.as_bytes()[..cut]);
            doc.extend_from_slice(esc);
            doc.extend_from_slice(&s1.as_bytes()[cut..]);
            doc.extend_from_slice(middle.as_bytes());
            doc.extend_from_slice(s2.as_bytes());
            doc.push(b' ');
            doc.extend_from_slice(s3.as_bytes());
            doc.push(b' ');
            doc.extend_from_slice(suffix.as_bytes());

            let oneshot = mask_bytes(&ps, &doc);
            let chunked = stream_with_chunks(&ps, &doc, &chunk_sizes);
            prop_assert_eq!(&chunked, &oneshot);

            for (utf8_c1, raw_c1) in [(false, false), (true, false), (true, true)] {
                let rendered = text_in_reading(&chunked, utf8_c1, raw_c1);
                prop_assert!(
                    !rendered.windows(s1.len()).any(|w| w == s1.as_bytes()),
                    "leaked s1 in reading ({utf8_c1}, {raw_c1})"
                );
                prop_assert!(
                    !rendered.windows(s2.len()).any(|w| w == s2.as_bytes()),
                    "leaked s2 in reading ({utf8_c1}, {raw_c1})"
                );
            }
        }
    }
}
