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

mod active;
mod display;
mod escape;
mod mask;
pub mod names;
mod variants;

pub use active::{
    ActiveMaskGuard, ActiveMaskSession, ActiveStreamMasker, LOCKED_MASKER_FALLBACK,
    activate_for_session, active_merged_pattern_set, active_pattern_sets, active_pattern_snapshot,
    apply_pattern_sets_bytes, apply_pattern_sets_str, collect_effective_pattern_sets,
    has_active_patterns, mask_active_bytes, mask_active_str, mask_active_str_panic_safe,
    mask_active_string, mask_bytes_with_active, mask_json_value, mask_json_value_with,
    mask_json_values_only, mask_json_values_only_with, mask_str_with_active, matches_any_active,
    register_active_patterns, try_active_merged_pattern_set, try_active_pattern_snapshot,
};
pub use display::{
    GENERIC_HIDDEN_MASK, SESSION_TOKEN_MASK, format_brokered_context, format_generic_mask,
    format_hidden_display, is_setting_shaped, is_setting_shaped_bytes, known_key_prefix,
};
pub use mask::{
    Masker, PatternBuildStats, PatternSet, Release, mask_bytes, mask_bytes_cow, mask_str,
    matches_any,
};
pub use names::is_secret_env_name;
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
            masker.retained_capacity() <= 80 * 1024,
            "retained scratch capacity stayed oversized after drain: {}",
            masker.retained_capacity()
        );
        masker.finish(&mut out);
        assert!(
            masker.retained_capacity() <= 80 * 1024,
            "retained scratch capacity stayed oversized after finish: {}",
            masker.retained_capacity()
        );

        // Steady-state 16 KiB ANSI chunks stay <= 64 KiB per stream so 20
        // concurrent dev streams remain well under the 2 MiB budget.
        let mut steady = Masker::new(Arc::clone(&ps));
        let mut steady_out = Vec::new();
        for chunk in big.chunks(16 * 1024) {
            steady.feed(chunk, &mut steady_out);
        }
        assert!(
            steady.retained_capacity() <= 64 * 1024,
            "16 KiB ANSI stream retained {} bytes (> 64 KiB)",
            steady.retained_capacity()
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

    fn contains_outside_exact_labels(bytes: &[u8], needle: &[u8]) -> bool {
        const EXACT_LABELS: &[&[u8]] = &[
            b"[hidden]",
            b"[lpm-session]",
            b"[hidden:K0]",
            b"[hidden:K1]",
            b"[hidden:K2]",
            b"[hidden:K3]",
            b"[hidden:S0]",
            b"[hidden:S1]",
            b"[hidden:S2]",
            b"[hidden:S3]",
        ];
        let mut seg_start = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if let Some(label) = EXACT_LABELS.iter().find(|l| bytes[i..].starts_with(l)) {
                if i > seg_start
                    && bytes[seg_start..i]
                        .windows(needle.len())
                        .any(|w| w == needle)
                {
                    return true;
                }
                i += label.len();
                seg_start = i;
                continue;
            }
            i += 1;
        }
        seg_start < bytes.len()
            && bytes[seg_start..]
                .windows(needle.len())
                .any(|w| w == needle)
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
                        assert!(
                            !contains_outside_exact_labels(output, bytes),
                            "case {case} {label} leaked raw secret {bytes:?}\ndoc={doc:?}\noutput={output:?}"
                        );
                        for (u, r) in [(false, false), (true, false), (true, true)] {
                            let rendered = text_in_reading(output, u, r);
                            assert!(
                                !contains_outside_exact_labels(&rendered, bytes),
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

    #[test]
    fn escape_view_state_at_and_raw_of_text_match_sequential_step_exhaustively() {
        fn ref_step(raw: &[u8], initial: escape::EscapeState, pos: usize) -> escape::EscapeState {
            let mut st = initial;
            let mut resolved = false;
            for &b in &raw[..pos] {
                st.step(b, &mut resolved);
            }
            st
        }

        fn ref_text_and_map(raw: &[u8], initial: escape::EscapeState) -> (Vec<u8>, Vec<usize>) {
            let mut st = initial;
            let mut text = Vec::new();
            let mut map = Vec::new();
            let mut pending_c2: Option<usize> = None;
            let mut resolved = false;
            for (i, &b) in raw.iter().enumerate() {
                let class = st.step(b, &mut resolved);
                if let Some(c2_pos) = pending_c2.take()
                    && !resolved
                {
                    text.push(0xc2);
                    map.push(c2_pos);
                }
                match class {
                    escape::ByteClass::PendingC2 => pending_c2 = Some(i),
                    escape::ByteClass::Text => {
                        text.push(b);
                        map.push(i);
                    }
                    escape::ByteClass::Seq => {}
                }
            }
            (text, map)
        }

        let targeted: &[&[u8]] = &[
            b"abc\x1b\x9dxyz",
            b"\x1b \x9d",
            b"\x1bP\x1b\xffx",
            b"\x1b\xc2\xa0",
            b"\x1b\xc2\x1b[31m",
            b"\x1b\nPq9x.K2mW7",
            b"\x1b]0;\x1b\n\n\nabc",
            b"\x1b]0;abc\x1b\\def",
            b"\x1b\xe2\x80\x80abc",
            b"a\x1b[31m\xc2\xa0",
        ];
        let mut view = escape::EscapeView::default();
        for &buf in targeted {
            for (u, r) in [(false, false), (true, false), (true, true)] {
                let init = escape::EscapeState::reading(u, r);
                view.build(buf, init);
                let (exp_text, exp_map) = ref_text_and_map(buf, init);
                assert_eq!(view.text, exp_text, "text mismatch on {buf:?} ({u},{r})");
                for (ti, &ri) in exp_map.iter().enumerate() {
                    assert_eq!(
                        view.raw_of_text(ti),
                        ri,
                        "raw_of_text({ti}) mismatch on {buf:?} ({u},{r})"
                    );
                }
                for pos in 0..=buf.len() {
                    assert_eq!(
                        view.state_at(buf, init, pos),
                        ref_step(buf, init, pos),
                        "state_at({pos}) mismatch on {buf:?} ({u},{r})"
                    );
                    assert_eq!(
                        view.raw_text_before_cut(pos),
                        exp_map.partition_point(|&rp| rp < pos),
                        "raw_text_before_cut({pos}) mismatch on {buf:?} ({u},{r})"
                    );
                }
            }
        }

        let alpha: &[u8] =
            b"aP]X^_[m;0\x1b\n\r\x07\x18\x1a\x7f\\\xc2\x80\x90\x98\x9b\x9c\x9d\x9e\x9f\xa0\xe2\xff";
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for _ in 0..5_000 {
            let (u, r) = match next() % 3 {
                0 => (false, false),
                1 => (true, false),
                _ => (true, true),
            };
            let mut init = escape::EscapeState::reading(u, r);
            let pre_len = (next() % 5) as usize;
            let mut resolved = false;
            for _ in 0..pre_len {
                init.step(alpha[(next() as usize) % alpha.len()], &mut resolved);
            }
            let n = ((next() % 40) + 1) as usize;
            let mut buf = Vec::with_capacity(n);
            for _ in 0..n {
                buf.push(alpha[(next() as usize) % alpha.len()]);
            }
            view.build(&buf, init);
            let (exp_text, exp_map) = ref_text_and_map(&buf, init);
            assert_eq!(view.text, exp_text);
            for (ti, &ri) in exp_map.iter().enumerate() {
                assert_eq!(view.raw_of_text(ti), ri);
            }
            for pos in 0..=buf.len() {
                assert_eq!(
                    view.state_at(&buf, init, pos),
                    ref_step(&buf, init, pos),
                    "state_at({pos}) mismatch init={init:?} buf={buf:?}"
                );
                assert_eq!(
                    view.raw_text_before_cut(pos),
                    exp_map.partition_point(|&rp| rp < pos)
                );
            }
        }
    }

    #[test]
    fn escape_split_after_prefix_trigger_or_shorter_secret_never_leaks_tail() {
        let tok = "Zq9xK2mW7pL4vR8tN3bYa";
        let ps = PatternSet::build(&[SecretInput::value("TOK", tok)]);
        for sep in [
            &b"\x1b[31m"[..],
            &b"\x1b[?25l"[..],
            &b"\xc2\x9b31m"[..],
            &b"\x9b31m"[..],
            &b"\x1b]0;t\x07"[..],
        ] {
            let mut doc = b"log: ".to_vec();
            doc.extend_from_slice(&tok.as_bytes()[..12]);
            doc.extend_from_slice(sep);
            doc.extend_from_slice(&tok.as_bytes()[12..]);
            doc.extend_from_slice(b" end\n");
            let oneshot = mask_bytes(&ps, &doc);
            for split in 1..doc.len() {
                let mut m = Masker::new(Arc::clone(&ps));
                let mut out = Vec::new();
                m.feed(&doc[..split], &mut out);
                m.feed(&doc[split..], &mut out);
                m.finish(&mut out);
                assert_eq!(out, oneshot, "split {split} diverged for sep {sep:?}");
                assert!(
                    !out.windows(9).any(|w| w == &tok.as_bytes()[12..]),
                    "tail leaked at split {split}"
                );
            }
        }

        // Shorter secret that is a prefix of a longer secret split by SGR.
        let ps2 = PatternSet::build(&[
            SecretInput::value("LONG", "Zq9x.K2mW7pL4vR8tN3bYa"),
            SecretInput::value("SHORT", "Zq9x.K2mW7"),
        ]);
        let doc2 = b"v=Zq9x.K2mW7\x1b[0mpL4vR8tN3bYa\n";
        let oneshot2 = mask_bytes(&ps2, doc2);
        for split in 1..doc2.len() {
            let mut m = Masker::new(Arc::clone(&ps2));
            let mut out = Vec::new();
            m.feed(&doc2[..split], &mut out);
            m.feed(&doc2[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot2, "short/long split {split} diverged");
        }
    }

    #[test]
    fn esc_c0_before_string_opener_emits_reset_and_masks_later_secret() {
        let tok = "Pq9x.K2mW7pL4vR8tN3bY";
        let ps = PatternSet::build(&[SecretInput::value("TOK", tok)]);
        for c0 in [b'\n', b'\r', 0x07] {
            let mut doc = vec![0x1b, c0];
            doc.extend_from_slice(tok.as_bytes());
            doc.extend_from_slice(b" again ");
            doc.extend_from_slice(&tok.as_bytes()[..6]);
            doc.extend_from_slice(b"\x1b[31m");
            doc.extend_from_slice(&tok.as_bytes()[6..]);
            doc.extend_from_slice(b" end\n");
            let oneshot = mask_bytes(&ps, &doc);
            for split in 1..doc.len() {
                let mut m = Masker::new(Arc::clone(&ps));
                let mut out = Vec::new();
                m.feed(&doc[..split], &mut out);
                m.feed(&doc[split..], &mut out);
                m.finish(&mut out);
                assert_eq!(out, oneshot, "ESC+{c0:#x} split {split} diverged");
            }
        }

        // C0 inside StringEscape (`\x1b]0;\x1b\n...`) + 1-byte streaming.
        let ps2 = PatternSet::build(&[
            SecretInput::value("K1", "Psecret123456"),
            SecretInput::value("K2", "SECRETKEY999999"),
        ]);
        let mut m2 = Masker::new(Arc::clone(&ps2));
        let mut out2 = Vec::new();
        m2.feed(b"\x1b]0;\x1b\n\n\n\n\n", &mut out2);
        m2.feed(b"aSECRETKEY\x1b[31m999999\n", &mut out2);
        m2.finish(&mut out2);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            assert!(
                !text_in_reading(&out2, u, r)
                    .windows(15)
                    .any(|w| w == b"SECRETKEY999999"),
                "C0-in-StringEscape leaked in ({u},{r}): {out2:?}"
            );
        }

        let stream3 = b"\x9eZZZZZZZZZZ\x1b\x07Psecret123456ZZZZZZZZZZSECRETKEY\x1b[31m999999\n";
        let out3 = stream_with_chunks(&ps2, stream3, &[1]);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            assert!(
                !text_in_reading(&out3, u, r)
                    .windows(15)
                    .any(|w| w == b"SECRETKEY999999"),
                "1-byte ESC BEL P leaked in ({u},{r}): {out3:?}"
            );
        }
    }

    #[test]
    fn osc_to_non_osc_switch_and_stray_c2_trigger_divergence_rescan() {
        // OSC (`StringControl(true)`) switching to PM (`StringControl(false)`) inside a region.
        let ps1 = PatternSet::build(&[
            SecretInput::value("S0", "ABCDEFGHIJKL"),
            SecretInput::value("S1", "SECRETKEY999999"),
        ]);
        let out1 = mask_bytes(
            &ps1,
            b"\x1b]0;\x9cABCDEF\x1b^x\x9cGHIJKL\x07\x9eSECRETKEY\x1b[31m999999\n",
        );
        for (u, r) in [(false, false), (true, false), (true, true)] {
            assert!(
                !text_in_reading(&out1, u, r)
                    .windows(15)
                    .any(|w| w == b"SECRETKEY999999"),
                "OSC->PM switch leaked in ({u},{r}): {out1:?}"
            );
        }

        // Stray 0xC2 before a diverging masked region must not blind post-region rescan.
        let ps2 = PatternSet::build(&[
            SecretInput::value("S0", "ABCDEFGHIJKLMNOP"),
            SecretInput::value("S1", "SECRETKEY999999"),
        ]);
        let out2 = mask_bytes(
            &ps2,
            b"\xc2ABCDEFGH\x1b[31\x9emIJKLMNOPSECRETKEY\x9b31m999999\n",
        );
        for (u, r) in [(false, false), (true, false), (true, true)] {
            assert!(
                !text_in_reading(&out2, u, r)
                    .windows(15)
                    .any(|w| w == b"SECRETKEY999999"),
                "stray 0xC2 blinded divergence in ({u},{r}): {out2:?}"
            );
        }
    }

    #[test]
    fn tail_mask_never_clobbers_subsequent_region_reset_or_loses_continuation() {
        // Case 1: Release::Masked emits tail mask before a diverging region.
        let ps1 = PatternSet::build(&[
            SecretInput::value("S0", "xxxx111122223333"),
            SecretInput::value("S1", "11112222xxxx"),
            SecretInput::value("S2", "SECRETKEY999999"),
        ]);
        let mut m1 = Masker::new(Arc::clone(&ps1));
        let mut o1 = Vec::new();
        m1.feed(b"xxxx1111\x1b^x\x9c2222xxxx", &mut o1);
        m1.release(Release::Masked, &mut o1);
        m1.feed(&vec![b'Z'; 2200], &mut o1);
        m1.feed(b"\x9eSECRETKEY\x1b[31m999999\n", &mut o1);
        m1.finish(&mut o1);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            assert!(
                !text_in_reading(&o1, u, r)
                    .windows(15)
                    .any(|w| w == b"SECRETKEY999999"),
                "tail mask clobbered region reset in ({u},{r})"
            );
        }

        // Case 2: Masked release during diverged-region rescan keeps continuation.
        let k0 = "]bX/X+Byy@ XXxb+0-ybb/1%x.]B1";
        let k1 = "^ 1A@%]B+]%Xx=xA";
        let ps2 = PatternSet::build(&[SecretInput::value("K0", k0), SecretInput::value("K1", k1)]);
        let mut doc2 = vec![0x1b];
        doc2.extend_from_slice(k0.as_bytes());
        doc2.extend_from_slice(&k1.as_bytes()[..7]);
        doc2.extend_from_slice(b"\x9d0;x\x9c");
        doc2.extend_from_slice(&k1.as_bytes()[7..]);
        doc2.extend_from_slice(b" end");
        let mut m2 = Masker::new(Arc::clone(&ps2));
        let mut o2 = Vec::new();
        m2.feed(&doc2[..1], &mut o2);
        m2.feed(&doc2[1..31], &mut o2);
        m2.release(Release::Masked, &mut o2);
        m2.feed(&doc2[31..], &mut o2);
        m2.finish(&mut o2);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&o2, u, r);
            assert!(
                !rendered.windows(8).any(|w| w == &k1.as_bytes()[8..]),
                "diverged rescan release leaked K1 in ({u},{r}): {o2:?} -> {rendered:?}"
            );
        }

        // Case 3: already_covered region swallowing PM terminator still resets to Ground.
        let ps3 = PatternSet::build(&[SecretInput::value("S0", "ABCDEFGHIJKL")]);
        let mut m3 = Masker::new(Arc::clone(&ps3));
        let mut o3 = Vec::new();
        m3.feed(b"\x1b^xx\x9cABCDEF", &mut o3);
        m3.release(Release::Masked, &mut o3);
        m3.feed(b"\x1b\\GHIJKL visible_after_pm\n", &mut o3);
        m3.finish(&mut o3);
        assert!(
            text_in_reading(&o3, false, false).ends_with(b" visible_after_pm\n"),
            "already_covered region left PM open: {o3:?}"
        );
    }

    #[test]
    fn min_hold_raw_prefix_before_escape_and_long_osc_short_prefix_never_leak() {
        // Short 1-3 byte prefix before a >2 KiB OSC followed by remainder in 512 B chunks.
        let key = synthetic_stripe_key();
        let ps = PatternSet::build(&[SecretInput::value("STRIPE", key.as_bytes())]);
        let mut long_osc = key.as_bytes()[..3].to_vec();
        long_osc.extend_from_slice(b"\x1b]0;");
        long_osc.extend(std::iter::repeat_n(b'A', 3000));
        long_osc.push(0x07);
        long_osc.extend_from_slice(&key.as_bytes()[3..]);
        long_osc.push(b'\n');
        let out = stream_with_chunks(&ps, &long_osc, &[512]);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&out, u, r);
            assert!(
                !rendered
                    .windows(key.len() - 3)
                    .any(|w| w == &key.as_bytes()[3..]),
                "3-byte prefix + >2 KiB OSC leaked in ({u},{r})"
            );
        }

        // Interactive min_hold=4 with 1-byte echoed prefix before PM opener.
        let ps2 = PatternSet::build(&[SecretInput::value("K0", "yy]AB0zAX")]);
        let mut m2 = Masker::new(Arc::clone(&ps2));
        m2.set_min_hold(MIN_PATTERN_BYTES);
        let mut o2 = Vec::new();
        m2.feed(b"y\x1b^x\x9cy]AB0zAX", &mut o2);
        m2.release(Release::Raw, &mut o2);
        m2.feed(b"\x1b[31\x9emy]AB0zAX\n", &mut o2);
        m2.finish(&mut o2);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            assert!(
                !text_in_reading(&o2, u, r)
                    .windows(9)
                    .any(|w| w == b"yy]AB0zAX"),
                "min_hold raw prefix leaked in ({u},{r}): {o2:?}"
            );
        }
    }

    #[test]
    fn diverging_gap_esc_backup_sgr_reemit_stale_bridge_and_dcs_absorption() {
        // Gap-scan hold right after 0x1b stays chunk-invariant.
        let ps1 = PatternSet::build(&[
            SecretInput::value("S0", "ABCDEFGHIJKL"),
            SecretInput::value("S1", "MNOPQRSTUVWX"),
        ]);
        let in1 = b"ABCDEF\x1b^x\x9cGHIJKL foo\x1bMNOPQRSTUVWX\n";
        let one1 = mask_bytes(&ps1, in1);
        let mut m1 = Masker::new(Arc::clone(&ps1));
        let mut chk1 = Vec::new();
        m1.feed(&in1[..26], &mut chk1);
        m1.feed(&in1[26..], &mut chk1);
        m1.finish(&mut chk1);
        assert_eq!(chk1, one1, "gap-scan ESC backup diverged");

        // Validated SGR inside a post-divergence region matches in one-shot and chunked.
        let ps2 = PatternSet::build(&[SecretInput::value("K1", "1BaB]^/-ay")]);
        let in2 = b"1BaB]^/\x1b^x\x9c-ay 1Ba\x1b[31mB]^/-ay\n";
        assert_eq!(stream_with_chunks(&ps2, in2, &[1]), mask_bytes(&ps2, in2));

        // Second DCS ESC absorption after a diverging first DCS matches in one-shot and chunked.
        let ps3 = PatternSet::build(&[SecretInput::value("S0", "Pa]0")]);
        let in3 = b"\x1bPa]0:[1\x8aP\x07\x00\x1bPa]0:[1\x8aa]0";
        assert_eq!(
            stream_with_chunks(&ps3, in3, &[3, 7, 1]),
            mask_bytes(&ps3, in3)
        );

        // Stale Esc state after a region swallows `\x1b` must not produce phantom
        // matches in one-shot that differ from chunked streaming.
        let ps3b = PatternSet::build(&[SecretInput::value("S0", b"\0\0\0\0")]);
        let in3b = b"\0\0\0\0\0\0\0\0\x1b\0\x05\0\0\0U\0U\0UU\0\0\0\0";
        assert_eq!(
            stream_with_chunks(&ps3b, in3b, &[5, 1, 1]),
            mask_bytes(&ps3b, in3b)
        );

        // Short word-boundary secret after C1 escape survives chunk boundary right before it.
        let ps4 = PatternSet::build(&[SecretInput::value("PIN", "b1a11011")]);
        for c1 in [&b"\x9b31m"[..], &b"\xc2\x9b31m"[..]] {
            let mut in4 = b"pin=".to_vec();
            in4.extend_from_slice(c1);
            in4.extend_from_slice(b"\x1b[0mb1a11011 ok");
            let one4 = mask_bytes(&ps4, &in4);
            for split in 1..in4.len() {
                let mut m4 = Masker::new(Arc::clone(&ps4));
                let mut out4 = Vec::new();
                m4.feed(&in4[..split], &mut out4);
                m4.feed(&in4[split..], &mut out4);
                m4.finish(&mut out4);
                assert_eq!(out4, one4, "C1 left-context split {split} diverged");
            }
        }

        // Trickled 1-byte + SGR + Release::Raw does not repeat `[hidden:TOK]` per byte.
        let tok = "Zq9xK2mW7pL4vR8tN3bYa";
        let ps5 = PatternSet::build(&[SecretInput::value("TOK", tok)]);
        let mut m5 = Masker::new(Arc::clone(&ps5));
        let mut o5 = Vec::new();
        for &b in tok.as_bytes() {
            m5.feed(&[b, 0x1b, b'[', b'1', b'm'], &mut o5);
            m5.release(Release::Raw, &mut o5);
        }
        m5.finish(&mut o5);
        let label_count = o5
            .windows(b"[hidden:TOK]".len())
            .filter(|w| *w == b"[hidden:TOK]")
            .count();
        assert!(
            label_count <= 1,
            "trickled SGR repeated label {label_count} times: {o5:?}"
        );
    }

    #[test]
    fn pem_padding_trailing_newline_json_nested_keys_b64_url_and_dedup_variants() {
        // PEM final line ending in `==` or `=` must be masked, not skipped as `KEY=VALUE`.
        let pem = concat!(
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7o4x2\n",
            "Zx9qLp4ssW0rdAbCdEfGhIjKlMnOpQ==\n",
            "-----END PRIVATE KEY-----\n"
        );
        let pem_single = concat!(
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7o4x2\n",
            "Zx9qLp4ssW0rdAbCdEfGhIjKlMnOpQ1=\n",
            "-----END PRIVATE KEY-----\n"
        );
        let key = synthetic_stripe_key();
        let b64_url_secret = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .encode("postgresql://app:p4ssW0rd-Zx9qL7@db.internal:5432/app")
        };
        let b64_json_secret = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .encode(r#"{"DATABASE_URL":"postgres://app:JsonB64Pass99@db.internal/app"}"#)
        };
        let b64_json_fallback = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(r#"{"type":"basic","pin":"123456"}"#)
        };
        let json_key_map =
            format!(r#"{{"{key}":true,"type":{{"private_key":"NestedUnderMetadata99"}}}}"#);

        let ps = PatternSet::build(&[
            SecretInput::value("TLS_KEY", pem),
            SecretInput::value("TLS_KEY2", pem_single),
            SecretInput::value("STRIPE_NL", format!("{key}\n")),
            SecretInput::value("STRIPE_CRLF", format!("{key}_2\r\n")),
            SecretInput::value("B64_URL", b64_url_secret),
            SecretInput::value("B64_JSON", b64_json_secret),
            SecretInput::value("B64_JSON_FB", b64_json_fallback),
            SecretInput::value("JSON_MAP", json_key_map),
            SecretInput::value("B64_DEDUP", "demoDemo12Z3c"),
        ]);

        assert_eq!(
            mask_str(&ps, "Zx9qLp4ssW0rdAbCdEfGhIjKlMnOpQ=="),
            "[hidden:TLS_KEY]"
        );
        assert_eq!(
            mask_str(&ps, "Zx9qLp4ssW0rdAbCdEfGhIjKlMnOpQ1="),
            "[hidden:TLS_KEY2]"
        );
        assert_eq!(
            mask_str(&ps, &format!("Authorization: Bearer {key} status=401")),
            "Authorization: Bearer [hidden:STRIPE_NL] status=401"
        );
        assert_eq!(
            mask_str(&ps, &format!("token={key}_2 ok")),
            "token=[hidden:STRIPE_CRLF] ok"
        );
        assert_eq!(
            mask_str(&ps, "password authentication failed: p4ssW0rd-Zx9qL7"),
            "password authentication failed: [hidden:B64_URL]"
        );
        assert_eq!(mask_str(&ps, "JsonB64Pass99"), "[hidden:B64_JSON]");
        assert!(
            mask_str(&ps, r#"{"type":"basic","pin":"123456"}"#).contains("[hidden:B64_JSON_FB]")
        );
        assert_eq!(mask_str(&ps, &key), "[hidden:STRIPE_NL]");
        assert_eq!(mask_str(&ps, "NestedUnderMetadata99"), "[hidden:JSON_MAP]");

        // Base64url widening masks the mixed `_` boundary char even when
        // standard and URL-safe cores are identical, leaving only the unrelated
        // `A=` suffix from the extra `0xf0` byte.
        let b64url_sample = {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE
                .encode([b"demoDemo12Z3c".as_slice(), &[0xf0]].concat())
        };
        assert_eq!(mask_str(&ps, &b64url_sample), "[hidden:B64_DEDUP]A=");

        // Deduplicated pattern takes the looser word_boundary flag regardless of input order.
        let ps_ab = PatternSet::build(&[
            SecretInput::value("A", "abcd/efg"),
            SecretInput::value("B", "postgres://u:abcd%2Fefg@db.example.com/app"),
        ]);
        let ps_ba = PatternSet::build(&[
            SecretInput::value("B", "postgres://u:abcd%2Fefg@db.example.com/app"),
            SecretInput::value("A", "abcd/efg"),
        ]);
        assert_eq!(mask_str(&ps_ab, "pw=Xabcd%2FefgX"), "pw=X[hidden:A]X");
        assert_eq!(mask_str(&ps_ba, "pw=Xabcd%2FefgX"), "pw=X[hidden:B]X");
    }

    #[test]
    fn post_divergence_gap_scan_splits_when_escape_precedes_region() {
        let ps = PatternSet::build(&[SecretInput::value("S0", b"\x00\x00\x00\x00")]);
        let doc: &[u8] = &[
            0x00, 0x00, 0x48, 0xff, 0xe3, 0x00, 0x1b, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x24,
            0x00, 0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xff, 0xe3, 0x00,
            0x1b, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00, 0x1b, 0x00, 0x10, 0x30,
        ];
        let oneshot = mask_bytes(&ps, doc);
        let by_one = stream_with_chunks(&ps, doc, &[1]);
        assert_eq!(by_one, oneshot);
        for split in 1..doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps));
            m.feed(&doc[..split], &mut out);
            m.feed(&doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot, "split={split}");
        }

        // Merged slot commit across a C0-in-ESC run masks the entire run
        // identically across all chunk boundaries without leaking a single byte.
        let mut merged_doc = vec![0x00; 8];
        merged_doc.push(0x1b);
        merged_doc.extend_from_slice(&[0x00; 20]);
        merged_doc.push(b'u');
        merged_doc.extend_from_slice(&[0x00; 7]);
        let oneshot_merged = mask_bytes(&ps, &merged_doc);
        assert_eq!(oneshot_merged, b"[hidden:S0]");
        assert_eq!(stream_with_chunks(&ps, &merged_doc, &[1]), oneshot_merged);
        for split in 1..merged_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps));
            m.feed(&merged_doc[..split], &mut out);
            m.feed(&merged_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_merged, "merged split={split}");
        }

        // UTF-8 lead byte after an ESC-ending match resyncs to Ground mode
        // without splitting the following ESC-bridged match in one-shot mode.
        let utf8_resync: &[u8] = &[
            0x04, 0x00, 0x00, 0x1b, 0x00, 0x00, 0x00, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x1b, 0x00, 0x00, 0x00, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x23,
        ];
        let oneshot_utf8 = mask_bytes(&ps, utf8_resync);
        assert_eq!(stream_with_chunks(&ps, utf8_resync, &[1]), oneshot_utf8);
        for split in 1..utf8_resync.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps));
            m.feed(&utf8_resync[..split], &mut out);
            m.feed(&utf8_resync[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_utf8, "utf8_resync split={split}");
        }

        // Stale pre-divergence DCS must not swallow a preceding word character
        // and manufacture a spurious word-boundary match right where CSI resets
        // that stale DCS back to Ground.
        let ps_wb = PatternSet::build(&[SecretInput::value("S0", b"Pa]0")]);
        let dcs_wb: &[u8] = b"\x1b\x00\x00Pa]0\x05\x07\x00o\x00\x00\xac\x000\x1b[1mPa]0 ";
        let oneshot_dcs_wb = mask_bytes(&ps_wb, dcs_wb);
        assert_eq!(
            stream_with_chunks(&ps_wb, dcs_wb, &[1, 8, 1]),
            oneshot_dcs_wb
        );
        for split in 1..dcs_wb.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_wb));
            m.feed(&dcs_wb[..split], &mut out);
            m.feed(&dcs_wb[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_dcs_wb, "dcs_wb split={split}");
        }

        // Chained ESC-ending matches inside a post-divergence gap must stop
        // before emitting commits derived from the second match's stale ESC.
        let chained_esc: &[u8] = b"\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00\x00U\x00U\x00U\x00UU\x00\x00\x00\x00\x04\x00";
        let oneshot_chained = mask_bytes(&ps, chained_esc);
        assert_eq!(stream_with_chunks(&ps, chained_esc, &[1]), oneshot_chained);
        for split in 1..chained_esc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps));
            m.feed(&chained_esc[..split], &mut out);
            m.feed(&chained_esc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_chained, "chained_esc split={split}");
        }

        // Draining past an earlier diverging region while keeping a later
        // diverging region's context bytes must advance `masked_non_ground_end`
        // to the kept region's end rather than 0.
        let ps_multi = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S3", b"\xff\nU\x00\x00\x00\x00 \x00"),
        ]);
        let drained_doc: &[u8] =
            b"\x00\x00\x00\x00\xb8\x00 \x00\x1b\x00\x04\x00\x00\x00\x00$\x00\x00\x00$\x00\x1b\x00\x04\x00\x00\x00\x00\x1b\x00\x00\x00\x00\x00\x00\x00";
        let oneshot_drained = mask_bytes(&ps_multi, drained_doc);
        assert_eq!(
            stream_with_chunks(&ps_multi, drained_doc, &[5, 1, 1]),
            oneshot_drained
        );
        for split in 1..drained_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_multi));
            m.feed(&drained_doc[..split], &mut out);
            m.feed(&drained_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_drained, "drained split={split}");
        }

        // A region contained inside an active OSC (entering and leaving the
        // same StringControl mode) must not split the post-divergence gap scan.
        let osc_skip_doc: &[u8] = b"\x04\x00\x00\x00\x00\x00\x00]\x00\x00\x00\x00\x1b\x00\x05\x04\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_osc_skip = mask_bytes(&ps, osc_skip_doc);
        assert_eq!(
            stream_with_chunks(&ps, osc_skip_doc, &[1]),
            oneshot_osc_skip
        );

        // Truncating a bridged slot commit at a diverging inner region must
        // snap back to the last visible text byte rather than swallowing the
        // inner NonText OSC region.
        let ps_osc_inner = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
        ]);
        let osc_inner_doc: &[u8] =
            b"]\x00\x00\x00\x00\x1b\x00\x05\x04\x00\x00\x00\x00\x1b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_osc_inner = mask_bytes(&ps_osc_inner, osc_inner_doc);
        assert_eq!(
            stream_with_chunks(&ps_osc_inner, osc_inner_doc, &[1]),
            oneshot_osc_inner
        );

        // Leading-ESC absorption must never steal an `0x1b` byte that already
        // belongs to the end of the immediately preceding masked region.
        let ps_esc_end = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00]"),
            SecretInput::value("S3", b"\x00\x00\x00\x1b"),
        ]);
        let esc_end_doc: &[u8] = b"\x00]\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x04\x00\x00]\x00\x00\x00\x00\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_esc_end = mask_bytes(&ps_esc_end, esc_end_doc);
        assert_eq!(
            stream_with_chunks(&ps_esc_end, esc_end_doc, &[1, 6, 5]),
            oneshot_esc_end
        );

        // An inner commit covered by the current split region must not abort
        // the post-divergence gap scan before it reaches subsequent gaps.
        let ps_inner_div = PatternSet::build(&[
            SecretInput::value("S0", b"\x00o\x00\x00"),
            SecretInput::value("S1", b"U]U\xff\xaeU\x04\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00]"),
            SecretInput::value("S3", b"\x00\x00\x00\x00"),
        ]);
        let inner_div_doc: &[u8] = b"\x05\x00\x1b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x1b\x00\xff\xff\xff\x1b\x00\x1b\x00\x05\x00\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_inner_div = mask_bytes(&ps_inner_div, inner_div_doc);
        assert_eq!(
            stream_with_chunks(&ps_inner_div, inner_div_doc, &[1, 5, 1]),
            oneshot_inner_div
        );

        // A stale pre-divergence slot partial must not poison `mask_hold` /
        // `max_text_partial` at EOF and erase subsequent distinct regions.
        let ps_stale_hold = PatternSet::build(&[
            SecretInput::value("S0", b"\xfe\xff<u"),
            SecretInput::value("S1", b"\x00\x00\x00\x00\x00\x04\x00\x00\x00"),
            SecretInput::value("S2", b"\x1b\x00\x00]"),
            SecretInput::value("S3", b"\x00\x00\x00\x00"),
        ]);
        let stale_hold_doc: &[u8] = b"\x00\xff<uU\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x1b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\xd1\x1b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\xd1\x00\x00\x00";
        let oneshot_stale_hold = mask_bytes(&ps_stale_hold, stale_hold_doc);
        assert_eq!(
            stream_with_chunks(&ps_stale_hold, stale_hold_doc, &[1, 1, 5]),
            oneshot_stale_hold
        );

        // Truncating a bridged slot commit at an inner diverging region must
        // revalidate the pre-divergence prefix rather than turning a 3-byte
        // partial before the region into a fabricated mask.
        let ps_reval = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\xff\xff\xff"),
            SecretInput::value("S3", b"\xff\x00\x1b\x00"),
        ]);
        let reval_doc: &[u8] = b"\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00\x00U\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05";
        let oneshot_reval = mask_bytes(&ps_reval, reval_doc);
        assert_eq!(
            stream_with_chunks(&ps_reval, reval_doc, &[6, 1, 1]),
            oneshot_reval
        );

        // A bridged commit spanning an OSC opened after an earlier diverging
        // match must be truncated identically whether scanned in a live slot or
        // in a post-divergence Ground gap scan, including when the OSC region
        // reaches the end of the current buffer.
        let ps_gap_bridge = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"UaX\x1b\x00\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x1b\x00\x05"),
            SecretInput::value("S3", b"\x00\x00\x00\x1b"),
        ]);
        let gap_bridge_doc: &[u8] = b"\x00\x00Z\x00\x00\x00\x00\x1b\x00\x05\xfb\xff\xff\\\x00\x04\x00\x00]\x00\x00\x00\x17\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        for doc in [
            gap_bridge_doc,
            &gap_bridge_doc[..40],
            &gap_bridge_doc[23..],
            &gap_bridge_doc[23..40],
        ] {
            let oneshot = mask_bytes(&ps_gap_bridge, doc);
            assert_eq!(stream_with_chunks(&ps_gap_bridge, doc, &[1]), oneshot);
            for split in 1..doc.len() {
                let mut out = Vec::new();
                let mut m = Masker::new(Arc::clone(&ps_gap_bridge));
                m.feed(&doc[..split], &mut out);
                m.feed(&doc[split..], &mut out);
                m.finish(&mut out);
                assert_eq!(out, oneshot, "gap_bridge len={} split={split}", doc.len());
            }
        }

        // A raw-C1 match that starts before an OSC opener (`0x9d`) and has no
        // standalone match before an inner ESC-only commit must not be dropped
        // by that inner commit.
        let ps_raw_c1_span = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x1e"),
            SecretInput::value("S1", b"\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00]"),
            SecretInput::value("S3", b"R\x00\x00\x00"),
        ]);
        let raw_c1_span_doc: &[u8] = b"\xff\x00\x1b\x00\x00\x1b\x00\x00\x05\x00\x00:\x00\x00\x00\x00]\x00\x9d\x00\x00\x1b\x00\x00\x00]\x1b\x05\x00\x00U\x00\x00\x00\x00\x00\x00l\x01\x00\x1b\x00\x05";
        let oneshot_raw_c1_span = mask_bytes(&ps_raw_c1_span, raw_c1_span_doc);
        assert_eq!(
            stream_with_chunks(&ps_raw_c1_span, raw_c1_span_doc, &[9, 24, 1]),
            oneshot_raw_c1_span
        );
        for split in 1..raw_c1_span_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_raw_c1_span));
            m.feed(&raw_c1_span_doc[..split], &mut out);
            m.feed(&raw_c1_span_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_raw_c1_span, "raw_c1_span split={split}");
        }

        // A raw-C1 match starting before `0x9d` must also stay invariant under
        // 1-byte chunking when an ESC-only match inside the OSC overlaps it.
        let ps_raw_c1_1b = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x1e"),
            SecretInput::value("S1", b"\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00\x00"),
            SecretInput::value("S3", b"\x00]\x00R"),
        ]);
        let raw_c1_1b_doc: &[u8] = b"\xff\xff\x00\xff\x00+\x00\x00\x1b\x00\x05\x00\x00:\x00\x00\x00\x00]\x00\x9d\x00\x00\x1b\x00\x00\x00(]\x1b\x05\x00\x00U\x00\x00\x00\x00\x00\x00l\x01\x00\x1b\x00\x00\x05";
        let oneshot_raw_c1_1b = mask_bytes(&ps_raw_c1_1b, raw_c1_1b_doc);
        assert_eq!(
            stream_with_chunks(&ps_raw_c1_1b, raw_c1_1b_doc, &[1]),
            oneshot_raw_c1_1b
        );

        // Soft-splitting a slot commit across a StringControl boundary must
        // only happen when the pre-split match actually diverged to Ground.
        let ps_non_div_pre = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x1e"),
            SecretInput::value("S1", b"\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00\x00"),
            SecretInput::value("S3", b"\x00]\x00\x00"),
        ]);
        let non_div_pre_doc: &[u8] = b"\xff\x00\xff\x00+\x00\x00\x1b\x00\x05\x00\x00:\x00\x00\x00\x00]\x00\x9d\x00\x00\x1b\x00\x00\x00(]\x1b\x05\x00\x00U\x00\x00\x00\x00\x00\x00l\x01\x00\x1b\x00\x00\x05";
        let oneshot_non_div_pre = mask_bytes(&ps_non_div_pre, non_div_pre_doc);
        assert_eq!(
            stream_with_chunks(&ps_non_div_pre, non_div_pre_doc, &[12, 1, 1]),
            oneshot_non_div_pre
        );

        // Soft-splitting at a diverging inner region must also trigger when the
        // inner region begins in `Esc` (right at the `]` OSC opener) and the
        // pre-split match itself diverged into `Esc`.
        let ps_esc_split = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x04\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00\x00"),
            SecretInput::value("S3", b"\x00\x1b\x00\x05"),
        ]);
        let esc_split_doc: &[u8] =
            b"\x00\x00\x00\x00\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_esc_split = mask_bytes(&ps_esc_split, esc_split_doc);
        assert_eq!(
            stream_with_chunks(&ps_esc_split, esc_split_doc, &[5, 1, 1]),
            oneshot_esc_split
        );
        for split in 1..esc_split_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_esc_split));
            m.feed(&esc_split_doc[..split], &mut out);
            m.feed(&esc_split_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_esc_split, "esc_split split={split}");
        }

        // Soft-splitting must not chop off a visible text byte shared between
        // an ESC-stripped commit and an overlapping raw commit that enters OSC
        // on the following byte.
        let ps_shared_text = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"\x00]\x00\x00"),
            SecretInput::value("S2", b"\x00\xff\xff\xff"),
            SecretInput::value("S3", b"\xff\x00\x1b\x00"),
        ]);
        let shared_text_doc: &[u8] = b"\x00\x1b\x00\x05\x00\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00=\x00\x1b\x00\x05\x00\x00\x00U\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05";
        let oneshot_shared_text = mask_bytes(&ps_shared_text, shared_text_doc);
        assert_eq!(
            stream_with_chunks(&ps_shared_text, shared_text_doc, &[6, 1, 1]),
            oneshot_shared_text
        );
        for split in 1..shared_text_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_shared_text));
            m.feed(&shared_text_doc[..split], &mut out);
            m.feed(&shared_text_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_shared_text, "shared_text split={split}");
        }

        // When an inner raw match merged a complete pre-exit OSC match with a
        // later match in one-shot, a bridged slot commit whose pre-OSC prefix
        // is not itself a match must still be dropped identically to chunked.
        let merged_inner_doc: &[u8] =
            b"\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_merged_inner = mask_bytes(&ps_esc_split, merged_inner_doc);
        assert_eq!(
            stream_with_chunks(&ps_esc_split, merged_inner_doc, &[5, 1, 1]),
            oneshot_merged_inner
        );
        for split in 1..merged_inner_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_esc_split));
            m.feed(&merged_inner_doc[..split], &mut out);
            m.feed(&merged_inner_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_merged_inner, "merged_inner split={split}");
        }

        // A region entered in CSI that closes back to Ground does not diverge
        // from its post-mask Ground state and must not split the gap scan
        // across adjacent regions.
        let csi_ground_doc: &[u8] = b"\x1b\x05\x00\x1b\x00\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00]\x1b[\x00\x00\x00]\x00\x00\x00\x00\x02\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_csi_ground = mask_bytes(&ps_inner_div, csi_ground_doc);
        assert_eq!(
            stream_with_chunks(&ps_inner_div, csi_ground_doc, &[10, 1, 5]),
            oneshot_csi_ground
        );
        for split in 1..csi_ground_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_inner_div));
            m.feed(&csi_ground_doc[..split], &mut out);
            m.feed(&csi_ground_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_csi_ground, "csi_ground split={split}");
        }

        // Overlapping ESC-stripped and raw matches separated across a chunk
        // boundary must coalesce identically to one-shot.
        let overlap_esc_raw_doc: &[u8] = b"\x00\x00\x10\x00\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x05\x04\x00\x00]\x00\x00\x10\x00\x00\x00\x1b\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_overlap_esc_raw = mask_bytes(&ps_esc_split, overlap_esc_raw_doc);
        assert_eq!(
            stream_with_chunks(&ps_esc_split, overlap_esc_raw_doc, &[5, 1, 1]),
            oneshot_overlap_esc_raw
        );
        for split in 1..overlap_esc_raw_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_esc_split));
            m.feed(&overlap_esc_raw_doc[..split], &mut out);
            m.feed(&overlap_esc_raw_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(
                out, oneshot_overlap_esc_raw,
                "overlap_esc_raw split={split}"
            );
        }

        // At EOF/flush, a stale slot partial that reaches into an earlier
        // diverging region (which ends strictly before `len`) must be dropped
        // so it cannot force `Release::Masked` and erase the post-region tail.
        let ps_stale_eof = PatternSet::build(&[
            SecretInput::value("S0", b"\xfe\xff<u"),
            SecretInput::value("S1", b"\x00\x00\x00\x00\x00\x04\x00\x00\x00"),
            SecretInput::value("S2", b"\x1b\x00\x00]"),
            SecretInput::value("S3", b"\x00\x00\x00U"),
        ]);
        let stale_eof_doc: &[u8] = b"\x00\x04\x00\x00\x00\x00\x1b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\xd1\x1b\x00\x00]\x00\x00\x00\x00\x1b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\xd1\x00\x00\x00";
        let oneshot_stale_eof = mask_bytes(&ps_stale_eof, stale_eof_doc);
        assert_eq!(
            stream_with_chunks(&ps_stale_eof, stale_eof_doc, &[1]),
            oneshot_stale_eof
        );
        for split in 1..stale_eof_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_stale_eof));
            m.feed(&stale_eof_doc[..split], &mut out);
            m.feed(&stale_eof_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_stale_eof, "stale_eof split={split}");
        }

        // Raw-C1 APC (`0x9f`) containing a non-diverging raw match (`APC -> APC`)
        // must not force-split a bridging raw-C1 commit when chunked by 1 byte.
        let ps_apc_9f = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"U]UUUu:\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00\x00"),
            SecretInput::value("S3", b"\x00UUu:\x00\x00\x00\x00"),
        ]);
        let apc_9f_doc: &[u8] =
            b"\x00\x00\x04\x00\x00\x00\x00\x00\x9f\x00\x00\x00\x00\x00\x1b\x00UUUu:\x00\x00\x00\x00=\xff\xff\xff\xff\xff\xff\x00\x04\x00\x00";
        let oneshot_apc_9f = mask_bytes(&ps_apc_9f, apc_9f_doc);
        assert_eq!(
            stream_with_chunks(&ps_apc_9f, apc_9f_doc, &[1]),
            oneshot_apc_9f
        );
        for split in 1..apc_9f_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_apc_9f));
            m.feed(&apc_9f_doc[..split], &mut out);
            m.feed(&apc_9f_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_apc_9f, "apc_9f split={split}");
        }

        // A raw-C1 commit whose tail past an overlapping inner raw match is
        // plain identical text in both `Esc` and `Ground` must not be dropped
        // when chunked before the inner raw match finishes growing.
        let ps_plain_tail = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x1e"),
            SecretInput::value("S1", b"\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\xff\x00\x1b"),
            SecretInput::value("S3", b"\x00\x1b\x00\x00"),
        ]);
        let plain_tail_doc: &[u8] = b"\x00\x00\x00\x00]\x00\x9d\x00\x00\x1b\x00\x00\x00\x00\x00\x00\x00 U\x00\x00\x00\x00\x00\x00l\x01\x00\x1b\x00\x05";
        let plain_tail_short_x: &[u8] = b"\x00\x00\x00\x00]\x00\x9d\x00\x00\x1b\x00\x00\x00x";
        for doc in [plain_tail_doc, plain_tail_short_x] {
            let oneshot = mask_bytes(&ps_plain_tail, doc);
            assert_eq!(stream_with_chunks(&ps_plain_tail, doc, &[6, 1, 1]), oneshot);
            for split in 1..doc.len() {
                let mut out = Vec::new();
                let mut m = Masker::new(Arc::clone(&ps_plain_tail));
                m.feed(&doc[..split], &mut out);
                m.feed(&doc[split..], &mut out);
                m.finish(&mut out);
                assert_eq!(out, oneshot, "plain_tail len={} split={split}", doc.len());
            }
        }

        // A stray `0xc2` immediately after `ESC <C0>*` and before a masked
        // region leaves the UTF-8 C1 reading in `Esc { pending_c2: true }` even
        // when `has_utf8_c1` is false, so `\x1b\\` must still be emitted across
        // chunkings.
        let esc_c2_doc: &[u8] = b"\x00\x1b\x00\x05\x00\x00\x00\x00\x00_\x1b\x00\x00\x01\xc2\x00\x00\x00\x00\x00\x00 \x00\x00\xc8\x00\x00=\x00\x1b\x00\x05\x00\x00\x00U\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05";
        let oneshot_esc_c2 = mask_bytes(&ps_shared_text, esc_c2_doc);
        assert_eq!(
            stream_with_chunks(&ps_shared_text, esc_c2_doc, &[6, 1, 1]),
            oneshot_esc_c2
        );
        for split in 1..esc_c2_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_shared_text));
            m.feed(&esc_c2_doc[..split], &mut out);
            m.feed(&esc_c2_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_esc_c2, "esc_c2 split={split}");
        }

        // An overlapping raw commit that starts on a visible text byte in `Esc`
        // and immediately enters an OSC with a diverging raw subcommit must
        // drop a bridged slot commit identically in one-shot and 1-byte chunks.
        let ps_text_into_osc = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x1b\x00"),
            SecretInput::value("S1", b"\x04\x00\x00\x10]\x1b\x00\x00\x04"),
            SecretInput::value("S2", b"\x00]\x00\x00"),
            SecretInput::value("S3", b"\x00\x00\x00\x00"),
        ]);
        let text_into_osc_doc: &[u8] =
            b"\x00\x05\x04\x00\x00\x10]\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_text_into_osc = mask_bytes(&ps_text_into_osc, text_into_osc_doc);
        assert_eq!(
            stream_with_chunks(&ps_text_into_osc, text_into_osc_doc, &[1]),
            oneshot_text_into_osc
        );
        for split in 1..text_into_osc_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_text_into_osc));
            m.feed(&text_into_osc_doc[..split], &mut out);
            m.feed(&text_into_osc_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_text_into_osc, "text_into_osc split={split}");
        }

        // An intermediate ESC-ending commit already wholly covered by an
        // existing Ground->Ground region must not abort the post-divergence
        // gap scan before it reaches later escape-spanning matches.
        let ps_covered_inner = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S3", b"\x1b\x00\x055"),
        ]);
        let covered_inner_doc: &[u8] = b"]\x18\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00\x00\x00\x00\x1b\x00\x055\x04\x00\x00\x10]\x18\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_covered_inner = mask_bytes(&ps_covered_inner, covered_inner_doc);
        assert_eq!(
            stream_with_chunks(&ps_covered_inner, covered_inner_doc, &[5, 1, 1]),
            oneshot_covered_inner
        );
        for split in 1..covered_inner_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_covered_inner));
            m.feed(&covered_inner_doc[..split], &mut out);
            m.feed(&covered_inner_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_covered_inner, "covered_inner split={split}");
        }

        // Evaluating stale spans from right to left keeps an earlier inner span
        // from over-truncating a plain middle segment once a later stale span
        // has already trimmed the commit's non-plain tail.
        let ps_rev_stale = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"U]U\xff\xaeU\x04\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00]"),
            SecretInput::value("S3", b"\x00\x00\x00\x1b"),
        ]);
        let rev_stale_doc: &[u8] = b"\x00]\x00\x00\x00\x00\x00\x00\x00%\x00\x00\x1b\x00\x05\x04\x00\x00]\x00\x00\x00\x00\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x00 \x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_rev_stale = mask_bytes(&ps_rev_stale, rev_stale_doc);
        assert_eq!(
            stream_with_chunks(&ps_rev_stale, rev_stale_doc, &[1, 6, 5]),
            oneshot_rev_stale
        );
        for split in 1..rev_stale_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_rev_stale));
            m.feed(&rev_stale_doc[..split], &mut out);
            m.feed(&rev_stale_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_rev_stale, "rev_stale split={split}");
        }

        // Post-divergence gap scans extend through trailing C0 text bytes after
        // an Esc-ending split region so a cross-OSC raw-C1 match is not severed
        // when chunked before the split region finishes growing.
        let ps_c48 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x1e"),
            SecretInput::value("S1", b"\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\xff\x00\x1b"),
            SecretInput::value("S3", b"\x00\x1b\x00\x00"),
        ]);
        let c48_doc: &[u8] = b"\x00\x00\x00\x00l\x01\x00\x1b\x00\x00\x00\x00]\x00\x9d\x00\x00\x1b\x00\x00\x00\x00\x00\x00\x00 T\x00\x00\x00\x00\x00\x00l\x01\x00\x1b\x00\x05";
        let oneshot_c48 = mask_bytes(&ps_c48, c48_doc);
        assert_eq!(
            stream_with_chunks(&ps_c48, c48_doc, &[6, 1, 1]),
            oneshot_c48
        );
        for split in 1..c48_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c48));
            m.feed(&c48_doc[..split], &mut out);
            m.feed(&c48_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c48, "c48 split={split}");
        }

        // A gap-scan commit starting inside a diverging ESC region and bridging
        // into trailing C0 bytes must be dropped symmetrically with slot stale
        // commit filtering so one-shot and chunked outputs match.
        let ps_c49 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"U]U\x7f.U\x04\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00]"),
            SecretInput::value("S3", b"\x00\x00\x00\x1b"),
        ]);
        let c49_doc: &[u8] = b"\x00]\x00\x00U\x04\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x04\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00 \x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c49 = mask_bytes(&ps_c49, c49_doc);
        assert_eq!(
            stream_with_chunks(&ps_c49, c49_doc, &[1, 6, 5]),
            oneshot_c49
        );
        for split in 1..c49_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c49));
            m.feed(&c49_doc[..split], &mut out);
            m.feed(&c49_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c49, "c49 split={split}");
        }

        // When one reading discovers a new diverging commit during a gap scan,
        // another reading whose state at that commit's end is non-Ground must
        // not emit later commits from the same unsplit gap before the next pass
        // resets to Ground at the diverging commit.
        let ps_c50 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x1e"),
            SecretInput::value("S1", b"\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00]"),
            SecretInput::value("S3", b"R\x00\x1f\x00"),
        ]);
        let c50_doc: &[u8] = b"@\xff\x00\x1b\x00\x00\x1b\x00\x00\x05\x00\x00:\x00\x00\x00\x00]\x00\x9d\x00\x00\x1b\x1b\x00\x00\x05\x00\x00]\x00U\x00\x00\x00\x00\x00\x00l\x01\x00\x1b\x00\x00\x00\x05";
        let oneshot_c50 = mask_bytes(&ps_c50, c50_doc);
        assert_eq!(
            stream_with_chunks(&ps_c50, c50_doc, &[1, 16, 16]),
            oneshot_c50
        );
        for split in 1..c50_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c50));
            m.feed(&c50_doc[..split], &mut out);
            m.feed(&c50_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c50, "c50 split={split}");
        }

        let ps_c51 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\xff\xff\xff"),
            SecretInput::value("S3", b"\xff\x00\x1b\x00"),
        ]);
        let c51_doc: &[u8] = b"\xff\xff\x00\xff\x00\x1b\x00\x05\x00\x00\x00\x00\x05\x00\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00\x00U\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05";
        let oneshot_c51 = mask_bytes(&ps_c51, c51_doc);
        assert_eq!(stream_with_chunks(&ps_c51, c51_doc, &[1]), oneshot_c51);
        for split in 1..c51_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c51));
            m.feed(&c51_doc[..split], &mut out);
            m.feed(&c51_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c51, "c51 split={split}");
        }

        let ps_c52 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"UaX\x1b\x00\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x1b\x00\x00"),
            SecretInput::value("S3", b"\x1e\x00\x00\x00"),
        ]);
        let c52_doc: &[u8] = b"\xff\x00\x1b\x00\x00\x1b\x00\x00\x00\x00\x00\x00\xff\\\x00\x04\x00\x00]\x00\x00\x00\x17\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c52 = mask_bytes(&ps_c52, c52_doc);
        for split in 1..c52_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c52));
            m.feed(&c52_doc[..split], &mut out);
            m.feed(&c52_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c52, "c52 split={split}");
        }
        assert_eq!(stream_with_chunks(&ps_c52, c52_doc, &[1]), oneshot_c52);

        let ps_c53 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"UaX\x1b\x00\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x1b\x00\x00"),
            SecretInput::value("S3", b"\x1e\x00\x00\x00"),
        ]);
        let c53_doc: &[u8] = b"\xff\x00N\x00\x00\x1b\x00\x00\x00\x00\x00\x00\xff\x00\x04\x00\\\x00]\x00\x00\x00\x17\x00\x00]\x00\x1b\x00\x00\x00\x00\x00@\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c53 = mask_bytes(&ps_c53, c53_doc);
        for split in 1..c53_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c53));
            m.feed(&c53_doc[..split], &mut out);
            m.feed(&c53_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c53, "c53 split={split}");
        }
        assert_eq!(stream_with_chunks(&ps_c53, c53_doc, &[1]), oneshot_c53);

        let ps_c54 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\xff\xff\xff"),
            SecretInput::value("S3", b"!\x04\x00\x00"),
        ]);
        let c54_doc: &[u8] = b"]\x00\x00\x00\x00\x1b\x00\x05\x04\x00\x00\x00\x00\x9b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c54 = mask_bytes(&ps_c54, c54_doc);
        for split in 1..c54_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c54));
            m.feed(&c54_doc[..split], &mut out);
            m.feed(&c54_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c54, "c54 split={split}");
        }
        assert_eq!(stream_with_chunks(&ps_c54, c54_doc, &[1]), oneshot_c54);

        let ps_c55 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"Ua/X\x1b\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x1b\x00"),
            SecretInput::value("S3", b"\x00\x1e\x00\x00"),
        ]);
        let c55_doc: &[u8] = b"\x00\x00\x00\x00H\x00\x1b\x00\x00\x00\x00\x00\x05UaX\x1b\x00\x00U\x00\x00\x00\x00\x1b\x00\x00\x00\x1e\x00\x00\x00\x00\x00\x00\x00\x00";
        let oneshot_c55 = mask_bytes(&ps_c55, c55_doc);
        for split in 1..c55_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c55));
            m.feed(&c55_doc[..split], &mut out);
            m.feed(&c55_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c55, "c55 split={split}");
        }
        assert_eq!(stream_with_chunks(&ps_c55, c55_doc, &[1]), oneshot_c55);

        let ps_c56 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"\x1b\x00\x05\x00"),
            SecretInput::value("S3", b"]\x1b[\x00"),
        ]);
        let c56_doc: &[u8] = b"]\x1b\x00]\x1b[\x00\x00\x05\x00\x00]\x1b\x00\x00_\x00\x00\x00\x9b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c56 = mask_bytes(&ps_c56, c56_doc);
        for split in 1..c56_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c56));
            m.feed(&c56_doc[..split], &mut out);
            m.feed(&c56_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c56, "c56 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c56, c56_doc, &[1, 6, 1]),
            oneshot_c56
        );

        let ps_c57 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00'0"),
            SecretInput::value("S1", b"\x00]\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00\x00"),
            SecretInput::value("S3", b"\x00\x00\x1b\x00"),
        ]);
        let c57_doc: &[u8] = b"]\x1b\x00\x00\x00]\x00\x00\x00\x00\x1b\x00\x00\x00\x00\x00\x00j\x00\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c57 = mask_bytes(&ps_c57, c57_doc);
        for split in 1..c57_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c57));
            m.feed(&c57_doc[..split], &mut out);
            m.feed(&c57_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c57, "c57 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c57, c57_doc, &[6, 5, 1]),
            oneshot_c57
        );

        let ps_c58 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"U]U\xff\xaeU\x04\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00]"),
            SecretInput::value("S3", b" \x00\x00\x1b"),
        ]);
        let c58_doc: &[u8] = b"\x00\x00\x00\x05\x04\x00\x00]\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x90 \x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c58 = mask_bytes(&ps_c58, c58_doc);
        for split in 1..c58_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c58));
            m.feed(&c58_doc[..split], &mut out);
            m.feed(&c58_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c58, "c58 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c58, c58_doc, &[1, 6, 5]),
            oneshot_c58
        );

        let ps_c59 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"\x1b\x00\x05\x00"),
            SecretInput::value("S3", b"]\x00\x1b\x00"),
        ]);
        let c59_doc: &[u8] = b"\x1b[\x00\x00\x05\x00\x00]\x1b\x00]\x1b\x1b\x00\x00_\x00\x00\x00\x9b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c59 = mask_bytes(&ps_c59, c59_doc);
        for split in 1..c59_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c59));
            m.feed(&c59_doc[..split], &mut out);
            m.feed(&c59_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c59, "c59 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c59, c59_doc, &[6, 1, 1]),
            oneshot_c59
        );

        let ps_c60 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x04\x00"),
            SecretInput::value("S1", b"]\x00\x00\x10"),
            SecretInput::value("S2", b"\x00\x00\x00\x00"),
            SecretInput::value("S3", b"\x00\x1b\x00\x05"),
        ]);
        let c60_doc: &[u8] = b"\x00\x00\x10\x00\x00\x00\x1b\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x05\x04\x00\x00]\x00\x00\x10\x00\x00\x00\xe6\x09\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c60 = mask_bytes(&ps_c60, c60_doc);
        for split in 1..c60_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c60));
            m.feed(&c60_doc[..split], &mut out);
            m.feed(&c60_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c60, "c60 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c60, c60_doc, &[5, 1, 1]),
            oneshot_c60
        );

        let ps_c61 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"\x00\x00\x01\x09"),
            SecretInput::value("S2", b"\x1b\x00\x05\x00"),
            SecretInput::value("S3", b"]\x1b[\x00"),
        ]);
        let c61_doc: &[u8] = b"]\x1b\x00]\x1b[\x00\x00\x05\x00\x00]\x1b\x00\x00_\x00\x00\x00\x9b\x00\x00]\x00\x00\x00]\x1b[\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c61 = mask_bytes(&ps_c61, c61_doc);
        for split in 1..c61_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c61));
            m.feed(&c61_doc[..split], &mut out);
            m.feed(&c61_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c61, "c61 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c61, c61_doc, &[1, 6, 1]),
            oneshot_c61
        );

        let ps_c62 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"\x1b\x00\x05\x00"),
            SecretInput::value("S3", b"]\x1b[\x00"),
        ]);
        let c62_doc: &[u8] = b"]\x1b\x00]\x1b['\x00\x05\x00\x00]\x1b\x00\x00_\x00\x00\x00\x9b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x1b\x00\x05\x00\x00";
        let oneshot_c62 = mask_bytes(&ps_c62, c62_doc);
        for split in 1..c62_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c62));
            m.feed(&c62_doc[..split], &mut out);
            m.feed(&c62_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c62, "c62 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c62, c62_doc, &[1, 6, 1]),
            oneshot_c62
        );

        let ps_c63 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x1e"),
            SecretInput::value("S1", b"\x00\x00\x00\x00"),
            SecretInput::value("S2", b"]\x00\x00]"),
            SecretInput::value("S3", b"R\x00\x00\x00"),
        ]);
        let c63_doc: &[u8] = b"\xff\x00\x1b\x00\x00\x1b\x00\x00\x05\x00\x00:\x00\x00\x00\x00]\x00\x9d\x00\xd8\x1b\x00\x00\x00]\xf2\x05\x00\x00U\x00\x00\x00\x00\x1e\x00\x00\x00\x00\x1b\x00\x05";
        let oneshot_c63 = mask_bytes(&ps_c63, c63_doc);
        for split in 1..c63_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c63));
            m.feed(&c63_doc[..split], &mut out);
            m.feed(&c63_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c63, "c63 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c63, c63_doc, &[16, 16, 16]),
            oneshot_c63
        );

        let ps_c64 = PatternSet::build(&[SecretInput::value("S0", b"\x00\x00\x00\x00")]);
        let c64_doc: &[u8] = b"\x00\x00\x00\x00\x00\x00\x01\t\x00\x1b\x00\x05\x00\x00]\x1b[\x00\x00\x05\x00\x00]\x00\x1b]\x00\x1b\x00[\x05\x00\x00]\x1b\x00\x00_\x00\x00\x00\x9b\x00\x00\xffH]\x00\x00\x00]\x00\xff\x00\x1b\x00\x00\t[\x00";
        let oneshot_c64 = mask_bytes(&ps_c64, c64_doc);
        for split in 1..c64_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c64));
            m.feed(&c64_doc[..split], &mut out);
            m.feed(&c64_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c64, "c64 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c64, c64_doc, &[1, 5, 1]),
            oneshot_c64
        );

        let ps_c65 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00@\x00\x00"),
            SecretInput::value("S3", b"\x1b\x00\x055"),
        ]);
        let c65_doc: &[u8] = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00@\x00\x00\x00\x1b\x00\x055\x04\x00\x00\x10]\x18\x00\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00\x00\x00\x00\x1b\x00\x00";
        let oneshot_c65 = mask_bytes(&ps_c65, c65_doc);
        for split in 1..c65_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c65));
            m.feed(&c65_doc[..split], &mut out);
            m.feed(&c65_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c65, "c65 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c65, c65_doc, &[5, 1, 2]),
            oneshot_c65
        );

        let ps_c66 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"UaX\x1b\x00\x1e\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00\x1b"),
            SecretInput::value("S3", b"\x00\x00\x1e\x00"),
        ]);
        let c66_doc: &[u8] = b"\x00\x00\x00\x00\xff\x00N\x00\xe5\x00%\x1b\x00\x00\x00\x1b\x00\x1b\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c66 = mask_bytes(&ps_c66, c66_doc);
        for split in 1..c66_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c66));
            m.feed(&c66_doc[..split], &mut out);
            m.feed(&c66_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c66, "c66 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c66, c66_doc, &[1, 1, 1]),
            oneshot_c66
        );

        let ps_c67 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x1e"),
            SecretInput::value("S1", b"\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00]"),
            SecretInput::value("S3", b"R\x00\x00\x00"),
        ]);
        let c67_doc: &[u8] = b"\x00\xff\x00\x1b\x00\x01\x00\x00\x1b\x00\x00\x05\x00\x00:\x00\x00\x00\x00]\x00\x9d\x00\x00\x1b\x00\x00\x00\x00]\x05\x00\x00U\x00\x00\x00\x00\x00\x00\x00l\x01\x00\x1b\x00\x05";
        let oneshot_c67 = mask_bytes(&ps_c67, c67_doc);
        for split in 1..c67_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c67));
            m.feed(&c67_doc[..split], &mut out);
            m.feed(&c67_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c67, "c67 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c67, c67_doc, &[9, 24, 1]),
            oneshot_c67
        );

        let ps_c68 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"k\x00\x05\x00"),
            SecretInput::value("S3", b"\x00\x00\x00\x00"),
        ]);
        let c68_doc: &[u8] = b"]\x1b\x00\x00\x00\xff\x00\x00\x9b\x00\x00]\x1b\x00\x00_\x00\x00\x00\x9b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c68 = mask_bytes(&ps_c68, c68_doc);
        for split in 1..c68_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c68));
            m.feed(&c68_doc[..split], &mut out);
            m.feed(&c68_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c68, "c68 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c68, c68_doc, &[1, 1, 1]),
            oneshot_c68
        );

        let ps_c69 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"k\x00\x05\x00"),
            SecretInput::value("S3", b"\x00\x00\x00\x00"),
        ]);
        let c69_doc: &[u8] = b"]\x1b\x00\x00\x00\xff\x00\x00\x9b\xff\xff\xff\x00\x00\x00\x00\x1b]\x00_\x00\x00\x9b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c69 = mask_bytes(&ps_c69, c69_doc);
        for split in 1..c69_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c69));
            m.feed(&c69_doc[..split], &mut out);
            m.feed(&c69_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c69, "c69 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c69, c69_doc, &[1, 1, 1]),
            oneshot_c69
        );

        let ps_c70 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"k\x00\x05\x00"),
            SecretInput::value("S3", b"\x00\x00\x00\x00"),
        ]);
        let c70_doc: &[u8] = b"]\x1b\x00\x00\x00\xff\x00\x00\x9b\xff\xff\xff\x00\x00\x00\x00\x1b]\x00_\x00\x00\x9b\x00\x00]`\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c70 = mask_bytes(&ps_c70, c70_doc);
        for split in 1..c70_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c70));
            m.feed(&c70_doc[..split], &mut out);
            m.feed(&c70_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c70, "c70 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c70, c70_doc, &[1, 1, 1]),
            oneshot_c70
        );

        let ps_c71 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"k\x00\x05\x00"),
            SecretInput::value("S3", b"\x00\x00\x00\x00"),
        ]);
        let c71_doc: &[u8] = b"]\x1b\x00\x00\x00\xff\x00\x00\x9b\x00\x00]\x1b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00_\x00\x00\x00\x9b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c71 = mask_bytes(&ps_c71, c71_doc);
        for split in 1..c71_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c71));
            m.feed(&c71_doc[..split], &mut out);
            m.feed(&c71_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c71, "c71 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c71, c71_doc, &[1, 1, 1]),
            oneshot_c71
        );

        let ps_c72 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"k\x00\x00\x00"),
            SecretInput::value("S3", b"\x00\x00\x00\x00\x00\x9b\x00\x00v"),
        ]);
        let c72_doc: &[u8] = b"\x00\x00\x01\x00\x00]\x00\x1b\x00\x00\x00\xff\x00\x00\x9b\xff\xff\xff\x00\x1b\x00\x00\x00\x1b]\x00_\x00\x00\x9b\x00\x00\x00vv\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c72 = mask_bytes(&ps_c72, c72_doc);
        for split in 1..c72_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c72));
            m.feed(&c72_doc[..split], &mut out);
            m.feed(&c72_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c72, "c72 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c72, c72_doc, &[2, 1, 1]),
            oneshot_c72
        );

        let ps_c73 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"\x00]\x00\x00"),
            SecretInput::value("S2", b"\x00k\x00\x05"),
            SecretInput::value("S3", b"\xd0\xd0\xd0\xd0"),
        ]);
        let c73_doc: &[u8] = b"\x00\x00\x00\x00\x00\x00\x00\x00]\x1b\x00\x00\x00\xff\x00\x00\x9b\xff\xff\xff\x00\x00\x00\x00\x1b}\x00_\x00\x00\x9b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c73 = mask_bytes(&ps_c73, c73_doc);
        for split in 1..c73_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c73));
            m.feed(&c73_doc[..split], &mut out);
            m.feed(&c73_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c73, "c73 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c73, c73_doc, &[1, 6, 4]),
            oneshot_c73
        );

        let ps_c74 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x05\x00"),
            SecretInput::value("S2", b"\x00\x00k\x00"),
            SecretInput::value("S3", b"\x00\x00\x9b\x00\x00]`\x00\x00"),
        ]);
        let c74_doc: &[u8] = b"\x00\x00\x00\x00\x00\x1b\x00\xff\xff\x00\x00\x00\x00\x1b]\x00_\x00\x00\x9b\x00\x00]`\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x05\x00\x00";
        let oneshot_c74 = mask_bytes(&ps_c74, c74_doc);
        for split in 1..c74_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c74));
            m.feed(&c74_doc[..split], &mut out);
            m.feed(&c74_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c74, "c74 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c74, c74_doc, &[1, 1, 1]),
            oneshot_c74
        );

        let ps_c75 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"UaX\x1b\x00\x00\x00\x10\x00"),
            SecretInput::value("S2", b"\x00\x1b\x00\x00"),
            SecretInput::value("S3", b"\x00\x00\xff\x00"),
        ]);
        let c75_doc: &[u8] = b"\x00\x00\x00\x00\x17\xcf\xcf\xcf\xcf\xcf\xcf\xcf\xcfX\x1b\x00\x00\x00\x10\x00\x00\x00\x1b\x00\x00\x00\x1b2\x00\x00\x00@\x00\x00\x00\x1b\x00\x05\x00:";
        let oneshot_c75 = mask_bytes(&ps_c75, c75_doc);
        for split in 1..c75_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c75));
            m.feed(&c75_doc[..split], &mut out);
            m.feed(&c75_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c75, "c75 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c75, c75_doc, &[7, 1, 1]),
            oneshot_c75
        );

        let ps_c76 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"k\x00\x05\x00"),
            SecretInput::value("S3", b"\x00(\x00\x00"),
        ]);
        let c76_doc: &[u8] = b"\x00]\x00\x00\x1b\x00\x00\xff\x9b\xff\xff\x00\x00\x00\x00\x00\x00\x00\x04\xff\x00\x00\x00\x00\x1b]\x00_\x00\x00\x9b\x00\x00]`\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot_c76 = mask_bytes(&ps_c76, c76_doc);
        for split in 1..c76_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c76));
            m.feed(&c76_doc[..split], &mut out);
            m.feed(&c76_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c76, "c76 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c76, c76_doc, &[1, 1, 1]),
            oneshot_c76
        );

        let ps_c77 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"X\x05UaX\x1b\x10\x00\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x1b\x00\x00"),
            SecretInput::value("S3", b"\x00\x00\xff\x00\x13\x00"),
        ]);
        let c77_doc: &[u8] = b"\x00\x00\x17\xcf\xcf\xcf\xcf\xcf\xcf\xcf\xcfX\x1b\x00\x00\x00\x10\x00\x00\x00\x00\x10\x00\x00\x00\x1b\x00\x00\x00\x1b2\x00\x00\x00@\x00\x00:";
        let oneshot_c77 = mask_bytes(&ps_c77, c77_doc);
        for split in 1..c77_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c77));
            m.feed(&c77_doc[..split], &mut out);
            m.feed(&c77_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c77, "c77 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c77, c77_doc, &[1, 1, 1]),
            oneshot_c77
        );

        let ps_c78 = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"k\x00\x00\x00"),
            SecretInput::value("S3", b"\x00\x00\x00\x00\x00\x1b\x00\x05\x04"),
        ]);
        let c78_doc: &[u8] = b"\x1b\x00\x00\x06\x00\x00]\x00\x00\x00\x00\x00\x00\x00]\x00\x00\x00\x00\xff\xff\xff\x00\xff\x00\x1b\x00\x00\x1e\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let oneshot_c78 = mask_bytes(&ps_c78, c78_doc);
        for split in 1..c78_doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps_c78));
            m.feed(&c78_doc[..split], &mut out);
            m.feed(&c78_doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot_c78, "c78 split={split}");
        }
        assert_eq!(
            stream_with_chunks(&ps_c78, c78_doc, &[1, 1, 2]),
            oneshot_c78
        );
    }

    #[test]
    fn min_hold_with_idle_release_and_apc_st_never_leaks_subsequent_secret() {
        let secret = b"+1XbaX;-x/y";
        let ps = PatternSet::build(&[SecretInput::value("S0", secret)]);
        let stream: &[u8] =
            b"+1Xba\x1b_\x9cX;-x/q\xe2+1\xff\xff\xff\xff\xffXb1XbaX;-\x1b_\x9cx/y\x98+1XbaX\x1bm;-x/y";
        let chunk_plan = [4usize, 7, 5];
        let schedule_bits = 1u8;

        let mut masker = Masker::new(Arc::clone(&ps));
        masker.set_min_hold(MIN_PATTERN_BYTES);
        let mut out = Vec::new();
        let mut pos = 0;
        let mut idx = 0;
        while pos < stream.len() {
            let step = chunk_plan[idx % chunk_plan.len()];
            let end = (pos + step).min(stream.len());
            if idx > 0 && ((schedule_bits >> (idx % 8)) & 1) == 1 {
                masker.set_min_hold(if idx % 2 == 0 { MIN_PATTERN_BYTES } else { 0 });
            }
            masker.feed(&stream[pos..end], &mut out);
            if idx % 4 == 1 && masker.pending() > 0 {
                masker.release(Release::Raw, &mut out);
            }
            pos = end;
            idx += 1;
        }
        masker.finish(&mut out);

        assert!(
            !contains_outside_exact_labels(&out, secret),
            "raw output leaked secret: {out:?}"
        );
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&out, u, r);
            assert!(
                !contains_outside_exact_labels(&rendered, secret),
                "reading ({u},{r}) leaked secret:\nout={out:?}\nrendered={rendered:?}"
            );
        }
    }

    #[test]
    fn ground_reset_before_eof_mask_preserves_chunk_invariance_and_clean_readings() {
        let s3: &[u8] = b"\x00\x00\x00\x00\x00\x00\x00\x00\x1b";
        let ps = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x01\x00\x00"),
            SecretInput::value("S1", b"\x00\x00]\x00"),
            SecretInput::value("S2", b"\x00\x00k\x00"),
            SecretInput::value("S3", s3),
        ]);
        let stream: &[u8] = b"\x00\x00\x9b\x00\xff\xff\xff\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00_\x00\x00\x00\x00\x00";
        let oneshot = mask_bytes(&ps, stream);
        assert!(
            oneshot.ends_with(b"\x1b\\[hidden]"),
            "expected ST ground reset before EOF mask: {oneshot:?}"
        );
        assert_eq!(stream_with_chunks(&ps, stream, &[1]), oneshot);
        for split in 1..stream.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps));
            m.feed(&stream[..split], &mut out);
            m.feed(&stream[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot, "split={split}");
        }
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&oneshot, u, r);
            assert!(
                !contains_outside_exact_labels(&rendered, s3),
                "oneshot reading ({u},{r}) leaked S3:\noneshot={oneshot:?}\nrendered={rendered:?}"
            );
        }
    }

    #[test]
    fn causal_region_extension_stops_at_earliest_intermediate_divergence() {
        let ps = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"\x1b\x00\x05\x00"),
            SecretInput::value("S3", b"]\x00\x1b\x00"),
        ]);
        let doc: &[u8] = b"\x1b[\x00\x00\x05\x00\x00]\x1b\x00]\x1b\x1b\x00\x00_\x00\x00\x00\x9b\x00\x00\x1b\x00\x00_\x00\x00\x00\x9b\x00\x00]\x00\x00\x00\x00\x00\x00\x00\x1b\x00\x05\x00\x00";
        let oneshot = mask_bytes(&ps, doc);
        assert_eq!(stream_with_chunks(&ps, doc, &[6, 1, 1]), oneshot);
        assert_eq!(stream_with_chunks(&ps, doc, &[1]), oneshot);
        for split in 1..doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps));
            m.feed(&doc[..split], &mut out);
            m.feed(&doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot, "split={split}");
        }
    }

    #[test]
    fn utf8_lead_byte_across_chunk_boundary_preserves_continuation_for_raw_c1() {
        let ps = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x00\x00"),
            SecretInput::value("S1", b"]\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00\x00"),
            SecretInput::value("S3", b"\x00\x1b\x00\x05"),
        ]);
        let doc: &[u8] = b"\x9b\x00]\x00\x00\xf9\x08\x00\x00\xe0\xe0\xe0\xe0\xe0\x9b\x00]\x00\x00\x00\x00\x00\x00\xe0\xe0\xe0\xe0\xe0\xe0\xe0\xe0\xe0\xe0\x00\x00k\x00\x052\x00\x00[3\x00\x00\x00";
        let oneshot = mask_bytes(&ps, doc);
        assert_eq!(stream_with_chunks(&ps, doc, &[1, 1, 5]), oneshot);
        assert_eq!(stream_with_chunks(&ps, doc, &[1]), oneshot);
        for split in 1..doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps));
            m.feed(&doc[..split], &mut out);
            m.feed(&doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot, "split={split}");
        }
    }

    #[test]
    fn merged_esc_commit_evaluates_partial_against_effective_start_at_divergence() {
        let ps = PatternSet::build(&[
            SecretInput::value("S0", b"\xfe\xff<u"),
            SecretInput::value("S1", b"\x00\x00\x00\x00\x00\x04\x00\x00\x00"),
            SecretInput::value("S2", b"\x00\x00\x00\x04"),
            SecretInput::value("S3", b"\x00\x00\x00\x00"),
        ]);
        let doc: &[u8] = b"\x00\x00\x00\x1b\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x1b\x00\x00]\x00\x00\x00\x00\x00\x00\x1b\x9cx/*+1\x00\x00\xf6\xff";
        let oneshot = mask_bytes(&ps, doc);
        assert_eq!(stream_with_chunks(&ps, doc, &[1, 1, 5]), oneshot);
        assert_eq!(stream_with_chunks(&ps, doc, &[1]), oneshot);
        for split in 1..doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps));
            m.feed(&doc[..split], &mut out);
            m.feed(&doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot, "split={split}");
        }
    }

    #[test]
    fn non_utf8_ground_region_preserves_left_context_across_utf8_need_divergence() {
        let ps = PatternSet::build(&[SecretInput::value("S0", b"\xca\xca\xca\xca")]);
        let doc: &[u8] =
            b"\xca\xca\xca\xca\x8a\xca\xca\xca\xca\xca\xca\xcaP1a] \x05\x07\x1bP\x00a]\x0cABCDEF\x070\x1b[1mP";
        let oneshot = mask_bytes(&ps, doc);
        assert_eq!(stream_with_chunks(&ps, doc, &[8, 29, 3]), oneshot);
        assert_eq!(stream_with_chunks(&ps, doc, &[1]), oneshot);
        for split in 1..doc.len() {
            let mut out = Vec::new();
            let mut m = Masker::new(Arc::clone(&ps));
            m.feed(&doc[..split], &mut out);
            m.feed(&doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot, "split={split}");
        }
    }

    #[test]
    fn trailing_esc_before_eof_secret_absorbs_identically_across_chunks() {
        let ps = PatternSet::build(&[
            SecretInput::value("S0", b"\x00\x00\x04\x00"),
            SecretInput::value("S1", b"]\x00\xf4\x00"),
            SecretInput::value("S2", b"\x00\x00\x00\x00"),
            SecretInput::value("S3", b"\x00\x00\x00\xde"),
        ]);
        let doc: &[u8] =
            b"\xde\xde\x00\x00\x00\x00\x00\xde\xde\x9e\xde\xde\xde\xde\xde\xde\xde\xde\xde\x00]\x1b\x00\x00\x00\x00";
        let oneshot = mask_bytes(&ps, doc);
        assert_eq!(stream_with_chunks(&ps, doc, &[2, 14, 3]), oneshot);
        assert_eq!(stream_with_chunks(&ps, doc, &[1]), oneshot);
    }

    #[test]
    fn idle_release_mid_escape_and_open_osc_never_leak_post_escape_tail() {
        // Case A1: idle release mid-CSI with raw bytes inside CSI starting another secret.
        {
            let s0 = "s3cr3tValue99abcXYZ";
            let s1 = "31415926535abcdef";
            let ps =
                PatternSet::build(&[SecretInput::value("K0", s0), SecretInput::value("K1", s1)]);
            for mode in [Release::Raw, Release::Masked] {
                let mut m = Masker::new(Arc::clone(&ps));
                let mut out = Vec::new();
                m.feed(b"pw=s3cr3tV\x1b[3", &mut out);
                m.release(mode, &mut out);
                m.feed(b"1malue99abcXYZ\x1b[0m\n", &mut out);
                m.finish(&mut out);
                assert!(
                    !out.windows(6).any(|w| w == b"alue99"),
                    "mode={mode:?} leaked tail: {:?}",
                    String::from_utf8_lossy(&out)
                );
            }
        }

        // Case A1b: 25-char secret split across CSI SGR with release mid-escape.
        {
            let s = "5UMM8U34BIAYK5KTNWHVNV7US";
            let ps = PatternSet::build(&[SecretInput::value("S", s)]);
            let doc = b"x 5UMM\x1b[31m8U34BIAYK5KTNWHVNV7US z";
            for mode in [Release::Raw, Release::Masked] {
                for split in 6..=11 {
                    let mut m = Masker::new(Arc::clone(&ps));
                    let mut out = Vec::new();
                    m.feed(&doc[..split], &mut out);
                    m.release(mode, &mut out);
                    m.feed(&doc[split..], &mut out);
                    m.finish(&mut out);
                    assert!(
                        !out.windows(8).any(|w| w == b"8U34BIAY"),
                        "mode={mode:?} split={split} leaked: {:?}",
                        String::from_utf8_lossy(&out)
                    );
                }
            }
        }

        // Case A2: idle release mid-OSC title.
        {
            let s = "KWCIH1JLGTTJCB";
            let ps = PatternSet::build(&[SecretInput::value("S", s)]);
            let doc = b"mh KWCI\x1b]0;title\x07H1JLGTTJCB zz";
            for mode in [Release::Raw, Release::Masked] {
                for split in 7..=16 {
                    let mut m = Masker::new(Arc::clone(&ps));
                    let mut out = Vec::new();
                    m.feed(&doc[..split], &mut out);
                    m.release(mode, &mut out);
                    m.feed(&doc[split..], &mut out);
                    m.finish(&mut out);
                    assert!(
                        !out.windows(8).any(|w| w == b"H1JLGTTJ"),
                        "mode={mode:?} split={split} leaked: {:?}",
                        String::from_utf8_lossy(&out)
                    );
                }
            }
        }

        // Case B: two releases with complete CSI then lone ESC before CSI tail.
        {
            let s = "s3cr3tValue99abcXYZ";
            let ps = PatternSet::build(&[SecretInput::value("K0", s)]);
            let mut m = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            m.feed(b"pw=s3cr3\x1b[2K", &mut out);
            m.release(Release::Raw, &mut out);
            m.feed(b"\x1b", &mut out);
            m.release(Release::Raw, &mut out);
            m.feed(b"[1GtValue99abcXYZ\n", &mut out);
            m.finish(&mut out);
            assert!(
                !out.windows(8).any(|w| w == b"tValue99"),
                "Case B leaked: {:?}",
                String::from_utf8_lossy(&out)
            );
        }

        // Case C: masked release inside UTF-8 C1 APC opener before secret tail.
        {
            let s = "s3cr3tValue99abcXYZ";
            let ps = PatternSet::build(&[SecretInput::value("K0", s)]);
            let mut m = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            m.feed(b"\xc2\x9fs3cr3tV\x1b", &mut out);
            m.release(Release::Masked, &mut out);
            m.feed(b"\\alue99abcXYZ\n", &mut out);
            m.finish(&mut out);
            for (u, r) in [(false, false), (true, false), (true, true)] {
                let rendered = text_in_reading(&out, u, r);
                assert!(
                    !rendered.windows(8).any(|w| w == b"alue99ab"),
                    "Case C reading ({u},{r}) leaked: {:?}",
                    String::from_utf8_lossy(&rendered)
                );
            }
        }
    }

    #[test]
    fn actual_output_divergence_after_release_records_anchor_and_never_leaks() {
        let s0: &[u8] = b"]\x98A^\xe2\x07B\x9d\t0";
        let ps = PatternSet::build(&[SecretInput::value("S0", s0)]);
        let stream: &[u8] = &[
            66, 157, 128, 27, 226, 93, 152, 65, 94, 226, 27, 94, 120, 156, 7, 66, 157, 9, 48, 240,
            80, 159, 157, 93, 152, 65, 94, 226, 7, 66, 157, 9, 48, 91, 9, 155, 0, 49, 194, 65, 240,
            93, 152, 65, 94, 226, 7, 66, 157, 9, 48, 157, 93, 152, 65, 94, 226, 7, 66, 27, 93, 48,
            59, 120, 7, 157, 9, 48, 65, 93, 152, 65,
        ];
        let mut m = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();
        for (step, chunk) in stream.chunks(5).enumerate() {
            if step % 3 == 1 {
                m.set_min_hold(if step % 2 == 0 { 4 } else { 0 });
            }
            m.feed(chunk, &mut out);
            if step % 3 == 0 && m.pending() > 0 {
                m.release(Release::Raw, &mut out);
            }
        }
        m.finish(&mut out);
        assert!(!out.windows(s0.len()).any(|w| w == s0), "raw leaked");
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&out, u, r);
            assert!(
                !rendered.windows(s0.len()).any(|w| w == s0),
                "reading ({u},{r}) leaked"
            );
        }
    }

    #[test]
    fn masked_raw_c1_opener_in_retained_context_never_reenters_apc() {
        let s0: &[u8] = &[226, 128, 49, 49, 127, 0, 156, 91, 94, 94, 26, 240];
        let s1: &[u8] = &[
            7, 194, 92, 27, 26, 155, 164, 0, 157, 144, 152, 157, 182, 7, 80, 95, 159, 27, 164, 109,
            182, 159, 93, 182,
        ];
        let ps = PatternSet::build(&[SecretInput::value("S0", s0), SecretInput::value("S1", s1)]);
        let mut stream = Vec::new();
        stream.extend_from_slice(s1);
        stream.extend_from_slice(&s0[..6]);
        stream.extend_from_slice(b"\x9b31m");
        stream.extend_from_slice(&s0[6..]);

        let mut m = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();
        for (idx, chunk) in stream.chunks(6).enumerate() {
            m.feed(chunk, &mut out);
            if idx % 2 == 1 && m.pending() > 0 {
                let mode = if idx % 4 == 1 {
                    Release::Masked
                } else {
                    Release::Raw
                };
                m.release(mode, &mut out);
            }
        }
        m.finish(&mut out);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&out, u, r);
            assert!(
                !rendered.windows(s0.len()).any(|w| w == s0),
                "reading ({u},{r}) leaked s0: {rendered:?}"
            );
        }
    }

    #[test]
    fn idle_release_mid_utf8_in_colored_output_never_leaks_tail() {
        let pw = "passw\u{00f6}rd_super_secret_key_999";
        let ps = PatternSet::build(&[SecretInput::value("PW", pw)]);
        let mut m = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();
        m.feed(b"\x1b[32mpassw\xc3", &mut out);
        m.release(Release::Raw, &mut out);
        m.feed(b"\xb6rd_\x1b[0msuper_secret_key_999", &mut out);
        m.finish(&mut out);
        assert!(
            !out.windows(b"super_secret_key_999".len())
                .any(|w| w == b"super_secret_key_999"),
            "leaked tail: {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    #[test]
    fn utf8_c1_second_byte_mask_absorbs_preceding_c2_lead() {
        let s0: &[u8] = b"\x9fA\\[1_[\t\xc2";
        let ps = PatternSet::build(&[SecretInput::value("S0", s0)]);
        let doc: &[u8] = b"\x9f\x1b_\xc2\x9cA\\[1_[\t\xc2\x9fA\\[1_[\t\xc2";
        let oneshot = mask_bytes(&ps, doc);
        for (u, r) in [(false, false), (true, false), (true, true)] {
            let rendered = text_in_reading(&oneshot, u, r);
            assert!(
                !rendered.windows(s0.len()).any(|w| w == s0),
                "one-shot reading ({u},{r}) leaked s0: {rendered:?}"
            );
        }
        for split in 1..doc.len() {
            let mut m = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            m.feed(&doc[..split], &mut out);
            m.feed(&doc[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot, "split={split}");
        }
    }

    #[test]
    fn long_escape_payload_beyond_hold_cap_preserves_long_prefix_synced_slots_schemes_and_left_context()
     {
        // 1. 4+ byte prefix before >2 KiB OSC 8 hyperlink.
        {
            let s = "KWCIH1JLGTTJCBQRZ";
            let ps = PatternSet::build(&[SecretInput::value("S", s)]);
            let mut doc = Vec::new();
            doc.extend_from_slice(b"KWCI\x1b]8;;");
            doc.extend(std::iter::repeat_n(b'x', 3000));
            doc.extend_from_slice(b"\x1b\\H1JLGTTJCBQRZ\n");
            for chunk_size in [512, 64, 1] {
                let out = stream_with_chunks(&ps, &doc, &[chunk_size]);
                assert!(
                    !out.windows(8).any(|w| w == b"H1JLGTTJ"),
                    "chunk_size={chunk_size} leaked post-OSC tail"
                );
            }
        }

        // 2. Synced C1 readings carry prefix across >2 KiB OSC closed with UTF-8/raw C1 ST.
        {
            let s = "abcDEFGHIJKLMNO";
            let ps = PatternSet::build(&[SecretInput::value("S", s)]);
            for st in [b"\xc2\x9c".as_slice(), b"\x9c".as_slice()] {
                let mut doc = Vec::new();
                doc.extend_from_slice(b"abc\x1b]0;");
                doc.extend(std::iter::repeat_n(b'A', 4000));
                doc.extend_from_slice(st);
                doc.extend_from_slice(b"DEFGHIJKLMNO\n");
                let out = stream_with_chunks(&ps, &doc, &[512]);
                assert!(
                    !out.windows(8).any(|w| w == b"DEFGHIJK"),
                    "st={st:?} leaked tail"
                );
            }
        }

        // 3. Public URL scheme before >2 KiB OSC still masks webhook remainder.
        {
            let hook = "https://hooks.slack.com/services/T0/B0/Secret999";
            let ps = PatternSet::build(&[SecretInput::value("HOOK", hook)]);
            let mut doc = Vec::new();
            doc.extend_from_slice(b"https://\x1b]0;");
            doc.extend(std::iter::repeat_n(b'A', 4000));
            doc.extend_from_slice(b"\x07hooks.slack.com/services/T0/B0/Secret999\n");
            let out = stream_with_chunks(&ps, &doc, &[512]);
            assert!(
                !out.windows(b"Secret999".len()).any(|w| w == b"Secret999"),
                "leaked webhook after >2 KiB OSC"
            );
        }

        // 4. Post-cut text byte must not be duplicated into carried_prefix.
        {
            let s = "abcdefghijkl";
            let ps = PatternSet::build(&[SecretInput::value("S", s)]);
            let mut chunk1 = Vec::new();
            chunk1.extend_from_slice(b"a\x1b]0;");
            chunk1.extend(std::iter::repeat_n(b'A', 2600));
            chunk1.extend_from_slice(b"\x07b\x1b]");
            let mut m = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            m.feed(&chunk1, &mut out);
            m.feed(b"\x07cdefghijkl\n", &mut out);
            m.finish(&mut out);
            assert!(
                !out.windows(b"cdefghijkl".len()).any(|w| w == b"cdefghijkl"),
                "duplicated post-cut byte leaked tail"
            );
        }

        // 5. Carried prefix preserves word-boundary left context before the prefix.
        {
            let ps = PatternSet::build(&[SecretInput::value("DB_USER", "postgres")]);
            let mut doc = Vec::new();
            doc.extend_from_slice(b"user= pos\x1b]0;");
            doc.extend(std::iter::repeat_n(b'A', 4000));
            doc.extend_from_slice(b"\x07tgres end\n");
            let out = stream_with_chunks(&ps, &doc, &[512]);
            assert!(
                !out.windows(b"tgres".len()).any(|w| w == b"tgres"),
                "word-boundary left context poisoned across >2 KiB OSC"
            );
        }
    }

    #[test]
    fn shorter_secret_ending_in_c0_inside_csi_does_not_drop_longer_secret() {
        for (s0, s1, doc) in [
            (
                "AAA\t",
                "AAA\tSUPER_SECRET_TAIL_999",
                b"AAA\x1b[31\t1mSUPER_SECRET_TAIL_999".as_slice(),
            ),
            (
                "AAxxxx\t",
                "xxxx\tSUPER_SECRET_TAIL_999",
                b"AAxxxx\x1b[31\t1mSUPER_SECRET_TAIL_999".as_slice(),
            ),
        ] {
            let ps =
                PatternSet::build(&[SecretInput::value("S0", s0), SecretInput::value("S1", s1)]);
            let oneshot = mask_bytes(&ps, doc);
            assert!(
                !oneshot
                    .windows(b"SUPER_SECRET_TAIL_999".len())
                    .any(|w| w == b"SUPER_SECRET_TAIL_999"),
                "one-shot leaked tail for s0={s0:?}: {:?}",
                String::from_utf8_lossy(&oneshot)
            );
            for split in 1..doc.len() {
                let mut m = Masker::new(Arc::clone(&ps));
                let mut out = Vec::new();
                m.feed(&doc[..split], &mut out);
                m.feed(&doc[split..], &mut out);
                m.finish(&mut out);
                assert_eq!(out, oneshot, "split={split} s0={s0:?}");
            }
        }
    }

    #[test]
    fn slot_zero_left_context_divergence_matches_single_pass() {
        // Case 1: word-boundary secret after masked divergence across readings.
        {
            let s0: &[u8] = b"\xc3mm\tP";
            let ps = PatternSet::build(&[SecretInput::value("S0", s0)]);
            let doc: &[u8] = &[
                195, 109, 109, 9, 80, 182, 92, 195, 109, 155, 51, 49, 109, 109, 9, 80, 95, 157,
                195, 109, 109, 9, 80, 26, 195, 109, 109, 9, 27, 95, 194, 156, 80, 195, 109, 109, 9,
                80, 0, 155, 127, 240, 49, 144, 92,
            ];
            let oneshot = mask_bytes(&ps, doc);
            assert_eq!(stream_with_chunks(&ps, doc, &[1]), oneshot);
            for split in 1..doc.len() {
                let mut m = Masker::new(Arc::clone(&ps));
                let mut out = Vec::new();
                m.feed(&doc[..split], &mut out);
                m.feed(&doc[split..], &mut out);
                m.finish(&mut out);
                assert_eq!(out, oneshot, "split={split}");
            }
        }

        // Case 2: word-boundary secret right after diverging escape mask.
        {
            let ps = PatternSet::build(&[
                SecretInput::value("K0", "s3cr3tValue99abcXYZ"),
                SecretInput::value("K1", "hunter2"),
            ]);
            let doc = b"x=s3cr3tV\x1b[\x9dmalue99abcXYZhunter2 \x07 ok";
            let oneshot = mask_bytes(&ps, doc);
            for split in 1..doc.len() {
                let mut m = Masker::new(Arc::clone(&ps));
                let mut out = Vec::new();
                m.feed(&doc[..split], &mut out);
                m.feed(&doc[split..], &mut out);
                m.finish(&mut out);
                assert_eq!(out, oneshot, "split={split}");
            }
        }
    }

    #[test]
    fn dense_non_diverging_before_diverging_and_dense_diverging_stay_linear() {
        // Case 1: 1,820 non-diverging matches followed by 1 diverging match in 16 KiB.
        {
            let ps = PatternSet::build(&[
                SecretInput::value("S0", "AAAA"),
                SecretInput::value("S1", "ABCDEFGHIJKL"),
            ]);
            let mut chunk = Vec::with_capacity(16 * 1024 + 64);
            for _ in 0..1820 {
                chunk.extend_from_slice(b"AAAA\x1b[0m ");
            }
            chunk.extend_from_slice(b"ABCDEF\x1b^x\x9cGHIJKL");

            let start = std::time::Instant::now();
            let mut m = Masker::new(Arc::clone(&ps));
            let mut out = Vec::with_capacity(chunk.len());
            m.feed(&chunk, &mut out);
            m.finish(&mut out);
            let elapsed = start.elapsed();
            assert!(!out.windows(6).any(|w| w == b"GHIJKL"));
            assert!(
                elapsed < std::time::Duration::from_millis(50),
                "16 KiB chunk with 1,820 non-diverging + 1 diverging region took {elapsed:?} (quadratic)"
            );
        }

        // Case 2: 16 KiB of dense 15-byte diverging escape-slot regions.
        {
            let ps = PatternSet::build(&[SecretInput::value("S", "abcdefghi")]);
            let unit = b"abcd\x1b[\x9dmefghi";
            let mut chunk = Vec::with_capacity(16 * 1024);
            while chunk.len() + unit.len() <= 16 * 1024 {
                chunk.extend_from_slice(unit);
            }
            let start = std::time::Instant::now();
            let mut m = Masker::new(Arc::clone(&ps));
            let mut out = Vec::with_capacity(chunk.len());
            m.feed(&chunk, &mut out);
            m.finish(&mut out);
            let elapsed = start.elapsed();
            assert!(!out.windows(5).any(|w| w == b"efghi"));
            assert!(
                elapsed < std::time::Duration::from_millis(100),
                "16 KiB dense diverging regions took {elapsed:?}"
            );
        }
    }

    #[test]
    fn idle_release_after_partial_before_unterminated_string_control_makes_progress() {
        let ps = PatternSet::build(&[SecretInput::value("K", "Zq7XkP2mVb9LwR4tYc6NhJ3d")]);
        let mut m = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();
        m.feed(b"user Zq7Xk\x9eEnter password: ", &mut out);
        m.release(Release::Masked, &mut out);
        assert_eq!(
            m.pending(),
            0,
            "stalled with pending={} after Release::Masked",
            m.pending()
        );
        assert_eq!(out, b"user [hidden]\x9eEnter password: ");
        // If the secret actually completes after ST, it still gets masked.
        m.feed(b"\x9cP2mVb9LwR4tYc6NhJ3d\n", &mut out);
        m.finish(&mut out);
        assert!(
            !out.windows(8).any(|w| w == b"P2mVb9Lw"),
            "leaked tail after ST: {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    #[test]
    fn mid_utf8_secret_masking_and_long_utf8_segmentation_preserve_raw_c1_state() {
        // Case 1: secret ending on UTF-8 lead byte before 0x9d continuation byte.
        {
            let ps = PatternSet::build(&[
                SecretInput::value("S0", b"ABCD\xe2"),
                SecretInput::value("S1", b"XYZ\x0712"),
            ]);
            let doc = b"ABCD\xe2\x9d\xa4    XYZ\x0712\x1b[0m";
            let oneshot = mask_bytes(&ps, doc);
            let mut m = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            m.feed(&doc[..11], &mut out);
            m.feed(&doc[11..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot);
        }

        // Case 2: idle release after UTF-8 lead byte must not expose raw-C1 continuation.
        {
            let ps = PatternSet::build(&[
                SecretInput::value("S0", "ABCD\u{2764}EFGH"),
                SecretInput::value("S1", "XYZ\x0712"),
            ]);
            let mut m = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            m.feed(b"ABCD\xe2", &mut out);
            m.release(Release::Masked, &mut out);
            m.feed(b"\x9d\xa4    XYZ\x0712 normal_text", &mut out);
            m.finish(&mut out);
            assert!(
                out.windows(b"normal_text".len())
                    .any(|w| w == b"normal_text"),
                "unexpectedly swallowed normal text: {out:?}"
            );
            assert!(
                !out.windows(b"EFGH".len()).any(|w| w == b"EFGH"),
                "unexpectedly leaked"
            );
        }

        // Case 3: >512-byte UTF-8 secret with multi-byte char straddling byte 256.
        {
            let mut secret = "A".repeat(255);
            secret.push('\u{2764}');
            secret.push_str(&"B".repeat(300));
            let ps = PatternSet::build(&[SecretInput::value("LONG_UTF8", secret.as_str())]);
            let doc = format!("before {secret} after");
            let masked = mask_bytes(&ps, doc.as_bytes());
            assert!(
                !masked.windows(16).any(|w| w == b"AAAAAAAAAAAAAAAA"),
                "leaked first segment"
            );
            assert!(
                !masked.windows(16).any(|w| w == b"BBBBBBBBBBBBBBBB"),
                "leaked second segment"
            );
            assert!(
                !masked.contains(&0x9d),
                "split heart emoji exposed raw 0x9d byte: {masked:?}"
            );
        }
    }

    #[test]
    fn non_ground_subcommit_inside_non_diverging_merged_region_matches_chunked() {
        let ps = PatternSet::build(&[
            SecretInput::value("S0", b"AAAA!"),
            SecretInput::value("S1", b"x\x1b\\AA!X\x1b^z"),
            SecretInput::value("S2", b"XYYY"),
        ]);
        let doc = b"AA\x1b^x\x1b\\AA!X\x1b^zqq\x1b\\YYY ";
        let oneshot = mask_bytes(&ps, doc);
        let mut m = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();
        m.feed(&doc[..14], &mut out);
        m.feed(&doc[14..], &mut out);
        m.finish(&mut out);
        assert_eq!(out, oneshot);
    }

    #[test]
    fn json_dotnet_jackson_python_quote_and_non_utf8_variants_behave_accurately() {
        let secret = "a+b'c<d>e/f\u{00e9}g";
        let ps = PatternSet::build(&[SecretInput::value("K", secret)]);
        // .NET System.Text.Json (escapes +, ', <, >, uppercase hex)
        assert_eq!(
            mask_str(&ps, r#"{"k":"a\u002Bb\u0027c\u003Cd\u003Ee/f\u00E9g"}"#),
            r#"{"k":"[hidden:K]"}"#
        );
        // Jackson/Gson uppercase hex non-ASCII
        assert_eq!(
            mask_str(&ps, r#"{"k":"a+b'c<d>e/f\u00E9g"}"#),
            r#"{"k":"[hidden:K]"}"#
        );
        // Python urllib.parse.quote default (keeps `/` unescaped)
        assert_eq!(
            mask_str(&ps, "v=a%2Bb%27c%3Cd%3Ee/f%C3%A9g ok"),
            "v=[hidden:K] ok"
        );
        // Non-UTF-8 secret must not index lossy U+FFFD replacement JSON variant.
        let non_utf8 = PatternSet::build(&[SecretInput::value("BIN", b"abcd\xffefgh")]);
        assert_eq!(mask_str(&non_utf8, "abcd\u{fffd}efgh"), "abcd\u{fffd}efgh");
    }

    #[test]
    fn single_line_trimmed_and_unquoted_secret_values_are_masked() {
        let ps = PatternSet::build(&[
            SecretInput::value("QUOTED", "\"superSecretToken99\""),
            SecretInput::value("PADDED", "  anotherSecretValue88  "),
        ]);
        assert_eq!(
            mask_str(&ps, "tok=superSecretToken99"),
            "tok=[hidden:QUOTED]"
        );
        assert_eq!(
            mask_str(&ps, "val=anotherSecretValue88"),
            "val=[hidden:PADDED]"
        );
    }

    #[test]
    fn retained_capacity_stays_bounded_after_dense_match_burst() {
        let ps = PatternSet::build(&[SecretInput::value("S", "AAAA")]);
        let mut masker = Masker::new(Arc::clone(&ps));
        let mut out = Vec::new();
        let burst = b"AAAA ".repeat(4000);
        masker.feed(&burst, &mut out);
        assert!(
            masker.retained_capacity() <= 64 * 1024,
            "steady retained capacity grew to {} bytes",
            masker.retained_capacity()
        );
        masker.finish(&mut out);
        assert!(
            masker.retained_capacity() <= 64 * 1024,
            "post-finish retained capacity grew to {} bytes",
            masker.retained_capacity()
        );
    }

    #[test]
    fn short_final_base64_pem_lines_with_single_equals_are_masked() {
        let pem = concat!(
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7\n",
            "Qx3AbCd=\n",
            "-----END PRIVATE KEY-----\n",
        );
        let pem2 = concat!(
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7\n",
            "Qx3AbCdEfGh=\n",
            "-----END PRIVATE KEY-----\n",
        );
        let ps = PatternSet::build(&[
            SecretInput::value("PEM1", pem),
            SecretInput::value("PEM2", pem2),
        ]);
        assert_eq!(mask_str(&ps, "line=Qx3AbCd= end"), "line=[hidden:PEM1] end");
        assert_eq!(
            mask_str(&ps, "line=Qx3AbCdEfGh= end"),
            "line=[hidden:PEM2] end"
        );
    }

    #[test]
    fn db_url_display_hides_multi_segment_or_secret_paths_and_hex_usernames() {
        assert_eq!(
            format_hidden_display(
                "DB",
                "postgresql://user:pass@host:5432/db/secret_path_segment"
            ),
            "postgresql://user:[hidden]@host:5432/[hidden]"
        );
        assert_eq!(
            format_hidden_display(
                "DB",
                &format!(
                    "postgresql://user:pass@host:5432/{}",
                    synthetic_stripe_key()
                )
            ),
            "postgresql://user:[hidden]@host:5432/[hidden]"
        );
        assert_eq!(
            format_hidden_display(
                "DB",
                "postgresql://deadbeef0123456789abcdef:pass@host:5432/app"
            ),
            "postgresql://[hidden]:[hidden]@host:5432/app"
        );
        assert_eq!(
            format_hidden_display("DB", "postgresql://postgres:pass@host:5432/my_app_db"),
            "postgresql://postgres:[hidden]@host:5432/my_app_db"
        );
    }

    #[test]
    fn trim_buffer_preserves_resolved_c2_left_context_for_word_boundary() {
        let ps = PatternSet::build(&[
            SecretInput::value("DB", "postgres"),
            SecretInput::value("TOK", "abcdef123456"),
        ]);
        // `µ` is `\xc2\xb5` (non-C1 UTF-8 letter, word char). When trimmed
        // across a diverging anchor boundary, `µpostgres` must match one-shot.
        let doc = "x=\x1b^abcdef123456 \u{00b5}postgres end\n";
        let oneshot = mask_bytes(&ps, doc.as_bytes());
        for split in 1..doc.len() {
            let mut m = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            m.feed(&doc.as_bytes()[..split], &mut out);
            m.feed(&doc.as_bytes()[split..], &mut out);
            m.finish(&mut out);
            assert_eq!(out, oneshot, "split={split}");
        }
    }

    #[test]
    fn aws_style_slash_secret_gets_truncated_prefix_masking() {
        let aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYz9k3QmLp7v";
        let ps = PatternSet::build(&[SecretInput::value("AWS_SECRET", aws_secret)]);
        let truncated = format!("key={}...", &aws_secret[..20]);
        let masked = mask_str(&ps, &truncated);
        assert!(
            !masked.contains("wJalrXUtnFEMI"),
            "truncated AWS-style key with '/' leaked: {masked}"
        );
        // Normal file path still must NOT trigger prefix masking.
        let path_secret = "/Users/alice/projects/secret/credentials.json";
        let path_ps = PatternSet::build(&[SecretInput::value("PATH", path_secret)]);
        assert_eq!(
            mask_str(&path_ps, "/Users/alice/projects/other"),
            "/Users/alice/projects/other"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn disjoint_alphabet_idle_release_across_escapes_never_leaks_secret_runs(
            split_in_secret in 4usize..14,
            esc_kind in 0u8..4,
            release_offset_delta in 0usize..10,
            use_raw_release in any::<bool>(),
        ) {
            let secret = "Q7Z9X2M4K8W5V3N6P1R0";
            let ps = PatternSet::build(&[
                SecretInput::value("S", secret),
                SecretInput::value("N", "31415926535abcdef"),
            ]);
            let esc: &[u8] = match esc_kind {
                0 => b"\x1b[31m",
                1 => b"\x1b]0;title\x07",
                2 => b"\x1bP1$r\x1b\\",
                _ => b"\x9b1;32m",
            };
            let mut doc = Vec::new();
            doc.extend_from_slice(b"pre=");
            doc.extend_from_slice(&secret.as_bytes()[..split_in_secret]);
            doc.extend_from_slice(esc);
            doc.extend_from_slice(&secret.as_bytes()[split_in_secret..]);
            doc.extend_from_slice(b" post\n");

            let rel_pos = (4 + split_in_secret + release_offset_delta).min(doc.len() - 1);
            let mut m = Masker::new(Arc::clone(&ps));
            let mut out = Vec::new();
            m.feed(&doc[..rel_pos], &mut out);
            m.release(
                if use_raw_release {
                    Release::Raw
                } else {
                    Release::Masked
                },
                &mut out,
            );
            m.feed(&doc[rel_pos..], &mut out);
            m.finish(&mut out);

            for (u, r) in [(false, false), (true, false), (true, true)] {
                let rendered = text_in_reading(&out, u, r);
                for win in secret.as_bytes().windows(5) {
                    prop_assert!(
                        !rendered.windows(win.len()).any(|w| w == win),
                        "leaked 5-byte run {:?} at rel_pos={} esc_kind={} reading=({u},{r}) out={:?}",
                        String::from_utf8_lossy(win),
                        rel_pos,
                        esc_kind,
                        String::from_utf8_lossy(&rendered)
                    );
                }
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
            split_idx in 1usize..31,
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

    #[test]
    fn fast_miss_matches_full_masker_across_plain_prefixes_and_escapes() {
        let secret = "super-secret-value-998877";
        let short = "postgres";
        let url_secret = "https://hooks.example.com/services/T123/B456/secret99";
        let ps = PatternSet::build(&[
            SecretInput::value("API_SECRET", secret),
            SecretInput::value("DB_USER", short),
            SecretInput::value("HOOK_URL", url_secret),
        ]);

        let cases: &[(&[u8], bool)] = &[
            (b"completely ordinary log line", true),
            (b"prefix sup", true),
            (b"prefix supe", false),
            (b"prefix super-sec", false),
            (b"exact super-secret-value-998877 end", false),
            (b"word boundary postgresql://host", false),
            (b"word boundary postgres end", false),
            (b"public scheme https://", false),
            (b"ansi \x1b[32mordinary\x1b[0m", false),
            (b"utf8 c1 \xc2\x9b32mordinary", false),
            (b"raw c1 \x9b32mordinary", false),
        ];
        for (input, expect_fast_miss) in cases {
            assert_eq!(
                ps.fast_miss(input),
                *expect_fast_miss,
                "unexpected fast_miss for {:?}",
                String::from_utf8_lossy(input)
            );
            let mut full = Masker::new(Arc::clone(&ps));
            let mut expected = Vec::new();
            full.feed(input, &mut expected);
            full.finish(&mut expected);
            assert_eq!(mask_bytes(&ps, input), expected);
            assert_eq!(matches_any(&ps, input), expected.as_slice() != *input);
        }
    }
}
