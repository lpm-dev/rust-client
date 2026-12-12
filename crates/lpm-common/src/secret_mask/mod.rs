//! Streaming secret masking engine and hidden display forms.
//!
//! Masks raw values, common encodings (URL, form, JSON, 3-alignment base64 and
//! base64url), multi-line PEM bodies, private JSON service-account leaves, URL
//! passwords, and truncated prefixes across arbitrary read boundaries and
//! terminal escape sequences.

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
        view.text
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
