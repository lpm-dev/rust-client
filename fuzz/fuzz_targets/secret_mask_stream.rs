#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use lpm_common::secret_mask::{
    Masker, MIN_PATTERN_BYTES, PatternSet, Release, SecretInput, WORD_BOUNDARY_MAX_CHARS,
    format_hidden_display, is_setting_shaped_bytes, mask_bytes, render_reading_text,
};

fn exact_mask_labels(secret_count: usize) -> Vec<Vec<u8>> {
    let mut labels = Vec::with_capacity(secret_count + 2);
    labels.push(b"[hidden]".to_vec());
    labels.push(b"[lpm-session]".to_vec());
    for idx in 0..secret_count {
        labels.push(format!("[hidden:S{idx}]").into_bytes());
    }
    labels
}

/// Raw-byte mask tokens also include the engine's 2-byte ST ground reset
/// (`\x1b\\`) when emitted immediately before a mask label so a secret ending
/// in `\x1b` cannot be falsely synthesized by plain prefix bytes adjacent to a
/// ground-reset mask. Rendered terminal views strip `\x1b\\` already and use
/// `exact_mask_labels` directly.
fn exact_raw_mask_labels(labels: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut raw = Vec::with_capacity(labels.len() * 2);
    for label in labels {
        let mut with_reset = Vec::with_capacity(2 + label.len());
        with_reset.extend_from_slice(b"\x1b\\");
        with_reset.extend_from_slice(label);
        raw.push(with_reset);
    }
    raw.extend(labels.iter().cloned());
    raw
}

/// Splits `bytes` around ONLY the exact mask labels this engine can emit so
/// neither literal `[hidden ...]` spans in the input nor a synthetic sentinel
/// byte can conceal a leak or fabricate a false match across a mask label.
fn split_outside_exact_mask_labels<'a>(bytes: &'a [u8], labels: &[Vec<u8>]) -> Vec<&'a [u8]> {
    let mut parts = Vec::new();
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let mut matched_len = 0usize;
        for label in labels {
            if bytes[i..].starts_with(label) {
                matched_len = label.len();
                break;
            }
        }
        if matched_len > 0 {
            if i > seg_start {
                parts.push(&bytes[seg_start..i]);
            }
            i += matched_len;
            seg_start = i;
            continue;
        }
        i += 1;
    }
    if seg_start < bytes.len() {
        parts.push(&bytes[seg_start..]);
    }
    parts
}

fn contains_outside_labels(bytes: &[u8], labels: &[Vec<u8>], needle: &[u8]) -> bool {
    split_outside_exact_mask_labels(bytes, labels)
        .into_iter()
        .any(|part| part.windows(needle.len()).any(|w| w == needle))
}

fn is_always_masked_single_line(bytes: &[u8]) -> bool {
    if bytes.contains(&b'\n') {
        return false;
    }
    let trimmed = bytes.trim_ascii();
    if matches!(trimmed.first(), Some(b'{' | b'[')) {
        return false;
    }
    let char_len = match std::str::from_utf8(bytes) {
        Ok(s) => s.chars().count(),
        Err(_) => bytes.len(),
    };
    char_len > WORD_BOUNDARY_MAX_CHARS && !is_setting_shaped_bytes(bytes)
}

fn collect_views(output: &[u8]) -> [Vec<u8>; 4] {
    [
        output.to_vec(),
        render_reading_text(output, false, false),
        render_reading_text(output, true, false),
        render_reading_text(output, true, true),
    ]
}

fn assert_no_leaks(
    secrets: &[SecretInput],
    raw_labels: &[Vec<u8>],
    labels: &[Vec<u8>],
    stream_views: &[Vec<u8>; 4],
    oneshot_views: &[Vec<u8>; 4],
    output: &[u8],
    check_tail_window: bool,
) {
    let views = collect_views(output);
    for secret in secrets {
        let bytes = secret.value.as_slice();
        if !is_always_masked_single_line(bytes) {
            continue;
        }
        for (idx, view) in views.iter().enumerate() {
            let active_labels = if idx == 0 { raw_labels } else { labels };
            assert!(!contains_outside_labels(view, active_labels, bytes));
        }
        // Tail/window oracle: when a secret actually appeared in the input
        // stream and its 8-byte suffix was masked in one-shot, that suffix must
        // not survive verbatim in streamed/released output.
        if check_tail_window
            && bytes.len() >= 10
            && stream_views
                .iter()
                .any(|sv| sv.windows(bytes.len()).any(|w| w == bytes))
        {
            let tail = &bytes[bytes.len() - 8..];
            for (idx, view) in views.iter().enumerate() {
                let active_labels = if idx == 0 { raw_labels } else { labels };
                let in_oneshot =
                    contains_outside_labels(&oneshot_views[idx], active_labels, tail);
                if !in_oneshot {
                    assert!(!contains_outside_labels(view, active_labels, tail));
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 12 {
        return;
    }
    let mode_byte = data[0];
    let secret_count = (mode_byte as usize % 4) + 1;
    let mut cursor = 1usize;
    let mut secrets = Vec::with_capacity(secret_count);
    for idx in 0..secret_count {
        if cursor >= data.len() {
            break;
        }
        let len = (data[cursor] as usize % 40) + 4;
        cursor += 1;
        let end = (cursor + len).min(data.len());
        if end > cursor {
            secrets.push(SecretInput::value(format!("S{idx}"), &data[cursor..end]));
        }
        cursor = end;
    }
    if cursor + 4 >= data.len() {
        return;
    }
    let chunk_plan = [
        (data[cursor] as usize % 13) + 1,
        (data[cursor + 1] as usize % 29) + 1,
        (data[cursor + 2] as usize % 5) + 1,
    ];
    let schedule_bits = data[cursor + 3];
    let stream = &data[cursor + 4..];
    if stream.is_empty() {
        return;
    }

    // Exercise panic freedom of `PatternSet::build` and `format_hidden_display`
    // on structured URL/JSON/YAML wrappers derived from the fuzz input.
    if (mode_byte & 0x80) != 0
        && let Ok(text) = std::str::from_utf8(stream)
    {
        let _ = format_hidden_display("FUZZ_KEY", text);
        let structured = [
            SecretInput::value("U", format!("https://user:{text}@host.example/p?t={text}")),
            SecretInput::value("J", format!(r#"{{"{text}":"{text}"}}"#)),
        ];
        let _ = PatternSet::build(&structured);
    }

    let labels = exact_mask_labels(secrets.len());
    let raw_labels = exact_raw_mask_labels(&labels);
    let ps = PatternSet::build(&secrets);
    let stream_views = collect_views(stream);
    let oneshot = mask_bytes(&ps, stream);
    let oneshot_views = collect_views(&oneshot);

    let mut masker = Masker::new(Arc::clone(&ps));
    let mut chunked = Vec::with_capacity(stream.len());
    let mut pos = 0;
    let mut step_idx = 0;
    while pos < stream.len() {
        let step = chunk_plan[step_idx % chunk_plan.len()];
        let end = (pos + step).min(stream.len());
        masker.feed(&stream[pos..end], &mut chunked);
        pos = end;
        step_idx += 1;
    }
    masker.finish(&mut chunked);

    // Verify `Masker` reuse after `finish()` produces identical output.
    let mut reused = Vec::with_capacity(stream.len());
    masker.feed(stream, &mut reused);
    masker.finish(&mut reused);
    assert_eq!(reused, oneshot);

    assert_no_leaks(
        &secrets,
        &raw_labels,
        &labels,
        &stream_views,
        &oneshot_views,
        &oneshot,
        false,
    );
    assert_no_leaks(
        &secrets,
        &raw_labels,
        &labels,
        &stream_views,
        &oneshot_views,
        &chunked,
        true,
    );

    // Without base64 left-widening (all secrets < 12 bytes) and within the
    // escape hold cap, chunked output matches one-shot output byte for byte.
    if secrets.iter().all(|s| s.value.len() < 12) && stream.len() < 2048 {
        assert_eq!(chunked, oneshot);
    }

    // Exercise idle release paths (`Release::Raw` and `Release::Masked`) driven
    // by fuzz input bits.
    let mut masker_rel = Masker::new(Arc::clone(&ps));
    let mut rel_out = Vec::with_capacity(stream.len());
    let mut rpos = 0;
    let mut ridx = 0;
    while rpos < stream.len() {
        let step = chunk_plan[ridx % chunk_plan.len()];
        let end = (rpos + step).min(stream.len());
        masker_rel.feed(&stream[rpos..end], &mut rel_out);
        let bit = (schedule_bits >> (ridx % 8)) & 1;
        if bit == 1 && masker_rel.pending() > 0 {
            let mode = if ridx % 3 == 0 {
                Release::Masked
            } else {
                Release::Raw
            };
            masker_rel.release(mode, &mut rel_out);
        }
        rpos = end;
        ridx += 1;
    }
    masker_rel.finish(&mut rel_out);
    assert_no_leaks(
        &secrets,
        &raw_labels,
        &labels,
        &stream_views,
        &oneshot_views,
        &rel_out,
        true,
    );

    // Exercise interactive `min_hold` combined with mid-stream toggles and
    // idle releases.
    let mut masker_min = Masker::new(Arc::clone(&ps));
    masker_min.set_min_hold(MIN_PATTERN_BYTES);
    let mut min_out = Vec::with_capacity(stream.len());
    let mut mpos = 0;
    let mut midx = 0;
    while mpos < stream.len() {
        let step = chunk_plan[midx % chunk_plan.len()];
        let end = (mpos + step).min(stream.len());
        if midx > 0 && ((schedule_bits >> (midx % 8)) & 1) == 1 {
            masker_min.set_min_hold(if midx % 2 == 0 {
                MIN_PATTERN_BYTES
            } else {
                0
            });
        }
        masker_min.feed(&stream[mpos..end], &mut min_out);
        if midx % 4 == 1 && masker_min.pending() > 0 {
            masker_min.release(Release::Raw, &mut min_out);
        }
        mpos = end;
        midx += 1;
    }
    masker_min.finish(&mut min_out);
    assert_no_leaks(
        &secrets,
        &raw_labels,
        &labels,
        &stream_views,
        &oneshot_views,
        &min_out,
        true,
    );

    // Exercise >2 KiB escape-payload carry path and idle-release progress on
    // open string controls when driven by the mode byte.
    if (mode_byte & 0x40) != 0
        && let Some(first) = secrets.first()
        && is_always_masked_single_line(first.value.as_slice())
        && first.value.len() >= 10
        && !first.value.iter().any(|&b| b == 0x1b || b == 0x07 || b >= 0x80)
    {
        let s = first.value.as_slice();
        let split = (schedule_bits as usize % (s.len() - 4)) + 2;
        let st: &[u8] = match mode_byte & 0x03 {
            0 => b"\x07",
            1 => b"\x1b\\",
            2 => b"\xc2\x9c",
            _ => b"\x9c",
        };
        let mut long_doc = Vec::with_capacity(s.len() + 2600);
        long_doc.extend_from_slice(b" ");
        long_doc.extend_from_slice(&s[..split]);
        long_doc.extend_from_slice(b"\x1b]0;");
        long_doc.extend(std::iter::repeat_n(b'x', 2500));
        long_doc.extend_from_slice(st);
        long_doc.extend_from_slice(&s[split..]);
        long_doc.extend_from_slice(b" \n");

        let long_stream_views = collect_views(&long_doc);
        let long_oneshot = mask_bytes(&ps, &long_doc);
        let long_oneshot_views = collect_views(&long_oneshot);
        let mut m_long = Masker::new(Arc::clone(&ps));
        let mut long_out = Vec::with_capacity(long_doc.len());
        for chunk in long_doc.chunks(512) {
            m_long.feed(chunk, &mut long_out);
        }
        m_long.finish(&mut long_out);
        assert_no_leaks(
            &secrets[..1],
            &raw_labels,
            &labels,
            &long_stream_views,
            &long_oneshot_views,
            &long_out,
            true,
        );

        let mut m_prog = Masker::new(Arc::clone(&ps));
        let mut prog_out = Vec::new();
        m_prog.feed(b"u ", &mut prog_out);
        m_prog.feed(&s[..split.max(4)], &mut prog_out);
        m_prog.feed(b"\x9eEnter prompt: ", &mut prog_out);
        m_prog.release(Release::Masked, &mut prog_out);
        assert_eq!(m_prog.pending(), 0);
        m_prog.finish(&mut prog_out);
    }
});
