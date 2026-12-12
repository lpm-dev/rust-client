#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use lpm_common::secret_mask::{
    Masker, MIN_PATTERN_BYTES, PatternSet, Release, SecretInput, WORD_BOUNDARY_MAX_CHARS,
    is_setting_shaped_bytes, mask_bytes, render_reading_text,
};

fn strip_mask_labels(bytes: &[u8]) -> Vec<u8> {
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

fn assert_no_leaks(secrets: &[SecretInput], output: &[u8]) {
    let raw_stripped = strip_mask_labels(output);
    let readings = [
        strip_mask_labels(&render_reading_text(output, false, false)),
        strip_mask_labels(&render_reading_text(output, true, false)),
        strip_mask_labels(&render_reading_text(output, true, true)),
    ];
    for secret in secrets {
        let bytes = secret.value.as_slice();
        let char_len = match std::str::from_utf8(bytes) {
            Ok(s) => s.chars().count(),
            Err(_) => bytes.len(),
        };
        if char_len > WORD_BOUNDARY_MAX_CHARS && !is_setting_shaped_bytes(bytes) {
            assert!(!raw_stripped.windows(bytes.len()).any(|w| w == bytes));
            for reading in &readings {
                assert!(!reading.windows(bytes.len()).any(|w| w == bytes));
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 12 {
        return;
    }
    let secret_count = (data[0] as usize % 4) + 1;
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
    let stream = &data[cursor + 3..];
    if stream.is_empty() {
        return;
    }

    let ps = PatternSet::build(&secrets);
    let oneshot = mask_bytes(&ps, stream);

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

    assert_no_leaks(&secrets, &oneshot);
    assert_no_leaks(&secrets, &chunked);

    // Without base64 left-widening (all secrets < 12 bytes), chunked output
    // must match one-shot output byte for byte.
    if secrets.iter().all(|s| s.value.len() < 12) {
        assert_eq!(chunked, oneshot);
    }

    // Exercise idle release paths (`Release::Raw` and `Release::Masked`) and
    // verify neither can leak a secret in raw output or any terminal reading.
    let mut masker_rel = Masker::new(Arc::clone(&ps));
    let mut rel_out = Vec::with_capacity(stream.len());
    let mut rpos = 0;
    let mut ridx = 0;
    while rpos < stream.len() {
        let step = chunk_plan[ridx % chunk_plan.len()];
        let end = (rpos + step).min(stream.len());
        masker_rel.feed(&stream[rpos..end], &mut rel_out);
        if masker_rel.pending() > 0 {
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
    assert_no_leaks(&secrets, &rel_out);

    // Exercise interactive `min_hold` path.
    let mut masker_min = Masker::new(Arc::clone(&ps));
    masker_min.set_min_hold(MIN_PATTERN_BYTES);
    let mut min_out = Vec::with_capacity(stream.len());
    let mut mpos = 0;
    let mut midx = 0;
    while mpos < stream.len() {
        let step = chunk_plan[midx % chunk_plan.len()];
        let end = (mpos + step).min(stream.len());
        masker_min.feed(&stream[mpos..end], &mut min_out);
        mpos = end;
        midx += 1;
    }
    masker_min.finish(&mut min_out);
    assert_no_leaks(&secrets, &min_out);
});
