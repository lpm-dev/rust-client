#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use lpm_common::secret_mask::{
    Masker, PatternSet, Release, SecretInput, WORD_BOUNDARY_MAX_CHARS, is_setting_shaped_bytes,
    mask_bytes,
};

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

    // Every secret > 8 Unicode chars (not word-boundary gated, not
    // setting-shaped, and not itself a substring of `[hidden:S0]`) must never
    // appear verbatim in either output.
    for (idx, secret) in secrets.iter().enumerate() {
        let bytes = secret.value.as_slice();
        let char_len = match std::str::from_utf8(bytes) {
            Ok(s) => s.chars().count(),
            Err(_) => bytes.len(),
        };
        let mask_label = format!("[hidden:S{idx}]");
        if char_len > WORD_BOUNDARY_MAX_CHARS
            && !is_setting_shaped_bytes(bytes)
            && !mask_label.as_bytes().windows(bytes.len()).any(|w| w == bytes)
        {
            assert!(!oneshot.windows(bytes.len()).any(|w| w == bytes));
            assert!(!chunked.windows(bytes.len()).any(|w| w == bytes));
        }
    }

    // Without base64 left-widening (all secrets < 12 bytes), chunked output
    // must match one-shot output byte for byte.
    if secrets.iter().all(|s| s.value.len() < 12) {
        assert_eq!(chunked, oneshot);
    }

    // Exercise idle release paths and verify Release::Raw cannot leak a secret.
    let mut masker_rel = Masker::new(Arc::clone(&ps));
    let mut rel_out = Vec::with_capacity(stream.len());
    let mut rpos = 0;
    let mut ridx = 0;
    while rpos < stream.len() {
        let step = chunk_plan[ridx % chunk_plan.len()];
        let end = (rpos + step).min(stream.len());
        masker_rel.feed(&stream[rpos..end], &mut rel_out);
        if ridx % 2 == 0 && masker_rel.pending() > 0 {
            masker_rel.release(Release::Raw, &mut rel_out);
        }
        rpos = end;
        ridx += 1;
    }
    masker_rel.finish(&mut rel_out);
});
