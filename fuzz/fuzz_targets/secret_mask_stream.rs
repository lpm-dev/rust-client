#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use lpm_common::secret_mask::{Masker, PatternSet, Release, SecretInput, mask_bytes};

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let secret_count = (data[0] as usize % 4) + 1;
    let mut cursor = 1usize;
    let mut secrets = Vec::with_capacity(secret_count);
    for idx in 0..secret_count {
        if cursor >= data.len() {
            break;
        }
        let len = (data[cursor] as usize % 48) + 4;
        cursor += 1;
        let end = (cursor + len).min(data.len());
        if end > cursor {
            secrets.push(SecretInput::value(format!("S{idx}"), &data[cursor..end]));
        }
        cursor = end;
    }
    if cursor >= data.len() {
        return;
    }
    let chunk_step = (data[cursor] as usize % 19) + 1;
    let stream = &data[cursor + 1..];
    if stream.is_empty() {
        return;
    }

    let ps = PatternSet::build(&secrets);
    let oneshot = mask_bytes(&ps, stream);

    let mut masker = Masker::new(Arc::clone(&ps));
    let mut chunked = Vec::with_capacity(stream.len());
    for chunk in stream.chunks(chunk_step) {
        masker.feed(chunk, &mut chunked);
    }
    masker.finish(&mut chunked);

    // Every secret long enough to be masked without word-boundary rejection
    // must never appear verbatim in either output.
    for secret in &secrets {
        let bytes = secret.value.as_slice();
        if bytes.len() > 8 && !lpm_common::secret_mask::is_setting_shaped_bytes(bytes) {
            assert!(!oneshot.windows(bytes.len()).any(|w| w == bytes));
            assert!(!chunked.windows(bytes.len()).any(|w| w == bytes));
        }
    }

    // Also exercise release paths without panicking.
    let mut masker_rel = Masker::new(Arc::clone(&ps));
    let mut rel_out = Vec::with_capacity(stream.len());
    for (i, chunk) in stream.chunks(chunk_step).enumerate() {
        masker_rel.feed(chunk, &mut rel_out);
        if i % 3 == 0 && masker_rel.pending() > 0 {
            let how = if masker_rel.partial_len() < 4 {
                Release::Raw
            } else {
                Release::Masked
            };
            masker_rel.release(how, &mut rel_out);
        }
    }
    masker_rel.finish(&mut rel_out);
});
