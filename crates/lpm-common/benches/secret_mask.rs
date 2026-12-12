use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use lpm_common::secret_mask::{Masker, PatternSet, SecretInput};

fn synthetic_secrets(count: usize) -> Vec<SecretInput> {
    let mut secrets = Vec::with_capacity(count);
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next_str = |len: usize| -> String {
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let idx = ((state >> 33) as usize) % alphabet.len();
            s.push(alphabet[idx] as char);
        }
        s
    };

    // Two realistic PEM keys.
    for i in 0..2 {
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for _ in 0..24 {
            pem.push_str(&next_str(64));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        secrets.push(SecretInput::value(format!("PEM_KEY_{i}"), pem));
    }

    // One service-account JSON.
    let sa = format!(
        "{{\"type\":\"service_account\",\"project_id\":\"acme-prod\",\"private_key_id\":\"{}\",\"private_key\":\"-----BEGIN PRIVATE KEY-----\\n{}\\n{}\\n-----END PRIVATE KEY-----\\n\",\"client_email\":\"bot@acme.iam.gserviceaccount.com\"}}",
        next_str(24),
        next_str(64),
        next_str(64),
    );
    secrets.push(SecretInput::value("GCP_SA", sa));

    // One 1500-byte token.
    secrets.push(SecretInput::value("LONG_TOKEN", next_str(1500)));

    // One database URL.
    secrets.push(SecretInput::value(
        "DATABASE_URL",
        format!(
            "postgresql://postgres:{}@db.example.supabase.co:5432/postgres?sslmode=require",
            next_str(24)
        ),
    ));

    // Remaining API keys & tokens.
    let prefixes = [
        "sk_live_",
        "ghp_",
        "sk-ant-api03-",
        "sb_secret_",
        "xoxb-",
        "",
    ];
    while secrets.len() < count {
        let idx = secrets.len();
        let prefix = prefixes[idx % prefixes.len()];
        let val = format!("{prefix}{}", next_str(28));
        secrets.push(SecretInput::value(format!("SECRET_{idx}"), val));
    }
    secrets
}

fn plain_log_corpus(bytes: usize) -> Vec<u8> {
    let line = b"2026-12-12T15:00:00.123Z INFO http::server request completed status=200 latency_ms=14 path=/api/v1/projects/acme/builds\n";
    let mut out = Vec::with_capacity(bytes + line.len());
    while out.len() < bytes {
        out.extend_from_slice(line);
    }
    out.truncate(bytes);
    out
}

fn ansi_log_corpus(bytes: usize) -> Vec<u8> {
    let line = b"\x1b[2m2026-12-12T15:00:00.123Z\x1b[0m \x1b[32mINFO\x1b[0m \x1b[1mhttp::server\x1b[0m status=\x1b[36m200\x1b[0m latency_ms=14 path=/api/v1/projects\n";
    let mut out = Vec::with_capacity(bytes + line.len());
    while out.len() < bytes {
        out.extend_from_slice(line);
    }
    out.truncate(bytes);
    out
}

fn utf8_log_corpus(bytes: usize) -> Vec<u8> {
    let line =
        "2026-12-12 INFO ビルド完了 プロジェクト=acme 状態=成功 🎉 latency=12ms\n".as_bytes();
    let mut out = Vec::with_capacity(bytes + line.len());
    while out.len() < bytes {
        out.extend_from_slice(line);
    }
    out.truncate(bytes);
    out
}

fn bench_build(c: &mut Criterion) {
    let s50 = synthetic_secrets(50);
    let s200 = synthetic_secrets(200);
    let p50 = PatternSet::build(&s50);
    let p200 = PatternSet::build(&s200);
    eprintln!(
        "secret_mask 50 secrets: patterns={} total_bytes={} (nfa={} depth={})",
        p50.pattern_count(),
        p50.memory_usage(),
        p50.stats().nfa_bytes,
        p50.stats().depth_table_bytes,
    );
    eprintln!(
        "secret_mask 200 secrets: patterns={} total_bytes={} (nfa={} depth={})",
        p200.pattern_count(),
        p200.memory_usage(),
        p200.stats().nfa_bytes,
        p200.stats().depth_table_bytes,
    );

    let mut group = c.benchmark_group("secret_mask/build");
    group.bench_function("50_secrets", |b| {
        b.iter(|| black_box(PatternSet::build(black_box(&s50))));
    });
    group.bench_function("200_secrets", |b| {
        b.iter(|| black_box(PatternSet::build(black_box(&s200))));
    });
    group.finish();
}

fn bench_throughput(c: &mut Criterion) {
    const CORPUS_BYTES: usize = 1024 * 1024;
    let ps = PatternSet::build(&synthetic_secrets(50));
    let plain = plain_log_corpus(CORPUS_BYTES);
    let ansi = ansi_log_corpus(CORPUS_BYTES);
    let utf8 = utf8_log_corpus(CORPUS_BYTES);

    let mut group = c.benchmark_group("secret_mask/throughput_50_secrets");
    group.throughput(Throughput::Bytes(CORPUS_BYTES as u64));

    for (name, corpus) in [("plain", &plain), ("ansi", &ansi), ("utf8", &utf8)] {
        group.bench_function(name, |b| {
            let mut out = Vec::with_capacity(CORPUS_BYTES + 1024);
            b.iter(|| {
                out.clear();
                let mut masker = Masker::new(Arc::clone(&ps));
                for chunk in corpus.chunks(16 * 1024) {
                    masker.feed(black_box(chunk), &mut out);
                }
                masker.finish(&mut out);
                black_box(out.len())
            });
        });
    }
    group.finish();

    // Shared-prefix regression benchmark: 200 secrets sharing a known prefix
    // against a stream rich in shared-prefix tokens.
    let shared_prefix = format!("{}SharedPrefix12345_", concat!("sk_", "live_"));
    let shared_secrets: Vec<SecretInput> = (0..200)
        .map(|i| SecretInput::value(format!("SHARED_{i}"), format!("{shared_prefix}{i:04}_tail")))
        .collect();
    let shared_ps = PatternSet::build(&shared_secrets);
    let shared_line = format!("token={shared_prefix}other_value_not_matching_any_secret\n");
    let shared_line = shared_line.as_bytes();
    let mut shared_corpus = Vec::with_capacity(CORPUS_BYTES + shared_line.len());
    while shared_corpus.len() < CORPUS_BYTES {
        shared_corpus.extend_from_slice(shared_line);
    }
    shared_corpus.truncate(CORPUS_BYTES);

    let mut shared_group = c.benchmark_group("secret_mask/shared_prefix_200");
    shared_group.throughput(Throughput::Bytes(CORPUS_BYTES as u64));
    shared_group.bench_function("shared_prefix_hits", |b| {
        let mut out = Vec::with_capacity(CORPUS_BYTES + 1024);
        b.iter(|| {
            out.clear();
            let mut masker = Masker::new(Arc::clone(&shared_ps));
            for chunk in shared_corpus.chunks(16 * 1024) {
                masker.feed(black_box(chunk), &mut out);
            }
            masker.finish(&mut out);
            black_box(out.len())
        });
    });
    shared_group.finish();

    // Open-string-control regression benchmark (stray 0x9e / unterminated OSC
    // followed by 1 MiB of matching log lines).
    let open_ps = PatternSet::build(&[SecretInput::value("DB_USER", "postgres")]);
    let pg_line =
        b"2026-12-12T15:00:00Z INFO db::pool connection opened user=postgres db=app status=ok\n";
    let mut open_osc = Vec::with_capacity(CORPUS_BYTES + pg_line.len());
    open_osc.extend_from_slice(b"\x1b]0;unterminated ");
    while open_osc.len() < CORPUS_BYTES {
        open_osc.extend_from_slice(pg_line);
    }
    open_osc.truncate(CORPUS_BYTES);

    let mut open_group = c.benchmark_group("secret_mask/open_string_control");
    open_group.throughput(Throughput::Bytes(CORPUS_BYTES as u64));
    open_group.bench_function("unterminated_osc_64k", |b| {
        let mut out = Vec::with_capacity(CORPUS_BYTES + 1024);
        b.iter(|| {
            out.clear();
            let mut masker = Masker::new(Arc::clone(&open_ps));
            for chunk in open_osc.chunks(64 * 1024) {
                masker.feed(black_box(chunk), &mut out);
            }
            masker.finish(&mut out);
            black_box(out.len())
        });
    });
    open_group.finish();

    // Repeated diverging-region regression benchmark (secrets swallowing PM openers).
    let div_ps = PatternSet::build(&[
        SecretInput::value("K0", "ABCDEFGHIJKL"),
        SecretInput::value("K1", "fwylPN0v4DF"),
    ]);
    let div_unit = b"ABCDEF\x1b^x\x9cGHIJKL0 ";
    let div_bytes = 128 * 1024;
    let mut div_corpus = Vec::with_capacity(div_bytes + div_unit.len());
    while div_corpus.len() < div_bytes {
        div_corpus.extend_from_slice(div_unit);
    }
    div_corpus.truncate(div_bytes);

    let mut div_group = c.benchmark_group("secret_mask/diverging_regions");
    div_group.throughput(Throughput::Bytes(div_bytes as u64));
    div_group.bench_function("repeated_pm_64b", |b| {
        let mut out = Vec::with_capacity(div_bytes + 1024);
        b.iter(|| {
            out.clear();
            let mut masker = Masker::new(Arc::clone(&div_ps));
            for chunk in div_corpus.chunks(64) {
                masker.feed(black_box(chunk), &mut out);
            }
            masker.finish(&mut out);
            black_box(out.len())
        });
    });

    let non_div_ps = PatternSet::build(&[
        SecretInput::value("S0", "AAAA"),
        SecretInput::value("S1", "ABCDEFGHIJKL"),
    ]);
    let mut non_div_chunk = Vec::with_capacity(16 * 1024 + 64);
    for _ in 0..1820 {
        non_div_chunk.extend_from_slice(b"AAAA\x1b[0m ");
    }
    non_div_chunk.extend_from_slice(b"ABCDEF\x1b^x\x9cGHIJKL");
    let mut non_div_corpus = Vec::with_capacity(div_bytes + non_div_chunk.len());
    while non_div_corpus.len() < div_bytes {
        non_div_corpus.extend_from_slice(&non_div_chunk);
    }
    non_div_corpus.truncate(div_bytes);
    div_group.bench_function("non_diverging_before_diverging_16k", |b| {
        let mut out = Vec::with_capacity(div_bytes + 1024);
        b.iter(|| {
            out.clear();
            let mut masker = Masker::new(Arc::clone(&non_div_ps));
            for chunk in non_div_corpus.chunks(non_div_chunk.len()) {
                masker.feed(black_box(chunk), &mut out);
            }
            masker.finish(&mut out);
            black_box(out.len())
        });
    });

    let esc_div_ps = PatternSet::build(&[SecretInput::value("S", "abcdefghi")]);
    let esc_div_unit = b"abcd\x1b[\x9dmefghi";
    let mut esc_div_corpus = Vec::with_capacity(div_bytes + esc_div_unit.len());
    while esc_div_corpus.len() < div_bytes {
        esc_div_corpus.extend_from_slice(esc_div_unit);
    }
    esc_div_corpus.truncate(div_bytes);
    div_group.bench_function("dense_diverging_escape_slot_16k", |b| {
        let mut out = Vec::with_capacity(div_bytes + 1024);
        b.iter(|| {
            out.clear();
            let mut masker = Masker::new(Arc::clone(&esc_div_ps));
            for chunk in esc_div_corpus.chunks(16 * 1024) {
                masker.feed(black_box(chunk), &mut out);
            }
            masker.finish(&mut out);
            black_box(out.len())
        });
    });
    div_group.finish();
}

criterion_group!(benches, bench_build, bench_throughput);
criterion_main!(benches);
