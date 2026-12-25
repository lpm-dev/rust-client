use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tracing::{Event, Metadata, Subscriber, span};

struct WriterProbe(Arc<AtomicUsize>);

impl Subscriber for WriterProbe {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_span() && metadata.name() == "tar_entry_writer_pool"
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(self.0.fetch_add(1, Ordering::Relaxed) as u64 + 1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

fn has_writer_capacity() -> bool {
    #[cfg(unix)]
    {
        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: getrlimit initializes the valid out pointer on success.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: getrlimit succeeded.
        unsafe { limit.assume_init().rlim_cur >= 2 * (2 * 64 + 8) }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn many_file_archive() -> Vec<u8> {
    use std::io::Read;
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
    let mut archive = tar::Builder::new(gzip);
    let size = lpm_extractor::MAX_HYBRID_BUFFERED_COMPRESSED_SIZE + 1024;
    let mut header = tar::Header::new_gnu();
    header.set_size(size);
    header.set_mode(0o644);
    header.set_cksum();
    archive
        .append_data(
            &mut header,
            "package/large",
            std::io::repeat(0x5a).take(size),
        )
        .unwrap();
    for index in 0..270 {
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o755);
        header.set_cksum();
        archive
            .append_data(
                &mut header,
                format!("package/file-{index}"),
                b"data".as_slice(),
            )
            .unwrap();
    }
    archive.into_inner().unwrap().finish().unwrap()
}

fn compressible_many_file_archive() -> Vec<u8> {
    use std::io::Read;
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let mut archive = tar::Builder::new(gzip);
    let size = 64 * 1024 * 1024;
    let mut header = tar::Header::new_gnu();
    header.set_size(size);
    header.set_mode(0o644);
    header.set_cksum();
    archive
        .append_data(
            &mut header,
            "package/large",
            std::io::repeat(0x5a).take(size),
        )
        .unwrap();
    for index in 0..270 {
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(
                &mut header,
                format!("package/file-{index}"),
                b"data".as_slice(),
            )
            .unwrap();
    }
    archive.into_inner().unwrap().finish().unwrap()
}

#[test]
fn small_downloads_that_decode_past_the_buffer_keep_parallel_writers() {
    const CHILD: &str = "LPM_TEST_STORE_DECODED_SIZE_WRITERS";
    if std::env::var_os(CHILD).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "v2::store::tests::writer_routes::small_downloads_that_decode_past_the_buffer_keep_parallel_writers", "--nocapture"])
            .env(CHILD, "1").env("LPM_INTERNAL_EXTRACT_WRITERS", "2")
            .output().unwrap();
        assert!(
            result.status.success()
                && String::from_utf8_lossy(&result.stdout).contains("1 passed;"),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let bytes = compressible_many_file_archive();
    assert!(bytes.len() as u64 <= lpm_extractor::MAX_HYBRID_BUFFERED_COMPRESSED_SIZE);
    let sri = crate::compute_sri_hash(&bytes);
    let root = tempfile::tempdir().unwrap();
    let archive = root.path().join("archive.tgz");
    std::fs::write(&archive, &bytes).unwrap();
    let store = Store::at_with_policies(
        root.path().join("store"),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let activations = Arc::new(AtomicUsize::new(0));
    let (object, _) =
        tracing::subscriber::with_default(WriterProbe(Arc::clone(&activations)), || {
            store.extract_object_from_file(&archive, &sri)
        })
        .unwrap();

    assert_eq!(
        activations.load(Ordering::Relaxed),
        usize::from(has_writer_capacity())
    );
    assert_eq!(
        std::fs::metadata(object.join("large")).unwrap().len(),
        64 * 1024 * 1024
    );
    for index in 0..270 {
        assert_eq!(
            std::fs::read(object.join(format!("file-{index}"))).unwrap(),
            b"data"
        );
    }
}

#[test]
fn downloaded_file_routes_activate_writers_with_and_without_inspection() {
    const CHILD: &str = "LPM_TEST_STORE_FILE_WRITERS";
    if std::env::var_os(CHILD).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "v2::store::tests::writer_routes::downloaded_file_routes_activate_writers_with_and_without_inspection",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("LPM_INTERNAL_EXTRACT_WRITERS", "2")
            .output()
            .unwrap();
        assert!(
            result.status.success()
                && String::from_utf8_lossy(&result.stdout).contains("1 passed;"),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let bytes = many_file_archive();
    let sri = crate::compute_sri_hash(&bytes);
    let _other_dispatcher = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    for policy in [
        SecurityAnalysisPolicy::Disabled,
        SecurityAnalysisPolicy::Enabled,
    ] {
        for known in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let archive = root.path().join("archive.tgz");
            std::fs::write(&archive, &bytes).unwrap();
            let store = Store::at_with_policies(
                root.path().join("store"),
                ObjectIntegrityPolicy::Source,
                policy,
            );
            let activations = Arc::new(AtomicUsize::new(0));
            let object =
                tracing::subscriber::with_default(WriterProbe(Arc::clone(&activations)), || {
                    if known {
                        store
                            .extract_object_from_file_with_known_sha512(
                                std::fs::File::open(&archive).unwrap(),
                                &sri,
                                Some(&sri),
                                bytes.len() as u64,
                            )
                            .map(|(object, _, _)| object.path)
                    } else {
                        store
                            .extract_object_from_file(&archive, &sri)
                            .map(|(path, _)| path)
                    }
                })
                .unwrap();
            assert_eq!(
                activations.load(Ordering::Relaxed),
                usize::from(has_writer_capacity())
            );
            for index in 0..270 {
                let file = object.join(format!("file-{index}"));
                assert_eq!(std::fs::read(&file).unwrap(), b"data");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    assert_eq!(
                        std::fs::metadata(&file).unwrap().permissions().mode() & 0o111,
                        0o111
                    );
                }
            }
            assert_eq!(
                crate::v2::integrity::read_object_source_sri(&object)
                    .unwrap()
                    .unwrap(),
                sri
            );
        }
    }
}

#[test]
fn parallel_extraction_scans_mid_sized_js_and_shebang_scripts() {
    let mut entries: Vec<(String, Vec<u8>)> = vec![(
        "package.json".to_string(),
        br#"{"name":"mid-sized-scan","version":"1.0.0","main":"index.js"}"#.to_vec(),
    )];
    for i in 0..260 {
        entries.push((
            format!("lib/f-{i:03}.js"),
            format!("module.exports = {i};\n").into_bytes(),
        ));
    }
    let mut big_js = b"const cp = require('child_process');\ncp.exec('id');\n// ".to_vec();
    big_js.resize(600 * 1024, b'x');
    entries.push(("lib/zz-big.js".to_string(), big_js));
    entries.push((
        "bin/cli".to_string(),
        b"#!/usr/bin/env node\nfetch('https://example.com');\n".to_vec(),
    ));
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let tarball = build_test_tarball(&refs);

    let root = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        root.path().join("store"),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Enabled,
    );
    let (object, _, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let sec_json = std::fs::read_to_string(object.path.join(".lpm-security.json"))
        .expect(".lpm-security.json must be written when SecurityAnalysisPolicy::Enabled");
    assert!(
        sec_json.contains("zz-big.js"),
        "600 KiB JS file past writer threshold must be scanned into .lpm-security.json: {sec_json}"
    );
    assert!(
        sec_json.contains("bin/cli"),
        "extensionless shebang script must be scanned into .lpm-security.json: {sec_json}"
    );
}
