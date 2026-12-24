fn compress_embedded_asset(relative_src: &str, output_name: &str, sha256_env: Option<&str>) {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    use std::io::Write as _;

    println!("cargo:rerun-if-changed={relative_src}");
    let raw = std::fs::read_to_string(relative_src).unwrap_or_else(|error| {
        panic!("failed to read UTF-8 embedded asset {relative_src}: {error}")
    });
    if let Some(env_name) = sha256_env {
        let digest = sha2::Sha256::digest(raw.as_bytes());
        let mut hex = String::with_capacity(digest.len() * 2);
        for byte in digest {
            let _ = write!(hex, "{byte:02x}");
        }
        println!("cargo:rustc-env={env_name}={hex}");
    }
    let out_dir = std::path::PathBuf::from(
        std::env::var_os("OUT_DIR").expect("OUT_DIR must be set for build script"),
    );
    let mut encoder = flate2::GzBuilder::new().mtime(0).write(
        Vec::with_capacity(raw.len() / 3),
        flate2::Compression::best(),
    );
    encoder
        .write_all(raw.as_bytes())
        .expect("gzip compression of embedded asset must succeed");
    let compressed = encoder
        .finish()
        .expect("gzip finish for embedded asset must succeed");
    std::fs::write(out_dir.join(output_name), compressed)
        .unwrap_or_else(|error| panic!("failed to write compressed asset {output_name}: {error}"));
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    compress_embedded_asset("src/broker_preload.cjs", "broker_preload.cjs.gz", None);
    compress_embedded_asset(
        "src/lpm_ts_runtime_loader.cjs",
        "lpm_ts_runtime_loader.cjs.gz",
        Some("LPM_TS_RUNTIME_LOADER_SHA256"),
    );
    compress_embedded_asset(
        "src/lpm_ts_runtime_worker.cjs",
        "lpm_ts_runtime_worker.cjs.gz",
        Some("LPM_TS_RUNTIME_WORKER_SHA256"),
    );
}
