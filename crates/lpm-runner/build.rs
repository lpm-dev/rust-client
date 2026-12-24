fn compress_embedded_asset(relative_src: &str, output_name: &str) {
    use std::io::Write as _;

    println!("cargo:rerun-if-changed={relative_src}");
    let raw = std::fs::read(relative_src)
        .unwrap_or_else(|error| panic!("failed to read embedded asset {relative_src}: {error}"));
    let out_dir = std::path::PathBuf::from(
        std::env::var_os("OUT_DIR").expect("OUT_DIR must be set for build script"),
    );
    let mut encoder = flate2::GzBuilder::new().mtime(0).write(
        Vec::with_capacity(raw.len() / 3),
        flate2::Compression::best(),
    );
    encoder
        .write_all(&raw)
        .expect("gzip compression of embedded asset must succeed");
    let compressed = encoder
        .finish()
        .expect("gzip finish for embedded asset must succeed");
    std::fs::write(out_dir.join(output_name), compressed)
        .unwrap_or_else(|error| panic!("failed to write compressed asset {output_name}: {error}"));
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    compress_embedded_asset("src/broker_preload.cjs", "broker_preload.cjs.gz");
    compress_embedded_asset(
        "src/lpm_ts_runtime_loader.cjs",
        "lpm_ts_runtime_loader.cjs.gz",
    );
    compress_embedded_asset(
        "src/lpm_ts_runtime_worker.cjs",
        "lpm_ts_runtime_worker.cjs.gz",
    );
}
