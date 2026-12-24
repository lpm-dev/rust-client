fn compress_embedded_asset(relative_src: &str, output_name: &str) {
    use std::io::Write as _;

    println!("cargo:rerun-if-changed={relative_src}");
    let raw = std::fs::read_to_string(relative_src).unwrap_or_else(|error| {
        panic!("failed to read UTF-8 embedded asset {relative_src}: {error}")
    });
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
    compress_embedded_asset(
        "../lpm-cli/schemas/lpm.config.schema.json",
        "lpm.config.schema.json.gz",
    );
}
