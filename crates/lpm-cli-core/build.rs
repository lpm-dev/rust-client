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
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // Reserve an 8 MiB main-thread stack for unit tests so deeply nested
        // command/manifest tests do not overflow Windows' 1 MiB default stack.
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            println!("cargo:rustc-link-arg-tests=/STACK:8388608");
        } else {
            println!("cargo:rustc-link-arg-tests=-Wl,--stack,8388608");
        }
    }
    compress_embedded_asset(
        "src/commands/skills/dashboard/assets/dashboard.css",
        "dashboard.css.gz",
    );
    compress_embedded_asset(
        "src/commands/skills/dashboard/assets/dashboard.js",
        "dashboard.js.gz",
    );
    compress_embedded_asset("src/templates/graph.html", "graph.html.gz");
}
