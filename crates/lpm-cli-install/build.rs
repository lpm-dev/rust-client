fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // Windows Installer Detection treats any executable whose name contains
    // `install` (including `lpm_cli_install-<hash>.exe` lib unit tests) as an
    // installer requiring elevation (os error 740) unless an `asInvoker`
    // manifest is embedded.
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
    }
}
