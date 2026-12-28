//! Windows takes a program whose name holds "install", "setup", "update" or
//! "patch" for an installer, and asks to elevate it before it starts, so an
//! unelevated terminal gets os error 740, unless the program's manifest
//! says what rights it needs. Test targets here have such names, so the
//! linker embeds a manifest in each test binary, whose default UAC entry
//! runs it as its caller (`asInvoker`).

fn macos_deployment_target_major() -> Option<u32> {
    std::env::var("MACOSX_DEPLOYMENT_TARGET")
        .ok()?
        .split('.')
        .next()?
        .parse()
        .ok()
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // Reserve an 8 MiB main-thread stack directly from build.rs so CI
        // environments that set RUSTFLAGS (overriding .cargo/config.toml) do
        // not silently fall back to Windows' 1 MiB default stack.
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            println!("cargo:rustc-link-arg-bins=/STACK:8388608");
            println!("cargo:rustc-link-arg-bins=delayimp.lib");
            for dll in ["userenv.dll", "mpr.dll", "shell32.dll"] {
                println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{dll}");
            }
            if let Ok(out_dir) = std::env::var("OUT_DIR") {
                let manifest_path = std::path::PathBuf::from(out_dir).join("lpm-cli.manifest");
                const MANIFEST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"#;
                std::fs::write(&manifest_path, MANIFEST_XML).expect(
                    "failed to write Windows longPathAware application manifest to OUT_DIR",
                );
                println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
                println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:NO");
                println!(
                    "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
                    manifest_path.display()
                );
            }
            println!("cargo:rustc-link-arg-tests=/MANIFEST:EMBED");
        } else {
            println!("cargo:rustc-link-arg-bins=-Wl,--stack,8388608");
        }
    }
    println!("cargo:rustc-check-cfg=cfg(lpm_macos_min_15)");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
        // Drop unused system dylib load commands (such as libiconv.2.dylib);
        // our LocalAuthentication loader holds a direct `LAErrorDomain` symbol
        // reference so LocalAuthentication stays linked across Apple linkers.
        println!("cargo:rustc-link-arg-bins=-Wl,-dead_strip_dylibs");
        let targets_macos_15_or_newer =
            macos_deployment_target_major().is_some_and(|major| major >= 15);
        if targets_macos_15_or_newer {
            println!("cargo:rustc-cfg=lpm_macos_min_15");
        }
    }
    // Chained fixups are default at macOS 15+, but keeping `-fixup_chains`
    // explicitly ensures builds with an older deployment target (such as
    // `cargo install --git` outside `.cargo/config.toml`) still emit them.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
        && std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64")
    {
        println!("cargo:rustc-link-arg-bins=-Wl,-fixup_chains");
    }
}
