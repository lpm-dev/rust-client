//! **Tier placement: cli-binary.** Justification class: **intentionally
//! minimal binary-surface repro**. The property under test is how the
//! linker wrote the `lpm-rs` executable itself, which only the built binary
//! shows; the workflow harness runs it but can't inspect it.

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn apple_silicon_binary_links_with_chained_fixups() {
    let output = std::process::Command::new("otool")
        .args(["-l", env!("CARGO_BIN_EXE_lpm-rs")])
        .output()
        .expect("otool runs");
    assert!(output.status.success(), "otool failed: {output:?}");
    let load_commands = String::from_utf8_lossy(&output.stdout);
    assert!(
        load_commands.contains("LC_DYLD_CHAINED_FIXUPS"),
        "lpm-rs was linked with classic rebase opcodes, which dyld applies at every launch"
    );
}

#[cfg(all(target_os = "macos", lpm_macos_delay_load))]
#[test]
fn macos_release_binary_delay_loads_apple_frameworks() {
    let output = std::process::Command::new("otool")
        .args(["-l", env!("CARGO_BIN_EXE_lpm-rs")])
        .output()
        .expect("otool runs");
    assert!(output.status.success(), "otool failed: {output:?}");
    let load_commands = String::from_utf8_lossy(&output.stdout);

    // Verify LC_BUILD_VERSION minos >= 15.0 alongside delay-init so the
    // binary matches the declared macOS 15+ minimum (ld warns when minos < 15).
    let build_version_blocks: Vec<&str> = load_commands
        .split("Load command ")
        .filter(|block| block.contains("cmd LC_BUILD_VERSION"))
        .collect();
    assert!(
        !build_version_blocks.is_empty(),
        "expected LC_BUILD_VERSION in lpm-rs"
    );
    for block in build_version_blocks {
        let minos = block
            .lines()
            .find_map(|line| line.trim().strip_prefix("minos "))
            .map(str::trim)
            .expect("LC_BUILD_VERSION must declare minos");
        let major: u32 = minos
            .split('.')
            .next()
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| panic!("invalid minos value: {minos}"));
        assert!(
            major >= 15,
            "lpm-rs must declare LC_BUILD_VERSION minos >= 15.0 so dyld honors delay-init, got {minos}"
        );
    }

    for framework in [
        "CoreFoundation",
        "Security",
        "CoreServices",
        "LocalAuthentication",
    ] {
        let needle = format!("/System/Library/Frameworks/{framework}.framework/");
        let matched_blocks: Vec<&str> = load_commands
            .split("Load command ")
            .filter(|block| block.contains("cmd LC_LOAD_DYLIB") && block.contains(&needle))
            .collect();
        assert!(
            !matched_blocks.is_empty(),
            "expected {framework}.framework in LC_LOAD_DYLIB entries of lpm-rs"
        );
        for block in matched_blocks {
            assert!(
                block.contains("options delay-init"),
                "{framework}.framework must be delay-loaded (`options delay-init`), got:\n{block}"
            );
        }
    }
}

#[cfg(all(target_os = "macos", lpm_macos_delay_load))]
#[test]
fn macos_release_binary_initializes_delayed_local_authentication_on_keychain_paths() {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let project = temp.path().join("project");
    std::fs::create_dir_all(&home).expect("create home");
    std::fs::create_dir_all(&project).expect("create project");
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"delay-load-probe","version":"0.1.0"}"#,
    )
    .expect("write package.json");
    std::fs::write(
        project.join("lpm.json"),
        r#"{"vault":"delay-load-probe-00000000"}"#,
    )
    .expect("write lpm.json");

    // Seed an active shared-keychain authority entry for https://lpm.dev so
    // `lpm whoami --json` executes a read-only non-interactive Keychain probe
    // (`lpm-auth/src/macos_keychain.rs` -> `LAContext::new`).
    // sha256("access\0https://lpm.dev")
    const DEFAULT_REGISTRY_ACCESS_ID: &str =
        "41c1b09ae272839b0a1fd749b7a4aa267af0170297f6b5b887c2b1157efb9c93";
    std::fs::write(
        home.join(".credential-authority.json"),
        format!(
            r#"{{"version":1,"credentials":{{"{DEFAULT_REGISTRY_ACCESS_ID}":{{"state":"active","backend":"shared_keychain","credential_digest":"0000000000000000000000000000000000000000000000000000000000000000","stale_file_cleanup_pending":false,"legacy_keychain_cleanup_pending":false}}}}}}"#
        ),
    )
    .expect("write credential authority");

    // Confirm `--version` keeps LocalAuthentication (and its transitive
    // Foundation.framework) deferred at startup.
    let version = std::process::Command::new(env!("CARGO_BIN_EXE_lpm-rs"))
        .arg("--version")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("DYLD_PRINT_INITIALIZERS", "1")
        .output()
        .expect("run lpm-rs --version");
    assert!(
        version.status.success(),
        "lpm-rs --version failed: {:?}",
        version.status
    );
    let version_stderr = String::from_utf8_lossy(&version.stderr);
    assert!(
        !version_stderr.contains("Foundation.framework"),
        "expected --version to keep Foundation/LocalAuthentication deferred:\n{version_stderr}"
    );

    let whoami = std::process::Command::new(env!("CARGO_BIN_EXE_lpm-rs"))
        .args(["whoami", "--json"])
        .current_dir(&project)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("LPM_HOME", &home)
        .env("LPM_NO_UPDATE_CHECK", "1")
        .env("LPM_DISABLE_TELEMETRY", "1")
        .env("DYLD_PRINT_INITIALIZERS", "1")
        .output()
        .expect("run lpm-rs whoami");
    let whoami_stdout = String::from_utf8_lossy(&whoami.stdout);
    let whoami_stderr = String::from_utf8_lossy(&whoami.stderr);
    assert!(
        whoami.status.code().is_some_and(|code| code != 101),
        "lpm-rs whoami terminated abnormally ({:?}):\nSTDOUT:\n{whoami_stdout}\nSTDERR:\n{whoami_stderr}",
        whoami.status
    );
    // lpm-rs does not link Foundation directly; seeing its initializer proves
    // delayed LocalAuthentication.framework actually initialized on this path.
    assert!(
        whoami_stderr.contains("Foundation.framework"),
        "expected whoami to trigger delayed LocalAuthentication/Foundation initialization:\nSTDOUT:\n{whoami_stdout}\nSTDERR:\n{whoami_stderr}"
    );
    assert!(
        !whoami_stdout.contains("LAContext")
            && !whoami_stderr.contains("LAContext")
            && !whoami_stdout.contains("keychain access panicked"),
        "delayed LocalAuthentication crashed lpm-auth Keychain lookup:\nSTDOUT:\n{whoami_stdout}\nSTDERR:\n{whoami_stderr}"
    );
    assert!(
        whoami_stdout.contains(r#""error_code": "credential_storage""#)
            || whoami_stdout.contains(r#""error_code": "auth_required""#)
            || whoami_stdout.contains(r#""success": true"#),
        "expected Keychain-reached JSON response from whoami:\nSTDOUT:\n{whoami_stdout}\nSTDERR:\n{whoami_stderr}"
    );

    // Exercise lpm-vault's read-only Keychain probe (`non_interactive_context` -> `LAContext::new`).
    let env_list = std::process::Command::new(env!("CARGO_BIN_EXE_lpm-rs"))
        .args(["env", "list", "--json"])
        .current_dir(&project)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("LPM_HOME", &home)
        .env("LPM_NO_UPDATE_CHECK", "1")
        .env("LPM_DISABLE_TELEMETRY", "1")
        .env("DYLD_PRINT_INITIALIZERS", "1")
        .output()
        .expect("run lpm-rs env list");
    let env_stdout = String::from_utf8_lossy(&env_list.stdout);
    let env_stderr = String::from_utf8_lossy(&env_list.stderr);
    assert!(
        env_list.status.code().is_some_and(|code| code != 101),
        "lpm-rs env list terminated abnormally ({:?}):\nSTDOUT:\n{env_stdout}\nSTDERR:\n{env_stderr}",
        env_list.status
    );
    assert!(
        env_stderr.contains("Foundation.framework"),
        "expected env list to trigger delayed LocalAuthentication/Foundation initialization:\nSTDOUT:\n{env_stdout}\nSTDERR:\n{env_stderr}"
    );
    assert!(
        !env_stdout.contains("LAContext")
            && !env_stderr.contains("LAContext")
            && !env_stderr.contains("panicked"),
        "delayed LocalAuthentication crashed lpm-vault Keychain lookup:\nSTDOUT:\n{env_stdout}\nSTDERR:\n{env_stderr}"
    );
    assert!(
        env_stdout.contains(r#""error_code": "env""#) || env_stdout.contains(r#""success": true"#),
        "expected Keychain-reached JSON response from env list:\nSTDOUT:\n{env_stdout}\nSTDERR:\n{env_stderr}"
    );
}
