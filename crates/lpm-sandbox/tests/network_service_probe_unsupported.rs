//! `network-service-probe` exists for macOS system services. Elsewhere it must
//! say so before reading its arguments, so a misdirected run fails clearly.

#![cfg(not(target_os = "macos"))]

#[test]
fn the_network_service_probe_says_it_is_unsupported_before_reading_arguments() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_network-service-probe"))
        .output()
        .expect("run the probe");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unsupported"),
        "{output:?}"
    );
}
