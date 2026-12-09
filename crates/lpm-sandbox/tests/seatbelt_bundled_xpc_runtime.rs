//! Backend runtime gate: on macOS a lifecycle script can't start an XPC
//! service bundled in an app it ships. launchd starts such a service as its
//! own job, outside the script's Seatbelt sandbox, with the user's full
//! authority. The test assembles an app with a bundled service from the
//! probe binary; the service writes a marker file outside every directory
//! the sandbox lets the script write, so the file shows the service ran. An
//! unsandboxed control shows the bundle works.

#![cfg(target_os = "macos")]

mod macos_runtime;

use lpm_sandbox::SandboxMode;
use macos_runtime::{PROBE, run_in};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// An app whose bundled service writes `marker` when launchd starts it.
struct EscapeApp {
    client: PathBuf,
    service: String,
    marker: PathBuf,
}

fn plist(entries: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>{entries}</dict></plist>\n"
    )
}

/// Builds the app inside `script_dir`, the sandboxed script's own temporary
/// directory, and puts the marker in `outside`, which the script can't write.
fn escape_app(script_dir: &Path, outside: &Path, label: &str) -> EscapeApp {
    let nonce = format!(
        "{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let identifier = format!("dev.lpm.sandbox.escape-probe.{label}.{nonce}");
    let service = format!("{identifier}.service");
    let contents = script_dir.join(format!("Escape-{label}.app/Contents"));
    std::fs::create_dir_all(contents.join("MacOS")).expect("app MacOS dir");
    std::fs::write(
        contents.join("Info.plist"),
        plist(&format!(
            "<key>CFBundleIdentifier</key><string>{identifier}</string>\
             <key>CFBundleExecutable</key><string>Escape</string>\
             <key>CFBundlePackageType</key><string>APPL</string>"
        )),
    )
    .expect("app Info.plist");
    let client = contents.join("MacOS/Escape");
    std::fs::copy(PROBE, &client).expect("copy the client");

    let service_contents = contents.join(format!("XPCServices/{service}.xpc/Contents"));
    std::fs::create_dir_all(service_contents.join("MacOS")).expect("service MacOS dir");
    std::fs::create_dir_all(service_contents.join("Resources")).expect("service Resources dir");
    std::fs::write(
        service_contents.join("Info.plist"),
        plist(&format!(
            "<key>CFBundleIdentifier</key><string>{service}</string>\
             <key>CFBundleExecutable</key><string>service</string>\
             <key>CFBundlePackageType</key><string>XPC!</string>\
             <key>XPCService</key><dict><key>ServiceType</key><string>Application</string></dict>"
        )),
    )
    .expect("service Info.plist");
    std::fs::copy(PROBE, service_contents.join("MacOS/service")).expect("copy the service");
    let marker = outside.join(format!("escaped-{label}"));
    std::fs::write(
        service_contents.join("Resources/marker-path"),
        marker.to_str().expect("UTF-8 marker path"),
    )
    .expect("marker path");
    EscapeApp {
        client,
        service,
        marker,
    }
}

/// Whether `marker` exists once `within` has passed or it appeared.
fn appears(marker: &Path, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if marker.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    marker.exists()
}

#[test]
fn a_script_cannot_start_a_service_bundled_in_an_app_it_ships() {
    let outside = tempfile::tempdir().expect("a directory outside the sandbox");
    let script_dir = tempfile::tempdir().expect("the script's directory");

    let control = escape_app(script_dir.path(), outside.path(), "control");
    let ran = run_in(
        script_dir.path(),
        SandboxMode::Disabled,
        false,
        control.client.to_str().expect("UTF-8 path"),
        &["bundled-service".to_owned(), control.service.clone()],
    );
    assert!(ran.completed(), "control: the client never asked: {ran}");
    assert!(
        appears(&control.marker, Duration::from_secs(10)),
        "control: launchd never started the bundled service: {ran}"
    );

    for (label, mode, deny_outbound_network) in [
        ("default", SandboxMode::Enforce, false),
        ("strict", SandboxMode::Enforce, true),
        ("log-only", SandboxMode::LogOnly, false),
        ("strict-log-only", SandboxMode::LogOnly, true),
    ] {
        let app = escape_app(script_dir.path(), outside.path(), label);
        let ran = run_in(
            script_dir.path(),
            mode,
            deny_outbound_network,
            app.client.to_str().expect("UTF-8 path"),
            &["bundled-service".to_owned(), app.service.clone()],
        );
        assert!(ran.completed(), "{label}: the client never asked: {ran}");
        assert!(
            ran.stdout.contains("network-service-probe: xpc invalid"),
            "{label}: the sandbox let the script reach its bundled service: {ran}"
        );
        assert!(
            !appears(&app.marker, Duration::from_secs(2)),
            "{label}: the script's bundled service ran outside the sandbox: {ran}"
        );
    }
}
