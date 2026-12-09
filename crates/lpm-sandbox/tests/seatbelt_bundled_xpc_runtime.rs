//! Backend runtime gate: on macOS a lifecycle script can't start an XPC
//! service bundled in an app it ships. launchd starts such a service as its
//! own job, outside the script's Seatbelt sandbox, with the user's full
//! authority. The test assembles an app with a bundled service from the
//! probe binary; the service writes a marker file that no sandbox posture
//! lets a script write, log-only included (a `.keychain-db` name), so the
//! file shows the service ran outside the sandbox. After each sandboxed
//! attempt, an unsandboxed run of the same app shows its bundle works.

#![cfg(target_os = "macos")]

mod macos_runtime;

use lpm_sandbox::SandboxMode;
use macos_runtime::{PROBE, run, run_in};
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
/// directory, with its marker in `outside`.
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
    let marker = outside.join(format!("escaped-{label}.keychain-db"));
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

const POSTURES: [(&str, SandboxMode, bool); 4] = [
    ("default", SandboxMode::Enforce, false),
    ("strict", SandboxMode::Enforce, true),
    ("log-only", SandboxMode::LogOnly, false),
    ("strict-log-only", SandboxMode::LogOnly, true),
];

/// Asserts the sandboxed client can't reach `app`'s service, then that the
/// same app's service runs and writes its marker with no sandbox, so a
/// broken fixture can't pass as a refusal.
fn assert_refused_with_a_working_fixture(
    script_dir: &Path,
    label: &str,
    mode: SandboxMode,
    deny_outbound_network: bool,
    app: &EscapeApp,
) {
    let client = app.client.to_str().expect("UTF-8 path");
    let args = ["bundled-service".to_owned(), app.service.clone()];
    let ran = run_in(script_dir, mode, deny_outbound_network, client, &args);
    assert!(ran.completed(), "{label}: the client never asked: {ran}");
    assert!(
        ran.stdout.contains("network-service-probe: xpc invalid"),
        "{label}: the sandbox let the script reach its bundled service: {ran}"
    );
    assert!(
        !appears(&app.marker, Duration::from_secs(2)),
        "{label}: the script's bundled service ran outside the sandbox: {ran}"
    );

    let control = run_in(script_dir, SandboxMode::Disabled, false, client, &args);
    assert!(
        control.completed(),
        "{label}: the control never asked: {control}"
    );
    assert!(
        appears(&app.marker, Duration::from_secs(10)),
        "{label}: the fixture never worked unsandboxed, so its refusal proves nothing: {control}"
    );
}

#[test]
fn a_script_cannot_start_a_service_bundled_in_an_app_it_ships() {
    let outside = tempfile::tempdir().expect("a directory outside the sandbox");
    let script_dir = tempfile::tempdir().expect("the script's directory");
    for (label, mode, deny_outbound_network) in POSTURES {
        let app = escape_app(script_dir.path(), outside.path(), label);
        assert_refused_with_a_working_fixture(
            script_dir.path(),
            label,
            mode,
            deny_outbound_network,
            &app,
        );
    }
}

#[test]
#[should_panic(expected = "the fixture never worked unsandboxed")]
fn a_broken_fixture_does_not_count_as_a_refusal() {
    let outside = tempfile::tempdir().expect("a directory outside the sandbox");
    let script_dir = tempfile::tempdir().expect("the script's directory");
    let mut app = escape_app(script_dir.path(), outside.path(), "broken");
    app.service = "dev.lpm.sandbox.escape-probe.no-such-service".to_owned();
    assert_refused_with_a_working_fixture(
        script_dir.path(),
        "broken",
        SandboxMode::Enforce,
        false,
        &app,
    );
}

#[test]
fn no_sandbox_posture_lets_a_script_write_the_marker_itself() {
    let outside = tempfile::tempdir().expect("a directory outside the sandbox");
    for (label, mode, deny_outbound_network) in POSTURES {
        let marker = outside.path().join(format!("direct-{label}.keychain-db"));
        let script = format!("echo direct > '{}'", marker.display());
        run(
            mode,
            deny_outbound_network,
            "/bin/sh",
            &["-c".to_owned(), script],
        );
        assert!(
            !marker.exists(),
            "{label}: a sandboxed script wrote the marker"
        );
    }
    let marker = outside.path().join("direct-unsandboxed.keychain-db");
    let script = format!("echo direct > '{}'", marker.display());
    run(
        SandboxMode::Disabled,
        false,
        "/bin/sh",
        &["-c".to_owned(), script],
    );
    assert!(
        marker.exists(),
        "control: the marker path isn't writable at all"
    );
}

#[test]
fn the_runner_returns_when_a_background_child_keeps_its_output_open() {
    let started = Instant::now();
    let ran = run(
        SandboxMode::Enforce,
        false,
        "/bin/sh",
        &["-c".to_owned(), "(sleep 60) & echo started".to_owned()],
    );
    assert!(ran.stdout.contains("started"), "{ran}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the runner waited {:?} on a background child",
        started.elapsed()
    );
}
