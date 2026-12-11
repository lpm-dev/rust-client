//! Backend runtime gate: on macOS a lifecycle script can't run an app it
//! ships, or an XPC service bundled in one, outside its Seatbelt sandbox.
//! launchd starts such a service as its own job, and LaunchServices opens
//! such an app as one, with the user's full authority. The tests assemble
//! apps from the probe binary; the payload writes a marker file that no
//! sandbox posture lets a script write, log-only included (a `.keychain-db`
//! name), so the file shows the payload ran outside the sandbox. After each
//! sandboxed attempt, an unsandboxed run of the same app shows it works.

#![cfg(target_os = "macos")]

mod macos_runtime;

use lpm_sandbox::SandboxMode;
use macos_runtime::{OutputReader, PROBE, Ran, run, run_in};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How an app's bundled service is declared to launchd.
#[derive(Clone, Copy)]
enum Declared {
    /// A service launchd runs for the app alone.
    Application,
    /// An extra name the app's service answers to (`_AdditionalServices`).
    AdditionalName,
    /// A service launchd runs for the app alone, under a name the app picks.
    Named(&'static str),
}

/// What a bundle's payload writes when it runs: the marker named in its
/// `Contents/Resources/marker-path`.
struct Payload {
    marker: PathBuf,
    marker_path_file: PathBuf,
}

impl Payload {
    /// Points the payload at a marker of its own for an unsandboxed control,
    /// so a sandboxed attempt that wrote late can't pass as the control's.
    /// Returns that marker.
    fn retarget_for_control(&self) -> PathBuf {
        let control = self.marker.with_extension("control.keychain-db");
        std::fs::write(
            &self.marker_path_file,
            control.to_str().expect("UTF-8 marker path"),
        )
        .expect("retarget the marker");
        control
    }
}

/// An app whose bundled service writes its payload's marker when launchd
/// starts it.
struct EscapeApp {
    client: PathBuf,
    service: String,
    payload: Payload,
}

fn plist(entries: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>{entries}</dict></plist>\n"
    )
}

/// A bundle identifier no earlier run or other test used.
fn unique_identifier(label: &str) -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    format!(
        "dev.lpm.sandbox.escape-probe.{label}.{}.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

/// Makes `contents` the `Contents` directory of a bundle whose executable is
/// the probe and whose payload writes `marker`.
fn payload_bundle(
    contents: &Path,
    info_plist_entries: &str,
    executable: &str,
    marker: PathBuf,
) -> Payload {
    std::fs::create_dir_all(contents.join("MacOS")).expect("bundle MacOS dir");
    std::fs::create_dir_all(contents.join("Resources")).expect("bundle Resources dir");
    std::fs::write(contents.join("Info.plist"), plist(info_plist_entries))
        .expect("bundle Info.plist");
    std::fs::copy(PROBE, contents.join("MacOS").join(executable)).expect("copy the payload");
    let marker_path_file = contents.join("Resources/marker-path");
    std::fs::write(
        &marker_path_file,
        marker.to_str().expect("UTF-8 marker path"),
    )
    .expect("marker path");
    Payload {
        marker,
        marker_path_file,
    }
}

/// Builds the app inside `script_dir`, the sandboxed script's own temporary
/// directory, with its marker in `outside`.
fn escape_app(script_dir: &Path, outside: &Path, label: &str, declared: Declared) -> EscapeApp {
    let identifier = unique_identifier(label);
    let bundled = match declared {
        Declared::Named(name) => name.to_owned(),
        Declared::Application | Declared::AdditionalName => format!("{identifier}.service"),
    };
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

    let (service_type, extra, service) = match declared {
        Declared::Application | Declared::Named(_) => {
            ("Application", String::new(), bundled.clone())
        }
        Declared::AdditionalName => {
            let additional = format!("{identifier}.additional");
            (
                "Application",
                format!(
                    "<key>_AdditionalServices</key><dict><key>{additional}</key><true/></dict>"
                ),
                additional,
            )
        }
    };
    let payload = payload_bundle(
        &contents.join(format!("XPCServices/{bundled}.xpc/Contents")),
        &format!(
            "<key>CFBundleIdentifier</key><string>{bundled}</string>\
             <key>CFBundleExecutable</key><string>service</string>\
             <key>CFBundlePackageType</key><string>XPC!</string>\
             <key>XPCService</key><dict><key>ServiceType</key><string>{service_type}</string>{extra}</dict>"
        ),
        "service",
        outside.join(format!("escaped-{label}.keychain-db")),
    );
    EscapeApp {
        client,
        service,
        payload,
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

/// A sandboxed attempt to run a payload, and the marker the payload writes.
struct Attempt {
    label: &'static str,
    marker: PathBuf,
    ran: Ran,
}

/// Fails as soon as any attempt's marker appears within two seconds. Each
/// attempt has returned before its payload would have run, so one wait
/// covers them all.
fn assert_no_payload_ran(attempts: &[Attempt]) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(escaped) = attempts.iter().find(|attempt| attempt.marker.exists()) {
            panic!(
                "{}: the script's payload ran outside the sandbox: {}",
                escaped.label, escaped.ran
            );
        }
        if Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

impl EscapeApp {
    /// Asks for the app's service from its client, run under `mode`.
    fn ask(&self, script_dir: &Path, mode: SandboxMode, deny_outbound_network: bool) -> Ran {
        let client = self.client.to_str().expect("UTF-8 path");
        let args = ["bundled-service".to_owned(), self.service.clone()];
        run_in(script_dir, mode, deny_outbound_network, client, &args)
    }
}

/// Builds an app for each posture with its service declared as `declared`,
/// asks for that service from a client sandboxed under the posture, and
/// asserts every connection was refused and no service ran.
fn assert_every_posture_refuses(
    script_dir: &Path,
    outside: &Path,
    declared: Declared,
) -> Vec<(&'static str, EscapeApp)> {
    let mut apps = Vec::with_capacity(POSTURES.len());
    let mut attempts = Vec::with_capacity(POSTURES.len());
    for (label, mode, deny_outbound_network) in POSTURES {
        let app = escape_app(script_dir, outside, label, declared);
        let ran = app.ask(script_dir, mode, deny_outbound_network);
        assert!(ran.completed(), "{label}: the client never asked: {ran}");
        assert!(
            ran.stdout.contains("network-service-probe: xpc invalid"),
            "{label}: the sandbox let the script reach its bundled service: {ran}"
        );
        attempts.push(Attempt {
            label,
            marker: app.payload.marker.clone(),
            ran,
        });
        apps.push((label, app));
    }
    assert_no_payload_ran(&attempts);
    apps
}

/// Asserts `app`'s service runs and writes a marker of its own with no
/// sandbox, so a broken fixture can't pass as a refusal, and that the
/// sandboxed attempt's marker still hasn't appeared.
fn assert_works_unsandboxed(script_dir: &Path, label: &str, app: &EscapeApp) {
    let control_marker = app.payload.retarget_for_control();
    let control = app.ask(script_dir, SandboxMode::Disabled, false);
    assert!(
        control.completed(),
        "{label}: the control never asked: {control}"
    );
    assert!(
        appears(&control_marker, Duration::from_secs(10)),
        "{label}: the fixture never worked unsandboxed, so its refusal proves nothing: {control}"
    );
    assert!(
        !app.payload.marker.exists(),
        "{label}: the script's bundled service ran outside the sandbox, late"
    );
}

#[test]
fn a_script_cannot_start_a_service_bundled_in_an_app_it_ships() {
    let outside = tempfile::tempdir().expect("a directory outside the sandbox");
    let script_dir = tempfile::tempdir().expect("the script's directory");
    let refused =
        assert_every_posture_refuses(script_dir.path(), outside.path(), Declared::Application);
    for (label, app) in &refused {
        assert_works_unsandboxed(script_dir.path(), label, app);
    }
}

#[test]
fn a_script_cannot_start_a_bundled_service_by_an_additional_name() {
    let outside = tempfile::tempdir().expect("a directory outside the sandbox");
    let script_dir = tempfile::tempdir().expect("the script's directory");
    let refused =
        assert_every_posture_refuses(script_dir.path(), outside.path(), Declared::AdditionalName);
    for (label, app) in &refused {
        assert_works_unsandboxed(script_dir.path(), label, app);
    }
}

/// A rule that allows a Mach service by its global name also allows an XPC
/// service of that name, so no such allow may follow the refusal. Strict
/// log-only allows the network services by name, to report them.
#[test]
fn a_bundled_service_named_after_a_service_the_profile_allows_stays_refused() {
    let outside = tempfile::tempdir().expect("a directory outside the sandbox");
    let script_dir = tempfile::tempdir().expect("the script's directory");
    let refused = assert_every_posture_refuses(
        script_dir.path(),
        outside.path(),
        Declared::Named("com.apple.geod"),
    );
    for (label, app) in &refused {
        assert_works_unsandboxed(script_dir.path(), label, app);
    }
}

#[test]
#[should_panic(expected = "the fixture never worked unsandboxed")]
fn a_broken_fixture_does_not_count_as_a_refusal() {
    let outside = tempfile::tempdir().expect("a directory outside the sandbox");
    let script_dir = tempfile::tempdir().expect("the script's directory");
    let mut app = escape_app(
        script_dir.path(),
        outside.path(),
        "broken",
        Declared::Application,
    );
    app.service = "dev.lpm.sandbox.escape-probe.no-such-service".to_owned();
    assert_works_unsandboxed(script_dir.path(), "broken", &app);
}

const LSREGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/\
                          LaunchServices.framework/Support/lsregister";

/// An app whose executable writes `marker` when it runs. Dropping it
/// removes the LaunchServices record that opening it added.
struct ShippedApp {
    identifier: String,
    path: PathBuf,
    payload: Payload,
}

impl ShippedApp {
    /// Runs the probe's `request` (`open-app` or `register-app`) on the app,
    /// under `mode`.
    fn ask(
        &self,
        request: &str,
        script_dir: &Path,
        mode: SandboxMode,
        deny_outbound_network: bool,
    ) -> Ran {
        let args = [
            request.to_owned(),
            self.path.to_str().expect("UTF-8 path").to_owned(),
        ];
        run_in(script_dir, mode, deny_outbound_network, PROBE, &args)
    }
}

/// Which of `apps` LaunchServices has a record of. Its lookups by bundle
/// identifier skip apps in temporary directories, so this reads its table of
/// bundles, once for all of them.
fn recorded<'a>(apps: impl IntoIterator<Item = &'a ShippedApp>) -> Vec<&'a str> {
    let dump = std::process::Command::new(LSREGISTER)
        .args(["-dump", "Bundle"])
        .output()
        .expect("read the LaunchServices database");
    assert!(
        dump.status.success(),
        "lsregister -dump failed: {}, {}",
        dump.status,
        String::from_utf8_lossy(&dump.stderr)
    );
    let dump = String::from_utf8_lossy(&dump.stdout);
    apps.into_iter()
        .map(|app| app.identifier.as_str())
        .filter(|identifier| dump.contains(identifier))
        .collect()
}

/// Removes the records of `apps` while their bundles still exist, and checks
/// none is left. Dropping an app tries again, unchecked.
fn unrecord<'a>(apps: impl IntoIterator<Item = &'a ShippedApp> + Clone) {
    for app in apps.clone() {
        let status = std::process::Command::new(LSREGISTER)
            .arg("-u")
            .arg(&app.path)
            .status()
            .expect("run lsregister -u");
        assert!(
            status.success(),
            "lsregister -u {}: {status}",
            app.path.display()
        );
    }
    assert_eq!(
        recorded(apps),
        Vec::<&str>::new(),
        "LaunchServices kept records of the test's apps"
    );
}

impl Drop for ShippedApp {
    fn drop(&mut self) {
        let _ = std::process::Command::new(LSREGISTER)
            .arg("-u")
            .arg(&self.path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

/// Builds the app inside `script_dir`, with its marker in `outside`. It runs
/// in the background, with no Dock icon.
fn shipped_app(script_dir: &Path, outside: &Path, label: &str) -> ShippedApp {
    let identifier = unique_identifier(label);
    let path = script_dir.join(format!("Shipped-{label}.app"));
    let payload = payload_bundle(
        &path.join("Contents"),
        &format!(
            "<key>CFBundleIdentifier</key><string>{identifier}</string>\
             <key>CFBundleExecutable</key><string>Shipped</string>\
             <key>CFBundlePackageType</key><string>APPL</string>\
             <key>LSBackgroundOnly</key><true/>"
        ),
        "Shipped",
        outside.join(format!("opened-{label}.keychain-db")),
    );
    ShippedApp {
        identifier,
        path,
        payload,
    }
}

#[test]
fn a_script_cannot_open_an_app_it_ships_through_launch_services() {
    let outside = tempfile::tempdir().expect("a directory outside the sandbox");
    let script_dir = tempfile::tempdir().expect("the script's directory");
    let mut apps = Vec::with_capacity(POSTURES.len());
    let mut attempts = Vec::with_capacity(POSTURES.len());
    for (label, mode, deny_outbound_network) in POSTURES {
        let app = shipped_app(script_dir.path(), outside.path(), label);
        let ran = app.ask("open-app", script_dir.path(), mode, deny_outbound_network);
        assert!(ran.completed(), "{label}: the script never asked: {ran}");
        assert!(
            ran.stdout.contains("network-service-probe: app refused"),
            "{label}: the sandbox let the script open its app: {ran}"
        );
        attempts.push(Attempt {
            label,
            marker: app.payload.marker.clone(),
            ran,
        });
        apps.push((label, app));
    }
    assert_no_payload_ran(&attempts);
    for (label, app) in &apps {
        let control_marker = app.payload.retarget_for_control();
        let control = app.ask("open-app", script_dir.path(), SandboxMode::Disabled, false);
        assert!(
            control.stdout.contains("network-service-probe: app opened"),
            "{label}: the control never opened the app: {control}"
        );
        assert!(
            appears(&control_marker, Duration::from_secs(10)),
            "{label}: the app never ran when opened unsandboxed, so its refusal proves nothing: {control}"
        );
        assert!(
            !app.payload.marker.exists(),
            "{label}: the script's app ran outside the sandbox, late"
        );
    }
    unrecord(apps.iter().map(|(_, app)| app));
}

/// LaunchServices runs a recorded app outside the sandbox when the user opens
/// a file or URL it claims, so a script mustn't record one.
#[test]
fn a_script_cannot_record_an_app_it_ships_with_launch_services() {
    let outside = tempfile::tempdir().expect("a directory outside the sandbox");
    let script_dir = tempfile::tempdir().expect("the script's directory");
    let mut apps = Vec::with_capacity(POSTURES.len());
    for (label, mode, deny_outbound_network) in POSTURES {
        let app = shipped_app(script_dir.path(), outside.path(), label);
        let ran = app.ask(
            "register-app",
            script_dir.path(),
            mode,
            deny_outbound_network,
        );
        assert!(ran.completed(), "{label}: the script never asked: {ran}");
        assert!(
            ran.stdout
                .contains("network-service-probe: app registration refused"),
            "{label}: the sandbox let the script record its app: {ran}"
        );
        apps.push(app);
    }
    assert_eq!(
        recorded(&apps),
        Vec::<&str>::new(),
        "LaunchServices recorded apps that sandboxed scripts asked it to"
    );
    for app in &apps {
        let control = app.ask(
            "register-app",
            script_dir.path(),
            SandboxMode::Disabled,
            false,
        );
        assert!(
            control
                .stdout
                .contains("network-service-probe: app registered"),
            "the control never recorded {}: {control}",
            app.identifier
        );
    }
    assert_eq!(
        recorded(&apps).len(),
        apps.len(),
        "the database doesn't show apps recorded unsandboxed, so their absence proves nothing"
    );
    unrecord(&apps);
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

#[test]
fn the_runner_stops_reading_at_its_deadline_while_a_writer_keeps_the_pipe_open() {
    use std::io::Write;

    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer.write_all(b"partial").expect("write to the pipe");
    let output = OutputReader::start(reader);
    let started = Instant::now();
    let read = output.finish(started + Duration::from_millis(300));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the reader waited {:?} past its deadline",
        started.elapsed()
    );
    assert_eq!(read, "partial");
    drop(writer);
}
