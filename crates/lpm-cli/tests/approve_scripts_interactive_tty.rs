//! Cli-binary survivor — `lpm approve-scripts` TTY/interactive contract.
//!
//! **Tier-placement justification (survivor class):**
//! intentionally minimal binary-surface repro for the TTY-interactive
//! contract. The interactive walk path (no `--yes`, no `--list`, no
//! `<pkg>`) cannot be exercised from the workflow tier without a real
//! PTY; the assertions below confirm the *guards* that protect the
//! interactive walk fire correctly when stdin is not a TTY. The
//! companion non-interactive paths (`--yes`, `--list`, `<pkg>`,
//! `--global`, `--dry-run`) are exhaustively covered in
//! [`tests/workflows/tests/approve_scripts.rs`].

mod common;

use assert_cmd::Command;
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

#[derive(Clone, Serialize)]
struct FixtureBuildState {
    state_version: u32,
    blocked_set_fingerprint: String,
    captured_at: String,
    blocked_packages: Vec<FixtureBlockedPackage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authentication_tag: Option<String>,
}

#[derive(Clone, Serialize)]
struct FixtureBlockedPackage {
    name: String,
    version: String,
    integrity: Option<String>,
    script_hash: Option<String>,
    phases_present: Vec<String>,
    binding_drift: bool,
    static_tier: &'static str,
}

fn write_signed_build_state(project: &TempDir, home: &TempDir) {
    let fingerprint_input = b"scripted-pkg@1.0.0|||green\0";
    let fingerprint = format!("sha256-{}", hex::encode(Sha256::digest(fingerprint_input)));
    let mut state = FixtureBuildState {
        state_version: 1,
        blocked_set_fingerprint: fingerprint,
        captured_at: "2026-05-01T00:00:00Z".into(),
        blocked_packages: vec![FixtureBlockedPackage {
            name: "scripted-pkg".into(),
            version: "1.0.0".into(),
            integrity: None,
            script_hash: None,
            phases_present: vec!["postinstall".into()],
            binding_drift: false,
            static_tier: "green",
        }],
        authentication_tag: None,
    };

    let secret = [0x5a_u8; 32];
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret).expect("valid HMAC key length");
    mac.update(&serde_json::to_vec(&state).expect("serialize unsigned build state"));
    state.authentication_tag = Some(hex::encode(mac.finalize().into_bytes()));

    let lpm_dir = project.path().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).expect("mkdir project .lpm");
    std::fs::write(
        lpm_dir.join("build-state.json"),
        serde_json::to_string_pretty(&state).expect("serialize signed build state"),
    )
    .expect("seed signed build-state.json");

    let security_dir = home.path().join(".lpm/security");
    std::fs::create_dir_all(&security_dir).expect("mkdir security state");
    std::fs::write(
        security_dir.join("build-state-secret.hex"),
        format!("{}\n", hex::encode(secret)),
    )
    .expect("seed build-state signing secret");
}

/// A project with a `package.json` and a signed build state holding one
/// blocked package, and the home whose `.lpm` signed it.
fn seeded_project() -> (TempDir, TempDir) {
    let project = TempDir::new().expect("create temp project");
    let home = TempDir::new().expect("create temp home");
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"approve-tty","version":"1.0.0"}"#,
    )
    .expect("seed package.json");
    write_signed_build_state(&project, &home);
    (project, home)
}

/// Build a `lpm-rs` Command in an isolated HOME with a seeded
/// build-state.json containing one blocked package — so
/// `approve-scripts` reaches the interactive walk guard instead of
/// short-circuiting on the missing-state-file branch.
fn lpm_isolated() -> (Command, TempDir, TempDir) {
    let (project, home) = seeded_project();

    let mut cmd = Command::cargo_bin("lpm-rs").expect("lpm-rs binary");
    cmd.current_dir(project.path());
    cmd.env("HOME", home.path());
    cmd.env("LPM_HOME", home.path().join(".lpm"));
    cmd.env("NO_COLOR", "1");
    cmd.env("LPM_NO_UPDATE_CHECK", "1");
    cmd.env("LPM_FORCE_FILE_AUTH", "1");
    cmd.env("LPM_TEST_FAST_SCRYPT", "1");
    cmd.env("LPM_FORCE_FILE_VAULT", "1");
    cmd.env("LPM_DISABLE_HOST_CLI_AUTH", "1");
    cmd.env(
        "LPM_SECURITY_POLICY_PATH",
        home.path().join(".lpm/security-policy.toml"),
    );
    cmd.env_remove("LPM_TOKEN");
    cmd.env_remove("LPM_LINKER");
    cmd.env("LPM_STORE_VERSION", "v1");
    (cmd, project, home)
}

/// Without `--yes` / `--list` / `<pkg>`, `lpm approve-scripts` enters
/// the interactive walk — which requires a TTY. assert_cmd inherits a
/// non-TTY stdin from the test runner, so the walk must stop with a
/// confirmation-required error pointing at the non-interactive
/// alternatives.
#[test]
fn approve_scripts_interactive_walk_without_tty_fails_with_helpful_alternatives() {
    let (mut cmd, _project, _home) = lpm_isolated();

    let output = cmd
        .arg("approve-scripts")
        .output()
        .expect("failed to run lpm approve-scripts");

    assert!(
        !output.status.success(),
        "interactive walk without TTY must exit non-zero, got stdout: {}",
        String::from_utf8_lossy(&output.stdout),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Confirmation required"),
        "stderr must say the review needs a confirmation it can't ask for, got:\n{stderr}",
    );
    assert!(
        stderr.contains("--yes") && stderr.contains("--list"),
        "stderr must guide the user to non-interactive alternatives, got:\n{stderr}",
    );
}

/// `lpm --json approve-scripts` emits an error envelope on stdout,
/// since a `--json` caller can never answer the interactive review.
/// The contract pinned here:
///
/// 1. stdout contains a valid JSON envelope, with `success: false`.
/// 2. Exit code is `1` — the envelope's `success` field and the
///    process exit code must agree.
/// 3. The code is `confirmation_required`, and its help names the
///    non-interactive ways out (`--list`, `<pkg>`).
#[test]
fn approve_scripts_interactive_with_json_emits_failure_envelope_on_stdout() {
    let (mut cmd, _project, _home) = lpm_isolated();

    let output = cmd
        .args(["--json", "approve-scripts"])
        .output()
        .expect("failed to run lpm --json approve-scripts");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "--json approve-scripts must emit a valid JSON envelope on stdout: {e}\n---\n{stdout}"
        )
    });

    assert_eq!(
        envelope["success"],
        serde_json::json!(false),
        "envelope must report success=false in this error path: {envelope}"
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "exit code must mirror envelope success=false → 1 \
         (got code={:?}, envelope={envelope})",
        output.status.code(),
    );

    assert_eq!(
        envelope["error_code"],
        serde_json::json!("confirmation_required"),
        "a review that can't ask must say it needs `--yes`: {envelope}",
    );
    let help = envelope["error"]["help"]
        .as_str()
        .expect("the envelope must say what to run instead");
    assert!(
        help.contains("lpm approve-scripts --list") && help.contains("lpm approve-scripts <pkg>"),
        "the help must name the non-interactive ways out, got: {help:?}",
    );
}

/// The review's answers in a real terminal: a "no" or a Quit ends the
/// command without its change and exits 1, and Esc cancels silently with
/// the interrupt status.
#[cfg(unix)]
mod tty {
    use super::seeded_project;
    use crate::common::pty::run_in_pty;

    #[test]
    fn declining_a_named_approval_exits_one_and_leaves_package_json_unchanged() {
        let (project, home) = seeded_project();
        let manifest = project.path().join("package.json");
        let before = std::fs::read_to_string(&manifest).unwrap();

        let session = run_in_pty(
            project.path(),
            &home.path().join(".lpm"),
            &["approve-scripts", "scripted-pkg"],
            &[(b"Approve scripted-pkg@1.0.0?", b"n\r")],
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        assert!(
            session
                .transcript
                .contains("scripted-pkg@1.0.0 was not approved"),
            "{}",
            session.transcript
        );
        assert_eq!(std::fs::read_to_string(&manifest).unwrap(), before);
    }

    #[test]
    fn quitting_the_review_walk_exits_one_and_writes_nothing() {
        let (project, home) = seeded_project();
        let manifest = project.path().join("package.json");
        let before = std::fs::read_to_string(&manifest).unwrap();

        let session = run_in_pty(
            project.path(),
            &home.path().join(".lpm"),
            &["approve-scripts"],
            &[(
                b"What would you like to do with scripted-pkg@1.0.0?",
                b"\x1b[B\x1b[B\x1b[B\r",
            )],
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        assert!(
            session
                .transcript
                .contains("Quit before approving anything"),
            "{}",
            session.transcript
        );
        assert_eq!(std::fs::read_to_string(&manifest).unwrap(), before);
    }

    #[test]
    fn escape_at_a_named_approval_cancels_with_the_interrupt_status_and_no_error() {
        let (project, home) = seeded_project();

        let session = run_in_pty(
            project.path(),
            &home.path().join(".lpm"),
            &["approve-scripts", "scripted-pkg"],
            &[(b"Approve scripted-pkg@1.0.0?", b"\x1b")],
        );

        assert_eq!(session.status.code(), Some(130), "{}", session.transcript);
        assert!(
            !session.transcript.contains("error"),
            "a cancel must not print an error report: {}",
            session.transcript
        );
    }
}
