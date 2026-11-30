//! CLI-binary coverage for `lpm upgrade` at a terminal.
//!
//! **Tier-placement justification:** TTY/stdin interactive behavior.
//! A terminal on standard input and output makes `lpm upgrade` interactive,
//! which the workflow tier, running without one, never reaches. These tests
//! use a real PTY.

mod common;

#[cfg(unix)]
mod tty {
    use crate::common::pty::run_in_pty;

    use tempfile::TempDir;

    /// The project has no dependencies, so a run that got past the check
    /// would finish without touching the network.
    #[test]
    fn major_at_a_terminal_without_yes_requires_confirmation_and_changes_nothing() {
        let project = TempDir::new().expect("create project");
        let lpm_home = TempDir::new().expect("create LPM home");
        let manifest = project.path().join("package.json");
        std::fs::write(&manifest, r#"{"name":"upgrade-tty","version":"1.0.0"}"#)
            .expect("write package.json");
        let before = std::fs::read(&manifest).unwrap();

        let session = run_in_pty(
            project.path(),
            lpm_home.path(),
            &["upgrade", "--major"],
            &[],
        );

        assert_eq!(session.status.code(), Some(1), "{}", session.transcript);
        for expected in [
            "Confirmation required",
            "lpm upgrade",
            "apply major upgrades",
            "`-y --major`",
        ] {
            assert!(
                session.transcript.contains(expected),
                "missing {expected:?}: {}",
                session.transcript
            );
        }
        assert_eq!(std::fs::read(&manifest).unwrap(), before);
    }
}
