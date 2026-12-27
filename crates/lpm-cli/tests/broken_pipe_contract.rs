mod common;

use std::io::{BufRead, BufReader};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn closed_stderr_never_masks_non_zero_exit_code_for_clap_or_runtime_error() {
    let project = TempDir::new().expect("create temp project");
    let lpm_home = TempDir::new().expect("create temp LPM_HOME");
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"closed-stderr-fixture","version":"1.0.0"}"#,
    )
    .expect("seed package.json");

    for (label, args, expected_code) in [
        (
            "clap usage error",
            &["--definitely-not-a-flag"][..],
            Some(2),
        ),
        (
            "runtime error",
            &["uninstall", "-g", "definitely-not-installed-pkg"][..],
            Some(1),
        ),
    ] {
        let (reader, writer) = std::io::pipe().expect("create stderr pipe");
        drop(reader);
        let mut command = common::lpm_command(project.path(), lpm_home.path(), None, args);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(writer));
        let status = command.status().expect("run lpm-rs with closed stderr");
        assert_eq!(
            status.code(),
            expected_code,
            "{label} with closed stderr must preserve non-zero exit code without panicking: {status:?}"
        );
    }
}

#[test]
fn closed_stdout_never_masks_non_zero_exit_code_for_json_errors() {
    let project = TempDir::new().expect("create temp project");
    let lpm_home = TempDir::new().expect("create temp LPM_HOME");
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"closed-stdout-json-error","version":"1.0.0"}"#,
    )
    .expect("seed package.json");

    for (label, args, expected_code) in [
        (
            "clap json usage error",
            &["--json", "--definitely-not-a-flag"][..],
            Some(2),
        ),
        (
            "runtime json error",
            &["--json", "uninstall", "-g", "definitely-not-installed-pkg"][..],
            Some(1),
        ),
    ] {
        let (reader, writer) = std::io::pipe().expect("create stdout pipe");
        drop(reader);
        let mut command = common::lpm_command(project.path(), lpm_home.path(), None, args);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::from(writer))
            .stderr(Stdio::piped());
        let output = command.output().expect("run lpm-rs with closed stdout");
        assert_eq!(
            output.status.code(),
            expected_code,
            "{label} with closed stdout must preserve non-zero exit code (stderr: {})",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn closed_stdout_exits_zero_for_fallible_json_stdout_and_help() {
    let project = TempDir::new().expect("create temp project");
    let lpm_home = TempDir::new().expect("create temp LPM_HOME");
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"closed-stdout-ok","version":"1.0.0"}"#,
    )
    .expect("seed package.json");

    for (label, args) in [
        ("help", &["--help"][..]),
        ("config list json", &["config", "list", "--json"][..]),
    ] {
        let (reader, writer) = std::io::pipe().expect("create stdout pipe");
        drop(reader);
        let mut command = common::lpm_command(project.path(), lpm_home.path(), None, args);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::from(writer))
            .stderr(Stdio::piped());
        let output = command.output().expect("run lpm-rs with closed stdout");
        assert!(
            output.status.success(),
            "{label} with closed stdout should exit 0 (status: {:?}, stderr: {})",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("panicked"),
            "{label} must not print a panic banner to stderr"
        );
    }
}

#[cfg(unix)]
#[test]
fn piped_long_script_stops_promptly_when_stdout_pipe_closes() {
    let project = TempDir::new().expect("create temp project");
    let lpm_home = TempDir::new().expect("create temp LPM_HOME");
    // Without closing the child stdout pipe on BrokenPipe, this script would
    // keep printing for ~30 seconds before exiting.
    std::fs::write(
        project.path().join("package.json"),
        r#"{
            "name": "piped-long-script",
            "version": "1.0.0",
            "scripts": {
                "spam": "i=0; while [ $i -lt 300 ]; do echo line-$i; i=$((i+1)); sleep 0.1; done"
            }
        }"#,
    )
    .expect("seed package.json");

    let mut command = common::lpm_command(project.path(), lpm_home.path(), None, &["run", "spam"]);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().expect("spawn lpm run spam");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);

    let mut first = String::new();
    let mut second = String::new();
    assert!(reader.read_line(&mut first).expect("read first line") > 0);
    assert!(reader.read_line(&mut second).expect("read second line") > 0);
    drop(reader);

    let start = Instant::now();
    let status = child.wait().expect("wait for lpm run spam");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "piped script should stop promptly after stdout closes, took {elapsed:?} (status: {status:?})"
    );
}
