//! Workflow tests for frozen lockfile install semantics.

#[allow(unused_imports)]
use crate::support;

use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, assertions, lpm, lpm_with_registry};

async fn mount_ms(mock: &MockRegistry) {
    let tarball = make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &tarball).await;
}

async fn install_once(project: &TempProject, mock: &MockRegistry) {
    let output = lpm_with_registry(project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run initial lpm install");

    assert!(
        output.status.success(),
        "initial install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn install_workspace_once(project: &TempProject) {
    let output = lpm(project)
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run initial workspace lpm install");

    assert!(
        output.status.success(),
        "initial workspace install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn mutable_install_refreshes_legacy_lockfile_for_future_frozen_installs() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "frozen-upgrade",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" }
        }"#,
    );
    install_once(&project, &mock).await;

    let lockfile_path = project.path().join("lpm.lock");
    let mut legacy_lockfile =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("initial lockfile parses");
    legacy_lockfile.metadata.lockfile_version = 4;
    legacy_lockfile.importers.clear();
    legacy_lockfile.root_resolutions.clear();
    for package in &mut legacy_lockfile.packages {
        package.instance_id = None;
        package.dependency_targets.clear();
        package.peer_targets.clear();
        package.peer_edges.clear();
        package.manifest_fingerprint = None;
    }
    legacy_lockfile
        .write_to_file(&lockfile_path)
        .expect("failed to write simulated legacy lockfile");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run mutable lpm install");

    assert!(
        output.status.success(),
        "mutable install must refresh a legacy lockfile:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let upgraded =
        lpm_lockfile::Lockfile::read_from_file(&lockfile_path).expect("upgraded lockfile parses");
    assert_eq!(
        upgraded.metadata.lockfile_version,
        lpm_lockfile::LOCKFILE_VERSION,
        "mutable install must upgrade the lockfile schema for frozen installs"
    );
    assert!(
        upgraded.importers.contains_key("."),
        "mutable install must record the root importer snapshot"
    );
    assert!(
        !project.path().join("lpm.lockb").exists(),
        "importer snapshots are TOML-only and must remove stale binary lockfiles"
    );

    let ci_output = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("failed to run lpm ci after lockfile refresh");

    assert!(
        ci_output.status.success(),
        "refreshed lockfile must be accepted by lpm ci:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci_output.stdout),
        String::from_utf8_lossy(&ci_output.stderr)
    );
}

#[tokio::test]
async fn frozen_install_rejects_manifest_specifier_drift_without_rewriting_lockfile() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "frozen-drift",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" }
        }"#,
    );
    install_once(&project, &mock).await;
    let before = project.read_file("lpm.lock");

    project.write_file(
        "package.json",
        r#"{
            "name": "frozen-drift",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.0.0" }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install --frozen-lockfile");

    assert!(
        !output.status.success(),
        "frozen install must reject package.json/lpm.lock drift"
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        before,
        "frozen install must not rewrite lpm.lock on mismatch"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Frozen lockfile mismatch")
            && stderr.contains("ms")
            && stderr.contains("^2.0.0")
            && stderr.contains("^2.1.3"),
        "stderr must name the drifting dependency and both specifiers, got:\n{stderr}"
    );
}

#[test]
fn frozen_install_without_a_lockfile_reports_a_lockfile_error() {
    let project = TempProject::empty(
        r#"{
            "name": "frozen-missing",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" }
        }"#,
    );

    let output = lpm(&project)
        .args([
            "--json",
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run lpm install --frozen-lockfile without lpm.lock");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON error envelope");
    assert_eq!(envelope["error_code"], "lockfile", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("Frozen lockfile mismatch")),
        "{envelope}"
    );
    assert!(!project.path().join("lpm.lock").exists());
}

#[tokio::test]
async fn lpm_ci_rejects_manifest_specifier_drift_without_rewriting_lockfile() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let project = TempProject::empty(
        r#"{
            "name": "ci-drift",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" }
        }"#,
    );
    install_once(&project, &mock).await;
    let before = project.read_file("lpm.lock");
    project.write_file(
        "package.json",
        r#"{
            "name": "ci-drift",
            "version": "1.0.0",
            "dependencies": { "ms": "^3.0.0" }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-security-summary", "--no-skills"])
        .output()
        .expect("run lpm ci with manifest drift");

    assert!(!output.status.success());
    assert_eq!(project.read_file("lpm.lock"), before);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Frozen lockfile mismatch"));
}

#[tokio::test]
async fn ci_env_enables_frozen_install_when_lockfile_exists() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "ci-auto-freeze",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" }
        }"#,
    );
    install_once(&project, &mock).await;
    let before = project.read_file("lpm.lock");

    project.write_file(
        "package.json",
        r#"{
            "name": "ci-auto-freeze",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.0.0" }
        }"#,
    );

    let output = lpm_with_registry(&project, &mock.url())
        .env("CI", "true")
        .args(["install", "--no-security-summary", "--no-skills"])
        .output()
        .expect("failed to run CI=true lpm install");

    assert!(
        !output.status.success(),
        "CI=true lpm install must auto-enable frozen mode when lpm.lock exists"
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        before,
        "CI auto-frozen install must not rewrite lpm.lock on mismatch"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Frozen lockfile mismatch") && stderr.contains("--no-frozen-lockfile"),
        "stderr must explain CI frozen mode and the escape hatch, got:\n{stderr}"
    );
}

#[tokio::test]
async fn ci_auto_frozen_repeat_install_uses_up_to_date_fast_path() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "ci-auto-frozen-fast-path",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" }
        }"#,
    );
    install_once(&project, &mock).await;

    let output = lpm_with_registry(&project, &mock.url())
        .env("CI", "true")
        .args([
            "install",
            "--json",
            "--timing",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run repeated CI=true lpm install");

    assert!(
        output.status.success(),
        "matching CI auto-frozen install must fast-exit successfully:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let json = assertions::parse_json_output(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        json["success"],
        serde_json::json!(true),
        "{json:#}\n{stderr}"
    );
    assert_eq!(
        json["up_to_date"],
        serde_json::json!(true),
        "{json:#}\n{stderr}"
    );
    assert_eq!(
        json["timing"]["resolve_ms"],
        serde_json::json!(0),
        "{json:#}\n{stderr}"
    );
    assert_eq!(
        json["timing"]["fetch_ms"],
        serde_json::json!(0),
        "{json:#}\n{stderr}"
    );
    assert_eq!(
        json["timing"]["link_ms"],
        serde_json::json!(0),
        "{json:#}\n{stderr}"
    );
}

#[tokio::test]
async fn frozen_replay_accepts_unchanged_peer_dependency_rules_across_processes() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "frozen-peer-rules",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" },
            "lpm": {
                "peerDependencyRules": {
                    "allowedVersions": {
                        "consumer-a>peer-a": "^1.0.0",
                        "consumer-b>peer-b": "^2.0.0",
                        "consumer-c>peer-c": "^3.0.0",
                        "consumer-d>peer-d": "^4.0.0",
                        "consumer-e>peer-e": "^5.0.0",
                        "consumer-f>peer-f": "^6.0.0",
                        "consumer-g>peer-g": "^7.0.0",
                        "consumer-h>peer-h": "^8.0.0"
                    }
                }
            }
        }"#,
    );
    install_once(&project, &mock).await;

    let output = lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "--frozen-lockfile",
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("failed to run frozen replay with unchanged peer rules");

    assert!(
        output.status.success(),
        "unchanged peer rules must have a process-stable lockfile fingerprint:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn lpm_ci_replays_frozen_lockfile_without_rewriting_lockfiles() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "ci-frozen-success",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" }
        }"#,
    );
    install_once(&project, &mock).await;
    let lock_before = project.read_file("lpm.lock");
    let lockb_before = std::fs::read(project.path().join("lpm.lockb")).ok();

    let output = lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("failed to run lpm ci");

    assert!(
        output.status.success(),
        "lpm ci must replay a matching frozen lockfile:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        lock_before,
        "lpm ci must not rewrite lpm.lock"
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lockb")).ok(),
        lockb_before,
        "lpm ci must not rewrite lpm.lockb"
    );
}

#[tokio::test]
async fn lpm_ci_json_reports_success_envelope_without_rewriting_lockfile() {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;

    let project = TempProject::empty(
        r#"{
            "name": "ci-frozen-json",
            "version": "1.0.0",
            "dependencies": { "ms": "^2.1.3" }
        }"#,
    );
    install_once(&project, &mock).await;
    let lock_before = project.read_file("lpm.lock");

    let output = lpm_with_registry(&project, &mock.url())
        .args(["--json", "ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("failed to run lpm --json ci");

    assert!(
        output.status.success(),
        "lpm --json ci must replay a matching frozen lockfile:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        lock_before,
        "lpm --json ci must not rewrite lpm.lock"
    );

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("lpm --json ci must emit valid JSON: {e}\n---\n{stdout}"));
    assert_eq!(envelope["schema_version"], serde_json::json!(2));
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert!(
        envelope.get("timing").is_none(),
        "lpm --json ci success envelope must omit opt-in timing by default, got: {envelope}"
    );
}

#[test]
fn lpm_ci_accepts_workspace_member_trusted_dependencies_without_rewriting_lockfiles() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-frozen-trust-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "lpm": {
    "trustedDependencies": ["esbuild"]
  }
}"#,
    );
    support::write_signed_unlock_for(
        &project,
        &project.path().join("packages/foo"),
        &["trust-bulk-approve"],
    );

    install_workspace_once(&project);
    let lock_before = project.read_file("lpm.lock");
    let lockb_before = std::fs::read(project.path().join("lpm.lockb")).ok();

    let output = lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("failed to run lpm ci for workspace trust regression");

    assert!(
        output.status.success(),
        "lpm ci must accept member-level trust config after a clean install:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        lock_before,
        "workspace trust-only frozen replay must not rewrite lpm.lock"
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lockb")).ok(),
        lockb_before,
        "workspace trust-only frozen replay must not rewrite lpm.lockb"
    );
}

#[test]
fn lpm_ci_rejects_workspace_member_dependency_edge_absent_from_lockfile() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-frozen-member-drift-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": { "foo": "workspace:*" }
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/bar/package.json",
        r#"{ "name": "bar", "version": "1.0.0" }"#,
    );

    install_workspace_once(&project);
    assert!(
        project.path().join("node_modules/foo").exists(),
        "initial install must link the direct workspace dependency"
    );
    assert!(
        !project.path().join("node_modules/bar").exists(),
        "bar is not reachable before foo declares it"
    );
    let lock_before = project.read_file("lpm.lock");

    project.write_file(
        "packages/foo/package.json",
        r#"{
  "name": "foo",
  "version": "1.0.0",
  "dependencies": { "bar": "workspace:*" }
}"#,
    );
    std::fs::remove_dir_all(project.path().join("node_modules"))
        .expect("remove node_modules before frozen replay");

    let output = lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("failed to run lpm ci after member manifest edit");

    assert!(
        !output.status.success(),
        "lpm ci must reject a workspace dependency edge absent from the committed lockfile:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Frozen lockfile mismatch"),
        "lpm ci must explain that the workspace dependency graph drifted:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !project.path().join("node_modules/bar").exists(),
        "frozen replay must not invent a workspace edge absent from the lockfile"
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        lock_before,
        "rejected frozen replay must not rewrite lpm.lock"
    );

    install_workspace_once(&project);
    assert!(
        project
            .path()
            .join("packages/foo/node_modules/bar")
            .exists(),
        "a mutable install must reconcile the changed workspace dependency graph: foo's own install links bar"
    );
    assert!(
        !project.path().join("node_modules/bar").exists(),
        "the root doesn't declare bar"
    );
    assert_ne!(
        project.read_file("lpm.lock"),
        lock_before,
        "a mutable install must record the new workspace dependency edge"
    );
}

#[test]
fn ci_default_auto_frozen_workspace_install_preserves_lockfile_and_rejects_removed_importer() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-ci-auto-frozen-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/removed/package.json",
        r#"{ "name": "removed", "version": "1.0.0" }"#,
    );

    install_workspace_once(&project);
    let lock_before = project.read_file("lpm.lock");
    std::fs::remove_dir_all(project.path().join("packages/removed"))
        .expect("remove workspace member directory");

    let output = lpm(&project)
        .env("CI", "true")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("failed to run CI-default lpm install");

    assert!(
        !output.status.success(),
        "CI=true default install must refuse a workspace lockfile with a removed importer:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        lock_before,
        "CI=true auto-frozen install must preserve lpm.lock byte-for-byte"
    );
}

#[test]
fn filtered_frozen_workspace_install_rejects_removed_importer_before_running_member_hooks() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-filtered-frozen-preflight-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    let marker = project.path().join("hook-ran.marker");
    project.write_file(
        "packages/foo/package.json",
        &serde_json::json!({
            "name": "foo",
            "version": "1.0.0",
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('../../hook-ran.marker', 'ran')\""
            }
        })
        .to_string(),
    );
    project.write_file(
        "packages/removed/package.json",
        r#"{ "name": "removed", "version": "1.0.0" }"#,
    );

    install_workspace_once(&project);
    let _ = std::fs::remove_file(&marker);
    let lock_before = project.read_file("lpm.lock");
    std::fs::remove_dir_all(project.path().join("packages/removed"))
        .expect("remove workspace member directory");

    let output = lpm(&project)
        .args([
            "install",
            "--frozen-lockfile",
            "--filter",
            "foo",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("failed to run filtered frozen workspace install");

    assert!(
        !output.status.success(),
        "filtered frozen install must fail on a removed workspace importer:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !marker.exists(),
        "filtered frozen preflight must reject before running selected member lifecycle hooks"
    );
    assert_eq!(
        project.read_file("lpm.lock"),
        lock_before,
        "rejected filtered frozen install must preserve lpm.lock byte-for-byte"
    );
}

#[test]
fn ci_default_install_succeeds_in_fresh_workspace_without_any_lockfile() {
    let project = TempProject::empty(
        r#"{
  "name": "workspace-ci-fresh-no-lock-root",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );

    let output = lpm(&project)
        .env("CI", "true")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("failed to run CI-default lpm install on fresh workspace");

    assert!(
        output.status.success(),
        "CI=true default install must succeed in a fresh workspace with no lockfile:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        project.path().join("lpm.lock").is_file(),
        "fresh workspace install under CI=true should create lpm.lock"
    );
}

#[test]
fn ci_default_filtered_workspace_install_rejects_before_running_deferred_root_and_new_member_hooks()
{
    let project = TempProject::empty(
        &serde_json::json!({
            "name": "workspace-ci-filtered-hooks-root",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('root-hook.marker', 'ran')\""
            }
        })
        .to_string(),
    );
    project.write_file(
        "packages/foo/package.json",
        r#"{ "name": "foo", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/removed/package.json",
        r#"{ "name": "removed", "version": "1.0.0" }"#,
    );

    install_workspace_once(&project);
    let root_marker = project.path().join("root-hook.marker");
    let _ = std::fs::remove_file(&root_marker);

    // Case 1: adding a brand-new unlocked member `newpkg` + unfiltered CI=true install
    // must reject before running the deferred root postinstall hook.
    let new_marker = project.path().join("new-hook.marker");
    project.write_file(
        "packages/newpkg/package.json",
        &serde_json::json!({
            "name": "newpkg",
            "version": "1.0.0",
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('../../new-hook.marker', 'ran')\""
            }
        })
        .to_string(),
    );
    let root_output = lpm(&project)
        .env("CI", "true")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("failed to run CI-default workspace install with new member");
    assert!(
        !root_output.status.success(),
        "CI=true install must fail on newly added unlocked importer:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&root_output.stdout),
        String::from_utf8_lossy(&root_output.stderr)
    );
    assert!(
        !root_marker.exists(),
        "CI=true install must not run deferred root postinstall hook before frozen rejection"
    );
    assert!(
        !new_marker.exists(),
        "CI=true install must not run postinstall hook of a newly added unlocked member"
    );

    // Case 2: filtered CI=true --filter newpkg must also reject before running `newpkg`'s hook.
    let new_output = lpm(&project)
        .env("CI", "true")
        .args([
            "install",
            "--filter",
            "newpkg",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("failed to run CI-default filtered new-member install");
    assert!(
        !new_output.status.success(),
        "CI=true filtered install must reject a new unlocked importer:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&new_output.stdout),
        String::from_utf8_lossy(&new_output.stderr)
    );
    assert!(
        !new_marker.exists(),
        "CI=true filtered install must not run postinstall hook of a newly added unlocked member"
    );
}

#[test]
fn frozen_workspace_preflight_rejects_missing_importer_before_running_locked_sibling_hooks() {
    let project = TempProject::empty(
        r#"{
            "name": "workspace-frozen-sibling-preflight",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/aaa-locked/package.json",
        &serde_json::json!({
            "name": "aaa-locked",
            "version": "1.0.0",
            "scripts": {
                "postinstall": "node -e \"require('fs').writeFileSync('../../locked-sibling.marker', 'ran')\""
            }
        })
        .to_string(),
    );

    install_workspace_once(&project);
    let sibling_marker = project.path().join("locked-sibling.marker");
    let _ = std::fs::remove_file(&sibling_marker);
    // Remove node_modules so `aaa-locked` is not skipped as already up-to-date.
    let _ = std::fs::remove_dir_all(project.path().join("packages/aaa-locked/node_modules"));
    let _ = std::fs::remove_dir_all(project.path().join("packages/aaa-locked/.lpm"));

    // Add a second member scheduled after `aaa-locked` that is missing from `lpm.lock`.
    project.write_file(
        "packages/zzz-unlocked/package.json",
        r#"{ "name": "zzz-unlocked", "version": "1.0.0" }"#,
    );

    let output = lpm(&project)
        .args([
            "install",
            "--frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("failed to run frozen workspace install");

    assert!(
        !output.status.success(),
        "frozen workspace install must fail when a selected member is missing from lpm.lock:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !sibling_marker.exists(),
        "frozen preflight must reject before running hooks on an already-locked sibling member"
    );
}

#[test]
fn frozen_workspace_preflight_rejects_drifted_member_before_running_root_dev_preinstall() {
    let project = TempProject::empty(
        r#"{
            "name": "workspace-frozen-drift-preflight",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "scripts": {
                "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('root-dev-preinstall.marker', 'ran')\""
            }
        }"#,
    );
    project.write_file(
        "packages/aaa-hooked/package.json",
        &serde_json::json!({
            "name": "aaa-hooked",
            "version": "1.0.0",
            "scripts": {
                "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('../../sibling-dev-preinstall.marker', 'ran')\"",
                "postinstall": "node -e \"require('fs').writeFileSync('../../sibling-postinstall.marker', 'ran')\""
            }
        })
        .to_string(),
    );
    project.write_file(
        "packages/zzz-drifted/package.json",
        r#"{ "name": "zzz-drifted", "version": "1.0.0" }"#,
    );

    install_workspace_once(&project);
    let root_marker = project.path().join("root-dev-preinstall.marker");
    let sibling_pre_marker = project.path().join("sibling-dev-preinstall.marker");
    let sibling_post_marker = project.path().join("sibling-postinstall.marker");
    for marker in [&root_marker, &sibling_pre_marker, &sibling_post_marker] {
        let _ = std::fs::remove_file(marker);
    }
    let _ = std::fs::remove_dir_all(project.path().join("packages/aaa-hooked/node_modules"));
    let _ = std::fs::remove_dir_all(project.path().join("packages/aaa-hooked/.lpm"));

    // Mutate zzz-drifted's declared dependency so its locked importer is stale.
    project.write_file(
        "packages/zzz-drifted/package.json",
        r#"{ "name": "zzz-drifted", "version": "1.0.0", "dependencies": { "left-pad": "^1.3.0" } }"#,
    );

    let output = lpm(&project)
        .args([
            "install",
            "--frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("failed to run frozen workspace install");

    assert!(
        !output.status.success(),
        "frozen workspace install must fail when a member's declared dependencies drifted:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !root_marker.exists(),
        "frozen preflight must reject manifest drift before running root pnpm:devPreinstall"
    );
    assert!(
        !sibling_pre_marker.exists(),
        "frozen preflight must reject manifest drift before running sibling pnpm:devPreinstall"
    );
    assert!(
        !sibling_post_marker.exists(),
        "frozen preflight must reject manifest drift before running sibling postinstall"
    );
}

#[test]
fn frozen_workspace_preflight_rejects_peer_rules_and_overrides_drift_before_hooks() {
    let project = TempProject::empty(
        r#"{
            "name": "workspace-frozen-policy-drift-preflight",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"],
            "scripts": {
                "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('root-dev-preinstall.marker', 'ran')\""
            }
        }"#,
    );
    project.write_file(
        "packages/member-a/package.json",
        &serde_json::json!({
            "name": "member-a",
            "version": "1.0.0",
            "scripts": {
                "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('../../member-dev-preinstall.marker', 'ran')\""
            }
        })
        .to_string(),
    );

    install_workspace_once(&project);
    let root_marker = project.path().join("root-dev-preinstall.marker");
    let member_marker = project.path().join("member-dev-preinstall.marker");
    assert!(
        root_marker.exists() && member_marker.exists(),
        "initial workspace install must run pnpm:devPreinstall hooks so marker assertions are non-vacuous"
    );
    let _ = std::fs::remove_file(&root_marker);
    let _ = std::fs::remove_file(&member_marker);

    // Change only `lpm.peerDependencyRules` (not the 4 dependency maps).
    project.write_file(
        "packages/member-a/package.json",
        &serde_json::json!({
            "name": "member-a",
            "version": "1.0.0",
            "lpm": {
                "peerDependencyRules": {
                    "ignoreMissing": ["react"]
                }
            },
            "scripts": {
                "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('../../member-dev-preinstall.marker', 'ran')\""
            }
        })
        .to_string(),
    );

    let output = lpm(&project)
        .args([
            "install",
            "--frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("failed to run frozen workspace install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "frozen workspace install must fail on peerDependencyRules drift:\nstdout: {}\nstderr: {stderr}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        stderr.contains("peer dependency rules") || stderr.contains("Frozen lockfile mismatch"),
        "expected frozen peer dependency rules mismatch error, got: {stderr}"
    );
    assert!(
        !root_marker.exists(),
        "frozen preflight must reject peerDependencyRules drift before running root pnpm:devPreinstall"
    );
    assert!(
        !member_marker.exists(),
        "frozen preflight must reject peerDependencyRules drift before running member pnpm:devPreinstall"
    );
}

/// A workspace whose `lib` runs `pnpm:devPreinstall` and `postinstall`, each
/// leaving a marker at the root, installed once without `app`.
fn workspace_with_hooked_lib() -> TempProject {
    let project = TempProject::empty(
        r#"{ "name": "member-frozen-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        &serde_json::json!({
            "name": "lib",
            "version": "1.0.0",
            "scripts": {
                "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('../../lib-dev-preinstall.marker', 'ran')\"",
                "postinstall": "node -e \"require('fs').writeFileSync('../../lib-postinstall.marker', 'ran')\""
            }
        })
        .to_string(),
    );
    project
}

/// `app` depends on `lib` and runs its own `pnpm:devPreinstall`.
fn write_app(project: &TempProject, extra_dependencies: &[(&str, &str)]) {
    let mut dependencies = serde_json::Map::new();
    dependencies.insert("lib".into(), "workspace:*".into());
    for (name, range) in extra_dependencies {
        dependencies.insert((*name).into(), (*range).into());
    }
    project.write_file(
        "packages/app/package.json",
        &serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": dependencies,
            "scripts": {
                "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('../../app-dev-preinstall.marker', 'ran')\""
            }
        })
        .to_string(),
    );
}

const HOOK_MARKERS: [&str; 3] = [
    "app-dev-preinstall.marker",
    "lib-dev-preinstall.marker",
    "lib-postinstall.marker",
];

fn remove_hook_markers(project: &TempProject) {
    for marker in HOOK_MARKERS {
        let _ = std::fs::remove_file(project.path().join(marker));
    }
}

/// Runs each frozen form of the member install in `packages/app` and checks
/// that it fails before any hook runs and leaves `lpm.lock` as it was.
fn assert_frozen_member_installs_fail_before_hooks(project: &TempProject, expected_error: &str) {
    assert_frozen_member_installs_fail_before_hooks_with(project, &[], expected_error);
}

/// [`assert_frozen_member_installs_fail_before_hooks`], with `extra_args`
/// added to the `lpm install` forms.
fn assert_frozen_member_installs_fail_before_hooks_with(
    project: &TempProject,
    extra_args: &[&str],
    expected_error: &str,
) {
    let lockfile = project.path().join("lpm.lock");
    let locked = std::fs::read(&lockfile).expect("read lpm.lock");
    let forms: [(&str, &[&str], bool); 3] = [
        (
            "lpm install --frozen-lockfile",
            &["install", "--frozen-lockfile"],
            false,
        ),
        ("lpm ci", &["ci"], false),
        ("CI=true lpm install", &["install"], true),
    ];
    for (label, args, in_ci) in forms {
        // `lpm ci` takes none of the install's extra flags.
        if !extra_args.is_empty() && args[0] == "ci" {
            continue;
        }
        remove_hook_markers(project);
        let mut command = lpm(project);
        command
            .current_dir(project.path().join("packages/app"))
            .args(args)
            .args(extra_args)
            .args(["--no-skills", "--no-security-summary"]);
        if in_ci {
            command.env("CI", "true");
        }
        let output = command.output().expect("run the member install");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "{label} in a member must fail:\nstdout: {}\nstderr: {stderr}",
            String::from_utf8_lossy(&output.stdout),
        );
        assert!(
            stderr.contains(expected_error),
            "{label}: expected {expected_error:?}, got: {stderr}"
        );
        for marker in HOOK_MARKERS {
            assert!(
                !project.path().join(marker).exists(),
                "{label} ran a hook ({marker}) before rejecting the lockfile"
            );
        }
        assert_eq!(
            std::fs::read(&lockfile).expect("read lpm.lock"),
            locked,
            "{label} changed lpm.lock"
        );
    }
}

#[test]
fn frozen_member_install_rejects_a_member_missing_from_the_lockfile_before_any_hook() {
    let project = workspace_with_hooked_lib();
    install_workspace_once(&project);
    write_app(&project, &[]);

    assert_frozen_member_installs_fail_before_hooks(
        &project,
        "workspace importer \"packages/app\" is missing from lpm.lock",
    );
}

#[test]
fn frozen_member_install_rejects_a_drifted_member_manifest_before_any_hook() {
    let project = workspace_with_hooked_lib();
    write_app(&project, &[]);
    install_workspace_once(&project);
    write_app(&project, &[("left-pad", "^1.3.0")]);

    assert_frozen_member_installs_fail_before_hooks(&project, "Frozen lockfile mismatch");
}

#[test]
fn member_install_that_is_not_frozen_still_runs_its_dev_preinstall() {
    let project = workspace_with_hooked_lib();
    install_workspace_once(&project);
    write_app(&project, &[]);
    remove_hook_markers(&project);

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run the member install");

    assert!(
        output.status.success(),
        "a member install that may update lpm.lock succeeds:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        project.path().join("app-dev-preinstall.marker").exists(),
        "the member's pnpm:devPreinstall runs"
    );
}

#[test]
fn frozen_member_install_rejects_a_drifted_linked_member_before_any_hook() {
    let project = workspace_with_hooked_lib();
    write_app(&project, &[]);
    install_workspace_once(&project);
    // app still matches lpm.lock; only lib, which app links, drifted.
    project.write_file(
        "packages/lib/package.json",
        &serde_json::json!({
            "name": "lib",
            "version": "1.0.0",
            "dependencies": { "left-pad": "^1.3.0" },
            "scripts": {
                "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('../../lib-dev-preinstall.marker', 'ran')\"",
                "postinstall": "node -e \"require('fs').writeFileSync('../../lib-postinstall.marker', 'ran')\""
            }
        })
        .to_string(),
    );

    assert_frozen_member_installs_fail_before_hooks(&project, "Frozen lockfile mismatch");
}

#[test]
fn a_fresh_ci_member_install_with_a_linked_member_writes_both_importers() {
    let project = workspace_with_hooked_lib();
    write_app(&project, &[]);
    assert!(!project.path().join("lpm.lock").exists());

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .env("CI", "true")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run the member install");

    assert!(
        output.status.success(),
        "a first install in CI writes the lockfile, though the linked member writes it first:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let lockfile = std::fs::read_to_string(project.path().join("lpm.lock")).expect("read lpm.lock");
    for importer in ["packages/app", "packages/lib"] {
        assert!(
            lockfile.contains(importer),
            "{importer} is missing:\n{lockfile}"
        );
    }
}

#[test]
fn frozen_member_install_rejects_a_workspace_that_fails_discovery_before_any_hook() {
    let project = workspace_with_hooked_lib();
    write_app(&project, &[]);
    install_workspace_once(&project);
    // Malformed member manifest: the workspace no longer discovers.
    project.write_file("packages/lib-copy/package.json", "{ not valid json");
    remove_hook_markers(&project);

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args([
            "install",
            "--frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run the member install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("lib-copy") || stderr.contains("package.json"),
        "refused for the malformed workspace member manifest: {stderr}"
    );
    for marker in HOOK_MARKERS {
        assert!(
            !project.path().join(marker).exists(),
            "a hook ({marker}) ran before the workspace was refused"
        );
    }
}

#[test]
fn frozen_member_install_checks_again_after_its_dev_preinstall_changes_its_manifest() {
    let project = workspace_with_hooked_lib();
    write_app(&project, &[]);
    install_workspace_once(&project);
    // Scripts are not part of the locked manifest, so app still matches
    // lpm.lock until its own pnpm:devPreinstall adds a dependency.
    let add_dependency = "node -e \"const fs=require('fs');const p=JSON.parse(fs.readFileSync('package.json','utf8'));p.dependencies['left-pad']='^1.3.0';fs.writeFileSync('package.json',JSON.stringify(p));fs.writeFileSync('../../app-dev-preinstall.marker','ran')\"";
    project.write_file(
        "packages/app/package.json",
        &serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "lib": "workspace:*" },
            "scripts": { "pnpm:devPreinstall": add_dependency }
        })
        .to_string(),
    );
    remove_hook_markers(&project);

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args([
            "install",
            "--frozen-lockfile",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run the member install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "the edited manifest no longer matches: {stderr}"
    );
    assert!(stderr.contains("Frozen lockfile mismatch"), "{stderr}");
    assert!(
        project.path().join("app-dev-preinstall.marker").exists(),
        "app's own pnpm:devPreinstall runs, as the check before it passed"
    );
    for marker in ["lib-dev-preinstall.marker", "lib-postinstall.marker"] {
        assert!(
            !project.path().join(marker).exists(),
            "the linked member's hook ({marker}) ran after app's manifest changed: {stderr}"
        );
    }
}

/// A project outside any workspace whose `pnpm:devPreinstall` leaves a
/// marker, with `extra` merged into its manifest.
fn hooked_standalone_project(extra: serde_json::Value) -> TempProject {
    let project = TempProject::empty("{}");
    write_hooked_standalone_manifest(&project, extra);
    project
}

fn write_hooked_standalone_manifest(project: &TempProject, extra: serde_json::Value) {
    let mut manifest = serde_json::json!({
        "name": "standalone-hooked",
        "version": "1.0.0",
        "scripts": {
            "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('dev-preinstall.marker', 'ran')\""
        }
    });
    for (key, value) in extra.as_object().expect("an object").clone() {
        manifest[key] = value;
    }
    project.write_file("package.json", &manifest.to_string());
}

/// Runs each `(label, args, in CI)` install in the project and checks that
/// it fails with `expected_error` before `pnpm:devPreinstall` runs, and
/// leaves `lpm.lock` as it was.
fn assert_standalone_installs_fail_before_the_hook(
    project: &TempProject,
    forms: &[(&str, &[&str], bool)],
    expected_error: &str,
) {
    let lockfile = project.path().join("lpm.lock");
    let locked = std::fs::read(&lockfile).ok();
    let marker = project.path().join("dev-preinstall.marker");
    for (label, args, in_ci) in forms {
        let _ = std::fs::remove_file(&marker);
        let mut command = lpm(project);
        command
            .args(*args)
            .args(["--no-skills", "--no-security-summary"]);
        if *in_ci {
            command.env("CI", "true");
        }
        let output = command.output().expect("run the install");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "{label} must fail:\nstdout: {}\nstderr: {stderr}",
            String::from_utf8_lossy(&output.stdout),
        );
        assert!(
            stderr.contains(expected_error),
            "{label}: expected {expected_error:?}, got: {stderr}"
        );
        assert!(
            !marker.exists(),
            "{label} ran pnpm:devPreinstall before it refused the lockfile"
        );
        assert_eq!(
            std::fs::read(&lockfile).ok(),
            locked,
            "{label} changed lpm.lock"
        );
    }
}

#[test]
fn a_frozen_install_outside_a_workspace_refuses_a_drifted_manifest_before_its_dev_preinstall() {
    let project = hooked_standalone_project(serde_json::json!({}));
    install_once_in(&project, ".");
    write_hooked_standalone_manifest(
        &project,
        serde_json::json!({ "dependencies": { "left-pad": "^1.3.0" } }),
    );

    assert_standalone_installs_fail_before_the_hook(
        &project,
        &[
            (
                "lpm install --frozen-lockfile",
                &["install", "--frozen-lockfile"],
                false,
            ),
            ("lpm ci", &["ci"], false),
            ("CI=true lpm install", &["install"], true),
        ],
        "Frozen lockfile mismatch",
    );
}

#[test]
fn a_frozen_install_outside_a_workspace_without_a_lockfile_fails_before_its_dev_preinstall() {
    let project = hooked_standalone_project(serde_json::json!({}));

    assert_standalone_installs_fail_before_the_hook(
        &project,
        &[
            (
                "lpm install --frozen-lockfile",
                &["install", "--frozen-lockfile"],
                false,
            ),
            ("lpm ci", &["ci"], false),
        ],
        "Frozen lockfile mismatch",
    );
    assert!(!project.path().join("lpm.lock").exists());
}

#[test]
fn a_frozen_install_with_force_fails_before_any_hook() {
    let project = hooked_standalone_project(serde_json::json!({}));
    install_once_in(&project, ".");
    assert_standalone_installs_fail_before_the_hook(
        &project,
        &[
            (
                "lpm install --frozen-lockfile --force",
                &["install", "--frozen-lockfile", "--force"],
                false,
            ),
            ("CI=true lpm install --force", &["install", "--force"], true),
        ],
        "frozen installs cannot force fresh resolution",
    );

    let workspace = workspace_with_hooked_lib();
    write_app(&workspace, &[]);
    install_workspace_once(&workspace);
    assert_frozen_member_installs_fail_before_hooks_with(
        &workspace,
        &["--force"],
        "frozen installs cannot force fresh resolution",
    );
}

#[test]
fn a_frozen_install_of_an_unreadable_migrated_lockfile_says_how_to_recover_before_any_hook() {
    let project = hooked_standalone_project(serde_json::json!({}));
    project.write_file(
        "lpm.lock",
        "[metadata]\nlockfile-version = 15\nresolved-with = \"migrate\"\n\n[[packages]\nname = \"broken\n",
    );
    let forms: [(&str, &[&str], bool); 2] = [
        ("lpm ci", &["ci"], false),
        (
            "lpm install --frozen-lockfile --force",
            &["install", "--frozen-lockfile", "--force"],
            false,
        ),
    ];
    assert_standalone_installs_fail_before_the_hook(
        &project,
        &forms,
        "was written by `lpm migrate`",
    );

    // Without a hook, the install itself gives the same message first.
    write_hooked_standalone_manifest(&project, serde_json::json!({ "scripts": {} }));
    assert_standalone_installs_fail_before_the_hook(
        &project,
        &forms,
        "was written by `lpm migrate`",
    );
}

#[test]
fn a_frozen_install_of_a_publish_directory_checks_its_lockfile_before_the_members_it_links_install()
{
    let project = workspace_with_hooked_lib();
    project.write_file(
        "packages/pub/package.json",
        r#"{ "name": "pub", "version": "1.0.0", "publishConfig": { "directory": "dist" } }"#,
    );
    project.write_file(
        "packages/pub/dist/package.json",
        r#"{ "name": "pub", "version": "1.0.0", "dependencies": { "lib": "workspace:*" } }"#,
    );
    install_workspace_once(&project);
    install_once_in(&project, "packages/pub/dist");
    // The publish directory's manifest no longer matches its own lockfile.
    project.write_file(
        "packages/pub/dist/package.json",
        r#"{ "name": "pub", "version": "1.0.0", "dependencies": { "lib": "workspace:*", "left-pad": "^1.3.0" } }"#,
    );
    let locked = std::fs::read(project.path().join("packages/pub/dist/lpm.lock")).unwrap();

    for (label, args, in_ci) in [
        ("lpm ci", &["ci"][..], false),
        (
            "lpm install --frozen-lockfile",
            &["install", "--frozen-lockfile"][..],
            false,
        ),
        ("CI=true lpm install", &["install"][..], true),
    ] {
        remove_hook_markers(&project);
        let mut command = lpm(&project);
        command
            .current_dir(project.path().join("packages/pub/dist"))
            .args(args)
            .args(["--no-skills", "--no-security-summary"]);
        if in_ci {
            command.env("CI", "true");
        }
        let output = command.output().expect("run the install");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{label}: {stderr}");
        assert!(
            stderr.contains("Frozen lockfile mismatch"),
            "{label}: {stderr}"
        );
        for marker in HOOK_MARKERS {
            assert!(
                !project.path().join(marker).exists(),
                "{label} ran lib's hook ({marker}) before it refused the lockfile"
            );
        }
        assert_eq!(
            std::fs::read(project.path().join("packages/pub/dist/lpm.lock")).unwrap(),
            locked,
            "{label}"
        );
    }
}

#[test]
fn a_frozen_install_of_a_publish_directory_checks_the_members_it_links_before_its_own_hook() {
    let project = workspace_with_hooked_lib();
    project.write_file(
        "packages/pub/package.json",
        r#"{ "name": "pub", "version": "1.0.0", "publishConfig": { "directory": "dist" } }"#,
    );
    let dist = serde_json::json!({
        "name": "pub",
        "version": "1.0.0",
        "dependencies": { "lib": "workspace:*" },
        "scripts": {
            "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('dist-dev-preinstall.marker', 'ran')\""
        }
    });
    project.write_file("packages/pub/dist/package.json", &dist.to_string());
    install_workspace_once(&project);
    install_once_in(&project, "packages/pub/dist");
    // lib no longer matches its importer in the workspace's lockfile; the
    // publish directory's own lockfile still matches.
    let mut lib: serde_json::Value =
        serde_json::from_str(&project.read_file("packages/lib/package.json")).unwrap();
    lib["dependencies"] = serde_json::json!({ "left-pad": "^1.3.0" });
    project.write_file("packages/lib/package.json", &lib.to_string());
    let dist_marker = project
        .path()
        .join("packages/pub/dist/dist-dev-preinstall.marker");

    for (label, args, in_ci) in [
        ("lpm ci", &["ci"][..], false),
        ("CI=true lpm install", &["install"][..], true),
    ] {
        remove_hook_markers(&project);
        let _ = std::fs::remove_file(&dist_marker);
        let mut command = lpm(&project);
        command
            .current_dir(project.path().join("packages/pub/dist"))
            .args(args)
            .args(["--no-skills", "--no-security-summary"]);
        if in_ci {
            command.env("CI", "true");
        }
        let output = command.output().expect("run the install");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{label}: {stderr}");
        assert!(
            stderr.contains("Frozen lockfile mismatch"),
            "{label}: {stderr}"
        );
        assert!(
            !dist_marker.exists(),
            "{label} ran the publish directory's pnpm:devPreinstall before it refused the workspace lockfile"
        );
        for marker in HOOK_MARKERS {
            assert!(
                !project.path().join(marker).exists(),
                "{label} ran {marker}"
            );
        }
    }
}

#[test]
fn a_ci_install_with_force_of_a_publish_directory_that_links_a_locked_workspace_fails_before_its_hook()
 {
    let project = workspace_with_hooked_lib();
    project.write_file(
        "packages/pub/package.json",
        r#"{ "name": "pub", "version": "1.0.0", "publishConfig": { "directory": "dist" } }"#,
    );
    let dist = serde_json::json!({
        "name": "pub",
        "version": "1.0.0",
        "dependencies": { "lib": "workspace:*" },
        "scripts": {
            "pnpm:devPreinstall": "node -e \"require('fs').writeFileSync('dist-dev-preinstall.marker', 'ran')\""
        }
    });
    project.write_file("packages/pub/dist/package.json", &dist.to_string());
    // Only the workspace is locked; the publish directory has no lockfile.
    install_workspace_once(&project);
    assert!(!project.path().join("packages/pub/dist/lpm.lock").exists());
    remove_hook_markers(&project);

    let output = lpm(&project)
        .current_dir(project.path().join("packages/pub/dist"))
        .env("CI", "true")
        .args(["install", "--force", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("frozen installs cannot force fresh resolution"),
        "{stderr}"
    );
    assert!(
        !project
            .path()
            .join("packages/pub/dist/dist-dev-preinstall.marker")
            .exists(),
        "the publish directory's hook ran before the linked install refused --force"
    );
    for marker in HOOK_MARKERS {
        assert!(!project.path().join(marker).exists(), "ran {marker}");
    }
}

#[test]
fn a_frozen_workspace_install_with_force_fails_before_any_hook() {
    let root_hook = "node -e \"require('fs').writeFileSync('root-dev-preinstall.marker', 'ran')\"";
    for pnpm_workspace in [false, true] {
        let project = workspace_with_hooked_lib();
        let mut root = serde_json::json!({
            "name": "member-frozen-ws",
            "version": "1.0.0",
            "private": true,
            "scripts": { "pnpm:devPreinstall": root_hook }
        });
        if pnpm_workspace {
            project.write_file("pnpm-workspace.yaml", "packages:\n  - packages/*\n");
        } else {
            root["workspaces"] = serde_json::json!(["packages/*"]);
        }
        project.write_file("package.json", &root.to_string());
        write_app(&project, &[]);
        install_workspace_once(&project);
        let locked = std::fs::read(project.path().join("lpm.lock")).unwrap();
        for (label, args, in_ci) in [
            (
                "lpm install --frozen-lockfile --force",
                &["install", "--frozen-lockfile", "--force"][..],
                false,
            ),
            (
                "CI=true lpm install --force",
                &["install", "--force"][..],
                true,
            ),
        ] {
            remove_hook_markers(&project);
            let _ = std::fs::remove_file(project.path().join("root-dev-preinstall.marker"));
            let mut command = lpm(&project);
            command
                .args(args)
                .args(["--no-skills", "--no-security-summary"]);
            if in_ci {
                command.env("CI", "true");
            }
            let output = command.output().expect("run the workspace install");
            let stderr = String::from_utf8_lossy(&output.stderr);
            let context = format!("{label} (pnpm-workspace.yaml: {pnpm_workspace})");
            assert!(!output.status.success(), "{context}: {stderr}");
            assert!(
                stderr.contains("frozen installs cannot force fresh resolution"),
                "{context}: {stderr}"
            );
            for marker in HOOK_MARKERS
                .iter()
                .copied()
                .chain(["root-dev-preinstall.marker"])
            {
                assert!(
                    !project.path().join(marker).exists(),
                    "{context} ran a hook ({marker}) before it refused --force"
                );
            }
            assert_eq!(
                std::fs::read(project.path().join("lpm.lock")).unwrap(),
                locked,
                "{context}"
            );
        }
    }
}

#[test]
fn a_ci_install_outside_a_workspace_without_a_lockfile_still_runs_its_dev_preinstall() {
    let project = hooked_standalone_project(serde_json::json!({}));
    let output = lpm(&project)
        .env("CI", "true")
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    assert!(
        output.status.success(),
        "without a lockfile, `CI=true lpm install` is mutable: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(project.path().join("dev-preinstall.marker").exists());
}

#[test]
fn a_ci_install_of_a_package_in_a_new_member_is_refused_as_frozen() {
    let project = workspace_with_hooked_lib();
    install_workspace_once(&project);
    write_app(&project, &[]);
    let manifest = std::fs::read(project.path().join("packages/app/package.json")).unwrap();
    let lockfile = std::fs::read(project.path().join("lpm.lock")).unwrap();

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .env("CI", "true")
        .args([
            "install",
            "left-pad",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .expect("run the member install");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("frozen installs do not accept package specs"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read(project.path().join("packages/app/package.json")).unwrap(),
        manifest
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        lockfile
    );
}

/// A workspace with a declared member `lib`, and a folder inside `lib` with
/// a package.json of its own that the workspace doesn't declare.
fn workspace_with_a_folder_inside_a_member() -> TempProject {
    let project = TempProject::empty(
        r#"{ "name": "nested-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "lib", "version": "1.0.0" }"#,
    );
    project.write_file(
        "packages/lib/dist/package.json",
        r#"{ "name": "lib-dist", "version": "1.0.0" }"#,
    );
    project
}

const NESTED_FOLDER: &str = "packages/lib/dist";

/// The manifests and lockfiles of [`workspace_with_a_folder_inside_a_member`].
fn nested_workspace_files(project: &TempProject) -> Vec<(&'static str, Option<Vec<u8>>)> {
    [
        "package.json",
        "lpm.lock",
        "packages/lib/package.json",
        "packages/lib/dist/package.json",
        "packages/lib/dist/lpm.lock",
    ]
    .into_iter()
    .map(|path| (path, std::fs::read(project.path().join(path)).ok()))
    .collect()
}

#[tokio::test]
async fn a_ci_install_of_a_package_from_a_folder_inside_a_member_is_refused_when_its_target_is_locked()
 {
    let project = workspace_with_a_folder_inside_a_member();
    install_workspace_once(&project);
    assert!(project.path().join("lpm.lock").exists());
    let before = nested_workspace_files(&project);

    let forms: [(&str, &[&str]); 3] = [
        ("-w", &["install", "left-pad", "-w"]),
        ("--filter lib", &["install", "left-pad", "--filter", "lib"]),
        ("the member the folder is in", &["install", "left-pad"]),
    ];
    for (label, args) in forms {
        let output = lpm(&project)
            .current_dir(project.path().join(NESTED_FOLDER))
            .env("CI", "true")
            .args(args)
            .args(["--no-skills", "--no-security-summary"])
            .output()
            .expect("run the install");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{label}: {stderr}");
        assert!(
            stderr.contains("frozen installs do not accept package specs"),
            "{label}: {stderr}"
        );
        assert_eq!(nested_workspace_files(&project), before, "{label}");
    }

    // --no-frozen-lockfile still changes the locked workspace.
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let output = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join(NESTED_FOLDER))
        .env("CI", "true")
        .args(["install", "ms", "-w", "--no-frozen-lockfile"])
        .args(["--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(project.read_file("package.json").contains("\"ms\""));
}

#[tokio::test]
async fn a_ci_install_of_a_package_from_a_locked_folder_inside_a_member_follows_its_unlocked_target()
 {
    let mock = MockRegistry::start().await;
    mount_ms(&mock).await;
    let project = workspace_with_a_folder_inside_a_member();
    install_once_in(&project, NESTED_FOLDER);
    assert!(project.path().join(NESTED_FOLDER).join("lpm.lock").exists());
    assert!(!project.path().join("lpm.lock").exists());

    let output = lpm_with_registry(&project, &mock.url())
        .current_dir(project.path().join(NESTED_FOLDER))
        .env("CI", "true")
        .args(["install", "ms", "-w"])
        .args(["--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    assert!(
        output.status.success(),
        "the workspace has no lockfile, so the install is mutable: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(project.read_file("package.json").contains("\"ms\""));
}

#[test]
fn adding_or_removing_a_package_in_a_folder_the_workspace_does_not_declare_says_where_to_run_it() {
    let project = workspace_with_a_folder_inside_a_member();
    install_workspace_once(&project);
    let before = nested_workspace_files(&project);

    for args in [
        &[
            "install",
            "left-pad",
            "--no-skills",
            "--no-security-summary",
        ][..],
        &["uninstall", "left-pad"][..],
    ] {
        let output = lpm(&project)
            .current_dir(project.path().join(NESTED_FOLDER))
            .args(args)
            .output()
            .expect("run the command");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}: {stderr}");
        assert!(
            stderr.contains("doesn't declare it") && stderr.contains("--filter"),
            "{args:?}: {stderr}"
        );
        assert_eq!(nested_workspace_files(&project), before, "{args:?}");
    }
}

#[test]
fn a_migrated_workspace_lockfile_does_not_stop_a_folder_the_workspace_does_not_declare() {
    let project = workspace_with_a_folder_inside_a_member();
    // The workspace's lockfile was just written by `lpm migrate`.
    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("migrate");
    lockfile.add_package(lpm_lockfile::LockedPackage {
        name: "ms".to_string(),
        version: "2.1.3".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        integrity: Some(
            "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                .to_string(),
        ),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(&mut lockfile, &[("ms", "ms", "2.1.3")]);
    lockfile
        .write_all(&project.path().join("lpm.lock"))
        .unwrap();
    let migrated = std::fs::read(project.path().join("lpm.lock")).unwrap();

    install_once_in(&project, NESTED_FOLDER);
    assert!(project.path().join(NESTED_FOLDER).join("lpm.lock").exists());
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        migrated
    );
}

/// Writes `lpm.lock` in `dir` by `resolver`, holding `ms` when `with_ms`,
/// with an importer for `NESTED_FOLDER` when `records_folder`, as a lockfile
/// written before the workspace stopped declaring the folder.
fn write_lockfile_in(
    project: &TempProject,
    dir: &str,
    resolver: &str,
    with_ms: bool,
    records_folder: bool,
) {
    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver(resolver);
    let mut roots = Vec::new();
    if with_ms {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: "ms".to_string(),
            version: "2.1.3".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            integrity: Some(
                "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    .to_string(),
            ),
            ..Default::default()
        });
        roots.push(("ms", "ms", "2.1.3"));
    }
    support::finalize_exact_lockfile_fixture(&mut lockfile, &roots);
    let dependencies = roots
        .iter()
        .map(|(local_name, _, version)| ((*local_name).to_string(), (*version).to_string()))
        .collect();
    lockfile.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies,
            ..Default::default()
        },
    );
    if records_folder {
        let importer = if dir == "." {
            NESTED_FOLDER
        } else {
            NESTED_FOLDER
                .strip_prefix(&format!("{dir}/"))
                .expect("the folder is below dir")
        };
        lockfile.importers.insert(
            importer.to_string(),
            lpm_lockfile::ImporterSnapshot::default(),
        );
    }
    lockfile
        .write_all(&project.path().join(dir).join("lpm.lock"))
        .unwrap();
}

#[test]
fn a_folders_own_migrated_lockfile_is_checked_though_an_ancestor_lockfile_records_it() {
    let project = workspace_with_a_folder_inside_a_member();
    write_lockfile_in(&project, ".", "greedy-fusion", false, true);
    // The folder's own lockfile was written by `lpm migrate` and no longer
    // parses.
    project.write_file(
        "packages/lib/dist/lpm.lock",
        "[metadata]\nlockfile-version = 15\nresolved-with = \"migrate\"\n<<<<<<< HEAD\n",
    );

    let output = lpm(&project)
        .current_dir(project.path().join(NESTED_FOLDER))
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("lpm migrate --rollback"), "{stderr}");
}

#[test]
fn a_lockfile_between_a_folder_and_a_migrated_workspace_lockfile_is_the_one_it_shares() {
    let project = workspace_with_a_folder_inside_a_member();
    // The workspace's lockfile was written by `lpm migrate` and doesn't
    // record the folder; the member's leftover lockfile, an ordinary one,
    // does.
    write_lockfile_in(&project, ".", "migrate", true, false);
    write_lockfile_in(&project, "packages/lib", "greedy-fusion", false, true);
    let migrated = std::fs::read(project.path().join("lpm.lock")).unwrap();

    let output = lpm(&project)
        .current_dir(project.path().join(NESTED_FOLDER))
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("was written by `lpm migrate`"), "{stderr}");
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        migrated
    );
}

#[test]
fn a_migrated_ancestor_lockfile_that_records_a_folder_refuses_its_install() {
    let project = workspace_with_a_folder_inside_a_member();
    write_lockfile_in(&project, ".", "migrate", true, true);
    let locked = std::fs::read(project.path().join("lpm.lock")).unwrap();

    let output = lpm(&project)
        .current_dir(project.path().join(NESTED_FOLDER))
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("was written by `lpm migrate`, and every workspace member")
            && stderr.contains("then run it here again"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        locked
    );
}

/// Runs `CI=true lpm install left-pad` with `args` in `dir` and checks that
/// it is refused as frozen and leaves `files` as they were.
fn assert_ci_package_specs_refused(
    project: &TempProject,
    dir: &str,
    args: &[&str],
    files: &[&str],
) {
    let read = || {
        files
            .iter()
            .map(|path| std::fs::read(project.path().join(path)).ok())
            .collect::<Vec<_>>()
    };
    let before = read();
    let output = lpm(project)
        .current_dir(project.path().join(dir))
        .env("CI", "true")
        .args(["install", "left-pad"])
        .args(args)
        .args(["--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{args:?}: {stderr}");
    assert!(
        stderr.contains("frozen installs do not accept package specs"),
        "{args:?}: {stderr}"
    );
    assert!(
        !stderr.contains("Created a new one"),
        "{args:?} spoke of a manifest it removed: {stderr}"
    );
    assert_eq!(read(), before, "{args:?} changed {files:?}");
}

#[test]
fn a_ci_install_of_a_package_into_a_member_with_a_workspace_of_its_own_follows_the_outer_lockfile()
{
    let project = TempProject::empty(
        r#"{ "name": "outer", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "app", "version": "1.0.0", "private": true, "workspaces": ["modules/*"] }"#,
    );
    install_workspace_once(&project);
    assert!(project.path().join("lpm.lock").exists());
    assert!(!project.path().join("packages/app/lpm.lock").exists());

    assert_ci_package_specs_refused(
        &project,
        ".",
        &["--filter", "app"],
        &["package.json", "lpm.lock", "packages/app/package.json"],
    );
}

#[test]
fn a_ci_install_of_a_package_in_a_member_of_a_broken_workspace_stops_before_its_script_policy() {
    let project = workspace_with_hooked_lib();
    write_app(&project, &[]);
    install_workspace_once(&project);
    // The workspace now fails discovery: a member manifest is malformed JSON.
    project.write_file("packages/lib-copy/package.json", "{not valid json");
    let files = ["lpm.lock", "packages/app/package.json"];
    let before: Vec<_> = files
        .iter()
        .map(|path| std::fs::read(project.path().join(path)).ok())
        .collect();
    assert!(before[0].is_some(), "the workspace is locked");

    // The workspace's lockfile refuses the specs, before the script policy.
    assert_ci_package_specs_refused(&project, "packages/app", &["--yolo"], &files);

    // Without that lockfile, the discovery error stops the command first.
    std::fs::remove_file(project.path().join("lpm.lock")).unwrap();
    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .env("CI", "true")
        .args(["install", "left-pad", "--yolo"])
        .args(["--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("workspace discovery failed") && stderr.contains("lib-copy"),
        "{stderr}"
    );
    let after: Vec<_> = files
        .iter()
        .map(|path| std::fs::read(project.path().join(path)).ok())
        .collect();
    assert_eq!(after[1..], before[1..]);

    // A project the broken workspace doesn't declare decides on its own lockfile.
    project.write_file(
        "examples/app/package.json",
        r#"{ "name": "example-app", "version": "1.0.0" }"#,
    );
    project.write_file("examples/app/lpm.lock", "not a lockfile");
    assert_ci_package_specs_refused(
        &project,
        "examples/app",
        &[],
        &["examples/app/package.json", "examples/app/lpm.lock"],
    );
}

#[test]
fn a_ci_install_of_a_package_below_a_broken_inner_workspace_stops_before_its_script_policy() {
    // An unlocked outer workspace whose member `app` declares a workspace of
    // its own, with a malformed member manifest. `app/dist` has a lockfile.
    let project = TempProject::empty(
        r#"{ "name": "outer", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "app", "version": "1.0.0", "private": true, "workspaces": ["modules/*"] }"#,
    );
    project.write_file("packages/app/modules/dup/package.json", "{not valid json");
    project.write_file(
        "packages/app/dist/package.json",
        r#"{ "name": "app-dist", "version": "1.0.0" }"#,
    );
    project.write_file("packages/app/dist/lpm.lock", "not a lockfile");
    let files = [
        "package.json",
        "packages/app/package.json",
        "packages/app/dist/package.json",
        "packages/app/dist/lpm.lock",
    ];
    let read = || {
        files
            .iter()
            .map(|path| std::fs::read(project.path().join(path)).ok())
            .collect::<Vec<_>>()
    };
    let before = read();

    let output = lpm(&project)
        .current_dir(project.path().join("packages/app/dist"))
        .env("CI", "true")
        .args(["install", "left-pad", "--yolo"])
        .args(["--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("workspace discovery failed") && stderr.contains("dup"),
        "{stderr}"
    );
    assert_eq!(read(), before);
}

#[test]
fn a_ci_install_of_a_package_at_a_pnpm_workspace_root_without_a_manifest_leaves_none() {
    let project = TempProject::empty("{}");
    std::fs::remove_file(project.path().join("package.json")).unwrap();
    project.write_file("pnpm-workspace.yaml", "packages:\n  - packages/*\n");
    project.write_file(
        "packages/app/package.json",
        r#"{ "name": "app", "version": "1.0.0" }"#,
    );
    project.write_file("packages/app/lpm.lock", "not a lockfile");
    assert_ci_package_specs_refused(
        &project,
        ".",
        &["-w"],
        &[
            "package.json",
            "packages/app/package.json",
            "packages/app/lpm.lock",
        ],
    );
    assert!(!project.path().join("package.json").exists());
}

#[test]
fn a_ci_install_of_a_package_is_refused_before_its_script_policy_is_authorized() {
    let project = TempProject::empty(r#"{ "name": "locked", "version": "1.0.0" }"#);
    install_once_in(&project, ".");
    assert_ci_package_specs_refused(&project, ".", &["--yolo"], &["package.json", "lpm.lock"]);
}

#[test]
fn a_ci_install_of_a_package_is_refused_beside_a_lockfile_it_cannot_read() {
    let project = TempProject::empty(r#"{ "name": "broken-lock", "version": "1.0.0" }"#);
    project.write_file("lpm.lock", "not a lockfile");
    assert_ci_package_specs_refused(&project, ".", &[], &["package.json", "lpm.lock"]);
}

#[test]
fn a_ci_install_of_a_package_beside_a_lockfile_without_a_manifest_creates_none() {
    let project = TempProject::empty("{}");
    std::fs::remove_file(project.path().join("package.json")).unwrap();
    project.write_file("lpm.lock", "not a lockfile");
    assert_ci_package_specs_refused(&project, ".", &[], &["package.json", "lpm.lock"]);
    assert!(!project.path().join("package.json").exists());
}

/// Runs `lpm ci`, `lpm install --frozen-lockfile` and `CI=true lpm install`
/// in `dir` and asserts each succeeds.
fn assert_frozen_installs_succeed(project: &TempProject, dir: &str, context: &str) {
    let forms: [(&str, &[&str], bool); 3] = [
        ("lpm ci", &["ci"], false),
        (
            "lpm install --frozen-lockfile",
            &["install", "--frozen-lockfile"],
            false,
        ),
        ("CI=true lpm install", &["install"], true),
    ];
    for (label, args, in_ci) in forms {
        let mut command = lpm(project);
        command
            .current_dir(project.path().join(dir))
            .args(args)
            .args(["--no-skills", "--no-security-summary"]);
        if in_ci {
            command.env("CI", "true");
        }
        let output = command.output().expect("run the install");
        assert!(
            output.status.success(),
            "{context}: {label}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// Installs the project in `dir` once, mutably, so it has a lockfile of its own.
fn install_once_in(project: &TempProject, dir: &str) {
    let output = lpm(project)
        .current_dir(project.path().join(dir))
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run the install");
    assert!(
        output.status.success(),
        "install in {dir}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_project_the_workspace_does_not_declare_installs_frozen_though_the_workspace_is_broken() {
    let project = workspace_with_hooked_lib();
    project.write_file(
        "examples/app/package.json",
        r#"{ "name": "example-app", "version": "1.0.0" }"#,
    );
    install_once_in(&project, "examples/app");
    // The workspace now fails discovery, which examples/app isn't part of.
    project.write_file(
        "packages/lib-copy/package.json",
        r#"{ "name": "lib", "version": "1.0.0" }"#,
    );

    assert_frozen_installs_succeed(&project, "examples/app", "a project outside the globs");
}

#[test]
fn a_members_publish_directory_with_its_own_lockfile_installs_frozen_on_its_own() {
    let project = TempProject::empty(
        r#"{ "name": "publish-dir-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "lib", "version": "1.0.0", "publishConfig": { "directory": "dist" } }"#,
    );
    project.write_file(
        "packages/lib/dist/package.json",
        r#"{ "name": "lib", "version": "1.0.0" }"#,
    );
    install_once_in(&project, "packages/lib/dist");
    assert!(
        !project.path().join("lpm.lock").exists(),
        "the workspace has no lockfile; only the publish directory does"
    );

    assert_frozen_installs_succeed(&project, "packages/lib/dist", "a publish directory");
}

#[test]
fn a_publish_directory_installs_the_workspace_projects_its_own_manifest_links() {
    let project = TempProject::empty(
        r#"{ "name": "publish-links-ws", "version": "1.0.0", "private": true, "workspaces": ["packages/*"] }"#,
    );
    project.write_file(
        "packages/helper/package.json",
        r#"{ "name": "helper", "version": "1.0.0", "main": "index.js" }"#,
    );
    project.write_file("packages/helper/index.js", "module.exports = 'helper';\n");
    project.write_file(
        "packages/lib/package.json",
        r#"{ "name": "lib", "version": "1.0.0", "main": "index.js", "dependencies": { "helper": "workspace:*" } }"#,
    );
    project.write_file(
        "packages/lib/index.js",
        "module.exports = 'lib uses ' + require('helper');\n",
    );
    project.write_file(
        "packages/pub/package.json",
        r#"{ "name": "pub", "version": "1.0.0", "publishConfig": { "directory": "dist" } }"#,
    );
    project.write_file(
        "packages/pub/dist/package.json",
        r#"{ "name": "pub", "version": "1.0.0", "dependencies": { "lib": "workspace:*" } }"#,
    );

    install_once_in(&project, "packages/pub/dist");

    let output = std::process::Command::new("node")
        .current_dir(project.path().join("packages/pub/dist"))
        .args(["-e", "process.stdout.write(require('lib'))"])
        .output()
        .expect("run node");
    assert!(
        output.status.success(),
        "lib, which the publish directory links, can't load its own dependency: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "lib uses helper");
}

#[test]
fn a_publish_directory_installs_without_the_workspace_projects_its_owner_links() {
    let project = workspace_with_hooked_lib();
    project.write_file(
        "packages/pub/package.json",
        r#"{ "name": "pub", "version": "1.0.0", "dependencies": { "lib": "workspace:*" }, "publishConfig": { "directory": "dist" } }"#,
    );
    project.write_file(
        "packages/pub/dist/package.json",
        r#"{ "name": "pub", "version": "1.0.0" }"#,
    );

    install_once_in(&project, "packages/pub/dist");
    let installed_lib = HOOK_MARKERS
        .iter()
        .filter(|marker| project.path().join(marker).exists())
        .collect::<Vec<_>>();
    assert!(
        installed_lib.is_empty(),
        "the publish directory's install ran lib's hooks: {installed_lib:?}"
    );
    assert!(
        !project.path().join("lpm.lock").exists(),
        "the publish directory's install wrote the workspace's lockfile"
    );

    assert_frozen_installs_succeed(&project, "packages/pub/dist", "a publish directory");
    for marker in HOOK_MARKERS {
        assert!(
            !project.path().join(marker).exists(),
            "a frozen install of the publish directory ran {marker}"
        );
    }
    assert!(!project.path().join("lpm.lock").exists());
}

#[tokio::test]
async fn ci_uninstall_preserves_a_locked_project_unless_explicitly_mutable() {
    let registry = MockRegistry::start().await;
    mount_ms(&registry).await;
    let project =
        TempProject::empty(r#"{"name":"app","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#);
    install_once(&project, &registry).await;
    let before = nested_workspace_files(&project);
    let output = lpm_with_registry(&project, &registry.url())
        .env("CI", "true")
        .args(["uninstall", "ms", "--yes"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--no-frozen-lockfile"),
        "{output:?}"
    );
    assert_eq!(nested_workspace_files(&project), before);
    assert!(project.file_exists("node_modules/ms/package.json"));
    let output = lpm_with_registry(&project, &registry.url())
        .env("CI", "true")
        .args(["uninstall", "ms", "--no-frozen-lockfile"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!project.read_file("package.json").contains("\"ms\""));
}

#[test]
fn ci_uninstall_from_a_member_honors_the_workspace_lockfile() {
    let project = workspace_with_a_folder_inside_a_member();
    install_workspace_once(&project);
    let before = nested_workspace_files(&project);
    for args in [
        vec!["uninstall", "ms"],
        vec!["uninstall", "ms", "-w"],
        vec!["uninstall", "ms", "--filter", "lib"],
    ] {
        let output = lpm(&project)
            .env("CI", "true")
            .current_dir(project.path().join("packages/lib"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            !output.status.success()
                && String::from_utf8_lossy(&output.stderr).contains("--no-frozen-lockfile"),
            "{output:?}"
        );
        assert_eq!(nested_workspace_files(&project), before);
    }
}

#[test]
fn ci_uninstall_can_explicitly_update_the_selected_workspace_manifest() {
    for (args, file) in [
        (vec![], "packages/lib/package.json"),
        (vec!["-w"], "package.json"),
        (vec!["--filter", "lib"], "packages/lib/package.json"),
    ] {
        let project = workspace_with_a_folder_inside_a_member();
        install_workspace_once(&project);
        let mut package: serde_json::Value =
            serde_json::from_str(&project.read_file(file)).unwrap();
        package["dependencies"] = serde_json::json!({"ms":"2.1.3"});
        project.write_file(file, &package.to_string());
        let output = lpm(&project)
            .env("CI", "true")
            .current_dir(project.path().join("packages/lib"))
            .args(["uninstall", "ms", "--no-frozen-lockfile"])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let updated: serde_json::Value = serde_json::from_str(&project.read_file(file)).unwrap();
        assert!(updated["dependencies"].get("ms").is_none(), "{updated}");
    }
}

#[test]
fn broken_siblings_do_not_mask_an_undeclared_folder_when_changing_packages() {
    for (command, sibling) in [("install", "{"), ("uninstall", r#"{"name":"lib"}"#)] {
        let project = workspace_with_a_folder_inside_a_member();
        project.write_file("packages/sibling/package.json", sibling);
        let before = nested_workspace_files(&project);
        let output = lpm(&project)
            .env_remove("CI")
            .current_dir(project.path().join(NESTED_FOLDER))
            .args([command, "ms"])
            .output()
            .unwrap();
        assert!(
            !output.status.success()
                && String::from_utf8_lossy(&output.stderr).contains("doesn't declare it"),
            "{output:?}"
        );
        assert_eq!(nested_workspace_files(&project), before);
    }
}

#[test]
fn ci_uninstall_checks_member_lockfiles_and_leaves_global_removal_separate() {
    let project = workspace_with_a_folder_inside_a_member();
    project.write_file("packages/lib/lpm.lock", "unreadable lockfile contents");
    let blocked = lpm(&project)
        .env("CI", "true")
        .args(["un", "-w", "ms", "--json"])
        .output()
        .unwrap();
    assert!(!blocked.status.success(), "{blocked:?}");
    let json: serde_json::Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert!(json.to_string().contains("--no-frozen-lockfile"), "{json}");
    let conflict = lpm(&project)
        .env("CI", "true")
        .args(["uninstall", "-g", "ms", "--no-frozen-lockfile"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2), "{conflict:?}");
    let unlocked =
        TempProject::empty(r#"{"name":"app","version":"1.0.0","dependencies":{"ms":"2.1.3"}}"#);
    let output = lpm(&unlocked)
        .env("CI", "true")
        .args(["uninstall", "ms"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!unlocked.read_file("package.json").contains("\"ms\""));
}

#[tokio::test]
async fn ci_reports_registry_route_mismatch_instead_of_manifest_error() {
    use support::mock_registry::{MockRegistry, make_tarball};

    let registry_a = MockRegistry::start().await;
    let registry_b = MockRegistry::start().await;
    let tarball = make_tarball("mirror-lib", "1.0.0");
    registry_a
        .with_package("mirror-lib", "1.0.0", &tarball)
        .await;
    registry_b
        .with_package("mirror-lib", "1.0.0", &tarball)
        .await;

    let project = TempProject::empty(
        r#"{"name":"frozen-mirror","version":"1.0.0","dependencies":{"mirror-lib":"^1.0.0"}}"#,
    );
    project.write_file(".npmrc", &format!("registry={}/\n", registry_a.url()));

    let install_out = lpm(&project)
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .expect("initial install against registry A");
    assert!(
        install_out.status.success(),
        "initial install failed:\n{}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    // Switch .npmrc to registry B without updating lpm.lock, then run `lpm ci`.
    project.write_file(".npmrc", &format!("registry={}/\n", registry_b.url()));
    let ci_out = lpm(&project)
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run lpm ci against switched registry");
    assert!(
        !ci_out.status.success(),
        "lpm ci must fail on switched registry"
    );
    let stderr = String::from_utf8_lossy(&ci_out.stderr);
    assert!(
        stderr.contains(&registry_a.url()) && stderr.contains(&registry_b.url()),
        "expected locked and active registry URLs in frozen mismatch error:\n{stderr}"
    );
    assert!(
        !stderr.contains("cannot satisfy the current manifest"),
        "registry switch error must not blame package.json:\n{stderr}"
    );
}
