//! Workflow tests for local and mocked network-backed `lpm doctor --fix` actions.

#[allow(unused_imports)]
use crate::support;

#[cfg(unix)]
use std::sync::Arc;
use std::{io::Write, path::PathBuf};

#[cfg(unix)]
use lpm_store::v2::{
    GraphKey, GraphKeyInputs, LinkEntryRequest, LinkMetaPlatform, LinkerModeTag, PlatformTuple,
    Store,
};
use sha2::{Digest, Sha256};
use support::{TempProject, lpm};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zip::write::SimpleFileOptions;

/// Run `lpm doctor` with a deliberately-broken registry URL so the
/// network-dependent checks fail fast without hanging on a real TCP
/// connection. Port 1 reliably refuses connections cross-platform.
fn lpm_doctor_offline(project: &TempProject) -> assert_cmd::Command {
    let mut cmd = lpm(project);
    cmd.args(["--registry", "http://127.0.0.1:1", "--insecure"]);
    cmd
}

/// Seed a "healthy hoisted" install marker so the
/// `node_modules_missing` check doesn't fire (which would trigger an
/// auto-fix attempt to run `lpm install`, requiring a real registry).
fn seed_healthy_hoisted_install(project: &TempProject) {
    std::fs::create_dir_all(project.path().join("node_modules"))
        .expect("failed to create node_modules");
    std::fs::create_dir_all(project.path().join(".lpm/hoisted"))
        .expect("failed to create .lpm/hoisted");
    std::fs::write(
        project.path().join(".lpm/hoisted/metadata.json"),
        r#"{"version":1,"members":{},"packages":{}}"#,
    )
    .expect("failed to seed hoisted metadata");
}

/// Seed a minimal `lpm.lock` so the `lockfile_missing` check doesn't
/// fire (the auto-fix branch for that one would invoke `lpm install`).
fn seed_minimal_lockfile(project: &TempProject) {
    project.write_file("lpm.lock", "[metadata]\nlockfile-version = 1\n");
}

fn seed_leftover_binary_lockfile(project: &TempProject) {
    project.write_file("lpm.lockb", "LPMB written by an earlier LPM CLI");
}

fn current_bun_asset_name() -> String {
    format!(
        "bun-{}.zip",
        lpm_runtime::platform::Platform::current()
            .expect("resolve current Bun runtime platform")
            .bun_suffix()
    )
}

fn make_bun_runtime_zip() -> Vec<u8> {
    let asset_name = current_bun_asset_name();
    let root_dir = asset_name.trim_end_matches(".zip");
    let binary_name = if cfg!(windows) { "bun.exe" } else { "bun" };
    let binary = if cfg!(windows) {
        b"mock-bun.exe\n".as_slice()
    } else {
        b"#!/bin/sh\necho mock-bun\n".as_slice()
    };

    let cursor = std::io::Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(cursor);
    let options = SimpleFileOptions::default();
    writer
        .add_directory(format!("{root_dir}/"), options)
        .expect("add Bun zip root directory");
    writer
        .start_file(format!("{root_dir}/{binary_name}"), options)
        .expect("start Bun binary in zip");
    writer.write_all(binary).expect("write Bun binary in zip");
    writer.finish().expect("finish Bun zip").into_inner()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn write_bun_index_cache(project: &TempProject, releases: &serde_json::Value) {
    let runtimes_dir = project.home().join(".lpm/runtimes");
    std::fs::create_dir_all(&runtimes_dir).expect("create runtime cache directory");
    std::fs::write(
        runtimes_dir.join("bun-index-cache.json"),
        serde_json::to_vec(releases).expect("serialize Bun release cache"),
    )
    .expect("write Bun release cache");
}

fn managed_bun_dir(project: &TempProject, version: &str) -> PathBuf {
    project.home().join(".lpm/runtimes/bun").join(version)
}

fn seed_verified_plugin_with_binary(
    project: &TempProject,
    name: &str,
    version: &str,
    binary: &[u8],
) {
    let definition = lpm_plugin::registry::get_plugin(name).expect("known plugin fixture");
    let platform = lpm_runtime::platform::Platform::current()
        .expect("resolve current plugin platform")
        .to_string();
    let platform_dir = project
        .home()
        .join(".lpm/plugins")
        .join(name)
        .join(version)
        .join(&platform);
    let binary_path = platform_dir.join(definition.binary_name);
    std::fs::create_dir_all(binary_path.parent().expect("plugin platform directory"))
        .expect("create plugin platform directory");
    std::fs::write(&binary_path, binary).expect("write plugin fixture binary");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&binary_path, std::fs::Permissions::from_mode(0o755))
            .expect("make plugin fixture executable");
    }
    let digest = sha256_hex(binary);
    let sidecar = lpm_plugin::sidecar::Sidecar::new(
        name,
        version,
        &platform,
        "fixture-asset",
        "https://fixture.invalid/plugin",
        digest.clone(),
        digest,
        lpm_plugin::sidecar::VerificationSource::Bundled,
    )
    .with_current_binary_snapshot(&binary_path);
    let sidecar_path = platform_dir.join(lpm_plugin::sidecar::SIDECAR_FILE_NAME);
    lpm_plugin::sidecar::write_atomic(&sidecar_path, &sidecar)
        .expect("write verified plugin sidecar");
}

fn seed_verified_plugin(project: &TempProject, name: &str, version: &str) {
    seed_verified_plugin_with_binary(project, name, version, b"doctor plugin update fixture");
}

fn plugin_version_cache(project: &TempProject) -> PathBuf {
    project.home().join(".lpm/plugins/.version-cache.json")
}

#[cfg(unix)]
fn seed_orphaned_store_link(project: &TempProject) -> std::path::PathBuf {
    let root = lpm_common::LpmRoot::from_dir(project.home().join(".lpm"));
    lpm_common::known_projects::register(&root.known_projects(), project.path())
        .expect("failed to register doctor fixture project");
    let store = Store::from_lpm_root(&root);
    let graph_key = GraphKey::derive(&GraphKeyInputs::new(
        "doctor-orphan",
        "1.0.0",
        PlatformTuple::current(),
        LinkerModeTag::Isolated,
    ));
    let link_dir = store.paths().link_dir(&graph_key);
    let tarball = support::mock_registry::make_tarball("doctor-orphan", "1.0.0");
    let source_sri = lpm_store::compute_sri_hash(&tarball);
    store
        .extract_object(&source_sri, &tarball)
        .expect("create doctor fixture object");
    store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::new(graph_key),
            object_dir: store.paths().object_dir(&source_sri).unwrap(),
            source_sri,
            deps: Vec::new(),
            platform: Arc::new(LinkMetaPlatform {
                os: std::env::consts::OS.into(),
                cpu: std::env::consts::ARCH.into(),
                libc: None,
            }),
        })
        .expect("create doctor fixture link");
    // A package linked lately stays, although no project is known to use it.
    let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(31 * 86_400);
    let mut record = lpm_store::v2::LinkMeta::read_from(&link_dir).expect("read link record");
    record.last_referenced_at = long_ago.into();
    let record = record.write_to(&link_dir).expect("age link record");
    std::fs::File::options()
        .write(true)
        .open(record)
        .and_then(|record| record.set_modified(long_ago))
        .expect("age the doctor fixture link");
    link_dir
}

// ─── .gitattributes stays the project's ───────────────────────────────

#[test]
fn doctor_all_fix_does_not_add_a_gitattributes() {
    let project = TempProject::empty(r#"{"name":"doctor-gitattr","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);

    let output = lpm_doctor_offline(&project)
        .args(["doctor", "--all", "--fix", "--yes", "--json"])
        .output()
        .expect("failed to run lpm doctor --all --fix");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !project.file_exists(".gitattributes"),
        "doctor --all --fix must not write .gitattributes\noutput:\n{stdout}"
    );
    assert!(!stdout.contains("gitattributes"), "{stdout}");
}

// ─── lockfile_binary_obsolete fix ─────────────────────────────────────

#[test]
fn doctor_fix_without_yes_in_noninteractive_session_refuses_before_mutation() {
    let project = TempProject::empty(r#"{"name":"doctor-confirm","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    seed_leftover_binary_lockfile(&project);

    let output = lpm_doctor_offline(&project)
        .arg("doctor")
        .arg("--fix")
        .output()
        .expect("failed to run lpm doctor --fix");

    assert!(
        !output.status.success(),
        "non-interactive doctor --fix must require explicit confirmation"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--yes"),
        "the refusal must explain how to confirm automatic fixes"
    );
    assert!(
        project.file_exists("lpm.lockb"),
        "doctor must not apply a fix before confirmation"
    );
}

#[test]
fn doctor_fix_json_without_yes_emits_one_error_and_does_not_mutate() {
    let project = TempProject::empty(r#"{"name":"doctor-confirm-json","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    seed_leftover_binary_lockfile(&project);

    let output = lpm_doctor_offline(&project)
        .args(["--json", "doctor", "--fix"])
        .output()
        .expect("failed to run lpm doctor --fix --json");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("doctor must emit one JSON error: {error}\n{stdout}"));

    assert!(!output.status.success(), "the JSON refusal must fail");
    assert_eq!(envelope["success"], false, "{envelope:#}");
    assert_eq!(
        envelope["error_code"], "confirmation_required",
        "{envelope:#}"
    );
    assert!(
        envelope["error"]["help"]
            .as_str()
            .is_some_and(|help| help.contains("--fix --yes")),
        "the JSON error must explain how to confirm automatic fixes: {envelope:#}"
    );
    insta::assert_json_snapshot!("doctor_fix_requires_yes", envelope);
    assert!(
        project.file_exists("lpm.lockb"),
        "JSON mode must not apply a fix before confirmation"
    );
}

#[test]
fn doctor_fix_removes_a_leftover_binary_lockfile() {
    let project = TempProject::empty(r#"{"name":"doctor-lockb","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    seed_leftover_binary_lockfile(&project);
    let lockfile = std::fs::read(project.path().join("lpm.lock")).unwrap();

    let output = lpm_doctor_offline(&project)
        .arg("doctor")
        .arg("--fix")
        .arg("--yes")
        .output()
        .expect("failed to run lpm doctor --fix");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        !project.file_exists("lpm.lockb"),
        "doctor --fix must remove the leftover lpm.lockb\noutput:\n{combined}"
    );
    assert_eq!(
        std::fs::read(project.path().join("lpm.lock")).unwrap(),
        lockfile,
        "removing lpm.lockb must leave lpm.lock unchanged"
    );
}

#[test]
fn doctor_fix_binary_lockfile_removal_failure_uses_slim_error() {
    let project = TempProject::empty(r#"{"name":"doctor-lockb-dir","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    std::fs::create_dir(project.path().join("lpm.lockb"))
        .expect("failed to create lpm.lockb directory fixture");

    let output = lpm_doctor_offline(&project)
        .arg("doctor")
        .arg("--fix")
        .arg("--yes")
        .output()
        .expect("failed to run lpm doctor --fix");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✗ remove lpm.lockb failed:"),
        "doctor auto-fix failure must use a slim failure line, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("  error ") && !stderr.contains("warning:"),
        "doctor auto-fix failure must not use the legacy raw error label, got:\n{stderr}"
    );
}

// ─── doctor (no --fix) is read-only ──────────────────────────────────

#[test]
fn doctor_without_fix_does_not_create_gitattributes_or_lockb() {
    let project = TempProject::empty(r#"{"name":"doctor-readonly","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);

    // No --fix: doctor must be read-only. Both files must remain
    // absent regardless of which checks doctor reports.
    let _ = lpm_doctor_offline(&project)
        .arg("doctor")
        .output()
        .expect("failed to run lpm doctor");

    assert!(
        !project.file_exists(".gitattributes"),
        "doctor without --fix must not create .gitattributes"
    );
    assert!(
        !project.file_exists("lpm.lockb"),
        "doctor without --fix must not create lpm.lockb"
    );
}

// ─── --fix JSON envelope surfaces fixes_applied ──────────────────────

#[test]
fn doctor_fix_json_envelope_carries_fix_outcome_arrays() {
    let project = TempProject::empty(r#"{"name":"doctor-json","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    seed_leftover_binary_lockfile(&project);

    let output = lpm_doctor_offline(&project)
        .arg("--json")
        .arg("doctor")
        .arg("--fix")
        .arg("--yes")
        .output()
        .expect("failed to run lpm doctor --fix --json");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("doctor --json must be valid JSON: {e}\n---\n{stdout}"));

    // Stable schema: fixes_applied must be present (possibly empty)
    let fixes = envelope["fixes_applied"]
        .as_array()
        .expect("fixes_applied must be an array even when no fixes ran");
    let failures = envelope["fixes_failed"]
        .as_array()
        .expect("fixes_failed must be an array even when no fixes fail");

    // Sanity: the seeded leftover lpm.lockb gets removed.
    assert!(
        !fixes.is_empty(),
        "doctor --fix --json on the seeded project must report at least one fix, got: {envelope}",
    );
    assert!(
        failures.is_empty(),
        "all fixture fixes must succeed: {envelope}"
    );
    assert!(
        envelope["checks"].as_array().is_some_and(|checks| checks
            .iter()
            .all(|check| check["code"] != "lockfile_binary_obsolete")),
        "the final report must not retain the repaired lockfile finding: {envelope:#}"
    );
}

/// A corrupt `lpm.lock` hides the leftover `lpm.lockb`, so doctor never
/// schedules its removal: what reaches the user is the corrupt diagnosis.
/// How a failed lookup during that removal is coded is pinned by the
/// `fix_obsolete_binary_lockfile` unit tests.
#[test]
fn doctor_fix_diagnoses_a_corrupt_lockfile_beside_lpm_lockb_and_attempts_no_removal() {
    let project = TempProject::empty(r#"{"name":"doctor-corrupt-lock","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    project.write_file("lpm.lock", "this is = not [ a lockfile\n");
    seed_leftover_binary_lockfile(&project);

    let output = lpm_doctor_offline(&project)
        .args(["--json", "doctor", "--fix", "--yes"])
        .output()
        .expect("failed to run lpm doctor --fix --json");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("doctor must emit one JSON document: {error}\n{stdout}"));

    let checks = envelope["checks"].as_array().expect("doctor checks");
    assert!(
        checks
            .iter()
            .any(|check| check["code"] == "lockfile_corrupt" && check["severity"] == "fail"),
        "a corrupt lpm.lock must be reported as corrupt: {envelope:#}"
    );
    assert!(
        checks
            .iter()
            .all(|check| check["code"] != "lockfile_missing"),
        "a corrupt lpm.lock must not be reported as missing: {envelope:#}"
    );
    let removal = "remove lpm.lockb";
    assert!(
        envelope["fixes_applied"]
            .as_array()
            .expect("fixes_applied")
            .iter()
            .all(|fix| fix != removal)
            && envelope["fixes_failed"]
                .as_array()
                .expect("fixes_failed")
                .iter()
                .all(|failure| failure["action"] != removal),
        "no lpm.lockb removal may run beside a corrupt lpm.lock: {envelope:#}"
    );
    assert!(
        project.file_exists("lpm.lockb"),
        "lpm.lockb stays until lpm.lock can be read"
    );
}

#[test]
fn doctor_fix_json_reports_a_failed_action_and_exits_nonzero() {
    let project = TempProject::empty(r#"{"name":"doctor-lockb-failure","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    std::fs::create_dir(project.path().join("lpm.lockb"))
        .expect("failed to create lpm.lockb directory fixture");

    let output = lpm_doctor_offline(&project)
        .args(["--json", "doctor", "--fix", "--yes"])
        .output()
        .expect("failed to run lpm doctor --fix --json");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("doctor must emit one JSON document: {error}\n{stdout}"));

    assert!(
        !output.status.success(),
        "a failed fix must make doctor fail"
    );
    assert!(
        envelope["fixes_failed"].as_array().is_some_and(|failures| {
            failures.iter().any(|failure| {
                failure["action"] == "remove lpm.lockb"
                    && failure["error"].as_str().is_some_and(|error| {
                        error.contains("failed to remove obsolete binary lockfile")
                    })
            })
        }),
        "the failed action and error must be machine-readable: {envelope:#}"
    );
}

#[test]
#[cfg(unix)]
fn doctor_all_fix_prunes_store_entries_reported_as_orphaned() {
    let project = TempProject::empty(r#"{"name":"doctor-prune","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    let orphan_link = seed_orphaned_store_link(&project);

    let output = lpm_doctor_offline(&project)
        .arg("--json")
        .arg("doctor")
        .arg("--all")
        .arg("--fix")
        .arg("--yes")
        .output()
        .expect("failed to run lpm doctor --all --fix --json");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("doctor must emit JSON: {error}\nstdout={stdout}"));
    assert!(
        envelope["checks"].as_array().is_some_and(|checks| {
            checks
                .iter()
                .any(|check| check["code"] == "v2_store_orphans")
        }),
        "fixture must emit the store-orphan warning: {envelope:#}"
    );
    assert!(
        !orphan_link.exists(),
        "doctor --all --fix must apply the advertised store prune action"
    );
}

#[tokio::test]
async fn doctor_fix_installs_the_pinned_bun_runtime_from_verified_release_metadata() {
    let server = MockServer::start().await;
    let version = "1.3.14";
    let asset_name = current_bun_asset_name();
    let zip_bytes = make_bun_runtime_zip();
    Mock::given(method("GET"))
        .and(path(format!("/bun-dist/{asset_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(zip_bytes.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"doctor-bun","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    project.write_file(
        "lpm.json",
        &format!(r#"{{"runtime":{{"bun":"{version}"}}}}"#),
    );
    write_bun_index_cache(
        &project,
        &serde_json::json!([{
            "tag_name": format!("bun-v{version}"),
            "name": format!("Bun {version}"),
            "draft": false,
            "prerelease": false,
            "assets": [{
                "name": asset_name,
                "browser_download_url": format!("{}/bun-dist/{asset_name}", server.uri()),
                "digest": format!("sha256:{}", sha256_hex(&zip_bytes)),
            }],
        }]),
    );

    let output = lpm_doctor_offline(&project)
        .args(["--json", "doctor", "--fix", "--yes"])
        .output()
        .expect("run doctor Bun auto-fix");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("doctor must emit JSON: {error}\nstdout={stdout}"));

    assert!(
        envelope["checks"].as_array().is_some_and(|checks| checks
            .iter()
            .any(|check| check["code"] == "bun_managed_match")),
        "the final report must reflect the installed Bun runtime: {envelope:#}"
    );
    assert!(
        envelope["fixes_applied"]
            .as_array()
            .is_some_and(|fixes| fixes.iter().any(|fix| fix == "installed bun 1.3.14")),
        "doctor must report the Bun install action: {envelope:#}"
    );
    assert!(
        managed_bun_dir(&project, version).exists(),
        "doctor --fix must install the pinned Bun runtime"
    );
}

#[tokio::test]
async fn doctor_all_compares_the_current_platform_plugin_with_upstream() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/oxc-project/oxc/releases"))
        .and(query_param("per_page", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            { "tag_name": "oxfmt_v0.83.1" }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"doctor-plugin","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    seed_verified_plugin(&project, "oxfmt", "0.83.0");
    let cache_path = plugin_version_cache(&project);
    std::fs::create_dir_all(cache_path.parent().expect("plugin cache directory"))
        .expect("create plugin cache directory");
    std::fs::write(&cache_path, r#"{"versions":{"oxfmt":"9.9.9"}}"#)
        .expect("seed an approved cache value that must not stand in for upstream");

    let output = lpm_doctor_offline(&project)
        .env("LPM_PLUGIN_GITHUB_API_BASE", server.uri())
        .args(["--json", "doctor", "--all"])
        .output()
        .expect("run doctor plugin update check");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("doctor must emit JSON: {error}\nstdout={stdout}"));

    assert!(
        envelope["checks"]
            .as_array()
            .is_some_and(|checks| checks.iter().any(|check| {
                check["code"] == "plugin_update_available"
                    && check["detail"]
                        .as_str()
                        .is_some_and(|detail| detail.contains("v0.83.0 → v0.83.1"))
            })),
        "doctor must report the actual upstream version, not the approved cache: {envelope:#}"
    );
}

#[test]
#[cfg(unix)]
fn doctor_all_fix_keeps_formatter_output_out_of_the_json_document() {
    let project = TempProject::empty(r#"{"name":"doctor-format","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    let marker = project.path().join("format-applied");
    let formatter = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--list-different\" ]; then\n  if [ -f \"{}\" ]; then exit 0; fi\n  echo 'fixture.js'\n  exit 1\nfi\necho 'formatter stdout must stay captured'\nprintf 'applied' > \"{}\"\n",
        marker.display(),
        marker.display()
    );
    seed_verified_plugin_with_binary(
        &project,
        "oxfmt",
        support::tool_fixtures::bundled_plugin_version("oxfmt"),
        formatter.as_bytes(),
    );

    let output = lpm_doctor_offline(&project)
        .env("LPM_PLUGIN_GITHUB_API_BASE", "http://127.0.0.1:1")
        .args(["--json", "doctor", "--all", "--fix", "--yes"])
        .output()
        .expect("run doctor format auto-fix");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("doctor must emit one JSON document: {error}\n{stdout}"));

    assert!(
        envelope["checks"]
            .as_array()
            .is_some_and(|checks| checks.iter().any(|check| check["code"] == "fmt_clean")),
        "the final report must reflect the formatter result: {envelope:#}"
    );
    assert!(
        envelope["fixes_applied"]
            .as_array()
            .is_some_and(|fixes| fixes.iter().any(|fix| fix == "lpm fmt")),
        "doctor must report the format action: {envelope:#}"
    );
    assert!(marker.exists(), "doctor --fix must run the formatter");
}

#[test]
fn workspace_member_doctor_uses_its_projection_and_repairs_root_lockfile_hygiene() {
    let project = TempProject::empty(
        r#"{
  "name": "doctor-workspace",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{"name":"doctor-app","version":"1.0.0","private":true,"dependencies":{"member-only":"^1.0.0"}}"#,
    );
    project.write_file(
        "packages/sibling/package.json",
        r#"{"name":"doctor-sibling","version":"1.0.0","private":true,"dependencies":{"sibling-only":"^1.0.0"}}"#,
    );
    let app_dir = project.path().join("packages/app");
    std::fs::create_dir_all(app_dir.join("node_modules")).unwrap();
    std::fs::create_dir_all(app_dir.join(".lpm/hoisted")).unwrap();
    std::fs::write(
        app_dir.join(".lpm/hoisted/metadata.json"),
        r#"{"version":1,"members":{},"packages":{}}"#,
    )
    .unwrap();

    let mut app_projection = lpm_lockfile::Lockfile::new();
    app_projection.add_package(lpm_lockfile::LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "member-only".into(),
        version: "1.0.0".into(),
        source: Some("registry+https://registry.npmjs.org".into()),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(
        &mut app_projection,
        &[("member-only", "member-only", "1.0.0")],
    );
    app_projection.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                "member-only".to_string(),
                "^1.0.0".to_string(),
            )]),
            ..Default::default()
        },
    );
    let mut sibling_projection = lpm_lockfile::Lockfile::new();
    sibling_projection.add_package(lpm_lockfile::LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "sibling-only".into(),
        version: "1.0.0".into(),
        source: Some("registry+https://registry.npmjs.org".into()),
        ..Default::default()
    });
    support::finalize_exact_lockfile_fixture(
        &mut sibling_projection,
        &[("sibling-only", "sibling-only", "1.0.0")],
    );
    sibling_projection.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                "sibling-only".to_string(),
                "^1.0.0".to_string(),
            )]),
            ..Default::default()
        },
    );
    let mut root_lockfile = lpm_lockfile::Lockfile::new();
    root_lockfile
        .absorb_importer("packages/app", app_projection)
        .unwrap();
    root_lockfile
        .absorb_importer("packages/sibling", sibling_projection)
        .unwrap();
    root_lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();
    project.write_file("lpm.lockb", "obsolete union binary cache");

    let output = lpm_doctor_offline(&project)
        .current_dir(&app_dir)
        .arg("--json")
        .arg("doctor")
        .arg("--all")
        .arg("--fix")
        .arg("--yes")
        .output()
        .expect("run doctor from workspace member");
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "workspace doctor must emit JSON: {error}\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            )
        });
    let codes = envelope["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|check| check["code"].as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert!(codes.contains("lockfile_present"), "{envelope:#}");
    assert!(!codes.contains("lockfile_missing"), "{envelope:#}");
    assert!(codes.contains("deps_sync_clean"), "{envelope:#}");
    assert!(!codes.contains("deps_sync_drift"), "{envelope:#}");

    assert!(
        !project.file_exists("lpm.lockb"),
        "doctor must remove an obsolete binary cache that cannot represent workspace projections"
    );
    assert!(!project.file_exists(".gitattributes"));
    assert!(!app_dir.join("lpm.lock").exists());
    assert!(!app_dir.join("lpm.lockb").exists());
    assert!(!app_dir.join(".gitattributes").exists());
}

#[test]
#[cfg(unix)]
fn doctor_checks_pinned_tool_versions_including_workspace_root_pins() {
    for workspace in [false, true] {
        let project = TempProject::empty(
            r#"{"name":"doctor-pins","version":"1.0.0","workspaces":["packages/*"]}"#,
        );
        project.write_file(
            "lpm.json",
            r#"{"tools":{"oxfmt":"0.80.0","oxlint":"1.0.0"}}"#,
        );
        project.write_file(
            "packages/app/package.json",
            r#"{"name":"app","version":"1.0.0"}"#,
        );
        for (tool, pinned, newer) in [("oxfmt", "0.80.0", "0.80.1"), ("oxlint", "1.0.0", "1.0.1")] {
            seed_verified_plugin_with_binary(&project, tool, pinned, b"#!/bin/sh\nexit 0\n");
            seed_verified_plugin_with_binary(
                &project,
                tool,
                newer,
                b"#!/bin/sh\necho 'newer version must not run' >&2\nexit 2\n",
            );
        }
        let cwd = if workspace {
            project.path().join("packages/app")
        } else {
            project.path().to_path_buf()
        };
        let output = lpm_doctor_offline(&project)
            .current_dir(cwd)
            .env("LPM_PLUGIN_GITHUB_API_BASE", "http://127.0.0.1:1")
            .args(["--json", "doctor", "--all"])
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let checks = report["checks"].as_array().unwrap();
        for code in ["fmt_clean", "lint_clean"] {
            assert!(
                checks.iter().any(|row| row["code"] == code),
                "workspace={workspace}: {report}"
            );
        }
    }
}

#[test]
#[cfg(unix)]
fn doctor_human_summary_reports_failed_repairs() {
    let project = TempProject::empty(r#"{"name":"doctor-fix-failure","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    seed_verified_plugin_with_binary(
        &project,
        "oxfmt",
        support::tool_fixtures::bundled_plugin_version("oxfmt"),
        b"#!/bin/sh\nif [ \"$1\" = \"--list-different\" ]; then echo 'fixture.js'; exit 1; fi\necho 'failed repair' >&2\nexit 9\n",
    );
    let output = lpm_doctor_offline(&project)
        .env("LPM_PLUGIN_GITHUB_API_BASE", "http://127.0.0.1:1")
        .args(["doctor", "--all", "--yes"])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "repair must fail: {text}");
    assert!(text.contains("fix(es) failed"), "{text}");
    assert!(!text.contains("no auto-fixable issues found"), "{text}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let final_summary = stdout
        .lines()
        .rev()
        .find(|line| line.contains("doctor found"))
        .expect("final diagnostic summary");
    assert!(final_summary.contains("1 failed repair"), "{stdout}");
}

#[tokio::test]
#[cfg(unix)]
async fn doctor_failed_plugin_repairs_identify_each_target() {
    let project = TempProject::empty(r#"{"name":"doctor-plugin-failures","version":"1.0.0"}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    let server = MockServer::start().await;
    let mut lock_paths = Vec::new();
    for (name, version) in [
        (
            "oxfmt",
            support::tool_fixtures::bundled_plugin_version("oxfmt"),
        ),
        (
            "oxlint",
            support::tool_fixtures::bundled_plugin_version("oxlint"),
        ),
    ] {
        seed_verified_plugin_with_binary(&project, name, version, b"#!/bin/sh\nexit 0\n");
        lock_paths.push(
            project
                .home()
                .join(format!(".lpm/.locks/plugins/operations/{name}.lock")),
        );
    }
    Mock::given(method("GET"))
        .and(path("/repos/oxc-project/oxc/releases"))
        .respond_with(move |_request: &wiremock::Request| {
            // Discovery completed before the update lookup. Fail each repair's lock acquisition.
            for lock_path in &lock_paths {
                if lock_path.is_file() {
                    std::fs::remove_file(lock_path).unwrap();
                }
                std::fs::create_dir_all(lock_path).unwrap();
            }
            ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"tag_name": "oxfmt_v99.0.0"},
                {"tag_name": "oxlint_v99.0.0"}
            ]))
        })
        .expect(1)
        .mount(&server)
        .await;
    let mut command = lpm_doctor_offline(&project);
    support::configure_fake_node(&mut command, &project, "22.0.0");
    let output = command
        .env("LPM_PLUGIN_GITHUB_API_BASE", server.uri())
        .args(["--json", "doctor", "--all", "--yes"])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!output.status.success());
    let actions: Vec<_> = report["fixes_failed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|failure| failure["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"lpm plugin update oxfmt"), "{report:#}");
    assert!(actions.contains(&"lpm plugin update oxlint"), "{report:#}");
    assert!(
        !actions.iter().any(|action| action.contains("<name>")),
        "{report:#}"
    );
}

#[test]
#[cfg(unix)]
fn doctor_does_not_substitute_an_installed_tool_for_an_unavailable_pin() {
    let project = TempProject::empty(r#"{"name":"doctor-pins","version":"1.0.0"}"#);
    project.write_file("lpm.json", r#"{"tools":{"oxfmt":"0.80.0"}}"#);
    seed_verified_plugin_with_binary(
        &project,
        "oxfmt",
        support::tool_fixtures::bundled_plugin_version("oxfmt"),
        b"#!/bin/sh\nexit 0\n",
    );
    let output = lpm_doctor_offline(&project)
        .env("LPM_PLUGIN_GITHUB_API_BASE", "http://127.0.0.1:1")
        .args(["doctor", "--all", "--json"])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = report["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|row| row["code"] == "plugin_pin_unavailable"),
        "{report}"
    );
    assert!(
        !checks.iter().any(|row| row["code"] == "fmt_clean"),
        "{report}"
    );
}

#[cfg(unix)]
fn doctor_report_after_manifest_repair(
    member_a: &str,
    member_b: &str,
    changed_path: &str,
    replacement: &str,
    formatter_exit: u8,
) -> serde_json::Value {
    let project = TempProject::empty(
        r#"{"name":"doctor-refresh","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file("packages/a/package.json", member_a);
    project.write_file("packages/b/package.json", member_b);
    project.write_file("lpm.json", r#"{"tools":{"oxfmt":"0.83.0"}}"#);
    seed_healthy_hoisted_install(&project);
    seed_minimal_lockfile(&project);
    let formatter = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--list-different\" ]; then\n  if [ -f format-applied ]; then exit 0; fi\n  echo 'fixture.js'\n  exit 1\nfi\nprintf '%s\\n' '{replacement}' > '{changed_path}'\nprintf 'applied' > format-applied\nexit {formatter_exit}\n"
    );
    seed_verified_plugin_with_binary(&project, "oxfmt", "0.83.0", formatter.as_bytes());
    let mut command = lpm_doctor_offline(&project);
    support::configure_fake_node(&mut command, &project, "22.0.0");
    let output = command
        .env("LPM_PLUGIN_GITHUB_API_BASE", "http://127.0.0.1:1")
        .args(["--json", "doctor", "--all", "--fix", "--yes"])
        .output()
        .unwrap();
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "invalid doctor report: {error}; stdout={}; stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    assert!(project.file_exists("format-applied"), "{report:#}");
    assert_eq!(project.read_file(changed_path).trim(), replacement);
    assert_eq!(
        report["fixes_applied"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| action == "lpm fmt"),
        formatter_exit == 0,
        "{report:#}"
    );
    if formatter_exit == 0 {
        assert_eq!(report["fixes_failed"], serde_json::json!([]));
    } else {
        assert!(!output.status.success());
        assert!(
            report["fixes_failed"]
                .as_array()
                .unwrap()
                .iter()
                .any(|failure| failure["action"] == "lpm fmt"),
            "{report:#}"
        );
    }
    assert!(
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["code"] == "fmt_clean")
    );
    report
}

#[test]
#[cfg(unix)]
fn doctor_repairs_refresh_workspace_member_dependencies_before_the_final_report() {
    let report = doctor_report_after_manifest_repair(
        r#"{"name":"a","version":"1.0.0","dependencies":{"b":"workspace:*"}}"#,
        r#"{"name":"b","version":"1.0.0","dependencies":{"a":"workspace:*"}}"#,
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0"}"#,
        0,
    );
    let checks = report["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|check| check["code"] == "workspace_acyclic"),
        "{report:#}"
    );
    assert!(
        !checks
            .iter()
            .any(|check| check["code"] == "workspace_cycle"),
        "{report:#}"
    );
}

#[test]
#[cfg(unix)]
fn doctor_repairs_refresh_the_root_manifest_before_the_final_report() {
    let report = doctor_report_after_manifest_repair(
        r#"{"name":"a","version":"1.0.0"}"#,
        r#"{"name":"b","version":"1.0.0"}"#,
        "package.json",
        r#"{"name":"doctor-refresh","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"added":"1.0.0"}}"#,
        0,
    );
    let checks = report["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|check| check["code"] == "deps_sync_drift"),
        "{report:#}"
    );
    assert!(
        !checks
            .iter()
            .any(|check| check["code"] == "deps_sync_clean"),
        "{report:#}"
    );
}

#[test]
#[cfg(unix)]
fn doctor_repairs_rediscover_a_workspace_after_an_initial_discovery_error() {
    let report = doctor_report_after_manifest_repair(
        r#"{"name":"duplicate","version":"1.0.0"}"#,
        r#"{"name":"duplicate","version":"1.0.0"}"#,
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0"}"#,
        0,
    );
    let checks = report["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|check| check["code"] == "workspace_acyclic"),
        "{report:#}"
    );
    assert!(
        !checks
            .iter()
            .any(|check| check["code"] == "workspace_discovery_failed"),
        "{report:#}"
    );
}

#[test]
#[cfg(unix)]
fn doctor_failed_repairs_refresh_manifests_and_retain_the_failed_action() {
    let report = doctor_report_after_manifest_repair(
        r#"{"name":"a","version":"1.0.0","dependencies":{"b":"workspace:*"}}"#,
        r#"{"name":"b","version":"1.0.0","dependencies":{"a":"workspace:*"}}"#,
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0"}"#,
        1,
    );
    let checks = report["checks"].as_array().unwrap();
    assert!(
        checks
            .iter()
            .any(|check| check["code"] == "workspace_acyclic"),
        "{report:#}"
    );
    assert!(
        !checks
            .iter()
            .any(|check| check["code"] == "workspace_cycle"),
        "{report:#}"
    );
}

#[tokio::test]
async fn doctor_fix_at_workspace_root_writes_workspace_lockfile_accepted_by_ci() {
    let mock = support::mock_registry::MockRegistry::start().await;
    let ms_tarball = support::mock_registry::make_tarball("ms", "2.1.3");
    mock.with_package("ms", "2.1.3", &ms_tarball).await;

    let project = TempProject::empty(
        r#"{
            "name": "ws-doctor-root",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "@ws/app",
            "version": "1.0.0",
            "dependencies": { "ms": "2.1.3" }
        }"#,
    );

    let fix = support::lpm_with_registry(&project, &mock.url())
        .args(["doctor", "--fix", "--yes"])
        .output()
        .expect("run lpm doctor --fix --yes at workspace root");
    let fix_combined = format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&fix.stdout),
        String::from_utf8_lossy(&fix.stderr)
    );
    assert!(
        project.file_exists("lpm.lock"),
        "doctor --fix --yes must generate workspace lpm.lock:\n{fix_combined}"
    );
    let lock_text = project.read_file("lpm.lock");
    assert!(
        lock_text.contains("packages/app"),
        "workspace lpm.lock written by doctor --fix must include member importer packages/app:\n{lock_text}"
    );

    let ci = support::lpm_with_registry(&project, &mock.url())
        .args(["ci", "--no-skills", "--no-security-summary"])
        .output()
        .expect("run lpm ci after workspace doctor --fix");
    assert!(
        ci.status.success(),
        "lpm ci must accept the workspace lockfile generated by doctor --fix:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr)
    );
}
