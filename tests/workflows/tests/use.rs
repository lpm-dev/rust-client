//! Workflow tests for `lpm use`.
//!
//! Local list/pin/remove paths are deterministic under an isolated HOME, and
//! install-path coverage uses mocked runtime indexes/assets so the workflow tier
//! never depends on live nodejs.org or GitHub traffic.
//!
//! `lpm_runtime::node::list_installed()` reads `<HOME>/.lpm/runtimes/node/`,
//! which is empty in a fresh isolated HOME.

#[allow(unused_imports)]
use crate::support;

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::io::Write;
use support::{TempProject, lpm};
use tar::Builder;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zip::write::SimpleFileOptions;

fn seed_installed_node(project: &TempProject, version: &str) {
    let version_dir = managed_node_dir(project, version);
    let bin_dir = if cfg!(windows) {
        version_dir
    } else {
        version_dir.join("bin")
    };
    std::fs::create_dir_all(&bin_dir).expect("failed to create runtime bin dir");
    let binary = bin_dir.join(if cfg!(windows) { "node.exe" } else { "node" });
    std::fs::write(&binary, "").expect("failed to seed node binary");
    make_executable(&binary);
}

fn seed_installed_bun(project: &TempProject, version: &str) {
    let bin_dir = project
        .home()
        .join(".lpm")
        .join("runtimes")
        .join("bun")
        .join(version)
        .join("bin");
    std::fs::create_dir_all(&bin_dir).expect("failed to create Bun runtime bin dir");
    let binary = if cfg!(windows) { "bun.exe" } else { "bun" };
    let binary = bin_dir.join(binary);
    std::fs::write(&binary, "").expect("failed to seed Bun binary");
    make_executable(&binary);
}

fn make_executable(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("failed to make runtime binary executable");
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(unix)]
fn seed_executable_bun(project: &TempProject, version: &str, output: &str) {
    use std::os::unix::fs::PermissionsExt;

    let bin_dir = project
        .home()
        .join(".lpm")
        .join("runtimes")
        .join("bun")
        .join(version)
        .join("bin");
    std::fs::create_dir_all(&bin_dir).expect("failed to create Bun runtime bin dir");
    let path = bin_dir.join("bun");
    std::fs::write(&path, format!("#!/bin/sh\necho {output}\n"))
        .expect("failed to seed executable Bun binary");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("failed to make Bun binary executable");
}

#[cfg(unix)]
fn seed_executable_bun_with_log(
    project: &TempProject,
    version: &str,
    output: &str,
    log_path: &std::path::Path,
) {
    use std::os::unix::fs::PermissionsExt;

    let bin_dir = project
        .home()
        .join(".lpm")
        .join("runtimes")
        .join("bun")
        .join(version)
        .join("bin");
    std::fs::create_dir_all(&bin_dir).expect("failed to create Bun runtime bin dir");
    let path = bin_dir.join("bun");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nprintf 'bun\\n' >> \"{}\"\nprintf '%s\\n' '{}'\n",
            log_path.display(),
            output,
        ),
    )
    .expect("failed to seed executable Bun binary with log");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("failed to make Bun binary executable");
}

fn managed_node_dir(project: &TempProject, version: &str) -> std::path::PathBuf {
    project
        .home()
        .join(".lpm")
        .join("runtimes")
        .join("node")
        .join(version)
}

fn managed_bun_dir(project: &TempProject, version: &str) -> std::path::PathBuf {
    project
        .home()
        .join(".lpm")
        .join("runtimes")
        .join("bun")
        .join(version)
}

fn current_node_dist_suffix() -> String {
    lpm_runtime::platform::Platform::current()
        .expect("resolve current node runtime platform")
        .node_suffix()
}

fn current_bun_asset_name() -> String {
    format!(
        "bun-{}.zip",
        lpm_runtime::platform::Platform::current()
            .expect("resolve current bun runtime platform")
            .bun_suffix()
    )
}

fn current_node_archive_name(version: &str) -> String {
    let ext = if cfg!(windows) { "zip" } else { "tar.gz" };
    format!("node-v{version}-{}.{}", current_node_dist_suffix(), ext)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn make_node_runtime_archive(version: &str) -> Vec<u8> {
    let root_dir = format!("node-v{version}-{}", current_node_dist_suffix());
    let node_contents = if cfg!(windows) {
        b"mock-node.exe\n".to_vec()
    } else {
        b"#!/bin/sh\necho mock-node\n".to_vec()
    };

    if cfg!(windows) {
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        let options = SimpleFileOptions::default();
        writer
            .add_directory(format!("{root_dir}/"), options)
            .expect("add node zip root dir");
        writer
            .start_file(format!("{root_dir}/node.exe"), options)
            .expect("start node.exe in node zip");
        writer
            .write_all(&node_contents)
            .expect("write node.exe in node zip");
        writer.finish().expect("finish node zip").into_inner()
    } else {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(encoder);

        let dir_path = format!("{root_dir}/");
        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_mode(0o755);
        dir_header.set_size(0);
        dir_header.set_cksum();
        builder
            .append_data(&mut dir_header, &dir_path, std::io::empty())
            .expect("append node root dir to tarball");

        let bin_dir_path = format!("{root_dir}/bin/");
        let mut bin_dir_header = tar::Header::new_gnu();
        bin_dir_header.set_entry_type(tar::EntryType::Directory);
        bin_dir_header.set_mode(0o755);
        bin_dir_header.set_size(0);
        bin_dir_header.set_cksum();
        builder
            .append_data(&mut bin_dir_header, &bin_dir_path, std::io::empty())
            .expect("append node bin dir to tarball");

        let mut node_header = tar::Header::new_gnu();
        node_header.set_mode(0o755);
        node_header.set_size(node_contents.len() as u64);
        node_header.set_cksum();
        builder
            .append_data(
                &mut node_header,
                format!("{root_dir}/bin/node"),
                std::io::Cursor::new(node_contents),
            )
            .expect("append node binary to tarball");

        let encoder = builder.into_inner().expect("finish node tar builder");
        encoder.finish().expect("finish node tarball")
    }
}

fn make_bun_runtime_zip() -> Vec<u8> {
    let asset_name = current_bun_asset_name();
    let root_dir = asset_name.trim_end_matches(".zip").to_string();
    let binary_name = if cfg!(windows) { "bun.exe" } else { "bun" };
    let bun_contents = if cfg!(windows) {
        b"mock-bun.exe\n".to_vec()
    } else {
        b"#!/bin/sh\necho mock-bun\n".to_vec()
    };

    let cursor = std::io::Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(cursor);
    let options = SimpleFileOptions::default();
    writer
        .add_directory(format!("{root_dir}/"), options)
        .expect("add bun zip root dir");
    writer
        .start_file(format!("{root_dir}/{binary_name}"), options)
        .expect("start bun binary in zip");
    writer
        .write_all(&bun_contents)
        .expect("write bun binary in zip");
    writer.finish().expect("finish bun zip").into_inner()
}

fn write_node_index_cache(project: &TempProject, releases_json: &str) {
    let runtimes_dir = project.home().join(".lpm").join("runtimes");
    std::fs::create_dir_all(&runtimes_dir).expect("create runtimes dir for node cache");
    std::fs::write(runtimes_dir.join("index-cache.json"), releases_json)
        .expect("write node index cache");
}

fn write_bun_index_cache(project: &TempProject, releases_json: &str) {
    let runtimes_dir = project.home().join(".lpm").join("runtimes");
    std::fs::create_dir_all(&runtimes_dir).expect("create runtimes dir for bun cache");
    std::fs::write(runtimes_dir.join("bun-index-cache.json"), releases_json)
        .expect("write bun index cache");
}

fn lpm_json_runtime(project: &TempProject, runtime: &str) -> serde_json::Value {
    let lpm_json: serde_json::Value = serde_json::from_str(&project.read_file("lpm.json"))
        .expect("lpm command must write valid lpm.json");
    lpm_json["runtime"][runtime].clone()
}

#[test]
fn use_list_on_empty_runtime_succeeds_with_empty_set() {
    let project = TempProject::empty(r#"{"name":"use-list","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["use", "--list"])
        .output()
        .expect("failed to run lpm use --list");

    assert!(
        output.status.success(),
        "lpm use --list on a fresh HOME must exit 0, got: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty(),
        "human use --list should not write to stdout, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("› No Node versions installed"),
        "empty human use --list should use the slim info line, got:\n{stderr}"
    );
    assert!(
        stderr.contains("Run lpm use node@22 to install one"),
        "empty human use --list should keep the install hint, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("●") && !stderr.contains("◆") && !stderr.contains("│"),
        "legacy cliclack glyphs must be gone from use --list stderr, got:\n{stderr}"
    );
}

#[test]
fn use_list_human_output_renders_plain_installed_versions() {
    let project = TempProject::empty(r#"{"name":"use-list","version":"1.0.0"}"#);
    seed_installed_node(&project, "22.12.0");
    seed_installed_node(&project, "20.18.0");

    let output = lpm(&project)
        .args(["use", "--list"])
        .output()
        .expect("failed to run lpm use --list with seeded versions");

    assert!(
        output.status.success(),
        "seeded use --list must exit 0, stderr:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("› Installed Node versions (2)"),
        "installed human use --list should use the slim summary line, got:\n{stderr}"
    );
    assert!(
        stderr.contains("22.12.0") && stderr.contains("20.18.0"),
        "installed human use --list should list the available versions, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("●") && !stderr.contains("◆") && !stderr.contains("│"),
        "installed human use --list must not use legacy bullets or gutters, got:\n{stderr}"
    );
}

#[test]
fn use_list_bun_human_output_renders_plain_installed_versions() {
    let project = TempProject::empty(r#"{"name":"use-list","version":"1.0.0"}"#);
    seed_installed_bun(&project, "1.3.14");
    seed_installed_bun(&project, "1.2.23");

    let output = lpm(&project)
        .args(["use", "--list", "bun"])
        .output()
        .expect("failed to run lpm use --list bun with seeded versions");

    assert!(
        output.status.success(),
        "seeded use --list bun must exit 0, stderr:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("› Installed Bun versions (2)"),
        "installed Bun use --list should use the slim summary line, got:\n{stderr}"
    );
    assert!(
        stderr.contains("1.3.14") && stderr.contains("1.2.23"),
        "installed Bun use --list should list available versions, got:\n{stderr}"
    );
}

#[test]
fn use_list_json_envelope_reports_empty_versions_on_fresh_home() {
    let project = TempProject::empty(r#"{"name":"use-list","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "use", "--list"])
        .output()
        .expect("failed to run lpm use --list --json");

    assert!(output.status.success(), "lpm use --list --json failed");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("use --list --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["runtime"], serde_json::json!("node"));

    let versions = envelope["versions"]
        .as_array()
        .expect("versions must be an array");
    assert!(
        versions.is_empty(),
        "fresh HOME must have zero installed node versions, got: {versions:?}",
    );
}

#[test]
fn use_list_bun_json_envelope_reports_versions() {
    let project = TempProject::empty(r#"{"name":"use-list","version":"1.0.0"}"#);
    seed_installed_bun(&project, "1.3.14");

    let output = lpm(&project)
        .args(["--json", "use", "--list", "bun"])
        .output()
        .expect("failed to run lpm use --list bun --json");

    assert!(output.status.success(), "lpm use --list bun --json failed");

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("use --list bun --json must be valid JSON: {e}\n---\n{stdout}"));

    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["runtime"], serde_json::json!("bun"));
    assert_eq!(envelope["versions"], serde_json::json!(["1.3.14"]));
}

#[test]
fn use_no_args_falls_through_to_list_path() {
    // `lpm use` with no positional and no flags routes to the list
    // action (see dispatch in main.rs::Commands::Use). Behavior-pin
    // for the implicit-list path so it can't silently shift later.
    let project = TempProject::empty(r#"{"name":"use-no-args","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["use"])
        .output()
        .expect("failed to run bare lpm use");

    assert!(
        output.status.success(),
        "bare `lpm use` must succeed (falls through to list)\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
}

// ─── install path: pre-network error branches ─────────────────────────

#[test]
fn use_install_unsupported_runtime_fails_before_network_call() {
    // The install path's runtime check fires BEFORE the
    // `lpm_runtime::node::fetch_index` network call. Locking that
    // ordering keeps the unsupported-runtime UX fast even when the
    // host has no internet, and lets workflow tests probe the
    // contract without flake.
    let project = TempProject::empty(r#"{"name":"use","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["use", "deno@1.0.0"])
        .output()
        .expect("failed to run lpm use deno@1.0.0");

    assert!(
        !output.status.success(),
        "unsupported runtime must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("deno") || stderr.contains("not yet supported"),
        "stderr must explain the unsupported runtime, got:\n{stderr}",
    );
    assert!(
        stderr.contains("node") && stderr.contains("bun"),
        "stderr must guide users toward the supported runtime, got:\n{stderr}",
    );
}

#[test]
fn use_install_without_runtime_prefix_fails_with_usage() {
    let project = TempProject::empty(r#"{"name":"use","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["use", "i"]) // alias for install, but no spec
        .output()
        .expect("failed to run lpm use i (no spec)");

    assert!(
        !output.status.success(),
        "lpm use i without a spec must exit non-zero"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.is_empty() || !String::from_utf8_lossy(&output.stdout).is_empty(),
        "must emit a diagnostic, got stdout: {} / stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        stderr,
    );
}

#[test]
fn use_exact_installed_node_succeeds_without_release_metadata() {
    let project = TempProject::empty(r#"{"name":"use-offline-node","version":"1.0.0"}"#);
    seed_installed_node(&project, "22.12.0");

    let output = lpm(&project)
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("https_proxy", "http://127.0.0.1:9")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .args(["use", "node@22.12.0"])
        .output()
        .expect("run exact installed Node selection offline");

    assert!(
        output.status.success(),
        "exact installed Node must not require release metadata\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(lpm_json_runtime(&project, "node"), "22.12.0");
}

#[test]
fn use_exact_installed_bun_succeeds_without_release_metadata() {
    let project = TempProject::empty(r#"{"name":"use-offline-bun","version":"1.0.0"}"#);
    seed_installed_bun(&project, "1.3.14");

    let output = lpm(&project)
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("https_proxy", "http://127.0.0.1:9")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .args(["use", "bun@1.3.14"])
        .output()
        .expect("run exact installed Bun selection offline");

    assert!(
        output.status.success(),
        "exact installed Bun must not require release metadata\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(lpm_json_runtime(&project, "bun"), "1.3.14");
}

#[cfg(unix)]
#[test]
fn use_list_excludes_non_executable_runtime_files() {
    let project = TempProject::empty(r#"{"name":"use-corrupt-runtime","version":"1.0.0"}"#);
    let binary = managed_node_dir(&project, "22.12.0").join("bin/node");
    std::fs::create_dir_all(binary.parent().unwrap()).expect("create corrupt runtime directory");
    std::fs::write(&binary, "not executable").expect("seed non-executable runtime file");

    let output = lpm(&project)
        .args(["--json", "use", "--list", "node"])
        .output()
        .expect("list runtimes with a non-executable binary");

    assert!(output.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("list output must be JSON");
    assert_eq!(envelope["versions"], serde_json::json!([]));
}

#[test]
fn use_list_excludes_directories_at_runtime_binary_paths() {
    let project = TempProject::empty(r#"{"name":"use-corrupt-runtime","version":"1.0.0"}"#);
    let binary_name = if cfg!(windows) { "node.exe" } else { "node" };
    let binary = managed_node_dir(&project, "22.12.0")
        .join("bin")
        .join(binary_name);
    std::fs::create_dir_all(&binary).expect("seed directory at runtime binary path");

    let output = lpm(&project)
        .args(["--json", "use", "--list", "node"])
        .output()
        .expect("list runtimes with a directory at the binary path");

    assert!(output.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("list output must be JSON");
    assert_eq!(envelope["versions"], serde_json::json!([]));
}

/// `lpm --json use --pin` without a spec is rejected by the parser, so it
/// exits 2 with a `usage` envelope on stdout like any other argument error.
#[test]
fn use_pin_without_spec_under_json_is_a_parser_usage_error() {
    let project = TempProject::empty(r#"{"name":"use-pin-no-spec","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "use", "--pin"])
        .output()
        .expect("failed to run lpm --json use --pin");

    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("--json use --pin must emit JSON: {e}\n---\n{stdout}"));
    assert_eq!(envelope["success"], serde_json::json!(false));
    assert_eq!(envelope["error_code"], "usage");
    assert_eq!(envelope["kind"], "missing_required_argument");
}

#[test]
fn use_action_word_without_spec_is_a_usage_error_with_status_2() {
    let project = TempProject::empty(r#"{"name":"use-action-no-spec","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "use", "remove"])
        .output()
        .expect("failed to run lpm --json use remove");

    assert_eq!(output.status.code(), Some(2));
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("usage error must be one JSON document");
    assert_eq!(envelope["error_code"], "usage");
    assert_eq!(envelope["kind"], "missing_required_argument");
    assert_eq!(
        envelope["error"],
        "missing version. Usage: lpm use remove node@20"
    );
}

#[test]
fn use_unsupported_runtime_is_an_invalid_value_usage_error() {
    let project = TempProject::empty(r#"{"name":"use-deno","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "use", "--list", "deno"])
        .output()
        .expect("failed to run lpm --json use --list deno");

    assert_eq!(output.status.code(), Some(2));
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("usage error must be one JSON document");
    assert_eq!(envelope["error_code"], "usage");
    assert_eq!(envelope["kind"], "invalid_value");
}

#[test]
fn use_remove_of_a_runtime_that_is_not_installed_is_not_found() {
    let project = TempProject::empty(r#"{"name":"use-remove-missing","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "use", "remove", "node@20"])
        .output()
        .expect("failed to run lpm --json use remove node@20");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("failure must be one JSON document");
    assert_eq!(envelope["error_code"], "not_found");
}

#[test]
fn use_pin_major_spec_writes_matching_installed_exact_version() {
    let project = TempProject::empty(r#"{"name":"use-pin","version":"1.0.0"}"#);
    seed_installed_node(&project, "22.12.0");

    let output = lpm(&project)
        .args(["use", "node@22", "--pin"])
        .output()
        .expect("failed to run lpm use node@22 --pin");

    assert!(
        output.status.success(),
        "lpm use node@22 --pin must succeed when a matching version is already installed\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty(),
        "human use --pin should not write to stdout, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Pinned node@22.12.0 in lpm.json"),
        "human use --pin should use the slim done line, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("●") && !stderr.contains("◆") && !stderr.contains("│"),
        "legacy cliclack glyphs must be gone from use --pin stderr, got:\n{stderr}"
    );

    let lpm_json: serde_json::Value = serde_json::from_str(&project.read_file("lpm.json"))
        .expect("lpm use --pin must write valid lpm.json");
    assert_eq!(lpm_json["runtime"]["node"], serde_json::json!("22.12.0"));
}

#[test]
fn use_pin_node_keeps_requested_spec_when_it_cannot_resolve_locally() {
    let project = TempProject::empty(r#"{"name":"use-pin-node-spec","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["use", "node@lts", "--pin"])
        .output()
        .expect("failed to run lpm use node@lts --pin");

    assert!(
        output.status.success(),
        "lpm use node@lts --pin must succeed even without a locally installed Node\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("node@lts is not currently installed"),
        "unmatched Node pin should warn instead of failing, got:\n{stderr}"
    );
    assert!(
        stderr.contains("Run `lpm use node@lts` to install it"),
        "unmatched Node pin should guide users to the install command, got:\n{stderr}"
    );

    assert_eq!(lpm_json_runtime(&project, "node"), serde_json::json!("lts"));
}

#[tokio::test]
async fn use_install_node_supported_specs_install_and_pin_from_mocked_dist() {
    let server = MockServer::start().await;
    let version = "22.12.0";
    let archive_name = current_node_archive_name(version);
    let archive_bytes = make_node_runtime_archive(version);
    let archive_sha = sha256_hex(&archive_bytes);

    Mock::given(method("GET"))
        .and(path("/node-dist/index.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {
                "version": "v23.1.0",
                "date": "2026-05-01",
                "lts": false,
                "dist_base_url": format!("{}/node-dist", server.uri()),
            },
            {
                "version": format!("v{version}"),
                "date": "2026-04-15",
                "lts": "Jod",
                "dist_base_url": format!("{}/node-dist", server.uri()),
            }
        ])))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("/node-dist/v{version}/{archive_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive_bytes.clone()))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("/node-dist/v{version}/SHASUMS256.txt")))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("{archive_sha}  {archive_name}\n")),
        )
        .mount(&server)
        .await;

    for (spec, expected_pinned) in [
        ("node@22", "22.12.0"),
        ("node@lts", "22.12.0"),
        ("node@22.12.0", "22.12.0"),
    ] {
        let project = TempProject::empty(r#"{"name":"use-install-node","version":"1.0.0"}"#);
        write_node_index_cache(
            &project,
            &serde_json::to_string(&serde_json::json!([
                {
                    "version": "v23.1.0",
                    "date": "2026-05-01",
                    "lts": false,
                    "dist_base_url": format!("{}/node-dist", server.uri()),
                },
                {
                    "version": format!("v{version}"),
                    "date": "2026-04-15",
                    "lts": "Jod",
                    "dist_base_url": format!("{}/node-dist", server.uri()),
                }
            ]))
            .expect("serialize node cache releases"),
        );

        let output = lpm(&project)
            .env(
                "LPM_NODE_DIST_BASE_URL",
                format!("{}/node-dist", server.uri()),
            )
            .args(["use", spec])
            .output()
            .unwrap_or_else(|e| panic!("failed to run lpm use {spec}: {e}"));

        assert!(
            output.status.success(),
            "lpm use {spec} must succeed from the mocked dist\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Resolving node@")
                && stderr.contains("→ 22.12.0")
                && stderr.contains("(lts/jod)"),
            "lpm use {spec} should report the resolved Node version, got:\n{stderr}"
        );
        assert!(
            stderr.contains("Pinned node@22.12.0 in lpm.json"),
            "lpm use {spec} should pin the resolved Node version, got:\n{stderr}"
        );
        assert!(
            stderr.contains("Downloaded Node 22.12.0 ·")
                && stderr.contains("Verified SHA-256 sha256:"),
            "lpm use {spec} should report the download and checksum, got:\n{stderr}"
        );
        assert!(
            stderr.contains("Now using Node 22.12.0 ·") && stderr.contains("PATH "),
            "lpm use {spec} should print the final runtime status and PATH hint, got:\n{stderr}"
        );

        assert!(
            managed_node_dir(&project, expected_pinned).exists(),
            "lpm use {spec} should install Node {expected_pinned} into the managed runtimes dir"
        );
        assert_eq!(
            lpm_json_runtime(&project, "node"),
            serde_json::json!(expected_pinned),
            "lpm use {spec} should pin the resolved Node version"
        );
    }
}

#[tokio::test]
async fn use_install_node_json_emits_installed_envelope_from_mocked_dist() {
    let server = MockServer::start().await;
    let version = "22.12.0";
    let archive_name = current_node_archive_name(version);
    let archive_bytes = make_node_runtime_archive(version);
    let archive_sha = sha256_hex(&archive_bytes);
    let base_url = format!("{}/node-dist", server.uri());

    write_node_index_cache(
        &TempProject::empty(r#"{"name":"placeholder","version":"1.0.0"}"#),
        "[]",
    );

    Mock::given(method("GET"))
        .and(path(format!("/node-dist/v{version}/{archive_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive_bytes.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/node-dist/v{version}/SHASUMS256.txt")))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("{archive_sha}  {archive_name}\n")),
        )
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"use-install-node-json","version":"1.0.0"}"#);
    write_node_index_cache(
        &project,
        &serde_json::to_string(&serde_json::json!([
            {
                "version": format!("v{version}"),
                "date": "2026-04-15",
                "lts": "Jod",
                "dist_base_url": base_url,
            }
        ]))
        .expect("serialize node cache releases"),
    );

    let output = lpm(&project)
        .env("LPM_NODE_DIST_BASE_URL", base_url)
        .args(["--json", "use", "node@22.12.0"])
        .output()
        .expect("failed to run lpm --json use node@22.12.0");

    assert!(
        output.status.success(),
        "json node install must succeed\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );

    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!("install-and-pin output must be one JSON document: {error}")
        });
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["status"], serde_json::json!("installed"));
    assert_eq!(envelope["runtime"], serde_json::json!("node"));
    assert_eq!(envelope["version"], serde_json::json!("22.12.0"));
    assert_eq!(envelope["pinned"]["node"], serde_json::json!("22.12.0"));
    insta::assert_json_snapshot!(
        "use_install_node_json_emits_one_install_and_pin_envelope",
        envelope
    );
    assert!(managed_node_dir(&project, version).exists());
}

#[test]
fn use_exact_installed_node_json_emits_one_install_and_pin_envelope() {
    let project = TempProject::empty(r#"{"name":"use-json-installed","version":"1.0.0"}"#);
    seed_installed_node(&project, "22.12.0");

    let output = lpm(&project)
        .args(["--json", "use", "node@22.12.0"])
        .output()
        .expect("select an exact installed Node under JSON mode");

    assert!(output.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("use output must be one JSON document");
    assert_eq!(envelope["status"], "already_installed");
    assert_eq!(envelope["pinned"]["node"], "22.12.0");
    insta::assert_json_snapshot!(
        "use_exact_installed_node_json_emits_one_install_and_pin_envelope",
        envelope
    );
}

/// A Node archive whose single top-level directory has no `node` binary.
fn make_node_archive_without_executable(version: &str) -> Vec<u8> {
    let root_dir = format!("node-v{version}-{}", current_node_dist_suffix());
    let readme = b"no runtime here\n";
    if cfg!(windows) {
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        let options = SimpleFileOptions::default();
        writer
            .add_directory(format!("{root_dir}/"), options)
            .expect("add node zip root dir");
        writer
            .start_file(format!("{root_dir}/README.md"), options)
            .expect("start README in node zip");
        writer.write_all(readme).expect("write README in node zip");
        writer.finish().expect("finish node zip").into_inner()
    } else {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(encoder);
        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_mode(0o755);
        dir_header.set_size(0);
        dir_header.set_cksum();
        builder
            .append_data(&mut dir_header, format!("{root_dir}/"), std::io::empty())
            .expect("append node root dir to tarball");
        let mut readme_header = tar::Header::new_gnu();
        readme_header.set_mode(0o644);
        readme_header.set_size(readme.len() as u64);
        readme_header.set_cksum();
        builder
            .append_data(
                &mut readme_header,
                format!("{root_dir}/README.md"),
                std::io::Cursor::new(readme),
            )
            .expect("append README to tarball");
        let encoder = builder.into_inner().expect("finish node tar builder");
        encoder.finish().expect("finish node tarball")
    }
}

#[tokio::test]
async fn use_install_node_archive_without_an_executable_is_a_runtime_error() {
    let server = MockServer::start().await;
    let version = "22.12.0";
    let archive_name = current_node_archive_name(version);
    let archive_bytes = make_node_archive_without_executable(version);
    let archive_sha = sha256_hex(&archive_bytes);
    let base_url = format!("{}/node-dist", server.uri());

    Mock::given(method("GET"))
        .and(path(format!("/node-dist/v{version}/{archive_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive_bytes))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/node-dist/v{version}/SHASUMS256.txt")))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("{archive_sha}  {archive_name}\n")),
        )
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"use-runtime-error","version":"1.0.0"}"#);
    write_node_index_cache(
        &project,
        &serde_json::to_string(&serde_json::json!([{
            "version": format!("v{version}"),
            "date": "2026-04-15",
            "lts": "Jod"
        }]))
        .unwrap(),
    );

    let output = lpm(&project)
        .env("LPM_NODE_DIST_BASE_URL", base_url)
        .args(["--json", "use", "node@22.12.0"])
        .output()
        .expect("install a Node archive that lacks its executable");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("failure output must be one JSON document");
    assert_eq!(envelope["error_code"], "runtime");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("does not contain a valid runtime executable")),
        "got: {envelope}"
    );
    assert!(!managed_node_dir(&project, version).exists());
    assert!(!project.path().join("lpm.json").exists());
}

#[tokio::test]
async fn use_json_reports_installed_runtime_when_project_pin_write_fails() {
    let server = MockServer::start().await;
    let version = "22.12.0";
    let archive_name = current_node_archive_name(version);
    let archive_bytes = make_node_runtime_archive(version);
    let archive_sha = sha256_hex(&archive_bytes);
    let base_url = format!("{}/node-dist", server.uri());

    Mock::given(method("GET"))
        .and(path(format!("/node-dist/v{version}/{archive_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(archive_bytes))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/node-dist/v{version}/SHASUMS256.txt")))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("{archive_sha}  {archive_name}\n")),
        )
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"use-json-pin-failure","version":"1.0.0"}"#);
    write_node_index_cache(
        &project,
        &serde_json::to_string(&serde_json::json!([{
            "version": format!("v{version}"),
            "date": "2026-04-15",
            "lts": "Jod"
        }]))
        .unwrap(),
    );
    project.write_file("lpm.json", "{ malformed");

    let output = lpm(&project)
        .env("LPM_NODE_DIST_BASE_URL", base_url)
        .args(["--json", "use", "node@22.12.0"])
        .output()
        .expect("install Node when the project pin write fails");

    assert!(!output.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("failure output must be one JSON document");
    assert_eq!(envelope["success"], false);
    assert_eq!(envelope["status"], "installed_not_pinned");
    assert_eq!(envelope["version"], version);
    assert!(managed_node_dir(&project, version).exists());
    insta::assert_json_snapshot!(
        "use_json_reports_installed_runtime_when_project_pin_write_fails",
        envelope
    );
}

#[test]
fn use_pin_bun_major_minor_spec_writes_matching_installed_exact_version() {
    let project = TempProject::empty(r#"{"name":"use-pin","version":"1.0.0"}"#);
    seed_installed_bun(&project, "1.3.14");

    let output = lpm(&project)
        .args(["use", "bun@1.3", "--pin"])
        .output()
        .expect("failed to run lpm use bun@1.3 --pin");

    assert!(
        output.status.success(),
        "lpm use bun@1.3 --pin must succeed when a matching version is already installed\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Pinned bun@1.3.14 in lpm.json"),
        "human Bun use --pin should use the slim done line, got:\n{stderr}"
    );

    let lpm_json: serde_json::Value = serde_json::from_str(&project.read_file("lpm.json"))
        .expect("lpm use --pin must write valid lpm.json");
    assert_eq!(lpm_json["runtime"]["bun"], serde_json::json!("1.3.14"));
}

#[test]
fn use_pin_bun_accepts_documented_spec_forms_and_exactizes_locally() {
    let project = TempProject::empty(r#"{"name":"use-pin-bun-specs","version":"1.0.0"}"#);
    seed_installed_bun(&project, "1.3.14");
    seed_installed_bun(&project, "1.3.9");
    seed_installed_bun(&project, "1.2.23");

    for (spec, expected) in [
        ("bun@v1.3.14", "1.3.14"),
        ("bun@bun-v1.3.14", "1.3.14"),
        ("bun@latest", "1.3.14"),
        ("bun@>=1.2.0 <1.3.0", "1.2.23"),
    ] {
        let output = lpm(&project)
            .args(["use", spec, "--pin"])
            .output()
            .unwrap_or_else(|e| panic!("failed to run lpm use {spec} --pin: {e}"));

        assert!(
            output.status.success(),
            "lpm use {spec} --pin must succeed when a matching Bun version is already installed\nstderr: {}",
            String::from_utf8_lossy(&output.stderr),
        );

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("✓ Pinned bun@{expected} in lpm.json")),
            "human Bun use --pin should exactize {spec} to {expected}, got:\n{stderr}"
        );

        let lpm_json: serde_json::Value = serde_json::from_str(&project.read_file("lpm.json"))
            .expect("lpm use --pin must write valid lpm.json");
        assert_eq!(
            lpm_json["runtime"]["bun"],
            serde_json::json!(expected),
            "lpm use {spec} --pin should store the resolved Bun version"
        );
    }
}

#[test]
fn use_pin_bun_keeps_requested_spec_when_it_cannot_resolve_locally() {
    let project = TempProject::empty(r#"{"name":"use-pin-bun-spec","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["use", "bun@latest", "--pin"])
        .output()
        .expect("failed to run lpm use bun@latest --pin");

    assert!(
        output.status.success(),
        "lpm use bun@latest --pin must succeed even without a locally installed Bun\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("bun@latest is not currently installed"),
        "unmatched Bun pin should warn instead of failing, got:\n{stderr}"
    );
    assert!(
        stderr.contains("Run `lpm use bun@latest` to install it"),
        "unmatched Bun pin should guide users to the install command, got:\n{stderr}"
    );

    let lpm_json: serde_json::Value = serde_json::from_str(&project.read_file("lpm.json"))
        .expect("lpm use --pin must write valid lpm.json");
    assert_eq!(lpm_json["runtime"]["bun"], serde_json::json!("latest"));
}

#[test]
fn use_pin_bun_lts_rejects_with_clear_message() {
    let project = TempProject::empty(r#"{"name":"use-pin-bun-lts","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["use", "bun@lts", "--pin"])
        .output()
        .expect("failed to run lpm use bun@lts --pin");

    assert!(!output.status.success(), "bun@lts must exit non-zero");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Bun does not publish an LTS channel"),
        "bun@lts should fail with the Bun-specific guidance, got:\n{stderr}"
    );
    assert!(
        stderr.contains("bun@latest") && stderr.contains("bun@<version>"),
        "bun@lts rejection should point at the supported Bun spec forms, got:\n{stderr}"
    );
}

#[test]
fn use_remove_reports_a_malformed_lpm_json_as_a_project_file_error_and_keeps_the_runtime() {
    let project = TempProject::empty(r#"{"name":"use-remove-bad-config","version":"1.0.0"}"#);
    seed_installed_node(&project, "20.18.0");
    project.write_file("lpm.json", "{ malformed");

    let output = lpm(&project)
        .args(["--json", "use", "remove", "node@20.18.0"])
        .output()
        .expect("failed to run lpm use remove with a malformed lpm.json");

    assert_eq!(output.status.code(), Some(1));
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the failure must be one JSON document");
    assert_eq!(envelope["error_code"], "project_file", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("failed to parse lpm.json")),
        "{envelope}"
    );
    assert!(managed_node_dir(&project, "20.18.0").exists());
}

#[test]
fn use_remove_major_spec_removes_all_matching_installed_versions() {
    let project = TempProject::empty(r#"{"name":"use-remove","version":"1.0.0"}"#);
    seed_installed_node(&project, "22.12.0");
    seed_installed_node(&project, "20.18.0");
    seed_installed_node(&project, "20.17.0");

    let output = lpm(&project)
        .args(["use", "remove", "node@20"])
        .output()
        .expect("failed to run lpm use remove node@20");

    assert!(
        output.status.success(),
        "lpm use remove node@20 must succeed when matching managed runtimes exist\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        !managed_node_dir(&project, "20.18.0").exists()
            && !managed_node_dir(&project, "20.17.0").exists(),
        "remove must delete all matching 20.x runtimes"
    );
    assert!(
        managed_node_dir(&project, "22.12.0").exists(),
        "remove must not delete non-matching runtimes"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty(),
        "human use remove should not write to stdout, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Removed 2 Node versions"),
        "remove must report the number of deleted runtimes, got:\n{stderr}"
    );
    assert!(
        stderr.contains("20.18.0") && stderr.contains("20.17.0"),
        "remove must list each deleted runtime, got:\n{stderr}"
    );
}

#[test]
fn use_remove_node_range_spec_removes_all_matching_installed_versions() {
    let project = TempProject::empty(r#"{"name":"use-remove-node-range","version":"1.0.0"}"#);
    seed_installed_node(&project, "22.12.0");
    seed_installed_node(&project, "20.18.0");
    seed_installed_node(&project, "20.17.0");

    let output = lpm(&project)
        .args(["use", "remove", "node@>=20.17.0 <21.0.0"])
        .output()
        .expect("failed to run lpm use remove node@>=20.17.0 <21.0.0");

    assert!(
        output.status.success(),
        "lpm use remove node@>=20.17.0 <21.0.0 must succeed when matching managed runtimes exist\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        !managed_node_dir(&project, "20.18.0").exists()
            && !managed_node_dir(&project, "20.17.0").exists(),
        "remove must delete every Node runtime that satisfies the semver range"
    );
    assert!(
        managed_node_dir(&project, "22.12.0").exists(),
        "remove must keep Node runtimes outside the semver range"
    );
}

#[test]
fn use_remove_node_latest_and_lts_aliases_fail_cleanly() {
    let project = TempProject::empty(r#"{"name":"use-remove-node-alias","version":"1.0.0"}"#);

    let latest_output = lpm(&project)
        .args(["use", "remove", "node@latest"])
        .output()
        .expect("failed to run lpm use remove node@latest");
    assert!(
        !latest_output.status.success(),
        "node@latest remove must exit non-zero"
    );
    let latest_stderr = String::from_utf8_lossy(&latest_output.stderr);
    assert!(
        latest_stderr.contains("remove requires an explicit version, prefix, or semver")
            && latest_stderr.contains("`lts` and `latest` are not supported"),
        "node@latest remove should explain the deterministic local-set restriction, got:\n{latest_stderr}"
    );

    let lts_output = lpm(&project)
        .args(["use", "remove", "node@lts"])
        .output()
        .expect("failed to run lpm use remove node@lts");
    assert!(
        !lts_output.status.success(),
        "node@lts remove must exit non-zero"
    );
    let lts_stderr = String::from_utf8_lossy(&lts_output.stderr);
    assert!(
        lts_stderr.contains("remove requires an explicit version, prefix, or semver")
            && lts_stderr.contains("`lts` and `latest` are not supported"),
        "node@lts remove should explain the deterministic local-set restriction, got:\n{lts_stderr}"
    );
}

#[test]
fn use_remove_bun_major_minor_spec_removes_all_matching_installed_versions() {
    let project = TempProject::empty(r#"{"name":"use-remove","version":"1.0.0"}"#);
    seed_installed_bun(&project, "1.3.14");
    seed_installed_bun(&project, "1.3.9");
    seed_installed_bun(&project, "1.2.23");

    let output = lpm(&project)
        .args(["use", "remove", "bun@1.3"])
        .output()
        .expect("failed to run lpm use remove bun@1.3");

    assert!(
        output.status.success(),
        "lpm use remove bun@1.3 must succeed when matching managed runtimes exist\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        !managed_bun_dir(&project, "1.3.14").exists()
            && !managed_bun_dir(&project, "1.3.9").exists(),
        "remove must delete all matching 1.3.x Bun runtimes"
    );
    assert!(
        managed_bun_dir(&project, "1.2.23").exists(),
        "remove must not delete non-matching Bun runtimes"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("✓ Removed 2 Bun versions"),
        "remove must report the number of deleted Bun runtimes, got:\n{stderr}"
    );
}

#[test]
fn use_remove_bun_range_spec_removes_all_matching_installed_versions() {
    let project = TempProject::empty(r#"{"name":"use-remove-range","version":"1.0.0"}"#);
    seed_installed_bun(&project, "1.3.14");
    seed_installed_bun(&project, "1.2.23");
    seed_installed_bun(&project, "1.1.18");

    let output = lpm(&project)
        .args(["use", "remove", "bun@>=1.2.0 <1.4.0"])
        .output()
        .expect("failed to run lpm use remove bun@>=1.2.0 <1.4.0");

    assert!(
        output.status.success(),
        "lpm use remove bun@>=1.2.0 <1.4.0 must succeed when matching managed runtimes exist\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    assert!(
        !managed_bun_dir(&project, "1.3.14").exists()
            && !managed_bun_dir(&project, "1.2.23").exists(),
        "remove must delete every Bun runtime that satisfies the semver range"
    );
    assert!(
        managed_bun_dir(&project, "1.1.18").exists(),
        "remove must keep Bun runtimes outside the semver range"
    );
}

#[test]
fn use_remove_bun_latest_and_lts_aliases_fail_cleanly() {
    let project = TempProject::empty(r#"{"name":"use-remove-bun-alias","version":"1.0.0"}"#);

    let latest_output = lpm(&project)
        .args(["use", "remove", "bun@latest"])
        .output()
        .expect("failed to run lpm use remove bun@latest");
    assert!(
        !latest_output.status.success(),
        "bun@latest remove must exit non-zero"
    );
    let latest_stderr = String::from_utf8_lossy(&latest_output.stderr);
    assert!(
        latest_stderr.contains("remove requires an explicit version, prefix, or semver")
            && latest_stderr.contains("`lts` and `latest` are not supported"),
        "bun@latest remove should explain the deterministic local-set restriction, got:\n{latest_stderr}"
    );

    let lts_output = lpm(&project)
        .args(["use", "remove", "bun@lts"])
        .output()
        .expect("failed to run lpm use remove bun@lts");
    assert!(
        !lts_output.status.success(),
        "bun@lts remove must exit non-zero"
    );
    let lts_stderr = String::from_utf8_lossy(&lts_output.stderr);
    assert!(
        lts_stderr.contains("Bun does not publish an LTS channel"),
        "bun@lts remove should fail with the Bun-specific guidance, got:\n{lts_stderr}"
    );
}

#[cfg(unix)]
#[test]
fn run_prepends_managed_bun_bin_when_runtime_bun_is_pinned() {
    let project = TempProject::empty(
        r#"{"name":"run-bun","version":"1.0.0","scripts":{"show-bun":"bun --version"}}"#,
    );
    seed_executable_bun(&project, "1.3.14", "managed-bun-1.3.14");
    project.write_file(
        "lpm.json",
        r#"{
  "runtime": {
    "bun": "1.3.14"
  }
}
"#,
    );

    let output = lpm(&project)
        .args(["run", "show-bun"])
        .output()
        .expect("failed to run lpm run show-bun");

    assert!(
        output.status.success(),
        "lpm run must succeed with managed Bun on PATH\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("managed-bun-1.3.14"),
        "script must resolve bun from the managed runtime PATH entry, got:\n{stdout}"
    );
}

#[cfg(unix)]
#[test]
fn run_keeps_lpm_runner_when_runtime_bun_is_pinned() {
    let project = TempProject::empty(
        r#"{"name":"run-bun-shell","version":"1.0.0","scripts":{"shell-runner":"printf 'runner-stays-shell\\n'"}}"#,
    );
    let bun_invocation_log = project.path().join("bun-invocations.log");
    seed_executable_bun_with_log(
        &project,
        "1.3.14",
        "managed-bun-invoked",
        &bun_invocation_log,
    );
    project.write_file(
        "lpm.json",
        r#"{
  "runtime": {
    "bun": "1.3.14"
  }
}
"#,
    );

    let output = lpm(&project)
        .args(["run", "shell-runner"])
        .output()
        .expect("failed to run lpm run shell-runner");

    assert!(
        output.status.success(),
        "lpm run shell-runner must succeed with runtime.bun pinned\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("runner-stays-shell"),
        "the script should still execute through LPM's runner, got:\n{stdout}"
    );
    assert!(
        !stdout.contains("managed-bun-invoked"),
        "runtime.bun should not switch `lpm run` into `bun run`, got:\n{stdout}"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Using Bun 1.3.14 (from lpm.json > runtime.bun)"),
        "runtime.bun should still be recognized as a managed PATH entry, got:\n{stderr}"
    );

    assert!(
        !bun_invocation_log.exists(),
        "the managed bun binary must not be invoked when the script itself does not call bun"
    );
}

#[tokio::test]
async fn use_install_bun_from_cached_release_and_mocked_asset() {
    let server = MockServer::start().await;
    let version = "1.3.14";
    let asset_name = current_bun_asset_name();
    let zip_bytes = make_bun_runtime_zip();
    let digest = format!("sha256:{}", sha256_hex(&zip_bytes));

    Mock::given(method("GET"))
        .and(path(format!("/bun-dist/{asset_name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(zip_bytes.clone()))
        .mount(&server)
        .await;

    let project = TempProject::empty(r#"{"name":"use-install-bun","version":"1.0.0"}"#);
    write_bun_index_cache(
        &project,
        &serde_json::to_string(&serde_json::json!([
            {
                "tag_name": format!("bun-v{version}"),
                "name": format!("Bun {version}"),
                "draft": false,
                "prerelease": false,
                "assets": [
                    {
                        "name": asset_name,
                        "browser_download_url": format!("{}/bun-dist/{asset_name}", server.uri()),
                        "digest": digest,
                    }
                ]
            }
        ]))
        .expect("serialize bun cache releases"),
    );

    let output = lpm(&project)
        .args(["use", "bun@1.3.14"])
        .output()
        .expect("failed to run lpm use bun@1.3.14");

    assert!(
        output.status.success(),
        "lpm use bun@1.3.14 must succeed from cached releases and mocked asset\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Resolving bun@1.3.14") && stderr.contains("→ 1.3.14"),
        "lpm use bun@1.3.14 should report the resolved Bun version, got:\n{stderr}"
    );
    assert!(
        stderr.contains("Pinned bun@1.3.14 in lpm.json"),
        "lpm use bun@1.3.14 should pin the resolved Bun version, got:\n{stderr}"
    );
    assert!(
        stderr.contains("Downloaded Bun 1.3.14 ·")
            && stderr.contains("Verified SHA-256 sha256:")
            && stderr.contains("Now using Bun 1.3.14 ·"),
        "lpm use bun@1.3.14 should print download, checksum, and final status, got:\n{stderr}"
    );
    assert!(managed_bun_dir(&project, version).exists());
    assert_eq!(
        lpm_json_runtime(&project, "bun"),
        serde_json::json!(version)
    );
}

#[test]
fn use_remove_warns_when_project_pin_still_matches_removed_runtime() {
    let project = TempProject::empty(r#"{"name":"use-remove","version":"1.0.0"}"#);
    seed_installed_node(&project, "20.18.0");
    project.write_file(
        "lpm.json",
        r#"{
  "runtime": {
    "node": "20"
  }
}
"#,
    );

    let output = lpm(&project)
        .args(["use", "remove", "node@20"])
        .output()
        .expect("failed to run lpm use remove node@20 with existing pin");

    assert!(
        output.status.success(),
        "lpm use remove node@20 must succeed when the runtime is pinned\nstderr: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lpm.json still pins node@20"),
        "remove must warn when the project pin would auto-reinstall the deleted runtime, got:\n{stderr}"
    );
}

#[test]
fn use_remove_rejects_malformed_project_config_before_deleting_runtime() {
    let project = TempProject::empty(r#"{"name":"use-remove-preflight","version":"1.0.0"}"#);
    seed_installed_node(&project, "20.18.0");
    project.write_file("lpm.json", "{ malformed");

    let output = lpm(&project)
        .args(["use", "remove", "node@20.18.0"])
        .output()
        .expect("remove runtime with malformed project config");

    assert!(!output.status.success());
    assert!(
        managed_node_dir(&project, "20.18.0").exists(),
        "remove must not mutate runtime state before its config preflight succeeds"
    );
}

#[test]
fn use_json_pin_reports_when_the_runtime_is_not_installed() {
    let project = TempProject::empty(r#"{"name":"use-json-pin-warning","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["--json", "use", "--pin", "node@99.0.0"])
        .output()
        .expect("pin unavailable Node under JSON mode");

    assert!(output.status.success());
    let envelope: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("pin output must be JSON");
    assert_eq!(envelope["success"], serde_json::json!(true));
    assert_eq!(envelope["installed"], serde_json::json!(false));
    assert!(
        envelope["warning"]
            .as_str()
            .is_some_and(|warning| warning.contains("not currently installed"))
    );
    insta::assert_json_snapshot!("use_json_pin_reports_unavailable_runtime", envelope);
}

#[test]
fn use_pin_from_nested_directory_updates_the_nearest_project_root() {
    let project = TempProject::empty(r#"{"name":"use-nested-pin","version":"1.0.0"}"#);
    seed_installed_node(&project, "22.12.0");
    let nested = project.path().join("src/deep");
    std::fs::create_dir_all(&nested).expect("create nested project directory");

    let output = lpm(&project)
        .current_dir(&nested)
        .args(["use", "--pin", "node@22.12.0"])
        .output()
        .expect("pin runtime from a nested directory");

    assert!(
        output.status.success(),
        "nested pin must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(lpm_json_runtime(&project, "node"), "22.12.0");
    assert!(!nested.join("lpm.json").exists());
}

#[test]
fn use_list_with_unsupported_runtime_filter_fails_cleanly() {
    let project = TempProject::empty(r#"{"name":"use-list","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["use", "deno", "--list"])
        .output()
        .expect("failed to run lpm use deno --list");

    assert!(
        !output.status.success(),
        "unsupported runtime filter must exit non-zero"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("deno") || stderr.contains("not yet supported"),
        "stderr must indicate the unsupported runtime, got:\n{stderr}"
    );
}

#[test]
fn use_pin_rejects_malformed_and_contradictory_selectors_without_writing_config() {
    for spec in [
        "node@22 foo",
        "node@>=22 garbage",
        "node@22 || nonsense",
        "node@>=22 <20",
        "bun@1 garbage",
    ] {
        let project = TempProject::empty(r#"{"name":"invalid-pin"}"#);
        seed_installed_node(&project, "22.12.0");
        seed_installed_bun(&project, "1.3.14");
        let output = lpm(&project)
            .args(["use", "pin", spec, "--json"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted {spec}");
        assert!(
            !project.path().join("lpm.json").exists(),
            "persisted {spec}"
        );
    }
}

#[test]
fn use_pin_bun_resolves_equals_and_wildcard_selectors() {
    for spec in ["=1.3.14", "1.x", "1.X"] {
        let project = TempProject::empty(r#"{"name":"bun-selector"}"#);
        seed_installed_bun(&project, "1.3.14");
        let output = lpm(&project)
            .args(["use", "pin", &format!("bun@{spec}")])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(lpm_json_runtime(&project, "bun"), "1.3.14", "{spec}");
    }
}

#[test]
fn use_remove_resolves_equals_and_wildcards_for_both_runtimes() {
    for (runtime, version, wildcard) in [("node", "22.12.0", "22.X"), ("bun", "1.3.14", "1.x")] {
        for selector in [format!("={version}"), wildcard.to_owned()] {
            let project = TempProject::empty(r#"{"name":"remove-selector"}"#);
            if runtime == "node" {
                seed_installed_node(&project, version);
            } else {
                seed_installed_bun(&project, version);
            }
            let output = lpm(&project)
                .args(["use", "remove", &format!("{runtime}@{selector}")])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                !project
                    .home()
                    .join(".lpm/runtimes")
                    .join(runtime)
                    .join(version)
                    .exists(),
                "{runtime}@{selector}"
            );
        }
    }
}

fn removal_waits_for_installation(runtime: &str, version: &str) {
    let project = TempProject::empty(r#"{"name":"locked-remove"}"#);
    if runtime == "node" {
        seed_installed_node(&project, version);
    } else {
        seed_installed_bun(&project, version);
    }
    let parent = project.home().join(".lpm/runtimes").join(runtime);
    let lock = lpm_common::acquire_single_file_exclusive_lock(
        parent
            .join(".install-locks")
            .join(format!("{version}.lock")),
    )
    .unwrap();
    let mut child = support::lpm_spawnable(&project)
        .args(["use", "remove", &format!("{runtime}@{version}")])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(350));
    let early = child.try_wait().unwrap();
    let exists = parent.join(version).exists();
    drop(lock);
    let status = child.wait().unwrap();
    assert!(
        early.is_none() && exists,
        "removal ignored the active {runtime} install lock"
    );
    assert!(status.success());
    assert!(!parent.join(version).exists());
}

#[test]
fn use_remove_node_waits_for_installation() {
    removal_waits_for_installation("node", "22.12.0");
}

#[test]
fn use_remove_bun_waits_for_installation() {
    removal_waits_for_installation("bun", "1.3.14");
}

#[test]
fn use_install_selects_highest_matching_node_release_from_an_unordered_index() {
    for spec in [">=22 <23", "^22", "22.x", "latest", "lts", "lts/jod"] {
        let project = TempProject::empty(r#"{"name":"node-ranges"}"#);
        seed_installed_node(&project, "22.12.0");
        seed_installed_node(&project, "22.10.0");
        write_node_index_cache(
            &project,
            r#"[{"version":"v22.10.0","date":"2025-01-01","lts":"Jod"},{"version":"v22.12.0","date":"2025-02-01","lts":"Jod"}]"#,
        );
        let output = lpm(&project)
            .args(["use", &format!("node@{spec}")])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{spec}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(lpm_json_runtime(&project, "node"), "22.12.0", "{spec}");
    }
}

#[test]
fn use_bun_latest_selects_the_highest_cached_stable_release() {
    let project = TempProject::empty(r#"{"name":"bun-latest"}"#);
    seed_installed_bun(&project, "1.3.14");
    seed_installed_bun(&project, "1.2.0");
    write_bun_index_cache(
        &project,
        r#"[{"tag_name":"bun-v1.2.0"},{"tag_name":"bun-v1.3.14"}]"#,
    );
    let output = lpm(&project).args(["use", "bun@latest"]).output().unwrap();
    assert!(output.status.success());
    assert_eq!(lpm_json_runtime(&project, "bun"), "1.3.14");
}

#[tokio::test]
async fn use_install_node_rejects_a_verified_archive_without_the_node_executable() {
    let server = MockServer::start().await;
    let version = "22.12.0";
    let name = current_node_archive_name(version);
    let bytes = if cfg!(windows) {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .start_file("node-dist/README", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"missing executable").unwrap();
        writer.finish().unwrap().into_inner()
    } else {
        let mut archive = Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(4);
        header.set_cksum();
        archive
            .append_data(
                &mut header,
                "node-dist/README",
                std::io::Cursor::new(b"text"),
            )
            .unwrap();
        archive.into_inner().unwrap().finish().unwrap()
    };
    Mock::given(method("GET"))
        .and(path(format!("/v{version}/{name}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v{version}/SHASUMS256.txt")))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(format!("{}  {name}\n", sha256_hex(&bytes))),
        )
        .mount(&server)
        .await;
    let project = TempProject::empty(r#"{"name":"invalid-node-archive"}"#);
    write_node_index_cache(
        &project,
        r#"[{"version":"v22.12.0","date":"2025-01-01","lts":false}]"#,
    );
    let output = lpm(&project)
        .env("LPM_NODE_DIST_BASE_URL", server.uri())
        .args(["use", "node@22.12.0", "--json"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "archive without node was accepted"
    );
    assert!(!managed_node_dir(&project, version).exists());
    assert!(!project.path().join("lpm.json").exists());
}

#[tokio::test]
async fn use_install_bun_rejects_a_directory_at_the_executable_path() {
    let server = MockServer::start().await;
    let version = "1.3.14";
    let asset = current_bun_asset_name();
    let binary = if cfg!(windows) { "bun.exe" } else { "bun" };
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    writer
        .add_directory(format!("bun-dist/{binary}/"), SimpleFileOptions::default())
        .unwrap();
    let bytes = writer.finish().unwrap().into_inner();
    let digest = format!("sha256:{}", sha256_hex(&bytes));
    Mock::given(method("GET"))
        .and(path("/bun.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
        .mount(&server)
        .await;
    let project = TempProject::empty(r#"{"name":"invalid-bun-archive"}"#);
    write_bun_index_cache(&project,&serde_json::json!([{"tag_name":"bun-v1.3.14","assets":[{"name":asset,"browser_download_url":format!("{}/bun.zip",server.uri()),"digest":digest}]}]).to_string());
    let output = lpm(&project)
        .args(["use", "bun@1.3.14", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "directory was accepted as bun");
    assert!(!managed_bun_dir(&project, version).exists());
    assert!(!project.path().join("lpm.json").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn run_auto_install_preserves_node_ranges_and_named_nvm_lts() {
    let server = MockServer::start().await;
    for version in ["20.18.0", "22.12.0"] {
        let name = current_node_archive_name(version);
        let bytes = make_node_runtime_archive(version);
        let digest = sha256_hex(&bytes);
        Mock::given(method("GET"))
            .and(path(format!("/v{version}/{name}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v{version}/SHASUMS256.txt")))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!("{digest}  {name}\n")))
            .mount(&server)
            .await;
    }
    for (selector, expected) in [
        ("^20", "20.18.0"),
        ("lts/iron", "20.18.0"),
        (">20", "22.12.0"),
    ] {
        let project =
            TempProject::empty(r#"{"name":"automatic-runtime","scripts":{"runtime":"node"}}"#);
        project.write_file(".nvmrc", selector);
        write_node_index_cache(
            &project,
            r#"[{"version":"v22.12.0","date":"2025-02-01","lts":"Jod"},{"version":"v20.18.0","date":"2025-01-01","lts":"Iron"}]"#,
        );
        let output = lpm(&project)
            .env("LPM_NODE_DIST_BASE_URL", server.uri())
            .env("LPM_NO_AUTO_INSTALL", "0")
            .args(["run", "runtime"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{selector}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            managed_node_dir(&project, expected)
                .join("bin/node")
                .is_file(),
            "{selector} did not install {expected}"
        );
        let unexpected = if expected == "20.18.0" {
            "22.12.0"
        } else {
            "20.18.0"
        };
        assert!(
            !managed_node_dir(&project, unexpected).exists(),
            "{selector} installed {unexpected}"
        );
    }
}

#[test]
fn use_exact_installed_equality_selectors_work_without_release_metadata() {
    for (runtime, version) in [("node", "22.12.0"), ("bun", "1.3.14")] {
        for selector in [
            format!("={version}"),
            format!("= {version}"),
            format!(" {version} "),
        ] {
            let project = TempProject::empty(r#"{"name":"offline-exact-runtime"}"#);
            if runtime == "node" {
                seed_installed_node(&project, version);
            } else {
                seed_installed_bun(&project, version);
            }
            let output = lpm(&project)
                .env("HTTPS_PROXY", "http://127.0.0.1:9")
                .env("HTTP_PROXY", "http://127.0.0.1:9")
                .env("NO_PROXY", "")
                .args(["use", &format!("{runtime}@{selector}"), "--json"])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{runtime}@{selector}: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(lpm_json_runtime(&project, runtime), version);
        }
    }
}

#[test]
fn use_pin_rejects_empty_wildcard_ranges_without_writing_config() {
    for spec in ["node@>*", "node@<*", "bun@<0.0.0-0"] {
        let project = TempProject::empty(r#"{"name":"empty-runtime-selector"}"#);
        let output = lpm(&project).args(["use", "pin", spec]).output().unwrap();
        assert!(!output.status.success(), "accepted {spec}");
        assert!(!project.path().join("lpm.json").exists());
    }
}

#[test]
fn use_remove_warns_when_a_node_channel_pin_remains() {
    for selector in ["lts/iron", "lts", "latest"] {
        let project = TempProject::empty(r#"{"name":"channel-removal"}"#);
        seed_installed_node(&project, "20.18.0");
        project.write_file(
            "lpm.json",
            &serde_json::json!({"runtime":{"node":selector}}).to_string(),
        );
        let output = lpm(&project)
            .args(["use", "remove", "node@20", "--json"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            json["warning"]
                .as_str()
                .is_some_and(|warning| warning.contains(selector)),
            "{selector}: {json}"
        );
    }
}

#[cfg(unix)]
#[test]
fn run_reuses_cached_node_channels_when_automatic_downloads_are_disabled() {
    for selector in ["lts/iron", "lts", "latest"] {
        let project = TempProject::empty(
            r#"{"name":"offline-channel","scripts":{"runtime":"node --version"}}"#,
        );
        seed_installed_node(&project, "20.18.0");
        std::fs::write(
            managed_node_dir(&project, "20.18.0").join("bin/node"),
            "#!/bin/sh\necho v20.18.0\n",
        )
        .unwrap();
        project.write_file(
            "lpm.json",
            &serde_json::json!({"runtime":{"node":selector}}).to_string(),
        );
        write_node_index_cache(
            &project,
            r#"[{"version":"v20.18.0","date":"2025-01-01","lts":"Iron"}]"#,
        );
        let output = lpm(&project)
            .env("LPM_NO_AUTO_INSTALL", "1")
            .args(["run", "runtime"])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("v20.18.0"),
            "{selector}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[cfg(unix)]
#[test]
fn run_reuses_installed_named_lts_from_stale_metadata_without_downloads() {
    let project =
        TempProject::empty(r#"{"name":"stale-channel","scripts":{"runtime":"node --version"}}"#);
    seed_installed_node(&project, "20.18.0");
    std::fs::write(
        managed_node_dir(&project, "20.18.0").join("bin/node"),
        "#!/bin/sh\necho v20.18.0\n",
    )
    .unwrap();
    project.write_file("lpm.json", r#"{"runtime":{"node":"lts/iron"}}"#);
    write_node_index_cache(
        &project,
        r#"[{"version":"v20.18.0","date":"2025-01-01","lts":"Iron"}]"#,
    );
    let cache = std::fs::File::options()
        .write(true)
        .open(project.home().join(".lpm/runtimes/index-cache.json"))
        .unwrap();
    cache
        .set_times(
            std::fs::FileTimes::new()
                .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(7200)),
        )
        .unwrap();
    let output = lpm(&project)
        .env("LPM_NO_AUTO_INSTALL", "1")
        .args(["run", "runtime"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("v20.18.0"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[cfg(unix)]
#[test]
fn pinning_lts_channel_preserves_channel_spec_and_reports_installed_when_matching_release_present()
{
    let project = TempProject::empty(r#"{"name":"channel-pin-status","version":"1.0.0"}"#);
    seed_installed_node(&project, "22.24.0");
    write_node_index_cache(
        &project,
        r#"[{"version":"v22.24.0","date":"2026-01-01","lts":"Jod"}]"#,
    );

    let output = lpm(&project)
        .args(["use", "pin", "node@lts/jod", "--json"])
        .output()
        .expect("run lpm use pin node@lts/jod --json");
    assert!(
        output.status.success(),
        "lpm use pin node@lts/jod failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(json["success"], true);
    assert_eq!(json["installed"], true, "expected installed:true: {json}");
    assert!(
        json.get("warning").is_none() || json["warning"].is_null(),
        "must not emit missing warning when channel is satisfied: {json}"
    );
    assert_eq!(json["pinned"]["node"], "lts/jod");

    let lpm_json: serde_json::Value =
        serde_json::from_str(&project.read_file("lpm.json")).expect("parse lpm.json");
    assert_eq!(lpm_json["runtime"]["node"], "lts/jod");
}

#[cfg(unix)]
#[test]
fn invalid_nvmrc_selector_warns_without_recommending_failing_use_command() {
    let project =
        TempProject::empty(r#"{"name":"bad-nvmrc","version":"1.0.0","scripts":{"hi":"echo ok"}}"#);
    project.write_file(".nvmrc", "banana\n");

    let run_out = lpm(&project)
        .env("LPM_NO_AUTO_INSTALL", "1")
        .args(["run", "hi"])
        .output()
        .expect("run script with invalid .nvmrc");
    assert!(run_out.status.success());
    let run_stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        !run_stderr.contains("lpm use node@banana"),
        "must not recommend invalid command `lpm use node@banana`: {run_stderr}"
    );

    let doc_out = lpm(&project)
        .args(["doctor", "--json"])
        .output()
        .expect("run doctor with invalid .nvmrc");
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(
        !doc_stdout.contains("lpm use node@banana"),
        "doctor must not recommend `lpm use node@banana`: {doc_stdout}"
    );
}

#[cfg(unix)]
#[test]
fn pinning_installed_node_records_runtimes_checksum_in_existing_lockfile() {
    let project = TempProject::empty(r#"{"name":"lock-rt-sync","version":"1.0.0"}"#);
    seed_installed_node(&project, "22.12.0");
    let node_dir = managed_node_dir(&project, "22.12.0");
    let fake_sha = "a".repeat(64);
    let sidecar = serde_json::json!({
        "filename": "node-v22.12.0-darwin-arm64.tar.gz",
        "sha256": fake_sha,
        "platform_checksums": {
            "node-v22.12.0-darwin-arm64.tar.gz": fake_sha
        }
    });
    std::fs::write(
        node_dir.join(".lpm-archive.json"),
        serde_json::to_string_pretty(&sidecar).unwrap(),
    )
    .unwrap();

    // Seed an existing lpm.lock without `[runtimes]`.
    let lock = lpm_lockfile::Lockfile::new();
    lock.write_to_file(&project.path().join("lpm.lock"))
        .expect("write initial lpm.lock");

    let out = lpm(&project)
        .args(["use", "--pin", "node@22.12.0"])
        .output()
        .expect("run lpm use --pin node@22.12.0");
    assert!(
        out.status.success(),
        "pin failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let updated = lpm_lockfile::Lockfile::read_full_for_project(project.path())
        .expect("read updated lpm.lock");
    let node_rt = updated
        .runtimes
        .get("node")
        .expect("lpm.lock must now contain [runtimes.node]");
    assert_eq!(node_rt.version, "22.12.0");
    assert!(
        node_rt
            .checksums
            .get("node-v22.12.0-darwin-arm64.tar.gz")
            .is_some_and(|v| v.contains(&fake_sha)),
        "expected recorded checksum in lpm.lock: {:?}",
        node_rt.checksums
    );
}
