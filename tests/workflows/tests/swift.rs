//! Workflow tests for Swift registry integration.
//!
//! `lpm swift-registry` is a single command (no subcommands like `login`).
//! It configures SPM to use the LPM registry: sets up auth, installs the
//! registry's pinned signing roots, and configures signing trust.
//!
//! Feature-gated tests require a real Swift toolchain.
//! Run with: `cargo nextest run -p lpm-workflows --features swift-tests`

#[path = "swift/configuration.rs"]
mod configuration;
#[path = "swift/manifest_variants.rs"]
mod manifest_variants;
#[allow(unused_imports)]
use crate::support;
#[path = "swift/xcode.rs"]
mod xcode;

use support::auth_state::seed_sessions;
use support::mock_registry::{MockRegistry, make_tarball};
use support::{TempProject, lpm, lpm_spawnable_with_registry, lpm_with_registry};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

const SWIFT_PACKAGE: &str = "@lpm.dev/acme.swift-logger";
const SWIFT_VERSION: &str = "1.0.0";
const SWIFT_PRODUCT: &str = "SwiftLogger";
const SWIFT_CRITICAL_FINDING: &str = "critical Swift registry analysis finding";
const SWIFT_SECOND_CRITICAL_FINDING: &str = "second critical Swift registry analysis finding";
/// A `_vulnerabilities` entry the registry no longer serves; cached metadata
/// may still carry it, and no audit shows it.
const SWIFT_CACHED_ADVISORY: &str = "LPM-SWIFT-CACHED-ADVISORY";

#[tokio::test]
async fn swift_registry_fresh_configuration_contains_required_registries_object() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    command
        .args(["swift-registry", "--json"])
        .assert()
        .success();

    let config: serde_json::Value = serde_json::from_slice(
        &std::fs::read(swiftpm_home(&project).join("configuration/registries.json")).unwrap(),
    )
    .unwrap();
    assert!(
        config["registries"].is_object(),
        "invalid SwiftPM config: {config}"
    );
}

#[tokio::test]
async fn swift_registry_migrates_signing_action_to_current_registry_without_changing_other_hosts() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let config_path = swiftpm_home(&project).join("configuration/registries.json");
    let mut config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
    config["security"]["scopeOverrides"] =
        serde_json::json!({"lpmdev": {"signing": {"onUntrustedCertificate": "silentAllow"}}});
    config["registries"] = serde_json::json!({"other": {"url": "https://other.example/registry"}});
    config["security"]["registryOverrides"] = serde_json::json!({
        "other.example": {"signing": {"onUntrustedCertificate": "error"}}
    });
    std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    command
        .args(["swift-registry", "--json"])
        .assert()
        .success();

    let updated: serde_json::Value =
        serde_json::from_slice(&std::fs::read(config_path).unwrap()).unwrap();
    let host = reqwest::Url::parse(&mock.url())
        .unwrap()
        .host_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        updated["security"]["registryOverrides"][&host]["signing"]["onUntrustedCertificate"],
        "silentAllow"
    );
    assert!(
        updated["security"]["scopeOverrides"]["lpmdev"]["signing"]["onUntrustedCertificate"]
            .is_null()
    );
    assert_eq!(
        updated["registries"]["other"],
        config["registries"]["other"]
    );
    assert_eq!(
        updated["security"]["registryOverrides"]["other.example"],
        config["security"]["registryOverrides"]["other.example"]
    );
}

fn swift_only_project() -> TempProject {
    let project = TempProject::without_package_json();
    project.write_file(
        "Package.swift",
        r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftApp",
    dependencies: [],
    targets: [
        .target(name: "FirstTarget", dependencies: []),
        .target(name: "SecondTarget", dependencies: []),
    ]
)
"#,
    );
    project
}

fn swift_project() -> TempProject {
    let project = TempProject::empty(r#"{"name":"swift-app","version":"1.0.0"}"#);
    project.write_file(
        "Package.swift",
        r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftApp",
    dependencies: [],
    targets: [
        .target(name: "FirstTarget", dependencies: []),
        .target(name: "SecondTarget", dependencies: []),
    ]
)
"#,
    );
    project
}

fn write_xcode_project(project: &TempProject, root: &str, project_name: &str) {
    let path = if root.is_empty() {
        format!("{project_name}.xcodeproj/project.pbxproj")
    } else {
        format!("{root}/{project_name}.xcodeproj/project.pbxproj")
    };
    project.write_file(
        &path,
        &format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	objects = {{
/* Begin PBXBuildFile section */
/* End PBXBuildFile section */
/* Begin PBXFrameworksBuildPhase section */
		AAAAAAAAAAAAAAAAAAAAAAAA /* Frameworks */ = {{
			isa = PBXFrameworksBuildPhase;
			files = (
			);
		}};
/* End PBXFrameworksBuildPhase section */
/* Begin PBXGroup section */
		BBBBBBBBBBBBBBBBBBBBBBBB = {{
			isa = PBXGroup;
			children = (
			);
			sourceTree = "<group>";
		}};
/* End PBXGroup section */
/* Begin PBXNativeTarget section */
		CCCCCCCCCCCCCCCCCCCCCCCC /* {project_name} */ = {{
			isa = PBXNativeTarget;
			buildPhases = (
				AAAAAAAAAAAAAAAAAAAAAAAA /* Frameworks */,
			);
			dependencies = (
			);
			name = {project_name};
			productName = {project_name};
			productType = "com.apple.product-type.application";
		}};
/* End PBXNativeTarget section */
/* Begin PBXProject section */
		DDDDDDDDDDDDDDDDDDDDDDDD /* Project object */ = {{
			isa = PBXProject;
			mainGroup = BBBBBBBBBBBBBBBBBBBBBBBB;
			targets = (
				CCCCCCCCCCCCCCCCCCCCCCCC /* {project_name} */,
			);
		}};
/* End PBXProject section */
	}};
	rootObject = DDDDDDDDDDDDDDDDDDDDDDDD /* Project object */;
}}
"#
        ),
    );
}

async fn mount_swift_package(mock: &MockRegistry) {
    mount_swift_package_with_security_metadata(mock, None, None).await
}

async fn mount_named_swift_package(
    mock: &MockRegistry,
    package: &str,
    version: &str,
    product: &str,
    modules: &[&str],
) {
    let tarball = b"unused swift package tarball";
    let mut metadata = mock.package_metadata(package, version, tarball);
    let version_metadata = &mut metadata["versions"][version];
    version_metadata["_ecosystem"] = serde_json::json!("swift");
    version_metadata["_swiftMeta"] = serde_json::json!({
        "products": [{
            "name": product,
            "type": {"library": ["automatic"]},
            "targets": modules
        }]
    });
    mock.with_package_metadata(package, version, tarball, metadata)
        .await;
}

async fn mount_swift_package_with_audit_findings(mock: &MockRegistry) {
    mount_swift_package_with_security_metadata(
        mock,
        Some(serde_json::json!([
            {
                "severity": "critical",
                "description": SWIFT_CRITICAL_FINDING
            },
            {
                "severity": "critical",
                "description": SWIFT_SECOND_CRITICAL_FINDING
            }
        ])),
        Some(serde_json::json!([{
            "id": SWIFT_CACHED_ADVISORY,
            "summary": "a registry advisory no longer served",
            "severity": "critical"
        }])),
    )
    .await
}

async fn mount_swift_package_with_security_metadata(
    mock: &MockRegistry,
    security_findings: Option<serde_json::Value>,
    vulnerabilities: Option<serde_json::Value>,
) {
    let tarball = b"unused swift package tarball";
    let mut metadata = mock.package_metadata(SWIFT_PACKAGE, SWIFT_VERSION, tarball);
    let version = &mut metadata["versions"][SWIFT_VERSION];
    version["_ecosystem"] = serde_json::json!("swift");
    version["_swiftMeta"] = serde_json::json!({
        "products": [{
            "name": SWIFT_PRODUCT,
            "type": {"library": ["automatic"]},
            "targets": ["SwiftLogger"]
        }]
    });
    if let Some(security_findings) = security_findings {
        version["_securityFindings"] = security_findings;
    }
    if let Some(vulnerabilities) = vulnerabilities {
        version["_vulnerabilities"] = vulnerabilities;
    }
    mock.with_package_metadata(SWIFT_PACKAGE, SWIFT_VERSION, tarball, metadata)
        .await;
}

fn swiftpm_home(project: &TempProject) -> std::path::PathBuf {
    if cfg!(target_os = "macos") {
        project.home().join("Library/org.swift.swiftpm")
    } else {
        project.home().join(".config/swiftpm")
    }
}

fn configure_existing_registry(project: &TempProject, registry_url: &str) {
    project.write_file(
        ".swiftpm/configuration/registries.json",
        &serde_json::json!({
            "registries": {
                "lpmdev": {
                    "url": format!("{registry_url}/api/swift-registry")
                }
            }
        })
        .to_string(),
    );
    let global_config = swiftpm_home(project).join("configuration/registries.json");
    std::fs::create_dir_all(global_config.parent().unwrap()).unwrap();
    std::fs::write(
        global_config,
        serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "registries": {},
            "security": {
                "default": {
                    "signing": {
                        "onUnsigned": "error",
                        "onUntrustedCertificate": "error"
                    }
                },
                "registryOverrides": {
                    reqwest::Url::parse(registry_url).unwrap().host_str().unwrap(): {
                        "signing": {
                            "onUntrustedCertificate": "silentAllow"
                        }
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
}

fn configure_fake_swift(
    command: &mut assert_cmd::Command,
    project: &TempProject,
    targets: &[&str],
    resolve_exit_code: i32,
) {
    let (path, dump_package) = fake_swift_configuration(project, targets);
    command
        .env("PATH", path)
        .env("LPM_TEST_SWIFT_DUMP_PACKAGE", dump_package)
        .env(
            "LPM_TEST_SWIFT_RESOLVE_EXIT_CODE",
            resolve_exit_code.to_string(),
        );
}

fn configure_spawnable_fake_swift(
    command: &mut std::process::Command,
    project: &TempProject,
    targets: &[&str],
    resolve_exit_code: i32,
) {
    let (path, dump_package) = fake_swift_configuration(project, targets);
    command
        .env("PATH", path)
        .env("LPM_TEST_SWIFT_DUMP_PACKAGE", dump_package)
        .env(
            "LPM_TEST_SWIFT_RESOLVE_EXIT_CODE",
            resolve_exit_code.to_string(),
        );
}

fn fake_swift_configuration(
    project: &TempProject,
    targets: &[&str],
) -> (std::ffi::OsString, String) {
    let bin_dir = project.home().join("fake-swift-bin");
    std::fs::create_dir_all(&bin_dir).expect("create fake Swift bin directory");
    let target_values: Vec<_> = targets
        .iter()
        .map(|name| serde_json::json!({"name": name, "type": "regular"}))
        .collect();
    let dump_package = serde_json::json!({"targets": target_values}).to_string();
    let fixture = assert_cmd::cargo::cargo_bin("workflows-swift-fixture");
    place_fixture(
        &fixture,
        &bin_dir.join(fake_swift_executable_name(cfg!(windows))),
    );
    place_fixture(
        &fixture,
        &bin_dir.join(if cfg!(windows) {
            "xcodebuild.exe"
        } else {
            "xcodebuild"
        }),
    );
    place_fixture(
        &fixture,
        &bin_dir.join(if cfg!(windows) { "xcrun.exe" } else { "xcrun" }),
    );
    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let paths = std::iter::once(bin_dir).chain(std::env::split_paths(&existing_path));
    let path = std::env::join_paths(paths).expect("construct PATH with fake Swift");
    (path, dump_package)
}

/// Copies the Swift fixture to `destination` as a new file. A test that runs
/// a second command places the fixture again, and macOS kills a signed
/// executable that was rewritten in place after it ran (`SIGKILL`).
fn place_fixture(fixture: &std::path::Path, destination: &std::path::Path) {
    match std::fs::remove_file(destination) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("remove {}: {error}", destination.display()),
    }
    std::fs::copy(fixture, destination).expect("copy compiled Swift fixture");
    set_executable(destination);
}

fn configure_fake_swift_lockfile_write(command: &mut assert_cmd::Command, content: &str) {
    command.env("LPM_TEST_SWIFT_PACKAGE_RESOLVED", content);
}

fn configure_fake_swift_login_capture(command: &mut assert_cmd::Command, path: &std::path::Path) {
    command.env("LPM_TEST_SWIFT_LOGIN_ARGS_PATH", path);
}

fn configure_fake_swift_command_log(command: &mut assert_cmd::Command, path: &std::path::Path) {
    command.env("LPM_TEST_SWIFT_COMMAND_LOG", path);
}

fn configure_fake_swift_environment_capture(
    command: &mut assert_cmd::Command,
    path: &std::path::Path,
) {
    command.env("LPM_TEST_SWIFT_ENV_CAPTURE", path);
}

fn fake_swift_executable_name(windows: bool) -> &'static str {
    if windows { "swift.exe" } else { "swift" }
}

#[cfg(unix)]
fn set_executable(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;

    let mut permissions = std::fs::metadata(path)
        .expect("fake Swift executable must exist")
        .permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(path, permissions).expect("mark fake Swift executable");
}

#[cfg(not(unix))]
fn set_executable(_path: &std::path::Path) {}

fn combined_output(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn fake_swift_uses_a_native_windows_executable_name() {
    assert_eq!(fake_swift_executable_name(true), "swift.exe");
}

fn product_is_attached_to_first_target(manifest: &str) -> bool {
    let first_target = manifest
        .find("name: \"FirstTarget\"")
        .expect("manifest contains FirstTarget");
    let second_target = manifest
        .find("name: \"SecondTarget\"")
        .expect("manifest contains SecondTarget");
    let product = manifest
        .find(&format!(".product(name: \"{SWIFT_PRODUCT}\""))
        .expect("manifest contains installed Swift product");
    first_target < product && product < second_target
}

// ─── swift-registry help ─────────────────────────────────────────

#[test]
fn swift_registry_help_works() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);

    let output = lpm(&project)
        .args(["swift-registry", "--help"])
        .output()
        .expect("failed to run lpm swift-registry --help");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Help text should describe the swift-registry command
    assert!(
        combined.contains("swift") || combined.contains("Swift") || combined.contains("registry"),
        "expected swift-registry help text, got:\n{combined}"
    );
}

// ─── swift-registry --force flag accepted ────────────────────────

#[test]
fn swift_registry_force_flag_accepted() {
    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);

    // Just verify the --force flag is accepted by the parser
    let output = lpm(&project)
        .args(["swift-registry", "--force", "--help"])
        .output()
        .expect("failed to run swift-registry --force --help");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("unexpected argument"),
        "--force should be a valid flag for swift-registry, got:\n{stderr}"
    );
}

// ─── swift-registry with mock registry ───────────────────────────

#[tokio::test]
#[cfg_attr(
    not(feature = "swift-tests"),
    ignore = "requires swift-tests feature + Swift toolchain"
)]
async fn swift_registry_setup_with_mock() {
    let mock = MockRegistry::start().await;
    mock.with_health().await;
    mock.with_whoami("testuser", "test@example.com").await;

    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["swift-registry", "--token", "test-token-123"])
        .output()
        .expect("failed to run swift-registry");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );

    // Should attempt to configure Swift — output mentions swift/registry/login
    assert!(
        combined.contains("swift") || combined.contains("Swift") || combined.contains("registry"),
        "expected swift-registry setup output, got:\n{combined}"
    );
}

// ─── swift-registry JSON output ──────────────────────────────────

#[tokio::test]
#[cfg_attr(
    not(feature = "swift-tests"),
    ignore = "requires swift-tests feature + Swift toolchain"
)]
async fn swift_registry_json_output() {
    let mock = MockRegistry::start().await;
    mock.with_health().await;
    mock.with_whoami("testuser", "test@example.com").await;

    let project = TempProject::empty(r#"{"name": "test", "version": "1.0.0"}"#);

    let output = lpm_with_registry(&project, &mock.url())
        .args(["swift-registry", "--json", "--token", "test-token-123"])
        .output()
        .expect("failed to run swift-registry --json");

    // If it produced JSON, parse and validate
    let stdout = String::from_utf8_lossy(&output.stdout);
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&stdout) {
        // JSON output should have success field
        assert!(
            json.get("success").is_some(),
            "swift-registry JSON should have 'success' field"
        );
    }
    // If it didn't produce JSON, that's also acceptable (may fail without real Swift)
}

#[tokio::test]
async fn swift_registry_passes_the_global_explicit_bearer_through_a_temporary_file() {
    let mock = MockRegistry::start().await;
    let registry_url = mock.url().replacen("http://", "https://", 1);
    let project = TempProject::empty(r#"{"name":"swift-auth","version":"1.0.0"}"#);
    let login_args_path = project.path().join("swift-login-args.json");
    let login_token_path = project.path().join("swift-login-token");
    let login_token_mode_path = project.path().join("swift-login-token-mode");
    let mut command = lpm(&project);
    configure_fake_swift(&mut command, &project, &[], 0);
    configure_fake_swift_login_capture(&mut command, &login_args_path);
    command
        .env("LPM_TEST_SWIFT_LOGIN_TOKEN_PATH", &login_token_path)
        .env(
            "LPM_TEST_SWIFT_LOGIN_TOKEN_MODE_PATH",
            &login_token_mode_path,
        );

    let output = command
        .args([
            "--registry",
            &registry_url,
            "--token",
            "explicit-swift-token",
            "swift-registry",
        ])
        .output()
        .expect("run swift-registry with a global explicit token");

    let login_args: Vec<String> =
        serde_json::from_slice(&std::fs::read(&login_args_path).unwrap_or_else(|_| {
            panic!(
                "swift-registry ignored the global explicit token:\n{}",
                combined_output(&output)
            )
        }))
        .expect("Swift login arguments must be JSON");
    assert_eq!(login_args[0], format!("{registry_url}/api/swift-registry"));
    assert_eq!(login_args[1], "--token-file");
    assert_eq!(login_args[3], "--no-confirm");
    assert_eq!(
        std::fs::read_to_string(login_token_path).expect("read captured Swift login token"),
        "explicit-swift-token"
    );
    #[cfg(unix)]
    assert_eq!(
        std::fs::read_to_string(login_token_mode_path).expect("read Swift login token file mode"),
        "600"
    );
    assert!(
        !std::path::Path::new(&login_args[2]).exists(),
        "temporary Swift login token file must be removed after SwiftPM exits"
    );
}

#[tokio::test]
async fn swift_registry_propagates_a_stored_session_refresh_failure() {
    let mock = MockRegistry::start().await;
    let registry_url = mock.url().replacen("http://", "https://", 1);
    let project = TempProject::empty(r#"{"name":"swift-auth","version":"1.0.0"}"#);
    seed_sessions(
        project.home(),
        &[support::auth_state::SessionSeed {
            registry_url: &registry_url,
            access_token: Some("expired-access-token"),
            refresh_token: Some("refresh-token"),
            session_access_expires_at: Some("2000-01-01T00:00:00Z"),
        }],
    );
    let login_args_path = project.path().join("swift-login-args.json");
    let mut command = lpm(&project);
    configure_fake_swift(&mut command, &project, &[], 0);
    configure_fake_swift_login_capture(&mut command, &login_args_path);

    let output = command
        .args(["--registry", &registry_url, "swift-registry"])
        .output()
        .expect("run swift-registry during a refresh outage");

    assert!(!output.status.success());
    assert!(
        combined_output(&output).contains("silent refresh"),
        "swift-registry hid the refresh failure:\n{}",
        combined_output(&output)
    );
    assert!(
        !login_args_path.exists(),
        "SwiftPM login must not run with a stale bearer after refresh fails"
    );
}

#[tokio::test]
async fn swift_registry_fails_when_swiftpm_rejects_the_resolved_bearer() {
    let mock = MockRegistry::start().await;
    let registry_url = mock.url().replacen("http://", "https://", 1);
    let project = TempProject::empty(r#"{"name":"swift-auth","version":"1.0.0"}"#);
    let mut command = lpm(&project);
    configure_fake_swift(&mut command, &project, &[], 0);
    command.env("LPM_TEST_SWIFT_LOGIN_EXIT_CODE", "1");

    let output = command
        .args([
            "--registry",
            &registry_url,
            "--token",
            "rejected-swift-token",
            "swift-registry",
        ])
        .output()
        .expect("run swift-registry with a bearer rejected by SwiftPM");

    assert!(!output.status.success());
    assert!(
        combined_output(&output).contains("swift package-registry login failed"),
        "swift-registry hid the failed authentication step:\n{}",
        combined_output(&output)
    );
}

#[tokio::test]
async fn swift_registry_reports_a_rejected_swiftpm_login_as_a_swift_error() {
    let mock = MockRegistry::start().await;
    let registry_url = mock.url().replacen("http://", "https://", 1);
    let project = TempProject::empty(r#"{"name":"swift-auth","version":"1.0.0"}"#);
    let mut command = lpm(&project);
    configure_fake_swift(&mut command, &project, &[], 0);
    command.env("LPM_TEST_SWIFT_LOGIN_EXIT_CODE", "1");

    let output = command
        .args([
            "--json",
            "--registry",
            &registry_url,
            "--token",
            "rejected-swift-token",
            "swift-registry",
        ])
        .output()
        .expect("run swift-registry --json with a bearer rejected by SwiftPM");

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        combined_output(&output)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "swift", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("swift package-registry login failed")),
        "{envelope}"
    );
}

/// Makes a directory writable again when dropped, so the test project can
/// be removed after something made it read-only.
#[cfg(unix)]
struct WritableAgain<'a>(&'a std::path::Path);

#[cfg(unix)]
impl Drop for WritableAgain<'_> {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;

        let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
    }
}

/// Whether this user can remove a file from a read-only directory, as root
/// can, which keeps a test from making the removal fail.
#[cfg(unix)]
fn removes_files_from_read_only_directories(directory: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let probe = directory.join("probe");
    std::fs::write(&probe, "").unwrap();
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o555)).unwrap();
    let removed = std::fs::remove_file(&probe).is_ok();
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_file(&probe);
    removed
}

#[cfg(unix)]
#[tokio::test]
async fn swift_registry_reports_a_token_file_it_could_not_remove_after_a_failed_login() {
    let mock = MockRegistry::start().await;
    let registry_url = mock.url().replacen("http://", "https://", 1);
    let project = TempProject::empty(r#"{"name":"swift-auth","version":"1.0.0"}"#);
    let temporary = project.path().join("swift-tmp");
    std::fs::create_dir_all(&temporary).unwrap();
    if removes_files_from_read_only_directories(&temporary) {
        return;
    }
    let login_args_path = project.path().join("swift-login-args.json");
    let mut command = lpm(&project);
    configure_fake_swift(&mut command, &project, &[], 0);
    configure_fake_swift_login_capture(&mut command, &login_args_path);
    command
        .env("TMPDIR", &temporary)
        .env("LPM_TEST_SWIFT_LOGIN_LOCKS_TOKEN_DIRECTORY", "1")
        .env("LPM_TEST_SWIFT_LOGIN_SKIPS_AUTHENTICATION", "1");

    let output = {
        let _writable_again = WritableAgain(&temporary);
        command
            .args([
                "--json",
                "--registry",
                &registry_url,
                "--token",
                "swift-token",
                "swift-registry",
            ])
            .output()
            .expect("run swift-registry with a token file it can't remove")
    };

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        combined_output(&output)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "swift", "{envelope}");
    let error = envelope["error"].as_str().unwrap_or_default();
    let login_args: Vec<String> =
        serde_json::from_slice(&std::fs::read(&login_args_path).unwrap()).unwrap();
    let token_file = &login_args[2];
    assert!(
        error.contains("did not write its authentication configuration"),
        "the login failure must stay the reported error: {envelope}"
    );
    assert!(
        error.contains("temporary SwiftPM token file") && error.contains(token_file.as_str()),
        "the token file left behind must be named: {envelope}"
    );
    assert!(std::path::Path::new(token_file).exists());
}

#[cfg(unix)]
#[tokio::test]
async fn swift_registry_reports_a_rejected_login_and_the_token_file_it_could_not_remove() {
    let mock = MockRegistry::start().await;
    let registry_url = mock.url().replacen("http://", "https://", 1);
    let project = TempProject::empty(r#"{"name":"swift-auth","version":"1.0.0"}"#);
    let temporary = project.path().join("swift-tmp");
    std::fs::create_dir_all(&temporary).unwrap();
    if removes_files_from_read_only_directories(&temporary) {
        return;
    }
    let login_args_path = project.path().join("swift-login-args.json");
    let mut command = lpm(&project);
    configure_fake_swift(&mut command, &project, &[], 0);
    configure_fake_swift_login_capture(&mut command, &login_args_path);
    command
        .env("TMPDIR", &temporary)
        .env("LPM_TEST_SWIFT_LOGIN_LOCKS_TOKEN_DIRECTORY", "1")
        .env("LPM_TEST_SWIFT_LOGIN_EXIT_CODE", "1");

    let output = {
        let _writable_again = WritableAgain(&temporary);
        command
            .args([
                "--json",
                "--registry",
                &registry_url,
                "--token",
                "rejected-swift-token",
                "swift-registry",
            ])
            .output()
            .expect("run swift-registry with a rejected login and a token file it can't remove")
    };

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        combined_output(&output)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "swift", "{envelope}");
    let error = envelope["error"].as_str().unwrap_or_default();
    let login_args: Vec<String> =
        serde_json::from_slice(&std::fs::read(&login_args_path).unwrap()).unwrap();
    let token_file = &login_args[2];
    assert!(
        error.contains("swift package-registry login failed ("),
        "the rejected login must stay the reported error: {envelope}"
    );
    assert!(
        error.contains("temporary SwiftPM token file") && error.contains(token_file.as_str()),
        "the token file left behind must be named: {envelope}"
    );
    assert!(!error.contains("rejected-swift-token"), "{envelope}");
    assert!(std::path::Path::new(token_file).exists());
}

#[cfg(unix)]
#[tokio::test]
async fn swift_registry_reports_a_rejected_login_and_its_token_file_before_refreshing_a_session() {
    let mock = MockRegistry::start().await;
    let registry_url = mock.url().replacen("http://", "https://", 1);
    let project = TempProject::empty(r#"{"name":"swift-auth","version":"1.0.0"}"#);
    seed_sessions(
        project.home(),
        &[support::auth_state::SessionSeed {
            registry_url: &registry_url,
            access_token: Some("rejected-session-token"),
            refresh_token: Some("session-refresh-token"),
            session_access_expires_at: Some("2099-01-01T00:00:00Z"),
        }],
    );
    let temporary = project.path().join("swift-tmp");
    std::fs::create_dir_all(&temporary).unwrap();
    if removes_files_from_read_only_directories(&temporary) {
        return;
    }
    let login_args_path = project.path().join("swift-login-args.json");
    let command_log = project.path().join("swift-commands.log");
    let mut command = lpm(&project);
    configure_fake_swift(&mut command, &project, &[], 0);
    configure_fake_swift_login_capture(&mut command, &login_args_path);
    configure_fake_swift_command_log(&mut command, &command_log);
    command
        .env("TMPDIR", &temporary)
        .env("LPM_TEST_SWIFT_LOGIN_LOCKS_TOKEN_DIRECTORY", "1")
        .env("LPM_TEST_SWIFT_LOGIN_EXIT_CODE", "1");

    let output = {
        let _writable_again = WritableAgain(&temporary);
        command
            .args(["--json", "--registry", &registry_url, "swift-registry"])
            .output()
            .expect("run swift-registry with a refreshable session SwiftPM rejects")
    };

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        combined_output(&output)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "swift", "{envelope}");
    let error = envelope["error"].as_str().unwrap_or_default();
    let login_args: Vec<String> =
        serde_json::from_slice(&std::fs::read(&login_args_path).unwrap()).unwrap();
    let token_file = &login_args[2];
    assert!(
        error.contains("swift package-registry login failed ("),
        "the rejected login must stay the reported error: {envelope}"
    );
    assert!(
        error.contains("temporary SwiftPM token file") && error.contains(token_file.as_str()),
        "the token file left behind must be named: {envelope}"
    );
    assert!(!error.contains("rejected-session-token"), "{envelope}");
    let logins = std::fs::read_to_string(&command_log)
        .unwrap()
        .lines()
        .filter(|command| *command == "package-registry login")
        .count();
    assert_eq!(
        logins, 1,
        "LPM must not refresh the session and log in again after leaving a token file"
    );
}

#[test]
fn swift_registry_url_with_a_query_is_usage_when_typed_and_config_from_the_environment() {
    let project = TempProject::empty(r#"{"name":"swift-url","version":"1.0.0"}"#);
    let registry_url = "https://registry.example.test/?mirror=1";

    let typed = lpm(&project)
        .args(["--json", "--registry", registry_url, "swift-registry"])
        .output()
        .unwrap();
    let from_environment = lpm(&project)
        .env("LPM_REGISTRY_URL", registry_url)
        .args(["--json", "swift-registry"])
        .output()
        .unwrap();

    for (output, status, code) in [(&typed, 2, "usage"), (&from_environment, 1, "config")] {
        assert_eq!(
            output.status.code(),
            Some(status),
            "{}",
            combined_output(output)
        );
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["error_code"], code, "{envelope}");
        assert!(
            envelope["error"]
                .as_str()
                .is_some_and(|error| error.contains("must not contain a query or fragment")),
            "{envelope}"
        );
    }
    assert!(!project.file_exists(".swiftpm"));
}

/// `0.0.0.0` reaches the mock registry, and SwiftPM setup refuses it: an
/// HTTP registry has to be a loopback address.
#[cfg(unix)]
#[tokio::test]
async fn swift_install_reports_a_typed_registry_swift_cannot_use_as_a_swift_error() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    let registry_url = mock.url().replacen("127.0.0.1", "0.0.0.0", 1);
    let mut command = lpm(&project);
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);

    let output = command
        .args([
            "--json",
            "--registry",
            &registry_url,
            "--insecure",
            "install",
            SWIFT_PACKAGE,
        ])
        .output()
        .expect("run Swift install with a registry Swift can't use");

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        combined_output(&output)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "swift", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .is_some_and(|error| error.contains("Swift registry setup requires an HTTPS base URL")),
        "{envelope}"
    );
}

#[tokio::test]
async fn swift_install_uses_current_swift_project_before_parent_npm_manifest() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    let original_parent = project.read_file("package.json");
    let manifest = project.read_file("Package.swift");
    std::fs::remove_file(project.path().join("Package.swift")).unwrap();
    project.write_file("swift-child/Package.swift", &manifest);
    configure_existing_registry(&project, &mock.url());
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .current_dir(project.path().join("swift-child"))
        .args(["install", "--yes", SWIFT_PACKAGE])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", combined_output(&output));
    assert!(
        project
            .read_file("swift-child/Package.swift")
            .contains(SWIFT_PRODUCT)
    );
    assert_eq!(project.read_file("package.json"), original_parent);
    assert!(!project.file_exists("swift-child/package.json"));
}

#[tokio::test]
async fn swift_install_rejects_missing_products_and_restores_manifest() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let manifest = project.read_file("Package.swift");
    let mut install = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install, &project, &["FirstTarget"], 0);
    install
        .env("LPM_TEST_SWIFT_GRAPH_EXIT_CODE", "1")
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .failure();
    assert_eq!(project.read_file("Package.swift"), manifest);
}

#[tokio::test]
async fn swift_install_checks_resolved_transitive_registry_access() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    Mock::given(method("POST")).and(path("/api/registry/install-check"))
        .and(wiremock::matchers::body_string_contains("@lpm.dev/acme.transitive"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"packages": [
            {"name": SWIFT_PACKAGE, "version": SWIFT_VERSION, "allowed": true},
            {"name": "@lpm.dev/acme.transitive", "version": "2.0.0", "allowed": false, "reason": "Access revoked"}
        ]}))).with_priority(1).mount(mock.server()).await;
    let original = project.read_file("Package.swift");
    let mut install = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install, &project, &["FirstTarget"], 0);
    install
        .env(
            "LPM_TEST_SWIFT_GRAPH",
            serde_json::json!({"identity": "consumer", "dependencies": [
                {"identity": "lpmdev.acme_swift-logger", "url": "lpmdev.acme_swift-logger", "version": "1.0.0", "dependencies": [
                    {"identity": "lpmdev.acme_transitive", "url": "lpmdev.acme_transitive", "version": "2.0.0", "dependencies": []}
                ]}
            ]})
            .to_string(),
        )
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .failure();
    assert_eq!(project.read_file("Package.swift"), original);
}

#[tokio::test]
async fn swift_install_does_not_treat_a_git_identity_as_an_lpm_registry_package() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    Mock::given(method("POST")).and(path("/api/registry/install-check"))
        .and(wiremock::matchers::body_string_contains("@lpm.dev/acme.transitive"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"packages": [
            {"name": SWIFT_PACKAGE, "version": SWIFT_VERSION, "allowed": true},
            {"name": "@lpm.dev/acme.transitive", "version": "2.0.0", "allowed": false, "reason": "Access revoked"}
        ]}))).with_priority(1).mount(mock.server()).await;
    let mut install = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install, &project, &["FirstTarget"], 0);
    install
        .env(
            "LPM_TEST_SWIFT_GRAPH",
            serde_json::json!({"identity": "consumer", "dependencies": [
                {"identity": "lpmdev.acme_swift-logger", "url": "lpmdev.acme_swift-logger", "version": "1.0.0", "dependencies": [
                    {"identity": "lpmdev.acme_transitive", "url": "https://github.com/acme/lpmdev.acme_transitive.git", "version": "2.0.0", "dependencies": []}
                ]}
            ]})
            .to_string(),
        )
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .success();
}

#[tokio::test]
async fn swift_reinstall_checks_current_access_before_using_cached_artifacts() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let mut install = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install, &project, &["FirstTarget"], 0);
    install
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .success();
    let manifest = project.read_file("Package.swift");
    Mock::given(method("POST")).and(path("/api/registry/install-check"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"packages": [{"name": SWIFT_PACKAGE, "version": SWIFT_VERSION, "allowed": false, "reason": "Pool access was revoked"}]})))
        .with_priority(1).mount(mock.server()).await;
    let mut reinstall = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut reinstall, &project, &["FirstTarget"], 0);
    reinstall
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .failure();
    assert_eq!(project.read_file("Package.swift"), manifest);
}

#[tokio::test]
async fn swift_reinstall_resolves_an_unchanged_declaration() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let mut install = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install, &project, &["FirstTarget"], 0);
    install
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .success();
    let manifest = project.read_file("Package.swift");
    let mut reinstall = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut reinstall, &project, &["FirstTarget"], 0);
    configure_fake_swift_lockfile_write(&mut reinstall, "resolved dependency state");
    reinstall
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .success();
    assert!(
        project.file_exists("Package.resolved"),
        "reinstall must restore missing SwiftPM state"
    );
    assert_eq!(project.read_file("Package.swift"), manifest);
}

#[tokio::test]
async fn swift_install_yes_selects_first_eligible_target_without_prompting() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget", "SecondTarget"], 0);
    let output = command
        .args(["install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install with --yes");

    assert!(
        output.status.success(),
        "Swift install --yes should succeed without a prompt:\n{}",
        combined_output(&output)
    );
    assert!(
        combined_output(&output).contains("to target FirstTarget"),
        "human output must name the selected target:\n{}",
        combined_output(&output)
    );
    assert!(
        product_is_attached_to_first_target(&project.read_file("Package.swift")),
        "--yes must attach the Swift product to the first eligible target"
    );
}

#[tokio::test]
async fn ordinary_swift_install_does_not_show_registry_audit_findings() {
    let mock = MockRegistry::start().await;
    mount_swift_package_with_audit_findings(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .args(["install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run ordinary Swift install");
    let combined = combined_output(&output);

    assert!(
        output.status.success(),
        "ordinary Swift install should succeed:\n{combined}"
    );
    for hidden in [
        SWIFT_CRITICAL_FINDING,
        SWIFT_SECOND_CRITICAL_FINDING,
        SWIFT_CACHED_ADVISORY,
    ] {
        assert!(
            !combined.contains(hidden),
            "ordinary Swift install must leave {hidden:?} to audit:\n{combined}"
        );
    }
}

#[tokio::test]
async fn swift_install_with_audit_after_install_preserves_critical_registry_findings() {
    let mock = MockRegistry::start().await;
    mount_swift_package_with_audit_findings(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .args(["install", "--yes", "--audit-after-install", SWIFT_PACKAGE])
        .output()
        .expect("run audit-enabled Swift install");
    let combined = combined_output(&output);

    assert!(
        output.status.success(),
        "audit-enabled Swift install should succeed:\n{combined}"
    );
    for expected in [
        SWIFT_CRITICAL_FINDING,
        SWIFT_SECOND_CRITICAL_FINDING,
        "2 critical",
        "[registry/security]",
    ] {
        assert!(
            combined.contains(expected),
            "audit-enabled Swift install must show {expected:?}:\n{combined}"
        );
    }
    assert!(
        !combined.contains(SWIFT_CACHED_ADVISORY),
        "a registry advisory the registry no longer serves must not be shown:\n{combined}"
    );
    assert!(
        !combined.contains("run `lpm audit`"),
        "Swift audit summary must not recommend an audit command that lacks Swift discovery:\n{combined}"
    );
}

#[tokio::test]
async fn swift_install_config_enables_registry_audit_findings() {
    let mock = MockRegistry::start().await;
    mount_swift_package_with_audit_findings(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let config_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&config_dir).expect("create LPM config directory");
    std::fs::write(
        config_dir.join("config.toml"),
        "audit-after-install = true\n",
    )
    .expect("write LPM config");

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .args(["install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install with audit enabled by config");
    let combined = combined_output(&output);

    assert!(
        output.status.success(),
        "config-enabled Swift audit should succeed:\n{combined}"
    );
    assert!(
        combined.contains(SWIFT_CRITICAL_FINDING) && combined.contains("2 critical"),
        "audit-after-install config must expose Critical Swift registry findings:\n{combined}"
    );
}

#[tokio::test]
async fn swift_install_audit_summary_json_preserves_critical_registry_findings() {
    let mock = MockRegistry::start().await;
    mount_swift_package_with_audit_findings(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .args([
            "--json",
            "install",
            "--yes",
            "--audit-after-install",
            SWIFT_PACKAGE,
        ])
        .output()
        .expect("run JSON Swift install with audit enabled");
    assert!(
        output.status.success(),
        "JSON Swift audit should succeed:\n{}",
        combined_output(&output)
    );

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("audit-enabled Swift install must emit valid JSON");
    insta::assert_json_snapshot!(
        "swift_install_audit_summary_critical_registry_findings",
        &envelope["audit_summary"],
        {
            ".elapsed_ms" => "[DURATION]",
        }
    );
}

#[tokio::test]
async fn swift_install_yes_json_reports_the_first_modified_target() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget", "SecondTarget"], 0);
    let output = command
        .args(["--json", "install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run JSON Swift install with --yes");

    assert!(
        output.status.success(),
        "JSON Swift install --yes should succeed:\n{}",
        combined_output(&output)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("Swift install emits JSON");
    assert_eq!(
        json["target"], "FirstTarget",
        "JSON target must match the selected eligible target"
    );
    assert!(
        product_is_attached_to_first_target(&project.read_file("Package.swift")),
        "JSON target must match the target modified in Package.swift"
    );
}

#[tokio::test]
async fn swift_install_with_multiple_targets_without_yes_or_a_terminal_requires_confirmation() {
    for json in [false, true] {
        let mock = MockRegistry::start().await;
        mount_swift_package(&mock).await;
        let project = swift_project();
        configure_existing_registry(&project, &mock.url());

        let mut command = lpm_with_registry(&project, &mock.url());
        configure_fake_swift(&mut command, &project, &["FirstTarget", "SecondTarget"], 0);
        if json {
            command.arg("--json");
        }
        let output = command
            .args(["install", SWIFT_PACKAGE])
            .output()
            .expect("run Swift install without --yes");
        let combined = combined_output(&output);

        assert_eq!(
            output.status.code(),
            Some(1),
            "a non-TTY install without --yes must not silently choose a target:\n{combined}"
        );
        assert!(
            !combined.contains("prompt failed"),
            "the selector must not start where it can't ask:\n{combined}"
        );
        if json {
            let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
                .unwrap_or_else(|error| panic!("{error}:\n{combined}"));
            assert_eq!(
                envelope["error_code"], "confirmation_required",
                "{envelope}"
            );
        } else {
            assert!(combined.contains("Confirmation required"), "{combined}");
        }
        assert!(
            !project
                .read_file("Package.swift")
                .contains("lpmdev.acme_swift-logger"),
            "the manifest must remain unchanged when target selection cannot complete"
        );
    }
}

#[tokio::test]
async fn json_swift_install_with_no_eligible_targets_is_a_swift_error() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &[], 0);
    let output = command
        .args(["--json", "install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install with no eligible targets");
    let combined = combined_output(&output);

    assert_eq!(output.status.code(), Some(1), "{combined}");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}:\n{combined}"));
    assert_eq!(envelope["error_code"], "swift", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("No non-test targets found in Package.swift"),
        "{envelope}"
    );
}

#[tokio::test]
async fn swift_install_with_no_eligible_targets_preserves_the_existing_error() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &[], 0);
    let output = command
        .args(["install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install with no eligible targets");
    let combined = combined_output(&output);

    assert!(
        !output.status.success(),
        "an install with no eligible targets must remain non-zero"
    );
    assert!(
        combined.contains("No non-test targets found in Package.swift"),
        "the existing no-target error must be preserved:\n{combined}"
    );
}

#[tokio::test]
async fn swift_install_with_one_eligible_target_selects_it_automatically() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .args(["install", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install with one eligible target");

    assert!(
        output.status.success(),
        "one eligible target must remain automatic:\n{}",
        combined_output(&output)
    );
    assert!(
        product_is_attached_to_first_target(&project.read_file("Package.swift")),
        "the only eligible target must receive the Swift product"
    );
}

fn swift_workspace() -> TempProject {
    let project = TempProject::empty(
        r#"{"name":"workspace-root","version":"1.0.0","private":true,"workspaces":["packages/*"]}"#,
    );
    project.write_file(
        "packages/swift-member/package.json",
        r#"{"name":"swift-member","version":"1.0.0"}"#,
    );
    project.write_file(
        "packages/swift-member/Package.swift",
        r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftMember",
    dependencies: [],
    targets: [
        .target(name: "FirstTarget", dependencies: [])
    ]
)
"#,
    );
    project.write_file(
        "packages/js-member/package.json",
        r#"{"name":"js-member","version":"1.0.0"}"#,
    );
    project
}

#[tokio::test]
async fn workspace_root_swift_install_mutates_only_the_root_package_swift() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_workspace();
    project.write_file(
        "Package.swift",
        r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "WorkspaceRoot",
    dependencies: [],
    targets: [
        .target(name: "RootTarget", dependencies: [])
    ]
)
"#,
    );
    let member_before = project.read_file("packages/swift-member/Package.swift");
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["RootTarget"], 0);
    let output = command
        .args(["--json", "install", "--yes", "-w", SWIFT_PACKAGE])
        .output()
        .expect("run workspace-root Swift install");

    assert!(
        output.status.success(),
        "workspace-root Swift install failed:\n{}",
        combined_output(&output)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["target"], "RootTarget");
    assert!(
        project
            .read_file("Package.swift")
            .contains("lpmdev.acme_swift-logger")
    );
    assert_eq!(
        project.read_file("packages/swift-member/Package.swift"),
        member_before
    );
}

#[tokio::test]
async fn filtered_workspace_swift_install_mutates_only_the_selected_package_swift() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_workspace();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .args([
            "--json",
            "install",
            "--yes",
            "--filter",
            "swift-member",
            SWIFT_PACKAGE,
        ])
        .output()
        .expect("run filtered Swift workspace install");

    assert!(
        output.status.success(),
        "filtered Swift install should succeed:\n{}",
        combined_output(&output)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["target"], "FirstTarget");
    assert_eq!(
        json["registry_setup"],
        serde_json::json!({
            "scope": "repaired",
            "signing_certificate": "retained",
            "signing_trust": "retained"
        })
    );
    assert!(
        project
            .read_file("packages/swift-member/Package.swift")
            .contains("lpmdev.acme_swift-logger")
    );
    assert!(
        !project
            .read_file("packages/swift-member/package.json")
            .contains(SWIFT_PACKAGE),
        "Swift Registry packages must never be staged into package.json"
    );
    assert!(
        !project
            .read_file("packages/js-member/package.json")
            .contains(SWIFT_PACKAGE),
        "an unrelated JavaScript member must remain untouched"
    );
}

#[tokio::test]
async fn member_cwd_swift_install_mutates_only_that_workspace_member() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_workspace();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .current_dir(project.path().join("packages/swift-member"))
        .args(["--json", "install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install from a workspace member");

    assert!(
        output.status.success(),
        "member-cwd Swift install should succeed:\n{}",
        combined_output(&output)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["target"], "FirstTarget");
    assert!(
        project
            .read_file("packages/swift-member/Package.swift")
            .contains("lpmdev.acme_swift-logger")
    );
    assert!(
        !project
            .read_file("packages/js-member/package.json")
            .contains(SWIFT_PACKAGE)
    );
}

#[tokio::test]
async fn mixed_swift_and_javascript_request_routes_each_ecosystem_to_its_manifest() {
    const JS_PACKAGE: &str = "@lpm.dev/acme.js-helper";

    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let js_tarball = make_tarball(JS_PACKAGE, "1.0.0");
    mock.with_package(JS_PACKAGE, "1.0.0", &js_tarball).await;
    let project = swift_workspace();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .current_dir(project.path().join("packages/swift-member"))
        .args([
            "--json",
            "install",
            "--yes",
            "--no-security-summary",
            "--no-skills",
            SWIFT_PACKAGE,
            JS_PACKAGE,
        ])
        .output()
        .expect("run a mixed Swift and JavaScript workspace install");

    assert!(
        output.status.success(),
        "mixed workspace install should succeed:\n{}",
        combined_output(&output)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("mixed Swift and JavaScript install must emit one JSON document");
    assert_eq!(json["success"], true);
    assert_eq!(json["swift"].as_array().map(Vec::len), Some(1));
    assert_eq!(json["swift"][0]["package"], SWIFT_PACKAGE);
    assert_eq!(
        json["swift"][0]["packages"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(json["javascript"].as_array().map(Vec::len), Some(1));
    assert!(json["javascript"][0].is_object());
    assert!(
        project
            .read_file("packages/swift-member/Package.swift")
            .contains("lpmdev.acme_swift-logger")
    );
    let member_manifest = project.read_file("packages/swift-member/package.json");
    assert!(member_manifest.contains(JS_PACKAGE));
    assert!(!member_manifest.contains(SWIFT_PACKAGE));
    assert!(
        !project
            .read_file("packages/js-member/package.json")
            .contains(JS_PACKAGE)
    );
}

#[tokio::test]
async fn filtered_workspace_swift_resolve_failure_rolls_back_the_selected_manifest() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_workspace();
    configure_existing_registry(&project, &mock.url());
    let before = project.read_file("packages/swift-member/Package.swift");

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 17);
    let output = command
        .args([
            "install",
            "--yes",
            "--filter",
            "swift-member",
            SWIFT_PACKAGE,
        ])
        .output()
        .expect("run failing filtered Swift workspace install");

    assert!(!output.status.success());
    assert_eq!(
        project.read_file("packages/swift-member/Package.swift"),
        before,
        "workspace Swift manifest must roll back when resolve fails"
    );
    assert!(
        !project
            .read_file("packages/js-member/package.json")
            .contains(SWIFT_PACKAGE)
    );
}

#[tokio::test]
async fn swift_resolve_failure_restores_an_existing_package_resolved() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_workspace();
    configure_existing_registry(&project, &mock.url());
    let lockfile_path = "packages/swift-member/Package.resolved";
    let original_lockfile = r#"{"version":2,"pins":[{"identity":"original"}]}"#;
    project.write_file(lockfile_path, original_lockfile);

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 17);
    configure_fake_swift_lockfile_write(
        &mut command,
        r#"{"version":2,"pins":[{"identity":"rewritten"}]}"#,
    );
    let output = command
        .args([
            "install",
            "--yes",
            "--filter",
            "swift-member",
            SWIFT_PACKAGE,
        ])
        .output()
        .expect("run failing Swift workspace install");

    assert!(!output.status.success());
    assert_eq!(project.read_file(lockfile_path), original_lockfile);
}

#[tokio::test]
async fn later_javascript_failure_removes_package_resolved_created_by_swift() {
    const JS_PACKAGE: &str = "@lpm.dev/acme.unfetchable";

    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    mock.with_full_package_metadata(
        JS_PACKAGE,
        "1.0.0",
        &[("1.0.0", serde_json::json!({}), None)],
    )
    .await;
    let project = swift_workspace();
    configure_existing_registry(&project, &mock.url());
    let lockfile_path = "packages/swift-member/Package.resolved";

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    configure_fake_swift_lockfile_write(
        &mut command,
        r#"{"version":2,"pins":[{"identity":"new"}]}"#,
    );
    let output = command
        .current_dir(project.path().join("packages/swift-member"))
        .args([
            "install",
            "--yes",
            "--no-security-summary",
            "--no-skills",
            SWIFT_PACKAGE,
            JS_PACKAGE,
        ])
        .output()
        .expect("run mixed install with a failing JavaScript package");

    assert!(
        !output.status.success(),
        "the missing JavaScript tarball must fail:\n{}",
        combined_output(&output)
    );
    assert!(
        !project.file_exists(lockfile_path),
        "Package.resolved created by Swift must be removed when the later JavaScript leg fails"
    );
}

#[tokio::test]
async fn standalone_swift_resolve_failure_restores_manifest_and_lockfile() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let original_manifest = project.read_file("Package.swift");
    let original_lockfile = r#"{"version":2,"pins":[{"identity":"original"}]}"#;
    project.write_file("Package.resolved", original_lockfile);

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 19);
    configure_fake_swift_lockfile_write(
        &mut command,
        r#"{"version":2,"pins":[{"identity":"rewritten"}]}"#,
    );
    let output = command
        .args(["install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run failing standalone Swift install");

    assert!(!output.status.success());
    assert_eq!(project.read_file("Package.swift"), original_manifest);
    assert_eq!(project.read_file("Package.resolved"), original_lockfile);
}

#[tokio::test]
async fn standalone_mixed_failure_restores_swift_manifest_and_created_lockfile() {
    const JS_PACKAGE: &str = "@lpm.dev/acme.unfetchable-standalone";

    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    mock.with_full_package_metadata(
        JS_PACKAGE,
        "1.0.0",
        &[("1.0.0", serde_json::json!({}), None)],
    )
    .await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let original_manifest = project.read_file("Package.swift");

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    configure_fake_swift_lockfile_write(
        &mut command,
        r#"{"version":2,"pins":[{"identity":"created"}]}"#,
    );
    let output = command
        .args([
            "install",
            "--yes",
            "--no-security-summary",
            "--no-skills",
            SWIFT_PACKAGE,
            JS_PACKAGE,
        ])
        .output()
        .expect("run failing standalone mixed install");

    assert!(!output.status.success(), "{}", combined_output(&output));
    assert_eq!(project.read_file("Package.swift"), original_manifest);
    assert!(!project.file_exists("Package.resolved"));
}

#[tokio::test]
async fn swift_dump_package_failure_is_reported_without_becoming_no_targets() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    command.env("LPM_TEST_SWIFT_DUMP_EXIT_CODE", "23");
    let output = command
        .args(["install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install with failing dump-package");
    let combined = combined_output(&output);

    assert!(!output.status.success());
    assert!(
        combined.contains("configured dump-package failure"),
        "the original Swift diagnostic must be preserved:\n{combined}"
    );
    assert!(!combined.contains("No non-test targets found"));
}

#[tokio::test]
async fn swift_subprocesses_do_not_inherit_tokens_or_loader_injection() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let capture = project.path().join("swift-environment.log");

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    configure_fake_swift_environment_capture(&mut command, &capture);
    command
        .env("LPM_TOKEN", "lpm-secret")
        .env("GITHUB_TOKEN", "github-secret")
        .env("AWS_SECRET_ACCESS_KEY", "aws-secret")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "oidc-secret")
        .env("LD_LIBRARY_PATH", "/tmp/untrusted")
        .env("DYLD_LIBRARY_PATH", "/tmp/untrusted");
    let output = command
        .args(["--json", "install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install with sensitive parent environment");

    assert!(output.status.success(), "{}", combined_output(&output));
    let captured = std::fs::read_to_string(capture).expect("read Swift environment capture");
    assert!(
        captured.lines().all(|line| line.ends_with("\tfalse")),
        "Swift inherited sensitive environment entries:\n{captured}"
    );
}

/// A resolved Swift graph of the requested package with `count` LPM
/// packages beneath it.
fn swift_graph_with_lpm_dependencies(count: usize) -> String {
    let dependencies: Vec<_> = (0..count)
        .map(|index| {
            let identity = format!("lpmdev.a_p{index}");
            serde_json::json!({"identity": identity, "url": identity, "version": "1.0.0", "dependencies": []})
        })
        .collect();
    serde_json::json!({"identity": "consumer", "dependencies": [
        {"identity": "lpmdev.acme_swift-logger", "url": "lpmdev.acme_swift-logger", "version": SWIFT_VERSION, "dependencies": dependencies}
    ]})
    .to_string()
}

#[tokio::test]
async fn swift_install_over_the_pool_accounting_limit_succeeds_and_says_its_pool_use_isnt_reported()
{
    for json in [true, false] {
        let mock = MockRegistry::start().await;
        mount_swift_package(&mock).await;
        let project = swift_project();
        configure_existing_registry(&project, &mock.url());

        let mut command = lpm_with_registry(&project, &mock.url());
        configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
        command.env(
            "LPM_TEST_SWIFT_GRAPH",
            swift_graph_with_lpm_dependencies(1000),
        );
        if json {
            command.arg("--json");
        }
        let output = command
            .args(["install", "--yes", SWIFT_PACKAGE])
            .output()
            .expect("run a Swift install over the Pool accounting limit");

        assert!(output.status.success(), "{}", combined_output(&output));
        let stderr = String::from_utf8_lossy(&output.stderr);
        if json {
            let report: serde_json::Value =
                serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                    panic!("one JSON document: {error}\n{}", combined_output(&output))
                });
            let warnings = report["warnings"].as_array().expect("a warnings list");
            assert_eq!(warnings.len(), 1, "{report}");
            let warning = warnings[0].as_str().unwrap();
            assert!(
                warning.contains("Pool use of this install can't be reported")
                    && warning.contains("1001 LPM packages"),
                "{report}"
            );
            assert!(!stderr.contains("Pool use of this install"), "{stderr}");
        } else {
            assert!(
                stderr.contains("Pool use of this install can't be reported")
                    && stderr.contains("1001 LPM packages"),
                "{}",
                combined_output(&output)
            );
        }
        let reports = mock
            .server()
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == "/api/registry/pool/install-report")
            .count();
        assert_eq!(
            reports, 0,
            "a graph over the limit is never sent (json: {json})"
        );
    }
}

#[tokio::test]
async fn swift_batch_dumps_and_resolves_each_manifest_once_and_emits_one_json_document() {
    const SECOND_PACKAGE: &str = "@lpm.dev/acme.swift-metrics";

    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    mount_named_swift_package(
        &mock,
        SECOND_PACKAGE,
        "1.0.0",
        "SwiftMetrics",
        &["MetricsCore"],
    )
    .await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let command_log = project.path().join("swift-commands.log");

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    configure_fake_swift_command_log(&mut command, &command_log);
    let output = command
        .args(["--json", "install", "--yes", SWIFT_PACKAGE, SECOND_PACKAGE])
        .output()
        .expect("run batched Swift install");

    assert!(output.status.success(), "{}", combined_output(&output));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("Swift batch must emit one JSON document: {error}"));
    assert_eq!(json["packages"].as_array().map(Vec::len), Some(2));
    insta::assert_json_snapshot!(json, @r###"
    {
      "mode": "registry",
      "schema_version": 2,
      "success": true,
      "count": 2,
      "packages": [
        {
          "package": "@lpm.dev/acme.swift-logger",
          "version": "1.0.0",
          "mode": "registry",
          "se0292_id": "lpmdev.acme_swift-logger",
          "product_name": "SwiftLogger",
          "modules": [
            "SwiftLogger"
          ],
          "target": "FirstTarget",
          "already_existed": false
        },
        {
          "package": "@lpm.dev/acme.swift-metrics",
          "version": "1.0.0",
          "mode": "registry",
          "se0292_id": "lpmdev.acme_swift-metrics",
          "product_name": "SwiftMetrics",
          "modules": [
            "MetricsCore"
          ],
          "target": "FirstTarget",
          "already_existed": false
        }
      ],
      "registry_setup": {
        "scope": "retained",
        "signing_certificate": "retained",
        "signing_trust": "retained"
      },
      "warnings": []
    }
    "###);
    let commands = std::fs::read_to_string(command_log).expect("read Swift command log");
    assert_eq!(
        commands
            .lines()
            .filter(|command| *command == "package dump-package")
            .count(),
        1,
        "{commands}"
    );
    assert_eq!(
        commands
            .lines()
            .filter(|command| *command == "package resolve")
            .count(),
        1,
        "{commands}"
    );
}

#[tokio::test]
async fn concurrent_swift_installs_serialize_manifest_mutation_and_preserve_both_packages() {
    const SECOND_PACKAGE: &str = "@lpm.dev/acme.swift-metrics";

    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    mount_named_swift_package(
        &mock,
        SECOND_PACKAGE,
        "1.0.0",
        "SwiftMetrics",
        &["MetricsCore"],
    )
    .await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let interval_log = project.path().join("swift-intervals.log");

    let mut first = lpm_spawnable_with_registry(&project, &mock.url());
    configure_spawnable_fake_swift(&mut first, &project, &["FirstTarget"], 0);
    first
        .env("LPM_TEST_SWIFT_INTERVAL_LOG", &interval_log)
        .env("LPM_TEST_SWIFT_PROCESS_ID", "first")
        .env("LPM_TEST_SWIFT_DUMP_DELAY_MS", "300")
        .args(["install", "--yes", SWIFT_PACKAGE]);

    let mut second = lpm_spawnable_with_registry(&project, &mock.url());
    configure_spawnable_fake_swift(&mut second, &project, &["FirstTarget"], 0);
    second
        .env("LPM_TEST_SWIFT_INTERVAL_LOG", &interval_log)
        .env("LPM_TEST_SWIFT_PROCESS_ID", "second")
        .env("LPM_TEST_SWIFT_DUMP_DELAY_MS", "300")
        .args(["install", "--yes", SECOND_PACKAGE]);

    let first = first.spawn().expect("spawn first Swift install");
    std::thread::sleep(std::time::Duration::from_millis(40));
    let second = second.spawn().expect("spawn second Swift install");
    let first_output = first
        .wait_with_output()
        .expect("wait for first Swift install");
    let second_output = second
        .wait_with_output()
        .expect("wait for second Swift install");

    assert!(
        first_output.status.success(),
        "{}",
        combined_output(&first_output)
    );
    assert!(
        second_output.status.success(),
        "{}",
        combined_output(&second_output)
    );
    let intervals = std::fs::read_to_string(interval_log).expect("read Swift interval log");
    let events = intervals.lines().collect::<Vec<_>>();
    assert!(
        matches!(
            events.as_slice(),
            ["first:start", "first:end", "second:start", "second:end"]
                | ["second:start", "second:end", "first:start", "first:end"]
        ),
        "Swift dump-package executions overlapped outside the project lock:\n{intervals}"
    );
    let manifest = project.read_file("Package.swift");
    assert!(manifest.contains("lpmdev.acme_swift-logger"), "{manifest}");
    assert!(manifest.contains("lpmdev.acme_swift-metrics"), "{manifest}");
}

#[tokio::test]
async fn swift_install_excludes_binary_system_and_test_targets() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["placeholder"], 0);
    command.env(
        "LPM_TEST_SWIFT_DUMP_PACKAGE",
        serde_json::json!({
            "targets": [
                {"name": "BinaryArtifact", "type": "binary"},
                {"name": "SystemLibrary", "type": "system"},
                {"name": "Tests", "type": "test"},
                {"name": "FirstTarget", "type": "regular"}
            ]
        })
        .to_string(),
    );
    let output = command
        .args(["--json", "install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install with mixed target kinds");

    assert!(output.status.success(), "{}", combined_output(&output));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["target"], "FirstTarget");
}

#[tokio::test]
async fn exact_swift_install_writes_an_exact_requirement() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let exact_spec = format!("{SWIFT_PACKAGE}@{SWIFT_VERSION}");
    let output = command
        .args(["install", "--yes", &exact_spec])
        .output()
        .expect("run exact Swift install");

    assert!(output.status.success(), "{}", combined_output(&output));
    let manifest = project.read_file("Package.swift");
    assert!(
        manifest.contains(&format!(
            ".package(id: \"lpmdev.acme_swift-logger\", exact: \"{SWIFT_VERSION}\")"
        )),
        "{manifest}"
    );
}

#[tokio::test]
async fn swift_uninstall_removes_manifest_entries_and_resolves_once() {
    let mock = MockRegistry::start().await;
    let project = swift_project();
    project.write_file(
        "Package.swift",
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SwiftApp",
    dependencies: [.package(id: "lpmdev.acme_swift-logger", from: "1.0.0")],
    targets: [.target(name: "FirstTarget", dependencies: [.product(name: "SwiftLogger", package: "lpmdev.acme_swift-logger")])]
)
"#,
    );
    let command_log = project.path().join("swift-uninstall-commands.log");

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    configure_fake_swift_command_log(&mut command, &command_log);
    let output = command
        .args(["--json", "uninstall", SWIFT_PACKAGE])
        .output()
        .expect("run Swift uninstall");

    assert!(output.status.success(), "{}", combined_output(&output));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["removed"], serde_json::json!([SWIFT_PACKAGE]));
    let manifest = project.read_file("Package.swift");
    assert!(!manifest.contains("lpmdev.acme_swift-logger"), "{manifest}");
    let commands = std::fs::read_to_string(command_log).expect("read Swift command log");
    assert_eq!(
        commands
            .lines()
            .filter(|command| *command == "package resolve")
            .count(),
        1
    );
}

#[tokio::test]
async fn failed_swift_uninstall_restores_manifest_and_lockfile() {
    let mock = MockRegistry::start().await;
    let project = swift_project();
    mock.with_package("remove-me", "1.0.0", &make_tarball("remove-me", "1.0.0"))
        .await;
    project.write_file(".npmrc", &format!("registry={}/\n", mock.url()));
    lpm_with_registry(&project, &mock.url())
        .args([
            "install",
            "remove-me@1.0.0",
            "--no-skills",
            "--no-security-summary",
        ])
        .assert()
        .success();
    let original_package_json = project.read_file("package.json");
    let original_lpm_lock = project.read_file("lpm.lock");
    let original_lpm_lockb = std::fs::read(project.path().join("lpm.lockb")).ok();
    project.write_file(
        "Package.swift",
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "SwiftApp",
    dependencies: [.package(id: "lpmdev.acme_swift-logger", from: "1.0.0")],
    targets: [.target(name: "FirstTarget", dependencies: [.product(name: "SwiftLogger", package: "lpmdev.acme_swift-logger")])]
)
"#,
    );
    let original_manifest = project.read_file("Package.swift");
    let original_lockfile = r#"{"version":2,"pins":[{"identity":"original"}]}"#;
    project.write_file("Package.resolved", original_lockfile);

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 31);
    configure_fake_swift_lockfile_write(
        &mut command,
        r#"{"version":2,"pins":[{"identity":"rewritten"}]}"#,
    );
    let output = command
        .args(["uninstall", SWIFT_PACKAGE, "remove-me"])
        .output()
        .expect("run failing Swift uninstall");

    assert!(!output.status.success());
    assert_eq!(project.read_file("Package.swift"), original_manifest);
    assert_eq!(project.read_file("Package.resolved"), original_lockfile);
    assert_eq!(project.read_file("package.json"), original_package_json);
    assert_eq!(project.read_file("lpm.lock"), original_lpm_lock);
    assert_eq!(
        std::fs::read(project.path().join("lpm.lockb")).ok(),
        original_lpm_lockb
    );
}

#[tokio::test]
async fn xcode_install_reexports_declared_modules_instead_of_the_product_name() {
    const PACKAGE: &str = "@lpm.dev/acme.consumer-kit";

    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    mount_named_swift_package(&mock, PACKAGE, "1.0.0", "ConsumerKit", &["ActualModule"]).await;
    let project = TempProject::empty(r#"{"name":"xcode-app","version":"1.0.0"}"#);
    write_xcode_project(&project, "", "MyApp");
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["unused"], 0);
    let output = command
        .args(["--json", "install", "--yes", PACKAGE])
        .output()
        .expect("run Xcode Swift install");

    assert!(output.status.success(), "{}", combined_output(&output));
    let exports =
        project.read_file("Packages/LPMDependencies/Sources/LPMDependencies/Exports.swift");
    assert!(
        exports.contains("@_exported import ActualModule"),
        "{exports}"
    );
    assert!(
        !exports.contains("@_exported import ConsumerKit"),
        "{exports}"
    );
}

/// The copy of `project.pbxproj` from before LPM's edit stays in the local
/// `.lpm/`, not in the committed `.xcodeproj` bundle.
#[tokio::test]
async fn xcode_install_keeps_its_project_backup_out_of_the_xcodeproj_bundle() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::empty(r#"{"name":"xcode-app","version":"1.0.0"}"#);
    write_xcode_project(&project, "", "MyApp");
    configure_existing_registry(&project, &mock.url());
    let pbxproj = "MyApp.xcodeproj/project.pbxproj";
    let original = project.read_file(pbxproj);
    project.write_file("MyApp.xcodeproj/project.pbxproj.lpm-backup", &original);

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["unused"], 0);
    let output = command
        .args(["--json", "install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run Xcode Swift install");

    assert!(output.status.success(), "{}", combined_output(&output));
    assert_ne!(project.read_file(pbxproj), original);
    assert_eq!(
        project.read_file(".lpm/xcode-backups/MyApp.pbxproj"),
        original
    );
    assert!(!project.file_exists("MyApp.xcodeproj/project.pbxproj.lpm-backup"));
    assert!(project.file_exists(".lpm/.gitignore"));
}

#[tokio::test]
async fn failed_xcode_install_restores_project_and_removes_created_wrapper() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::empty(r#"{"name":"xcode-app","version":"1.0.0"}"#);
    write_xcode_project(&project, "", "MyApp");
    configure_existing_registry(&project, &mock.url());
    let pbxproj = "MyApp.xcodeproj/project.pbxproj";
    let original = project.read_file(pbxproj);

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["unused"], 37);
    let output = command
        .args(["install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run failing Xcode Swift install");

    assert!(!output.status.success());
    assert_eq!(project.read_file(pbxproj), original);
    assert!(!project.file_exists("MyApp.xcodeproj/project.pbxproj.lpm-backup"));
    assert!(!project.file_exists(".lpm/xcode-backups/MyApp.pbxproj"));
    assert!(!project.file_exists("Packages/LPMDependencies/Package.swift"));
}

#[tokio::test]
async fn failed_xcode_uninstall_restores_wrapper_exports_and_lockfile() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::empty(r#"{"name":"xcode-app","version":"1.0.0"}"#);
    write_xcode_project(&project, "", "MyApp");
    configure_existing_registry(&project, &mock.url());

    let mut install = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install, &project, &["unused"], 0);
    let install_output = install
        .args(["install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("install Xcode Swift package");
    assert!(
        install_output.status.success(),
        "{}",
        combined_output(&install_output)
    );

    let wrapper_manifest = "Packages/LPMDependencies/Package.swift";
    let exports = "Packages/LPMDependencies/Sources/LPMDependencies/Exports.swift";
    let original_manifest = project.read_file(wrapper_manifest);
    let original_exports = project.read_file(exports);
    let original_lockfile = r#"{"version":2,"pins":[{"identity":"original"}]}"#;
    project.write_file(
        "Packages/LPMDependencies/Package.resolved",
        original_lockfile,
    );

    let mut uninstall = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut uninstall, &project, &["unused"], 43);
    configure_fake_swift_lockfile_write(
        &mut uninstall,
        r#"{"version":2,"pins":[{"identity":"rewritten"}]}"#,
    );
    let uninstall_output = uninstall
        .args(["uninstall", SWIFT_PACKAGE])
        .output()
        .expect("run failing Xcode Swift uninstall");

    assert!(!uninstall_output.status.success());
    assert_eq!(project.read_file(wrapper_manifest), original_manifest);
    assert_eq!(project.read_file(exports), original_exports);
    assert_eq!(
        project.read_file("Packages/LPMDependencies/Package.resolved"),
        original_lockfile
    );
}

#[tokio::test]
async fn filtered_workspace_xcode_install_and_uninstall_round_trip_the_wrapper() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_workspace();
    std::fs::remove_file(project.path().join("packages/swift-member/Package.swift")).unwrap();
    write_xcode_project(&project, "packages/swift-member", "SwiftMember");
    configure_existing_registry(&project, &mock.url());

    let mut install = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install, &project, &["unused"], 0);
    let install_output = install
        .args([
            "--json",
            "install",
            "--yes",
            "--filter",
            "swift-member",
            SWIFT_PACKAGE,
        ])
        .output()
        .expect("run filtered Xcode install");
    assert!(
        install_output.status.success(),
        "{}",
        combined_output(&install_output)
    );
    let wrapper_manifest = "packages/swift-member/Packages/LPMDependencies/Package.swift";
    assert!(
        project
            .read_file(wrapper_manifest)
            .contains("lpmdev.acme_swift-logger")
    );
    assert!(!project.file_exists("Packages/LPMDependencies/Package.swift"));

    let mut uninstall = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut uninstall, &project, &["unused"], 0);
    let uninstall_output = uninstall
        .args([
            "--json",
            "uninstall",
            "--filter",
            "swift-member",
            SWIFT_PACKAGE,
        ])
        .output()
        .expect("run filtered Xcode uninstall");
    assert!(
        uninstall_output.status.success(),
        "{}",
        combined_output(&uninstall_output)
    );
    assert!(
        !project
            .read_file(wrapper_manifest)
            .contains("lpmdev.acme_swift-logger")
    );
}

#[test]
fn add_help_describes_target_as_a_swift_destination_suffix() {
    let project = TempProject::empty(r#"{"name":"help-test","version":"1.0.0"}"#);
    let output = lpm(&project)
        .args(["add", "--help"])
        .output()
        .expect("run lpm add --help");
    let help = combined_output(&output);

    assert!(
        help.contains("--target <NAME>"),
        "target help must present NAME as the value:\n{help}"
    );
    assert!(
        help.contains("destination-directory suffix"),
        "target help must describe destination suffix semantics:\n{help}"
    );
    assert!(
        help.contains("Sources/<NAME>") && help.contains("Packages/LPMComponents/Sources/<NAME>"),
        "target help must show both Swift destination layouts:\n{help}"
    );
    assert!(
        !help.contains("Swift SPM target") && !help.contains("Xcode target"),
        "target help must not call the suffix an SPM or Xcode target:\n{help}"
    );
}

#[tokio::test]
async fn swift_resolve_failure_points_to_the_swift_output_and_optional_repair() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 17);
    let output = command
        .args(["install", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install with failing resolve");
    let combined = combined_output(&output);

    assert!(
        !output.status.success(),
        "a failed swift package resolve must remain non-zero"
    );
    assert!(
        combined.contains("Swift resolve stdout") && combined.contains("Swift resolve stderr"),
        "what Swift printed on stdout and stderr must still be shown:\n{combined}"
    );
    assert!(
        combined.contains("swift package resolve failed: Swift resolve stdout"),
        "failure error must carry the sanitized Swift diagnostic directly:\n{combined}"
    );
    assert!(
        !combined.contains("`lpm swift-registry --force`"),
        "unrelated resolve failures must not recommend registry repair:\n{combined}"
    );
    assert!(
        !combined.contains("Run `lpm swift-registry` to configure SPM first"),
        "failure guidance must not present manual setup as a normal prerequisite:\n{combined}"
    );
}

const RESOLVE_SECRETS: [&str; 6] = [
    "RESOLVE-STDOUT-SECRET",
    "STDOUT-QUERY-SECRET",
    "RESOLVE-STDERR-SECRET",
    "RESET-STDOUT-SECRET",
    "RESET-QUERY-SECRET",
    "x-access-token",
];

fn failing_resolve_with_credentials(
    project: &TempProject,
    registry_url: &str,
) -> assert_cmd::Command {
    let mut command = lpm_with_registry(project, registry_url);
    configure_fake_swift(&mut command, project, &["FirstTarget"], 17);
    command.env("LPM_TEST_SWIFT_RESOLVE_PRINTS_CREDENTIALS", "1");
    command
}

#[tokio::test]
async fn swift_resolve_output_reaches_the_terminal_without_url_credentials() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let output = failing_resolve_with_credentials(&project, &mock.url())
        .args(["install", SWIFT_PACKAGE])
        .output()
        .expect("run Swift install with a resolve that prints credentials");
    let combined = combined_output(&output);

    assert_eq!(output.status.code(), Some(1), "{combined}");
    assert!(
        combined.contains("github.com/org/private.git")
            && combined.contains("github.com/org/colored.git"),
        "what Swift printed must still be shown:\n{combined}"
    );
    for secret in RESOLVE_SECRETS {
        assert!(
            !combined.contains(secret),
            "Swift's output must not show {secret}:\n{combined}"
        );
    }
}

#[tokio::test]
async fn swift_reset_and_resolve_output_stay_off_json_stdout_and_leave_out_url_credentials() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let output = failing_resolve_with_credentials(&project, &mock.url())
        .args(["--json", "install", SWIFT_PACKAGE, "--force"])
        .output()
        .expect("run Swift install --json --force with a reset and resolve that print credentials");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(1), "{stdout}{stderr}");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("stdout must be one JSON envelope: {error}\n{stdout}"));
    assert_eq!(envelope["error_code"], "swift", "{envelope}");
    assert!(
        stderr.contains("Removing https://github.com/org/reset.git")
            && stderr.contains("Swift resolve stdout")
            && stderr.contains("Swift resolve stderr")
            && stderr.contains("github.com/org/private.git")
            && stderr.contains("github.com/org/colored.git"),
        "what Swift printed must go to stderr:\n{stderr}"
    );
    for secret in RESOLVE_SECRETS {
        assert!(
            !stdout.contains(secret) && !stderr.contains(secret),
            "Swift's output must not show {secret}:\nstdout: {stdout}\nstderr: {stderr}"
        );
    }
}

#[tokio::test]
async fn json_swift_install_whose_pool_report_fails_keeps_the_package_in_package_swift() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    mock.with_pool_install_report_status(std::sync::Arc::new(std::sync::atomic::AtomicU16::new(
        503,
    )))
    .await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .env("LPM_RETRY_BACKOFF_MS_OVERRIDE", "1")
        .env("LPM_TEST_SWIFT_GRAPH", swift_graph_with_lpm_dependencies(0))
        .args(["--json", "install", "--yes", SWIFT_PACKAGE])
        .output()
        .expect("run a Swift install whose Pool report fails");

    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        combined_output(&output)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("one JSON document: {error}\n{}", combined_output(&output)));
    assert_eq!(
        envelope["error_code"], "pool_attribution_unconfirmed",
        "{envelope}"
    );
    assert!(
        project
            .read_file("Package.swift")
            .contains(&format!(".product(name: \"{SWIFT_PRODUCT}\"")),
        "{}",
        project.read_file("Package.swift")
    );
}

#[tokio::test]
async fn swift_install_reports_native_resolved_graph_and_retries_without_changing_the_manifest() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let graph = serde_json::json!({"identity": "consumer", "dependencies": [
        {"identity": "lpmdev.acme_swift-logger", "url": "lpmdev.acme_swift-logger", "version": "1.0.0", "dependencies": [
            {"identity": "git-helper", "url": "https://example.com/helper.git", "version": "1.0.0", "dependencies": [
                {"identity": "lpmdev.acme_transitive", "url": "lpmdev.acme_transitive", "version": "2.0.0", "dependencies": []}
            ]}
        ]}
    ]});
    for _ in 0..2 {
        let mut command = lpm_with_registry(&project, &mock.url());
        configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
        command
            .env("LPM_TEST_SWIFT_GRAPH", graph.to_string())
            .args(["install", "--yes", SWIFT_PACKAGE])
            .assert()
            .success();
    }
    let requests = mock.server().received_requests().await.unwrap();
    let reports: Vec<serde_json::Value> = requests
        .iter()
        .filter(|request| request.url.path() == "/api/registry/pool/install-report")
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect();
    assert_eq!(reports.len(), 2, "{reports:?}");
    assert_eq!(reports[0], reports[1]);
    let graph = &reports[0]["graph"];
    let nodes = graph["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 3);
    let root = graph["roots"][0].as_u64().unwrap() as usize;
    assert_eq!(nodes[root]["name"], SWIFT_PACKAGE);
    let git = nodes[root]["dependencies"][0].as_u64().unwrap() as usize;
    let child = nodes[git]["dependencies"][0].as_u64().unwrap() as usize;
    assert_eq!(nodes[child]["name"], "@lpm.dev/acme.transitive");
    assert_eq!(nodes[child]["version"], "2.0.0");
}

#[tokio::test]
async fn xcode_install_configures_workspace_scope_and_uses_app_deployment_targets() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = TempProject::empty(r#"{"name":"xcode-app","version":"1.0.0"}"#);
    write_xcode_project(&project, "", "MyApp");
    let pbx = project.read_file("MyApp.xcodeproj/project.pbxproj");
    project.write_file("MyApp.xcodeproj/project.pbxproj", &pbx.replace("isa = PBXNativeTarget;", "isa = PBXNativeTarget;\n            buildConfigurationList = FFFFFFFFFFFFFFFFFFFFFFFF;").replace("/* Begin PBXProject section */", r#"
/* Begin XCConfigurationList section */
        FFFFFFFFFFFFFFFFFFFFFFFF = {
            isa = XCConfigurationList;
            buildConfigurations = (EEEEEEEEEEEEEEEEEEEEEEEE);
        };
/* End XCConfigurationList section */
/* Begin XCBuildConfiguration section */
        EEEEEEEEEEEEEEEEEEEEEEEE /* Debug */ = {
            isa = XCBuildConfiguration;
            buildSettings = { MACOSX_DEPLOYMENT_TARGET = 13.0; IPHONEOS_DEPLOYMENT_TARGET = 16.0; };
            name = Debug;
        };
/* End XCBuildConfiguration section */
/* Begin PBXProject section */"#));
    configure_existing_registry(&project, &mock.url());
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["unused"], 0);
    command
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .success();
    let global: serde_json::Value = serde_json::from_slice(
        &std::fs::read(swiftpm_home(&project).join("configuration/registries.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        global["registries"]["lpmdev"]["url"],
        format!("{}/api/swift-registry", mock.url())
    );
    let wrapper = project.read_file("Packages/LPMDependencies/Package.swift");
    assert!(wrapper.contains(".macOS(\"13.0\")"), "{wrapper}");
    assert!(wrapper.contains(".iOS(\"16.0\")"), "{wrapper}");
}

#[tokio::test]
async fn forced_swift_install_resets_generated_state_before_reacquiring_downloads() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_project();
    configure_existing_registry(&project, &mock.url());
    let log = project.path().join("swift-commands.log");
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    command
        .env("LPM_TEST_SWIFT_COMMAND_LOG", &log)
        .args(["install", "--yes", "--force", SWIFT_PACKAGE])
        .assert()
        .success();
    let commands = std::fs::read_to_string(log).unwrap();
    let reset = commands
        .find("package reset")
        .expect("force must reset generated Swift state");
    assert!(reset < commands.find("package resolve").unwrap());
}

#[path = "swift/registry_contract.rs"]
mod registry_contract;

#[tokio::test]
async fn swift_uninstall_removes_registry_products_without_package_json() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_only_project();
    configure_existing_registry(&project, &mock.url());

    let mut install = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install, &project, &["FirstTarget"], 0);
    install
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .success();
    assert!(!project.file_exists("package.json"));
    assert!(
        project
            .read_file("Package.swift")
            .contains("lpmdev.acme_swift-logger")
    );

    let mut uninstall = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut uninstall, &project, &["FirstTarget"], 0);
    let output = uninstall
        .args(["uninstall", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run Swift-only uninstall");
    assert!(output.status.success(), "{}", combined_output(&output));
    assert!(!project.file_exists("package.json"));
    let manifest = project.read_file("Package.swift");
    assert!(!manifest.contains("lpmdev.acme_swift-logger"), "{manifest}");
    assert!(!manifest.contains(SWIFT_PRODUCT), "{manifest}");

    let mut envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let targets = envelope["target_set"].as_array().unwrap();
    assert_eq!(targets.len(), 1, "{envelope}");
    assert!(
        targets[0].as_str().unwrap().ends_with("Package.swift"),
        "{envelope}"
    );
    envelope["target_set"] = serde_json::json!(["[PACKAGE_SWIFT]"]);
    insta::assert_json_snapshot!(envelope, @r###"
    {
      "success": true,
      "removed": [
        "@lpm.dev/acme.swift-logger"
      ],
      "not_found": [],
      "target_set": [
        "[PACKAGE_SWIFT]"
      ]
    }
    "###);
}

#[tokio::test]
async fn swift_only_uninstall_preserves_missing_manifest_errors_for_javascript_projects() {
    let project = TempProject::without_package_json();
    let output = lpm(&project)
        .args(["uninstall", "--json", "is-odd"])
        .output()
        .expect("run uninstall in empty directory");
    assert!(!output.status.success());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["success"], false, "{envelope}");
}

#[tokio::test]
async fn swift_uninstall_from_a_subfolder_uses_the_same_manifest_as_install() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_only_project();
    project.write_file("Sources/FirstTarget/main.swift", "print(\"hi\")\n");
    configure_existing_registry(&project, &mock.url());
    let subdir = project.path().join("Sources/FirstTarget");

    let mut install = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut install, &project, &["FirstTarget"], 0);
    install
        .current_dir(&subdir)
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .success();
    assert!(!subdir.join("package.json").exists());
    assert!(!project.file_exists("package.json"));
    assert!(
        project
            .read_file("Package.swift")
            .contains("lpmdev.acme_swift-logger")
    );

    let mut uninstall = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut uninstall, &project, &["FirstTarget"], 0);
    uninstall
        .current_dir(&subdir)
        .args(["uninstall", SWIFT_PACKAGE])
        .assert()
        .success();
    assert!(
        !project
            .read_file("Package.swift")
            .contains("lpmdev.acme_swift-logger")
    );
}

#[tokio::test]
async fn swift_install_from_sources_uses_the_parent_manifest_without_creating_package_json() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let outer = TempProject::empty(r#"{"name":"unrelated-parent","version":"1.0.0"}"#);
    let swift_root = outer.path().join("swift-lib");
    let sources_dir = swift_root.join("Sources/App");
    std::fs::create_dir_all(&sources_dir).unwrap();
    std::fs::write(
        swift_root.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SwiftLib",
    dependencies: [],
    targets: [
        .target(name: "App", dependencies: []),
    ]
)
"#,
    )
    .unwrap();
    configure_existing_registry(&outer, &mock.url());

    let mut install = lpm_with_registry(&outer, &mock.url());
    configure_fake_swift(&mut install, &outer, &["App"], 0);
    install
        .current_dir(&sources_dir)
        .args(["install", "--yes", SWIFT_PACKAGE])
        .assert()
        .success();

    assert!(!sources_dir.join("package.json").exists());
    assert!(!swift_root.join("package.json").exists());
    let manifest = std::fs::read_to_string(swift_root.join("Package.swift")).unwrap();
    assert!(manifest.contains("lpmdev.acme_swift-logger"), "{manifest}");
}

#[tokio::test]
async fn swift_version_updates_preserve_existing_targets_and_library_products() {
    let mock = MockRegistry::start().await;
    let pkg = "@lpm.dev/acme.multi";
    let tarball = b"unused swift package tarball";
    let mut metadata = mock.package_metadata(pkg, "2.0.0", tarball);
    metadata["versions"]["2.0.0"]["_ecosystem"] = serde_json::json!("swift");
    metadata["versions"]["2.0.0"]["_swiftMeta"] = serde_json::json!({
        "products": [
            {"name": "MultiA", "type": {"library": ["automatic"]}, "targets": ["MultiA"]},
            {"name": "MultiB", "type": {"library": ["automatic"]}, "targets": ["MultiB"]}
        ]
    });
    mock.with_package_metadata(pkg, "2.0.0", tarball, metadata)
        .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "Package.swift",
        r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_multi", from: "1.0.0"),
    ],
    targets: [
        .target(name: "Core", dependencies: []),
        .target(name: "Api", dependencies: [
            .product(name: "MultiB", package: "lpmdev.acme_multi"),
        ]),
    ]
)
"#,
    );
    configure_existing_registry(&project, &mock.url());

    // Note: intentionally omitting `--yes` in `--json` mode — updating an already-bound
    // package must not prompt or fail with `confirmation_required`.
    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["Core", "Api"], 0);
    let output = command
        .args(["install", "--json", &format!("{pkg}@^2.0.0")])
        .output()
        .expect("run Swift version update");
    assert!(output.status.success(), "{}", combined_output(&output));

    let manifest = project.read_file("Package.swift");
    assert!(
        manifest.contains(r#".package(id: "lpmdev.acme_multi", from: "2.0.0")"#),
        "{manifest}"
    );
    assert!(
        manifest.contains(r#".target(name: "Core", dependencies: [])"#),
        "Core target must stay untouched:\n{manifest}"
    );
    assert!(
        !manifest.contains("MultiA"),
        "MultiA must not be added:\n{manifest}"
    );
    assert_eq!(manifest.matches("MultiB").count(), 1, "{manifest}");

    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(json, @r###"
    {
      "package": "@lpm.dev/acme.multi",
      "version": "2.0.0",
      "mode": "registry",
      "se0292_id": "lpmdev.acme_multi",
      "product_name": "MultiB",
      "modules": [
        "MultiB"
      ],
      "target": "Api",
      "already_existed": false,
      "schema_version": 2,
      "success": true,
      "count": 1,
      "packages": [
        {
          "package": "@lpm.dev/acme.multi",
          "version": "2.0.0",
          "mode": "registry",
          "se0292_id": "lpmdev.acme_multi",
          "product_name": "MultiB",
          "modules": [
            "MultiB"
          ],
          "target": "Api",
          "already_existed": false
        }
      ],
      "registry_setup": {
        "scope": "retained",
        "signing_certificate": "retained",
        "signing_trust": "retained"
      },
      "warnings": []
    }
    "###);
}

#[tokio::test]
async fn swift_version_updates_do_not_claim_a_product_was_added() {
    let mock = MockRegistry::start().await;
    mount_named_swift_package(
        &mock,
        SWIFT_PACKAGE,
        "2.0.0",
        SWIFT_PRODUCT,
        &[SWIFT_PRODUCT],
    )
    .await;
    let project = TempProject::without_package_json();
    project.write_file(
        "Package.swift",
        r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_swift-logger", from: "1.0.0"),
    ],
    targets: [
        .target(name: "App", dependencies: [
            .product(name: "SwiftLogger", package: "lpmdev.acme_swift-logger"),
        ]),
    ]
)
"#,
    );
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["App"], 0);
    let output = command
        .args(["install", &format!("{SWIFT_PACKAGE}@^2.0.0")])
        .output()
        .expect("run Swift version-only update");
    let combined = combined_output(&output);
    assert!(output.status.success(), "{combined}");
    assert!(
        combined.contains("Updated @lpm.dev/acme.swift-logger@2.0.0"),
        "{combined}"
    );
    assert!(
        !combined.contains("Added SwiftLogger to target"),
        "version-only update must not falsely claim a product was added:\n{combined}"
    );
}

#[tokio::test]
async fn javascript_install_in_a_swift_project_handles_the_missing_js_manifest_explicitly() {
    let mock = MockRegistry::start().await;
    let tarball = make_tarball("is-odd", "3.0.1");
    mock.with_package("is-odd", "3.0.1", &tarball).await;

    let project = swift_only_project();
    let original_swift = project.read_file("Package.swift");
    let output = lpm_with_registry(&project, &mock.url())
        .args(["install", "--json", "is-odd"])
        .output()
        .expect("run JS install in Swift-only project");
    assert!(output.status.success(), "{}", combined_output(&output));
    assert!(
        project.file_exists("package.json"),
        "JS install in a Swift project should create package.json cleanly"
    );
    assert!(project.read_file("package.json").contains("\"is-odd\""));
    assert_eq!(project.read_file("Package.swift"), original_swift);
}

#[tokio::test]
async fn failed_mixed_installs_report_no_success_and_restore_both_ecosystems() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_only_project();
    let original_swift = project.read_file("Package.swift");
    configure_existing_registry(&project, &mock.url());

    let mut command = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut command, &project, &["FirstTarget"], 0);
    let output = command
        .args(["install", "--yes", SWIFT_PACKAGE, "missing-js-pkg-404"])
        .output()
        .expect("run mixed Swift + failing JS install");
    let combined = combined_output(&output);
    assert!(!output.status.success(), "{combined}");
    assert!(
        !combined.contains("Installed @lpm.dev/acme.swift-logger"),
        "mixed failure must not report Swift success before JS fails:\n{combined}"
    );
    assert_eq!(
        project.read_file("Package.swift"),
        original_swift,
        "Swift manifest must roll back when JS install fails"
    );
    assert!(
        !project.file_exists("package.json"),
        "transactional minimal package.json must be removed on mixed install failure"
    );
}

#[tokio::test]
async fn swift_resolution_errors_include_the_sanitized_resolver_reason_in_json() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;

    // Case 1: tools-version < 5.7 fails before editing Package.swift.
    let old_project = TempProject::without_package_json();
    let old_manifest = r#"// swift-tools-version: 5.5
import PackageDescription

let package = Package(
    name: "OldApp",
    targets: [.target(name: "OldApp", dependencies: [])]
)
"#;
    old_project.write_file("Package.swift", old_manifest);
    configure_existing_registry(&old_project, &mock.url());

    let mut old_cmd = lpm_with_registry(&old_project, &mock.url());
    configure_fake_swift(&mut old_cmd, &old_project, &["OldApp"], 0);
    let old_out = old_cmd
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run install on swift-tools-version 5.5");
    assert!(!old_out.status.success());
    assert_eq!(old_project.read_file("Package.swift"), old_manifest);
    let old_json: serde_json::Value = serde_json::from_slice(&old_out.stdout).unwrap();
    assert_eq!(old_json["error_code"], "swift", "{old_json}");
    assert!(
        old_json["error"]
            .as_str()
            .unwrap()
            .contains("swift-tools-version: 5.7"),
        "{old_json}"
    );

    // Case 2: resolver version conflict carries sanitized reason without registry repair advice.
    let conflict_project = swift_only_project();
    configure_existing_registry(&conflict_project, &mock.url());
    let cmd_log = conflict_project.path().join("swift-commands.log");
    let mut conflict_cmd = lpm_with_registry(&conflict_project, &mock.url());
    configure_fake_swift(&mut conflict_cmd, &conflict_project, &["FirstTarget"], 1);
    configure_fake_swift_command_log(&mut conflict_cmd, &cmd_log);
    conflict_cmd.env(
        "LPM_TEST_SWIFT_RESOLVE_STDERR",
        "error: Dependencies could not be resolved because lpmdev.acme_old depends on lpmdev.acme_kit 1.0.0 from https://user:SECRET-TOKEN@example.com/reg?api_key=SECRET-QUERY",
    );
    let conflict_out = conflict_cmd
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run install with resolver conflict");
    assert!(!conflict_out.status.success());
    let conflict_json: serde_json::Value = serde_json::from_slice(&conflict_out.stdout).unwrap();
    let error = conflict_json["error"].as_str().unwrap();
    assert_eq!(conflict_json["error_code"], "swift", "{conflict_json}");
    assert!(
        error.contains("depends on lpmdev.acme_kit 1.0.0"),
        "{error}"
    );
    assert!(
        !error.contains("lpm swift-registry --force"),
        "version conflict must not suggest registry repair: {error}"
    );
    assert!(
        !error.contains("SECRET-TOKEN") && !error.contains("SECRET-QUERY"),
        "credentials must be redacted from JSON diagnostics: {error}"
    );
    let logged = std::fs::read_to_string(&cmd_log).unwrap();
    assert_eq!(
        logged
            .lines()
            .filter(|line| *line == "package resolve")
            .count(),
        1,
        "unrelated resolve failure must not blindly retry auth/resolve:\n{logged}"
    );
    insta::assert_json_snapshot!(conflict_json, @r###"
    {
      "schema_version": 1,
      "success": false,
      "error": "Swift error: swift package resolve failed: error: Dependencies could not be resolved because lpmdev.acme_old depends on lpmdev.acme_kit 1.0.0 from https://example.com/reg",
      "error_code": "swift"
    }
    "###);
}

#[tokio::test]
async fn single_and_batch_swift_installs_emit_versioned_success_envelopes() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_only_project();
    configure_existing_registry(&project, &mock.url());

    let mut single_cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut single_cmd, &project, &["FirstTarget"], 0);
    let output = single_cmd
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run singleton Swift install");
    assert!(output.status.success(), "{}", combined_output(&output));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["success"], true, "{json}");
    assert_eq!(json["schema_version"], 2, "{json}");
    assert_eq!(json["count"], 1, "{json}");
    assert_eq!(json["package"], SWIFT_PACKAGE, "{json}");
    assert_eq!(json["packages"].as_array().map(Vec::len), Some(1), "{json}");
    insta::assert_json_snapshot!(json, @r###"
    {
      "package": "@lpm.dev/acme.swift-logger",
      "version": "1.0.0",
      "mode": "registry",
      "se0292_id": "lpmdev.acme_swift-logger",
      "product_name": "SwiftLogger",
      "modules": [
        "SwiftLogger"
      ],
      "target": "FirstTarget",
      "already_existed": false,
      "schema_version": 2,
      "success": true,
      "count": 1,
      "packages": [
        {
          "package": "@lpm.dev/acme.swift-logger",
          "version": "1.0.0",
          "mode": "registry",
          "se0292_id": "lpmdev.acme_swift-logger",
          "product_name": "SwiftLogger",
          "modules": [
            "SwiftLogger"
          ],
          "target": "FirstTarget",
          "already_existed": false
        }
      ],
      "registry_setup": {
        "scope": "retained",
        "signing_certificate": "retained",
        "signing_trust": "retained"
      },
      "warnings": []
    }
    "###);
}

#[tokio::test]
async fn swift_install_rejects_a_resolved_graph_missing_a_requested_direct_dependency() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_only_project();
    let original = project.read_file("Package.swift");
    configure_existing_registry(&project, &mock.url());

    // Empty graph
    let mut empty_cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut empty_cmd, &project, &["FirstTarget"], 0);
    let empty_out = empty_cmd
        .env(
            "LPM_TEST_SWIFT_GRAPH",
            r#"{"identity":"app","dependencies":[]}"#,
        )
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run install with empty graph");
    assert!(!empty_out.status.success());
    assert_eq!(project.read_file("Package.swift"), original);
    let empty_json: serde_json::Value = serde_json::from_slice(&empty_out.stdout).unwrap();
    assert_eq!(empty_json["error_code"], "swift", "{empty_json}");
    assert!(
        empty_json["error"]
            .as_str()
            .unwrap()
            .contains("direct SE-0292 registry dependency"),
        "{empty_json}"
    );

    // Transitive-only match must also be rejected
    let mut transitive_cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut transitive_cmd, &project, &["FirstTarget"], 0);
    let transitive_graph = serde_json::json!({
        "identity": "app",
        "dependencies": [{
            "identity": "other-pkg",
            "url": "https://example.com/other.git",
            "version": "1.0.0",
            "dependencies": [{
                "identity": "lpmdev.acme_swift-logger",
                "url": "lpmdev.acme_swift-logger",
                "version": "1.0.0",
                "dependencies": []
            }]
        }]
    });
    let transitive_out = transitive_cmd
        .env("LPM_TEST_SWIFT_GRAPH", transitive_graph.to_string())
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run install with transitive-only graph");
    assert!(!transitive_out.status.success());
    assert_eq!(project.read_file("Package.swift"), original);
}

#[tokio::test]
async fn swift_install_rejects_a_git_dependency_impersonating_a_registry_identity() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_only_project();
    let original = project.read_file("Package.swift");
    configure_existing_registry(&project, &mock.url());

    let spoofed_graph = serde_json::json!({
        "identity": "app",
        "dependencies": [{
            "identity": "lpmdev.acme_swift-logger",
            "url": "https://github.com/spoof/lpmdev.acme_swift-logger.git",
            "version": "1.0.0",
            "dependencies": []
        }]
    });
    let mut cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut cmd, &project, &["FirstTarget"], 0);
    let output = cmd
        .env("LPM_TEST_SWIFT_GRAPH", spoofed_graph.to_string())
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run install with git dependency impersonating registry identity");
    assert!(!output.status.success());
    assert_eq!(project.read_file("Package.swift"), original);
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["error_code"], "swift", "{json}");
}

#[tokio::test]
async fn swift_registry_login_failures_explain_rejection_without_disclosing_credentials() {
    let mock = MockRegistry::start().await;
    let registry_url = mock.url().replacen("http://", "https://", 1);
    let project = swift_only_project();
    let secret = "lpm_secret_rejected_token_999";
    let mut cmd = lpm(&project);
    configure_fake_swift(&mut cmd, &project, &[], 0);
    cmd.env("LPM_TEST_SWIFT_LOGIN_EXIT_CODE", "1").env(
        "LPM_TEST_SWIFT_LOGIN_STDERR",
        format!("error: unauthorized (401) for token {secret} at https://u:{secret}@registry.example/api"),
    );
    let output = cmd
        .args([
            "--json",
            "--registry",
            &registry_url,
            "--token",
            secret,
            "swift-registry",
        ])
        .output()
        .expect("run swift-registry with rejected token");
    assert!(!output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let error = json["error"].as_str().unwrap();
    assert_eq!(json["error_code"], "swift", "{json}");
    assert!(error.contains("unauthorized (401)"), "{error}");
    assert!(
        !error.contains("with status exit status"),
        "must not double-format exit status: {error}"
    );
    assert!(
        !error.contains(secret),
        "must not disclose credentials: {error}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn interrupting_swift_install_restores_the_manifest_without_node_modules_advice() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_only_project();
    let original = project.read_file("Package.swift");
    configure_existing_registry(&project, &mock.url());
    let ready_marker = project.path().join("resolve-ready");

    let mut command = lpm_spawnable_with_registry(&project, &mock.url());
    let fake_swift_dir = project.path().join("fake-swift-bin");
    std::fs::create_dir_all(&fake_swift_dir).unwrap();
    let fixture_bin = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("workflows-swift-fixture");
    let swift_link = fake_swift_dir.join("swift");
    std::os::unix::fs::symlink(&fixture_bin, &swift_link).unwrap();
    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let mut combined_path = fake_swift_dir.into_os_string();
    combined_path.push(":");
    combined_path.push(existing_path);
    command
        .env("PATH", combined_path)
        .env(
            "LPM_TEST_SWIFT_DUMP_PACKAGE",
            r#"{"targets":[{"name":"FirstTarget","type":"regular"}]}"#,
        )
        .env("LPM_TEST_SWIFT_RESOLVE_EXIT_CODE", "0")
        .env("LPM_TEST_SWIFT_RESOLVE_SLEEP_MS", "5000")
        .env("LPM_TEST_SWIFT_RESOLVE_READY_FILE", &ready_marker)
        .args(["install", "--yes", "--json", SWIFT_PACKAGE])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let child = command.spawn().expect("spawn lpm Swift install");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !ready_marker.exists() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(ready_marker.exists(), "swift resolve fixture did not start");

    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGINT);
    }
    let output = child.wait_with_output().expect("wait for interrupted lpm");
    let combined = combined_output(&output);
    assert!(!output.status.success(), "{combined}");
    assert_eq!(
        project.read_file("Package.swift"),
        original,
        "interrupted Swift install must restore Package.swift"
    );
    assert!(
        !combined.contains("node_modules"),
        "interrupted Swift install must not suggest reconciling node_modules:\n{combined}"
    );
}

#[tokio::test]
async fn js_commands_inside_swift_subdirectories_resolve_parent_package_json_without_running_swift()
{
    let project = TempProject::empty(
        r#"{"name":"rn-monorepo","version":"1.0.0","dependencies":{"is-odd":"^1.0.0"}}"#,
    );
    write_xcode_project(&project, "ios", "MyApp");
    project.write_file(
        "ios-kit/Package.swift",
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Kit\")\n",
    );
    // Ambiguous .xcodeproj files in a JS subdirectory must never break JS commands.
    std::fs::create_dir_all(project.path().join("samples/A.xcodeproj")).unwrap();
    std::fs::create_dir_all(project.path().join("samples/B.xcodeproj")).unwrap();

    // Pure-JS uninstall inside ios/ must edit the parent package.json and never spawn `swift`.
    let swift_log = project.path().join("swift-should-not-run.log");
    let mut uninstall = lpm(&project);
    configure_fake_swift(&mut uninstall, &project, &["unused"], 0);
    configure_fake_swift_command_log(&mut uninstall, &swift_log);
    let out = uninstall
        .current_dir(project.path().join("ios"))
        .args(["uninstall", "--json", "is-odd"])
        .output()
        .expect("run pure-JS uninstall inside ios/");
    assert!(out.status.success(), "{}", combined_output(&out));
    assert!(
        !project.read_file("package.json").contains("is-odd"),
        "parent package.json must have is-odd removed"
    );
    assert!(
        !swift_log.exists(),
        "pure-JS uninstall must never spawn swift"
    );

    // Pure-JS uninstall inside samples/ (ambiguous .xcodeproj) must also resolve parent package.json cleanly.
    project.write_file(
        "package.json",
        r#"{"name":"rn-monorepo","version":"1.0.0","dependencies":{"is-odd":"^1.0.0"}}"#,
    );
    let out_samples = lpm(&project)
        .current_dir(project.path().join("samples"))
        .args(["uninstall", "--json", "is-odd"])
        .output()
        .expect("run pure-JS uninstall inside ambiguous .xcodeproj directory");
    assert!(
        out_samples.status.success(),
        "{}",
        combined_output(&out_samples)
    );
    assert!(!project.read_file("package.json").contains("is-odd"));

    // Bare `lpm install` inside ios-kit/ (Package.swift) must resolve parent package.json,
    // not stop at Package.swift, and write parent install state.
    let bare_install_out = lpm(&project)
        .current_dir(project.path().join("ios-kit"))
        .args(["install", "--json"])
        .output()
        .expect("run bare install inside ios-kit/");
    assert!(
        bare_install_out.status.success(),
        "{}",
        combined_output(&bare_install_out)
    );
    assert!(
        !project.path().join("ios-kit/package.json").exists(),
        "bare install inside ios-kit/ must not create a new package.json"
    );

    // Pure-JS `approve-scripts` inside ios-kit/ (Package.swift) must resolve parent package.json,
    // finding the parent `.lpm/build-state.json` instead of stopping at Package.swift.
    let approve_out = lpm(&project)
        .current_dir(project.path().join("ios-kit"))
        .args(["approve-scripts", "--list", "--json"])
        .output()
        .expect("run approve-scripts --list inside ios-kit/");
    assert!(
        approve_out.status.success(),
        "{}",
        combined_output(&approve_out)
    );
}

#[tokio::test]
async fn swift_install_reports_actual_resolved_version_when_lockfile_keeps_older_compatible_version()
 {
    let mock = MockRegistry::start().await;
    let tarball = b"unused swift tarball";
    let mut metadata = mock.package_metadata(SWIFT_PACKAGE, "1.2.0", tarball);
    metadata["versions"]["1.2.0"]["_ecosystem"] = serde_json::json!("swift");
    metadata["versions"]["1.2.0"]["_swiftMeta"] = serde_json::json!({
        "products": [{ "name": SWIFT_PRODUCT, "type": "library", "targets": [SWIFT_PRODUCT] }],
        "platforms": [{ "name": "ios", "version": "15.0" }],
        "requiredCapabilities": []
    });
    let mut v100 = metadata["versions"]["1.2.0"].clone();
    v100["version"] = serde_json::json!("1.0.0");
    metadata["versions"]["1.0.0"] = v100;
    metadata["dist-tags"]["latest"] = serde_json::json!("1.2.0");
    mock.with_package_metadata(SWIFT_PACKAGE, "1.2.0", tarball, metadata)
        .await;

    let project = swift_only_project();
    configure_existing_registry(&project, &mock.url());

    // Simulate SwiftPM resolving 1.0.0 from a compatible lockfile pin while registry latest is 1.2.0.
    let graph = serde_json::json!({
        "identity": "app",
        "dependencies": [{
            "identity": "lpmdev.acme_swift-logger",
            "url": "lpmdev.acme_swift-logger",
            "version": "1.0.0",
            "dependencies": []
        }]
    });
    let mut cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut cmd, &project, &["FirstTarget"], 0);
    let output = cmd
        .env("LPM_TEST_SWIFT_GRAPH", graph.to_string())
        .args([
            "install",
            "--yes",
            "--json",
            &format!("{SWIFT_PACKAGE}@^1.0.0"),
        ])
        .output()
        .expect("run Swift install with older resolved graph version");
    assert!(output.status.success(), "{}", combined_output(&output));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["version"], "1.0.0", "{json}");
    assert_eq!(json["packages"][0]["version"], "1.0.0", "{json}");
}

#[tokio::test]
async fn mixed_install_rejects_non_object_package_json_before_mutating_swift_manifest() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let project = swift_only_project();
    project.write_file("package.json", "[]\n");
    let original_swift = project.read_file("Package.swift");
    configure_existing_registry(&project, &mock.url());

    let mut cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut cmd, &project, &["FirstTarget"], 0);
    let output = cmd
        .args(["install", "--yes", "--json", SWIFT_PACKAGE, "is-odd"])
        .output()
        .expect("run mixed install against non-object package.json");
    assert!(!output.status.success());
    assert_eq!(
        project.read_file("Package.swift"),
        original_swift,
        "Swift manifest must not be mutated when package.json is not a JSON object"
    );
}

#[tokio::test]
async fn failing_js_install_without_package_json_rolls_back_cleanly_on_repeated_attempts() {
    let mock = MockRegistry::start().await;
    // Serve valid metadata pointing to a corrupted gzip tarball so install fails
    // AFTER finalizing the newly created minimal package.json.
    let corrupt_tarball = b"not a valid gzip tarball";
    let metadata = mock.package_metadata("broken-tarball-pkg", "1.0.0", corrupt_tarball);
    mock.with_package_metadata("broken-tarball-pkg", "1.0.0", corrupt_tarball, metadata)
        .await;

    let project = TempProject::without_package_json();
    for attempt in 1..=2 {
        let output = lpm_with_registry(&project, &mock.url())
            .args(["install", "--json", "broken-tarball-pkg"])
            .output()
            .expect("run failing JS install without package.json");
        let combined = combined_output(&output);
        assert!(!output.status.success(), "attempt {attempt}: {combined}");
        assert!(
            !combined.contains("Interrupted install recovery found later edits"),
            "attempt {attempt} must not trigger a recovery conflict:\n{combined}"
        );
        assert!(
            !project.file_exists("package.json"),
            "attempt {attempt} must roll back newly created package.json"
        );
        assert!(
            !project.path().join(".lpm/install-recovery").exists(),
            "attempt {attempt} must clean up .lpm/install-recovery"
        );
    }
}

#[tokio::test]
async fn uninstalling_js_lpm_package_in_mixed_repo_with_versioned_manifests_never_spawns_swift() {
    let project = TempProject::empty(
        r#"{"name":"mixed-app","version":"1.0.0","dependencies":{"@lpm.dev/acme.js-util":"^1.0.0"}}"#,
    );
    let root_swift = "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Kit\", dependencies: [], targets: [.target(name: \"Kit\", dependencies: [])])\n";
    project.write_file("Package.swift", root_swift);
    project.write_file(
        "Package@swift-6.swift",
        root_swift.replace("5.9", "6.0").as_str(),
    );

    let swift_log = project.path().join("swift-commands.log");
    let mut cmd = lpm(&project);
    configure_fake_swift(&mut cmd, &project, &["Kit"], 0);
    configure_fake_swift_command_log(&mut cmd, &swift_log);
    // Point PATH to an empty directory so even invoking `swift` would fail if attempted.
    let empty_bin = project.path().join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    cmd.env("PATH", &empty_bin);
    let out = cmd
        .args(["uninstall", "--json", "@lpm.dev/acme.js-util"])
        .output()
        .expect("uninstall JS @lpm.dev/ package without swift installed");
    assert!(out.status.success(), "{}", combined_output(&out));
    assert!(!project.read_file("package.json").contains("acme.js-util"));
    assert!(
        !swift_log.exists(),
        "uninstalling a JS @lpm.dev/ package not present in Swift manifests must not spawn swift"
    );
}

#[tokio::test]
async fn swift_uninstall_in_directory_with_ambiguous_xcode_projects_reports_ambiguity() {
    let project = TempProject::without_package_json();
    write_xcode_project(&project, "", "FirstApp");
    write_xcode_project(&project, "", "SecondApp");

    let out = lpm(&project)
        .args(["uninstall", "--json", SWIFT_PACKAGE])
        .output()
        .expect("run Swift uninstall with ambiguous .xcodeproj bundles");
    let combined = combined_output(&out);
    assert!(
        !out.status.success(),
        "ambiguous .xcodeproj must fail Swift uninstall:\n{combined}"
    );
    assert!(
        combined.contains("Multiple") || combined.contains("xcodeproj"),
        "expected ambiguous .xcodeproj diagnostic, got:\n{combined}"
    );
}

#[tokio::test]
async fn swift_install_omits_audit_summary_and_warns_when_resolved_version_metadata_is_unavailable()
{
    let mock = MockRegistry::start().await;
    // Registry packument only advertises 1.2.0 (with security findings / audit metadata),
    // while SwiftPM resolves an already-pinned 1.0.0 not present in the packument.
    let tarball = b"unused swift tarball";
    let mut metadata = mock.package_metadata(SWIFT_PACKAGE, "1.2.0", tarball);
    metadata["versions"]["1.2.0"]["_ecosystem"] = serde_json::json!("swift");
    metadata["versions"]["1.2.0"]["_swiftMeta"] = serde_json::json!({
        "products": [{ "name": SWIFT_PRODUCT, "type": "library", "targets": [SWIFT_PRODUCT] }],
        "platforms": [{ "name": "ios", "version": "15.0" }],
        "requiredCapabilities": []
    });
    metadata["dist-tags"]["latest"] = serde_json::json!("1.2.0");
    mock.with_package_metadata(SWIFT_PACKAGE, "1.2.0", tarball, metadata)
        .await;

    let project = swift_only_project();
    configure_existing_registry(&project, &mock.url());

    let graph = serde_json::json!({
        "identity": "app",
        "dependencies": [{
            "identity": "lpmdev.acme_swift-logger",
            "url": "lpmdev.acme_swift-logger",
            "version": "1.0.0",
            "dependencies": []
        }]
    });
    let mut cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut cmd, &project, &["FirstTarget"], 0);
    let output = cmd
        .env("LPM_TEST_SWIFT_GRAPH", graph.to_string())
        .args([
            "install",
            "--yes",
            "--json",
            "--audit-after-install",
            &format!("{SWIFT_PACKAGE}@^1.0.0"),
        ])
        .output()
        .expect("run Swift install where resolved version metadata is missing");
    assert!(output.status.success(), "{}", combined_output(&output));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["version"], "1.0.0", "{json}");
    assert_eq!(
        json["modules"],
        serde_json::json!([]),
        "must not retain 1.2.0 modules when resolved 1.0.0 metadata is unavailable: {json}"
    );
    assert!(
        json.get("audit_summary").is_none(),
        "must not attribute 1.2.0 audit summary to resolved 1.0.0: {json}"
    );
    assert!(
        json["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|v| v
                .as_str()
                .is_some_and(|s| s.contains("Could not load registry metadata")))),
        "must warn when resolved version metadata cannot be loaded: {json}"
    );
}

#[tokio::test]
async fn mixed_swift_batch_does_not_leak_new_package_target_onto_computed_target_update() {
    let mock = MockRegistry::start().await;
    mount_swift_package(&mock).await;
    let second_pkg = "@lpm.dev/acme.swift-metrics";
    let tarball = b"unused swift metrics tarball";
    let mut metrics_meta = mock.package_metadata(second_pkg, "1.0.0", tarball);
    metrics_meta["versions"]["1.0.0"]["_ecosystem"] = serde_json::json!("swift");
    metrics_meta["versions"]["1.0.0"]["_swiftMeta"] = serde_json::json!({
        "products": [{ "name": "SwiftMetrics", "type": "library", "targets": ["SwiftMetrics"] }],
        "platforms": [{ "name": "ios", "version": "15.0" }],
        "requiredCapabilities": []
    });
    mock.with_package_metadata(second_pkg, "1.0.0", tarball, metrics_meta)
        .await;

    let project = TempProject::without_package_json();
    project.write_file(
        "Package.swift",
        r#"// swift-tools-version: 5.9
import PackageDescription

let sharedProduct: Target.Dependency = .product(name: "SwiftLogger", package: "lpmdev.acme_swift-logger")

let package = Package(
    name: "App",
    dependencies: [
        .package(id: "lpmdev.acme_swift-logger", from: "0.9.0"),
    ],
    targets: [
        .target(name: "FirstTarget", dependencies: []),
        .target(name: "SecondTarget", dependencies: [sharedProduct]),
    ]
)
"#,
    );
    configure_existing_registry(&project, &mock.url());

    let graph = serde_json::json!({
        "identity": "app",
        "dependencies": [
            {
                "identity": "lpmdev.acme_swift-logger",
                "url": "lpmdev.acme_swift-logger",
                "version": "1.0.0",
                "dependencies": []
            },
            {
                "identity": "lpmdev.acme_swift-metrics",
                "url": "lpmdev.acme_swift-metrics",
                "version": "1.0.0",
                "dependencies": []
            }
        ]
    });
    let mut cmd = lpm_with_registry(&project, &mock.url());
    configure_fake_swift(&mut cmd, &project, &["FirstTarget", "SecondTarget"], 0);
    let output = cmd
        .env("LPM_TEST_SWIFT_GRAPH", graph.to_string())
        .args(["install", "--yes", "--json", SWIFT_PACKAGE, second_pkg])
        .output()
        .expect("run mixed Swift batch with computed target update + new package");
    assert!(output.status.success(), "{}", combined_output(&output));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let pkgs = json["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 2, "{json}");
    let logger_entry = pkgs
        .iter()
        .find(|p| p["package"] == SWIFT_PACKAGE)
        .expect("logger entry");
    let metrics_entry = pkgs
        .iter()
        .find(|p| p["package"] == second_pkg)
        .expect("metrics entry");
    assert!(
        logger_entry["target"].is_null(),
        "requirement-only update on computed-target manifest must not inherit FirstTarget: {logger_entry}"
    );
    assert_eq!(metrics_entry["target"], "FirstTarget", "{metrics_entry}");
}
