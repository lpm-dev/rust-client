#![allow(dead_code)]

//! Test harness for the workflow tier — the **default** location for any
//! new end-to-end test that exercises a CLI command surface.
//!
//! Provides `TempProject` (fixture copying + environment isolation) and
//! `lpm()` (pre-configured `assert_cmd::Command` for the real binary),
//! plus `MockRegistry` (wiremock-backed) under `mock_registry`.
//!
//! # Where new tests go (test tier discipline)
//!
//! - **Default — workflow tier** (`tests/workflows/tests/<feature>.rs`):
//!   any test that exercises a multi-step user flow through the CLI.
//!   Use [`TempProject`] + [`lpm`] + `MockRegistry` from this module.
//!   Test names must be falsifiable behavior claims — never phase
//!   numbers, audit round IDs, or ticket codes.
//!
//! - **Cli-binary** (`crates/lpm-cli/tests/`): only for cases that
//!   genuinely cannot live here — TTY/stdin interactive paths,
//!   global-install state mutation (`~/.lpm/global/`), parser/schema
//!   corpora, intentionally minimal binary-surface repros. Every
//!   file in that tier must justify its placement in a header
//!   docstring. If you're tempted to drop a test there because
//!   "it's just easier to copy `CommandOutput`," it belongs here
//!   instead.
//!
//! - **Integration** (`tests/integration/tests/`): cross-crate local
//!   pipelines that don't need a binary or HOME isolation.
//!
//! - **Unit** (inline `#[cfg(test)]`): private helpers, pure logic,
//!   internal invariants. **Not** command-behavior or CLI-contract
//!   regressions — those go here in the workflow tier.
//!
//! # JSON contracts
//!
//! Every `--json` command surface gets an `insta::assert_json_snapshot!`
//! envelope test (with redactions for temp paths, mock URLs, timestamps).
//! Where the contract is more than shape (stable doctor codes, error
//! code strings), keep semantic field assertions alongside the snapshot.

pub mod assertions;
pub mod auth_state;
pub mod build_state;
pub mod fault_registry;
pub mod libc_native;
pub mod lpm_dependency_advisory;
pub mod mock_registry;
pub mod platform_skipped_optional;
pub mod request_gate;
pub mod single_use_oidc;
pub mod source_recovery;
pub mod terminal;
pub mod tls_front;
pub mod tool_fixtures;
pub mod verdaccio;
pub mod verdaccio_proxy;

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

pub const LOCK_CONTENTION_MARKER_ENV: &str = "LPM_TEST_LOCK_CONTENTION_MARKER";
pub const VALID_TEST_INTEGRITY: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";

pub fn finalize_exact_lockfile_fixture(
    lockfile: &mut lpm_lockfile::Lockfile,
    roots: &[(&str, &str, &str)],
) {
    for (index, package) in lockfile.packages.iter_mut().enumerate() {
        let source = package.source.as_deref().unwrap_or("registry+unknown");
        let context = format!("fixture/{index}/{}/{}", package.name, package.version);
        package.instance_id = Some(lpm_common::PackageInstanceId::derive(
            &package.name,
            &package.version,
            source,
            &context,
        ));
        package.dependency_targets.clear();
        package.peer_targets.clear();
    }

    let package_snapshot = lockfile.packages.clone();
    for package in &mut lockfile.packages {
        for dependency in &package.dependencies {
            let separator = dependency
                .rfind('@')
                .unwrap_or_else(|| panic!("malformed fixture dependency {dependency:?}"));
            let local_name = &dependency[..separator];
            let target_value = &dependency[separator + 1..];
            let target_name = package
                .alias_dependencies
                .iter()
                .find_map(|alias| (alias[0] == local_name).then_some(alias[1].as_str()))
                .unwrap_or(local_name);
            let target = unique_fixture_target(&package_snapshot, target_name, target_value);
            package
                .dependency_targets
                .insert(local_name.to_string(), target);
        }
        for peer in &package.peer_edges {
            let target = unique_fixture_target(
                &package_snapshot,
                &peer.target_name,
                peer.target_wrapper_id
                    .as_deref()
                    .unwrap_or(&peer.target_version),
            );
            package.peer_targets.insert(peer.local_name.clone(), target);
        }
    }

    lockfile.root_resolutions.clear();
    for &(local_name, package_name, version) in roots {
        let matches = lockfile
            .packages
            .iter()
            .filter(|package| package.name == package_name && package.version == version)
            .collect::<Vec<_>>();
        let [package] = matches.as_slice() else {
            panic!(
                "fixture root {local_name:?} must select one {package_name}@{version}; found {}",
                matches.len(),
            );
        };
        lockfile.root_resolutions.insert(
            local_name.to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: package.instance_id,
                package: package.name.clone(),
                version: package.version.clone(),
                source: package.source.clone(),
            },
        );
    }

    lockfile.packages.sort_unstable_by(|left, right| {
        let left_key = left.package_key();
        let right_key = right.package_key();
        left_key
            .name
            .cmp(&right_key.name)
            .then_with(|| left_key.version.cmp(&right_key.version))
            .then_with(|| left_key.source_id.cmp(&right_key.source_id))
            .then_with(|| left.instance_id.cmp(&right.instance_id))
    });
}

fn unique_fixture_target(
    packages: &[lpm_lockfile::LockedPackage],
    target_name: &str,
    target_value: &str,
) -> lpm_common::PackageInstanceId {
    let matches = packages
        .iter()
        .filter(|candidate| {
            if candidate.name != target_name {
                return false;
            }
            match candidate.source_kind() {
                Some(Ok(lpm_lockfile::Source::Registry { .. })) | None => {
                    candidate.version == target_value
                }
                Some(Ok(source)) => source.source_id() == target_value,
                Some(Err(_)) => false,
            }
        })
        .collect::<Vec<_>>();
    let [target] = matches.as_slice() else {
        panic!(
            "fixture edge must select one {target_name}@{target_value}; found {}",
            matches.len(),
        );
    };
    target
        .instance_id
        .expect("fixture package instance assigned")
}

/// A temporary project directory copied from a fixture, with fully isolated
/// HOME, store, cache, and config directories.
///
/// All environment variables that could leak the developer's global state
/// are overridden. The project is deleted on drop.
pub struct TempProject {
    /// The project directory (contains package.json, etc.)
    dir: TempDir,
    /// Isolated HOME directory
    home: TempDir,
    /// The mock that serves registry.npmjs.org for this project: the one it
    /// last targeted. Plain commands use it too, as every command on a
    /// machine reaches the same npm registry.
    npm_registry: std::sync::Mutex<Option<String>>,
}

/// On Windows a sandboxed script runs under an identity the machine keeps,
/// with access to folders outside the project and its home, such as
/// Node's. The home records what each identity was given, and nothing
/// takes it back once the home is deleted, so it is taken back first.
#[cfg(target_os = "windows")]
impl Drop for TempProject {
    fn drop(&mut self) {
        let records = self
            .home()
            .join(".lpm")
            .join("sandbox")
            .join("appcontainers");
        let Ok(entries) = std::fs::read_dir(&records) else {
            return;
        };
        let Some(helper) = locate_test_sandbox_helper() else {
            return;
        };
        // A run's helper records its identity once it holds it, and its
        // grants once it has made its profile, so either file names one.
        let names: std::collections::BTreeSet<String> = entries
            .flatten()
            .filter_map(|entry| {
                let file_name = entry.file_name();
                let file_name = file_name.to_str()?;
                file_name
                    .strip_suffix(".grants.json")
                    .or_else(|| file_name.strip_suffix(".identity.json"))
                    .map(str::to_owned)
            })
            .collect();
        for name in names {
            let cleanup = std::process::Command::new(&helper)
                .arg("--protocol-version")
                .arg(lpm_sandbox::helper_protocol::PROTOCOL_VERSION.to_string())
                .arg("--appcontainer-name")
                .arg(&name)
                .arg("--grant-record")
                .arg(records.join(format!("{name}.grants.json")))
                .args(["--revoke-only", "--delete-appcontainer-profile"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            let Ok(mut cleanup) = cleanup else {
                continue;
            };
            // A helper the test left running holds its identity, and the
            // cleanup waits for it. The test ends all the same.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while matches!(cleanup.try_wait(), Ok(None)) {
                if std::time::Instant::now() >= deadline {
                    let _ = cleanup.kill();
                    let _ = cleanup.wait();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
}

impl TempProject {
    /// Create a new TempProject by copying a fixture directory.
    ///
    /// Fixture name maps to `tests/fixtures/{name}/` relative to the
    /// workspace root.
    pub fn from_fixture(fixture_name: &str) -> Self {
        let fixture_src = fixture_path(fixture_name);
        assert!(
            fixture_src.exists(),
            "fixture not found: {}",
            fixture_src.display()
        );

        let dir = TempDir::new().expect("failed to create temp project dir");
        let home = TempDir::new().expect("failed to create temp home dir");

        // Recursively copy the fixture into the temp directory
        copy_dir_recursive(&fixture_src, dir.path());

        TempProject {
            dir,
            home,
            npm_registry: std::sync::Mutex::default(),
        }
    }

    /// Create an empty project with just a package.json.
    pub fn empty(package_json: &str) -> Self {
        let project = Self::without_package_json();
        std::fs::write(project.path().join("package.json"), package_json)
            .expect("failed to write package.json");
        project
    }

    /// Create a folder that holds no project, for a command that must say
    /// it found none.
    pub fn without_package_json() -> Self {
        TempProject {
            dir: TempDir::new().expect("failed to create temp project dir"),
            home: TempDir::new().expect("failed to create temp home dir"),
            npm_registry: std::sync::Mutex::default(),
        }
    }

    /// Keep filesystem-denial fixtures outside the system temporary directory.
    pub fn empty_in(parent: &Path, package_json: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("lpm-workflow-")
            .tempdir_in(parent)
            .expect("create project outside system temp");
        let home = TempDir::new().expect("create isolated home");
        std::fs::write(dir.path().join("package.json"), package_json).unwrap();
        TempProject {
            dir,
            home,
            npm_registry: std::sync::Mutex::default(),
        }
    }

    /// Path to the project directory.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The npm global configuration file every command for the project
    /// reads. It doesn't exist until a test writes it.
    pub fn npm_global_config(&self) -> PathBuf {
        self.home.path().join("global.npmrc")
    }

    fn use_npm_registry(&self, registry_url: &str) {
        *self
            .npm_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(registry_url.to_owned());
    }

    fn npm_registry(&self) -> String {
        self.npm_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| UNREACHABLE_NPM_REGISTRY_URL.to_owned())
    }

    /// Path to the isolated HOME directory.
    pub fn home(&self) -> &Path {
        self.home.path()
    }

    /// Path to the isolated LPM store directory (inside HOME).
    pub fn store_dir(&self) -> PathBuf {
        self.home.path().join(".lpm").join("store")
    }

    /// Path to the isolated LPM cache directory (inside HOME).
    pub fn cache_dir(&self) -> PathBuf {
        self.home.path().join(".lpm").join("cache")
    }

    /// Read a file from the project directory.
    pub fn read_file(&self, rel_path: &str) -> String {
        let path = self.dir.path().join(rel_path);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
    }

    /// Check if a file exists in the project directory.
    pub fn file_exists(&self, rel_path: &str) -> bool {
        self.dir.path().join(rel_path).exists()
    }

    /// Write a file into the project directory.
    pub fn write_file(&self, rel_path: &str, content: &str) {
        let path = self.dir.path().join(rel_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(&path, content)
            .unwrap_or_else(|e| panic!("failed to write {}: {e}", path.display()));
    }

    /// Finish a native watch fixture's disk write before awaiting notifications.
    pub fn write_file_and_sync(&self, rel_path: &str, content: &str) {
        self.write_file(rel_path, content);
        let path = self.path().join(rel_path);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|file| file.sync_all())
            .unwrap_or_else(|error| panic!("failed to sync {}: {error}", path.display()));
    }

    /// Write a credential-bearing file with owner-only permissions on Unix.
    pub fn write_private_file(&self, rel_path: &str, content: &str) {
        let path = self.dir.path().join(rel_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        write_private_file(&path, content);
    }
}

pub fn write_private_file(path: &Path, content: impl AsRef<[u8]>) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(path)
        .unwrap_or_else(|e| panic!("failed to open {}: {e}", path.display()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("failed to restrict {}: {e}", path.display()));
    }

    file.write_all(content.as_ref())
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", path.display()));
}

/// Build a two-member workspace whose root lockfile stores disjoint importer
/// projections. Both package manifests are also present below the selected
/// member's node_modules directory so command tests prove isolation comes from
/// the lockfile projection rather than missing local metadata.
pub fn workspace_projection_project() -> TempProject {
    const VALID_TEST_INTEGRITY: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    let project = TempProject::empty(
        r#"{
            "name": "projection-workspace",
            "version": "1.0.0",
            "private": true,
            "workspaces": ["packages/*"]
        }"#,
    );
    project.write_file(
        "packages/app/package.json",
        r#"{
            "name": "projection-app",
            "version": "1.0.0",
            "license": "MIT",
            "dependencies": { "app-only": "1.0.0" }
        }"#,
    );
    project.write_file(
        "packages/sibling/package.json",
        r#"{
            "name": "projection-sibling",
            "version": "1.0.0",
            "dependencies": { "sibling-only": "1.0.0" }
        }"#,
    );

    let source = "registry+https://registry.npmjs.org";
    let package = |name: &str, importer: &str| {
        let instance_id = lpm_common::PackageInstanceId::derive(name, "1.0.0", source, importer);
        (
            lpm_lockfile::LockedPackage {
                instance_id: Some(instance_id),
                name: name.to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
                integrity: Some(VALID_TEST_INTEGRITY.to_string()),
                ..Default::default()
            },
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: name.to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
            },
        )
    };
    let (app_package, app_root) = package("app-only", "packages/app/app-only");
    let mut app = lpm_lockfile::Lockfile::new();
    app.add_package(app_package);
    app.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                "app-only".to_string(),
                "1.0.0".to_string(),
            )]),
            ..Default::default()
        },
    );
    app.root_resolutions
        .insert("app-only".to_string(), app_root);
    let (sibling_package, sibling_root) = package("sibling-only", "packages/sibling/sibling-only");
    let mut sibling = lpm_lockfile::Lockfile::new();
    sibling.add_package(sibling_package);
    sibling.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                "sibling-only".to_string(),
                "1.0.0".to_string(),
            )]),
            ..Default::default()
        },
    );
    sibling
        .root_resolutions
        .insert("sibling-only".to_string(), sibling_root);

    let mut root = lpm_lockfile::Lockfile::new();
    root.absorb_importer("packages/app", app)
        .expect("absorb app importer");
    root.absorb_importer("packages/sibling", sibling)
        .expect("absorb sibling importer");
    root.write_all(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
        .expect("write root workspace lockfile");

    for (name, license) in [("app-only", "MIT"), ("sibling-only", "Apache-2.0")] {
        project.write_file(
            &format!("packages/app/node_modules/{name}/package.json"),
            &format!(
                r#"{{
                    "name": "{name}",
                    "version": "1.0.0",
                    "license": "{license}"
                }}"#
            ),
        );
    }

    project
}

pub async fn installed_manifest_dependency_graph(linker: &str) -> TempProject {
    use mock_registry::{MockRegistry, make_tarball_from_pkg_json};

    let registry = MockRegistry::start().await;
    for manifest in [
        serde_json::json!({
            "name": "manifest-parent",
            "version": "1.0.0",
            "license": "MIT",
            "dependencies": {
                "copyleft-leaf": "1.0.0",
                "multi-license": "1.0.0"
            },
            "optionalDependencies": {
                "platform-only-leaf": "1.0.0"
            }
        }),
        serde_json::json!({
            "name": "version-parent",
            "version": "1.0.0",
            "license": "MIT",
            "dependencies": {
                "missing-license-leaf": "1.0.0",
                "multi-license": "2.0.0"
            }
        }),
        serde_json::json!({
            "name": "copyleft-leaf",
            "version": "1.0.0",
            "license": "GPL-3.0-only"
        }),
        serde_json::json!({
            "name": "missing-license-leaf",
            "version": "1.0.0"
        }),
        serde_json::json!({
            "name": "platform-only-leaf",
            "version": "1.0.0",
            "license": "GPL-3.0-only",
            "cpu": ["wasm32"],
            "dependencies": {
                "optional-platform-runtime": "1.0.0"
            }
        }),
        serde_json::json!({
            "name": "optional-platform-runtime",
            "version": "1.0.0",
            "license": "GPL-3.0-only"
        }),
    ] {
        registry.with_manifest_package(manifest, &[]).await;
    }
    let multi_one = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "multi-license",
            "version": "1.0.0",
            "license": "Apache-2.0"
        }),
        &[],
    );
    let multi_two = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "multi-license",
            "version": "2.0.0",
            "license": "BSD-3-Clause"
        }),
        &[],
    );
    registry
        .with_full_package_metadata(
            "multi-license",
            "2.0.0",
            &[
                ("1.0.0", serde_json::json!({}), Some(multi_one)),
                ("2.0.0", serde_json::json!({}), Some(multi_two)),
            ],
        )
        .await;

    let project = TempProject::empty(
        r#"{
            "name": "installed-manifest-graph",
            "version": "1.0.0",
            "license": "MIT",
            "dependencies": {
                "manifest-parent": "1.0.0",
                "version-parent": "1.0.0"
            }
        }"#,
    );
    let output = lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--strict-peer-dependencies",
            "--linker",
            linker,
            "--no-security-summary",
            "--no-skills",
        ])
        .output()
        .expect("run manifest dependency graph install");
    assert!(
        output.status.success(),
        "{linker} manifest dependency graph install must succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        project.file_exists("node_modules/manifest-parent/package.json"),
        "direct dependency must be linked at project node_modules"
    );
    if linker == "hoisted" {
        assert!(
            project.file_exists("node_modules/copyleft-leaf/package.json"),
            "flat hoisted linker must hoist non-conflicting transitive dependency to root node_modules"
        );
    } else {
        assert!(
            !project.file_exists("node_modules/copyleft-leaf/package.json"),
            "transitive dependency must remain inside the virtual-store linker graph"
        );
    }
    assert!(
        !project.file_exists("node_modules/platform-only-leaf/package.json"),
        "platform-incompatible optional dependency must not be materialized"
    );
    let lockfile = lpm_lockfile::Lockfile::read_for_project(project.path())
        .expect("read installed manifest graph lockfile")
        .lockfile;
    for name in ["platform-only-leaf", "optional-platform-runtime"] {
        let package = lockfile
            .packages
            .iter()
            .find(|package| package.name == name)
            .unwrap_or_else(|| panic!("{name} must remain represented in the lockfile"));
        assert!(
            package.optional,
            "{name} must retain optional-only reachability in the lockfile"
        );
    }
    project
}

/// Whether this process can create symbolic links: always on Unix; on
/// Windows only with the symbolic-link right (Developer Mode or an elevated
/// shell), which store v1's per-file links need.
pub fn symlinks_available() -> bool {
    #[cfg(windows)]
    {
        static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            let dir = TempDir::new().expect("symlink probe tempdir");
            let target = dir.path().join("target");
            std::fs::write(&target, "").expect("symlink probe target");
            let available =
                std::os::windows::fs::symlink_file(&target, dir.path().join("link")).is_ok();
            if !available {
                eprintln!(
                    "note: this Windows user can't create symbolic links, so store v1 cases are skipped"
                );
            }
            available
        })
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// `versions` without store v1 where this process can't create the links it
/// makes (see [`symlinks_available`]).
pub fn store_versions(versions: &[&'static str]) -> Vec<&'static str> {
    versions
        .iter()
        .copied()
        .filter(|version| *version != "v1" || symlinks_available())
        .collect()
}

/// `path` as Node and most tools print it: without the `\\?\` prefix
/// Windows' canonical paths carry.
pub fn plain_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) => rest.to_string(),
        None => text.into_owned(),
    }
}

pub fn project_bin_path(project: &TempProject, name: &str) -> PathBuf {
    let bin_dir = project.path().join("node_modules").join(".bin");
    #[cfg(windows)]
    {
        bin_dir.join(format!("{name}.cmd"))
    }
    #[cfg(not(windows))]
    {
        bin_dir.join(name)
    }
}

/// Write a short-lived signed project unlock for workflow scenarios that
/// intentionally need to cross the security-approval boundary.
pub fn write_signed_unlock(project: &TempProject, scopes: &[&str]) {
    write_signed_unlock_for(project, project.path(), scopes);
}

/// Write a short-lived signed unlock for a workspace member or another
/// project directory that shares the fixture's isolated LPM home.
pub fn write_signed_unlock_for(project: &TempProject, project_dir: &Path, scopes: &[&str]) {
    use hmac::{KeyInit, Mac};

    let now = lpm_common::Timestamp::now();
    let project_root = std::fs::canonicalize(project_dir)
        .expect("canonicalize temp project")
        .to_string_lossy()
        .to_string();
    let payload = serde_json::json!({
        "schema_version": 1,
        "id": format!("unl_{}", now.unix_nanoseconds()),
        "target": "project",
        "project_root": project_root,
        "scopes": scopes,
        "limits": {},
        "issued_at": now.to_rfc3339(),
        "expires_at": (now + lpm_common::timestamp::Duration::minutes(10)).to_rfc3339(),
        "issuer": "user-presence",
    });

    let secret = [42u8; 32];
    let security_dir = project.home().join(".lpm/security");
    std::fs::create_dir_all(security_dir.join("unlocks")).expect("create security unlocks dir");
    std::fs::write(security_dir.join("signing-secret.hex"), hex::encode(secret))
        .expect("write security signing secret");

    let mut mac = HmacSha256::new_from_slice(&secret).expect("valid hmac secret");
    mac.update(&serde_json::to_vec(&payload).expect("serialize unlock payload"));
    let signature = hex::encode(mac.finalize().into_bytes());
    let envelope = serde_json::json!({
        "payload": payload,
        "signature": signature,
    });
    let unlock_id = envelope["payload"]["id"].as_str().unwrap();
    std::fs::write(
        security_dir
            .join("unlocks")
            .join(format!("{unlock_id}.json")),
        serde_json::to_string_pretty(&envelope).expect("serialize unlock envelope"),
    )
    .expect("write signed unlock");
}

pub fn write_npm_firewall_global_config(project: &TempProject, mode: &str) {
    write_npm_firewall_global_config_with_policies(project, mode, &[]);
}

/// Write `~/.lpm/config.toml` with a firewall mode and, when `policies` is
/// not empty, a `[firewall.npm.policies]` table.
pub fn write_npm_firewall_global_config_with_policies(
    project: &TempProject,
    mode: &str,
    policies: &[(&str, &str)],
) {
    let lpm_dir = project.home().join(".lpm");
    std::fs::create_dir_all(&lpm_dir).expect("create isolated lpm home");
    let mut config = format!("[firewall]\nmode = \"{mode}\"\n");
    if !policies.is_empty() {
        config.push_str("\n[firewall.npm.policies]\n");
        for (key, action) in policies {
            config.push_str(&format!("{key} = \"{action}\"\n"));
        }
    }
    std::fs::write(lpm_dir.join("config.toml"), config)
        .expect("write isolated npm firewall config");
}

pub fn write_lpm_proxy_npmrc(project: &TempProject, registry_url: &str) {
    let registry_url = registry_url.trim_end_matches('/');
    project.write_file(
        ".npmrc",
        &format!("registry={registry_url}/api/registry/\n"),
    );
}

/// Write the signed `lpm firewall bypass` rule store with `rules`, each a
/// stored rule object (`id`, `spec`, `scope`, `added_at`, …).
pub fn write_signed_firewall_bypass(project: &TempProject, rules: &[serde_json::Value]) {
    use hmac::{KeyInit, Mac};

    let security_dir = project.home().join(".lpm/security");
    std::fs::create_dir_all(&security_dir).expect("create security dir");
    let secret = [42u8; 32];
    std::fs::write(security_dir.join("signing-secret.hex"), hex::encode(secret))
        .expect("write security signing secret");
    let payload = serde_json::json!({
        "kind": "firewall-bypass",
        "schema_version": 1,
        "rules": rules,
    });
    let mut mac = HmacSha256::new_from_slice(&secret).expect("valid hmac secret");
    mac.update(&serde_json::to_vec(&payload).expect("serialize bypass payload"));
    let envelope = serde_json::json!({
        "payload": payload,
        "signature": hex::encode(mac.finalize().into_bytes()),
    });
    std::fs::write(
        security_dir.join("firewall-bypass.json"),
        serde_json::to_string_pretty(&envelope).expect("serialize bypass envelope"),
    )
    .expect("write signed firewall bypass store");
}

/// Write a signed approved machine posture with a specific typosquat
/// guard floor for workflow scenarios that intentionally exercise an
/// approved machine-wide typosquat setting.
pub fn write_signed_typosquat_guard_posture(project: &TempProject, typosquat_guard: &str) {
    write_signed_posture(project, typosquat_guard, &[], serde_json::Map::new());
}

pub fn write_signed_release_age_exclusion_posture(project: &TempProject, exclusions: &[&str]) {
    write_signed_posture(project, "default", exclusions, serde_json::Map::new());
}

/// Write a signed approved machine posture whose npm firewall mode and
/// approved `[firewall.npm.policies]` actions are `mode` and `policies`.
pub fn write_signed_firewall_posture(project: &TempProject, mode: &str, policies: &[(&str, &str)]) {
    let mut firewall = serde_json::Map::new();
    firewall.insert("firewall_mode".into(), serde_json::json!(mode));
    if !policies.is_empty() {
        firewall.insert(
            "firewall_policies".into(),
            serde_json::Value::Object(
                policies
                    .iter()
                    .map(|(key, action)| ((*key).to_string(), serde_json::json!(action)))
                    .collect(),
            ),
        );
    }
    write_signed_posture(project, "default", &[], firewall);
}

#[allow(dead_code)]
pub fn write_signed_exclusion_posture(
    project: &TempProject,
    release_age_excludes: &[&str],
    trust_policy_excludes: &[&str],
) {
    let mut extra = serde_json::Map::new();
    if !trust_policy_excludes.is_empty() {
        extra.insert(
            "trust_policy_exclude".to_string(),
            serde_json::json!(trust_policy_excludes),
        );
    }
    write_signed_posture(project, "default", release_age_excludes, extra);
}

fn write_signed_posture(
    project: &TempProject,
    typosquat_guard: &str,
    exclusions: &[&str],
    extra_fields: serde_json::Map<String, serde_json::Value>,
) {
    use hmac::{KeyInit, Mac};

    let security_dir = project.home().join(".lpm/security");
    std::fs::create_dir_all(&security_dir).expect("create security dir");
    let secret = [42u8; 32];
    std::fs::write(security_dir.join("signing-secret.hex"), hex::encode(secret))
        .expect("write security signing secret");

    let mut payload = serde_json::json!({
        "schema_version": 1,
        "updated_at": lpm_common::Timestamp::now().to_rfc3339(),
        "script_policy": "deny",
        "minimum_release_age_secs": 86400,
        "minimum_release_age_exclude": exclusions,
        "release_age_policy": "direct",
        "sandbox_mode": "default",
        "sandbox_allow_degraded": false,
        "sigstore_verify": "deny",
        "typosquat_guard": typosquat_guard,
    });
    payload
        .as_object_mut()
        .expect("posture payload is an object")
        .extend(extra_fields);
    let mut mac = HmacSha256::new_from_slice(&secret).expect("valid hmac secret");
    mac.update(&serde_json::to_vec(&payload).expect("serialize posture payload"));
    let envelope = serde_json::json!({
        "payload": payload,
        "signature": hex::encode(mac.finalize().into_bytes()),
    });
    std::fs::write(
        security_dir.join("approved-posture.json"),
        serde_json::to_string_pretty(&envelope).expect("serialize posture envelope"),
    )
    .expect("write signed approved posture");
}

/// Common interface for `assert_cmd::Command` and `std::process::Command`
/// so the workflow-tier env-isolation set can be applied uniformly to both.
///
/// Workflow tests default to `assert_cmd::Command` (via [`lpm`]) because
/// it's wait-only and ergonomic. Concurrency tests in
/// `install_concurrency.rs` need `Child::kill()`, which only
/// `std::process::Command::spawn()` exposes — they use [`lpm_spawnable`]
/// instead. Both helpers MUST apply identical env isolation; this trait
/// is what enforces that.
pub trait LpmEnvSink {
    fn set_env(&mut self, key: &str, value: &OsStr);
    fn remove_env(&mut self, key: &str);
}

impl LpmEnvSink for assert_cmd::Command {
    fn set_env(&mut self, key: &str, value: &OsStr) {
        self.env(key, value);
    }
    fn remove_env(&mut self, key: &str) {
        self.env_remove(key);
    }
}

impl LpmEnvSink for std::process::Command {
    fn set_env(&mut self, key: &str, value: &OsStr) {
        self.env(key, value);
    }
    fn remove_env(&mut self, key: &str) {
        self.env_remove(key);
    }
}

/// Apply the full workflow-tier env-isolation set to a command builder.
///
/// A local address that refuses connections, standing in for registry.npmjs.org.
const UNREACHABLE_NPM_REGISTRY_URL: &str = "http://127.0.0.1:9";

/// Shared by [`lpm`] and [`lpm_spawnable`] so the two helpers can't
/// drift. Every env knob below was added to fix a specific test-isolation
/// hole — keep the comments when editing this function.
fn apply_lpm_env<S: LpmEnvSink>(cmd: &mut S, project: &TempProject) {
    // Isolate HOME so keyring, config, store, cache all land in temp dir.
    // POSIX hosts route through `$HOME` for `dirs::home_dir()`; Windows
    // does NOT (it calls `SHGetKnownFolderPath(FOLDERID_Profile)`, which
    // ignores every env var and returns the real user profile from the
    // registry). The `LPM_HOME` override below is what actually isolates
    // lpm-rs on Windows — `LpmRoot::from_env` consults it first, before
    // any `dirs::home_dir()` fallback fires. Keep both: `HOME` keeps
    // POSIX paths working without forcing every test to opt into
    // `LPM_HOME`, and `LPM_HOME` is the cross-platform canonical knob.
    cmd.set_env("HOME", project.home().as_os_str());
    let lpm_home = project.home().join(".lpm");
    cmd.set_env("LPM_HOME", lpm_home.as_os_str());

    // The user's `.npmrc` is the one in the test's home. `HOME` leads a
    // POSIX host there once no variable names another file. Windows reads
    // it from `USERPROFILE`, which also tells Node, npm and Git where the
    // account's folders are, so there the file is named and the profile
    // stays the account's.
    if cfg!(windows) {
        cmd.set_env(
            "NPM_CONFIG_USERCONFIG",
            project.home().join(".npmrc").as_os_str(),
        );
    } else {
        cmd.remove_env("NPM_CONFIG_USERCONFIG");
        cmd.remove_env("npm_config_userconfig");
    }

    // npm's global configuration is otherwise the file below the Node
    // prefix, which belongs to the machine. The one named here exists
    // only where a test writes it. The other spelling is removed first:
    // Windows holds both under one name.
    cmd.remove_env("npm_config_globalconfig");
    cmd.set_env(
        "NPM_CONFIG_GLOBALCONFIG",
        project.npm_global_config().as_os_str(),
    );

    // Isolate XDG dirs to prevent leaking desktop state
    cmd.set_env(
        "XDG_CONFIG_HOME",
        project.home().join(".config").as_os_str(),
    );
    cmd.set_env(
        "XDG_DATA_HOME",
        project.home().join(".local/share").as_os_str(),
    );
    cmd.set_env("XDG_CACHE_HOME", project.home().join(".cache").as_os_str());

    // Isolate LPM-specific paths. Note: production lpm-rs only reads
    // `LPM_HOME` (above) — these two are kept for documentation / future
    // override hooks but are currently dead env on the binary side.
    cmd.set_env("LPM_STORE_DIR", project.store_dir().as_os_str());
    cmd.set_env("LPM_CACHE_DIR", project.cache_dir().as_os_str());

    // Debug/test binaries allow this override so workflow tests don't
    // inherit a host-wide `/etc/lpm/security-policy.toml`.
    cmd.set_env(
        "LPM_SECURITY_POLICY_PATH",
        project.home().join(".lpm/security-policy.toml").as_os_str(),
    );

    // A test that needs OSV mounts the mock's endpoint and sets LPM_OSV_URL to
    // it. Every other command gets an address nothing can listen on, so no test
    // depends on api.osv.dev being up; osv_live removes this on purpose.
    cmd.set_env(
        "LPM_OSV_URL",
        OsStr::new("http://127.0.0.1:0/v1/querybatch"),
    );

    // Clear auth tokens to prevent accidental network calls with real creds
    cmd.remove_env("LPM_TOKEN");
    cmd.remove_env("LPM_CARGO_CACHE_KEY");
    cmd.remove_env("LPM_CARGO_CACHE_KEYS");
    cmd.remove_env("LPM_CARGO_CACHE_HIT");
    cmd.remove_env("LPM_CARGO_CACHE_PATHS");
    cmd.remove_env("LPM_CARGO_CACHE_TARGET");
    cmd.remove_env("LPM_REMOTE_CACHE");
    cmd.remove_env("LPM_REMOTE_CACHE_TOKEN");
    cmd.remove_env("LPM_REMOTE_CACHE_URL");
    cmd.remove_env("LPM_REMOTE_CACHE_TEAM");
    cmd.remove_env("LPM_REMOTE_CACHE_SIGNATURE_KEY");
    cmd.remove_env("LPM_REMOTE_CACHE_READ_ONLY");
    cmd.remove_env("LPM_REMOTE_CACHE_PROVIDER");
    cmd.remove_env("LPM_VERCEL_API_URL");
    cmd.remove_env("VERCEL_TOKEN");
    cmd.remove_env("TURBO_TOKEN");
    cmd.remove_env("TURBO_TEAM");
    cmd.remove_env("TURBO_TEAMID");
    cmd.remove_env("VERCEL_ARTIFACTS_TOKEN");
    cmd.remove_env("VERCEL_ARTIFACTS_OWNER");
    // The GitHub Actions cache's credentials, which a job's steps see only
    // once a step such as setup-lpm exports them.
    cmd.remove_env("ACTIONS_RUNTIME_TOKEN");
    cmd.remove_env("ACTIONS_RESULTS_URL");
    cmd.remove_env("ACTIONS_CACHE_URL");
    cmd.remove_env("ACTIONS_CACHE_SERVICE_V2");
    cmd.remove_env("ACTIONS_CACHE_MODE");
    cmd.remove_env("NPM_TOKEN");
    cmd.remove_env("GITHUB_TOKEN");
    cmd.remove_env("GITLAB_TOKEN");
    cmd.remove_env("CI_JOB_TOKEN");
    cmd.remove_env("SOCKET_CLI_API_TOKEN");
    cmd.remove_env("SOCKET_SECURITY_API_TOKEN");
    cmd.remove_env("LPM_SOCKET_API_URL");
    cmd.remove_env("LPM_TEST_VAULT_WRAPPING_KEY_ERROR");
    cmd.remove_env("LPM_VAULT_ID");
    cmd.remove_env("LPM_OIDC_POLICY_ID");
    cmd.remove_env("LPM_TEST_ASSUME_EUID_ROOT");
    cmd.remove_env(LOCK_CONTENTION_MARKER_ENV);
    cmd.remove_env("LPM_TEST_SOURCE_RECOVERY_STAGE");
    cmd.remove_env("LPM_TEST_SOURCE_RECOVERY_MARKER");
    cmd.remove_env("LPM_TEST_SOURCE_RECOVERY_PATH");
    cmd.remove_env("SUDO_USER");

    // Clear CI-environment vars that GitHub Actions / GitLab inject into
    // every job. Without this, OIDC tests running ON GitHub Actions pick the
    // runner's CI provider (because `GITHUB_ACTIONS=true` is always set) and
    // exchange against the real provider instead of the mock the test set up.
    // Generic `CI=true` also carries install semantics: tests opt into it
    // explicitly when they want auto-frozen installs.
    //
    // The full list mirrors every env var read by `get_ci_oidc_token`
    // and `oidc::detect_ci_environment` so the tests exercise only the
    // explicit `LPM_OIDC_TOKEN` / per-test-set surfaces. Tests that
    // intentionally exercise a CI provider re-set the relevant vars
    // themselves on their command builder (later `cmd.env(...)` calls
    // override these `env_remove`s).
    cmd.remove_env("CI");
    cmd.remove_env("GITHUB_ACTIONS");
    cmd.remove_env("ACTIONS_ID_TOKEN_REQUEST_URL");
    cmd.remove_env("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
    cmd.remove_env("GITLAB_CI");
    cmd.remove_env("LPM_OIDC_TOKEN");
    cmd.remove_env("LPM_GITLAB_OIDC_TOKEN");
    cmd.remove_env("NPM_ID_TOKEN");
    cmd.remove_env("SIGSTORE_ID_TOKEN");
    cmd.remove_env("CI_JOB_JWT");
    cmd.remove_env("CI_JOB_JWT_V2");
    cmd.remove_env("LPM_INTERNAL_TEST_SIGSTORE_FULCIO_URL");
    cmd.remove_env("LPM_INTERNAL_TEST_SIGSTORE_REKOR_URL");
    cmd.remove_env("LPM_INTERNAL_TEST_NPM_OIDC_REGISTRY_URL");
    cmd.remove_env("VERCEL");
    cmd.remove_env("VERCEL_ENV");
    cmd.remove_env("VERCEL_TARGET_ENV");
    cmd.remove_env("VERCEL_OIDC_TOKEN");
    cmd.remove_env("VERCEL_OIDC_TOKEN_FILE");
    cmd.remove_env("LPM_INTERNAL_TEST_VERCEL_OIDC_URL");
    cmd.remove_env("LPM_OIDC_READ_POLICY_ID");
    cmd.remove_env("LPM_OIDC_READ_TOKEN");
    cmd.remove_env("LPM_INTERNAL_TEST_READ_TOKEN_LOOPBACK");
    cmd.remove_env("HTTP_PROXY");
    cmd.remove_env("HTTPS_PROXY");
    cmd.remove_env("LPM_PREFER_OFFLINE");
    cmd.remove_env("LPM_VERIFY_DEPS_BEFORE_RUN");
    cmd.remove_env("LPM_DEPS_VERIFIED");
    cmd.remove_env("LPM_PM_ON_FAIL");
    cmd.remove_env("LPM_PM_POLICY_WARNED");
    cmd.remove_env("LPM_INTERNAL_NESTED_PM_TRANSLATED");
    cmd.remove_env("LPM_INTERNAL_INJECTED_NODE_PATH");
    cmd.remove_env("LPM_INTERNAL_INSTALL_LIFECYCLE");
    cmd.remove_env("ALL_PROXY");
    cmd.remove_env("NO_PROXY");
    cmd.remove_env("http_proxy");
    cmd.remove_env("https_proxy");
    cmd.remove_env("all_proxy");
    cmd.remove_env("no_proxy");

    // Force file-backed auth storage so workflow tests never touch the OS keychain.
    cmd.set_env("LPM_FORCE_FILE_AUTH", OsStr::new("1"));
    cmd.set_env("LPM_FORCE_FILE_VAULT", OsStr::new("1"));
    cmd.set_env("LPM_DISABLE_HOST_CLI_AUTH", OsStr::new("1"));

    // Clear `LPM_LINKER` so a developer's exported value (or a prior test
    // process) can't override the package.json + config.toml linker chain
    // we're trying to exercise. Tests that intentionally probe the env-var
    // surface re-set it on their own command builder.
    cmd.remove_env("LPM_LINKER");
    cmd.remove_env("LPM_CONCURRENT_DOWNLOADS");

    // Exercise the shipped store default and prevent a developer's shell
    // override from changing workflow behavior. Rollback-layout tests opt
    // into v1 through the dedicated helpers below.
    cmd.remove_env("LPM_STORE_VERSION");

    // Disable color for deterministic output in assertions
    cmd.set_env("NO_COLOR", OsStr::new("1"));

    // Disable update check (would make network calls)
    cmd.set_env("LPM_NO_UPDATE_CHECK", OsStr::new("1"));

    // Let the next command rely on everything this one cached.
    cmd.set_env("LPM_INTERNAL_TEST_FINISH_CACHE_WRITES", OsStr::new("1"));

    // Verify against the Sigstore trust root built into the binary and never
    // fetch Sigstore's current one. Tests of that fetch set their own value.
    cmd.set_env("LPM_SIGSTORE_TUF_URL_OVERRIDE", OsStr::new("off"));

    // Workflow tests use the shipped npm route. Requests addressed to
    // registry.npmjs.org go to the mock the project last targeted, or else to
    // a closed local port, so no test reaches the real registry. Lockfiles
    // and routing still name registry.npmjs.org. Tests of the parked proxy
    // route set `LPM_NPM_ROUTE=proxy` themselves.
    cmd.remove_env("LPM_NPM_ROUTE");
    cmd.set_env(
        "LPM_INTERNAL_TEST_NPM_REGISTRY_URL",
        OsStr::new(&project.npm_registry()),
    );

    // on Windows, the install pipeline's sandbox
    // factory probes `current_exe().parent()` for
    // `lpm-sandbox-helper.exe`. `assert_cmd::cargo_bin("lpm-rs")`
    // returns the binary from `target/<profile>/`, where cargo also
    // places the helper bin — so the sibling probe would succeed on
    // production-shaped distributions. On test runners the helper
    // build may or may not have happened (e.g.
    // `cargo test -p lpm-workflows` without a prior workspace build).
    // Set `LPM_SANDBOX_HELPER` explicitly when the helper exists so
    // workflow tests exercise the AppContainer backend whenever the
    // binary is actually built; tests that want a missing helper can
    // override or unset it.
    #[cfg(target_os = "windows")]
    if let Some(helper) = locate_test_sandbox_helper() {
        cmd.set_env("LPM_SANDBOX_HELPER", helper.as_os_str());
    }
}

/// Build an `assert_cmd::Command` for the `lpm-rs` binary, pre-configured
/// with full environment isolation pointing at the given `TempProject`.
///
/// This ensures the binary never touches the developer's real HOME, store,
/// auth tokens, or cache.
pub fn lpm(project: &TempProject) -> assert_cmd::Command {
    lpm_from_path(project, &lpm_under_test())
}

/// Builds an isolated command for `binary` without launching it first, since
/// a binary other than the `lpm-rs` under test may not accept `--version`.
/// Call [`warm_binary`] before timing such a command.
pub fn lpm_from_path(project: &TempProject, binary: &Path) -> assert_cmd::Command {
    let mut cmd = assert_cmd::Command::new(binary);
    cmd.current_dir(project.path());
    apply_lpm_env(&mut cmd, project);
    cmd.env("LPM_TEST_SELF_UPDATE_ACCOUNT_HOME", project.home());
    cmd
}

/// Build an isolated command that explicitly exercises the store-v1 rollback
/// writer and its paired linker.
pub fn lpm_v1(project: &TempProject) -> assert_cmd::Command {
    let mut cmd = lpm(project);
    cmd.env("LPM_STORE_VERSION", "v1");
    cmd
}

/// Build a store-v1 rollback command that sends LPM registry and
/// registry.npmjs.org requests to the mock.
pub fn lpm_v1_with_registry(project: &TempProject, registry_url: &str) -> assert_cmd::Command {
    project.use_npm_registry(registry_url);
    let mut cmd = lpm_v1(project);
    cmd.args(["--registry", registry_url, "--insecure"]);
    cmd
}

/// `std::process::Command` variant of [`lpm`] for tests that need
/// `Child::kill()` or `Child::wait_with_output()` mid-pipeline —
/// `assert_cmd::Command` is wait-only and can't be killed before it
/// finishes.
///
/// Used by `install_concurrency.rs` for the SIGKILL-mid-install
/// recovery tests and two-process race tests. Shares the env-isolation
/// set with [`lpm`] via [`apply_lpm_env`] so the two helpers can't
/// silently drift.
///
/// Defaults `stdout` and `stderr` to `Stdio::piped()` so callers can
/// capture output after a `kill()` — `inherit` would lose it.
pub fn lpm_spawnable(project: &TempProject) -> std::process::Command {
    lpm_spawnable_from_path(project, &lpm_under_test())
}

/// Spawnable counterpart of [`lpm_from_path`], which likewise doesn't launch
/// `binary` first.
pub fn lpm_spawnable_from_path(project: &TempProject, binary: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(binary);
    cmd.current_dir(project.path());
    apply_lpm_env(&mut cmd, project);
    cmd.env("LPM_TEST_SELF_UPDATE_ACCOUNT_HOME", project.home());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    cmd
}

/// The `lpm-rs` under test, launched by [`warm_binary`] before the first
/// command built for it.
fn lpm_under_test() -> PathBuf {
    let binary = lpm_binary();
    warm_binary(&binary);
    binary
}

/// Where the `lpm-rs` under test is, for a test that copies it or names
/// it to another program. A command for it comes from [`lpm`],
/// [`lpm_from_path`] or their siblings, never from this path directly:
/// only they give it the test's own home, npm configuration and registry.
pub fn lpm_binary() -> PathBuf {
    assert_cmd::cargo::cargo_bin("lpm-rs")
}

/// Runs `binary --version` once per test process. macOS holds the first launch
/// of a newly built or staged executable in each test process while it checks
/// the binary, which takes seconds on a busy runner, so a deadline started
/// around a test's first command would otherwise count that check.
pub fn warm_binary(binary: &Path) {
    static WARMED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
    let mut warmed = WARMED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if warmed.iter().any(|path| path == binary) {
        return;
    }
    let project = TempProject::empty("{}");
    let mut command = std::process::Command::new(binary);
    command.current_dir(project.path());
    apply_lpm_env(&mut command, &project);
    let status = command
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap_or_else(|error| panic!("launch {} --version: {error}", binary.display()));
    assert!(
        status.success(),
        "{} --version failed: {status}",
        binary.display()
    );
    warmed.push(binary.to_path_buf());
}

pub fn wait_for_lock_contention(
    child: &mut std::process::Child,
    marker_path: &Path,
    expected_lock_path: &Path,
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match std::fs::read_to_string(marker_path) {
            Ok(actual_lock_path) => {
                let actual_lock_path = std::fs::canonicalize(&actual_lock_path)
                    .expect("canonicalize the contended lock path");
                let expected_lock_path = std::fs::canonicalize(expected_lock_path)
                    .expect("canonicalize the expected lock path");
                assert_eq!(
                    actual_lock_path, expected_lock_path,
                    "child contended on an unexpected lock"
                );
                assert!(
                    child.try_wait().expect("inspect lock waiter").is_none(),
                    "child exited after reporting lock contention"
                );
                return;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!(
                "failed to read lock contention marker {}: {error}",
                marker_path.display()
            ),
        }

        if let Some(status) = child.try_wait().expect("inspect lock waiter") {
            panic!("child exited with {status} before reporting lock contention");
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let mut stdout = String::new();
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stdout.take() {
                let _ = std::io::Read::read_to_string(&mut pipe, &mut stdout);
            }
            if let Some(mut pipe) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
            }
            panic!(
                "child did not report contention on {} within 10 seconds\nstdout:\n{stdout}\nstderr:\n{stderr}",
                expected_lock_path.display(),
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Resolve the absolute path of `lpm-sandbox-helper.exe` if cargo
/// has placed it next to the workspace's other release/debug bins.
/// `cargo_bin`'s discovery for non-owning crates falls back to
/// `target/<profile>/<name>` derived from `current_exe()`'s
/// grandparent — we use the same shape here.
#[cfg(target_os = "windows")]
pub fn locate_test_sandbox_helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    // current_exe = target/<profile>/deps/<test-binary>.exe
    // parent      = target/<profile>/deps/
    // grandparent = target/<profile>/
    let target_profile = exe.parent()?.parent()?;
    let candidate = target_profile.join("lpm-sandbox-helper.exe");
    candidate.exists().then_some(candidate)
}

/// Build an `lpm` command that sends LPM registry and registry.npmjs.org
/// requests to the mock. Later plain commands for the project reach npm
/// through the mock too.
pub fn lpm_with_registry(project: &TempProject, registry_url: &str) -> assert_cmd::Command {
    project.use_npm_registry(registry_url);
    let mut cmd = lpm(project);
    cmd.args(["--registry", registry_url, "--insecure"]);
    cmd
}

/// Put a deterministic fake `node --version` at the front of `PATH`.
pub fn configure_fake_node(
    command: &mut assert_cmd::Command,
    project: &TempProject,
    version: &str,
) {
    let bin_dir = project.home().join("fake-node-bin");
    std::fs::create_dir_all(&bin_dir).expect("create fake Node bin directory");
    let node_path = if cfg!(windows) {
        bin_dir.join("node.cmd")
    } else {
        bin_dir.join("node")
    };
    let script = if cfg!(windows) {
        format!(
            "@echo off\r\nif not \"%LPM_FAKE_NODE_MARKER%\"==\"\" type nul > \"%LPM_FAKE_NODE_MARKER%\"\r\necho v{version}\r\n"
        )
    } else {
        format!(
            "#!/bin/sh\nif [ -n \"${{LPM_FAKE_NODE_MARKER:-}}\" ]; then : > \"$LPM_FAKE_NODE_MARKER\"; fi\necho v{version}\n"
        )
    };
    std::fs::write(&node_path, script).expect("write fake Node binary");
    set_test_binary_executable(&node_path);

    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let paths = std::iter::once(bin_dir).chain(std::env::split_paths(&existing_path));
    command.env(
        "PATH",
        std::env::join_paths(paths).expect("construct PATH with fake Node"),
    );
}

#[cfg(unix)]
fn set_test_binary_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mut permissions = std::fs::metadata(path)
        .expect("test binary must exist")
        .permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(path, permissions).expect("mark test binary executable");
}

#[cfg(not(unix))]
fn set_test_binary_executable(_path: &Path) {}

/// The file the CLI's fallback store keeps `vault_id` in, under the LPM home
/// at `home`: a digest of the ID, as crates/lpm-vault names it.
pub fn fallback_vault_file(home: &Path, vault_id: &str) -> PathBuf {
    use sha2::{Digest, Sha256};

    let mut digest = Sha256::new();
    digest.update(b"lpm-vault-file\0");
    digest.update(vault_id.as_bytes());
    home.join(".lpm/vaults")
        .join(format!("{}.vault", hex::encode(digest.finalize())))
}

/// Links `folder` to the vault `vault_id` in `home`'s file vault backend, as
/// LPM does for the folder that creates the vault.
pub fn link_vault_folder(home: &Path, vault_id: &str, folder: &Path) {
    let vault_file = fallback_vault_file(home, vault_id);
    let links = vault_file.with_extension("links");
    std::fs::create_dir_all(links.parent().expect("vaults directory")).unwrap();
    let record = serde_json::json!({
        "schemaVersion": 1,
        "folders": [folder.canonicalize().unwrap()],
    });
    std::fs::write(&links, record.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&links, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

pub fn write_repeated_file(
    path: &Path,
    prefix: &[u8],
    repeated_byte: u8,
    total_len: u64,
    suffix: &[u8],
) {
    use std::io::{Read, Write};

    let fixed_len = u64::try_from(prefix.len() + suffix.len()).expect("fixture length fits u64");
    assert!(
        total_len >= fixed_len,
        "fixture length must fit prefix and suffix"
    );
    let file = std::fs::File::create(path)
        .unwrap_or_else(|error| panic!("create {}: {error}", path.display()));
    let mut writer = std::io::BufWriter::new(file);
    writer.write_all(prefix).expect("write fixture prefix");
    std::io::copy(
        &mut std::io::repeat(repeated_byte).take(total_len - fixed_len),
        &mut writer,
    )
    .expect("write repeated fixture bytes");
    writer.write_all(suffix).expect("write fixture suffix");
    writer.flush().expect("flush repeated fixture");
}

/// Spawnable variant of [`lpm_with_registry`] for tests that need
/// `Child::kill()` or two-process races. Shares env isolation with
/// [`lpm_with_registry`] via [`apply_lpm_env`].
pub fn lpm_spawnable_with_registry(
    project: &TempProject,
    registry_url: &str,
) -> std::process::Command {
    project.use_npm_registry(registry_url);
    let mut cmd = lpm_spawnable(project);
    cmd.args(["--registry", registry_url, "--insecure"]);
    cmd
}

/// Resolve the path to a fixture directory.
fn fixture_path(name: &str) -> PathBuf {
    // CARGO_MANIFEST_DIR points to tests/workflows/
    // Fixtures are at tests/fixtures/
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fixtures")
        .join(name)
}

/// Recursively copy a directory tree.
fn copy_dir_recursive(src: &Path, dst: &Path) {
    for entry in std::fs::read_dir(src).expect("failed to read fixture dir") {
        let entry = entry.expect("failed to read entry");
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if src_path.is_dir() {
            std::fs::create_dir_all(&dst_path).expect("failed to create dir");
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            std::fs::copy(&src_path, &dst_path).expect("failed to copy file");
        }
    }
}
