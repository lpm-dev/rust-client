use super::*;
use std::sync::{Mutex, OnceLock};

mod accounting;
mod fetch;
mod firewall;
mod gitignore;
mod lifecycle;
mod lockfile;
mod manifest;
mod package;
mod peer;
mod source_resolution;
mod speculation_lifetime;
mod state;
mod swift;
mod workspace;

fn confirm_prompt_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().unwrap()
}

#[cfg(not(debug_assertions))]
#[test]
fn lpm_test_mode_does_not_enable_panic_injection_in_release_builds() {
    let _env = crate::test_env::ScopedEnv::set([
        ("LPM_TEST_MODE", "1".into()),
        ("LPM_TEST_PANIC_AT", "after-stage".into()),
    ]);

    let result = std::panic::catch_unwind(|| maybe_test_panic("after-stage"));

    assert!(result.is_ok());
}

#[cfg(not(debug_assertions))]
#[test]
fn lpm_test_mode_does_not_enable_audit_failure_injection_in_release_builds() {
    let _env = crate::test_env::ScopedEnv::set([
        ("LPM_TEST_MODE", "1".into()),
        ("LPM_TEST_AUDIT_AFTER_INSTALL_FAIL", "1".into()),
    ]);

    assert!(!maybe_test_audit_after_install_should_fail());
}

#[cfg(unix)]
struct StdinSwapGuard {
    original_stdin_fd: std::os::fd::RawFd,
}

#[cfg(unix)]
impl StdinSwapGuard {
    fn replace_with(new_stdin_fd: std::os::fd::RawFd) -> Self {
        let original_stdin_fd = unsafe { libc::dup(libc::STDIN_FILENO) };
        assert!(
            original_stdin_fd >= 0,
            "failed to duplicate stdin before PTY swap"
        );

        let swap_result = unsafe { libc::dup2(new_stdin_fd, libc::STDIN_FILENO) };
        assert!(swap_result >= 0, "failed to swap stdin to PTY slave");

        Self { original_stdin_fd }
    }
}

#[cfg(unix)]
impl Drop for StdinSwapGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::dup2(self.original_stdin_fd, libc::STDIN_FILENO) };
        let _ = unsafe { libc::close(self.original_stdin_fd) };
    }
}

#[cfg(unix)]
fn with_tty_stdin_input<F, R>(input: &str, action: F) -> R
where
    F: FnOnce() -> R,
{
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::FromRawFd;

    let _lock = confirm_prompt_test_lock();

    let mut master_fd = -1;
    let mut slave_fd = -1;
    let open_result = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(open_result, 0, "failed to create PTY pair for prompt test");

    let stdin_guard = StdinSwapGuard::replace_with(slave_fd);
    let _ = unsafe { libc::close(slave_fd) };

    let mut master = unsafe { File::from_raw_fd(master_fd) };
    master
        .write_all(input.as_bytes())
        .expect("failed to feed PTY input");
    master.flush().expect("failed to flush PTY input");

    let result = action();

    drop(master);
    drop(stdin_guard);

    result
}

fn registry_metadata(value: serde_json::Value) -> lpm_registry::PackageMetadata {
    serde_json::from_value(value).expect("valid registry metadata")
}

/// Build a PackageMetadata with the given version strings and latest tag.
fn make_metadata(versions: &[&str], latest: &str) -> lpm_registry::PackageMetadata {
    let mut version_map = std::collections::HashMap::new();
    for &v in versions {
        version_map.insert(
            v.to_string(),
            lpm_registry::VersionMetadata {
                name: "@lpm.dev/acme.swift-logger".to_string(),
                version: v.to_string(),
                description: None,
                display: None,
                deprecated: None,
                engines: HashMap::new(),
                dependencies: Default::default(),
                dev_dependencies: Default::default(),
                peer_dependencies: Default::default(),
                peer_dependencies_meta: Default::default(),
                bundle_dependencies: Default::default(),
                optional_dependencies: Default::default(),
                os: vec![],
                cpu: vec![],
                libc: vec![],
                dist: None,
                readme: None,
                lpm_config: None,
                ecosystem: Some("swift".to_string()),
                swift_meta: None,
                npm_user: None,
                behavioral_tags: None,
                test_only_tags: None,
                lifecycle_scripts: None,
                scripts: None,
                has_install_script: None,
                security_findings: None,
                quality_score: None,
                publication_status: None,
            },
        );
    }

    let mut dist_tags = std::collections::HashMap::new();
    dist_tags.insert("latest".to_string(), latest.to_string());

    lpm_registry::PackageMetadata {
        name: "@lpm.dev/acme.swift-logger".to_string(),
        description: None,
        license: None,
        homepage: None,
        dist_tags,
        versions: version_map,
        time: Default::default(),
        modified: None,
        downloads: None,
        distribution_mode: None,
        package_type: None,
        latest_version: Some(latest.to_string()),
        latest_hint: Default::default(),
        ecosystem: Some("swift".to_string()),
    }
}

fn write_manifest(path: &Path, value: &serde_json::Value) {
    std::fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
}

fn read_manifest(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Helper to construct an `InstallPackage` with the fields the
/// `collect_direct_versions` helper actually reads. Other fields are
/// stubbed because they don't affect the result.
pub(super) fn fake_pkg(name: &str, version: &str, is_direct: bool) -> InstallPackage {
    InstallPackage {
        instance_id: None,
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        name: name.to_string(),
        version: version.to_string(),
        source: "registry+https://registry.npmjs.org".to_string(),
        dependencies: Vec::new(),
        aliases: HashMap::new(),
        root_link_names: None,
        is_direct,
        is_lpm: false,
        optional_dependencies: None,
        peers: Vec::new(),
        integrity: None,
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: None,
        node_engine: None,
        optional: false,
        tarball_url: None,
        metadata_checked_for_tarball: false,
        manifest_fingerprint: None,
    }
}

#[test]
fn v1_linker_rejects_contextual_instances_of_one_artifact() {
    let first_id = lpm_common::PackageInstanceId::derive(
        "plugin",
        "1.0.0",
        "registry+https://registry.npmjs.org",
        "root/left/plugin",
    );
    let second_id = lpm_common::PackageInstanceId::derive(
        "plugin",
        "1.0.0",
        "registry+https://registry.npmjs.org",
        "root/right/plugin",
    );
    let mut first = fake_pkg("plugin", "1.0.0", false);
    first.instance_id = Some(first_id);
    let mut second = first.clone();
    second.instance_id = Some(second_id);

    let error = validate_store_graph_compatibility(&[first, second], lpm_store::StoreVersion::V1)
        .expect_err("v1 cannot represent two contextual instances of one artifact");

    assert!(error.to_string().contains("LPM_STORE_VERSION=v2"));
}

#[test]
fn v1_linker_rejects_same_coordinate_instances_from_different_sources() {
    let first_id = lpm_common::PackageInstanceId::derive(
        "plugin",
        "1.0.0",
        "registry+https://registry.npmjs.org",
        "root/left/plugin",
    );
    let second_id = lpm_common::PackageInstanceId::derive(
        "plugin",
        "1.0.0",
        "directory+../plugin",
        "root/right/plugin",
    );
    let mut first = fake_pkg("plugin", "1.0.0", false);
    first.instance_id = Some(first_id);
    let mut second = first.clone();
    second.instance_id = Some(second_id);
    second.source = "directory+../plugin".to_string();

    let error = validate_store_graph_compatibility(&[first, second], lpm_store::StoreVersion::V1)
        .expect_err("v1 cannot represent same-coordinate packages from different sources");

    assert!(error.to_string().contains("LPM_STORE_VERSION=v2"));
}

#[test]
fn publish_ages_from_resolved_metadata_uses_registry_published_at() {
    let mut old = fake_pkg("old-pkg", "1.0.0", false);
    old.registry_published_at = Some("2020-01-01T00:00:00Z".to_string());
    let mut invalid = fake_pkg("invalid-pkg", "1.0.0", false);
    invalid.registry_published_at = Some("not-a-date".to_string());
    let missing = fake_pkg("missing-pkg", "1.0.0", false);

    let ages = publish_ages_from_resolved_metadata(&[old, invalid, missing]);

    assert_eq!(ages.len(), 1);
    assert!(ages.contains_key(&("old-pkg".to_string(), "1.0.0".to_string())));
}

#[test]
fn direct_release_age_canonicals_use_alias_targets() {
    let deps = HashMap::from_iter([
        ("plain".to_string(), "^1.0.0".to_string()),
        (
            "alias-local".to_string(),
            "npm:@scope/real@^2.0.0".to_string(),
        ),
        (
            "lpm".to_string(),
            "npm:@lpm.dev/acme.widget@^3.0.0".to_string(),
        ),
    ]);

    let canonicals = direct_release_age_canonicals(&deps);

    assert_eq!(
        canonicals,
        vec![
            CanonicalKey::lpm("acme", "widget"),
            CanonicalKey::npm("@scope/real"),
            CanonicalKey::npm("plain"),
        ]
    );
}

/// Helper: real on-disk workspace fixture so resolve_install_targets can
/// actually discover it.
fn write_workspace_for_install_tests(root: &Path, members: &[(&str, &str)]) {
    let workspace_globs: Vec<String> = members.iter().map(|(_, p)| (*p).to_string()).collect();
    let root_pkg = serde_json::json!({
        "name": "monorepo",
        "private": true,
        "workspaces": workspace_globs,
    });
    std::fs::write(
        root.join("package.json"),
        serde_json::to_string_pretty(&root_pkg).unwrap(),
    )
    .unwrap();
    for (name, path) in members {
        let dir = root.join(path);
        std::fs::create_dir_all(&dir).unwrap();
        let pkg = serde_json::json!({"name": name, "version": "0.0.0"});
        std::fs::write(
            dir.join("package.json"),
            serde_json::to_string_pretty(&pkg).unwrap(),
        )
        .unwrap();
    }
}

fn build_test_tarball() -> Vec<u8> {
    // Minimal valid npm tarball: package/package.json with a name+version,
    // gzip-wrapped. Mirrors the lpm-store test helper.
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    let mut tar_data = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_data);
        let body = br#"{"name":"test-tarball-pkg","version":"1.0.0"}"#;
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "package/package.json", &body[..])
            .unwrap();
        builder.finish().unwrap();
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_data).unwrap();
    encoder.finish().unwrap()
}

fn install_package_for_tarball(url: &str, integrity: Option<&str>) -> InstallPackage {
    InstallPackage {
        instance_id: None,
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        name: "test-tarball-pkg".to_string(),
        version: "1.0.0".to_string(),
        source: format!("tarball+{url}"),
        dependencies: vec![],
        aliases: HashMap::new(),
        root_link_names: None,
        is_direct: true,
        is_lpm: false,
        optional_dependencies: None,
        peers: Vec::new(),
        integrity: integrity.map(|s| s.to_string()),
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: None,
        node_engine: None,
        optional: false,
        tarball_url: Some(url.to_string()),
        metadata_checked_for_tarball: false,
        manifest_fingerprint: None,
    }
}

fn install_pkg_acquire_permit() -> tokio::sync::OwnedSemaphorePermit {
    Arc::new(tokio::sync::Semaphore::new(1))
        .try_acquire_owned()
        .expect("permit must be available in test setup")
}

#[test]
fn an_install_future_is_small_enough_to_hold_one_per_workspace_target() {
    let client = RegistryClient::new();
    let dir = tempfile::tempdir().unwrap();
    let future = run_with_options_with_lpm_root(
        &client,
        dir.path(),
        false,
        false,
        FrozenLockfileMode::default(),
        false,
        false,
        false,
        false,
        None,
        None,
        Default::default(),
        false,
        false,
        None,
        None,
        None,
        None,
        None,
        None,
        &[],
        Default::default(),
        Default::default(),
        InstallOmitPolicy::default(),
        false,
        false,
        false,
        false,
        false,
        &[],
        true,
        false,
        None,
        lpm_common::LpmRoot::from_dir(dir.path().join("lpm-home")),
    );
    let size = std::mem::size_of_val(&*future);
    assert!(
        size > std::mem::size_of::<usize>() * 4,
        "expected underlying install coroutine size, got only {size} bytes"
    );
    assert!(size <= 64 * 1024, "the install future is {size} bytes");
}
