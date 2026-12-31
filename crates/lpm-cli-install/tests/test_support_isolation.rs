use lpm_cli_install::build_state::{
    BUILD_STATE_VERSION, BuildState, read_build_state, write_build_state,
};
use lpm_cli_install::engine_check::recorded_node_versions;
use lpm_cli_install::install_state::check_install_state_with_content;

#[test]
fn test_support_overrides_stay_inactive_until_explicit_opt_in() {
    let home = tempfile::tempdir().expect("isolated LPM_HOME tempdir");
    std::fs::write(home.path().join("config.toml"), "linker = \"isolated\"\n")
        .expect("write isolated global config.toml");
    let _env = lpm_cli_test_support::test_env::ScopedEnv::update([
        ("LPM_HOME", Some(home.path().as_os_str().to_owned())),
        ("LPM_LINKER", None),
        ("LPM_V2_OBJECT_INTEGRITY", None),
        ("LPM_STORE_VERSION", None),
        ("LPM_RESOLUTION_MODE", None),
        ("LPM_SOURCE_ANALYSIS", None),
    ]);

    assert!(
        recorded_node_versions().is_some(),
        "production engine_check path must stay active when test-support is merely compiled in"
    );

    let project_before = tempfile::tempdir().expect("project tempdir before opt-in");
    let pkg_json = r#"{"name":"isolation-check"}"#;
    std::fs::write(project_before.path().join("package.json"), pkg_json).unwrap();
    std::fs::write(project_before.path().join("lpm.lock"), "").unwrap();
    std::fs::create_dir_all(project_before.path().join("node_modules")).unwrap();
    let hoisted_hash = lpm_cli_install::install_state::compute_install_hash(pkg_json, "");
    let hash_file = format!(
        "{hoisted_hash}\ns:{}\nk:{}\nr:{}\nw:{}\ny:{}\nh:fallback\nvs:.:none\nu:project:none\n",
        lpm_linker::BIN_SHIM_FORMAT,
        lpm_store::v2::GraphKey::SCHEMA_VERSION,
        lpm_security::INSTALL_SCRIPT_RULES,
        lpm_cli_install::install_state::WORKSPACE_LINK_LAYOUT,
        lpm_cli_install::install_state::INSTALL_LAYOUT_EPOCH,
    );
    std::fs::create_dir_all(project_before.path().join(".lpm")).unwrap();
    std::fs::write(project_before.path().join(".lpm/install-hash"), &hash_file).unwrap();
    assert!(
        !check_install_state_with_content(project_before.path(), pkg_json).up_to_date,
        "without opt-in, check_install_state_with_content must honor LPM_HOME/config.toml linker = isolated"
    );

    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: "sha256-before".to_string(),
        captured_at: "2026-01-01T00:00:00Z".to_string(),
        blocked_packages: Vec::new(),
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    write_build_state(project_before.path(), &state)
        .expect("production build_state write should create a per-home signing secret");
    let secret_path = home.path().join("security").join("build-state-secret.hex");
    assert!(
        secret_path.exists(),
        "without opt-in, write_build_state must use the per-home secret file rather than the test constant"
    );
    assert!(read_build_state(project_before.path()).is_some());

    lpm_cli_install::enable_test_overrides_for_cli_tests();

    assert!(
        recorded_node_versions().is_none(),
        "after explicit opt-in, recorded_node_versions must return None for unit-test isolation"
    );
    assert!(
        check_install_state_with_content(project_before.path(), pkg_json).up_to_date,
        "after explicit opt-in, check_install_state_with_content must ignore LPM_HOME/config.toml and use GlobalConfig::empty()"
    );
    assert!(
        read_build_state(project_before.path()).is_none(),
        "after opt-in switches to the deterministic test secret, a state signed with the random per-home secret must fail verification"
    );

    let project_after = tempfile::tempdir().expect("project tempdir after opt-in");
    write_build_state(project_after.path(), &state)
        .expect("opted-in build_state write should succeed");
    assert!(read_build_state(project_after.path()).is_some());
}
