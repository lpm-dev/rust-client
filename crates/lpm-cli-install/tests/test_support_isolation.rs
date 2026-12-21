#![cfg(feature = "test-support")]

use lpm_cli_install::build_state::{
    BUILD_STATE_VERSION, BuildState, read_build_state, write_build_state,
};
use lpm_cli_install::engine_check::recorded_node_versions;

#[test]
fn test_support_overrides_stay_inactive_until_explicit_opt_in() {
    let home = tempfile::tempdir().expect("isolated LPM_HOME tempdir");
    let _env = lpm_cli_test_support::test_env::ScopedEnv::update([(
        "LPM_HOME",
        Some(home.path().as_os_str().to_owned()),
    )]);

    assert!(
        recorded_node_versions().is_some(),
        "production engine_check path must stay active when test-support is merely compiled in"
    );

    let project_before = tempfile::tempdir().expect("project tempdir before opt-in");
    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: "sha256-before".to_string(),
        captured_at: "2026-01-01T00:00:00Z".to_string(),
        blocked_packages: Vec::new(),
        authentication_tag: None,
        drift_ignore_override: None,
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
        read_build_state(project_before.path()).is_none(),
        "after opt-in switches to the deterministic test secret, a state signed with the random per-home secret must fail verification"
    );

    let project_after = tempfile::tempdir().expect("project tempdir after opt-in");
    write_build_state(project_after.path(), &state)
        .expect("opted-in build_state write should succeed");
    assert!(read_build_state(project_after.path()).is_some());
}
