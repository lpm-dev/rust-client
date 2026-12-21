#![cfg(feature = "test-support")]

use lpm_cli_test_support::test_env::ScopedEnv;

/// Compiling `lpm-cli-approval` with `feature = "test-support"` (as Cargo
/// feature unification does during `--workspace` runs) must not activate
/// `LPM_SECURITY_DIR` in a non-test consumer until that consumer explicitly
/// calls `enable_test_overrides_for_cli_tests()`.
#[test]
fn test_support_feature_keeps_security_dir_override_disabled_until_opted_in() {
    let temp = tempfile::tempdir().unwrap();
    let lpm_home = temp.path().join("lpm-home");
    let override_dir = temp.path().join("override-security");
    let _env = ScopedEnv::update([
        ("LPM_HOME", Some(lpm_home.as_os_str().to_owned())),
        (
            "LPM_SECURITY_DIR",
            Some(override_dir.as_os_str().to_owned()),
        ),
    ]);

    assert_eq!(
        lpm_cli_approval::security_approval::security_dir().unwrap(),
        lpm_home.join("security"),
        "feature = test-support alone must not honor LPM_SECURITY_DIR"
    );

    lpm_cli_approval::enable_test_overrides_for_cli_tests();

    assert_eq!(
        lpm_cli_approval::security_approval::security_dir().unwrap(),
        override_dir,
        "opted-in CLI unit test mode must honor LPM_SECURITY_DIR"
    );
}
