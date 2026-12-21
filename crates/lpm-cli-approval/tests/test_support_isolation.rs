use hmac::{Hmac, KeyInit, Mac};
use lpm_cli_approval::security_approval::{ApprovalScope, ApprovalSource};
use lpm_cli_test_support::test_env::ScopedEnv;
use lpm_common::{EnforceMode, LpmError};
use sha2::Sha256;

const TEST_SECRET_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_SECRET_HEX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn write_signed_posture(path: &std::path::Path, secret_hex: &str, sigstore_verify: &str) {
    let payload = serde_json::json!({
        "schema_version": 1,
        "updated_at": "2026-01-01T00:00:00Z",
        "script_policy": "deny",
        "minimum_release_age_secs": 0,
        "release_age_policy": "direct",
        "release_age_exclude": [],
        "sandbox_mode": "default",
        "sandbox_allow_degraded": false,
        "sigstore_verify": sigstore_verify,
        "typosquat_guard": "default",
        "firewall_mode": "off",
        "firewall_policies": {},
        "install_time_source_analysis": false,
        "socket_firewall": false,
        "trust_policy": "off",
        "trust_policy_exclude": [],
        "block_exotic_subdeps": false,
    });
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let secret = hex::decode(secret_hex).unwrap();
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&secret).unwrap();
    mac.update(&payload_bytes);
    let signature_hex = hex::encode(mac.finalize().into_bytes());
    let envelope = serde_json::json!({
        "payload": payload,
        "signature": signature_hex,
    });
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, serde_json::to_vec_pretty(&envelope).unwrap()).unwrap();
}

/// Compiling `lpm-cli-approval` with `feature = "test-support"` (as Cargo
/// feature unification does during `--workspace` runs) must not activate
/// `LPM_SECURITY_DIR`, `LPM_TEST_SECURITY_SECRET_HEX`,
/// `LPM_TEST_SECURITY_AUTH_RESULT`, or release-mode `LPM_SECURITY_POLICY_PATH`
/// until a test harness explicitly calls `enable_test_overrides_for_cli_tests()`.
#[test]
fn test_support_feature_keeps_security_overrides_disabled_until_opted_in() {
    let temp = tempfile::tempdir().unwrap();
    let lpm_home = temp.path().join("lpm-home");
    let project_dir = temp.path().join("project");
    let override_dir = temp.path().join("override-security");
    let managed_policy = temp.path().join("managed-security-policy.toml");
    std::fs::create_dir_all(&project_dir).unwrap();

    // Put a posture signed with TEST_SECRET_HEX in the real LPM_HOME security
    // directory and a different file signing secret beside it. In debug builds
    // `LPM_FORCE_FILE_VAULT=1` lets `load_authorized_posture` use that file
    // secret without touching the host OS keychain.
    let home_security = lpm_home.join("security");
    write_signed_posture(
        &home_security.join("approved-posture.json"),
        TEST_SECRET_HEX,
        "off",
    );
    std::fs::write(home_security.join("signing-secret.hex"), OTHER_SECRET_HEX).unwrap();
    write_signed_posture(
        &override_dir.join("approved-posture.json"),
        TEST_SECRET_HEX,
        "warn",
    );

    let _env = ScopedEnv::update([
        ("LPM_HOME", Some(lpm_home.as_os_str().to_owned())),
        (
            "LPM_SECURITY_DIR",
            Some(override_dir.as_os_str().to_owned()),
        ),
        (
            "LPM_SECURITY_POLICY_PATH",
            Some(managed_policy.as_os_str().to_owned()),
        ),
        (
            "LPM_TEST_SECURITY_SECRET_HEX",
            Some(std::ffi::OsString::from(TEST_SECRET_HEX)),
        ),
        (
            "LPM_TEST_SECURITY_AUTH_RESULT",
            Some(std::ffi::OsString::from("approve")),
        ),
        ("LPM_FORCE_FILE_VAULT", Some(std::ffi::OsString::from("1"))),
    ]);

    // Before opt-in: LPM_SECURITY_DIR must be ignored.
    assert_eq!(
        lpm_cli_approval::security_approval::security_dir().unwrap(),
        home_security,
        "feature = test-support alone must not honor LPM_SECURITY_DIR"
    );

    // Before opt-in: in debug builds (where LPM_FORCE_FILE_VAULT is active),
    // LPM_TEST_SECURITY_SECRET_HEX must be ignored so the posture signed with
    // TEST_SECRET_HEX fails verification against OTHER_SECRET_HEX.
    #[cfg(debug_assertions)]
    {
        let err = lpm_cli_approval::security_approval::load_authorized_posture().unwrap_err();
        assert!(
            matches!(err, LpmError::SecurityApprovalStore(ref msg) if msg.contains("failed signature verification")),
            "feature = test-support alone must not honor LPM_TEST_SECURITY_SECRET_HEX (got {err:?})"
        );
    }

    // Before opt-in: LPM_TEST_SECURITY_AUTH_RESULT=approve must not bypass
    // non-interactive fail-closed checks or trigger auto-approval.
    // `approve_project_runtime_override` with `EnvVar` + `json_output = true`
    // queries `is_automation(true)` -> `test_native_auth_override()` directly
    // and returns before any audit/keychain write.
    let err = lpm_cli_approval::security_approval::approve_project_runtime_override(
        ApprovalScope::ProvenanceUnverified,
        &project_dir,
        true,
        ApprovalSource::EnvVar,
        "test",
        &[],
    )
    .unwrap_err();
    assert!(
        matches!(err, LpmError::SecurityApprovalRequired(_)),
        "feature = test-support alone must not honor LPM_TEST_SECURITY_AUTH_RESULT (got {err:?})"
    );

    // Before opt-in in release builds: LPM_SECURITY_POLICY_PATH must be ignored.
    // `managed_policy` does not exist on disk yet, so if `LPM_SECURITY_POLICY_PATH`
    // leaked before opt-in `load_managed_protection_status()` would return
    // `Ok(status)` with `status.path == managed_policy_str` and trip `assert_ne!`.
    #[cfg(not(debug_assertions))]
    {
        let managed_policy_str = managed_policy.display().to_string();
        match lpm_cli_approval::security_approval::load_managed_protection_status() {
            Ok(status) => assert_ne!(
                status.path, managed_policy_str,
                "release build without opt-in must not honor LPM_SECURITY_POLICY_PATH"
            ),
            Err(err) => {
                #[cfg(not(windows))]
                let default_policy = std::path::Path::new("/etc/lpm/security-policy.toml");
                #[cfg(windows)]
                let default_policy =
                    std::path::Path::new(r"C:\ProgramData\lpm\security-policy.toml");
                assert!(
                    !matches!(
                        std::fs::symlink_metadata(default_policy),
                        Err(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound
                    ),
                    "release build without opt-in hit unexpected managed policy error with no host policy: {err}"
                );
            }
        }
    }

    // Write the override managed policy now and opt in (as `lpm-cli`'s
    // `#[cfg(test)]` harness does).
    std::fs::write(
        &managed_policy,
        "[policy]\nname = \"override\"\n\n[firewall]\nmode = \"enforce\"\n",
    )
    .unwrap();
    lpm_cli_approval::enable_test_overrides_for_cli_tests();

    assert_eq!(
        lpm_cli_approval::security_approval::security_dir().unwrap(),
        override_dir,
        "opted-in CLI unit test mode must honor LPM_SECURITY_DIR"
    );

    let posture = lpm_cli_approval::security_approval::load_authorized_posture().unwrap();
    assert_eq!(
        posture.sigstore_verify(),
        EnforceMode::Warn,
        "opted-in CLI unit test mode must honor LPM_TEST_SECURITY_SECRET_HEX"
    );

    let effective =
        lpm_cli_approval::security_approval::load_effective_authorized_posture().unwrap();
    assert_eq!(
        effective.posture.firewall_mode(),
        lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce,
        "opted-in CLI unit test mode must honor LPM_SECURITY_POLICY_PATH even in release builds"
    );

    // Weakening `warn -> off` invokes native approval, exercising
    // `LPM_TEST_SECURITY_AUTH_RESULT = "approve"`.
    lpm_cli_approval::security_approval::authorize_persistent_sigstore(
        EnforceMode::Off,
        false,
        "lpm config set sigstore.verify off",
    )
    .expect("opted-in CLI unit test mode must honor LPM_TEST_SECURITY_AUTH_RESULT");
    assert_eq!(
        lpm_cli_approval::security_approval::load_authorized_posture()
            .unwrap()
            .sigstore_verify(),
        EnforceMode::Off
    );
}
