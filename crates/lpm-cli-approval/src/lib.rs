//! Security approval store, managed policy, elevation, capability, trust
//! snapshot, security floor, and firewall bypass primitives for `lpm-cli`.

pub mod capability;
pub mod elevation;
pub mod exotic_subdeps_config;
pub mod firewall_bypass;
pub mod npm_firewall_config;
pub mod npm_firewall_runtime;
pub mod privilege;
pub mod project_state_ignore;
pub mod sandbox_config;
pub mod script_policy_config;
pub mod security_approval;
pub mod security_floor;
pub mod source_analysis_config;
pub mod trust_snapshot;

#[cfg(any(test, feature = "test-support"))]
static TEST_OVERRIDES_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(cfg!(test));

/// Opts in to unit-test security store and native-auth environment overrides
/// (`LPM_SECURITY_DIR`, `LPM_TEST_SECURITY_SECRET_HEX`,
/// `LPM_TEST_SECURITY_AUTH_RESULT`, keyring-account isolation, and cache
/// bypass) for in-process `lpm-cli` unit tests.
///
/// Even when Cargo feature unification compiles `feature = "test-support"`
/// into a non-test `lpm-rs` executable during `--workspace` runs, nothing in
/// non-test `lpm-cli` code calls this, so those overrides stay inactive.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn enable_test_overrides_for_cli_tests() {
    TEST_OVERRIDES_ENABLED.store(true, std::sync::atomic::Ordering::Release);
}

#[inline]
pub(crate) fn test_overrides_enabled() -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        TEST_OVERRIDES_ENABLED.load(std::sync::atomic::Ordering::Acquire)
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        false
    }
}
