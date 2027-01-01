// Apple's ld notes that a debug test binary's __eh_frame exceeds the 16 MB its
// compact unwind table can address, which only slows unwinding a panic. Rust
// reports linker output as a warning since 1.97; release builds stay under the
// limit and keep every linker message.
#![cfg_attr(
    all(test, target_os = "macos", debug_assertions),
    allow(linker_messages)
)]

//! Hot install, rebuild, workspace resolution, linking, and security-policy
//! core for `lpm-cli`. Compiled at `opt-level = 3`.

pub mod before_config;
pub mod build_state;
pub mod engine_check;
pub mod engine_strict_config;
pub mod global_trust_scope;
pub mod install;
pub mod install_recovery;
pub mod install_state;
pub mod install_targets;
pub mod intelligence;
pub mod linker_config;
pub mod manifest_dependency;
pub mod manifest_tx;
pub mod npm_public_source;
pub mod overrides_state;
pub mod package_manager_release_age;
pub mod patch_engine;
pub mod patch_fs;
pub mod patch_state;
pub mod private_cache_dir;
pub mod provenance_fetch;
pub mod prune_registration;
pub mod rebuild;
pub mod registry_reads;
pub mod registry_signatures;
pub mod release_age_config;
pub mod release_age_selection;
pub mod resolution_mode_config;
pub mod resolver_error;
pub mod root_lifecycle;
pub mod run_runtime;
pub mod save_config;
pub mod save_spec;
pub mod security_check;
pub mod socket_dev;
pub mod source_analysis_config;
pub mod triage_advisor_session;
pub mod trust_policy_config;
pub mod typosquat_guard;
pub mod unshared_packages;
pub mod version_diff;
pub mod workspace_discovery_cache;
pub mod workspace_focus;
pub mod workspace_select;

pub(crate) use lpm_cli_approval::{
    capability, exotic_subdeps_config, firewall_bypass, npm_firewall_config, sandbox_config,
    script_policy_config, security_approval, security_floor, trust_snapshot,
};
pub(crate) use lpm_cli_config::{
    lpm_insights_config, lpm_skills_config, socket_config, verify_deps_config,
    workspace_filter_config,
};
pub(crate) use lpm_cli_self_update::build_version;
pub(crate) use lpm_cli_ui::{install_ui, json_contract, output, prompt};
pub(crate) use lpm_common::directory_transaction;
pub(crate) use lpm_sigstore::provenance_bundle;

pub(crate) mod commands {
    pub(crate) use crate::{install, install_targets, rebuild, registry_reads, root_lifecycle};
    pub(crate) mod run {
        pub(crate) use crate::run_runtime::*;
    }
}

#[cfg(any(test, feature = "test-support"))]
static TEST_OVERRIDES_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(cfg!(test));

/// Opts in to in-process unit-test isolation overrides (`build_state`
/// deterministic signing secret, `engine_check` empty recorded node versions,
/// and `install_state` empty global config) for downstream `lpm-cli` unit
/// tests. Safe under `--workspace` feature unification: non-test binaries never
/// call this, so production paths remain active.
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

#[cfg(test)]
pub(crate) use lpm_cli_test_support::test_tracing;

#[cfg(test)]
lpm_cli_test_support::before_unit_tests!(|| {
    lpm_cli_test_support::test_env::isolate_from_user_lpm_home();
    lpm_cli_approval::block_os_keyring_for_unit_tests();
});

#[cfg(test)]
pub(crate) mod test_env {
    use std::ffi::OsString;

    pub(crate) struct ScopedEnv {
        _inner: lpm_cli_test_support::test_env::ScopedEnv,
    }

    impl ScopedEnv {
        pub(crate) fn set<I>(vars: I) -> Self
        where
            I: IntoIterator<Item = (&'static str, OsString)>,
        {
            lpm_cli_approval::enable_test_overrides_for_cli_tests();
            lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
            Self {
                _inner: lpm_cli_test_support::test_env::ScopedEnv::set(vars),
            }
        }

        pub(crate) fn update<I>(vars: I) -> Self
        where
            I: IntoIterator<Item = (&'static str, Option<OsString>)>,
        {
            lpm_cli_approval::enable_test_overrides_for_cli_tests();
            lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
            Self {
                _inner: lpm_cli_test_support::test_env::ScopedEnv::update(vars),
            }
        }
    }
}
