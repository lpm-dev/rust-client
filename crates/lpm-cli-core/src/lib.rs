//! CLI command implementations and dispatch for the LPM Rust client.
//!
//! Separated from the thin `lpm-cli` binary crate so cold command surfaces can
//! compile with `opt-level = "z"` while the root binary retains `opt-level = 3`
//! fat LTO and symbol stripping for the hot install/resolver/store core.

// Apple's ld notes that a debug test binary's __eh_frame exceeds the 16 MB its
// compact unwind table can address, which only slows unwinding a panic. Rust
// reports linker output as a warning since 1.97; release builds stay under the
// limit and keep every linker message.
#![cfg_attr(
    all(test, target_os = "macos", debug_assertions),
    allow(linker_messages)
)]

mod added_sources_state;
mod auth;
mod auth_storage_notice;
mod cli;
mod commands;
mod dependency_skills;
mod doctor_catalog;
mod editor_skills;
mod global_blocked_set;
mod graph_render;
mod import_rewriter;
mod lpm_config;
mod oidc;
mod open_file_limit;
mod outbound_http;
mod package_manager_policy;
mod package_manager_switch;
mod path_onboarding;
mod prefer_offline_config;
mod privilege;
mod project_fs;
mod provenance_fetch;
mod release_plan;
mod sigstore_verify;
mod swift_manifest;
mod tool_pin_validation;
mod tsc_status;
mod upgrade_constraints;
mod upgrade_engine;
mod verify_deps;
mod xcode_project;

pub(crate) use lpm_cli_approval::{
    capability, elevation, exotic_subdeps_config, firewall_bypass, npm_firewall_config,
    sandbox_config, script_policy_config, security_approval, security_floor, trust_snapshot,
};
pub(crate) use lpm_cli_config::{
    lpm_insights_config, lpm_skills_config, precedence, socket_config, verify_deps_config,
    workspace_concurrency_config, workspace_filter_config,
};
pub(crate) use lpm_cli_infra::{tunnel_session_auth, vercel};
pub(crate) use lpm_cli_install::{
    before_config, build_state, engine_check, engine_strict_config, install_recovery,
    install_state, intelligence, linker_config, manifest_dependency, manifest_tx,
    npm_public_source, overrides_state, patch_engine, patch_fs, patch_state, registry_signatures,
    release_age_config, release_age_selection, resolution_mode_config, resolver_error, save_config,
    save_spec, socket_dev, source_analysis_config, trust_policy_config, typosquat_guard,
    version_diff, workspace_discovery_cache, workspace_focus, workspace_select,
};
pub(crate) use lpm_cli_self_update::{
    build_version, release_channel, release_lookup, update_check,
};
pub(crate) use lpm_cli_ui::{
    color_policy, install_ui, json_contract, json_stream, live_region, output, prompt,
    terminal_output,
};
pub(crate) use lpm_common::directory_transaction;
pub(crate) use lpm_sigstore::{provenance, provenance_bundle, sigstore};
pub use release_plan::fault_injection::{
    ReleaseFaultInjectionHooks, ensure_fault_injection_supported,
    register_hooks as register_release_fault_injection_hooks,
};

#[cfg(test)]
lpm_cli_test_support::before_unit_tests!(|| {
    lpm_cli_test_support::test_env::isolate_from_user_lpm_home();
    lpm_cli_approval::block_os_keyring_for_unit_tests();
});

#[cfg(test)]
pub(crate) mod test_env {
    use std::ffi::OsString;

    pub(crate) fn alone_in_a_process(path: &str) -> bool {
        crate::commands::install_host::register();
        lpm_cli_test_support::test_env::alone_in_a_process(path)
    }

    pub(crate) fn isolated_lpm_home() -> (tempfile::TempDir, ScopedEnv) {
        crate::commands::install_host::register();
        lpm_cli_approval::enable_test_overrides_for_cli_tests();
        lpm_cli_install::enable_test_overrides_for_cli_tests();
        lpm_cli_infra::vercel::disable_client_pooling_for_tests();
        lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
        let (dir, _inner) = lpm_cli_test_support::test_env::isolated_lpm_home();
        (dir, ScopedEnv { _inner })
    }

    pub(crate) struct ScopedEnv {
        _inner: lpm_cli_test_support::test_env::ScopedEnv,
    }

    impl ScopedEnv {
        pub(crate) fn set<I>(vars: I) -> Self
        where
            I: IntoIterator<Item = (&'static str, OsString)>,
        {
            crate::commands::install_host::register();
            lpm_cli_approval::enable_test_overrides_for_cli_tests();
            lpm_cli_install::enable_test_overrides_for_cli_tests();
            lpm_cli_infra::vercel::disable_client_pooling_for_tests();
            lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
            Self {
                _inner: lpm_cli_test_support::test_env::ScopedEnv::set(vars),
            }
        }

        pub(crate) fn update<I>(vars: I) -> Self
        where
            I: IntoIterator<Item = (&'static str, Option<OsString>)>,
        {
            crate::commands::install_host::register();
            lpm_cli_approval::enable_test_overrides_for_cli_tests();
            lpm_cli_install::enable_test_overrides_for_cli_tests();
            lpm_cli_infra::vercel::disable_client_pooling_for_tests();
            lpm_sigstore::sigstore_verify::disable_global_trust_store_io_for_tests();
            Self {
                _inner: lpm_cli_test_support::test_env::ScopedEnv::update(vars),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_tracing {
    pub(crate) use lpm_cli_test_support::test_tracing::with_default;

    pub(crate) fn captured_logs<T>(f: impl FnOnce() -> T) -> (T, String) {
        lpm_cli_test_support::test_tracing::captured_logs_for_target(env!("CARGO_CRATE_NAME"), f)
    }
}

#[cfg(test)]
pub(crate) use cli::Commands;
pub(crate) use cli::{BundleFormat, BundlePlatform, CheckEngine, Cli};

/// Entry point invoked by the thin `lpm-cli` binary after process-level
/// allocator, macOS version guard, panic hook, and optional test hooks are set.
pub fn run_cli(trim_allocator: fn()) -> miette::Result<()> {
    commands::install::register_allocator_trimmer(trim_allocator);
    commands::install_host::register();
    cli::run()
}

/// Runs process-exit cleanup after the main thread unwound a stdout
/// broken-pipe panic so active broker sessions and refreshes settle cleanly.
pub fn cleanup_after_broken_pipe() {
    cli::cleanup_after_broken_pipe();
}

/// Returns true when a panic message originated from a stdout broken-pipe write.
pub fn is_stdout_broken_pipe_message(payload: &str) -> bool {
    cli::is_stdout_broken_pipe_message(payload)
}

/// Returns true when a panic message originated from a stderr broken-pipe write.
pub fn is_stderr_broken_pipe_message(payload: &str) -> bool {
    cli::is_stderr_broken_pipe_message(payload)
}

/// Returns true when a caught panic payload originated from a stdout broken-pipe write.
pub fn is_stdout_broken_pipe_payload(payload: &(dyn std::any::Any + Send)) -> bool {
    cli::is_stdout_broken_pipe_payload(payload)
}

/// Returns true when a caught panic payload originated from a stderr broken-pipe write.
pub fn is_stderr_broken_pipe_payload(payload: &(dyn std::any::Any + Send)) -> bool {
    cli::is_stderr_broken_pipe_payload(payload)
}

/// Returns true when a panic hook event originated from a stdout broken-pipe write.
pub fn is_stdout_broken_pipe_panic(info: &std::panic::PanicHookInfo<'_>) -> bool {
    cli::is_stdout_broken_pipe_panic(info)
}

/// Returns true when a panic hook event originated from a stderr broken-pipe write.
pub fn is_stderr_broken_pipe_panic(info: &std::panic::PanicHookInfo<'_>) -> bool {
    cli::is_stderr_broken_pipe_panic(info)
}

/// Exit status when a panic unwinds from writing to a closed stderr pipe.
pub const fn stderr_broken_pipe_exit_code() -> i32 {
    cli::stderr_broken_pipe_exit_code()
}
