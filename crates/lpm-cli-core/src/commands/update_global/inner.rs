use super::super::global_util::{
    InnerGlobalInstallOptions, SyntheticProjectJsonFormat, run_inner_global_install,
};
use super::prepare::{StagedUpgrade, UpgradePrep};
use lpm_common::LpmRoot;
use lpm_registry::RegistryClient;

pub(super) async fn do_install_upgrade(
    root: &LpmRoot,
    registry: &RegistryClient,
    prep: &UpgradePrep,
    staged: &StagedUpgrade,
    authorized_global_trust: lpm_workspace::TrustedDependencies,
    suppress_nested_output: bool,
) -> crate::commands::install::InstallOutcome<()> {
    let new_version = prep.new_version.to_string();
    run_inner_global_install(
        registry,
        InnerGlobalInstallOptions {
            state_root: root,
            install_root: &staged.install_root,
            package_name: &prep.name,
            package_version: &new_version,
            synthetic_project_scope: "@lpm-global-upgrade",
            authorized_global_trust: Some(authorized_global_trust),
            json_format: SyntheticProjectJsonFormat::Compact,
            suppress_nested_output,
            allow_new: false,
            strict_peer_dependencies_override: None,
            no_engine_strict: false,
            auto_build: false,
            strict_integrity: false,
            linker_override: None,
            advisor_override: None,
            strict_sandbox: false,
            no_sandbox: false,
            script_policy_override: None,
            min_release_age_override: None,
            min_release_age_exclude: &[],
            before_cutoff_nanos: None,
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
            verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
        },
    )
    .await
}
