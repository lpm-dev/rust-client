//! Global and project configuration schemas, precedence rules, and TOML I/O
//! for LPM CLI.

pub mod exotic_subdeps_config;
pub mod global_config;
pub mod integrity_config;
pub mod io;
pub mod lpm_insights_config;
pub mod lpm_skills_config;
pub mod migration_warnings;
pub mod npm_firewall_config;
pub mod package_import_method_config;
pub mod precedence;
pub mod prefer_offline_config;
pub mod project_config;
pub mod release_age_config;
pub mod sandbox_config;
pub mod script_policy_config;
pub mod socket_config;
pub mod source_analysis_config;
pub mod trust_policy_config;
pub mod typosquat_config;
pub mod verify_deps_config;
pub mod workspace_concurrency_config;
pub mod workspace_filter_config;

pub use global_config::{GlobalConfig, parse_env_bool, parse_user_bool};
pub use integrity_config::{
    INTEGRITY_KEY, INTEGRITY_VALUES, parse_integrity_policy_selection,
    resolve_object_integrity_policy,
};
pub use package_import_method_config::{
    PackageImportMethodInputs, PackageImportMethodSource, ResolvedPackageImportMethod,
    parse_npmrc_package_import_method, parse_package_import_method, read_package_import_method_env,
    resolve_global_package_import_method, resolve_package_import_method_layers,
};
pub use typosquat_config::{TYPOSQUAT_GUARD_KEY, TYPOSQUAT_GUARD_VALUES, TyposquatGuardSelection};

#[cfg(test)]
lpm_cli_test_support::before_unit_tests!(
    lpm_cli_test_support::test_env::isolate_from_user_lpm_home
);
