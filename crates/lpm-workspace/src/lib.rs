//! Monorepo/workspace discovery and filtering for LPM.
//!
//! Detects workspace configurations from:
//! - `package.json` `"workspaces"` field (npm/yarn)
//! - `pnpm-workspace.yaml`
//!
//! Discovers member packages and reads their package.json for dependencies.
//!
//! Protocols: `workspace:*`, `catalog:`, and `catalog:{name}`.
//! `--filter` and workspace-aware `run` are supported.

mod audit_config;
mod catalog;
mod compat;
mod discovery;
mod error;
mod package_extensions;
mod package_json;
mod protocols;
mod trust;

pub use audit_config::{
    AuditConfig, AuditIgnoreExpiry, AuditIgnoreOrigin, AuditIgnorePackageSelector, AuditIgnoreRule,
    PnpmAuditConfigIds, extract_pnpm_audit_config_ids, is_valid_advisory_id, merge_audit_configs,
    parse_audit_config,
};
pub use catalog::{
    CatalogReferences, collect_catalog_references, prune_unused_package_json_catalogs,
    prune_unused_package_json_catalogs_str, prune_unused_pnpm_workspace_catalogs,
};
pub use compat::{
    ENGINES_BUN_IGNORED_META, ENGINES_NPM_IGNORED_META, ENGINES_PNPM_IGNORED_META,
    ENGINES_YARN_IGNORED_META, MANIFEST_COMPAT_CATALOG, ManifestCompatCatalogEntry,
    ManifestCompatIssue, ManifestCompatSeverity, PNPM_AUDIT_CONFIG_DRIFT_META,
    PNPM_PATCHES_DRIFT_META, PNPM_PEER_RULES_DRIFT_META, UNSUPPORTED_OVERRIDE_VALUES_META,
};
pub use discovery::{
    DirectoryIdentity, EnvContractWorkspace, LpmHomeAtProjectState, OpenWorkspaceRoot,
    PnpmReleaseAge, PnpmWorkspacePatchSettings, PublishProjectionContext,
    PublishWorkspaceGeneration, SkippedMemberSymlink, Workspace, WorkspaceDiscoveryWatchSnapshot,
    WorkspaceDiscoveryWatchTargets, WorkspaceLocation, WorkspaceMember, WorkspaceMemberMatcher,
    WorkspaceWatchTimestamp, WorkspaceWatchedDir,
    capture_publish_workspace_generation_from_open_root, collect_all_dependencies,
    directory_identity, discover_member_dirs_for_globs, discover_members_for_globs,
    discover_release_workspace_from_open_root,
    discover_release_workspace_with_generation_from_open_root, discover_workspace,
    discover_workspace_for_env_contracts, discover_workspace_from_open_root, find_package_root,
    find_project_config_root, find_project_root, find_workspace_location,
    find_workspace_location_with_package, find_workspace_root,
    find_workspace_root_from_open_project, find_workspace_root_package, is_project_config_root,
    is_same_directory, lpm_home_at_project_state,
    merge_standalone_pnpm_workspace_package_extensions, pnpm_workspace_defines_catalogs,
    pnpm_workspace_has_packages, read_pnpm_workspace_denied_builds,
    read_pnpm_workspace_patch_settings, read_pnpm_workspace_public_hoist_patterns,
    read_pnpm_workspace_release_age, read_pnpm_workspace_resolution_mode,
    read_pnpm_workspace_verify_deps_before_run, read_publish_projection_from_open_root,
    read_workspace_root_package, workspace_declares_member, workspace_discovery_watch_dirs,
    workspace_discovery_watch_snapshot, workspace_discovery_watch_targets,
    workspace_manifest_paths_from_open_root, workspace_root_exclusion_globs,
    yarnrc_defines_catalogs,
};
pub use error::WorkspaceError;
pub use package_extensions::{
    PackageExtensionPeerMeta, PackageExtensionSpec, PackageExtensionsConfig,
    merge_package_extensions, parse_package_extension_selector, parse_package_extensions,
    resolve_package_extensions_catalogs,
};
pub use package_json::{
    BinConfig, CatalogMode, DependencyMeta, DevEngineEntry, DevEngineOnFail, DevEngines, LpmConfig,
    NamedQueryConfig, NamedQueryRule, PackageJson, PatchedDependencyEntry, PeerDependencyMeta,
    PeerDependencyRules, PeerDepsResult, PnpmRaw, WorkspaceInjection, WorkspacesConfig,
    directories_bin_entries, manifest_bytes_may_contain_bin, normalize_bin_command_name,
    normalize_bin_path, package_json_from_value, parse_bin_entries_for_dir, parse_bin_field,
    parse_dev_engines_package_manager, parse_env_contract_package_json, parse_name_and_bin_field,
    parse_named_queries_object, parse_named_query_config, parse_peer_dependencies,
    parse_unshadowed_peer_dependencies, read_package_json, read_peer_dependencies,
};
pub use protocols::{
    CatalogProtocolError, CatalogProtocolResolution, WorkspaceDependencyTarget,
    WorkspaceTargetIndex, parse_workspace_protocol, resolve_catalog_protocol,
    resolve_catalog_reference, resolve_workspace_protocol, validate_workspace_protocol_version,
    version_satisfies_range, workspace_dependency_target, workspace_relative_path,
};
pub use trust::{
    ApprovalMetadata, ProvenanceSnapshot, ProvenanceStatus, TrustMatch, TrustedDependencies,
    TrustedDependencyBinding,
};
