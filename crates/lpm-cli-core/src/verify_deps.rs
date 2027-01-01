use std::cell::OnceCell;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use lpm_common::LpmError;
use lpm_store::SecurityAnalysisPolicy;
use lpm_workspace::PackageJson;

use crate::commands::config::GlobalConfig;
use crate::commands::install::{
    FirewallBypassReport, FrozenLockfileMode, InstallCallerContext, InstallOmitPolicy,
    RecursiveInstallOptions,
};
use crate::verify_deps_config::{
    VERIFY_DEPS_BEFORE_RUN_ENV, VERIFY_DEPS_BEFORE_RUN_JSON_KEY, VerifyDepsCommand, VerifyDepsMode,
    default_verify_deps_mode, parse_verify_deps_json_value, read_verify_deps_env,
    read_verify_deps_from_global_lenient, read_verify_deps_from_table,
};

fn load_global_config_with_status() -> (GlobalConfig, bool) {
    match GlobalConfig::load_checked() {
        Ok(cfg) => (cfg, true),
        Err(_) => (GlobalConfig::empty(), false),
    }
}

fn resolve_security_verification_for_global(
    global: &GlobalConfig,
    global_config_valid: bool,
    project_dir: Option<&Path>,
) -> crate::install_state::ReadonlySecurityVerificationState {
    if !global_config_valid {
        return crate::install_state::ReadonlySecurityVerificationState::Invalid;
    }
    crate::install_state::resolve_security_verification_readonly(global, project_dir)
}

use crate::install_state::{
    INSTALL_LIFECYCLE_ACTIVE_ENV, OmitInstallState, current_platform_key, omit_install_state_path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyDepsSyncOutcome {
    Continue,
    NeedsAsyncInstall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum VerifiedOutcome {
    Fresh,
    Warned,
    Skipped,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct VerifiedScopeEntry {
    root: String,
    stamp: String,
    #[serde(default = "default_verified_outcome")]
    outcome: VerifiedOutcome,
    #[serde(default)]
    workspace_wide: bool,
    #[serde(default)]
    verified_at_unix_nanos: u128,
}

fn default_verified_outcome() -> VerifiedOutcome {
    VerifiedOutcome::Fresh
}

enum FreshnessDecision {
    Skip,
    AlreadyVerified,
    Fresh {
        scope_root: PathBuf,
        scope_workspace_wide: bool,
        unlock_backed: bool,
    },
    Stale {
        mode: VerifyDepsMode,
        scope_root: PathBuf,
        scope_workspace_wide: bool,
        workspace_root: Option<PathBuf>,
        project_dir: PathBuf,
        omit_policy: InstallOmitPolicy,
    },
}

fn running_inside_install_lifecycle() -> bool {
    lpm_common::runs_inside_an_install()
        || std::env::var_os(INSTALL_LIFECYCLE_ACTIVE_ENV).is_some_and(|v| !v.is_empty())
}

fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

fn file_mtime_unix_nanos(path: &Path) -> Option<u128> {
    std::fs::symlink_metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_nanos())
}

fn find_bounded_project_root(start_dir: &Path) -> PathBuf {
    let home = dirs::home_dir();
    lpm_workspace::find_project_config_root(start_dir, home.as_deref())
        .unwrap_or_else(|| start_dir.to_path_buf())
}

fn canonical_scope_root(scope_root: &Path) -> PathBuf {
    std::fs::canonicalize(scope_root).unwrap_or_else(|_| scope_root.to_path_buf())
}

fn file_mtime_size_tag(path: &Path) -> String {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return "-".to_string();
    };
    if !meta.is_file() {
        return "-".to_string();
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
    format!("{}:{}.{}", meta.len(), mtime.0, mtime.1)
}

fn scope_freshness_stamp(canonical_root: &Path) -> String {
    let nm_exists = u8::from(canonical_root.join("node_modules").is_dir());
    let env_mode =
        std::env::var(crate::resolution_mode_config::RESOLUTION_MODE_ENV).unwrap_or_default();
    let focus_env = std::env::var(crate::workspace_focus::FOCUS_ENV_VAR).unwrap_or_default();
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        file_mtime_size_tag(&canonical_root.join("package.json")),
        file_mtime_size_tag(&canonical_root.join(lpm_lockfile::LOCKFILE_NAME)),
        file_mtime_size_tag(&canonical_root.join("pnpm-workspace.yaml")),
        file_mtime_size_tag(&canonical_root.join(".yarnrc.yml")),
        file_mtime_size_tag(&canonical_root.join("lpm.toml")),
        file_mtime_size_tag(&canonical_root.join(".lpm").join("workspace-sync-noop.json")),
        file_mtime_size_tag(&canonical_root.join(".lpm").join("focus.json")),
        nm_exists,
        env_mode,
        focus_env,
    )
}

fn parse_verified_entries(raw: &str) -> Vec<VerifiedScopeEntry> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<VerifiedScopeEntry>>(trimmed).unwrap_or_default()
}

fn current_verified_entries() -> Vec<VerifiedScopeEntry> {
    let mut entries = Vec::new();
    if let Some(raw) = std::env::var_os(lpm_runner::script::LPM_DEPS_VERIFIED_ENV)
        && let Some(text) = raw.to_str()
    {
        entries.extend(parse_verified_entries(text));
    }
    if let Some(marker) = lpm_runner::script::verified_deps_marker() {
        for entry in parse_verified_entries(&marker) {
            if let Some(existing) = entries.iter_mut().find(|e| e.root == entry.root) {
                *existing = entry;
            } else {
                entries.push(entry);
            }
        }
    }
    entries
}

fn workspace_members_unchanged_since(ws_root: &Path, verified_at_unix_nanos: u128) -> bool {
    if verified_at_unix_nanos == 0 {
        return false;
    }
    let Ok(Some(workspace)) = lpm_workspace::discover_workspace(ws_root) else {
        return false;
    };
    workspace.members.iter().all(|member| {
        file_mtime_unix_nanos(&member.path.join("package.json"))
            .is_some_and(|mtime| mtime <= verified_at_unix_nanos)
    })
}

fn verified_entry_from_list(
    entries: &[VerifiedScopeEntry],
    scope_root: &Path,
    require_workspace_wide: bool,
    member_dir: Option<&Path>,
    check_all_members: bool,
) -> Option<VerifiedOutcome> {
    let canonical = canonical_scope_root(scope_root);
    let canonical_str = canonical.to_string_lossy();
    let entry = entries.iter().find(|e| e.root == canonical_str)?;
    if require_workspace_wide && !entry.workspace_wide {
        return None;
    }
    if entry.outcome == VerifiedOutcome::Skipped {
        return Some(VerifiedOutcome::Skipped);
    }
    let current_stamp = scope_freshness_stamp(&canonical);
    if entry.stamp != current_stamp {
        return None;
    }
    if let Some(member) = member_dir {
        let member_pkg = member.join("package.json");
        if let Some(member_mtime) = file_mtime_unix_nanos(&member_pkg)
            && entry.verified_at_unix_nanos > 0
            && member_mtime > entry.verified_at_unix_nanos
        {
            return None;
        }
    }
    if check_all_members
        && !workspace_members_unchanged_since(&canonical, entry.verified_at_unix_nanos)
    {
        return None;
    }
    Some(entry.outcome)
}

fn recorded_outcome_for_project(
    effective_project_dir: &Path,
    workspace_root: Option<&Path>,
    workspace_wide: bool,
) -> Option<VerifiedOutcome> {
    let has_env =
        std::env::var_os(lpm_runner::script::LPM_DEPS_VERIFIED_ENV).is_some_and(|v| !v.is_empty());
    let has_marker = lpm_runner::script::verified_deps_marker().is_some_and(|v| !v.is_empty());
    if !has_env && !has_marker {
        return None;
    }
    let entries = current_verified_entries();
    if entries.is_empty() {
        return None;
    }
    if workspace_wide {
        let ws_scope = workspace_root.unwrap_or(effective_project_dir);
        return verified_entry_from_list(
            &entries,
            ws_scope,
            workspace_root.is_some(),
            None,
            workspace_root.is_some(),
        );
    }
    if let Some(outcome) =
        verified_entry_from_list(&entries, effective_project_dir, false, None, false)
    {
        return Some(outcome);
    }
    if let Some(ws_root) = workspace_root {
        let is_root = lpm_workspace::is_same_directory(effective_project_dir, ws_root);
        let member_check = if is_root {
            None
        } else {
            Some(effective_project_dir)
        };
        return verified_entry_from_list(&entries, ws_root, !is_root, member_check, false);
    }
    None
}

fn outcome_satisfies_mode(outcome: VerifiedOutcome, mode: VerifyDepsMode) -> bool {
    match outcome {
        VerifiedOutcome::Fresh | VerifiedOutcome::Skipped => true,
        VerifiedOutcome::Warned => mode == VerifyDepsMode::Warn,
    }
}

pub(crate) fn recorded_dev_outcome(project_dir: &Path) -> Option<VerifiedOutcome> {
    if running_inside_install_lifecycle() {
        return Some(VerifiedOutcome::Fresh);
    }
    let effective_dir = find_bounded_project_root(project_dir);
    let (workspace_root, _) = resolve_workspace_ownership(&effective_dir, false);
    recorded_outcome_for_project(&effective_dir, workspace_root.as_deref(), false)
}

pub(crate) fn record_verified_scope_with_outcome(
    scope_root: &Path,
    outcome: VerifiedOutcome,
    workspace_wide: bool,
) {
    let canonical = canonical_scope_root(scope_root);
    let root_str = canonical.to_string_lossy().into_owned();
    let stamp = if outcome == VerifiedOutcome::Skipped {
        String::new()
    } else {
        scope_freshness_stamp(&canonical)
    };
    let verified_at_unix_nanos = now_unix_nanos();
    let mut entries = current_verified_entries();
    let updated = VerifiedScopeEntry {
        root: root_str.clone(),
        stamp,
        outcome,
        workspace_wide,
        verified_at_unix_nanos,
    };
    if let Some(existing) = entries.iter_mut().find(|e| e.root == root_str) {
        *existing = updated;
    } else {
        entries.push(updated);
    }
    if let Ok(serialized) = serde_json::to_string(&entries) {
        lpm_runner::script::set_verified_deps_marker(serialized);
    }
}

fn record_fresh_scope_if_allowed(scope_root: &Path, workspace_wide: bool) {
    let (global, global_valid) = load_global_config_with_status();
    let state = resolve_security_verification_for_global(&global, global_valid, Some(scope_root));
    if state.allows_verified_marker() {
        record_verified_scope_with_outcome(scope_root, VerifiedOutcome::Fresh, workspace_wide);
    }
}

pub(crate) fn record_fresh_scope_for_project(project_dir: &Path) {
    let effective_dir = find_bounded_project_root(project_dir);
    record_fresh_scope_if_allowed(&effective_dir, false);
}

pub(crate) fn record_warned_scope_for_project(project_dir: &Path) {
    let effective_dir = find_bounded_project_root(project_dir);
    record_verified_scope_with_outcome(&effective_dir, VerifiedOutcome::Warned, false);
}

pub(crate) fn record_skipped_scope_for_project(project_dir: &Path) {
    let effective_dir = find_bounded_project_root(project_dir);
    record_verified_scope_with_outcome(&effective_dir, VerifiedOutcome::Skipped, false);
}

fn check_omit_install_state(
    project_dir: &Path,
    pkg_content: &str,
    package: Option<&PackageJson>,
    global: &GlobalConfig,
    workspace_detected: bool,
    preloaded_lock_toml: Option<&str>,
    security_state: &crate::install_state::ReadonlySecurityVerificationState,
) -> Option<(bool, InstallOmitPolicy)> {
    let raw = lpm_common::read_file_capped(
        &omit_install_state_path(project_dir),
        lpm_common::STATE_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    let state: OmitInstallState = serde_json::from_slice(&raw).ok()?;
    let omit_policy = InstallOmitPolicy {
        dev: state.omit_dev,
        optional: state.omit_optional,
    };
    if state.install_hash.is_empty()
        || !security_state.matches_preflight(state.security_verification_key.as_deref())
    {
        return Some((false, omit_policy));
    }
    let Some(pkg) = package else {
        return Some((false, omit_policy));
    };
    let Ok((configured_linker, _)) = (if workspace_detected
        && pkg.lpm.as_ref().and_then(|l| l.linker.as_deref()).is_none()
    {
        crate::linker_config::resolve_effective_linker_with_source(None, pkg, global, project_dir)
    } else {
        crate::linker_config::resolve_effective_linker_with_source_and_workspace(
            None,
            pkg,
            global,
            workspace_detected,
        )
    }) else {
        return Some((false, omit_policy));
    };
    let linker_env_active = crate::linker_config::read_linker_env()
        .ok()
        .flatten()
        .is_some();
    let linker_mode = (!linker_env_active)
        .then(|| {
            state
                .linker_override_base
                .as_deref()
                .and_then(|base| lpm_linker::LinkerMode::parse_str(base).ok())
                .filter(|&base| base == configured_linker)
                .and_then(|_| lpm_linker::LinkerMode::parse_str(&state.linker).ok())
        })
        .flatten()
        .unwrap_or(configured_linker);
    let Ok(object_integrity_policy) =
        crate::commands::config::resolve_object_integrity_policy(global)
    else {
        return Some((false, omit_policy));
    };
    let Ok(source_analysis_enabled) =
        crate::source_analysis_config::read_install_time_source_analysis(global)
    else {
        return Some((false, omit_policy));
    };
    let security_analysis_policy = if source_analysis_enabled {
        SecurityAnalysisPolicy::Enabled
    } else {
        SecurityAnalysisPolicy::Disabled
    };
    let workspace_hint = if workspace_detected {
        crate::resolution_mode_config::WorkspaceRootHint::Discover
    } else {
        crate::resolution_mode_config::WorkspaceRootHint::Known(None)
    };
    let Ok(current_resolution_mode) =
        crate::resolution_mode_config::resolve_resolution_mode_with_hint(
            project_dir,
            Some(pkg),
            workspace_hint,
            None,
            Some(global),
        )
    else {
        return Some((false, omit_policy));
    };
    let resolution_mode_ok =
        crate::resolution_mode_config::lockfile_resolution_mode(current_resolution_mode)
            == state.resolution_mode.as_deref();
    let current_strict_hoist = crate::linker_config::resolve_effective_strict_hoist_for_linker(
        linker_mode,
        None,
        Some(pkg),
        global,
        project_dir,
    );
    let strict_hoist_ok = match state.strict_hoist {
        Some(recorded) => recorded == current_strict_hoist,
        None => linker_mode != lpm_linker::LinkerMode::Linked,
    };
    let Ok(current_virtual_store) =
        crate::linker_config::resolve_effective_virtual_store_for_linker(
            linker_mode,
            None,
            Some(pkg),
            global,
            project_dir,
        )
    else {
        return Some((false, omit_policy));
    };
    let virtual_store_ok = match state.virtual_store.as_deref() {
        Some(recorded) => recorded == current_virtual_store.as_str(),
        None => current_virtual_store == lpm_linker::VirtualStoreMode::Local,
    };
    // A copied project still links to the packages that are the original's own.
    let unshared_packages_ok = lpm_cli_install::unshared_packages::record_is_current(
        state.unshared_packages.as_deref(),
        project_dir,
        pkg_content,
        || project_dir.join(lpm_lockfile::LOCKFILE_NAME).exists(),
    );
    let store_version = lpm_store::StoreVersion::from_env();
    let target =
        lpm_runtime::effective_runtime::detect_effective_runtime_for_project(project_dir).target;
    lpm_common::platform::with_sync_target_platform(target, || {
        let nm = project_dir.join("node_modules");
        let env_ok = resolution_mode_ok
            && strict_hoist_ok
            && virtual_store_ok
            && unshared_packages_ok
            && (state.linker.is_empty() || state.linker == linker_mode.as_str())
            && (state.store_version.is_empty() || state.store_version == store_version.to_string())
            && (state.platform.is_empty() || state.platform == current_platform_key());
        if !env_ok
            || (state.has_node_modules && !nm.is_dir())
            || crate::install_recovery::pending(project_dir)
            || lpm_linker::v2::detect_foreign_package_manager(project_dir).is_some()
        {
            return Some((false, omit_policy));
        }
        if state.has_node_modules {
            if store_version.uses_virtual_store()
                && crate::install_state::owned_package_symlinks_broken(&nm)
            {
                return Some((false, omit_policy));
            }
            let current_has_manifest =
                crate::install_state::project_has_ownership_manifest(project_dir);
            let expects_manifest = state.has_ownership_manifest.unwrap_or(true);
            if expects_manifest && !current_has_manifest {
                return Some((false, omit_policy));
            }
            let has_owned_layout = state.has_ownership_manifest == Some(true)
                || current_has_manifest
                || nm.join(".lpm").symlink_metadata().is_ok()
                || lpm_linker::v2::hoisted_v2_id_path(project_dir)
                    .symlink_metadata()
                    .is_ok()
                || lpm_linker::v2::hoisted_v2_nm_id_path(project_dir)
                    .symlink_metadata()
                    .is_ok();
            if has_owned_layout
                && !crate::install_state::node_modules_entries_intact_after_cache_write(
                    project_dir,
                    &nm,
                    None,
                )
            {
                return Some((false, omit_policy));
            }
        }
        if !crate::install_state::effective_patched_dependencies_match(
            project_dir,
            pkg_content,
            state.patch_fingerprint.as_deref(),
        ) {
            return Some((false, omit_policy));
        }
        let lock_owned;
        let lock_content: &str = match preloaded_lock_toml {
            Some(toml) => toml,
            None => {
                lock_owned =
                    (*crate::commands::install::workspace_lockfile::active_lockfile_content(
                        project_dir,
                    ))
                    .clone();
                &lock_owned
            }
        };
        let current_hash = crate::install_state::compute_project_install_fingerprint(
            project_dir,
            pkg_content,
            lock_content,
            linker_mode,
            object_integrity_policy,
            security_analysis_policy,
            store_version,
        );
        Some((state.install_hash == current_hash, omit_policy))
    })
}

/// Evaluate omit-state freshness for `lpm dev` when `.lpm/install-hash` is
/// absent because the project was installed with `--prod` / `--omit`.
pub(crate) fn check_project_omit_state(project_dir: &Path) -> Option<(bool, InstallOmitPolicy)> {
    if project_dir.join(".lpm").join("install-hash").is_file()
        || !omit_install_state_path(project_dir).is_file()
    {
        return None;
    }
    let content = read_optional_package_content(project_dir).ok()??;
    let pkg = parse_package_json_content(&project_dir.join("package.json"), &content).ok();
    let (ws_root, _) = resolve_workspace_ownership(project_dir, false);
    let (global, global_valid) = load_global_config_with_status();
    let security_state =
        resolve_security_verification_for_global(&global, global_valid, Some(project_dir));
    check_omit_install_state(
        project_dir,
        &content,
        pkg.as_ref(),
        &global,
        ws_root.is_some(),
        None,
        &security_state,
    )
}

pub(crate) fn package_has_no_dependencies(package: &PackageJson) -> bool {
    package.dependencies.is_empty()
        && package.dev_dependencies.is_empty()
        && package.optional_dependencies.is_empty()
        && package.peer_dependencies.is_empty()
        && package.workspaces.is_none()
}

pub(crate) fn project_has_lpm_install_state(
    project_dir: &Path,
    workspace_root: Option<&Path>,
) -> bool {
    if project_dir.join(".lpm").join("install-hash").is_file()
        || omit_install_state_path(project_dir).is_file()
    {
        return true;
    }
    if let Some(ws_root) = workspace_root
        && (ws_root
            .join(".lpm")
            .join("workspace-sync-noop.json")
            .is_file()
            || ws_root.join(".lpm").join("install-hash").is_file()
            || omit_install_state_path(ws_root).is_file())
    {
        return true;
    }
    false
}

fn read_optional_package_content(project_dir: &Path) -> Result<Option<String>, LpmError> {
    let pkg_path = project_dir.join("package.json");
    match lpm_common::read_text_file_capped(&pkg_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => Ok(Some(content)),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => Ok(None),
        Err(error) => Err(LpmError::PackageJson(format!(
            "failed to read {}: {error}",
            pkg_path.display()
        ))),
    }
}

fn parse_package_json_content(path: &Path, content: &str) -> Result<PackageJson, LpmError> {
    serde_json::from_str::<PackageJson>(lpm_common::strip_utf8_bom_str(content)).map_err(|error| {
        LpmError::PackageJson(format!("failed to parse {}: {error}", path.display()))
    })
}

fn importer_key_for_target(workspace_root: &Path, target_dir: &Path) -> String {
    if lpm_workspace::is_same_directory(workspace_root, target_dir) {
        return ".".to_string();
    }
    if let Ok(rel) = target_dir.strip_prefix(workspace_root) {
        let key = rel.to_string_lossy().replace('\\', "/");
        if !key.is_empty() {
            return key;
        }
    }
    if let (Ok(canon_root), Ok(canon_target)) = (
        std::fs::canonicalize(workspace_root),
        std::fs::canonicalize(target_dir),
    ) && let Ok(rel) = canon_target.strip_prefix(&canon_root)
    {
        let key = rel.to_string_lossy().replace('\\', "/");
        if !key.is_empty() {
            return key;
        }
    }
    ".".to_string()
}

fn check_target_content_fresh_with_lockfile(
    target_dir: &Path,
    workspace_root: Option<&Path>,
    lockfile_cell: &OnceCell<Option<lpm_lockfile::ValidatedLockfile>>,
    preloaded_lockfile: Option<&lpm_lockfile::ValidatedLockfile>,
    global: &GlobalConfig,
    allow_mtime_fast_path: bool,
    security_state: &crate::install_state::ReadonlySecurityVerificationState,
) -> (bool, InstallOmitPolicy) {
    if crate::install_recovery::pending(target_dir) {
        return (false, InstallOmitPolicy::default());
    }
    let Ok(Some(content)) = read_optional_package_content(target_dir) else {
        return (false, InstallOmitPolicy::default());
    };
    let Ok(pkg) = parse_package_json_content(&target_dir.join("package.json"), &content) else {
        return (false, InstallOmitPolicy::default());
    };
    let workspace_detected = workspace_root.is_some();
    let ws_lock_path = workspace_root.map(|ws_root| ws_root.join(lpm_lockfile::LOCKFILE_NAME));
    let get_validated_lockfile = || -> Option<&lpm_lockfile::ValidatedLockfile> {
        if let Some(preloaded) = preloaded_lockfile {
            return Some(preloaded);
        }
        let lock_path = ws_lock_path.as_deref()?;
        lockfile_cell
            .get_or_init(|| lpm_lockfile::ValidatedLockfile::read_fast(lock_path).ok())
            .as_ref()
    };

    if package_has_no_dependencies(&pkg)
        && !target_dir.join(".lpm").join("install-hash").exists()
        && !omit_install_state_path(target_dir).exists()
        && !target_dir.join("node_modules").exists()
    {
        if let Some(ws_root) = workspace_root {
            let Some(validated) = get_validated_lockfile() else {
                return (false, InstallOmitPolicy::default());
            };
            let ws_lock = validated.as_lockfile();
            let importer = importer_key_for_target(ws_root, target_dir);
            let importer_has_packages = if importer == "." && !ws_lock.has_workspace_projections() {
                !ws_lock.root_resolutions.is_empty() || !ws_lock.ambient_peer_installs.is_empty()
            } else {
                ws_lock.importers.get(&importer).is_some_and(|snapshot| {
                    !snapshot.root_resolutions.is_empty()
                        || !snapshot.ambient_peer_installs.is_empty()
                })
            };
            return (!importer_has_packages, InstallOmitPolicy::default());
        }
        return (
            !target_dir.join(lpm_lockfile::LOCKFILE_NAME).exists(),
            InstallOmitPolicy::default(),
        );
    }

    let project_importer_toml = || -> Option<String> {
        let ws_root = workspace_root?;
        let validated = get_validated_lockfile()?;
        let importer = importer_key_for_target(ws_root, target_dir);
        validated.project_importer_to_toml(&importer).ok()
    };

    if !target_dir.join(".lpm").join("install-hash").is_file()
        && omit_install_state_path(target_dir).is_file()
    {
        let preloaded_toml = if workspace_detected {
            match project_importer_toml() {
                Some(toml) => Some(toml),
                None => return (false, InstallOmitPolicy::default()),
            }
        } else {
            None
        };
        if let Some((fresh, omit_policy)) = check_omit_install_state(
            target_dir,
            &content,
            Some(&pkg),
            global,
            workspace_detected,
            preloaded_toml.as_deref(),
            security_state,
        ) {
            return (fresh, omit_policy);
        }
    }

    let target =
        lpm_runtime::effective_runtime::detect_effective_runtime_for_project(target_dir).target;
    let mut lazy_provider = || project_importer_toml();
    let state = lpm_common::platform::with_sync_target_platform(target, || {
        crate::install_state::check_install_state_with_parsed_manifest_and_lazy_lockfile_with_security_state(
            target_dir,
            &content,
            &pkg,
            global,
            workspace_detected,
            ws_lock_path.as_deref(),
            workspace_detected.then_some(&mut lazy_provider as &mut dyn FnMut() -> Option<String>),
            allow_mtime_fast_path,
            Some(security_state),
        )
    });
    (state.up_to_date, InstallOmitPolicy::default())
}

struct WorkspaceTargetsFreshness {
    fresh: bool,
    omit_policy: InstallOmitPolicy,
    unlock_backed: bool,
}

fn check_workspace_targets_fresh(
    ws_root: &Path,
    targets: &[PathBuf],
    discovered_workspace: Option<Arc<lpm_workspace::Workspace>>,
    global: &GlobalConfig,
    global_config_valid: bool,
    allow_mtime_fast_path: bool,
) -> WorkspaceTargetsFreshness {
    check_workspace_targets_fresh_with_lockfile(
        ws_root,
        targets,
        discovered_workspace,
        None,
        global,
        global_config_valid,
        allow_mtime_fast_path,
    )
}

fn check_workspace_targets_fresh_with_lockfile(
    ws_root: &Path,
    targets: &[PathBuf],
    discovered_workspace: Option<Arc<lpm_workspace::Workspace>>,
    preloaded_lockfile: Option<&lpm_lockfile::ValidatedLockfile>,
    global: &GlobalConfig,
    global_config_valid: bool,
    allow_mtime_fast_path: bool,
) -> WorkspaceTargetsFreshness {
    let security_resolver = crate::install_state::ReadonlySecurityVerificationResolver::new(
        global,
        global_config_valid,
    );
    let mut unlock_backed = false;
    let includes_root = targets
        .iter()
        .any(|dir| lpm_workspace::is_same_directory(dir, ws_root));
    if includes_root {
        let root_security_state = security_resolver.resolve_for_project(Some(ws_root));
        unlock_backed |= root_security_state.is_unlock_backed();
        if !crate::commands::install::sync_noop::workspace_sync_noop_security_verification_matches_with_state(
            ws_root,
            &root_security_state,
        ) {
            return WorkspaceTargetsFreshness {
                fresh: false,
                omit_policy: InstallOmitPolicy::default(),
                unlock_backed,
            };
        }
    }
    let workspace = discovered_workspace.or_else(|| {
        crate::workspace_discovery_cache::discover_workspace(ws_root)
            .ok()
            .flatten()
    });
    let run_checks = || {
        let lockfile_cell = OnceCell::new();
        let mut any_unlock_backed = unlock_backed;
        for dir in targets {
            let target_security_state = security_resolver.resolve_for_project(Some(dir));
            any_unlock_backed |= target_security_state.is_unlock_backed();
            let (target_fresh, target_omit) = check_target_content_fresh_with_lockfile(
                dir,
                Some(ws_root),
                &lockfile_cell,
                preloaded_lockfile,
                global,
                allow_mtime_fast_path,
                &target_security_state,
            );
            if !target_fresh {
                return WorkspaceTargetsFreshness {
                    fresh: false,
                    omit_policy: target_omit,
                    unlock_backed: any_unlock_backed,
                };
            }
        }
        WorkspaceTargetsFreshness {
            fresh: true,
            omit_policy: InstallOmitPolicy::default(),
            unlock_backed: any_unlock_backed,
        }
    };
    if let Some(ws) = workspace {
        crate::workspace_discovery_cache::with_discovery_reusing_active(ws, run_checks)
    } else {
        run_checks()
    }
}

/// Read-only install freshness check for `lpm verify` reusing the caller's
/// already-validated lockfile without writing or restamping any state files.
///
/// When `scoped_targets` is `Some(dirs)` (for `--filter` / `--affected`),
/// validates only the selected targets and their upstream workspace dependency
/// closure so partial CI installs (`lpm install --filter @app && lpm verify --filter @app`)
/// succeed.
pub(crate) fn is_install_fresh_read_only(
    root_dir: &Path,
    workspace: Option<&lpm_workspace::Workspace>,
    validated_lockfile: &lpm_lockfile::ValidatedLockfile,
    scoped_targets: Option<&[PathBuf]>,
    lpm_registry_url: Option<&str>,
) -> bool {
    let (global, global_valid) = load_global_config_with_status();
    if !global_valid {
        return false;
    }
    if let Some(ws) = workspace {
        if let Some(scoped) = scoped_targets {
            if scoped
                .iter()
                .any(|dir| crate::install_recovery::pending(dir))
            {
                return false;
            }
            return check_workspace_targets_fresh_with_lockfile(
                &ws.root,
                scoped,
                Some(Arc::new(ws.clone())),
                Some(validated_lockfile),
                &global,
                global_valid,
                false,
            )
            .fresh;
        }
        if crate::install_recovery::pending(&ws.root)
            || ws
                .members
                .iter()
                .any(|member| crate::install_recovery::pending(&member.path))
        {
            return false;
        }
        let target =
            lpm_runtime::effective_runtime::detect_effective_runtime_for_project(&ws.root).target;
        match lpm_common::platform::with_sync_target_platform(target, || {
            crate::commands::install::sync_noop::check_workspace_fresh_fast_read_only_with_lpm_registry(
                &ws.root,
                &ws.root_package,
                &global,
                lpm_registry_url,
            )
        }) {
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Fresh => true,
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Stale => false,
            crate::commands::install::sync_noop::WorkspaceFastFreshness::NeedsContentCheck {
                targets,
                workspace: discovered,
                ..
            } => {
                check_workspace_targets_fresh_with_lockfile(
                    &ws.root,
                    &targets,
                    discovered.or_else(|| Some(Arc::new(ws.clone()))),
                    Some(validated_lockfile),
                    &global,
                    global_valid,
                    false,
                )
                .fresh
            }
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Unavailable => {
                let mut target_dirs = Vec::with_capacity(ws.members.len() + 1);
                target_dirs.push(ws.root.clone());
                target_dirs.extend(ws.members.iter().map(|member| member.path.clone()));
                check_workspace_targets_fresh_with_lockfile(
                    &ws.root,
                    &target_dirs,
                    Some(Arc::new(ws.clone())),
                    Some(validated_lockfile),
                    &global,
                    global_valid,
                    true,
                )
                .fresh
            }
        }
    } else {
        if crate::install_recovery::pending(root_dir) {
            return false;
        }
        let lockfile_cell = OnceCell::new();
        let security_state =
            resolve_security_verification_for_global(&global, global_valid, Some(root_dir));
        check_target_content_fresh_with_lockfile(
            root_dir,
            None,
            &lockfile_cell,
            Some(validated_lockfile),
            &global,
            true,
            &security_state,
        )
        .0
    }
}

fn workspace_root_respects_home_boundary(
    effective_project_dir: &Path,
    workspace_root: &Path,
) -> bool {
    let Some(home) = dirs::home_dir() else {
        return true;
    };
    let canon_home = canonical_scope_root(&home);
    let canon_ws = canonical_scope_root(workspace_root);
    let canon_proj = canonical_scope_root(effective_project_dir);
    if canon_proj == canon_home {
        return true;
    }
    !canon_home.starts_with(&canon_ws)
}

pub(crate) fn resolve_workspace_ownership(
    effective_project_dir: &Path,
    workspace_wide: bool,
) -> (Option<PathBuf>, Option<PackageJson>) {
    match lpm_workspace::find_workspace_location_with_package(effective_project_dir) {
        Ok(Some((location, root_pkg))) => {
            if !workspace_root_respects_home_boundary(effective_project_dir, &location.root) {
                return (None, None);
            }
            if !workspace_wide && location.undeclared_project.is_some() {
                (None, None)
            } else {
                (Some(location.root), Some(root_pkg))
            }
        }
        Ok(None) | Err(_) => (None, None),
    }
}

/// Pre-resolved workspace discovery result passed from callers that already
/// probed workspace ownership (such as `lpm run`), avoiding a second ancestor
/// walk for `pnpm-workspace.yaml` and root `package.json`.
#[derive(Clone, Copy)]
pub(crate) struct PreloadedWorkspaceInfo<'a> {
    pub root: &'a Path,
    pub root_package: &'a PackageJson,
    pub is_undeclared: bool,
}

fn evaluate_freshness(
    command: VerifyDepsCommand,
    project_dir: &Path,
    workspace_wide: bool,
    no_verify_deps: bool,
    preloaded: Option<(&str, &PackageJson)>,
    preloaded_workspace: Option<Option<PreloadedWorkspaceInfo<'_>>>,
    lpm_registry_url: Option<&str>,
) -> Result<FreshnessDecision, LpmError> {
    if running_inside_install_lifecycle() {
        return Ok(FreshnessDecision::AlreadyVerified);
    }

    if no_verify_deps {
        let effective_dir = if preloaded.is_some() {
            project_dir.to_path_buf()
        } else {
            find_bounded_project_root(project_dir)
        };
        let usable_workspace = preloaded_workspace.filter(|_| effective_dir == project_dir);
        let (ws_root, _) = match usable_workspace {
            Some(Some(info)) => {
                if !workspace_root_respects_home_boundary(&effective_dir, info.root)
                    || (!workspace_wide && info.is_undeclared)
                {
                    (None, None)
                } else {
                    (Some(info.root.to_path_buf()), None)
                }
            }
            Some(None) => (None, None),
            None => resolve_workspace_ownership(&effective_dir, workspace_wide),
        };
        let (skip_scope, skip_ws_wide) = if workspace_wide {
            (
                ws_root.as_deref().unwrap_or(&effective_dir),
                ws_root.is_some(),
            )
        } else {
            (&effective_dir as &Path, false)
        };
        record_verified_scope_with_outcome(skip_scope, VerifiedOutcome::Skipped, skip_ws_wide);
        return Ok(FreshnessDecision::Skip);
    }

    let env_mode = read_verify_deps_env()?;
    if env_mode == Some(VerifyDepsMode::Off) {
        return Ok(FreshnessDecision::Skip);
    }

    let effective_project_dir = if preloaded.is_some() {
        project_dir.to_path_buf()
    } else {
        find_bounded_project_root(project_dir)
    };

    let usable_workspace = preloaded_workspace.filter(|_| effective_project_dir == project_dir);
    let (workspace_root, workspace_root_pkg) = match usable_workspace {
        Some(Some(info)) => {
            if !workspace_root_respects_home_boundary(&effective_project_dir, info.root)
                || (!workspace_wide && info.is_undeclared)
            {
                (None, None)
            } else {
                (
                    Some(info.root.to_path_buf()),
                    Some(info.root_package.clone()),
                )
            }
        }
        Some(None) => (None, None),
        None => resolve_workspace_ownership(&effective_project_dir, workspace_wide),
    };

    let recorded_outcome = recorded_outcome_for_project(
        &effective_project_dir,
        workspace_root.as_deref(),
        workspace_wide,
    );
    if matches!(
        recorded_outcome,
        Some(VerifiedOutcome::Fresh | VerifiedOutcome::Skipped)
    ) {
        return Ok(FreshnessDecision::AlreadyVerified);
    }

    let owned_pkg_content;
    let owned_pkg;
    let mut manifest_parse_error: Option<LpmError> = None;
    let (pkg_content, project_package): (Option<&str>, Option<&PackageJson>) = match preloaded {
        Some((content, pkg)) => (Some(content), Some(pkg)),
        None => {
            owned_pkg_content = read_optional_package_content(&effective_project_dir)?;
            match owned_pkg_content.as_deref() {
                Some(content) => {
                    match parse_package_json_content(
                        &effective_project_dir.join("package.json"),
                        content,
                    ) {
                        Ok(pkg) => {
                            owned_pkg = pkg;
                            (Some(content), Some(&owned_pkg))
                        }
                        Err(error) => {
                            manifest_parse_error = Some(error);
                            (Some(content), None)
                        }
                    }
                }
                None => (None, None),
            }
        }
    };

    if pkg_content.is_none() && workspace_root.is_none() {
        return Ok(FreshnessDecision::Skip);
    }

    let lpm_managed_hint =
        project_has_lpm_install_state(&effective_project_dir, workspace_root.as_deref());
    let mut cached_global: Option<(GlobalConfig, bool)> = None;

    let mode = if let Some(mode) = env_mode {
        mode
    } else if let Some(value) = project_package
        .and_then(|pkg| pkg.lpm.as_ref())
        .and_then(|lpm| lpm.verify_deps_before_run.as_ref())
    {
        parse_verify_deps_json_value(
            value,
            &format!("package.json > lpm.{VERIFY_DEPS_BEFORE_RUN_JSON_KEY}"),
        )?
    } else if let Some(value) = workspace_root_pkg
        .as_ref()
        .and_then(|pkg| pkg.lpm.as_ref())
        .and_then(|lpm| lpm.verify_deps_before_run.as_ref())
    {
        parse_verify_deps_json_value(
            value,
            &format!("workspace > {VERIFY_DEPS_BEFORE_RUN_JSON_KEY}"),
        )?
    } else if workspace_root.is_none()
        && effective_project_dir.join("pnpm-workspace.yaml").is_file()
        && let Ok(Some(value)) =
            lpm_workspace::read_pnpm_workspace_verify_deps_before_run(&effective_project_dir)
    {
        parse_verify_deps_json_value(
            &value,
            &format!("pnpm-workspace.yaml > {VERIFY_DEPS_BEFORE_RUN_JSON_KEY}"),
        )?
    } else {
        let (global, global_valid) = load_global_config_with_status();
        let configured = if global_valid {
            let global_path = lpm_common::LpmRoot::from_env()?.root().join("config.toml");
            read_verify_deps_from_table(global.table(), &global_path)?
        } else {
            None
        };
        cached_global = Some((global, global_valid));
        configured.unwrap_or_else(|| default_verify_deps_mode(command, lpm_managed_hint))
    };

    if mode == VerifyDepsMode::Off {
        return Ok(FreshnessDecision::Skip);
    }

    if let Some(outcome) = recorded_outcome
        && outcome_satisfies_mode(outcome, mode)
    {
        return Ok(FreshnessDecision::AlreadyVerified);
    }

    if let Some(error) = manifest_parse_error {
        return Err(error);
    }

    // Validate project/workspace `lpm.toml` directly so syntax errors or
    // unknown schema keys surface as config errors rather than falling through
    // to a misleading "Dependencies are out of date" warning.
    if effective_project_dir.join("lpm.toml").exists() {
        lpm_cli_config::project_config::validate_project_toml_dir(&effective_project_dir)?;
    }
    if let Some(ws_root) = workspace_root.as_deref()
        && !lpm_workspace::is_same_directory(ws_root, &effective_project_dir)
        && ws_root.join("lpm.toml").exists()
    {
        lpm_cli_config::project_config::validate_project_toml_dir(ws_root)?;
    }

    let (global, global_valid) = match cached_global.as_ref() {
        Some((cfg, valid)) => (cfg, *valid),
        None => {
            cached_global = Some(load_global_config_with_status());
            let (cfg, valid) = cached_global.as_ref().expect("just populated");
            (cfg, *valid)
        }
    };

    if let (Some(ws_root), Some(ws_pkg)) = (workspace_root.as_deref(), workspace_root_pkg.as_ref())
    {
        // When sticky worktree focus (file or `LPM_FOCUS`) is active, skip the
        // full-workspace sync-noop fast path (which checks every member) and
        // evaluate freshness strictly for root + focused members.
        let active_focus = if crate::workspace_focus::has_potential_focus_near(ws_root) {
            if let Some(ws) = lpm_workspace::discover_workspace(ws_root)
                .map_err(|err| LpmError::Workspace(err.to_string()))?
            {
                let graph = lpm_task::graph::WorkspaceGraph::from_workspace(&ws);
                let focus = crate::workspace_focus::resolve_workspace_focus(&ws, &graph)?;
                focus.active.then_some((ws, focus))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((ws, focus)) = active_focus {
            let mut target_dirs = Vec::with_capacity(focus.member_indices.len() + 1);
            target_dirs.push(ws_root.to_path_buf());
            for (idx, member) in ws.members.iter().enumerate() {
                if focus.member_indices.contains(&idx) {
                    target_dirs.push(member.path.clone());
                }
            }
            let checked = check_workspace_targets_fresh(
                ws_root,
                &target_dirs,
                Some(Arc::new(ws)),
                global,
                global_valid,
                false,
            );
            if !checked.fresh {
                return Ok(FreshnessDecision::Stale {
                    mode,
                    scope_root: ws_root.to_path_buf(),
                    scope_workspace_wide: false,
                    workspace_root,
                    project_dir: effective_project_dir,
                    omit_policy: checked.omit_policy,
                });
            }
            return Ok(FreshnessDecision::Fresh {
                scope_root: ws_root.to_path_buf(),
                scope_workspace_wide: false,
                unlock_backed: checked.unlock_backed,
            });
        }

        let target =
            lpm_runtime::effective_runtime::detect_effective_runtime_for_project(ws_root).target;
        let fast_freshness = if !global_valid {
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Unavailable
        } else {
            lpm_common::platform::with_sync_target_platform(target, || {
                crate::commands::install::sync_noop::check_workspace_fresh_fast_with_lpm_registry(
                    ws_root,
                    ws_pkg,
                    global,
                    lpm_registry_url,
                )
            })
        };
        match fast_freshness {
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Fresh => {
                return Ok(FreshnessDecision::Fresh {
                    scope_root: ws_root.to_path_buf(),
                    scope_workspace_wide: true,
                    unlock_backed: false,
                });
            }
            crate::commands::install::sync_noop::WorkspaceFastFreshness::NeedsContentCheck {
                targets,
                verified_stamps,
                workspace,
            } => {
                let checked = check_workspace_targets_fresh(
                    ws_root,
                    &targets,
                    workspace,
                    global,
                    global_valid,
                    false,
                );
                if checked.fresh {
                    lpm_common::platform::with_sync_target_platform(target, || {
                        crate::commands::install::sync_noop::restamp_workspace_sync_noop(
                            ws_root,
                            &verified_stamps,
                        );
                    });
                    return Ok(FreshnessDecision::Fresh {
                        scope_root: ws_root.to_path_buf(),
                        scope_workspace_wide: true,
                        unlock_backed: checked.unlock_backed,
                    });
                }
                return Ok(FreshnessDecision::Stale {
                    mode,
                    scope_root: ws_root.to_path_buf(),
                    scope_workspace_wide: true,
                    workspace_root,
                    project_dir: effective_project_dir,
                    omit_policy: checked.omit_policy,
                });
            }
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Stale => {
                return Ok(FreshnessDecision::Stale {
                    mode,
                    scope_root: ws_root.to_path_buf(),
                    scope_workspace_wide: true,
                    workspace_root,
                    project_dir: effective_project_dir,
                    omit_policy: InstallOmitPolicy::default(),
                });
            }
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Unavailable => {
                if workspace_wide
                    || lpm_workspace::is_same_directory(&effective_project_dir, ws_root)
                {
                    let discovered = crate::workspace_discovery_cache::discover_workspace(ws_root)
                        .ok()
                        .flatten();
                    let (target_dirs, effective_workspace_wide): (Vec<PathBuf>, bool) =
                        match discovered.as_deref() {
                            Some(ws) => {
                                let mut dirs = Vec::with_capacity(ws.members.len() + 1);
                                dirs.push(ws_root.to_path_buf());
                                dirs.extend(ws.members.iter().map(|m| m.path.clone()));
                                (dirs, true)
                            }
                            None => (vec![ws_root.to_path_buf()], true),
                        };
                    let checked = check_workspace_targets_fresh(
                        ws_root,
                        &target_dirs,
                        discovered,
                        global,
                        global_valid,
                        effective_workspace_wide,
                    );
                    if !checked.fresh {
                        return Ok(FreshnessDecision::Stale {
                            mode,
                            scope_root: ws_root.to_path_buf(),
                            scope_workspace_wide: effective_workspace_wide,
                            workspace_root,
                            project_dir: effective_project_dir,
                            omit_policy: checked.omit_policy,
                        });
                    }
                    return Ok(FreshnessDecision::Fresh {
                        scope_root: ws_root.to_path_buf(),
                        scope_workspace_wide: effective_workspace_wide,
                        unlock_backed: checked.unlock_backed,
                    });
                }

                let check_dir = effective_project_dir.as_path();
                let target_scope = check_dir.to_path_buf();
                let security_state =
                    resolve_security_verification_for_global(global, global_valid, Some(check_dir));
                let unlock_backed = security_state.is_unlock_backed();
                if !crate::commands::install::sync_noop::workspace_sync_noop_security_verification_matches_with_state(
                    ws_root,
                    &security_state,
                ) || crate::install_recovery::pending(check_dir)
                {
                    return Ok(FreshnessDecision::Stale {
                        mode,
                        scope_root: target_scope,
                        scope_workspace_wide: false,
                        workspace_root,
                        project_dir: effective_project_dir,
                        omit_policy: InstallOmitPolicy::default(),
                    });
                }
                let run_single_member_check = || -> Result<FreshnessDecision, LpmError> {
                    let (Some(check_content), Some(check_pkg)) = (pkg_content, project_package)
                    else {
                        return Ok(FreshnessDecision::Stale {
                            mode,
                            scope_root: target_scope.clone(),
                            scope_workspace_wide: false,
                            workspace_root: workspace_root.clone(),
                            project_dir: effective_project_dir.clone(),
                            omit_policy: InstallOmitPolicy::default(),
                        });
                    };
                    if !check_dir.join(".lpm").join("install-hash").is_file()
                        && let Some((fresh, omit_policy)) = check_omit_install_state(
                            check_dir,
                            check_content,
                            Some(check_pkg),
                            global,
                            true,
                            None,
                            &security_state,
                        )
                    {
                        return if fresh {
                            Ok(FreshnessDecision::Fresh {
                                scope_root: target_scope.clone(),
                                scope_workspace_wide: false,
                                unlock_backed,
                            })
                        } else {
                            Ok(FreshnessDecision::Stale {
                                mode,
                                scope_root: target_scope.clone(),
                                scope_workspace_wide: false,
                                workspace_root: workspace_root.clone(),
                                project_dir: effective_project_dir.clone(),
                                omit_policy,
                            })
                        };
                    }
                    let target =
                        lpm_runtime::effective_runtime::detect_effective_runtime_for_project(
                            check_dir,
                        )
                        .target;
                    let state = lpm_common::platform::with_sync_target_platform(target, || {
                        crate::install_state::check_install_state_with_parsed_manifest_and_lazy_lockfile_with_security_state(
                            check_dir,
                            check_content,
                            check_pkg,
                            global,
                            true,
                            None,
                            None,
                            false,
                            Some(&security_state),
                        )
                    });
                    if state.up_to_date {
                        Ok(FreshnessDecision::Fresh {
                            scope_root: target_scope.clone(),
                            scope_workspace_wide: false,
                            unlock_backed,
                        })
                    } else {
                        Ok(FreshnessDecision::Stale {
                            mode,
                            scope_root: target_scope.clone(),
                            scope_workspace_wide: false,
                            workspace_root: workspace_root.clone(),
                            project_dir: effective_project_dir.clone(),
                            omit_policy: InstallOmitPolicy::default(),
                        })
                    }
                };
                if let Some(ws) = crate::workspace_discovery_cache::discover_workspace(ws_root)
                    .ok()
                    .flatten()
                {
                    return crate::workspace_discovery_cache::with_discovery_reusing_active(
                        std::sync::Arc::clone(&ws),
                        || {
                            let upstream_dirs =
                                crate::install_state::upstream_workspace_member_dirs(
                                    &ws, check_dir,
                                );
                            if !upstream_dirs.is_empty() {
                                if upstream_dirs
                                    .iter()
                                    .any(|dir| crate::install_recovery::pending(dir))
                                {
                                    return Ok(FreshnessDecision::Stale {
                                        mode,
                                        scope_root: target_scope.clone(),
                                        scope_workspace_wide: false,
                                        workspace_root: workspace_root.clone(),
                                        project_dir: effective_project_dir.clone(),
                                        omit_policy: InstallOmitPolicy::default(),
                                    });
                                }
                                let mut target_dirs = Vec::with_capacity(upstream_dirs.len() + 1);
                                target_dirs.push(check_dir.to_path_buf());
                                target_dirs.extend(upstream_dirs);
                                let checked = check_workspace_targets_fresh(
                                    ws_root,
                                    &target_dirs,
                                    Some(ws),
                                    global,
                                    global_valid,
                                    false,
                                );
                                return if checked.fresh {
                                    Ok(FreshnessDecision::Fresh {
                                        scope_root: target_scope.clone(),
                                        scope_workspace_wide: false,
                                        unlock_backed: unlock_backed || checked.unlock_backed,
                                    })
                                } else {
                                    Ok(FreshnessDecision::Stale {
                                        mode,
                                        scope_root: target_scope.clone(),
                                        scope_workspace_wide: false,
                                        workspace_root: workspace_root.clone(),
                                        project_dir: effective_project_dir.clone(),
                                        omit_policy: checked.omit_policy,
                                    })
                                };
                            }
                            run_single_member_check()
                        },
                    );
                }
                return run_single_member_check();
            }
        }
    }

    let (Some(content), Some(pkg)) = (pkg_content, project_package) else {
        return Ok(FreshnessDecision::Skip);
    };
    if crate::install_recovery::pending(&effective_project_dir) {
        return Ok(FreshnessDecision::Stale {
            mode,
            scope_root: effective_project_dir.clone(),
            scope_workspace_wide: false,
            workspace_root: None,
            project_dir: effective_project_dir,
            omit_policy: InstallOmitPolicy::default(),
        });
    }
    if package_has_no_dependencies(pkg)
        && !effective_project_dir
            .join(lpm_lockfile::LOCKFILE_NAME)
            .exists()
        && !effective_project_dir
            .join(".lpm")
            .join("install-hash")
            .exists()
        && !omit_install_state_path(&effective_project_dir).exists()
        && !effective_project_dir.join("node_modules").exists()
    {
        return Ok(FreshnessDecision::Fresh {
            scope_root: effective_project_dir,
            scope_workspace_wide: false,
            unlock_backed: false,
        });
    }

    let security_state = resolve_security_verification_for_global(
        global,
        global_valid,
        Some(&effective_project_dir),
    );
    let unlock_backed = security_state.is_unlock_backed();
    if !effective_project_dir
        .join(".lpm")
        .join("install-hash")
        .is_file()
        && let Some((fresh, omit_policy)) = check_omit_install_state(
            &effective_project_dir,
            content,
            Some(pkg),
            global,
            false,
            None,
            &security_state,
        )
    {
        return if fresh {
            Ok(FreshnessDecision::Fresh {
                scope_root: effective_project_dir,
                scope_workspace_wide: false,
                unlock_backed,
            })
        } else {
            Ok(FreshnessDecision::Stale {
                mode,
                scope_root: effective_project_dir.clone(),
                scope_workspace_wide: false,
                workspace_root: None,
                project_dir: effective_project_dir,
                omit_policy,
            })
        };
    }

    let target = lpm_runtime::effective_runtime::detect_effective_runtime_for_project(
        &effective_project_dir,
    )
    .target;
    let state = lpm_common::platform::with_sync_target_platform(target, || {
        crate::install_state::check_install_state_with_parsed_manifest_and_lazy_lockfile_with_security_state(
            &effective_project_dir,
            content,
            pkg,
            global,
            false,
            None,
            None,
            true,
            Some(&security_state),
        )
    });
    if state.up_to_date {
        Ok(FreshnessDecision::Fresh {
            scope_root: effective_project_dir,
            scope_workspace_wide: false,
            unlock_backed,
        })
    } else {
        Ok(FreshnessDecision::Stale {
            mode,
            scope_root: effective_project_dir.clone(),
            scope_workspace_wide: false,
            workspace_root: None,
            project_dir: effective_project_dir,
            omit_policy: InstallOmitPolicy::default(),
        })
    }
}

pub(crate) fn emit_stale_warning() {
    crate::install_ui::warn(
        "Dependencies are out of date (run `lpm install` to update, or pass `--no-verify-deps` / `LPM_VERIFY_DEPS_BEFORE_RUN=off` to skip).",
    );
}

pub(crate) fn stale_deps_error() -> LpmError {
    LpmError::InstallPolicy(format!(
        "dependencies are out of date; run `lpm install` to update them, or pass `--no-verify-deps` (or set `{VERIFY_DEPS_BEFORE_RUN_ENV}=off`) to skip this check"
    ))
}

pub(crate) fn stale_deps_non_interactive_prompt_error() -> LpmError {
    LpmError::InstallPolicy(format!(
        "dependencies are out of date (cannot prompt in a non-interactive or CI environment); run `lpm install` to update them, or pass `--no-verify-deps` (or set `{VERIFY_DEPS_BEFORE_RUN_ENV}=off`) to skip"
    ))
}

pub(crate) fn prompt_to_install_stale_deps(json_output: bool) -> Result<bool, LpmError> {
    if json_output
        || crate::commands::install::install_running_in_ci()
        || !std::io::stdin().is_terminal()
        || !std::io::stderr().is_terminal()
    {
        return Err(stale_deps_non_interactive_prompt_error());
    }

    let mut stderr = std::io::stderr();
    write!(
        stderr,
        "Dependencies are out of date. Run `lpm install` now? [Y/n] "
    )
    .map_err(LpmError::Io)?;
    stderr.flush().map_err(LpmError::Io)?;

    let mut line = String::new();
    let bytes = std::io::stdin()
        .read_line(&mut line)
        .map_err(LpmError::Io)?;
    if bytes == 0 {
        return Ok(false);
    }
    let answer = line.trim().to_ascii_lowercase();
    Ok(answer.is_empty() || answer == "y" || answer == "yes")
}

/// Fast synchronous freshness verification for `try_run_sync_command`.
///
/// Returns `Ok(NeedsAsyncInstall)` only when dependencies are stale and the
/// effective mode is `prompt` or `install` so the caller can fall back to the
/// async command path without prompting twice.
pub(crate) fn verify_deps_sync(
    command: VerifyDepsCommand,
    project_dir: &Path,
    no_verify_deps: bool,
    preloaded: Option<(&str, &PackageJson)>,
    lpm_registry_url: Option<&str>,
) -> Result<VerifyDepsSyncOutcome, LpmError> {
    verify_deps_sync_with_workspace(
        command,
        project_dir,
        no_verify_deps,
        preloaded,
        None,
        lpm_registry_url,
    )
}

pub(crate) fn verify_deps_sync_with_workspace(
    command: VerifyDepsCommand,
    project_dir: &Path,
    no_verify_deps: bool,
    preloaded: Option<(&str, &PackageJson)>,
    preloaded_workspace: Option<Option<PreloadedWorkspaceInfo<'_>>>,
    lpm_registry_url: Option<&str>,
) -> Result<VerifyDepsSyncOutcome, LpmError> {
    match evaluate_freshness(
        command,
        project_dir,
        false,
        no_verify_deps,
        preloaded,
        preloaded_workspace,
        lpm_registry_url,
    )? {
        FreshnessDecision::Skip | FreshnessDecision::AlreadyVerified => {
            Ok(VerifyDepsSyncOutcome::Continue)
        }
        FreshnessDecision::Fresh {
            scope_root,
            scope_workspace_wide,
            unlock_backed,
        } => {
            if !unlock_backed {
                record_verified_scope_with_outcome(
                    &scope_root,
                    VerifiedOutcome::Fresh,
                    scope_workspace_wide,
                );
            }
            Ok(VerifyDepsSyncOutcome::Continue)
        }
        FreshnessDecision::Stale {
            mode,
            scope_root,
            scope_workspace_wide,
            ..
        } => match mode {
            VerifyDepsMode::Warn => {
                emit_stale_warning();
                record_verified_scope_with_outcome(
                    &scope_root,
                    VerifiedOutcome::Warned,
                    scope_workspace_wide,
                );
                Ok(VerifyDepsSyncOutcome::Continue)
            }
            VerifyDepsMode::Error => Err(stale_deps_error()),
            VerifyDepsMode::Prompt | VerifyDepsMode::Install => {
                Ok(VerifyDepsSyncOutcome::NeedsAsyncInstall)
            }
            VerifyDepsMode::Off => unreachable!("Off returns FreshnessDecision::Skip"),
        },
    }
}

/// Returns `true` when an external shortcut with a not-yet-installed local
/// binary should fall back to async verification (`install` or `prompt` mode
/// with stale dependencies) before reporting the binary missing.
#[cfg(test)]
pub(crate) fn shortcut_missing_bin_needs_install(
    project_dir: &Path,
    preloaded: Option<(&str, &PackageJson)>,
    lpm_registry_url: Option<&str>,
) -> Result<bool, LpmError> {
    shortcut_missing_bin_needs_install_with_workspace(
        project_dir,
        preloaded,
        None,
        lpm_registry_url,
    )
}

pub(crate) fn shortcut_missing_bin_needs_install_with_workspace(
    project_dir: &Path,
    preloaded: Option<(&str, &PackageJson)>,
    preloaded_workspace: Option<Option<PreloadedWorkspaceInfo<'_>>>,
    lpm_registry_url: Option<&str>,
) -> Result<bool, LpmError> {
    Ok(matches!(
        evaluate_freshness(
            VerifyDepsCommand::Exec,
            project_dir,
            false,
            false,
            preloaded,
            preloaded_workspace,
            lpm_registry_url,
        )?,
        FreshnessDecision::Stale {
            mode: VerifyDepsMode::Install | VerifyDepsMode::Prompt,
            ..
        }
    ))
}

/// Evaluate freshness once for a missing external shortcut binary, authorize
/// the folder, and run automatic installation when in `install` or `prompt`
/// mode. Returns `Ok(true)` when verification ran an installation.
pub(crate) async fn verify_missing_shortcut_bin_if_needed(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    json_output: bool,
) -> Result<bool, LpmError> {
    let decision = evaluate_freshness(
        VerifyDepsCommand::Exec,
        project_dir,
        false,
        false,
        None,
        None,
        Some(client.base_url()),
    )?;
    let FreshnessDecision::Stale {
        mode: mode @ (VerifyDepsMode::Install | VerifyDepsMode::Prompt),
        workspace_root,
        project_dir: effective_project_dir,
        omit_policy,
        ..
    } = decision
    else {
        return Ok(false);
    };
    crate::commands::run::ensure_folder_linked_for_run(project_dir, None, None, json_output)?;
    if mode == VerifyDepsMode::Prompt && !prompt_to_install_stale_deps(json_output)? {
        return Err(stale_deps_error());
    }
    let focus_active = workspace_root
        .as_deref()
        .is_some_and(crate::workspace_focus::has_potential_focus_near);
    run_auto_install(
        client,
        &effective_project_dir,
        workspace_root.as_deref(),
        omit_policy,
        json_output,
    )
    .await?;
    if !focus_active {
        let scope_dir = workspace_root.as_deref().unwrap_or(&effective_project_dir);
        record_fresh_scope_if_allowed(scope_dir, workspace_root.is_some());
    }
    Ok(true)
}

/// Async freshness verification for `run`, `exec`, `external`, `test`, and `bench`.
pub(crate) async fn verify_deps_async(
    client: &lpm_registry::RegistryClient,
    command: VerifyDepsCommand,
    project_dir: &Path,
    workspace_wide: bool,
    no_verify_deps: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    match evaluate_freshness(
        command,
        project_dir,
        workspace_wide,
        no_verify_deps,
        None,
        None,
        Some(client.base_url()),
    )? {
        FreshnessDecision::Skip | FreshnessDecision::AlreadyVerified => Ok(()),
        FreshnessDecision::Fresh {
            scope_root,
            scope_workspace_wide,
            unlock_backed,
        } => {
            if !unlock_backed {
                record_verified_scope_with_outcome(
                    &scope_root,
                    VerifiedOutcome::Fresh,
                    scope_workspace_wide,
                );
            }
            Ok(())
        }
        FreshnessDecision::Stale {
            mode,
            scope_root,
            scope_workspace_wide,
            workspace_root,
            project_dir: effective_project_dir,
            omit_policy,
        } => match mode {
            VerifyDepsMode::Warn => {
                emit_stale_warning();
                record_verified_scope_with_outcome(
                    &scope_root,
                    VerifiedOutcome::Warned,
                    scope_workspace_wide,
                );
                Ok(())
            }
            VerifyDepsMode::Error => Err(stale_deps_error()),
            VerifyDepsMode::Prompt => {
                if !prompt_to_install_stale_deps(json_output)? {
                    return Err(stale_deps_error());
                }
                let focus_active = workspace_root
                    .as_deref()
                    .is_some_and(crate::workspace_focus::has_potential_focus_near);
                run_auto_install(
                    client,
                    &effective_project_dir,
                    workspace_root.as_deref(),
                    omit_policy,
                    json_output,
                )
                .await?;
                if !focus_active {
                    let scope_dir = workspace_root.as_deref().unwrap_or(&effective_project_dir);
                    record_fresh_scope_if_allowed(scope_dir, workspace_root.is_some());
                }
                Ok(())
            }
            VerifyDepsMode::Install => {
                let focus_active = workspace_root
                    .as_deref()
                    .is_some_and(crate::workspace_focus::has_potential_focus_near);
                run_auto_install(
                    client,
                    &effective_project_dir,
                    workspace_root.as_deref(),
                    omit_policy,
                    json_output,
                )
                .await?;
                if !focus_active {
                    let scope_dir = workspace_root.as_deref().unwrap_or(&effective_project_dir);
                    record_fresh_scope_if_allowed(scope_dir, workspace_root.is_some());
                }
                Ok(())
            }
            VerifyDepsMode::Off => unreachable!("Off returns FreshnessDecision::Skip"),
        },
    }
}

fn format_auto_install_failure(error: LpmError, json_output: bool) -> LpmError {
    match error {
        LpmError::NpmFirewallBlocked(blocked) => {
            if !json_output {
                for line in crate::cli::npm_firewall_block_package_lines(&blocked) {
                    crate::install_ui::detail_line(line);
                }
            }
            LpmError::NpmFirewallBlocked(blocked)
        }
        blocked @ LpmError::SocketFirewallBlocked(_) => blocked,
        cancelled @ (LpmError::ExitCode(_) | LpmError::Interrupted { .. }) => cancelled,
        other => {
            let (with_note, unreported) = other.with_note(format!(
                "automatic dependency install failed; run `lpm install` or pass `--no-verify-deps` (or `{VERIFY_DEPS_BEFORE_RUN_ENV}=off`) to skip"
            ));
            if let Some(note) = unreported
                && !json_output
            {
                crate::output::warn(&note);
            }
            with_note
        }
    }
}

async fn run_auto_install(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    workspace_root: Option<&Path>,
    omit_policy: InstallOmitPolicy,
    json_output: bool,
) -> Result<(), LpmError> {
    if !json_output {
        crate::install_ui::phase("Dependencies out of date, installing...");
    }

    let firewall_bypass_report = Arc::new(FirewallBypassReport::default());
    let install_result = {
        let _stdout_suppressed =
            crate::output::suppress_stdout(true).map_err(LpmError::InstallPolicy)?;
        let _stderr_suppressed =
            crate::output::suppress_stderr(true).map_err(LpmError::InstallPolicy)?;

        if let Some(ws_root) = workspace_root {
            let options = RecursiveInstallOptions {
                json_output: false,
                emit_summary: false,
                offline: false,
                frozen_lockfile: FrozenLockfileMode::Auto,
                force: false,
                allow_new: false,
                strict_integrity: false,
                no_engine_strict: false,
                strict_peer_dependencies_override: None,
                linker_override: None,
                lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
                no_security_summary: true,
                auto_build: false,
                script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
                advisor_override: None,
                min_release_age_override: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode_override: None,
                drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
                verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
                omit_policy,
                strict_sandbox: false,
                no_sandbox: false,
                verbose: false,
                audit_after_install: false,
                timing: false,
                workspace_concurrency: None,
                firewall_bypass_report: Some(Arc::clone(&firewall_bypass_report)),
                skip_root_lifecycle: true,
                dedupe_options: None,
                before_cutoff_nanos: None,
                respect_focus: true,
                suppress_phantom_warning: false,
            };
            crate::commands::install::run_recursive_workspace_install(
                client,
                ws_root,
                &[],
                &[],
                &[],
                &[],
                false,
                options,
            )
            .await
        } else {
            crate::commands::install::run_with_options_with_lpm_root(
                client,
                project_dir,
                false,
                false,
                FrozenLockfileMode::Auto,
                false,
                false,
                false,
                false,
                None,
                None,
                crate::lpm_skills_config::LpmSkillsPreference::Config,
                true,
                false,
                None,
                None,
                None,
                Some(crate::script_policy_config::ScriptPolicy::Deny),
                None,
                None,
                &[],
                crate::provenance_fetch::DriftIgnorePolicy::default(),
                crate::provenance_fetch::resolve_verify_policy_no_cli(),
                omit_policy,
                false,
                false,
                false,
                false,
                false,
                &[],
                true,
                false,
                Some(
                    InstallCallerContext::reporting_firewall_bypasses(Arc::clone(
                        &firewall_bypass_report,
                    ))
                    .with_skip_root_lifecycle(true),
                ),
                lpm_common::LpmRoot::from_env()?,
            )
            .await
        }
    };

    firewall_bypass_report.take().print();
    crate::oidc::warn_spent_by_the_firewall_if_unreported();

    match install_result {
        Ok(completion) => completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall),
        Err(error) => Err(format_auto_install_failure(error, json_output)),
    }
}

/// Resolve the effective `verifyDepsBeforeRun` mode for `lpm dev`.
pub(crate) fn resolve_dev_mode(
    project_dir: &Path,
    no_install: bool,
    no_verify_deps: bool,
) -> Result<VerifyDepsMode, LpmError> {
    if no_install || no_verify_deps {
        return Ok(VerifyDepsMode::Off);
    }
    if let Some(mode) = read_verify_deps_env()? {
        return Ok(mode);
    }
    let effective_dir = find_bounded_project_root(project_dir);
    let (workspace_root, workspace_root_pkg) = resolve_workspace_ownership(&effective_dir, false);
    let project_package = match read_optional_package_content(&effective_dir)? {
        Some(content) => Some(parse_package_json_content(
            &effective_dir.join("package.json"),
            &content,
        )?),
        None => None,
    };
    if let Some(value) = project_package
        .as_ref()
        .and_then(|pkg| pkg.lpm.as_ref())
        .and_then(|lpm| lpm.verify_deps_before_run.as_ref())
    {
        return parse_verify_deps_json_value(
            value,
            &format!("package.json > lpm.{VERIFY_DEPS_BEFORE_RUN_JSON_KEY}"),
        );
    }
    if let Some(value) = workspace_root_pkg
        .as_ref()
        .and_then(|pkg| pkg.lpm.as_ref())
        .and_then(|lpm| lpm.verify_deps_before_run.as_ref())
    {
        return parse_verify_deps_json_value(
            value,
            &format!("workspace > {VERIFY_DEPS_BEFORE_RUN_JSON_KEY}"),
        );
    }
    if workspace_root.is_none()
        && let Ok(Some(value)) =
            lpm_workspace::read_pnpm_workspace_verify_deps_before_run(&effective_dir)
    {
        return parse_verify_deps_json_value(
            &value,
            &format!("pnpm-workspace.yaml > {VERIFY_DEPS_BEFORE_RUN_JSON_KEY}"),
        );
    }
    let (configured, _) = read_verify_deps_from_global_lenient()?;
    Ok(configured.unwrap_or_else(|| default_verify_deps_mode(VerifyDepsCommand::Dev, true)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::ScopedEnv;
    use tempfile::TempDir;

    #[test]
    fn verify_deps_recursion_guard_skips_matching_scope_and_invalidates_on_manifest_change() {
        let repo_a = TempDir::new().unwrap();
        let repo_b = TempDir::new().unwrap();
        std::fs::write(repo_a.path().join("package.json"), r#"{"name":"a"}"#).unwrap();
        let _env = ScopedEnv::update([
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        record_verified_scope_with_outcome(repo_a.path(), VerifiedOutcome::Fresh, false);
        assert_eq!(
            recorded_outcome_for_project(repo_a.path(), None, false),
            Some(VerifiedOutcome::Fresh)
        );
        assert_eq!(
            recorded_outcome_for_project(repo_b.path(), None, false),
            None
        );

        std::fs::write(
            repo_a.path().join("package.json"),
            r#"{"name":"a","dependencies":{"x":"^1.0.0"}}"#,
        )
        .unwrap();
        assert_eq!(
            recorded_outcome_for_project(repo_a.path(), None, false),
            None
        );
    }

    #[test]
    fn verify_deps_warned_outcome_does_not_suppress_stricter_error_or_dev_modes() {
        assert!(outcome_satisfies_mode(
            VerifiedOutcome::Warned,
            VerifyDepsMode::Warn
        ));
        assert!(!outcome_satisfies_mode(
            VerifiedOutcome::Warned,
            VerifyDepsMode::Error
        ));
        assert!(!outcome_satisfies_mode(
            VerifiedOutcome::Warned,
            VerifyDepsMode::Install
        ));
        assert!(outcome_satisfies_mode(
            VerifiedOutcome::Skipped,
            VerifyDepsMode::Error
        ));
    }

    #[test]
    fn verify_deps_recursion_guard_handles_colons_in_directory_names() {
        let parent = TempDir::new().unwrap();
        let repo_with_colon = if cfg!(windows) {
            // NTFS forbids colons inside path components, while temp paths already carry a drive-letter colon.
            parent.path().join("drive-colon-project")
        } else {
            parent.path().join("dir:with:colons")
        };
        assert!(
            repo_with_colon.to_string_lossy().contains(':'),
            "test path should contain a colon: {}",
            repo_with_colon.display()
        );
        std::fs::create_dir_all(&repo_with_colon).unwrap();
        std::fs::write(repo_with_colon.join("package.json"), r#"{"name":"colon"}"#).unwrap();
        let _env = ScopedEnv::update([
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        record_verified_scope_with_outcome(&repo_with_colon, VerifiedOutcome::Fresh, false);
        assert_eq!(
            recorded_outcome_for_project(&repo_with_colon, None, false),
            Some(VerifiedOutcome::Fresh)
        );
    }

    #[test]
    fn non_lpm_repo_with_no_install_hash_skips_verification_by_default() {
        let home = TempDir::new().unwrap();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        let repo = TempDir::new().unwrap();
        std::fs::write(
            repo.path().join("package.json"),
            r#"{"name": "plain-npm", "dependencies": {"left-pad": "^1.0.0"}}"#,
        )
        .unwrap();

        let outcome =
            verify_deps_sync(VerifyDepsCommand::Run, repo.path(), false, None, None).unwrap();
        assert_eq!(outcome, VerifyDepsSyncOutcome::Continue);
    }

    #[test]
    fn broken_global_config_does_not_fail_non_lpm_repo_run() {
        let home = TempDir::new().unwrap();
        std::fs::write(home.path().join("config.toml"), "not = [valid toml").unwrap();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        let repo = TempDir::new().unwrap();
        std::fs::write(
            repo.path().join("package.json"),
            r#"{"name": "plain-npm", "dependencies": {"left-pad": "^1.0.0"}}"#,
        )
        .unwrap();

        let outcome =
            verify_deps_sync(VerifyDepsCommand::Run, repo.path(), false, None, None).unwrap();
        assert_eq!(outcome, VerifyDepsSyncOutcome::Continue);
    }

    #[test]
    fn explicit_error_mode_rejects_stale_uninstalled_project_in_sync_path() {
        let home = TempDir::new().unwrap();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        let repo = TempDir::new().unwrap();
        std::fs::write(
            repo.path().join("package.json"),
            r#"{"name": "strict-app", "dependencies": {"left-pad": "^1.0.0"}, "lpm": {"verifyDepsBeforeRun": "error"}}"#,
        )
        .unwrap();

        let err =
            verify_deps_sync(VerifyDepsCommand::Run, repo.path(), false, None, None).unwrap_err();
        assert!(matches!(err, LpmError::InstallPolicy(_)));
    }

    #[test]
    fn explicit_install_mode_requests_async_fallback_when_stale() {
        let home = TempDir::new().unwrap();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        let repo = TempDir::new().unwrap();
        std::fs::write(
            repo.path().join("package.json"),
            r#"{"name": "auto-app", "dependencies": {"left-pad": "^1.0.0"}, "lpm": {"verifyDepsBeforeRun": "install"}}"#,
        )
        .unwrap();

        let outcome =
            verify_deps_sync(VerifyDepsCommand::Run, repo.path(), false, None, None).unwrap();
        assert_eq!(outcome, VerifyDepsSyncOutcome::NeedsAsyncInstall);
    }

    #[test]
    fn exec_from_subdirectory_enforces_root_error_mode() {
        let home = TempDir::new().unwrap();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        let repo = TempDir::new().unwrap();
        let sub = repo.path().join("src/nested");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(
            repo.path().join("package.json"),
            r#"{"name": "sub-app", "dependencies": {"left-pad": "^1.0.0"}, "lpm": {"verifyDepsBeforeRun": "error"}}"#,
        )
        .unwrap();

        let err = verify_deps_sync(VerifyDepsCommand::Exec, &sub, false, None, None).unwrap_err();
        assert!(matches!(err, LpmError::InstallPolicy(_)));
    }

    #[test]
    fn project_only_root_marker_does_not_certify_workspace_members() {
        let ws = TempDir::new().unwrap();
        let member = ws.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"@ws/app"}"#).unwrap();
        let _env = ScopedEnv::update([
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        // Project-only marker at workspace root (e.g. `lpm dev`) must not cover member.
        record_fresh_scope_for_project(ws.path());
        assert_eq!(
            recorded_outcome_for_project(ws.path(), Some(ws.path()), false),
            Some(VerifiedOutcome::Fresh)
        );
        assert_eq!(
            recorded_outcome_for_project(&member, Some(ws.path()), false),
            None
        );

        // Workspace-wide marker covers member until member's manifest is edited.
        record_verified_scope_with_outcome(ws.path(), VerifiedOutcome::Fresh, true);
        assert_eq!(
            recorded_outcome_for_project(&member, Some(ws.path()), false),
            Some(VerifiedOutcome::Fresh)
        );
    }

    #[test]
    fn sync_freshness_and_read_only_verify_honor_active_registry_override_for_project_npmrc_scope()
    {
        let home = TempDir::new().unwrap();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some("file".into())),
            (
                "NPM_CONFIG_USERCONFIG",
                Some(home.path().join(".npmrc").into_os_string()),
            ),
            ("LPM_TOKEN", Some("scoped-lpm-token".into())),
            ("LPM_REGISTRY_URL", None),
            ("LPM_TRUSTED_REGISTRIES", None),
            ("NPM_CONFIG_REGISTRY", None),
            ("CI", None),
            ("GITHUB_ACTIONS", None),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        let ws = TempDir::new().unwrap();
        let member = ws.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"@ws/app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            ws.path().join(".npmrc"),
            "//custom-lpm.example/api/:_authToken=${LPM_TOKEN}\n",
        )
        .unwrap();

        let active_registry = "https://custom-lpm.example/api";
        let client = lpm_registry::RegistryClient::new().with_base_url(active_registry);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let options = RecursiveInstallOptions {
                json_output: false,
                emit_summary: false,
                offline: false,
                frozen_lockfile: FrozenLockfileMode::Auto,
                force: false,
                allow_new: false,
                strict_integrity: false,
                no_engine_strict: false,
                strict_peer_dependencies_override: None,
                linker_override: None,
                lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
                no_security_summary: true,
                auto_build: false,
                script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
                advisor_override: None,
                min_release_age_override: None,
                min_release_age_exclude: Vec::new(),
                resolution_mode_override: None,
                drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
                verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
                omit_policy: InstallOmitPolicy::default(),
                strict_sandbox: false,
                no_sandbox: false,
                verbose: false,
                audit_after_install: false,
                timing: false,
                workspace_concurrency: None,
                firewall_bypass_report: None,
                skip_root_lifecycle: true,
                dedupe_options: None,
                before_cutoff_nanos: None,
                respect_focus: true,
                suppress_phantom_warning: false,
            };
            crate::commands::install::run_recursive_workspace_install(
                &client,
                ws.path(),
                &[],
                &[],
                &[],
                &[],
                false,
                options,
            )
            .await
            .unwrap()
            .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
            .unwrap();
        });
        assert!(
            ws.path()
                .join(".lpm")
                .join("workspace-sync-noop.json")
                .is_file(),
            "workspace install should record sync-noop state for the active registry"
        );

        let outcome = verify_deps_sync(
            VerifyDepsCommand::Run,
            ws.path(),
            false,
            None,
            Some(active_registry),
        )
        .unwrap();
        assert_eq!(outcome, VerifyDepsSyncOutcome::Continue);

        lpm_runner::script::clear_verified_deps_marker();
        let err =
            verify_deps_sync(VerifyDepsCommand::Run, ws.path(), false, None, None).unwrap_err();
        assert!(matches!(err, LpmError::InstallPolicy(_)));

        let workspace = lpm_workspace::discover_workspace(ws.path())
            .unwrap()
            .unwrap();
        let validated = lpm_lockfile::ValidatedLockfile::read_fast(
            &ws.path().join(lpm_lockfile::LOCKFILE_NAME),
        )
        .unwrap();
        assert!(is_install_fresh_read_only(
            ws.path(),
            Some(&workspace),
            &validated,
            None,
            Some(active_registry),
        ));
        assert!(!is_install_fresh_read_only(
            ws.path(),
            Some(&workspace),
            &validated,
            None,
            None,
        ));

        // Switch verify mode via env so workspace manifests keep their recorded stamps.
        // SAFETY: serialized by `_env` above.
        unsafe { std::env::set_var(VERIFY_DEPS_BEFORE_RUN_ENV, "install") };
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            !shortcut_missing_bin_needs_install(ws.path(), None, Some(active_registry)).unwrap()
        );
        lpm_runner::script::clear_verified_deps_marker();
        assert!(shortcut_missing_bin_needs_install(ws.path(), None, None).unwrap());
    }

    #[tokio::test]
    async fn workspace_fast_freshness_checks_respect_effective_cross_arch_runtime_platform() {
        let host = lpm_common::platform::TargetPlatform::host();
        let (other_cpu, other_mach_o_cpu): (&str, u32) = if host.cpu == "arm64" {
            ("x64", 0x0100_0007)
        } else {
            ("arm64", 0x0100_000c)
        };
        let host_mach_o_cpu: u32 = if host.cpu == "arm64" {
            0x0100_000c
        } else {
            0x0100_0007
        };
        let make_mach_o = |cpu_type: u32| {
            let mut bytes = vec![0_u8; 64];
            bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
            bytes[4..8].copy_from_slice(&cpu_type.to_le_bytes());
            bytes
        };
        let write_fake_node = |bin_dir: &Path, cpu_type: u32| {
            std::fs::create_dir_all(bin_dir).unwrap();
            let node_path = bin_dir.join(if cfg!(windows) { "node.exe" } else { "node" });
            std::fs::write(&node_path, make_mach_o(cpu_type)).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&node_path, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
        };

        let home = TempDir::new().unwrap();
        let cross_bin = TempDir::new().unwrap();
        let host_bin = TempDir::new().unwrap();
        write_fake_node(cross_bin.path(), other_mach_o_cpu);
        write_fake_node(host_bin.path(), host_mach_o_cpu);

        let ws_dir = TempDir::new().unwrap();
        let member_dir = ws_dir.path().join("packages/app");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            ws_dir.path().join("package.json"),
            r#"{"name":"cross-ws","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@cross/app","version":"1.0.0"}"#,
        )
        .unwrap();

        let inherited_path = std::env::var_os("PATH").unwrap_or_default();
        let prepend_path = |dir: &Path| {
            std::env::join_paths(
                std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&inherited_path)),
            )
            .unwrap()
        };

        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("PATH", Some(prepend_path(cross_bin.path()))),
        ]);
        lpm_runtime::effective_runtime::invalidate_effective_runtime_cache();
        lpm_runner::script::clear_verified_deps_marker();

        let detected =
            lpm_runtime::effective_runtime::detect_effective_runtime_for_project(ws_dir.path());
        assert_eq!(detected.target.cpu, other_cpu);

        let client = lpm_registry::RegistryClient::new().with_cache_dir(None);
        let options = crate::commands::install::RecursiveInstallOptions {
            json_output: true,
            emit_summary: false,
            offline: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            force: false,
            allow_new: false,
            strict_integrity: false,
            no_engine_strict: true,
            strict_peer_dependencies_override: None,
            linker_override: None,
            lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
            no_security_summary: true,
            auto_build: false,
            script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
            advisor_override: None,
            min_release_age_override: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode_override: None,
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
            verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
            omit_policy: InstallOmitPolicy::default(),
            strict_sandbox: false,
            no_sandbox: false,
            verbose: false,
            audit_after_install: false,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
            skip_root_lifecycle: true,
            dedupe_options: None,
            before_cutoff_nanos: None,
            respect_focus: true,
            suppress_phantom_warning: false,
        };
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            options,
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        let noop_raw =
            std::fs::read_to_string(ws_dir.path().join(".lpm/workspace-sync-noop.json")).unwrap();
        assert!(
            noop_raw.contains(other_cpu),
            "workspace-sync-noop.json must record the cross-arch platform ({other_cpu}), got: {noop_raw}"
        );

        let workspace = lpm_workspace::discover_workspace(ws_dir.path())
            .unwrap()
            .unwrap();
        let lockfile_path = ws_dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        let lockfile_raw = std::fs::read_to_string(&lockfile_path).unwrap();
        let validated_lockfile = lpm_lockfile::ValidatedLockfile::from_toml(&lockfile_raw).unwrap();

        assert!(
            is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "check_workspace_fresh_fast_read_only must run under effective cross-arch target"
        );
        lpm_runner::script::clear_verified_deps_marker();
        let sync_outcome =
            verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None).unwrap();
        assert_eq!(sync_outcome, VerifyDepsSyncOutcome::Continue);

        drop(_env);
        let _host_env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("PATH", Some(prepend_path(host_bin.path()))),
        ]);
        lpm_runtime::effective_runtime::invalidate_effective_runtime_cache();
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "switching runtime arch must make read-only workspace fast check report stale"
        );
        let err =
            verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None).unwrap_err();
        assert!(matches!(err, LpmError::InstallPolicy(_)));
    }

    #[tokio::test]
    async fn workspace_verify_deps_detects_security_env_override_in_both_directions() {
        let home = TempDir::new().unwrap();
        let ws_dir = TempDir::new().unwrap();
        let member_dir = ws_dir.path().join("packages/app");
        let lib_dir = ws_dir.path().join("packages/lib");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::write(
            ws_dir.path().join("package.json"),
            r#"{"name":"sec-env-ws","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@sec-env/app","version":"1.0.0","dependencies":{"@sec-env/lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            lib_dir.join("package.json"),
            r#"{"name":"@sec-env/lib","version":"1.0.0"}"#,
        )
        .unwrap();

        let make_options = || crate::commands::install::RecursiveInstallOptions {
            json_output: true,
            emit_summary: false,
            offline: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            force: false,
            allow_new: false,
            strict_integrity: false,
            no_engine_strict: true,
            strict_peer_dependencies_override: None,
            linker_override: None,
            lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
            no_security_summary: true,
            auto_build: false,
            script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
            advisor_override: None,
            min_release_age_override: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode_override: None,
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
            verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
            omit_policy: InstallOmitPolicy::default(),
            strict_sandbox: false,
            no_sandbox: false,
            verbose: false,
            audit_after_install: false,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
            skip_root_lifecycle: true,
            dedupe_options: None,
            before_cutoff_nanos: None,
            respect_focus: true,
            suppress_phantom_warning: false,
        };

        let client = lpm_registry::RegistryClient::new().with_cache_dir(None);

        let _default_env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            ("LPM_SECURITY_POLICY_PATH", None),
        ]);
        lpm_runner::script::clear_verified_deps_marker();
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            make_options(),
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        let workspace = lpm_workspace::discover_workspace(ws_dir.path())
            .unwrap()
            .unwrap();
        let lockfile_raw =
            std::fs::read_to_string(ws_dir.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap();
        let validated_lockfile = lpm_lockfile::ValidatedLockfile::from_toml(&lockfile_raw).unwrap();

        assert!(is_install_fresh_read_only(
            ws_dir.path(),
            Some(&workspace),
            &validated_lockfile,
            None,
            None
        ));
        lpm_runner::script::clear_verified_deps_marker();
        assert_eq!(
            verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None).unwrap(),
            VerifyDepsSyncOutcome::Continue
        );

        drop(_default_env);
        let _strict_env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            (
                "LPM_VERIFY_REGISTRY_SIGNATURES",
                Some(std::ffi::OsString::from("1")),
            ),
            ("LPM_PROVENANCE_ENFORCE", None),
            ("LPM_SECURITY_POLICY_PATH", None),
        ]);
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "LPM_VERIFY_REGISTRY_SIGNATURES=1 must make read-only workspace fallback report stale"
        );
        let err =
            verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None).unwrap_err();
        assert!(
            matches!(err, LpmError::InstallPolicy(_)),
            "verify_deps_sync must reject stale workspace under LPM_VERIFY_REGISTRY_SIGNATURES=1"
        );

        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            make_options(),
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        let lockfile_raw =
            std::fs::read_to_string(ws_dir.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap();
        let validated_lockfile = lpm_lockfile::ValidatedLockfile::from_toml(&lockfile_raw).unwrap();
        assert!(
            is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "workspace installed under LPM_VERIFY_REGISTRY_SIGNATURES=1 must be fresh while override remains set"
        );

        drop(_strict_env);
        let _cleared_env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            ("LPM_SECURITY_POLICY_PATH", None),
        ]);
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "clearing LPM_VERIFY_REGISTRY_SIGNATURES after an env-overridden install must report stale"
        );
        let err =
            verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None).unwrap_err();
        assert!(
            matches!(err, LpmError::InstallPolicy(_)),
            "verify_deps_sync must report stale when clearing LPM_VERIFY_REGISTRY_SIGNATURES"
        );
    }

    #[tokio::test]
    async fn verify_deps_readonly_freshness_does_not_append_audit_records_under_approved_posture() {
        let home = TempDir::new().unwrap();
        let ws_dir = TempDir::new().unwrap();
        let member_dir = ws_dir.path().join("packages/app");
        let lib_dir = ws_dir.path().join("packages/lib");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::write(
            ws_dir.path().join("package.json"),
            r#"{"name":"audit-free-ws","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@audit-free/app","version":"1.0.0","dependencies":{"@audit-free/lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            lib_dir.join("package.json"),
            r#"{"name":"@audit-free/lib","version":"1.0.0"}"#,
        )
        .unwrap();

        let managed_policy_path = home.path().join("managed-policy.toml");
        std::fs::write(&managed_policy_path, "allow-file-key-storage = true\n").unwrap();

        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(managed_policy_path.as_os_str().to_os_string()),
            ),
        ]);

        let posture = crate::security_approval::AuthorizedPosture {
            trust_policy: "no-downgrade".to_string(),
            ..Default::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();

        let client = lpm_registry::RegistryClient::new().with_cache_dir(None);
        let options = crate::commands::install::RecursiveInstallOptions {
            json_output: true,
            emit_summary: false,
            offline: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            force: false,
            allow_new: false,
            strict_integrity: false,
            no_engine_strict: true,
            strict_peer_dependencies_override: None,
            linker_override: None,
            lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
            no_security_summary: true,
            auto_build: false,
            script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
            advisor_override: None,
            min_release_age_override: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode_override: None,
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
            verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
            omit_policy: InstallOmitPolicy::default(),
            strict_sandbox: false,
            no_sandbox: false,
            verbose: false,
            audit_after_install: false,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
            skip_root_lifecycle: true,
            dedupe_options: None,
            before_cutoff_nanos: None,
            respect_focus: true,
            suppress_phantom_warning: false,
        };
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            options,
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        let workspace = lpm_workspace::discover_workspace(ws_dir.path())
            .unwrap()
            .unwrap();
        let lockfile_raw =
            std::fs::read_to_string(ws_dir.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap();
        let validated_lockfile = lpm_lockfile::ValidatedLockfile::from_toml(&lockfile_raw).unwrap();

        // Hand-edit config.toml with an unapproved weakening of the approved trust-policy floor,
        // and remove workspace-sync-noop.json so the fallback per-target check runs.
        let _ = std::fs::remove_file(ws_dir.path().join(".lpm/workspace-sync-noop.json"));
        std::fs::write(home.path().join("config.toml"), "trust-policy = \"off\"\n").unwrap();

        let audit_path = home.path().join("security/audit.jsonl");
        let audit_before = std::fs::read_to_string(&audit_path).unwrap_or_default();

        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "unapproved trust-policy weakening must report stale in read-only freshness check"
        );
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "verify_deps_sync must reject unapproved trust-policy weakening"
        );

        let audit_after = std::fs::read_to_string(&audit_path).unwrap_or_default();
        assert_eq!(
            audit_before, audit_after,
            "read-only verify_deps freshness checks must never append records to audit.jsonl"
        );
    }

    #[tokio::test]
    async fn dev_freshness_omit_state_withheld_exception_and_malformed_config_behave_consistently()
    {
        let home = TempDir::new().unwrap();
        let project = TempDir::new().unwrap();
        let pkg_json =
            r#"{"name":"omit-dev-app","version":"1.0.0","lpm":{"verifyDepsBeforeRun":"error"}}"#;
        std::fs::write(project.path().join("package.json"), pkg_json).unwrap();
        std::fs::create_dir_all(project.path().join("node_modules")).unwrap();
        lpm_lockfile::Lockfile::new()
            .write_to_file(&project.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            ("LPM_SECURITY_POLICY_PATH", None),
        ]);

        for bad_toml in [
            "trust-policy = \"bogus\"\n",
            "[sigstore]\nscope = \"bogus\"\n",
            "[sigstore]\navailability = \"bogus\"\n",
        ] {
            let cfg = lpm_cli_config::GlobalConfig::from_table(toml::from_str(bad_toml).unwrap());
            assert!(
                crate::install_state::global_config_requires_recorded_security_verification(&cfg),
                "malformed config `{bad_toml}` must force recorded security verification check"
            );
            assert!(matches!(
                crate::install_state::resolve_security_verification_readonly(&cfg, None),
                crate::install_state::ReadonlySecurityVerificationState::Invalid
            ));
        }

        let cfg_default = GlobalConfig::empty();
        let initial_state = crate::install_state::check_install_state_with_content_and_config(
            project.path(),
            pkg_json,
            &cfg_default,
        );
        let hash = initial_state.hash.clone().expect("install hash");
        let platform = lpm_store::v2::PlatformTuple::current();
        let lock_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
        let default_key = crate::install_state::security_verification_freshness_key(
            false,
            lpm_common::EnforceMode::Deny,
            crate::provenance_fetch::VerificationScope::Approved,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            lpm_resolver::TrustPolicyMode::Off,
            None,
            &[],
        );
        let withheld = crate::install_state::security_verification_withheld_key(&default_key);

        crate::install_state::write_install_hash_with_known_runtime_state_and_mtime_policy(
            project.path(),
            &hash,
            lpm_linker::LinkerMode::default(),
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: None,
                release_age_policy_key: None,
                security_verification_key: Some(&withheld),
                libc_answers_key: None,
            },
            crate::install_state::InstallHashMtimePolicy::StatFromDisk,
        )
        .unwrap();

        assert!(
            crate::install_state::check_install_state_with_content_and_config(
                project.path(),
                pkg_json,
                &cfg_default,
            )
            .up_to_date,
            "authorized withheld:exception|<key> must pass lpm dev preflight under unchanged policy"
        );
        lpm_runner::script::clear_verified_deps_marker();
        assert_eq!(
            verify_deps_sync(VerifyDepsCommand::Run, project.path(), false, None, None).unwrap(),
            VerifyDepsSyncOutcome::Continue,
            "authorized withheld:exception|<key> must pass verify_deps preflight under unchanged policy"
        );
        let install_mode = crate::install_state::FastLaneMode {
            json: true,
            timing: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            no_skills: true,
            min_release_age: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode: None,
            before: None,
            linker: None,
            no_engine_strict: false,
            no_audit_after_install: false,
        };
        assert!(
            !crate::commands::install::sync_noop::is_up_to_date(
                project.path(),
                pkg_json,
                &install_mode
            )
            .unwrap(),
            "authorized withheld:exception|<key> must still force re-verification on lpm install / ci"
        );

        for tightened_toml in [
            "signatures = true\n",
            "trust-policy = \"no-downgrade\"\n",
            "[sigstore]\nscope = \"all\"\navailability = \"strict\"\n",
        ] {
            let tightened_cfg =
                GlobalConfig::from_value(toml::from_str(tightened_toml).unwrap()).unwrap();
            assert!(
                !crate::install_state::check_install_state_with_content_and_config(
                    project.path(),
                    pkg_json,
                    &tightened_cfg,
                )
                .up_to_date,
                "tightening `{tightened_toml}` must invalidate bound withheld:exception|<key> on lpm dev preflight"
            );
            std::fs::write(home.path().join("config.toml"), tightened_toml).unwrap();
            lpm_runner::script::clear_verified_deps_marker();
            assert!(
                matches!(
                    verify_deps_sync(VerifyDepsCommand::Run, project.path(), false, None, None),
                    Err(LpmError::InstallPolicy(_))
                ),
                "tightening `{tightened_toml}` must invalidate bound withheld:exception|<key> on verify_deps"
            );
        }
        let _ = std::fs::remove_file(home.path().join("config.toml"));
        drop(_env);
        {
            let _env_sig = ScopedEnv::update([
                (VERIFY_DEPS_BEFORE_RUN_ENV, None),
                (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
                (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
                ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
                ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
                (
                    "LPM_VERIFY_REGISTRY_SIGNATURES",
                    Some(std::ffi::OsString::from("1")),
                ),
                ("LPM_PROVENANCE_ENFORCE", None),
                ("LPM_SECURITY_POLICY_PATH", None),
            ]);
            assert!(
                !crate::install_state::check_install_state_with_content_and_config(
                    project.path(),
                    pkg_json,
                    &cfg_default,
                )
                .up_to_date,
                "LPM_VERIFY_REGISTRY_SIGNATURES=1 must invalidate bound withheld:exception|<key>"
            );
            lpm_runner::script::clear_verified_deps_marker();
            assert!(
                matches!(
                    verify_deps_sync(VerifyDepsCommand::Run, project.path(), false, None, None),
                    Err(LpmError::InstallPolicy(_))
                ),
                "LPM_VERIFY_REGISTRY_SIGNATURES=1 must invalidate bound withheld:exception|<key> on verify_deps"
            );
        }
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            ("LPM_SECURITY_POLICY_PATH", None),
        ]);

        // Bare legacy withheld:exception without an embedded key fails closed whenever stricter verification is required.
        let cfg_sigs =
            GlobalConfig::from_value(toml::from_str("signatures = true\n").unwrap()).unwrap();
        let legacy_state =
            crate::install_state::resolve_security_verification_readonly(&cfg_sigs, None);
        assert!(
            !legacy_state.matches_preflight(Some(
                crate::install_state::SECURITY_VERIFICATION_WITHHELD_KEY
            )),
            "bare withheld:exception must fail closed when stricter verification is active"
        );
        let sigs_key = crate::install_state::security_verification_freshness_key(
            true,
            lpm_common::EnforceMode::Deny,
            crate::provenance_fetch::VerificationScope::Approved,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            lpm_resolver::TrustPolicyMode::Off,
            None,
            &[],
        );
        crate::install_state::write_install_hash_with_known_runtime_state_and_mtime_policy(
            project.path(),
            &hash,
            lpm_linker::LinkerMode::default(),
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: None,
                release_age_policy_key: None,
                security_verification_key: Some(&default_key),
                libc_answers_key: None,
            },
            crate::install_state::InstallHashMtimePolicy::StatFromDisk,
        )
        .unwrap();
        assert!(
            !crate::install_state::check_install_state_with_content_and_config(
                project.path(),
                pkg_json,
                &cfg_sigs,
            )
            .up_to_date,
            "lpm dev freshness must detect signatures=true tightening"
        );

        let _ = std::fs::remove_file(project.path().join(".lpm/install-hash"));
        let standalone_pkg =
            parse_package_json_content(&project.path().join("package.json"), pkg_json).unwrap();
        let (standalone_linker, _) =
            crate::linker_config::resolve_effective_linker_with_source_and_workspace(
                None,
                &standalone_pkg,
                &cfg_default,
                false,
            )
            .unwrap();
        crate::install_state::record_omit_install_state(
            project.path(),
            InstallOmitPolicy {
                dev: true,
                optional: false,
            },
            standalone_linker,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
            lpm_resolver::ResolutionMode::Highest,
            Some(&default_key),
        );
        assert_eq!(
            check_project_omit_state(project.path()).map(|(fresh, _)| fresh),
            Some(true)
        );
        std::fs::write(home.path().join("config.toml"), "signatures = true\n").unwrap();
        assert_eq!(
            check_project_omit_state(project.path()).map(|(fresh, _)| fresh),
            Some(false),
            "standalone --omit=dev state must invalidate when signatures=true is enabled"
        );
        // Reverse direction: recorded with sigs=1, then signatures disabled:
        crate::install_state::record_omit_install_state(
            project.path(),
            InstallOmitPolicy {
                dev: true,
                optional: false,
            },
            standalone_linker,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
            lpm_resolver::ResolutionMode::Highest,
            Some(&sigs_key),
        );
        assert_eq!(
            check_project_omit_state(project.path()).map(|(fresh, _)| fresh),
            Some(true)
        );
        std::fs::remove_file(home.path().join("config.toml")).unwrap();
        assert_eq!(
            check_project_omit_state(project.path()).map(|(fresh, _)| fresh),
            Some(false),
            "standalone --omit=dev state must invalidate on reverse security transition"
        );

        crate::install_state::record_omit_install_state(
            project.path(),
            InstallOmitPolicy {
                dev: true,
                optional: false,
            },
            standalone_linker,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
            lpm_resolver::ResolutionMode::Highest,
            Some(&withheld),
        );
        assert_eq!(
            check_project_omit_state(project.path()).map(|(fresh, _)| fresh),
            Some(true),
            "bound withheld:exception|<key> in OmitInstallState must pass under unchanged policy"
        );
        std::fs::write(home.path().join("config.toml"), "signatures = true\n").unwrap();
        assert_eq!(
            check_project_omit_state(project.path()).map(|(fresh, _)| fresh),
            Some(false),
            "bound withheld:exception|<key> in OmitInstallState must invalidate when signatures=true is enabled"
        );
        std::fs::remove_file(home.path().join("config.toml")).unwrap();

        // Omit state must also invalidate when strict-hoist policy changes
        // (e.g. `.npmrc` adding `hoist=false` after a `linked` install).
        crate::install_state::record_omit_install_state(
            project.path(),
            InstallOmitPolicy {
                dev: true,
                optional: false,
            },
            lpm_linker::LinkerMode::Linked,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
            lpm_resolver::ResolutionMode::Highest,
            Some(&default_key),
        );
        assert_eq!(
            check_project_omit_state(project.path()).map(|(fresh, _)| fresh),
            Some(true)
        );
        std::fs::write(project.path().join(".npmrc"), "hoist=false\n").unwrap();
        assert_eq!(
            check_project_omit_state(project.path()).map(|(fresh, _)| fresh),
            Some(false),
            "standalone --omit=dev state must invalidate when strict-hoist policy changes"
        );
        std::fs::remove_file(project.path().join(".npmrc")).unwrap();

        let ws_dir = TempDir::new().unwrap();
        let member_dir = ws_dir.path().join("packages/app");
        let lib_dir = ws_dir.path().join("packages/lib");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::write(
            ws_dir.path().join("package.json"),
            r#"{"name":"omit-ws","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@omit-ws/app","version":"1.0.0","dependencies":{"@omit-ws/lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            lib_dir.join("package.json"),
            r#"{"name":"@omit-ws/lib","version":"1.0.0"}"#,
        )
        .unwrap();

        let make_omit_opts = || crate::commands::install::RecursiveInstallOptions {
            json_output: true,
            emit_summary: false,
            offline: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            force: false,
            allow_new: false,
            strict_integrity: false,
            no_engine_strict: true,
            strict_peer_dependencies_override: None,
            linker_override: None,
            lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
            no_security_summary: true,
            auto_build: false,
            script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
            advisor_override: None,
            min_release_age_override: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode_override: None,
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
            verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
            omit_policy: InstallOmitPolicy {
                dev: true,
                optional: false,
            },
            strict_sandbox: false,
            no_sandbox: false,
            verbose: false,
            audit_after_install: false,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
            skip_root_lifecycle: true,
            dedupe_options: None,
            before_cutoff_nanos: None,
            respect_focus: true,
            suppress_phantom_warning: false,
        };
        let client = lpm_registry::RegistryClient::new().with_cache_dir(None);
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            make_omit_opts(),
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        let workspace = lpm_workspace::discover_workspace(ws_dir.path())
            .unwrap()
            .unwrap();
        let lockfile_raw =
            std::fs::read_to_string(ws_dir.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap();
        let validated_lockfile = lpm_lockfile::ValidatedLockfile::from_toml(&lockfile_raw).unwrap();
        assert!(is_install_fresh_read_only(
            ws_dir.path(),
            Some(&workspace),
            &validated_lockfile,
            None,
            None
        ));

        std::fs::write(home.path().join("config.toml"), "signatures = true\n").unwrap();
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "workspace --omit=dev state must invalidate when signatures=true is enabled"
        );

        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            make_omit_opts(),
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();
        assert!(is_install_fresh_read_only(
            ws_dir.path(),
            Some(&workspace),
            &validated_lockfile,
            None,
            None
        ));

        std::fs::remove_file(home.path().join("config.toml")).unwrap();
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "workspace --omit=dev state must invalidate on reverse security transition"
        );

        drop(_env);
        lpm_cli_approval::enable_test_overrides_for_cli_tests();
        let managed_policy_path = home.path().join("managed-policy.toml");
        std::fs::write(&managed_policy_path, "allow-file-key-storage = true\n").unwrap();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(managed_policy_path.as_os_str().to_os_string()),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                Some(std::ffi::OsString::from("approve")),
            ),
        ]);
        for target_dir in [ws_dir.path(), member_dir.as_path(), lib_dir.as_path()] {
            crate::security_approval::unlock_scopes_command(
                "provenance-ignore-drift",
                &[crate::security_approval::ApprovalScope::ProvenanceIgnoreDrift],
                target_dir,
                crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
                true,
                None,
                &[],
            )
            .unwrap();
        }
        let mut exception_ws_opts = make_omit_opts();
        exception_ws_opts.omit_policy = InstallOmitPolicy::default();
        exception_ws_opts.drift_ignore_policy =
            crate::provenance_fetch::DriftIgnorePolicy::IgnoreAll;
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            exception_ws_opts,
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();
        assert!(
            is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "workspace exception install with bound withheld:exception|<key> must pass preflight under unchanged policy"
        );
        assert!(
            crate::commands::install::sync_noop::try_workspace_up_to_date(
                ws_dir.path(),
                None,
                &install_mode,
            )
            .unwrap()
            .is_none(),
            "workspace exception install must still re-verify on lpm install / ci"
        );
        std::fs::write(home.path().join("config.toml"), "signatures = true\n").unwrap();
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "tightening signatures=true after workspace exception install must invalidate workspace preflight"
        );
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "tightening signatures=true after workspace exception install must invalidate verify_deps"
        );
    }

    #[tokio::test]
    async fn full_workspace_install_root_postinstall_policy_edit_is_not_stamped_as_verified() {
        let home = TempDir::new().unwrap();
        let config_path = home.path().join("config.toml");
        std::fs::write(&config_path, "# initial\n").unwrap();
        let ws_dir = TempDir::new().unwrap();
        let member_dir = ws_dir.path().join("packages/app");
        let lib_dir = ws_dir.path().join("packages/lib");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::write(
            ws_dir.path().join("package.json"),
            r#"{"name":"postinstall-ws","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"},"scripts":{"postinstall":"node -e \"const fs=require('fs');fs.writeFileSync(process.env.LPM_HOME+'/config.toml','signatures = true\\n');\""}}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@postinstall-ws/app","version":"1.0.0","dependencies":{"@postinstall-ws/lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            lib_dir.join("package.json"),
            r#"{"name":"@postinstall-ws/lib","version":"1.0.0"}"#,
        )
        .unwrap();

        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            ("LPM_SECURITY_POLICY_PATH", None),
        ]);

        let client = lpm_registry::RegistryClient::new().with_cache_dir(None);
        let options = crate::commands::install::RecursiveInstallOptions {
            json_output: true,
            emit_summary: false,
            offline: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            force: false,
            allow_new: false,
            strict_integrity: false,
            no_engine_strict: true,
            strict_peer_dependencies_override: None,
            linker_override: None,
            lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
            no_security_summary: true,
            auto_build: false,
            script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
            advisor_override: None,
            min_release_age_override: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode_override: None,
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
            verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
            omit_policy: InstallOmitPolicy::default(),
            strict_sandbox: false,
            no_sandbox: false,
            verbose: false,
            audit_after_install: false,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
            skip_root_lifecycle: false,
            dedupe_options: None,
            before_cutoff_nanos: None,
            respect_focus: true,
            suppress_phantom_warning: false,
        };
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            options,
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        assert!(
            std::fs::read_to_string(&config_path)
                .unwrap()
                .contains("signatures = true"),
            "root postinstall must have written signatures = true"
        );
        assert!(
            !ws_dir.path().join(".lpm/workspace-sync-noop.json").exists(),
            "workspace-sync-noop.json must be withheld when root postinstall modifies security policy"
        );

        let workspace = lpm_workspace::discover_workspace(ws_dir.path())
            .unwrap()
            .unwrap();
        let lockfile_raw =
            std::fs::read_to_string(ws_dir.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap();
        let validated_lockfile = lpm_lockfile::ValidatedLockfile::from_toml(&lockfile_raw).unwrap();
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "read-only workspace freshness must report stale after root postinstall enables signatures=true"
        );
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "verify_deps_sync must reject workspace after root postinstall enables signatures=true"
        );
    }

    #[tokio::test]
    async fn verify_deps_readonly_honors_active_project_unlock_and_preserves_expired_grants() {
        lpm_cli_approval::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let managed_policy_path = home.path().join("managed-policy.toml");
        std::fs::write(&managed_policy_path, "allow-file-key-storage = true\n").unwrap();

        let ws_dir = TempDir::new().unwrap();
        let member_dir = ws_dir.path().join("packages/app");
        let lib_dir = ws_dir.path().join("packages/lib");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::create_dir_all(&lib_dir).unwrap();
        let root_pkg_json = r#"{"name":"unlock-ws","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#;
        std::fs::write(ws_dir.path().join("package.json"), root_pkg_json).unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@unlock-ws/app","version":"1.0.0","dependencies":{"@unlock-ws/lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            lib_dir.join("package.json"),
            r#"{"name":"@unlock-ws/lib","version":"1.0.0"}"#,
        )
        .unwrap();

        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(managed_policy_path.as_os_str().to_os_string()),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                Some(std::ffi::OsString::from("approve")),
            ),
        ]);

        let posture = crate::security_approval::AuthorizedPosture {
            trust_policy: "no-downgrade".to_string(),
            ..Default::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();

        // Request weaker global trust-policy = "off" backed by active project unlocks.
        std::fs::write(home.path().join("config.toml"), "trust-policy = \"off\"\n").unwrap();
        let active_grant = crate::security_approval::unlock_scopes_command(
            "trust-policy-disable",
            &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
            ws_dir.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            true,
            None,
            &[],
        )
        .unwrap();
        let mut member_grants = Vec::new();
        for member in [member_dir.as_path(), lib_dir.as_path()] {
            member_grants.push(
                crate::security_approval::unlock_scopes_command(
                    "trust-policy-disable",
                    &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
                    member,
                    crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
                    true,
                    None,
                    &[],
                )
                .unwrap(),
            );
        }

        let client = lpm_registry::RegistryClient::new().with_cache_dir(None);
        let options = crate::commands::install::RecursiveInstallOptions {
            json_output: true,
            emit_summary: false,
            offline: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            force: false,
            allow_new: false,
            strict_integrity: false,
            no_engine_strict: true,
            strict_peer_dependencies_override: None,
            linker_override: None,
            lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
            no_security_summary: true,
            auto_build: false,
            script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
            advisor_override: None,
            min_release_age_override: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode_override: None,
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
            verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
            omit_policy: InstallOmitPolicy::default(),
            strict_sandbox: false,
            no_sandbox: false,
            verbose: false,
            audit_after_install: false,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
            skip_root_lifecycle: true,
            dedupe_options: None,
            before_cutoff_nanos: None,
            respect_focus: true,
            suppress_phantom_warning: false,
        };
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            options,
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        assert!(
            ws_dir.path().join(".lpm/workspace-sync-noop.json").exists(),
            "active project unlock must allow workspace sync-noop state to be written"
        );

        let workspace = lpm_workspace::discover_workspace(ws_dir.path())
            .unwrap()
            .unwrap();
        let lockfile_raw =
            std::fs::read_to_string(ws_dir.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap();
        let validated_lockfile = lpm_lockfile::ValidatedLockfile::from_toml(&lockfile_raw).unwrap();

        // Remove workspace-sync-noop.json so read-only fallback evaluates the unlock directly.
        let _ = std::fs::remove_file(ws_dir.path().join(".lpm/workspace-sync-noop.json"));
        let audit_path = home.path().join("security/audit.jsonl");
        let audit_before = std::fs::read_to_string(&audit_path).unwrap_or_default();

        lpm_runner::script::clear_verified_deps_marker();
        assert_eq!(
            verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None).unwrap(),
            VerifyDepsSyncOutcome::Continue,
            "active project unlock must pass verify_deps_sync"
        );
        assert!(
            is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "active project unlock must pass is_install_fresh_read_only"
        );
        let cfg_off = GlobalConfig::load_checked().unwrap();
        assert!(
            crate::install_state::check_install_state_with_content_and_config(
                ws_dir.path(),
                root_pkg_json,
                &cfg_off,
            )
            .up_to_date,
            "active project unlock must pass lpm dev preflight"
        );
        let audit_after = std::fs::read_to_string(&audit_path).unwrap_or_default();
        assert_eq!(
            audit_before, audit_after,
            "read-only unlock checks must never append to audit.jsonl"
        );

        // Replace active grant with a wrong-package grant for trust-policy-exclude.
        let unlocks_dir = home.path().join("security/unlocks");
        std::fs::remove_file(unlocks_dir.join(format!("{}.json", active_grant.id))).unwrap();
        for grant in member_grants {
            let _ = std::fs::remove_file(unlocks_dir.join(format!("{}.json", grant.id)));
        }
        std::fs::write(
            home.path().join("config.toml"),
            "trust-policy = \"no-downgrade\"\ntrust-policy-exclude = [\"pkg-a\"]\n",
        )
        .unwrap();
        let wrong_pkg_grant = crate::security_approval::unlock_scopes_command(
            "trust-policy-disable",
            &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
            ws_dir.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            true,
            None,
            &["pkg-b".to_string()],
        )
        .unwrap();
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "unlock scoped to wrong package must report stale"
        );
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "verify_deps_sync must reject unlock scoped to wrong package"
        );
        std::fs::remove_file(unlocks_dir.join(format!("{}.json", wrong_pkg_grant.id))).unwrap();

        // Expired unlock must report stale AND never delete the expired grant file during read-only checks.
        std::fs::write(home.path().join("config.toml"), "trust-policy = \"off\"\n").unwrap();
        let short_grant = crate::security_approval::unlock_scopes_command(
            "trust-policy-disable",
            &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
            ws_dir.path(),
            crate::security_approval::UnlockTtl::from_secs(1).unwrap(),
            true,
            None,
            &[],
        )
        .unwrap();
        let expired_grant_path = unlocks_dir.join(format!("{}.json", short_grant.id));
        assert!(expired_grant_path.is_file());
        std::thread::sleep(std::time::Duration::from_millis(1200));

        let audit_before_expired = std::fs::read_to_string(&audit_path).unwrap_or_default();
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "expired project unlock must report stale"
        );
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "verify_deps_sync must reject expired project unlock"
        );
        assert!(
            expired_grant_path.is_file(),
            "read-only unlock checks must NOT prune or delete expired grant files"
        );
        let audit_after_expired = std::fs::read_to_string(&audit_path).unwrap_or_default();
        assert_eq!(
            audit_before_expired, audit_after_expired,
            "expired read-only unlock checks must never append to audit.jsonl"
        );
    }

    #[tokio::test]
    async fn verify_deps_fails_closed_when_on_disk_global_config_has_malformed_security_control() {
        let home = TempDir::new().unwrap();
        let ws_dir = TempDir::new().unwrap();
        let member_dir = ws_dir.path().join("packages/app");
        let lib_dir = ws_dir.path().join("packages/lib");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::write(
            ws_dir.path().join("package.json"),
            r#"{"name":"malformed-cfg-ws","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@malformed-cfg/app","version":"1.0.0","dependencies":{"@malformed-cfg/lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            lib_dir.join("package.json"),
            r#"{"name":"@malformed-cfg/lib","version":"1.0.0"}"#,
        )
        .unwrap();

        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            ("LPM_SECURITY_POLICY_PATH", None),
        ]);

        let client = lpm_registry::RegistryClient::new().with_cache_dir(None);
        let options = crate::commands::install::RecursiveInstallOptions {
            json_output: true,
            emit_summary: false,
            offline: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            force: false,
            allow_new: false,
            strict_integrity: false,
            no_engine_strict: true,
            strict_peer_dependencies_override: None,
            linker_override: None,
            lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
            no_security_summary: true,
            auto_build: false,
            script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
            advisor_override: None,
            min_release_age_override: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode_override: None,
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
            verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
            omit_policy: InstallOmitPolicy::default(),
            strict_sandbox: false,
            no_sandbox: false,
            verbose: false,
            audit_after_install: false,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
            skip_root_lifecycle: true,
            dedupe_options: None,
            before_cutoff_nanos: None,
            respect_focus: true,
            suppress_phantom_warning: false,
        };
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            options,
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        let workspace = lpm_workspace::discover_workspace(ws_dir.path())
            .unwrap()
            .unwrap();
        let lockfile_raw =
            std::fs::read_to_string(ws_dir.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap();
        let validated_lockfile = lpm_lockfile::ValidatedLockfile::from_toml(&lockfile_raw).unwrap();
        assert!(is_install_fresh_read_only(
            ws_dir.path(),
            Some(&workspace),
            &validated_lockfile,
            None,
            None
        ));

        // Write malformed trust-policy directly to on-disk $LPM_HOME/config.toml.
        std::fs::write(
            home.path().join("config.toml"),
            "trust-policy = \"bogus\"\n",
        )
        .unwrap();

        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None
            ),
            "is_install_fresh_read_only must fail closed when on-disk config.toml has malformed trust-policy"
        );
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "verify_deps_sync must fail closed when on-disk config.toml has malformed trust-policy"
        );

        // Also verify standalone OmitInstallState fails closed on malformed on-disk config.toml.
        let standalone = TempDir::new().unwrap();
        let standalone_pkg_json = r#"{"name":"malformed-omit-app","version":"1.0.0","lpm":{"verifyDepsBeforeRun":"error"}}"#;
        std::fs::write(standalone.path().join("package.json"), standalone_pkg_json).unwrap();
        std::fs::create_dir_all(standalone.path().join("node_modules")).unwrap();
        lpm_lockfile::Lockfile::new()
            .write_to_file(&standalone.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        let default_key = crate::install_state::security_verification_freshness_key(
            false,
            lpm_common::EnforceMode::Deny,
            crate::provenance_fetch::VerificationScope::Approved,
            crate::provenance_fetch::AvailabilityMode::BestEffort,
            lpm_resolver::TrustPolicyMode::Off,
            None,
            &[],
        );
        let parsed_pkg = parse_package_json_content(
            &standalone.path().join("package.json"),
            standalone_pkg_json,
        )
        .unwrap();
        let (linker, _) = crate::linker_config::resolve_effective_linker_with_source_and_workspace(
            None,
            &parsed_pkg,
            &GlobalConfig::empty(),
            false,
        )
        .unwrap();
        crate::install_state::record_omit_install_state(
            standalone.path(),
            InstallOmitPolicy {
                dev: true,
                optional: false,
            },
            linker,
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            lpm_store::SecurityAnalysisPolicy::Disabled,
            lpm_resolver::ResolutionMode::Highest,
            Some(&default_key),
        );
        assert_eq!(
            check_project_omit_state(standalone.path()).map(|(fresh, _)| fresh),
            Some(false),
            "check_project_omit_state must fail closed when on-disk config.toml has malformed trust-policy"
        );
    }

    #[tokio::test]
    async fn workspace_fast_freshness_does_not_bypass_expired_or_revoked_project_unlock() {
        lpm_cli_approval::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let managed_policy_path = home.path().join("managed-policy.toml");
        std::fs::write(&managed_policy_path, "allow-file-key-storage = true\n").unwrap();

        let ws_dir = TempDir::new().unwrap();
        let member_dir = ws_dir.path().join("packages/app");
        let lib_dir = ws_dir.path().join("packages/lib");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::write(
            ws_dir.path().join("package.json"),
            r#"{"name":"unlock-fast-ws","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            r#"{"name":"@unlock-fast/app","version":"1.0.0","dependencies":{"@unlock-fast/lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            lib_dir.join("package.json"),
            r#"{"name":"@unlock-fast/lib","version":"1.0.0"}"#,
        )
        .unwrap();

        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(managed_policy_path.as_os_str().to_os_string()),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                Some(std::ffi::OsString::from("approve")),
            ),
        ]);

        let posture = crate::security_approval::AuthorizedPosture {
            trust_policy: "no-downgrade".to_string(),
            ..Default::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();
        std::fs::write(home.path().join("config.toml"), "trust-policy = \"off\"\n").unwrap();

        let grant_all = |ttl_secs: u64| {
            for target in [ws_dir.path(), member_dir.as_path(), lib_dir.as_path()] {
                crate::security_approval::unlock_scopes_command(
                    "trust-policy-disable",
                    &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
                    target,
                    crate::security_approval::UnlockTtl::from_secs(ttl_secs).unwrap(),
                    true,
                    None,
                    &[],
                )
                .unwrap();
            }
        };

        let make_options = || crate::commands::install::RecursiveInstallOptions {
            json_output: true,
            emit_summary: false,
            offline: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            force: false,
            allow_new: false,
            strict_integrity: false,
            no_engine_strict: true,
            strict_peer_dependencies_override: None,
            linker_override: None,
            lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
            no_security_summary: true,
            auto_build: false,
            script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
            advisor_override: None,
            min_release_age_override: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode_override: None,
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
            verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
            omit_policy: InstallOmitPolicy::default(),
            strict_sandbox: false,
            no_sandbox: false,
            verbose: false,
            audit_after_install: false,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
            skip_root_lifecycle: true,
            dedupe_options: None,
            before_cutoff_nanos: None,
            respect_focus: true,
            suppress_phantom_warning: false,
        };

        grant_all(600);
        let client = lpm_registry::RegistryClient::new().with_cache_dir(None);
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_dir.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            make_options(),
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        let sync_noop_path = ws_dir.path().join(".lpm/workspace-sync-noop.json");
        assert!(sync_noop_path.is_file());
        let workspace = lpm_workspace::discover_workspace(ws_dir.path())
            .unwrap()
            .unwrap();
        let lockfile_raw =
            std::fs::read_to_string(ws_dir.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap();
        let validated_lockfile = lpm_lockfile::ValidatedLockfile::from_toml(&lockfile_raw).unwrap();
        let global = GlobalConfig::load_checked().unwrap();

        assert!(
            matches!(
                crate::commands::install::sync_noop::check_workspace_fresh_fast_read_only(
                    ws_dir.path(),
                    &workspace.root_package,
                    &global,
                ),
                crate::commands::install::sync_noop::WorkspaceFastFreshness::Unavailable
            ),
            "unlock-backed workspace sync-noop state must defer fast-freshness to read-only unlock validation"
        );
        lpm_runner::script::clear_verified_deps_marker();
        let loads_before = crate::security_approval::readonly_unlock_dir_loads();
        assert_eq!(
            verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None).unwrap(),
            VerifyDepsSyncOutcome::Continue,
        );
        let loads_after_sync = crate::security_approval::readonly_unlock_dir_loads();
        assert_eq!(
            loads_after_sync - loads_before,
            1,
            "multi-target workspace verification must load the unlock directory at most once"
        );
        assert!(is_install_fresh_read_only(
            ws_dir.path(),
            Some(&workspace),
            &validated_lockfile,
            None,
            None,
        ));
        let loads_after_readonly = crate::security_approval::readonly_unlock_dir_loads();
        assert_eq!(
            loads_after_readonly - loads_after_sync,
            1,
            "read-only workspace freshness check must load the unlock directory once across all targets"
        );

        // Revoke unlocks while keeping `.lpm/workspace-sync-noop.json` intact AND without
        // clearing the verified-deps marker (unlock-backed freshness must not emit AlreadyVerified).
        for target in [ws_dir.path(), member_dir.as_path(), lib_dir.as_path()] {
            crate::security_approval::lock_project_scopes_command(
                "trust-policy-disable",
                &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
                target,
                &[],
            )
            .unwrap();
        }
        assert!(
            sync_noop_path.is_file(),
            "revocation check must keep workspace-sync-noop.json on disk"
        );
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None,
            ),
            "revoked project unlock must report stale even when workspace-sync-noop.json is retained"
        );
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "verify_deps_sync must reject revoked project unlock without manually clearing verified marker"
        );

        // Grant short 1-second unlocks, verify once while active, then let them expire
        // without clearing the verified-deps marker or deleting workspace-sync-noop.json.
        grant_all(1);
        assert!(sync_noop_path.is_file());
        assert_eq!(
            verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None).unwrap(),
            VerifyDepsSyncOutcome::Continue,
        );
        std::thread::sleep(std::time::Duration::from_millis(1200));
        assert!(
            !is_install_fresh_read_only(
                ws_dir.path(),
                Some(&workspace),
                &validated_lockfile,
                None,
                None,
            ),
            "expired project unlock must report stale even when workspace-sync-noop.json is retained"
        );
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, ws_dir.path(), false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "verify_deps_sync must reject expired project unlock without manually clearing verified marker"
        );
    }

    #[tokio::test]
    async fn workspace_fallback_authorizes_project_unlocks_per_target_directory() {
        lpm_cli_approval::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let managed_policy_path = home.path().join("managed-policy.toml");
        std::fs::write(&managed_policy_path, "allow-file-key-storage = true\n").unwrap();

        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(managed_policy_path.as_os_str().to_os_string()),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                Some(std::ffi::OsString::from("approve")),
            ),
        ]);

        let posture = crate::security_approval::AuthorizedPosture {
            trust_policy: "no-downgrade".to_string(),
            ..Default::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();
        std::fs::write(home.path().join("config.toml"), "trust-policy = \"off\"\n").unwrap();

        let make_options = || crate::commands::install::RecursiveInstallOptions {
            json_output: true,
            emit_summary: false,
            offline: false,
            frozen_lockfile: crate::commands::install::FrozenLockfileMode::Never,
            force: false,
            allow_new: false,
            strict_integrity: false,
            no_engine_strict: true,
            strict_peer_dependencies_override: None,
            linker_override: None,
            lpm_skills_preference: crate::lpm_skills_config::LpmSkillsPreference::Config,
            no_security_summary: true,
            auto_build: false,
            script_policy_override: Some(crate::script_policy_config::ScriptPolicy::Deny),
            advisor_override: None,
            min_release_age_override: None,
            min_release_age_exclude: Vec::new(),
            resolution_mode_override: None,
            drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
            verify_policy: crate::provenance_fetch::resolve_verify_policy_no_cli(),
            omit_policy: InstallOmitPolicy::default(),
            strict_sandbox: false,
            no_sandbox: false,
            verbose: false,
            audit_after_install: false,
            timing: false,
            workspace_concurrency: None,
            firewall_bypass_report: None,
            skip_root_lifecycle: true,
            dedupe_options: None,
            before_cutoff_nanos: None,
            respect_focus: true,
            suppress_phantom_warning: false,
        };

        // Case A: root unlocked + member revoked -> workspace and member both report stale.
        let ws_a = TempDir::new().unwrap();
        let app_a = ws_a.path().join("packages/app");
        let lib_a = ws_a.path().join("packages/lib");
        std::fs::create_dir_all(&app_a).unwrap();
        std::fs::create_dir_all(&lib_a).unwrap();
        std::fs::write(
            ws_a.path().join("package.json"),
            r#"{"name":"per-target-a","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        std::fs::write(
            app_a.join("package.json"),
            r#"{"name":"@per-target-a/app","version":"1.0.0","dependencies":{"@per-target-a/lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            lib_a.join("package.json"),
            r#"{"name":"@per-target-a/lib","version":"1.0.0"}"#,
        )
        .unwrap();

        for target in [ws_a.path(), app_a.as_path(), lib_a.as_path()] {
            crate::security_approval::unlock_scopes_command(
                "trust-policy-disable",
                &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
                target,
                crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
                true,
                None,
                &[],
            )
            .unwrap();
        }

        let client = lpm_registry::RegistryClient::new().with_cache_dir(None);
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_a.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            make_options(),
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        // Revoke ONLY packages/app while keeping root and packages/lib unlocked.
        crate::security_approval::lock_project_scopes_command(
            "trust-policy-disable",
            &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
            &app_a,
            &[],
        )
        .unwrap();

        let workspace_a = lpm_workspace::discover_workspace(ws_a.path())
            .unwrap()
            .unwrap();
        let lockfile_a = lpm_lockfile::ValidatedLockfile::from_toml(
            &std::fs::read_to_string(ws_a.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap(),
        )
        .unwrap();
        assert!(
            !is_install_fresh_read_only(ws_a.path(), Some(&workspace_a), &lockfile_a, None, None,),
            "workspace fallback must report stale when a member's unlock is revoked even if root remains unlocked"
        );
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, ws_a.path(), false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "verify_deps_sync at root must report stale when a member's unlock is revoked"
        );
        lpm_runner::script::clear_verified_deps_marker();
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, &app_a, false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "verify_deps_sync inside revoked member must report stale even when root remains unlocked"
        );

        // Case B: member-only unlock + filtered install (`--filter @per-target-b/app`) without unlocking root.
        let ws_b = TempDir::new().unwrap();
        let app_b = ws_b.path().join("packages/app");
        let lib_b = ws_b.path().join("packages/lib");
        std::fs::create_dir_all(&app_b).unwrap();
        std::fs::create_dir_all(&lib_b).unwrap();
        std::fs::write(
            ws_b.path().join("package.json"),
            r#"{"name":"per-target-b","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        std::fs::write(
            app_b.join("package.json"),
            r#"{"name":"@per-target-b/app","version":"1.0.0","dependencies":{"@per-target-b/lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            lib_b.join("package.json"),
            r#"{"name":"@per-target-b/lib","version":"1.0.0"}"#,
        )
        .unwrap();

        for target in [app_b.as_path(), lib_b.as_path()] {
            crate::security_approval::unlock_scopes_command(
                "trust-policy-disable",
                &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
                target,
                crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
                true,
                None,
                &[],
            )
            .unwrap();
        }

        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_b.path(),
            &["@per-target-b/app".to_string()],
            &[],
            &[],
            &[],
            false,
            make_options(),
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        let workspace_b = lpm_workspace::discover_workspace(ws_b.path())
            .unwrap()
            .unwrap();
        let lockfile_b = lpm_lockfile::ValidatedLockfile::from_toml(
            &std::fs::read_to_string(ws_b.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap(),
        )
        .unwrap();

        lpm_runner::script::clear_verified_deps_marker();
        assert_eq!(
            verify_deps_sync(VerifyDepsCommand::Run, &app_b, false, None, None).unwrap(),
            VerifyDepsSyncOutcome::Continue,
            "member unlocked and installed via --filter must pass verify_deps_sync even when root is not unlocked"
        );
        assert!(
            is_install_fresh_read_only(
                ws_b.path(),
                Some(&workspace_b),
                &lockfile_b,
                Some(std::slice::from_ref(&app_b)),
                None,
            ),
            "scoped read-only freshness check for unlocked member must return true even when root is not unlocked"
        );
        assert!(
            !is_install_fresh_read_only(ws_b.path(), Some(&workspace_b), &lockfile_b, None, None,),
            "full workspace freshness check must still return false when root is not unlocked"
        );

        // Case C: full workspace install with root + members unlocked, then revoke ONLY root ->
        // full-workspace check reports stale while a scoped member check stays fresh.
        let ws_c = TempDir::new().unwrap();
        let app_c = ws_c.path().join("packages/app");
        let lib_c = ws_c.path().join("packages/lib");
        std::fs::create_dir_all(&app_c).unwrap();
        std::fs::create_dir_all(&lib_c).unwrap();
        std::fs::write(
            ws_c.path().join("package.json"),
            r#"{"name":"per-target-c","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        std::fs::write(
            app_c.join("package.json"),
            r#"{"name":"@per-target-c/app","version":"1.0.0","dependencies":{"@per-target-c/lib":"workspace:*"}}"#,
        )
        .unwrap();
        std::fs::write(
            lib_c.join("package.json"),
            r#"{"name":"@per-target-c/lib","version":"1.0.0"}"#,
        )
        .unwrap();

        for target in [ws_c.path(), app_c.as_path(), lib_c.as_path()] {
            crate::security_approval::unlock_scopes_command(
                "trust-policy-disable",
                &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
                target,
                crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
                true,
                None,
                &[],
            )
            .unwrap();
        }
        crate::commands::install::run_recursive_workspace_install(
            &client,
            ws_c.path(),
            &[],
            &[],
            &[],
            &[],
            false,
            make_options(),
        )
        .await
        .unwrap()
        .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)
        .unwrap();

        crate::security_approval::lock_project_scopes_command(
            "trust-policy-disable",
            &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
            ws_c.path(),
            &[],
        )
        .unwrap();

        let workspace_c = lpm_workspace::discover_workspace(ws_c.path())
            .unwrap()
            .unwrap();
        let lockfile_c = lpm_lockfile::ValidatedLockfile::from_toml(
            &std::fs::read_to_string(ws_c.path().join(lpm_lockfile::LOCKFILE_NAME)).unwrap(),
        )
        .unwrap();
        assert!(
            !is_install_fresh_read_only(ws_c.path(), Some(&workspace_c), &lockfile_c, None, None),
            "revoking root unlock must invalidate the full workspace check even when members stay unlocked"
        );
        assert!(
            matches!(
                verify_deps_sync(VerifyDepsCommand::Run, ws_c.path(), false, None, None),
                Err(LpmError::InstallPolicy(_))
            ),
            "verify_deps_sync at root must fail closed after root unlock is revoked"
        );
        assert!(
            is_install_fresh_read_only(
                ws_c.path(),
                Some(&workspace_c),
                &lockfile_c,
                Some(std::slice::from_ref(&app_c)),
                None,
            ),
            "scoped member freshness check must stay fresh when only root's unlock is revoked"
        );
        assert_eq!(
            verify_deps_sync(VerifyDepsCommand::Run, &app_c, false, None, None).unwrap(),
            VerifyDepsSyncOutcome::Continue,
            "verify_deps_sync inside an unlocked member must remain Continue when only root's unlock is revoked"
        );
    }

    #[test]
    fn record_fresh_scope_for_project_respects_allows_verified_marker_policy() {
        lpm_cli_approval::enable_test_overrides_for_cli_tests();
        let home = TempDir::new().unwrap();
        let managed_policy_path = home.path().join("managed-policy.toml");
        std::fs::write(&managed_policy_path, "allow-file-key-storage = true\n").unwrap();

        let project = TempDir::new().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"marker-gate-app","version":"1.0.0"}"#,
        )
        .unwrap();

        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_VERIFY_REGISTRY_SIGNATURES", None),
            ("LPM_PROVENANCE_ENFORCE", None),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(managed_policy_path.as_os_str().to_os_string()),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                Some(std::ffi::OsString::from("approve")),
            ),
        ]);

        // Normal default posture allows recording a Fresh verified marker.
        lpm_runner::script::clear_verified_deps_marker();
        record_fresh_scope_for_project(project.path());
        assert_eq!(
            recorded_outcome_for_project(project.path(), None, false),
            Some(VerifiedOutcome::Fresh),
            "normal project must record Fresh verified marker"
        );

        // Unlock-backed posture must NOT record a Fresh verified marker.
        let posture = crate::security_approval::AuthorizedPosture {
            trust_policy: "no-downgrade".to_string(),
            ..Default::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();
        std::fs::write(home.path().join("config.toml"), "trust-policy = \"off\"\n").unwrap();
        crate::security_approval::unlock_scopes_command(
            "trust-policy-disable",
            &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
            project.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            true,
            None,
            &[],
        )
        .unwrap();
        lpm_runner::script::clear_verified_deps_marker();
        record_fresh_scope_for_project(project.path());
        assert_eq!(
            recorded_outcome_for_project(project.path(), None, false),
            None,
            "unlock-backed project must not record a Fresh verified marker"
        );

        // Invalid security state (e.g., unlock revoked/expired before recording) must NOT record a Fresh marker.
        crate::security_approval::lock_project_scopes_command(
            "trust-policy-disable",
            &[crate::security_approval::ApprovalScope::TrustPolicyDisable],
            project.path(),
            &[],
        )
        .unwrap();
        assert!(
            !crate::install_state::ReadonlySecurityVerificationState::Invalid
                .allows_verified_marker(),
            "Invalid state must never allow verified marker"
        );
        lpm_runner::script::clear_verified_deps_marker();
        record_fresh_scope_for_project(project.path());
        assert_eq!(
            recorded_outcome_for_project(project.path(), None, false),
            None,
            "revoked/invalid security state must not record a Fresh verified marker"
        );
    }

    #[test]
    fn subdir_invocation_with_preloaded_workspace_still_resolves_project_root_and_enforces_verify_deps()
     {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("LPM_VERIFY_DEPS_BEFORE_RUN", std::ffi::OsString::new()),
            ("LPM_DEPS_VERIFIED", std::ffi::OsString::new()),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        // 1. Standalone project invoked from `src/` with `preloaded = None` and
        //    `preloaded_workspace = Some(None)` (exact shape of `lpm exec` / `lpm <file>` / `lpm <bin>`).
        let standalone = tempfile::tempdir().unwrap();
        std::fs::write(
            standalone.path().join("package.json"),
            r#"{"name":"subdir-standalone","version":"1.0.0","dependencies":{"alpha":"^1.0.0"},"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        let subdir = standalone.path().join("src");
        std::fs::create_dir_all(&subdir).unwrap();

        let err = verify_deps_sync_with_workspace(
            VerifyDepsCommand::Exec,
            &subdir,
            false,
            None,
            Some(None),
            None,
        )
        .expect_err("stale standalone project invoked from subdir must fail under error mode");
        assert!(
            err.to_string().contains("dependencies are out of date"),
            "unexpected error: {err}"
        );

        // 2. Workspace member invoked from `packages/app/src/` with `preloaded = None`
        //    and `preloaded_workspace = Some(Some(ws_info))`.
        let ws = tempfile::tempdir().unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        let member = ws.path().join("packages").join("app");
        let member_src = member.join("src");
        std::fs::create_dir_all(&member_src).unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"@ws/app","version":"1.0.0","dependencies":{"alpha":"^1.0.0"}}"#,
        )
        .unwrap();
        let root_pkg = lpm_workspace::read_package_json(&ws.path().join("package.json")).unwrap();
        let ws_info = PreloadedWorkspaceInfo {
            root: ws.path(),
            root_package: &root_pkg,
            is_undeclared: false,
        };

        let ws_err = verify_deps_sync_with_workspace(
            VerifyDepsCommand::Run,
            &member_src,
            false,
            None,
            Some(Some(ws_info)),
            None,
        )
        .expect_err("stale workspace member invoked from subdir must fail under error mode");
        assert!(
            ws_err.to_string().contains("dependencies are out of date"),
            "unexpected error: {ws_err}"
        );
    }

    #[test]
    fn unavailable_workspace_member_checks_upstream_member_freshness_without_checking_unrelated_sibling()
     {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("LPM_VERIFY_DEPS_BEFORE_RUN", std::ffi::OsString::new()),
            ("LPM_DEPS_VERIFIED", std::ffi::OsString::new()),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        let ws = tempfile::tempdir().unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"],"lpm":{"verifyDepsBeforeRun":"error"}}"#,
        )
        .unwrap();
        let core_dir = ws.path().join("packages/core");
        let web_dir = ws.path().join("packages/web");
        let other_dir = ws.path().join("packages/other");
        for dir in [&core_dir, &web_dir, &other_dir] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let core_pkg = r#"{"name":"@ws/core","version":"1.0.0","dependencies":{"alpha":"^1.0.0"}}"#;
        let web_pkg =
            r#"{"name":"@ws/web","version":"1.0.0","dependencies":{"@ws/core":"workspace:*"}}"#;
        let other_pkg =
            r#"{"name":"@ws/other","version":"1.0.0","dependencies":{"beta":"^1.0.0"}}"#;
        std::fs::write(core_dir.join("package.json"), core_pkg).unwrap();
        std::fs::write(web_dir.join("package.json"), web_pkg).unwrap();
        std::fs::write(other_dir.join("package.json"), other_pkg).unwrap();

        // Build a minimal valid workspace lockfile containing all three importers.
        let mut lf = lpm_lockfile::Lockfile::default();
        lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        for (importer, deps) in [
            ("packages/core", vec![("alpha", "1.0.0")]),
            ("packages/web", vec![]),
            ("packages/other", vec![("beta", "1.0.0")]),
        ] {
            let mut imp_lf = lpm_lockfile::Lockfile::default();
            imp_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
            let mut imp = lpm_lockfile::ImporterSnapshot::default();
            for (name, ver) in deps {
                let id = lpm_common::PackageInstanceId::derive(name, ver, "", name);
                imp_lf.packages.push(lpm_lockfile::LockedPackage {
                    name: name.into(),
                    version: ver.into(),
                    instance_id: Some(id),
                    ..Default::default()
                });
                imp_lf.root_resolutions.insert(
                    name.into(),
                    lpm_lockfile::LockedRootResolution {
                        package: name.into(),
                        version: ver.into(),
                        instance_id: Some(id),
                        source: None,
                    },
                );
                imp.dependencies.insert(name.into(), format!("^{ver}"));
            }
            imp_lf.importers.insert(".".into(), imp);
            lf.absorb_importer(importer, imp_lf).unwrap();
        }
        let lock_path = ws.path().join(lpm_lockfile::LOCKFILE_NAME);
        lf.write_all(&lock_path).unwrap();

        // Stamp a fresh install-hash for `web` AND `core`, leaving `other` completely
        // un-installed and `workspace-sync-noop.json` absent (`Unavailable` fast path).
        let cfg = GlobalConfig::empty();
        let platform = lpm_store::v2::PlatformTuple::current();
        for (dir, pkg_str) in [(&web_dir, web_pkg), (&core_dir, core_pkg)] {
            std::fs::create_dir_all(dir.join("node_modules")).unwrap();
            let initial = crate::install_state::check_install_state_with_content_and_config(
                dir, pkg_str, &cfg,
            );
            let hash = initial.hash.expect("computed install hash");
            crate::install_state::write_install_hash_with_known_runtime_state_and_mtime_policy(
                dir,
                &hash,
                lpm_linker::LinkerMode::default(),
                lpm_store::v2::ObjectIntegrityPolicy::Source,
                &platform,
                "none",
                crate::install_state::KnownInstallHashRuntimeState {
                    lockfile_path: &lock_path,
                    node_runtime_fingerprint: None,
                    security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                    sync_noop_proof: None,
                    release_age_policy_key: None,
                    security_verification_key: None,
                    libc_answers_key: None,
                },
                crate::install_state::InstallHashMtimePolicy::StatFromDisk,
            )
            .unwrap();
        }

        // With `other` stale/uninstalled, `web` and its upstream `core` are fresh.
        let fresh = evaluate_freshness(
            VerifyDepsCommand::Run,
            &web_dir,
            false,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(
            matches!(fresh, FreshnessDecision::Fresh { .. }),
            "unrelated stale sibling `other` must not invalidate `web`"
        );

        // Now remove `core`'s install-hash (simulating an un-installed/stale upstream member
        // whose package.json was already in the lockfile). `web` MUST report Stale.
        std::fs::remove_file(core_dir.join(".lpm/install-hash")).unwrap();
        lpm_runner::script::clear_verified_deps_marker();
        let stale = evaluate_freshness(
            VerifyDepsCommand::Run,
            &web_dir,
            false,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(
            matches!(stale, FreshnessDecision::Stale { .. }),
            "stale upstream member `core` must invalidate `web` even when workspace-sync-noop.json is absent"
        );
    }

    #[test]
    fn scoped_verify_freshness_detects_root_override_edit_without_relying_on_mtime_fast_path() {
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
        ]);
        lpm_runner::script::clear_verified_deps_marker();
        let ws = tempfile::tempdir().unwrap();
        let root_pkg_initial = r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#;
        std::fs::write(ws.path().join("package.json"), root_pkg_initial).unwrap();
        let other_dir = ws.path().join("packages/other");
        std::fs::create_dir_all(&other_dir).unwrap();
        let other_pkg =
            r#"{"name":"@ws/other","version":"1.0.0","dependencies":{"beta":"^1.0.0"}}"#;
        std::fs::write(other_dir.join("package.json"), other_pkg).unwrap();

        let mut lf = lpm_lockfile::Lockfile::default();
        lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        let mut imp_lf = lpm_lockfile::Lockfile::default();
        imp_lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        let id = lpm_common::PackageInstanceId::derive("beta", "1.0.0", "", "beta");
        imp_lf.packages.push(lpm_lockfile::LockedPackage {
            name: "beta".into(),
            version: "1.0.0".into(),
            instance_id: Some(id),
            ..Default::default()
        });
        imp_lf.root_resolutions.insert(
            "beta".into(),
            lpm_lockfile::LockedRootResolution {
                package: "beta".into(),
                version: "1.0.0".into(),
                instance_id: Some(id),
                source: None,
            },
        );
        let mut imp = lpm_lockfile::ImporterSnapshot::default();
        imp.dependencies.insert("beta".into(), "^1.0.0".into());
        imp_lf.importers.insert(".".into(), imp);
        lf.absorb_importer("packages/other", imp_lf).unwrap();
        let lock_path = ws.path().join(lpm_lockfile::LOCKFILE_NAME);
        lf.write_all(&lock_path).unwrap();

        let cfg = GlobalConfig::empty();
        let platform = lpm_store::v2::PlatformTuple::current();
        std::fs::create_dir_all(other_dir.join("node_modules")).unwrap();
        let initial = crate::install_state::check_install_state_with_content_and_config(
            &other_dir, other_pkg, &cfg,
        );
        let hash = initial.hash.expect("computed install hash");
        crate::install_state::write_install_hash_with_known_runtime_state_and_mtime_policy(
            &other_dir,
            &hash,
            lpm_linker::LinkerMode::default(),
            lpm_store::v2::ObjectIntegrityPolicy::Source,
            &platform,
            "none",
            crate::install_state::KnownInstallHashRuntimeState {
                lockfile_path: &lock_path,
                node_runtime_fingerprint: None,
                security_analysis_policy: lpm_store::SecurityAnalysisPolicy::Disabled,
                sync_noop_proof: None,
                release_age_policy_key: None,
                security_verification_key: None,
                libc_answers_key: None,
            },
            crate::install_state::InstallHashMtimePolicy::StatFromDisk,
        )
        .unwrap();

        let workspace = lpm_workspace::discover_workspace(&other_dir)
            .unwrap()
            .unwrap();
        let validated = lpm_lockfile::ValidatedLockfile::read_fast(&lock_path).unwrap();
        let scoped = [other_dir.clone()];

        assert!(
            is_install_fresh_read_only(
                &other_dir,
                Some(&workspace),
                &validated,
                Some(&scoped),
                None,
            ),
            "scoped member should initially be fresh"
        );

        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"],"overrides":{"beta":"2.0.0"}}"#,
        )
        .unwrap();
        let updated_workspace = lpm_workspace::discover_workspace(&other_dir)
            .unwrap()
            .unwrap();
        assert!(
            !is_install_fresh_read_only(
                &other_dir,
                Some(&updated_workspace),
                &validated,
                Some(&scoped),
                None,
            ),
            "editing root overrides must invalidate scoped member freshness even when member and lockfile mtimes are unchanged"
        );
    }

    #[test]
    fn format_auto_install_failure_passes_interrupted_error_through() {
        let interrupted = format_auto_install_failure(
            LpmError::Interrupted {
                message: "Install interrupted".to_string(),
                exit_code: 143,
            },
            false,
        );
        assert!(
            matches!(
                interrupted,
                LpmError::Interrupted {
                    ref message,
                    exit_code: 143
                } if message == "Install interrupted"
            ),
            "{interrupted:?}"
        );
    }
}
