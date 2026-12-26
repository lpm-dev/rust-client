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
    default_verify_deps_mode, load_global_config_lenient, parse_verify_deps_json_value,
    read_verify_deps_env, read_verify_deps_from_global_lenient,
};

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

pub(crate) fn record_fresh_scope_for_project(project_dir: &Path) {
    let effective_dir = find_bounded_project_root(project_dir);
    record_verified_scope_with_outcome(&effective_dir, VerifiedOutcome::Fresh, false);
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
    if state.install_hash.is_empty() {
        return Some((false, omit_policy));
    }
    let Some(pkg) = package else {
        return Some((false, omit_policy));
    };
    let Ok((linker_mode, _)) = (if workspace_detected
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
    let store_version = lpm_store::StoreVersion::from_env();
    let target =
        lpm_runtime::effective_runtime::detect_effective_runtime_for_project(project_dir).target;
    lpm_common::platform::with_sync_target_platform(target, || {
        let env_ok = resolution_mode_ok
            && (state.linker.is_empty() || state.linker == linker_mode.as_str())
            && (state.store_version.is_empty() || state.store_version == store_version.to_string())
            && (state.platform.is_empty() || state.platform == current_platform_key());
        if !env_ok
            || (state.has_node_modules && !project_dir.join("node_modules").is_dir())
            || crate::install_recovery::pending(project_dir)
        {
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
    let global = load_global_config_lenient();
    check_omit_install_state(
        project_dir,
        &content,
        pkg.as_ref(),
        &global,
        ws_root.is_some(),
        None,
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
        ) {
            return (fresh, omit_policy);
        }
    }

    let target =
        lpm_runtime::effective_runtime::detect_effective_runtime_for_project(target_dir).target;
    let mut lazy_provider = || project_importer_toml();
    let state = lpm_common::platform::with_sync_target_platform(target, || {
        crate::install_state::check_install_state_with_parsed_manifest_and_lazy_lockfile(
            target_dir,
            &content,
            &pkg,
            global,
            workspace_detected,
            ws_lock_path.as_deref(),
            workspace_detected.then_some(&mut lazy_provider as &mut dyn FnMut() -> Option<String>),
            allow_mtime_fast_path,
        )
    });
    (state.up_to_date, InstallOmitPolicy::default())
}

fn check_workspace_targets_fresh(
    ws_root: &Path,
    targets: &[PathBuf],
    discovered_workspace: Option<Arc<lpm_workspace::Workspace>>,
    global: &GlobalConfig,
    allow_mtime_fast_path: bool,
) -> (bool, InstallOmitPolicy) {
    check_workspace_targets_fresh_with_lockfile(
        ws_root,
        targets,
        discovered_workspace,
        None,
        global,
        allow_mtime_fast_path,
    )
}

fn check_workspace_targets_fresh_with_lockfile(
    ws_root: &Path,
    targets: &[PathBuf],
    discovered_workspace: Option<Arc<lpm_workspace::Workspace>>,
    preloaded_lockfile: Option<&lpm_lockfile::ValidatedLockfile>,
    global: &GlobalConfig,
    allow_mtime_fast_path: bool,
) -> (bool, InstallOmitPolicy) {
    let workspace = discovered_workspace.or_else(|| {
        lpm_workspace::discover_workspace(ws_root)
            .ok()
            .flatten()
            .map(Arc::new)
    });
    let run_checks = || {
        let lockfile_cell = OnceCell::new();
        for dir in targets {
            let (target_fresh, target_omit) = check_target_content_fresh_with_lockfile(
                dir,
                Some(ws_root),
                &lockfile_cell,
                preloaded_lockfile,
                global,
                allow_mtime_fast_path,
            );
            if !target_fresh {
                return (false, target_omit);
            }
        }
        (true, InstallOmitPolicy::default())
    };
    if let Some(ws) = workspace {
        crate::workspace_discovery_cache::with_discovery(
            ws,
            Arc::new(crate::workspace_discovery_cache::WorkspaceFreshnessCache::default()),
            run_checks,
        )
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
    let global = load_global_config_lenient();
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
                true,
            )
            .0;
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
                    false,
                )
                .0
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
                    true,
                )
                .0
            }
        }
    } else {
        if crate::install_recovery::pending(root_dir) {
            return false;
        }
        let lockfile_cell = OnceCell::new();
        check_target_content_fresh_with_lockfile(
            root_dir,
            None,
            &lockfile_cell,
            Some(validated_lockfile),
            &global,
            true,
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

fn evaluate_freshness(
    command: VerifyDepsCommand,
    project_dir: &Path,
    workspace_wide: bool,
    no_verify_deps: bool,
    preloaded: Option<(&str, &PackageJson)>,
    lpm_registry_url: Option<&str>,
) -> Result<FreshnessDecision, LpmError> {
    if running_inside_install_lifecycle() {
        return Ok(FreshnessDecision::AlreadyVerified);
    }

    if no_verify_deps {
        let effective_dir = find_bounded_project_root(project_dir);
        let (ws_root, _) = resolve_workspace_ownership(&effective_dir, workspace_wide);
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

    let (workspace_root, workspace_root_pkg) =
        resolve_workspace_ownership(&effective_project_dir, workspace_wide);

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
    let mut cached_global: Option<GlobalConfig> = None;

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
        let (configured, global) = read_verify_deps_from_global_lenient()?;
        cached_global = Some(global);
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

    let global = match cached_global.as_ref() {
        Some(cfg) => cfg,
        None => {
            cached_global = Some(load_global_config_lenient());
            cached_global.as_ref().expect("just populated")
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
            let (all_fresh, omit_policy) = check_workspace_targets_fresh(
                ws_root,
                &target_dirs,
                Some(Arc::new(ws)),
                global,
                false,
            );
            if !all_fresh {
                return Ok(FreshnessDecision::Stale {
                    mode,
                    scope_root: ws_root.to_path_buf(),
                    scope_workspace_wide: false,
                    workspace_root,
                    project_dir: effective_project_dir,
                    omit_policy,
                });
            }
            return Ok(FreshnessDecision::Fresh {
                scope_root: ws_root.to_path_buf(),
                scope_workspace_wide: false,
            });
        }

        let target =
            lpm_runtime::effective_runtime::detect_effective_runtime_for_project(ws_root).target;
        match lpm_common::platform::with_sync_target_platform(target, || {
            crate::commands::install::sync_noop::check_workspace_fresh_fast_with_lpm_registry(
                ws_root,
                ws_pkg,
                global,
                lpm_registry_url,
            )
        }) {
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Fresh => {
                return Ok(FreshnessDecision::Fresh {
                    scope_root: ws_root.to_path_buf(),
                    scope_workspace_wide: true,
                });
            }
            crate::commands::install::sync_noop::WorkspaceFastFreshness::NeedsContentCheck {
                targets,
                verified_stamps,
                workspace,
            } => {
                let (all_fresh, omit_policy) =
                    check_workspace_targets_fresh(ws_root, &targets, workspace, global, false);
                if all_fresh {
                    lpm_common::platform::with_sync_target_platform(target, || {
                        crate::commands::install::sync_noop::restamp_workspace_sync_noop(
                            ws_root,
                            &verified_stamps,
                        );
                    });
                    return Ok(FreshnessDecision::Fresh {
                        scope_root: ws_root.to_path_buf(),
                        scope_workspace_wide: true,
                    });
                }
                return Ok(FreshnessDecision::Stale {
                    mode,
                    scope_root: ws_root.to_path_buf(),
                    scope_workspace_wide: true,
                    workspace_root,
                    project_dir: effective_project_dir,
                    omit_policy,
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
                    let discovered = lpm_workspace::discover_workspace(ws_root).ok().flatten();
                    let (target_dirs, effective_workspace_wide): (Vec<PathBuf>, bool) =
                        match discovered.as_ref() {
                            Some(ws) => {
                                let mut dirs = Vec::with_capacity(ws.members.len() + 1);
                                dirs.push(ws_root.to_path_buf());
                                dirs.extend(ws.members.iter().map(|m| m.path.clone()));
                                (dirs, true)
                            }
                            None => (vec![ws_root.to_path_buf()], true),
                        };
                    let (all_fresh, omit_policy) = check_workspace_targets_fresh(
                        ws_root,
                        &target_dirs,
                        discovered.map(Arc::new),
                        global,
                        effective_workspace_wide,
                    );
                    if !all_fresh {
                        return Ok(FreshnessDecision::Stale {
                            mode,
                            scope_root: ws_root.to_path_buf(),
                            scope_workspace_wide: effective_workspace_wide,
                            workspace_root,
                            project_dir: effective_project_dir,
                            omit_policy,
                        });
                    }
                    return Ok(FreshnessDecision::Fresh {
                        scope_root: ws_root.to_path_buf(),
                        scope_workspace_wide: effective_workspace_wide,
                    });
                }

                let check_dir = effective_project_dir.as_path();
                let target_scope = check_dir.to_path_buf();
                if crate::install_recovery::pending(check_dir) {
                    return Ok(FreshnessDecision::Stale {
                        mode,
                        scope_root: target_scope,
                        scope_workspace_wide: false,
                        workspace_root,
                        project_dir: effective_project_dir,
                        omit_policy: InstallOmitPolicy::default(),
                    });
                }
                let (Some(check_content), Some(check_pkg)) = (pkg_content, project_package) else {
                    return Ok(FreshnessDecision::Stale {
                        mode,
                        scope_root: target_scope,
                        scope_workspace_wide: false,
                        workspace_root,
                        project_dir: effective_project_dir,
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
                    )
                {
                    return if fresh {
                        Ok(FreshnessDecision::Fresh {
                            scope_root: target_scope,
                            scope_workspace_wide: false,
                        })
                    } else {
                        Ok(FreshnessDecision::Stale {
                            mode,
                            scope_root: target_scope,
                            scope_workspace_wide: false,
                            workspace_root,
                            project_dir: effective_project_dir,
                            omit_policy,
                        })
                    };
                }
                let target =
                    lpm_runtime::effective_runtime::detect_effective_runtime_for_project(check_dir)
                        .target;
                let state = lpm_common::platform::with_sync_target_platform(target, || {
                    crate::install_state::check_install_state_with_parsed_manifest(
                        check_dir,
                        check_content,
                        check_pkg,
                        global,
                        true,
                    )
                });
                return if state.up_to_date {
                    Ok(FreshnessDecision::Fresh {
                        scope_root: target_scope,
                        scope_workspace_wide: false,
                    })
                } else {
                    Ok(FreshnessDecision::Stale {
                        mode,
                        scope_root: target_scope,
                        scope_workspace_wide: false,
                        workspace_root,
                        project_dir: effective_project_dir,
                        omit_policy: InstallOmitPolicy::default(),
                    })
                };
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
        });
    }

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
        )
    {
        return if fresh {
            Ok(FreshnessDecision::Fresh {
                scope_root: effective_project_dir,
                scope_workspace_wide: false,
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
        crate::install_state::check_install_state_with_parsed_manifest(
            &effective_project_dir,
            content,
            pkg,
            global,
            false,
        )
    });
    if state.up_to_date {
        Ok(FreshnessDecision::Fresh {
            scope_root: effective_project_dir,
            scope_workspace_wide: false,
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
    match evaluate_freshness(
        command,
        project_dir,
        false,
        no_verify_deps,
        preloaded,
        lpm_registry_url,
    )? {
        FreshnessDecision::Skip | FreshnessDecision::AlreadyVerified => {
            Ok(VerifyDepsSyncOutcome::Continue)
        }
        FreshnessDecision::Fresh {
            scope_root,
            scope_workspace_wide,
        } => {
            record_verified_scope_with_outcome(
                &scope_root,
                VerifiedOutcome::Fresh,
                scope_workspace_wide,
            );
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
pub(crate) fn shortcut_missing_bin_needs_install(
    project_dir: &Path,
    preloaded: Option<(&str, &PackageJson)>,
    lpm_registry_url: Option<&str>,
) -> Result<bool, LpmError> {
    Ok(matches!(
        evaluate_freshness(
            VerifyDepsCommand::Exec,
            project_dir,
            false,
            false,
            preloaded,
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
    crate::commands::env::links::ensure_folder_linked(project_dir, json_output)?;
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
        record_verified_scope_with_outcome(
            workspace_root.as_deref().unwrap_or(&effective_project_dir),
            VerifiedOutcome::Fresh,
            workspace_root.is_some(),
        );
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
        Some(client.base_url()),
    )? {
        FreshnessDecision::Skip | FreshnessDecision::AlreadyVerified => Ok(()),
        FreshnessDecision::Fresh {
            scope_root,
            scope_workspace_wide,
        } => {
            record_verified_scope_with_outcome(
                &scope_root,
                VerifiedOutcome::Fresh,
                scope_workspace_wide,
            );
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
                    record_verified_scope_with_outcome(
                        workspace_root.as_deref().unwrap_or(&effective_project_dir),
                        VerifiedOutcome::Fresh,
                        workspace_root.is_some(),
                    );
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
                    record_verified_scope_with_outcome(
                        workspace_root.as_deref().unwrap_or(&effective_project_dir),
                        VerifiedOutcome::Fresh,
                        workspace_root.is_some(),
                    );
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
        cancelled @ LpmError::ExitCode(_) => cancelled,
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
}
