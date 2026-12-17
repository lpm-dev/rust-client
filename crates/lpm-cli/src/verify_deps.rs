use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use lpm_common::LpmError;
use lpm_workspace::PackageJson;
use sha2::{Digest, Sha256};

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

const OMIT_INSTALL_STATE_FILENAME: &str = "install-omit-state.json";
pub(crate) const INSTALL_LIFECYCLE_ACTIVE_ENV: &str = "LPM_INTERNAL_INSTALL_LIFECYCLE";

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
    verified_at_unix_secs: u64,
}

fn default_verified_outcome() -> VerifiedOutcome {
    VerifiedOutcome::Fresh
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OmitInstallState {
    deps_hash: String,
    lock_hash: String,
    omit_dev: bool,
    omit_optional: bool,
    has_node_modules: bool,
    #[serde(default)]
    linker: String,
    #[serde(default)]
    store_version: String,
    #[serde(default)]
    platform: String,
}

enum FreshnessDecision {
    Skip,
    AlreadyVerified,
    Fresh {
        scope_root: PathBuf,
    },
    Stale {
        mode: VerifyDepsMode,
        scope_root: PathBuf,
        workspace_root: Option<PathBuf>,
        project_dir: PathBuf,
        omit_policy: InstallOmitPolicy,
    },
}

fn running_inside_install_lifecycle() -> bool {
    lpm_common::runs_inside_an_install()
        || std::env::var_os(INSTALL_LIFECYCLE_ACTIVE_ENV).is_some_and(|v| !v.is_empty())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn file_mtime_unix_secs(path: &Path) -> Option<u64> {
    std::fs::symlink_metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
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
    format!(
        "{}|{}|{}|{}",
        file_mtime_size_tag(&canonical_root.join("package.json")),
        file_mtime_size_tag(&canonical_root.join(lpm_lockfile::LOCKFILE_NAME)),
        file_mtime_size_tag(&canonical_root.join("pnpm-workspace.yaml")),
        nm_exists,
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

fn verified_entry_for_scope(
    scope_root: &Path,
    member_dir: Option<&Path>,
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
    let canonical = canonical_scope_root(scope_root);
    let canonical_str = canonical.to_string_lossy();
    let entry = entries.iter().find(|e| e.root == canonical_str)?;
    if entry.outcome == VerifiedOutcome::Skipped {
        return Some(VerifiedOutcome::Skipped);
    }
    let current_stamp = scope_freshness_stamp(&canonical);
    if entry.stamp != current_stamp {
        return None;
    }
    if let Some(member) = member_dir {
        let member_pkg = member.join("package.json");
        if let Some(member_mtime) = file_mtime_unix_secs(&member_pkg)
            && entry.verified_at_unix_secs > 0
            && member_mtime > entry.verified_at_unix_secs
        {
            return None;
        }
    }
    Some(entry.outcome)
}

fn recorded_outcome_for_project(
    effective_project_dir: &Path,
    workspace_root: Option<&Path>,
    workspace_wide: bool,
) -> Option<VerifiedOutcome> {
    if workspace_wide {
        let ws_scope = workspace_root.unwrap_or(effective_project_dir);
        return verified_entry_for_scope(ws_scope, None);
    }
    if let Some(outcome) = verified_entry_for_scope(effective_project_dir, None) {
        return Some(outcome);
    }
    if let Some(ws_root) = workspace_root {
        let member_check = if lpm_workspace::is_same_directory(effective_project_dir, ws_root) {
            None
        } else {
            Some(effective_project_dir)
        };
        return verified_entry_for_scope(ws_root, member_check);
    }
    None
}

fn outcome_satisfies_mode(outcome: VerifiedOutcome, mode: VerifyDepsMode) -> bool {
    match outcome {
        VerifiedOutcome::Fresh | VerifiedOutcome::Skipped => true,
        VerifiedOutcome::Warned => mode == VerifyDepsMode::Warn,
    }
}

pub(crate) fn is_already_verified_for_dev(project_dir: &Path) -> bool {
    if running_inside_install_lifecycle() {
        return true;
    }
    let effective_dir = find_bounded_project_root(project_dir);
    let (workspace_root, _) = resolve_workspace_ownership(&effective_dir, false);
    matches!(
        recorded_outcome_for_project(&effective_dir, workspace_root.as_deref(), false),
        Some(VerifiedOutcome::Fresh | VerifiedOutcome::Skipped)
    )
}

pub(crate) fn record_verified_scope_with_outcome(scope_root: &Path, outcome: VerifiedOutcome) {
    let canonical = canonical_scope_root(scope_root);
    let root_str = canonical.to_string_lossy().into_owned();
    let stamp = if outcome == VerifiedOutcome::Skipped {
        String::new()
    } else {
        scope_freshness_stamp(&canonical)
    };
    let verified_at_unix_secs = now_unix_secs();
    let mut entries = current_verified_entries();
    let updated = VerifiedScopeEntry {
        root: root_str.clone(),
        stamp,
        outcome,
        verified_at_unix_secs,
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
    record_verified_scope_with_outcome(&effective_dir, VerifiedOutcome::Fresh);
}

pub(crate) fn record_warned_scope_for_project(project_dir: &Path) {
    let effective_dir = find_bounded_project_root(project_dir);
    record_verified_scope_with_outcome(&effective_dir, VerifiedOutcome::Warned);
}

pub(crate) fn record_skipped_scope_for_project(project_dir: &Path) {
    let effective_dir = find_bounded_project_root(project_dir);
    record_verified_scope_with_outcome(&effective_dir, VerifiedOutcome::Skipped);
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn current_platform_key() -> String {
    let p = lpm_store::v2::PlatformTuple::current();
    format!("{}/{}/{}", p.os, p.cpu, p.libc.as_deref().unwrap_or("none"))
}

fn omit_install_state_path(project_dir: &Path) -> PathBuf {
    project_dir.join(".lpm").join(OMIT_INSTALL_STATE_FILENAME)
}

pub(crate) fn record_omit_install_state(
    project_dir: &Path,
    omit_policy: InstallOmitPolicy,
    linker_mode: lpm_linker::LinkerMode,
) {
    let Ok(pkg_content) = lpm_common::read_text_file_capped(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return;
    };
    let deps_bytes = crate::install_state::manifest_for_install_hash(pkg_content.as_bytes());
    let lock_bytes =
        crate::commands::install::workspace_lockfile::active_lockfile_content(project_dir);
    let state = OmitInstallState {
        deps_hash: sha256_hex(deps_bytes.as_ref()),
        lock_hash: sha256_hex(lock_bytes.as_bytes()),
        omit_dev: omit_policy.dev,
        omit_optional: omit_policy.optional,
        has_node_modules: project_dir.join("node_modules").is_dir(),
        linker: linker_mode.as_str().to_string(),
        store_version: lpm_store::StoreVersion::from_env().to_string(),
        platform: current_platform_key(),
    };
    if let Ok(bytes) = serde_json::to_vec(&state) {
        let path = omit_install_state_path(project_dir);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = lpm_common::write_file_atomic_with_options(
            &path,
            &bytes,
            lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
        );
    }
}

pub(crate) fn remove_omit_install_state(project_dir: &Path) {
    let path = omit_install_state_path(project_dir);
    let _ = std::fs::remove_file(path);
}

fn check_omit_install_state(
    project_dir: &Path,
    pkg_content: &str,
    package: Option<&PackageJson>,
    global: &GlobalConfig,
    workspace_detected: bool,
    projected_lockfile: Option<&lpm_lockfile::ProjectLockfile>,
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
    let deps_bytes = crate::install_state::manifest_for_install_hash(pkg_content.as_bytes());
    let lock_text_owned;
    let lock_bytes: &[u8] = match projected_lockfile {
        Some(project_lock) => {
            lock_text_owned = project_lock.lockfile.to_toml().unwrap_or_default();
            lock_text_owned.as_bytes()
        }
        None => {
            lock_text_owned =
                (*crate::commands::install::workspace_lockfile::active_lockfile_content(
                    project_dir,
                ))
                .clone();
            lock_text_owned.as_bytes()
        }
    };
    let linker_ok = if state.linker.is_empty() {
        true
    } else if let Some(pkg) = package {
        crate::linker_config::resolve_effective_linker_with_source_and_workspace(
            None,
            pkg,
            global,
            workspace_detected,
        )
        .is_ok_and(|(mode, _)| mode.as_str() == state.linker)
    } else {
        true
    };
    let env_ok = (state.store_version.is_empty()
        || state.store_version == lpm_store::StoreVersion::from_env().to_string())
        && (state.platform.is_empty() || state.platform == current_platform_key());
    let fresh = linker_ok
        && env_ok
        && state.deps_hash == sha256_hex(deps_bytes.as_ref())
        && state.lock_hash == sha256_hex(lock_bytes)
        && (!state.has_node_modules || project_dir.join("node_modules").is_dir())
        && !crate::install_recovery::pending(project_dir);
    Some((fresh, omit_policy))
}

/// Evaluate omit-state freshness for `lpm dev` when `.lpm/install-hash` is
/// absent because the project was installed with `--prod` / `--omit`.
pub(crate) fn check_project_omit_state(project_dir: &Path) -> Option<(bool, InstallOmitPolicy)> {
    if project_dir.join(".lpm").join("install-hash").is_file() {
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

fn check_target_content_fresh(
    target_dir: &Path,
    workspace_root: Option<&Path>,
    shared_workspace_lockfile: Option<&lpm_lockfile::Lockfile>,
    global: &GlobalConfig,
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
    if package_has_no_dependencies(&pkg)
        && !target_dir.join(".lpm").join("install-hash").exists()
        && !omit_install_state_path(target_dir).exists()
        && !target_dir.join("node_modules").exists()
    {
        if let Some(ws_root) = workspace_root {
            let Some(ws_lock) = shared_workspace_lockfile else {
                return (false, InstallOmitPolicy::default());
            };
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
    let projected = workspace_root
        .zip(shared_workspace_lockfile)
        .and_then(|(ws_root, ws_lock)| {
            let importer = importer_key_for_target(ws_root, target_dir);
            let projected_lock = ws_lock.project_importer(&importer).ok()?;
            Some(lpm_lockfile::ProjectLockfile {
                path: ws_root.join(lpm_lockfile::LOCKFILE_NAME),
                importer,
                lockfile: projected_lock,
                workspace_root: None,
                content: String::new(),
            })
        });
    if !target_dir.join(".lpm").join("install-hash").is_file()
        && let Some((fresh, omit_policy)) = check_omit_install_state(
            target_dir,
            &content,
            Some(&pkg),
            global,
            workspace_detected,
            projected.as_ref(),
        )
    {
        return (fresh, omit_policy);
    }
    let state = crate::install_state::check_install_state_with_parsed_manifest_and_lockfile(
        target_dir,
        &content,
        &pkg,
        global,
        workspace_detected,
        projected.as_ref(),
    );
    (state.up_to_date, InstallOmitPolicy::default())
}

pub(crate) fn resolve_workspace_ownership(
    effective_project_dir: &Path,
    workspace_wide: bool,
) -> (Option<PathBuf>, Option<PackageJson>) {
    match lpm_workspace::find_workspace_location_with_package(effective_project_dir) {
        Ok(Some((location, root_pkg))) => {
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
) -> Result<FreshnessDecision, LpmError> {
    if running_inside_install_lifecycle() {
        return Ok(FreshnessDecision::AlreadyVerified);
    }

    if no_verify_deps {
        let effective_dir = find_bounded_project_root(project_dir);
        let (ws_root, _) = resolve_workspace_ownership(&effective_dir, workspace_wide);
        let skip_scope = if workspace_wide {
            ws_root.as_deref().unwrap_or(&effective_dir)
        } else {
            &effective_dir
        };
        record_verified_scope_with_outcome(skip_scope, VerifiedOutcome::Skipped);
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
        match crate::commands::install::sync_noop::check_workspace_fresh_fast(
            ws_root, ws_pkg, global,
        ) {
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Fresh => {
                return Ok(FreshnessDecision::Fresh {
                    scope_root: ws_root.to_path_buf(),
                });
            }
            crate::commands::install::sync_noop::WorkspaceFastFreshness::NeedsContentCheck {
                targets,
                restamp,
            } => {
                let shared_lockfile = lpm_lockfile::Lockfile::read_full_for_project(ws_root).ok();
                let mut all_fresh = true;
                let mut omit_policy = InstallOmitPolicy::default();
                for dir in &targets {
                    let (target_fresh, target_omit) = check_target_content_fresh(
                        dir,
                        Some(ws_root),
                        shared_lockfile.as_ref(),
                        global,
                    );
                    if !target_fresh {
                        all_fresh = false;
                        omit_policy = target_omit;
                        break;
                    }
                }
                if all_fresh {
                    if restamp {
                        crate::commands::install::sync_noop::restamp_workspace_sync_noop(ws_root);
                    }
                    return Ok(FreshnessDecision::Fresh {
                        scope_root: ws_root.to_path_buf(),
                    });
                }
                return Ok(FreshnessDecision::Stale {
                    mode,
                    scope_root: ws_root.to_path_buf(),
                    workspace_root,
                    project_dir: effective_project_dir,
                    omit_policy,
                });
            }
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Stale => {
                return Ok(FreshnessDecision::Stale {
                    mode,
                    scope_root: ws_root.to_path_buf(),
                    workspace_root,
                    project_dir: effective_project_dir,
                    omit_policy: InstallOmitPolicy::default(),
                });
            }
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Unavailable => {
                if workspace_wide
                    || lpm_workspace::is_same_directory(&effective_project_dir, ws_root)
                {
                    let shared_lockfile =
                        lpm_lockfile::Lockfile::read_full_for_project(ws_root).ok();
                    let target_dirs: Vec<PathBuf> = match lpm_workspace::discover_workspace(ws_root)
                    {
                        Ok(Some(ws)) => {
                            let mut dirs = Vec::with_capacity(ws.members.len() + 1);
                            dirs.push(ws_root.to_path_buf());
                            dirs.extend(ws.members.into_iter().map(|m| m.path));
                            dirs
                        }
                        _ => vec![ws_root.to_path_buf()],
                    };
                    for dir in &target_dirs {
                        let (target_fresh, target_omit) = check_target_content_fresh(
                            dir,
                            Some(ws_root),
                            shared_lockfile.as_ref(),
                            global,
                        );
                        if !target_fresh {
                            return Ok(FreshnessDecision::Stale {
                                mode,
                                scope_root: ws_root.to_path_buf(),
                                workspace_root,
                                project_dir: effective_project_dir,
                                omit_policy: target_omit,
                            });
                        }
                    }
                    return Ok(FreshnessDecision::Fresh {
                        scope_root: ws_root.to_path_buf(),
                    });
                }

                let check_dir = effective_project_dir.as_path();
                let target_scope = check_dir.to_path_buf();
                if crate::install_recovery::pending(check_dir) {
                    return Ok(FreshnessDecision::Stale {
                        mode,
                        scope_root: target_scope,
                        workspace_root,
                        project_dir: effective_project_dir,
                        omit_policy: InstallOmitPolicy::default(),
                    });
                }
                let (Some(check_content), Some(check_pkg)) = (pkg_content, project_package) else {
                    return Ok(FreshnessDecision::Stale {
                        mode,
                        scope_root: target_scope,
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
                        })
                    } else {
                        Ok(FreshnessDecision::Stale {
                            mode,
                            scope_root: target_scope,
                            workspace_root,
                            project_dir: effective_project_dir,
                            omit_policy,
                        })
                    };
                }
                let state = crate::install_state::check_install_state_with_parsed_manifest(
                    check_dir,
                    check_content,
                    check_pkg,
                    global,
                    true,
                );
                return if state.up_to_date {
                    Ok(FreshnessDecision::Fresh {
                        scope_root: target_scope,
                    })
                } else {
                    Ok(FreshnessDecision::Stale {
                        mode,
                        scope_root: target_scope,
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
            })
        } else {
            Ok(FreshnessDecision::Stale {
                mode,
                scope_root: effective_project_dir.clone(),
                workspace_root: None,
                project_dir: effective_project_dir,
                omit_policy,
            })
        };
    }

    let state = crate::install_state::check_install_state_with_parsed_manifest(
        &effective_project_dir,
        content,
        pkg,
        global,
        false,
    );
    if state.up_to_date {
        Ok(FreshnessDecision::Fresh {
            scope_root: effective_project_dir,
        })
    } else {
        Ok(FreshnessDecision::Stale {
            mode,
            scope_root: effective_project_dir.clone(),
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
) -> Result<VerifyDepsSyncOutcome, LpmError> {
    match evaluate_freshness(command, project_dir, false, no_verify_deps, preloaded)? {
        FreshnessDecision::Skip | FreshnessDecision::AlreadyVerified => {
            Ok(VerifyDepsSyncOutcome::Continue)
        }
        FreshnessDecision::Fresh { scope_root } => {
            record_verified_scope_with_outcome(&scope_root, VerifiedOutcome::Fresh);
            Ok(VerifyDepsSyncOutcome::Continue)
        }
        FreshnessDecision::Stale {
            mode, scope_root, ..
        } => match mode {
            VerifyDepsMode::Warn => {
                emit_stale_warning();
                record_verified_scope_with_outcome(&scope_root, VerifiedOutcome::Warned);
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
) -> Result<bool, LpmError> {
    Ok(matches!(
        evaluate_freshness(
            VerifyDepsCommand::Exec,
            project_dir,
            false,
            false,
            preloaded
        )?,
        FreshnessDecision::Stale {
            mode: VerifyDepsMode::Install | VerifyDepsMode::Prompt,
            ..
        }
    ))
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
    match evaluate_freshness(command, project_dir, workspace_wide, no_verify_deps, None)? {
        FreshnessDecision::Skip | FreshnessDecision::AlreadyVerified => Ok(()),
        FreshnessDecision::Fresh { scope_root } => {
            record_verified_scope_with_outcome(&scope_root, VerifiedOutcome::Fresh);
            Ok(())
        }
        FreshnessDecision::Stale {
            mode,
            scope_root,
            workspace_root,
            project_dir: effective_project_dir,
            omit_policy,
        } => match mode {
            VerifyDepsMode::Warn => {
                emit_stale_warning();
                record_verified_scope_with_outcome(&scope_root, VerifiedOutcome::Warned);
                Ok(())
            }
            VerifyDepsMode::Error => Err(stale_deps_error()),
            VerifyDepsMode::Prompt => {
                if !prompt_to_install_stale_deps(json_output)? {
                    return Err(stale_deps_error());
                }
                run_auto_install(
                    client,
                    &effective_project_dir,
                    workspace_root.as_deref(),
                    omit_policy,
                    json_output,
                )
                .await?;
                record_verified_scope_with_outcome(
                    workspace_root.as_deref().unwrap_or(&effective_project_dir),
                    VerifiedOutcome::Fresh,
                );
                Ok(())
            }
            VerifyDepsMode::Install => {
                run_auto_install(
                    client,
                    &effective_project_dir,
                    workspace_root.as_deref(),
                    omit_policy,
                    json_output,
                )
                .await?;
                record_verified_scope_with_outcome(
                    workspace_root.as_deref().unwrap_or(&effective_project_dir),
                    VerifiedOutcome::Fresh,
                );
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
                drift_ignore_policy: crate::provenance_fetch::DriftIgnorePolicy::default(),
                verify_policy: crate::provenance_fetch::VerifyPolicy::resolve_no_cli(),
                omit_policy,
                strict_sandbox: false,
                no_sandbox: false,
                verbose: false,
                audit_after_install: false,
                timing: false,
                workspace_concurrency: None,
                firewall_bypass_report: Some(Arc::clone(&firewall_bypass_report)),
                skip_root_lifecycle: true,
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
                crate::provenance_fetch::VerifyPolicy::resolve_no_cli(),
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

        record_verified_scope_with_outcome(repo_a.path(), VerifiedOutcome::Fresh);
        assert_eq!(
            verified_entry_for_scope(repo_a.path(), None),
            Some(VerifiedOutcome::Fresh)
        );
        assert_eq!(verified_entry_for_scope(repo_b.path(), None), None);

        std::fs::write(
            repo_a.path().join("package.json"),
            r#"{"name":"a","dependencies":{"x":"^1.0.0"}}"#,
        )
        .unwrap();
        assert_eq!(verified_entry_for_scope(repo_a.path(), None), None);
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
        let repo_with_colon = parent.path().join("dir:with:colons");
        std::fs::create_dir_all(&repo_with_colon).unwrap();
        std::fs::write(repo_with_colon.join("package.json"), r#"{"name":"colon"}"#).unwrap();
        let _env = ScopedEnv::update([
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            (INSTALL_LIFECYCLE_ACTIVE_ENV, None),
        ]);
        lpm_runner::script::clear_verified_deps_marker();

        record_verified_scope_with_outcome(&repo_with_colon, VerifiedOutcome::Fresh);
        assert_eq!(
            verified_entry_for_scope(&repo_with_colon, None),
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

        let outcome = verify_deps_sync(VerifyDepsCommand::Run, repo.path(), false, None).unwrap();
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

        let outcome = verify_deps_sync(VerifyDepsCommand::Run, repo.path(), false, None).unwrap();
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

        let err = verify_deps_sync(VerifyDepsCommand::Run, repo.path(), false, None).unwrap_err();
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

        let outcome = verify_deps_sync(VerifyDepsCommand::Run, repo.path(), false, None).unwrap();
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

        let err = verify_deps_sync(VerifyDepsCommand::Exec, &sub, false, None).unwrap_err();
        assert!(matches!(err, LpmError::InstallPolicy(_)));
    }
}
