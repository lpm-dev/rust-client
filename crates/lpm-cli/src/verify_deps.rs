use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyDepsSyncOutcome {
    Continue,
    NeedsAsyncInstall,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct VerifiedScopeEntry {
    root: String,
    stamp: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OmitInstallState {
    deps_hash: String,
    lock_hash: String,
    omit_dev: bool,
    omit_optional: bool,
    has_node_modules: bool,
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
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
    format!("{}:{}.{}", meta.len(), mtime.0, mtime.1)
}

fn scope_freshness_stamp(canonical_root: &Path) -> String {
    format!(
        "{}|{}|{}",
        file_mtime_size_tag(&canonical_root.join("package.json")),
        file_mtime_size_tag(&canonical_root.join(lpm_lockfile::LOCKFILE_NAME)),
        file_mtime_size_tag(&canonical_root.join("pnpm-workspace.yaml")),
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
                existing.stamp = entry.stamp;
            } else {
                entries.push(entry);
            }
        }
    }
    entries
}

pub(crate) fn is_already_verified_for_scope(scope_root: &Path) -> bool {
    let has_env =
        std::env::var_os(lpm_runner::script::LPM_DEPS_VERIFIED_ENV).is_some_and(|v| !v.is_empty());
    let has_marker = lpm_runner::script::verified_deps_marker().is_some_and(|v| !v.is_empty());
    if !has_env && !has_marker {
        return false;
    }
    let entries = current_verified_entries();
    if entries.is_empty() {
        return false;
    }
    let canonical = canonical_scope_root(scope_root);
    let canonical_str = canonical.to_string_lossy();
    let current_stamp = scope_freshness_stamp(&canonical);
    entries
        .iter()
        .any(|entry| entry.root == canonical_str && entry.stamp == current_stamp)
}

pub(crate) fn record_verified_scope(scope_root: &Path) {
    let canonical = canonical_scope_root(scope_root);
    let root_str = canonical.to_string_lossy().into_owned();
    let stamp = scope_freshness_stamp(&canonical);
    let mut entries = current_verified_entries();
    if let Some(existing) = entries.iter_mut().find(|e| e.root == root_str) {
        existing.stamp = stamp;
    } else {
        entries.push(VerifiedScopeEntry {
            root: root_str,
            stamp,
        });
    }
    if let Ok(serialized) = serde_json::to_string(&entries) {
        lpm_runner::script::set_verified_deps_marker(serialized);
    }
}

pub(crate) fn record_verified_scope_for_project(project_dir: &Path) {
    let effective_dir =
        lpm_workspace::find_project_root(project_dir).unwrap_or_else(|| project_dir.to_path_buf());
    record_verified_scope(&effective_dir);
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

fn omit_install_state_path(project_dir: &Path) -> PathBuf {
    project_dir.join(".lpm").join(OMIT_INSTALL_STATE_FILENAME)
}

pub(crate) fn record_omit_install_state(project_dir: &Path, omit_policy: InstallOmitPolicy) {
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
    };
    if let Ok(bytes) = serde_json::to_vec(&state) {
        let path = omit_install_state_path(project_dir);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, bytes);
    }
}

pub(crate) fn remove_omit_install_state(project_dir: &Path) {
    let path = omit_install_state_path(project_dir);
    let _ = std::fs::remove_file(path);
}

fn check_omit_install_state(
    project_dir: &Path,
    pkg_content: &str,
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
    let lock_bytes =
        crate::commands::install::workspace_lockfile::active_lockfile_content(project_dir);
    let fresh = state.deps_hash == sha256_hex(deps_bytes.as_ref())
        && state.lock_hash == sha256_hex(lock_bytes.as_bytes())
        && (!state.has_node_modules || project_dir.join("node_modules").is_dir())
        && !crate::install_recovery::pending(project_dir);
    Some((fresh, omit_policy))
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

fn check_target_content_fresh(
    target_dir: &Path,
    global: &GlobalConfig,
    workspace_detected: bool,
) -> bool {
    let Ok(Some(content)) = read_optional_package_content(target_dir) else {
        return false;
    };
    let Ok(pkg) = parse_package_json_content(&target_dir.join("package.json"), &content) else {
        return false;
    };
    if !target_dir.join(".lpm").join("install-hash").is_file()
        && let Some((fresh, _)) = check_omit_install_state(target_dir, &content)
    {
        return fresh;
    }
    crate::install_state::check_install_state_with_parsed_manifest(
        target_dir,
        &content,
        &pkg,
        global,
        workspace_detected,
    )
    .up_to_date
}

fn resolve_workspace_ownership(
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
    if lpm_common::runs_inside_an_install() {
        return Ok(FreshnessDecision::AlreadyVerified);
    }

    if no_verify_deps {
        let effective_dir = lpm_workspace::find_project_root(project_dir)
            .unwrap_or_else(|| project_dir.to_path_buf());
        let (ws_root, _) = resolve_workspace_ownership(&effective_dir, workspace_wide);
        let skip_scope = if workspace_wide {
            ws_root.as_deref().unwrap_or(&effective_dir)
        } else {
            &effective_dir
        };
        record_verified_scope(skip_scope);
        return Ok(FreshnessDecision::Skip);
    }

    let env_mode = read_verify_deps_env()?;
    if env_mode == Some(VerifyDepsMode::Off) {
        return Ok(FreshnessDecision::Skip);
    }

    let effective_project_dir = if preloaded.is_some() {
        project_dir.to_path_buf()
    } else {
        lpm_workspace::find_project_root(project_dir).unwrap_or_else(|| project_dir.to_path_buf())
    };

    let (workspace_root, workspace_root_pkg) =
        resolve_workspace_ownership(&effective_project_dir, workspace_wide);

    if workspace_wide {
        let ws_scope = workspace_root.as_deref().unwrap_or(&effective_project_dir);
        if is_already_verified_for_scope(ws_scope) {
            return Ok(FreshnessDecision::AlreadyVerified);
        }
    } else {
        if is_already_verified_for_scope(&effective_project_dir) {
            return Ok(FreshnessDecision::AlreadyVerified);
        }
        if let Some(ws_root) = workspace_root.as_deref()
            && is_already_verified_for_scope(ws_root)
        {
            return Ok(FreshnessDecision::AlreadyVerified);
        }
    }

    let owned_pkg_content;
    let owned_pkg;
    let (pkg_content, project_package): (Option<&str>, Option<&PackageJson>) = match preloaded {
        Some((content, pkg)) => (Some(content), Some(pkg)),
        None => {
            owned_pkg_content = read_optional_package_content(&effective_project_dir)?;
            match owned_pkg_content.as_deref() {
                Some(content) => {
                    owned_pkg = parse_package_json_content(
                        &effective_project_dir.join("package.json"),
                        content,
                    )?;
                    (Some(content), Some(&owned_pkg))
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
        && let Some(value) =
            lpm_workspace::read_pnpm_workspace_verify_deps_before_run(&effective_project_dir)
                .map_err(|error| LpmError::Workspace(error.to_string()))?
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
            crate::commands::install::sync_noop::WorkspaceFastFreshness::NeedsContentCheck(
                changed_targets,
            ) => {
                let all_fresh = changed_targets
                    .iter()
                    .all(|dir| check_target_content_fresh(dir, global, true));
                return if all_fresh {
                    Ok(FreshnessDecision::Fresh {
                        scope_root: ws_root.to_path_buf(),
                    })
                } else {
                    Ok(FreshnessDecision::Stale {
                        mode,
                        scope_root: ws_root.to_path_buf(),
                        workspace_root,
                        project_dir: effective_project_dir,
                        omit_policy: InstallOmitPolicy::default(),
                    })
                };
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
                let check_dir = if workspace_wide || pkg_content.is_none() {
                    ws_root
                } else {
                    effective_project_dir.as_path()
                };
                let target_scope = check_dir.to_path_buf();
                let check_content_owned;
                let check_pkg_owned;
                let (check_content, check_pkg) = if check_dir == effective_project_dir
                    && let (Some(c), Some(p)) = (pkg_content, project_package)
                {
                    (c, p)
                } else {
                    check_content_owned =
                        read_optional_package_content(check_dir)?.unwrap_or_default();
                    if check_content_owned.is_empty() {
                        return Ok(FreshnessDecision::Stale {
                            mode,
                            scope_root: target_scope,
                            workspace_root,
                            project_dir: effective_project_dir,
                            omit_policy: InstallOmitPolicy::default(),
                        });
                    }
                    check_pkg_owned = parse_package_json_content(
                        &check_dir.join("package.json"),
                        &check_content_owned,
                    )?;
                    (check_content_owned.as_str(), &check_pkg_owned)
                };
                if !check_dir.join(".lpm").join("install-hash").is_file()
                    && let Some((fresh, omit_policy)) =
                        check_omit_install_state(check_dir, check_content)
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
        && let Some((fresh, omit_policy)) =
            check_omit_install_state(&effective_project_dir, content)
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
            record_verified_scope(&scope_root);
            Ok(VerifyDepsSyncOutcome::Continue)
        }
        FreshnessDecision::Stale {
            mode, scope_root, ..
        } => match mode {
            VerifyDepsMode::Warn => {
                emit_stale_warning();
                record_verified_scope(&scope_root);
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
            record_verified_scope(&scope_root);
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
                record_verified_scope(&scope_root);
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
                record_verified_scope(workspace_root.as_deref().unwrap_or(&effective_project_dir));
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
                record_verified_scope(workspace_root.as_deref().unwrap_or(&effective_project_dir));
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
                Some(InstallCallerContext::reporting_firewall_bypasses(
                    Arc::clone(&firewall_bypass_report),
                )),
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
    let effective_dir =
        lpm_workspace::find_project_root(project_dir).unwrap_or_else(|| project_dir.to_path_buf());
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
        && let Some(value) =
            lpm_workspace::read_pnpm_workspace_verify_deps_before_run(&effective_dir)
                .map_err(|error| LpmError::Workspace(error.to_string()))?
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
        lpm_runner::script::clear_verified_deps_marker();
        let _env = ScopedEnv::update([(lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None)]);

        record_verified_scope(repo_a.path());
        assert!(is_already_verified_for_scope(repo_a.path()));
        assert!(!is_already_verified_for_scope(repo_b.path()));

        // Editing package.json changes size/mtime and expires the recursion guard.
        std::fs::write(
            repo_a.path().join("package.json"),
            r#"{"name":"a","dependencies":{"x":"^1.0.0"}}"#,
        )
        .unwrap();
        assert!(!is_already_verified_for_scope(repo_a.path()));
    }

    #[test]
    fn verify_deps_recursion_guard_handles_colons_in_directory_names() {
        let parent = TempDir::new().unwrap();
        let repo_with_colon = parent.path().join("dir:with:colons");
        std::fs::create_dir_all(&repo_with_colon).unwrap();
        std::fs::write(repo_with_colon.join("package.json"), r#"{"name":"colon"}"#).unwrap();
        lpm_runner::script::clear_verified_deps_marker();
        let _env = ScopedEnv::update([(lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None)]);

        record_verified_scope(&repo_with_colon);
        assert!(is_already_verified_for_scope(&repo_with_colon));
    }

    #[test]
    fn non_lpm_repo_with_no_install_hash_skips_verification_by_default() {
        let home = TempDir::new().unwrap();
        lpm_runner::script::clear_verified_deps_marker();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ]);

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
        lpm_runner::script::clear_verified_deps_marker();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ]);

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
        lpm_runner::script::clear_verified_deps_marker();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ]);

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
        lpm_runner::script::clear_verified_deps_marker();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ]);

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
        lpm_runner::script::clear_verified_deps_marker();
        let _env = ScopedEnv::update([
            (VERIFY_DEPS_BEFORE_RUN_ENV, None),
            (lpm_runner::script::LPM_DEPS_VERIFIED_ENV, None),
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ]);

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
