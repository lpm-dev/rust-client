use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lpm_common::LpmError;
use lpm_workspace::PackageJson;

use crate::commands::config::GlobalConfig;
use crate::commands::install::{
    FirewallBypassReport, FrozenLockfileMode, InstallCallerContext, InstallOmitPolicy,
    RecursiveInstallOptions,
};
use crate::verify_deps_config::{
    VerifyDepsCommand, VerifyDepsMode, resolve_effective_verify_deps_mode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyDepsSyncOutcome {
    Continue,
    NeedsAsyncInstall,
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
    },
}

fn canonical_scope_root(scope_root: &Path) -> PathBuf {
    std::fs::canonicalize(scope_root).unwrap_or_else(|_| scope_root.to_path_buf())
}

fn env_or_marker_verified_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(raw) = std::env::var_os(lpm_runner::script::LPM_DEPS_VERIFIED_ENV) {
        roots.extend(std::env::split_paths(&raw));
    }
    if let Some(marker) = lpm_runner::script::verified_deps_marker() {
        for path in std::env::split_paths(&marker) {
            if !roots.contains(&path) {
                roots.push(path);
            }
        }
    }
    roots
}

pub(crate) fn is_already_verified_for_scope(scope_root: &Path) -> bool {
    let canonical = canonical_scope_root(scope_root);
    env_or_marker_verified_roots()
        .iter()
        .any(|entry| entry == &canonical || lpm_workspace::is_same_directory(entry, &canonical))
}

pub(crate) fn record_verified_scope(scope_root: &Path) {
    let canonical = canonical_scope_root(scope_root);
    let mut roots = env_or_marker_verified_roots();
    if !roots
        .iter()
        .any(|entry| entry == &canonical || lpm_workspace::is_same_directory(entry, &canonical))
    {
        roots.push(canonical);
    }
    if let Ok(joined) = std::env::join_paths(&roots)
        && let Some(text) = joined.to_str()
    {
        lpm_runner::script::set_verified_deps_marker(text.to_string());
    }
}

pub(crate) fn record_verified_scope_for_project(project_dir: &Path) {
    let scope_root = crate::workspace_discovery_cache::find_workspace_root(project_dir)
        .ok()
        .flatten();
    record_verified_scope(scope_root.as_deref().unwrap_or(project_dir));
}

fn package_has_no_dependencies(package: &PackageJson) -> bool {
    package.dependencies.is_empty()
        && package.dev_dependencies.is_empty()
        && package.optional_dependencies.is_empty()
        && package.peer_dependencies.is_empty()
        && package.workspaces.is_none()
}

fn project_has_lpm_install_state(project_dir: &Path, workspace_root: Option<&Path>) -> bool {
    if project_dir.join(".lpm").join("install-hash").is_file() {
        return true;
    }
    if let Some(ws_root) = workspace_root
        && (ws_root
            .join(".lpm")
            .join("workspace-sync-noop.json")
            .is_file()
            || ws_root.join(".lpm").join("install-hash").is_file())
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

fn evaluate_freshness(
    command: VerifyDepsCommand,
    project_dir: &Path,
    workspace_wide: bool,
    no_verify_deps: bool,
    preloaded_pkg_content: Option<&str>,
) -> Result<FreshnessDecision, LpmError> {
    if no_verify_deps {
        return Ok(FreshnessDecision::Skip);
    }

    let workspace_root = crate::workspace_discovery_cache::find_workspace_root(project_dir)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;

    let owned_pkg_content;
    let pkg_content: Option<&str> = match preloaded_pkg_content {
        Some(content) => Some(content),
        None => {
            owned_pkg_content = read_optional_package_content(project_dir)?;
            owned_pkg_content.as_deref()
        }
    };

    if pkg_content.is_none() && workspace_root.is_none() {
        return Ok(FreshnessDecision::Skip);
    }

    let scope_root = workspace_root
        .as_deref()
        .unwrap_or(project_dir)
        .to_path_buf();
    if is_already_verified_for_scope(&scope_root) {
        return Ok(FreshnessDecision::AlreadyVerified);
    }

    let project_package = match pkg_content {
        Some(content) => Some(parse_package_json_content(
            &project_dir.join("package.json"),
            content,
        )?),
        None => None,
    };

    let lpm_managed_hint = project_has_lpm_install_state(project_dir, workspace_root.as_deref());
    let mut cached_global: Option<GlobalConfig> = None;

    let mode = if let Some((mode, _)) =
        crate::verify_deps_config::resolve_configured_verify_deps_mode_without_global(
            project_dir,
            project_package.as_ref(),
            workspace_root.as_deref(),
        )? {
        mode
    } else {
        let global = GlobalConfig::load_checked()?;
        let global_path = lpm_common::LpmRoot::from_env()?.root().join("config.toml");
        let configured =
            crate::verify_deps_config::read_verify_deps_from_table(global.table(), &global_path)?;
        cached_global = Some(global);
        configured.unwrap_or_else(|| {
            crate::verify_deps_config::default_verify_deps_mode(command, lpm_managed_hint)
        })
    };

    if mode == VerifyDepsMode::Off {
        return Ok(FreshnessDecision::Skip);
    }

    if let Some(ws_root) = workspace_root.as_deref() {
        let target_dir = if workspace_wide {
            None
        } else {
            Some(project_dir)
        };
        match crate::commands::install::sync_noop::check_workspace_fresh_fast(ws_root, target_dir) {
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Fresh => {
                return Ok(FreshnessDecision::Fresh { scope_root });
            }
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Stale => {
                return Ok(FreshnessDecision::Stale {
                    mode,
                    scope_root,
                    workspace_root,
                });
            }
            crate::commands::install::sync_noop::WorkspaceFastFreshness::Unavailable => {
                let global = match cached_global.as_ref() {
                    Some(cfg) => cfg,
                    None => {
                        cached_global = Some(GlobalConfig::load_checked()?);
                        cached_global.as_ref().expect("just populated")
                    }
                };
                let (check_dir, check_content_owned);
                let check_content = if !workspace_wide {
                    if let Some(content) = pkg_content {
                        check_dir = project_dir;
                        content
                    } else {
                        check_dir = ws_root;
                        check_content_owned =
                            read_optional_package_content(ws_root)?.unwrap_or_default();
                        check_content_owned.as_str()
                    }
                } else {
                    check_dir = ws_root;
                    check_content_owned =
                        read_optional_package_content(ws_root)?.unwrap_or_default();
                    check_content_owned.as_str()
                };
                if check_content.is_empty() {
                    return Ok(FreshnessDecision::Stale {
                        mode,
                        scope_root,
                        workspace_root,
                    });
                }
                let state = crate::install_state::check_install_state_with_content_and_config(
                    check_dir,
                    check_content,
                    global,
                );
                return if state.up_to_date {
                    Ok(FreshnessDecision::Fresh { scope_root })
                } else {
                    Ok(FreshnessDecision::Stale {
                        mode,
                        scope_root,
                        workspace_root,
                    })
                };
            }
        }
    }

    let Some(content) = pkg_content else {
        return Ok(FreshnessDecision::Skip);
    };
    if let Some(pkg) = project_package.as_ref()
        && package_has_no_dependencies(pkg)
        && !project_dir.join(lpm_lockfile::LOCKFILE_NAME).exists()
        && !project_dir.join(".lpm").join("install-hash").exists()
        && !project_dir.join("node_modules").exists()
    {
        return Ok(FreshnessDecision::Fresh { scope_root });
    }

    let global = match cached_global.as_ref() {
        Some(cfg) => cfg,
        None => {
            cached_global = Some(GlobalConfig::load_checked()?);
            cached_global.as_ref().expect("just populated")
        }
    };
    let state = crate::install_state::check_install_state_with_content_and_config(
        project_dir,
        content,
        global,
    );
    if state.up_to_date {
        Ok(FreshnessDecision::Fresh { scope_root })
    } else {
        Ok(FreshnessDecision::Stale {
            mode,
            scope_root,
            workspace_root: None,
        })
    }
}

pub(crate) fn emit_stale_warning() {
    crate::install_ui::warn(
        "Dependencies are out of date (run `lpm install` to update, or pass `--no-verify-deps` to skip).",
    );
}

pub(crate) fn stale_deps_error() -> LpmError {
    LpmError::InstallPolicy(
        "dependencies are out of date; run `lpm install` to update them, or pass `--no-verify-deps` to skip this check"
            .into(),
    )
}

pub(crate) fn stale_deps_non_interactive_prompt_error() -> LpmError {
    LpmError::InstallPolicy(
        "dependencies are out of date (cannot prompt in a non-interactive or CI environment); run `lpm install` to update them, or pass `--no-verify-deps` to skip"
            .into(),
    )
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
    preloaded_pkg_content: Option<&str>,
) -> Result<VerifyDepsSyncOutcome, LpmError> {
    match evaluate_freshness(
        command,
        project_dir,
        false,
        no_verify_deps,
        preloaded_pkg_content,
    )? {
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
            VerifyDepsMode::Off => Ok(VerifyDepsSyncOutcome::Continue),
            VerifyDepsMode::Warn => {
                emit_stale_warning();
                record_verified_scope(&scope_root);
                Ok(VerifyDepsSyncOutcome::Continue)
            }
            VerifyDepsMode::Error => Err(stale_deps_error()),
            VerifyDepsMode::Prompt | VerifyDepsMode::Install => {
                Ok(VerifyDepsSyncOutcome::NeedsAsyncInstall)
            }
        },
    }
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
        } => match mode {
            VerifyDepsMode::Off => Ok(()),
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
                run_auto_install(client, project_dir, workspace_root.as_deref(), json_output)
                    .await?;
                record_verified_scope(&scope_root);
                Ok(())
            }
            VerifyDepsMode::Install => {
                run_auto_install(client, project_dir, workspace_root.as_deref(), json_output)
                    .await?;
                record_verified_scope(&scope_root);
                Ok(())
            }
        },
    }
}

async fn run_auto_install(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    workspace_root: Option<&Path>,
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
                omit_policy: InstallOmitPolicy::default(),
                strict_sandbox: false,
                no_sandbox: false,
                verbose: false,
                audit_after_install: false,
                timing: false,
                workspace_concurrency: None,
                firewall_bypass_report: Some(Arc::clone(&firewall_bypass_report)),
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
                InstallOmitPolicy::default(),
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
        Err(error) => Err(error),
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
    let workspace_root = crate::workspace_discovery_cache::find_workspace_root(project_dir)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    let project_package = match read_optional_package_content(project_dir)? {
        Some(content) => Some(parse_package_json_content(
            &project_dir.join("package.json"),
            &content,
        )?),
        None => None,
    };
    resolve_effective_verify_deps_mode(
        VerifyDepsCommand::Dev,
        false,
        project_dir,
        project_package.as_ref(),
        workspace_root.as_deref(),
        None,
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env::ScopedEnv;
    use tempfile::TempDir;

    #[test]
    fn verify_deps_recursion_guard_skips_matching_scope_and_checks_other_scopes() {
        let repo_a = TempDir::new().unwrap();
        let repo_b = TempDir::new().unwrap();
        let canonical_a = canonical_scope_root(repo_a.path());
        lpm_runner::script::clear_verified_deps_marker();
        let _env = ScopedEnv::set([(
            lpm_runner::script::LPM_DEPS_VERIFIED_ENV,
            canonical_a.as_os_str().to_os_string(),
        )]);

        assert!(is_already_verified_for_scope(repo_a.path()));
        assert!(!is_already_verified_for_scope(repo_b.path()));
    }

    #[test]
    fn non_lpm_repo_with_no_install_hash_skips_verification_by_default() {
        let home = TempDir::new().unwrap();
        lpm_runner::script::clear_verified_deps_marker();
        let _env = ScopedEnv::update([
            (crate::verify_deps_config::VERIFY_DEPS_BEFORE_RUN_ENV, None),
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
            (crate::verify_deps_config::VERIFY_DEPS_BEFORE_RUN_ENV, None),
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
            (crate::verify_deps_config::VERIFY_DEPS_BEFORE_RUN_ENV, None),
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
}
