use std::collections::HashSet;
use std::io::IsTerminal as _;
use std::path::Path;

use lpm_common::{LpmError, LpmRoot};
use lpm_registry::RegistryClient;

use crate::doctor_catalog::{DoctorFix, Severity};
use crate::install_ui;

use super::check::{Check, FixTarget};
use super::install_fix::run_doctor_install;
use super::lockfile::fix_obsolete_binary_lockfile;

#[derive(Default)]
pub(super) struct FixReport {
    pub(super) applied: Vec<String>,
    pub(super) failed: Vec<FixFailure>,
    /// What LPM Firewall bypass rules let through in the project install.
    pub(super) firewall_bypassed: crate::commands::install::FirewallBypassRecord,
}

#[derive(serde::Serialize)]
pub(super) struct FixFailure {
    action: String,
    error: String,
    error_code: &'static str,
    /// An LPM Firewall block's error object, naming the blocked versions,
    /// the versions bypass rules let through, and the command that allows
    /// the rest.
    #[serde(skip_serializing_if = "Option::is_none")]
    block: Option<serde_json::Value>,
}

#[derive(Default)]
struct RuntimeInstallContext {
    http_client: Option<reqwest::Client>,
    platform: Option<lpm_runtime::platform::Platform>,
}

impl RuntimeInstallContext {
    fn http_client(&mut self) -> Result<reqwest::Client, LpmError> {
        if self.http_client.is_none() {
            self.http_client = Some(
                lpm_http::client_builder()
                    .timeout(std::time::Duration::from_secs(60))
                    .build()
                    .map_err(|error| LpmError::Network(error.to_string()))?,
            );
        }
        self.http_client
            .clone()
            .ok_or_else(|| LpmError::Network("runtime HTTP client was not initialized".into()))
    }

    fn platform(&mut self) -> Result<lpm_runtime::platform::Platform, LpmError> {
        if let Some(platform) = &self.platform {
            return Ok(platform.clone());
        }
        let platform = lpm_runtime::platform::Platform::current()?;
        self.platform = Some(platform.clone());
        Ok(platform)
    }
}

pub(super) fn confirm_before_apply(
    checks: &[Check],
    all: bool,
    json_output: bool,
    yes: bool,
) -> Result<bool, LpmError> {
    let fixes = ordered_fixes(checks);
    let actions: Vec<String> = fixes
        .iter()
        .map(|(action, check)| planned_action_label(*action, check))
        .collect::<Result<_, _>>()?;
    if actions.is_empty() {
        return Ok(false);
    }
    if yes {
        return Ok(true);
    }
    if json_output || !std::io::stdin().is_terminal() {
        let help = if all {
            "Review what it fixes with `lpm doctor --all`, then run it again with `--all --fix --yes`. It asks only in an interactive terminal, and never with `--json`."
        } else {
            "Review what it fixes with `lpm doctor`, then run it again with `--fix --yes`. It asks only in an interactive terminal, and never with `--json`."
        };
        return Err(LpmError::ConfirmationRequired {
            command: "lpm doctor",
            change: format!(
                "apply {} automatic {}",
                actions.len(),
                if actions.len() == 1 { "fix" } else { "fixes" }
            ),
            help,
            agent_command: None,
        });
    }

    install_ui::phase("Planned auto-fix actions");
    for action in &actions {
        install_ui::detail_untrusted(&format!("    {action}"));
    }
    install_ui::detail("");

    let confirmed = cliclack::confirm("Apply these automatic fixes?")
        .initial_value(false)
        .interact()
        .map_err(crate::prompt::prompt_err)?;
    if confirmed {
        Ok(true)
    } else {
        Err(LpmError::ConfirmationDeclined(
            "Automatic fixes were declined. No changes were made.".into(),
        ))
    }
}

#[cfg(test)]
fn planned_actions(checks: &[Check]) -> Result<Vec<String>, LpmError> {
    ordered_fixes(checks)
        .into_iter()
        .map(|(action, check)| planned_action_label(action, check))
        .collect()
}

/// Each distinct fix of a failing or warning check, once. Pinned runtimes are
/// installed first: without them an install's scripts and native builds run
/// with whatever Node is on PATH, and its result wouldn't match the project.
/// Other fixes keep the order of their checks.
fn ordered_fixes(checks: &[Check]) -> Vec<(DoctorFix, &Check)> {
    let mut seen = HashSet::with_capacity(checks.len());
    let mut fixes: Vec<_> = checks
        .iter()
        .filter(|check| !matches!(check.severity, Severity::Pass))
        .filter_map(|check| check.entry.auto_fix.map(|action| (action, check)))
        .filter(|(action, check)| {
            let target = action
                .requires_target()
                .then_some(check.fix_target.as_ref());
            seen.insert((*action, target))
        })
        .collect();
    fixes.sort_by_key(|(action, _)| !installs_a_runtime(*action));
    fixes
}

fn installs_a_runtime(action: DoctorFix) -> bool {
    matches!(
        action,
        DoctorFix::InstallNodeSpec | DoctorFix::InstallNode22 | DoctorFix::InstallBunSpec
    )
}

fn planned_action_label(action: DoctorFix, check: &Check) -> Result<String, LpmError> {
    match action {
        DoctorFix::ReplaceNodeModulesLink => Ok("replace the project node_modules link".into()),
        DoctorFix::InstallNodeSpec | DoctorFix::InstallNode22 => {
            Ok(format!("lpm use node@{}", target_node_spec(check)?))
        }
        DoctorFix::InstallBunSpec => Ok(format!("lpm use bun@{}", target_bun_spec(check)?)),
        DoctorFix::ClaimTunnel => Ok(format!("lpm tunnel claim {}", target_tunnel_domain(check)?)),
        DoctorFix::UpdatePlugin => Ok(format!("lpm plugin update {}", target_plugin_name(check)?)),
        _ => Ok(action.label().into()),
    }
}

pub(super) async fn apply(
    checks: &[Check],
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
) -> FixReport {
    if !json_output {
        install_ui::phase("Running auto-fix");
    }

    let mut report = FixReport::default();
    let mut runtime_context = RuntimeInstallContext::default();

    for (action, check) in ordered_fixes(checks) {
        let result = apply_one(
            action,
            check,
            client,
            project_dir,
            json_output,
            &mut runtime_context,
            &mut report.firewall_bypassed,
        )
        .await;

        match result {
            Ok(Some(summary)) => report.applied.push(summary),
            Ok(None) => {}
            Err(error) => {
                let label = planned_action_label(action, check)
                    .unwrap_or_else(|_| action.label().to_string());
                if !json_output {
                    super::render_autofix_failed(&label, &error);
                }
                report.failed.push(FixFailure {
                    action: label,
                    error: error.to_string(),
                    error_code: error.error_code(),
                    block: matches!(
                        error,
                        LpmError::NpmFirewallBlocked(_) | LpmError::SocketFirewallBlocked(_)
                    )
                    .then(|| crate::cli::json_error_value(&error)["error"].take()),
                });
            }
        }
    }

    if !json_output {
        render_summary(&report.applied, &report.failed);
    }
    report
}

async fn apply_one(
    action: DoctorFix,
    check: &Check,
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
    runtime_context: &mut RuntimeInstallContext,
    firewall_bypassed: &mut crate::commands::install::FirewallBypassRecord,
) -> Result<Option<String>, LpmError> {
    match action {
        DoctorFix::ReplaceNodeModulesLink => {
            phase(
                json_output,
                "fixing: replacing the project node_modules link",
            );
            super::replace_project_node_modules_link(project_dir)
                .map(|()| Some("replaced project node_modules link with a real directory".into()))
        }
        DoctorFix::PruneStore => {
            phase(json_output, "fixing: lpm cache prune --apply");
            prune_store().map(Some)
        }
        DoctorFix::InstallProject => {
            phase(json_output, "fixing: lpm install");
            let install = run_doctor_install(client, project_dir).await;
            *firewall_bypassed = install.firewall_bypassed;
            if !json_output {
                firewall_bypassed.print();
            }
            install
                .result?
                .into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;
            Ok(Some("lpm install".into()))
        }
        DoctorFix::RemoveObsoleteBinaryLockfile => {
            phase(json_output, "fixing: removing lpm.lockb");
            fix_obsolete_binary_lockfile(project_dir).map(|()| Some("removed lpm.lockb".into()))
        }
        DoctorFix::InstallNodeSpec | DoctorFix::InstallNode22 => {
            let spec = target_node_spec(check)?;
            phase_untrusted(json_output, &format!("fixing: lpm use node@{spec}"));
            install_node(runtime_context, spec)
                .await
                .map(|version| Some(format!("installed node {version}")))
        }
        DoctorFix::InstallBunSpec => {
            let spec = target_bun_spec(check)?;
            phase_untrusted(json_output, &format!("fixing: lpm use bun@{spec}"));
            install_bun(runtime_context, spec)
                .await
                .map(|version| Some(format!("installed bun {version}")))
        }
        DoctorFix::FormatProject => {
            phase(json_output, "fixing: lpm fmt");
            crate::commands::tools::fmt_for_doctor(project_dir)
                .await
                .map(|()| Some("lpm fmt".into()))
        }
        DoctorFix::ClaimTunnel => {
            let domain = target_tunnel_domain(check)?;
            phase_untrusted(json_output, &format!("fixing: lpm tunnel claim {domain}"));
            client
                .tunnel_claim(domain, None)
                .await
                .map(|_| Some(format!("claimed tunnel domain {domain}")))
        }
        DoctorFix::UpdatePlugin => {
            let name = target_plugin_name(check)?;
            phase_untrusted(json_output, &format!("fixing: lpm plugin update {name}"));
            lpm_plugin::update_plugin(name)
                .await
                .map(|version| Some(format!("updated plugin {name} to {version}")))
        }
    }
}

fn phase(json_output: bool, message: &'static str) {
    if !json_output {
        install_ui::phase(message);
    }
}

fn phase_untrusted(json_output: bool, message: &str) {
    if !json_output {
        install_ui::phase_untrusted(message);
    }
}

fn render_summary(fixes_applied: &[String], fixes_failed: &[FixFailure]) {
    if !fixes_failed.is_empty() {
        install_ui::warn_untrusted(&format!("{} fix(es) failed", fixes_failed.len()));
    }
    if fixes_applied.is_empty() {
        if fixes_failed.is_empty() {
            install_ui::phase("no auto-fixable issues found");
        }
        return;
    }
    install_ui::done_untrusted(&format!(
        "applied {} fix(es): {}",
        fixes_applied.len(),
        fixes_applied.join(", ")
    ));
    install_ui::detail("Rechecking the selected diagnostics.");
}

fn prune_store() -> Result<String, LpmError> {
    let root = LpmRoot::from_env()?;
    let _global_installs = lpm_common::GlobalInstallsDirectory::open_or_create(&root)?;
    let summary = crate::commands::cache_prune::apply_for_doctor(
        &root,
        lpm_sessions::profile::clear_cached_profile,
    )?;
    Ok(format!(
        "pruned {} store link entries and {} objects",
        summary.link_entries_orphaned.len(),
        summary.object_entries_orphaned.len()
    ))
}

async fn install_node(context: &mut RuntimeInstallContext, spec: &str) -> Result<String, LpmError> {
    lpm_runtime::node::validate_version_spec(spec)?;
    let client = context.http_client()?;
    let platform = context.platform()?;
    let releases = lpm_runtime::node::fetch_index(&client).await?;
    let release = lpm_runtime::node::resolve_version(&releases, spec)
        .ok_or_else(|| LpmError::NotFound(format!("no Node.js release found matching '{spec}'")))?;
    lpm_runtime::download::install_node(&client, &release, &platform).await
}

async fn install_bun(context: &mut RuntimeInstallContext, spec: &str) -> Result<String, LpmError> {
    lpm_runtime::bun::validate_version_spec(spec)?;
    let client = context.http_client()?;
    let platform = context.platform()?;
    let release = if let Some(direct) =
        lpm_runtime::bun::cached_or_exact_release_for_spec(spec, &platform)?
    {
        direct
    } else {
        let releases = lpm_runtime::bun::fetch_releases(&client).await?;
        lpm_runtime::bun::resolve_version(&releases, spec)?
            .ok_or_else(|| LpmError::NotFound(format!("no Bun release found matching '{spec}'")))?
    };
    let asset = release.asset_for_platform(&platform).ok_or_else(|| {
        LpmError::Runtime(format!(
            "no Bun asset found for platform {platform} in {}",
            release.tag_name
        ))
    })?;
    lpm_runtime::download::install_bun(&client, &release, &asset).await
}

fn target_node_spec(check: &Check) -> Result<&str, LpmError> {
    match check.fix_target.as_ref() {
        Some(FixTarget::NodeSpec(spec)) => Ok(spec),
        _ => Err(missing_target(check, "Node version")),
    }
}

fn target_bun_spec(check: &Check) -> Result<&str, LpmError> {
    match check.fix_target.as_ref() {
        Some(FixTarget::BunSpec(spec)) => Ok(spec),
        _ => Err(missing_target(check, "Bun version")),
    }
}

fn target_tunnel_domain(check: &Check) -> Result<&str, LpmError> {
    match check.fix_target.as_ref() {
        Some(FixTarget::TunnelDomain(domain)) => Ok(domain),
        _ => Err(missing_target(check, "tunnel domain")),
    }
}

fn target_plugin_name(check: &Check) -> Result<&str, LpmError> {
    match check.fix_target.as_ref() {
        Some(FixTarget::PluginName(name)) => Ok(name),
        _ => Err(missing_target(check, "plugin name")),
    }
}

fn missing_target(check: &Check, target: &str) -> LpmError {
    LpmError::Internal(format!(
        "doctor catalog invariant failed: `{}` has no structured {target}",
        check.code()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor_catalog;

    #[test]
    fn node_fix_target_is_read_without_parsing_human_detail() {
        let check = Check::fail_with_fix_target(
            &doctor_catalog::NODE_MISSING_PINNED,
            "wording can change freely",
            FixTarget::NodeSpec("22.5".into()),
        );

        assert_eq!(target_node_spec(&check).unwrap(), "22.5");
    }

    #[test]
    fn plugin_fix_target_is_read_without_parsing_human_detail() {
        let check = Check::warn_with_fix_target(
            &doctor_catalog::PLUGIN_UPDATE_AVAILABLE,
            "wording can change freely",
            FixTarget::PluginName("oxfmt".into()),
        );

        assert_eq!(target_plugin_name(&check).unwrap(), "oxfmt");
    }

    #[test]
    fn planned_actions_deduplicate_actions_in_check_order() {
        let checks = vec![
            Check::warn(&doctor_catalog::LOCKFILE_BINARY_OBSOLETE, "root"),
            Check::warn(&doctor_catalog::LOCKFILE_BINARY_OBSOLETE, "again"),
            Check::warn(&doctor_catalog::DEPS_SYNC_DRIFT, "drift"),
        ];

        assert_eq!(
            planned_actions(&checks).unwrap(),
            vec!["remove lpm.lockb".to_string(), "lpm install".to_string()]
        );
    }

    #[test]
    fn runtime_fixes_run_before_the_install_that_needs_them() {
        let checks = vec![
            Check::warn(&doctor_catalog::DEPS_SYNC_DRIFT, "drift"),
            Check::warn_with_fix_target(
                &doctor_catalog::NODE_PINNED_UNMET,
                "node 22.5 missing",
                FixTarget::NodeSpec("22.5".into()),
            ),
            Check::warn_with_fix_target(
                &doctor_catalog::BUN_PINNED_UNMET,
                "bun 1.2 missing",
                FixTarget::BunSpec("1.2".into()),
            ),
        ];

        assert_eq!(
            planned_actions(&checks).unwrap(),
            vec![
                "lpm use node@22.5".to_string(),
                "lpm use bun@1.2".to_string(),
                "lpm install".to_string(),
            ]
        );
    }

    #[test]
    fn planned_actions_keep_distinct_targets_for_one_action() {
        let checks = vec![
            Check::warn_with_fix_target(
                &doctor_catalog::PLUGIN_UPDATE_AVAILABLE,
                "oxfmt update",
                FixTarget::PluginName("oxfmt".into()),
            ),
            Check::warn_with_fix_target(
                &doctor_catalog::PLUGIN_UPDATE_AVAILABLE,
                "oxlint update",
                FixTarget::PluginName("oxlint".into()),
            ),
        ];

        assert_eq!(
            planned_actions(&checks).unwrap(),
            vec![
                "lpm plugin update oxfmt".to_string(),
                "lpm plugin update oxlint".to_string(),
            ]
        );
    }

    #[test]
    fn confirmation_is_not_required_when_no_fixable_actions_exist() {
        let checks = [Check::fail(
            &doctor_catalog::REGISTRY_UNREACHABLE,
            "offline",
        )];

        assert!(!confirm_before_apply(&checks, false, true, false).unwrap());
    }

    #[test]
    fn yes_bypasses_confirmation_for_noninteractive_fixes() {
        let checks = [Check::warn(
            &doctor_catalog::LOCKFILE_BINARY_OBSOLETE,
            "leftover",
        )];

        assert!(confirm_before_apply(&checks, false, true, true).unwrap());
    }

    #[test]
    fn confirmation_preserves_all_flag_and_keeps_doctor_fix_human_gated() {
        let gated_checks = [
            Check::fail(&doctor_catalog::NODE_MODULES_MISSING, "missing"),
            Check::warn(&doctor_catalog::LOCKFILE_BINARY_OBSOLETE, "leftover"),
            Check::warn(&doctor_catalog::V2_STORE_ORPHANS, "orphans"),
            Check::fail(&doctor_catalog::NODE_MODULES_SYMLINKED, "symlink"),
            Check::warn(&doctor_catalog::FMT_UNFORMATTED, "format"),
            Check::warn_with_fix_target(
                &doctor_catalog::TUNNEL_NOT_CLAIMED,
                "unclaimed",
                FixTarget::TunnelDomain("demo.lpm.app".into()),
            ),
            Check::warn_with_fix_target(
                &doctor_catalog::PLUGIN_UPDATE_AVAILABLE,
                "update",
                FixTarget::PluginName("oxfmt".into()),
            ),
            Check::fail_with_fix_target(
                &doctor_catalog::NODE_MISSING_PINNED,
                "missing node",
                FixTarget::NodeSpec("22".into()),
            ),
        ];
        for check in gated_checks {
            for (all, expected_flag) in [(false, "--fix --yes"), (true, "--all --fix --yes")] {
                match confirm_before_apply(std::slice::from_ref(&check), all, true, false)
                    .unwrap_err()
                {
                    LpmError::ConfirmationRequired {
                        help,
                        agent_command,
                        ..
                    } => {
                        assert!(help.contains(expected_flag), "{help}");
                        assert!(
                            agent_command.is_none(),
                            "doctor fix {:?} must remain human-gated",
                            check.entry.auto_fix
                        );
                    }
                    other => panic!("expected ConfirmationRequired, got {other:?}"),
                }
            }
        }
    }

    #[tokio::test]
    async fn one_failed_project_install_is_not_retried_for_duplicate_findings() {
        let project = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().into())]);
        let checks = [
            Check::fail(&doctor_catalog::NODE_MODULES_MISSING, "missing"),
            Check::warn(&doctor_catalog::LOCKFILE_MISSING, "missing"),
        ];

        let report = apply(&checks, &RegistryClient::new(), project.path(), true).await;

        assert_eq!(
            report.failed.len(),
            1,
            "one planned install action must produce at most one failure"
        );
    }

    #[cfg(unix)]
    #[test]
    fn prune_store_refuses_symlinked_global_installs_parent_without_touching_target() {
        use std::os::unix::fs::symlink;

        let home = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(home.path());
        std::fs::create_dir_all(root.global_root()).unwrap();
        let victim_install = victim.path().join("ghost@1.0.0");
        std::fs::create_dir(&victim_install).unwrap();
        std::fs::write(victim_install.join("sentinel"), "keep").unwrap();
        symlink(victim.path(), root.global_installs()).unwrap();
        let manifest = lpm_global::GlobalManifest {
            tombstones: vec!["installs/ghost@1.0.0".into()],
            ..lpm_global::GlobalManifest::default()
        };
        lpm_global::write_for(&root, &manifest).unwrap();
        let _env =
            crate::test_env::ScopedEnv::set([("LPM_HOME", home.path().as_os_str().to_os_string())]);

        let error = prune_store().unwrap_err();

        assert!(error.to_string().contains("global installs directory"));
        assert_eq!(
            std::fs::read_to_string(victim_install.join("sentinel")).unwrap(),
            "keep"
        );
    }
}
