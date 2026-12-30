use super::commit::{CommitOutput, GlobalInstallStatus};
use super::prepare::PrepResult;
use crate::{install_ui, output};
use lpm_common::{LpmRoot, sanitize_for_terminal};

/// `firewall_bypassed` reaches only the JSON: in a terminal the install
/// already printed what bypass rules let through.
pub(super) fn print_success(
    out: &CommitOutput,
    blocked_packages: &[crate::build_state::BlockedPackage],
    hint: &crate::path_onboarding::PathHintReport,
    firewall_bypassed: &crate::commands::install::FirewallBypassRecord,
    skills: &crate::dependency_skills::ReconcileReport,
    json_output: bool,
) {
    if json_output {
        let blocked_json: Vec<serde_json::Value> = blocked_packages
            .iter()
            .map(|b| {
                serde_json::json!({
                    "name": b.name,
                    "version": b.version,
                    "phases_present": b.phases_present,
                })
            })
            .collect();
        let next_steps = if out.status == GlobalInstallStatus::PendingScriptReview
            || !blocked_packages.is_empty()
        {
            vec![
                crate::json_contract::command_next_step(
                    "Inspect blocked global lifecycle scripts",
                    "lpm approve-scripts --global --list",
                ),
                crate::json_contract::command_next_step(
                    &format!("Approve blocked scripts for {}", out.name),
                    "lpm approve-scripts --global",
                ),
                crate::json_contract::command_next_step(
                    &format!("Rebuild {} to execute approved scripts", out.name),
                    &format!("lpm global rebuild {}", out.name),
                ),
            ]
        } else {
            Vec::new()
        };
        let mut body = serde_json::json!({
            "success": true,
            "status": out.status.as_str(),
            "package": out.name,
            "version": out.version,
            "saved_spec": out.saved_spec,
            "source": out.source,
            "commands": out.commands,
            "aliases": out.aliases,
            "pending_commands": out.pending_commands,
            "blocked_count": blocked_packages.len(),
            "blocked_packages": blocked_json,
            "install_root": out.install_root.display().to_string(),
            "path_hint": {
                "bin_dir": hint.bin_dir.display().to_string(),
                "on_path": hint.on_path,
                "marker_already_present": hint.marker_already_present,
                "banner_printed": hint.banner_printed,
            },
            "next_steps": next_steps,
        });
        if let Some(security) = firewall_bypassed.security_json() {
            body["security"] = security;
        }
        crate::commands::install_host::attach_dependency_skills(&mut body, skills);
        println!("{}", serde_json::to_string_pretty(&body).unwrap());
        return;
    }
    let name_safe = sanitize_for_terminal(&out.name);
    let version_safe = sanitize_for_terminal(&out.version);
    let saved_spec_safe = sanitize_for_terminal(&out.saved_spec);
    if out.status == GlobalInstallStatus::PendingScriptReview {
        output::warn_line(crate::install_ui::terminal_line!(
            "Installed {}@{} (saved as {}, pending script review)",
            install_ui::bold(&name_safe),
            install_ui::dim(&version_safe),
            install_ui::dim(&saved_spec_safe)
        ));
        if !out.pending_commands.is_empty() {
            let pending_safe: Vec<String> = out
                .pending_commands
                .iter()
                .map(|c| sanitize_for_terminal(c))
                .collect();
            output::info(&format!(
                "Command{} awaiting script approval & rebuild (not yet on PATH): {}",
                if out.pending_commands.len() == 1 {
                    ""
                } else {
                    "s"
                },
                pending_safe.join(", ")
            ));
        }
        crate::dependency_skills::print_report(skills);
        return;
    }
    output::success_line(crate::install_ui::terminal_line!(
        "Installed {}@{} (saved as {})",
        install_ui::bold(&name_safe),
        install_ui::dim(&version_safe),
        install_ui::dim(&saved_spec_safe)
    ));
    let mut exposed: Vec<String> = out
        .commands
        .iter()
        .map(|c| sanitize_for_terminal(c))
        .collect();
    for (alias_name, declared_bin) in &out.aliases {
        exposed.push(format!(
            "{} (alias for {})",
            sanitize_for_terminal(alias_name),
            sanitize_for_terminal(declared_bin)
        ));
    }
    if !exposed.is_empty() {
        output::info(&format!(
            "Exposed command{} on PATH: {}",
            if exposed.len() == 1 { "" } else { "s" },
            exposed.join(", ")
        ));
    }
    crate::dependency_skills::print_report(skills);
    // The banner (if any) was printed by `maybe_show_path_hint` BEFORE
    // we got here. We don't re-emit anything in human mode; the hint
    // is its own block of output. Leaving this comment so future
    // refactors don't accidentally double-print.
}

/// emit a post-install banner if the new install root's
/// per-install `build-state.json` surfaces packages not covered by the
/// global trust list. Mirrors the project-level
/// `install::run`'s post-install security summary (which is suppressed
/// for globals via `no_security_summary: true`).
///
/// Silent in JSON mode — JSON consumers already see `blocked_packages`
/// and `next_steps` in `print_success`'s structured output, so JSON stays quiet.
pub(super) fn emit_post_install_blocked_warning(
    root: &LpmRoot,
    prep: &PrepResult,
    out: &CommitOutput,
    json_output: bool,
) {
    if json_output {
        return;
    }
    let Some(state) = crate::build_state::read_build_state(&prep.install_root) else {
        return;
    };
    if state.blocked_packages.is_empty() {
        return;
    }
    let trust = match lpm_global::trusted_deps::read_for(root) {
        Ok(t) => t,
        Err(e) => {
            tracing::debug!("emit_post_install_blocked_warning: reading global trust: {e}");
            return;
        }
    };
    let remaining: Vec<&crate::build_state::BlockedPackage> = state
        .blocked_packages
        .iter()
        .filter(|b| {
            !matches!(
                trust.matches_strict(
                    &b.name,
                    &b.version,
                    b.integrity.as_deref(),
                    b.script_hash.as_deref(),
                ),
                lpm_global::GlobalTrustMatch::Strict
            )
        })
        .collect();
    if remaining.is_empty() {
        return;
    }

    eprintln!();
    output::warn_line(crate::install_ui::terminal_line!(
        "{} package{} in this global install have lifecycle scripts blocked pending review.",
        install_ui::bold(&remaining.len().to_string()),
        if remaining.len() == 1 { "" } else { "s" },
    ));
    let preview: Vec<String> = remaining
        .iter()
        .take(5)
        .map(|b| {
            format!(
                "{}@{}",
                sanitize_for_terminal(&b.name),
                sanitize_for_terminal(&b.version)
            )
        })
        .collect();
    if !preview.is_empty() {
        output::info(&format!(
            "   {}{}",
            preview.join(", "),
            if remaining.len() > preview.len() {
                format!(", +{} more", remaining.len() - preview.len())
            } else {
                String::new()
            }
        ));
    }
    let name_safe = sanitize_for_terminal(&out.name);
    output::info(&format!(
        "   Run `lpm approve-scripts --global` to review and approve, then `lpm global rebuild {name_safe}`."
    ));
    eprintln!();
}
