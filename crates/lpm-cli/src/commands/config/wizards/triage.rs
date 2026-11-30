use super::prelude::*;

const PRIVACY_LINE: &str = "Choosing a cloud advisor sends the package's lifecycle script text for review;      local advisors keep review on this machine.";

pub(in crate::commands::config) async fn run_triage_wizard(
    config_path: &std::path::Path,
    set: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    if let Some(v) = set {
        if !TRIAGE_ADVISOR_VALUES.contains(&v) {
            return Err(LpmError::Config(format!(
                "invalid triage-advisor '{v}'; must be one of: {}",
                TRIAGE_ADVISOR_VALUES.join(" | ")
            )));
        }
        persist_string(config_path, TRIAGE_ADVISOR_KEY, v).await?;
        announce_set(TRIAGE_ADVISOR_KEY, v, json_output);
        print_triage_advisor_followup(json_output);
        return Ok(());
    }

    if !std::io::stdin().is_terminal() {
        return Err(LpmError::Config(
            "lpm config triage requires a TTY; use `--set none|claude-cli|codex|ollama` instead"
                .to_string(),
        ));
    }

    // Cross-prompt: triage-advisor is inert unless script-policy = triage.
    let current_policy = read_string_value(config_path, SCRIPT_POLICY_KEY)?
        .filter(|value| SCRIPT_POLICY_VALUES.contains(&value.as_str()))
        .unwrap_or_else(|| "deny".to_string());
    let switch_policy = if current_policy != "triage" {
        println!();
        println!(
            "{}",
            crate::install_ui::terminal_line!(
                "  {}: triage advisor only applies when script-policy = \"triage\". Current policy: {}.",
                install_ui::cyan("note"),
                install_ui::yellow(&current_policy)
            )
        );
        let switch =
            cliclack::confirm(r#"Switch script-policy to "triage" when this choice is saved?"#)
                .initial_value(false)
                .interact()
                .map_err(prompt_err)?;
        if !switch {
            println!(
                "{}",
                crate::install_ui::terminal_line!(
                    "  Leaving script-policy at {}. The triage-advisor value will be saved but stay inert until you switch policy.",
                    install_ui::yellow(&current_policy)
                )
            );
        }
        switch
    } else {
        false
    };

    // Detect available providers in parallel. Strict for Ollama
    // (binary + HTTP probe); `which`-style for the CLI providers.
    let reports = lpm_triage_advisor::probe_all().await;
    let detected: Vec<&lpm_triage_advisor::ProbeReport> =
        reports.iter().filter(|r| r.is_available()).collect();

    println!();
    println!("  {PRIVACY_LINE}");
    if detected.is_empty() {
        println!();
        println!(
            "  {}: no advisors detected on this machine (`claude` / `codex` / `ollama` \
             not on PATH or ollama daemon not running). You can still pick \"none\".",
            "note".cyan()
        );
    }

    // Build menu: detected first, then "none". Unavailable providers
    // are deliberately not listed (t3code's pattern — don't show
    // options the user can't pick).
    let mut sel = cliclack::select("Pick a triage advisor for amber-tier scripts:");
    for r in &detected {
        let (label, hint) = match r.provider {
            lpm_triage_advisor::Provider::Ollama => ("ollama", "local, no cloud egress"),
            lpm_triage_advisor::Provider::ClaudeCli => ("claude-cli", "cloud"),
            lpm_triage_advisor::Provider::Codex => ("codex", "cloud"),
        };
        sel = sel.item(r.provider.slug(), label, hint);
    }
    sel = sel.item("none", "none", "Layers 1-3 only (portable triage)");
    // Default to the first detected provider when available, else "none".
    let initial = detected.first().map_or("none", |r| r.provider.slug());
    let chosen_slug: &str = sel.initial_value(initial).interact().map_err(prompt_err)?;

    // Test-invoke when a real provider is chosen. Distinguish
    // EnvironmentNotReady (recoverable → save anyway) from
    // IntegrationFailure (block save per the locked contract).
    if let Some(provider) = lpm_triage_advisor::Provider::from_slug(chosen_slug) {
        match test_invoke_provider(provider).await {
            Ok(_) => println!("  {} test invoke OK", provider.slug().green()),
            Err(lpm_triage_advisor::AdvisorFailure::EnvironmentNotReady(msg)) => {
                println!(
                    "  {}: the advisor binary is present but didn't return a verdict ({msg})",
                    "environment not ready".yellow(),
                );
                let save = cliclack::confirm(
                    "Save this choice anyway? `lpm install` will degrade to no-advisor \
                     for any run where this provider isn't ready and print one warning; \
                     install never fails because the advisor failed.",
                )
                .initial_value(false)
                .interact()
                .map_err(prompt_err)?;
                if !save {
                    return Err(LpmError::ConfirmationDeclined(
                        "Aborted. No config change.".into(),
                    ));
                }
            }
            Err(lpm_triage_advisor::AdvisorFailure::IntegrationFailure(msg)) => {
                return Err(LpmError::Registry(format!(
                    "advisor integration failure (no save): {msg}"
                )));
            }
        }
    }

    update_config(config_path, |config| {
        if switch_policy {
            let requested = crate::script_policy_config::ScriptPolicy::Triage;
            crate::security_floor::reject_looser_script_policy_write(config, requested)?;
            crate::security_approval::authorize_persistent_script_policy(
                requested,
                json_output,
                "lpm config scripts --set triage",
            )?;
            config.table_mut().insert(
                SCRIPT_POLICY_KEY.to_string(),
                toml::Value::String("triage".to_string()),
            );
        }
        config.table_mut().insert(
            TRIAGE_ADVISOR_KEY.to_string(),
            toml::Value::String(chosen_slug.to_string()),
        );
        Ok(((), true))
    })
    .await?;
    if switch_policy {
        announce_set(SCRIPT_POLICY_KEY, "triage", json_output);
    }
    announce_set(TRIAGE_ADVISOR_KEY, chosen_slug, json_output);
    print_triage_advisor_followup(json_output);
    Ok(())
}

async fn test_invoke_provider(
    provider: lpm_triage_advisor::Provider,
) -> Result<lpm_triage_advisor::AdvisorVerdict, lpm_triage_advisor::AdvisorFailure> {
    use lpm_triage_advisor::{Advisor, ClaudeCliAdapter, CodexAdapter, OllamaAdapter};
    let adapter: Box<dyn Advisor> = match provider {
        lpm_triage_advisor::Provider::ClaudeCli => Box::new(ClaudeCliAdapter),
        lpm_triage_advisor::Provider::Codex => Box::new(CodexAdapter),
        lpm_triage_advisor::Provider::Ollama => Box::new(OllamaAdapter::default()),
    };
    adapter.test_invoke().await
}

pub(in crate::commands::config) fn print_triage_advisor_followup(json_output: bool) {
    if json_output {
        return;
    }
    println!(
        "  {}: `lpm install` preflights the advisor once per run. If it's \
         unavailable, the install degrades to no-advisor with one warning \
         and never fails on the advisor. The advisor only promotes amber \
         packages it returns Approve for, and the approval is ephemeral \
         (no persistent trust entry).",
        "note".cyan()
    );
}
