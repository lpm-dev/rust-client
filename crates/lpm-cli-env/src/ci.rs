use std::collections::HashSet;
use std::path::Path;

use lpm_common::LpmError;

use lpm_cli_ui::install_ui;

pub(super) enum CiEnvDestination<'a> {
    Stdout,
    DotenvFile(&'a str),
}

pub(super) fn emit_project_env_for_ci(
    project_dir: &Path,
    env_mode: Option<&str>,
    destination: CiEnvDestination<'_>,
    allow_missing_env: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let format = match destination {
        CiEnvDestination::Stdout => detect_ci_format(),
        CiEnvDestination::DotenvFile(_) => lpm_env::PrintFormat::Dotenv,
    };
    let (resolved_env, config) = super::local::resolve_env_from_flag(env_mode, project_dir)?;
    let composed = lpm_runner::dotenv::load_project_env_with_config_context_and_missing_policy(
        project_dir,
        env_mode,
        config.as_ref(),
        lpm_env::EnvStage::Ci,
        None,
        lpm_runner::dotenv::OverridePolicy::Exclude,
        Some(allow_missing_env),
    )?;
    let env_label = if env_mode.is_none() {
        composed
            .values_environment()
            .or(resolved_env.as_deref())
            .unwrap_or("default")
            .to_owned()
    } else {
        resolved_env.as_deref().unwrap_or("default").to_owned()
    };
    let schema = config
        .as_ref()
        .and_then(|config| config.env_schema.as_ref());
    let secret_keys: HashSet<String> = schema
        .map(|schema| {
            schema
                .vars
                .iter()
                .filter_map(|(key, rule)| rule.secret.then_some(key.clone()))
                .collect()
        })
        .unwrap_or_default();
    let (output, emitted_count, omitted_hidden_count) = if composed.protection().is_protected() {
        let brokered_env = composed.values_environment().unwrap_or(&env_label);
        let out = super::protection::format_protected_env_output(
            composed.vars(),
            composed.protection(),
            composed.brokered(),
            brokered_env,
            |key, value| composed.is_value_hidden(key, value),
            schema,
            lpm_env::EvalContext {
                environment: &env_label,
                stage: lpm_env::EnvStage::Ci,
                service: None,
            },
            None,
            format,
            &secret_keys,
        )?;
        super::protection::note_omitted_hidden_keys(&out.omitted_keys);
        (out.rendered, out.emitted_count, out.omitted_keys.len())
    } else {
        let env_vars = composed.into_vars();
        let count = env_vars.len();
        (
            lpm_env::try_format_env(&env_vars, format, &secret_keys).map_err(LpmError::Env)?,
            count,
            0,
        )
    };

    match destination {
        CiEnvDestination::Stdout => {
            println!("{output}");
            install_ui::done_untrusted(&format!(
                "Emitted {emitted_count} environment variables for {}",
                ci_format_label(format)
            ));
        }
        CiEnvDestination::DotenvFile(file) => {
            let write = lpm_common::project_secret::write_secret_file(
                project_dir,
                &super::local::invocation_relative(file)?,
                output.as_bytes(),
                lpm_common::project_secret::SecretFileOptions {
                    ignore_file: lpm_common::project_secret::IgnoreFile::RepositoryExclude,
                    on_ignore_failure: lpm_common::project_secret::IgnoreFailure::Refuse,
                    existing: lpm_common::project_secret::Existing::Replace,
                },
            )
            .map_err(LpmError::from)?;
            if json_output {
                let mut payload = serde_json::json!({
                    "success": true,
                    "exported": emitted_count,
                    "to": file,
                    "env": env_label,
                    "warnings": write.warnings,
                });
                if omitted_hidden_count > 0 {
                    payload["omitted_hidden"] = serde_json::json!(omitted_hidden_count);
                }
                println!("{payload}");
                return Ok(());
            }
            super::local::print_secret_file_warnings(&write.warnings);
            install_ui::done_line(lpm_cli_ui::install_ui::terminal_line!(
                "Wrote {} vars to {}",
                install_ui::status_ok(&emitted_count.to_string()),
                install_ui::cyan(file)
            ));
        }
    }

    Ok(())
}

fn ci_format_label(format: lpm_env::PrintFormat) -> &'static str {
    match format {
        lpm_env::PrintFormat::GithubActions => "GitHub Actions",
        lpm_env::PrintFormat::Dotenv => "dotenv",
        _ => "generic CI",
    }
}

fn detect_ci_format() -> lpm_env::PrintFormat {
    if std::env::var("GITHUB_ACTIONS").is_ok() {
        lpm_env::PrintFormat::GithubActions
    } else if std::env::var("VERCEL").is_ok() {
        lpm_env::PrintFormat::Dotenv
    } else {
        lpm_env::PrintFormat::Shell
    }
}
