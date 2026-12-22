//! Shared write-time schema verification, value-free error mapping, and
//! fallback-break reporting for `lpm env set`, `lpm env import`, and
//! `lpm env override set`.

use std::path::Path;

use lpm_common::{
    CONFIG_FILE_SIZE_CAP_BYTES, ENV_PAYLOAD_CHANGED, ENV_SOURCE_CHANGED,
    ENV_WRITE_VALIDATION_FAILED, EnvWriteValidationErrorContext, EnvWriteValidationProblem,
    LpmError,
};
use lpm_env::ValidationErrorKind;
use lpm_runner::lpm_json::LpmJsonConfig;
use sha2::{Digest, Sha256};

use lpm_cli_ui::{install_ui, output};

/// Captures the exact `lpm.json` state (including absence and non-schema fields
/// such as environment aliases) before reading user input so concurrent config
/// edits abort the write under the lock.
pub(super) struct ManifestWriteSnapshot {
    root_digest: Option<[u8; 32]>,
}

impl ManifestWriteSnapshot {
    pub(super) fn from_config(config: Option<&LpmJsonConfig>) -> Self {
        Self {
            root_digest: config.and_then(|c| c.root_content_digest),
        }
    }

    pub(super) fn verify(
        &self,
        project_dir: &Path,
        config: Option<&LpmJsonConfig>,
    ) -> Result<(), String> {
        let path = project_dir.join("lpm.json");
        let snapshot = config.and_then(|c| c.env_schema_resolution.as_deref());
        match lpm_common::read_text_file_capped(&path, CONFIG_FILE_SIZE_CAP_BYTES) {
            Ok(content) => {
                let actual: [u8; 32] = Sha256::digest(content.as_bytes()).into();
                if self.root_digest != Some(actual) {
                    return Err("env.source_changed at lpm.json".to_owned());
                }
                if let Some(snapshot) = snapshot {
                    if !snapshot.matches_root_content(content.as_bytes()) {
                        return Err("env.source_changed at lpm.json".to_owned());
                    }
                    snapshot
                        .verify_dependencies()
                        .map_err(|error| error.to_string())?;
                }
                if let Some(meta) = config.and_then(|c| c.env_contract_origins.as_ref()) {
                    meta.verify_dependency_schemas()?;
                }
                Ok(())
            }
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                if self.root_digest.is_some() || snapshot.is_some() {
                    return Err("env.source_changed at lpm.json".to_owned());
                }
                if let Some(meta) = config.and_then(|c| c.env_contract_origins.as_ref()) {
                    meta.verify_dependency_schemas()?;
                }
                Ok(())
            }
            Err(_) => Err("env.source_changed at lpm.json".to_owned()),
        }
    }
}

/// Converts a `lpm_vault::ValidatedWriteError` into a value-free `LpmError`.
pub(super) fn map_validated_write_error(
    error: lpm_vault::ValidatedWriteError,
    env_label: &str,
    personal_override: bool,
) -> LpmError {
    match error {
        lpm_vault::ValidatedWriteError::Validation(preview) => {
            let problems: Vec<EnvWriteValidationProblem> = preview
                .blocking
                .iter()
                .map(|problem| to_common_problem(problem, env_label, personal_override))
                .collect();
            let message = format_blocking_summary(env_label, &problems);
            LpmError::EnvWriteValidation(Box::new(EnvWriteValidationErrorContext {
                code: ENV_WRITE_VALIDATION_FAILED,
                environment: env_label.to_owned(),
                message,
                personal_override,
                problems,
            }))
        }
        lpm_vault::ValidatedWriteError::SourceChanged(detail) => {
            LpmError::EnvWriteValidation(Box::new(EnvWriteValidationErrorContext {
                code: ENV_SOURCE_CHANGED,
                environment: env_label.to_owned(),
                message: format!(
                    "schema configuration changed before saving ({detail}); nothing was stored"
                ),
                personal_override,
                problems: Vec::new(),
            }))
        }
        lpm_vault::ValidatedWriteError::PayloadChanged(detail) => {
            LpmError::EnvWriteValidation(Box::new(EnvWriteValidationErrorContext {
                code: ENV_PAYLOAD_CHANGED,
                environment: env_label.to_owned(),
                message: detail,
                personal_override,
                problems: Vec::new(),
            }))
        }
        lpm_vault::ValidatedWriteError::Storage(message) => {
            lpm_runner::dotenv::vault_error(LpmError::Env)(message)
        }
    }
}

fn to_common_problem(
    problem: &lpm_env::WritePreviewProblem,
    env_label: &str,
    personal_override: bool,
) -> EnvWriteValidationProblem {
    let code = lpm_env_source::declaration_code(&problem.error.kind).to_owned();
    let message = problem.error.format_without_value();
    let mut format = None;
    let mut constraint = None;
    let mut group = None;
    let mut mode = None;
    match &problem.error.kind {
        ValidationErrorKind::InvalidFormat { expected, .. } => {
            format = serde_json::to_value(expected)
                .ok()
                .and_then(|v| v.as_str().map(ToOwned::to_owned));
        }
        ValidationErrorKind::ConstraintViolation { constraint: c, .. } => {
            constraint = Some((*c).to_owned());
        }
        ValidationErrorKind::GroupViolation {
            group: g, mode: m, ..
        } => {
            group = Some(g.clone());
            mode = serde_json::to_value(m)
                .ok()
                .and_then(|v| v.as_str().map(ToOwned::to_owned));
        }
        _ => {}
    }
    EnvWriteValidationProblem {
        key: problem.error.key.clone(),
        environment: env_label.to_owned(),
        code,
        message,
        format,
        constraint,
        group,
        mode,
        personal_override: personal_override || problem.personal_override,
    }
}

fn format_blocking_summary(env_label: &str, problems: &[EnvWriteValidationProblem]) -> String {
    match problems {
        [] => format!("cannot save to '{env_label}': schema validation failed"),
        [only] => format!("cannot save to '{env_label}': {}", only.message),
        many => {
            let mut out = format!(
                "cannot save to '{env_label}': {} validation errors:",
                many.len()
            );
            for problem in many {
                out.push_str("\n  - ");
                out.push_str(&problem.message);
            }
            out
        }
    }
}

/// Prints a non-blocking warning when the first write to a named environment
/// stops inheriting keys from `default`.
pub(super) fn warn_fallback_dropped(env_label: &str, dropped_keys: &[String]) {
    if dropped_keys.is_empty() {
        return;
    }
    const MAX_LISTED: usize = 5;
    let listed: String = if dropped_keys.len() <= MAX_LISTED {
        dropped_keys.join(", ")
    } else {
        let remaining = dropped_keys.len() - MAX_LISTED;
        format!(
            "{}, and {remaining} more",
            dropped_keys[..MAX_LISTED].join(", ")
        )
    };
    let noun = if dropped_keys.len() == 1 {
        "key"
    } else {
        "keys"
    };
    output::warn_line(install_ui::terminal_line!(
        "{} now has its own values and no longer inherits {} {} from default ({})",
        install_ui::bold(env_label),
        dropped_keys.len(),
        noun,
        listed,
    ));
}
