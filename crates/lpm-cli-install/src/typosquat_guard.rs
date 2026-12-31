use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use lpm_common::{LpmError, TyposquatErrorContext, TyposquatErrorFinding};
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, Value};

const ENV_TYPOSQUAT_GUARD: &str = "LPM_TYPOSQUAT_GUARD";
const SINGLE_FINDING_DEFAULT_CHOICE: TyposquatChoice = TyposquatChoice::Cancel;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TyposquatChoice {
    InstallSuggestion,
    Allow,
    Cancel,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AllowAllChoice {
    Allow,
    Cancel,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TyposquatSource<'a> {
    CliArg,
    Manifest { path: &'a Path },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardedPackageSpecs {
    pub specs: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct GuardFinding {
    arg_index: Option<usize>,
    is_source_spec: bool,
    package: String,
    similar_to: String,
    technique: String,
    source: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TyposquatEnvValue {
    On,
    Off,
    Invalid,
}

#[derive(Debug, Default)]
struct TyposquatGuardRuntime {
    disabled: bool,
    managed_policy_path: Option<String>,
    managed_allow: Vec<AllowEntry>,
}

impl TyposquatGuardRuntime {
    fn is_managed(&self) -> bool {
        self.managed_policy_path.is_some()
    }

    fn policy(&self, project_dir: &Path) -> Result<TyposquatPolicy, LpmError> {
        if self.is_managed() {
            return Ok(TyposquatPolicy {
                allow: self.managed_allow.clone(),
            });
        }
        let mut policy = TyposquatPolicy::load(project_dir)?;
        policy.allow.extend(self.managed_allow.iter().cloned());
        Ok(policy)
    }
}

#[derive(Debug, Default)]
struct TyposquatPolicy {
    allow: Vec<AllowEntry>,
}

#[derive(Clone, Debug)]
struct AllowEntry {
    package: String,
    similar_to: Option<String>,
}

pub fn guard_prepared_package_specs(
    project_dir: &Path,
    packages: &[crate::save_spec::PreparedPackageSpec],
    install_roots: &[PathBuf],
    yes: bool,
    json_output: bool,
) -> Result<Vec<crate::save_spec::PreparedPackageSpec>, LpmError> {
    if packages
        .iter()
        .all(crate::save_spec::PreparedPackageSpec::is_local_source)
    {
        return Ok(packages.to_vec());
    }
    let runtime = resolve_typosquat_guard_runtime(project_dir, json_output)?;
    if runtime.disabled {
        return Ok(packages.to_vec());
    }
    let policy = runtime.policy(project_dir)?;
    let locked_direct_by_root: Vec<BTreeSet<String>> = install_roots
        .iter()
        .map(|root| locked_direct_names(root))
        .collect();
    let all_raw: Vec<String> = packages.iter().map(|spec| spec.raw.clone()).collect();
    let findings = collect_prepared_findings(packages, &locked_direct_by_root, &policy);

    let reviewed = resolve_findings(
        project_dir,
        &all_raw,
        findings,
        yes,
        json_output,
        ExplicitPromptMode::AllowRewrite,
        runtime.managed_policy_path.as_deref(),
    )?;

    apply_reviewed_specs_to_prepared(packages, reviewed.specs)
}

fn collect_prepared_findings(
    packages: &[crate::save_spec::PreparedPackageSpec],
    locked_direct_by_root: &[BTreeSet<String>],
    policy: &TyposquatPolicy,
) -> Vec<GuardFinding> {
    let mut findings = Vec::new();
    for (arg_index, spec) in packages.iter().enumerate() {
        if spec.is_local_source() {
            continue;
        }
        if locked_in_every_root(&spec.name, locked_direct_by_root) {
            continue;
        }
        if let Some(mut finding) = analyze_name(&spec.name, TyposquatSource::CliArg) {
            if policy.allows(&finding.package, Some(&finding.similar_to)) {
                continue;
            }
            finding.arg_index = Some(arg_index);
            finding.is_source_spec = spec.is_source();
            findings.push(finding);
        }
    }
    findings
}

fn apply_reviewed_specs_to_prepared(
    packages: &[crate::save_spec::PreparedPackageSpec],
    reviewed_specs: Vec<String>,
) -> Result<Vec<crate::save_spec::PreparedPackageSpec>, LpmError> {
    let mut out = packages.to_vec();
    for (slot, updated_raw) in out.iter_mut().zip(reviewed_specs) {
        if slot.raw != updated_raw {
            *slot = crate::save_spec::PreparedPackageSpec::from_registry_spec(&updated_raw)?;
        }
    }
    Ok(out)
}

pub fn guard_explicit_package_specs(
    project_dir: &Path,
    packages: &[String],
    install_roots: &[PathBuf],
    yes: bool,
    json_output: bool,
) -> Result<GuardedPackageSpecs, LpmError> {
    let package_names = parse_package_names(packages)?;
    let runtime = resolve_typosquat_guard_runtime(project_dir, json_output)?;
    if runtime.disabled {
        return Ok(GuardedPackageSpecs {
            specs: packages.to_vec(),
        });
    }
    let policy = runtime.policy(project_dir)?;
    let locked_direct_by_root: Vec<BTreeSet<String>> = install_roots
        .iter()
        .map(|root| locked_direct_names(root))
        .collect();
    let mut findings = Vec::new();

    for (arg_index, name) in package_names.iter().enumerate() {
        if locked_in_every_root(name, &locked_direct_by_root) {
            continue;
        }
        if let Some(mut finding) = analyze_name(name, TyposquatSource::CliArg) {
            if policy.allows(&finding.package, Some(&finding.similar_to)) {
                continue;
            }
            finding.arg_index = Some(arg_index);
            findings.push(finding);
        }
    }

    resolve_findings(
        project_dir,
        packages,
        findings,
        yes,
        json_output,
        ExplicitPromptMode::AllowRewrite,
        runtime.managed_policy_path.as_deref(),
    )
}

#[cfg(test)]
pub fn guard_manifest_direct_dependencies(
    project_dir: &Path,
    manifest_path: &Path,
    pkg: &lpm_workspace::PackageJson,
    json_output: bool,
) -> Result<(), LpmError> {
    guard_manifest_direct_dependencies_in_context(
        project_dir,
        project_dir,
        manifest_path,
        pkg,
        json_output,
    )
}

pub fn guard_manifest_direct_dependencies_in_context(
    project_dir: &Path,
    policy_project_dir: &Path,
    manifest_path: &Path,
    pkg: &lpm_workspace::PackageJson,
    json_output: bool,
) -> Result<(), LpmError> {
    let mut direct_names = BTreeSet::new();
    for dependencies in [
        &pkg.dependencies,
        &pkg.dev_dependencies,
        &pkg.optional_dependencies,
        &pkg.peer_dependencies,
    ] {
        for (local_name, spec) in dependencies {
            validate_package_name(local_name)?;
            if matches!(
                lpm_resolver::Specifier::parse(spec),
                Ok(lpm_resolver::Specifier::File { .. }
                    | lpm_resolver::Specifier::Link { .. }
                    | lpm_resolver::Specifier::Tarball { .. }
                    | lpm_resolver::Specifier::Git { .. }
                    | lpm_resolver::Specifier::Workspace(_))
            ) {
                continue;
            }
            direct_names.insert(registry_name_for_typosquat_analysis(local_name, spec));
        }
    }

    let runtime = resolve_typosquat_guard_runtime(policy_project_dir, json_output)?;
    if runtime.disabled {
        return Ok(());
    }

    let mut findings = Vec::new();
    let policy = runtime.policy(policy_project_dir)?;
    let locked_direct = locked_direct_names(project_dir);
    for name in &direct_names {
        if locked_direct.contains(name.as_ref()) {
            continue;
        }
        if let Some(finding) = analyze_name(
            name,
            TyposquatSource::Manifest {
                path: manifest_path,
            },
        ) {
            if policy.allows(&finding.package, Some(&finding.similar_to)) {
                continue;
            }
            findings.push(finding);
        }
    }

    if findings.is_empty() {
        return Ok(());
    }

    if let Some(policy_path) = runtime.managed_policy_path.as_deref() {
        return Err(managed_typosquat_denied_error(policy_path, findings, None));
    }

    if can_prompt(json_output, false) {
        prompt_allow_manifest_findings(policy_project_dir, &findings)?;
        return Ok(());
    }

    Err(error_context(policy_project_dir, findings, None, false))
}

fn registry_name_for_typosquat_analysis<'a>(local_name: &'a str, spec: &str) -> Cow<'a, str> {
    lpm_resolver::ranges::parse_npm_alias(spec).map_or_else(
        || Cow::Borrowed(local_name),
        |alias| Cow::Owned(alias.target),
    )
}

pub fn validate_package_name(name: &str) -> Result<(), LpmError> {
    if name.is_empty() {
        return Err(LpmError::InvalidPackageName(
            "package name cannot be empty".to_string(),
        ));
    }
    if name.starts_with('-') {
        return Err(LpmError::InvalidPackageName(format!(
            "'{name}' looks like a command-line flag; package names cannot start with '-'"
        )));
    }
    Ok(())
}

fn parse_package_names(packages: &[String]) -> Result<Vec<String>, LpmError> {
    let mut names = Vec::with_capacity(packages.len());
    for spec in packages {
        let (name, _) = crate::save_spec::parse_user_save_intent(spec)?;
        validate_package_name(&name)?;
        names.push(name);
    }
    Ok(names)
}

fn resolve_findings(
    project_dir: &Path,
    specs: &[String],
    findings: Vec<GuardFinding>,
    yes: bool,
    json_output: bool,
    prompt_mode: ExplicitPromptMode,
    managed_policy_path: Option<&str>,
) -> Result<GuardedPackageSpecs, LpmError> {
    if findings.is_empty() {
        return Ok(GuardedPackageSpecs {
            specs: specs.to_vec(),
        });
    }

    let suggested_command = suggested_command(specs, &findings);
    if can_prompt(json_output, yes) {
        return prompt_explicit_findings(
            project_dir,
            specs,
            &findings,
            prompt_mode,
            managed_policy_path,
        );
    }

    if let Some(policy_path) = managed_policy_path {
        return Err(managed_typosquat_denied_error(
            policy_path,
            findings,
            suggested_command,
        ));
    }

    Err(error_context(
        project_dir,
        findings,
        suggested_command,
        false,
    ))
}

#[derive(Clone, Copy)]
enum ExplicitPromptMode {
    AllowRewrite,
}

fn can_prompt(json_output: bool, yes: bool) -> bool {
    !json_output
        && !yes
        && !crate::install_state::ci_env_is_truthy()
        && std::io::stdin().is_terminal()
}

pub fn parse_typosquat_env_value(value: Option<&str>) -> Option<TyposquatEnvValue> {
    let raw = value?.trim();
    if raw.is_empty() {
        return None;
    }
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "enabled" => Some(TyposquatEnvValue::On),
        "0" | "false" | "no" | "off" | "disabled" => Some(TyposquatEnvValue::Off),
        _ => Some(TyposquatEnvValue::Invalid),
    }
}

#[cfg(test)]
fn typosquat_guard_disabled(project_dir: &Path, json_output: bool) -> Result<bool, LpmError> {
    Ok(resolve_typosquat_guard_runtime(project_dir, json_output)?.disabled)
}

pub(crate) fn authorize_typosquat_guard_runtime_with_effective(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    global: &lpm_cli_config::GlobalConfig,
    project_dir: &Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let _ = resolve_typosquat_guard_runtime_with_effective(
        effective,
        global,
        project_dir,
        json_output,
    )?;
    Ok(())
}

fn resolve_typosquat_guard_runtime(
    project_dir: &Path,
    json_output: bool,
) -> Result<TyposquatGuardRuntime, LpmError> {
    let global = lpm_cli_config::GlobalConfig::load_checked()?;
    let effective = crate::security_approval::load_effective_authorized_posture()?;
    resolve_typosquat_guard_runtime_with_effective(&effective, &global, project_dir, json_output)
}

fn resolve_typosquat_guard_runtime_with_effective(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    global: &lpm_cli_config::GlobalConfig,
    project_dir: &Path,
    json_output: bool,
) -> Result<TyposquatGuardRuntime, LpmError> {
    use crate::security_approval::{AuthorityDecision, AuthorityFloors};
    use lpm_cli_config::TyposquatGuardSelection;

    if let Some(policy) = effective.managed_policy.as_ref() {
        crate::security_approval::emit_managed_policy_warnings_once(policy, json_output);
    }
    let force_security_floor = crate::security_floor::force_security_floor_enabled(global);

    let managed_mode = effective.managed_floors.typosquat_guard;
    let managed_enabled = matches!(managed_mode, Some(TyposquatGuardSelection::On));
    let managed_policy_path = managed_enabled.then(|| {
        effective
            .managed_policy
            .as_ref()
            .map_or_else(|| "managed-policy".to_string(), |p| p.path.clone())
    });
    let managed_allow: Vec<AllowEntry> = effective
        .managed_floors
        .typosquat_allow
        .iter()
        .map(|entry| AllowEntry {
            package: entry.package.clone(),
            similar_to: entry.similar_to.clone(),
        })
        .collect();

    let env_raw = std::env::var(ENV_TYPOSQUAT_GUARD).ok();
    let env_value = match parse_typosquat_env_value(env_raw.as_deref()) {
        Some(TyposquatEnvValue::Invalid) => {
            if let Some(raw) = env_raw.as_deref() {
                let trimmed = raw.trim();
                crate::security_approval::record_security_warning(
                    "typosquat_env_invalid",
                    format!(
                        "ignoring invalid {ENV_TYPOSQUAT_GUARD} value `{trimmed}` (typosquat_env_invalid); expected on|1|true|yes|enabled or off|0|false|no|disabled"
                    ),
                    json_output,
                );
            }
            None
        }
        other => other,
    };

    if env_value == Some(TyposquatEnvValue::On) {
        return Ok(TyposquatGuardRuntime {
            disabled: false,
            managed_policy_path,
            managed_allow,
        });
    }

    if env_value == Some(TyposquatEnvValue::Off) && managed_enabled {
        let path = managed_policy_path.unwrap_or_else(|| "managed-policy".to_string());
        return Err(crate::security_approval::managed_policy_denied_error(
            path,
            lpm_cli_config::TYPOSQUAT_GUARD_KEY,
            "on",
            "off",
            format!(
                "managed security policy keeps `{}` enabled; {ENV_TYPOSQUAT_GUARD}=off cannot disable it.",
                lpm_cli_config::TYPOSQUAT_GUARD_KEY
            ),
            Some(ENV_TYPOSQUAT_GUARD.to_string()),
        ));
    }

    let config_selection = global.get_typosquat_guard_mode();
    let invalid_config_present = config_selection.is_none()
        && global
            .get_value(lpm_cli_config::TYPOSQUAT_GUARD_KEY)
            .is_some();

    if let Some(selection) = config_selection {
        crate::security_approval::ensure_runtime_typosquat_guard_config_authorized_with_effective(
            effective,
            project_dir,
            json_output,
            selection,
        )?;
        if selection == TyposquatGuardSelection::On {
            return Ok(TyposquatGuardRuntime {
                disabled: false,
                managed_policy_path,
                managed_allow,
            });
        }
        return Ok(TyposquatGuardRuntime {
            disabled: selection.disables_guard(),
            managed_policy_path,
            managed_allow,
        });
    }

    if invalid_config_present {
        return Ok(TyposquatGuardRuntime {
            disabled: false,
            managed_policy_path,
            managed_allow,
        });
    }

    let floors = AuthorityFloors::new(
        managed_mode,
        effective.approved_posture.typosquat_guard(),
        config_selection,
    );

    if env_value == Some(TyposquatEnvValue::Off) {
        if force_security_floor && !floors.effective_floor().disables_guard() {
            return Ok(TyposquatGuardRuntime {
                disabled: false,
                managed_policy_path,
                managed_allow,
            });
        }
        match floors.evaluate(Some(TyposquatGuardSelection::Off)) {
            AuthorityDecision::ManagedDenied { .. } => {
                let path = managed_policy_path.unwrap_or_else(|| "managed-policy".to_string());
                return Err(crate::security_approval::managed_policy_denied_error(
                    path,
                    lpm_cli_config::TYPOSQUAT_GUARD_KEY,
                    "on",
                    "off",
                    format!(
                        "managed security policy keeps `{}` enabled; {ENV_TYPOSQUAT_GUARD}=off cannot disable it.",
                        lpm_cli_config::TYPOSQUAT_GUARD_KEY
                    ),
                    Some(ENV_TYPOSQUAT_GUARD.to_string()),
                ));
            }
            AuthorityDecision::NeedsUserApproval { .. } => {
                crate::security_approval::ensure_project_unlock(
                    crate::security_approval::ApprovalScope::TyposquatDisable,
                    project_dir,
                    json_output,
                    crate::security_approval::ApprovalSource::EnvVar,
                    "LPM_TYPOSQUAT_GUARD=off weakens suspicious package-name analysis for this project.",
                    None,
                    &[],
                )?;
                return Ok(TyposquatGuardRuntime {
                    disabled: true,
                    managed_policy_path: None,
                    managed_allow: Vec::new(),
                });
            }
            AuthorityDecision::Allow(resolved) => {
                return Ok(TyposquatGuardRuntime {
                    disabled: resolved.disables_guard(),
                    managed_policy_path,
                    managed_allow,
                });
            }
        }
    }

    Ok(TyposquatGuardRuntime {
        disabled: floors.effective_floor().disables_guard(),
        managed_policy_path,
        managed_allow,
    })
}

pub fn typosquat_guard_disabled_from_env_value(value: Option<&str>) -> bool {
    parse_typosquat_env_value(value) == Some(TyposquatEnvValue::Off)
}

fn analyze_name(name: &str, source: TyposquatSource<'_>) -> Option<GuardFinding> {
    let finding = lpm_security::typosquatting::analyze_typosquatting(name)?;
    Some(GuardFinding {
        arg_index: None,
        is_source_spec: false,
        package: name.to_string(),
        similar_to: finding.similar.to_string(),
        technique: finding.technique.as_str().to_string(),
        source: match source {
            TyposquatSource::CliArg => "cli".to_string(),
            TyposquatSource::Manifest { path } => path.display().to_string(),
        },
    })
}

fn apply_single_finding_rewrite(
    specs: &[String],
    finding: &GuardFinding,
) -> Result<(String, Vec<String>), LpmError> {
    let package_idx = finding
        .arg_index
        .filter(|&idx| idx < specs.len())
        .ok_or_else(|| LpmError::Internal("internal typosquat prompt mismatch".to_string()))?;
    let rewritten = rewrite_spec_name(
        &specs[package_idx],
        &finding.package,
        &finding.similar_to,
        finding.is_source_spec,
    );
    let mut updated = specs.to_vec();
    updated[package_idx] = rewritten.clone();
    Ok((rewritten, updated))
}

fn format_suspicious_findings_bullets(findings: &[GuardFinding]) -> Vec<String> {
    findings
        .iter()
        .map(|finding| {
            format!(
                "  - {} -> {}",
                crate::prompt::untrusted(&finding.package),
                crate::prompt::untrusted(&finding.similar_to),
            )
        })
        .collect()
}

fn print_suspicious_findings_summary(findings: &[GuardFinding]) {
    for line in format_suspicious_findings_bullets(findings) {
        lpm_cli_ui::install_ui::detail_untrusted(&line);
    }
}

fn prompt_explicit_findings(
    project_dir: &Path,
    specs: &[String],
    findings: &[GuardFinding],
    _prompt_mode: ExplicitPromptMode,
    managed_policy_path: Option<&str>,
) -> Result<GuardedPackageSpecs, LpmError> {
    if findings.len() == 1 {
        let finding = &findings[0];
        let (rewritten, updated) = apply_single_finding_rewrite(specs, finding)?;
        print_suspicious_findings_summary(findings);
        let mut select = cliclack::select(crate::prompt::untrusted(format!(
            "{} looks like {}",
            finding.package, finding.similar_to
        )))
        .item(
            TyposquatChoice::InstallSuggestion,
            crate::prompt::untrusted(format!("Install {rewritten} instead")),
            "",
        );
        if managed_policy_path.is_none() {
            let allow_label =
                crate::prompt::untrusted(format!("Allow {} in project policy", finding.package));
            select = select.item(
                TyposquatChoice::Allow,
                allow_label,
                "Writes policy.typosquat to lpm.toml",
            );
        }
        let choice = crate::prompt::run_guarded(|| {
            select
                .item(TyposquatChoice::Cancel, "Cancel", "")
                .initial_value(SINGLE_FINDING_DEFAULT_CHOICE)
                .interact()
        })
        .map_err(crate::prompt::prompt_err)?;

        return match choice {
            TyposquatChoice::InstallSuggestion => Ok(GuardedPackageSpecs { specs: updated }),
            TyposquatChoice::Allow => {
                let reason = prompt_allow_reason(&finding.package, &finding.similar_to)?;
                append_allow_entry(project_dir, &finding.package, &finding.similar_to, &reason)?;
                Ok(GuardedPackageSpecs {
                    specs: specs.to_vec(),
                })
            }
            TyposquatChoice::Cancel => {
                if let Some(policy_path) = managed_policy_path {
                    return Err(managed_typosquat_denied_error(
                        policy_path,
                        findings.to_vec(),
                        suggested_command(specs, findings),
                    ));
                }
                Err(error_context(
                    project_dir,
                    findings.to_vec(),
                    suggested_command(specs, findings),
                    true,
                ))
            }
        };
    }

    if let Some(policy_path) = managed_policy_path {
        return Err(managed_typosquat_denied_error(
            policy_path,
            findings.to_vec(),
            suggested_command(specs, findings),
        ));
    }

    print_suspicious_findings_summary(findings);
    let choice = crate::prompt::run_guarded(|| {
        cliclack::select(format!("{} suspicious package names", findings.len()))
            .item(
                AllowAllChoice::Allow,
                "Allow all in project policy",
                "Writes policy.typosquat to lpm.toml",
            )
            .item(AllowAllChoice::Cancel, "Cancel", "")
            .initial_value(AllowAllChoice::Cancel)
            .interact()
    })
    .map_err(crate::prompt::prompt_err)?;

    match choice {
        AllowAllChoice::Allow => {
            for finding in findings {
                let reason = prompt_allow_reason(&finding.package, &finding.similar_to)?;
                append_allow_entry(project_dir, &finding.package, &finding.similar_to, &reason)?;
            }
            Ok(GuardedPackageSpecs {
                specs: specs.to_vec(),
            })
        }
        AllowAllChoice::Cancel => Err(error_context(
            project_dir,
            findings.to_vec(),
            suggested_command(specs, findings),
            true,
        )),
    }
}

fn prompt_allow_manifest_findings(
    project_dir: &Path,
    findings: &[GuardFinding],
) -> Result<(), LpmError> {
    print_suspicious_findings_summary(findings);
    let choice = crate::prompt::run_guarded(|| {
        cliclack::select(format!(
            "{} suspicious direct dependencies in package.json",
            findings.len()
        ))
        .item(
            AllowAllChoice::Allow,
            "Allow in project policy",
            "Writes policy.typosquat to lpm.toml",
        )
        .item(
            AllowAllChoice::Cancel,
            "Cancel",
            "Edit package.json or retry with the intended package",
        )
        .initial_value(AllowAllChoice::Cancel)
        .interact()
    })
    .map_err(crate::prompt::prompt_err)?;

    match choice {
        AllowAllChoice::Allow => {
            for finding in findings {
                let reason = prompt_allow_reason(&finding.package, &finding.similar_to)?;
                append_allow_entry(project_dir, &finding.package, &finding.similar_to, &reason)?;
            }
            Ok(())
        }
        AllowAllChoice::Cancel => Err(error_context(project_dir, findings.to_vec(), None, true)),
    }
}

fn prompt_allow_reason(package: &str, similar_to: &str) -> Result<String, LpmError> {
    let reason: String = crate::prompt::run_guarded(|| {
        cliclack::input(crate::prompt::untrusted(format!(
            "Reason for allowing {package} instead of {similar_to}"
        )))
        .placeholder("Intentional internal package")
        .interact()
    })
    .map_err(crate::prompt::prompt_err)?;
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err(LpmError::ConfirmationDeclined(
            "typosquat allow-list entries require a reason".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn rewrite_spec_name(spec: &str, old_name: &str, new_name: &str, is_source_spec: bool) -> String {
    if is_source_spec || spec == old_name {
        return new_name.to_string();
    }
    spec.strip_prefix(old_name).map_or_else(
        || new_name.to_string(),
        |suffix| format!("{new_name}{suffix}"),
    )
}

fn suggested_command(specs: &[String], findings: &[GuardFinding]) -> Option<String> {
    if findings.is_empty() || specs.is_empty() {
        return None;
    }
    let mut rewritten = specs.to_vec();
    let mut any_rewritten = false;
    for finding in findings {
        let Some(package_idx) = finding.arg_index.filter(|&idx| idx < rewritten.len()) else {
            continue;
        };
        rewritten[package_idx] = rewrite_spec_name(
            &rewritten[package_idx],
            &finding.package,
            &finding.similar_to,
            finding.is_source_spec,
        );
        any_rewritten = true;
    }
    if !any_rewritten {
        return None;
    }
    let quoted: Vec<String> = rewritten
        .iter()
        .map(|spec| crate::security_approval::quote_shell_arg(spec))
        .collect();
    Some(format!("lpm install {}", quoted.join(" ")))
}

fn managed_typosquat_denied_error(
    policy_path: &str,
    findings: Vec<GuardFinding>,
    suggested_command: Option<String>,
) -> LpmError {
    let requested = findings
        .iter()
        .map(|finding| finding.package.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let source = findings.first().map(|finding| finding.source.clone());
    let summary = if findings.len() == 1 {
        let f = &findings[0];
        format!(
            "managed security policy `{policy_path}` blocked suspicious package `{}` (looks like `{}`); ask your administrator to add a `[[typosquat.allow]]` entry if intentional.",
            f.package, f.similar_to
        )
    } else {
        format!(
            "managed security policy `{policy_path}` blocked {} suspicious packages ({requested}); ask your administrator to add `[[typosquat.allow]]` entries if intentional.",
            findings.len()
        )
    };
    LpmError::ManagedPolicyDenied(Box::new(lpm_common::ManagedPolicyDeniedContext {
        message: summary,
        policy_path: policy_path.to_string(),
        control: lpm_cli_config::TYPOSQUAT_GUARD_KEY.to_string(),
        enforced: "on".to_string(),
        requested,
        source,
        findings: findings
            .into_iter()
            .map(|finding| TyposquatErrorFinding {
                package: finding.package,
                similar_to: finding.similar_to,
                technique: finding.technique,
                source: finding.source,
            })
            .collect(),
        suggested_command,
    }))
}

fn error_context(
    project_dir: &Path,
    findings: Vec<GuardFinding>,
    suggested_command: Option<String>,
    cancelled: bool,
) -> LpmError {
    let allow_example = findings
        .first()
        .map_or_else(default_allow_example, allow_example_for_finding);

    LpmError::TyposquatSuspected(Box::new(TyposquatErrorContext {
        findings: findings
            .into_iter()
            .map(|finding| TyposquatErrorFinding {
                package: finding.package,
                similar_to: finding.similar_to,
                technique: finding.technique,
                source: finding.source,
            })
            .collect(),
        config_path: typosquat_policy_target_dir(project_dir)
            .join("lpm.toml")
            .display()
            .to_string(),
        allow_example,
        suggested_command,
        cancelled,
    }))
}

fn allow_example_for_finding(finding: &GuardFinding) -> String {
    allow_example(&finding.package, &finding.similar_to)
}

fn default_allow_example() -> String {
    allow_example("axois", "axios")
}

fn allow_example(package: &str, similar_to: &str) -> String {
    format!(
        "[[policy.typosquat.allow]]\npackage = {}\nsimilar-to = {}\nreason = \"Intentional package\"",
        Value::from(package),
        Value::from(similar_to)
    )
}

fn locked_in_every_root(name: &str, roots: &[BTreeSet<String>]) -> bool {
    !roots.is_empty() && roots.iter().all(|locked| locked.contains(name))
}

pub fn locked_direct_names(project_dir: &Path) -> BTreeSet<String> {
    let Ok(lockfile) =
        crate::commands::install::workspace_lockfile::read_project_metadata_shared(project_dir)
    else {
        return BTreeSet::new();
    };
    let Some(importer) = lockfile.importers.get(".") else {
        return BTreeSet::new();
    };

    let mut names = BTreeSet::new();
    for dependencies in [
        &importer.dependencies,
        &importer.dev_dependencies,
        &importer.optional_dependencies,
        &importer.peer_dependencies,
    ] {
        names.extend(dependencies.iter().map(|(local_name, spec)| {
            registry_name_for_typosquat_analysis(local_name, spec).into_owned()
        }));
    }
    names
}

fn workspace_root_respects_home_boundary(project_dir: &Path, workspace_root: &Path) -> bool {
    let Some(home) = dirs::home_dir() else {
        return true;
    };
    let canon_home = home.canonicalize().unwrap_or(home);
    let canon_ws = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let canon_proj = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf());
    if canon_proj == canon_home {
        return true;
    }
    !canon_home.starts_with(&canon_ws)
}

fn owning_workspace_root_for_policy(project_dir: &Path) -> Option<PathBuf> {
    let ws = crate::workspace_discovery_cache::find_project_workspace(project_dir)
        .ok()
        .flatten()?;
    if !ws.declared
        || lpm_workspace::is_same_directory(&ws.root, project_dir)
        || !workspace_root_respects_home_boundary(project_dir, &ws.root)
    {
        return None;
    }
    Some(ws.root)
}

fn typosquat_policy_target_dir(project_dir: &Path) -> PathBuf {
    owning_workspace_root_for_policy(project_dir).unwrap_or_else(|| project_dir.to_path_buf())
}

impl TyposquatPolicy {
    fn load(project_dir: &Path) -> Result<Self, LpmError> {
        let path = project_dir.join("lpm.toml");
        let mut policy = Self::load_from_file(&path)?;
        if let Some(ws_root) = owning_workspace_root_for_policy(project_dir) {
            if !policy.allow.is_empty() {
                lpm_cli_config::project_config::warn_deprecated_member_lpm_toml(&path, &ws_root);
            }
            let ws_policy = Self::load_from_file(&ws_root.join("lpm.toml"))?;
            policy.allow.extend(ws_policy.allow);
        }
        Ok(policy)
    }

    fn load_from_file(path: &Path) -> Result<Self, LpmError> {
        let Some(table) = lpm_cli_config::project_config::load_project_toml_table(path)? else {
            return Ok(Self::default());
        };
        let parsed = toml::Value::Table(table);
        let mut policy = Self::default();

        let mut section = &parsed;
        for key in ["policy", "typosquat"] {
            let Some(value) = section.get(key) else {
                return Ok(policy);
            };
            if !value.is_table() {
                return Err(LpmError::Config(format!(
                    "{}: `policy.typosquat` sections must be TOML tables",
                    path.display()
                )));
            }
            section = value;
        }
        let typosquat = section;
        let Some(allow) = typosquat.get("allow") else {
            return Ok(policy);
        };
        let Some(entries) = allow.as_array() else {
            return Err(LpmError::Config(format!(
                "{}: `policy.typosquat.allow` must be an array of tables",
                path.display()
            )));
        };

        for entry in entries {
            let package = entry
                .get("package")
                .and_then(toml::Value::as_str)
                .ok_or_else(|| {
                    LpmError::Config(format!(
                        "{}: each `policy.typosquat.allow` entry needs `package`",
                        path.display()
                    ))
                })?;
            if validate_package_name(package).is_err() || package.chars().any(char::is_whitespace) {
                return Err(LpmError::Config(format!(
                    "{}: `policy.typosquat.allow.package` must be a nonempty package name",
                    path.display()
                )));
            }
            let reason = entry
                .get("reason")
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .trim();
            if reason.is_empty() {
                return Err(LpmError::Config(format!(
                    "{}: `policy.typosquat.allow` entry for `{package}` needs a non-empty `reason`",
                    path.display()
                )));
            }
            if entry.get("similar-to").is_some() && entry.get("similar_to").is_some() {
                return Err(LpmError::Config(format!(
                    "{}: use only one of `similar-to` or `similar_to` in `policy.typosquat.allow`",
                    path.display()
                )));
            }
            let similar_to = entry
                .get("similar-to")
                .or_else(|| entry.get("similar_to"))
                .map(|value| {
                    value.as_str().map(str::to_string).ok_or_else(|| {
                        LpmError::Config(format!(
                            "{}: `policy.typosquat.allow.similar-to` must be a string when present",
                            path.display()
                        ))
                    })
                })
                .transpose()?;
            policy.allow.push(AllowEntry {
                package: package.to_string(),
                similar_to,
            });
        }

        Ok(policy)
    }

    fn allows(&self, package: &str, similar_to: Option<&str>) -> bool {
        self.allow.iter().any(|entry| {
            entry.package == package
                && match (&entry.similar_to, similar_to) {
                    (Some(configured), Some(actual)) => configured == actual,
                    (Some(_), None) => false,
                    (None, _) => true,
                }
        })
    }
}

fn append_allow_entry(
    project_dir: &Path,
    package: &str,
    similar_to: &str,
    reason: &str,
) -> Result<(), LpmError> {
    let target_dir = typosquat_policy_target_dir(project_dir);
    let path = target_dir.join("lpm.toml");
    let raw = match lpm_common::read_text_file_capped_nofollow(
        &path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => String::new(),
        Err(error) => return Err(LpmError::Config(error.to_string())),
    };
    let mut doc = raw
        .parse::<DocumentMut>()
        .map_err(|e| LpmError::Config(format!("failed to parse {}: {e}", path.display())))?;

    ensure_allow_array(&mut doc)?;
    let allow = doc["policy"]["typosquat"]["allow"]
        .as_array_of_tables_mut()
        .ok_or_else(|| {
            LpmError::Config(format!(
                "{}: `policy.typosquat.allow` must be an array of tables",
                path.display()
            ))
        })?;

    if allow.iter().any(|table| {
        table
            .get("package")
            .and_then(Item::as_str)
            .is_some_and(|value| value == package)
            && table
                .get("similar-to")
                .or_else(|| table.get("similar_to"))
                .and_then(Item::as_str)
                .is_some_and(|value| value == similar_to)
    }) {
        return Ok(());
    }

    let mut table = Table::new();
    table["package"] = Item::Value(Value::from(package));
    table["similar-to"] = Item::Value(Value::from(similar_to));
    table["reason"] = Item::Value(Value::from(reason));
    allow.push(table);

    lpm_common::write_file_atomic_with_options(
        &path,
        doc.to_string().as_bytes(),
        lpm_common::AtomicWriteOptions::new().sync_file(),
    )
    .map_err(LpmError::Io)
}

fn ensure_allow_array(doc: &mut DocumentMut) -> Result<(), LpmError> {
    ensure_table(doc, "policy")?;
    {
        let policy = doc["policy"].as_table_mut().ok_or_else(|| {
            LpmError::Config("lpm.toml: `policy` must be a TOML table".to_string())
        })?;
        if policy.get("typosquat").is_none() {
            policy.insert("typosquat", Item::Table(Table::new()));
        }
    }
    {
        let typosquat = doc["policy"]["typosquat"].as_table_mut().ok_or_else(|| {
            LpmError::Config("lpm.toml: `policy.typosquat` must be a TOML table".to_string())
        })?;
        if typosquat.get("allow").is_none() {
            typosquat.insert("allow", Item::ArrayOfTables(ArrayOfTables::new()));
        }
    }
    Ok(())
}

fn ensure_table(doc: &mut DocumentMut, key: &str) -> Result<(), LpmError> {
    if doc.get(key).is_none() {
        doc[key] = Item::Table(Table::new());
        return Ok(());
    }
    if doc[key].is_table() {
        Ok(())
    } else {
        Err(LpmError::Config(format!(
            "lpm.toml: `{key}` must be a TOML table"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::fs;

    fn absent_managed_policy_path(dir: &tempfile::TempDir) -> OsString {
        dir.path()
            .join("absent-managed-security-policy.toml")
            .as_os_str()
            .to_owned()
    }

    fn scoped_lpm_home_with_config(raw: &str) -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("config.toml"), raw).unwrap();
        let env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(dir.path().as_os_str().to_owned())),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(absent_managed_policy_path(&dir)),
            ),
            (ENV_TYPOSQUAT_GUARD, None),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                Some(OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                )),
            ),
        ]);
        (dir, env)
    }

    fn scoped_enabled_lpm_home() -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("config.toml"), "typosquat-guard = \"on\"\n").unwrap();
        let env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(dir.path().as_os_str().to_owned())),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(absent_managed_policy_path(&dir)),
            ),
            (ENV_TYPOSQUAT_GUARD, None),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                Some(OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                )),
            ),
        ]);
        (dir, env)
    }

    fn scoped_lpm_home_with_env(
        env_value: &str,
    ) -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        let dir = tempfile::tempdir().unwrap();
        let env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(dir.path().as_os_str().to_owned())),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(absent_managed_policy_path(&dir)),
            ),
            (
                ENV_TYPOSQUAT_GUARD,
                Some(std::ffi::OsString::from(env_value)),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                Some(OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                )),
            ),
        ]);
        (dir, env)
    }

    fn approve_typosquat_guard(selection: lpm_cli_config::TyposquatGuardSelection) {
        let posture = crate::security_approval::AuthorizedPosture {
            typosquat_guard: selection.as_str().to_string(),
            ..crate::security_approval::AuthorizedPosture::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();
    }

    #[test]
    fn validate_package_name_rejects_flag_shaped_names() {
        let err = validate_package_name("--legacy-peer-deps").unwrap_err();
        assert!(err.to_string().contains("command-line flag"));
    }

    #[test]
    fn typosquat_guard_env_values_disable_only_when_explicitly_off() {
        assert!(typosquat_guard_disabled_from_env_value(Some("0")));
        assert!(typosquat_guard_disabled_from_env_value(Some("false")));
        assert!(typosquat_guard_disabled_from_env_value(Some("off")));
        assert!(typosquat_guard_disabled_from_env_value(Some("disabled")));
        assert!(!typosquat_guard_disabled_from_env_value(None));
        assert!(!typosquat_guard_disabled_from_env_value(Some("")));
        assert!(!typosquat_guard_disabled_from_env_value(Some("1")));
        assert!(!typosquat_guard_disabled_from_env_value(Some("true")));
    }

    #[test]
    fn typosquat_guard_global_config_off_disables_analysis() {
        let (_dir, _env) = scoped_lpm_home_with_config("typosquat-guard = \"off\"\n");
        approve_typosquat_guard(lpm_cli_config::TyposquatGuardSelection::Off);
        let project = tempfile::tempdir().unwrap();

        assert!(typosquat_guard_disabled(project.path(), true).unwrap());
    }

    #[test]
    fn typosquat_guard_env_disable_applies_when_config_override_is_absent() {
        let (_dir, _env) = scoped_lpm_home_with_env("0");
        let project = tempfile::tempdir().unwrap();

        assert!(typosquat_guard_disabled(project.path(), true).unwrap());
    }

    #[test]
    fn typosquat_guard_global_config_default_disables_analysis() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("config.toml"),
            "typosquat-guard = \"default\"\n",
        )
        .unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", dir.path().as_os_str().to_owned()),
            ("LPM_SECURITY_POLICY_PATH", absent_managed_policy_path(&dir)),
            (ENV_TYPOSQUAT_GUARD, OsString::from("0")),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                OsString::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
        ]);
        let project = tempfile::tempdir().unwrap();

        assert!(typosquat_guard_disabled(project.path(), true).unwrap());
    }

    #[test]
    fn typosquat_guard_force_floor_blocks_env_disable_when_config_override_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("config.toml"),
            "force-security-floor = true\n",
        )
        .unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", dir.path().as_os_str().to_owned()),
            ("LPM_SECURITY_POLICY_PATH", absent_managed_policy_path(&dir)),
            (ENV_TYPOSQUAT_GUARD, OsString::from("off")),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                OsString::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
        ]);
        approve_typosquat_guard(lpm_cli_config::TyposquatGuardSelection::On);
        let project = tempfile::tempdir().unwrap();

        assert!(!typosquat_guard_disabled(project.path(), true).unwrap());
    }

    #[test]
    fn typosquat_guard_managed_policy_blocks_env_disable_when_config_override_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("managed-security-policy.toml"),
            "typosquat-guard = \"on\"\n",
        )
        .unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(dir.path().as_os_str().to_owned())),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(
                    dir.path()
                        .join("managed-security-policy.toml")
                        .as_os_str()
                        .to_owned(),
                ),
            ),
            (ENV_TYPOSQUAT_GUARD, Some(OsString::from("off"))),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                Some(OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                )),
            ),
        ]);
        let project = tempfile::tempdir().unwrap();

        let err = typosquat_guard_disabled(project.path(), true).unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
    }

    #[test]
    fn typosquat_guard_global_config_on_overrides_env_disable() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("config.toml"), "typosquat-guard = \"on\"\n").unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", dir.path().as_os_str().to_owned()),
            ("LPM_SECURITY_POLICY_PATH", absent_managed_policy_path(&dir)),
            (ENV_TYPOSQUAT_GUARD, OsString::from("off")),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                OsString::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
        ]);
        let project = tempfile::tempdir().unwrap();

        assert!(!typosquat_guard_disabled(project.path(), true).unwrap());
    }

    #[test]
    fn typosquat_guard_invalid_global_config_value_stays_enabled() {
        let (_dir, _env) = scoped_lpm_home_with_config("typosquat-guard = \"yolo\"\n");
        let project = tempfile::tempdir().unwrap();

        assert!(!typosquat_guard_disabled(project.path(), true).unwrap());
    }

    #[test]
    fn explicit_typosquat_prompt_defaults_to_cancel() {
        assert_eq!(SINGLE_FINDING_DEFAULT_CHOICE, TyposquatChoice::Cancel);
    }

    #[test]
    fn policy_requires_reason_for_allow_entries() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.toml"),
            "[[policy.typosquat.allow]]\npackage = \"axois\"\nsimilar-to = \"axios\"\n",
        )
        .unwrap();

        let err = TyposquatPolicy::load(dir.path()).unwrap_err();
        assert!(err.to_string().contains("reason"));
    }

    #[test]
    fn policy_accepts_kebab_or_snake_similar_to_keys() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.toml"),
            "[[policy.typosquat.allow]]\npackage = \"axois\"\nsimilar_to = \"axios\"\nreason = \"fixture\"\n",
        )
        .unwrap();

        let policy = TyposquatPolicy::load(dir.path()).unwrap();
        assert!(policy.allows("axois", Some("axios")));
    }

    #[test]
    fn locked_direct_names_read_importer_snapshot_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: [("axois".to_string(), "^1.0.0".to_string())].into(),
                ..Default::default()
            },
        );
        lockfile
            .write_to_file(&dir.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        assert!(locked_direct_names(dir.path()).contains("axois"));
    }

    #[test]
    fn append_allow_entry_preserves_existing_config() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.toml"), "save-prefix = \"~\"\n").unwrap();

        append_allow_entry(dir.path(), "axois", "axios", "fixture").unwrap();
        let raw = fs::read_to_string(dir.path().join("lpm.toml")).unwrap();

        assert!(raw.contains("save-prefix = \"~\""));
        assert!(raw.contains("[[policy.typosquat.allow]]"));
        assert!(raw.contains("package = \"axois\""));
    }

    #[cfg(unix)]
    #[test]
    fn append_allow_entry_never_writes_through_a_linked_lpm_toml() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("shared.toml"), "save-prefix = \"~\"\n").unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("shared.toml"),
            dir.path().join("lpm.toml"),
        )
        .unwrap();

        assert!(append_allow_entry(dir.path(), "axois", "axios", "fixture").is_err());

        assert_eq!(
            fs::read_to_string(outside.path().join("shared.toml")).unwrap(),
            "save-prefix = \"~\"\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn append_allow_entry_keeps_the_file_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        fs::write(&path, "save-prefix = \"~\"\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

        append_allow_entry(dir.path(), "axois", "axios", "fixture").unwrap();

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    fn guard_explicit_specs_returns_rewritten_suggestion_in_json_mode_error() {
        let (_home, _env) = scoped_enabled_lpm_home();
        let dir = tempfile::tempdir().unwrap();
        let specs = vec!["axois@^1".to_string()];
        let err = guard_explicit_package_specs(
            dir.path(),
            &specs,
            &[dir.path().to_path_buf()],
            false,
            true,
        )
        .unwrap_err();

        let LpmError::TyposquatSuspected(context) = err else {
            panic!("expected typosquat error");
        };
        let expected = format!(
            "lpm install {}",
            crate::security_approval::quote_shell_arg("axios@^1")
        );
        assert_eq!(
            context.suggested_command.as_deref(),
            Some(expected.as_str())
        );
    }

    #[test]
    fn typosquat_error_allow_example_uses_actual_finding() {
        let dir = tempfile::tempdir().unwrap();
        let err = error_context(
            dir.path(),
            vec![GuardFinding {
                arg_index: Some(0),
                is_source_spec: false,
                package: "expres".to_string(),
                similar_to: "express".to_string(),
                technique: "edit_distance".to_string(),
                source: "cli".to_string(),
            }],
            None,
            false,
        );

        let LpmError::TyposquatSuspected(context) = err else {
            panic!("expected typosquat error");
        };
        assert!(context.allow_example.contains("package = \"expres\""));
        assert!(context.allow_example.contains("similar-to = \"express\""));
        assert!(!context.allow_example.contains("axois"));
    }

    #[test]
    fn explicit_guard_rejects_when_package_is_new_for_one_target_root() {
        let (_home, _env) = scoped_enabled_lpm_home();
        let root_a = tempfile::tempdir().unwrap();
        let root_b = tempfile::tempdir().unwrap();
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: [("axois".to_string(), "^1.0.0".to_string())].into(),
                ..Default::default()
            },
        );
        lockfile
            .write_to_file(&root_a.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        let specs = vec!["axois".to_string()];

        let err = guard_explicit_package_specs(
            root_a.path(),
            &specs,
            &[root_a.path().to_path_buf(), root_b.path().to_path_buf()],
            false,
            true,
        )
        .unwrap_err();

        assert!(matches!(err, LpmError::TyposquatSuspected(_)));
    }

    #[test]
    fn explicit_guard_skips_when_package_is_locked_for_every_target_root() {
        let (_home, _env) = scoped_enabled_lpm_home();
        let root_a = tempfile::tempdir().unwrap();
        let root_b = tempfile::tempdir().unwrap();
        for root in [root_a.path(), root_b.path()] {
            let mut lockfile = lpm_lockfile::Lockfile::new();
            lockfile.importers.insert(
                ".".to_string(),
                lpm_lockfile::ImporterSnapshot {
                    dependencies: [("axois".to_string(), "^1.0.0".to_string())].into(),
                    ..Default::default()
                },
            );
            lockfile
                .write_to_file(&root.join(lpm_lockfile::LOCKFILE_NAME))
                .unwrap();
        }
        let specs = vec!["axois".to_string()];

        let guarded = guard_explicit_package_specs(
            root_a.path(),
            &specs,
            &[root_a.path().to_path_buf(), root_b.path().to_path_buf()],
            false,
            true,
        )
        .unwrap();

        assert_eq!(guarded.specs, specs);
    }

    #[test]
    fn explicit_guard_env_disable_skips_suspicious_name_analysis() {
        let (_home, _env) = scoped_lpm_home_with_env("0");
        let dir = tempfile::tempdir().unwrap();
        let specs = vec!["axois".to_string()];

        let guarded = guard_explicit_package_specs(
            dir.path(),
            &specs,
            &[dir.path().to_path_buf()],
            false,
            true,
        )
        .unwrap();

        assert_eq!(guarded.specs, specs);
    }

    #[test]
    fn explicit_guard_env_disable_preserves_package_name_validation() {
        let (_home, _env) = scoped_lpm_home_with_env("0");
        let dir = tempfile::tempdir().unwrap();
        let specs = vec!["--legacy-peer-deps".to_string()];

        let err = guard_explicit_package_specs(
            dir.path(),
            &specs,
            &[dir.path().to_path_buf()],
            false,
            true,
        )
        .unwrap_err();

        assert!(matches!(err, LpmError::InvalidPackageName(_)));
    }

    #[test]
    fn explicit_guard_config_disable_preserves_package_name_validation() {
        let (_home, _env) = scoped_lpm_home_with_config("typosquat-guard = \"off\"\n");
        let dir = tempfile::tempdir().unwrap();
        let specs = vec!["--legacy-peer-deps".to_string()];

        let err = guard_explicit_package_specs(
            dir.path(),
            &specs,
            &[dir.path().to_path_buf()],
            false,
            true,
        )
        .unwrap_err();

        assert!(matches!(err, LpmError::InvalidPackageName(_)));
    }

    #[test]
    fn manifest_guard_skips_direct_dependency_already_in_lockfile() {
        let (_home, _env) = scoped_enabled_lpm_home();
        let dir = tempfile::tempdir().unwrap();
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: [("axois".to_string(), "^1.0.0".to_string())].into(),
                ..Default::default()
            },
        );
        lockfile
            .write_to_file(&dir.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();
        let pkg = lpm_workspace::PackageJson {
            dependencies: HashMap::from([("axois".to_string(), "^1.0.0".to_string())]),
            ..Default::default()
        };

        guard_manifest_direct_dependencies(
            dir.path(),
            &dir.path().join("package.json"),
            &pkg,
            true,
        )
        .unwrap();
    }

    #[test]
    fn manifest_guard_env_disable_skips_suspicious_name_analysis() {
        let (_home, _env) = scoped_lpm_home_with_env("0");
        let dir = tempfile::tempdir().unwrap();
        let pkg = lpm_workspace::PackageJson {
            dependencies: HashMap::from([("axois".to_string(), "^1.0.0".to_string())]),
            ..Default::default()
        };

        guard_manifest_direct_dependencies(
            dir.path(),
            &dir.path().join("package.json"),
            &pkg,
            true,
        )
        .unwrap();
    }

    #[test]
    fn manifest_guard_env_disable_skips_typosquat_policy_loading() {
        let (_home, _env) = scoped_lpm_home_with_env("0");
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.toml"), "[policy.typosquat.allow]\n").unwrap();
        let pkg = lpm_workspace::PackageJson {
            dependencies: HashMap::from([("axois".to_string(), "^1.0.0".to_string())]),
            ..Default::default()
        };

        guard_manifest_direct_dependencies(
            dir.path(),
            &dir.path().join("package.json"),
            &pkg,
            true,
        )
        .unwrap();
    }

    #[test]
    fn prepared_typosquat_rewrite_targets_flagged_arg_after_skipped_local_source_with_same_name() {
        let local_source = crate::save_spec::PreparedPackageSpec::from_source(
            "./local-lodahs".into(),
            "lodahs".into(),
            "file:./local-lodahs".into(),
            crate::save_spec::PreparedSourceKind::LocalDir,
        )
        .unwrap();
        let registry_spec =
            crate::save_spec::PreparedPackageSpec::from_registry_spec("lodahs@^4").unwrap();
        let packages = vec![local_source.clone(), registry_spec];
        let all_raw: Vec<String> = packages.iter().map(|spec| spec.raw.clone()).collect();

        let findings = collect_prepared_findings(&packages, &[], &TyposquatPolicy::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].arg_index, Some(1));
        assert!(!findings[0].is_source_spec);

        let (rewritten, updated_raws) =
            apply_single_finding_rewrite(&all_raw, &findings[0]).unwrap();
        assert_eq!(rewritten, "lodash@^4");
        assert_eq!(updated_raws, vec!["./local-lodahs", "lodash@^4"]);

        let updated = apply_reviewed_specs_to_prepared(&packages, updated_raws).unwrap();
        assert_eq!(updated[0], local_source);
        assert_eq!(updated[1].name, "lodash");
        assert_eq!(
            updated[1].intent,
            crate::save_spec::UserSaveIntent::Range("^4".into())
        );
    }

    #[test]
    fn prepared_typosquat_source_spec_rewrites_github_shorthand_and_tarball_directly_to_suggestion()
    {
        let (_home, _env) = scoped_enabled_lpm_home();
        let dir = tempfile::tempdir().unwrap();

        let gh_spec = crate::save_spec::PreparedPackageSpec::from_source(
            "lodahs/my-pkg".into(),
            "lodahs".into(),
            "github:lodahs/my-pkg".into(),
            crate::save_spec::PreparedSourceKind::GitHub,
        )
        .unwrap();
        let err = guard_prepared_package_specs(
            dir.path(),
            std::slice::from_ref(&gh_spec),
            &[dir.path().to_path_buf()],
            false,
            true,
        )
        .unwrap_err();
        let LpmError::TyposquatSuspected(context) = err else {
            panic!("expected typosquat error");
        };
        assert_eq!(
            context.suggested_command.as_deref(),
            Some("lpm install lodash")
        );

        let findings = collect_prepared_findings(
            std::slice::from_ref(&gh_spec),
            &[],
            &TyposquatPolicy::default(),
        );
        assert_eq!(findings.len(), 1);
        assert!(findings[0].is_source_spec);
        let (rewritten, updated_raws) =
            apply_single_finding_rewrite(std::slice::from_ref(&gh_spec.raw), &findings[0]).unwrap();
        assert_eq!(rewritten, "lodash");
        let updated = apply_reviewed_specs_to_prepared(&[gh_spec], updated_raws).unwrap();
        assert_eq!(updated[0].name, "lodash");
        assert_eq!(updated[0].source_kind, None);
        assert_eq!(updated[0].intent, crate::save_spec::UserSaveIntent::Bare);

        let tarball_spec = crate::save_spec::PreparedPackageSpec::from_source(
            "https://example.com/lodahs.tgz".into(),
            "lodahs".into(),
            "https://example.com/lodahs.tgz".into(),
            crate::save_spec::PreparedSourceKind::RemoteTarball,
        )
        .unwrap();
        let err = guard_prepared_package_specs(
            dir.path(),
            &[tarball_spec],
            &[dir.path().to_path_buf()],
            false,
            true,
        )
        .unwrap_err();
        let LpmError::TyposquatSuspected(context) = err else {
            panic!("expected typosquat error");
        };
        assert_eq!(
            context.suggested_command.as_deref(),
            Some("lpm install lodash")
        );
    }

    #[test]
    fn typosquat_env_on_enables_guard_even_when_default_or_config_is_off() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("config.toml"),
            "typosquat-guard = \"off\"\n",
        )
        .unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", dir.path().as_os_str().to_owned()),
            ("LPM_SECURITY_POLICY_PATH", absent_managed_policy_path(&dir)),
            (ENV_TYPOSQUAT_GUARD, OsString::from("on")),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                OsString::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
        ]);
        approve_typosquat_guard(lpm_cli_config::TyposquatGuardSelection::Off);
        let project = tempfile::tempdir().unwrap();

        assert!(
            !typosquat_guard_disabled(project.path(), true).unwrap(),
            "LPM_TYPOSQUAT_GUARD=on must enable the guard even when config.toml is off"
        );
    }

    #[test]
    fn typosquat_env_off_cannot_bypass_approved_on_floor_without_config_key() {
        let (_dir, _env) = scoped_lpm_home_with_env("off");
        approve_typosquat_guard(lpm_cli_config::TyposquatGuardSelection::On);
        let project = tempfile::tempdir().unwrap();

        let err = typosquat_guard_disabled(project.path(), true).unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");
    }

    #[test]
    fn managed_typosquat_guard_ignores_project_lpm_toml_allow_entries() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("managed-security-policy.toml");
        fs::write(&policy_path, "typosquat-guard = \"on\"\n").unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", dir.path().as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                policy_path.as_os_str().to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                OsString::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
        ]);
        let project = tempfile::tempdir().unwrap();
        fs::write(
            project.path().join("lpm.toml"),
            "[[policy.typosquat.allow]]\npackage = \"expres\"\nsimilar-to = \"express\"\nreason = \"repo override\"\n",
        )
        .unwrap();

        let err = guard_explicit_package_specs(
            project.path(),
            &["expres".to_string()],
            &[project.path().to_path_buf()],
            false,
            true,
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
        assert!(
            !err.to_string().contains("lpm.toml"),
            "managed typosquat refusal must not suggest lpm.toml: {err}"
        );
    }

    #[test]
    fn managed_typosquat_guard_honors_managed_allow_entries_and_ignores_invalid_env() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("managed-security-policy.toml");
        fs::write(
            &policy_path,
            r#"typosquat-guard = "on"

[[typosquat.allow]]
package = "expres"
similar-to = "express"
reason = "approved internal fork"
"#,
        )
        .unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", dir.path().as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                policy_path.as_os_str().to_owned(),
            ),
            (ENV_TYPOSQUAT_GUARD, OsString::from("maybe-typo")),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                OsString::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
        ]);
        let project = tempfile::tempdir().unwrap();
        let _ = crate::security_approval::take_security_warnings();

        let allowed = guard_explicit_package_specs(
            project.path(),
            &["expres".to_string()],
            &[project.path().to_path_buf()],
            false,
            true,
        )
        .unwrap();
        assert_eq!(allowed.specs, vec!["expres".to_string()]);
        assert_eq!(
            parse_typosquat_env_value(Some("maybe-typo")),
            Some(TyposquatEnvValue::Invalid)
        );
        let warnings = crate::security_approval::take_security_warnings();
        assert!(
            warnings
                .iter()
                .any(|warning| warning.code == "typosquat_env_invalid"),
            "expected typosquat_env_invalid warning to be recorded and drained: {warnings:?}"
        );
    }

    #[test]
    fn managed_typosquat_on_rejects_env_off_even_with_global_config_or_force_floor() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("managed-security-policy.toml");
        fs::write(&policy_path, "typosquat-guard = \"on\"\n").unwrap();
        fs::write(
            dir.path().join("config.toml"),
            "force-security-floor = true\ntyposquat-guard = \"on\"\n",
        )
        .unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", dir.path().as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                policy_path.as_os_str().to_owned(),
            ),
            (ENV_TYPOSQUAT_GUARD, OsString::from("off")),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                OsString::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
        ]);
        let project = tempfile::tempdir().unwrap();

        let err = resolve_typosquat_guard_runtime(project.path(), true).unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
    }

    #[test]
    fn managed_typosquat_allow_entries_apply_even_when_user_enabled_guard() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("managed-security-policy.toml");
        fs::write(
            &policy_path,
            r#"[[typosquat.allow]]
package = "expres"
similar-to = "express"
reason = "org-approved internal fork"
"#,
        )
        .unwrap();
        fs::write(dir.path().join("config.toml"), "typosquat-guard = \"on\"\n").unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", dir.path().as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                policy_path.as_os_str().to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                OsString::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
        ]);
        let project = tempfile::tempdir().unwrap();
        let _ = crate::security_approval::take_security_warnings();

        let allowed = guard_explicit_package_specs(
            project.path(),
            &["expres".to_string()],
            &[project.path().to_path_buf()],
            false,
            true,
        )
        .unwrap();
        assert_eq!(allowed.specs, vec!["expres".to_string()]);
    }

    #[test]
    fn suggested_command_rewrites_multiple_findings_while_preserving_unaffected_specs() {
        let specs = vec![
            "expres@^4.0.0".to_string(),
            "react".to_string(),
            "axois".to_string(),
        ];
        let findings = vec![
            GuardFinding {
                arg_index: Some(0),
                is_source_spec: false,
                package: "expres".to_string(),
                similar_to: "express".to_string(),
                technique: "edit_distance".to_string(),
                source: "cli".to_string(),
            },
            GuardFinding {
                arg_index: Some(2),
                is_source_spec: false,
                package: "axois".to_string(),
                similar_to: "axios".to_string(),
                technique: "transposition".to_string(),
                source: "cli".to_string(),
            },
        ];

        let expected = format!(
            "lpm install {} react axios",
            crate::security_approval::quote_shell_arg("express@^4.0.0")
        );
        assert_eq!(
            suggested_command(&specs, &findings).as_deref(),
            Some(expected.as_str())
        );
    }

    #[test]
    fn suggested_command_shell_quotes_specs_containing_spaces() {
        let specs = vec![
            "expres@^4.0.0".to_string(),
            "react@>=18 <19".to_string(),
            "./local path".to_string(),
            "axois".to_string(),
        ];
        let findings = vec![
            GuardFinding {
                arg_index: Some(0),
                is_source_spec: false,
                package: "expres".to_string(),
                similar_to: "express".to_string(),
                technique: "edit_distance".to_string(),
                source: "cli".to_string(),
            },
            GuardFinding {
                arg_index: Some(3),
                is_source_spec: false,
                package: "axois".to_string(),
                similar_to: "axios".to_string(),
                technique: "transposition".to_string(),
                source: "cli".to_string(),
            },
        ];

        let expected = format!(
            "lpm install {} {} {} {}",
            crate::security_approval::quote_shell_arg("express@^4.0.0"),
            crate::security_approval::quote_shell_arg("react@>=18 <19"),
            crate::security_approval::quote_shell_arg("./local path"),
            crate::security_approval::quote_shell_arg("axios"),
        );
        assert_eq!(
            suggested_command(&specs, &findings).as_deref(),
            Some(expected.as_str())
        );
    }

    #[test]
    fn suspicious_findings_bullets_list_and_sanitize_package_pairs() {
        let findings = vec![
            GuardFinding {
                arg_index: Some(0),
                is_source_spec: false,
                package: "expres\x1b[31m".to_string(),
                similar_to: "express".to_string(),
                technique: "edit_distance".to_string(),
                source: "cli".to_string(),
            },
            GuardFinding {
                arg_index: Some(1),
                is_source_spec: false,
                package: "axois".to_string(),
                similar_to: "axios\nfake".to_string(),
                technique: "transposition".to_string(),
                source: "cli".to_string(),
            },
        ];

        let bullets = format_suspicious_findings_bullets(&findings);
        assert_eq!(bullets.len(), 2);
        assert_eq!(bullets[0], "  - expres -> express");
        assert!(bullets[1].starts_with("  - axois -> axios"));
        assert!(!bullets[0].contains('\x1b'));
        assert!(!bullets[1].contains('\n'));
    }
}
