use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use lpm_common::LpmError;

use super::GlobalConfig;
use crate::commands::install::policy_extensions::load_policy_extension_configs;
use crate::install_ui;
use crate::npm_firewall_config::TelemetryPolicyOrigin;
use crate::precedence::{PolicyTier, PurePolicyKnob};
use crate::security_approval::{EffectiveAuthorizedPosture, PostureSourceKind};

const DEFAULT_SOURCE: &str = "built-in default";
const DEFAULT_USER_SOURCE: &str = "~/.lpm/config.toml";
const PROJECT_TOML_SOURCE: &str = "lpm.toml";
const WORKSPACE_TOML_SOURCE: &str = "workspace lpm.toml";
const PACKAGE_JSON_SOURCE: &str = "package.json > lpm";
const WORKSPACE_PACKAGE_JSON_SOURCE: &str = "workspace package.json > lpm";

const GROUP_SAVE: &str = "Dependency saving";
const GROUP_SCRIPTS: &str = "Lifecycle scripts";
const GROUP_SECURITY: &str = "Supply-chain security";
const GROUP_INSTALL: &str = "Installation";
const GROUP_WORKSPACE: &str = "Workspaces";
const GROUP_NETWORK: &str = "Network";
const GROUP_EXTENSIONS: &str = "Local policy extensions";
const GROUP_ADDITIONAL: &str = "Additional saved values";

const STATIC_CONFIG_ENTRY_COUNT: usize = 44;
const LEGACY_CONFIG_PATHS: &[&str] = &[
    "firewall.npm.policies.static_only_suspicious",
    "noSkills",
    "auto-install-lpm-skills",
];

#[derive(Debug)]
pub(super) struct EffectiveConfig {
    entries: Vec<EffectiveConfigEntry>,
    warnings: Vec<serde_json::Value>,
    managed_policy: Option<crate::security_approval::ManagedPolicyStatus>,
    human_warnings: Vec<String>,
}

#[derive(Debug, serde::Serialize)]
struct EffectiveConfigEntry {
    key: String,
    value: serde_json::Value,
    source: String,
    group: &'static str,
}

impl EffectiveConfigEntry {
    fn new(
        key: impl Into<String>,
        value: impl Into<serde_json::Value>,
        source: impl Into<String>,
        group: &'static str,
    ) -> Self {
        let key = key.into();
        Self {
            value: super::redact_config_json_value(&key, value.into()),
            key,
            source: source.into(),
            group,
        }
    }
}

#[derive(serde::Serialize)]
struct EffectiveConfigJson<'a> {
    success: bool,
    action: &'static str,
    count: usize,
    entries: &'a [EffectiveConfigEntry],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    warnings: &'a [serde_json::Value],
}

impl EffectiveConfig {
    pub(super) fn load(current_dir: &Path) -> Result<Self, LpmError> {
        let project_dir = lpm_workspace::find_project_root(current_dir)
            .unwrap_or_else(|| current_dir.to_path_buf());
        let global_path = lpm_common::LpmRoot::from_env()?.root().join("config.toml");
        let user_source = global_source_label();
        let global = GlobalConfig::from_value(super::read_config(&global_path)?)?;
        let project_toml_path = project_dir.join("lpm.toml");
        let project_toml = read_optional_toml_table(&project_toml_path)?;
        let (package_json, package_json_value) = read_package_json(&project_dir)?;
        let script_config =
            crate::script_policy_config::ScriptPolicyConfig::from_package_json_value(
                &package_json_value,
            )?;
        let posture = crate::security_approval::load_effective_authorized_posture()?;
        let workspace_location = lpm_workspace::find_workspace_location_with_package(&project_dir)
            .map_err(|error| LpmError::Workspace(error.to_string()))?;
        let (workspace_detected, owned_workspace_root, owned_root_package_storage) =
            match workspace_location {
                Some((location, root_pkg)) if location.undeclared_project.is_none() => {
                    (true, Some(location.root), Some(root_pkg))
                }
                Some(_) => (true, None, None),
                None => (false, None, None),
            };
        let workspace_root = owned_workspace_root
            .as_deref()
            .unwrap_or(project_dir.as_path());
        let is_same_root = lpm_workspace::is_same_directory(workspace_root, &project_dir);
        let root_package = if is_same_root {
            &package_json
        } else {
            owned_root_package_storage.as_ref().unwrap_or(&package_json)
        };
        let workspace_toml_path = workspace_root.join("lpm.toml");
        let workspace_toml_storage;
        let workspace_toml = if is_same_root {
            &project_toml
        } else {
            if !project_toml.is_empty() {
                lpm_cli_config::project_config::warn_deprecated_member_lpm_toml(
                    &project_toml_path,
                    workspace_root,
                );
            }
            workspace_toml_storage = read_optional_toml_table(&workspace_toml_path)?;
            &workspace_toml_storage
        };

        let mut entries = Vec::with_capacity(STATIC_CONFIG_ENTRY_COUNT + 8);
        let mut warnings = Vec::new();
        let mut human_warnings = Vec::new();
        if let Some(policy) = posture.managed_policy.as_ref() {
            for warning in &policy.warnings {
                if let Ok(value) = serde_json::to_value(warning) {
                    warnings.push(value);
                }
            }
        }
        add_save_entries(
            &mut entries,
            &mut warnings,
            &mut human_warnings,
            &project_toml,
            &project_toml_path,
            workspace_toml,
            &workspace_toml_path,
            (!is_same_root).then_some(workspace_root),
            &global,
            &global_path,
            &user_source,
        )?;
        add_script_entries(
            &mut entries,
            ScriptEntryContext {
                project_dir: &project_dir,
                project: &project_toml,
                workspace_toml,
                workspace_toml_path: &workspace_toml_path,
                is_same_root,
                package_json: &package_json_value,
                script_config: &script_config,
                global: &global,
                global_path: &global_path,
                user_source: &user_source,
                posture: &posture,
            },
        )?;
        add_security_entries(
            &mut entries,
            &mut warnings,
            &mut human_warnings,
            &project_dir,
            &package_json,
            &package_json_value,
            &global,
            &global_path,
            &user_source,
            &posture,
        )?;
        add_install_entries(
            &mut entries,
            &project_dir,
            &package_json,
            root_package,
            &project_toml,
            &project_toml_path,
            workspace_toml,
            &workspace_toml_path,
            &global,
            &global_path,
            &user_source,
            workspace_detected,
            &posture,
        )?;
        add_workspace_entry(
            &mut entries,
            workspace_toml,
            &workspace_toml_path,
            &global,
            &global_path,
            &user_source,
        )?;
        add_network_entry(&mut entries, &global, &global_path, &user_source)?;
        add_policy_extension_entries(&mut entries, &global, &user_source)?;
        add_unknown_saved_entries(&mut entries, global.into_table(), &user_source);

        Ok(Self {
            entries,
            warnings,
            managed_policy: posture.managed_policy,
            human_warnings,
        })
    }

    pub(super) fn print_json(&self) -> Result<(), LpmError> {
        use std::io::Write as _;

        let stdout = std::io::stdout();
        let mut output = stdout.lock();
        serde_json::to_writer_pretty(
            &mut output,
            &EffectiveConfigJson {
                success: true,
                action: "list",
                count: self.entries.len(),
                entries: &self.entries,
                warnings: &self.warnings,
            },
        )
        .map_err(|error| {
            crate::output::stdout_json_error(error, "failed to serialize config list JSON")
        })?;
        writeln!(output)
            .and_then(|()| output.flush())
            .map_err(crate::output::stdout_io_error)?;
        Ok(())
    }

    pub(super) fn print_human(&self) {
        if let Some(policy) = self.managed_policy.as_ref() {
            crate::security_approval::emit_managed_policy_warnings_once(policy, false);
        }
        for warning in &self.human_warnings {
            install_ui::warn_untrusted(warning);
        }
        let width = install_ui::stdout_columns();
        for (index, group) in self
            .entries
            .chunk_by(|left, right| left.group == right.group)
            .enumerate()
        {
            if index > 0 {
                println!();
            }
            println!("{}", install_ui::section(group[0].group));
            for line in group_table(group).render(width) {
                println!("{line}");
            }
        }
    }
}

/// Lays out one group: built-in defaults dimmed so the values something set
/// stand out, and a run of keys under one long dotted parent nested under
/// that parent instead of repeating it on every row. Saved keys LPM doesn't
/// know stay whole: a quoted TOML key can hold a dot, so their dotted form
/// doesn't say where a parent ends.
fn group_table(group: &[EffectiveConfigEntry]) -> install_ui::Table {
    const MIN_NESTED_RUN: usize = 3;

    let nests = group
        .first()
        .is_some_and(|entry| entry.group != GROUP_ADDITIONAL);
    let mut table = install_ui::Table::new();
    let mut index = 0;
    while index < group.len() {
        let entry = &group[index];
        if nests && let Some(parent) = nested_parent(&entry.key) {
            let run = group[index..]
                .iter()
                .take_while(|entry| nested_parent(&entry.key) == Some(parent))
                .count();
            if run >= MIN_NESTED_RUN {
                table.row([install_ui::dim(parent)]);
                for entry in &group[index..index + run] {
                    let child = &entry.key[parent.len() + 1..];
                    push_entry_row(&mut table, entry, &format!("  {child}"));
                }
                index += run;
                continue;
            }
        }
        push_entry_row(&mut table, entry, &entry.key);
        index += 1;
    }
    table
}

/// The parent of a key nested at least two levels deep, such as
/// `firewall.npm.policies` for `firewall.npm.policies.lpm_ai_telemetry`.
fn nested_parent(key: &str) -> Option<&str> {
    key.rsplit_once('.')
        .map(|(parent, _)| parent)
        .filter(|parent| parent.contains('.'))
}

fn push_entry_row(table: &mut install_ui::Table, entry: &EffectiveConfigEntry, key: &str) {
    let value = display_json_value(&entry.value);
    let hint = (entry.key == crate::release_age_config::GLOBAL_KEY)
        .then(|| entry.value.as_u64())
        .flatten()
        .filter(|secs| secs.is_multiple_of(3_600))
        .map(crate::release_age_config::describe_minimum_release_age);
    if entry.source == DEFAULT_SOURCE {
        let value = match hint {
            Some(hint) => install_ui::dim(&format!("{value} ({hint})")),
            None => install_ui::dim(&value),
        };
        table.row([install_ui::dim(key), value, install_ui::dim("default")]);
        return;
    }
    let value = match hint {
        Some(hint) => crate::install_ui::terminal_line!(
            "{} {}",
            install_ui::section(&value),
            install_ui::dim(&format!("({hint})"))
        )
        .into(),
        None => install_ui::section(&value),
    };
    table.row([
        install_ui::cyan(key),
        value,
        install_ui::field(&entry.source),
    ]);
}

#[allow(clippy::too_many_arguments)]
fn add_save_entries(
    entries: &mut Vec<EffectiveConfigEntry>,
    warnings: &mut Vec<serde_json::Value>,
    human_warnings: &mut Vec<String>,
    project: &toml::map::Map<String, toml::Value>,
    project_path: &Path,
    workspace: &toml::map::Map<String, toml::Value>,
    workspace_path: &Path,
    workspace_root_for_member: Option<&Path>,
    global: &GlobalConfig,
    global_path: &Path,
    user_source: &str,
) -> Result<(), LpmError> {
    let resolved = crate::save_config::SaveConfigLoader::resolve_from_tables(
        project,
        project_path,
        workspace,
        workspace_path,
        workspace_root_for_member,
        global.table(),
        global_path,
    )?;
    let source_label = |source: crate::save_config::SaveConfigSource| -> &str {
        match source {
            crate::save_config::SaveConfigSource::ProjectToml => PROJECT_TOML_SOURCE,
            crate::save_config::SaveConfigSource::WorkspaceToml => WORKSPACE_TOML_SOURCE,
            crate::save_config::SaveConfigSource::GlobalConfig => user_source,
            crate::save_config::SaveConfigSource::Default => DEFAULT_SOURCE,
        }
    };
    let prefix = resolved
        .config
        .save_prefix
        .unwrap_or(crate::save_spec::SavePrefix::Caret)
        .as_str();
    entries.push(EffectiveConfigEntry::new(
        "save-prefix",
        prefix,
        source_label(resolved.save_prefix_source),
        GROUP_SAVE,
    ));
    entries.push(EffectiveConfigEntry::new(
        "save-exact",
        resolved.config.save_exact,
        source_label(resolved.save_exact_source),
        GROUP_SAVE,
    ));
    for ignored in resolved.ignored_member_keys {
        let message = format!(
            "ignoring `{}` in workspace member {}; workspace save policy is controlled by {}",
            ignored.key,
            ignored.member_path.display(),
            ignored.workspace_root.join("lpm.toml").display(),
        );
        warnings.push(serde_json::json!({
            "code": "workspace_member_save_config_ignored",
            "key": ignored.key,
            "member_path": ignored.member_path.display().to_string(),
            "workspace_root": ignored.workspace_root.display().to_string(),
            "message": message,
        }));
        human_warnings.push(message);
    }
    Ok(())
}

struct ScriptEntryContext<'a> {
    project_dir: &'a Path,
    project: &'a toml::map::Map<String, toml::Value>,
    workspace_toml: &'a toml::map::Map<String, toml::Value>,
    workspace_toml_path: &'a Path,
    is_same_root: bool,
    package_json: &'a serde_json::Value,
    script_config: &'a crate::script_policy_config::ScriptPolicyConfig,
    global: &'a GlobalConfig,
    global_path: &'a Path,
    user_source: &'a str,
    posture: &'a EffectiveAuthorizedPosture,
}

fn add_script_entries(
    entries: &mut Vec<EffectiveConfigEntry>,
    context: ScriptEntryContext<'_>,
) -> Result<(), LpmError> {
    let ScriptEntryContext {
        project_dir,
        project,
        workspace_toml,
        workspace_toml_path,
        is_same_root,
        package_json,
        script_config,
        global,
        global_path,
        user_source,
        posture,
    } = context;
    if let Some(value) = global.get_value("script-policy") {
        let raw = value.as_str().ok_or_else(|| {
            LpmError::Config(format!(
                "`script-policy` in {} must be a string",
                global_path.display()
            ))
        })?;
        crate::script_policy_config::ScriptPolicy::parse(raw)
            .map_err(|error| LpmError::Config(error.to_string()))?;
    }
    let resolution = crate::script_policy_config::resolve_script_policy_raw_with_global(
        None,
        script_config,
        global,
    );
    let candidate_source = policy_source(resolution.effective_source, user_source);
    let (mut script_policy, mut script_source) = select_security_value(
        resolution.effective,
        candidate_source,
        posture.posture.script_policy(),
        posture.sources.script_policy,
        |candidate, floor| candidate.loosens(floor),
    );
    if let Some(requested) = script_config.policy
        && requested.loosens(posture.posture.script_policy())
        && posture.sources.script_policy != PostureSourceKind::ManagedPolicy
        && crate::security_approval::has_active_project_unlock(
            crate::script_policy_config::approval_scope_for_policy(requested),
            project_dir,
            None,
            &[],
        )?
    {
        script_policy = requested;
        script_source = format!("{PACKAGE_JSON_SOURCE} (temporary project unlock)");
    }
    entries.push(EffectiveConfigEntry::new(
        "script-policy",
        script_policy.as_str(),
        script_source,
        GROUP_SCRIPTS,
    ));

    let global_advisor = read_optional_string_choice(
        global,
        "triage-advisor",
        global_path,
        &["none", "claude-cli", "codex", "ollama"],
    )?;
    if let Some(value) = script_config.triage_advisor.as_deref()
        && !["none", "claude-cli", "codex", "ollama"].contains(&value)
    {
        return Err(LpmError::PackageJson(format!(
            "invalid package.json > lpm > triageAdvisor value `{value}`; must be none | claude-cli | codex | ollama"
        )));
    }
    let (advisor, advisor_source) = if let Some(value) = script_config.triage_advisor.as_deref() {
        (value, PACKAGE_JSON_SOURCE)
    } else if let Some(value) = global_advisor {
        (value, user_source)
    } else {
        ("none", DEFAULT_SOURCE)
    };
    entries.push(EffectiveConfigEntry::new(
        "triage-advisor",
        advisor,
        advisor_source,
        GROUP_SCRIPTS,
    ));

    let (sandbox_options, sandbox_mode) =
        crate::sandbox_config::load_sandbox_options_from_tables_with_workspace(
            project,
            (!is_same_root).then_some(workspace_toml),
            global,
            &project_dir.join("lpm.toml").display().to_string(),
            &workspace_toml_path.display().to_string(),
            &global_path.display().to_string(),
        )?;
    let env_strict = env_bool("LPM_STRICT_SANDBOX") == Some(true);
    let candidate_mode = if env_strict {
        crate::sandbox_config::ResolvedSandboxMode::Strict
    } else {
        sandbox_mode
    };
    let candidate_mode_source = if env_strict {
        "LPM_STRICT_SANDBOX"
    } else {
        nested_source_with_workspace(
            project,
            (!is_same_root).then_some(workspace_toml),
            global.table(),
            &["sandbox", "mode"],
            user_source,
        )
    };
    let (sandbox_mode, sandbox_mode_source) = select_security_value(
        candidate_mode,
        candidate_mode_source,
        posture.posture.sandbox_mode(),
        posture.sources.sandbox_mode,
        |candidate, floor| candidate.loosens(floor),
    );
    entries.push(EffectiveConfigEntry::new(
        "sandbox.mode",
        sandbox_mode.as_str(),
        sandbox_mode_source,
        GROUP_SCRIPTS,
    ));

    let allow_degraded_source = nested_source_with_workspace(
        project,
        (!is_same_root).then_some(workspace_toml),
        global.table(),
        &["sandbox", "allow-degraded"],
        user_source,
    );
    let (allow_degraded, allow_degraded_source) = select_security_value(
        sandbox_options.allow_degraded,
        allow_degraded_source,
        posture.posture.sandbox_allow_degraded(),
        posture.sources.sandbox_allow_degraded,
        |candidate, floor| candidate && !floor,
    );
    entries.push(EffectiveConfigEntry::new(
        "sandbox.allow-degraded",
        allow_degraded,
        allow_degraded_source,
        GROUP_SCRIPTS,
    ));

    let user_read_allow = read_string_array(global, "script-read-allow", global_path)?;
    let project_read_allow = package_json
        .pointer("/lpm/scripts/sandboxReadAllow")
        .map(|value| json_string_array(value, "package.json > lpm > scripts > sandboxReadAllow"))
        .transpose()?
        .unwrap_or_default();
    lpm_sandbox::resolve_sandbox_read_allow(project_dir, &project_read_allow, &user_read_allow)
        .map_err(|error| LpmError::Config(error.to_string()))?;
    let read_allow = merge_unique(project_read_allow, user_read_allow);
    let read_allow_source = merged_source([
        package_json
            .pointer("/lpm/scripts/sandboxReadAllow")
            .is_some()
            .then_some(PACKAGE_JSON_SOURCE),
        global
            .get_value("script-read-allow")
            .is_some()
            .then_some(user_source),
    ]);
    entries.push(EffectiveConfigEntry::new(
        "script-read-allow",
        serde_json::json!(read_allow),
        read_allow_source,
        GROUP_SCRIPTS,
    ));

    let max_write_roots = effective_max_write_roots(global, global_path)?;
    entries.push(EffectiveConfigEntry::new(
        "max-sandbox-write-roots",
        serde_json::json!(max_write_roots),
        if global.get_value("max-sandbox-write-roots").is_some() {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        GROUP_SCRIPTS,
    ));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn add_security_entries(
    entries: &mut Vec<EffectiveConfigEntry>,
    warnings: &mut Vec<serde_json::Value>,
    human_warnings: &mut Vec<String>,
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    package_json: &serde_json::Value,
    global: &GlobalConfig,
    global_path: &Path,
    user_source: &str,
    posture: &EffectiveAuthorizedPosture,
) -> Result<(), LpmError> {
    let lpm = package.lpm.as_ref();
    let workspace_root_age_config =
        crate::release_age_config::workspace_root_release_age_config(project_dir)?
            .map(|(_, config)| config)
            .unwrap_or_default();
    let global_release_age =
        read_optional_u64(global, crate::release_age_config::GLOBAL_KEY, global_path)?;
    let mut package_manager_age = None;
    let (candidate_age, candidate_age_source) = if let Some(value) =
        lpm.and_then(|lpm| lpm.minimum_release_age)
    {
        (value, PACKAGE_JSON_SOURCE)
    } else if let Some(value) = workspace_root_age_config.minimum_release_age_secs {
        (value, WORKSPACE_PACKAGE_JSON_SOURCE)
    } else if let Some(value) = global_release_age {
        (value, user_source)
    } else if let Some(age) = crate::release_age_config::package_manager_release_age(project_dir)?
        .filter(|age| age.secs >= posture.posture.minimum_release_age_secs())
    {
        let age = package_manager_age.insert(age);
        (age.secs, age.setting)
    } else {
        (
            crate::release_age_config::DEFAULT_MIN_RELEASE_AGE_SECS,
            DEFAULT_SOURCE,
        )
    };
    let (release_age, release_age_source) = select_security_value(
        candidate_age,
        candidate_age_source,
        posture.posture.minimum_release_age_secs(),
        posture.sources.minimum_release_age_secs,
        |candidate, floor| candidate < floor,
    );
    entries.push(EffectiveConfigEntry::new(
        crate::release_age_config::GLOBAL_KEY,
        release_age,
        release_age_source,
        GROUP_SECURITY,
    ));

    let project_policy = lpm
        .and_then(|lpm| lpm.minimum_release_age_policy.as_deref())
        .map(|raw| {
            crate::release_age_config::ReleaseAgePolicy::parse(
                "package.json > lpm > minimumReleaseAgePolicy",
                raw,
            )
        })
        .transpose()?;
    let global_policy = global
        .get_value(crate::release_age_config::GLOBAL_POLICY_KEY)
        .map(|value| {
            value.as_str().ok_or_else(|| {
                LpmError::Config(format!(
                    "`release-age-policy` in {} must be a string",
                    global_path.display()
                ))
            })
        })
        .transpose()?
        .map(|raw| {
            crate::release_age_config::ReleaseAgePolicy::parse(
                &format!("{} > release-age-policy", global_path.display()),
                raw,
            )
        })
        .transpose()?;
    let (candidate_policy, candidate_policy_source) = if let Some(value) = project_policy {
        (value, PACKAGE_JSON_SOURCE)
    } else if let Some(value) = workspace_root_age_config.minimum_release_age_policy {
        (value, WORKSPACE_PACKAGE_JSON_SOURCE)
    } else if let Some(value) = global_policy {
        (value, user_source)
    } else if let Some(age) = &package_manager_age {
        (
            crate::release_age_config::ReleaseAgePolicy::Strict,
            age.setting,
        )
    } else {
        (
            crate::release_age_config::ReleaseAgePolicy::Direct,
            DEFAULT_SOURCE,
        )
    };
    let (release_policy, release_policy_source) = select_security_value(
        candidate_policy,
        candidate_policy_source,
        posture.posture.release_age_policy(),
        posture.sources.release_age_policy,
        |candidate, floor| candidate.loosens(floor),
    );
    entries.push(EffectiveConfigEntry::new(
        "release-age-policy",
        release_policy.as_str(),
        release_policy_source,
        GROUP_SECURITY,
    ));

    let project_excludes = lpm
        .map(|lpm| lpm.minimum_release_age_exclude.clone())
        .unwrap_or_default();
    let global_excludes = read_string_array(global, "minimum-release-age-exclude", global_path)?;
    let project_excludes = crate::release_age_config::validate_release_age_excludes(
        "package.json > lpm > minimumReleaseAgeExclude",
        &project_excludes,
    )?;
    let global_excludes = crate::release_age_config::validate_release_age_excludes(
        &format!("{} > minimum-release-age-exclude", global_path.display()),
        &global_excludes,
    )?;
    let inherits_root_age = lpm.and_then(|lpm| lpm.minimum_release_age).is_none();
    let managed_cooldown = posture.managed_floors.cooldown_is_active(release_age);
    let managed_excludes = posture.managed_floors.minimum_release_age_exclude.clone();
    let has_managed_excludes = !managed_excludes.is_empty();
    let (excludes, excludes_source) = if managed_cooldown {
        let allowed_project: Vec<String> = project_excludes
            .into_iter()
            .filter(|selector| {
                lpm_cli_config::release_age_config::exclusion_selector_covered_by_allowlist(
                    selector,
                    &managed_excludes,
                )
            })
            .collect();
        let allowed_workspace: Vec<String> = if inherits_root_age {
            workspace_root_age_config
                .minimum_release_age_exclude
                .into_iter()
                .filter(|selector| {
                    lpm_cli_config::release_age_config::exclusion_selector_covered_by_allowlist(
                        selector,
                        &managed_excludes,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        let allowed_global: Vec<String> = global_excludes
            .into_iter()
            .filter(|selector| {
                lpm_cli_config::release_age_config::exclusion_selector_covered_by_allowlist(
                    selector,
                    &managed_excludes,
                )
            })
            .collect();
        let merged = merge_unique(
            merge_unique(managed_excludes, allowed_project),
            merge_unique(allowed_workspace, allowed_global),
        );
        let source = if has_managed_excludes {
            posture_source(PostureSourceKind::ManagedPolicy).to_string()
        } else {
            DEFAULT_SOURCE.to_string()
        };
        (merged, source)
    } else {
        let workspace_excludes = if inherits_root_age {
            workspace_root_age_config.minimum_release_age_exclude
        } else {
            Vec::new()
        };
        let has_workspace_excludes = !workspace_excludes.is_empty();
        let package_manager_excludes = package_manager_age
            .filter(|_| {
                posture.posture.minimum_release_age_secs() == 0
                    && global_release_age.unwrap_or(0) == 0
            })
            .filter(|age| !age.exclude.is_empty());
        let excludes = merge_unique(
            merge_unique(managed_excludes, project_excludes),
            merge_unique(workspace_excludes, global_excludes),
        );
        let excludes = match &package_manager_excludes {
            Some(age) => merge_unique(excludes, age.exclude.clone()),
            None => excludes,
        };
        let excludes_source = merged_source([
            has_managed_excludes.then_some(posture_source(PostureSourceKind::ManagedPolicy)),
            package_json
                .pointer("/lpm/minimumReleaseAgeExclude")
                .is_some()
                .then_some(PACKAGE_JSON_SOURCE),
            has_workspace_excludes.then_some(WORKSPACE_PACKAGE_JSON_SOURCE),
            global
                .get_value("minimum-release-age-exclude")
                .is_some()
                .then_some(user_source),
            package_manager_excludes.as_ref().map(|age| age.setting),
        ]);
        (excludes, excludes_source)
    };
    entries.push(EffectiveConfigEntry::new(
        "minimum-release-age-exclude",
        serde_json::json!(excludes),
        excludes_source,
        GROUP_SECURITY,
    ));

    let allow_unverifiable_key =
        crate::release_age_config::GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY;
    let global_allow_unverifiable = read_string_array(global, allow_unverifiable_key, global_path)?;
    let global_allow_unverifiable =
        crate::release_age_config::validate_allow_unverifiable_registries(
            &format!("{} > {allow_unverifiable_key}", global_path.display()),
            &global_allow_unverifiable,
        )?;
    let managed_allow_unverifiable = posture
        .managed_floors
        .minimum_release_age_allow_unverifiable_registries
        .clone();
    let has_managed_allow_unverifiable = !managed_allow_unverifiable.is_empty();
    let has_global_allow_unverifiable = global.get_value(allow_unverifiable_key).is_some();
    if has_managed_allow_unverifiable || has_global_allow_unverifiable {
        let (allow_unverifiable, allow_unverifiable_source) = if managed_cooldown {
            let source = if has_managed_allow_unverifiable {
                posture_source(PostureSourceKind::ManagedPolicy).to_string()
            } else {
                DEFAULT_SOURCE.to_string()
            };
            (managed_allow_unverifiable, source)
        } else {
            let merged = merge_unique(managed_allow_unverifiable, global_allow_unverifiable);
            let source = merged_source([
                has_managed_allow_unverifiable
                    .then_some(posture_source(PostureSourceKind::ManagedPolicy)),
                has_global_allow_unverifiable.then_some(user_source),
            ]);
            (merged, source)
        };
        entries.push(EffectiveConfigEntry::new(
            allow_unverifiable_key,
            serde_json::json!(allow_unverifiable),
            allow_unverifiable_source,
            GROUP_SECURITY,
        ));
    }

    let env_sigstore = std::env::var("LPM_PROVENANCE_ENFORCE").ok();
    let sigstore_verify_raw = read_nested_optional_string_choice(
        global,
        &["sigstore", "verify"],
        global_path,
        &["deny", "warn", "off"],
    )?;
    let (candidate_sigstore, sigstore_source_kind) =
        crate::provenance_fetch::EnforceMode::resolve_from_chain(env_sigstore.as_deref(), || {
            sigstore_verify_raw.map(str::to_string)
        });
    let candidate_sigstore_source = match sigstore_source_kind {
        crate::provenance_fetch::EnforceModeSource::Env => "LPM_PROVENANCE_ENFORCE",
        crate::provenance_fetch::EnforceModeSource::Config => user_source,
        crate::provenance_fetch::EnforceModeSource::Default => DEFAULT_SOURCE,
    };
    let (sigstore, sigstore_source) = select_security_value(
        candidate_sigstore,
        candidate_sigstore_source,
        posture.posture.sigstore_verify(),
        posture.sources.sigstore_verify,
        crate::security_floor::sigstore_loosens,
    );
    entries.push(EffectiveConfigEntry::new(
        "sigstore.verify",
        crate::security_floor::sigstore_mode_name(sigstore),
        sigstore_source,
        GROUP_SECURITY,
    ));

    let sigstore_scope_raw = read_nested_optional_string_choice(
        global,
        &["sigstore", "scope"],
        global_path,
        &["approved", "all"],
    )?;
    let sigstore_scope =
        crate::provenance_fetch::VerificationScope::from_config(sigstore_scope_raw)?;
    entries.push(EffectiveConfigEntry::new(
        "sigstore.scope",
        if sigstore_scope.verifies_all() {
            "all"
        } else {
            "approved"
        },
        nested_source(
            &toml::map::Map::new(),
            global.table(),
            &["sigstore", "scope"],
            user_source,
        ),
        GROUP_SECURITY,
    ));
    let sigstore_availability_raw = read_nested_optional_string_choice(
        global,
        &["sigstore", "availability"],
        global_path,
        &["best-effort", "strict"],
    )?;
    let sigstore_availability =
        crate::provenance_fetch::AvailabilityMode::from_config(sigstore_availability_raw)?;
    entries.push(EffectiveConfigEntry::new(
        "sigstore.availability",
        if sigstore_availability.is_strict() {
            "strict"
        } else {
            "best-effort"
        },
        nested_source(
            &toml::map::Map::new(),
            global.table(),
            &["sigstore", "availability"],
            user_source,
        ),
        GROUP_SECURITY,
    ));

    let signatures_env = std::env::var("LPM_VERIFY_REGISTRY_SIGNATURES")
        .ok()
        .and_then(|value| super::parse_env_bool(&value));
    let configured_signatures = read_optional_bool(global, "signatures", global_path)?;
    let signatures = signatures_env.or(configured_signatures).unwrap_or(false);
    let signatures_source = if signatures_env.is_some() {
        "LPM_VERIFY_REGISTRY_SIGNATURES"
    } else if configured_signatures.is_some() {
        user_source
    } else {
        DEFAULT_SOURCE
    };
    entries.push(EffectiveConfigEntry::new(
        "signatures",
        signatures,
        signatures_source,
        GROUP_SECURITY,
    ));

    let configured_trust_policy = read_optional_string_choice(
        global,
        "trust-policy",
        global_path,
        &["off", "no-downgrade"],
    )?
    .and_then(lpm_resolver::TrustPolicyMode::parse);
    let (trust_policy, trust_policy_source) = if let Some(candidate) = configured_trust_policy {
        select_security_value(
            candidate,
            user_source,
            posture.posture.trust_policy(),
            posture.sources.trust_policy,
            |candidate, floor| candidate.loosens(floor),
        )
    } else if !matches!(
        posture.sources.trust_policy,
        PostureSourceKind::BuiltinDefault
    ) {
        (
            posture.posture.trust_policy(),
            posture_source(posture.sources.trust_policy).to_string(),
        )
    } else {
        (
            crate::trust_policy_config::DEFAULT_TRUST_POLICY,
            DEFAULT_SOURCE.to_string(),
        )
    };
    entries.push(EffectiveConfigEntry::new(
        "trust-policy",
        trust_policy.as_str(),
        trust_policy_source,
        GROUP_SECURITY,
    ));

    let ignore_after_req = crate::trust_policy_config::trust_policy_ignore_after_request(global)?;
    let (ignore_after, ignore_after_source) = match ignore_after_req.source {
        crate::trust_policy_config::TrustPolicyRequestSource::Config => select_security_value(
            ignore_after_req.secs,
            user_source,
            posture.posture.trust_policy_ignore_after_secs(),
            posture.sources.trust_policy_ignore_after_secs,
            crate::trust_policy_config::trust_policy_ignore_after_loosens,
        ),
        crate::trust_policy_config::TrustPolicyRequestSource::Default => {
            if !matches!(
                posture.sources.trust_policy_ignore_after_secs,
                PostureSourceKind::BuiltinDefault
            ) {
                (
                    posture.posture.trust_policy_ignore_after_secs(),
                    posture_source(posture.sources.trust_policy_ignore_after_secs).to_string(),
                )
            } else {
                (None, DEFAULT_SOURCE.to_string())
            }
        }
    };
    entries.push(EffectiveConfigEntry::new(
        crate::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY,
        ignore_after.unwrap_or(0),
        ignore_after_source,
        GROUP_SECURITY,
    ));

    let configured_trust_excludes =
        crate::trust_policy_config::read_trust_policy_excludes_strings(global)?;
    let (trust_excludes, trust_excludes_source) = if posture.sources.trust_policy
        == PostureSourceKind::ManagedPolicy
        && posture.posture.trust_policy().is_no_downgrade()
    {
        (
            Vec::new(),
            posture_source(posture.sources.trust_policy).to_string(),
        )
    } else {
        let approved: std::collections::HashSet<&str> = posture
            .posture
            .trust_policy_exclude
            .iter()
            .map(String::as_str)
            .collect();
        let effective_excludes: Vec<String> = configured_trust_excludes
            .into_iter()
            .filter(|selector| approved.contains(selector.as_str()))
            .collect();
        let source = if effective_excludes.is_empty() {
            DEFAULT_SOURCE.to_string()
        } else {
            user_source.to_string()
        };
        (effective_excludes, source)
    };
    entries.push(EffectiveConfigEntry::new(
        crate::trust_policy_config::TRUST_POLICY_EXCLUDE_KEY,
        serde_json::json!(trust_excludes),
        trust_excludes_source,
        GROUP_SECURITY,
    ));

    let exotic_subdeps_req = crate::exotic_subdeps_config::exotic_subdeps_request(global)?;
    let (block_exotic_subdeps, block_exotic_subdeps_source) = match exotic_subdeps_req.source {
        crate::exotic_subdeps_config::ExoticSubdepsRequestSource::Config => select_security_value(
            exotic_subdeps_req.enabled,
            user_source,
            posture.posture.block_exotic_subdeps(),
            posture.sources.block_exotic_subdeps,
            |requested, floor| !requested && floor,
        ),
        crate::exotic_subdeps_config::ExoticSubdepsRequestSource::Default => {
            if !matches!(
                posture.sources.block_exotic_subdeps,
                PostureSourceKind::BuiltinDefault
            ) {
                (
                    posture.posture.block_exotic_subdeps(),
                    posture_source(posture.sources.block_exotic_subdeps).to_string(),
                )
            } else {
                (
                    crate::exotic_subdeps_config::DEFAULT_BLOCK_EXOTIC_SUBDEPS,
                    DEFAULT_SOURCE.to_string(),
                )
            }
        }
    };
    entries.push(EffectiveConfigEntry::new(
        crate::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY,
        block_exotic_subdeps,
        block_exotic_subdeps_source,
        GROUP_SECURITY,
    ));

    let config_typosquat = match global.get_value("typosquat-guard") {
        Some(value) => {
            let raw = value.as_str().ok_or_else(|| {
                invalid_global_value(global_path, "typosquat-guard", "default | on | off")
            })?;
            Some(
                crate::commands::config::TyposquatGuardSelection::parse(raw).ok_or_else(|| {
                    invalid_global_value(global_path, "typosquat-guard", "default | on | off")
                })?,
            )
        }
        None => None,
    };
    let env_typosquat_raw = std::env::var("LPM_TYPOSQUAT_GUARD").ok();
    let env_typosquat =
        crate::typosquat_guard::parse_typosquat_env_value(env_typosquat_raw.as_deref());
    if env_typosquat == Some(crate::typosquat_guard::TyposquatEnvValue::Invalid)
        && let Some(raw) = env_typosquat_raw.as_deref()
    {
        let trimmed = raw.trim();
        let message = format!(
            "ignoring invalid LPM_TYPOSQUAT_GUARD value `{trimmed}` (typosquat_env_invalid); expected on|1|true|yes|enabled or off|0|false|no|disabled"
        );
        warnings.push(serde_json::json!({
            "code": "typosquat_env_invalid",
            "key": "LPM_TYPOSQUAT_GUARD",
            "value": trimmed,
            "message": message,
        }));
        human_warnings.push(message);
    }
    let (typosquat, typosquat_source) =
        if env_typosquat == Some(crate::typosquat_guard::TyposquatEnvValue::On) {
            if matches!(
                posture.sources.typosquat_guard,
                PostureSourceKind::ManagedPolicy
            ) && !posture.posture.typosquat_guard().disables_guard()
            {
                (
                    posture.posture.typosquat_guard(),
                    posture_source(posture.sources.typosquat_guard).to_string(),
                )
            } else {
                (
                    crate::commands::config::TyposquatGuardSelection::On,
                    "LPM_TYPOSQUAT_GUARD".to_string(),
                )
            }
        } else if let Some(candidate) = config_typosquat {
            select_security_value(
                candidate,
                user_source,
                posture.posture.typosquat_guard(),
                posture.sources.typosquat_guard,
                |candidate, floor| candidate.loosens(floor),
            )
        } else if env_typosquat == Some(crate::typosquat_guard::TyposquatEnvValue::Off)
            && !crate::security_floor::force_security_floor_enabled(global)
            && !matches!(
                posture.sources.typosquat_guard,
                PostureSourceKind::ManagedPolicy
            )
            && posture.posture.typosquat_guard().disables_guard()
        {
            (
                crate::commands::config::TyposquatGuardSelection::Off,
                "LPM_TYPOSQUAT_GUARD".to_string(),
            )
        } else if !matches!(
            posture.sources.typosquat_guard,
            PostureSourceKind::BuiltinDefault
        ) {
            (
                posture.posture.typosquat_guard(),
                posture_source(posture.sources.typosquat_guard).to_string(),
            )
        } else {
            (
                crate::commands::config::TyposquatGuardSelection::Default,
                DEFAULT_SOURCE.to_string(),
            )
        };
    entries.push(EffectiveConfigEntry::new(
        "typosquat-guard",
        typosquat.as_str(),
        typosquat_source,
        GROUP_SECURITY,
    ));

    let (candidate_key_storage, candidate_key_storage_source) = if let Some(raw_env) =
        std::env::var_os(lpm_common::key_storage::KEY_STORAGE_ENV)
        && !raw_env.to_string_lossy().trim().is_empty()
    {
        let value = raw_env.to_str().ok_or_else(|| {
            LpmError::Config(format!(
                "invalid `{}` value: expected `keyring` or `file`",
                lpm_common::key_storage::KEY_STORAGE_ENV
            ))
        })?;
        (
            lpm_common::key_storage::KeyStorageMode::parse(value).map_err(LpmError::Config)?,
            lpm_common::key_storage::KEY_STORAGE_ENV,
        )
    } else if let Some(value) = global.get_value(lpm_common::key_storage::KEY_STORAGE_CONFIG_KEY) {
        let raw = value.as_str().ok_or_else(|| {
            invalid_global_value(
                global_path,
                lpm_common::key_storage::KEY_STORAGE_CONFIG_KEY,
                "keyring | file",
            )
        })?;
        (
            lpm_common::key_storage::KeyStorageMode::parse(raw).map_err(LpmError::Config)?,
            user_source,
        )
    } else {
        (
            lpm_common::key_storage::KeyStorageMode::Keyring,
            DEFAULT_SOURCE,
        )
    };
    if candidate_key_storage == lpm_common::key_storage::KeyStorageMode::File {
        let root = match global_path.parent() {
            Some(dir) => lpm_common::LpmRoot::from_dir(dir.to_path_buf()),
            None => lpm_common::LpmRoot::from_env()?,
        };
        lpm_common::key_storage::check_file_key_storage_allowed_for_root(&root)
            .map_err(LpmError::Config)?;
        lpm_common::key_storage::check_file_key_storage_platform_policy()
            .map_err(LpmError::Config)?;
    }
    entries.push(EffectiveConfigEntry::new(
        lpm_common::key_storage::KEY_STORAGE_CONFIG_KEY,
        candidate_key_storage.as_str(),
        candidate_key_storage_source,
        GROUP_SECURITY,
    ));

    let config_firewall = crate::npm_firewall_config::config_mode(global)?;
    let env_firewall = crate::npm_firewall_config::env_mode()?;
    let firewall_env_source = if std::env::var_os("LPM_NPM_FIREWALL").is_some() {
        "LPM_NPM_FIREWALL"
    } else {
        "LPM_EXPERIMENT_NPM_FIREWALL"
    };
    let combined_firewall_source = format!("{user_source} + {firewall_env_source}");
    let (candidate_firewall, candidate_firewall_source) = match (config_firewall, env_firewall) {
        (Some(config), Some(env)) => (config.stricter(env), combined_firewall_source.as_str()),
        (Some(config), None) => (config, user_source),
        (None, Some(env)) => (env, firewall_env_source),
        (None, None) => (
            posture.posture.firewall_mode(),
            posture_source(posture.sources.firewall_mode),
        ),
    };
    let (firewall, firewall_source) = select_security_value(
        candidate_firewall,
        candidate_firewall_source,
        posture.posture.firewall_mode(),
        posture.sources.firewall_mode,
        |candidate, floor| candidate.loosens(floor),
    );
    entries.push(EffectiveConfigEntry::new(
        "firewall.mode",
        firewall.as_str(),
        firewall_source,
        GROUP_SECURITY,
    ));
    add_firewall_policy_entries(entries, global, user_source, posture, firewall)?;

    let integrity = crate::commands::config::resolve_object_integrity_policy(global)?;
    entries.push(EffectiveConfigEntry::new(
        "integrity",
        integrity.as_str(),
        if std::env::var_os(lpm_store::v2::ENV_V2_OBJECT_INTEGRITY).is_some() {
            lpm_store::v2::ENV_V2_OBJECT_INTEGRITY
        } else if global.get_value("integrity").is_some() {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        GROUP_SECURITY,
    ));

    let source_analysis = crate::source_analysis_config::read_install_time_source_analysis(global)?;
    let (source_analysis, source_analysis_source) = select_security_value(
        source_analysis,
        if global
            .get_value(crate::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY)
            .is_some()
        {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        posture.posture.install_time_source_analysis(),
        posture.sources.install_time_source_analysis,
        |candidate, floor| !candidate && floor,
    );
    entries.push(EffectiveConfigEntry::new(
        crate::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY,
        source_analysis,
        source_analysis_source,
        GROUP_SECURITY,
    ));
    let socket_request = crate::socket_config::firewall_request(global)?;
    let (socket_firewall, socket_firewall_source) = select_security_value(
        socket_request.enabled,
        match socket_request.source {
            crate::socket_config::FirewallRequestSource::Env => crate::socket_config::FIREWALL_ENV,
            crate::socket_config::FirewallRequestSource::Config => user_source,
            crate::socket_config::FirewallRequestSource::Default => DEFAULT_SOURCE,
        },
        posture.posture.socket_firewall(),
        posture.sources.socket_firewall,
        |candidate, floor| !candidate && floor,
    );
    entries.push(EffectiveConfigEntry::new(
        crate::socket_config::FIREWALL_SETTING,
        socket_firewall,
        socket_firewall_source,
        GROUP_SECURITY,
    ));
    let insights = crate::lpm_insights_config::read_fetch_lpm_security_insights(global)?;
    entries.push(EffectiveConfigEntry::new(
        crate::lpm_insights_config::FETCH_LPM_SECURITY_INSIGHTS_KEY,
        insights,
        if global
            .get_value(crate::lpm_insights_config::FETCH_LPM_SECURITY_INSIGHTS_KEY)
            .is_some()
        {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        GROUP_SECURITY,
    ));
    Ok(())
}

fn add_firewall_policy_entries(
    entries: &mut Vec<EffectiveConfigEntry>,
    global: &GlobalConfig,
    user_source: &str,
    posture: &EffectiveAuthorizedPosture,
    firewall_mode: crate::npm_firewall_config::NpmFirewallMode,
) -> Result<(), LpmError> {
    let requested = crate::npm_firewall_config::config_policy_request(global)?;
    let runtime_requested = crate::npm_firewall_config::runtime_policy_request(global, posture)?;
    let approved = posture.posture.firewall_policy_profile();
    let tableless = crate::npm_firewall_config::runtime_policy_profile(None, posture);
    let (requested_mode, floor_mode) = crate::npm_firewall_config::policy_comparison_modes(
        firewall_mode,
        posture.posture.firewall_mode(),
        matches!(
            posture.sources.firewall_policies,
            PostureSourceKind::ManagedPolicy
        ),
    );
    let policies = global
        .get_table("firewall")
        .and_then(|table| table.get("npm"))
        .and_then(toml::Value::as_table)
        .and_then(|table| table.get("policies"))
        .and_then(toml::Value::as_table);
    let policy_source = |key: &str| {
        if policies.is_some_and(|policies| policies.contains_key(key)) {
            user_source
        } else {
            DEFAULT_SOURCE
        }
    };
    for key in [
        crate::npm_firewall_config::TRUSTED_PUBLIC_MALICIOUS_ADVISORIES_POLICY_KEY,
        crate::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
        crate::npm_firewall_config::LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY,
        crate::npm_firewall_config::LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY,
        crate::npm_firewall_config::LPM_AI_TELEMETRY_POLICY_KEY,
        crate::npm_firewall_config::CRITICAL_VULNERABILITY_POLICY_KEY,
        crate::npm_firewall_config::LPM_AI_SUSPICIOUS_POLICY_KEY,
    ] {
        let Some(approved_action) = crate::npm_firewall_config::policy_action(&approved, key)
        else {
            continue;
        };
        let config_source: Cow<'_, str> = match key {
            crate::npm_firewall_config::LPM_AI_SUSPICIOUS_POLICY_KEY
                if policies.is_some_and(|policies| {
                    policies.contains_key(
                        crate::npm_firewall_config::LEGACY_STATIC_ONLY_SUSPICIOUS_POLICY_KEY,
                    )
                }) =>
            {
                Cow::Borrowed(user_source)
            }
            crate::npm_firewall_config::LPM_AI_TELEMETRY_POLICY_KEY => {
                match crate::npm_firewall_config::telemetry_policy_origin(policies) {
                    TelemetryPolicyOrigin::Config => Cow::Borrowed(user_source),
                    TelemetryPolicyOrigin::InheritedFromAiSuspicious => Cow::Owned(format!(
                        "inherited from {} ({user_source})",
                        crate::npm_firewall_config::LPM_AI_SUSPICIOUS_POLICY_KEY
                    )),
                    TelemetryPolicyOrigin::Default => Cow::Borrowed(DEFAULT_SOURCE),
                }
            }
            _ => Cow::Borrowed(policy_source(key)),
        };
        // Only a group the table names is a request; the rest run as they
        // would without a table.
        let named = config_source.as_ref() != DEFAULT_SOURCE;
        let literal = requested
            .as_ref()
            .filter(|_| named)
            .and_then(|requested| crate::npm_firewall_config::policy_action(requested, key));
        let sent = runtime_requested
            .as_ref()
            .and_then(|requested| crate::npm_firewall_config::policy_action(requested, key));
        let (value, source) = match literal {
            // Telemetry following `lpm_ai_suspicious` holds at a stricter
            // approved action; installs send that, and the posture set it.
            Some(action) if sent.is_some_and(|sent| sent != action) => (
                sent.unwrap_or(action),
                posture_source(posture.sources.firewall_policies).to_string(),
            ),
            Some(action) => select_security_value(
                action,
                &config_source,
                approved_action,
                posture.sources.firewall_policies,
                |candidate, floor| {
                    crate::npm_firewall_config::policy_action_loosens(
                        requested_mode,
                        candidate,
                        floor_mode,
                        floor,
                    )
                },
            ),
            // Without a table installs run `tableless` as resolved: the
            // default, raised to any stricter approved action.
            None => match crate::npm_firewall_config::policy_action(&tableless, key) {
                Some(action) if action != approved_action => (action, DEFAULT_SOURCE.to_string()),
                _ => (
                    approved_action,
                    posture_source(posture.sources.firewall_policies).to_string(),
                ),
            },
        };
        entries.push(EffectiveConfigEntry::new(
            format!("firewall.npm.policies.{key}"),
            value.as_str(),
            source,
            GROUP_SECURITY,
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn add_install_entries(
    entries: &mut Vec<EffectiveConfigEntry>,
    project_dir: &Path,
    package: &lpm_workspace::PackageJson,
    root_package: &lpm_workspace::PackageJson,
    project_toml: &toml::map::Map<String, toml::Value>,
    project_toml_path: &Path,
    workspace_toml: &toml::map::Map<String, toml::Value>,
    workspace_toml_path: &Path,
    global: &GlobalConfig,
    global_path: &Path,
    user_source: &str,
    workspace_detected: bool,
    posture: &EffectiveAuthorizedPosture,
) -> Result<(), LpmError> {
    let root_dir = if workspace_detected {
        workspace_toml_path.parent()
    } else {
        project_toml_path.parent()
    };
    let _ = read_optional_bool(global, "engine-strict", global_path)?;
    let resolved_engine_strict = crate::engine_strict_config::resolve_policy_with_global(
        false,
        root_dir,
        root_package,
        global,
    );
    let project_npmrc_source = if workspace_detected {
        root_dir.map_or_else(
            || ".npmrc".to_string(),
            |dir| dir.join(".npmrc").display().to_string(),
        )
    } else {
        ".npmrc".to_string()
    };
    let user_npmrc_source = std::env::var_os("NPM_CONFIG_USERCONFIG")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("npm_config_userconfig").filter(|value| !value.is_empty()))
        .map_or_else(
            || "~/.npmrc".to_string(),
            |value| std::path::PathBuf::from(value).display().to_string(),
        );
    let engine_strict_source = match resolved_engine_strict.source {
        crate::engine_strict_config::EngineStrictSource::PackageJson => PACKAGE_JSON_SOURCE,
        crate::engine_strict_config::EngineStrictSource::ProjectNpmrc => {
            project_npmrc_source.as_str()
        }
        crate::engine_strict_config::EngineStrictSource::GlobalConfig => user_source,
        crate::engine_strict_config::EngineStrictSource::UserNpmrc => user_npmrc_source.as_str(),
        crate::engine_strict_config::EngineStrictSource::CliFlag
        | crate::engine_strict_config::EngineStrictSource::Default => DEFAULT_SOURCE,
    };
    entries.push(EffectiveConfigEntry::new(
        "engine-strict",
        resolved_engine_strict.root,
        engine_strict_source,
        GROUP_INSTALL,
    ));
    entries.push(EffectiveConfigEntry::new(
        "engine-strict-dependencies",
        resolved_engine_strict.dependencies,
        engine_strict_source,
        GROUP_INSTALL,
    ));

    let global_runtime_auto_download =
        read_optional_bool(global, "runtime-auto-download", global_path)?;
    let runtime_auto_download = global_runtime_auto_download.unwrap_or(true);
    entries.push(EffectiveConfigEntry::new(
        "runtime-auto-download",
        runtime_auto_download,
        if global_runtime_auto_download.is_some() {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        GROUP_INSTALL,
    ));

    let project_dir_for_verify = project_toml_path.parent().unwrap_or(Path::new("."));
    let owned_workspace_root = if workspace_detected {
        crate::verify_deps::resolve_workspace_ownership(project_dir_for_verify, false).0
    } else {
        None
    };
    let workspace_root_for_verify = owned_workspace_root.as_deref();

    let (pm_on_fail, pm_on_fail_source) = if let Some(value) =
        crate::package_manager_policy::read_pm_on_fail_env()?
    {
        (value, crate::package_manager_policy::PM_ON_FAIL_ENV)
    } else if let Some(value) = crate::package_manager_policy::read_pm_on_fail_from_table_scoped(
        project_toml,
        project_toml_path,
        false,
    )? {
        (value, PROJECT_TOML_SOURCE)
    } else if let Some(owned_ws_root) = workspace_root_for_verify
        && !lpm_workspace::is_same_directory(project_dir_for_verify, owned_ws_root)
        && workspace_toml_path.parent().is_some_and(|workspace_dir| {
            lpm_workspace::is_same_directory(workspace_dir, owned_ws_root)
        })
        && let Some(value) = crate::package_manager_policy::read_pm_on_fail_from_table_scoped(
            workspace_toml,
            workspace_toml_path,
            false,
        )?
    {
        (value, WORKSPACE_TOML_SOURCE)
    } else if let Some(value) = crate::package_manager_policy::read_pm_on_fail_from_table_scoped(
        global.table(),
        global_path,
        true,
    )? {
        (value, user_source)
    } else {
        (
            crate::package_manager_policy::PmOnFailMode::Warn,
            DEFAULT_SOURCE,
        )
    };
    entries.push(EffectiveConfigEntry::new(
        crate::package_manager_policy::PM_ON_FAIL_KEY,
        pm_on_fail.as_str(),
        pm_on_fail_source,
        GROUP_INSTALL,
    ));

    let lpm = package.lpm.as_ref();
    let global_strict_peers = read_optional_bool(global, "strict-peer-dependencies", global_path)?;
    let strict_peers = lpm
        .and_then(|lpm| lpm.strict_peer_dependencies)
        .or(global_strict_peers)
        .unwrap_or(false);
    entries.push(EffectiveConfigEntry::new(
        "strict-peer-dependencies",
        strict_peers,
        if lpm.and_then(|lpm| lpm.strict_peer_dependencies).is_some() {
            PACKAGE_JSON_SOURCE
        } else if global_strict_peers.is_some() {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        GROUP_INSTALL,
    ));
    let global_strict_hoist = read_optional_bool(global, "strict-hoist", global_path)?;
    let workspace_strict_hoist =
        lpm_workspace::find_workspace_location_with_package(project_dir_for_verify)
            .ok()
            .flatten()
            .and_then(|(location, root_pkg)| {
                (location.undeclared_project.is_none()
                    && !lpm_workspace::is_same_directory(&location.root, project_dir_for_verify))
                .then(|| root_pkg.lpm.and_then(|lpm| lpm.strict_hoist))
                .flatten()
            });
    let npmrc_hoist = {
        let home = lpm_common::npm_home_dir();
        lpm_registry::NpmrcConfig::read_setting(project_dir_for_verify, home.as_deref(), "hoist")
            .and_then(|raw| {
                if raw.eq_ignore_ascii_case("false") {
                    Some(true)
                } else if raw.eq_ignore_ascii_case("true") {
                    Some(false)
                } else {
                    None
                }
            })
    };
    let owned_root_pkg_for_strict = workspace_root_for_verify.map(|_| root_package);
    let (resolved_linker_for_strict, _) =
        crate::linker_config::resolve_effective_linker_with_source_and_workspace_root(
            None,
            package,
            owned_root_pkg_for_strict,
            global,
            workspace_detected,
        )
        .map_err(LpmError::Config)?;
    let (strict_hoist, strict_hoist_source) = match resolved_linker_for_strict {
        lpm_linker::LinkerMode::Isolated => (true, "linker=isolated"),
        lpm_linker::LinkerMode::Hoisted => (false, "linker=hoisted"),
        lpm_linker::LinkerMode::Linked => {
            let val = lpm
                .and_then(|lpm| lpm.strict_hoist)
                .or(workspace_strict_hoist)
                .or(npmrc_hoist)
                .or(global_strict_hoist)
                .unwrap_or(false);
            let src = if lpm.and_then(|lpm| lpm.strict_hoist).is_some() {
                PACKAGE_JSON_SOURCE
            } else if workspace_strict_hoist.is_some() {
                "workspace package.json"
            } else if npmrc_hoist.is_some() {
                ".npmrc"
            } else if global_strict_hoist.is_some() {
                user_source
            } else {
                DEFAULT_SOURCE
            };
            (val, src)
        }
    };
    entries.push(EffectiveConfigEntry::new(
        "strict-hoist",
        strict_hoist,
        strict_hoist_source,
        GROUP_INSTALL,
    ));
    let global_auto_peers = read_optional_bool(global, "auto-install-peers", global_path)?;
    let workspace_auto_peers = workspace_root_for_verify
        .filter(|root| !lpm_workspace::is_same_directory(root, project_dir_for_verify))
        .and(root_package.lpm.as_ref())
        .and_then(|root_lpm| root_lpm.auto_install_peers);
    let auto_peers = lpm
        .and_then(|lpm| lpm.auto_install_peers)
        .or(workspace_auto_peers)
        .or(global_auto_peers)
        .unwrap_or(true);
    entries.push(EffectiveConfigEntry::new(
        "auto-install-peers",
        auto_peers,
        if lpm.and_then(|lpm| lpm.auto_install_peers).is_some() {
            PACKAGE_JSON_SOURCE
        } else if workspace_auto_peers.is_some() {
            "workspace package.json"
        } else if global_auto_peers.is_some() {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        GROUP_INSTALL,
    ));

    let skills = crate::lpm_skills_config::LpmSkillsPreference::Config.resolve(global)?;
    let skills_source = match crate::lpm_skills_config::lpm_dev_skills_source(global) {
        crate::lpm_skills_config::LpmDevSkillsSource::Skills => user_source.to_string(),
        crate::lpm_skills_config::LpmDevSkillsSource::LegacyAutoInstall => {
            format!("{user_source} (legacy auto-install-lpm-skills)")
        }
        crate::lpm_skills_config::LpmDevSkillsSource::LegacyNoSkills => {
            format!("{user_source} (legacy noSkills)")
        }
        crate::lpm_skills_config::LpmDevSkillsSource::Default => DEFAULT_SOURCE.to_string(),
    };
    entries.push(EffectiveConfigEntry::new(
        crate::lpm_skills_config::LPM_DEV_PACKAGES_SETTING,
        skills,
        skills_source,
        GROUP_INSTALL,
    ));
    let other_packages = crate::lpm_skills_config::other_package_skills_enabled(global)?;
    let other_packages_configured = global
        .get_table(crate::lpm_skills_config::SKILLS_TABLE)
        .is_some_and(|table| table.contains_key(crate::lpm_skills_config::OTHER_PACKAGES_KEY));
    entries.push(EffectiveConfigEntry::new(
        crate::lpm_skills_config::OTHER_PACKAGES_SETTING,
        other_packages,
        if other_packages_configured {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        GROUP_INSTALL,
    ));
    entries.push(EffectiveConfigEntry::new(
        crate::lpm_skills_config::SECURITY_PROVIDER_SETTING,
        crate::lpm_skills_config::security_provider(global)?.as_str(),
        if crate::lpm_skills_config::security_provider_configured(global) {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        GROUP_INSTALL,
    ));

    let audit_env = std::env::var("LPM_AUDIT_AFTER_INSTALL").ok();
    let audit_env_value = audit_env.as_deref().and_then(super::parse_env_bool);
    let configured_audit = read_optional_bool(global, "audit-after-install", global_path)?;
    let audit = audit_env_value.or(configured_audit).unwrap_or(false);
    entries.push(EffectiveConfigEntry::new(
        "audit-after-install",
        audit,
        if audit_env_value.is_some() {
            "LPM_AUDIT_AFTER_INSTALL"
        } else if configured_audit.is_some() {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        GROUP_INSTALL,
    ));

    let (prefer_offline, prefer_offline_source) = if let Some(value) =
        crate::prefer_offline_config::read_prefer_offline_env()?
    {
        (value, crate::prefer_offline_config::PREFER_OFFLINE_ENV)
    } else if let Some(value) = crate::prefer_offline_config::read_prefer_offline_from_table(
        project_toml,
        project_toml_path,
    )? {
        (value, PROJECT_TOML_SOURCE)
    } else if project_toml_path
        .parent()
        .zip(workspace_toml_path.parent())
        .is_none_or(|(project_dir, workspace_dir)| {
            !lpm_workspace::is_same_directory(project_dir, workspace_dir)
        })
        && let Some(value) = crate::prefer_offline_config::read_prefer_offline_from_table(
            workspace_toml,
            workspace_toml_path,
        )?
    {
        (value, "workspace lpm.toml")
    } else if let Some(value) =
        crate::prefer_offline_config::read_prefer_offline_from_table(global.table(), global_path)?
    {
        (value, user_source)
    } else {
        (false, DEFAULT_SOURCE)
    };
    entries.push(EffectiveConfigEntry::new(
        crate::prefer_offline_config::PREFER_OFFLINE_KEY,
        prefer_offline,
        prefer_offline_source,
        GROUP_INSTALL,
    ));

    let (verify_deps, verify_deps_source) =
        match crate::verify_deps_config::resolve_configured_verify_deps_mode(
            project_dir_for_verify,
            Some(package),
            workspace_root_for_verify,
            Some(global),
        )? {
            Some((mode, crate::verify_deps_config::VerifyDepsSource::Env)) => (
                mode.as_str(),
                crate::verify_deps_config::VERIFY_DEPS_BEFORE_RUN_ENV,
            ),
            Some((mode, crate::verify_deps_config::VerifyDepsSource::ProjectPackageJson)) => {
                (mode.as_str(), PACKAGE_JSON_SOURCE)
            }
            Some((mode, crate::verify_deps_config::VerifyDepsSource::WorkspacePackageJson)) => {
                (mode.as_str(), WORKSPACE_PACKAGE_JSON_SOURCE)
            }
            Some((mode, crate::verify_deps_config::VerifyDepsSource::PnpmWorkspaceYaml)) => {
                (mode.as_str(), "pnpm-workspace.yaml")
            }
            Some((mode, crate::verify_deps_config::VerifyDepsSource::GlobalConfig)) => {
                (mode.as_str(), user_source)
            }
            None => {
                let default_mode = if crate::verify_deps::project_has_lpm_install_state(
                    project_dir_for_verify,
                    workspace_root_for_verify,
                ) {
                    crate::verify_deps_config::VerifyDepsMode::Warn
                } else {
                    crate::verify_deps_config::VerifyDepsMode::Off
                };
                (
                    default_mode.as_str(),
                    "built-in default (warn in LPM-installed projects; dev: install)",
                )
            }
        };
    entries.push(EffectiveConfigEntry::new(
        crate::verify_deps_config::VERIFY_DEPS_BEFORE_RUN_KEY,
        verify_deps,
        verify_deps_source,
        GROUP_INSTALL,
    ));

    let (resolution_mode, resolution_mode_src) =
        crate::resolution_mode_config::resolve_resolution_mode_with_source(
            project_dir_for_verify,
            Some(package),
            crate::resolution_mode_config::WorkspaceRootHint::Known(workspace_root_for_verify),
            None,
            Some(global),
        )?;
    let resolution_mode_source = match resolution_mode_src {
        crate::resolution_mode_config::ResolutionModeSource::Cli => "CLI",
        crate::resolution_mode_config::ResolutionModeSource::Env => {
            crate::resolution_mode_config::RESOLUTION_MODE_ENV
        }
        crate::resolution_mode_config::ResolutionModeSource::ProjectPackageJson => {
            PACKAGE_JSON_SOURCE
        }
        crate::resolution_mode_config::ResolutionModeSource::WorkspacePackageJson => {
            WORKSPACE_PACKAGE_JSON_SOURCE
        }
        crate::resolution_mode_config::ResolutionModeSource::ProjectPnpmWorkspaceYaml
        | crate::resolution_mode_config::ResolutionModeSource::WorkspacePnpmWorkspaceYaml => {
            "pnpm-workspace.yaml"
        }
        crate::resolution_mode_config::ResolutionModeSource::ProjectLpmToml => PROJECT_TOML_SOURCE,
        crate::resolution_mode_config::ResolutionModeSource::WorkspaceLpmToml => {
            "workspace lpm.toml"
        }
        crate::resolution_mode_config::ResolutionModeSource::GlobalConfig => user_source,
        crate::resolution_mode_config::ResolutionModeSource::Default => DEFAULT_SOURCE,
    };
    entries.push(EffectiveConfigEntry::new(
        crate::resolution_mode_config::RESOLUTION_MODE_KEY,
        resolution_mode.as_str(),
        resolution_mode_source,
        GROUP_INSTALL,
    ));

    let owned_root_pkg = workspace_root_for_verify.map(|_| root_package);
    let (linker, linker_source) =
        crate::linker_config::resolve_effective_linker_with_source_and_workspace_root(
            None,
            package,
            owned_root_pkg,
            global,
            workspace_detected,
        )
        .map_err(LpmError::Config)?;
    entries.push(EffectiveConfigEntry::new(
        "linker",
        linker.as_str(),
        match linker_source {
            crate::linker_config::LinkerModeSource::CliFlag => "--linker",
            crate::linker_config::LinkerModeSource::EnvVar => "LPM_LINKER",
            crate::linker_config::LinkerModeSource::PackageJson => PACKAGE_JSON_SOURCE,
            crate::linker_config::LinkerModeSource::WorkspacePackageJson => {
                WORKSPACE_PACKAGE_JSON_SOURCE
            }
            crate::linker_config::LinkerModeSource::GlobalConfig => user_source,
            crate::linker_config::LinkerModeSource::ReactNativeAutoDetected => {
                "react-native/expo auto-detection"
            }
            crate::linker_config::LinkerModeSource::WorkspaceAutoDetected => {
                "workspace auto-detection"
            }
            crate::linker_config::LinkerModeSource::Default => DEFAULT_SOURCE,
        },
        GROUP_INSTALL,
    ));

    let (virtual_store, virtual_store_source) =
        crate::linker_config::resolve_effective_virtual_store_with_source_and_workspace_root(
            linker,
            None,
            package
                .lpm
                .as_ref()
                .and_then(|l| l.virtual_store.as_deref()),
            owned_root_pkg
                .and_then(|root| root.lpm.as_ref())
                .and_then(|l| l.virtual_store.as_deref()),
            global,
        )
        .map_err(LpmError::Config)?;
    entries.push(EffectiveConfigEntry::new(
        "virtual-store",
        virtual_store.as_str(),
        match virtual_store_source {
            crate::linker_config::VirtualStoreModeSource::CliFlag => "--virtual-store",
            crate::linker_config::VirtualStoreModeSource::EnvVar => "LPM_VIRTUAL_STORE",
            crate::linker_config::VirtualStoreModeSource::PackageJson => PACKAGE_JSON_SOURCE,
            crate::linker_config::VirtualStoreModeSource::WorkspacePackageJson => {
                WORKSPACE_PACKAGE_JSON_SOURCE
            }
            crate::linker_config::VirtualStoreModeSource::GlobalConfig => user_source,
            crate::linker_config::VirtualStoreModeSource::HoistedIgnored => "linker=hoisted",
            crate::linker_config::VirtualStoreModeSource::Default => DEFAULT_SOURCE,
        },
        GROUP_INSTALL,
    ));

    let read_toml_import_method =
        |table: &toml::map::Map<String, toml::Value>,
         path: &Path|
         -> Result<Option<lpm_common::PackageImportMethod>, LpmError> {
            let Some(val) = table.get(lpm_common::PACKAGE_IMPORT_METHOD_KEY) else {
                return Ok(None);
            };
            let raw = val.as_str().ok_or_else(|| {
                LpmError::Config(format!(
                    "`{}` in {} must be a string",
                    lpm_common::PACKAGE_IMPORT_METHOD_KEY,
                    path.display()
                ))
            })?;
            lpm_cli_config::parse_package_import_method(raw, &path.display().to_string()).map(Some)
        };
    let user_import_method = global.get_package_import_method()?;
    let env_import_method = lpm_cli_config::read_package_import_method_env()?;
    let (project_import_method, toml_source_label) =
        match read_toml_import_method(project_toml, project_toml_path)? {
            Some(method) => (Some(method), PROJECT_TOML_SOURCE),
            None if workspace_toml_path != project_toml_path => {
                match read_toml_import_method(workspace_toml, workspace_toml_path)? {
                    Some(method) => (Some(method), WORKSPACE_TOML_SOURCE),
                    None => (None, PROJECT_TOML_SOURCE),
                }
            }
            None => (None, PROJECT_TOML_SOURCE),
        };
    let home = lpm_common::npm_home_dir();
    let npmrc_layers = lpm_registry::NpmrcConfig::read_setting_layers(
        project_dir,
        home.as_deref(),
        lpm_common::PACKAGE_IMPORT_METHOD_KEY,
    );
    let npm_config_env_method = npmrc_layers
        .env
        .as_deref()
        .map(|raw| {
            lpm_cli_config::parse_npmrc_package_import_method(
                raw,
                "NPM_CONFIG_PACKAGE_IMPORT_METHOD",
            )
        })
        .transpose()?;
    let project_npmrc_method = npmrc_layers
        .project
        .as_deref()
        .map(|raw| lpm_cli_config::parse_npmrc_package_import_method(raw, &project_npmrc_source))
        .transpose()?;
    let user_npmrc_method = npmrc_layers
        .user
        .as_deref()
        .map(|raw| lpm_cli_config::parse_npmrc_package_import_method(raw, &user_npmrc_source))
        .transpose()?;

    let resolved_import_method = lpm_cli_config::resolve_package_import_method_layers(
        lpm_cli_config::PackageImportMethodInputs {
            managed: posture.managed_floors.package_import_method,
            user: user_import_method,
            user_npmrc: user_npmrc_method,
            project_toml: project_import_method,
            npmrc: project_npmrc_method,
            npm_config_env: npm_config_env_method,
            env: env_import_method,
            force_security_floor: global.get_bool("force-security-floor").unwrap_or(false),
        },
    );
    let import_method_source = match resolved_import_method.source {
        lpm_cli_config::PackageImportMethodSource::ManagedPolicy => {
            lpm_cli_config::PackageImportMethodSource::ManagedPolicy.as_str()
        }
        lpm_cli_config::PackageImportMethodSource::EnvVar => lpm_common::ENV_PACKAGE_IMPORT_METHOD,
        lpm_cli_config::PackageImportMethodSource::NpmConfigEnv => {
            "NPM_CONFIG_PACKAGE_IMPORT_METHOD"
        }
        lpm_cli_config::PackageImportMethodSource::ProjectToml => toml_source_label,
        lpm_cli_config::PackageImportMethodSource::Npmrc => project_npmrc_source.as_str(),
        lpm_cli_config::PackageImportMethodSource::GlobalConfig => user_source,
        lpm_cli_config::PackageImportMethodSource::UserNpmrc => user_npmrc_source.as_str(),
        lpm_cli_config::PackageImportMethodSource::Default => DEFAULT_SOURCE,
    };
    entries.push(EffectiveConfigEntry::new(
        lpm_common::PACKAGE_IMPORT_METHOD_KEY,
        resolved_import_method.method.as_str(),
        import_method_source,
        GROUP_INSTALL,
    ));
    Ok(())
}

fn add_workspace_entry(
    entries: &mut Vec<EffectiveConfigEntry>,
    workspace_config: &toml::map::Map<String, toml::Value>,
    workspace_config_path: &Path,
    global: &GlobalConfig,
    global_path: &Path,
    user_source: &str,
) -> Result<(), LpmError> {
    let concurrency =
        crate::workspace_concurrency_config::resolve_workspace_concurrency_from_tables(
            workspace_config,
            global,
            workspace_config_path,
            global_path,
        )?;
    entries.push(EffectiveConfigEntry::new(
        "workspace-concurrency",
        concurrency.get(),
        if nested_value(workspace_config, &["workspace", "concurrency"]).is_some() {
            PROJECT_TOML_SOURCE
        } else if global.get_value("workspace-concurrency").is_some() {
            user_source
        } else {
            DEFAULT_SOURCE
        },
        GROUP_WORKSPACE,
    ));
    Ok(())
}

fn add_network_entry(
    entries: &mut Vec<EffectiveConfigEntry>,
    global: &GlobalConfig,
    global_path: &Path,
    user_source: &str,
) -> Result<(), LpmError> {
    let config_relay = read_nested_optional_string(global, &["tunnel", "relay-url"], global_path)?
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let relay = lpm_tunnel::resolve_relay_url_from_config_value(config_relay);
    let env_relay = std::env::var("LPM_TUNNEL_RELAY")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let source = if env_relay.as_deref() == Some(relay.as_str()) {
        "LPM_TUNNEL_RELAY"
    } else if config_relay == Some(relay.as_str()) {
        user_source
    } else {
        DEFAULT_SOURCE
    };
    entries.push(EffectiveConfigEntry::new(
        "tunnel.relay-url",
        relay,
        source,
        GROUP_NETWORK,
    ));
    Ok(())
}

fn add_policy_extension_entries(
    entries: &mut Vec<EffectiveConfigEntry>,
    global: &GlobalConfig,
    user_source: &str,
) -> Result<(), LpmError> {
    let mut active: BTreeMap<_, _> = load_policy_extension_configs(global)?
        .into_iter()
        .map(|config| (config.name().to_string(), config))
        .collect();
    let Some(extensions) = global
        .get_table("policy")
        .and_then(|table| table.get("extensions"))
        .and_then(toml::Value::as_table)
    else {
        return Ok(());
    };
    let mut names: Vec<_> = extensions.keys().collect();
    names.sort_unstable();
    for name in names {
        let Some(table) = extensions.get(name).and_then(toml::Value::as_table) else {
            continue;
        };
        let base = format!("policy.extensions.{name}");
        if table.get("enabled").and_then(toml::Value::as_bool) == Some(false) {
            entries.push(EffectiveConfigEntry::new(
                format!("{base}.enabled"),
                false,
                user_source,
                GROUP_EXTENSIONS,
            ));
            continue;
        }
        let config = active.remove(name).ok_or_else(|| {
            LpmError::Config(format!(
                "active policy extension `{name}` did not resolve to an effective configuration"
            ))
        })?;
        let field_source = |field: &str| {
            if table.contains_key(field) {
                user_source
            } else {
                DEFAULT_SOURCE
            }
        };
        entries.push(EffectiveConfigEntry::new(
            format!("{base}.enabled"),
            true,
            field_source("enabled"),
            GROUP_EXTENSIONS,
        ));
        entries.push(EffectiveConfigEntry::new(
            format!("{base}.command"),
            serde_json::json!(config.command()),
            field_source("command"),
            GROUP_EXTENSIONS,
        ));
        entries.push(EffectiveConfigEntry::new(
            format!("{base}.mode"),
            config.mode().as_str(),
            field_source("mode"),
            GROUP_EXTENSIONS,
        ));
        entries.push(EffectiveConfigEntry::new(
            format!("{base}.on-error"),
            config.on_error().as_str(),
            field_source("on-error"),
            GROUP_EXTENSIONS,
        ));
        entries.push(EffectiveConfigEntry::new(
            format!("{base}.timeout-ms"),
            config.timeout_ms() as u64,
            field_source("timeout-ms"),
            GROUP_EXTENSIONS,
        ));
        entries.push(EffectiveConfigEntry::new(
            format!("{base}.events"),
            serde_json::json!(["package.candidate"]),
            field_source("events"),
            GROUP_EXTENSIONS,
        ));
    }
    Ok(())
}

fn add_unknown_saved_entries(
    entries: &mut Vec<EffectiveConfigEntry>,
    global: toml::map::Map<String, toml::Value>,
    user_source: &str,
) {
    let known: HashSet<&str> = entries
        .iter()
        .map(|entry| entry.key.as_str())
        .chain(LEGACY_CONFIG_PATHS.iter().copied())
        .collect();
    let mut unknown = Vec::new();
    flatten_unknown_values("", global, &known, &mut unknown);
    drop(known);
    unknown.sort_by(|left, right| left.0.cmp(&right.0));
    entries.extend(unknown.into_iter().map(|(key, value)| {
        EffectiveConfigEntry::new(
            key,
            super::config_value_to_json(&value),
            user_source,
            GROUP_ADDITIONAL,
        )
    }));
}

fn flatten_unknown_values(
    prefix: &str,
    table: toml::map::Map<String, toml::Value>,
    known: &HashSet<&str>,
    output: &mut Vec<(String, toml::Value)>,
) {
    for (key, value) in table {
        let path = if prefix.is_empty() {
            key
        } else {
            format!("{prefix}.{key}")
        };
        if known.contains(path.as_str()) || path.starts_with("policy.extensions.") {
            continue;
        }
        match value {
            toml::Value::Table(nested) => {
                flatten_unknown_values(&path, nested, known, output);
            }
            value => output.push((path, value)),
        }
    }
}

fn read_package_json(
    project_dir: &Path,
) -> Result<(lpm_workspace::PackageJson, serde_json::Value), LpmError> {
    let path = project_dir.join("package.json");
    let content =
        match lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                return Ok((lpm_workspace::PackageJson::default(), serde_json::json!({})));
            }
            Err(error) => return Err(LpmError::PackageJson(error.to_string())),
        };
    let value: serde_json::Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
        .map_err(|error| {
        LpmError::PackageJson(format!("failed to parse {}: {error}", path.display()))
    })?;
    let package = lpm_workspace::package_json_from_value(&value).map_err(|error| {
        LpmError::PackageJson(format!("failed to parse {}: {error}", path.display()))
    })?;
    Ok((package, value))
}

fn read_optional_toml_table(path: &Path) -> Result<toml::map::Map<String, toml::Value>, LpmError> {
    Ok(lpm_cli_config::project_config::load_project_toml_table(path)?.unwrap_or_default())
}

fn global_source_label() -> String {
    let Some(configured) = std::env::var_os("LPM_HOME").filter(|value| !value.is_empty()) else {
        return DEFAULT_USER_SOURCE.to_string();
    };
    if dirs::home_dir()
        .as_ref()
        .is_some_and(|home| std::path::Path::new(&configured) == home.join(".lpm"))
    {
        DEFAULT_USER_SOURCE.to_string()
    } else {
        "$LPM_HOME/config.toml".to_string()
    }
}

fn invalid_global_value(path: &Path, key: &str, expected: &str) -> LpmError {
    LpmError::Config(format!(
        "invalid `{key}` in {}; must be {expected}",
        path.display()
    ))
}

fn read_optional_bool(
    global: &GlobalConfig,
    key: &str,
    path: &Path,
) -> Result<Option<bool>, LpmError> {
    let Some(_) = global.get_value(key) else {
        return Ok(None);
    };
    global
        .get_bool(key)
        .map(Some)
        .ok_or_else(|| invalid_global_value(path, key, "true or false"))
}

#[cfg(test)]
fn read_save_prefix(
    table: &toml::map::Map<String, toml::Value>,
    path: &Path,
) -> Result<Option<crate::save_spec::SavePrefix>, LpmError> {
    let Some(value) = table.get("save-prefix") else {
        return Ok(None);
    };
    let raw = value
        .as_str()
        .ok_or_else(|| invalid_global_value(path, "save-prefix", "\"^\", \"~\", or \"\""))?;
    crate::save_spec::SavePrefix::parse_value(raw)
        .map(Some)
        .map_err(|error| LpmError::Config(format!("{}: {error}", path.display())))
}

fn read_optional_string_choice<'a>(
    global: &'a GlobalConfig,
    key: &str,
    path: &Path,
    choices: &[&str],
) -> Result<Option<&'a str>, LpmError> {
    let Some(value) = global.get_value(key) else {
        return Ok(None);
    };
    let raw = value.as_str().ok_or_else(|| {
        invalid_global_value(path, key, &format!("one of: {}", choices.join(" | ")))
    })?;
    if choices.contains(&raw) {
        Ok(Some(raw))
    } else {
        Err(invalid_global_value(
            path,
            key,
            &format!("one of: {}", choices.join(" | ")),
        ))
    }
}

fn read_nested_optional_string<'a>(
    global: &'a GlobalConfig,
    path: &[&str],
    global_path: &Path,
) -> Result<Option<&'a str>, LpmError> {
    let Some(value) = nested_value(global.table(), path) else {
        if path
            .first()
            .and_then(|section| global.get_value(section))
            .is_some_and(|section| !section.is_table())
        {
            return Err(invalid_global_value(global_path, path[0], "a TOML table"));
        }
        return Ok(None);
    };
    value
        .as_str()
        .map(Some)
        .ok_or_else(|| invalid_global_value(global_path, &path.join("."), "a string"))
}

fn read_nested_optional_string_choice<'a>(
    global: &'a GlobalConfig,
    path: &[&str],
    global_path: &Path,
    choices: &[&str],
) -> Result<Option<&'a str>, LpmError> {
    let Some(raw) = read_nested_optional_string(global, path, global_path)? else {
        return Ok(None);
    };
    if choices.contains(&raw) {
        Ok(Some(raw))
    } else {
        Err(invalid_global_value(
            global_path,
            &path.join("."),
            &format!("one of: {}", choices.join(" | ")),
        ))
    }
}

fn read_optional_u64(
    global: &GlobalConfig,
    key: &str,
    global_path: &Path,
) -> Result<Option<u64>, LpmError> {
    let Some(_) = global.get_value(key) else {
        return Ok(None);
    };
    global.get_u64(key).map(Some).ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{key}` in {}; must be a non-negative integer",
            global_path.display()
        ))
    })
}

fn read_string_array(
    global: &GlobalConfig,
    key: &str,
    global_path: &Path,
) -> Result<Vec<String>, LpmError> {
    let Some(value) = global.get_value(key) else {
        return Ok(Vec::new());
    };
    let array = value.as_array().ok_or_else(|| {
        LpmError::Config(format!(
            "invalid `{key}` in {}; must be an array of strings",
            global_path.display()
        ))
    })?;
    array
        .iter()
        .enumerate()
        .map(|(index, value)| {
            value.as_str().map(str::to_string).ok_or_else(|| {
                LpmError::Config(format!(
                    "invalid `{key}[{index}]` in {}; must be a string",
                    global_path.display()
                ))
            })
        })
        .collect()
}

fn effective_max_write_roots(
    global: &GlobalConfig,
    global_path: &Path,
) -> Result<Vec<String>, LpmError> {
    let home = dirs::home_dir();
    Ok(
        read_string_array(global, "max-sandbox-write-roots", global_path)?
            .into_iter()
            .filter_map(|value| {
                if let Some(rest) = value.strip_prefix("~/") {
                    home.as_ref()
                        .map(|home| home.join(rest).display().to_string())
                } else if value == "~" {
                    home.as_ref().map(|home| home.display().to_string())
                } else {
                    let path = std::path::PathBuf::from(&value);
                    path.is_absolute().then_some(value)
                }
            })
            .collect(),
    )
}

fn json_string_array(value: &serde_json::Value, source: &str) -> Result<Vec<String>, LpmError> {
    let array = value
        .as_array()
        .ok_or_else(|| LpmError::PackageJson(format!("{source} must be an array of strings")))?;
    array
        .iter()
        .enumerate()
        .map(|(index, value)| {
            value
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| LpmError::PackageJson(format!("{source}[{index}] must be a string")))
        })
        .collect()
}

fn nested_source<'a>(
    project: &toml::map::Map<String, toml::Value>,
    global: &toml::map::Map<String, toml::Value>,
    path: &[&str],
    user_source: &'a str,
) -> &'a str {
    nested_source_with_workspace(project, None, global, path, user_source)
}

fn nested_source_with_workspace<'a>(
    project: &toml::map::Map<String, toml::Value>,
    workspace: Option<&toml::map::Map<String, toml::Value>>,
    global: &toml::map::Map<String, toml::Value>,
    path: &[&str],
    user_source: &'a str,
) -> &'a str {
    if nested_value(project, path).is_some() {
        PROJECT_TOML_SOURCE
    } else if workspace.is_some_and(|table| nested_value(table, path).is_some()) {
        WORKSPACE_TOML_SOURCE
    } else if nested_value(global, path).is_some() {
        user_source
    } else {
        DEFAULT_SOURCE
    }
}

fn nested_value<'a>(
    table: &'a toml::map::Map<String, toml::Value>,
    path: &[&str],
) -> Option<&'a toml::Value> {
    let (first, rest) = path.split_first()?;
    let mut value = table.get(*first)?;
    for segment in rest {
        value = value.as_table()?.get(*segment)?;
    }
    Some(value)
}

fn policy_source(source: PolicyTier, user_source: &str) -> &str {
    match source {
        PolicyTier::Cli => "CLI flag",
        PolicyTier::Project => PACKAGE_JSON_SOURCE,
        PolicyTier::User => user_source,
        PolicyTier::Default => DEFAULT_SOURCE,
    }
}

fn posture_source(source: PostureSourceKind) -> &'static str {
    match source {
        PostureSourceKind::BuiltinDefault => DEFAULT_SOURCE,
        PostureSourceKind::ApprovedStore => "approved security posture",
        PostureSourceKind::ManagedPolicy => "managed security policy",
    }
}

fn select_security_value<T: Copy + Eq>(
    candidate: T,
    candidate_source: &str,
    floor: T,
    floor_source: PostureSourceKind,
    loosens: impl Fn(T, T) -> bool,
) -> (T, String) {
    let candidate_loosens = loosens(candidate, floor);
    let floor_is_authoritative = matches!(floor_source, PostureSourceKind::ManagedPolicy)
        && (candidate == floor || candidate_loosens);
    let default_defers_to_floor = candidate_source == DEFAULT_SOURCE
        && !matches!(floor_source, PostureSourceKind::BuiltinDefault)
        && !loosens(floor, candidate);
    if floor_is_authoritative || default_defers_to_floor || candidate_loosens {
        (floor, posture_source(floor_source).to_string())
    } else {
        (candidate, candidate_source.to_string())
    }
}

fn merged_source<const N: usize>(sources: [Option<&str>; N]) -> String {
    let sources: Vec<_> = sources.into_iter().flatten().collect();
    if sources.is_empty() {
        DEFAULT_SOURCE.to_string()
    } else {
        sources.join(" + ")
    }
}

fn merge_unique(first: Vec<String>, second: Vec<String>) -> Vec<String> {
    let mut merged = Vec::with_capacity(first.len() + second.len());
    let mut seen = HashSet::with_capacity(merged.capacity());
    for value in first.into_iter().chain(second) {
        if seen.insert(value.clone()) {
            merged.push(value);
        }
    }
    merged
}

fn env_bool(name: &str) -> Option<bool> {
    std::env::var(name)
        .ok()
        .as_deref()
        .and_then(super::parse_env_bool)
}

fn display_json_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(value) => value.clone(),
        other => serde_json::to_string(other).unwrap_or_else(|_| "null".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rejected_save_prefix_names_its_file_under_one_config_label() {
        let mut table = toml::map::Map::new();
        table.insert("save-prefix".into(), toml::Value::String("*".into()));

        let message = read_save_prefix(&table, Path::new("/home/user/.lpm/config.toml"))
            .unwrap_err()
            .to_string();

        assert_eq!(message.matches("config error:").count(), 1, "{message}");
        assert!(
            message.contains("config.toml: save-prefix '*' is not allowed"),
            "{message}"
        );
    }

    #[test]
    fn effective_config_reports_workspace_root_inherited_release_age_settings() {
        let dir = tempfile::tempdir().unwrap();
        let workspace_root = dir.path();
        let member_dir = workspace_root.join("packages/app");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            workspace_root.join("package.json"),
            serde_json::json!({
                "name": "mono-root",
                "private": true,
                "workspaces": ["packages/*"],
                "lpm": {
                    "minimumReleaseAge": 604800,
                    "minimumReleaseAgePolicy": "strict",
                    "minimumReleaseAgeExclude": ["root-exempt"]
                }
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            serde_json::json!({
                "name": "@mono/app",
                "version": "1.0.0"
            })
            .to_string(),
        )
        .unwrap();

        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let missing_policy = dir.path().join("missing-policy.toml");
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.as_os_str().to_os_string())),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(missing_policy.as_os_str().to_os_string()),
            ),
            ("LPM_MINIMUM_RELEASE_AGE", None),
            ("LPM_RELEASE_AGE_POLICY", None),
        ]);
        let effective = EffectiveConfig::load(&member_dir).unwrap();
        let entries = &effective.entries;

        let age = entries
            .iter()
            .find(|e| e.key == crate::release_age_config::GLOBAL_KEY)
            .unwrap();
        assert_eq!(age.value, serde_json::json!(604800));
        assert_eq!(age.source, WORKSPACE_PACKAGE_JSON_SOURCE);

        let policy = entries
            .iter()
            .find(|e| e.key == "release-age-policy")
            .unwrap();
        assert_eq!(policy.value, serde_json::json!("strict"));
        assert_eq!(policy.source, WORKSPACE_PACKAGE_JSON_SOURCE);

        let excludes = entries
            .iter()
            .find(|e| e.key == "minimum-release-age-exclude")
            .unwrap();
        assert_eq!(excludes.value, serde_json::json!(["root-exempt"]));
        assert_eq!(excludes.source, WORKSPACE_PACKAGE_JSON_SOURCE);
    }

    #[test]
    fn effective_config_inherits_package_import_method_from_workspace_lpm_toml() {
        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path().join("ws");
        let member_dir = ws_root.join("packages").join("app");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            ws_root.join("package.json"),
            serde_json::json!({
                "name": "mono-root",
                "private": true,
                "workspaces": ["packages/*"]
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            ws_root.join("lpm.toml"),
            "package-import-method = \"copy\"\n",
        )
        .unwrap();
        std::fs::write(
            member_dir.join("package.json"),
            serde_json::json!({
                "name": "@mono/app",
                "version": "1.0.0"
            })
            .to_string(),
        )
        .unwrap();

        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let missing_policy = dir.path().join("missing-policy.toml");
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", None),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(missing_policy.as_os_str().to_os_string()),
            ),
            (lpm_common::ENV_PACKAGE_IMPORT_METHOD, None),
            ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", None),
            ("npm_config_package_import_method", None),
            ("NPM_CONFIG_USERCONFIG", None),
        ]);
        let effective = EffectiveConfig::load(&member_dir).unwrap();
        let entry = effective
            .entries
            .iter()
            .find(|e| e.key == lpm_common::PACKAGE_IMPORT_METHOD_KEY)
            .expect("effective config must report package-import-method");
        assert_eq!(entry.value, serde_json::json!("copy"));
        assert_eq!(entry.source, WORKSPACE_TOML_SOURCE);
    }

    #[test]
    fn effective_config_clamps_weaker_import_method_to_managed_policy_instead_of_erroring() {
        let dir = tempfile::tempdir().unwrap();
        let project_dir = dir.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(
            project_dir.join("package.json"),
            r#"{"name":"proj","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            project_dir.join("lpm.toml"),
            "package-import-method = \"hardlink\"\n",
        )
        .unwrap();

        let lpm_home = dir.path().join("lpm-home");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let policy_path = dir.path().join("managed-policy.toml");
        std::fs::write(&policy_path, "package-import-method = \"copy\"\n").unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(lpm_home.as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", None),
            (
                "LPM_SECURITY_POLICY_PATH",
                Some(policy_path.as_os_str().to_os_string()),
            ),
            (lpm_common::ENV_PACKAGE_IMPORT_METHOD, None),
            ("NPM_CONFIG_PACKAGE_IMPORT_METHOD", None),
            ("npm_config_package_import_method", None),
            ("NPM_CONFIG_USERCONFIG", None),
        ]);
        let effective = EffectiveConfig::load(&project_dir).unwrap();
        let entry = effective
            .entries
            .iter()
            .find(|e| e.key == lpm_common::PACKAGE_IMPORT_METHOD_KEY)
            .expect("effective config must report package-import-method");
        assert_eq!(entry.value, serde_json::json!("copy"));
        assert_eq!(entry.source, "managed security policy");
    }
}
