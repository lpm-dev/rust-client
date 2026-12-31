//! release-age cooldown config loader.
//!
//! Resolves the effective release-age config for a project install.
//! The cooldown seconds walk this precedence chain, highest first:
//!
//! 1. **CLI flag**: `lpm install --min-release-age=<dur>`. Parsed via
//!    [`parse_duration`] — accepts `m` / `h` / `d` suffixes and plain seconds.
//! 2. **Per-project**: `package.json > lpm > minimumReleaseAge`. Read
//!    via [`lpm_workspace::read_package_json`]; tolerant of missing /
//!    malformed manifest (matches [`lpm_security::SecurityPolicy::from_package_json`]).
//! 3. **Global**: the configured LPM root's `config.toml` key
//!    `minimum-release-age-secs`.
//!    Read with a path-aware fallible loader; malformed TOML or a
//!    garbage value surfaces a file-pathed error rather than being
//!    silently ignored as [`lpm_cli_config::GlobalConfig::load`]
//!    would do).
//! 4. **npm and pnpm**: the wait configured for them (see
//!    [`crate::package_manager_release_age`]), or the one this machine
//!    approved when that is longer.
//! 5. **Default**: the age this machine approved, which is 0 (disabled)
//!    unless a managed policy or an approval set one.
//!
//! `minimumReleaseAgePolicy` follows the same project/global/default
//! tiers, using `direct` by default and `strict` for opt-in transitive
//! enforcement. npm and pnpm make every dependency wait when they pick a
//! version, and never one a lockfile already has; an age taken from them
//! does the same unless a tier sets a policy.
//!
//! `./lpm.toml` is deliberately NOT in this chain: the project-local
//! TOML is scoped to save-policy keys, while release-age policy lives in
//! package.json, global config, or per-invocation flags.
//!
//! Package, exact-version, and scoped-wildcard excludes are merged from the CLI
//! `--min-release-age-exclude <selector>` list, `package.json > lpm >
//! minimumReleaseAgeExclude`, and `~/.lpm/config.toml >
//! minimum-release-age-exclude` when those layers are consulted. Excludes
//! affect only release-age selection and the install halt; lifecycle
//! script cooldown hardening still receives publish-age data.
//!
//! The resolver returns `Result<ReleaseAgeConfig, LpmError>`. The global
//! TOML layer can raise file read, parse, or value-shape errors. The CLI
//! duration input is validated upstream by the clap parser hook; the
//! package.json layer is deliberately tolerant of missing or malformed
//! manifests, preserving the default cooldown behaviour for ordinary
//! installs.
//!
//! The effective seconds value is then passed to
//! [`lpm_security::SecurityPolicy::with_resolved_min_age`], which couples
//! it with the `trustedDependencies` read from the same manifest.
//!
//! The install-time call site for the resolver lives in
//! [`crate::commands::install::run_with_options`] just before the
//! `minimumReleaseAge` gate; the clap layer parses `--min-release-age`
//! via [`parse_duration`] and fans the resulting `Option<u64>` through
//! the install entry points alongside `allow_new`.

use crate::package_manager_release_age::PackageManagerReleaseAge;
pub use lpm_cli_config::release_age_config::parse_duration;
pub use lpm_cli_config::release_age_config::{
    DEFAULT_MIN_RELEASE_AGE_SECS, GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY, GLOBAL_KEY,
    GLOBAL_POLICY_KEY, PackageReleaseAgeConfig, ReleaseAgeConfig, ReleaseAgePolicy,
    describe_minimum_release_age, parse_strict_u64_string, registry_host_label,
    registry_url_matches_allowlist, validate_allow_unverifiable_registries,
    validate_release_age_excludes,
};
use lpm_cli_config::release_age_config::{
    extend_unique_excludes, package_release_age_config_from_package,
    parse_global_release_age_config_from_table, read_package_json_release_age_config,
};
#[cfg(test)]
use lpm_cli_config::release_age_config::{
    read_global_min_age_from_file, read_global_release_age_config_from_file,
};
use lpm_common::{LpmError, LpmRoot};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReleaseAgePolicySource<'a> {
    Project,
    WorkspaceRoot(&'a Path),
    Global,
    Default,
}

/// Resolve the effective `minimumReleaseAge` for a project install.
///
/// See module docs for the precedence chain. The caller is responsible
/// for validating `cli_override` upstream (typically by routing
/// `--min-release-age=<dur>` through [`parse_duration`] in the clap
/// layer). This function treats `cli_override` as already-validated.
pub struct ReleaseAgeResolver;

/// Where the versions of an install come from.
#[derive(Clone, Copy)]
enum Versions {
    ToPick,
    Locked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExclusionSource<'a> {
    CliFlag,
    Project,
    WorkspaceRoot(&'a Path),
    GlobalConfig,
}

fn managed_cooldown_denied(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    control: &str,
    enforced: String,
    requested: String,
    message: String,
    source: &str,
) -> LpmError {
    let policy_path = effective
        .managed_policy
        .as_ref()
        .map_or("managed-policy", |policy| policy.path.as_str());
    crate::security_approval::managed_policy_denied_error(
        policy_path,
        control,
        enforced,
        requested,
        message,
        Some(source.to_string()),
    )
}

fn managed_cooldown_is_active(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    effective_age_secs: u64,
) -> bool {
    effective
        .managed_floors
        .cooldown_is_active(effective_age_secs)
}

#[allow(clippy::too_many_arguments)]
fn authorize_release_age_exclusions(
    effective: &crate::security_approval::EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    source: ExclusionSource<'_>,
    exclusions: &[String],
    age_applies: bool,
    managed_cooldown_active: bool,
    user_cooldown_floor_secs: u64,
    effective_cooldown_without_cli_secs: u64,
) -> Result<(), LpmError> {
    if exclusions.is_empty() || !age_applies {
        return Ok(());
    }

    if managed_cooldown_active {
        let disallowed: Vec<String> = exclusions
            .iter()
            .filter(|selector| {
                !lpm_cli_config::release_age_config::exclusion_selector_covered_by_allowlist(
                    selector,
                    &effective.managed_floors.minimum_release_age_exclude,
                )
            })
            .cloned()
            .collect();
        if !disallowed.is_empty() {
            let source_label = match source {
                ExclusionSource::CliFlag => "--min-release-age-exclude",
                ExclusionSource::Project => "package.json",
                ExclusionSource::WorkspaceRoot(_) => "workspace root package.json",
                ExclusionSource::GlobalConfig => "~/.lpm/config.toml",
            };
            let enforced = effective
                .managed_floors
                .minimum_release_age_secs
                .map_or_else(|| "strict".to_string(), |secs| format!("{secs}s"));
            return Err(managed_cooldown_denied(
                effective,
                lpm_cli_config::release_age_config::GLOBAL_EXCLUDE_KEY,
                enforced,
                disallowed.join(", "),
                format!(
                    "managed security policy controls release-age cooldown and does not allow excluding {} from {source_label}.",
                    disallowed.join(", "),
                ),
                source_label,
            ));
        }
        return Ok(());
    }

    let approved_excludes = &effective.approved_posture.minimum_release_age_exclude;
    let unauthorized: Vec<String> = exclusions
        .iter()
        .filter(|selector| {
            !lpm_cli_config::release_age_config::exclusion_selector_covered_by_allowlist(
                selector,
                approved_excludes,
            )
        })
        .cloned()
        .collect();
    if unauthorized.is_empty() {
        return Ok(());
    }

    match source {
        ExclusionSource::GlobalConfig => crate::security_approval::ensure_project_unlock(
            crate::security_approval::ApprovalScope::CooldownBypass,
            project_dir,
            json_output,
            crate::security_approval::ApprovalSource::GlobalConfig,
            "The persisted global release-age exclusion list bypasses the approved cooldown for matching packages.",
            Some(0),
            &unauthorized,
        ),
        ExclusionSource::Project => {
            if user_cooldown_floor_secs == 0 {
                return Ok(());
            }
            crate::security_approval::ensure_project_unlock(
                crate::security_approval::ApprovalScope::CooldownBypass,
                project_dir,
                json_output,
                crate::security_approval::ApprovalSource::ProjectConfig,
                "package.json excludes matching packages from the active user release-age cooldown.",
                Some(0),
                &unauthorized,
            )
        }
        ExclusionSource::WorkspaceRoot(root) => {
            if user_cooldown_floor_secs == 0 {
                return Ok(());
            }
            crate::security_approval::ensure_project_unlock(
                crate::security_approval::ApprovalScope::CooldownBypass,
                project_dir,
                json_output,
                crate::security_approval::ApprovalSource::ProjectConfig,
                &format!(
                    "workspace root package.json at {} excludes matching packages from the active user release-age cooldown.",
                    root.display()
                ),
                Some(0),
                &unauthorized,
            )
        }
        ExclusionSource::CliFlag => {
            if effective_cooldown_without_cli_secs == 0 {
                return Ok(());
            }
            crate::security_approval::ensure_project_unlock(
                crate::security_approval::ApprovalScope::CooldownBypass,
                project_dir,
                json_output,
                crate::security_approval::ApprovalSource::CliFlag,
                "This install request excludes matching packages from the active release-age cooldown.",
                Some(0),
                &unauthorized,
            )
        }
    }
}

impl ReleaseAgeResolver {
    /// Walk the precedence chain and return the effective seconds value.
    ///
    /// Returns an error only if the global `~/.lpm/config.toml` exists
    /// and is unreadable / malformed / has a garbage
    /// `minimum-release-age-secs` value. A missing global file is fine
    /// (falls through to default).
    #[cfg(test)]
    pub fn resolve(
        project_dir: &Path,
        cli_override: Option<u64>,
        json_output: bool,
    ) -> Result<u64, LpmError> {
        Ok(
            Self::resolve_config(project_dir, cli_override, &[], json_output)?
                .minimum_release_age_secs,
        )
    }

    /// Read-only release-age config lookup for default, non-prompting paths.
    /// Returns `Ok(None)` whenever any project, workspace, global, or fallback
    /// override could require an approval prompt, suppression notice, or
    /// managed-policy refusal so callers fall back to full authorization.
    pub fn peek_config_without_approval(
        effective_authorized: &crate::security_approval::EffectiveAuthorizedPosture,
        global: &lpm_cli_config::GlobalConfig,
        project_dir: &Path,
    ) -> Result<Option<ReleaseAgeConfig>, LpmError> {
        use crate::security_approval::{AuthorityDecision, AuthorityFloors, ReleaseAgeSecs};

        if effective_authorized.managed_policy.is_some()
            || crate::security_floor::force_security_floor_enabled(global)
        {
            return Ok(None);
        }
        let approved_age = ReleaseAgeSecs(
            effective_authorized
                .approved_posture
                .minimum_release_age_secs(),
        );
        let approved_policy = effective_authorized.approved_posture.release_age_policy();
        let package_config =
            read_package_json_release_age_config(&project_dir.join("package.json"))?
                .unwrap_or_default();
        let (workspace_root_dir, workspace_root_age_config) =
            match declaring_workspace_root(project_dir)? {
                Some((root_dir, config)) => (Some(root_dir), config.unwrap_or_default()),
                None => (None, PackageReleaseAgeConfig::default()),
            };
        if package_config.minimum_release_age_secs.is_some()
            || package_config.minimum_release_age_policy.is_some()
            || !package_config.minimum_release_age_exclude.is_empty()
            || workspace_root_age_config.minimum_release_age_secs.is_some()
            || workspace_root_age_config
                .minimum_release_age_policy
                .is_some()
            || !workspace_root_age_config
                .minimum_release_age_exclude
                .is_empty()
        {
            return Ok(None);
        }
        let global_release_age_config = match global_config_path() {
            Some(path) => Some(parse_global_release_age_config_from_table(
                &path,
                global.table(),
            )?),
            None => None,
        };
        if let Some(ref global_cfg) = global_release_age_config
            && (!global_cfg.minimum_release_age_exclude.is_empty()
                || !global_cfg.allow_unverifiable_registries.is_empty())
        {
            return Ok(None);
        }
        let global_age = global_release_age_config
            .as_ref()
            .and_then(|config| config.minimum_release_age_secs);
        let global_policy = global_release_age_config
            .as_ref()
            .and_then(|config| config.minimum_release_age_policy);
        if global_age.is_some_and(|secs| secs < approved_age.0) {
            return Ok(None);
        }
        let policy_floors = AuthorityFloors::new(None, approved_policy, global_policy);
        let effective_policy = match global_policy {
            Some(policy) => match policy_floors.evaluate(Some(policy)) {
                AuthorityDecision::Allow(effective) => effective,
                AuthorityDecision::NeedsUserApproval { .. }
                | AuthorityDecision::ManagedDenied { .. } => return Ok(None),
            },
            None => policy_floors.effective_floor(),
        };
        let effective_age_floor_secs = global_age.map_or(approved_age.0, |g| approved_age.0.max(g));
        if global_age.is_none() {
            let fallback = crate::package_manager_release_age::peek_silent(
                project_dir,
                workspace_root_dir.as_deref(),
            );
            if fallback.had_warning
                || fallback
                    .age
                    .is_some_and(|age| age.secs >= effective_age_floor_secs)
            {
                return Ok(None);
            }
        }
        Ok(Some(ReleaseAgeConfig {
            minimum_release_age_secs: effective_age_floor_secs,
            minimum_release_age_exclude: Vec::new(),
            minimum_release_age_policy: effective_policy,
            release_age_strict: true,
            checks_locked_versions: effective_policy.is_strict(),
            managed_cooldown_active: false,
            allow_unverifiable_registries: Vec::new(),
            package_manager_setting: None,
        }))
    }

    pub fn resolve_config(
        project_dir: &Path,
        cli_override: Option<u64>,
        cli_exclude: &[String],
        json_output: bool,
    ) -> Result<ReleaseAgeConfig, LpmError> {
        let global = lpm_cli_config::GlobalConfig::load_checked()?;
        Self::resolve_config_with_context(
            &global,
            None,
            project_dir,
            cli_override,
            cli_exclude,
            json_output,
        )
    }

    pub fn resolve_config_with_context(
        global: &lpm_cli_config::GlobalConfig,
        package: Option<&lpm_workspace::PackageJson>,
        project_dir: &Path,
        cli_override: Option<u64>,
        cli_exclude: &[String],
        json_output: bool,
    ) -> Result<ReleaseAgeConfig, LpmError> {
        Self::resolve_for(
            Versions::ToPick,
            global,
            package,
            project_dir,
            cli_override,
            cli_exclude,
            json_output,
        )
    }

    pub(crate) fn resolve_config_with_context_with_effective(
        effective_authorized: &crate::security_approval::EffectiveAuthorizedPosture,
        global: &lpm_cli_config::GlobalConfig,
        package: Option<&lpm_workspace::PackageJson>,
        project_dir: &Path,
        cli_override: Option<u64>,
        cli_exclude: &[String],
        json_output: bool,
    ) -> Result<ReleaseAgeConfig, LpmError> {
        Self::resolve_for_with_effective(
            effective_authorized,
            Versions::ToPick,
            global,
            package,
            project_dir,
            cli_override,
            cli_exclude,
            json_output,
        )
    }

    /// [`Self::resolve_config_with_context`] for an install that takes every
    /// version from the lockfile.
    pub fn resolve_config_for_locked_versions(
        global: &lpm_cli_config::GlobalConfig,
        package: Option<&lpm_workspace::PackageJson>,
        project_dir: &Path,
        cli_override: Option<u64>,
        cli_exclude: &[String],
        json_output: bool,
    ) -> Result<ReleaseAgeConfig, LpmError> {
        Self::resolve_for(
            Versions::Locked,
            global,
            package,
            project_dir,
            cli_override,
            cli_exclude,
            json_output,
        )
    }

    pub(crate) fn resolve_config_for_locked_versions_with_effective(
        effective_authorized: &crate::security_approval::EffectiveAuthorizedPosture,
        global: &lpm_cli_config::GlobalConfig,
        package: Option<&lpm_workspace::PackageJson>,
        project_dir: &Path,
        cli_override: Option<u64>,
        cli_exclude: &[String],
        json_output: bool,
    ) -> Result<ReleaseAgeConfig, LpmError> {
        Self::resolve_for_with_effective(
            effective_authorized,
            Versions::Locked,
            global,
            package,
            project_dir,
            cli_override,
            cli_exclude,
            json_output,
        )
    }

    fn resolve_for(
        versions: Versions,
        global: &lpm_cli_config::GlobalConfig,
        package: Option<&lpm_workspace::PackageJson>,
        project_dir: &Path,
        cli_override: Option<u64>,
        cli_exclude: &[String],
        json_output: bool,
    ) -> Result<ReleaseAgeConfig, LpmError> {
        let effective_authorized = crate::security_approval::load_effective_authorized_posture()?;
        Self::resolve_for_with_effective(
            &effective_authorized,
            versions,
            global,
            package,
            project_dir,
            cli_override,
            cli_exclude,
            json_output,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_for_with_effective(
        effective_authorized: &crate::security_approval::EffectiveAuthorizedPosture,
        versions: Versions,
        global: &lpm_cli_config::GlobalConfig,
        package: Option<&lpm_workspace::PackageJson>,
        project_dir: &Path,
        cli_override: Option<u64>,
        cli_exclude: &[String],
        json_output: bool,
    ) -> Result<ReleaseAgeConfig, LpmError> {
        use crate::security_approval::{AuthorityDecision, AuthorityFloors, ReleaseAgeSecs};

        if let Some(policy) = effective_authorized.managed_policy.as_ref() {
            crate::security_approval::emit_managed_policy_warnings_once(policy, json_output);
        }
        let managed_age = effective_authorized
            .managed_floors
            .minimum_release_age_secs
            .map(ReleaseAgeSecs);
        let approved_age = ReleaseAgeSecs(
            effective_authorized
                .approved_posture
                .minimum_release_age_secs(),
        );
        let managed_policy = effective_authorized.managed_floors.release_age_policy;
        let approved_policy = effective_authorized.approved_posture.release_age_policy();
        let force_security_floor = crate::security_floor::force_security_floor_enabled(global);
        let floor = crate::security_floor::current_release_age_floor_secs(global);
        let policy_floor = crate::security_floor::current_release_age_policy_floor(global);
        let validated_cli_excludes =
            validate_release_age_excludes("--min-release-age-exclude", cli_exclude)?;

        let package_config = match package {
            Some(pkg) => package_release_age_config_from_package(pkg)?,
            None => read_package_json_release_age_config(&project_dir.join("package.json"))?,
        }
        .unwrap_or_default();
        let (workspace_root_dir, workspace_root_age_config) =
            match declaring_workspace_root(project_dir)? {
                Some((root_dir, config)) => (Some(root_dir), config.unwrap_or_default()),
                None => (None, PackageReleaseAgeConfig::default()),
            };
        let inherits_root_age = package_config.minimum_release_age_secs.is_none();

        let global_release_age_config = match global_config_path() {
            Some(path) => Some(parse_global_release_age_config_from_table(
                &path,
                global.table(),
            )?),
            None => None,
        };
        let global_age = global_release_age_config
            .as_ref()
            .and_then(|config| config.minimum_release_age_secs);
        let global_policy = global_release_age_config
            .as_ref()
            .and_then(|config| config.minimum_release_age_policy);

        let policy_floors = if force_security_floor {
            AuthorityFloors::with_explicit_floors(managed_policy, approved_policy)
        } else {
            AuthorityFloors::new(managed_policy, approved_policy, global_policy)
        };
        let (requested_policy, policy_source) =
            if let Some(policy) = package_config.minimum_release_age_policy {
                (policy, ReleaseAgePolicySource::Project)
            } else if let Some(policy) = workspace_root_age_config.minimum_release_age_policy {
                (
                    policy,
                    match workspace_root_dir.as_deref() {
                        Some(root) => ReleaseAgePolicySource::WorkspaceRoot(root),
                        None => ReleaseAgePolicySource::Project,
                    },
                )
            } else if let Some(policy) = global_policy {
                (policy, ReleaseAgePolicySource::Global)
            } else {
                (
                    policy_floors.effective_floor(),
                    ReleaseAgePolicySource::Default,
                )
            };
        let effective_policy = enforce_release_age_policy_posture(
            effective_authorized,
            project_dir,
            json_output,
            force_security_floor,
            requested_policy,
            policy_source,
            policy_floors,
            approved_policy,
            policy_floor,
        )?;

        let age_floors = if force_security_floor {
            AuthorityFloors::with_explicit_floors(managed_age, approved_age)
        } else {
            AuthorityFloors::new(managed_age, approved_age, global_age.map(ReleaseAgeSecs))
        };
        let user_age_floor_secs = global_age.map_or(approved_age.0, |g| approved_age.0.max(g));
        let effective_age_floor_secs =
            managed_age.map_or(user_age_floor_secs, |m| m.0.max(user_age_floor_secs));

        let project_age = package_config
            .minimum_release_age_secs
            .map(|secs| (secs, None))
            .or_else(|| {
                workspace_root_age_config
                    .minimum_release_age_secs
                    .map(|secs| (secs, workspace_root_dir.as_deref()))
            });
        let baseline_without_cli_secs = match project_age {
            Some((secs, _)) if secs >= effective_age_floor_secs => secs,
            _ => effective_age_floor_secs,
        };

        let age_applies = matches!(versions, Versions::ToPick) || effective_policy.is_strict();
        // npm and pnpm don't hold back a version the lockfile has, so only
        // read their fallback settings when no LPM setting specifies an age
        // and the resolved age policy would actually apply.
        let package_manager_age = if cli_override.is_none() && age_applies {
            effective_package_manager_fallback_age(
                project_dir,
                workspace_root_dir.as_deref(),
                project_age.is_some() || global_age.is_some(),
                effective_age_floor_secs,
                json_output,
            )
        } else {
            None
        };
        let active_age_for_managed = baseline_without_cli_secs
            .max(cli_override.unwrap_or(0))
            .max(package_manager_age.as_ref().map_or(0, |age| age.secs));
        let managed_cooldown_active =
            managed_cooldown_is_active(effective_authorized, active_age_for_managed);

        let mut minimum_release_age_exclude = effective_authorized
            .managed_floors
            .minimum_release_age_exclude
            .clone();

        authorize_release_age_exclusions(
            effective_authorized,
            project_dir,
            json_output,
            ExclusionSource::Project,
            &package_config.minimum_release_age_exclude,
            age_applies,
            managed_cooldown_active,
            user_age_floor_secs,
            baseline_without_cli_secs,
        )?;
        extend_unique_excludes(
            &mut minimum_release_age_exclude,
            package_config.minimum_release_age_exclude,
        );

        if inherits_root_age
            && !workspace_root_age_config
                .minimum_release_age_exclude
                .is_empty()
        {
            authorize_release_age_exclusions(
                effective_authorized,
                project_dir,
                json_output,
                ExclusionSource::WorkspaceRoot(
                    workspace_root_dir.as_deref().unwrap_or(project_dir),
                ),
                &workspace_root_age_config.minimum_release_age_exclude,
                age_applies,
                managed_cooldown_active,
                user_age_floor_secs,
                baseline_without_cli_secs,
            )?;
            extend_unique_excludes(
                &mut minimum_release_age_exclude,
                workspace_root_age_config.minimum_release_age_exclude,
            );
        }

        if let Some(ref global_cfg) = global_release_age_config {
            authorize_release_age_exclusions(
                effective_authorized,
                project_dir,
                json_output,
                ExclusionSource::GlobalConfig,
                &global_cfg.minimum_release_age_exclude,
                age_applies,
                managed_cooldown_active,
                user_age_floor_secs,
                baseline_without_cli_secs,
            )?;
            extend_unique_excludes(
                &mut minimum_release_age_exclude,
                global_cfg.minimum_release_age_exclude.clone(),
            );
        }

        authorize_release_age_exclusions(
            effective_authorized,
            project_dir,
            json_output,
            ExclusionSource::CliFlag,
            &validated_cli_excludes,
            age_applies,
            managed_cooldown_active,
            user_age_floor_secs,
            baseline_without_cli_secs,
        )?;
        extend_unique_excludes(&mut minimum_release_age_exclude, validated_cli_excludes);

        let managed_allow_unverifiable = &effective_authorized
            .managed_floors
            .minimum_release_age_allow_unverifiable_registries;
        let global_allow_unverifiable = global_release_age_config
            .as_ref()
            .map_or(&[][..], |cfg| cfg.allow_unverifiable_registries.as_slice());
        if managed_cooldown_active && !global_allow_unverifiable.is_empty() {
            let disallowed: Vec<String> = global_allow_unverifiable
                .iter()
                .filter(|entry| {
                    !lpm_cli_config::release_age_config::allowlist_entry_covered_by(
                        entry,
                        managed_allow_unverifiable,
                    )
                })
                .cloned()
                .collect();
            if !disallowed.is_empty() {
                let enforced = effective_authorized
                    .managed_floors
                    .minimum_release_age_secs
                    .map_or_else(|| "strict".to_string(), |secs| format!("{secs}s"));
                return Err(managed_cooldown_denied(
                    effective_authorized,
                    GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY,
                    enforced,
                    disallowed.join(", "),
                    format!(
                        "managed security policy controls release-age cooldown and does not allow unverifiable registry allowlist entries {} from ~/.lpm/config.toml.",
                        disallowed.join(", "),
                    ),
                    "~/.lpm/config.toml",
                ));
            }
        } else if !managed_cooldown_active && age_applies && !global_allow_unverifiable.is_empty() {
            let approved_allow = &effective_authorized
                .approved_posture
                .minimum_release_age_allow_unverifiable_registries;
            let unauthorized: Vec<String> = global_allow_unverifiable
                .iter()
                .filter(|entry| {
                    !lpm_cli_config::release_age_config::allowlist_entry_covered_by(
                        entry,
                        approved_allow,
                    ) && !lpm_cli_config::release_age_config::allowlist_entry_covered_by(
                        entry,
                        managed_allow_unverifiable,
                    )
                })
                .cloned()
                .collect();
            if !unauthorized.is_empty() {
                crate::security_approval::ensure_project_unlock(
                    crate::security_approval::ApprovalScope::CooldownBypass,
                    project_dir,
                    json_output,
                    crate::security_approval::ApprovalSource::GlobalConfig,
                    "The persisted global `minimum-release-age-allow-unverifiable-registries` bypasses release-age timestamp verification for unapproved registries.",
                    Some(0),
                    &unauthorized,
                )?;
            }
        }
        let mut allow_unverifiable_registries = managed_allow_unverifiable.clone();
        if !managed_cooldown_active {
            extend_unique_excludes(
                &mut allow_unverifiable_registries,
                global_allow_unverifiable.to_vec(),
            );
        }

        let config = |secs, minimum_release_age_exclude| ReleaseAgeConfig {
            minimum_release_age_secs: secs,
            minimum_release_age_exclude,
            minimum_release_age_policy: effective_policy,
            release_age_strict: true,
            checks_locked_versions: effective_policy.is_strict(),
            managed_cooldown_active,
            allow_unverifiable_registries: allow_unverifiable_registries.clone(),
            package_manager_setting: None,
        };

        if let Some(secs) = cli_override {
            if let Some(managed) = managed_age
                && secs < managed.0
            {
                return Err(managed_cooldown_denied(
                    effective_authorized,
                    GLOBAL_KEY,
                    format!("{}s", managed.0),
                    format!("{secs}s"),
                    format!(
                        "managed security policy keeps `{GLOBAL_KEY}` at {}s; `--min-release-age={secs}` cannot weaken it.",
                        managed.0,
                    ),
                    "--min-release-age",
                ));
            }
            if force_security_floor
                && secs < floor
                && secs >= approved_age.0
                && floor >= project_age.map_or(0, |(project_secs, _)| project_secs)
            {
                crate::security_floor::record_suppression(
                    crate::security_floor::SuppressionRecord::new(
                        crate::security_floor::GuardedControl::CooldownWindow,
                        crate::security_floor::SuppressionSource::Cli,
                        secs.to_string(),
                        floor.to_string(),
                    ),
                    json_output,
                );
                return Ok(config(floor, minimum_release_age_exclude));
            }
            let cli_floors = AuthorityFloors::with_explicit_floors(
                managed_age,
                ReleaseAgeSecs(if force_security_floor {
                    approved_age
                        .0
                        .max(project_age.map_or(0, |(project_secs, _)| project_secs))
                } else {
                    baseline_without_cli_secs
                }),
            );
            match cli_floors.evaluate(Some(ReleaseAgeSecs(secs))) {
                AuthorityDecision::ManagedDenied { .. } => unreachable!("handled above"),
                AuthorityDecision::NeedsUserApproval { .. } => {
                    crate::security_approval::ensure_project_unlock(
                        crate::security_approval::ApprovalScope::CooldownBypass,
                        project_dir,
                        json_output,
                        crate::security_approval::ApprovalSource::CliFlag,
                        &format!(
                            "This install request lowers minimum release age to {secs}s for this project."
                        ),
                        Some(secs),
                        &[],
                    )?;
                    return Ok(config(secs, minimum_release_age_exclude));
                }
                AuthorityDecision::Allow(_) => {}
            }
            return Ok(config(secs, minimum_release_age_exclude));
        }

        if let Some((secs, inherited_from_root)) = project_age {
            match age_floors.evaluate(Some(ReleaseAgeSecs(secs))) {
                AuthorityDecision::ManagedDenied { enforced, .. } => {
                    let source_label = if inherited_from_root.is_some() {
                        "workspace root package.json"
                    } else {
                        "package.json"
                    };
                    return Err(managed_cooldown_denied(
                        effective_authorized,
                        GLOBAL_KEY,
                        format!("{}s", enforced.0),
                        format!("{secs}s"),
                        format!(
                            "managed security policy keeps `{GLOBAL_KEY}` at {}s; {source_label} cannot lower it to {secs}s.",
                            enforced.0,
                        ),
                        source_label,
                    ));
                }
                AuthorityDecision::NeedsUserApproval { .. } => {
                    let reason = match inherited_from_root {
                        Some(root) => format!(
                            "workspace root package.json at {} requests a lower minimum release age than this machine has approved.",
                            root.display()
                        ),
                        None => {
                            "package.json requests a lower minimum release age than this machine has approved."
                                .to_string()
                        }
                    };
                    crate::security_approval::ensure_project_unlock(
                        crate::security_approval::ApprovalScope::CooldownBypass,
                        project_dir,
                        json_output,
                        crate::security_approval::ApprovalSource::ProjectConfig,
                        &reason,
                        Some(secs),
                        &[],
                    )?;
                    return Ok(config(secs, minimum_release_age_exclude));
                }
                AuthorityDecision::Allow(_) => {}
            }
            if force_security_floor && secs < floor {
                crate::security_floor::record_suppression(
                    crate::security_floor::SuppressionRecord::new(
                        crate::security_floor::GuardedControl::CooldownWindow,
                        crate::security_floor::SuppressionSource::Project,
                        secs.to_string(),
                        floor.to_string(),
                    ),
                    json_output,
                );
                return Ok(config(floor, minimum_release_age_exclude));
            }
            return Ok(config(secs, minimum_release_age_exclude));
        }

        if let Some(global_config) = global_release_age_config
            && let Some(secs) = global_config.minimum_release_age_secs
        {
            if let Some(managed) = managed_age
                && secs < managed.0
            {
                return Err(managed_cooldown_denied(
                    effective_authorized,
                    GLOBAL_KEY,
                    format!("{}s", managed.0),
                    format!("{secs}s"),
                    format!(
                        "managed security policy keeps `{GLOBAL_KEY}` at {}s; ~/.lpm/config.toml cannot lower it to {secs}s.",
                        managed.0,
                    ),
                    "~/.lpm/config.toml",
                ));
            }
            if secs < approved_age.0 {
                return Err(crate::security_approval::approval_required_error(
                    "the persisted global minimum-release-age-secs value is weaker than this machine has approved",
                    vec![
                        crate::security_approval::ApprovalScope::CooldownBypass
                            .as_str()
                            .to_string(),
                    ],
                    None,
                    Some(format!("lpm config set {GLOBAL_KEY} {secs}")),
                ));
            }
            return Ok(config(
                secs.max(effective_age_floor_secs),
                minimum_release_age_exclude,
            ));
        }
        let Some(age) = package_manager_age else {
            return Ok(config(
                effective_age_floor_secs,
                minimum_release_age_exclude,
            ));
        };
        // What npm or pnpm excludes (or relaxes via `minimumReleaseAgeStrict: false`)
        // would skip the approved wait as well, so only honor them when no
        // authorized LPM floor or managed cooldown is active.
        let release_age_strict = if effective_age_floor_secs == 0 && !managed_cooldown_active {
            extend_unique_excludes(&mut minimum_release_age_exclude, age.exclude);
            age.strict
        } else {
            true
        };
        Ok(ReleaseAgeConfig {
            minimum_release_age_policy: match policy_source {
                ReleaseAgePolicySource::Default => ReleaseAgePolicy::Strict,
                _ => effective_policy,
            },
            release_age_strict,
            package_manager_setting: Some(age.setting),
            ..config(age.secs, minimum_release_age_exclude)
        })
    }
}

pub fn hydrate_missing_publish_times<'a>(
    client: &'a lpm_registry::RegistryClient,
    route_table: &'a lpm_registry::RouteTable,
    packages: &'a std::collections::BTreeMap<String, Option<String>>,
) -> lpm_common::BoxFuture<
    'a,
    Result<
        std::collections::HashMap<String, std::sync::Arc<lpm_registry::ReleaseTimeMetadata>>,
        LpmError,
    >,
> {
    Box::pin(async move {
        use futures::StreamExt as _;
        use futures::TryStreamExt as _;

        if packages.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        const HYDRATION_CONCURRENCY: usize = 16;
        let items: Vec<(String, Option<String>)> = packages
            .iter()
            .map(|(name, expected_modified)| (name.clone(), expected_modified.clone()))
            .collect();
        let fetched: Vec<(String, std::sync::Arc<lpm_registry::ReleaseTimeMetadata>)> =
            futures::stream::iter(items)
                .map(|(name, expected_modified)| {
                    let route = route_table.route_for_package(&name);
                    async move {
                        let rt = client
                            .get_npm_release_times_routed_full_with_hint(
                                &name,
                                route,
                                expected_modified.as_deref(),
                                None,
                            )
                            .await?;
                        Ok::<_, LpmError>((name, rt))
                    }
                })
                .buffer_unordered(HYDRATION_CONCURRENCY)
                .try_collect()
                .await?;
        Ok(fetched.into_iter().collect())
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnverifiableReleaseAgeAction {
    Allowlisted,
    Warn { registry_host: String },
}

pub fn evaluate_unverifiable_release_age(
    package_name: &str,
    version: &str,
    registry_url: &str,
    release_age_policy: ReleaseAgePolicy,
    managed_cooldown_active: bool,
    allow_unverifiable_registries: &[String],
    allow_install_cli_hints: bool,
) -> Result<UnverifiableReleaseAgeAction, LpmError> {
    let is_public_npm = lpm_common::is_public_npm_origin(registry_url);
    if !is_public_npm && registry_url_matches_allowlist(registry_url, allow_unverifiable_registries)
    {
        return Ok(UnverifiableReleaseAgeAction::Allowlisted);
    }
    let registry_host = registry_host_label(registry_url);
    let must_refuse = release_age_policy.is_strict() || managed_cooldown_active || is_public_npm;
    if !must_refuse {
        return Ok(UnverifiableReleaseAgeAction::Warn { registry_host });
    }
    let reason = if managed_cooldown_active {
        "registry omitted publish timestamp while managed release-age policy is active"
    } else if is_public_npm {
        "public npm registry omitted publish timestamp required for minimumReleaseAge"
    } else {
        "registry omitted publish timestamp while strict release-age policy is active"
    };
    let key = GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY;
    let allowed_opt_out = if is_public_npm {
        if managed_cooldown_active {
            "public npm cannot be allowlisted for unverifiable timestamps; wait for the registry to restore publish timestamps or ask your administrator to exclude this package in the managed security policy".to_string()
        } else if allow_install_cli_hints {
            format!(
                "public npm cannot be allowlisted for unverifiable timestamps; wait for the registry to restore publish timestamps, or override with `--min-release-age-exclude {package_name}` or `--allow-new`"
            )
        } else {
            "public npm cannot be allowlisted for unverifiable timestamps; wait for the registry to restore publish timestamps or configure an approved `minimum-release-age-exclude` entry".to_string()
        }
    } else if managed_cooldown_active {
        format!(
            "ask your administrator to add \"{registry_host}\" to `{key}` in the managed security policy"
        )
    } else if allow_install_cli_hints {
        format!(
            "allowlist this registry with `lpm config set {key} \"{registry_host}\"`, or override with `--min-release-age-exclude {package_name}` or `--allow-new`"
        )
    } else {
        format!("allowlist this registry with `lpm config set {key} \"{registry_host}\"`")
    };
    Err(LpmError::ReleaseAgeUnverifiable(Box::new(
        lpm_common::ReleaseAgeUnverifiableContext {
            package: package_name.to_string(),
            version: version.to_string(),
            registry_url: lpm_common::safe_url_origin(registry_url),
            registry_host,
            reason: reason.to_string(),
            allowed_opt_out,
            managed: managed_cooldown_active,
        },
    )))
}

pub fn emit_unverifiable_release_age_warnings(
    unverifiable_by_host: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    json_output: bool,
) -> (Vec<String>, Vec<serde_json::Value>) {
    let key = GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY;
    let mut warnings = Vec::with_capacity(unverifiable_by_host.len());
    let mut details = Vec::with_capacity(unverifiable_by_host.len());
    for (host, packages) in unverifiable_by_host {
        let pkg_list: Vec<String> = packages.iter().cloned().collect();
        let summary = if pkg_list.len() <= 5 {
            pkg_list.join(", ")
        } else {
            format!(
                "{}, and {} more",
                pkg_list[..5].join(", "),
                pkg_list.len() - 5
            )
        };
        let message = format!(
            "registry {host} omitted publish timestamps; skipped minimumReleaseAge for {} package(s): {summary} (allowlist with `lpm config set {key} \"{host}\"`)",
            pkg_list.len(),
        );
        if !json_output {
            let safe_host = lpm_common::sanitize_terminal_inline(host);
            let safe_summary = lpm_common::sanitize_terminal_inline(&summary);
            crate::output::warn(&format!(
                "registry {safe_host} omitted publish timestamps; skipped minimumReleaseAge for {} package(s): {safe_summary} (allowlist with `lpm config set {key} \"{safe_host}\"`)",
                pkg_list.len(),
            ));
        }
        warnings.push(message.clone());
        details.push(serde_json::json!({
            "code": "release_age_unverifiable",
            "registry_host": host,
            "packages": pkg_list,
            "message": message,
        }));
    }
    (warnings, details)
}

pub fn effective_package_manager_fallback_age(
    project_dir: &Path,
    workspace_root: Option<&Path>,
    has_explicit_lpm_age: bool,
    floor_secs: u64,
    json_output: bool,
) -> Option<PackageManagerReleaseAge> {
    if has_explicit_lpm_age {
        return None;
    }
    crate::package_manager_release_age::read(project_dir, workspace_root, json_output)
        .filter(|age| age.secs >= floor_secs)
}

pub fn project_active_release_age_secs(
    project_dir: &Path,
    project_age: Option<u64>,
    global_age: Option<u64>,
    floor_secs: u64,
) -> Result<u64, LpmError> {
    let workspace = declaring_workspace_root(project_dir)?;
    let workspace_root = workspace.as_ref().map(|(root, _)| root.as_path());
    let workspace_age = workspace
        .as_ref()
        .and_then(|(_, cfg)| cfg.as_ref().and_then(|cfg| cfg.minimum_release_age_secs));
    let active_user_age = floor_secs.max(global_age.unwrap_or(0));
    let lpm_age = project_age.or(workspace_age).or(global_age);
    let fallback_age = effective_package_manager_fallback_age(
        project_dir,
        workspace_root,
        lpm_age.is_some(),
        active_user_age,
        true,
    )
    .map_or(0, |age| age.secs);
    Ok(active_user_age.max(lpm_age.unwrap_or(fallback_age)))
}

pub fn workspace_root_release_age_config(
    project_dir: &Path,
) -> Result<Option<(PathBuf, PackageReleaseAgeConfig)>, LpmError> {
    Ok(declaring_workspace_root(project_dir)?.and_then(|(root, config)| Some((root, config?))))
}

/// The wait npm or pnpm is configured with for the project, which applies
/// when no LPM setting gives one.
pub fn package_manager_release_age(
    project_dir: &Path,
) -> Result<Option<PackageManagerReleaseAge>, LpmError> {
    let root = declaring_workspace_root(project_dir)?.map(|(root, _)| root);
    Ok(crate::package_manager_release_age::read(
        project_dir,
        root.as_deref(),
        true,
    ))
}

/// The root of the workspace that declares `project_dir` as a member, with
/// the release age its manifest sets, if any.
fn declaring_workspace_root(
    project_dir: &Path,
) -> Result<Option<(PathBuf, Option<PackageReleaseAgeConfig>)>, LpmError> {
    if crate::workspace_discovery_cache::active_workspace(project_dir).is_some() {
        // Only declared workspace members inherit the workspace root's cooldown
        // settings; arbitrary nested directories under the root (or the root
        // itself) do not.
        let Some(workspace) =
            crate::workspace_discovery_cache::active_workspace_for_declared_member(project_dir)
        else {
            return Ok(None);
        };
        return Ok(Some((
            workspace.root.clone(),
            package_release_age_config_from_package(&workspace.root_package)?,
        )));
    }
    let workspace_root = match crate::workspace_discovery_cache::find_workspace_root(project_dir) {
        Ok(Some(workspace_root)) => workspace_root,
        Ok(None) => return Ok(None),
        Err(error) => {
            // Preserve tolerant fallback when `project_dir/package.json` itself is
            // malformed, while still failing closed on malformed ancestor workspace configs.
            let project_manifest = project_dir.join("package.json");
            if project_manifest.symlink_metadata().is_ok()
                && lpm_workspace::read_package_json(&project_manifest).is_err()
                && project_dir
                    .join("pnpm-workspace.yaml")
                    .symlink_metadata()
                    .is_err()
            {
                return Ok(None);
            }
            return Err(LpmError::Workspace(error.to_string()));
        }
    };
    if same_directory(&workspace_root, project_dir) {
        return Ok(None);
    }
    if !lpm_workspace::workspace_declares_member(&workspace_root, project_dir)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
    {
        return Ok(None);
    }
    let root_package =
        crate::workspace_discovery_cache::read_workspace_root_package(&workspace_root)
            .map_err(|error| LpmError::Workspace(error.to_string()))?;
    let config = package_release_age_config_from_package(&root_package)?;
    Ok(Some((workspace_root, config)))
}

fn same_directory(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (
        crate::workspace_discovery_cache::canonicalize_cached(left),
        crate::workspace_discovery_cache::canonicalize_cached(right),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn enforce_release_age_policy_posture(
    effective_authorized: &crate::security_approval::EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    force_security_floor: bool,
    requested: ReleaseAgePolicy,
    source: ReleaseAgePolicySource<'_>,
    policy_floors: crate::security_approval::AuthorityFloors<ReleaseAgePolicy>,
    approved_policy: ReleaseAgePolicy,
    force_floor: ReleaseAgePolicy,
) -> Result<ReleaseAgePolicy, LpmError> {
    use crate::security_approval::{AuthorityDecision, MonotonicControl as _};

    match source {
        ReleaseAgePolicySource::Default => return Ok(policy_floors.effective_floor()),
        ReleaseAgePolicySource::Global => {
            if let Some(managed) = policy_floors.managed
                && requested.loosens(managed)
            {
                return Err(managed_cooldown_denied(
                    effective_authorized,
                    GLOBAL_POLICY_KEY,
                    managed.as_str().to_string(),
                    requested.as_str().to_string(),
                    format!(
                        "managed security policy keeps `{GLOBAL_POLICY_KEY}` at `{}`; ~/.lpm/config.toml cannot lower it to `{}`.",
                        managed.as_str(),
                        requested.as_str(),
                    ),
                    "~/.lpm/config.toml",
                ));
            }
            if requested.loosens(approved_policy) {
                return Err(crate::security_approval::approval_required_error(
                    "the persisted global release-age-policy value is weaker than this machine has approved",
                    vec![
                        crate::security_approval::ApprovalScope::CooldownWindow
                            .as_str()
                            .to_string(),
                    ],
                    None,
                    Some(format!(
                        "lpm config set {GLOBAL_POLICY_KEY} {}",
                        requested.as_str()
                    )),
                ));
            }
            return Ok(policy_floors.effective_floor().stricter(requested));
        }
        ReleaseAgePolicySource::Project | ReleaseAgePolicySource::WorkspaceRoot(_) => {
            match policy_floors.evaluate(Some(requested)) {
                AuthorityDecision::ManagedDenied { enforced, .. } => {
                    let source_label = match source {
                        ReleaseAgePolicySource::WorkspaceRoot(_) => "workspace root package.json",
                        _ => "package.json",
                    };
                    return Err(managed_cooldown_denied(
                        effective_authorized,
                        GLOBAL_POLICY_KEY,
                        enforced.as_str().to_string(),
                        requested.as_str().to_string(),
                        format!(
                            "managed security policy keeps `{GLOBAL_POLICY_KEY}` at `{}`; {source_label} cannot lower it to `{}`.",
                            enforced.as_str(),
                            requested.as_str(),
                        ),
                        source_label,
                    ));
                }
                AuthorityDecision::NeedsUserApproval { .. } => {
                    let reason = match source {
                        ReleaseAgePolicySource::WorkspaceRoot(root) => format!(
                            "workspace root package.json at {} requests a looser minimum release age policy than this machine has approved.",
                            root.display()
                        ),
                        _ => {
                            "package.json requests a looser minimum release age policy than this machine has approved."
                                .to_string()
                        }
                    };
                    crate::security_approval::ensure_project_unlock(
                        crate::security_approval::ApprovalScope::CooldownWindow,
                        project_dir,
                        json_output,
                        crate::security_approval::ApprovalSource::ProjectConfig,
                        &reason,
                        None,
                        &[],
                    )?;
                    return Ok(requested);
                }
                AuthorityDecision::Allow(_) => {}
            }
        }
    }
    if force_security_floor && requested.loosens(force_floor) {
        if matches!(source, ReleaseAgePolicySource::Project) {
            crate::security_floor::record_suppression(
                crate::security_floor::SuppressionRecord::new(
                    crate::security_floor::GuardedControl::CooldownWindow,
                    crate::security_floor::SuppressionSource::Project,
                    requested.as_str(),
                    force_floor.as_str(),
                ),
                json_output,
            );
        }
        return Ok(force_floor);
    }
    Ok(requested)
}

/// Locate the configured LPM root's `config.toml`. Returns `None` only when the root is
/// unset — in that case the global layer is silently skipped
/// (matches [`lpm_cli_config::GlobalConfig::load`]).
fn global_config_path() -> Option<PathBuf> {
    LpmRoot::from_env()
        .ok()
        .map(|root| root.root().join("config.toml"))
}

pub fn parse_release_age_exclusions(
    source: &str,
    excludes: &[String],
) -> Result<Vec<lpm_resolver::ReleaseAgeExclusion>, LpmError> {
    excludes
        .iter()
        .map(|raw| {
            raw.parse().map_err(|detail| {
                LpmError::Config(format!(
                    "{source} entry `{raw}` is invalid: {detail}; expected a package name, exact package version, or `@scope/*`"
                ))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    // ── parse_duration ───────────────────────────────────────────

    #[test]
    fn parse_hours_suffix() {
        assert_eq!(parse_duration("72h").unwrap(), 72 * 3600);
    }

    #[test]
    fn parse_one_hour() {
        assert_eq!(parse_duration("1h").unwrap(), 3600);
    }

    #[test]
    fn parse_zero_hours() {
        assert_eq!(parse_duration("0h").unwrap(), 0);
    }

    #[test]
    fn parse_minutes_suffix() {
        assert_eq!(parse_duration("10m").unwrap(), 600);
    }

    #[test]
    fn parse_zero_minutes() {
        assert_eq!(parse_duration("0m").unwrap(), 0);
    }

    #[test]
    fn parse_days_suffix() {
        assert_eq!(parse_duration("3d").unwrap(), 3 * 86400);
    }

    #[test]
    fn parse_zero_days() {
        assert_eq!(parse_duration("0d").unwrap(), 0);
    }

    #[test]
    fn parse_plain_seconds() {
        assert_eq!(parse_duration("86400").unwrap(), 86400);
    }

    #[test]
    fn parse_zero_plain() {
        assert_eq!(parse_duration("0").unwrap(), 0);
    }

    #[test]
    fn parse_leading_zeros_allowed() {
        // `u64::from_str` accepts leading zeros; no need to be fussier.
        assert_eq!(parse_duration("01h").unwrap(), 3600);
    }

    #[test]
    fn reject_empty() {
        let err = parse_duration("").unwrap_err().to_string();
        assert!(err.contains("must not be empty"), "got: {err}");
    }

    #[test]
    fn reject_leading_whitespace() {
        let err = parse_duration(" 72h").unwrap_err().to_string();
        assert!(err.contains("whitespace"), "got: {err}");
    }

    #[test]
    fn reject_trailing_whitespace() {
        let err = parse_duration("72h ").unwrap_err().to_string();
        assert!(err.contains("whitespace"), "got: {err}");
    }

    #[test]
    fn reject_lone_hours_suffix() {
        let err = parse_duration("h").unwrap_err().to_string();
        assert!(err.contains("no numeric value"), "got: {err}");
    }

    #[test]
    fn reject_lone_days_suffix() {
        let err = parse_duration("d").unwrap_err().to_string();
        assert!(err.contains("no numeric value"), "got: {err}");
    }

    #[test]
    fn reject_weeks_suffix() {
        let err = parse_duration("1w").unwrap_err().to_string();
        assert!(err.contains("unsupported unit"), "got: {err}");
    }

    #[test]
    fn reject_negative_hours() {
        let err = parse_duration("-5h").unwrap_err().to_string();
        assert!(err.contains("non-negative"), "got: {err}");
    }

    #[test]
    fn reject_negative_plain() {
        let err = parse_duration("-5").unwrap_err().to_string();
        // The plain-seconds path hits `parse_scalar` which catches the
        // leading `-` first.
        assert!(err.contains("non-negative"), "got: {err}");
    }

    #[test]
    fn reject_garbage() {
        let err = parse_duration("abc").unwrap_err().to_string();
        // `abc` ends in `c` (alphabetic) → the unsupported-unit branch fires.
        assert!(err.contains("unsupported unit"), "got: {err}");
    }

    #[test]
    fn reject_fractional_hours() {
        let err = parse_duration("0.5h").unwrap_err().to_string();
        assert!(
            err.contains("not a valid non-negative integer"),
            "got: {err}"
        );
    }

    #[test]
    fn reject_plus_sign() {
        // `u64::from_str` rejects `+5` — the hours path surfaces the
        // "not a valid integer" branch (not the `-` branch).
        let err = parse_duration("+5h").unwrap_err().to_string();
        assert!(
            err.contains("not a valid non-negative integer"),
            "got: {err}"
        );
    }

    #[test]
    fn reject_hours_overflow() {
        // u64::MAX / 3600 = ~5.1e15. Anything bigger overflows.
        let input = format!("{}h", u64::MAX);
        let err = parse_duration(&input).unwrap_err().to_string();
        assert!(err.contains("overflows"), "got: {err}");
        assert!(err.contains("hours"), "got: {err}");
    }

    #[test]
    fn reject_days_overflow() {
        let input = format!("{}d", u64::MAX);
        let err = parse_duration(&input).unwrap_err().to_string();
        assert!(err.contains("overflows"), "got: {err}");
        assert!(err.contains("days"), "got: {err}");
    }

    // ── read_global_min_age_from_file ────────────────────────────

    fn write_file(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn global_file_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let result = read_global_min_age_from_file(&dir.path().join("config.toml")).unwrap();
        assert_eq!(result, None);
    }

    #[test]
    fn global_file_empty_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, "");
        let result = read_global_min_age_from_file(&path).unwrap();
        assert_eq!(result, None);
    }

    #[test]
    fn global_file_key_absent_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, "some-other-key = 42\n");
        let result = read_global_min_age_from_file(&path).unwrap();
        assert_eq!(result, None);
    }

    #[test]
    fn global_file_integer_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, "minimum-release-age-secs = 259200\n");
        let result = read_global_min_age_from_file(&path).unwrap();
        assert_eq!(result, Some(259200));
    }

    /// `lpm config set minimum-release-age-secs 259200` writes a TOML
    /// string. The loader MUST accept that form or the
    /// documented persistent-config path is unusable.
    #[test]
    fn global_file_string_value_for_config_set_compat() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, r#"minimum-release-age-secs = "259200""#);
        let result = read_global_min_age_from_file(&path).unwrap();
        assert_eq!(result, Some(259200));
    }

    #[test]
    fn global_file_minimum_release_age_exclude_array_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(
            &path,
            r#"minimum-release-age-exclude = ["react", "@scope/pkg"]"#,
        );
        let result = read_global_release_age_config_from_file(&path).unwrap();
        assert_eq!(result.minimum_release_age_secs, None);
        assert_eq!(
            result.minimum_release_age_exclude,
            vec!["react".to_string(), "@scope/pkg".to_string()]
        );
    }

    #[test]
    fn global_file_minimum_release_age_exclude_accepts_scoped_wildcard_selector() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, r#"minimum-release-age-exclude = ["@scope/*"]"#);
        let result = read_global_release_age_config_from_file(&path).unwrap();

        assert_eq!(result.minimum_release_age_exclude, vec!["@scope/*"]);
    }

    #[test]
    fn global_file_minimum_release_age_exclude_accepts_exact_version_selector() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, r#"minimum-release-age-exclude = ["react@19.0.0"]"#);
        let result = read_global_release_age_config_from_file(&path).unwrap();

        assert_eq!(result.minimum_release_age_exclude, vec!["react@19.0.0"]);
    }

    #[test]
    fn global_file_minimum_release_age_exclude_wrong_type_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, r#"minimum-release-age-exclude = "react""#);
        let err = read_global_release_age_config_from_file(&path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("minimum-release-age-exclude"), "got: {err}");
        assert!(err.contains("array"), "got: {err}");
    }

    #[test]
    fn global_file_release_age_policy_string_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, r#"release-age-policy = "strict""#);
        let result = read_global_release_age_config_from_file(&path).unwrap();
        assert_eq!(
            result.minimum_release_age_policy,
            Some(ReleaseAgePolicy::Strict)
        );
    }

    #[test]
    fn global_file_release_age_policy_rejects_unknown_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, r#"release-age-policy = "transitive""#);
        let err = read_global_release_age_config_from_file(&path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("release-age-policy"), "got: {err}");
        assert!(err.contains("direct | strict"), "got: {err}");
    }

    #[test]
    fn minimum_release_age_exclude_rejects_protocol_specifier() {
        let err =
            validate_release_age_excludes("--min-release-age-exclude", &["npm:react".to_string()])
                .unwrap_err()
                .to_string();

        assert!(err.contains("protocol"), "got: {err}");
    }

    #[test]
    fn minimum_release_age_exclude_rejects_malformed_scoped_name() {
        let err =
            validate_release_age_excludes("--min-release-age-exclude", &["@scope".to_string()])
                .unwrap_err()
                .to_string();

        assert!(err.contains("invalid package name"), "got: {err}");
    }

    #[test]
    fn minimum_release_age_exclude_rejects_root_pseudo_package() {
        let err =
            validate_release_age_excludes("--min-release-age-exclude", &["<root>".to_string()])
                .unwrap_err()
                .to_string();

        assert!(err.contains("resolver root"), "got: {err}");
    }

    #[test]
    fn global_file_negative_integer_rejected_with_path_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, "minimum-release-age-secs = -1\n");
        let err = read_global_min_age_from_file(&path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("config.toml"), "must name the file: {err}");
        assert!(
            err.contains("minimum-release-age-secs"),
            "must name the key: {err}"
        );
    }

    /// `u64::from_str("+5")` returns `Ok(5)`, so without an explicit
    /// sign-prefix rejection the global-TOML
    /// string path would silently accept `"+259200"` even though the
    /// CLI flag rejects `+5h`. Both string-coercion sites now route
    /// through [`parse_strict_u64_string`] for uniform behaviour; this
    /// test is the regression guard against drift.
    #[test]
    fn global_file_plus_prefixed_string_rejected_with_path_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, r#"minimum-release-age-secs = "+259200""#);
        let err = read_global_min_age_from_file(&path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("config.toml"), "must name the file: {err}");
        assert!(
            err.contains("minimum-release-age-secs"),
            "must name the key: {err}"
        );
    }

    /// Symmetric regression: the `-` prefix must also surface a
    /// file-pathed error, not silently parse. `u64::from_str("-5")`
    /// already returns `Err`, so the string path's behaviour here
    /// matches the CLI parser's "must be non-negative" branch —
    /// [`parse_strict_u64_string`] makes that guarantee explicit rather
    /// than implicit.
    #[test]
    fn global_file_minus_prefixed_string_rejected_with_path_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, r#"minimum-release-age-secs = "-1""#);
        let err = read_global_min_age_from_file(&path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("config.toml"), "must name the file: {err}");
        assert!(
            err.contains("minimum-release-age-secs"),
            "must name the key: {err}"
        );
    }

    #[test]
    fn global_file_garbage_string_rejected_with_path_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, r#"minimum-release-age-secs = "forever""#);
        let err = read_global_min_age_from_file(&path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("config.toml"), "must name the file: {err}");
        assert!(
            err.contains("minimum-release-age-secs"),
            "must name the key: {err}"
        );
    }

    #[test]
    fn global_file_wrong_type_rejected() {
        // A TOML array isn't coercible. Must surface a clear error,
        // not silently ignore.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, "minimum-release-age-secs = [1, 2, 3]\n");
        let err = read_global_min_age_from_file(&path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("minimum-release-age-secs"), "got: {err}");
    }

    #[test]
    fn global_file_malformed_toml_rejected_with_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        write_file(&path, "not valid toml === [[[");
        let err = read_global_min_age_from_file(&path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("config.toml"), "must name the file: {err}");
    }

    // ── ReleaseAgeResolver::resolve ──────────────────────────────

    /// Redirect HOME and LPM_HOME so the default LPM root points at a
    /// per-test temp directory — otherwise the resolver would pick up the
    /// developer's actual global config. Mirrors the `scoped_home_dir`
    /// helper in [`crate::save_config`].
    fn scoped_home_dir() -> ScopedHomeDir {
        let dir = tempfile::tempdir().unwrap();
        let env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
        ]);
        ScopedHomeDir { dir, _env: env }
    }

    struct ScopedHomeDir {
        dir: tempfile::TempDir,
        _env: crate::test_env::ScopedEnv,
    }

    impl ScopedHomeDir {
        fn path(&self) -> &Path {
            self.dir.path()
        }
    }

    fn write_package_json_with_min_age_and_excludes(
        project: &Path,
        secs: Option<u64>,
        excludes: &[&str],
    ) {
        let mut lpm = serde_json::Map::new();
        if let Some(secs) = secs {
            lpm.insert(
                "minimumReleaseAge".to_string(),
                serde_json::Value::Number(secs.into()),
            );
        }
        if !excludes.is_empty() {
            lpm.insert(
                "minimumReleaseAgeExclude".to_string(),
                serde_json::json!(excludes),
            );
        }

        let mut body = serde_json::json!({ "name": "p", "version": "0.0.0" });
        if !lpm.is_empty() {
            body["lpm"] = serde_json::Value::Object(lpm);
        }
        write_file(
            &project.join("package.json"),
            &serde_json::to_string(&body).unwrap(),
        );
    }

    fn write_package_json_with_min_age_and_policy(
        project: &Path,
        secs: Option<u64>,
        policy: Option<&str>,
    ) {
        let mut lpm = serde_json::Map::new();
        if let Some(secs) = secs {
            lpm.insert(
                "minimumReleaseAge".to_string(),
                serde_json::Value::Number(secs.into()),
            );
        }
        if let Some(policy) = policy {
            lpm.insert(
                "minimumReleaseAgePolicy".to_string(),
                serde_json::Value::String(policy.to_string()),
            );
        }

        let mut body = serde_json::json!({ "name": "p", "version": "0.0.0" });
        if !lpm.is_empty() {
            body["lpm"] = serde_json::Value::Object(lpm);
        }
        write_file(
            &project.join("package.json"),
            &serde_json::to_string(&body).unwrap(),
        );
    }

    fn write_package_json_with_min_age(project: &Path, secs: Option<u64>) {
        write_package_json_with_min_age_and_excludes(project, secs, &[]);
    }

    fn write_package_json_with_excludes(project: &Path, excludes: &[&str]) {
        write_package_json_with_min_age_and_excludes(project, None, excludes);
    }

    fn write_global_config(home: &Path, contents: &str) {
        write_file(&home.join(".lpm").join("config.toml"), contents);
    }

    fn write_authorized_min_age(secs: u64) {
        write_authorized_min_age_with_excludes(secs, &[]);
    }

    fn write_authorized_min_age_with_excludes(secs: u64, excludes: &[&str]) {
        let posture = crate::security_approval::AuthorizedPosture {
            minimum_release_age_secs: secs,
            minimum_release_age_exclude: excludes
                .iter()
                .map(|exclude| (*exclude).to_string())
                .collect(),
            ..crate::security_approval::AuthorizedPosture::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();
    }

    fn write_authorized_release_age_policy(policy: ReleaseAgePolicy) {
        let posture = crate::security_approval::AuthorizedPosture {
            minimum_release_age_secs: 0,
            release_age_policy: policy.as_str().to_string(),
            ..crate::security_approval::AuthorizedPosture::default()
        };
        crate::security_approval::persist_authorized_posture(&posture).unwrap();
    }

    #[test]
    fn cli_release_age_weakening_requires_approval_before_overriding_lower_tiers() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), Some(1000));
        write_global_config(home.path(), "minimum-release-age-secs = 2000\n");

        let err = ReleaseAgeResolver::resolve(project.path(), Some(500), true).unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        drop(home);
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
        ]);
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), Some(1000));
        write_global_config(dir.path(), "minimum-release-age-secs = 2000\n");
        crate::security_approval::unlock_scopes_command(
            "cooldown-bypass",
            &[crate::security_approval::ApprovalScope::CooldownBypass],
            project.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            false,
            Some(500),
            &[],
        )
        .unwrap();

        let result = ReleaseAgeResolver::resolve(project.path(), Some(500), true).unwrap();
        assert_eq!(
            result, 500,
            "approved CLI override must beat package.json + global"
        );
    }

    #[test]
    fn cli_release_age_zero_requires_approval_before_disabling_active_cooldown() {
        let project = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
        ]);
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), Some(1000));
        write_global_config(dir.path(), "minimum-release-age-secs = 2000\n");

        let err = ReleaseAgeResolver::resolve(project.path(), Some(0), true).unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        drop(_env);
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
        ]);
        crate::security_approval::unlock_scopes_command(
            "cooldown-bypass",
            &[crate::security_approval::ApprovalScope::CooldownBypass],
            project.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            false,
            Some(0),
            &[],
        )
        .unwrap();

        let result = ReleaseAgeResolver::resolve(project.path(), Some(0), true).unwrap();
        assert_eq!(
            result, 0,
            "approved CLI --min-release-age=0 must force zero"
        );
    }

    #[test]
    fn package_json_release_age_weakening_requires_approval_before_overriding_global_config() {
        let project = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
        ]);
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), Some(1000));
        write_global_config(dir.path(), "minimum-release-age-secs = 2000\n");

        let err = ReleaseAgeResolver::resolve(project.path(), None, true).unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        drop(_env);
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
        ]);
        crate::security_approval::unlock_scopes_command(
            "cooldown-bypass",
            &[crate::security_approval::ApprovalScope::CooldownBypass],
            project.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            false,
            Some(1000),
            &[],
        )
        .unwrap();

        let result = ReleaseAgeResolver::resolve(project.path(), None, true).unwrap();
        assert_eq!(
            result, 1000,
            "approved package.json weakening must beat global config"
        );
    }

    #[test]
    fn resolve_global_beats_default_when_package_json_silent() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), None);
        write_global_config(home.path(), "minimum-release-age-secs = 2000\n");

        let result = ReleaseAgeResolver::resolve(project.path(), None, true).unwrap();
        assert_eq!(
            result, 2000,
            "global config must override the disabled default"
        );
    }

    #[test]
    fn resolve_global_config_reads_lpm_home_when_set() {
        let project = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let lpm_home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_HOME", lpm_home.path().as_os_str().to_owned()),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
        ]);
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), None);
        write_file(
            &lpm_home.path().join("config.toml"),
            "minimum-release-age-secs = 2000\n",
        );

        let result = ReleaseAgeResolver::resolve(project.path(), None, true).unwrap();

        assert_eq!(
            result, 2000,
            "global release-age config must be read from LPM_HOME/config.toml when LPM_HOME is set",
        );
    }

    #[test]
    fn resolve_default_when_nothing_set() {
        let project = tempfile::tempdir().unwrap();
        let _home = scoped_home_dir();
        write_package_json_with_min_age(project.path(), None);

        let result = ReleaseAgeResolver::resolve(project.path(), None, true).unwrap();
        assert_eq!(result, DEFAULT_MIN_RELEASE_AGE_SECS);
    }

    #[test]
    fn resolve_default_when_package_json_missing() {
        let project = tempfile::tempdir().unwrap();
        let _home = scoped_home_dir();
        // No package.json written.
        let result = ReleaseAgeResolver::resolve(project.path(), None, true).unwrap();
        assert_eq!(result, DEFAULT_MIN_RELEASE_AGE_SECS);
    }

    #[test]
    fn resolve_default_when_package_json_malformed() {
        // Tolerant: malformed manifest doesn't error, falls through.
        let project = tempfile::tempdir().unwrap();
        let _home = scoped_home_dir();
        write_file(&project.path().join("package.json"), "{ not json ===");
        let result = ReleaseAgeResolver::resolve(project.path(), None, true).unwrap();
        assert_eq!(result, DEFAULT_MIN_RELEASE_AGE_SECS);
    }

    #[test]
    fn resolve_config_includes_package_json_excludes_with_default_release_age() {
        let project = tempfile::tempdir().unwrap();
        let _home = scoped_home_dir();
        write_package_json_with_excludes(project.path(), &["react", "@scope/pkg"]);

        let result = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();

        assert_eq!(
            result.minimum_release_age_secs,
            DEFAULT_MIN_RELEASE_AGE_SECS
        );
        assert_eq!(
            result.minimum_release_age_exclude,
            vec!["react".to_string(), "@scope/pkg".to_string()]
        );
    }

    #[test]
    fn resolve_config_uses_global_release_age_policy_when_project_is_silent() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), None);
        write_global_config(home.path(), r#"release-age-policy = "strict""#);

        let result = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();

        assert_eq!(result.minimum_release_age_policy, ReleaseAgePolicy::Strict);
    }

    #[test]
    fn package_json_release_age_policy_weakening_requires_approval_before_overriding_global_policy()
    {
        let project = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
        ]);
        write_authorized_min_age(0);
        write_package_json_with_min_age_and_policy(project.path(), None, Some("direct"));
        write_global_config(dir.path(), r#"release-age-policy = "strict""#);

        let err = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        drop(_env);
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
        ]);
        crate::security_approval::unlock_scopes_command(
            "cooldown-window",
            &[crate::security_approval::ApprovalScope::CooldownWindow],
            project.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();

        let result = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();
        assert_eq!(result.minimum_release_age_policy, ReleaseAgePolicy::Direct);
    }

    #[test]
    fn resolve_config_project_release_age_policy_direct_requires_unlock_after_approved_strict() {
        let project = tempfile::tempdir().unwrap();
        let _home = scoped_home_dir();
        write_authorized_release_age_policy(ReleaseAgePolicy::Strict);
        write_package_json_with_min_age_and_policy(project.path(), None, Some("direct"));

        let err = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true)
            .unwrap_err()
            .to_string();

        assert!(err.contains("cooldown-window"), "got: {err}");
    }

    #[test]
    fn resolve_config_force_floor_suppresses_project_release_age_policy_direct() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_package_json_with_min_age_and_policy(project.path(), None, Some("direct"));
        write_global_config(
            home.path(),
            "force-security-floor = true\nrelease-age-policy = \"strict\"\n",
        );
        crate::security_floor::clear_recorded_suppressions_for_tests();

        let result = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();

        assert_eq!(result.minimum_release_age_policy, ReleaseAgePolicy::Strict);
        let suppressions = crate::security_floor::recorded_suppressions();
        assert_eq!(suppressions.len(), 1);
        assert_eq!(
            suppressions[0].source,
            crate::security_floor::SuppressionSource::Project
        );
        assert_eq!(
            suppressions[0].control,
            crate::security_floor::GuardedControl::CooldownWindow
        );
        crate::security_floor::clear_recorded_suppressions_for_tests();
    }

    #[test]
    fn resolve_config_rejects_invalid_package_release_age_policy() {
        let project = tempfile::tempdir().unwrap();
        let _home = scoped_home_dir();
        write_package_json_with_min_age_and_policy(project.path(), None, Some("transitive"));

        let err = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true)
            .unwrap_err()
            .to_string();

        assert!(err.contains("minimumReleaseAgePolicy"), "got: {err}");
        assert!(err.contains("direct | strict"), "got: {err}");
    }

    #[test]
    fn resolve_config_merges_cli_project_and_global_excludes_when_global_sets_age() {
        let project = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
        ]);
        write_authorized_min_age_with_excludes(0, &["global-pkg", "shared-pkg"]);
        write_package_json_with_excludes(project.path(), &["project-pkg", "shared-pkg"]);
        write_global_config(
            dir.path(),
            r#"minimum-release-age-secs = 2000
minimum-release-age-exclude = ["global-pkg", "shared-pkg"]
"#,
        );
        let cli_excludes = vec!["cli-pkg".to_string()];

        let err = ReleaseAgeResolver::resolve_config(project.path(), None, &cli_excludes, true)
            .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        drop(_env);
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
        ]);
        crate::security_approval::unlock_scopes_command(
            "cooldown-bypass",
            &[crate::security_approval::ApprovalScope::CooldownBypass],
            project.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();

        let result =
            ReleaseAgeResolver::resolve_config(project.path(), None, &cli_excludes, true).unwrap();

        assert_eq!(result.minimum_release_age_secs, 2000);
        for expected in ["cli-pkg", "project-pkg", "shared-pkg", "global-pkg"] {
            assert!(
                result
                    .minimum_release_age_exclude
                    .iter()
                    .any(|item| item == expected),
                "missing `{expected}` in {:?}",
                result.minimum_release_age_exclude
            );
        }
    }

    #[test]
    fn resolve_config_merges_global_excludes_when_cli_override_sets_age() {
        let project = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
        ]);
        write_authorized_min_age_with_excludes(0, &["global-pkg"]);
        write_package_json_with_excludes(project.path(), &["project-pkg"]);
        write_global_config(
            dir.path(),
            r#"minimum-release-age-secs = 2000
minimum-release-age-exclude = ["global-pkg"]
"#,
        );
        crate::security_approval::unlock_scopes_command(
            "cooldown-bypass",
            &[crate::security_approval::ApprovalScope::CooldownBypass],
            project.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();
        let cli_excludes = vec!["cli-pkg".to_string()];

        let result =
            ReleaseAgeResolver::resolve_config(project.path(), Some(500), &cli_excludes, true)
                .unwrap();

        assert_eq!(result.minimum_release_age_secs, 500);
        for expected in ["cli-pkg", "project-pkg", "global-pkg"] {
            assert!(
                result
                    .minimum_release_age_exclude
                    .iter()
                    .any(|item| item == expected),
                "missing `{expected}` in {:?}",
                result.minimum_release_age_exclude
            );
        }
    }

    #[test]
    fn resolve_config_merges_global_excludes_when_package_json_sets_age() {
        let project = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
        ]);
        write_authorized_min_age_with_excludes(0, &["global-pkg"]);
        write_package_json_with_min_age_and_excludes(project.path(), Some(1000), &["project-pkg"]);
        write_global_config(
            dir.path(),
            r#"minimum-release-age-secs = 2000
minimum-release-age-exclude = ["global-pkg"]
"#,
        );
        crate::security_approval::unlock_scopes_command(
            "cooldown-bypass",
            &[crate::security_approval::ApprovalScope::CooldownBypass],
            project.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();

        let result = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();

        assert_eq!(result.minimum_release_age_secs, 1000);
        for expected in ["project-pkg", "global-pkg"] {
            assert!(
                result
                    .minimum_release_age_exclude
                    .iter()
                    .any(|item| item == expected),
                "missing `{expected}` in {:?}",
                result.minimum_release_age_exclude
            );
        }
    }

    #[test]
    fn hand_edited_global_exclusion_requires_a_project_unlock() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), None);
        write_global_config(
            home.path(),
            r#"minimum-release-age-secs = 2000
minimum-release-age-exclude = ["global-pkg"]
"#,
        );

        let error =
            ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();

        assert_eq!(error.error_code(), "security_approval_required");
        assert!(
            error.to_string().contains("cooldown-bypass"),
            "got: {error}"
        );
    }

    #[test]
    fn resolve_surfaces_global_config_error() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_package_json_with_min_age(project.path(), None);
        write_global_config(home.path(), r#"minimum-release-age-secs = "garbage""#);

        let err = ReleaseAgeResolver::resolve(project.path(), None, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("config.toml"), "must name global file: {err}");
        assert!(
            err.contains("minimum-release-age-secs"),
            "must name key: {err}"
        );
    }

    #[test]
    fn resolve_cli_override_rejects_unreadable_global_security_controls() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), None);
        write_global_config(home.path(), "not valid toml === [[[");

        let error = ReleaseAgeResolver::resolve(project.path(), Some(0), true).unwrap_err();
        assert!(error.to_string().contains("config parse error"));
    }

    #[test]
    fn resolve_project_override_rejects_unreadable_global_security_controls() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), Some(500));
        write_global_config(home.path(), "not valid toml === [[[");

        let error = ReleaseAgeResolver::resolve(project.path(), None, true).unwrap_err();
        assert!(error.to_string().contains("config parse error"));
    }

    #[test]
    fn resolve_force_floor_suppresses_lower_cli_override() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), Some(1000));
        write_global_config(
            home.path(),
            "force-security-floor = true\nminimum-release-age-secs = \"259200\"\n",
        );
        crate::security_floor::clear_recorded_suppressions_for_tests();

        let result = ReleaseAgeResolver::resolve(project.path(), Some(0), true).unwrap();

        assert_eq!(result, 259200);
        let suppressions = crate::security_floor::recorded_suppressions();
        assert_eq!(suppressions.len(), 1);
        assert_eq!(
            suppressions[0].control,
            crate::security_floor::GuardedControl::CooldownWindow
        );
        crate::security_floor::clear_recorded_suppressions_for_tests();
    }

    #[test]
    fn resolve_force_floor_suppresses_lower_project_value() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), Some(1000));
        write_global_config(
            home.path(),
            "force-security-floor = true\nminimum-release-age-secs = \"259200\"\n",
        );
        crate::security_floor::clear_recorded_suppressions_for_tests();

        let result = ReleaseAgeResolver::resolve(project.path(), None, true).unwrap();

        assert_eq!(result, 259200);
        let suppressions = crate::security_floor::recorded_suppressions();
        assert_eq!(suppressions.len(), 1);
        assert_eq!(
            suppressions[0].source,
            crate::security_floor::SuppressionSource::Project
        );
        crate::security_floor::clear_recorded_suppressions_for_tests();
    }

    // ── GlobalConfig::get_u64 (spot-check in this module) ────────

    /// Minimal sanity check for the new `GlobalConfig::get_u64` helper.
    /// The deep coverage for the global-TOML layer lives in the path-
    /// aware tests above; this confirms the convenience accessor works
    /// for callers that don't need file-pathed errors.
    #[test]
    fn global_config_get_u64_accepts_integer_and_string() {
        let home = scoped_home_dir();
        write_global_config(
            home.path(),
            "native-int = 123\nstring-form = \"456\"\nnegative = -1\nboolean = true\n",
        );
        let cfg = lpm_cli_config::GlobalConfig::load();
        assert_eq!(cfg.get_u64("native-int"), Some(123));
        assert_eq!(cfg.get_u64("string-form"), Some(456));
        assert_eq!(cfg.get_u64("negative"), None);
        assert_eq!(cfg.get_u64("boolean"), None);
        assert_eq!(cfg.get_u64("absent"), None);
    }

    /// The convenience reader must reject sign-prefixed strings too,
    /// not just the path-aware loader.
    /// Without this, a user who runs
    /// `lpm config set some-key +5` would have `GlobalConfig::get_u64`
    /// silently return `Some(5)` while `--some-flag=+5` would be
    /// rejected by any CLI parser routed through
    /// [`parse_strict_u64_string`].
    #[test]
    fn global_config_get_u64_rejects_sign_prefixed_strings() {
        let home = scoped_home_dir();
        write_global_config(
            home.path(),
            "plus-prefixed = \"+5\"\nminus-prefixed = \"-5\"\n",
        );
        let cfg = lpm_cli_config::GlobalConfig::load();
        assert_eq!(cfg.get_u64("plus-prefixed"), None);
        assert_eq!(cfg.get_u64("minus-prefixed"), None);
    }

    // ── parse_strict_u64_string (shared helper) ──────────────────

    #[test]
    fn strict_u64_accepts_plain_digits() {
        assert_eq!(parse_strict_u64_string("0"), Some(0));
        assert_eq!(parse_strict_u64_string("86400"), Some(86400));
    }

    #[test]
    fn strict_u64_rejects_plus_prefix() {
        assert_eq!(parse_strict_u64_string("+5"), None);
    }

    #[test]
    fn strict_u64_rejects_minus_prefix() {
        assert_eq!(parse_strict_u64_string("-5"), None);
    }

    #[test]
    fn strict_u64_rejects_whitespace() {
        assert_eq!(parse_strict_u64_string(" 5"), None);
        assert_eq!(parse_strict_u64_string("5 "), None);
    }

    #[test]
    fn strict_u64_rejects_non_digit() {
        assert_eq!(parse_strict_u64_string("abc"), None);
        assert_eq!(parse_strict_u64_string("0x10"), None);
    }

    #[test]
    fn workspace_member_inherits_workspace_root_release_age_policy_age_and_excludes() {
        let workspace = tempfile::tempdir().unwrap();
        let _home = scoped_home_dir();
        write_authorized_min_age(0);

        let member_dir = workspace.path().join("packages").join("app");
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::write(
            workspace.path().join("package.json"),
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

        let inherited = ReleaseAgeResolver::resolve_config(&member_dir, None, &[], true).unwrap();
        assert_eq!(inherited.minimum_release_age_secs, 7 * 86_400);
        assert_eq!(
            inherited.minimum_release_age_policy,
            ReleaseAgePolicy::Strict
        );
        assert_eq!(
            inherited.minimum_release_age_exclude,
            vec!["root-exempt".to_string()]
        );

        // Member setting its own minimumReleaseAge takes precedence over workspace
        // root and is not silently widened by root excludes, while still inheriting
        // unset policy.
        std::fs::write(
            member_dir.join("package.json"),
            serde_json::json!({
                "name": "@mono/app",
                "version": "1.0.0",
                "lpm": {
                    "minimumReleaseAge": 864000,
                    "minimumReleaseAgeExclude": ["member-exempt"]
                }
            })
            .to_string(),
        )
        .unwrap();

        let overridden = ReleaseAgeResolver::resolve_config(&member_dir, None, &[], true).unwrap();
        assert_eq!(overridden.minimum_release_age_secs, 10 * 86_400);
        assert_eq!(
            overridden.minimum_release_age_policy,
            ReleaseAgePolicy::Strict
        );
        assert_eq!(
            overridden.minimum_release_age_exclude,
            vec!["member-exempt".to_string()]
        );

        // Unlisted sibling directory inside the workspace root must not inherit root settings.
        let non_member_dir = workspace.path().join("tools/scratch");
        std::fs::create_dir_all(&non_member_dir).unwrap();
        std::fs::write(
            non_member_dir.join("package.json"),
            r#"{"name":"scratch","version":"1.0.0"}"#,
        )
        .unwrap();
        let non_member =
            ReleaseAgeResolver::resolve_config(&non_member_dir, None, &[], true).unwrap();
        assert_eq!(
            non_member.minimum_release_age_secs,
            DEFAULT_MIN_RELEASE_AGE_SECS
        );
        assert!(non_member.minimum_release_age_exclude.is_empty());

        // Malformed pnpm-workspace.yaml at the ancestor root must surface a workspace
        // error rather than silently dropping the root's strict cooldown policy.
        std::fs::write(
            workspace.path().join("pnpm-workspace.yaml"),
            "packages: [invalid",
        )
        .unwrap();
        let err = ReleaseAgeResolver::resolve_config(&member_dir, None, &[], true)
            .expect_err("malformed ancestor workspace config must fail closed");
        assert!(
            matches!(err, LpmError::Workspace(_)),
            "expected Workspace error, got {err:?}"
        );
    }

    #[test]
    fn managed_cooldown_rejects_project_and_cli_exclusions_not_in_managed_allowlist() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        let policy_path = home.path().join("managed-security-policy.toml");
        std::fs::write(&policy_path, "minimum-release-age-secs = 86400\n").unwrap();
        write_package_json_with_excludes(project.path(), &["fresh"]);

        let err = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");

        write_package_json_with_min_age(project.path(), None);
        let err =
            ReleaseAgeResolver::resolve_config(project.path(), None, &["fresh".to_string()], true)
                .unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
    }

    #[test]
    fn cli_zero_release_age_and_exclude_require_approval_against_user_or_project_cooldown() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_package_json_with_min_age(project.path(), None);
        write_global_config(home.path(), "minimum-release-age-secs = \"86400\"\n");

        let err =
            ReleaseAgeResolver::resolve_config(project.path(), Some(0), &[], true).unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        write_global_config(home.path(), "");
        write_package_json_with_min_age(project.path(), Some(86_400));

        let err =
            ReleaseAgeResolver::resolve_config(project.path(), Some(0), &[], true).unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        let err =
            ReleaseAgeResolver::resolve_config(project.path(), None, &["fresh".to_string()], true)
                .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");
    }

    #[test]
    fn managed_cooldown_lower_than_user_floor_requires_user_approval_for_intermediate_age() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        let policy_path = home.path().join("managed-security-policy.toml");
        std::fs::write(&policy_path, "minimum-release-age-secs = 86400\n").unwrap();
        write_authorized_min_age(7 * 86_400);
        write_package_json_with_min_age(project.path(), None);

        let err = ReleaseAgeResolver::resolve_config(project.path(), Some(2 * 86_400), &[], true)
            .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        let err = ReleaseAgeResolver::resolve_config(project.path(), Some(43_200), &[], true)
            .unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
    }

    #[test]
    fn managed_cooldown_allows_admin_listed_exclusions_and_direct_locked_installs() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        let policy_path = home.path().join("managed-security-policy.toml");
        std::fs::write(
            &policy_path,
            "minimum-release-age-secs = 86400\nminimum-release-age-exclude = [\"approved-internal\"]\n",
        )
        .unwrap();
        write_package_json_with_excludes(project.path(), &["approved-internal"]);

        let resolved = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();
        assert_eq!(resolved.minimum_release_age_secs, 86_400);
        assert_eq!(
            resolved.minimum_release_age_exclude,
            vec!["approved-internal".to_string()]
        );

        write_package_json_with_excludes(project.path(), &["unapproved-repo-pkg"]);
        let global = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        let locked = ReleaseAgeResolver::resolve_config_for_locked_versions(
            &global,
            None,
            project.path(),
            None,
            &[],
            true,
        )
        .unwrap();
        assert_eq!(locked.minimum_release_age_secs, 86_400);
    }

    #[test]
    fn bounded_cooldown_unlock_does_not_authorize_zero_age_package_exclusions() {
        let project = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                dir.path()
                    .join("managed-security-policy.toml")
                    .as_os_str()
                    .to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
        ]);
        write_authorized_min_age(7 * 86_400);
        write_package_json_with_excludes(project.path(), &["fresh-pkg"]);

        crate::security_approval::unlock_scopes_command(
            "cooldown-bypass",
            &[crate::security_approval::ApprovalScope::CooldownBypass],
            project.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            false,
            Some(86_400),
            &[],
        )
        .unwrap();

        let err = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        let cli_err = ReleaseAgeResolver::resolve_config(
            project.path(),
            None,
            &["fresh-pkg".to_string()],
            true,
        )
        .unwrap_err();
        assert_eq!(cli_err.error_code(), "security_approval_required");
    }

    #[test]
    fn forced_floor_preserves_global_strict_release_age_policy() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_package_json_with_min_age(project.path(), None);
        write_global_config(
            home.path(),
            "force-security-floor = true\nrelease-age-policy = \"strict\"\n",
        );

        let resolved = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();
        assert_eq!(
            resolved.minimum_release_age_policy,
            ReleaseAgePolicy::Strict
        );
    }

    #[test]
    fn malformed_global_release_age_config_fails_even_with_project_or_cli_override() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_package_json_with_min_age(project.path(), Some(3600));
        write_global_config(home.path(), "release-age-policy = \"bogus\"\n");

        let proj_err =
            ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();
        assert_eq!(proj_err.error_code(), "config");

        let cli_err =
            ReleaseAgeResolver::resolve_config(project.path(), Some(7200), &[], true).unwrap_err();
        assert_eq!(cli_err.error_code(), "config");

        write_global_config(home.path(), "minimum-release-age-exclude = [123]\n");
        let excl_err =
            ReleaseAgeResolver::resolve_config(project.path(), Some(7200), &[], true).unwrap_err();
        assert_eq!(excl_err.error_code(), "config");
    }

    #[test]
    fn forced_floor_blocks_unapproved_exclusions_and_cli_zero_against_project_cooldown() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_authorized_min_age(0);
        write_global_config(
            home.path(),
            "force-security-floor = true\nminimum-release-age-secs = 259200\n",
        );
        write_package_json_with_excludes(project.path(), &["fresh-pkg"]);

        let proj_excl_err =
            ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();
        assert_eq!(proj_excl_err.error_code(), "security_approval_required");

        write_package_json_with_min_age(project.path(), None);
        let cli_excl_err = ReleaseAgeResolver::resolve_config(
            project.path(),
            None,
            &["fresh-pkg".to_string()],
            true,
        )
        .unwrap_err();
        assert_eq!(cli_excl_err.error_code(), "security_approval_required");

        write_global_config(home.path(), "force-security-floor = true\n");
        write_package_json_with_min_age(project.path(), Some(86_400));
        let cli_zero_err =
            ReleaseAgeResolver::resolve_config(project.path(), Some(0), &[], true).unwrap_err();
        assert_eq!(cli_zero_err.error_code(), "security_approval_required");
    }

    #[test]
    fn intermediate_cooldown_between_managed_and_user_floor_allows_bounded_unlock_and_blocks_zero()
    {
        let project = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("managed-security-policy.toml");
        std::fs::write(&policy_path, "minimum-release-age-secs = 86400\n").unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                policy_path.as_os_str().to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
        ]);
        write_authorized_min_age(7 * 86_400);
        write_package_json_with_min_age(project.path(), None);

        let err = ReleaseAgeResolver::resolve_config(project.path(), Some(2 * 86_400), &[], true)
            .unwrap_err();
        let LpmError::SecurityApprovalRequired(ctx) = err else {
            panic!("expected SecurityApprovalRequired, got {err:?}");
        };
        assert!(
            ctx.suggested_command
                .as_deref()
                .is_some_and(|cmd| cmd.contains("--min-release-age 2d")),
            "suggested command should carry bounded min-release-age: {:?}",
            ctx.suggested_command
        );

        drop(_env);
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
            (
                "LPM_SECURITY_POLICY_PATH",
                policy_path.as_os_str().to_owned(),
            ),
            (
                "LPM_TEST_SECURITY_SECRET_HEX",
                std::ffi::OsString::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ),
            ),
            (
                "LPM_TEST_SECURITY_AUTH_RESULT",
                std::ffi::OsString::from("approve"),
            ),
        ]);

        crate::security_approval::unlock_scopes_command(
            "cooldown-bypass",
            &[crate::security_approval::ApprovalScope::CooldownBypass],
            project.path(),
            crate::security_approval::UnlockTtl::from_secs(600).unwrap(),
            false,
            Some(2 * 86_400),
            &[],
        )
        .unwrap();

        let allowed =
            ReleaseAgeResolver::resolve_config(project.path(), Some(2 * 86_400), &[], true)
                .unwrap();
        assert_eq!(allowed.minimum_release_age_secs, 2 * 86_400);

        let zero_err =
            ReleaseAgeResolver::resolve_config(project.path(), Some(0), &[], true).unwrap_err();
        assert_eq!(zero_err.error_code(), "managed_policy_denied");
    }

    #[test]
    fn managed_scope_exclusion_allowlist_subsumes_narrower_package_and_rejects_broader() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        let policy_path = home.path().join("managed-security-policy.toml");
        std::fs::write(
            &policy_path,
            "minimum-release-age-secs = 86400\nminimum-release-age-exclude = [\"@acme/*\", \"tool@1.2.3\"]\n",
        )
        .unwrap();

        write_package_json_with_excludes(project.path(), &["@acme/ui", "@acme/ui@1.0.0"]);
        let resolved = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();
        assert_eq!(resolved.minimum_release_age_secs, 86_400);

        write_package_json_with_excludes(project.path(), &["tool"]);
        let err = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
    }

    #[test]
    fn managed_strict_policy_with_npmrc_fallback_age_rejects_uncovered_exclusions() {
        let project = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        let policy_path = home.path().join("managed-security-policy.toml");
        std::fs::write(
            &policy_path,
            "release-age-policy = \"strict\"\nminimum-release-age-exclude = [\"@acme/*\"]\n",
        )
        .unwrap();
        std::fs::write(
            project.path().join(".npmrc"),
            "min-release-age=7\nmin-release-age-exclude[]=npm-excluded\n",
        )
        .unwrap();

        write_package_json_with_excludes(project.path(), &["fresh-pkg"]);
        let project_err =
            ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();
        assert_eq!(project_err.error_code(), "managed_policy_denied");

        write_package_json_with_excludes(project.path(), &["@acme/ui"]);
        let cli_err = ReleaseAgeResolver::resolve_config(
            project.path(),
            None,
            &["fresh-pkg".to_string()],
            true,
        )
        .unwrap_err();
        assert_eq!(cli_err.error_code(), "managed_policy_denied");

        let allowed = ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();
        assert_eq!(allowed.minimum_release_age_secs, 7 * 86_400);
        assert_eq!(allowed.minimum_release_age_policy, ReleaseAgePolicy::Strict);
        assert!(allowed.release_age_strict);
        assert!(
            !allowed
                .minimum_release_age_exclude
                .iter()
                .any(|entry| entry == "npm-excluded"),
            "npmrc exclusions must not bypass managed strict cooldown: {:?}",
            allowed.minimum_release_age_exclude
        );
    }

    #[test]
    fn unverifiable_release_age_refuses_strict_managed_and_public_npm_and_warns_private_direct() {
        let strict_err = evaluate_unverifiable_release_age(
            "internal-pkg",
            "1.0.0",
            "https://npm.internal.example.com",
            ReleaseAgePolicy::Strict,
            false,
            &[],
            true,
        )
        .unwrap_err();
        assert_eq!(strict_err.error_code(), "release_age_unverifiable");
        assert!(strict_err.to_string().contains("npm.internal.example.com"));

        let managed_err = evaluate_unverifiable_release_age(
            "internal-pkg",
            "1.0.0",
            "https://npm.internal.example.com",
            ReleaseAgePolicy::Direct,
            true,
            &[],
            true,
        )
        .unwrap_err();
        assert_eq!(managed_err.error_code(), "release_age_unverifiable");

        for public_url in [
            "https://registry.npmjs.org",
            "https://registry.npmjs.org./",
            "https://registry.npmjs.com",
            "https://registry.yarnpkg.com",
            "https://registry.yarnpkg.com./",
        ] {
            let public_err = evaluate_unverifiable_release_age(
                "left-pad",
                "1.3.0",
                public_url,
                ReleaseAgePolicy::Direct,
                false,
                &["registry.npmjs.org".to_string()],
                false,
            )
            .unwrap_err();
            assert_eq!(
                public_err.error_code(),
                "release_age_unverifiable",
                "{public_url}"
            );
            assert!(
                !public_err
                    .to_string()
                    .contains("minimum-release-age-allow-unverifiable-registries"),
                "public npm refusal must never suggest allowlisting public npm: {public_err}"
            );
            assert!(
                !public_err.to_string().contains("--allow-new"),
                "non-install refusal must not suggest --allow-new: {public_err}"
            );
        }

        let warn_action = evaluate_unverifiable_release_age(
            "internal-pkg",
            "1.0.0",
            "https://npm.internal.example.com",
            ReleaseAgePolicy::Direct,
            false,
            &[],
            true,
        )
        .unwrap();
        assert_eq!(
            warn_action,
            UnverifiableReleaseAgeAction::Warn {
                registry_host: "npm.internal.example.com".to_string()
            }
        );

        let mut by_host = std::collections::BTreeMap::new();
        by_host.insert(
            "npm.internal.example.com".to_string(),
            std::collections::BTreeSet::from([
                "pkg-a@1.0.0".to_string(),
                "pkg-b@2.0.0".to_string(),
            ]),
        );
        let (warnings, details) = emit_unverifiable_release_age_warnings(&by_host, true);
        assert_eq!(warnings.len(), 1);
        assert_eq!(details.len(), 1);
        assert_eq!(details[0]["code"], "release_age_unverifiable");
        assert_eq!(details[0]["registry_host"], "npm.internal.example.com");
        assert_eq!(
            details[0]["packages"],
            serde_json::json!(["pkg-a@1.0.0", "pkg-b@2.0.0"])
        );

        let allowlist = validate_allow_unverifiable_registries(
            "test",
            &["https://npm.internal.example.com/".into()],
        )
        .unwrap();
        assert_eq!(
            evaluate_unverifiable_release_age(
                "internal-pkg",
                "1.0.0",
                "https://npm.internal.example.com",
                ReleaseAgePolicy::Strict,
                true,
                &allowlist,
                true,
            )
            .unwrap(),
            UnverifiableReleaseAgeAction::Allowlisted
        );
    }

    #[test]
    fn allow_unverifiable_registries_is_rejected_in_package_json_and_governed_by_managed_policy() {
        let project = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let policy_path = home.path().join("security-policy.toml");
        let _env = crate::test_env::ScopedEnv::set([
            ("LPM_HOME", home.path().as_os_str().to_owned()),
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_KEY_STORAGE", std::ffi::OsString::from("file")),
            (
                "LPM_SECURITY_POLICY_PATH",
                policy_path.as_os_str().to_owned(),
            ),
        ]);

        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0","lpm":{"minimumReleaseAgeAllowUnverifiableRegistries":["npm.internal.example.com"]}}"#,
        )
        .unwrap();
        let repo_err =
            ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();
        assert!(
            repo_err
                .to_string()
                .contains("minimumReleaseAgeAllowUnverifiableRegistries"),
            "unexpected error: {repo_err}"
        );

        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            home.path().join("config.toml"),
            "minimum-release-age-secs = 86400\nminimum-release-age-allow-unverifiable-registries = [\"https://npm.internal.example.com/\"]\n",
        )
        .unwrap();
        let unapproved_err =
            ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();
        assert_eq!(
            unapproved_err.error_code(),
            "security_approval_required",
            "hand-edited user allowlist must require approval under active cooldown: {unapproved_err}"
        );

        // Managed allowlist is included even when cooldown is user-configured.
        std::fs::write(
            &policy_path,
            "minimum-release-age-allow-unverifiable-registries = [\"https://npm.internal.example.com/\"]\n",
        )
        .unwrap();
        let merged_cfg =
            ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();
        assert!(!merged_cfg.managed_cooldown_active);
        assert_eq!(
            merged_cfg.allow_unverifiable_registries,
            vec!["https://npm.internal.example.com".to_string()]
        );

        // Managed policy with cooldown refuses user-config allowlist entries not present in managed policy.
        std::fs::write(&policy_path, "minimum-release-age-secs = 86400\n").unwrap();
        let managed_err =
            ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap_err();
        assert_eq!(managed_err.error_code(), "managed_policy_denied");

        // When managed policy explicitly lists the registry, it succeeds and exposes managed allowlist.
        std::fs::write(
            &policy_path,
            "minimum-release-age-secs = 86400\nminimum-release-age-allow-unverifiable-registries = [\"https://npm.internal.example.com/\"]\n",
        )
        .unwrap();
        let managed_cfg =
            ReleaseAgeResolver::resolve_config(project.path(), None, &[], true).unwrap();
        assert!(managed_cfg.managed_cooldown_active);
        assert_eq!(
            managed_cfg.allow_unverifiable_registries,
            vec!["https://npm.internal.example.com".to_string()]
        );
    }

    #[test]
    fn peek_config_without_approval_silently_bails_on_malformed_npmrc_min_release_age() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct WarnCounter(Arc<AtomicUsize>);
        impl tracing::Subscriber for WarnCounter {
            fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
                *metadata.level() <= tracing::Level::WARN
            }
            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }
            fn event(&self, event: &tracing::Event<'_>) {
                if *event.metadata().level() == tracing::Level::WARN {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(project.path().join(".npmrc"), "min-release-age=7d\n").unwrap();
        let _env = crate::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
            ("HOME", Some(home.path().as_os_str().to_os_string())),
            ("USERPROFILE", Some(home.path().as_os_str().to_os_string())),
            ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
            ("LPM_FORCE_FILE_AUTH", Some(std::ffi::OsString::from("1"))),
            ("LPM_FORCE_FILE_VAULT", Some(std::ffi::OsString::from("1"))),
            (
                "LPM_DISABLE_HOST_CLI_AUTH",
                Some(std::ffi::OsString::from("1")),
            ),
        ]);

        let effective = crate::security_approval::load_effective_authorized_posture().unwrap();
        let global = lpm_cli_config::GlobalConfig::load_checked().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        tracing::subscriber::with_default(WarnCounter(Arc::clone(&count)), || {
            let peeked = ReleaseAgeResolver::peek_config_without_approval(
                &effective,
                &global,
                project.path(),
            )
            .unwrap();
            assert!(
                peeked.is_none(),
                "malformed min-release-age=7d must bail out of silent peek so full resolution emits the warning once"
            );
        });
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "peek_config_without_approval must not emit tracing warnings"
        );
    }
}
