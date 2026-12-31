use super::prelude::*;

pub fn managed_policy_denied_error(
    policy_path: impl Into<String>,
    control: impl Into<String>,
    enforced: impl Into<String>,
    requested: impl Into<String>,
    message: impl Into<String>,
    source: Option<String>,
) -> LpmError {
    LpmError::ManagedPolicyDenied(Box::new(lpm_common::ManagedPolicyDeniedContext {
        message: message.into(),
        policy_path: policy_path.into(),
        control: control.into(),
        enforced: enforced.into(),
        requested: requested.into(),
        source,
        findings: Vec::new(),
        suggested_command: None,
    }))
}

fn managed_policy_write_error(
    managed_policy: &ManagedPolicyStatus,
    knob: &str,
    requested: impl AsRef<str>,
    enforced: impl AsRef<str>,
) -> LpmError {
    let requested = requested.as_ref();
    let enforced = enforced.as_ref();
    managed_policy_denied_error(
        &managed_policy.path,
        knob,
        enforced,
        requested,
        format!(
            "managed security policy `{}` keeps `{knob}` at `{enforced}`. Update that higher-authority policy before setting `{knob}` to `{requested}` here.",
            managed_policy.path,
        ),
        Some("config".to_string()),
    )
}

/// Fail closed with [`LpmError::ManagedPolicyDenied`] when a managed security
/// policy enforces a stricter `package-import-method` than `requested`.
pub fn enforce_managed_package_import_method(
    effective: &EffectiveAuthorizedPosture,
    requested: lpm_common::PackageImportMethod,
    source: &str,
) -> Result<(), LpmError> {
    let Some(enforced) = effective.managed_floors.package_import_method else {
        return Ok(());
    };
    if !requested.loosens(enforced) {
        return Ok(());
    }
    let policy_path = effective
        .managed_policy
        .as_ref()
        .map_or("managed security policy", |status| status.path.as_str());
    Err(managed_policy_denied_error(
        policy_path,
        lpm_common::PACKAGE_IMPORT_METHOD_KEY,
        enforced.as_str(),
        requested.as_str(),
        format!(
            "managed security policy `{policy_path}` enforces `{} = \"{}\"`; `{source}` cannot weaken it to \"{}\"",
            lpm_common::PACKAGE_IMPORT_METHOD_KEY,
            enforced.as_str(),
            requested.as_str(),
        ),
        Some(source.to_string()),
    ))
}

/// Fail closed with [`LpmError::ManagedPolicyDenied`] when saving a global
/// `package-import-method` weaker than the active managed security policy.
pub fn enforce_managed_package_import_method_for_config_set(
    requested: lpm_common::PackageImportMethod,
) -> Result<(), LpmError> {
    let effective = super::posture::load_effective_authorized_posture_readonly()?;
    enforce_managed_package_import_method(&effective, requested, "config")
}

/// A machine security setting a save persists, with the value it asks for.
#[derive(Clone, Copy, Debug)]
pub enum PersistentSecuritySetting {
    ScriptPolicy(ScriptPolicy),
    MinimumReleaseAgeSecs(u64),
    ReleaseAgePolicy(ReleaseAgePolicy),
    SandboxMode(ResolvedSandboxMode),
    SigstoreVerify(EnforceMode),
    TyposquatGuard(lpm_cli_config::typosquat_config::TyposquatGuardSelection),
    FirewallMode(lpm_cli_config::npm_firewall_config::NpmFirewallMode),
    InstallTimeSourceAnalysis(bool),
    SocketFirewall(bool),
    TrustPolicy(lpm_common::TrustPolicyMode),
    TrustPolicyIgnoreAfterSecs(Option<u64>),
    BlockExoticSubdeps(bool),
}

impl PersistentSecuritySetting {
    /// Whether the save loosens what a managed policy holds directly, returning
    /// `(control_name, requested, managed_enforced)` when denied.
    fn managed_denial(
        self,
        managed: &ManagedPolicyFloors,
    ) -> Option<(&'static str, String, String)> {
        match self {
            Self::ScriptPolicy(requested) => {
                let held = managed.script_policy?;
                requested.loosens(held).then(|| {
                    (
                        "script-policy",
                        requested.as_str().to_owned(),
                        held.as_str().to_owned(),
                    )
                })
            }
            Self::MinimumReleaseAgeSecs(requested) => {
                let held = managed.minimum_release_age_secs?;
                (requested < held).then(|| {
                    (
                        "minimum-release-age-secs",
                        requested.to_string(),
                        held.to_string(),
                    )
                })
            }
            Self::ReleaseAgePolicy(requested) => {
                let held = managed.release_age_policy?;
                requested.loosens(held).then(|| {
                    (
                        lpm_cli_config::release_age_config::GLOBAL_POLICY_KEY,
                        requested.as_str().to_owned(),
                        held.as_str().to_owned(),
                    )
                })
            }
            Self::SandboxMode(requested) => {
                let held = managed.sandbox_mode?;
                requested.loosens(held).then(|| {
                    (
                        "sandbox.mode",
                        requested.as_str().to_owned(),
                        held.as_str().to_owned(),
                    )
                })
            }
            Self::SigstoreVerify(requested) => {
                let held = managed.sigstore_verify?;
                crate::security_floor::sigstore_loosens(requested, held).then(|| {
                    (
                        "[sigstore].verify",
                        crate::security_floor::sigstore_mode_name(requested).to_owned(),
                        crate::security_floor::sigstore_mode_name(held).to_owned(),
                    )
                })
            }
            Self::TyposquatGuard(requested) => {
                let held = managed.typosquat_guard?;
                requested.loosens(held).then(|| {
                    (
                        lpm_cli_config::typosquat_config::TYPOSQUAT_GUARD_KEY,
                        requested.as_str().to_owned(),
                        held.as_str().to_owned(),
                    )
                })
            }
            Self::FirewallMode(requested) => {
                let held = managed.firewall_mode?;
                requested.loosens(held).then(|| {
                    (
                        lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_PATH,
                        requested.as_str().to_owned(),
                        held.as_str().to_owned(),
                    )
                })
            }
            Self::InstallTimeSourceAnalysis(requested) => {
                let held = managed.install_time_source_analysis?;
                (!requested && held).then(|| {
                    (
                        lpm_cli_config::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY,
                        requested.to_string(),
                        held.to_string(),
                    )
                })
            }
            Self::SocketFirewall(requested) => {
                let held = managed.socket_firewall?;
                (!requested && held).then(|| {
                    (
                        lpm_cli_config::socket_config::FIREWALL_SETTING,
                        requested.to_string(),
                        held.to_string(),
                    )
                })
            }
            Self::TrustPolicy(requested) => {
                let held = managed.trust_policy?;
                requested.loosens(held).then(|| {
                    (
                        lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY,
                        requested.as_str().to_owned(),
                        held.as_str().to_owned(),
                    )
                })
            }
            Self::TrustPolicyIgnoreAfterSecs(requested) => {
                let held = if let Some(held) = managed.trust_policy_ignore_after_secs {
                    held
                } else if managed
                    .trust_policy
                    .is_some_and(lpm_common::TrustPolicyMode::is_no_downgrade)
                {
                    None
                } else {
                    return None;
                };
                lpm_cli_config::trust_policy_config::trust_policy_ignore_after_loosens(
                    requested, held,
                )
                .then(|| {
                    (
                        lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY,
                        lpm_cli_config::trust_policy_config::format_trust_policy_ignore_after(
                            requested,
                        ),
                        lpm_cli_config::trust_policy_config::format_trust_policy_ignore_after(held),
                    )
                })
            }
            Self::BlockExoticSubdeps(requested) => {
                let held = managed.block_exotic_subdeps?;
                (!requested && held).then(|| {
                    (
                        lpm_cli_config::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY,
                        requested.to_string(),
                        held.to_string(),
                    )
                })
            }
        }
    }

    fn approval_scope(self) -> ApprovalScope {
        match self {
            Self::ScriptPolicy(requested) => approval_scope_for_script_policy(requested),
            Self::MinimumReleaseAgeSecs(_) => ApprovalScope::CooldownBypass,
            Self::ReleaseAgePolicy(_) => ApprovalScope::CooldownWindow,
            Self::SandboxMode(requested) => approval_scope_for_sandbox_mode(requested),
            Self::SigstoreVerify(_) => ApprovalScope::ProvenanceUnverified,
            Self::TyposquatGuard(_) => ApprovalScope::TyposquatDisable,
            Self::FirewallMode(_) => ApprovalScope::FirewallDisable,
            Self::InstallTimeSourceAnalysis(_) => ApprovalScope::SourceAnalysisDisable,
            Self::SocketFirewall(_) => ApprovalScope::SocketFirewallDisable,
            Self::TrustPolicy(_) | Self::TrustPolicyIgnoreAfterSecs(_) => {
                ApprovalScope::TrustPolicyDisable
            }
            Self::BlockExoticSubdeps(_) => ApprovalScope::ExoticSubdepsDisable,
        }
    }

    /// Refuses the save, naming the policy and recording the attempt, when
    /// it loosens a value a managed security policy holds.
    fn refuse_where_managed(self, effective: &EffectiveAuthorizedPosture) -> Result<(), LpmError> {
        let Some((knob, requested, held)) = self.managed_denial(&effective.managed_floors) else {
            return Ok(());
        };
        let managed_policy = effective
            .managed_policy
            .as_ref()
            .expect("managed policy floor must include status metadata");
        let err = managed_policy_write_error(managed_policy, knob, requested, held);
        record_persistent_guarded_attempt(self.approval_scope(), false, &err.to_string());
        Err(err)
    }
}

/// Refuses a save of `settings` when one loosens what a managed security
/// policy holds, recording the attempt, so a check that runs before the
/// save's approval, such as the forced floor's, never answers for the policy.
pub fn reject_saves_a_managed_policy_holds(
    settings: &[PersistentSecuritySetting],
) -> Result<(), LpmError> {
    // Without a managed policy nothing is held, so the signed posture, and
    // the key that verifies it, stay unread.
    if load_managed_policy()?.is_none() {
        return Ok(());
    }
    let effective = load_effective_authorized_posture()?;
    settings
        .iter()
        .try_for_each(|setting| setting.refuse_where_managed(&effective))
}

fn managed_policy_scope_error(
    managed_policy: &ManagedPolicyStatus,
    scope: ApprovalScope,
    control: &str,
    enforced: impl Into<String>,
) -> LpmError {
    let enforced = enforced.into();
    managed_policy_denied_error(
        &managed_policy.path,
        control,
        &enforced,
        scope.as_str(),
        format!(
            "managed security policy `{}` keeps `{control}` at `{enforced}`, so `{}` cannot be unlocked here. Update that higher-authority policy before weakening this control.",
            managed_policy.path,
            scope.as_str(),
        ),
        None,
    )
}

fn managed_floors_block_unlock(
    managed: &ManagedPolicyFloors,
    managed_min_lpm_version: Option<&str>,
    scope: ApprovalScope,
    min_release_age_secs: Option<u64>,
) -> Option<(&'static str, String)> {
    match scope {
        ApprovalScope::ScriptsAllow => managed
            .script_policy
            .filter(|held| ScriptPolicy::Allow.loosens(*held))
            .map(|held| ("script-policy", held.as_str().to_string())),
        ApprovalScope::ScriptsTriage => managed
            .script_policy
            .filter(|held| ScriptPolicy::Triage.loosens(*held))
            .map(|held| ("script-policy", held.as_str().to_string())),
        ApprovalScope::CooldownBypass => {
            let held = managed.minimum_release_age_secs.filter(|&secs| secs > 0)?;
            if min_release_age_secs.is_some_and(|requested| requested >= held) {
                return None;
            }
            Some(("minimum-release-age-secs", format!("{held}s")))
        }
        ApprovalScope::CooldownWindow => managed
            .release_age_policy
            .filter(|held| ReleaseAgePolicy::Direct.loosens(*held))
            .map(|held| {
                (
                    lpm_cli_config::release_age_config::GLOBAL_POLICY_KEY,
                    held.as_str().to_string(),
                )
            }),
        ApprovalScope::SandboxDefault => managed
            .sandbox_mode
            .filter(|held| ResolvedSandboxMode::Default.loosens(*held))
            .map(|held| ("sandbox.mode", held.as_str().to_string())),
        ApprovalScope::SandboxNone => managed
            .sandbox_mode
            .filter(|held| ResolvedSandboxMode::None.loosens(*held))
            .map(|held| ("sandbox.mode", held.as_str().to_string())),
        ApprovalScope::SandboxAllowDegraded => managed
            .sandbox_allow_degraded
            .filter(|held| !*held)
            .map(|_| ("sandbox.allow-degraded", "false".to_string())),
        ApprovalScope::ProvenanceUnverified => managed
            .sigstore_verify
            .filter(|held| *held == EnforceMode::Deny)
            .map(|held| {
                (
                    "sigstore.verify",
                    crate::security_floor::sigstore_mode_name(held).to_string(),
                )
            }),
        ApprovalScope::ProvenanceIgnoreDrift => managed
            .sigstore_verify
            .filter(|held| *held != EnforceMode::Off)
            .map(|held| {
                (
                    "sigstore.verify",
                    crate::security_floor::sigstore_mode_name(held).to_string(),
                )
            }),
        ApprovalScope::TyposquatDisable => managed
            .typosquat_guard
            .filter(|held| {
                lpm_cli_config::typosquat_config::TyposquatGuardSelection::Off.loosens(*held)
            })
            .map(|held| {
                (
                    lpm_cli_config::typosquat_config::TYPOSQUAT_GUARD_KEY,
                    held.as_str().to_string(),
                )
            }),
        ApprovalScope::FirewallDisable => managed
            .firewall_mode
            .filter(|held| *held == lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce)
            .map(|held| {
                (
                    lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_PATH,
                    held.as_str().to_string(),
                )
            }),
        ApprovalScope::SourceAnalysisDisable => managed
            .install_time_source_analysis
            .filter(|held| *held)
            .map(|_| {
                (
                    lpm_cli_config::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY,
                    "true".to_string(),
                )
            }),
        ApprovalScope::SocketFirewallDisable => {
            managed.socket_firewall.filter(|held| *held).map(|_| {
                (
                    lpm_cli_config::socket_config::FIREWALL_SETTING,
                    "true".to_string(),
                )
            })
        }
        ApprovalScope::TrustPolicyDisable => {
            if let Some(held) = managed.trust_policy.filter(|mode| mode.is_no_downgrade()) {
                return Some((
                    lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY,
                    held.as_str().to_string(),
                ));
            }
            managed.trust_policy_ignore_after_secs.map(|held| {
                (
                    lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY,
                    lpm_cli_config::trust_policy_config::format_trust_policy_ignore_after(held),
                )
            })
        }
        ApprovalScope::ExoticSubdepsDisable => {
            managed.block_exotic_subdeps.filter(|held| *held).map(|_| {
                (
                    lpm_cli_config::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY,
                    "true".to_string(),
                )
            })
        }
        ApprovalScope::PackageManagerDowngrade => Some(match managed_min_lpm_version {
            Some(ver) => (
                super::managed_policy::MIN_LPM_VERSION_POLICY_KEY,
                ver.to_string(),
            ),
            None => ("managed-policy", "active".to_string()),
        }),
        _ => None,
    }
}

pub(super) fn managed_policy_blocks_unlock_request(
    effective: &EffectiveAuthorizedPosture,
    scope: ApprovalScope,
    min_release_age_secs: Option<u64>,
) -> Option<LpmError> {
    let managed_policy = effective.managed_policy.as_ref()?;
    let (control, enforced) = managed_floors_block_unlock(
        &effective.managed_floors,
        effective.managed_min_lpm_version.as_deref(),
        scope,
        min_release_age_secs,
    )?;
    Some(managed_policy_scope_error(
        managed_policy,
        scope,
        control,
        enforced,
    ))
}

pub fn managed_policy_blocks_scope(
    effective: &EffectiveAuthorizedPosture,
    scope: ApprovalScope,
) -> Option<LpmError> {
    managed_policy_blocks_unlock_request(effective, scope, None)
}

pub(super) fn managed_policy_blocks_scope_direct(
    policy: &ManagedPolicy,
    scope: ApprovalScope,
) -> Option<LpmError> {
    let managed_floors = ManagedPolicyFloors {
        script_policy: policy.script_policy,
        minimum_release_age_secs: policy.minimum_release_age_secs,
        minimum_release_age_exclude: policy.minimum_release_age_exclude.clone(),
        minimum_release_age_allow_unverifiable_registries: policy
            .minimum_release_age_allow_unverifiable_registries
            .clone(),
        release_age_policy: policy.release_age_policy,
        sandbox_mode: policy.sandbox_mode,
        sandbox_allow_degraded: policy.sandbox_allow_degraded,
        sigstore_verify: policy.sigstore_verify,
        typosquat_guard: policy.typosquat_guard,
        typosquat_allow: policy.typosquat_allow.clone(),
        firewall_mode: policy.firewall_mode,
        firewall_policies: policy.firewall_policies,
        install_time_source_analysis: policy.install_time_source_analysis,
        socket_firewall: policy.socket_firewall,
        trust_policy: policy.trust_policy,
        trust_policy_ignore_after_secs: policy.trust_policy_ignore_after_secs,
        block_exotic_subdeps: policy.block_exotic_subdeps,
        package_import_method: policy.package_import_method,
    };
    let min_ver = policy.min_lpm_version.as_ref().map(ToString::to_string);
    let (control, enforced) =
        managed_floors_block_unlock(&managed_floors, min_ver.as_deref(), scope, None)?;
    Some(managed_policy_scope_error(
        &policy.status,
        scope,
        control,
        enforced,
    ))
}

fn approval_source_for_enforce_source(source: lpm_common::EnforceModeSource) -> ApprovalSource {
    match source {
        lpm_common::EnforceModeSource::Env => ApprovalSource::EnvVar,
        lpm_common::EnforceModeSource::Config => ApprovalSource::GlobalConfig,
        lpm_common::EnforceModeSource::Default => ApprovalSource::SecurityCommand,
    }
}

pub fn approval_required_error(
    message: impl Into<String>,
    requested_scopes: Vec<String>,
    project_root: Option<String>,
    suggested_command: Option<String>,
) -> LpmError {
    LpmError::SecurityApprovalRequired(Box::new(lpm_common::SecurityApprovalRequiredErrorContext {
        message: message.into(),
        requested_scopes,
        project_root,
        suggested_command,
    }))
}

fn approval_required_for_scopes(
    message: impl Into<String>,
    scopes: &[ApprovalScope],
    project_root: Option<String>,
) -> LpmError {
    let requested_scopes: Vec<_> = scopes
        .iter()
        .map(|scope| scope.as_str().to_string())
        .collect();
    let suggested_command = scopes
        .first()
        .map(|scope| suggested_unlock_command(scope.as_str(), UnlockTargetKind::Project, &[]));
    approval_required_error(message, requested_scopes, project_root, suggested_command)
}

fn project_policy_authorization_message(
    source: ApprovalSource,
    syncable_committed: bool,
) -> &'static str {
    if matches!(
        source,
        ApprovalSource::CliFlag | ApprovalSource::ApproveScripts
    ) {
        "approving project lifecycle scripts or capabilities requires an interactive terminal or an active `lpm security unlock`"
    } else if syncable_committed {
        "project trust or capability state changed outside an LPM-managed approval flow (committed hash-pinned approvals can be ratified locally with `lpm approve-scripts --sync-committed`, or trusted on clean CI runners with `lpm ci --trust-committed-approvals`)"
    } else {
        "project trust or capability state changed outside an LPM-managed approval flow"
    }
}

fn ensure_project_policy_candidate_authorized(
    project_dir: &Path,
    current: &ApprovedProjectPolicyState,
    json_output: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    ensure_project_policy_candidate_authorized_inner(
        project_dir,
        current,
        json_output,
        source,
        true,
    )
}

fn ensure_project_policy_candidate_authorized_inner(
    project_dir: &Path,
    current: &ApprovedProjectPolicyState,
    json_output: bool,
    source: ApprovalSource,
    persist: bool,
) -> Result<(), LpmError> {
    if let Some(scope) = super::committed_approvals::current_committed_approval_scope()
        && scope.explicit_cli_opt_in
        && super::committed_approvals::try_authorize_committed_approvals_for_project(
            project_dir,
            current,
            false,
        )?
    {
        return Ok(());
    }

    let approved = load_approved_project_policy_state(project_dir)?;
    let required_scopes = project_policy_required_scopes(current, &approved);
    if required_scopes.is_empty() {
        if persist && !same_project_policy_shape(current, &approved) {
            persist_project_policy_state(project_dir, current)?;
        }
        return Ok(());
    }

    if super::committed_approvals::try_authorize_committed_approvals_for_project(
        project_dir,
        current,
        false,
    )? {
        return Ok(());
    }

    let mut missing_scopes = Vec::new();
    for scope in &required_scopes {
        if !has_active_project_unlock(*scope, project_dir, None, &[])? {
            missing_scopes.push(*scope);
        }
    }
    if !missing_scopes.is_empty() {
        let syncable_committed = matches!(source, ApprovalSource::ProjectConfig)
            && missing_scopes == [ApprovalScope::TrustBulkApprove]
            && super::committed_approvals::all_entries_strictly_hash_pinned(current);
        let message = project_policy_authorization_message(source, syncable_committed);
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                missing_scopes
                    .iter()
                    .map(|scope| scope.as_str().to_string())
                    .collect(),
            )
            .project_root(canonical_project_root(project_dir))
            .source(source)
            .detail(message),
        );
        if matches!(source, ApprovalSource::CliFlag) && !is_automation(json_output) {
            for scope in &missing_scopes {
                prompt_for_unlock(
                    *scope,
                    project_dir,
                    DEFAULT_UNLOCK_TTL_SECS,
                    None,
                    &[],
                    message,
                )?;
            }
        } else if syncable_committed {
            return Err(approval_required_error(
                message,
                missing_scopes
                    .iter()
                    .map(|scope| scope.as_str().to_string())
                    .collect(),
                Some(canonical_project_root(project_dir)),
                Some("lpm approve-scripts --sync-committed".to_string()),
            ));
        } else {
            return Err(approval_required_for_scopes(
                message,
                &missing_scopes,
                Some(canonical_project_root(project_dir)),
            ));
        }
    }

    if persist {
        persist_project_policy_state(project_dir, current)?;
    }
    record_audit_event(
        AuditRecord::new(
            "project-policy-authorized",
            true,
            required_scopes
                .iter()
                .map(|scope| scope.as_str().to_string())
                .collect(),
        )
        .project_root(canonical_project_root(project_dir))
        .source(source)
        .detail(if persist {
            "persisted approved project trust/capability state"
        } else {
            "verified approved project trust/capability state (read-only)"
        }),
    );
    Ok(())
}

pub fn ensure_project_policy_authorized(
    project_dir: &Path,
    json_output: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let current = current_project_policy_state(project_dir)?;
    ensure_project_policy_candidate_authorized(project_dir, &current, json_output, source)
}

pub fn ensure_project_trust_candidate_authorized(
    project_dir: &Path,
    trusted: &lpm_workspace::TrustedDependencies,
    json_output: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let current = candidate_project_policy_state(project_dir, trusted)?;
    ensure_project_policy_candidate_authorized(project_dir, &current, json_output, source)
}

/// Read-only variant of [`ensure_project_trust_candidate_authorized`] for
/// narrowed trust views (such as `lpm deploy` pruning dev-only approvals while
/// keeping workspace policy anchored at the source member). Verifies committed
/// approvals, saved signed workstation approvals, or active unlocks without
/// ever persisting or overwriting `project_dir`'s saved approval state.
pub fn verify_project_trust_candidate_authorized(
    project_dir: &Path,
    trusted: &lpm_workspace::TrustedDependencies,
    json_output: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let current = candidate_project_policy_state(project_dir, trusted)?;
    ensure_project_policy_candidate_authorized_inner(
        project_dir,
        &current,
        json_output,
        source,
        false,
    )
}

/// Validates unlock authorization for a project trust candidate without
/// persisting any approval files, so multi-member workspace approval flows can
/// preflight every dirty member before mutating any state on disk.
pub fn preflight_project_trust_candidate_authorized(
    project_dir: &Path,
    trusted: &lpm_workspace::TrustedDependencies,
    json_output: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let current = candidate_project_policy_state(project_dir, trusted)?;
    let approved = load_approved_project_policy_state(project_dir)?;
    let required_scopes = project_policy_required_scopes(&current, &approved);
    if required_scopes.is_empty() {
        return Ok(());
    }
    if super::committed_approvals::try_authorize_committed_approvals_for_project(
        project_dir,
        &current,
        false,
    )? {
        return Ok(());
    }
    let mut missing_scopes = Vec::new();
    for scope in &required_scopes {
        if !has_active_project_unlock(*scope, project_dir, None, &[])? {
            missing_scopes.push(*scope);
        }
    }
    if missing_scopes.is_empty() {
        return Ok(());
    }
    let message = project_policy_authorization_message(source, false);
    record_audit_event(
        AuditRecord::new(
            "guarded-attempt",
            false,
            missing_scopes
                .iter()
                .map(|scope| scope.as_str().to_string())
                .collect(),
        )
        .project_root(canonical_project_root(project_dir))
        .source(source)
        .detail(message),
    );
    if matches!(source, ApprovalSource::CliFlag) && !is_automation(json_output) {
        for scope in &missing_scopes {
            prompt_for_unlock(
                *scope,
                project_dir,
                DEFAULT_UNLOCK_TTL_SECS,
                None,
                &[],
                message,
            )?;
        }
        Ok(())
    } else {
        Err(approval_required_for_scopes(
            message,
            &missing_scopes,
            Some(canonical_project_root(project_dir)),
        ))
    }
}

pub fn ensure_project_scope_candidate_authorized(
    project_dir: &Path,
    trusted_scopes: &[String],
    json_output: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let current = candidate_project_scope_policy_state(project_dir, trusted_scopes)?;
    ensure_project_policy_candidate_authorized(project_dir, &current, json_output, source)
}

pub fn record_project_scope_candidate_narrowing(
    project_dir: &Path,
    trusted_scopes: &[String],
    removed_scope: &str,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    super::unlocks::revoke_project_policy_unlocks(
        removed_scope,
        project_dir,
        &[ApprovalScope::TrustScopeWiden],
        source,
    )?;

    let retained: BTreeSet<_> = trusted_scopes.iter().map(String::as_str).collect();
    let mut approved = load_approved_project_policy_state(project_dir)?;
    let previous_len = approved.trusted_scopes.len();
    approved
        .trusted_scopes
        .retain(|scope| retained.contains(scope.as_str()));
    if approved.trusted_scopes.len() == previous_len {
        return Ok(());
    }

    persist_project_policy_state(project_dir, &approved)?;
    record_audit_event(
        AuditRecord::new(
            "project-policy-narrowed",
            true,
            vec![ApprovalScope::TrustScopeWiden.as_str().to_string()],
        )
        .project_root(canonical_project_root(project_dir))
        .source(source)
        .detail("removed project lifecycle scope trust"),
    );
    Ok(())
}

fn build_strict_committed_project_state(
    project_dir: &Path,
    summary: &super::committed_approvals::CommittedApprovalsSummary,
) -> ApprovedProjectPolicyState {
    let mut bindings = BTreeMap::new();
    for entry in &summary.entries {
        bindings.insert(
            entry.key.clone(),
            crate::trust_snapshot::SnapshotEntry {
                integrity: Some(entry.integrity.clone()),
                script_hash: Some(entry.script_hash.clone()),
            },
        );
    }
    ApprovedProjectPolicyState {
        schema_version: APPROVED_PROJECT_STATE_SCHEMA_VERSION,
        updated_at: Timestamp::now(),
        project_root: canonical_project_root(project_dir),
        trusted_dependencies: bindings,
        trusted_scopes: Vec::new(),
        capability_request_hash: None,
    }
}

/// Validates existing signed state and unlock authorization for a strict
/// committed approval target without persisting any approval files, so callers
/// syncing multi-member workspaces can preflight every member before writing.
pub fn preflight_strict_committed_project_approvals(
    project_dir: &Path,
    summary: &super::committed_approvals::CommittedApprovalsSummary,
    json_output: bool,
    reviewed_by_prompt: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let state = build_strict_committed_project_state(project_dir, summary);
    let approved = load_approved_project_policy_state(project_dir)?;
    if reviewed_by_prompt {
        return Ok(());
    }
    let required_scopes = project_policy_required_scopes(&state, &approved);
    if required_scopes.is_empty() {
        return Ok(());
    }
    let mut missing_scopes = Vec::new();
    for scope in &required_scopes {
        if !has_active_project_unlock(*scope, project_dir, None, &[])? {
            missing_scopes.push(*scope);
        }
    }
    if missing_scopes.is_empty() {
        return Ok(());
    }
    let message = project_policy_authorization_message(source, false);
    record_audit_event(
        AuditRecord::new(
            "guarded-attempt",
            false,
            missing_scopes
                .iter()
                .map(|scope| scope.as_str().to_string())
                .collect(),
        )
        .project_root(canonical_project_root(project_dir))
        .source(source)
        .detail(message),
    );
    if matches!(source, ApprovalSource::CliFlag) && !is_automation(json_output) {
        for scope in &missing_scopes {
            prompt_for_unlock(
                *scope,
                project_dir,
                DEFAULT_UNLOCK_TTL_SECS,
                None,
                &[],
                message,
            )?;
        }
        Ok(())
    } else {
        Err(approval_required_for_scopes(
            message,
            &missing_scopes,
            Some(canonical_project_root(project_dir)),
        ))
    }
}

pub fn record_strict_committed_project_approvals(
    project_dir: &Path,
    summary: &super::committed_approvals::CommittedApprovalsSummary,
    json_output: bool,
    reviewed_by_prompt: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let state = build_strict_committed_project_state(project_dir, summary);
    if reviewed_by_prompt {
        let approved = load_approved_project_policy_state(project_dir)?;
        let required_scopes = project_policy_required_scopes(&state, &approved);
        persist_project_policy_state(project_dir, &state)?;
        record_audit_event(
            AuditRecord::new(
                "project-policy-authorized",
                true,
                required_scopes
                    .iter()
                    .map(|scope| scope.as_str().to_string())
                    .collect(),
            )
            .project_root(canonical_project_root(project_dir))
            .source(source)
            .detail("persisted ratified strict committed project approvals"),
        );
        Ok(())
    } else {
        ensure_project_policy_candidate_authorized(project_dir, &state, json_output, source)
    }
}

pub fn record_project_trust_candidate_authorized_from_managed_flow(
    project_dir: &Path,
    trusted: &lpm_workspace::TrustedDependencies,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let current = candidate_project_policy_state(project_dir, trusted)?;
    let approved = load_approved_project_policy_state(project_dir)?;
    let required_scopes = project_policy_required_scopes(&current, &approved);

    persist_project_policy_state(project_dir, &current)?;
    record_audit_event(
        AuditRecord::new(
            "project-policy-authorized",
            true,
            required_scopes
                .iter()
                .map(|scope| scope.as_str().to_string())
                .collect(),
        )
        .project_root(canonical_project_root(project_dir))
        .source(source)
        .detail("persisted approved project trust/capability state from managed approval flow"),
    );
    Ok(())
}

pub fn ensure_global_trust_authorized(
    root: &lpm_common::LpmRoot,
    json_output: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let current = current_global_trust_state(root)?;
    ensure_global_trust_candidate_authorized(&current, json_output, source)
}

fn ensure_global_trust_candidate_authorized(
    current: &ApprovedGlobalTrustState,
    json_output: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let approved = load_approved_global_trust_state()?;
    if !global_trust_widened(
        &current.trusted_dependencies,
        &approved.trusted_dependencies,
    ) {
        if !same_global_trust_shape(current, &approved) {
            persist_global_trust_state(current)?;
        }
        return Ok(());
    }

    let message = if matches!(
        source,
        ApprovalSource::CliFlag | ApprovalSource::ApproveScripts
    ) {
        "approving global lifecycle scripts requires a security unlock first"
    } else {
        "global trust approvals changed outside an LPM-managed approval flow"
    };
    ensure_global_unlock(
        ApprovalScope::TrustBulkApprove,
        json_output,
        source,
        message,
        &[],
    )?;
    persist_global_trust_state(current)?;
    record_audit_event(
        AuditRecord::new(
            "global-trust-authorized",
            true,
            vec![ApprovalScope::TrustBulkApprove.as_str().to_string()],
        )
        .source(source)
        .detail("persisted approved global trust state"),
    );
    Ok(())
}

pub fn ensure_global_trust_candidate_authorized_from_trust(
    root: &lpm_common::LpmRoot,
    trust: &lpm_global::GlobalTrustedDependencies,
    json_output: bool,
    source: ApprovalSource,
) -> Result<(), LpmError> {
    let current = candidate_global_trust_state(trust);
    let _ = root;
    ensure_global_trust_candidate_authorized(&current, json_output, source)
}

fn confirm_persistent_weakening(
    scope: ApprovalScope,
    json_output: bool,
    command_hint: &str,
    message: &str,
) -> Result<(), LpmError> {
    if let Some(grant) =
        super::unlocks::find_active_global_unlock(ApprovalScope::FloorEdit, None, &[])?
    {
        record_audit_event(
            AuditRecord::new(
                "persistent-guarded-attempt",
                true,
                vec![scope.as_str().to_string()],
            )
            .source(ApprovalSource::ConfigMutation)
            .unlock_id(grant.id)
            .detail(message),
        );
        return Ok(());
    }
    if is_automation(json_output) {
        record_persistent_guarded_attempt(scope, false, message);
        return Err(approval_required_error(
            message,
            vec![scope.as_str().to_string()],
            None,
            Some(command_hint.to_string()),
        ));
    }

    lpm_cli_ui::output::warn(message);
    let confirmed =
        request_native_approval("Approve this persistent machine-level security change now?")?;
    if !confirmed {
        record_persistent_guarded_attempt(scope, false, message);
        return Err(approval_required_error(
            message,
            vec![scope.as_str().to_string()],
            None,
            Some(command_hint.to_string()),
        ));
    }
    record_persistent_guarded_attempt(scope, true, message);
    Ok(())
}

fn record_persistent_guarded_attempt(scope: ApprovalScope, allowed: bool, detail: &str) {
    record_audit_event(
        AuditRecord::new(
            "persistent-guarded-attempt",
            allowed,
            vec![scope.as_str().to_string()],
        )
        .source(ApprovalSource::ConfigMutation)
        .detail(detail),
    );
}

fn approval_scope_for_script_policy(requested: ScriptPolicy) -> ApprovalScope {
    match requested {
        ScriptPolicy::Allow => ApprovalScope::ScriptsAllow,
        ScriptPolicy::Triage | ScriptPolicy::Deny => ApprovalScope::ScriptsTriage,
    }
}

fn approval_scope_for_sandbox_mode(requested: ResolvedSandboxMode) -> ApprovalScope {
    match requested {
        ResolvedSandboxMode::None => ApprovalScope::SandboxNone,
        ResolvedSandboxMode::Default | ResolvedSandboxMode::Strict => ApprovalScope::SandboxDefault,
    }
}

pub fn authorize_persistent_script_policy(
    requested: ScriptPolicy,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.script_policy();
    PersistentSecuritySetting::ScriptPolicy(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    let approved = posture.script_policy();
    let weakens = requested.loosens(current) || requested.loosens(approved);
    if weakens {
        confirm_persistent_weakening(
            approval_scope_for_script_policy(requested),
            json_output,
            command_hint,
            &format!(
                "Persisting `script-policy = {}` weakens the approved machine posture.",
                requested.as_str()
            ),
        )?;
        posture.script_policy = requested.as_str().to_string();
        return persist_authorized_posture(&posture);
    }
    if requested == approved || requested.loosens(approved) {
        return Ok(());
    }
    posture.script_policy = requested.as_str().to_string();
    persist_authorized_posture_for_tightening(&posture, json_output)
}

pub fn authorize_persistent_release_age(
    requested_secs: u64,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.minimum_release_age_secs();
    PersistentSecuritySetting::MinimumReleaseAgeSecs(requested_secs)
        .refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    let approved = posture.minimum_release_age_secs();
    let weakens = requested_secs < current || requested_secs < approved;
    if weakens {
        confirm_persistent_weakening(
            ApprovalScope::CooldownBypass,
            json_output,
            command_hint,
            &format!(
                "Persisting `minimum-release-age-secs = {requested_secs}` weakens the approved machine posture."
            ),
        )?;
        posture.minimum_release_age_secs = requested_secs;
        return persist_authorized_posture(&posture);
    }
    if requested_secs <= approved {
        return Ok(());
    }
    posture.minimum_release_age_secs = requested_secs;
    persist_authorized_posture_for_tightening(&posture, json_output)
}

pub fn authorize_persistent_release_age_exclusion(
    selector: &str,
    adding: bool,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    if adding {
        let global_age = lpm_cli_config::GlobalConfig::load_checked()?
            .get_u64(lpm_cli_config::release_age_config::GLOBAL_KEY)
            .unwrap_or(0);
        let active_age = effective.posture.minimum_release_age_secs().max(global_age);
        if effective.managed_floors.cooldown_is_active(active_age)
            && !lpm_cli_config::release_age_config::exclusion_selector_covered_by_allowlist(
                selector,
                &effective.managed_floors.minimum_release_age_exclude,
            )
            && let Some(managed_policy) = effective.managed_policy.as_ref()
        {
            let enforced = effective
                .managed_floors
                .minimum_release_age_secs
                .map_or_else(|| "strict".to_string(), |secs| format!("{secs}s"));
            let err = managed_policy_denied_error(
                &managed_policy.path,
                lpm_cli_config::release_age_config::GLOBAL_EXCLUDE_KEY,
                enforced,
                selector,
                format!(
                    "managed security policy `{}` controls release-age cooldown and does not allow persisting exclusion `{selector}`.",
                    managed_policy.path,
                ),
                Some("config".to_string()),
            );
            record_persistent_guarded_attempt(
                ApprovalScope::CooldownBypass,
                false,
                &err.to_string(),
            );
            return Err(err);
        }
    }

    let mut posture = load_authorized_posture()?;
    if adding {
        if posture
            .minimum_release_age_exclude
            .iter()
            .any(|approved| approved == selector)
        {
            return Ok(());
        }
        let covered_by_broader =
            lpm_cli_config::release_age_config::exclusion_selector_covered_by_allowlist(
                selector,
                &posture.minimum_release_age_exclude,
            );
        if !covered_by_broader {
            confirm_persistent_weakening(
                ApprovalScope::CooldownBypass,
                json_output,
                command_hint,
                &format!(
                    "Persisting minimum release-age exclusion `{selector}` bypasses the approved cooldown for matching packages."
                ),
            )?;
        }
        posture
            .minimum_release_age_exclude
            .push(selector.to_string());
        posture.minimum_release_age_exclude.sort();
        posture.minimum_release_age_exclude.dedup();
        if covered_by_broader {
            return persist_authorized_posture_for_tightening(&posture, json_output);
        }
        persist_authorized_posture(&posture)
    } else {
        let before = posture.minimum_release_age_exclude.len();
        posture
            .minimum_release_age_exclude
            .retain(|approved| approved != selector);
        if posture.minimum_release_age_exclude.len() == before {
            return Ok(());
        }
        persist_authorized_posture_for_tightening(&posture, json_output)
    }
}

pub fn authorize_persistent_unverifiable_registries(
    entries: &[String],
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let mut normalized =
        lpm_cli_config::release_age_config::validate_allow_unverifiable_registries(
            lpm_cli_config::release_age_config::GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY,
            entries,
        )?;
    normalized.sort();
    normalized.dedup();
    let effective = load_effective_authorized_posture()?;
    let global_age = lpm_cli_config::GlobalConfig::load_checked()
        .ok()
        .and_then(|cfg| cfg.get_u64(lpm_cli_config::release_age_config::GLOBAL_KEY))
        .unwrap_or(0);
    let active_age = effective.posture.minimum_release_age_secs().max(global_age);
    if effective.managed_floors.cooldown_is_active(active_age) {
        let disallowed: Vec<String> = normalized
            .iter()
            .filter(|entry| {
                !lpm_cli_config::release_age_config::allowlist_entry_covered_by(
                    entry,
                    &effective
                        .managed_floors
                        .minimum_release_age_allow_unverifiable_registries,
                )
            })
            .cloned()
            .collect();
        if !disallowed.is_empty()
            && let Some(managed_policy) = effective.managed_policy.as_ref()
        {
            let enforced = effective
                .managed_floors
                .minimum_release_age_secs
                .map_or_else(|| "strict".to_string(), |secs| format!("{secs}s"));
            let err = managed_policy_denied_error(
                &managed_policy.path,
                lpm_cli_config::release_age_config::GLOBAL_ALLOW_UNVERIFIABLE_REGISTRIES_KEY,
                enforced,
                disallowed.join(", "),
                format!(
                    "managed security policy `{}` controls release-age cooldown and does not allow persisting unverifiable registry allowlist entries ({}).",
                    managed_policy.path,
                    disallowed.join(", "),
                ),
                Some("config".to_string()),
            );
            record_persistent_guarded_attempt(
                ApprovalScope::CooldownBypass,
                false,
                &err.to_string(),
            );
            return Err(err);
        }
    }

    let mut posture = load_authorized_posture()?;
    let added: Vec<String> = normalized
        .iter()
        .filter(|entry| {
            !lpm_cli_config::release_age_config::allowlist_entry_covered_by(
                entry,
                &posture.minimum_release_age_allow_unverifiable_registries,
            )
        })
        .cloned()
        .collect();
    if !added.is_empty() {
        confirm_persistent_weakening(
            ApprovalScope::CooldownBypass,
            json_output,
            command_hint,
            &format!(
                "Persisting unverifiable release-age registry allowlist entry ({}) permits registries that omit publish timestamps.",
                added.join(", "),
            ),
        )?;
        posture.minimum_release_age_allow_unverifiable_registries = normalized;
        return persist_authorized_posture(&posture);
    }

    let mut current_sorted = posture
        .minimum_release_age_allow_unverifiable_registries
        .clone();
    current_sorted.sort();
    current_sorted.dedup();
    if current_sorted != normalized {
        posture.minimum_release_age_allow_unverifiable_registries = normalized;
        return persist_authorized_posture_for_tightening(&posture, json_output);
    }
    Ok(())
}

pub fn authorize_persistent_release_age_policy(
    requested: ReleaseAgePolicy,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.release_age_policy();
    PersistentSecuritySetting::ReleaseAgePolicy(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    let approved = posture.release_age_policy();
    let weakens = requested.loosens(current) || requested.loosens(approved);
    if weakens {
        confirm_persistent_weakening(
            ApprovalScope::CooldownWindow,
            json_output,
            command_hint,
            &format!(
                "Persisting `release-age-policy = {}` weakens the approved machine posture.",
                requested.as_str()
            ),
        )?;
        posture.release_age_policy = requested.as_str().to_string();
        return persist_authorized_posture(&posture);
    }
    if requested == approved || requested.loosens(approved) {
        return Ok(());
    }
    posture.release_age_policy = requested.as_str().to_string();
    persist_authorized_posture_for_tightening(&posture, json_output)
}

pub fn authorize_persistent_sandbox_mode(
    requested: ResolvedSandboxMode,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.sandbox_mode();
    PersistentSecuritySetting::SandboxMode(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    let approved = posture.sandbox_mode();
    let weakens = requested.loosens(current) || requested.loosens(approved);
    if weakens {
        confirm_persistent_weakening(
            approval_scope_for_sandbox_mode(requested),
            json_output,
            command_hint,
            &format!(
                "Persisting `[sandbox] mode = \"{}\"` weakens the approved machine posture.",
                requested.as_str()
            ),
        )?;
        posture.sandbox_mode = requested.as_str().to_string();
        return persist_authorized_posture(&posture);
    }
    if requested == approved || requested.loosens(approved) {
        return Ok(());
    }
    posture.sandbox_mode = requested.as_str().to_string();
    persist_authorized_posture_for_tightening(&posture, json_output)
}

pub fn authorize_persistent_sigstore(
    requested: EnforceMode,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.sigstore_verify();
    PersistentSecuritySetting::SigstoreVerify(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    let approved = posture.sigstore_verify();
    let weakens = crate::security_floor::sigstore_loosens(requested, current)
        || crate::security_floor::sigstore_loosens(requested, approved);
    if weakens {
        confirm_persistent_weakening(
            ApprovalScope::ProvenanceUnverified,
            json_output,
            command_hint,
            &format!(
                "Persisting `[sigstore] verify = \"{}\"` weakens the approved machine posture.",
                crate::security_floor::sigstore_mode_name(requested)
            ),
        )?;
        posture.sigstore_verify = crate::security_floor::sigstore_mode_name(requested).to_string();
        return persist_authorized_posture(&posture);
    }
    if requested == approved || crate::security_floor::sigstore_loosens(requested, approved) {
        return Ok(());
    }
    posture.sigstore_verify = crate::security_floor::sigstore_mode_name(requested).to_string();
    persist_authorized_posture_for_tightening(&posture, json_output)
}

pub fn authorize_persistent_typosquat_guard(
    requested: lpm_cli_config::typosquat_config::TyposquatGuardSelection,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.typosquat_guard();
    PersistentSecuritySetting::TyposquatGuard(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    let approved = posture.typosquat_guard();
    let weakens = requested.loosens(current) || requested.loosens(approved);
    if weakens {
        confirm_persistent_weakening(
            ApprovalScope::TyposquatDisable,
            json_output,
            command_hint,
            &format!(
                "Persisting `{} = {}` weakens the approved machine posture.",
                lpm_cli_config::typosquat_config::TYPOSQUAT_GUARD_KEY,
                requested.as_str()
            ),
        )?;
        posture.typosquat_guard = requested.as_str().to_string();
        return persist_authorized_posture(&posture);
    }
    if requested == approved || requested.loosens(approved) {
        return Ok(());
    }
    posture.typosquat_guard = requested.as_str().to_string();
    persist_authorized_posture_for_tightening(&posture, json_output)
}

pub fn authorize_persistent_npm_firewall_mode(
    requested: lpm_cli_config::npm_firewall_config::NpmFirewallMode,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.firewall_mode();
    PersistentSecuritySetting::FirewallMode(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    let approved = posture.firewall_mode();
    let weakens = requested.loosens(current) || requested.loosens(approved);
    if weakens {
        confirm_persistent_weakening(
            ApprovalScope::FirewallDisable,
            json_output,
            command_hint,
            &format!(
                "Persisting `{}` = \"{}\" weakens the approved machine posture.",
                lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_PATH,
                requested.as_str(),
            ),
        )?;
        posture.firewall_mode = requested.as_str().to_string();
        return persist_authorized_posture(&posture);
    }
    if requested == approved || requested.loosens(approved) {
        return Ok(());
    }
    posture.firewall_mode = requested.as_str().to_string();
    persist_authorized_posture_for_tightening(&posture, json_output)
}

/// The groups an editor save of `requested` loosens against the effective
/// approved profile, as a save at `enforce` meets it. Where a managed security
/// policy holds one, the save is refused, naming the policy, and the attempt
/// is recorded.
fn loosenings_a_managed_policy_allows(
    requested: &lpm_common::NpmFirewallPolicyProfile,
    effective: &EffectiveAuthorizedPosture,
) -> Result<Vec<lpm_cli_config::npm_firewall_config::LoosenedFirewallPolicy>, LpmError> {
    let enforce = lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce;
    if let Some(managed_policies) = effective.managed_floors.firewall_policies.as_ref() {
        let managed_weakened = lpm_cli_config::npm_firewall_config::loosened_firewall_policies(
            enforce,
            requested,
            enforce,
            managed_policies,
        );
        if let Some(first) = managed_weakened.first() {
            let managed_policy = effective
                .managed_policy
                .as_ref()
                .expect("managed policy floor must include status metadata");
            let knob = format!(
                "{}.{}",
                lpm_cli_config::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
                first.key
            );
            let err = managed_policy_write_error(
                managed_policy,
                &knob,
                first.requested.as_str(),
                first.approved.as_str(),
            );
            record_persistent_guarded_attempt(
                ApprovalScope::FirewallDisable,
                false,
                &err.to_string(),
            );
            return Err(err);
        }
    } else if let Some(managed_mode) = effective
        .managed_floors
        .firewall_mode
        .filter(|mode| *mode != lpm_cli_config::npm_firewall_config::NpmFirewallMode::Off)
    {
        let managed_weakened = lpm_cli_config::npm_firewall_config::loosened_firewall_policies(
            enforce,
            requested,
            managed_mode,
            &effective.posture.firewall_policy_profile(),
        );
        if let Some(first) = managed_weakened.first() {
            let managed_policy = effective
                .managed_policy
                .as_ref()
                .expect("managed policy floor must include status metadata");
            let knob = format!(
                "{}.{}",
                lpm_cli_config::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
                first.key
            );
            let enforced = lpm_cli_config::npm_firewall_config::loosest_action_meeting(
                enforce,
                managed_mode,
                first.approved,
            )
            .as_str();
            let err = managed_policy_denied_error(
                &managed_policy.path,
                &knob,
                enforced,
                first.requested.as_str(),
                format!(
                    "managed security policy `{}` holds the npm firewall at `{mode}` mode or \
                     stricter, and at `{mode}` `{knob}` can't be looser than `{enforced}`. Update that \
                     higher-authority policy before setting `{knob}` to `{}` here.",
                    managed_policy.path,
                    first.requested.as_str(),
                    mode = managed_mode.as_str(),
                ),
                Some("config".to_string()),
            );
            record_persistent_guarded_attempt(
                ApprovalScope::FirewallDisable,
                false,
                &err.to_string(),
            );
            return Err(err);
        }
    }
    Ok(
        lpm_cli_config::npm_firewall_config::loosened_firewall_policies(
            enforce,
            requested,
            effective.posture.firewall_mode(),
            &effective.posture.firewall_policy_profile(),
        ),
    )
}

/// Refuses an editor save of `requested` that loosens what a managed security
/// policy holds, recording the attempt, before any other check can stop it.
pub fn reject_firewall_policies_a_managed_policy_holds(
    requested: &lpm_common::NpmFirewallPolicyProfile,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    loosenings_a_managed_policy_allows(requested, &effective).map(drop)
}

/// Approves `requested` as the machine's npm firewall policy profile, with the
/// firewall in enforce mode, as `lpm config firewall` saves a custom profile.
pub fn authorize_persistent_npm_firewall_policies(
    requested: &lpm_common::NpmFirewallPolicyProfile,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let enforce = lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce;
    let effective = load_effective_authorized_posture()?;
    let mut weakened = loosenings_a_managed_policy_allows(requested, &effective)?;
    // The save rewrites the local posture, which binds again once a managed
    // policy goes away, so a group it loosens there needs approval too.
    let mut posture = load_authorized_posture()?;
    for entry in lpm_cli_config::npm_firewall_config::loosened_firewall_policies(
        enforce,
        requested,
        posture.firewall_mode(),
        &posture.firewall_policy_profile(),
    ) {
        if !weakened.iter().any(|existing| existing.key == entry.key) {
            weakened.push(entry);
        }
    }
    if !weakened.is_empty() {
        confirm_persistent_weakening(
            ApprovalScope::FirewallDisable,
            json_output,
            command_hint,
            &format!(
                "Persisting `{}` with {} weakens the approved machine posture.",
                lpm_cli_config::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
                lpm_cli_config::npm_firewall_config::describe_loosened_policies(&weakened),
            ),
        )?;
    }

    let policies = lpm_cli_config::npm_firewall_config::policy_profile_overrides(requested);
    if posture.firewall_mode() == enforce && posture.firewall_policies == policies {
        return Ok(());
    }
    posture.firewall_mode = enforce.as_str().to_string();
    posture.firewall_policies = policies;
    if weakened.is_empty() {
        persist_authorized_posture_for_tightening(&posture, json_output)
    } else {
        persist_authorized_posture(&posture)
    }
}

/// Raises the approved npm firewall profile to `config_profile` wherever that
/// is stricter, as saving a firewall mode or deleting `[firewall.npm.policies]`
/// does. It never loosens a group, so it asks for nothing.
pub fn tighten_persistent_npm_firewall_policies(
    config_profile: &lpm_common::NpmFirewallPolicyProfile,
    json_output: bool,
) -> Result<(), LpmError> {
    let mut posture = load_authorized_posture()?;
    let current = posture.firewall_policy_profile();
    let tightened =
        lpm_cli_config::npm_firewall_config::stricter_policy_profile(&current, config_profile);
    if tightened == current {
        return Ok(());
    }
    posture.firewall_policies =
        lpm_cli_config::npm_firewall_config::policy_profile_overrides(&tightened);
    persist_authorized_posture_for_tightening(&posture, json_output)
}

pub fn authorize_persistent_install_time_source_analysis(
    requested: bool,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.install_time_source_analysis();
    PersistentSecuritySetting::InstallTimeSourceAnalysis(requested)
        .refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    let approved = posture.install_time_source_analysis();
    let weakens = !requested && (current || approved);
    if weakens {
        confirm_persistent_weakening(
            ApprovalScope::SourceAnalysisDisable,
            json_output,
            command_hint,
            "Disabling install-time source analysis weakens the approved machine posture.",
        )?;
        posture.install_time_source_analysis = requested;
        return persist_authorized_posture(&posture);
    }
    if requested == approved {
        return Ok(());
    }
    posture.install_time_source_analysis = requested;
    persist_authorized_posture_for_tightening(&posture, json_output)
}

/// Saves `requested` as the approved Socket.dev firewall setting. Turning it
/// off where the approved posture keeps it on needs approval first;
/// turning it on never does.
pub fn authorize_persistent_socket_firewall(
    requested: bool,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.socket_firewall();
    PersistentSecuritySetting::SocketFirewall(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    let approved = posture.socket_firewall();
    let weakens = !requested && (current || approved);
    if weakens {
        confirm_persistent_weakening(
            ApprovalScope::SocketFirewallDisable,
            json_output,
            command_hint,
            "Turning the Socket.dev firewall off weakens the approved machine posture.",
        )?;
        posture.socket_firewall = requested;
        return persist_authorized_posture(&posture);
    }
    if requested == approved {
        return Ok(());
    }
    posture.socket_firewall = requested;
    persist_authorized_posture_for_tightening(&posture, json_output)
}

/// Whether the Socket.dev firewall runs for a command in `project_dir`: the
/// approved or managed value when neither config nor the environment sets
/// it, else what they ask for, once turning it off where that value keeps it
/// on is approved. A managed policy holding it on can't be unlocked here.
pub fn resolve_runtime_socket_firewall(
    project_dir: &Path,
    json_output: bool,
    request: lpm_cli_config::socket_config::FirewallRequest,
) -> Result<bool, LpmError> {
    let effective = load_effective_authorized_posture()?;
    resolve_runtime_socket_firewall_with_effective(&effective, project_dir, json_output, request)
}

pub fn resolve_runtime_socket_firewall_with_effective(
    effective: &EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    request: lpm_cli_config::socket_config::FirewallRequest,
) -> Result<bool, LpmError> {
    let approved = effective.posture.socket_firewall();
    let source = match request.source {
        lpm_cli_config::socket_config::FirewallRequestSource::Default => return Ok(approved),
        _ if request.enabled || !approved => return Ok(request.enabled),
        lpm_cli_config::socket_config::FirewallRequestSource::Env => ApprovalSource::EnvVar,
        lpm_cli_config::socket_config::FirewallRequestSource::Config => {
            ApprovalSource::GlobalConfig
        }
    };
    let message = if source == ApprovalSource::EnvVar {
        "LPM_SOCKET_FIREWALL turns the Socket.dev firewall off for this project."
    } else {
        "The persisted global setting turns the Socket.dev firewall off for this project."
    };
    if let Some(err) = managed_policy_blocks_scope(effective, ApprovalScope::SocketFirewallDisable)
    {
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                vec![ApprovalScope::SocketFirewallDisable.as_str().to_string()],
            )
            .project_root(canonical_project_root(project_dir))
            .source(source)
            .detail("runtime Socket.dev firewall is weaker than managed policy".to_string()),
        );
        return Err(err);
    }
    ensure_project_unlock(
        ApprovalScope::SocketFirewallDisable,
        project_dir,
        json_output,
        source,
        message,
        None,
        &[],
    )?;
    Ok(false)
}

pub fn authorize_persistent_trust_policy(
    requested: lpm_common::TrustPolicyMode,
    current_config_mode: Option<lpm_common::TrustPolicyMode>,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.trust_policy();
    PersistentSecuritySetting::TrustPolicy(requested).refuse_where_managed(&effective)?;

    let mut posture = if effective.managed_policy.is_some() {
        load_authorized_posture()?
    } else {
        effective.posture.clone()
    };
    let local_mode = posture.trust_policy();
    let config_mode =
        current_config_mode.unwrap_or(lpm_cli_config::trust_policy_config::DEFAULT_TRUST_POLICY);
    let weakens = requested.loosens(current)
        || requested.loosens(local_mode)
        || requested.loosens(config_mode);
    if weakens {
        confirm_persistent_weakening(
            ApprovalScope::TrustPolicyDisable,
            json_output,
            command_hint,
            "Disabling trust-policy downgrade protection weakens the approved machine posture.",
        )?;
        posture.trust_policy = requested.as_str().to_string();
        return persist_authorized_posture(&posture);
    }
    if local_mode == requested
        && (requested == lpm_cli_config::trust_policy_config::DEFAULT_TRUST_POLICY
            || matches!(
                effective.approved_posture_source,
                PostureSourceKind::ApprovedStore
            ))
    {
        return Ok(());
    }
    posture.trust_policy = requested.as_str().to_string();
    persist_authorized_posture_for_tightening(&posture, json_output)
}

#[cfg(any(test, feature = "test-support"))]
pub fn resolve_runtime_trust_policy(
    project_dir: &Path,
    json_output: bool,
    request: lpm_cli_config::trust_policy_config::TrustPolicyRequest,
) -> Result<lpm_common::TrustPolicyMode, LpmError> {
    if matches!(
        request.source,
        lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config
    ) && request.mode.is_no_downgrade()
    {
        return Ok(request.mode);
    }
    let effective = load_effective_authorized_posture()?;
    resolve_runtime_trust_policy_with_effective(&effective, project_dir, json_output, request)
}

pub fn resolve_runtime_trust_policy_with_effective(
    effective: &EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    request: lpm_cli_config::trust_policy_config::TrustPolicyRequest,
) -> Result<lpm_common::TrustPolicyMode, LpmError> {
    let approved = effective.posture.trust_policy();
    match request.source {
        lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Default => {
            return Ok(approved);
        }
        lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config
            if !request.mode.loosens(approved) =>
        {
            return Ok(request.mode);
        }
        lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config => {}
    }
    if let Some(err) = managed_policy_blocks_scope(effective, ApprovalScope::TrustPolicyDisable) {
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                vec![ApprovalScope::TrustPolicyDisable.as_str().to_string()],
            )
            .project_root(canonical_project_root(project_dir))
            .source(ApprovalSource::GlobalConfig)
            .detail("runtime trust-policy is weaker than managed policy".to_string()),
        );
        return Err(err);
    }
    ensure_project_unlock(
        ApprovalScope::TrustPolicyDisable,
        project_dir,
        json_output,
        ApprovalSource::GlobalConfig,
        "The persisted global setting disables trust-policy downgrade protection for this project.",
        None,
        &[],
    )?;
    Ok(request.mode)
}

pub fn authorize_persistent_block_exotic_subdeps(
    requested: bool,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.block_exotic_subdeps();
    PersistentSecuritySetting::BlockExoticSubdeps(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    let local_current = posture.block_exotic_subdeps();
    let weakens = !requested && (current || local_current);
    if weakens {
        confirm_persistent_weakening(
            ApprovalScope::ExoticSubdepsDisable,
            json_output,
            command_hint,
            "Disabling block-exotic-subdeps weakens the approved machine posture.",
        )?;
        posture.block_exotic_subdeps = requested;
        return persist_authorized_posture(&posture);
    }
    if requested == local_current
        && (matches!(
            effective.approved_posture_source,
            PostureSourceKind::ApprovedStore
        ) || (requested == lpm_cli_config::exotic_subdeps_config::DEFAULT_BLOCK_EXOTIC_SUBDEPS
            && effective.sources.block_exotic_subdeps != PostureSourceKind::ManagedPolicy))
    {
        return Ok(());
    }
    posture.block_exotic_subdeps = requested;
    persist_authorized_posture_for_tightening(&posture, json_output)
}

#[cfg(any(test, feature = "test-support"))]
pub fn resolve_runtime_block_exotic_subdeps(
    project_dir: &Path,
    json_output: bool,
    request: lpm_cli_config::exotic_subdeps_config::ExoticSubdepsRequest,
) -> Result<bool, LpmError> {
    let effective = load_effective_authorized_posture()?;
    resolve_runtime_block_exotic_subdeps_with_effective(
        &effective,
        project_dir,
        json_output,
        request,
    )
}

pub fn resolve_runtime_block_exotic_subdeps_with_effective(
    effective: &EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    request: lpm_cli_config::exotic_subdeps_config::ExoticSubdepsRequest,
) -> Result<bool, LpmError> {
    let approved = effective.posture.block_exotic_subdeps();
    match request.source {
        lpm_cli_config::exotic_subdeps_config::ExoticSubdepsRequestSource::Default => {
            return Ok(approved);
        }
        lpm_cli_config::exotic_subdeps_config::ExoticSubdepsRequestSource::Config
            if request.enabled || !approved =>
        {
            return Ok(request.enabled);
        }
        lpm_cli_config::exotic_subdeps_config::ExoticSubdepsRequestSource::Config => {}
    }
    if let Some(err) = managed_policy_blocks_scope(effective, ApprovalScope::ExoticSubdepsDisable) {
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                vec![ApprovalScope::ExoticSubdepsDisable.as_str().to_string()],
            )
            .project_root(canonical_project_root(project_dir))
            .source(ApprovalSource::GlobalConfig)
            .detail("runtime block-exotic-subdeps is weaker than managed policy".to_string()),
        );
        return Err(err);
    }
    ensure_project_unlock(
        ApprovalScope::ExoticSubdepsDisable,
        project_dir,
        json_output,
        ApprovalSource::GlobalConfig,
        "The persisted global setting disables block-exotic-subdeps for this project.",
        None,
        &[],
    )?;
    Ok(false)
}

pub fn authorize_persistent_trust_policy_ignore_after(
    requested: Option<u64>,
    current_config: Option<Option<u64>>,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let requested = requested.filter(|&v| v > 0);
    let current_config = current_config.map(|v| v.filter(|&secs| secs > 0));
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.trust_policy_ignore_after_secs();
    let weakens_current =
        lpm_cli_config::trust_policy_config::trust_policy_ignore_after_loosens(requested, current);
    PersistentSecuritySetting::TrustPolicyIgnoreAfterSecs(requested)
        .refuse_where_managed(&effective)?;

    let mut posture = if effective.managed_policy.is_some() {
        load_authorized_posture()?
    } else {
        effective.posture.clone()
    };
    let local_window = posture.trust_policy_ignore_after_secs();
    let weakens_local = lpm_cli_config::trust_policy_config::trust_policy_ignore_after_loosens(
        requested,
        local_window,
    );
    let weakens_config = current_config.is_some_and(|configured| {
        lpm_cli_config::trust_policy_config::trust_policy_ignore_after_loosens(
            requested, configured,
        )
    });
    if weakens_current || weakens_local || weakens_config {
        let formatted =
            lpm_cli_config::trust_policy_config::format_trust_policy_ignore_after(requested);
        confirm_persistent_weakening(
            ApprovalScope::TrustPolicyDisable,
            json_output,
            command_hint,
            &format!(
                "Persisting `trust-policy-ignore-after = {formatted}` weakens the approved trust-policy posture."
            ),
        )?;
        posture.trust_policy_ignore_after_secs = requested;
        return persist_authorized_posture(&posture);
    }
    if local_window == requested
        && (requested.is_none()
            || matches!(
                effective.approved_posture_source,
                PostureSourceKind::ApprovedStore
            ))
    {
        return Ok(());
    }
    posture.trust_policy_ignore_after_secs = requested;
    persist_authorized_posture_for_tightening(&posture, json_output)
}

pub fn authorize_persistent_trust_policy_exclusion(
    selector: &str,
    adding: bool,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    if adding
        && let Some(err) =
            managed_policy_blocks_scope(&effective, ApprovalScope::TrustPolicyDisable)
    {
        record_persistent_guarded_attempt(
            ApprovalScope::TrustPolicyDisable,
            false,
            &err.to_string(),
        );
        return Err(err);
    }

    let mut posture = load_authorized_posture()?;
    if adding {
        if posture
            .trust_policy_exclude
            .iter()
            .any(|approved| approved == selector)
        {
            return Ok(());
        }
        confirm_persistent_weakening(
            ApprovalScope::TrustPolicyDisable,
            json_output,
            command_hint,
            &format!(
                "Persisting trust-policy exclusion `{selector}` bypasses trust-downgrade checks for matching packages."
            ),
        )?;
        posture.trust_policy_exclude.push(selector.to_string());
        posture.trust_policy_exclude.sort();
        posture.trust_policy_exclude.dedup();
        persist_authorized_posture(&posture)
    } else {
        let before = posture.trust_policy_exclude.len();
        posture
            .trust_policy_exclude
            .retain(|approved| approved != selector);
        if posture.trust_policy_exclude.len() == before {
            return Ok(());
        }
        persist_authorized_posture_for_tightening(&posture, json_output)
    }
}

pub fn authorize_persistent_trust_policy_exclude_clear(json_output: bool) -> Result<(), LpmError> {
    let mut posture = load_authorized_posture()?;
    if posture.trust_policy_exclude.is_empty() {
        return Ok(());
    }
    posture.trust_policy_exclude.clear();
    persist_authorized_posture_for_tightening(&posture, json_output)
}

#[cfg(any(test, feature = "test-support"))]
pub fn resolve_runtime_trust_policy_ignore_after(
    project_dir: &Path,
    json_output: bool,
    request: lpm_cli_config::trust_policy_config::TrustPolicyIgnoreAfterRequest,
) -> Result<Option<u64>, LpmError> {
    let effective = load_effective_authorized_posture()?;
    resolve_runtime_trust_policy_ignore_after_with_effective(
        &effective,
        project_dir,
        json_output,
        request,
    )
}

pub fn resolve_runtime_trust_policy_ignore_after_with_effective(
    effective: &EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    request: lpm_cli_config::trust_policy_config::TrustPolicyIgnoreAfterRequest,
) -> Result<Option<u64>, LpmError> {
    let approved = effective.posture.trust_policy_ignore_after_secs();
    let requested = request.secs.filter(|&v| v > 0);
    match request.source {
        lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Default => {
            return Ok(approved);
        }
        lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config
            if !lpm_cli_config::trust_policy_config::trust_policy_ignore_after_loosens(
                requested, approved,
            ) =>
        {
            return Ok(requested);
        }
        lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config => {}
    }
    if effective.sources.trust_policy_ignore_after_secs == PostureSourceKind::ManagedPolicy
        && let Some(policy) = effective.managed_policy.as_ref()
    {
        let err = managed_policy_scope_error(
            policy,
            ApprovalScope::TrustPolicyDisable,
            lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY,
            lpm_cli_config::trust_policy_config::format_trust_policy_ignore_after(approved),
        );
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                vec![ApprovalScope::TrustPolicyDisable.as_str().to_string()],
            )
            .project_root(canonical_project_root(project_dir))
            .source(ApprovalSource::GlobalConfig)
            .detail("runtime trust-policy-ignore-after is weaker than managed policy".to_string()),
        );
        return Err(err);
    }
    if let Some(err) = managed_policy_blocks_scope(effective, ApprovalScope::TrustPolicyDisable) {
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                vec![ApprovalScope::TrustPolicyDisable.as_str().to_string()],
            )
            .project_root(canonical_project_root(project_dir))
            .source(ApprovalSource::GlobalConfig)
            .detail("runtime trust-policy-ignore-after is weaker than managed policy".to_string()),
        );
        return Err(err);
    }
    ensure_project_unlock(
        ApprovalScope::TrustPolicyDisable,
        project_dir,
        json_output,
        ApprovalSource::GlobalConfig,
        "The persisted global `trust-policy-ignore-after-secs` weakens the approved trust-policy posture for this project.",
        None,
        &[],
    )?;
    Ok(requested)
}

#[cfg(any(test, feature = "test-support"))]
pub fn ensure_runtime_trust_policy_excludes_authorized(
    project_dir: &Path,
    json_output: bool,
    configured: &[String],
) -> Result<(), LpmError> {
    if configured.is_empty() {
        return Ok(());
    }
    let effective = load_effective_authorized_posture()?;
    ensure_runtime_trust_policy_excludes_authorized_with_effective(
        &effective,
        project_dir,
        json_output,
        configured,
    )
}

pub fn ensure_runtime_trust_policy_excludes_authorized_with_effective(
    effective: &EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    configured: &[String],
) -> Result<(), LpmError> {
    if configured.is_empty() {
        return Ok(());
    }
    let approved_set: std::collections::HashSet<&str> = effective
        .posture
        .trust_policy_exclude
        .iter()
        .map(String::as_str)
        .collect();
    let unapproved: Vec<String> = configured
        .iter()
        .filter(|selector| !approved_set.contains(selector.as_str()))
        .cloned()
        .collect();
    if unapproved.is_empty() {
        return Ok(());
    }
    if let Some(err) = managed_policy_blocks_scope(effective, ApprovalScope::TrustPolicyDisable) {
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                vec![ApprovalScope::TrustPolicyDisable.as_str().to_string()],
            )
            .project_root(canonical_project_root(project_dir))
            .packages(unapproved)
            .source(ApprovalSource::GlobalConfig)
            .detail("runtime trust-policy-exclude is blocked by managed policy".to_string()),
        );
        return Err(err);
    }
    ensure_project_unlock(
        ApprovalScope::TrustPolicyDisable,
        project_dir,
        json_output,
        ApprovalSource::GlobalConfig,
        "The persisted global `trust-policy-exclude` bypasses trust-downgrade checks for unapproved packages in this project.",
        None,
        &unapproved,
    )
}

pub fn ensure_runtime_install_time_source_analysis_authorized(
    project_dir: &Path,
    json_output: bool,
    requested: bool,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    ensure_runtime_install_time_source_analysis_authorized_with_effective(
        &effective,
        project_dir,
        json_output,
        requested,
    )
}

pub fn ensure_runtime_install_time_source_analysis_authorized_with_effective(
    effective: &EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    requested: bool,
) -> Result<(), LpmError> {
    if requested || !effective.posture.install_time_source_analysis() {
        return Ok(());
    }
    if let Some(err) = managed_policy_blocks_scope(effective, ApprovalScope::SourceAnalysisDisable)
    {
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                vec![ApprovalScope::SourceAnalysisDisable.as_str().to_string()],
            )
            .project_root(canonical_project_root(project_dir))
            .source(ApprovalSource::GlobalConfig)
            .detail(
                "runtime install-time source analysis is weaker than managed policy".to_string(),
            ),
        );
        return Err(err);
    }
    ensure_project_unlock(
        ApprovalScope::SourceAnalysisDisable,
        project_dir,
        json_output,
        ApprovalSource::GlobalConfig,
        "The persisted global setting disables install-time source analysis for this project.",
        None,
        &[],
    )
}

pub fn ensure_runtime_typosquat_guard_config_authorized(
    project_dir: &Path,
    json_output: bool,
    requested: lpm_cli_config::typosquat_config::TyposquatGuardSelection,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    ensure_runtime_typosquat_guard_config_authorized_with_effective(
        &effective,
        project_dir,
        json_output,
        requested,
    )
}

pub fn ensure_runtime_typosquat_guard_config_authorized_with_effective(
    effective: &EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    requested: lpm_cli_config::typosquat_config::TyposquatGuardSelection,
) -> Result<(), LpmError> {
    let approved = effective.posture.typosquat_guard();
    if !requested.loosens(approved) {
        return Ok(());
    }
    if let Some(err) = managed_policy_blocks_scope(effective, ApprovalScope::TyposquatDisable) {
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                vec![ApprovalScope::TyposquatDisable.as_str().to_string()],
            )
            .project_root(canonical_project_root(project_dir))
            .source(ApprovalSource::GlobalConfig)
            .detail("runtime typosquat guard posture is weaker than managed policy".to_string()),
        );
        return Err(err);
    }
    ensure_project_unlock(
        ApprovalScope::TyposquatDisable,
        project_dir,
        json_output,
        ApprovalSource::GlobalConfig,
        "The persisted global typosquat-guard setting weakens suspicious package-name analysis for this project.",
        None,
        &[],
    )
}

#[cfg(any(test, feature = "test-support"))]
pub fn ensure_runtime_npm_firewall_config_authorized(
    project_dir: &Path,
    json_output: bool,
    requested: lpm_cli_config::npm_firewall_config::NpmFirewallMode,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    ensure_runtime_npm_firewall_config_authorized_with_effective(
        &effective,
        project_dir,
        json_output,
        Some(lpm_cli_config::npm_firewall_config::NpmFirewallModeRequest::from_config(requested)),
        None,
    )
}

const FIREWALL_POLICIES_APPROVAL_COMMAND: &str = "lpm config firewall";

pub fn ensure_runtime_npm_firewall_config_authorized_with_effective(
    effective: &EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    mode_request: Option<lpm_cli_config::npm_firewall_config::NpmFirewallModeRequest>,
    policy_request: Option<&lpm_common::NpmFirewallPolicyProfile>,
) -> Result<(), LpmError> {
    let approved_mode = effective.posture.firewall_mode();
    let requested_mode = mode_request.map_or(approved_mode, |request| request.mode());
    let mode_loosens = requested_mode.loosens(approved_mode);
    let policies_managed = matches!(
        effective.sources.firewall_policies,
        PostureSourceKind::ManagedPolicy
    );
    let (policy_requested_mode, policy_approved_mode) =
        lpm_cli_config::npm_firewall_config::policy_comparison_modes(
            requested_mode,
            approved_mode,
            policies_managed,
        );
    let loosened_policies = policy_request.map_or_else(Vec::new, |requested| {
        lpm_cli_config::npm_firewall_config::loosened_firewall_policies(
            policy_requested_mode,
            requested,
            policy_approved_mode,
            &effective.posture.firewall_policy_profile(),
        )
    });
    if !mode_loosens && loosened_policies.is_empty() {
        return Ok(());
    }

    let source = match mode_request {
        Some(request) if mode_loosens => crate::npm_firewall_runtime::approval_source(request),
        _ => ApprovalSource::GlobalConfig,
    };
    let policies_message = (!loosened_policies.is_empty()).then(|| {
        format!(
            "The `{}` settings in ~/.lpm/config.toml handle npm firewall verdicts more leniently than the approved policy: {}.",
            lpm_cli_config::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
            lpm_cli_config::npm_firewall_config::describe_loosened_policies(&loosened_policies),
        )
    });
    let mut message = String::new();
    if mode_loosens && let Some(request) = mode_request {
        message.push_str(request.downgrade_message());
    }
    if let Some(policies) = policies_message.as_deref() {
        if !message.is_empty() {
            message.push(' ');
        }
        message.push_str(policies);
    }

    let managed_mode_error = if mode_loosens
        && let Some(managed_mode) = effective.managed_floors.firewall_mode
        && requested_mode.loosens(managed_mode)
        && let Some(managed_policy) = effective.managed_policy.as_ref()
    {
        Some(managed_policy_denied_error(
            &managed_policy.path,
            lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_PATH,
            managed_mode.as_str(),
            requested_mode.as_str(),
            format!(
                "managed security policy `{}` keeps `{}` at `{}`; `{}` cannot weaken it.",
                managed_policy.path,
                lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_PATH,
                managed_mode.as_str(),
                requested_mode.as_str(),
            ),
            Some(source.as_str().to_string()),
        ))
    } else {
        None
    };
    let managed_policy_error = if !loosened_policies.is_empty()
        && let Some(managed_policy) = effective.managed_policy.as_ref()
        && let Some(requested_profile) = policy_request
    {
        let managed_blocks_policies =
            if let Some(managed_profile) = effective.managed_floors.firewall_policies.as_ref() {
                !lpm_cli_config::npm_firewall_config::loosened_firewall_policies(
                    policy_requested_mode,
                    requested_profile,
                    policy_requested_mode,
                    managed_profile,
                )
                .is_empty()
            } else if let Some(managed_mode) = effective
                .managed_floors
                .firewall_mode
                .filter(|mode| *mode != lpm_cli_config::npm_firewall_config::NpmFirewallMode::Off)
            {
                !lpm_cli_config::npm_firewall_config::loosened_firewall_policies(
                    policy_requested_mode,
                    requested_profile,
                    managed_mode,
                    &effective.posture.firewall_policy_profile(),
                )
                .is_empty()
            } else {
                false
            };
        managed_blocks_policies.then(|| {
            let enforced = effective.managed_floors.firewall_mode.map_or_else(
                || effective.posture.firewall_mode().as_str(),
                lpm_cli_config::npm_firewall_config::NpmFirewallMode::as_str,
            );
            managed_policy_scope_error(
                managed_policy,
                ApprovalScope::FirewallDisable,
                lpm_cli_config::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
                enforced,
            )
        })
    } else {
        None
    };
    let managed_error = managed_mode_error.or(managed_policy_error);
    if let Some(err) = managed_error {
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                vec![ApprovalScope::FirewallDisable.as_str().to_string()],
            )
            .project_root(canonical_project_root(project_dir))
            .source(source)
            .detail(format!(
                "runtime npm firewall posture is weaker than managed policy: {message}"
            )),
        );
        return Err(err);
    }

    ensure_project_unlock(
        ApprovalScope::FirewallDisable,
        project_dir,
        json_output,
        source,
        &message,
        None,
        &[],
    )
    .map_err(|err| match err {
        LpmError::SecurityApprovalRequired(mut context) if policies_message.is_some() => {
            context.message = format!(
                "{message} Approve these settings with `{FIREWALL_POLICIES_APPROVAL_COMMAND}`, or remove them from ~/.lpm/config.toml."
            );
            context.suggested_command = Some(FIREWALL_POLICIES_APPROVAL_COMMAND.to_string());
            LpmError::SecurityApprovalRequired(context)
        }
        other => other,
    })
}

fn managed_sigstore_denial(
    effective: &EffectiveAuthorizedPosture,
    requested: EnforceMode,
    source: Option<String>,
) -> Option<LpmError> {
    let managed_mode = effective.managed_floors.sigstore_verify?;
    if !crate::security_floor::sigstore_loosens(requested, managed_mode) {
        return None;
    }
    let managed_policy = effective.managed_policy.as_ref()?;
    let enforced = crate::security_floor::sigstore_mode_name(managed_mode);
    let requested_name = crate::security_floor::sigstore_mode_name(requested);
    Some(managed_policy_denied_error(
        &managed_policy.path,
        "sigstore.verify",
        enforced,
        requested_name,
        format!(
            "managed security policy `{}` keeps `sigstore.verify` at `{enforced}`; `{requested_name}` cannot weaken it.",
            managed_policy.path
        ),
        source,
    ))
}

/// Inspect a proposed project Sigstore posture without prompting or changing signed state.
pub fn check_runtime_sigstore_posture(
    project_dir: &Path,
    requested: EnforceMode,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    if !crate::security_floor::sigstore_loosens(requested, effective.posture.sigstore_verify()) {
        return Ok(());
    }
    if let Some(error) = managed_sigstore_denial(&effective, requested, None) {
        return Err(error);
    }
    // Diagnostics must not prune expired grants or create an unlock lock file.
    let dir = unlocks_dir()?;
    let root = ProjectRoot::of(project_dir);
    if dir.try_exists()? {
        let now = Timestamp::now();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            if let Some(grant) = read_signed_json::<UnlockGrant>(&path)?
                && grant.expires_at > now
                && grant.target == UnlockTargetKind::Project
                && super::unlocks::project_grant_names(&grant, &root)
                && grant.scopes.contains(&ApprovalScope::ProvenanceUnverified)
                && unlock_grant_covers_packages(&grant, &[])
            {
                return Ok(());
            }
        }
    }
    Err(LpmError::SecurityFloor(
        "the requested Sigstore mode needs approval; restore the approved mode or run `lpm security unlock provenance-unverified --project . --ttl 10m`".into()
    ))
}

pub fn ensure_runtime_sigstore_skip_authorized(
    project_dir: &Path,
    json_output: bool,
    packages: &[String],
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    if let Some(err) = managed_sigstore_denial(
        &effective,
        EnforceMode::Off,
        Some(ApprovalSource::CliFlag.as_str().to_string()),
    ) {
        record_audit_event(
            AuditRecord::new(
                "guarded-attempt",
                false,
                vec![ApprovalScope::ProvenanceUnverified.as_str().to_string()],
            )
            .project_root(canonical_project_root(project_dir))
            .source(ApprovalSource::CliFlag)
            .packages(packages.to_vec())
            .detail("runtime Sigstore verification skip is blocked by managed policy".to_string()),
        );
        return Err(err);
    }
    ensure_project_unlock(
        ApprovalScope::ProvenanceUnverified,
        project_dir,
        json_output,
        ApprovalSource::CliFlag,
        "This install skips Sigstore verification for one or more packages in this project.",
        None,
        packages,
    )
}

pub fn ensure_runtime_sigstore_posture(
    project_dir: &Path,
    json_output: bool,
    requested: EnforceMode,
    source: lpm_common::EnforceModeSource,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let approved = effective.posture.sigstore_verify();
    if !crate::security_floor::sigstore_loosens(requested, approved) {
        return Ok(());
    }
    if matches!(
        source,
        lpm_common::EnforceModeSource::Env | lpm_common::EnforceModeSource::Config
    ) {
        let approval_source = approval_source_for_enforce_source(source);
        if let Some(err) = managed_sigstore_denial(
            &effective,
            requested,
            Some(approval_source.as_str().to_string()),
        ) {
            record_audit_event(
                AuditRecord::new(
                    "guarded-attempt",
                    false,
                    vec![ApprovalScope::ProvenanceUnverified.as_str().to_string()],
                )
                .project_root(canonical_project_root(project_dir))
                .source(approval_source)
                .detail(
                    "runtime Sigstore verification posture is weaker than managed policy"
                        .to_string(),
                ),
            );
            return Err(err);
        }
        ensure_project_unlock(
            ApprovalScope::ProvenanceUnverified,
            project_dir,
            json_output,
            approval_source,
            match source {
                lpm_common::EnforceModeSource::Env => {
                    "This command weakens Sigstore verification via LPM_PROVENANCE_ENFORCE for this project."
                }
                lpm_common::EnforceModeSource::Config => {
                    "The persisted global [sigstore].verify setting weakens Sigstore verification for this project."
                }
                lpm_common::EnforceModeSource::Default => unreachable!(),
            },
            None,
            &[],
        )?;
    }
    Ok(())
}

pub fn ensure_runtime_sigstore_posture_for_global(
    json_output: bool,
    requested: EnforceMode,
    source: lpm_common::EnforceModeSource,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let approved = effective.posture.sigstore_verify();
    if !crate::security_floor::sigstore_loosens(requested, approved) {
        return Ok(());
    }
    if matches!(
        source,
        lpm_common::EnforceModeSource::Env | lpm_common::EnforceModeSource::Config
    ) {
        let approval_source = approval_source_for_enforce_source(source);
        if let Some(err) = managed_sigstore_denial(
            &effective,
            requested,
            Some(approval_source.as_str().to_string()),
        ) {
            record_audit_event(
                AuditRecord::new(
                    "guarded-attempt",
                    false,
                    vec![ApprovalScope::ProvenanceUnverified.as_str().to_string()],
                )
                .source(approval_source)
                .detail(
                    "runtime Sigstore verification posture is weaker than managed policy"
                        .to_string(),
                ),
            );
            return Err(err);
        }
        ensure_global_unlock(
            ApprovalScope::ProvenanceUnverified,
            json_output,
            approval_source,
            match source {
                lpm_common::EnforceModeSource::Env => {
                    "This command weakens Sigstore verification via LPM_PROVENANCE_ENFORCE globally."
                }
                lpm_common::EnforceModeSource::Config => {
                    "The persisted global [sigstore].verify setting weakens Sigstore verification globally."
                }
                lpm_common::EnforceModeSource::Default => unreachable!(),
            },
            &[],
        )?;
    }
    Ok(())
}

/// Minimum LPM release version allowed as an auto-switch target. Earlier
/// releases (including `0.90.0`) predate `AuthorizedPosture` unknown-field
/// preservation, `block-exotic-subdeps`, `trust-policy`, `min-lpm-version`,
/// and `LPM_PM_SWITCHED`.
pub const MIN_AUTO_SWITCH_LPM_VERSION: &str = "0.91.0";

/// Computes the minimum LPM version required to enforce every active control in
/// `posture`.
pub fn minimum_lpm_version_for_posture(posture: &AuthorizedPosture) -> lpm_semver::Version {
    // Exhaustive destructure ensures every new field added to `AuthorizedPosture`
    // must be classified with its introducing release floor before compiling.
    let AuthorizedPosture {
        schema_version: _,
        updated_at: _,
        script_policy: _,
        minimum_release_age_secs: _,
        minimum_release_age_exclude: _,
        minimum_release_age_allow_unverifiable_registries: _,
        release_age_policy: _,
        sandbox_mode: _,
        sandbox_allow_degraded: _,
        sigstore_verify: _,
        typosquat_guard: _,
        firewall_mode: _,
        firewall_policies: _,
        install_time_source_analysis: _,
        socket_firewall: _,
        trust_policy: _,
        trust_policy_exclude: _,
        trust_policy_ignore_after_secs: _,
        block_exotic_subdeps: _,
        extra_fields: _,
    } = posture;

    let mut floor = lpm_semver::Version::parse(MIN_AUTO_SWITCH_LPM_VERSION)
        .expect("MIN_AUTO_SWITCH_LPM_VERSION must be valid semver");
    let control_floors: &[(bool, &str)] = &[
        (posture.block_exotic_subdeps(), "0.91.0"),
        (posture.trust_policy().is_no_downgrade(), "0.91.0"),
        (posture.socket_firewall(), "0.90.0"),
        (
            !matches!(
                posture.firewall_mode(),
                lpm_cli_config::npm_firewall_config::NpmFirewallMode::Off
            ),
            "0.88.0",
        ),
        (
            !matches!(posture.sandbox_mode(), ResolvedSandboxMode::None),
            "0.80.0",
        ),
    ];
    for &(enabled, min_str) in control_floors {
        if enabled
            && let Ok(ver) = lpm_semver::Version::parse(min_str)
            && ver > floor
        {
            floor = ver;
        }
    }
    floor
}

/// Authorizes an opt-in LPM packageManager auto-switch to `target` from `current`.
///
/// Enforces:
/// 1. Unconditional minimum security floor = `max(MIN_AUTO_SWITCH_LPM_VERSION,
///    active AuthorizedPosture control floor, ManagedPolicy.min_lpm_version)`.
/// 2. Any downgrade (`target < current`) is refused under `ManagedPolicy`,
///    `force-security-floor = true`, or unknown future posture fields, and
///    otherwise requires an active explicit `PackageManagerDowngrade` global
///    unlock grant (which is excluded from `DEFAULT_UNLOCK_SCOPES`).
#[cfg(any(test, feature = "test-support"))]
pub fn authorize_package_manager_auto_switch(
    target: &lpm_semver::Version,
    current: &lpm_semver::Version,
    global: &lpm_cli_config::global_config::GlobalConfig,
) -> Result<(), LpmError> {
    authorize_package_manager_auto_switch_with_audit(target, current, global, true)
}

pub fn authorize_package_manager_auto_switch_with_audit(
    target: &lpm_semver::Version,
    current: &lpm_semver::Version,
    global: &lpm_cli_config::global_config::GlobalConfig,
    record_allow_audit: bool,
) -> Result<(), LpmError> {
    let effective = super::posture::load_effective_authorized_posture()?;
    let compiled_floor = lpm_semver::Version::parse(MIN_AUTO_SWITCH_LPM_VERSION)
        .expect("MIN_AUTO_SWITCH_LPM_VERSION must be valid semver");
    let posture_floor = minimum_lpm_version_for_posture(&effective.posture);
    let managed_floor = effective
        .managed_min_lpm_version
        .as_deref()
        .and_then(|raw| lpm_semver::Version::parse(raw).ok());

    let mut effective_floor = compiled_floor;
    let mut floor_source = "minimum security floor";
    if posture_floor > effective_floor {
        effective_floor = posture_floor;
        floor_source = "active approved security posture";
    }
    if let Some(managed) = managed_floor
        && managed > effective_floor
    {
        effective_floor = managed;
        floor_source = "managed security policy `min-lpm-version`";
    }

    if target < &effective_floor {
        record_audit_event(
            AuditRecord::new(
                "package-manager-auto-switch",
                false,
                vec![ApprovalScope::PackageManagerDowngrade.as_str().to_string()],
            )
            .source(ApprovalSource::GlobalConfig)
            .detail(format!(
                "refused auto-switch to lpm@{target}: below {floor_source} ({effective_floor})"
            )),
        );
        return Err(LpmError::Config(format!(
            "refusing to auto-switch to lpm@{target}: version is below the {floor_source} ({effective_floor}). \
             Update `packageManager` to lpm@{effective_floor} or newer, or disable auto-switching with `lpm config set pm-on-fail warn`."
        )));
    }

    if target < current {
        if let Some(policy) = effective.managed_policy.as_ref() {
            record_audit_event(
                AuditRecord::new(
                    "package-manager-downgrade",
                    false,
                    vec![ApprovalScope::PackageManagerDowngrade.as_str().to_string()],
                )
                .source(ApprovalSource::GlobalConfig)
                .detail(format!(
                    "refused downgrade from lpm@{current} to lpm@{target}: blocked by managed security policy {}",
                    policy.path
                )),
            );
            return Err(managed_policy_scope_error(
                policy,
                ApprovalScope::PackageManagerDowngrade,
                if effective.managed_min_lpm_version.is_some() {
                    super::managed_policy::MIN_LPM_VERSION_POLICY_KEY
                } else {
                    "managed-policy"
                },
                effective
                    .managed_min_lpm_version
                    .clone()
                    .unwrap_or_else(|| "active".to_string()),
            ));
        }

        if crate::security_floor::force_security_floor_enabled(global) {
            record_audit_event(
                AuditRecord::new(
                    "package-manager-downgrade",
                    false,
                    vec![ApprovalScope::PackageManagerDowngrade.as_str().to_string()],
                )
                .source(ApprovalSource::GlobalConfig)
                .detail(format!(
                    "refused downgrade from lpm@{current} to lpm@{target}: blocked by force-security-floor = true"
                )),
            );
            return Err(LpmError::Config(format!(
                "refusing to downgrade from lpm@{current} to lpm@{target} while `force-security-floor = true` is active in ~/.lpm/config.toml."
            )));
        }

        if !effective.posture.extra_fields.is_empty() {
            record_audit_event(
                AuditRecord::new(
                    "package-manager-downgrade",
                    false,
                    vec![ApprovalScope::PackageManagerDowngrade.as_str().to_string()],
                )
                .source(ApprovalSource::GlobalConfig)
                .detail(format!(
                    "refused downgrade from lpm@{current} to lpm@{target}: approved security posture contains newer fields"
                )),
            );
            return Err(LpmError::Config(format!(
                "refusing to downgrade from lpm@{current} to lpm@{target}: your approved security posture contains controls from a newer LPM release that lpm@{target} may not enforce."
            )));
        }

        if let Some(grant) = super::unlocks::find_active_global_unlock(
            ApprovalScope::PackageManagerDowngrade,
            None,
            &[],
        )? {
            if record_allow_audit {
                record_audit_event(
                    AuditRecord::new(
                        "package-manager-downgrade",
                        true,
                        vec![ApprovalScope::PackageManagerDowngrade.as_str().to_string()],
                    )
                    .source(ApprovalSource::GlobalConfig)
                    .unlock_id(grant.id)
                    .detail(format!(
                        "authorized downgrade from lpm@{current} to lpm@{target}"
                    )),
                );
            }
            return Ok(());
        }

        let message = format!(
            "refusing to auto-switch downgrade from lpm@{current} to lpm@{target} without explicit step-up authorization"
        );
        record_audit_event(
            AuditRecord::new(
                "package-manager-downgrade",
                false,
                vec![ApprovalScope::PackageManagerDowngrade.as_str().to_string()],
            )
            .source(ApprovalSource::GlobalConfig)
            .detail(message.clone()),
        );
        return Err(approval_required_error(
            message,
            vec![ApprovalScope::PackageManagerDowngrade.as_str().to_string()],
            None,
            Some(super::helpers::suggested_unlock_command(
                ApprovalScope::PackageManagerDowngrade.as_str(),
                UnlockTargetKind::Global,
                &[],
            )),
        ));
    }

    Ok(())
}
