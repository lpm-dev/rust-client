use super::prelude::*;

fn managed_policy_write_error(
    managed_policy: &ManagedPolicyStatus,
    knob: &str,
    requested: impl AsRef<str>,
    enforced: impl AsRef<str>,
) -> LpmError {
    LpmError::SecurityFloor(format!(
        "managed security policy `{}` keeps `{knob}` at `{}`. Update that higher-authority policy before setting `{knob}` to `{}` here.",
        managed_policy.path,
        enforced.as_ref(),
        requested.as_ref(),
    ))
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
    /// Whether the save loosens what `effective` holds there, and where that
    /// value comes from.
    fn loosening(self, effective: &EffectiveAuthorizedPosture) -> (bool, PostureSourceKind) {
        let posture = &effective.posture;
        let sources = &effective.sources;
        match self {
            Self::ScriptPolicy(requested) => (
                requested.loosens(posture.script_policy()),
                sources.script_policy,
            ),
            Self::MinimumReleaseAgeSecs(requested) => (
                requested < posture.minimum_release_age_secs(),
                sources.minimum_release_age_secs,
            ),
            Self::ReleaseAgePolicy(requested) => (
                requested.loosens(posture.release_age_policy()),
                sources.release_age_policy,
            ),
            Self::SandboxMode(requested) => (
                requested.loosens(posture.sandbox_mode()),
                sources.sandbox_mode,
            ),
            Self::SigstoreVerify(requested) => (
                crate::security_floor::sigstore_loosens(requested, posture.sigstore_verify()),
                sources.sigstore_verify,
            ),
            Self::TyposquatGuard(requested) => (
                requested.loosens(posture.typosquat_guard()),
                sources.typosquat_guard,
            ),
            Self::FirewallMode(requested) => (
                requested.loosens(posture.firewall_mode()),
                sources.firewall_mode,
            ),
            Self::InstallTimeSourceAnalysis(requested) => (
                !requested && posture.install_time_source_analysis(),
                sources.install_time_source_analysis,
            ),
            Self::SocketFirewall(requested) => (
                !requested && posture.socket_firewall(),
                sources.socket_firewall,
            ),
            Self::TrustPolicy(requested) => (
                requested.loosens(posture.trust_policy()),
                sources.trust_policy,
            ),
            Self::TrustPolicyIgnoreAfterSecs(requested) => (
                lpm_cli_config::trust_policy_config::trust_policy_ignore_after_loosens(
                    requested,
                    posture.trust_policy_ignore_after_secs(),
                ),
                sources.trust_policy_ignore_after_secs,
            ),
            Self::BlockExoticSubdeps(requested) => (
                !requested && posture.block_exotic_subdeps(),
                sources.block_exotic_subdeps,
            ),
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

    /// The setting's name, the value the save asks for and the value
    /// `posture` holds, as a refusal names them.
    fn named_values(self, posture: &AuthorizedPosture) -> (&'static str, String, String) {
        match self {
            Self::ScriptPolicy(requested) => (
                "script-policy",
                requested.as_str().to_owned(),
                posture.script_policy().as_str().to_owned(),
            ),
            Self::MinimumReleaseAgeSecs(requested) => (
                "minimum-release-age-secs",
                requested.to_string(),
                posture.minimum_release_age_secs().to_string(),
            ),
            Self::ReleaseAgePolicy(requested) => (
                lpm_cli_config::release_age_config::GLOBAL_POLICY_KEY,
                requested.as_str().to_owned(),
                posture.release_age_policy().as_str().to_owned(),
            ),
            Self::SandboxMode(requested) => (
                "[sandbox].mode",
                requested.as_str().to_owned(),
                posture.sandbox_mode().as_str().to_owned(),
            ),
            Self::SigstoreVerify(requested) => (
                "[sigstore].verify",
                crate::security_floor::sigstore_mode_name(requested).to_owned(),
                crate::security_floor::sigstore_mode_name(posture.sigstore_verify()).to_owned(),
            ),
            Self::TyposquatGuard(requested) => (
                lpm_cli_config::typosquat_config::TYPOSQUAT_GUARD_KEY,
                requested.as_str().to_owned(),
                posture.typosquat_guard().as_str().to_owned(),
            ),
            Self::FirewallMode(requested) => (
                lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_PATH,
                requested.as_str().to_owned(),
                posture.firewall_mode().as_str().to_owned(),
            ),
            Self::InstallTimeSourceAnalysis(requested) => (
                lpm_cli_config::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY,
                requested.to_string(),
                posture.install_time_source_analysis().to_string(),
            ),
            Self::SocketFirewall(requested) => (
                lpm_cli_config::socket_config::FIREWALL_SETTING,
                requested.to_string(),
                posture.socket_firewall().to_string(),
            ),
            Self::TrustPolicy(requested) => (
                lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY,
                requested.as_str().to_owned(),
                posture.trust_policy().as_str().to_owned(),
            ),
            Self::TrustPolicyIgnoreAfterSecs(requested) => (
                lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY,
                lpm_cli_config::trust_policy_config::format_trust_policy_ignore_after(requested),
                lpm_cli_config::trust_policy_config::format_trust_policy_ignore_after(
                    posture.trust_policy_ignore_after_secs(),
                ),
            ),
            Self::BlockExoticSubdeps(requested) => (
                lpm_cli_config::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY,
                requested.to_string(),
                posture.block_exotic_subdeps().to_string(),
            ),
        }
    }

    /// Refuses the save, naming the policy and recording the attempt, when
    /// it loosens a value a managed security policy holds.
    fn refuse_where_managed(self, effective: &EffectiveAuthorizedPosture) -> Result<(), LpmError> {
        let (loosens, source) = self.loosening(effective);
        if !loosens || source != PostureSourceKind::ManagedPolicy {
            return Ok(());
        }
        let managed_policy = effective
            .managed_policy
            .as_ref()
            .expect("managed policy source must include status metadata");
        let (knob, requested, held) = self.named_values(&effective.posture);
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
) -> LpmError {
    LpmError::SecurityFloor(format!(
        "managed security policy `{}` owns `{control}`, so `{}` cannot be unlocked here. Update that higher-authority policy before weakening this control.",
        managed_policy.path,
        scope.as_str(),
    ))
}

pub(super) fn managed_policy_blocks_scope(
    effective: &EffectiveAuthorizedPosture,
    scope: ApprovalScope,
) -> Option<LpmError> {
    let managed_policy = effective.managed_policy.as_ref()?;
    let blocked_control = match scope {
        ApprovalScope::ScriptsAllow | ApprovalScope::ScriptsTriage
            if matches!(
                effective.sources.script_policy,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some("script-policy")
        }
        ApprovalScope::CooldownBypass | ApprovalScope::CooldownWindow
            if matches!(
                effective.sources.minimum_release_age_secs,
                PostureSourceKind::ManagedPolicy
            ) || matches!(
                effective.sources.release_age_policy,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some("minimum-release-age")
        }
        ApprovalScope::SandboxDefault | ApprovalScope::SandboxNone
            if matches!(
                effective.sources.sandbox_mode,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some("sandbox.mode")
        }
        ApprovalScope::SandboxAllowDegraded
            if matches!(
                effective.sources.sandbox_allow_degraded,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some("sandbox.allow-degraded")
        }
        ApprovalScope::ProvenanceUnverified | ApprovalScope::ProvenanceIgnoreDrift
            if matches!(
                effective.sources.sigstore_verify,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some("sigstore.verify")
        }
        ApprovalScope::TyposquatDisable
            if matches!(
                effective.sources.typosquat_guard,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some(lpm_cli_config::typosquat_config::TYPOSQUAT_GUARD_KEY)
        }
        ApprovalScope::FirewallDisable
            if matches!(
                effective.sources.firewall_mode,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some(lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_PATH)
        }
        ApprovalScope::SourceAnalysisDisable
            if matches!(
                effective.sources.install_time_source_analysis,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some(lpm_cli_config::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY)
        }
        ApprovalScope::SocketFirewallDisable
            if matches!(
                effective.sources.socket_firewall,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some(lpm_cli_config::socket_config::FIREWALL_SETTING)
        }
        ApprovalScope::TrustPolicyDisable
            if matches!(
                effective.sources.trust_policy,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some(lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY)
        }
        ApprovalScope::TrustPolicyDisable
            if matches!(
                effective.sources.trust_policy_ignore_after_secs,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some(lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY)
        }
        ApprovalScope::ExoticSubdepsDisable
            if matches!(
                effective.sources.block_exotic_subdeps,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some(lpm_cli_config::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY)
        }
        ApprovalScope::PackageManagerDowngrade => {
            Some(if effective.managed_min_lpm_version.is_some() {
                super::managed_policy::MIN_LPM_VERSION_POLICY_KEY
            } else {
                "managed-policy"
            })
        }
        _ => None,
    }?;
    Some(managed_policy_scope_error(
        managed_policy,
        scope,
        blocked_control,
    ))
}

pub(super) fn managed_policy_blocks_scope_direct(
    policy: &ManagedPolicy,
    scope: ApprovalScope,
) -> Option<LpmError> {
    let blocked_control = match scope {
        ApprovalScope::ScriptsAllow | ApprovalScope::ScriptsTriage
            if policy.script_policy.is_some() =>
        {
            Some("script-policy")
        }
        ApprovalScope::CooldownBypass | ApprovalScope::CooldownWindow
            if policy.minimum_release_age_secs.is_some() || policy.release_age_policy.is_some() =>
        {
            Some("minimum-release-age")
        }
        ApprovalScope::SandboxDefault | ApprovalScope::SandboxNone
            if policy.sandbox_mode.is_some() =>
        {
            Some("sandbox.mode")
        }
        ApprovalScope::SandboxAllowDegraded if policy.sandbox_allow_degraded.is_some() => {
            Some("sandbox.allow-degraded")
        }
        ApprovalScope::ProvenanceUnverified | ApprovalScope::ProvenanceIgnoreDrift
            if policy.sigstore_verify.is_some() =>
        {
            Some("sigstore.verify")
        }
        ApprovalScope::TyposquatDisable if policy.typosquat_guard.is_some() => {
            Some(lpm_cli_config::typosquat_config::TYPOSQUAT_GUARD_KEY)
        }
        ApprovalScope::FirewallDisable if policy.firewall_mode.is_some() => {
            Some(lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_PATH)
        }
        ApprovalScope::SourceAnalysisDisable if policy.install_time_source_analysis.is_some() => {
            Some(lpm_cli_config::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY)
        }
        ApprovalScope::SocketFirewallDisable if policy.socket_firewall.is_some() => {
            Some(lpm_cli_config::socket_config::FIREWALL_SETTING)
        }
        ApprovalScope::TrustPolicyDisable
            if policy
                .trust_policy
                .is_some_and(|mode| mode.is_no_downgrade()) =>
        {
            Some(lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY)
        }
        ApprovalScope::ExoticSubdepsDisable if policy.block_exotic_subdeps.is_some() => {
            Some(lpm_cli_config::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY)
        }
        ApprovalScope::PackageManagerDowngrade => Some(if policy.min_lpm_version.is_some() {
            super::managed_policy::MIN_LPM_VERSION_POLICY_KEY
        } else {
            "managed-policy"
        }),
        _ => None,
    }?;

    Some(managed_policy_scope_error(
        &policy.status,
        scope,
        blocked_control,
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

fn ensure_project_policy_candidate_authorized(
    project_dir: &Path,
    current: &ApprovedProjectPolicyState,
    json_output: bool,
    source: ApprovalSource,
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
        if !same_project_policy_shape(current, &approved) {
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
        let message = if syncable_committed {
            "project trust or capability state changed outside an LPM-managed approval flow (committed hash-pinned approvals can be ratified locally with `lpm approve-scripts --sync-committed`, or trusted on clean CI runners with `lpm ci --trust-committed-approvals`)"
        } else {
            "project trust or capability state changed outside an LPM-managed approval flow"
        };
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

    persist_project_policy_state(project_dir, current)?;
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
        .detail("persisted approved project trust/capability state"),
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
    let message = "project trust or capability state changed outside an LPM-managed approval flow";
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

    ensure_global_unlock(
        ApprovalScope::TrustBulkApprove,
        json_output,
        source,
        "global trust approvals changed outside an LPM-managed approval flow",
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
    if let Some(grant) = super::unlocks::find_active_global_unlock(ApprovalScope::FloorEdit, &[])? {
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
    let weakens_current = requested.loosens(current);
    PersistentSecuritySetting::ScriptPolicy(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    if weakens_current {
        confirm_persistent_weakening(
            approval_scope_for_script_policy(requested),
            json_output,
            command_hint,
            &format!(
                "Persisting `script-policy = {}` weakens the approved machine posture.",
                requested.as_str()
            ),
        )?;
    } else if !matches!(
        effective.approved_posture_source,
        PostureSourceKind::ApprovedStore
    ) {
        return Ok(());
    } else {
        let approved = posture.script_policy();
        if requested == approved || requested.loosens(approved) {
            return Ok(());
        }
    }
    posture.script_policy = requested.as_str().to_string();
    persist_authorized_posture(&posture)
}

pub fn authorize_persistent_release_age(
    requested_secs: u64,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.minimum_release_age_secs();
    let weakens_current = requested_secs < current;
    PersistentSecuritySetting::MinimumReleaseAgeSecs(requested_secs)
        .refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    if weakens_current {
        confirm_persistent_weakening(
            ApprovalScope::CooldownBypass,
            json_output,
            command_hint,
            &format!(
                "Persisting `minimum-release-age-secs = {requested_secs}` weakens the approved machine posture."
            ),
        )?;
    } else if !matches!(
        effective.approved_posture_source,
        PostureSourceKind::ApprovedStore
    ) {
        return Ok(());
    } else {
        let approved = posture.minimum_release_age_secs();
        if requested_secs <= approved {
            return Ok(());
        }
    }
    posture.minimum_release_age_secs = requested_secs;
    persist_authorized_posture(&posture)
}

pub fn authorize_persistent_release_age_exclusion(
    selector: &str,
    adding: bool,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    if adding
        && let Some(err) = managed_policy_blocks_scope(&effective, ApprovalScope::CooldownBypass)
    {
        record_persistent_guarded_attempt(ApprovalScope::CooldownBypass, false, &err.to_string());
        return Err(err);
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
        confirm_persistent_weakening(
            ApprovalScope::CooldownBypass,
            json_output,
            command_hint,
            &format!(
                "Persisting minimum release-age exclusion `{selector}` bypasses the approved cooldown for matching packages."
            ),
        )?;
        posture
            .minimum_release_age_exclude
            .push(selector.to_string());
        posture.minimum_release_age_exclude.sort();
        posture.minimum_release_age_exclude.dedup();
    } else {
        posture
            .minimum_release_age_exclude
            .retain(|approved| approved != selector);
    }
    persist_authorized_posture(&posture)
}

pub fn authorize_persistent_release_age_policy(
    requested: ReleaseAgePolicy,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.release_age_policy();
    let weakens_current = requested.loosens(current);
    PersistentSecuritySetting::ReleaseAgePolicy(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    if weakens_current {
        confirm_persistent_weakening(
            ApprovalScope::CooldownWindow,
            json_output,
            command_hint,
            &format!(
                "Persisting `release-age-policy = {}` weakens the approved machine posture.",
                requested.as_str()
            ),
        )?;
    } else if !matches!(
        effective.approved_posture_source,
        PostureSourceKind::ApprovedStore
    ) && requested == current
    {
        return Ok(());
    } else {
        let approved = posture.release_age_policy();
        if requested == approved || requested.loosens(approved) {
            return Ok(());
        }
    }
    posture.release_age_policy = requested.as_str().to_string();
    persist_authorized_posture(&posture)
}

pub fn authorize_persistent_sandbox_mode(
    requested: ResolvedSandboxMode,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.sandbox_mode();
    let weakens_current = requested.loosens(current);
    PersistentSecuritySetting::SandboxMode(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    if weakens_current {
        confirm_persistent_weakening(
            approval_scope_for_sandbox_mode(requested),
            json_output,
            command_hint,
            &format!(
                "Persisting `[sandbox] mode = \"{}\"` weakens the approved machine posture.",
                requested.as_str()
            ),
        )?;
    } else if !matches!(
        effective.approved_posture_source,
        PostureSourceKind::ApprovedStore
    ) {
        return Ok(());
    } else {
        let approved = posture.sandbox_mode();
        if requested == approved || requested.loosens(approved) {
            return Ok(());
        }
    }
    posture.sandbox_mode = requested.as_str().to_string();
    persist_authorized_posture(&posture)
}

pub fn authorize_persistent_sigstore(
    requested: EnforceMode,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.sigstore_verify();
    let weakens_current = crate::security_floor::sigstore_loosens(requested, current);
    PersistentSecuritySetting::SigstoreVerify(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    if weakens_current {
        confirm_persistent_weakening(
            ApprovalScope::ProvenanceUnverified,
            json_output,
            command_hint,
            &format!(
                "Persisting `[sigstore] verify = \"{}\"` weakens the approved machine posture.",
                crate::security_floor::sigstore_mode_name(requested)
            ),
        )?;
    } else if !matches!(
        effective.approved_posture_source,
        PostureSourceKind::ApprovedStore
    ) {
        return Ok(());
    } else {
        let approved = posture.sigstore_verify();
        if requested == approved || crate::security_floor::sigstore_loosens(requested, approved) {
            return Ok(());
        }
    }
    posture.sigstore_verify = crate::security_floor::sigstore_mode_name(requested).to_string();
    persist_authorized_posture(&posture)
}

pub fn authorize_persistent_typosquat_guard(
    requested: lpm_cli_config::typosquat_config::TyposquatGuardSelection,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.typosquat_guard();
    let weakens_current = requested.loosens(current);
    PersistentSecuritySetting::TyposquatGuard(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    if weakens_current {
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
    } else if !matches!(
        effective.approved_posture_source,
        PostureSourceKind::ApprovedStore
    ) {
        return Ok(());
    } else {
        let approved = posture.typosquat_guard();
        if requested == approved || requested.loosens(approved) {
            return Ok(());
        }
    }
    posture.typosquat_guard = requested.as_str().to_string();
    persist_authorized_posture(&posture)
}

pub fn authorize_persistent_npm_firewall_mode(
    requested: lpm_cli_config::npm_firewall_config::NpmFirewallMode,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.firewall_mode();
    let weakens_current = requested.loosens(current);
    PersistentSecuritySetting::FirewallMode(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    if weakens_current {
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
    } else if !matches!(
        effective.approved_posture_source,
        PostureSourceKind::ApprovedStore
    ) && requested == current
    {
        return Ok(());
    } else {
        let approved = posture.firewall_mode();
        if requested == approved || requested.loosens(approved) {
            return Ok(());
        }
    }
    posture.firewall_mode = requested.as_str().to_string();
    persist_authorized_posture(&posture)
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
    let policies_managed = matches!(
        effective.sources.firewall_policies,
        PostureSourceKind::ManagedPolicy
    );
    let weakened = lpm_cli_config::npm_firewall_config::loosened_firewall_policies(
        enforce,
        requested,
        if policies_managed {
            enforce
        } else {
            effective.posture.firewall_mode()
        },
        &effective.posture.firewall_policy_profile(),
    );
    let mode_managed = matches!(
        effective.sources.firewall_mode,
        PostureSourceKind::ManagedPolicy
    );
    if let Some(first) = weakened.first()
        && (policies_managed || mode_managed)
    {
        let managed_policy = effective
            .managed_policy
            .as_ref()
            .expect("managed policy source must include status metadata");
        let knob = format!(
            "{}.{}",
            lpm_cli_config::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
            first.key
        );
        let err = if policies_managed {
            managed_policy_write_error(
                managed_policy,
                &knob,
                first.requested.as_str(),
                first.approved.as_str(),
            )
        } else {
            // The policy holds only a minimum mode, under which a looser
            // action than the approved one can still stop or report as much.
            let mode = effective.posture.firewall_mode();
            LpmError::SecurityFloor(format!(
                "managed security policy `{}` holds the npm firewall at `{mode}` mode or \
                 stricter, and at `{mode}` `{knob}` can't be looser than `{}`. Update that \
                 higher-authority policy before setting `{knob}` to `{}` here.",
                managed_policy.path,
                lpm_cli_config::npm_firewall_config::loosest_action_meeting(
                    enforce,
                    mode,
                    first.approved
                )
                .as_str(),
                first.requested.as_str(),
                mode = mode.as_str(),
            ))
        };
        record_persistent_guarded_attempt(ApprovalScope::FirewallDisable, false, &err.to_string());
        return Err(err);
    }
    Ok(weakened)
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
    persist_authorized_posture(&posture)
}

/// Raises the approved npm firewall profile to `config_profile` wherever that
/// is stricter, as saving a firewall mode or deleting `[firewall.npm.policies]`
/// does. It never loosens a group, so it asks for nothing.
pub fn tighten_persistent_npm_firewall_policies(
    config_profile: &lpm_common::NpmFirewallPolicyProfile,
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
    persist_authorized_posture(&posture)
}

pub fn authorize_persistent_install_time_source_analysis(
    requested: bool,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let current = effective.posture.install_time_source_analysis();
    let weakens_current = !requested && current;
    PersistentSecuritySetting::InstallTimeSourceAnalysis(requested)
        .refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    if weakens_current {
        confirm_persistent_weakening(
            ApprovalScope::SourceAnalysisDisable,
            json_output,
            command_hint,
            "Disabling install-time source analysis weakens the approved machine posture.",
        )?;
    } else if requested == current
        && (!matches!(
            effective.approved_posture_source,
            PostureSourceKind::ApprovedStore
        ) || posture.install_time_source_analysis == requested)
    {
        return Ok(());
    }
    posture.install_time_source_analysis = requested;
    persist_authorized_posture(&posture)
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
    let weakens_current = !requested && current;
    PersistentSecuritySetting::SocketFirewall(requested).refuse_where_managed(&effective)?;

    let mut posture = load_authorized_posture()?;
    if weakens_current {
        confirm_persistent_weakening(
            ApprovalScope::SocketFirewallDisable,
            json_output,
            command_hint,
            "Turning the Socket.dev firewall off weakens the approved machine posture.",
        )?;
    } else if requested == current
        && (!matches!(
            effective.approved_posture_source,
            PostureSourceKind::ApprovedStore
        ) || posture.socket_firewall == requested)
    {
        return Ok(());
    }
    posture.socket_firewall = requested;
    persist_authorized_posture(&posture)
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
    } else if local_mode == requested
        && (requested == lpm_cli_config::trust_policy_config::DEFAULT_TRUST_POLICY
            || matches!(
                effective.approved_posture_source,
                PostureSourceKind::ApprovedStore
            ))
    {
        return Ok(());
    }
    posture.trust_policy = requested.as_str().to_string();
    persist_authorized_posture(&posture)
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
    } else if requested == local_current
        && (matches!(
            effective.approved_posture_source,
            PostureSourceKind::ApprovedStore
        ) || (requested == lpm_cli_config::exotic_subdeps_config::DEFAULT_BLOCK_EXOTIC_SUBDEPS
            && effective.sources.block_exotic_subdeps != PostureSourceKind::ManagedPolicy))
    {
        return Ok(());
    }
    posture.block_exotic_subdeps = requested;
    persist_authorized_posture(&posture)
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
    if weakens_current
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
    } else if local_window == requested
        && (requested.is_none()
            || matches!(
                effective.approved_posture_source,
                PostureSourceKind::ApprovedStore
            ))
    {
        return Ok(());
    }
    posture.trust_policy_ignore_after_secs = requested;
    persist_authorized_posture(&posture)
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
    } else {
        let before = posture.trust_policy_exclude.len();
        posture
            .trust_policy_exclude
            .retain(|approved| approved != selector);
        if posture.trust_policy_exclude.len() == before {
            return Ok(());
        }
    }
    persist_authorized_posture(&posture)
}

pub fn authorize_persistent_trust_policy_exclude_clear() -> Result<(), LpmError> {
    let mut posture = load_authorized_posture()?;
    if posture.trust_policy_exclude.is_empty() {
        return Ok(());
    }
    posture.trust_policy_exclude.clear();
    persist_authorized_posture(&posture)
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
    let approved = effective.posture.typosquat_guard();
    if !requested.loosens(approved) {
        return Ok(());
    }
    if let Some(err) = managed_policy_blocks_scope(&effective, ApprovalScope::TyposquatDisable) {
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

    let managed_error = if mode_loosens {
        managed_policy_blocks_scope(effective, ApprovalScope::FirewallDisable)
    } else {
        None
    }
    .or_else(|| {
        if loosened_policies.is_empty() {
            return None;
        }
        (policies_managed
            || matches!(
                effective.sources.firewall_mode,
                PostureSourceKind::ManagedPolicy
            ))
        .then_some(effective.managed_policy.as_ref())
        .flatten()
        .map(|managed_policy| {
            managed_policy_scope_error(
                managed_policy,
                ApprovalScope::FirewallDisable,
                lpm_cli_config::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
            )
        })
    });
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

/// Inspect a proposed project Sigstore posture without prompting or changing signed state.
pub fn check_runtime_sigstore_posture(
    project_dir: &Path,
    requested: EnforceMode,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    if !crate::security_floor::sigstore_loosens(requested, effective.posture.sigstore_verify()) {
        return Ok(());
    }
    if let Some(error) =
        managed_policy_blocks_scope(&effective, ApprovalScope::ProvenanceUnverified)
    {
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
        if let Some(err) =
            managed_policy_blocks_scope(&effective, ApprovalScope::ProvenanceUnverified)
        {
            record_audit_event(
                AuditRecord::new(
                    "guarded-attempt",
                    false,
                    vec![ApprovalScope::ProvenanceUnverified.as_str().to_string()],
                )
                .project_root(canonical_project_root(project_dir))
                .source(approval_source_for_enforce_source(source))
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
            approval_source_for_enforce_source(source),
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
        if let Some(err) =
            managed_policy_blocks_scope(&effective, ApprovalScope::ProvenanceUnverified)
        {
            record_audit_event(
                AuditRecord::new(
                    "guarded-attempt",
                    false,
                    vec![ApprovalScope::ProvenanceUnverified.as_str().to_string()],
                )
                .source(approval_source_for_enforce_source(source))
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
            approval_source_for_enforce_source(source),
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

        if let Some(grant) =
            super::unlocks::find_active_global_unlock(ApprovalScope::PackageManagerDowngrade, &[])?
        {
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
