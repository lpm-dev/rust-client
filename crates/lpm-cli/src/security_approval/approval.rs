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
    TyposquatGuard(crate::commands::config::TyposquatGuardSelection),
    FirewallMode(crate::npm_firewall_config::NpmFirewallMode),
    InstallTimeSourceAnalysis(bool),
    SocketFirewall(bool),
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
                crate::release_age_config::GLOBAL_POLICY_KEY,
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
                crate::commands::config::TYPOSQUAT_GUARD_KEY,
                requested.as_str().to_owned(),
                posture.typosquat_guard().as_str().to_owned(),
            ),
            Self::FirewallMode(requested) => (
                crate::npm_firewall_config::FIREWALL_CONFIG_PATH,
                requested.as_str().to_owned(),
                posture.firewall_mode().as_str().to_owned(),
            ),
            Self::InstallTimeSourceAnalysis(requested) => (
                crate::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY,
                requested.to_string(),
                posture.install_time_source_analysis().to_string(),
            ),
            Self::SocketFirewall(requested) => (
                crate::socket_config::FIREWALL_SETTING,
                requested.to_string(),
                posture.socket_firewall().to_string(),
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
            Some(crate::commands::config::TYPOSQUAT_GUARD_KEY)
        }
        ApprovalScope::FirewallDisable
            if matches!(
                effective.sources.firewall_mode,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some(crate::npm_firewall_config::FIREWALL_CONFIG_PATH)
        }
        ApprovalScope::SourceAnalysisDisable
            if matches!(
                effective.sources.install_time_source_analysis,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some(crate::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY)
        }
        ApprovalScope::SocketFirewallDisable
            if matches!(
                effective.sources.socket_firewall,
                PostureSourceKind::ManagedPolicy
            ) =>
        {
            Some(crate::socket_config::FIREWALL_SETTING)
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
            Some(crate::commands::config::TYPOSQUAT_GUARD_KEY)
        }
        ApprovalScope::FirewallDisable if policy.firewall_mode.is_some() => {
            Some(crate::npm_firewall_config::FIREWALL_CONFIG_PATH)
        }
        ApprovalScope::SourceAnalysisDisable if policy.install_time_source_analysis.is_some() => {
            Some(crate::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY)
        }
        ApprovalScope::SocketFirewallDisable if policy.socket_firewall.is_some() => {
            Some(crate::socket_config::FIREWALL_SETTING)
        }
        _ => None,
    }?;

    Some(managed_policy_scope_error(
        &policy.status,
        scope,
        blocked_control,
    ))
}

fn approval_source_for_enforce_source(
    source: crate::provenance_fetch::EnforceModeSource,
) -> ApprovalSource {
    match source {
        crate::provenance_fetch::EnforceModeSource::Env => ApprovalSource::EnvVar,
        crate::provenance_fetch::EnforceModeSource::Config => ApprovalSource::GlobalConfig,
        crate::provenance_fetch::EnforceModeSource::Default => ApprovalSource::SecurityCommand,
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
    let approved = load_approved_project_policy_state(project_dir)?;
    let required_scopes = project_policy_required_scopes(current, &approved);
    if required_scopes.is_empty() {
        if !same_project_policy_shape(current, &approved) {
            persist_project_policy_state(project_dir, current)?;
        }
        return Ok(());
    }

    let mut missing_scopes = Vec::new();
    for scope in &required_scopes {
        if !has_active_project_unlock(*scope, project_dir, None, &[])? {
            missing_scopes.push(*scope);
        }
    }
    if !missing_scopes.is_empty() {
        let message =
            "project trust or capability state changed outside an LPM-managed approval flow";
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

pub(crate) fn record_project_trust_candidate_authorized_from_managed_flow(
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

    crate::output::warn(message);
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
    requested: crate::commands::config::TyposquatGuardSelection,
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
                crate::commands::config::TYPOSQUAT_GUARD_KEY,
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
    requested: crate::npm_firewall_config::NpmFirewallMode,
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
                crate::npm_firewall_config::FIREWALL_CONFIG_PATH,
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

/// The keys a save of `requested`, run at `requested_mode`, loosens against
/// the effective approved profile, compared as installs compare them. A
/// managed profile is compared at `enforce` whatever the mode: a saved request
/// outlives the mode it was saved at, and the managed profile binds whenever
/// the firewall runs. Where a managed security policy holds one, the save is
/// refused, naming the policy, and the attempt is recorded.
fn loosenings_a_managed_policy_allows(
    requested: &lpm_registry::client::NpmFirewallPolicyProfile,
    requested_mode: crate::npm_firewall_config::NpmFirewallMode,
    effective: &EffectiveAuthorizedPosture,
) -> Result<Vec<crate::npm_firewall_config::LoosenedFirewallPolicy>, LpmError> {
    let policies_managed = matches!(
        effective.sources.firewall_policies,
        PostureSourceKind::ManagedPolicy
    );
    let (requested_mode, approved_mode) = if policies_managed {
        let enforce = crate::npm_firewall_config::NpmFirewallMode::Enforce;
        (enforce, enforce)
    } else {
        crate::npm_firewall_config::policy_comparison_modes(
            requested_mode,
            effective.posture.firewall_mode(),
            false,
        )
    };
    let weakened = crate::npm_firewall_config::loosened_firewall_policies(
        requested_mode,
        requested,
        approved_mode,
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
            crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
            first.key.as_str()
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
                crate::npm_firewall_config::loosest_action_meeting(
                    requested_mode,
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

/// Refuses a save of `requested`, run at `requested_mode`, that loosens what a
/// managed security policy holds, recording the attempt, before any other
/// check can stop it.
pub fn reject_firewall_policies_a_managed_policy_holds(
    requested: &lpm_registry::client::NpmFirewallPolicyProfile,
    requested_mode: crate::npm_firewall_config::NpmFirewallMode,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    loosenings_a_managed_policy_allows(requested, requested_mode, &effective).map(drop)
}

/// Approves `requested` as the machine's npm firewall policy profile, with the
/// firewall in enforce mode, as `lpm config firewall` saves a custom profile.
pub fn authorize_persistent_npm_firewall_policies(
    requested: &lpm_registry::client::NpmFirewallPolicyProfile,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    authorize_persistent_firewall_policy_change(
        PersistentFirewallPolicyChange {
            requested,
            local_requested: requested,
            requested_mode: crate::npm_firewall_config::NpmFirewallMode::Enforce,
            sets_enforce: true,
        },
        json_output,
        command_hint,
    )
}

/// Approves the profile a `[firewall.npm.policies]` key leaves installs with,
/// as `lpm config set` writes one, and leaves the firewall mode as it is.
/// `requested` is that profile as installs run it and `local_requested` the
/// same table over the local posture alone, which is what gets signed: a
/// managed action copied there would outlive its removal from the policy.
pub fn authorize_persistent_npm_firewall_policy_table(
    requested: &lpm_registry::client::NpmFirewallPolicyProfile,
    local_requested: &lpm_registry::client::NpmFirewallPolicyProfile,
    requested_mode: crate::npm_firewall_config::NpmFirewallMode,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    authorize_persistent_firewall_policy_change(
        PersistentFirewallPolicyChange {
            requested,
            local_requested,
            requested_mode,
            sets_enforce: false,
        },
        json_output,
        command_hint,
    )
}

struct PersistentFirewallPolicyChange<'a> {
    requested: &'a lpm_registry::client::NpmFirewallPolicyProfile,
    local_requested: &'a lpm_registry::client::NpmFirewallPolicyProfile,
    requested_mode: crate::npm_firewall_config::NpmFirewallMode,
    sets_enforce: bool,
}

fn authorize_persistent_firewall_policy_change(
    change: PersistentFirewallPolicyChange<'_>,
    json_output: bool,
    command_hint: &str,
) -> Result<(), LpmError> {
    let enforce = crate::npm_firewall_config::NpmFirewallMode::Enforce;
    let effective = load_effective_authorized_posture()?;
    let mut weakened =
        loosenings_a_managed_policy_allows(change.requested, change.requested_mode, &effective)?;
    // The save rewrites the local posture, which binds again once a managed
    // policy goes away, so a key it loosens there needs approval too.
    let mut posture = load_authorized_posture()?;
    let (requested_mode, local_mode) = crate::npm_firewall_config::policy_comparison_modes(
        change.requested_mode,
        posture.firewall_mode(),
        false,
    );
    for entry in crate::npm_firewall_config::loosened_firewall_policies(
        requested_mode,
        change.local_requested,
        local_mode,
        &posture.firewall_policy_profile(),
    ) {
        if !weakened.iter().any(|existing| existing.key == entry.key) {
            weakened.push(entry);
        }
    }
    if !weakened.is_empty() {
        weakened.sort_by_key(|entry| entry.key);
        confirm_persistent_weakening(
            ApprovalScope::FirewallDisable,
            json_output,
            command_hint,
            &format!(
                "Persisting `{}` with {} weakens the approved machine posture.",
                crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
                crate::npm_firewall_config::describe_loosened_policies(&weakened),
            ),
        )?;
    }

    let signed = if change.sets_enforce {
        *change.local_requested
    } else {
        approved_part_of(
            change.local_requested,
            &posture.firewall_policy_profile(),
            &weakened,
        )
    };
    let policies = crate::npm_firewall_config::policy_profile_overrides(&signed);
    let mode_unchanged = !change.sets_enforce || posture.firewall_mode() == enforce;
    if mode_unchanged && posture.firewall_policies == policies {
        return Ok(());
    }
    if change.sets_enforce {
        posture.firewall_mode = enforce.as_str().to_string();
    }
    posture.firewall_policies = policies;
    persist_authorized_posture(&posture)
}

/// `requested` as far as it can be signed over `approved`: a key it loosens at
/// `enforce` keeps its approved action unless `approved_loosenings` names it.
/// A change that leaves the mode alone is compared at the mode it runs at, and
/// `off`, or `monitor` for `warn` and `block`, can't tell some actions apart,
/// so signing one of those would let a later `enforce` apply a looser action
/// nobody approved.
fn approved_part_of(
    requested: &lpm_registry::client::NpmFirewallPolicyProfile,
    approved: &lpm_registry::client::NpmFirewallPolicyProfile,
    approved_loosenings: &[crate::npm_firewall_config::LoosenedFirewallPolicy],
) -> lpm_registry::client::NpmFirewallPolicyProfile {
    let enforce = crate::npm_firewall_config::NpmFirewallMode::Enforce;
    let unapproved: Vec<_> = crate::npm_firewall_config::loosened_firewall_policies(
        enforce, requested, enforce, approved,
    )
    .into_iter()
    .filter(|entry| {
        !approved_loosenings
            .iter()
            .any(|approved| approved.key == entry.key)
    })
    .collect();
    if unapproved.is_empty() {
        return *requested;
    }
    requested.with_effective_actions(|key| {
        unapproved
            .iter()
            .find(|entry| entry.key == key)
            .map_or_else(|| requested.effective_action(key), |entry| entry.approved)
    })
}

/// Raises the approved npm firewall profile to `config_profile` wherever that
/// is stricter, as saving a firewall mode or deleting `[firewall.npm.policies]`
/// does. It never loosens a group, so it asks for nothing.
pub fn tighten_persistent_npm_firewall_policies(
    config_profile: &lpm_registry::client::NpmFirewallPolicyProfile,
) -> Result<(), LpmError> {
    let mut posture = load_authorized_posture()?;
    let current = posture.firewall_policy_profile();
    let tightened = crate::npm_firewall_config::stricter_policy_profile(&current, config_profile);
    if tightened == current {
        return Ok(());
    }
    posture.firewall_policies = crate::npm_firewall_config::policy_profile_overrides(&tightened);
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
    request: crate::socket_config::FirewallRequest,
) -> Result<bool, LpmError> {
    let effective = load_effective_authorized_posture()?;
    let approved = effective.posture.socket_firewall();
    let source = match request.source {
        crate::socket_config::FirewallRequestSource::Default => return Ok(approved),
        _ if request.enabled || !approved => return Ok(request.enabled),
        crate::socket_config::FirewallRequestSource::Env => ApprovalSource::EnvVar,
        crate::socket_config::FirewallRequestSource::Config => ApprovalSource::GlobalConfig,
    };
    let message = if source == ApprovalSource::EnvVar {
        "LPM_SOCKET_FIREWALL turns the Socket.dev firewall off for this project."
    } else {
        "The persisted global setting turns the Socket.dev firewall off for this project."
    };
    if let Some(err) = managed_policy_blocks_scope(&effective, ApprovalScope::SocketFirewallDisable)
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

pub fn ensure_runtime_install_time_source_analysis_authorized(
    project_dir: &Path,
    json_output: bool,
    requested: bool,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    if requested || !effective.posture.install_time_source_analysis() {
        return Ok(());
    }
    if let Some(err) = managed_policy_blocks_scope(&effective, ApprovalScope::SourceAnalysisDisable)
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
    requested: crate::commands::config::TyposquatGuardSelection,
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

#[cfg(test)]
pub(crate) fn ensure_runtime_npm_firewall_config_authorized(
    project_dir: &Path,
    json_output: bool,
    requested: crate::npm_firewall_config::NpmFirewallMode,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    ensure_runtime_npm_firewall_config_authorized_with_effective(
        &effective,
        project_dir,
        json_output,
        Some(crate::npm_firewall_config::NpmFirewallModeRequest::from_config(requested)),
        None,
    )
}

const FIREWALL_POLICIES_APPROVAL_COMMAND: &str = "lpm config firewall";

pub(crate) fn ensure_runtime_npm_firewall_config_authorized_with_effective(
    effective: &EffectiveAuthorizedPosture,
    project_dir: &Path,
    json_output: bool,
    mode_request: Option<crate::npm_firewall_config::NpmFirewallModeRequest>,
    policy_request: Option<&lpm_registry::client::NpmFirewallPolicyProfile>,
) -> Result<(), LpmError> {
    let approved_mode = effective.posture.firewall_mode();
    let requested_mode = mode_request.map_or(approved_mode, |request| request.mode());
    let mode_loosens = requested_mode.loosens(approved_mode);
    let policies_managed = matches!(
        effective.sources.firewall_policies,
        PostureSourceKind::ManagedPolicy
    );
    let (policy_requested_mode, policy_approved_mode) =
        crate::npm_firewall_config::policy_comparison_modes(
            requested_mode,
            approved_mode,
            policies_managed,
        );
    let loosened_policies = policy_request.map_or_else(Vec::new, |requested| {
        crate::npm_firewall_config::loosened_firewall_policies(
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
        Some(request) if mode_loosens => request.approval_source(),
        _ => ApprovalSource::GlobalConfig,
    };
    let policies_message = (!loosened_policies.is_empty()).then(|| {
        format!(
            "The `{}` settings in ~/.lpm/config.toml handle npm firewall verdicts more leniently than the approved policy: {}.",
            crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
            crate::npm_firewall_config::describe_loosened_policies(&loosened_policies),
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
                crate::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH,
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
pub(crate) fn check_runtime_sigstore_posture(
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
    source: crate::provenance_fetch::EnforceModeSource,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let approved = effective.posture.sigstore_verify();
    if !crate::security_floor::sigstore_loosens(requested, approved) {
        return Ok(());
    }
    if matches!(
        source,
        crate::provenance_fetch::EnforceModeSource::Env
            | crate::provenance_fetch::EnforceModeSource::Config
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
                crate::provenance_fetch::EnforceModeSource::Env => {
                    "This command weakens Sigstore verification via LPM_PROVENANCE_ENFORCE for this project."
                }
                crate::provenance_fetch::EnforceModeSource::Config => {
                    "The persisted global [sigstore].verify setting weakens Sigstore verification for this project."
                }
                crate::provenance_fetch::EnforceModeSource::Default => unreachable!(),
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
    source: crate::provenance_fetch::EnforceModeSource,
) -> Result<(), LpmError> {
    let effective = load_effective_authorized_posture()?;
    let approved = effective.posture.sigstore_verify();
    if !crate::security_floor::sigstore_loosens(requested, approved) {
        return Ok(());
    }
    if matches!(
        source,
        crate::provenance_fetch::EnforceModeSource::Env
            | crate::provenance_fetch::EnforceModeSource::Config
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
                crate::provenance_fetch::EnforceModeSource::Env => {
                    "This command weakens Sigstore verification via LPM_PROVENANCE_ENFORCE globally."
                }
                crate::provenance_fetch::EnforceModeSource::Config => {
                    "The persisted global [sigstore].verify setting weakens Sigstore verification globally."
                }
                crate::provenance_fetch::EnforceModeSource::Default => unreachable!(),
            },
            &[],
        )?;
    }
    Ok(())
}
