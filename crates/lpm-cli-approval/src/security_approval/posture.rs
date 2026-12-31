use super::prelude::*;
use super::types::TrustPolicyStatus;

struct AuthorizedPostureTransactionState {
    original: Option<AuthorizedPosture>,
    pending: Option<AuthorizedPosture>,
    tightening_only: bool,
    json_output: bool,
}

thread_local! {
    static AUTHORIZED_POSTURE_TRANSACTION: std::cell::RefCell<Option<AuthorizedPostureTransactionState>> = const { std::cell::RefCell::new(None) };
}

static PENDING_SECURITY_WARNINGS: std::sync::Mutex<Vec<SecurityWarning>> =
    std::sync::Mutex::new(Vec::new());

static EMITTED_STDERR_SECURITY_WARNINGS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashSet<(String, String)>>,
> = std::sync::OnceLock::new();

pub fn take_security_warnings() -> Vec<SecurityWarning> {
    std::mem::take(
        &mut *PENDING_SECURITY_WARNINGS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

pub fn record_security_warning(code: &str, message: String, json_output: bool) {
    {
        let mut list = PENDING_SECURITY_WARNINGS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !list.iter().any(|w| w.code == code && w.message == message) {
            list.push(SecurityWarning {
                code: code.to_string(),
                message: message.clone(),
            });
        }
    }
    if !json_output {
        let emitted = EMITTED_STDERR_SECURITY_WARNINGS
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
        let first_time = emitted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((code.to_string(), message.clone()));
        if first_time {
            lpm_cli_ui::output::warn(&message);
        }
    }
}

pub struct AuthorizedPostureTransaction {
    active: bool,
}

impl AuthorizedPostureTransaction {
    pub fn commit(mut self) -> Result<(), LpmError> {
        let state =
            AUTHORIZED_POSTURE_TRANSACTION.with(|transaction| transaction.borrow_mut().take());
        self.active = false;
        let Some(state) = state else {
            return Err(LpmError::SecurityApprovalStore(
                "authorized posture transaction was not active".to_string(),
            ));
        };
        let Some(pending) = state.pending else {
            return Ok(());
        };
        if state.original.as_ref() == Some(&pending) {
            return Ok(());
        }
        if state.tightening_only {
            persist_authorized_posture_tightening_immediately(&pending, state.json_output)
        } else {
            persist_authorized_posture_immediately(&pending)
        }
    }
}

impl Drop for AuthorizedPostureTransaction {
    fn drop(&mut self) {
        if self.active {
            AUTHORIZED_POSTURE_TRANSACTION.with(|transaction| {
                transaction.borrow_mut().take();
            });
        }
    }
}

pub fn begin_authorized_posture_transaction() -> Result<AuthorizedPostureTransaction, LpmError> {
    AUTHORIZED_POSTURE_TRANSACTION.with(|transaction| {
        let mut transaction = transaction.borrow_mut();
        if transaction.is_some() {
            return Err(LpmError::SecurityApprovalStore(
                "nested authorized posture transactions are not supported".to_string(),
            ));
        }
        *transaction = Some(AuthorizedPostureTransactionState {
            original: None,
            pending: None,
            tightening_only: true,
            json_output: false,
        });
        Ok(AuthorizedPostureTransaction { active: true })
    })
}

pub fn load_authorized_posture() -> Result<AuthorizedPosture, LpmError> {
    if let Some(posture) = AUTHORIZED_POSTURE_TRANSACTION.with(|transaction| {
        transaction
            .borrow()
            .as_ref()
            .and_then(|state| state.pending.clone())
    }) {
        return Ok(posture);
    }
    let posture = load_authorized_posture_immediately()?;
    AUTHORIZED_POSTURE_TRANSACTION.with(|transaction| {
        if let Some(state) = transaction.borrow_mut().as_mut()
            && state.original.is_none()
        {
            state.original = Some(posture.clone());
        }
    });
    Ok(posture)
}

fn load_authorized_posture_immediately() -> Result<AuthorizedPosture, LpmError> {
    Ok(read_signed_json(&approved_posture_path()?)?.unwrap_or_default())
}

fn load_authorized_posture_readonly() -> Result<AuthorizedPosture, LpmError> {
    if let Some(posture) = AUTHORIZED_POSTURE_TRANSACTION.with(|transaction| {
        transaction
            .borrow()
            .as_ref()
            .and_then(|state| state.pending.clone())
    }) {
        return Ok(posture);
    }
    Ok(read_signed_json_readonly(&approved_posture_path()?)?.unwrap_or_default())
}

pub fn load_effective_authorized_posture() -> Result<EffectiveAuthorizedPosture, LpmError> {
    load_effective_authorized_posture_inner(false)
}

pub fn load_effective_authorized_posture_readonly() -> Result<EffectiveAuthorizedPosture, LpmError>
{
    load_effective_authorized_posture_inner(true)
}

fn load_effective_authorized_posture_inner(
    readonly: bool,
) -> Result<EffectiveAuthorizedPosture, LpmError> {
    let approved_path = approved_posture_path()?;
    let approved_posture_source = if approved_path.exists() {
        PostureSourceKind::ApprovedStore
    } else {
        PostureSourceKind::BuiltinDefault
    };
    let mut posture = if readonly {
        load_authorized_posture_readonly()?
    } else {
        load_authorized_posture()?
    };
    let approved_posture = posture.clone();
    let mut sources = EffectivePostureSources::new(approved_posture_source);
    let managed_policy = load_managed_policy()?;
    let managed_floors = managed_policy
        .as_ref()
        .map(|policy| ManagedPolicyFloors {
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
        })
        .unwrap_or_default();

    if let Some(policy) = managed_policy.as_ref() {
        use super::authority::{MonotonicControl as _, ReleaseAgeSecs, SandboxAllowDegraded};

        if let Some(script_policy) = policy.script_policy {
            let effective = script_policy.stricter(posture.script_policy());
            posture.script_policy = effective.as_str().to_string();
            if !super::authority::MonotonicControl::loosens(
                script_policy,
                approved_posture.script_policy(),
            ) {
                sources.script_policy = PostureSourceKind::ManagedPolicy;
            }
        }
        if let Some(minimum_release_age_secs) = policy.minimum_release_age_secs {
            let effective = ReleaseAgeSecs(minimum_release_age_secs)
                .stricter(ReleaseAgeSecs(posture.minimum_release_age_secs()));
            posture.minimum_release_age_secs = effective.0;
            if !ReleaseAgeSecs(minimum_release_age_secs)
                .loosens(ReleaseAgeSecs(approved_posture.minimum_release_age_secs()))
            {
                sources.minimum_release_age_secs = PostureSourceKind::ManagedPolicy;
            }
        }
        if let Some(release_age_policy) = policy.release_age_policy {
            let effective = release_age_policy.stricter(posture.release_age_policy());
            posture.release_age_policy = effective.as_str().to_string();
            if !release_age_policy.loosens(approved_posture.release_age_policy()) {
                sources.release_age_policy = PostureSourceKind::ManagedPolicy;
            }
        }
        if managed_floors.cooldown_is_active(posture.minimum_release_age_secs) {
            posture.minimum_release_age_exclude = policy.minimum_release_age_exclude.clone();
            posture.minimum_release_age_allow_unverifiable_registries = policy
                .minimum_release_age_allow_unverifiable_registries
                .clone();
        } else {
            if !policy.minimum_release_age_exclude.is_empty() {
                lpm_cli_config::release_age_config::extend_unique_excludes(
                    &mut posture.minimum_release_age_exclude,
                    policy.minimum_release_age_exclude.clone(),
                );
            }
            if !policy
                .minimum_release_age_allow_unverifiable_registries
                .is_empty()
            {
                lpm_cli_config::release_age_config::extend_unique_excludes(
                    &mut posture.minimum_release_age_allow_unverifiable_registries,
                    policy
                        .minimum_release_age_allow_unverifiable_registries
                        .clone(),
                );
            }
        }
        if let Some(sandbox_mode) = policy.sandbox_mode {
            let effective = sandbox_mode.stricter(posture.sandbox_mode());
            posture.sandbox_mode = effective.as_str().to_string();
            if !sandbox_mode.loosens(approved_posture.sandbox_mode()) {
                sources.sandbox_mode = PostureSourceKind::ManagedPolicy;
            }
        }
        if let Some(sandbox_allow_degraded) = policy.sandbox_allow_degraded {
            let effective = SandboxAllowDegraded(sandbox_allow_degraded)
                .stricter(SandboxAllowDegraded(posture.sandbox_allow_degraded()));
            posture.sandbox_allow_degraded = effective.0;
            if !SandboxAllowDegraded(sandbox_allow_degraded).loosens(SandboxAllowDegraded(
                approved_posture.sandbox_allow_degraded(),
            )) {
                sources.sandbox_allow_degraded = PostureSourceKind::ManagedPolicy;
            }
        }
        if let Some(sigstore_verify) = policy.sigstore_verify {
            let effective = sigstore_verify.stricter(posture.sigstore_verify());
            posture.sigstore_verify =
                crate::security_floor::sigstore_mode_name(effective).to_string();
            if !sigstore_verify.loosens(approved_posture.sigstore_verify()) {
                sources.sigstore_verify = PostureSourceKind::ManagedPolicy;
            }
        }
        if let Some(typosquat_guard) = policy.typosquat_guard {
            let effective = typosquat_guard.stricter(posture.typosquat_guard());
            posture.typosquat_guard = effective.as_str().to_string();
            if !typosquat_guard.loosens(approved_posture.typosquat_guard()) {
                sources.typosquat_guard = PostureSourceKind::ManagedPolicy;
            }
        }
        if let Some(firewall_mode) = policy.firewall_mode {
            let effective = firewall_mode.stricter(posture.firewall_mode());
            posture.firewall_mode = effective.as_str().to_string();
            if !firewall_mode.loosens(approved_posture.firewall_mode()) {
                sources.firewall_mode = PostureSourceKind::ManagedPolicy;
            }
        }
        if let Some(firewall_policies) = policy.firewall_policies.as_ref() {
            let effective_profile = lpm_cli_config::npm_firewall_config::stricter_policy_profile(
                &posture.firewall_policy_profile(),
                firewall_policies,
            );
            posture.firewall_policies =
                lpm_cli_config::npm_firewall_config::policy_profile_overrides(&effective_profile);
            if effective_profile == *firewall_policies {
                sources.firewall_policies = PostureSourceKind::ManagedPolicy;
            }
        }
        if let Some(install_time_source_analysis) = policy.install_time_source_analysis {
            let effective = install_time_source_analysis || posture.install_time_source_analysis();
            posture.install_time_source_analysis = effective;
            if install_time_source_analysis || !approved_posture.install_time_source_analysis() {
                sources.install_time_source_analysis = PostureSourceKind::ManagedPolicy;
            }
        }
        if let Some(socket_firewall) = policy.socket_firewall {
            let effective = socket_firewall || posture.socket_firewall();
            posture.socket_firewall = effective;
            if socket_firewall || !approved_posture.socket_firewall() {
                sources.socket_firewall = PostureSourceKind::ManagedPolicy;
            }
        }
        if let Some(trust_policy) = policy.trust_policy {
            if !trust_policy.loosens(posture.trust_policy()) {
                posture.trust_policy = trust_policy.as_str().to_string();
                sources.trust_policy = PostureSourceKind::ManagedPolicy;
            }
            if trust_policy.is_no_downgrade() {
                posture.trust_policy_exclude.clear();
                if policy.trust_policy_ignore_after_secs.is_none() {
                    posture.trust_policy_ignore_after_secs = None;
                    sources.trust_policy_ignore_after_secs = PostureSourceKind::ManagedPolicy;
                }
            }
        }
        if let Some(ignore_after) = policy.trust_policy_ignore_after_secs
            && ((!approved_posture.trust_policy().is_no_downgrade()
                && approved_posture.trust_policy_ignore_after_secs().is_none())
                || !lpm_cli_config::trust_policy_config::trust_policy_ignore_after_loosens(
                    ignore_after,
                    posture.trust_policy_ignore_after_secs(),
                ))
        {
            posture.trust_policy_ignore_after_secs = ignore_after;
            sources.trust_policy_ignore_after_secs = PostureSourceKind::ManagedPolicy;
        }
        if let Some(block_exotic_subdeps) = policy.block_exotic_subdeps {
            let effective = block_exotic_subdeps || posture.block_exotic_subdeps();
            posture.block_exotic_subdeps = effective;
            if block_exotic_subdeps || !approved_posture.block_exotic_subdeps() {
                sources.block_exotic_subdeps = PostureSourceKind::ManagedPolicy;
            }
        }
    }

    Ok(EffectiveAuthorizedPosture {
        posture,
        sources,
        approved_posture_path: approved_path.display().to_string(),
        approved_posture_source,
        managed_firewall_bypass: managed_policy
            .as_ref()
            .map(|policy| policy.firewall_bypass.clone())
            .unwrap_or_default(),
        managed_min_lpm_version: managed_policy
            .as_ref()
            .and_then(|policy| policy.min_lpm_version.as_ref().map(ToString::to_string)),
        managed_policy: managed_policy.map(|policy| policy.status),
        approved_posture,
        managed_floors,
    })
}

pub fn persist_authorized_posture(posture: &AuthorizedPosture) -> Result<(), LpmError> {
    stage_or_persist_authorized_posture(posture, false, false)
}

pub(super) fn persist_authorized_posture_for_tightening(
    posture: &AuthorizedPosture,
    json_output: bool,
) -> Result<(), LpmError> {
    stage_or_persist_authorized_posture(posture, true, json_output)
}

fn stage_or_persist_authorized_posture(
    posture: &AuthorizedPosture,
    tightening_only: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let mut normalized = posture.clone();
    normalized.schema_version = APPROVED_POSTURE_SCHEMA_VERSION;
    normalized.updated_at = Timestamp::now();
    let transaction_active =
        AUTHORIZED_POSTURE_TRANSACTION.with(|transaction| transaction.borrow().is_some());
    if !transaction_active {
        return if tightening_only {
            persist_authorized_posture_tightening_immediately(&normalized, json_output)
        } else {
            persist_authorized_posture_immediately(&normalized)
        };
    }
    let needs_original = AUTHORIZED_POSTURE_TRANSACTION.with(|transaction| {
        transaction
            .borrow()
            .as_ref()
            .is_some_and(|state| state.original.is_none())
    });
    let original = needs_original
        .then(load_authorized_posture_immediately)
        .transpose()?;
    AUTHORIZED_POSTURE_TRANSACTION.with(|transaction| {
        let mut transaction = transaction.borrow_mut();
        let state = transaction
            .as_mut()
            .expect("active posture transaction disappeared before staging");
        if state.original.is_none() {
            state.original = original;
        }
        if !tightening_only {
            state.tightening_only = false;
        }
        state.json_output |= json_output;
        state.pending = Some(normalized.clone());
    });
    Ok(())
}

fn persist_authorized_posture_tightening_immediately(
    posture: &AuthorizedPosture,
    json_output: bool,
) -> Result<(), LpmError> {
    let path = approved_posture_path()?;
    let existed = path.try_exists().unwrap_or(false);
    match write_signed_json(&path, posture) {
        Ok(()) => Ok(()),
        Err(LpmError::SecurityApprovalStore(reason)) if !existed => {
            record_security_warning(
                "security_floor_unsigned",
                format!(
                    "Saved configuration, but could not sign the security floor because key storage is unavailable: {reason}. Configure `lpm config set key-storage file` or `LPM_KEY_STORAGE=file` to sign floors on headless systems."
                ),
                json_output,
            );
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn persist_authorized_posture_immediately(posture: &AuthorizedPosture) -> Result<(), LpmError> {
    write_signed_json(&approved_posture_path()?, posture)
}

fn active_runtime_overrides(
    effective: &EffectiveAuthorizedPosture,
) -> Result<Vec<RuntimeOverride>, LpmError> {
    let env_value = std::env::var("LPM_PROVENANCE_ENFORCE").ok();
    let global = lpm_cli_config::global_config::GlobalConfig::load_checked().ok();
    let mut overrides = Vec::new();
    let (mode, source) = EnforceMode::resolve_from_chain(env_value.as_deref(), || {
        global.as_ref().and_then(|g| g.get_sigstore_verify())
    });
    let effective_mode = effective.posture.sigstore_verify();
    if matches!(
        source,
        lpm_common::EnforceModeSource::Env | lpm_common::EnforceModeSource::Config
    ) && mode != effective_mode
    {
        overrides.push(RuntimeOverride {
            control: "sigstore.verify".to_string(),
            value: crate::security_floor::sigstore_mode_name(mode).to_string(),
            source: match source {
                lpm_common::EnforceModeSource::Env => "LPM_PROVENANCE_ENFORCE".to_string(),
                lpm_common::EnforceModeSource::Config => {
                    "~/.lpm/config.toml [sigstore].verify".to_string()
                }
                lpm_common::EnforceModeSource::Default => unreachable!(),
            },
        });
    }
    let Some(global) = global else {
        return Ok(overrides);
    };
    let effective_typosquat = effective.posture.typosquat_guard();
    if let Some(config_typosquat) = global.get_typosquat_guard_mode()
        && config_typosquat != effective_typosquat
    {
        overrides.push(RuntimeOverride {
            control: lpm_cli_config::typosquat_config::TYPOSQUAT_GUARD_KEY.to_string(),
            value: config_typosquat.as_str().to_string(),
            source: "~/.lpm/config.toml typosquat-guard".to_string(),
        });
    }
    let effective_firewall = effective.posture.firewall_mode();
    if let Some(request_firewall) =
        lpm_cli_config::npm_firewall_config::runtime_request_mode(&global)?
        && request_firewall.mode() != effective_firewall
    {
        overrides.push(RuntimeOverride {
            control: lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_PATH.to_string(),
            value: request_firewall.mode().as_str().to_string(),
            source: request_firewall.source_label().to_string(),
        });
    }
    if let Some(request_policies) =
        crate::npm_firewall_runtime::runtime_policy_request(&global, effective)?
    {
        let changed = changed_policy_entries(
            &request_policies,
            &crate::npm_firewall_runtime::runtime_policy_profile(None, effective),
            &effective.posture.firewall_policy_profile(),
        );
        if !changed.is_empty() {
            overrides.push(RuntimeOverride {
                control: lpm_cli_config::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_PATH
                    .to_string(),
                value: changed,
                source: "~/.lpm/config.toml [firewall.npm.policies]".to_string(),
            });
        }
    }
    let requested_source_analysis =
        lpm_cli_config::source_analysis_config::read_install_time_source_analysis(&global)?;
    if requested_source_analysis != effective.posture.install_time_source_analysis() {
        overrides.push(RuntimeOverride {
            control: lpm_cli_config::source_analysis_config::INSTALL_TIME_SOURCE_ANALYSIS_KEY
                .to_string(),
            value: requested_source_analysis.to_string(),
            source: "~/.lpm/config.toml install-time-source-analysis".to_string(),
        });
    }
    let requested_socket_firewall = lpm_cli_config::socket_config::firewall_request(&global)?;
    let socket_firewall_source = match requested_socket_firewall.source {
        lpm_cli_config::socket_config::FirewallRequestSource::Env => {
            Some(lpm_cli_config::socket_config::FIREWALL_ENV)
        }
        lpm_cli_config::socket_config::FirewallRequestSource::Config => {
            Some("~/.lpm/config.toml [socket].firewall")
        }
        lpm_cli_config::socket_config::FirewallRequestSource::Default => None,
    };
    if let Some(source) = socket_firewall_source
        && requested_socket_firewall.enabled != effective.posture.socket_firewall()
    {
        overrides.push(RuntimeOverride {
            control: lpm_cli_config::socket_config::FIREWALL_SETTING.to_string(),
            value: requested_socket_firewall.enabled.to_string(),
            source: source.to_string(),
        });
    }
    let requested_trust_policy =
        lpm_cli_config::trust_policy_config::trust_policy_request(&global)?;
    if matches!(
        requested_trust_policy.source,
        lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config
    ) && requested_trust_policy.mode != effective.posture.trust_policy()
    {
        overrides.push(RuntimeOverride {
            control: lpm_cli_config::trust_policy_config::TRUST_POLICY_KEY.to_string(),
            value: requested_trust_policy.mode.as_str().to_string(),
            source: "~/.lpm/config.toml trust-policy".to_string(),
        });
    }
    let requested_ignore_after =
        lpm_cli_config::trust_policy_config::trust_policy_ignore_after_request(&global)?;
    if matches!(
        requested_ignore_after.source,
        lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config
    ) && requested_ignore_after.secs != effective.posture.trust_policy_ignore_after_secs()
    {
        overrides.push(RuntimeOverride {
            control: lpm_cli_config::trust_policy_config::TRUST_POLICY_IGNORE_AFTER_KEY.to_string(),
            value: lpm_cli_config::trust_policy_config::format_trust_policy_ignore_after(
                requested_ignore_after.secs,
            ),
            source: "~/.lpm/config.toml trust-policy-ignore-after-secs".to_string(),
        });
    }
    let configured_excludes =
        lpm_cli_config::trust_policy_config::read_trust_policy_excludes_strings(&global)?;
    let approved_excludes: std::collections::HashSet<&str> = effective
        .posture
        .trust_policy_exclude
        .iter()
        .map(String::as_str)
        .collect();
    let unapproved_excludes: Vec<String> = configured_excludes
        .into_iter()
        .filter(|selector| !approved_excludes.contains(selector.as_str()))
        .collect();
    if !unapproved_excludes.is_empty() {
        overrides.push(RuntimeOverride {
            control: lpm_cli_config::trust_policy_config::TRUST_POLICY_EXCLUDE_KEY.to_string(),
            value: unapproved_excludes.join(", "),
            source: "~/.lpm/config.toml trust-policy-exclude".to_string(),
        });
    }
    let requested_exotic_subdeps =
        lpm_cli_config::exotic_subdeps_config::exotic_subdeps_request(&global)?;
    if matches!(
        requested_exotic_subdeps.source,
        lpm_cli_config::exotic_subdeps_config::ExoticSubdepsRequestSource::Config
    ) && requested_exotic_subdeps.enabled != effective.posture.block_exotic_subdeps()
    {
        overrides.push(RuntimeOverride {
            control: lpm_cli_config::exotic_subdeps_config::BLOCK_EXOTIC_SUBDEPS_KEY.to_string(),
            value: requested_exotic_subdeps.enabled.to_string(),
            source: "~/.lpm/config.toml block-exotic-subdeps".to_string(),
        });
    }
    Ok(overrides)
}

/// The groups the table changes from what installs run without it, a
/// group it leaves out never counting as config's doing, that also differ
/// from the approved action.
fn changed_policy_entries(
    requested: &lpm_common::NpmFirewallPolicyProfile,
    tableless: &lpm_common::NpmFirewallPolicyProfile,
    approved: &lpm_common::NpmFirewallPolicyProfile,
) -> String {
    use lpm_cli_config::npm_firewall_config::policy_action;
    lpm_cli_config::npm_firewall_config::POLICY_KEYS
        .iter()
        .filter_map(|key| {
            let action = policy_action(requested, key)?;
            (Some(action) != policy_action(tableless, key)
                && Some(action) != policy_action(approved, key))
            .then(|| format!("{key}={}", action.as_str()))
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn resolve_trust_policy_status(effective: &EffectiveAuthorizedPosture) -> TrustPolicyStatus {
    let global = lpm_cli_config::global_config::GlobalConfig::load_checked().ok();
    let user_req = global
        .as_ref()
        .and_then(|g| lpm_cli_config::trust_policy_config::trust_policy_request(g).ok())
        .unwrap_or(lpm_cli_config::trust_policy_config::TrustPolicyRequest {
            mode: lpm_common::TrustPolicyMode::Off,
            source: lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Default,
        });
    let managed = effective.managed_floors.trust_policy;
    let approved = effective.approved_posture.trust_policy();
    let approved_stored = effective.approved_posture_source == PostureSourceKind::ApprovedStore;

    let (mode, source) = if let Some(managed_mode) = managed
        && !managed_mode.loosens(approved)
        && !managed_mode.loosens(user_req.mode)
    {
        (managed_mode, "managed")
    } else if approved.is_no_downgrade() {
        (approved, "approved")
    } else if user_req.mode.is_no_downgrade() {
        (user_req.mode, "user")
    } else if managed.is_some() {
        (lpm_common::TrustPolicyMode::Off, "managed")
    } else if matches!(
        user_req.source,
        lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config
    ) {
        (lpm_common::TrustPolicyMode::Off, "user")
    } else if approved_stored {
        (lpm_common::TrustPolicyMode::Off, "approved")
    } else {
        (lpm_common::TrustPolicyMode::Off, "default")
    };

    let user_ignore = global
        .as_ref()
        .and_then(|g| {
            lpm_cli_config::trust_policy_config::trust_policy_ignore_after_request(g).ok()
        })
        .unwrap_or(
            lpm_cli_config::trust_policy_config::TrustPolicyIgnoreAfterRequest {
                secs: None,
                source: lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Default,
            },
        );
    let floor_ignore = effective.posture.trust_policy_ignore_after_secs();
    let ignore_after_secs = if mode.is_no_downgrade() {
        let effective_ignore = match (floor_ignore, user_ignore.secs) {
            (None, _) => None,
            (Some(_), None)
                if matches!(
                    user_ignore.source,
                    lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config
                ) =>
            {
                None
            }
            (Some(floor), Some(user))
                if matches!(
                    user_ignore.source,
                    lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config
                ) =>
            {
                Some(floor.max(user))
            }
            (Some(floor), _) => Some(floor),
        };
        effective_ignore.unwrap_or(0)
    } else {
        floor_ignore.unwrap_or(0)
    };

    let exclude = if source == "managed" && mode.is_no_downgrade() {
        Vec::new()
    } else {
        effective.posture.trust_policy_exclude.clone()
    };

    TrustPolicyStatus {
        mode: mode.as_str().to_string(),
        source: source.to_string(),
        ignore_after_secs,
        exclude,
    }
}

pub fn load_security_status(
    project_dir: Option<&Path>,
    global: bool,
) -> Result<SecurityStatus, LpmError> {
    let effective = load_effective_authorized_posture()?;
    let active_runtime_overrides = active_runtime_overrides(&effective)?;
    let trust_policy = resolve_trust_policy_status(&effective);
    let (target, project_root, active_unlocks) = if global {
        (
            UnlockTargetKind::Global,
            Some(canonical_global_root()?),
            list_active_global_unlocks()?,
        )
    } else {
        match project_dir {
            Some(dir) => (
                UnlockTargetKind::Project,
                Some(canonical_project_root(dir)),
                list_active_project_unlocks(dir)?,
            ),
            None => (UnlockTargetKind::Project, None, list_active_unlocks()?),
        }
    };

    let firewall_bypass =
        super::firewall_bypass::load_firewall_bypass_status(&effective, project_dir, global);
    Ok(SecurityStatus {
        target,
        project_root,
        effective_floor: effective.posture.to_view(),
        floor_sources: effective.sources,
        trust_policy,
        approved_posture_path: effective.approved_posture_path,
        approved_posture_source: effective.approved_posture_source,
        managed_policy: effective.managed_policy,
        active_runtime_overrides,
        active_unlocks,
        firewall_bypass,
    })
}
