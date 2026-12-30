use super::prelude::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalScope {
    CooldownBypass,
    CooldownWindow,
    ProvenanceIgnoreDrift,
    ProvenanceUnverified,
    ScriptsTriage,
    ScriptsAllow,
    TrustBulkApprove,
    TrustScopeWiden,
    SandboxDefault,
    SandboxNone,
    SandboxAllowDegraded,
    CapabilityWiden,
    TyposquatDisable,
    FirewallDisable,
    SourceAnalysisDisable,
    SocketFirewallDisable,
    TrustPolicyDisable,
    ExoticSubdepsDisable,
    FloorEdit,
    PackageManagerDowngrade,
}

const ALL_APPROVAL_SCOPES: [ApprovalScope; 20] = [
    ApprovalScope::CooldownBypass,
    ApprovalScope::CooldownWindow,
    ApprovalScope::ProvenanceIgnoreDrift,
    ApprovalScope::ProvenanceUnverified,
    ApprovalScope::ScriptsTriage,
    ApprovalScope::ScriptsAllow,
    ApprovalScope::TrustBulkApprove,
    ApprovalScope::TrustScopeWiden,
    ApprovalScope::SandboxDefault,
    ApprovalScope::SandboxNone,
    ApprovalScope::SandboxAllowDegraded,
    ApprovalScope::CapabilityWiden,
    ApprovalScope::TyposquatDisable,
    ApprovalScope::FirewallDisable,
    ApprovalScope::SourceAnalysisDisable,
    ApprovalScope::SocketFirewallDisable,
    ApprovalScope::TrustPolicyDisable,
    ApprovalScope::ExoticSubdepsDisable,
    ApprovalScope::FloorEdit,
    ApprovalScope::PackageManagerDowngrade,
];

const DEFAULT_UNLOCK_SCOPES: [ApprovalScope; 15] = [
    ApprovalScope::CooldownBypass,
    ApprovalScope::CooldownWindow,
    ApprovalScope::ProvenanceIgnoreDrift,
    ApprovalScope::ProvenanceUnverified,
    ApprovalScope::ScriptsTriage,
    ApprovalScope::ScriptsAllow,
    ApprovalScope::SandboxDefault,
    ApprovalScope::SandboxNone,
    ApprovalScope::SandboxAllowDegraded,
    ApprovalScope::TyposquatDisable,
    ApprovalScope::FirewallDisable,
    ApprovalScope::SourceAnalysisDisable,
    ApprovalScope::SocketFirewallDisable,
    ApprovalScope::TrustPolicyDisable,
    ApprovalScope::ExoticSubdepsDisable,
];

impl ApprovalScope {
    pub fn all_scopes() -> &'static [Self] {
        &ALL_APPROVAL_SCOPES
    }

    pub fn default_unlock_scopes() -> &'static [Self] {
        &DEFAULT_UNLOCK_SCOPES
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::CooldownBypass => "cooldown-bypass",
            Self::CooldownWindow => "cooldown-window",
            Self::ProvenanceIgnoreDrift => "provenance-ignore-drift",
            Self::ProvenanceUnverified => "provenance-unverified",
            Self::ScriptsTriage => "scripts-triage",
            Self::ScriptsAllow => "scripts-allow",
            Self::TrustBulkApprove => "trust-bulk-approve",
            Self::TrustScopeWiden => "trust-scope-widen",
            Self::SandboxDefault => "sandbox-default",
            Self::SandboxNone => "sandbox-none",
            Self::SandboxAllowDegraded => "sandbox-allow-degraded",
            Self::CapabilityWiden => "capability-widen",
            Self::TyposquatDisable => "typosquat-disable",
            Self::FirewallDisable => "firewall-disable",
            Self::SourceAnalysisDisable => "source-analysis-disable",
            Self::SocketFirewallDisable => "socket-firewall-disable",
            Self::TrustPolicyDisable => "trust-policy-disable",
            Self::ExoticSubdepsDisable => "exotic-subdeps-disable",
            Self::FloorEdit => "floor-edit",
            Self::PackageManagerDowngrade => "package-manager-downgrade",
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalSource {
    CliFlag,
    EnvVar,
    ConfigAndEnv,
    ProjectConfig,
    GlobalConfig,
    ConfigMutation,
    SecurityCommand,
    ApproveScripts,
}

impl ApprovalSource {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::CliFlag => "cli-flag",
            Self::EnvVar => "env-var",
            Self::ConfigAndEnv => "config-and-env",
            Self::ProjectConfig => "project-config",
            Self::GlobalConfig => "global-config",
            Self::ConfigMutation => "config-mutation",
            Self::SecurityCommand => "security-command",
            Self::ApproveScripts => "approve-scripts",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizedPosture {
    pub schema_version: u32,
    pub updated_at: Timestamp,
    pub script_policy: String,
    pub minimum_release_age_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub minimum_release_age_exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub minimum_release_age_allow_unverifiable_registries: Vec<String>,
    #[serde(default = "default_release_age_policy_string")]
    pub release_age_policy: String,
    pub sandbox_mode: String,
    pub sandbox_allow_degraded: bool,
    pub sigstore_verify: String,
    #[serde(default = "default_typosquat_guard_string")]
    pub typosquat_guard: String,
    #[serde(default = "default_firewall_mode_string")]
    pub firewall_mode: String,
    /// Approved `[firewall.npm.policies]` actions that differ from the default
    /// profile, keyed by policy group.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub firewall_policies: BTreeMap<String, String>,
    #[serde(default = "default_install_time_source_analysis")]
    pub install_time_source_analysis: bool,
    #[serde(default)]
    pub socket_firewall: bool,
    #[serde(default = "default_trust_policy_string")]
    pub trust_policy: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust_policy_exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_policy_ignore_after_secs: Option<u64>,
    #[serde(default = "default_block_exotic_subdeps")]
    pub block_exotic_subdeps: bool,
    /// Preserves security posture fields written by newer LPM releases so a
    /// round-trip through an older binary cannot silently strip them.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_fields: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuthorizedPostureView {
    pub script_policy: String,
    pub minimum_release_age_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub minimum_release_age_exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub minimum_release_age_allow_unverifiable_registries: Vec<String>,
    pub release_age_policy: String,
    pub sandbox_mode: String,
    pub sandbox_allow_degraded: bool,
    pub sigstore_verify: String,
    pub typosquat_guard: String,
    pub firewall_mode: String,
    pub firewall_policies: BTreeMap<String, String>,
    pub install_time_source_analysis: bool,
    pub socket_firewall: bool,
    pub trust_policy: String,
    pub trust_policy_ignore_after_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust_policy_exclude: Vec<String>,
    pub block_exotic_subdeps: bool,
}

fn default_release_age_policy_string() -> String {
    ReleaseAgePolicy::Direct.as_str().to_string()
}

fn default_typosquat_guard_string() -> String {
    lpm_cli_config::typosquat_config::TyposquatGuardSelection::Default
        .as_str()
        .to_string()
}

fn default_firewall_mode_string() -> String {
    lpm_cli_config::npm_firewall_config::NpmFirewallMode::Off
        .as_str()
        .to_string()
}

fn default_install_time_source_analysis() -> bool {
    lpm_cli_config::source_analysis_config::DEFAULT_INSTALL_TIME_SOURCE_ANALYSIS
}

fn default_trust_policy_string() -> String {
    lpm_cli_config::trust_policy_config::DEFAULT_TRUST_POLICY
        .as_str()
        .to_string()
}

fn default_block_exotic_subdeps() -> bool {
    lpm_cli_config::exotic_subdeps_config::DEFAULT_BLOCK_EXOTIC_SUBDEPS
}

impl Default for AuthorizedPosture {
    fn default() -> Self {
        Self {
            schema_version: APPROVED_POSTURE_SCHEMA_VERSION,
            updated_at: Timestamp::now(),
            script_policy: ScriptPolicy::default().as_str().to_string(),
            minimum_release_age_secs: DEFAULT_MIN_RELEASE_AGE_SECS,
            minimum_release_age_exclude: Vec::new(),
            minimum_release_age_allow_unverifiable_registries: Vec::new(),
            release_age_policy: default_release_age_policy_string(),
            sandbox_mode: ResolvedSandboxMode::Default.as_str().to_string(),
            sandbox_allow_degraded: false,
            sigstore_verify: "deny".to_string(),
            typosquat_guard: default_typosquat_guard_string(),
            firewall_mode: default_firewall_mode_string(),
            firewall_policies: BTreeMap::new(),
            install_time_source_analysis: default_install_time_source_analysis(),
            socket_firewall: lpm_cli_config::socket_config::DEFAULT_FIREWALL,
            trust_policy: default_trust_policy_string(),
            trust_policy_exclude: Vec::new(),
            trust_policy_ignore_after_secs: None,
            block_exotic_subdeps: default_block_exotic_subdeps(),
            extra_fields: BTreeMap::new(),
        }
    }
}

impl AuthorizedPosture {
    pub fn script_policy(&self) -> ScriptPolicy {
        ScriptPolicy::parse(&self.script_policy).unwrap_or_default()
    }

    pub fn minimum_release_age_secs(&self) -> u64 {
        self.minimum_release_age_secs
    }

    pub fn release_age_policy(&self) -> ReleaseAgePolicy {
        ReleaseAgePolicy::parse("approved release-age-policy", &self.release_age_policy)
            .unwrap_or_default()
    }

    pub fn sandbox_mode(&self) -> ResolvedSandboxMode {
        ResolvedSandboxMode::parse_for_security_floor(&self.sandbox_mode)
            .unwrap_or(ResolvedSandboxMode::Default)
    }

    pub fn sandbox_allow_degraded(&self) -> bool {
        self.sandbox_allow_degraded
    }

    pub fn sigstore_verify(&self) -> EnforceMode {
        match self.sigstore_verify.as_str() {
            "off" => EnforceMode::Off,
            "warn" => EnforceMode::Warn,
            _ => EnforceMode::Deny,
        }
    }

    pub fn typosquat_guard(&self) -> lpm_cli_config::typosquat_config::TyposquatGuardSelection {
        lpm_cli_config::typosquat_config::TyposquatGuardSelection::parse(&self.typosquat_guard)
            .unwrap_or(lpm_cli_config::typosquat_config::TyposquatGuardSelection::Default)
    }

    pub fn firewall_mode(&self) -> lpm_cli_config::npm_firewall_config::NpmFirewallMode {
        lpm_cli_config::npm_firewall_config::NpmFirewallMode::parse(&self.firewall_mode)
            .unwrap_or_default()
    }

    pub fn firewall_policy_profile(&self) -> lpm_common::NpmFirewallPolicyProfile {
        lpm_cli_config::npm_firewall_config::policy_profile_from_overrides(&self.firewall_policies)
    }

    pub fn install_time_source_analysis(&self) -> bool {
        self.install_time_source_analysis
    }

    pub fn socket_firewall(&self) -> bool {
        self.socket_firewall
    }

    pub fn trust_policy(&self) -> lpm_common::TrustPolicyMode {
        lpm_common::TrustPolicyMode::parse(&self.trust_policy)
            .unwrap_or(lpm_common::TrustPolicyMode::NoDowngrade)
    }

    pub fn trust_policy_ignore_after_secs(&self) -> Option<u64> {
        self.trust_policy_ignore_after_secs.filter(|&v| v > 0)
    }

    pub fn block_exotic_subdeps(&self) -> bool {
        self.block_exotic_subdeps
    }

    pub fn to_view(&self) -> AuthorizedPostureView {
        AuthorizedPostureView {
            script_policy: self.script_policy.clone(),
            minimum_release_age_secs: self.minimum_release_age_secs,
            minimum_release_age_exclude: self.minimum_release_age_exclude.clone(),
            minimum_release_age_allow_unverifiable_registries: self
                .minimum_release_age_allow_unverifiable_registries
                .clone(),
            release_age_policy: self.release_age_policy.clone(),
            sandbox_mode: self.sandbox_mode.clone(),
            sandbox_allow_degraded: self.sandbox_allow_degraded,
            sigstore_verify: self.sigstore_verify.clone(),
            typosquat_guard: self.typosquat_guard().as_str().to_string(),
            firewall_mode: self.firewall_mode().as_str().to_string(),
            firewall_policies: lpm_cli_config::npm_firewall_config::policy_profile_entries(
                &self.firewall_policy_profile(),
            ),
            install_time_source_analysis: self.install_time_source_analysis,
            socket_firewall: self.socket_firewall,
            trust_policy: self.trust_policy().as_str().to_string(),
            trust_policy_ignore_after_secs: self.trust_policy_ignore_after_secs().unwrap_or(0),
            trust_policy_exclude: self.trust_policy_exclude.clone(),
            block_exotic_subdeps: self.block_exotic_subdeps,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PostureSourceKind {
    BuiltinDefault,
    ApprovedStore,
    ManagedPolicy,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EffectivePostureSources {
    pub script_policy: PostureSourceKind,
    pub minimum_release_age_secs: PostureSourceKind,
    pub release_age_policy: PostureSourceKind,
    pub sandbox_mode: PostureSourceKind,
    pub sandbox_allow_degraded: PostureSourceKind,
    pub sigstore_verify: PostureSourceKind,
    pub typosquat_guard: PostureSourceKind,
    pub firewall_mode: PostureSourceKind,
    pub firewall_policies: PostureSourceKind,
    pub install_time_source_analysis: PostureSourceKind,
    pub socket_firewall: PostureSourceKind,
    pub trust_policy: PostureSourceKind,
    pub trust_policy_ignore_after_secs: PostureSourceKind,
    pub block_exotic_subdeps: PostureSourceKind,
}

impl EffectivePostureSources {
    pub(super) fn new(base: PostureSourceKind) -> Self {
        Self {
            script_policy: base,
            minimum_release_age_secs: base,
            release_age_policy: base,
            sandbox_mode: base,
            sandbox_allow_degraded: base,
            sigstore_verify: base,
            typosquat_guard: base,
            firewall_mode: base,
            firewall_policies: base,
            install_time_source_analysis: base,
            socket_firewall: base,
            trust_policy: base,
            trust_policy_ignore_after_secs: base,
            block_exotic_subdeps: base,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityWarning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedPolicyWarning {
    pub code: String,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub did_you_mean: Option<String>,
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedTyposquatAllow {
    pub package: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub similar_to: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedPolicyFloors {
    pub script_policy: Option<ScriptPolicy>,
    pub minimum_release_age_secs: Option<u64>,
    pub minimum_release_age_exclude: Vec<String>,
    pub minimum_release_age_allow_unverifiable_registries: Vec<String>,
    pub release_age_policy: Option<ReleaseAgePolicy>,
    pub sandbox_mode: Option<ResolvedSandboxMode>,
    pub sandbox_allow_degraded: Option<bool>,
    pub sigstore_verify: Option<EnforceMode>,
    pub typosquat_guard: Option<lpm_cli_config::typosquat_config::TyposquatGuardSelection>,
    pub typosquat_allow: Vec<ManagedTyposquatAllow>,
    pub firewall_mode: Option<lpm_cli_config::npm_firewall_config::NpmFirewallMode>,
    pub firewall_policies: Option<lpm_common::NpmFirewallPolicyProfile>,
    pub install_time_source_analysis: Option<bool>,
    pub socket_firewall: Option<bool>,
    pub trust_policy: Option<lpm_common::TrustPolicyMode>,
    pub trust_policy_ignore_after_secs: Option<Option<u64>>,
    pub block_exotic_subdeps: Option<bool>,
    pub package_import_method: Option<lpm_common::PackageImportMethod>,
}

impl ManagedPolicyFloors {
    /// Whether the managed policy actively governs release-age cooldown
    /// (either via a positive managed release age or via managed
    /// `release-age-policy = "strict"` alongside any active cooldown age > 0).
    pub fn cooldown_is_active(&self, active_age_secs: u64) -> bool {
        self.minimum_release_age_secs.is_some_and(|secs| secs > 0)
            || (self.release_age_policy == Some(ReleaseAgePolicy::Strict) && active_age_secs > 0)
    }

    /// Whether the managed policy owns the npm firewall regardless of whether
    /// local approved posture enforces a stricter mode.
    pub fn owns_firewall(&self) -> bool {
        self.firewall_mode
            .is_some_and(|mode| mode != lpm_cli_config::npm_firewall_config::NpmFirewallMode::Off)
            || self.firewall_policies.is_some()
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ManagedPolicyStatus {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enforced_controls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<ManagedPolicyWarning>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ManagedProtectionStatus {
    pub path: String,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_policy: Option<ManagedPolicyStatus>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ManagedProtectionChange {
    Enabled,
    Disabled,
    Unchanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum ManagedProtectionAction {
    EnableMonitor,
    EnableEnforce,
    Disable,
}

impl ManagedProtectionAction {
    #[cfg(any(unix, windows))]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnableMonitor => "enable-monitor",
            Self::EnableEnforce => "enable-enforce",
            Self::Disable => "disable",
        }
    }
}

impl ManagedProtectionChange {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Unchanged => "unchanged",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ManagedProtectionReport {
    pub change: ManagedProtectionChange,
    pub status: ManagedProtectionStatus,
    /// Where a policy, or its directory, that LPM never applied was moved
    /// to make way (on Windows, where any user can make one first).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub set_aside: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EffectiveAuthorizedPosture {
    pub posture: AuthorizedPosture,
    pub sources: EffectivePostureSources,
    pub approved_posture_path: String,
    pub approved_posture_source: PostureSourceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_policy: Option<ManagedPolicyStatus>,
    /// The managed policy's `[firewall].bypass` and `bypass-malware` lists.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub managed_firewall_bypass: Vec<ManagedFirewallBypass>,
    /// Minimum LPM version required by managed security policy (`min-lpm-version`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_min_lpm_version: Option<String>,
    #[serde(skip)]
    pub approved_posture: AuthorizedPosture,
    #[serde(skip)]
    pub managed_floors: ManagedPolicyFloors,
}

/// One entry of the managed policy's `[firewall].bypass` or
/// `[firewall].bypass-malware` list.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ManagedFirewallBypass {
    pub spec: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub covers_malware: bool,
}

/// The LPM Firewall bypass rules `lpm security status` reports.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FirewallBypassStatus {
    /// Whether rules added with `lpm firewall bypass add` apply here.
    pub local_rules_apply: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inactive_reason: Option<String>,
    /// The unexpired local rules that apply to the status target: those for
    /// every project, and the project's own.
    #[serde(serialize_with = "crate::firewall_bypass::serialize_rules")]
    pub rules: Vec<crate::firewall_bypass::FirewallBypassRule>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "crate::firewall_bypass::serialize_managed_rules"
    )]
    pub managed_rules: Vec<ManagedFirewallBypass>,
    /// Why the local rule store couldn't be read, when it couldn't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TrustPolicyStatus {
    pub mode: String,
    pub source: String,
    pub ignore_after_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SecurityStatus {
    pub target: UnlockTargetKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_root: Option<String>,
    pub effective_floor: AuthorizedPostureView,
    pub floor_sources: EffectivePostureSources,
    pub trust_policy: TrustPolicyStatus,
    pub approved_posture_path: String,
    pub approved_posture_source: PostureSourceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_policy: Option<ManagedPolicyStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_runtime_overrides: Vec<RuntimeOverride>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_unlocks: Vec<UnlockGrant>,
    pub firewall_bypass: FirewallBypassStatus,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct QuarantinedSecurityState {
    pub original_path: String,
    pub quarantine_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SecurityRepairReport {
    pub security_dir: String,
    pub quarantined: Vec<QuarantinedSecurityState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ManagedPolicy {
    pub(super) status: ManagedPolicyStatus,
    pub(super) script_policy: Option<ScriptPolicy>,
    pub(super) minimum_release_age_secs: Option<u64>,
    pub(super) minimum_release_age_exclude: Vec<String>,
    pub(super) minimum_release_age_allow_unverifiable_registries: Vec<String>,
    pub(super) release_age_policy: Option<ReleaseAgePolicy>,
    pub(super) sandbox_mode: Option<ResolvedSandboxMode>,
    pub(super) sandbox_allow_degraded: Option<bool>,
    pub(super) sigstore_verify: Option<EnforceMode>,
    pub(super) typosquat_guard: Option<lpm_cli_config::typosquat_config::TyposquatGuardSelection>,
    pub(super) typosquat_allow: Vec<ManagedTyposquatAllow>,
    pub(super) firewall_mode: Option<lpm_cli_config::npm_firewall_config::NpmFirewallMode>,
    pub(super) firewall_policies: Option<lpm_common::NpmFirewallPolicyProfile>,
    pub(super) firewall_bypass: Vec<ManagedFirewallBypass>,
    pub(super) install_time_source_analysis: Option<bool>,
    pub(super) socket_firewall: Option<bool>,
    pub(super) trust_policy: Option<lpm_common::TrustPolicyMode>,
    /// `Some(None)` means the managed policy explicitly sets `0` (enforce on all ages).
    pub(super) trust_policy_ignore_after_secs: Option<Option<u64>>,
    pub(super) block_exotic_subdeps: Option<bool>,
    pub(super) package_import_method: Option<lpm_common::PackageImportMethod>,
    pub(super) min_lpm_version: Option<lpm_semver::Version>,
    pub(super) allow_file_key_storage: Option<bool>,
    pub(super) trust_committed_approvals: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct UnlockLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_release_age_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum UnlockTargetKind {
    #[default]
    Project,
    Global,
}

impl UnlockTargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Global => "global",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnlockGrant {
    pub schema_version: u32,
    pub id: String,
    #[serde(default)]
    pub target: UnlockTargetKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_root: Option<String>,
    pub scopes: Vec<ApprovalScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    #[serde(default)]
    pub limits: UnlockLimits,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub issuer: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UnlockRevocation {
    pub id: String,
    pub target: UnlockTargetKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_root: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_scopes: Vec<ApprovalScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remaining_scopes: Vec<ApprovalScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone)]
pub(super) struct StoredUnlockGrant {
    pub(super) path: PathBuf,
    pub(super) grant: UnlockGrant,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RuntimeOverride {
    pub control: String,
    pub value: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct ApprovedProjectPolicyState {
    pub schema_version: u32,
    pub updated_at: Timestamp,
    pub project_root: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_dependencies: BTreeMap<String, crate::trust_snapshot::SnapshotEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability_request_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct ApprovedGlobalTrustState {
    pub schema_version: u32,
    pub updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_dependencies: BTreeMap<String, lpm_global::TrustedDependencyBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct AuditEvent {
    pub schema_version: u32,
    pub occurred_at: Timestamp,
    pub event: String,
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_root: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlock_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct AuditHead {
    pub schema_version: u32,
    pub updated_at: Timestamp,
    pub last_entry_hash: String,
    pub entry_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SignedAuditEnvelope {
    pub(super) payload: AuditEvent,
    pub(super) previous_entry_hash: Option<String>,
    pub(super) entry_hash: String,
    pub(super) signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SignedEnvelope<T> {
    pub(super) payload: T,
    pub(super) signature: String,
}
