//! The client policy profile LPM Firewall applies to npm verdicts: an action
//! for each policy group, sent with every batch verdict request.

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NpmFirewallPolicyAction {
    Allow,
    Warn,
    Block,
}

impl NpmFirewallPolicyAction {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(Self::Allow),
            "warn" => Some(Self::Warn),
            "block" => Some(Self::Block),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

/// A key of [`NpmFirewallPolicyProfile`].
///
/// Most keys always carry an action. A key with a [`parent`](Self::parent)
/// is optional: left unset, it follows its parent, as the registry Worker
/// looks the group up through the same chain. Policy-block categories and
/// AI-confirmed malware types were all decided by
/// [`LpmAiConfirmedMalware`](Self::LpmAiConfirmedMalware) before they had
/// keys of their own, so a profile that sets none of them decides them as
/// before.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum NpmFirewallPolicyKey {
    TrustedPublicMaliciousAdvisories,
    LpmAiConfirmedMalware,
    LpmAiMalwareRemoteCodeExecution,
    LpmAiMalwareRemotePayloadExecution,
    LpmAiMalwareCredentialExfiltration,
    LpmAiMalwareDataExfiltration,
    LpmAiMalwareInstallHookAbuse,
    LpmAiMalwareProtestware,
    LpmAiMalwareCryptoMiner,
    LpmAiMalwareTyposquat,
    LpmAiMalwarePersistence,
    LpmAiMalwareDestructiveAction,
    LpmAiMalwareDependencyConfusion,
    LpmAiMalwareOther,
    LpmPolicyBlocks,
    LpmPolicyCredentialToPublisher,
    LpmPolicyUnreviewedCode,
    LpmPolicyActsForPublisher,
    LpmPolicySendsUserData,
    LpmPolicyReviewRule,
    LpmAiDependencyScriptPolicy,
    LpmAiAgentControlSurface,
    LpmAiTelemetry,
    LpmAiSuspicious,
    CriticalVulnerability,
}

impl NpmFirewallPolicyKey {
    /// Every key, each after its parent.
    pub const ALL: [Self; 25] = [
        Self::TrustedPublicMaliciousAdvisories,
        Self::LpmAiConfirmedMalware,
        Self::LpmAiMalwareRemoteCodeExecution,
        Self::LpmAiMalwareRemotePayloadExecution,
        Self::LpmAiMalwareCredentialExfiltration,
        Self::LpmAiMalwareDataExfiltration,
        Self::LpmAiMalwareInstallHookAbuse,
        Self::LpmAiMalwareProtestware,
        Self::LpmAiMalwareCryptoMiner,
        Self::LpmAiMalwareTyposquat,
        Self::LpmAiMalwarePersistence,
        Self::LpmAiMalwareDestructiveAction,
        Self::LpmAiMalwareDependencyConfusion,
        Self::LpmAiMalwareOther,
        Self::LpmPolicyBlocks,
        Self::LpmPolicyCredentialToPublisher,
        Self::LpmPolicyUnreviewedCode,
        Self::LpmPolicyActsForPublisher,
        Self::LpmPolicySendsUserData,
        Self::LpmPolicyReviewRule,
        Self::LpmAiDependencyScriptPolicy,
        Self::LpmAiAgentControlSurface,
        Self::LpmAiTelemetry,
        Self::LpmAiSuspicious,
        Self::CriticalVulnerability,
    ];

    /// The AI-confirmed malware types, which follow
    /// [`LpmAiConfirmedMalware`](Self::LpmAiConfirmedMalware).
    pub const AI_MALWARE_TYPES: [Self; 12] = [
        Self::LpmAiMalwareRemoteCodeExecution,
        Self::LpmAiMalwareRemotePayloadExecution,
        Self::LpmAiMalwareCredentialExfiltration,
        Self::LpmAiMalwareDataExfiltration,
        Self::LpmAiMalwareInstallHookAbuse,
        Self::LpmAiMalwareProtestware,
        Self::LpmAiMalwareCryptoMiner,
        Self::LpmAiMalwareTyposquat,
        Self::LpmAiMalwarePersistence,
        Self::LpmAiMalwareDestructiveAction,
        Self::LpmAiMalwareDependencyConfusion,
        Self::LpmAiMalwareOther,
    ];

    /// The policy-block categories, which follow
    /// [`LpmPolicyBlocks`](Self::LpmPolicyBlocks).
    pub const POLICY_BLOCK_CATEGORIES: [Self; 5] = [
        Self::LpmPolicyCredentialToPublisher,
        Self::LpmPolicyUnreviewedCode,
        Self::LpmPolicyActsForPublisher,
        Self::LpmPolicySendsUserData,
        Self::LpmPolicyReviewRule,
    ];

    /// The key's name in `[firewall.npm.policies]` and in verdict policy
    /// groups.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustedPublicMaliciousAdvisories => "trusted_public_malicious_advisories",
            Self::LpmAiConfirmedMalware => "lpm_ai_confirmed_malware",
            Self::LpmAiMalwareRemoteCodeExecution => "lpm_ai_malware_remote_code_execution",
            Self::LpmAiMalwareRemotePayloadExecution => "lpm_ai_malware_remote_payload_execution",
            Self::LpmAiMalwareCredentialExfiltration => "lpm_ai_malware_credential_exfiltration",
            Self::LpmAiMalwareDataExfiltration => "lpm_ai_malware_data_exfiltration",
            Self::LpmAiMalwareInstallHookAbuse => "lpm_ai_malware_install_hook_abuse",
            Self::LpmAiMalwareProtestware => "lpm_ai_malware_protestware",
            Self::LpmAiMalwareCryptoMiner => "lpm_ai_malware_crypto_miner",
            Self::LpmAiMalwareTyposquat => "lpm_ai_malware_typosquat",
            Self::LpmAiMalwarePersistence => "lpm_ai_malware_persistence",
            Self::LpmAiMalwareDestructiveAction => "lpm_ai_malware_destructive_action",
            Self::LpmAiMalwareDependencyConfusion => "lpm_ai_malware_dependency_confusion",
            Self::LpmAiMalwareOther => "lpm_ai_malware_other",
            Self::LpmPolicyBlocks => "lpm_policy_blocks",
            Self::LpmPolicyCredentialToPublisher => "lpm_policy_credential_to_publisher",
            Self::LpmPolicyUnreviewedCode => "lpm_policy_unreviewed_code",
            Self::LpmPolicyActsForPublisher => "lpm_policy_acts_for_publisher",
            Self::LpmPolicySendsUserData => "lpm_policy_sends_user_data",
            Self::LpmPolicyReviewRule => "lpm_policy_review_rule",
            Self::LpmAiDependencyScriptPolicy => "lpm_ai_dependency_script_policy",
            Self::LpmAiAgentControlSurface => "lpm_ai_agent_control_surface",
            Self::LpmAiTelemetry => "lpm_ai_telemetry",
            Self::LpmAiSuspicious => "lpm_ai_suspicious",
            Self::CriticalVulnerability => "critical_vulnerability",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.as_str() == raw)
    }

    /// The key an unset optional key follows; `None` for a key that always
    /// carries an action.
    pub const fn parent(self) -> Option<Self> {
        match self {
            Self::LpmAiMalwareRemoteCodeExecution
            | Self::LpmAiMalwareRemotePayloadExecution
            | Self::LpmAiMalwareCredentialExfiltration
            | Self::LpmAiMalwareDataExfiltration
            | Self::LpmAiMalwareInstallHookAbuse
            | Self::LpmAiMalwareProtestware
            | Self::LpmAiMalwareCryptoMiner
            | Self::LpmAiMalwareTyposquat
            | Self::LpmAiMalwarePersistence
            | Self::LpmAiMalwareDestructiveAction
            | Self::LpmAiMalwareDependencyConfusion
            | Self::LpmAiMalwareOther
            | Self::LpmPolicyBlocks => Some(Self::LpmAiConfirmedMalware),
            Self::LpmPolicyCredentialToPublisher
            | Self::LpmPolicyUnreviewedCode
            | Self::LpmPolicyActsForPublisher
            | Self::LpmPolicySendsUserData
            | Self::LpmPolicyReviewRule => Some(Self::LpmPolicyBlocks),
            Self::TrustedPublicMaliciousAdvisories
            | Self::LpmAiConfirmedMalware
            | Self::LpmAiDependencyScriptPolicy
            | Self::LpmAiAgentControlSurface
            | Self::LpmAiTelemetry
            | Self::LpmAiSuspicious
            | Self::CriticalVulnerability => None,
        }
    }

    #[inline]
    pub const fn is_optional(self) -> bool {
        self.parent().is_some()
    }
}

/// The action the client asks for in each policy group. A policy-block
/// category or malware type left unset is left out of the request, so the
/// registry decides it through its parent, as it decides it for a client
/// that predates these keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmFirewallPolicyProfile {
    pub trusted_public_malicious_advisories: NpmFirewallPolicyAction,
    pub lpm_ai_confirmed_malware: NpmFirewallPolicyAction,
    pub lpm_ai_dependency_script_policy: NpmFirewallPolicyAction,
    pub lpm_ai_agent_control_surface: NpmFirewallPolicyAction,
    pub lpm_ai_telemetry: NpmFirewallPolicyAction,
    pub lpm_ai_suspicious: NpmFirewallPolicyAction,
    pub critical_vulnerability: NpmFirewallPolicyAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_policy_blocks: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_policy_credential_to_publisher: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_policy_unreviewed_code: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_policy_acts_for_publisher: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_policy_sends_user_data: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_policy_review_rule: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_remote_code_execution: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_remote_payload_execution: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_credential_exfiltration: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_data_exfiltration: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_install_hook_abuse: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_protestware: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_crypto_miner: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_typosquat: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_persistence: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_destructive_action: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_dependency_confusion: Option<NpmFirewallPolicyAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lpm_ai_malware_other: Option<NpmFirewallPolicyAction>,
}

impl Default for NpmFirewallPolicyProfile {
    fn default() -> Self {
        Self {
            trusted_public_malicious_advisories: NpmFirewallPolicyAction::Block,
            lpm_ai_confirmed_malware: NpmFirewallPolicyAction::Block,
            lpm_ai_dependency_script_policy: NpmFirewallPolicyAction::Block,
            lpm_ai_agent_control_surface: NpmFirewallPolicyAction::Warn,
            lpm_ai_telemetry: NpmFirewallPolicyAction::Warn,
            lpm_ai_suspicious: NpmFirewallPolicyAction::Warn,
            critical_vulnerability: NpmFirewallPolicyAction::Warn,
            lpm_policy_blocks: None,
            lpm_policy_credential_to_publisher: None,
            lpm_policy_unreviewed_code: None,
            lpm_policy_acts_for_publisher: None,
            lpm_policy_sends_user_data: None,
            lpm_policy_review_rule: None,
            lpm_ai_malware_remote_code_execution: None,
            lpm_ai_malware_remote_payload_execution: None,
            lpm_ai_malware_credential_exfiltration: None,
            lpm_ai_malware_data_exfiltration: None,
            lpm_ai_malware_install_hook_abuse: None,
            lpm_ai_malware_protestware: None,
            lpm_ai_malware_crypto_miner: None,
            lpm_ai_malware_typosquat: None,
            lpm_ai_malware_persistence: None,
            lpm_ai_malware_destructive_action: None,
            lpm_ai_malware_dependency_confusion: None,
            lpm_ai_malware_other: None,
        }
    }
}

enum PolicySlot<'a> {
    Required(&'a mut NpmFirewallPolicyAction),
    Optional(&'a mut Option<NpmFirewallPolicyAction>),
}

impl NpmFirewallPolicyProfile {
    /// The action the profile sets for `key`, or `None` for an optional key
    /// it leaves to its parent.
    pub fn action(&self, key: NpmFirewallPolicyKey) -> Option<NpmFirewallPolicyAction> {
        use NpmFirewallPolicyKey as Key;
        match key {
            Key::TrustedPublicMaliciousAdvisories => Some(self.trusted_public_malicious_advisories),
            Key::LpmAiConfirmedMalware => Some(self.lpm_ai_confirmed_malware),
            Key::LpmAiDependencyScriptPolicy => Some(self.lpm_ai_dependency_script_policy),
            Key::LpmAiAgentControlSurface => Some(self.lpm_ai_agent_control_surface),
            Key::LpmAiTelemetry => Some(self.lpm_ai_telemetry),
            Key::LpmAiSuspicious => Some(self.lpm_ai_suspicious),
            Key::CriticalVulnerability => Some(self.critical_vulnerability),
            Key::LpmPolicyBlocks => self.lpm_policy_blocks,
            Key::LpmPolicyCredentialToPublisher => self.lpm_policy_credential_to_publisher,
            Key::LpmPolicyUnreviewedCode => self.lpm_policy_unreviewed_code,
            Key::LpmPolicyActsForPublisher => self.lpm_policy_acts_for_publisher,
            Key::LpmPolicySendsUserData => self.lpm_policy_sends_user_data,
            Key::LpmPolicyReviewRule => self.lpm_policy_review_rule,
            Key::LpmAiMalwareRemoteCodeExecution => self.lpm_ai_malware_remote_code_execution,
            Key::LpmAiMalwareRemotePayloadExecution => self.lpm_ai_malware_remote_payload_execution,
            Key::LpmAiMalwareCredentialExfiltration => self.lpm_ai_malware_credential_exfiltration,
            Key::LpmAiMalwareDataExfiltration => self.lpm_ai_malware_data_exfiltration,
            Key::LpmAiMalwareInstallHookAbuse => self.lpm_ai_malware_install_hook_abuse,
            Key::LpmAiMalwareProtestware => self.lpm_ai_malware_protestware,
            Key::LpmAiMalwareCryptoMiner => self.lpm_ai_malware_crypto_miner,
            Key::LpmAiMalwareTyposquat => self.lpm_ai_malware_typosquat,
            Key::LpmAiMalwarePersistence => self.lpm_ai_malware_persistence,
            Key::LpmAiMalwareDestructiveAction => self.lpm_ai_malware_destructive_action,
            Key::LpmAiMalwareDependencyConfusion => self.lpm_ai_malware_dependency_confusion,
            Key::LpmAiMalwareOther => self.lpm_ai_malware_other,
        }
    }

    /// The action the registry applies for `key`: the one the profile sets,
    /// or for an unset optional key its parent's.
    pub fn effective_action(&self, key: NpmFirewallPolicyKey) -> NpmFirewallPolicyAction {
        let mut current = key;
        loop {
            if let Some(action) = self.action(current) {
                return action;
            }
            current = current
                .parent()
                .expect("only an optional key can leave its action unset");
        }
    }

    pub fn set_action(&mut self, key: NpmFirewallPolicyKey, action: NpmFirewallPolicyAction) {
        match self.slot(key) {
            PolicySlot::Required(slot) => *slot = action,
            PolicySlot::Optional(slot) => *slot = Some(action),
        }
    }

    /// Leaves an optional key to its parent, or puts a required key back to
    /// its default action.
    pub fn clear_action(&mut self, key: NpmFirewallPolicyKey) {
        match self.slot(key) {
            PolicySlot::Required(slot) => {
                *slot = Self::default()
                    .action(key)
                    .expect("a required key always carries an action");
            }
            PolicySlot::Optional(slot) => *slot = None,
        }
    }

    /// This profile, changed as little as possible so that `target(key)` is
    /// the effective action of every key. A key keeps what it sets whenever
    /// that already yields its target, so a key that follows its parent
    /// keeps following it, and one set to its parent's action stays set. An
    /// optional key that has to change follows its parent where that yields
    /// its target, so retargeting never sets a category it can leave unset.
    #[must_use]
    pub fn with_effective_actions(
        mut self,
        mut target: impl FnMut(NpmFirewallPolicyKey) -> NpmFirewallPolicyAction,
    ) -> Self {
        for key in NpmFirewallPolicyKey::ALL {
            let wanted = target(key);
            if self.effective_action(key) == wanted {
                continue;
            }
            if key
                .parent()
                .is_some_and(|parent| self.effective_action(parent) == wanted)
            {
                self.clear_action(key);
            } else {
                self.set_action(key, wanted);
            }
        }
        self
    }

    fn slot(&mut self, key: NpmFirewallPolicyKey) -> PolicySlot<'_> {
        use NpmFirewallPolicyKey as Key;
        use PolicySlot::{Optional, Required};
        match key {
            Key::TrustedPublicMaliciousAdvisories => {
                Required(&mut self.trusted_public_malicious_advisories)
            }
            Key::LpmAiConfirmedMalware => Required(&mut self.lpm_ai_confirmed_malware),
            Key::LpmAiDependencyScriptPolicy => Required(&mut self.lpm_ai_dependency_script_policy),
            Key::LpmAiAgentControlSurface => Required(&mut self.lpm_ai_agent_control_surface),
            Key::LpmAiTelemetry => Required(&mut self.lpm_ai_telemetry),
            Key::LpmAiSuspicious => Required(&mut self.lpm_ai_suspicious),
            Key::CriticalVulnerability => Required(&mut self.critical_vulnerability),
            Key::LpmPolicyBlocks => Optional(&mut self.lpm_policy_blocks),
            Key::LpmPolicyCredentialToPublisher => {
                Optional(&mut self.lpm_policy_credential_to_publisher)
            }
            Key::LpmPolicyUnreviewedCode => Optional(&mut self.lpm_policy_unreviewed_code),
            Key::LpmPolicyActsForPublisher => Optional(&mut self.lpm_policy_acts_for_publisher),
            Key::LpmPolicySendsUserData => Optional(&mut self.lpm_policy_sends_user_data),
            Key::LpmPolicyReviewRule => Optional(&mut self.lpm_policy_review_rule),
            Key::LpmAiMalwareRemoteCodeExecution => {
                Optional(&mut self.lpm_ai_malware_remote_code_execution)
            }
            Key::LpmAiMalwareRemotePayloadExecution => {
                Optional(&mut self.lpm_ai_malware_remote_payload_execution)
            }
            Key::LpmAiMalwareCredentialExfiltration => {
                Optional(&mut self.lpm_ai_malware_credential_exfiltration)
            }
            Key::LpmAiMalwareDataExfiltration => {
                Optional(&mut self.lpm_ai_malware_data_exfiltration)
            }
            Key::LpmAiMalwareInstallHookAbuse => {
                Optional(&mut self.lpm_ai_malware_install_hook_abuse)
            }
            Key::LpmAiMalwareProtestware => Optional(&mut self.lpm_ai_malware_protestware),
            Key::LpmAiMalwareCryptoMiner => Optional(&mut self.lpm_ai_malware_crypto_miner),
            Key::LpmAiMalwareTyposquat => Optional(&mut self.lpm_ai_malware_typosquat),
            Key::LpmAiMalwarePersistence => Optional(&mut self.lpm_ai_malware_persistence),
            Key::LpmAiMalwareDestructiveAction => {
                Optional(&mut self.lpm_ai_malware_destructive_action)
            }
            Key::LpmAiMalwareDependencyConfusion => {
                Optional(&mut self.lpm_ai_malware_dependency_confusion)
            }
            Key::LpmAiMalwareOther => Optional(&mut self.lpm_ai_malware_other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use NpmFirewallPolicyAction::{Allow, Block, Warn};
    use NpmFirewallPolicyKey as Key;

    fn camel_case(snake: &str) -> String {
        let mut camel = String::with_capacity(snake.len());
        let mut upper_next = false;
        for character in snake.chars() {
            if character == '_' {
                upper_next = true;
            } else if upper_next {
                camel.extend(character.to_uppercase());
                upper_next = false;
            } else {
                camel.push(character);
            }
        }
        camel
    }

    fn every_key_set() -> NpmFirewallPolicyProfile {
        let mut profile = NpmFirewallPolicyProfile::default();
        for key in Key::ALL {
            profile.set_action(key, Allow);
        }
        profile
    }

    #[test]
    fn every_key_is_listed_once_and_after_its_parent() {
        for (index, key) in Key::ALL.into_iter().enumerate() {
            assert_eq!(
                Key::ALL.iter().filter(|other| **other == key).count(),
                1,
                "{key:?}"
            );
            if let Some(parent) = key.parent() {
                let parent_index = Key::ALL.iter().position(|other| *other == parent).unwrap();
                assert!(parent_index < index, "{key:?} comes before {parent:?}");
            }
        }
    }

    #[test]
    fn key_names_round_trip_through_parse() {
        for key in Key::ALL {
            assert_eq!(Key::parse(key.as_str()), Some(key));
        }
        assert_eq!(Key::parse("lpm_policy_future_rule"), None);
        assert_eq!(Key::parse("lpmAiConfirmedMalware"), None);
    }

    #[test]
    fn categories_follow_the_lookup_chains_the_registry_uses() {
        for key in Key::POLICY_BLOCK_CATEGORIES {
            assert_eq!(key.parent(), Some(Key::LpmPolicyBlocks), "{key:?}");
            assert!(key.as_str().starts_with("lpm_policy_"), "{key:?}");
        }
        assert_eq!(
            Key::LpmPolicyBlocks.parent(),
            Some(Key::LpmAiConfirmedMalware)
        );
        for key in Key::AI_MALWARE_TYPES {
            assert_eq!(key.parent(), Some(Key::LpmAiConfirmedMalware), "{key:?}");
            assert!(key.as_str().starts_with("lpm_ai_malware_"), "{key:?}");
        }
        let optional = Key::ALL.iter().filter(|key| key.is_optional()).count();
        assert_eq!(
            optional,
            Key::POLICY_BLOCK_CATEGORIES.len() + Key::AI_MALWARE_TYPES.len() + 1
        );
    }

    #[test]
    fn a_set_key_is_sent_under_the_camel_case_name_of_its_config_key() {
        let json = serde_json::to_value(every_key_set()).unwrap();
        let object = json.as_object().unwrap();

        assert_eq!(object.len(), Key::ALL.len());
        for key in Key::ALL {
            assert_eq!(
                object.get(&camel_case(key.as_str())),
                Some(&serde_json::json!("allow")),
                "{key:?}"
            );
        }
    }

    #[test]
    fn an_unset_category_follows_its_parent_chain() {
        let mut profile = NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: Warn,
            ..NpmFirewallPolicyProfile::default()
        };

        assert_eq!(profile.effective_action(Key::LpmAiMalwareTyposquat), Warn);
        assert_eq!(profile.effective_action(Key::LpmPolicyReviewRule), Warn);

        profile.set_action(Key::LpmPolicyBlocks, Allow);
        assert_eq!(profile.effective_action(Key::LpmPolicyReviewRule), Allow);
        assert_eq!(profile.effective_action(Key::LpmAiMalwareTyposquat), Warn);

        profile.set_action(Key::LpmPolicyReviewRule, Block);
        assert_eq!(profile.effective_action(Key::LpmPolicyReviewRule), Block);
        assert_eq!(profile.action(Key::LpmPolicyUnreviewedCode), None);
    }

    #[test]
    fn clearing_a_key_leaves_a_category_to_its_parent_and_resets_a_required_key() {
        let mut profile = every_key_set();

        profile.clear_action(Key::LpmPolicyBlocks);
        profile.clear_action(Key::LpmAiTelemetry);

        assert_eq!(profile.action(Key::LpmPolicyBlocks), None);
        assert_eq!(profile.effective_action(Key::LpmPolicyBlocks), Allow);
        assert_eq!(profile.action(Key::LpmAiTelemetry), Some(Warn));
    }

    #[test]
    fn retargeting_keeps_what_a_key_sets_when_it_already_yields_the_target() {
        let profile = NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: Allow,
            lpm_ai_malware_typosquat: Some(Allow),
            ..NpmFirewallPolicyProfile::default()
        };

        let unchanged = profile.with_effective_actions(|key| profile.effective_action(key));

        assert_eq!(unchanged, profile);
    }

    #[test]
    fn retargeting_a_parent_holds_a_following_category_at_its_own_target() {
        let profile = NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: Allow,
            ..NpmFirewallPolicyProfile::default()
        };

        let retargeted = profile.with_effective_actions(|key| match key {
            Key::LpmAiConfirmedMalware => Block,
            _ => profile.effective_action(key),
        });

        assert_eq!(retargeted.lpm_ai_confirmed_malware, Block);
        for key in Key::ALL.into_iter().filter(|key| key.is_optional()) {
            assert_eq!(retargeted.effective_action(key), Allow, "{key:?}");
        }
        assert_eq!(retargeted.lpm_policy_blocks, Some(Allow));
        assert_eq!(retargeted.lpm_policy_review_rule, None);
        assert_eq!(retargeted.lpm_ai_malware_typosquat, Some(Allow));
    }

    #[test]
    fn retargeting_leaves_a_category_to_its_parent_when_that_yields_the_target() {
        let profile = NpmFirewallPolicyProfile {
            lpm_policy_unreviewed_code: Some(Warn),
            lpm_ai_malware_typosquat: Some(Allow),
            ..NpmFirewallPolicyProfile::default()
        };

        let retargeted = profile.with_effective_actions(|key| match key {
            Key::LpmAiMalwareTyposquat => Warn,
            _ => NpmFirewallPolicyProfile::default().effective_action(key),
        });

        assert_eq!(retargeted.lpm_policy_unreviewed_code, None);
        assert_eq!(retargeted.lpm_ai_malware_typosquat, Some(Warn));
        assert_eq!(
            retargeted,
            NpmFirewallPolicyProfile {
                lpm_ai_malware_typosquat: Some(Warn),
                ..NpmFirewallPolicyProfile::default()
            }
        );
    }
}
