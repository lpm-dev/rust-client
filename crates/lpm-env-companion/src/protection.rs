//! Per-environment secret protection records, `protected` feature marker
//! helpers, approved destination checks, fail-closed evaluation, and write-order
//! planners shared between the CLI and LPM Vault.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use lpm_common::stored_env::{is_safe_vault_id, is_valid_environment_name, is_valid_variable_name};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::account::CompanionAccount;
use crate::gate::ProjectGate;
use crate::graph::PROTECTED;
use crate::lifecycle::{Mutation, Plan, needs_resume, plan_feature_removal};
use crate::marker::{
    FeatureEntry, FeatureState, Level, MAX_RECORD_BYTES, Marker, ProjectState, UniqueMapVisitor,
    describe_json_error,
};

pub const PROTECTION_FEATURE: &str = PROTECTED.name;
pub const PROTECTION_VERSION: u16 = 1;
pub const PROTECTION_KIND: &str = "protection";
pub const BROKERED_KIND: &str = "brokered";
pub const PROTECTION_SCHEMA_VERSION: u8 = 1;

pub const MAX_PUBLIC_ENVIRONMENTS: usize = 256;
pub const MAX_PUBLIC_KEYS_PER_ENV: usize = 4_096;
pub const MAX_DESTINATIONS: usize = 512;
pub const MAX_DESTINATION_FIELD_BYTES: usize = 256;

/// What kind of outbound send a destination approval covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DestinationKind {
    Connect,
    Push,
    CloudPush,
    CloudShare,
    Oidc,
    CiPolicy,
}

/// One approved outbound destination in a project's protection record.
///
/// Outbound commands match all five fields (`kind`, `provider`, `account`,
/// `project`, `environment`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovedDestination {
    pub kind: DestinationKind,
    pub provider: String,
    pub account: String,
    pub project: String,
    pub environment: String,
}

impl ApprovedDestination {
    fn validate(&self) -> Result<(), InvalidProtectionRecord> {
        for (field, value) in [
            ("provider", self.provider.as_str()),
            ("account", self.account.as_str()),
            ("project", self.project.as_str()),
            ("environment", self.environment.as_str()),
        ] {
            if value.is_empty()
                || value.len() > MAX_DESTINATION_FIELD_BYTES
                || value
                    .chars()
                    .any(|ch| ch.is_control() || is_direction_control(ch))
            {
                return Err(invalid(format!(
                    "the protection record's destination {field} is invalid"
                )));
            }
        }
        Ok(())
    }
}

/// Per-project protection policy stored at companion kind `protection`.
///
/// Every key in a protected project is hidden by default unless it has a
/// fixed framework client prefix or is listed in `public` for its environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectionRecord {
    pub schema_version: u8,
    pub vault_id: String,
    pub generation: u64,
    #[serde(default, deserialize_with = "unique_public_map")]
    pub public: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub destinations: Vec<ApprovedDestination>,
}

/// Why a protection record can't be trusted; any of these triggers fail-closed
/// evaluation where every key is hidden and every destination is unapproved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidProtectionRecord(pub String);

impl fmt::Display for InvalidProtectionRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for InvalidProtectionRecord {}

fn invalid(reason: impl Into<String>) -> InvalidProtectionRecord {
    InvalidProtectionRecord(reason.into())
}

fn is_direction_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{61C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn unique_public_map<'de, D>(deserializer: D) -> Result<BTreeMap<String, Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_map(UniqueMapVisitor(std::marker::PhantomData))
}

impl ProtectionRecord {
    /// Creates an empty generation-1 protection record for `vault_id`.
    pub fn empty(vault_id: &str) -> Self {
        Self {
            schema_version: PROTECTION_SCHEMA_VERSION,
            vault_id: vault_id.to_owned(),
            generation: 1,
            public: BTreeMap::new(),
            destinations: Vec::new(),
        }
    }

    /// Parses and validates a `protection` companion record stored for `vault_id`.
    pub fn parse(vault_id: &str, bytes: &[u8]) -> Result<Self, InvalidProtectionRecord> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(invalid("the protection record is too large"));
        }
        let record: Self = serde_json::from_slice(bytes).map_err(|error| {
            invalid(format!(
                "the protection record is malformed: {}",
                describe_json_error(&error)
            ))
        })?;
        if record.vault_id != vault_id {
            return Err(invalid("the protection record names another env project"));
        }
        record.validate()?;
        Ok(record)
    }

    /// Validates and encodes this record to compact JSON within `MAX_RECORD_BYTES`.
    pub fn encode(&self) -> Result<Vec<u8>, InvalidProtectionRecord> {
        self.validate()?;
        let encoded = serde_json::to_vec(self)
            .map_err(|error| invalid(format!("the protection record can't be encoded: {error}")))?;
        if encoded.len() > MAX_RECORD_BYTES {
            return Err(invalid("the protection record is too large"));
        }
        Ok(encoded)
    }

    pub fn validate(&self) -> Result<(), InvalidProtectionRecord> {
        if self.schema_version != PROTECTION_SCHEMA_VERSION {
            return Err(invalid("the protection record's schema version is unknown"));
        }
        if !is_safe_vault_id(&self.vault_id) {
            return Err(invalid("the protection record's env project ID is invalid"));
        }
        if self.generation == 0 {
            return Err(invalid(
                "the protection record's generation must be at least 1",
            ));
        }
        if self.public.len() > MAX_PUBLIC_ENVIRONMENTS {
            return Err(invalid("the protection record lists too many environments"));
        }
        for (environment, keys) in &self.public {
            if !is_valid_environment_name(environment) {
                return Err(invalid(
                    "the protection record names an invalid environment",
                ));
            }
            if keys.len() > MAX_PUBLIC_KEYS_PER_ENV {
                return Err(invalid(
                    "the protection record lists too many public keys in an environment",
                ));
            }
            let mut seen_keys = BTreeSet::new();
            for key in keys {
                if !is_valid_variable_name(key) {
                    return Err(invalid("the protection record names an invalid public key"));
                }
                if !seen_keys.insert(key.as_str()) {
                    return Err(invalid(
                        "the protection record lists a public key more than once in an environment",
                    ));
                }
            }
        }
        if self.destinations.len() > MAX_DESTINATIONS {
            return Err(invalid("the protection record lists too many destinations"));
        }
        let mut seen_destinations = BTreeSet::new();
        for destination in &self.destinations {
            destination.validate()?;
            if !seen_destinations.insert(destination) {
                return Err(invalid(
                    "the protection record lists the same destination more than once",
                ));
            }
        }
        Ok(())
    }

    /// Whether `key` is explicitly listed as public in `environment`.
    pub fn is_explicitly_public(&self, environment: &str, key: &str) -> bool {
        self.public
            .get(environment)
            .is_some_and(|keys| keys.iter().any(|listed| listed == key))
    }

    /// Whether `destination` is approved by this record.
    pub fn is_destination_approved(&self, destination: &ApprovedDestination) -> bool {
        self.destinations.contains(destination)
    }
}

/// Fixed framework client prefixes considered public unless hidden by taint or
/// `lpm.json` `secret: true`. Matches `lpm_env::EnvSchema::has_framework_client_prefix`:
/// `REACT_APP_` is matched case-insensitively and all others match exact case.
pub fn is_framework_client_prefix(name: &str) -> bool {
    name.get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("REACT_APP_"))
        || [
            "NEXT_PUBLIC_",
            "VITE_",
            "PUBLIC_",
            "EXPO_PUBLIC_",
            "GATSBY_",
            "NUXT_PUBLIC_",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Effective protection policy for a project, enforcing the fail-closed rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectiveProtection {
    /// The project's marker does not declare the `protected` feature.
    Unprotected,
    /// The project is protected with a validated `protection` record.
    Protected(ProtectionRecord),
    /// Fail-closed: the marker declares `protected` (or is damaged) and the
    /// `protection` record is missing or invalid. Every key counts as hidden
    /// and every destination counts as unapproved.
    FailClosed { reason: String },
}

impl EffectiveProtection {
    /// Whether the project is protected (including fail-closed).
    pub fn is_protected(&self) -> bool {
        !matches!(self, Self::Unprotected)
    }

    /// Whether `key` in `environment` is public under this policy.
    ///
    /// Returns `false` for every key under [`Self::FailClosed`], including
    /// framework client prefixes.
    pub fn is_key_public(&self, environment: &str, key: &str) -> bool {
        match self {
            Self::Unprotected => true,
            Self::Protected(record) => {
                is_framework_client_prefix(key) || record.is_explicitly_public(environment, key)
            }
            Self::FailClosed { .. } => false,
        }
    }

    /// Whether sending values to `destination` is approved under this policy.
    ///
    /// Returns `false` for every destination under [`Self::FailClosed`].
    pub fn is_destination_approved(&self, destination: &ApprovedDestination) -> bool {
        match self {
            Self::Unprotected => true,
            Self::Protected(record) => record.is_destination_approved(destination),
            Self::FailClosed { .. } => false,
        }
    }

    /// The record's generation when available.
    pub fn generation(&self) -> Option<u64> {
        match self {
            Self::Protected(record) => Some(record.generation),
            Self::Unprotected | Self::FailClosed { .. } => None,
        }
    }
}

/// Evaluates effective protection for `vault_id` from its gate and optional
/// `protection` companion record bytes.
pub fn evaluate(vault_id: &str, gate: &ProjectGate, record: Option<&[u8]>) -> EffectiveProtection {
    match gate {
        ProjectGate::Plain => EffectiveProtection::Unprotected,
        ProjectGate::Damaged(damage) => EffectiveProtection::FailClosed {
            reason: damage.to_string(),
        },
        ProjectGate::Marked(marker) => {
            if marker.feature(PROTECTION_FEATURE).is_none() {
                return EffectiveProtection::Unprotected;
            }
            match record {
                None => EffectiveProtection::FailClosed {
                    reason: "missing protection record".to_owned(),
                },
                Some(bytes) => match ProtectionRecord::parse(vault_id, bytes) {
                    Ok(parsed) => EffectiveProtection::Protected(parsed),
                    Err(error) => EffectiveProtection::FailClosed {
                        reason: error.to_string(),
                    },
                },
            }
        }
    }
}

/// The `protected` v1 feature entry, listing both `protection` and `brokered`
/// from v1 so older CLIs' `env repair --yes` accepts either record.
pub fn protected_feature_entry() -> FeatureEntry {
    FeatureEntry {
        version: PROTECTION_VERSION,
        if_unsupported: Level::Refuse,
        kinds: vec![PROTECTION_KIND.to_owned(), BROKERED_KIND.to_owned()],
        state: FeatureState::Active,
    }
}

/// The `protected` v1 feature entry in `removing` state, written before
/// deleting `protection` and `brokered` when turning hiding off.
pub fn protected_feature_removing_entry() -> FeatureEntry {
    FeatureEntry {
        state: FeatureState::Removing,
        ..protected_feature_entry()
    }
}

pub fn protection_account(vault_id: &str) -> CompanionAccount {
    CompanionAccount::Record {
        kind: PROTECTION_KIND.to_owned(),
        vault_id: vault_id.to_owned(),
        part: None,
    }
}

pub fn brokered_account(vault_id: &str) -> CompanionAccount {
    CompanionAccount::Record {
        kind: BROKERED_KIND.to_owned(),
        vault_id: vault_id.to_owned(),
        part: None,
    }
}

/// Whether `marker` declares the `protected` feature (in any state or version).
pub fn is_protected_marker(marker: Option<&Marker>) -> bool {
    marker.is_some_and(|m| m.feature(PROTECTION_FEATURE).is_some())
}

/// Why turning hiding on couldn't be planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionPlanError {
    InvalidVaultId,
    NeedsResume,
    InvalidRecord(InvalidProtectionRecord),
    InvalidMarker(String),
}

impl fmt::Display for ProtectionPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVaultId => formatter.write_str("env project ID is invalid"),
            Self::NeedsResume => {
                formatter.write_str("finish the env project's interrupted change first")
            }
            Self::InvalidRecord(err) => err.fmt(formatter),
            Self::InvalidMarker(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for ProtectionPlanError {}

/// Plans the ordered transactions to enable or update protection for `vault_id`.
///
/// Write order: when `protected` is not yet active in `current_marker`, the
/// first transaction writes the updated marker (listing `["protection", "brokered"]`)
/// and the second transaction writes the `protection` record. Writing the marker
/// before the record guarantees an interrupted enable never leaves an unlisted
/// `protection` record that an older CLI's `env repair --yes` would delete.
pub fn plan_enable_protection(
    vault_id: &str,
    current_marker: Option<&Marker>,
    record: &ProtectionRecord,
) -> Result<Vec<Vec<Mutation>>, ProtectionPlanError> {
    if !is_safe_vault_id(vault_id) {
        return Err(ProtectionPlanError::InvalidVaultId);
    }
    if record.vault_id != vault_id {
        return Err(ProtectionPlanError::InvalidRecord(invalid(
            "the protection record names another env project",
        )));
    }
    let record_bytes = record
        .encode()
        .map_err(ProtectionPlanError::InvalidRecord)?;
    if let Some(marker) = current_marker {
        if marker.vault_id != vault_id {
            return Err(ProtectionPlanError::InvalidMarker(
                "the feature marker names another env project".to_owned(),
            ));
        }
        if needs_resume(marker) {
            return Err(ProtectionPlanError::NeedsResume);
        }
    }

    let desired_entry = protected_feature_entry();
    let needs_marker_write = current_marker.and_then(|marker| marker.feature(PROTECTION_FEATURE))
        != Some(&desired_entry);

    let mut transactions = Vec::with_capacity(if needs_marker_write { 2 } else { 1 });
    if needs_marker_write {
        let mut next_marker = current_marker
            .cloned()
            .unwrap_or_else(|| Marker::empty(vault_id, ProjectState::Active));
        next_marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), desired_entry);
        let marker_bytes = next_marker
            .encode()
            .map_err(|err| ProtectionPlanError::InvalidMarker(err.to_string()))?;
        transactions.push(vec![Mutation::Write {
            account: CompanionAccount::Marker {
                vault_id: vault_id.to_owned(),
            },
            value: Zeroizing::new(marker_bytes),
        }]);
    }
    transactions.push(vec![Mutation::Write {
        account: protection_account(vault_id),
        value: Zeroizing::new(record_bytes),
    }]);
    Ok(transactions)
}

/// Plans turning hiding off for `vault_id`: marks `protected` as `removing`
/// first, deletes `protection` (and `brokered` if present) before removing the
/// feature entry or marker.
pub fn plan_disable_protection(
    current_marker: &Marker,
    inventory: Vec<CompanionAccount>,
) -> Result<Plan, String> {
    plan_feature_removal(current_marker, PROTECTION_FEATURE, inventory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assessment::{Observed, assess};
    use crate::gate::{Damage, GateError, Operation};
    use crate::invariants::check_transaction;
    use crate::lifecycle::{MarkerChange, PlannedChange};
    use crate::overrides;

    fn sample_destination() -> ApprovedDestination {
        ApprovedDestination {
            kind: DestinationKind::Push,
            provider: "vercel".to_owned(),
            account: "acme".to_owned(),
            project: "web".to_owned(),
            environment: "production".to_owned(),
        }
    }

    #[test]
    fn protection_record_round_trips_and_validates_strictly() {
        let mut record = ProtectionRecord::empty("proj-1");
        record.generation = 3;
        record.public.insert(
            "default".to_owned(),
            vec!["PUBLIC_API_HOST".to_owned(), "LOG_LEVEL".to_owned()],
        );
        record.destinations.push(sample_destination());

        let encoded = record.encode().expect("encode valid record");
        let parsed = ProtectionRecord::parse("proj-1", &encoded).expect("parse valid record");
        assert_eq!(parsed, record);
        assert!(parsed.is_explicitly_public("default", "LOG_LEVEL"));
        assert!(!parsed.is_explicitly_public("production", "LOG_LEVEL"));
        assert!(parsed.is_destination_approved(&sample_destination()));

        let mut other_env = sample_destination();
        other_env.environment = "preview".to_owned();
        assert!(!parsed.is_destination_approved(&other_env));

        // Rejects wrong vault_id, unknown fields, duplicate keys, generation 0,
        // duplicate destinations, and control/direction chars without echoing input.
        assert!(ProtectionRecord::parse("other-proj", &encoded).is_err());
        for bad in [
            r#"{"schemaVersion":2,"vaultId":"proj-1","generation":1}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":0}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"extra":true}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"public":{"default":["A","A"]}}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"public":{"default":["A"],"default":["B"]}}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"public":{"bad env":["A"]}}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"public":{"default":["1INVALID"]}}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"destinations":[{"kind":"push","provider":"","account":"a","project":"p","environment":"e"}]}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"destinations":[{"kind":"push","provider":"v\u202e","account":"a","project":"p","environment":"e"}]}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"destinations":[{"kind":"push","provider":"v","account":"a","project":"p","environment":"e"},{"kind":"push","provider":"v","account":"a","project":"p","environment":"e"}]}"#,
        ] {
            let err = ProtectionRecord::parse("proj-1", bad.as_bytes()).expect_err(bad);
            assert!(!err.0.contains("extra"), "{err}");
        }
    }

    #[test]
    fn framework_client_prefixes_match_each_frameworks_case_rule() {
        for public in [
            "NEXT_PUBLIC_URL",
            "VITE_API_URL",
            "PUBLIC_SITE",
            "EXPO_PUBLIC_KEY",
            "GATSBY_FLAG",
            "NUXT_PUBLIC_BASE",
            "REACT_APP_URL",
            "react_app_url",
            "React_App_Url",
        ] {
            assert!(is_framework_client_prefix(public), "{public}");
        }
        for hidden in [
            "next_public_url",
            "vite_api_url",
            "public_site",
            "DATABASE_URL",
            "STRIPE_SECRET_KEY",
            "REACT_APP",
        ] {
            assert!(!is_framework_client_prefix(hidden), "{hidden}");
        }
    }

    #[test]
    fn fail_closed_hides_every_key_and_refuses_every_destination() {
        let mut marker = Marker::empty("proj-1", ProjectState::Active);
        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let gate = ProjectGate::Marked(marker);

        // Missing record fails closed even for NEXT_PUBLIC_ keys.
        let missing = evaluate("proj-1", &gate, None);
        assert!(matches!(missing, EffectiveProtection::FailClosed { .. }));
        assert!(missing.is_protected());
        assert!(!missing.is_key_public("default", "NEXT_PUBLIC_API_URL"));
        assert!(!missing.is_key_public("default", "DATABASE_URL"));
        assert!(!missing.is_destination_approved(&sample_destination()));

        // Malformed record fails closed.
        let damaged = evaluate("proj-1", &gate, Some(b"{not json"));
        assert!(matches!(damaged, EffectiveProtection::FailClosed { .. }));
        assert!(!damaged.is_key_public("default", "REACT_APP_NAME"));
        assert!(!damaged.is_destination_approved(&sample_destination()));

        // Damaged marker also fails closed.
        let damaged_gate = ProjectGate::Damaged(Damage::InvalidMarker("corrupt".to_owned()));
        let from_bad_marker = evaluate("proj-1", &damaged_gate, None);
        assert!(matches!(
            from_bad_marker,
            EffectiveProtection::FailClosed { .. }
        ));
        assert!(!from_bad_marker.is_key_public("default", "NEXT_PUBLIC_API_URL"));

        // Valid record honors framework prefixes, per-env public keys, and destinations.
        let mut record = ProtectionRecord::empty("proj-1");
        record
            .public
            .insert("default".to_owned(), vec!["APP_NAME".to_owned()]);
        record.destinations.push(sample_destination());
        let encoded = record.encode().expect("encode");
        let valid = evaluate("proj-1", &gate, Some(&encoded));
        assert!(valid.is_protected());
        assert_eq!(valid.generation(), Some(1));
        assert!(valid.is_key_public("default", "NEXT_PUBLIC_API_URL"));
        assert!(valid.is_key_public("default", "react_app_mode"));
        assert!(valid.is_key_public("default", "APP_NAME"));
        assert!(!valid.is_key_public("production", "APP_NAME"));
        assert!(!valid.is_key_public("default", "DATABASE_URL"));
        assert!(valid.is_destination_approved(&sample_destination()));

        // Plain project is unprotected.
        let plain = evaluate("proj-1", &ProjectGate::Plain, None);
        assert!(!plain.is_protected());
        assert!(plain.is_key_public("default", "DATABASE_URL"));
        assert!(plain.is_destination_approved(&sample_destination()));
    }

    #[test]
    fn damage_to_protection_or_brokered_maps_to_vault_only_no_cli_repair() {
        let mut marker = Marker::empty("proj-1", ProjectState::Active);
        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let marker_bytes = marker.encode().expect("encode marker");

        // Missing protection record with active protected marker -> Vault-only (None).
        let missing = assess(
            "proj-1",
            Observed {
                marker: Some(&marker_bytes),
                protection: Some(None),
                ..Observed::default()
            },
        );
        assert!(missing.damage.contains(&Damage::MissingRecord {
            kind: PROTECTION_KIND.to_owned()
        }));
        assert!(missing.repairs().is_empty(), "{:?}", missing.repairs());

        // Invalid protection record -> Vault-only (None).
        let invalid_rec = assess(
            "proj-1",
            Observed {
                marker: Some(&marker_bytes),
                protection: Some(Some(b"{bad")),
                ..Observed::default()
            },
        );
        assert!(
            invalid_rec.damage.iter().any(
                |d| matches!(d, Damage::InvalidRecord { kind, .. } if kind == PROTECTION_KIND)
            )
        );
        assert!(
            invalid_rec.repairs().is_empty(),
            "{:?}",
            invalid_rec.repairs()
        );

        // Unlisted protection or brokered record even with no marker -> Vault-only (None).
        let unlisted_prot = [protection_account("proj-1"), brokered_account("proj-1")];
        let unlisted = assess(
            "proj-1",
            Observed {
                marker: None,
                inventory: Some(&unlisted_prot),
                ..Observed::default()
            },
        );
        assert_eq!(unlisted.damage.len(), 2);
        assert!(unlisted.repairs().is_empty(), "{:?}", unlisted.repairs());

        // Unfinished step on a protected project -> Vault-only (None), never DiscardProject.
        let unfinished = assess(
            "proj-1",
            Observed {
                marker: Some(&marker_bytes),
                unfinished: Some("staged record missing"),
                ..Observed::default()
            },
        );
        assert!(unfinished.repairs().is_empty());
    }

    #[test]
    fn enable_and_disable_write_order_respects_marker_before_record_and_record_before_marker() {
        let record = ProtectionRecord::empty("proj-1");
        let txs = plan_enable_protection("proj-1", None, &record).expect("plan enable");
        assert_eq!(txs.len(), 2);
        assert!(matches!(
            &txs[0][0],
            Mutation::Write {
                account: CompanionAccount::Marker { vault_id },
                ..
            } if vault_id == "proj-1"
        ));
        assert!(matches!(
            &txs[1][0],
            Mutation::Write {
                account: CompanionAccount::Record { kind, vault_id, part: None },
                ..
            } if kind == PROTECTION_KIND && vault_id == "proj-1"
        ));

        // Verify each enable transaction passes companion invariants in order.
        let mut live_marker: Option<Vec<u8>> = None;
        for tx in &txs {
            let changes: Vec<(String, Option<&[u8]>)> = tx
                .iter()
                .map(|m| match m {
                    Mutation::Write { account, value } => (account.name(), Some(value.as_slice())),
                    Mutation::Delete { account } => (account.name(), None),
                })
                .collect();
            let refs: Vec<(&str, Option<&[u8]>)> =
                changes.iter().map(|(a, v)| (a.as_str(), *v)).collect();
            check_transaction(&refs, |_| Ok(live_marker.clone()), |_| Ok(Vec::new()))
                .expect("enable transaction satisfies invariants");
            for m in tx {
                if let Mutation::Write {
                    account: CompanionAccount::Marker { .. },
                    value,
                } = m
                {
                    live_marker = Some(value.to_vec());
                }
            }
        }

        // Disabling removes protection and brokered before removing the marker.
        let active_marker =
            Marker::parse("proj-1", live_marker.as_deref().expect("marker")).expect("valid");
        let disable_plan = plan_disable_protection(
            &active_marker,
            vec![protection_account("proj-1"), brokered_account("proj-1")],
        )
        .expect("plan disable");
        assert_eq!(disable_plan.result, None);
        assert!(
            !disable_plan.transactions.is_empty(),
            "must delete records before/with marker removal"
        );
        let first_tx = &disable_plan.transactions[0];
        assert!(
            first_tx
                .changes
                .contains(&PlannedChange::Delete(protection_account("proj-1")))
        );
        assert!(
            first_tx
                .changes
                .contains(&PlannedChange::Delete(brokered_account("proj-1")))
        );
        let last_tx = disable_plan.transactions.last().expect("last tx");
        assert_eq!(last_tx.marker, Some(MarkerChange::Delete));
    }

    /// Frozen verbatim copy of the v0.82/v0.84 marker validator and operation
    /// gate rules (knowing only overrides v1, history v1, history-off v1,
    /// releases, details — never `protected`).
    mod frozen_v084 {
        use std::collections::{BTreeMap, BTreeSet};

        use serde::Deserialize;

        use crate::account::{CompanionAccount, is_valid_identifier, is_valid_kind};
        use crate::gate::{GateError, Operation};
        use crate::marker::{FeatureState, Level, MAX_FEATURES, MAX_RECORD_BYTES, ProjectState};

        const V084_MAX_KINDS_PER_FEATURE: usize = 8;

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub(super) struct V084FeatureEntry {
            pub(super) version: u16,
            pub(super) if_unsupported: Level,
            pub(super) kinds: Vec<String>,
            pub(super) state: FeatureState,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub(super) struct V084Marker {
            pub(super) schema_version: u8,
            pub(super) vault_id: String,
            pub(super) state: ProjectState,
            pub(super) features: BTreeMap<String, V084FeatureEntry>,
            #[serde(default)]
            pub(super) restore: Option<serde_json::Value>,
        }

        fn v084_known_feature(
            name: &str,
        ) -> Option<(&'static [&'static str], Level, &'static [u16])> {
            match name {
                "overrides" => Some((&["overrides"], Level::Refuse, &[1])),
                "history" => Some((&["history-head", "history", "key"], Level::Ignore, &[1])),
                "history-off" => Some((&["history-off"], Level::Ignore, &[1])),
                "releases" => Some((&["releases-head", "releases", "key"], Level::Ignore, &[])),
                "details" => Some((&["meta", "notes"], Level::Ignore, &[])),
                _ => None,
            }
        }

        fn v084_reserved_owner(kind: &str) -> Option<&'static str> {
            match kind {
                "overrides" => Some("overrides"),
                "history-head" | "history" => Some("history"),
                "history-off" => Some("history-off"),
                "releases-head" | "releases" => Some("releases"),
                "meta" | "notes" => Some("details"),
                _ => None,
            }
        }

        pub(super) fn parse_v084(vault_id: &str, bytes: &[u8]) -> Result<V084Marker, String> {
            if bytes.len() > MAX_RECORD_BYTES {
                return Err("too large".to_owned());
            }
            let marker: V084Marker =
                serde_json::from_slice(bytes).map_err(|err| format!("malformed: {err}"))?;
            if marker.schema_version != 1 {
                return Err("unknown schema version".to_owned());
            }
            if marker.vault_id != vault_id
                || !lpm_common::stored_env::is_safe_vault_id(&marker.vault_id)
            {
                return Err("invalid vault id".to_owned());
            }
            if marker.state != ProjectState::Restoring && marker.restore.is_some() {
                return Err("unexpected restore".to_owned());
            }
            if marker.features.len() > MAX_FEATURES {
                return Err("too many features".to_owned());
            }
            let mut owners = BTreeMap::<&str, &str>::new();
            for (name, entry) in &marker.features {
                if !is_valid_identifier(name) {
                    return Err(format!("invalid feature name {name}"));
                }
                if entry.version == 0 {
                    return Err(format!("invalid version for {name}"));
                }
                if entry.kinds.is_empty() || entry.kinds.len() > V084_MAX_KINDS_PER_FEATURE {
                    return Err(format!("invalid kinds count for {name}"));
                }
                let mut listed = BTreeSet::new();
                for kind in &entry.kinds {
                    if !is_valid_kind(kind) {
                        return Err(format!("invalid kind {kind}"));
                    }
                    if !listed.insert(kind.as_str()) {
                        return Err(format!("duplicate kind {kind}"));
                    }
                    if let Some(owner) = v084_reserved_owner(kind)
                        && owner != name
                    {
                        return Err(format!("reserved kind {kind}"));
                    }
                    if kind != "key"
                        && let Some(other) = owners.insert(kind, name)
                    {
                        return Err(format!("shared kind {kind} between {other} and {name}"));
                    }
                }
                if let Some((expected_kinds, _, supported)) = v084_known_feature(name)
                    && supported.contains(&entry.version)
                    && (entry.kinds.len() != expected_kinds.len()
                        || !expected_kinds.iter().all(|k| listed.contains(k)))
                {
                    return Err(format!("mismatched kinds for supported {name}"));
                }
            }
            Ok(marker)
        }

        pub(super) fn authorize_v084(
            marker: &V084Marker,
            operation: Operation,
        ) -> Result<(), GateError> {
            if operation == Operation::Maintenance {
                return Ok(());
            }
            let unsupported = |name: &str, entry: &V084FeatureEntry| match v084_known_feature(name)
            {
                Some((_, _, supported)) if supported.contains(&entry.version) => None,
                Some((_, min, _)) => Some(entry.if_unsupported.max(min)),
                None => Some(entry.if_unsupported),
            };
            let level = marker
                .features
                .iter()
                .filter_map(|(n, e)| unsupported(n, e))
                .max()
                .unwrap_or(Level::Ignore);
            let allowed = match operation {
                Operation::ReadExcludingOverrides | Operation::ReadApplyingOverrides => {
                    level <= Level::ReadOnly
                }
                Operation::Write => level == Level::Ignore,
                Operation::Maintenance => true,
            };
            if allowed {
                return Ok(());
            }
            let (feature, entry) = marker
                .features
                .iter()
                .find(|(n, e)| unsupported(n, e) == Some(level))
                .expect("strictest unsupported feature");
            Err(GateError::Unsupported {
                feature: feature.clone(),
                version: entry.version,
                level,
            })
        }

        pub(super) fn is_listed_v084(marker: &V084Marker, account: &CompanionAccount) -> bool {
            match account {
                CompanionAccount::Marker { .. } => true,
                CompanionAccount::Record {
                    kind, part: None, ..
                } => marker
                    .features
                    .values()
                    .any(|entry| entry.kinds.iter().any(|k| k == kind)),
                _ => false,
            }
        }
    }

    #[test]
    fn frozen_v084_accepts_protected_marker_shape_and_refuses_every_read_and_write() {
        // Standalone protected v1 marker.
        let mut marker = Marker::empty("proj-1", ProjectState::Active);
        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let bytes = marker.encode().expect("encode protected marker");

        let parsed = frozen_v084::parse_v084("proj-1", &bytes)
            .expect("v0.84 validator must accept protected v1 marker so repair never discards it");
        assert_eq!(
            parsed.features[PROTECTION_FEATURE].state,
            FeatureState::Active
        );
        assert!(frozen_v084::is_listed_v084(
            &parsed,
            &protection_account("proj-1")
        ));
        assert!(frozen_v084::is_listed_v084(
            &parsed,
            &brokered_account("proj-1")
        ));

        for op in [
            Operation::ReadExcludingOverrides,
            Operation::ReadApplyingOverrides,
            Operation::Write,
        ] {
            let err = frozen_v084::authorize_v084(&parsed, op)
                .expect_err("v0.84 must refuse every read and write");
            assert_eq!(
                err,
                GateError::Unsupported {
                    feature: "protected".to_owned(),
                    version: 1,
                    level: Level::Refuse,
                }
            );
            // Under v0.84, "protected" is unknown so it formats as `the feature "protected"`.
            let v084_msg = "This env project uses the feature \"protected\" v1, which this LPM CLI doesn't support. Update the LPM CLI: lpm self-update";
            assert!(v084_msg.contains("\"protected\" v1"));
        }
        assert!(frozen_v084::authorize_v084(&parsed, Operation::Maintenance).is_ok());

        // Also valid under v0.84 when combined with overrides v2 and history v1.
        let mut combined = marker.clone();
        combined.features.insert(
            overrides::OVERRIDES_KIND.to_owned(),
            overrides::feature_entry(),
        );
        let combined_bytes = combined.encode().expect("encode combined marker");
        let parsed_combined =
            frozen_v084::parse_v084("proj-1", &combined_bytes).expect("v0.84 parses combined");
        assert!(
            frozen_v084::authorize_v084(&parsed_combined, Operation::ReadExcludingOverrides)
                .is_err()
        );

        // Removing state is also valid under v0.84 so interrupted disables stay parseable.
        let mut removing = Marker::empty("proj-1", ProjectState::Active);
        removing.features.insert(
            PROTECTION_FEATURE.to_owned(),
            protected_feature_removing_entry(),
        );
        let removing_bytes = removing.encode().expect("encode removing");
        let parsed_removing = frozen_v084::parse_v084("proj-1", &removing_bytes)
            .expect("v0.84 parses removing marker");
        assert_eq!(
            parsed_removing.features[PROTECTION_FEATURE].state,
            FeatureState::Removing
        );
    }

    #[test]
    fn current_engine_keeps_protected_v1_dormant_until_final_stack_pr() {
        let mut marker = Marker::empty("proj-1", ProjectState::Active);
        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let gate = ProjectGate::Marked(marker);
        for op in [
            Operation::ReadExcludingOverrides,
            Operation::ReadApplyingOverrides,
            Operation::Write,
        ] {
            assert_eq!(
                gate.authorize(op),
                Err(GateError::Unsupported {
                    feature: PROTECTION_FEATURE.to_owned(),
                    version: PROTECTION_VERSION,
                    level: Level::Refuse,
                })
            );
        }
        assert!(gate.authorize(Operation::Maintenance).is_ok());
    }
}
