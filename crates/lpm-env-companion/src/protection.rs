//! Per-environment secret protection records, `protected` feature marker
//! helpers, approved destination checks, fail-closed evaluation, and write-order
//! planners shared between the CLI and LPM Vault.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use lpm_common::stored_env::{
    is_disallowed_metadata_char, is_safe_vault_id, is_valid_environment_name,
    is_valid_variable_name,
};
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::account::CompanionAccount;
use crate::gate::ProjectGate;
use crate::graph::PROTECTED;
use crate::lifecycle::{MarkerChange, Mutation, Plan, Transaction, needs_resume, plan_resume};
use crate::marker::{
    FeatureEntry, FeatureState, Level, MAX_RECORD_BYTES, Marker, ProjectState, describe_json_error,
};

pub const PROTECTION_FEATURE: &str = PROTECTED.name;
pub const PROTECTION_VERSION: u16 = 1;
pub const PROTECTION_KIND: &str = "protection";
pub const BROKERED_KIND: &str = "brokered";
pub const PROTECTION_SCHEMA_VERSION: u8 = 1;

pub const MAX_GENERATION: u64 = i64::MAX as u64;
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
    /// Canonical provider string for lpm.dev-mediated cloud/CI operations bound
    /// to `registry_origin` (e.g., `lpm@https://lpm.dev`).
    pub fn lpm_provider_for_origin(registry_origin: &str) -> String {
        format!("lpm@{registry_origin}")
    }

    /// Canonical provider string for OIDC policies bound to both the CI
    /// provider (`github`, `gitlab`, `vercel`) and the LPM `registry_origin`.
    pub fn oidc_provider_for_origin(ci_provider: &str, registry_origin: &str) -> String {
        format!("{ci_provider}@{registry_origin}")
    }

    pub fn cloud_push(registry_origin: &str, principal_id: &str, vault_id: &str) -> Self {
        Self {
            kind: DestinationKind::CloudPush,
            provider: Self::lpm_provider_for_origin(registry_origin),
            account: principal_id.to_owned(),
            project: vault_id.to_owned(),
            environment: "all".to_owned(),
        }
    }

    pub fn cloud_share(registry_origin: &str, organization_id: &str, vault_id: &str) -> Self {
        Self {
            kind: DestinationKind::CloudShare,
            provider: Self::lpm_provider_for_origin(registry_origin),
            account: organization_id.to_owned(),
            project: vault_id.to_owned(),
            environment: "all".to_owned(),
        }
    }

    pub fn ci_policy(registry_origin: &str, principal_id: &str, vault_id: &str) -> Self {
        Self {
            kind: DestinationKind::CiPolicy,
            provider: Self::lpm_provider_for_origin(registry_origin),
            account: principal_id.to_owned(),
            project: vault_id.to_owned(),
            environment: "all".to_owned(),
        }
    }

    pub fn oidc_github(
        registry_origin: &str,
        repo_owner: &str,
        repository_id: &str,
        environment: &str,
    ) -> Self {
        Self {
            kind: DestinationKind::Oidc,
            provider: Self::oidc_provider_for_origin("github", registry_origin),
            account: repo_owner.to_owned(),
            project: repository_id.to_owned(),
            environment: environment.to_owned(),
        }
    }

    pub fn oidc_gitlab(registry_origin: &str, project_id: &str, environment: &str) -> Self {
        Self {
            kind: DestinationKind::Oidc,
            provider: Self::oidc_provider_for_origin("gitlab", registry_origin),
            account: "gitlab".to_owned(),
            project: project_id.to_owned(),
            environment: environment.to_owned(),
        }
    }

    pub fn oidc_vercel(
        registry_origin: &str,
        team_id: &str,
        project_id: &str,
        environment: &str,
    ) -> Self {
        Self {
            kind: DestinationKind::Oidc,
            provider: Self::oidc_provider_for_origin("vercel", registry_origin),
            account: team_id.to_owned(),
            project: project_id.to_owned(),
            environment: environment.to_owned(),
        }
    }

    pub fn platform_vercel(
        kind: DestinationKind,
        account_id: &str,
        project_id: &str,
        environment: &str,
    ) -> Self {
        Self {
            kind,
            provider: "vercel".to_owned(),
            account: account_id.to_owned(),
            project: project_id.to_owned(),
            environment: environment.to_owned(),
        }
    }

    pub fn platform_coolify(
        kind: DestinationKind,
        origin: &str,
        application_id: &str,
        environment: &str,
    ) -> Self {
        Self {
            kind,
            provider: "coolify".to_owned(),
            account: origin.to_owned(),
            project: application_id.to_owned(),
            environment: environment.to_owned(),
        }
    }

    pub fn platform_fly(
        kind: DestinationKind,
        organization_id: &str,
        app_id: &str,
        environment: &str,
    ) -> Self {
        Self {
            kind,
            provider: "fly".to_owned(),
            account: organization_id.to_owned(),
            project: app_id.to_owned(),
            environment: environment.to_owned(),
        }
    }

    pub fn platform_railway(
        kind: DestinationKind,
        environment_id: &str,
        project_id: &str,
        service_id: Option<&str>,
        environment: &str,
    ) -> Self {
        let project = match service_id {
            Some(service) => format!("{project_id}/{service}"),
            None => project_id.to_owned(),
        };
        Self {
            kind,
            provider: "railway".to_owned(),
            account: environment_id.to_owned(),
            project,
            environment: environment.to_owned(),
        }
    }

    pub fn platform_github_actions(
        kind: DestinationKind,
        repo_owner: &str,
        repository_id: &str,
        github_environment: Option<&str>,
        environment: &str,
    ) -> Self {
        let project = match github_environment {
            Some(gh_env) => format!("{repository_id}/{gh_env}"),
            None => repository_id.to_owned(),
        };
        Self {
            kind,
            provider: "github-actions".to_owned(),
            account: repo_owner.to_owned(),
            project,
            environment: environment.to_owned(),
        }
    }

    /// Zero-allocation exact match against borrowed destination fields.
    #[inline]
    pub fn matches_parts(
        &self,
        kind: DestinationKind,
        provider: &str,
        account: &str,
        project: &str,
        environment: &str,
    ) -> bool {
        self.kind == kind
            && self.provider == provider
            && self.account == account
            && self.project == project
            && self.environment == environment
    }

    fn validate(&self) -> Result<(), InvalidProtectionRecord> {
        for (field, value) in [
            ("provider", self.provider.as_str()),
            ("account", self.account.as_str()),
            ("project", self.project.as_str()),
            ("environment", self.environment.as_str()),
        ] {
            if value.is_empty()
                || value.len() > MAX_DESTINATION_FIELD_BYTES
                || value.trim() != value
                || value.chars().any(is_disallowed_metadata_char)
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
/// Both `public` and `destinations` are stored in sorted sets so encoding is
/// canonical and exact lookups are logarithmic (`is_destination_approved_parts`
/// scans at most `MAX_DESTINATIONS` entries without allocating).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectionRecord {
    pub schema_version: u8,
    pub vault_id: String,
    pub generation: u64,
    #[serde(default, deserialize_with = "deserialize_unique_public_map")]
    pub public: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, deserialize_with = "deserialize_unique_destinations")]
    pub destinations: BTreeSet<ApprovedDestination>,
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

fn deserialize_unique_key_set<'de, D>(deserializer: D) -> Result<BTreeSet<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniqueKeySetVisitor;

    impl<'de> Visitor<'de> for UniqueKeySetVisitor {
        type Value = BTreeSet<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a list of unique variable names")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut set = BTreeSet::new();
            while let Some(key) = seq.next_element::<String>()? {
                if set.len() == MAX_PUBLIC_KEYS_PER_ENV {
                    return Err(serde::de::Error::custom(
                        "too many public keys in an environment",
                    ));
                }
                if !set.insert(key) {
                    return Err(serde::de::Error::custom("duplicate public key"));
                }
            }
            Ok(set)
        }
    }

    deserializer.deserialize_seq(UniqueKeySetVisitor)
}

#[derive(Deserialize)]
struct UniqueKeySet(#[serde(deserialize_with = "deserialize_unique_key_set")] BTreeSet<String>);

fn deserialize_unique_public_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, BTreeSet<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniquePublicMapVisitor;

    impl<'de> Visitor<'de> for UniquePublicMapVisitor {
        type Value = BTreeMap<String, BTreeSet<String>>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a map of unique environments to unique public key lists")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut access: M) -> Result<Self::Value, M::Error> {
            let mut map = BTreeMap::new();
            while let Some(env) = access.next_key::<String>()? {
                if map.len() == MAX_PUBLIC_ENVIRONMENTS {
                    return Err(serde::de::Error::custom("too many public environments"));
                }
                if map.contains_key(&env) {
                    return Err(serde::de::Error::custom("duplicate environment key"));
                }
                let keys = access.next_value::<UniqueKeySet>()?.0;
                map.insert(env, keys);
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(UniquePublicMapVisitor)
}

fn deserialize_unique_destinations<'de, D>(
    deserializer: D,
) -> Result<BTreeSet<ApprovedDestination>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniqueDestinationsVisitor;

    impl<'de> Visitor<'de> for UniqueDestinationsVisitor {
        type Value = BTreeSet<ApprovedDestination>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a list of unique approved destinations")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut set = BTreeSet::new();
            while let Some(destination) = seq.next_element::<ApprovedDestination>()? {
                if set.len() == MAX_DESTINATIONS {
                    return Err(serde::de::Error::custom("too many destinations"));
                }
                if !set.insert(destination) {
                    return Err(serde::de::Error::custom("duplicate destination"));
                }
            }
            Ok(set)
        }
    }

    deserializer.deserialize_seq(UniqueDestinationsVisitor)
}

impl ProtectionRecord {
    /// Creates an empty generation-1 protection record for `vault_id`.
    pub fn empty(vault_id: &str) -> Self {
        Self {
            schema_version: PROTECTION_SCHEMA_VERSION,
            vault_id: vault_id.to_owned(),
            generation: 1,
            public: BTreeMap::new(),
            destinations: BTreeSet::new(),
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

    /// Validates and encodes this record to canonical compact JSON within `MAX_RECORD_BYTES`.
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
        if self.generation == 0 || self.generation > MAX_GENERATION {
            return Err(invalid(
                "the protection record's generation is out of range",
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
            for key in keys {
                if !is_valid_variable_name(key) {
                    return Err(invalid("the protection record names an invalid public key"));
                }
            }
        }
        if self.destinations.len() > MAX_DESTINATIONS {
            return Err(invalid("the protection record lists too many destinations"));
        }
        for destination in &self.destinations {
            destination.validate()?;
        }
        Ok(())
    }

    /// Whether `key` is explicitly listed as public in `environment`.
    #[inline]
    pub fn is_explicitly_public(&self, environment: &str, key: &str) -> bool {
        self.public
            .get(environment)
            .is_some_and(|keys| keys.contains(key))
    }

    /// Whether `destination` is approved by this record.
    #[inline]
    pub fn is_destination_approved(&self, destination: &ApprovedDestination) -> bool {
        self.destinations.contains(destination)
    }

    /// Zero-allocation destination check against borrowed parts.
    #[inline]
    pub fn is_destination_approved_parts(
        &self,
        kind: DestinationKind,
        provider: &str,
        account: &str,
        project: &str,
        environment: &str,
    ) -> bool {
        self.destinations
            .iter()
            .any(|d| d.matches_parts(kind, provider, account, project, environment))
    }
}

/// Fixed framework client prefixes considered public unless hidden by taint or
/// `lpm.json` `secret: true`. Delegates directly to `lpm_env::EnvSchema`.
#[inline]
pub fn is_framework_client_prefix(name: &str) -> bool {
    lpm_env::EnvSchema::has_framework_client_prefix(name)
}

/// Effective protection policy for a project, enforcing the fail-closed rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectiveProtection {
    /// The project's marker does not declare `protected` and no `protection`
    /// record is present.
    Unprotected,
    /// The project is protected with a validated `protection` record.
    Protected(ProtectionRecord),
    /// Fail-closed: the marker declares `protected` (or is damaged, or a
    /// `protection` record exists without a marker) and the policy cannot be
    /// verified. Every key counts as hidden and every destination is unapproved.
    FailClosed { reason: String },
}

impl EffectiveProtection {
    /// Whether the project is protected (including fail-closed).
    #[inline]
    pub fn is_protected(&self) -> bool {
        !matches!(self, Self::Unprotected)
    }

    /// Whether `key` in `environment` is public under this policy.
    ///
    /// Returns `false` for every key under [`Self::FailClosed`], including
    /// framework client prefixes.
    #[inline]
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
    #[inline]
    pub fn is_destination_approved(&self, destination: &ApprovedDestination) -> bool {
        match self {
            Self::Unprotected => true,
            Self::Protected(record) => record.is_destination_approved(destination),
            Self::FailClosed { .. } => false,
        }
    }

    /// Zero-allocation destination approval check against borrowed fields.
    #[inline]
    pub fn is_destination_approved_parts(
        &self,
        kind: DestinationKind,
        provider: &str,
        account: &str,
        project: &str,
        environment: &str,
    ) -> bool {
        match self {
            Self::Unprotected => true,
            Self::Protected(record) => {
                record.is_destination_approved_parts(kind, provider, account, project, environment)
            }
            Self::FailClosed { .. } => false,
        }
    }

    /// The record's generation when available.
    #[inline]
    pub fn generation(&self) -> Option<u64> {
        match self {
            Self::Protected(record) => Some(record.generation),
            Self::Unprotected | Self::FailClosed { .. } => None,
        }
    }
}

/// One level-3 converted key entry inside the `brokered` companion mirror.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BrokeredKeyEntry {
    pub binding_id: String,
    pub generation: u64,
    pub kind: String,
    pub label: String,
    pub hidden_form: String,
    pub placeholder_shape: String,
}

impl BrokeredKeyEntry {
    fn validate(&self) -> Result<(), InvalidProtectionRecord> {
        if !matches!(self.kind.as_str(), "postgresql" | "http") {
            return Err(invalid("brokered key entry has an unknown kind"));
        }
        if self.generation == 0 || self.generation > MAX_GENERATION {
            return Err(invalid("brokered key entry generation is out of range"));
        }
        for (field, value) in [
            ("bindingId", self.binding_id.as_str()),
            ("label", self.label.as_str()),
            ("hiddenForm", self.hidden_form.as_str()),
            ("placeholderShape", self.placeholder_shape.as_str()),
        ] {
            if value.is_empty()
                || value.len() > MAX_DESTINATION_FIELD_BYTES
                || value.chars().any(is_disallowed_metadata_char)
            {
                return Err(invalid(format!("brokered key entry {field} is invalid")));
            }
        }
        Ok(())
    }
}

/// Per-environment mirror of level-3 converted keys stored in companion kind
/// `brokered`: `{ env: { KEY: BrokeredKeyEntry } }`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BrokeredMirror(pub BTreeMap<String, BTreeMap<String, BrokeredKeyEntry>>);

struct UniqueBrokeredEnvMap;

impl<'de> Visitor<'de> for UniqueBrokeredEnvMap {
    type Value = BTreeMap<String, BrokeredKeyEntry>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a map of unique variable names to brokered entries")
    }

    fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut keys = BTreeMap::new();
        while let Some(key) = access.next_key::<String>()? {
            if keys.len() >= MAX_PUBLIC_KEYS_PER_ENV {
                return Err(serde::de::Error::custom(
                    "the brokered mirror lists too many keys in an environment",
                ));
            }
            if keys.contains_key(&key) {
                return Err(serde::de::Error::custom(
                    "the brokered mirror lists a duplicate variable key",
                ));
            }
            let entry = access.next_value::<BrokeredKeyEntry>()?;
            keys.insert(key, entry);
        }
        Ok(keys)
    }
}

struct BrokeredEnvWrapper(BTreeMap<String, BrokeredKeyEntry>);

impl<'de> Deserialize<'de> for BrokeredEnvWrapper {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(UniqueBrokeredEnvMap).map(Self)
    }
}

impl<'de> Deserialize<'de> for BrokeredMirror {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct MirrorVisitor;

        impl<'de> Visitor<'de> for MirrorVisitor {
            type Value = BrokeredMirror;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of unique environments to brokered key entries")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut envs = BTreeMap::new();
                while let Some(env) = access.next_key::<String>()? {
                    if envs.len() >= MAX_PUBLIC_ENVIRONMENTS {
                        return Err(serde::de::Error::custom(
                            "the brokered mirror lists too many environments",
                        ));
                    }
                    if envs.contains_key(&env) {
                        return Err(serde::de::Error::custom(
                            "the brokered mirror lists a duplicate environment",
                        ));
                    }
                    let wrapper = access.next_value::<BrokeredEnvWrapper>()?;
                    envs.insert(env, wrapper.0);
                }
                Ok(BrokeredMirror(envs))
            }
        }

        deserializer.deserialize_map(MirrorVisitor)
    }
}

impl BrokeredMirror {
    /// Parses and validates a `brokered` companion record.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidProtectionRecord> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(invalid("the brokered mirror record is too large"));
        }
        let mirror: Self = serde_json::from_slice(bytes).map_err(|error| {
            invalid(format!(
                "the brokered mirror record is malformed: {}",
                describe_json_error(&error)
            ))
        })?;
        mirror.validate()?;
        Ok(mirror)
    }

    /// Validates and encodes this mirror to compact JSON within `MAX_RECORD_BYTES`.
    pub fn encode(&self) -> Result<Vec<u8>, InvalidProtectionRecord> {
        self.validate()?;
        let encoded = serde_json::to_vec(self)
            .map_err(|error| invalid(format!("the brokered mirror can't be encoded: {error}")))?;
        if encoded.len() > MAX_RECORD_BYTES {
            return Err(invalid("the brokered mirror record is too large"));
        }
        Ok(encoded)
    }

    pub fn validate(&self) -> Result<(), InvalidProtectionRecord> {
        if self.0.len() > MAX_PUBLIC_ENVIRONMENTS {
            return Err(invalid("the brokered mirror lists too many environments"));
        }
        for (environment, keys) in &self.0 {
            if !is_valid_environment_name(environment) {
                return Err(invalid("the brokered mirror names an invalid environment"));
            }
            if keys.len() > MAX_PUBLIC_KEYS_PER_ENV {
                return Err(invalid(
                    "the brokered mirror lists too many keys in an environment",
                ));
            }
            for (key, entry) in keys {
                crate::brokered::validate_brokered_key_name(key).map_err(|err| {
                    invalid(format!("the brokered mirror names an invalid key: {err}"))
                })?;
                entry.validate()?;
            }
        }
        Ok(())
    }

    #[inline]
    pub fn entry(&self, environment: &str, key: &str) -> Option<&BrokeredKeyEntry> {
        self.0.get(environment).and_then(|keys| keys.get(key))
    }

    #[inline]
    pub fn environment(&self, environment: &str) -> Option<&BTreeMap<String, BrokeredKeyEntry>> {
        self.0.get(environment)
    }
}

/// Effective level-3 brokered mirror state for a project, failing closed when a
/// `brokered` companion record exists but cannot be parsed or trusted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum EffectiveBrokered {
    #[default]
    None,
    Mirror(BrokeredMirror),
    FailClosed {
        reason: String,
    },
}

impl EffectiveBrokered {
    #[inline]
    pub fn is_present(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Looks up a converted key in `environment`. Returns `Err(reason)` under
    /// [`Self::FailClosed`].
    #[inline]
    pub fn entry(&self, environment: &str, key: &str) -> Result<Option<&BrokeredKeyEntry>, &str> {
        match self {
            Self::None => Ok(None),
            Self::Mirror(mirror) => Ok(mirror.entry(environment, key)),
            Self::FailClosed { reason } => Err(reason.as_str()),
        }
    }

    /// Lists converted keys in `environment`, or `Err(reason)` under
    /// [`Self::FailClosed`].
    #[inline]
    pub fn environment_entries(
        &self,
        environment: &str,
    ) -> Result<Option<&BTreeMap<String, BrokeredKeyEntry>>, &str> {
        match self {
            Self::None => Ok(None),
            Self::Mirror(mirror) => Ok(mirror.environment(environment)),
            Self::FailClosed { reason } => Err(reason.as_str()),
        }
    }

    /// Returns the first key in `keys` that is converted in `environment`, or
    /// `Err(reason)` under [`Self::FailClosed`] (blocking all writes when the
    /// mirror is unreadable).
    pub fn first_converted_key<'a>(
        &self,
        environment: &str,
        keys: impl IntoIterator<Item = &'a str>,
    ) -> Result<Option<&'a str>, &str> {
        match self {
            Self::None => Ok(None),
            Self::Mirror(mirror) => {
                let Some(env_entries) = mirror.environment(environment) else {
                    return Ok(None);
                };
                Ok(keys.into_iter().find(|key| env_entries.contains_key(*key)))
            }
            Self::FailClosed { reason } => Err(reason.as_str()),
        }
    }
}

/// Evaluates effective brokered-mirror state from raw companion record bytes.
pub fn evaluate_brokered(record: Option<&[u8]>) -> EffectiveBrokered {
    match record {
        None => EffectiveBrokered::None,
        Some(bytes) => match BrokeredMirror::parse(bytes) {
            Ok(mirror) => EffectiveBrokered::Mirror(mirror),
            Err(error) => EffectiveBrokered::FailClosed {
                reason: error.to_string(),
            },
        },
    }
}

/// Evaluates effective protection for `vault_id` from its gate and optional
/// `protection` companion record bytes.
///
/// Fails closed whenever:
/// - the gate is damaged;
/// - no marker (or an un-protected marker) is present while a `protection`
///   record exists (marker loss recovery window);
/// - the marker declares an unsupported `protected` feature version;
/// - the marker declares `protected` and the record is missing or malformed.
pub fn evaluate(vault_id: &str, gate: &ProjectGate, record: Option<&[u8]>) -> EffectiveProtection {
    match gate {
        ProjectGate::Plain => match record {
            None => EffectiveProtection::Unprotected,
            Some(_) => EffectiveProtection::FailClosed {
                reason: "protection record present without feature marker".to_owned(),
            },
        },
        ProjectGate::Damaged(damage) => EffectiveProtection::FailClosed {
            reason: damage.to_string(),
        },
        ProjectGate::Marked(marker) => {
            if marker
                .restore
                .as_ref()
                .is_some_and(|restore| restore.features.contains_key(PROTECTION_FEATURE))
            {
                return EffectiveProtection::FailClosed {
                    reason: "restore of protected feature in progress".to_owned(),
                };
            }
            let Some(entry) = marker.feature(PROTECTION_FEATURE) else {
                return match record {
                    None => EffectiveProtection::Unprotected,
                    Some(_) => EffectiveProtection::FailClosed {
                        reason: "unlisted protection record present".to_owned(),
                    },
                };
            };
            if entry.version != PROTECTION_VERSION {
                return EffectiveProtection::FailClosed {
                    reason: format!("unsupported protected feature version {}", entry.version),
                };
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

/// Whether `marker` declares the `protected` feature (in `features` or an
/// in-flight `restore.features`).
pub fn is_protected_marker(marker: Option<&Marker>) -> bool {
    marker.is_some_and(|m| {
        m.feature(PROTECTION_FEATURE).is_some()
            || m.restore
                .as_ref()
                .is_some_and(|restore| restore.features.contains_key(PROTECTION_FEATURE))
    })
}

/// Why turning hiding on or updating protection couldn't be planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionPlanError {
    InvalidVaultId,
    NeedsResume,
    BrokeredFeatureStillActive,
    UnsupportedFeatureVersion(u16),
    GenerationNotMonotonic { current: u64, next: u64 },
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
            Self::BrokeredFeatureStillActive => formatter
                .write_str("disable brokered credentials before turning secret protection off"),
            Self::UnsupportedFeatureVersion(version) => write!(
                formatter,
                "refusing to downgrade newer protected feature v{version}"
            ),
            Self::GenerationNotMonotonic { current, next } => write!(
                formatter,
                "protection record generation {next} must exceed current generation {current}"
            ),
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
///
/// Refuses to downgrade a newer `protected` feature version (`> 1`) or write a
/// non-monotonic `generation` when `current_record` is supplied.
pub fn plan_enable_protection(
    vault_id: &str,
    current_marker: Option<&Marker>,
    current_record: Option<&ProtectionRecord>,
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
        if let Some(existing) = marker.feature(PROTECTION_FEATURE)
            && existing.version > PROTECTION_VERSION
        {
            return Err(ProtectionPlanError::UnsupportedFeatureVersion(
                existing.version,
            ));
        }
    }
    if let Some(current) = current_record
        && record.generation <= current.generation
    {
        return Err(ProtectionPlanError::GenerationNotMonotonic {
            current: current.generation,
            next: record.generation,
        });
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

/// Plans turning hiding off for `vault_id`: always marks `protected` as
/// `removing` in the first transaction, then deletes `protection` (and
/// `brokered` if present) before removing the feature entry or marker.
///
/// Refuses invalid vault IDs, mismatched markers, unfinished interrupted
/// changes, and newer `protected` feature versions (`> 1`).
pub fn plan_disable_protection(
    vault_id: &str,
    current_marker: &Marker,
    inventory: Vec<CompanionAccount>,
) -> Result<Plan, ProtectionPlanError> {
    if !is_safe_vault_id(vault_id) {
        return Err(ProtectionPlanError::InvalidVaultId);
    }
    if current_marker.vault_id != vault_id {
        return Err(ProtectionPlanError::InvalidMarker(
            "the feature marker names another env project".to_owned(),
        ));
    }
    if needs_resume(current_marker) {
        return Err(ProtectionPlanError::NeedsResume);
    }
    if current_marker
        .feature(crate::brokered::BROKERED_FEATURE)
        .is_some()
    {
        return Err(ProtectionPlanError::BrokeredFeatureStillActive);
    }
    let existing = current_marker.feature(PROTECTION_FEATURE).ok_or_else(|| {
        ProtectionPlanError::InvalidMarker(format!(
            "feature {PROTECTION_FEATURE:?} isn't in the feature marker"
        ))
    })?;
    if existing.version > PROTECTION_VERSION {
        return Err(ProtectionPlanError::UnsupportedFeatureVersion(
            existing.version,
        ));
    }
    let mut removing = current_marker.clone();
    removing
        .features
        .get_mut(PROTECTION_FEATURE)
        .expect("verified above")
        .state = FeatureState::Removing;
    let mut plan =
        plan_resume(removing.clone(), inventory).map_err(ProtectionPlanError::InvalidMarker)?;
    plan.transactions.insert(
        0,
        Transaction {
            changes: Vec::new(),
            marker: Some(MarkerChange::Write(removing)),
        },
    );
    Ok(plan)
}

/// Self-contained copy of the v0.82/v0.84 feature marker validator and gate
/// rules, intentionally importing zero types or constants from the live crate
/// so future changes to `marker.rs` or `graph.rs` cannot silently loosen old-CLI
/// compatibility checks.
#[cfg(test)]
pub(crate) mod frozen_v084 {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt;

    use serde::de::{MapAccess, Visitor};
    use serde::{Deserialize, Deserializer};

    const V084_MAX_RECORD_BYTES: usize = 100 * 1024;
    const V084_MAX_FEATURES: usize = 16;
    const V084_MAX_KINDS_PER_FEATURE: usize = 8;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) enum V084Level {
        Ignore,
        ReadOnly,
        Refuse,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) enum V084FeatureState {
        Active,
        Removing,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) enum V084ProjectState {
        Active,
        Deleting,
        Discarding,
        Restoring,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) enum V084RestorePhase {
        Staging,
        Activating,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum V084Operation {
        ReadExcludingOverrides,
        ReadApplyingOverrides,
        Write,
        Maintenance,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct V084Unsupported {
        pub(crate) feature: String,
        pub(crate) version: u16,
        pub(crate) level: V084Level,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub(crate) struct V084Restore {
        pub(crate) phase: V084RestorePhase,
        pub(crate) replaces: Vec<String>,
        #[serde(deserialize_with = "v084_unique_features")]
        pub(crate) features: BTreeMap<String, V084FeatureEntry>,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub(crate) struct V084FeatureEntry {
        pub(crate) version: u16,
        pub(crate) if_unsupported: V084Level,
        pub(crate) kinds: Vec<String>,
        pub(crate) state: V084FeatureState,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub(crate) struct V084Marker {
        pub(crate) schema_version: u8,
        pub(crate) vault_id: String,
        pub(crate) state: V084ProjectState,
        #[serde(deserialize_with = "v084_unique_features")]
        pub(crate) features: BTreeMap<String, V084FeatureEntry>,
        #[serde(default)]
        pub(crate) restore: Option<V084Restore>,
    }

    fn v084_unique_features<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<String, V084FeatureEntry>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UniqueFeaturesVisitor;

        impl<'de> Visitor<'de> for UniqueFeaturesVisitor {
            type Value = BTreeMap<String, V084FeatureEntry>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of unique feature names")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut access: M) -> Result<Self::Value, M::Error> {
                let mut map = BTreeMap::new();
                while let Some(key) = access.next_key::<String>()? {
                    if map.contains_key(&key) {
                        return Err(serde::de::Error::custom("duplicate feature key"));
                    }
                    let value = access.next_value::<V084FeatureEntry>()?;
                    map.insert(key, value);
                }
                Ok(map)
            }
        }

        deserializer.deserialize_map(UniqueFeaturesVisitor)
    }

    fn v084_is_valid_identifier(name: &str) -> bool {
        let bytes = name.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 32
            && bytes[0].is_ascii_lowercase()
            && bytes[1..]
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }

    fn v084_is_valid_kind(kind: &str) -> bool {
        kind != "features" && v084_is_valid_identifier(kind)
    }

    fn v084_is_safe_vault_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 128
            && !id.starts_with("__")
            && !id.starts_with('~')
            && id != "."
            && !id.contains("..")
            && !id
                .chars()
                .any(|character| character.is_control() || matches!(character, '/' | '\\' | ':'))
    }

    // Exact v0.84.0 feature table: only `overrides` v1 supported; `history` had
    // `supported_versions: []` and `history-off` did not exist yet.
    fn v084_known_feature(
        name: &str,
    ) -> Option<(&'static [&'static str], V084Level, &'static [u16])> {
        match name {
            "overrides" => Some((&["overrides"], V084Level::Refuse, &[1])),
            "history" => Some((&["history-head", "history", "key"], V084Level::Ignore, &[])),
            "releases" => Some((
                &["releases-head", "releases", "key"],
                V084Level::Ignore,
                &[],
            )),
            "details" => Some((&["meta", "notes"], V084Level::Ignore, &[])),
            _ => None,
        }
    }

    fn v084_reserved_owner(kind: &str) -> Option<&'static str> {
        match kind {
            "overrides" => Some("overrides"),
            "history-head" | "history" => Some("history"),
            "releases-head" | "releases" => Some("releases"),
            "meta" | "notes" => Some("details"),
            _ => None,
        }
    }

    fn v084_validate_features(
        features: &BTreeMap<String, V084FeatureEntry>,
        require_active: bool,
    ) -> Result<(), String> {
        if features.len() > V084_MAX_FEATURES {
            return Err("too many features".to_owned());
        }
        let mut owned: BTreeMap<&str, &str> = BTreeMap::new();
        for (name, entry) in features {
            if !v084_is_valid_identifier(name) {
                return Err(format!("invalid feature name: {name}"));
            }
            if entry.version == 0 {
                return Err(format!("feature {name} version 0"));
            }
            if require_active && entry.state != V084FeatureState::Active {
                return Err(format!("restore feature {name} is not active"));
            }
            if entry.kinds.is_empty() || entry.kinds.len() > V084_MAX_KINDS_PER_FEATURE {
                return Err(format!("feature {name} kinds length"));
            }
            let mut listed = BTreeSet::new();
            for kind in &entry.kinds {
                if !v084_is_valid_kind(kind) || !listed.insert(kind.as_str()) {
                    return Err(format!("invalid or duplicate kind {kind}"));
                }
                if let Some(owner) = v084_reserved_owner(kind)
                    && owner != name
                {
                    return Err(format!("reserved kind {kind} claimed by {name}"));
                }
                if kind != "key"
                    && let Some(other) = owned.insert(kind.as_str(), name.as_str())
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
        Ok(())
    }

    fn v084_validate_restore(marker: &V084Marker, restore: &V084Restore) -> Result<(), String> {
        if restore.features.is_empty() {
            return Err("a restore must restore at least one feature".to_owned());
        }
        v084_validate_features(&restore.features, true)?;
        if restore.replaces.len() > V084_MAX_FEATURES {
            return Err("a restore replaces too many features".to_owned());
        }
        let mut replaces = BTreeSet::new();
        for name in &restore.replaces {
            if !marker.features.contains_key(name) {
                return Err(format!(
                    "a restore replaces feature {name:?}, which the project doesn't have"
                ));
            }
            if !replaces.insert(name.as_str()) {
                return Err("a restore lists a replaced feature twice".to_owned());
            }
        }
        for name in restore.features.keys() {
            if marker.features.contains_key(name) && !replaces.contains(name.as_str()) {
                return Err(format!(
                    "a restore of feature {name:?} must replace the project's own"
                ));
            }
        }
        let restores_key = restore
            .features
            .values()
            .any(|entry| entry.kinds.iter().any(|kind| kind == "key"));
        if restores_key
            && marker.features.iter().any(|(name, entry)| {
                entry.kinds.iter().any(|kind| kind == "key") && !replaces.contains(name.as_str())
            })
        {
            return Err(
                "a restore of key-dependent data must replace every key-dependent feature"
                    .to_owned(),
            );
        }
        let mut post = marker.features.clone();
        for name in &restore.replaces {
            post.remove(name);
        }
        post.extend(
            restore
                .features
                .iter()
                .map(|(name, entry)| (name.clone(), entry.clone())),
        );
        v084_validate_features(&post, false)
    }

    pub(crate) fn parse_v084(vault_id: &str, bytes: &[u8]) -> Result<V084Marker, String> {
        if bytes.len() > V084_MAX_RECORD_BYTES {
            return Err("too large".to_owned());
        }
        let marker: V084Marker =
            serde_json::from_slice(bytes).map_err(|err| format!("malformed: {err}"))?;
        if marker.schema_version != 1 {
            return Err("unknown schema version".to_owned());
        }
        if marker.vault_id != vault_id || !v084_is_safe_vault_id(&marker.vault_id) {
            return Err("invalid vault id".to_owned());
        }
        v084_validate_features(&marker.features, false)?;
        match (marker.state, &marker.restore) {
            (V084ProjectState::Restoring, Some(restore)) => {
                v084_validate_restore(&marker, restore)?;
                let _ = restore.phase;
            }
            (V084ProjectState::Restoring, None) => {
                return Err("restoring marker missing restore details".to_owned());
            }
            (_, Some(_)) => {
                return Err("unexpected restore details on non-restoring marker".to_owned());
            }
            (_, None) => {}
        }
        Ok(marker)
    }

    pub(crate) fn authorize_v084(
        marker: &V084Marker,
        operation: V084Operation,
    ) -> Result<(), V084Unsupported> {
        if operation == V084Operation::Maintenance {
            return Ok(());
        }
        let unsupported = |name: &str, entry: &V084FeatureEntry| match v084_known_feature(name) {
            Some((_, _, supported)) if supported.contains(&entry.version) => None,
            Some((_, min, _)) => Some(entry.if_unsupported.max(min)),
            None => Some(entry.if_unsupported),
        };
        let level = marker
            .features
            .iter()
            .filter_map(|(n, e)| unsupported(n, e))
            .max()
            .unwrap_or(V084Level::Ignore);
        let allowed = match operation {
            V084Operation::ReadExcludingOverrides | V084Operation::ReadApplyingOverrides => {
                level <= V084Level::ReadOnly
            }
            V084Operation::Write => level == V084Level::Ignore,
            V084Operation::Maintenance => true,
        };
        if allowed {
            return Ok(());
        }
        let (feature, entry) = marker
            .features
            .iter()
            .find(|(n, e)| unsupported(n, e) == Some(level))
            .expect("strictest unsupported feature");
        Err(V084Unsupported {
            feature: feature.clone(),
            version: entry.version,
            level,
        })
    }

    pub(crate) fn is_listed_v084(marker: &V084Marker, kind: &str) -> bool {
        marker
            .features
            .values()
            .any(|entry| entry.kinds.iter().any(|k| k == kind))
            || marker.restore.as_ref().is_some_and(|restore| {
                restore
                    .features
                    .values()
                    .any(|entry| entry.kinds.iter().any(|k| k == kind))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assessment::{Observed, assess, reads_protection_record};
    use crate::gate::{Damage, GateError, Operation};
    use crate::invariants::check_transaction;
    use crate::lifecycle::{MarkerChange, PlannedChange, plan_unlisted_removal};
    use crate::overrides;

    fn sample_destination() -> ApprovedDestination {
        ApprovedDestination {
            kind: DestinationKind::Push,
            provider: "vercel".to_owned(),
            account: "team_acme".to_owned(),
            project: "web-app".to_owned(),
            environment: "production".to_owned(),
        }
    }

    #[test]
    fn protection_record_round_trips_canonically_and_validates_strictly() {
        let mut record = ProtectionRecord::empty("proj-1");
        record.generation = 3;
        record.public.insert(
            "development".to_owned(),
            BTreeSet::from(["APP_URL".to_owned(), "LOG_LEVEL".to_owned()]),
        );
        record.destinations.insert(sample_destination());

        let encoded = record.encode().expect("valid protection record");
        let parsed = ProtectionRecord::parse("proj-1", &encoded).expect("parse protection record");
        assert_eq!(parsed, record);
        assert!(parsed.is_explicitly_public("development", "APP_URL"));
        assert!(!parsed.is_explicitly_public("production", "APP_URL"));
        assert!(parsed.is_destination_approved(&sample_destination()));
        assert!(parsed.is_destination_approved_parts(
            DestinationKind::Push,
            "vercel",
            "team_acme",
            "web-app",
            "production"
        ));
        assert!(!parsed.is_destination_approved_parts(
            DestinationKind::Push,
            "vercel",
            "team_acme",
            "web-app",
            "staging"
        ));

        // Reversed input order encodes identically (canonical sorted output).
        let reversed = br#"{"schemaVersion":1,"vaultId":"proj-1","generation":3,"public":{"development":["LOG_LEVEL","APP_URL"]},"destinations":[{"kind":"push","provider":"vercel","account":"team_acme","project":"web-app","environment":"production"}]}"#;
        let parsed_reversed = ProtectionRecord::parse("proj-1", reversed).expect("parse reversed");
        assert_eq!(parsed_reversed.encode().expect("encode"), encoded);

        // Wrong vault ID fails closed.
        assert!(ProtectionRecord::parse("other-proj", &encoded).is_err());

        // Unknown fields, generation 0, generation u64::MAX, duplicate keys, duplicate
        // destinations, leading/trailing whitespace, invisible/separator chars all fail.
        for bad in [
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":0}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":18446744073709551615}"#,
            r#"{"schemaVersion":2,"vaultId":"proj-1","generation":1}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"extra":true}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"public":{"development":["A","A"]}}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"public":{"development":["A"],"development":["B"]}}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"public":{"bad env":["A"]}}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"public":{"development":["1BAD"]}}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"destinations":[{"kind":"push","provider":"","account":"a","project":"p","environment":"e"}]}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"destinations":[{"kind":"push","provider":" ","account":"a","project":"p","environment":"e"}]}"#,
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"destinations":[{"kind":"push","provider":"vercel ","account":"a","project":"p","environment":"e"}]}"#,
            "{\"schemaVersion\":1,\"vaultId\":\"proj-1\",\"generation\":1,\"destinations\":[{\"kind\":\"push\",\"provider\":\"ver\u{200B}cel\",\"account\":\"a\",\"project\":\"p\",\"environment\":\"e\"}]}",
            "{\"schemaVersion\":1,\"vaultId\":\"proj-1\",\"generation\":1,\"destinations\":[{\"kind\":\"push\",\"provider\":\"ver\u{2028}cel\",\"account\":\"a\",\"project\":\"p\",\"environment\":\"e\"}]}",
            r#"{"schemaVersion":1,"vaultId":"proj-1","generation":1,"destinations":[{"kind":"push","provider":"vercel","account":"a","project":"p","environment":"e"},{"kind":"push","provider":"vercel","account":"a","project":"p","environment":"e"}]}"#,
        ] {
            assert!(
                ProtectionRecord::parse("proj-1", bad.as_bytes()).is_err(),
                "must reject {bad}"
            );
        }
    }

    #[test]
    fn framework_client_prefixes_pin_fixed_seven_and_match_lpm_env_schema_rules() {
        for expected_public in [
            "NEXT_PUBLIC_API_URL",
            "VITE_API_URL",
            "PUBLIC_URL",
            "EXPO_PUBLIC_KEY",
            "GATSBY_SITE_URL",
            "NUXT_PUBLIC_API",
            "REACT_APP_URL",
            "react_app_url",
            "React_App_Token",
        ] {
            assert!(
                is_framework_client_prefix(expected_public),
                "expected {expected_public} to be a framework client prefix"
            );
            assert!(lpm_env::EnvSchema::has_framework_client_prefix(
                expected_public
            ));
        }

        for expected_hidden in [
            "next_public_api_url",
            "vite_api_url",
            "DATABASE_URL",
            "STRIPE_SECRET_KEY",
            "API_KEY",
            "PUBLIC",
            "SVELTEKIT_PUBLIC_API",
            "NEXT_PRIVATE_KEY",
            "VITE",
            "REACT_APP",
            "MY_NEXT_PUBLIC_KEY",
        ] {
            assert!(
                !is_framework_client_prefix(expected_hidden),
                "expected {expected_hidden} NOT to be a framework client prefix"
            );
            assert!(!lpm_env::EnvSchema::has_framework_client_prefix(
                expected_hidden
            ));
        }
    }

    #[test]
    fn fail_closed_hides_every_key_including_marker_absent_with_record_and_unsupported_version() {
        let mut marker = Marker::empty("proj-1", ProjectState::Active);
        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let gate = ProjectGate::Marked(marker.clone());

        let valid_bytes = ProtectionRecord::empty("proj-1").encode().expect("encode");

        // Plain with no record is Unprotected.
        let unprotected = evaluate("proj-1", &ProjectGate::Plain, None);
        assert!(!unprotected.is_protected());
        assert!(unprotected.is_key_public("default", "DATABASE_URL"));

        // Plain WITH a protection record fails closed (marker was lost).
        let plain_with_record = evaluate("proj-1", &ProjectGate::Plain, Some(&valid_bytes));
        assert!(plain_with_record.is_protected());
        assert!(!plain_with_record.is_key_public("default", "NEXT_PUBLIC_APP_URL"));
        assert!(!plain_with_record.is_destination_approved(&sample_destination()));

        // Marked without `protected` WITH a protection record fails closed.
        let other_marker = Marker::empty("proj-1", ProjectState::Active);
        let unlisted_record = evaluate(
            "proj-1",
            &ProjectGate::Marked(other_marker),
            Some(&valid_bytes),
        );
        assert!(unlisted_record.is_protected());
        assert!(!unlisted_record.is_key_public("default", "NEXT_PUBLIC_APP_URL"));

        // Unsupported `protected` v2 fails closed even with valid v1 record bytes.
        let mut v2_marker = marker.clone();
        v2_marker
            .features
            .get_mut(PROTECTION_FEATURE)
            .unwrap()
            .version = 2;
        let v2_eval = evaluate(
            "proj-1",
            &ProjectGate::Marked(v2_marker),
            Some(&valid_bytes),
        );
        assert!(matches!(v2_eval, EffectiveProtection::FailClosed { .. }));
        assert!(!v2_eval.is_key_public("default", "NEXT_PUBLIC_APP_URL"));

        // Missing record -> fail closed.
        let missing = evaluate("proj-1", &gate, None);
        assert!(matches!(missing, EffectiveProtection::FailClosed { .. }));
        assert!(!missing.is_key_public("default", "NEXT_PUBLIC_APP_URL"));

        // Malformed record -> fail closed.
        let malformed = evaluate("proj-1", &gate, Some(b"{not json"));
        assert!(matches!(malformed, EffectiveProtection::FailClosed { .. }));
        assert!(!malformed.is_key_public("default", "REACT_APP_NAME"));

        // Damaged gate -> fail closed.
        let damaged_gate = ProjectGate::Damaged(Damage::InvalidMarker("corrupt".to_owned()));
        let damaged = evaluate("proj-1", &damaged_gate, None);
        assert!(matches!(damaged, EffectiveProtection::FailClosed { .. }));
        assert!(!damaged.is_key_public("default", "VITE_URL"));

        // Valid record -> framework prefixes + explicit public keys are public; others hidden.
        let mut rec = ProtectionRecord::empty("proj-1");
        rec.public
            .insert("default".to_owned(), BTreeSet::from(["APP_ENV".to_owned()]));
        rec.destinations.insert(sample_destination());
        let bytes = rec.encode().expect("encode");
        let ok = evaluate("proj-1", &gate, Some(&bytes));
        assert!(ok.is_protected());
        assert!(ok.is_key_public("default", "NEXT_PUBLIC_API"));
        assert!(ok.is_key_public("default", "APP_ENV"));
        assert!(!ok.is_key_public("default", "DATABASE_URL"));
        assert!(ok.is_destination_approved(&sample_destination()));
    }

    #[test]
    fn cli_repair_never_discards_or_deletes_protection_in_any_composite_damage_state() {
        let mut marker = Marker::empty("proj-1", ProjectState::Active);
        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let marker_bytes = marker.encode().expect("encode");
        let overrides_rec = CompanionAccount::Record {
            kind: overrides::OVERRIDES_KIND.to_owned(),
            vault_id: "proj-1".to_owned(),
            part: None,
        };
        let stale_rec = CompanionAccount::Record {
            kind: "stale-kind".to_owned(),
            vault_id: "proj-1".to_owned(),
            part: None,
        };

        // 1. Marker absent + [protection, brokered, overrides] -> NO DiscardProject!
        let missing_marker_composite = assess(
            "proj-1",
            Observed {
                marker: None,
                inventory: Some(&[
                    protection_account("proj-1"),
                    brokered_account("proj-1"),
                    overrides_rec,
                ]),
                ..Observed::default()
            },
        );
        assert!(missing_marker_composite.repairs().is_empty());

        // 2. Unparseable marker + [protection, brokered] -> NO DiscardProject!
        let invalid_marker_with_prot = assess(
            "proj-1",
            Observed {
                marker: Some(b"{not valid marker"),
                inventory: Some(&[protection_account("proj-1"), brokered_account("proj-1")]),
                ..Observed::default()
            },
        );
        assert!(invalid_marker_with_prot.repairs().is_empty());

        // 3. Unparseable marker + Unfinished + protection -> NO DiscardProject!
        let invalid_and_unfinished = assess(
            "proj-1",
            Observed {
                marker: Some(b"{not valid marker"),
                inventory: Some(&[protection_account("proj-1")]),
                unfinished: Some("stuck step"),
                ..Observed::default()
            },
        );
        assert!(invalid_and_unfinished.repairs().is_empty());

        // 4. Valid protected marker + unlisted-kind history damage -> NO DiscardProject!
        let unlisted_damage = [Damage::InvalidRecord {
            kind: "unlisted-kind".to_owned(),
            reason: "corrupt".to_owned(),
        }];
        let protected_plus_unlisted_damage = assess(
            "proj-1",
            Observed {
                marker: Some(&marker_bytes),
                history: &unlisted_damage,
                ..Observed::default()
            },
        );
        assert!(protected_plus_unlisted_damage.repairs().is_empty());

        // 5. Valid marker WITHOUT `protected` + [protection, brokered, stale] ->
        //    RemoveUnlisted plan deletes ONLY `stale`, never `protection` or `brokered`!
        let mut overrides_only_marker = Marker::empty("proj-1", ProjectState::Active);
        overrides_only_marker.features.insert(
            overrides::OVERRIDES_KIND.to_owned(),
            overrides::feature_entry(),
        );
        let plan = plan_unlisted_removal(
            &overrides_only_marker,
            vec![
                protection_account("proj-1"),
                brokered_account("proj-1"),
                stale_rec.clone(),
            ],
        )
        .expect("plan unlisted removal");
        let deleted_accounts: Vec<&CompanionAccount> = plan
            .transactions
            .iter()
            .flat_map(|tx| &tx.changes)
            .filter_map(|change| match change {
                PlannedChange::Delete(account) => Some(account),
                PlannedChange::Move { .. } => None,
            })
            .collect();
        assert_eq!(deleted_accounts, vec![&stale_rec]);

        // 6. Protection v2 marker is never falsely judged as InvalidRecord.
        let mut v2_marker = marker.clone();
        v2_marker
            .features
            .get_mut(PROTECTION_FEATURE)
            .unwrap()
            .version = 2;
        let v2_bytes = v2_marker.encode().expect("encode v2");
        let v2_assessed = assess(
            "proj-1",
            Observed {
                marker: Some(&v2_bytes),
                inventory: Some(&[protection_account("proj-1")]),
                protection: Some(Some(b"{\"schemaVersion\":2,\"futureField\":true}")),
                ..Observed::default()
            },
        );
        assert!(
            v2_assessed.damage.is_empty(),
            "protected v2 must not be judged by v1 parser: {:?}",
            v2_assessed.damage
        );
        assert!(!reads_protection_record(
            "proj-1",
            &ProjectGate::Marked(v2_marker),
            Some(&[protection_account("proj-1")]),
            None,
            None,
        ));
        assert!(reads_protection_record(
            "proj-1",
            &ProjectGate::Marked(marker),
            Some(&[protection_account("proj-1")]),
            None,
            None,
        ));

        // 7. GateError Display for protection/brokered points to LPM Vault only, never `lpm env repair`.
        for kind in [PROTECTION_KIND, BROKERED_KIND] {
            let msg = GateError::Damaged(Damage::MissingRecord {
                kind: kind.to_owned(),
            })
            .to_string();
            assert!(msg.contains("LPM Vault"), "{msg}");
            assert!(!msg.contains("lpm env repair"), "{msg}");
        }
    }

    #[test]
    fn enable_and_disable_write_order_and_downgrade_guards_hold() {
        let rec1 = ProtectionRecord::empty("proj-1");
        let enable_txs = plan_enable_protection("proj-1", None, None, &rec1).expect("plan enable");
        assert_eq!(enable_txs.len(), 2);
        assert!(matches!(
            enable_txs[0][0],
            Mutation::Write {
                account: CompanionAccount::Marker { .. },
                ..
            }
        ));
        assert!(matches!(
            enable_txs[1][0],
            Mutation::Write {
                account: CompanionAccount::Record { ref kind, .. },
                ..
            } if kind == PROTECTION_KIND
        ));

        let mut live_marker: Option<Vec<u8>> = None;
        for tx in &enable_txs {
            let names: Vec<String> = tx.iter().map(|m| m.account().name()).collect();
            let changes: Vec<(&str, Option<&[u8]>)> = tx
                .iter()
                .zip(names.iter())
                .map(|(m, name)| {
                    let bytes = match m {
                        Mutation::Write { value, .. } => Some(value.as_slice()),
                        Mutation::Delete { .. } => None,
                    };
                    (name.as_str(), bytes)
                })
                .collect();
            check_transaction(&changes, |_| Ok(live_marker.clone()), |_| Ok(Vec::new()))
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

        let active_marker =
            Marker::parse("proj-1", live_marker.as_deref().expect("marker")).expect("valid");

        // Updating protection requires strictly increasing generation.
        let mut rec2 = rec1.clone();
        rec2.generation = 2;
        let update_txs = plan_enable_protection("proj-1", Some(&active_marker), Some(&rec1), &rec2)
            .expect("update with higher generation");
        assert_eq!(update_txs.len(), 1);
        assert_eq!(
            plan_enable_protection("proj-1", Some(&active_marker), Some(&rec2), &rec1),
            Err(ProtectionPlanError::GenerationNotMonotonic {
                current: 2,
                next: 1,
            })
        );

        // Enabling over a newer `protected` v2 marker is refused (never downgraded to v1).
        let mut v2_marker = active_marker.clone();
        v2_marker
            .features
            .get_mut(PROTECTION_FEATURE)
            .unwrap()
            .version = 2;
        assert_eq!(
            plan_enable_protection("proj-1", Some(&v2_marker), None, &rec2),
            Err(ProtectionPlanError::UnsupportedFeatureVersion(2))
        );

        // Disabling refuses invalid vault IDs, mismatched markers, and newer protected v2+.
        assert_eq!(
            plan_disable_protection("bad/id", &active_marker, vec![]),
            Err(ProtectionPlanError::InvalidVaultId)
        );
        assert!(matches!(
            plan_disable_protection("other-proj", &active_marker, vec![]),
            Err(ProtectionPlanError::InvalidMarker(_))
        ));
        assert_eq!(
            plan_disable_protection("proj-1", &v2_marker, vec![]),
            Err(ProtectionPlanError::UnsupportedFeatureVersion(2))
        );

        // Disabling ALWAYS writes `state: removing` in tx 0, then deletes records
        // before/with removing the marker in tx 1+.
        let disable_plan = plan_disable_protection(
            "proj-1",
            &active_marker,
            vec![protection_account("proj-1"), brokered_account("proj-1")],
        )
        .expect("plan disable");
        assert_eq!(disable_plan.result, None);
        assert!(
            disable_plan.transactions.len() >= 2,
            "tx 0 must write state: removing before deletion transactions"
        );
        match &disable_plan.transactions[0].marker {
            Some(MarkerChange::Write(removing)) => {
                assert_eq!(
                    removing.feature(PROTECTION_FEATURE).map(|e| e.state),
                    Some(FeatureState::Removing)
                );
            }
            other => panic!("expected tx 0 to write removing marker, got {other:?}"),
        }
        assert!(disable_plan.transactions[0].changes.is_empty());
        let delete_tx = &disable_plan.transactions[1];
        assert!(
            delete_tx
                .changes
                .contains(&PlannedChange::Delete(protection_account("proj-1")))
        );
        assert!(
            delete_tx
                .changes
                .contains(&PlannedChange::Delete(brokered_account("proj-1")))
        );
        assert_eq!(
            disable_plan
                .transactions
                .last()
                .and_then(|tx| tx.marker.as_ref()),
            Some(&MarkerChange::Delete)
        );
    }

    #[test]
    fn frozen_v084_accepts_protected_marker_shape_and_rejects_malformed_or_duplicate_keys() {
        use frozen_v084::{
            V084FeatureState, V084Level, V084Operation, V084Unsupported, authorize_v084,
            is_listed_v084, parse_v084,
        };

        // Standalone protected v1 marker.
        let mut marker = Marker::empty("proj-1", ProjectState::Active);
        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let bytes = marker.encode().expect("encode protected marker");

        let parsed = parse_v084("proj-1", &bytes)
            .expect("v0.84 validator must accept protected v1 marker so repair never discards it");
        assert_eq!(
            parsed.features[PROTECTION_FEATURE].state,
            V084FeatureState::Active
        );
        assert!(is_listed_v084(&parsed, PROTECTION_KIND));
        assert!(is_listed_v084(&parsed, BROKERED_KIND));

        for op in [
            V084Operation::ReadExcludingOverrides,
            V084Operation::ReadApplyingOverrides,
            V084Operation::Write,
        ] {
            assert_eq!(
                authorize_v084(&parsed, op),
                Err(V084Unsupported {
                    feature: "protected".to_owned(),
                    version: 1,
                    level: V084Level::Refuse,
                })
            );
        }
        assert!(authorize_v084(&parsed, V084Operation::Maintenance).is_ok());

        // Removing state is also valid under v0.84 so interrupted disables stay parseable.
        let mut removing = Marker::empty("proj-1", ProjectState::Active);
        removing.features.insert(
            PROTECTION_FEATURE.to_owned(),
            protected_feature_removing_entry(),
        );
        let removing_bytes = removing.encode().expect("encode removing");
        let parsed_removing =
            parse_v084("proj-1", &removing_bytes).expect("v0.84 parses removing marker");
        assert_eq!(
            parsed_removing.features[PROTECTION_FEATURE].state,
            V084FeatureState::Removing
        );

        // Frozen v0.84 rejects kind `"features"`, duplicate feature keys,
        // restoring markers without restore details, and non-v0.84 `from`/`to` restores.
        let kind_features = br#"{"schemaVersion":1,"vaultId":"proj-1","state":"active","features":{"protected":{"version":1,"ifUnsupported":"refuse","kinds":["features"],"state":"active"}}}"#;
        assert!(parse_v084("proj-1", kind_features).is_err());
        assert!(Marker::parse("proj-1", kind_features).is_err());

        let duplicate_features = br#"{"schemaVersion":1,"vaultId":"proj-1","state":"active","features":{"protected":{"version":1,"ifUnsupported":"refuse","kinds":["protection","brokered"],"state":"active"},"protected":{"version":1,"ifUnsupported":"refuse","kinds":["protection","brokered"],"state":"active"}}}"#;
        assert!(parse_v084("proj-1", duplicate_features).is_err());

        let missing_restore = br#"{"schemaVersion":1,"vaultId":"proj-1","state":"restoring","features":{"protected":{"version":1,"ifUnsupported":"refuse","kinds":["protection","brokered"],"state":"active"}}}"#;
        assert!(parse_v084("proj-1", missing_restore).is_err());

        let bogus_from_to_restore = br#"{"schemaVersion":1,"vaultId":"proj-1","state":"restoring","features":{"protected":{"version":1,"ifUnsupported":"refuse","kinds":["protection","brokered"],"state":"active"}},"restore":{"phase":"committing","from":{},"to":{"protected":{"version":1,"ifUnsupported":"refuse","kinds":["protection","brokered"],"state":"active"}}}}"#;
        assert!(parse_v084("proj-1", bogus_from_to_restore).is_err());
        assert!(Marker::parse("proj-1", bogus_from_to_restore).is_err());

        // Real restoring markers produced by the live encoder parse identically under frozen v0.84.
        let restoring = Marker {
            schema_version: 1,
            vault_id: "proj-1".to_owned(),
            state: ProjectState::Restoring,
            features: BTreeMap::from([(PROTECTION_FEATURE.to_owned(), protected_feature_entry())]),
            restore: Some(crate::marker::Restore {
                phase: crate::marker::RestorePhase::Activating,
                replaces: vec![PROTECTION_FEATURE.to_owned()],
                features: BTreeMap::from([(
                    PROTECTION_FEATURE.to_owned(),
                    protected_feature_entry(),
                )]),
            }),
        };
        let restoring_bytes = restoring.encode().expect("encode live restoring marker");
        let parsed_restoring =
            parse_v084("proj-1", &restoring_bytes).expect("v0.84 accepts live restoring marker");
        assert!(is_listed_v084(&parsed_restoring, PROTECTION_KIND));
        assert!(is_listed_v084(&parsed_restoring, BROKERED_KIND));

        // Restoring marker with `protected` in `restore.features` fails closed in `evaluate`.
        let restoring_only = Marker {
            schema_version: 1,
            vault_id: "proj-1".to_owned(),
            state: ProjectState::Restoring,
            features: BTreeMap::new(),
            restore: Some(crate::marker::Restore {
                phase: crate::marker::RestorePhase::Activating,
                replaces: Vec::new(),
                features: BTreeMap::from([(
                    PROTECTION_FEATURE.to_owned(),
                    protected_feature_entry(),
                )]),
            }),
        };
        assert!(matches!(
            evaluate("proj-1", &ProjectGate::Marked(restoring_only), None),
            EffectiveProtection::FailClosed { .. }
        ));
    }

    #[test]
    fn assess_reports_missing_protection_record_and_never_discards_unparseable_protected_marker() {
        let mut active = Marker::empty("proj-1", ProjectState::Active);
        active
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let active_bytes = active.encode().expect("encode active");

        // Active protected v1 with empty inventory must report MissingRecord("protection")
        // and offer zero CLI repairs.
        let missing = assess(
            "proj-1",
            Observed {
                marker: Some(&active_bytes),
                inventory: Some(&[]),
                ..Observed::default()
            },
        );
        assert!(
            missing.damage.contains(&Damage::MissingRecord {
                kind: PROTECTION_KIND.to_owned(),
            }),
            "expected MissingRecord(protection), got {:?}",
            missing.damage
        );
        assert!(missing.repairs().is_empty());

        // Unparseable future markers mentioning "protected" never yield DiscardProject even
        // when inventory is empty or contains only overrides.
        let overrides_only = [CompanionAccount::Record {
            kind: overrides::OVERRIDES_KIND.to_owned(),
            vault_id: "proj-1".to_owned(),
            part: None,
        }];
        for unparseable in [
            br#"{"schemaVersion":2,"vaultId":"proj-1","state":"active","features":{"protected":{"version":1,"ifUnsupported":"refuse","kinds":["protection","brokered"],"state":"active"}}}"#.as_slice(),
            br#"{"schemaVersion":1,"vaultId":"proj-1","state":"active","unknownField":true,"features":{"protected":{"version":1,"ifUnsupported":"refuse","kinds":["protection","brokered"],"state":"active"}}}"#.as_slice(),
        ] {
            for inv in [&[][..], &overrides_only[..]] {
                let assessed = assess(
                    "proj-1",
                    Observed {
                        marker: Some(unparseable),
                        inventory: Some(inv),
                        ..Observed::default()
                    },
                );
                assert!(
                    assessed.repairs().is_empty(),
                    "unparseable protected marker must never get DiscardProject: {:?}",
                    assessed.repairs()
                );
            }
        }
    }

    #[test]
    fn check_transaction_refuses_restore_that_stages_activates_or_replaces_protected() {
        let marker_acct = CompanionAccount::Marker {
            vault_id: "proj-1".to_owned(),
        }
        .name();
        let overrides_entry = FeatureEntry {
            version: 1,
            if_unsupported: Level::Refuse,
            kinds: vec![overrides::OVERRIDES_KIND.to_owned()],
            state: FeatureState::Active,
        };

        for forbidden in [
            // Staging introduces protected without active marker.
            Marker {
                schema_version: 1,
                vault_id: "proj-1".to_owned(),
                state: ProjectState::Restoring,
                features: BTreeMap::new(),
                restore: Some(crate::marker::Restore {
                    phase: crate::marker::RestorePhase::Staging,
                    replaces: Vec::new(),
                    features: BTreeMap::from([(
                        PROTECTION_FEATURE.to_owned(),
                        protected_feature_entry(),
                    )]),
                }),
            },
            // Activating introduces protected without active marker.
            Marker {
                schema_version: 1,
                vault_id: "proj-1".to_owned(),
                state: ProjectState::Restoring,
                features: BTreeMap::new(),
                restore: Some(crate::marker::Restore {
                    phase: crate::marker::RestorePhase::Activating,
                    replaces: Vec::new(),
                    features: BTreeMap::from([(
                        PROTECTION_FEATURE.to_owned(),
                        protected_feature_entry(),
                    )]),
                }),
            },
            // Replacing protected through marker.restore (even with overrides restored).
            Marker {
                schema_version: 1,
                vault_id: "proj-1".to_owned(),
                state: ProjectState::Restoring,
                features: BTreeMap::from([(
                    PROTECTION_FEATURE.to_owned(),
                    protected_feature_entry(),
                )]),
                restore: Some(crate::marker::Restore {
                    phase: crate::marker::RestorePhase::Staging,
                    replaces: vec![PROTECTION_FEATURE.to_owned()],
                    features: BTreeMap::from([(
                        overrides::OVERRIDES_KIND.to_owned(),
                        overrides_entry.clone(),
                    )]),
                }),
            },
        ] {
            let bytes = forbidden.encode().expect("encode");
            let err = check_transaction(
                &[(marker_acct.as_str(), Some(bytes.as_slice()))],
                |_| Ok(None),
                |_| Ok(Vec::new()),
            )
            .expect_err("restore touching protected must be refused");
            assert!(matches!(err, crate::invariants::Refusal::InvalidMarker(_)));

            // Writing a record under an already-live forbidden restoring marker
            // returns `InvalidLiveMarker` rather than claiming this transaction
            // wrote the marker.
            let rec_acct = protection_account("proj-1").name();
            let live_err = check_transaction(
                &[(rec_acct.as_str(), Some(b"{}"))],
                |_| Ok(Some(bytes.clone())),
                |_| Ok(Vec::new()),
            )
            .expect_err("live restore touching protected must return InvalidLiveMarker");
            assert!(matches!(
                live_err,
                crate::invariants::Refusal::InvalidLiveMarker { ref vault_id, .. } if vault_id == "proj-1"
            ));
        }

        // Allowed: restoring `overrides` while `protected` remains active and untouched.
        let allowed = Marker {
            schema_version: 1,
            vault_id: "proj-1".to_owned(),
            state: ProjectState::Restoring,
            features: BTreeMap::from([(PROTECTION_FEATURE.to_owned(), protected_feature_entry())]),
            restore: Some(crate::marker::Restore {
                phase: crate::marker::RestorePhase::Staging,
                replaces: Vec::new(),
                features: BTreeMap::from([(overrides::OVERRIDES_KIND.to_owned(), overrides_entry)]),
            }),
        };
        let allowed_bytes = allowed.encode().expect("encode");
        assert!(
            check_transaction(
                &[(marker_acct.as_str(), Some(allowed_bytes.as_slice()))],
                |_| Ok(None),
                |_| Ok(Vec::new()),
            )
            .is_ok()
        );
    }

    #[test]
    fn valid_marker_with_vault_id_named_protected_still_repairs_overrides_damage() {
        let mut marker = Marker::empty("protected", ProjectState::Active);
        marker.features.insert(
            overrides::OVERRIDES_KIND.to_owned(),
            FeatureEntry {
                version: 1,
                if_unsupported: Level::Refuse,
                kinds: vec![overrides::OVERRIDES_KIND.to_owned()],
                state: FeatureState::Active,
            },
        );
        let bytes = marker.encode().expect("encode");
        let assessed = assess(
            "protected",
            Observed {
                marker: Some(&bytes),
                inventory: Some(&[CompanionAccount::Record {
                    kind: overrides::OVERRIDES_KIND.to_owned(),
                    vault_id: "protected".to_owned(),
                    part: None,
                }]),
                overrides: Some(Some(b"{not valid json")),
                ..Observed::default()
            },
        );
        assert_eq!(
            assessed.repairs(),
            vec![crate::assessment::Repair::RemoveFeature(
                overrides::OVERRIDES_KIND.to_owned()
            )]
        );
    }

    #[test]
    fn current_engine_accepts_protected_v1_and_refuses_future_protected_versions() {
        let mut marker_v1 = Marker::empty("proj-1", ProjectState::Active);
        marker_v1
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let gate_v1 = ProjectGate::Marked(marker_v1);
        for op in [
            Operation::ReadExcludingOverrides,
            Operation::ReadApplyingOverrides,
            Operation::Write,
            Operation::Maintenance,
        ] {
            assert!(
                gate_v1.authorize(op).is_ok(),
                "v1 must be accepted for {op:?}"
            );
        }

        let mut future_entry = protected_feature_entry();
        future_entry.version = PROTECTION_VERSION + 1;
        let mut marker_v2 = Marker::empty("proj-1", ProjectState::Active);
        marker_v2
            .features
            .insert(PROTECTION_FEATURE.to_owned(), future_entry);
        let gate_v2 = ProjectGate::Marked(marker_v2);
        for op in [
            Operation::ReadExcludingOverrides,
            Operation::ReadApplyingOverrides,
            Operation::Write,
        ] {
            assert_eq!(
                gate_v2.authorize(op),
                Err(GateError::Unsupported {
                    feature: PROTECTION_FEATURE.to_owned(),
                    version: PROTECTION_VERSION + 1,
                    level: Level::Refuse,
                })
            );
        }
        assert!(gate_v2.authorize(Operation::Maintenance).is_ok());
    }

    #[test]
    fn brokered_mirror_round_trips_and_fails_closed_on_malformed_or_invalid_entries() {
        let mut mirror = BrokeredMirror::default();
        mirror.0.entry("default".to_owned()).or_default().insert(
            "DATABASE_URL".to_owned(),
            BrokeredKeyEntry {
                binding_id: "bind_pg_1".to_owned(),
                generation: 2,
                kind: "postgresql".to_owned(),
                label: "db.example.com:5432/app".to_owned(),
                hidden_form: "postgres://postgres:[hidden]@db.example.com:5432/app".to_owned(),
                placeholder_shape: "lpm_pg_placeholder".to_owned(),
            },
        );
        let bytes = mirror.encode().expect("encode valid mirror");
        let parsed = BrokeredMirror::parse(&bytes).expect("parse valid mirror");
        assert_eq!(parsed, mirror);
        assert_eq!(
            parsed
                .entry("default", "DATABASE_URL")
                .map(|e| e.label.as_str()),
            Some("db.example.com:5432/app")
        );

        assert_eq!(evaluate_brokered(None), EffectiveBrokered::None);
        assert_eq!(
            evaluate_brokered(Some(&bytes)),
            EffectiveBrokered::Mirror(mirror)
        );
        assert!(matches!(
            evaluate_brokered(Some(b"{malformed")),
            EffectiveBrokered::FailClosed { .. }
        ));

        // Unknown kind, zero generation, and duplicate environment/key entries are rejected.
        let bad_kind = br#"{"default":{"K":{"bindingId":"b","generation":1,"kind":"ssh","label":"h","hiddenForm":"[hidden:K]","placeholderShape":"p"}}}"#;
        assert!(BrokeredMirror::parse(bad_kind).is_err());
        let zero_gen = br#"{"default":{"K":{"bindingId":"b","generation":0,"kind":"http","label":"h","hiddenForm":"[hidden:K]","placeholderShape":"p"}}}"#;
        assert!(BrokeredMirror::parse(zero_gen).is_err());
        let dup_key = br#"{"default":{"K":{"bindingId":"b1","generation":1,"kind":"http","label":"h1","hiddenForm":"[hidden:K]","placeholderShape":"p"},"K":{"bindingId":"b2","generation":1,"kind":"http","label":"h2","hiddenForm":"[hidden:K]","placeholderShape":"p"}}}"#;
        assert!(matches!(
            evaluate_brokered(Some(dup_key)),
            EffectiveBrokered::FailClosed { .. }
        ));
        let dup_env = br#"{"default":{},"default":{}}"#;
        assert!(matches!(
            evaluate_brokered(Some(dup_env)),
            EffectiveBrokered::FailClosed { .. }
        ));
    }

    #[test]
    fn canonical_destination_builders_match_frozen_contract_tuples() {
        let origin = "https://lpm.dev";
        let cases = [
            (
                ApprovedDestination::cloud_push(origin, "usr_1", "v_proj"),
                r#"{"kind":"cloudPush","provider":"lpm@https://lpm.dev","account":"usr_1","project":"v_proj","environment":"all"}"#,
            ),
            (
                ApprovedDestination::cloud_share(origin, "org_1", "v_proj"),
                r#"{"kind":"cloudShare","provider":"lpm@https://lpm.dev","account":"org_1","project":"v_proj","environment":"all"}"#,
            ),
            (
                ApprovedDestination::ci_policy(origin, "usr_1", "v_proj"),
                r#"{"kind":"ciPolicy","provider":"lpm@https://lpm.dev","account":"usr_1","project":"v_proj","environment":"all"}"#,
            ),
            (
                ApprovedDestination::oidc_github(origin, "acme", "12345", "production"),
                r#"{"kind":"oidc","provider":"github@https://lpm.dev","account":"acme","project":"12345","environment":"production"}"#,
            ),
            (
                ApprovedDestination::oidc_gitlab(origin, "67890", "staging"),
                r#"{"kind":"oidc","provider":"gitlab@https://lpm.dev","account":"gitlab","project":"67890","environment":"staging"}"#,
            ),
            (
                ApprovedDestination::oidc_vercel(origin, "team_1", "prj_1", "production"),
                r#"{"kind":"oidc","provider":"vercel@https://lpm.dev","account":"team_1","project":"prj_1","environment":"production"}"#,
            ),
            (
                ApprovedDestination::platform_vercel(
                    DestinationKind::Push,
                    "user_1",
                    "prj_1",
                    "production",
                ),
                r#"{"kind":"push","provider":"vercel","account":"user_1","project":"prj_1","environment":"production"}"#,
            ),
            (
                ApprovedDestination::platform_coolify(
                    DestinationKind::Connect,
                    "https://coolify.example.com",
                    "app_1",
                    "preview",
                ),
                r#"{"kind":"connect","provider":"coolify","account":"https://coolify.example.com","project":"app_1","environment":"preview"}"#,
            ),
            (
                ApprovedDestination::platform_fly(
                    DestinationKind::Push,
                    "org_fly",
                    "app_fly",
                    "production",
                ),
                r#"{"kind":"push","provider":"fly","account":"org_fly","project":"app_fly","environment":"production"}"#,
            ),
            (
                ApprovedDestination::platform_railway(
                    DestinationKind::Push,
                    "env_1",
                    "proj_1",
                    Some("svc_1"),
                    "production",
                ),
                r#"{"kind":"push","provider":"railway","account":"env_1","project":"proj_1/svc_1","environment":"production"}"#,
            ),
            (
                ApprovedDestination::platform_github_actions(
                    DestinationKind::Connect,
                    "acme",
                    "12345",
                    Some("prod"),
                    "production",
                ),
                r#"{"kind":"connect","provider":"github-actions","account":"acme","project":"12345/prod","environment":"production"}"#,
            ),
        ];
        for (dest, expected_json) in cases {
            let mut record = ProtectionRecord::empty("v_proj");
            record.destinations.insert(dest.clone());
            record
                .validate()
                .expect("canonical destination must validate");
            assert_eq!(
                serde_json::to_string(&dest).expect("serialize"),
                expected_json
            );
        }
    }

    #[test]
    fn frozen_v084_engine_refuses_protected_plus_brokered_marker_and_keeps_both_records() {
        let mut marker = Marker::empty("proj-b", ProjectState::Active);
        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        marker.features.insert(
            crate::brokered::BROKERED_FEATURE.to_owned(),
            crate::brokered::brokered_feature_entry(),
        );
        let bytes = marker.encode().expect("encode marker");

        let parsed = frozen_v084::parse_v084("proj-b", &bytes)
            .expect("v0.84 must accept protected v1 + brokered v1 marker");
        for op in [
            frozen_v084::V084Operation::ReadExcludingOverrides,
            frozen_v084::V084Operation::ReadApplyingOverrides,
            frozen_v084::V084Operation::Write,
        ] {
            let err = frozen_v084::authorize_v084(&parsed, op)
                .expect_err("v0.84 must refuse operations on brokered project");
            assert_eq!(err.level, frozen_v084::V084Level::Refuse);
        }
        assert!(
            frozen_v084::authorize_v084(&parsed, frozen_v084::V084Operation::Maintenance).is_ok()
        );
        assert!(
            parsed
                .features
                .values()
                .any(|entry| entry.kinds.iter().any(|k| k == PROTECTION_KIND))
        );
        assert!(
            parsed
                .features
                .values()
                .any(|entry| entry.kinds.iter().any(|k| k == BROKERED_KIND))
        );

        // Current engine accepts brokered v1 and still refuses future brokered v2.
        let gate = crate::assessment::gate_of("proj-b", Some(&bytes));
        for op in [
            crate::gate::Operation::ReadExcludingOverrides,
            crate::gate::Operation::ReadApplyingOverrides,
            crate::gate::Operation::Write,
            crate::gate::Operation::Maintenance,
        ] {
            assert!(
                gate.authorize(op).is_ok(),
                "supported brokered v1 must authorize {op:?}"
            );
        }

        let mut future_marker = marker.clone();
        future_marker
            .features
            .get_mut(crate::brokered::BROKERED_FEATURE)
            .unwrap()
            .version = 2;
        let future_bytes = future_marker.encode().unwrap();
        let future_gate = crate::assessment::gate_of("proj-b", Some(&future_bytes));
        for op in [
            crate::gate::Operation::ReadExcludingOverrides,
            crate::gate::Operation::ReadApplyingOverrides,
            crate::gate::Operation::Write,
        ] {
            let err = future_gate
                .authorize(op)
                .expect_err("future brokered v2 must refuse operations");
            assert_eq!(
                err,
                crate::gate::GateError::Unsupported {
                    feature: "brokered".to_owned(),
                    version: 2,
                    level: Level::Refuse,
                }
            );
        }
        assert!(
            future_gate
                .authorize(crate::gate::Operation::Maintenance)
                .is_ok()
        );

        // Disabling `protected` while `brokered` is still present must be refused.
        assert_eq!(
            plan_disable_protection("proj-b", &marker, Vec::new()),
            Err(ProtectionPlanError::BrokeredFeatureStillActive)
        );
    }
}
