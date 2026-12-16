use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use lpm_env_companion::account::CompanionAccount;
use lpm_env_companion::brokered::BROKERED_FEATURE;
use lpm_env_companion::graph::{AccessClass, BROKERED_SENTINEL_KIND, record_access_class};
use lpm_env_companion::marker::{FeatureState, Level, Marker};
use lpm_env_companion::protection::{BROKERED_KIND, PROTECTION_FEATURE, PROTECTION_KIND};
use zeroize::Zeroizing;

use crate::messages::{
    EnvironmentClass, EnvironmentScope, KeychainBatchRequest, RequestMode, TypedKeychainOp,
    WriteAccessIntent, classify_environment,
};
use crate::{
    CACHE_HMAC_ACCOUNT, MAX_BATCH_OPS, TRANSACTION_MARKER_ACCOUNT, TRANSACTION_STAGE_PREFIX,
};

/// Keychain field allowlist for each typed operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationFieldAllowlist {
    pub read_data: bool,
    pub read_attributes: bool,
    pub scoped_list: bool,
    pub write_fields: AllowedWriteFields,
    pub delete: bool,
}

/// Exact Keychain attributes a mutating typed operation is allowed to touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedWriteFields {
    None,
    /// Only `kSecValueData`, `kSecAttrLabel`, and `kSecAttrDescription`
    /// (preserves existing access control).
    DataAndMetadataOnly,
    /// `kSecValueData`, `kSecAttrLabel`, `kSecAttrDescription`, and upgrading
    /// to `kSecAttrAccessControl = userPresence` + approval marker. Never
    /// weakens access control or accepts arbitrary ACLs.
    DataMetadataAndUpgradeApproval,
}

impl TypedKeychainOp {
    /// Returns the strict field allowlist enforced for this operation variant.
    #[inline]
    pub const fn field_allowlist(&self) -> OperationFieldAllowlist {
        match self {
            Self::ReadData { include_access, .. } => OperationFieldAllowlist {
                read_data: true,
                read_attributes: *include_access,
                scoped_list: false,
                write_fields: AllowedWriteFields::None,
                delete: false,
            },
            Self::ReadAttributes { .. } => OperationFieldAllowlist {
                read_data: false,
                read_attributes: true,
                scoped_list: false,
                write_fields: AllowedWriteFields::None,
                delete: false,
            },
            Self::ScopedList { .. } => OperationFieldAllowlist {
                read_data: false,
                read_attributes: true,
                scoped_list: true,
                write_fields: AllowedWriteFields::None,
                delete: false,
            },
            Self::Update { access, .. } | Self::Add { access, .. } => OperationFieldAllowlist {
                read_data: false,
                read_attributes: false,
                scoped_list: false,
                write_fields: match access {
                    WriteAccessIntent::KeepExisting | WriteAccessIntent::Automatic => {
                        AllowedWriteFields::DataAndMetadataOnly
                    }
                    WriteAccessIntent::RequireApproval => {
                        AllowedWriteFields::DataMetadataAndUpgradeApproval
                    }
                },
                delete: false,
            },
            Self::Delete { .. } => OperationFieldAllowlist {
                read_data: false,
                read_attributes: false,
                scoped_list: false,
                write_fields: AllowedWriteFields::None,
                delete: true,
            },
        }
    }
}

/// Classification of a Keychain account relative to a vault window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountKind {
    /// The project's shared values blob (`{vault_id}`).
    Values,
    /// The project's companion feature marker.
    Marker,
    /// A companion record (`kind`) belonging to this vault (with optional part).
    CompanionRecord { kind: String, follows_values: bool },
    /// A staged transaction item explicitly authorized by the open journal.
    TransactionStage,
    /// The companion transaction journal marker (`__vault_transaction_v3__`).
    TransactionJournal,
    /// The Mac-level cache HMAC key (`__lpm_cache_hmac__`), read-only for proxy.
    CacheHmacKey,
}

/// Three-state representation of the project's existing feature marker so
/// missing caller context never silently masquerades as "no marker exists".
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", content = "bytes", rename_all = "snake_case")]
pub enum ExistingMarkerState {
    /// Confirmed absent in Keychain.
    Absent,
    /// Confirmed present with these raw bytes.
    Present(Vec<u8>),
    /// Caller did not supply the existing marker state; marker mutations fail
    /// closed.
    #[default]
    Unknown,
}

/// Validation context describing the vault and state an operation runs against.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountScopeContext {
    pub vault_id: String,
    #[serde(default)]
    pub values_require_approval: bool,
    #[serde(default)]
    pub allowed_stage_accounts: Vec<String>,
    #[serde(default)]
    pub existing_marker: ExistingMarkerState,
}

/// Reason a typed Keychain operation or batch is rejected before execution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OperationPolicyViolation {
    #[error("batch contains {count} operations, exceeding limit {MAX_BATCH_OPS}")]
    BatchSizeInvalid { count: usize },
    #[error("invalid home scope: {0}")]
    InvalidHomeScope(String),
    #[error("invalid vault id")]
    InvalidVaultId,
    #[error("invalid environment scope: {0}")]
    InvalidEnvironmentScope(String),
    #[error("account `{account}` is outside vault `{vault_id}`")]
    AccountOutOfScope { vault_id: String, account: String },
    #[error("mutating `{kind}` records through the broker proxy is forbidden")]
    ForbiddenProtectionRecordMutation { kind: String },
    #[error("mutating cache HMAC key through the broker proxy is forbidden")]
    ForbiddenCacheHmacMutation,
    #[error("marker update would remove protected or brokered features through the broker proxy")]
    ForbiddenMarkerDowngrade,
    #[error("writing `{account}` without approval while values require approval is forbidden")]
    WeakenedRecordApproval { account: String },
    #[error("Add operation for `{account}` cannot use KeepExisting access intent")]
    InvalidAddAccessIntent { account: String },
    #[error("writes are refused while the Mac is locked")]
    WriteWhileLocked,
    #[error("values write or delete requires AllProjectEnvironments scope")]
    ValuesWriteRequiresAllEnvironments,
    #[error("duplicate operation_id `{0}` in the same batch")]
    DuplicateOperationId(String),
}

/// Maximum byte length of a vault identifier accepted by the broker policy.
const MAX_VAULT_ID_BYTES: usize = 128;

/// Validates that `vault_id` is a canonical project vault identifier and not a
/// reserved Keychain account (such as `__lpm_cache_hmac__`,
/// `__vault_transaction_v3__`, or a `lpm:` companion account).
#[inline]
pub fn is_valid_vault_id(vault_id: &str) -> bool {
    !vault_id.is_empty()
        && vault_id.len() <= MAX_VAULT_ID_BYTES
        && !vault_id.starts_with("__")
        && !vault_id.starts_with('~')
        && vault_id != "."
        && !vault_id.contains("..")
        && !vault_id
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
}

/// Validates that `account` belongs to `vault_id` (or an open journal's
/// `allowed_stage_accounts`) and classifies its [`AccountKind`].
pub fn validate_account_for_vault(
    vault_id: &str,
    account: &str,
    allowed_stage_accounts: &[String],
) -> Result<AccountKind, OperationPolicyViolation> {
    if !is_valid_vault_id(vault_id) || account.is_empty() {
        return Err(OperationPolicyViolation::InvalidVaultId);
    }
    if account == vault_id {
        return Ok(AccountKind::Values);
    }
    if account == TRANSACTION_MARKER_ACCOUNT {
        return Ok(AccountKind::TransactionJournal);
    }
    if account == CACHE_HMAC_ACCOUNT {
        return Ok(AccountKind::CacheHmacKey);
    }
    if account.starts_with(TRANSACTION_STAGE_PREFIX) {
        if allowed_stage_accounts
            .iter()
            .any(|allowed| allowed == account)
        {
            return Ok(AccountKind::TransactionStage);
        }
        return Err(OperationPolicyViolation::AccountOutOfScope {
            vault_id: vault_id.to_owned(),
            account: account.to_owned(),
        });
    }
    if let Some(parsed) = CompanionAccount::parse(account)
        && parsed.vault_id() == vault_id
    {
        return match parsed {
            CompanionAccount::Marker { .. } => Ok(AccountKind::Marker),
            CompanionAccount::Record { kind, part, .. } => {
                let follows = record_access_class(&kind, part) == AccessClass::FollowsValues;
                Ok(AccountKind::CompanionRecord {
                    kind,
                    follows_values: follows,
                })
            }
            CompanionAccount::Staged { .. } => {
                if allowed_stage_accounts
                    .iter()
                    .any(|allowed| allowed == account)
                {
                    Ok(AccountKind::TransactionStage)
                } else {
                    Err(OperationPolicyViolation::AccountOutOfScope {
                        vault_id: vault_id.to_owned(),
                        account: account.to_owned(),
                    })
                }
            }
        };
    }
    Err(OperationPolicyViolation::AccountOutOfScope {
        vault_id: vault_id.to_owned(),
        account: account.to_owned(),
    })
}

/// Checks that a marker update never removes or weakens `protected` or
/// `brokered` (version, `ifUnsupported` floor, `Active` state, or required
/// kinds) through the broker proxy.
pub fn validate_marker_update_preserves_protection(
    vault_id: &str,
    existing_marker: &ExistingMarkerState,
    new_marker_bytes: &[u8],
) -> Result<(), OperationPolicyViolation> {
    let existing_bytes = match existing_marker {
        ExistingMarkerState::Absent => return Ok(()),
        ExistingMarkerState::Unknown => {
            return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
        }
        ExistingMarkerState::Present(bytes) => bytes.as_slice(),
    };
    let Ok(existing) = Marker::parse(vault_id, existing_bytes) else {
        return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
    };
    let existing_prot = existing.feature(PROTECTION_FEATURE);
    let existing_brokered = existing.feature(BROKERED_FEATURE);
    if existing_prot.is_none() && existing_brokered.is_none() {
        return Ok(());
    }
    let Ok(updated) = Marker::parse(vault_id, new_marker_bytes) else {
        return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
    };
    if updated.state != existing.state || updated.restore != existing.restore {
        return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
    }
    if let Some(existing_prot) = existing_prot {
        let Some(updated_prot) = updated.feature(PROTECTION_FEATURE) else {
            return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
        };
        if updated_prot.version < existing_prot.version
            || updated_prot.if_unsupported < existing_prot.if_unsupported
            || updated_prot.if_unsupported < Level::Refuse
            || (existing_prot.state == FeatureState::Active
                && updated_prot.state != FeatureState::Active)
        {
            return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
        }
        for required_kind in &existing_prot.kinds {
            if (required_kind == PROTECTION_KIND || required_kind == BROKERED_KIND)
                && !updated_prot.kinds.iter().any(|k| k == required_kind)
            {
                return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
            }
        }
    }
    if let Some(existing_brokered) = existing_brokered {
        let Some(updated_brokered) = updated.feature(BROKERED_FEATURE) else {
            return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
        };
        if updated_brokered.version < existing_brokered.version
            || updated_brokered.if_unsupported < existing_brokered.if_unsupported
            || updated_brokered.if_unsupported < Level::Refuse
            || (existing_brokered.state == FeatureState::Active
                && updated_brokered.state != FeatureState::Active)
        {
            return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
        }
        for required_kind in &existing_brokered.kinds {
            if required_kind == BROKERED_SENTINEL_KIND
                && !updated_brokered.kinds.iter().any(|k| k == required_kind)
            {
                return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
            }
        }
    }
    Ok(())
}

/// Checks whether an operation attempts to create or overwrite a protected
/// record without approval while values require approval.
fn check_approval_parity(
    op: &TypedKeychainOp,
    account: &str,
    values_require_approval: bool,
) -> Result<(), OperationPolicyViolation> {
    if values_require_approval
        && matches!(
            op,
            TypedKeychainOp::Add {
                access: WriteAccessIntent::Automatic,
                ..
            } | TypedKeychainOp::Update {
                access: WriteAccessIntent::Automatic,
                ..
            }
        )
    {
        return Err(OperationPolicyViolation::WeakenedRecordApproval {
            account: account.to_owned(),
        });
    }
    Ok(())
}

/// Validates a single [`TypedKeychainOp`] against its allowlist, vault scope,
/// and forbidden-mutation rules.
pub fn validate_operation(
    op: &TypedKeychainOp,
    ctx: &AccountScopeContext,
    mode: RequestMode,
) -> Result<Option<AccountKind>, OperationPolicyViolation> {
    op.environments()
        .validate()
        .map_err(OperationPolicyViolation::InvalidEnvironmentScope)?;

    if mode == RequestMode::LockedScreenCacheOnly && op.is_mutating() {
        return Err(OperationPolicyViolation::WriteWhileLocked);
    }

    let Some(account) = op.account() else {
        return Ok(None);
    };
    let kind = validate_account_for_vault(&ctx.vault_id, account, &ctx.allowed_stage_accounts)?;

    if !op.is_mutating() {
        return Ok(Some(kind));
    }

    if matches!(
        op,
        TypedKeychainOp::Add {
            access: WriteAccessIntent::KeepExisting,
            ..
        }
    ) {
        return Err(OperationPolicyViolation::InvalidAddAccessIntent {
            account: account.to_owned(),
        });
    }

    match &kind {
        AccountKind::CacheHmacKey => {
            return Err(OperationPolicyViolation::ForbiddenCacheHmacMutation);
        }
        AccountKind::CompanionRecord { kind: rec_kind, .. }
            if rec_kind == PROTECTION_KIND
                || rec_kind == BROKERED_KIND
                || rec_kind == BROKERED_SENTINEL_KIND =>
        {
            return Err(
                OperationPolicyViolation::ForbiddenProtectionRecordMutation {
                    kind: rec_kind.clone(),
                },
            );
        }
        AccountKind::Marker => match op {
            TypedKeychainOp::Delete { .. } => match &ctx.existing_marker {
                ExistingMarkerState::Absent => {}
                ExistingMarkerState::Unknown => {
                    return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
                }
                ExistingMarkerState::Present(existing) => {
                    let Ok(parsed) = Marker::parse(&ctx.vault_id, existing) else {
                        return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
                    };
                    if parsed.feature(PROTECTION_FEATURE).is_some()
                        || parsed.feature(BROKERED_FEATURE).is_some()
                    {
                        return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
                    }
                }
            },
            TypedKeychainOp::Update { data, .. } | TypedKeychainOp::Add { data, .. } => {
                validate_marker_update_preserves_protection(
                    &ctx.vault_id,
                    &ctx.existing_marker,
                    data.as_slice(),
                )?;
            }
            _ => {}
        },
        AccountKind::Values => {
            if *op.environments() != EnvironmentScope::AllProjectEnvironments {
                return Err(OperationPolicyViolation::ValuesWriteRequiresAllEnvironments);
            }
            check_approval_parity(op, account, ctx.values_require_approval)?;
        }
        AccountKind::CompanionRecord {
            follows_values: true,
            ..
        }
        | AccountKind::TransactionStage => {
            check_approval_parity(op, account, ctx.values_require_approval)?;
        }
        AccountKind::CompanionRecord {
            follows_values: false,
            ..
        }
        | AccountKind::TransactionJournal => {}
    }

    Ok(Some(kind))
}

/// Validates every operation and metadata field of a [`KeychainBatchRequest`].
pub fn validate_batch_request(
    request: &KeychainBatchRequest,
    ctx: &AccountScopeContext,
) -> Result<Vec<Option<AccountKind>>, OperationPolicyViolation> {
    request
        .home
        .validate()
        .map_err(OperationPolicyViolation::InvalidHomeScope)?;
    if !is_valid_vault_id(&request.vault_id) || request.vault_id != ctx.vault_id {
        return Err(OperationPolicyViolation::InvalidVaultId);
    }
    if request.operations.is_empty() || request.operations.len() > MAX_BATCH_OPS {
        return Err(OperationPolicyViolation::BatchSizeInvalid {
            count: request.operations.len(),
        });
    }
    let mut seen_ids = BTreeSet::new();
    let mut kinds = Vec::with_capacity(request.operations.len());
    for op in &request.operations {
        if let Some(op_id) = op.operation_id()
            && !seen_ids.insert(op_id.as_str())
        {
            return Err(OperationPolicyViolation::DuplicateOperationId(
                op_id.as_str().to_owned(),
            ));
        }
        kinds.push(validate_operation(op, ctx, request.mode)?);
    }
    Ok(kinds)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ValuesBlobEnvelope<'a> {
    #[serde(borrow)]
    environments: BTreeMap<Cow<'a, str>, &'a serde_json::value::RawValue>,
}

#[derive(serde::Serialize)]
struct ProjectedValuesEnvelope<'a> {
    environments: BTreeMap<&'a str, &'a serde_json::value::RawValue>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ValuesBlobClassesEnvelope<'a> {
    #[serde(borrow)]
    environments: BTreeMap<Cow<'a, str>, serde::de::IgnoredAny>,
}

/// Parses a stored JSON values blob (`{"environments": { env_name: { key: value } }}`)
/// and returns only the environments whose [`EnvironmentClass`] is in
/// `allowed_classes`, plus a `projected` flag that is `true` iff one or more
/// environments were omitted.
///
/// Uses borrowed [`serde_json::value::RawValue`] slices so excluded environment
/// secrets are never decoded into heap-allocated strings.
pub fn project_values_blob_for_classes(
    raw_json: &[u8],
    sensitive_environments: &BTreeSet<String>,
    allowed_classes: &BTreeSet<EnvironmentClass>,
) -> Result<(Zeroizing<Vec<u8>>, bool), String> {
    let envelope: ValuesBlobEnvelope<'_> = serde_json::from_slice(raw_json)
        .map_err(|err| format!("invalid values blob JSON for projection: {err}"))?;
    let mut projected_map: BTreeMap<&str, &serde_json::value::RawValue> = BTreeMap::new();
    let mut omitted_any = false;
    let mut estimated_len: usize = 32;
    for (env_name, raw_vars) in &envelope.environments {
        let class = classify_environment(env_name, sensitive_environments);
        if allowed_classes.contains(&class) {
            estimated_len = estimated_len
                .saturating_add(env_name.len())
                .saturating_add(raw_vars.get().len())
                .saturating_add(8);
            projected_map.insert(env_name.as_ref(), *raw_vars);
        } else {
            omitted_any = true;
        }
    }
    let out = ProjectedValuesEnvelope {
        environments: projected_map,
    };
    let mut writer = crate::messages::BoundedZeroizingWriter::with_capacity(
        estimated_len,
        crate::MAX_MESSAGE_BYTES,
    );
    serde_json::to_writer(&mut writer, &out).map_err(|err| {
        if writer.exceeded {
            format!(
                "projected values blob exceeds {} bytes",
                crate::MAX_MESSAGE_BYTES
            )
        } else {
            format!("failed to encode projected values blob: {err}")
        }
    })?;
    Ok((writer.buf, omitted_any))
}

/// Returns every [`EnvironmentClass`] present in a stored JSON values blob
/// (`{"environments": { ... }}`) without decoding or allocating any secret values.
pub fn classes_present_in_values_blob(
    raw_json: &[u8],
    sensitive_environments: &BTreeSet<String>,
) -> Result<BTreeSet<EnvironmentClass>, String> {
    let envelope: ValuesBlobClassesEnvelope<'_> = serde_json::from_slice(raw_json)
        .map_err(|err| format!("invalid values blob JSON: {err}"))?;
    Ok(envelope
        .environments
        .keys()
        .map(|env_name| classify_environment(env_name, sensitive_environments))
        .collect())
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OverridesRecordEnvelope<'a> {
    schema_version: u16,
    #[serde(borrow)]
    vault_id: Cow<'a, str>,
    #[serde(borrow)]
    environments: BTreeMap<Cow<'a, str>, &'a serde_json::value::RawValue>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ProjectedOverridesEnvelope<'a> {
    schema_version: u16,
    vault_id: &'a str,
    environments: BTreeMap<&'a str, &'a serde_json::value::RawValue>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OverridesClassesEnvelope<'a> {
    schema_version: u16,
    #[serde(borrow)]
    vault_id: Cow<'a, str>,
    #[serde(borrow)]
    environments: BTreeMap<Cow<'a, str>, serde::de::IgnoredAny>,
}

/// Parses a stored personal-overrides companion record
/// (`{"schemaVersion": 1|2, "vaultId": "…", "environments": { … }}`) and
/// returns only the environments whose [`EnvironmentClass`] is in
/// `allowed_classes`, plus a `projected` flag that is `true` iff one or more
/// environments were omitted.
///
/// Uses borrowed [`serde_json::value::RawValue`] slices so excluded override
/// secrets are never decoded into heap-allocated strings.
pub fn project_overrides_record_for_classes(
    expected_vault_id: &str,
    raw_json: &[u8],
    sensitive_environments: &BTreeSet<String>,
    allowed_classes: &BTreeSet<EnvironmentClass>,
) -> Result<(Zeroizing<Vec<u8>>, bool), String> {
    let envelope: OverridesRecordEnvelope<'_> = serde_json::from_slice(raw_json)
        .map_err(|err| format!("invalid overrides record JSON for projection: {err}"))?;
    if !matches!(envelope.schema_version, 1 | 2) {
        return Err(format!(
            "unsupported overrides record schemaVersion {}",
            envelope.schema_version
        ));
    }
    if envelope.vault_id != expected_vault_id {
        return Err("overrides record vaultId does not match requested vault".to_owned());
    }
    let mut projected_map: BTreeMap<&str, &serde_json::value::RawValue> = BTreeMap::new();
    let mut omitted_any = false;
    let mut estimated_len: usize = 64usize.saturating_add(envelope.vault_id.len());
    for (env_name, raw_env) in &envelope.environments {
        let class = classify_environment(env_name, sensitive_environments);
        if allowed_classes.contains(&class) {
            estimated_len = estimated_len
                .saturating_add(env_name.len())
                .saturating_add(raw_env.get().len())
                .saturating_add(8);
            projected_map.insert(env_name.as_ref(), *raw_env);
        } else {
            omitted_any = true;
        }
    }
    let out = ProjectedOverridesEnvelope {
        schema_version: envelope.schema_version,
        vault_id: envelope.vault_id.as_ref(),
        environments: projected_map,
    };
    let mut writer = crate::messages::BoundedZeroizingWriter::with_capacity(
        estimated_len,
        crate::MAX_MESSAGE_BYTES,
    );
    serde_json::to_writer(&mut writer, &out).map_err(|err| {
        if writer.exceeded {
            format!(
                "projected overrides record exceeds {} bytes",
                crate::MAX_MESSAGE_BYTES
            )
        } else {
            format!("failed to encode projected overrides record: {err}")
        }
    })?;
    Ok((writer.buf, omitted_any))
}

/// Returns every [`EnvironmentClass`] present in a stored personal-overrides
/// companion record without decoding or allocating any override secret values.
pub fn classes_present_in_overrides_record(
    expected_vault_id: &str,
    raw_json: &[u8],
    sensitive_environments: &BTreeSet<String>,
) -> Result<BTreeSet<EnvironmentClass>, String> {
    let envelope: OverridesClassesEnvelope<'_> = serde_json::from_slice(raw_json)
        .map_err(|err| format!("invalid overrides record JSON: {err}"))?;
    if !matches!(envelope.schema_version, 1 | 2) {
        return Err(format!(
            "unsupported overrides record schemaVersion {}",
            envelope.schema_version
        ));
    }
    if envelope.vault_id != expected_vault_id {
        return Err("overrides record vaultId does not match requested vault".to_owned());
    }
    Ok(envelope
        .environments
        .keys()
        .map(|env_name| classify_environment(env_name, sensitive_environments))
        .collect())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use lpm_env_companion::account::{marker_account, record_account};
    use lpm_env_companion::marker::ProjectState;
    use lpm_env_companion::protection::protected_feature_entry;

    use super::*;
    use crate::messages::{HomeScope, OperationId};

    fn test_home() -> HomeScope {
        HomeScope {
            home_digest: "a".repeat(64),
            credential_scope: None,
        }
    }

    fn protected_marker_bytes(vault_id: &str) -> Vec<u8> {
        let mut marker = Marker::empty(vault_id, ProjectState::Active);
        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        marker.encode().expect("encode protected marker")
    }

    #[test]
    fn forbids_protection_and_brokered_mutations_and_marker_downgrade() {
        let vault_id = "proj-1";
        let ctx = AccountScopeContext {
            vault_id: vault_id.to_owned(),
            values_require_approval: true,
            allowed_stage_accounts: vec![format!("{TRANSACTION_STAGE_PREFIX}tx1:0")],
            existing_marker: ExistingMarkerState::Present(protected_marker_bytes(vault_id)),
        };

        for forbidden_kind in [PROTECTION_KIND, BROKERED_KIND] {
            let op = TypedKeychainOp::Update {
                operation_id: OperationId::new("op-1").unwrap(),
                account: record_account(forbidden_kind, vault_id, None),
                data: Zeroizing::new(b"{}".to_vec()),
                access: WriteAccessIntent::KeepExisting,
                environments: EnvironmentScope::AllProjectEnvironments,
            };
            assert!(matches!(
                validate_operation(&op, &ctx, RequestMode::Normal),
                Err(OperationPolicyViolation::ForbiddenProtectionRecordMutation { .. })
            ));
            let del = TypedKeychainOp::Delete {
                operation_id: OperationId::new("op-2").unwrap(),
                account: record_account(forbidden_kind, vault_id, None),
                environments: EnvironmentScope::AllProjectEnvironments,
            };
            assert!(matches!(
                validate_operation(&del, &ctx, RequestMode::Normal),
                Err(OperationPolicyViolation::ForbiddenProtectionRecordMutation { .. })
            ));
        }

        // Removing `protected` from marker is refused.
        let plain_marker = Marker::empty(vault_id, ProjectState::Active)
            .encode()
            .expect("encode plain");
        let downgrade = TypedKeychainOp::Update {
            operation_id: OperationId::new("op-3").unwrap(),
            account: marker_account(vault_id),
            data: Zeroizing::new(plain_marker.clone()),
            access: WriteAccessIntent::KeepExisting,
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        assert_eq!(
            validate_operation(&downgrade, &ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::ForbiddenMarkerDowngrade)
        );

        // Weakening ifUnsupported or state on `protected` is refused.
        let mut weakened_level = Marker::empty(vault_id, ProjectState::Active);
        let mut entry = protected_feature_entry();
        entry.if_unsupported = Level::ReadOnly;
        weakened_level
            .features
            .insert(PROTECTION_FEATURE.to_owned(), entry);
        let weaken_level_op = TypedKeychainOp::Update {
            operation_id: OperationId::new("op-4").unwrap(),
            account: marker_account(vault_id),
            data: Zeroizing::new(weakened_level.encode().unwrap()),
            access: WriteAccessIntent::KeepExisting,
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        assert_eq!(
            validate_operation(&weaken_level_op, &ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::ForbiddenMarkerDowngrade)
        );

        let mut removing_state = Marker::empty(vault_id, ProjectState::Active);
        let mut rem_entry = protected_feature_entry();
        rem_entry.state = FeatureState::Removing;
        removing_state
            .features
            .insert(PROTECTION_FEATURE.to_owned(), rem_entry);
        let weaken_state_op = TypedKeychainOp::Update {
            operation_id: OperationId::new("op-5").unwrap(),
            account: marker_account(vault_id),
            data: Zeroizing::new(removing_state.encode().unwrap()),
            access: WriteAccessIntent::KeepExisting,
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        assert_eq!(
            validate_operation(&weaken_state_op, &ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::ForbiddenMarkerDowngrade)
        );

        // Unparseable existing marker fails closed on both Delete and Update.
        let damaged_ctx = AccountScopeContext {
            existing_marker: ExistingMarkerState::Present(b"{not valid marker json".to_vec()),
            ..ctx.clone()
        };
        let del_marker = TypedKeychainOp::Delete {
            operation_id: OperationId::new("op-6").unwrap(),
            account: marker_account(vault_id),
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        assert_eq!(
            validate_operation(&del_marker, &damaged_ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::ForbiddenMarkerDowngrade)
        );

        // Unknown existing marker fails closed on both Delete and Update.
        let unknown_ctx = AccountScopeContext {
            existing_marker: ExistingMarkerState::Unknown,
            ..ctx
        };
        assert_eq!(
            validate_operation(&del_marker, &unknown_ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::ForbiddenMarkerDowngrade)
        );
        let upd_unknown = TypedKeychainOp::Update {
            operation_id: OperationId::new("op-7").unwrap(),
            account: marker_account(vault_id),
            data: Zeroizing::new(plain_marker),
            access: WriteAccessIntent::KeepExisting,
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        assert_eq!(
            validate_operation(&upd_unknown, &unknown_ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::ForbiddenMarkerDowngrade)
        );

        // Changing project-level state or restore on a protected marker is refused.
        let mut restoring_marker = Marker::empty(vault_id, ProjectState::Restoring);
        restoring_marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        restoring_marker.restore = Some(lpm_env_companion::marker::Restore {
            phase: lpm_env_companion::marker::RestorePhase::Staging,
            replaces: vec![PROTECTION_FEATURE.to_owned()],
            features: BTreeMap::from([(PROTECTION_FEATURE.to_owned(), protected_feature_entry())]),
        });
        let state_change_op = TypedKeychainOp::Update {
            operation_id: OperationId::new("op-8").unwrap(),
            account: marker_account(vault_id),
            data: Zeroizing::new(restoring_marker.encode().unwrap()),
            access: WriteAccessIntent::KeepExisting,
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        let protected_ctx = AccountScopeContext {
            existing_marker: ExistingMarkerState::Present(protected_marker_bytes(vault_id)),
            ..unknown_ctx
        };
        assert_eq!(
            validate_operation(&state_change_op, &protected_ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::ForbiddenMarkerDowngrade)
        );
    }

    #[test]
    fn enforces_account_scope_stage_allowlist_and_approval_parity() {
        let vault_id = "proj-1";
        let ctx = AccountScopeContext {
            vault_id: vault_id.to_owned(),
            values_require_approval: true,
            allowed_stage_accounts: vec![format!("{TRANSACTION_STAGE_PREFIX}tx1:0")],
            existing_marker: ExistingMarkerState::Absent,
        };

        // Reserved vault_id cannot bypass CacheHmacKey / TransactionJournal guards.
        for bad_vault_id in [
            CACHE_HMAC_ACCOUNT,
            TRANSACTION_MARKER_ACCOUNT,
            "lpm:m:other",
            "../escape",
            "",
        ] {
            assert_eq!(
                validate_account_for_vault(bad_vault_id, bad_vault_id, &[]),
                Err(OperationPolicyViolation::InvalidVaultId)
            );
        }

        // Other vault's account is refused.
        let cross_vault = TypedKeychainOp::ReadData {
            account: "other-vault".to_owned(),
            include_access: false,
            environments: EnvironmentScope::single("default"),
        };
        assert!(matches!(
            validate_operation(&cross_vault, &ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::AccountOutOfScope { .. })
        ));

        // Unlisted stage account is refused; listed stage account is allowed.
        let unlisted_stage = TypedKeychainOp::Delete {
            operation_id: OperationId::new("op-stage-bad").unwrap(),
            account: format!("{TRANSACTION_STAGE_PREFIX}tx2:0"),
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        assert!(matches!(
            validate_operation(&unlisted_stage, &ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::AccountOutOfScope { .. })
        ));
        let listed_stage = TypedKeychainOp::Delete {
            operation_id: OperationId::new("op-stage-ok").unwrap(),
            account: format!("{TRANSACTION_STAGE_PREFIX}tx1:0"),
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        assert!(validate_operation(&listed_stage, &ctx, RequestMode::Normal).is_ok());

        // Writing values, stages, or follows-values records as Automatic while
        // values require approval is refused.
        for acct in [
            vault_id.to_owned(),
            record_account("overrides", vault_id, None),
            format!("{TRANSACTION_STAGE_PREFIX}tx1:0"),
        ] {
            for op in [
                TypedKeychainOp::Add {
                    operation_id: OperationId::new("op-weak-add").unwrap(),
                    account: acct.clone(),
                    data: Zeroizing::new(b"{}".to_vec()),
                    access: WriteAccessIntent::Automatic,
                    environments: EnvironmentScope::AllProjectEnvironments,
                },
                TypedKeychainOp::Update {
                    operation_id: OperationId::new("op-weak-upd").unwrap(),
                    account: acct.clone(),
                    data: Zeroizing::new(b"{}".to_vec()),
                    access: WriteAccessIntent::Automatic,
                    environments: EnvironmentScope::AllProjectEnvironments,
                },
            ] {
                assert!(
                    matches!(
                        validate_operation(&op, &ctx, RequestMode::Normal),
                        Err(OperationPolicyViolation::WeakenedRecordApproval { .. })
                    ),
                    "expected WeakenedRecordApproval for {acct}"
                );
            }
        }

        // Add with KeepExisting is refused.
        let bad_add = TypedKeychainOp::Add {
            operation_id: OperationId::new("op-add-keep").unwrap(),
            account: record_account("overrides", vault_id, None),
            data: Zeroizing::new(b"{}".to_vec()),
            access: WriteAccessIntent::KeepExisting,
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        assert!(matches!(
            validate_operation(&bad_add, &ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::InvalidAddAccessIntent { .. })
        ));

        // Values write OR delete with single-env scope is refused.
        for op in [
            TypedKeychainOp::Update {
                operation_id: OperationId::new("op-narrow-upd").unwrap(),
                account: vault_id.to_owned(),
                data: Zeroizing::new(b"{}".to_vec()),
                access: WriteAccessIntent::KeepExisting,
                environments: EnvironmentScope::single("default"),
            },
            TypedKeychainOp::Delete {
                operation_id: OperationId::new("op-narrow-del").unwrap(),
                account: vault_id.to_owned(),
                environments: EnvironmentScope::single("default"),
            },
        ] {
            assert_eq!(
                validate_operation(&op, &ctx, RequestMode::Normal),
                Err(OperationPolicyViolation::ValuesWriteRequiresAllEnvironments)
            );
        }
    }

    #[test]
    fn projects_values_blob_strictly_to_allowed_classes() {
        let blob = br#"{
            "environments": {
                "default": {"DEV_KEY": "1"},
                "staging": {"STAGING_KEY": "2"},
                "production": {"PROD_KEY": "secret-prod"}
            }
        }"#;
        let sensitive = BTreeSet::new();
        let dev_only = BTreeSet::from([EnvironmentClass::Development]);
        let (projected, was_projected) =
            project_values_blob_for_classes(blob, &sensitive, &dev_only).expect("project");
        assert!(was_projected);
        #[derive(serde::Deserialize)]
        struct Parsed {
            environments: BTreeMap<String, HashMap<String, String>>,
        }
        let parsed: Parsed = serde_json::from_slice(&projected).expect("parse projected");
        assert!(parsed.environments.contains_key("default"));
        assert!(parsed.environments.contains_key("staging"));
        assert!(!parsed.environments.contains_key("production"));

        let both = BTreeSet::from([EnvironmentClass::Development, EnvironmentClass::Production]);
        let (_, was_projected_both) =
            project_values_blob_for_classes(blob, &sensitive, &both).expect("project both");
        assert!(!was_projected_both);

        let classes = classes_present_in_values_blob(blob, &sensitive).expect("classes");
        assert_eq!(classes, both);

        // Bare un-enveloped JSON must fail closed (never misclassify `environments`).
        assert!(
            project_values_blob_for_classes(
                br#"{"default":{"DEV":"1"},"production":{"PROD":"s"}}"#,
                &sensitive,
                &dev_only
            )
            .is_err()
        );
    }

    #[test]
    fn projects_overrides_record_strictly_to_allowed_classes() {
        let record = br#"{
            "schemaVersion": 2,
            "vaultId": "proj-1",
            "environments": {
                "default": {"set": {"DEV_OVERRIDE": "1"}, "unset": []},
                "production": {"set": {"PROD_OVERRIDE": "secret-prod-override"}, "unset": ["OLD"]}
            }
        }"#;
        let sensitive = BTreeSet::new();
        let dev_only = BTreeSet::from([EnvironmentClass::Development]);
        let (projected, was_projected) =
            project_overrides_record_for_classes("proj-1", record, &sensitive, &dev_only)
                .expect("project overrides");
        assert!(was_projected);
        let text = std::str::from_utf8(&projected).expect("utf8");
        assert!(text.contains("DEV_OVERRIDE"));
        assert!(!text.contains("PROD_OVERRIDE"));
        assert!(!text.contains("secret-prod-override"));

        let classes =
            classes_present_in_overrides_record("proj-1", record, &sensitive).expect("classes");
        assert_eq!(
            classes,
            BTreeSet::from([EnvironmentClass::Development, EnvironmentClass::Production])
        );

        // Wrong vaultId fails closed.
        assert!(
            project_overrides_record_for_classes("other-proj", record, &sensitive, &dev_only)
                .is_err()
        );
        assert!(classes_present_in_overrides_record("other-proj", record, &sensitive).is_err());

        // Control-character env names expand under JSON escaping and still
        // encode cleanly through BoundedZeroizingWriter.
        let escaped_values = br#"{"environments":{"dev\u0000\u0001\u0002\u0003\u0004\u0005":{"K":"val"},"production":{"P":"prod"}}}"#;
        let (proj_vals, omitted_vals) =
            project_values_blob_for_classes(escaped_values, &sensitive, &dev_only).unwrap();
        assert!(omitted_vals);
        let parsed: serde_json::Value = serde_json::from_slice(&proj_vals).unwrap();
        assert_eq!(
            parsed["environments"]["dev\x00\x01\x02\x03\x04\x05"]["K"],
            "val"
        );
        assert!(parsed["environments"].get("production").is_none());
    }

    #[test]
    fn locked_screen_mode_refuses_writes_and_batch_rejects_duplicate_op_ids() {
        let vault_id = "proj-1";
        let ctx = AccountScopeContext {
            vault_id: vault_id.to_owned(),
            values_require_approval: false,
            allowed_stage_accounts: Vec::new(),
            existing_marker: ExistingMarkerState::Absent,
        };
        let req = KeychainBatchRequest {
            home: test_home(),
            vault_id: vault_id.to_owned(),
            mode: RequestMode::LockedScreenCacheOnly,
            allowed_stage_accounts: Vec::new(),
            operations: vec![TypedKeychainOp::Update {
                operation_id: OperationId::new("op-1").unwrap(),
                account: vault_id.to_owned(),
                data: Zeroizing::new(b"{}".to_vec()),
                access: WriteAccessIntent::KeepExisting,
                environments: EnvironmentScope::AllProjectEnvironments,
            }],
        };
        assert_eq!(
            validate_batch_request(&req, &ctx),
            Err(OperationPolicyViolation::WriteWhileLocked)
        );

        let dup_req = KeychainBatchRequest {
            mode: RequestMode::Normal,
            operations: vec![
                TypedKeychainOp::Delete {
                    operation_id: OperationId::new("dup").unwrap(),
                    account: record_account("overrides", vault_id, None),
                    environments: EnvironmentScope::single("default"),
                },
                TypedKeychainOp::Delete {
                    operation_id: OperationId::new("dup").unwrap(),
                    account: record_account("history", vault_id, None),
                    environments: EnvironmentScope::single("default"),
                },
            ],
            ..req
        };
        assert_eq!(
            validate_batch_request(&dup_req, &ctx),
            Err(OperationPolicyViolation::DuplicateOperationId(
                "dup".to_owned()
            ))
        );
    }

    #[test]
    fn marker_update_and_delete_refuse_dropping_brokered_feature_or_sentinel_kind() {
        let vault_id = "proj-b";
        let mut marker = Marker::empty(vault_id, lpm_env_companion::marker::ProjectState::Active);
        marker.features.insert(
            PROTECTION_FEATURE.to_owned(),
            lpm_env_companion::protection::protected_feature_entry(),
        );
        marker.features.insert(
            BROKERED_FEATURE.to_owned(),
            lpm_env_companion::brokered::brokered_feature_entry(),
        );
        let existing_bytes = marker.encode().expect("encode marker");

        // Dropping `brokered` while keeping `protected` must be refused.
        let mut dropped_brokered = marker.clone();
        dropped_brokered.features.remove(BROKERED_FEATURE);
        assert_eq!(
            validate_marker_update_preserves_protection(
                vault_id,
                &ExistingMarkerState::Present(existing_bytes.clone()),
                &dropped_brokered.encode().expect("encode"),
            ),
            Err(OperationPolicyViolation::ForbiddenMarkerDowngrade)
        );

        // Switching `brokered` to `removing` must be refused.
        let mut removing_brokered = marker.clone();
        removing_brokered
            .features
            .get_mut(BROKERED_FEATURE)
            .unwrap()
            .state = FeatureState::Removing;
        assert_eq!(
            validate_marker_update_preserves_protection(
                vault_id,
                &ExistingMarkerState::Present(existing_bytes.clone()),
                &removing_brokered.encode().expect("encode"),
            ),
            Err(OperationPolicyViolation::ForbiddenMarkerDowngrade)
        );

        // Mutating the sentinel companion record kind is forbidden.
        let ctx = AccountScopeContext {
            vault_id: vault_id.to_owned(),
            values_require_approval: false,
            allowed_stage_accounts: Vec::new(),
            existing_marker: ExistingMarkerState::Present(existing_bytes),
        };
        let sentinel_op = TypedKeychainOp::Update {
            operation_id: OperationId::new("op-sentinel").unwrap(),
            account: record_account(BROKERED_SENTINEL_KIND, vault_id, None),
            data: Zeroizing::new(b"{}".to_vec()),
            access: WriteAccessIntent::KeepExisting,
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        assert_eq!(
            validate_operation(&sentinel_op, &ctx, RequestMode::Normal),
            Err(
                OperationPolicyViolation::ForbiddenProtectionRecordMutation {
                    kind: BROKERED_SENTINEL_KIND.to_owned(),
                }
            )
        );
    }
}
