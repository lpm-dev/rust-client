use std::collections::{BTreeMap, BTreeSet, HashMap};

use lpm_env_companion::account::CompanionAccount;
use lpm_env_companion::graph::{AccessClass, record_access_class};
use lpm_env_companion::marker::Marker;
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

/// Validation context describing the vault and state an operation runs against.
#[derive(Debug, Clone, Default)]
pub struct AccountScopeContext {
    pub vault_id: String,
    pub values_require_approval: bool,
    pub allowed_stage_accounts: Vec<String>,
    pub existing_marker_bytes: Option<Vec<u8>>,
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
    #[error("writes are refused while the Mac is locked")]
    WriteWhileLocked,
    #[error("values write requires AllProjectEnvironments scope")]
    ValuesWriteRequiresAllEnvironments,
    #[error("duplicate operation_id `{0}` in the same batch")]
    DuplicateOperationId(String),
}

/// Validates that `account` belongs to `vault_id` (or an open journal's
/// `allowed_stage_accounts`) and classifies its [`AccountKind`].
pub fn validate_account_for_vault(
    vault_id: &str,
    account: &str,
    allowed_stage_accounts: &[String],
) -> Result<AccountKind, OperationPolicyViolation> {
    if vault_id.is_empty() || account.is_empty() {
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

/// Checks that a marker update never removes `protected` or its `protection` /
/// `brokered` kinds through the broker proxy.
pub fn validate_marker_update_preserves_protection(
    vault_id: &str,
    existing_marker_bytes: Option<&[u8]>,
    new_marker_bytes: &[u8],
) -> Result<(), OperationPolicyViolation> {
    let Some(existing_bytes) = existing_marker_bytes else {
        return Ok(());
    };
    let Ok(existing) = Marker::parse(vault_id, existing_bytes) else {
        return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
    };
    let Some(existing_prot) = existing.feature(PROTECTION_FEATURE) else {
        return Ok(());
    };
    let Ok(updated) = Marker::parse(vault_id, new_marker_bytes) else {
        return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
    };
    let Some(updated_prot) = updated.feature(PROTECTION_FEATURE) else {
        return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
    };
    if updated_prot.version < existing_prot.version {
        return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
    }
    for required_kind in &existing_prot.kinds {
        if (required_kind == PROTECTION_KIND || required_kind == BROKERED_KIND)
            && !updated_prot.kinds.iter().any(|k| k == required_kind)
        {
            return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
        }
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

    match &kind {
        AccountKind::CacheHmacKey => {
            return Err(OperationPolicyViolation::ForbiddenCacheHmacMutation);
        }
        AccountKind::CompanionRecord { kind: rec_kind, .. }
            if rec_kind == PROTECTION_KIND || rec_kind == BROKERED_KIND =>
        {
            return Err(
                OperationPolicyViolation::ForbiddenProtectionRecordMutation {
                    kind: rec_kind.clone(),
                },
            );
        }
        AccountKind::Marker => match op {
            TypedKeychainOp::Delete { .. } => {
                if let Some(existing) = ctx.existing_marker_bytes.as_deref()
                    && Marker::parse(&ctx.vault_id, existing)
                        .ok()
                        .and_then(|m| m.feature(PROTECTION_FEATURE).cloned())
                        .is_some()
                {
                    return Err(OperationPolicyViolation::ForbiddenMarkerDowngrade);
                }
            }
            TypedKeychainOp::Update { data, .. } | TypedKeychainOp::Add { data, .. } => {
                validate_marker_update_preserves_protection(
                    &ctx.vault_id,
                    ctx.existing_marker_bytes.as_deref(),
                    data.as_slice(),
                )?;
            }
            _ => {}
        },
        AccountKind::Values => {
            if matches!(
                op,
                TypedKeychainOp::Update { .. } | TypedKeychainOp::Add { .. }
            ) && *op.environments() != EnvironmentScope::AllProjectEnvironments
            {
                return Err(OperationPolicyViolation::ValuesWriteRequiresAllEnvironments);
            }
        }
        AccountKind::CompanionRecord {
            follows_values: true,
            ..
        } => {
            if ctx.values_require_approval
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
        }
        AccountKind::CompanionRecord {
            follows_values: false,
            ..
        }
        | AccountKind::TransactionStage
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
    if request.vault_id.is_empty() || request.vault_id != ctx.vault_id {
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

/// Parses a JSON values blob (`{ env_name: { key: value } }`) and returns only
/// the environments whose [`EnvironmentClass`] is in `allowed_classes` (and
/// optionally restricted to `scope`).
pub fn project_values_blob_for_classes(
    raw_json: &[u8],
    sensitive_environments: &BTreeSet<String>,
    allowed_classes: &BTreeSet<EnvironmentClass>,
    scope: &EnvironmentScope,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let all: BTreeMap<String, HashMap<String, String>> = serde_json::from_slice(raw_json)
        .map_err(|err| format!("invalid values blob JSON for projection: {err}"))?;
    let mut projected: BTreeMap<String, HashMap<String, String>> = BTreeMap::new();
    for (env_name, vars) in all {
        let class = classify_environment(&env_name, sensitive_environments);
        if !allowed_classes.contains(&class) {
            continue;
        }
        let in_scope = match scope {
            EnvironmentScope::AllProjectEnvironments => true,
            EnvironmentScope::Named(names) => {
                names.iter().any(|n| n == &env_name) || env_name == lpm_env::DEFAULT_ENVIRONMENT
            }
        };
        if in_scope {
            projected.insert(env_name, vars);
        }
    }
    serde_json::to_vec(&projected)
        .map(Zeroizing::new)
        .map_err(|err| format!("failed to encode projected values blob: {err}"))
}

/// Returns every [`EnvironmentClass`] present in a stored JSON values blob.
pub fn classes_present_in_values_blob(
    raw_json: &[u8],
    sensitive_environments: &BTreeSet<String>,
) -> Result<BTreeSet<EnvironmentClass>, String> {
    let all: BTreeMap<String, serde_json::Value> = serde_json::from_slice(raw_json)
        .map_err(|err| format!("invalid values blob JSON: {err}"))?;
    Ok(all
        .keys()
        .map(|env_name| classify_environment(env_name, sensitive_environments))
        .collect())
}

#[cfg(test)]
mod tests {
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
            existing_marker_bytes: Some(protected_marker_bytes(vault_id)),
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
            data: Zeroizing::new(plain_marker),
            access: WriteAccessIntent::KeepExisting,
            environments: EnvironmentScope::AllProjectEnvironments,
        };
        assert_eq!(
            validate_operation(&downgrade, &ctx, RequestMode::Normal),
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
            existing_marker_bytes: None,
        };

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

        // Writing overrides as Automatic while values require approval is refused.
        let weakened = TypedKeychainOp::Add {
            operation_id: OperationId::new("op-weak").unwrap(),
            account: record_account("overrides", vault_id, None),
            data: Zeroizing::new(b"{}".to_vec()),
            access: WriteAccessIntent::Automatic,
            environments: EnvironmentScope::single("default"),
        };
        assert!(matches!(
            validate_operation(&weakened, &ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::WeakenedRecordApproval { .. })
        ));

        // Values write with single-env scope is refused (must be AllProjectEnvironments).
        let narrow_values_write = TypedKeychainOp::Update {
            operation_id: OperationId::new("op-narrow").unwrap(),
            account: vault_id.to_owned(),
            data: Zeroizing::new(b"{}".to_vec()),
            access: WriteAccessIntent::KeepExisting,
            environments: EnvironmentScope::single("default"),
        };
        assert_eq!(
            validate_operation(&narrow_values_write, &ctx, RequestMode::Normal),
            Err(OperationPolicyViolation::ValuesWriteRequiresAllEnvironments)
        );
    }

    #[test]
    fn projects_values_blob_strictly_to_allowed_classes() {
        let blob = br#"{
            "default": {"DEV_KEY": "1"},
            "staging": {"STAGING_KEY": "2"},
            "production": {"PROD_KEY": "secret-prod"}
        }"#;
        let sensitive = BTreeSet::new();
        let dev_only = BTreeSet::from([EnvironmentClass::Development]);
        let projected = project_values_blob_for_classes(
            blob,
            &sensitive,
            &dev_only,
            &EnvironmentScope::AllProjectEnvironments,
        )
        .expect("project");
        let parsed: BTreeMap<String, HashMap<String, String>> =
            serde_json::from_slice(&projected).expect("parse projected");
        assert!(parsed.contains_key("default"));
        assert!(parsed.contains_key("staging"));
        assert!(!parsed.contains_key("production"));

        let classes = classes_present_in_values_blob(blob, &sensitive).expect("classes");
        assert_eq!(
            classes,
            BTreeSet::from([EnvironmentClass::Development, EnvironmentClass::Production])
        );
    }

    #[test]
    fn locked_screen_mode_refuses_writes_and_batch_rejects_duplicate_op_ids() {
        let vault_id = "proj-1";
        let ctx = AccountScopeContext {
            vault_id: vault_id.to_owned(),
            values_require_approval: false,
            allowed_stage_accounts: Vec::new(),
            existing_marker_bytes: None,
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
}
