//! Level-3 brokered credential engine FFI exports for LPM Vault:
//! - broker-group Keychain account spelling and parsing;
//! - PostgreSQL and HTTP bindings validation, canonical mirror derivation, and
//!   values-item invariant enforcement;
//! - crash-safe marker/mirror enable and disable transaction planning.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use lpm_common::stored_env::is_safe_vault_id;
use lpm_env_companion::account::CompanionAccount;
use lpm_env_companion::brokered::{
    BrokerAccount, ProjectBindingsRecord, check_values_item_invariants, plan_disable_brokered,
    plan_enable_brokered,
};
use lpm_env_companion::lifecycle::{MarkerChange, Mutation, PlannedChange};
use lpm_env_companion::marker::Marker;
use lpm_env_companion::protection::{BrokeredMirror, ProtectionRecord};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{ABI_VERSION, LPMEnvResult, OUTPUT_LIMIT, failure, result};

const INPUT_LIMIT: usize = 2 * 1024 * 1024;
const REFUSED: u32 = 5;

#[derive(Clone)]
struct Bytes(Vec<u8>);

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        STANDARD
            .decode(encoded)
            .map(Self)
            .map_err(|_| D::Error::custom("invalid base64"))
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(&self.0))
    }
}

/// # Safety
/// A non-null pointer must reference readable bytes for its length during the call.
unsafe fn respond<T: DeserializeOwned>(
    input: *const u8,
    length: usize,
    handle: impl FnOnce(T) -> LPMEnvResult,
) -> LPMEnvResult {
    if input.is_null() || length == 0 || length > INPUT_LIMIT {
        return failure(2, "brokered.invalid_input");
    }
    // SAFETY: The caller supplies a live readable range bounded by INPUT_LIMIT.
    let bytes = unsafe { std::slice::from_raw_parts(input, length) };
    catch_unwind(AssertUnwindSafe(|| match serde_json::from_slice(bytes) {
        Ok(request) => handle(request),
        Err(_) => failure(2, "brokered.invalid_input"),
    }))
    .unwrap_or_else(|_| failure(3, "env.engine_panic"))
}

fn json(output: &impl Serialize) -> LPMEnvResult {
    match lpm_env_source::bounded_json(output, OUTPUT_LIMIT) {
        Ok(bytes) => result(0, bytes, None),
        Err(_) => failure(4, "env.output_budget"),
    }
}

fn refusal(code: &'static str, message: String) -> LPMEnvResult {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Refused {
        abi_version: u32,
        code: &'static str,
        message: String,
    }
    match lpm_env_source::bounded_json(
        &Refused {
            abi_version: ABI_VERSION,
            code,
            message,
        },
        OUTPUT_LIMIT,
    ) {
        Ok(bytes) => result(REFUSED, bytes, None),
        Err(_) => failure(4, "env.output_budget"),
    }
}

/// Spell or parse broker-group Keychain accounts (`bindings:<b64url>`,
/// `credentials:<b64url>`, `protection:<b64url>`, `session-log`).
///
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_brokered_accounts(
    input: *const u8,
    length: usize,
) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Request {
        #[serde(default)]
        spell: Vec<SpellSpec>,
        #[serde(default)]
        parse: Vec<String>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    enum Role {
        Bindings,
        Credentials,
        Protection,
        SessionLog,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct SpellSpec {
        role: Role,
        #[serde(default)]
        vault_id: Option<String>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct ParsedAccount {
        role: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        vault_id: Option<String>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output {
        abi_version: u32,
        spelled: Vec<String>,
        parsed: Vec<Option<ParsedAccount>>,
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        respond(input, length, |request: Request| {
            let mut spelled = Vec::with_capacity(request.spell.len());
            for spec in request.spell {
                let account = match (spec.role, spec.vault_id) {
                    (Role::SessionLog, None) => BrokerAccount::SessionLog,
                    (Role::Bindings, Some(vault_id)) if is_safe_vault_id(&vault_id) => {
                        BrokerAccount::Bindings { vault_id }
                    }
                    (Role::Credentials, Some(vault_id)) if is_safe_vault_id(&vault_id) => {
                        BrokerAccount::Credentials { vault_id }
                    }
                    (Role::Protection, Some(vault_id)) if is_safe_vault_id(&vault_id) => {
                        BrokerAccount::Protection { vault_id }
                    }
                    _ => return failure(2, "brokered.invalid_account"),
                };
                spelled.push(account.name());
            }
            let parsed = request
                .parse
                .iter()
                .map(|name| {
                    BrokerAccount::parse(name).map(|account| match account {
                        BrokerAccount::Bindings { vault_id } => ParsedAccount {
                            role: "bindings",
                            vault_id: Some(vault_id),
                        },
                        BrokerAccount::Credentials { vault_id } => ParsedAccount {
                            role: "credentials",
                            vault_id: Some(vault_id),
                        },
                        BrokerAccount::Protection { vault_id } => ParsedAccount {
                            role: "protection",
                            vault_id: Some(vault_id),
                        },
                        BrokerAccount::SessionLog => ParsedAccount {
                            role: "sessionLog",
                            vault_id: None,
                        },
                    })
                })
                .collect();
            json(&Output {
                abi_version: ABI_VERSION,
                spelled,
                parsed,
            })
        })
    }
}

/// Validates a project's broker bindings record, derives its canonical shared
/// `brokered` mirror bytes, and optionally verifies an existing mirror and all
/// values-item invariants.
///
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_brokered_validate_bindings(
    input: *const u8,
    length: usize,
) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct InvariantsCheck {
        values_item_exists: bool,
        #[serde(default)]
        raw_keys: BTreeMap<String, BTreeSet<String>>,
        #[serde(default)]
        override_keys: BTreeMap<String, BTreeSet<String>>,
        #[serde(default)]
        protection: Option<Bytes>,
        #[serde(default)]
        has_cloud_sync: bool,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Request {
        vault_id: String,
        bindings: Bytes,
        #[serde(default)]
        existing_mirror: Option<Bytes>,
        #[serde(default)]
        check_invariants: Option<InvariantsCheck>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output {
        abi_version: u32,
        has_exposed_bindings: bool,
        mirror: Bytes,
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        respond(input, length, |request: Request| {
            if !is_safe_vault_id(&request.vault_id) {
                return failure(2, "brokered.invalid_input");
            }
            let record = match ProjectBindingsRecord::parse(&request.vault_id, &request.bindings.0)
            {
                Ok(record) => record,
                Err(err) => return refusal("brokered.invalid_bindings", err.to_string()),
            };
            let mirror = match record.derive_mirror() {
                Ok(mirror) => mirror,
                Err(err) => return refusal("brokered.invalid_bindings", err.to_string()),
            };
            if let Some(existing_bytes) = request.existing_mirror {
                let existing = match BrokeredMirror::parse(&existing_bytes.0) {
                    Ok(parsed) => parsed,
                    Err(err) => return refusal("brokered.mirror_mismatch", err.to_string()),
                };
                if let Err(err) = record.verify_mirror_matches(&existing) {
                    return refusal("brokered.mirror_mismatch", err.to_string());
                }
            }
            if let Some(check) = request.check_invariants {
                let protection = match check.protection {
                    Some(bytes) => match ProtectionRecord::parse(&request.vault_id, &bytes.0) {
                        Ok(prot) => Some(prot),
                        Err(err) => return refusal("brokered.invalid_protection", err.to_string()),
                    },
                    None => None,
                };
                if let Err(err) = check_values_item_invariants(
                    check.values_item_exists,
                    &check.raw_keys,
                    &check.override_keys,
                    protection.as_ref(),
                    &mirror,
                    check.has_cloud_sync,
                ) {
                    return refusal(err.code(), err.to_string());
                }
            }
            let mirror_bytes = match mirror.encode() {
                Ok(bytes) => Bytes(bytes),
                Err(err) => return refusal("brokered.invalid_mirror", err.to_string()),
            };
            json(&Output {
                abi_version: ABI_VERSION,
                has_exposed_bindings: record.has_exposed_bindings(),
                mirror: mirror_bytes,
            })
        })
    }
}

/// Plans crash-safe marker and `brokered` mirror transactions for enabling,
/// updating, or disabling Level-3 brokered credentials on one project.
///
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_brokered_plan(input: *const u8, length: usize) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    enum Action {
        Enable,
        Disable,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Request {
        action: Action,
        vault_id: String,
        marker: Bytes,
        #[serde(default)]
        mirror: Option<Bytes>,
        #[serde(default)]
        inventory: Vec<String>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct WriteOp {
        account: String,
        bytes: Bytes,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct TransactionOutput {
        writes: Vec<WriteOp>,
        deletes: Vec<String>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output {
        abi_version: u32,
        transactions: Vec<TransactionOutput>,
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        respond(input, length, |request: Request| {
            if !is_safe_vault_id(&request.vault_id) {
                return failure(2, "brokered.invalid_input");
            }
            let marker = match Marker::parse(&request.vault_id, &request.marker.0) {
                Ok(marker) => marker,
                Err(err) => return refusal("brokered.invalid_marker", err.to_string()),
            };
            match request.action {
                Action::Enable => {
                    let Some(mirror_bytes) = request.mirror else {
                        return failure(2, "brokered.invalid_input");
                    };
                    let mirror = match BrokeredMirror::parse(&mirror_bytes.0) {
                        Ok(mirror) => mirror,
                        Err(err) => return refusal("brokered.invalid_mirror", err.to_string()),
                    };
                    let txns = match plan_enable_brokered(&request.vault_id, &marker, &mirror) {
                        Ok(txns) => txns,
                        Err(err) => return refusal("brokered.plan_refused", err.to_string()),
                    };
                    let transactions = txns
                        .into_iter()
                        .map(|ops| {
                            let mut writes = Vec::new();
                            let mut deletes = Vec::new();
                            for op in ops {
                                match op {
                                    Mutation::Write { account, value } => writes.push(WriteOp {
                                        account: account.name(),
                                        bytes: Bytes(value.to_vec()),
                                    }),
                                    Mutation::Delete { account } => deletes.push(account.name()),
                                }
                            }
                            TransactionOutput { writes, deletes }
                        })
                        .collect();
                    json(&Output {
                        abi_version: ABI_VERSION,
                        transactions,
                    })
                }
                Action::Disable => {
                    let inventory: Vec<CompanionAccount> = request
                        .inventory
                        .iter()
                        .filter_map(|name| CompanionAccount::parse(name))
                        .filter(|account| {
                            account.vault_id() == request.vault_id
                                && !matches!(account, CompanionAccount::Marker { .. })
                        })
                        .collect();
                    let plan = match plan_disable_brokered(&request.vault_id, &marker, inventory) {
                        Ok(plan) => plan,
                        Err(err) => return refusal("brokered.plan_refused", err.to_string()),
                    };
                    let marker_acct = CompanionAccount::Marker {
                        vault_id: request.vault_id.clone(),
                    }
                    .name();
                    let mut transactions = Vec::with_capacity(plan.transactions.len());
                    for txn in plan.transactions {
                        let mut writes = Vec::new();
                        let mut deletes = Vec::new();
                        for change in txn.changes {
                            match change {
                                PlannedChange::Delete(account) => deletes.push(account.name()),
                                PlannedChange::Move { .. } => {
                                    return refusal(
                                        "brokered.plan_refused",
                                        "unexpected move in brokered disable plan".to_owned(),
                                    );
                                }
                            }
                        }
                        match txn.marker {
                            Some(MarkerChange::Write(next_marker)) => {
                                let encoded = match next_marker.encode() {
                                    Ok(bytes) => bytes,
                                    Err(err) => {
                                        return refusal("brokered.invalid_marker", err.to_string());
                                    }
                                };
                                writes.push(WriteOp {
                                    account: marker_acct.clone(),
                                    bytes: Bytes(encoded),
                                });
                            }
                            Some(MarkerChange::Delete) => deletes.push(marker_acct.clone()),
                            None => {}
                        }
                        transactions.push(TransactionOutput { writes, deletes });
                    }
                    json(&Output {
                        abi_version: ABI_VERSION,
                        transactions,
                    })
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lpm_env_release;
    use lpm_env_companion::brokered::{
        BindingKind, BindingPolicy, BindingRecord, BindingState, HttpBinding, HttpPathPolicy,
        HttpPlaceholderKind, HttpPlacement, HttpUpstreamTrust, PlaceholderCharset,
    };
    use lpm_env_companion::marker::ProjectState;
    use lpm_env_companion::protection::{PROTECTION_FEATURE, protected_feature_entry};

    fn call(
        func: unsafe extern "C" fn(*const u8, usize) -> LPMEnvResult,
        input: &serde_json::Value,
    ) -> (u32, serde_json::Value) {
        let bytes = serde_json::to_vec(input).expect("encode json");
        // SAFETY: `bytes` is a valid live slice for the duration of the FFI call.
        let res = unsafe { func(bytes.as_ptr(), bytes.len()) };
        let status = res.status;
        // SAFETY: `res.data` is valid for `res.length` bytes until `lpm_env_release`.
        let out_slice = unsafe { std::slice::from_raw_parts(res.data, res.length) };
        let parsed: serde_json::Value = serde_json::from_slice(out_slice).expect("valid json");
        // SAFETY: `res` was returned by `func` and is released exactly once.
        unsafe { lpm_env_release(res) };
        (status, parsed)
    }

    #[test]
    fn brokered_accounts_ffi_spells_and_parses_broker_group_accounts() {
        let (status, out) = call(
            lpm_env_brokered_accounts,
            &serde_json::json!({
                "spell": [
                    {"role": "bindings", "vaultId": "proj-1"},
                    {"role": "credentials", "vaultId": "proj-1"},
                    {"role": "protection", "vaultId": "proj-1"},
                    {"role": "sessionLog"}
                ],
                "parse": [
                    "bindings:cHJvai0x",
                    "session-log",
                    "not-a-broker-account"
                ]
            }),
        );
        assert_eq!(status, 0);
        assert_eq!(out["spelled"][0], "bindings:cHJvai0x");
        assert_eq!(out["spelled"][3], "session-log");
        assert_eq!(out["parsed"][0]["role"], "bindings");
        assert_eq!(out["parsed"][0]["vaultId"], "proj-1");
        assert_eq!(out["parsed"][1]["role"], "sessionLog");
        assert!(out["parsed"][2].is_null());
    }

    #[test]
    fn brokered_validate_bindings_and_plan_ffi_enforce_invariants() {
        let mut record = ProjectBindingsRecord::empty("proj-1", "Acme");
        record.bindings.push(BindingRecord {
            id: "b-stripe".to_owned(),
            generation: 1,
            environment: "prod".to_owned(),
            key: "STRIPE_SECRET_KEY".to_owned(),
            label: "Stripe API".to_owned(),
            hidden_form: "stripe-hidden".to_owned(),
            placeholder_shape: "stripe-prefixed".to_owned(),
            credential_group: None,
            state: BindingState::Active,
            policy: BindingPolicy::default_for_production(),
            spec: BindingKind::Http(Box::new(HttpBinding {
                hosts: vec!["api.stripe.com".to_owned()],
                placements: vec![HttpPlacement::AuthorizationBearer],
                path_policy: HttpPathPolicy::DenyList { denied: Vec::new() },
                preset_id: Some("stripe".to_owned()),
                placeholder: HttpPlaceholderKind::Prefixed {
                    prefix: "rk_test_".to_owned(),
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 48,
                },
                upstream_trust: HttpUpstreamTrust::BundledRoots,
                redact_response_fields: Vec::new(),
                is_admin_class: false,
            })),
        });
        let bindings_b64 = STANDARD.encode(record.encode().expect("encode"));

        // Valid bindings + satisfied values-item invariants succeed and derive mirror.
        let (status, out) = call(
            lpm_env_brokered_validate_bindings,
            &serde_json::json!({
                "vaultId": "proj-1",
                "bindings": bindings_b64,
                "checkInvariants": {
                    "valuesItemExists": true,
                    "rawKeys": {},
                    "overrideKeys": {},
                    "hasCloudSync": false
                }
            }),
        );
        assert_eq!(status, 0);
        assert_eq!(out["hasExposedBindings"], true);
        let mirror_b64 = out["mirror"].as_str().expect("mirror base64");

        // Cloud sync enabled with bindings is refused.
        let (status, err) = call(
            lpm_env_brokered_validate_bindings,
            &serde_json::json!({
                "vaultId": "proj-1",
                "bindings": bindings_b64,
                "checkInvariants": {
                    "valuesItemExists": true,
                    "rawKeys": {},
                    "overrideKeys": {},
                    "hasCloudSync": true
                }
            }),
        );
        assert_eq!(status, REFUSED);
        assert_eq!(err["code"], "cloud_sync_incompatible_with_brokered");

        // Enable plan emits marker first, then brokered mirror.
        let mut marker = Marker::empty("proj-1", ProjectState::Active);
        marker
            .features
            .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
        let marker_b64 = STANDARD.encode(marker.encode().expect("encode marker"));
        let (status, plan) = call(
            lpm_env_brokered_plan,
            &serde_json::json!({
                "action": "enable",
                "vaultId": "proj-1",
                "marker": marker_b64,
                "mirror": mirror_b64
            }),
        );
        assert_eq!(status, 0);
        assert_eq!(plan["transactions"].as_array().unwrap().len(), 2);
    }
}
