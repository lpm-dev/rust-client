//! Level-3 brokered credential engine FFI exports for LPM Vault:
//! - broker-group Keychain account spelling and parsing;
//! - PostgreSQL and HTTP bindings validation, canonical mirror derivation, and
//!   values-item invariant enforcement;
//! - framed broker credentials encoding and validation against bindings (secrets
//!   travel strictly as binary frame blobs, never inside JSON);
//! - crash-safe marker/mirror enable and disable transaction planning.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use lpm_common::stored_env::is_safe_vault_id;
use lpm_env_companion::account::{CompanionAccount, is_in_companion_namespace};
use lpm_env_companion::brokered::{
    BROKER_CREDENTIALS_SCHEMA_VERSION, BrokerAccount, MAX_CREDENTIAL_BYTES,
    MAX_CREDENTIALS_PER_PROJECT, MAX_CREDENTIALS_RECORD_BYTES, ProjectBindingsRecord,
    ProjectCredentialsRecord, ValuesItemInvariantError, check_values_item_invariants,
    plan_disable_brokered, plan_enable_brokered,
};
use lpm_env_companion::lifecycle::{MarkerChange, Mutation, PlannedChange};
use lpm_env_companion::marker::Marker;
use lpm_env_companion::protection::{BrokeredMirror, ProtectionRecord};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::frame::{self, Domain, Object};
use crate::{ABI_VERSION, LPMEnvResult, OUTPUT_LIMIT, failure, result};

const INPUT_LIMIT: usize = 2 * 1024 * 1024;
const REFUSED: u32 = 5;

const BROKERED_FRAME_DOMAIN: Domain = Domain {
    invalid_input: "brokered.invalid_input",
    serialization: "brokered.serialization",
    panic: "env.engine_panic",
    input_limit: INPUT_LIMIT,
    input_blobs: 1 + MAX_CREDENTIALS_PER_PROJECT,
};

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

const fn invariant_refusal_code(err: &ValuesItemInvariantError) -> &'static str {
    match err {
        ValuesItemInvariantError::ValuesItemMissing => "brokered.values_item_missing",
        ValuesItemInvariantError::RawValueShadowsBrokeredKey { .. } => {
            "brokered.raw_value_shadows_brokered_key"
        }
        ValuesItemInvariantError::OverrideShadowsBrokeredKey { .. } => {
            "brokered.override_shadows_brokered_key"
        }
        ValuesItemInvariantError::BrokeredKeyInPublicList { .. } => {
            "brokered.brokered_key_in_public_list"
        }
        ValuesItemInvariantError::InvalidBrokeredKeyName { .. } => {
            "brokered.invalid_brokered_key_name"
        }
        ValuesItemInvariantError::CloudSyncIncompatibleWithBrokered => {
            "brokered.cloud_sync_incompatible_with_brokered"
        }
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
        invariants_checked: bool,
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
            let mirror = match record.derive_mirror_validated() {
                Ok(mirror) => mirror,
                Err(err) => return refusal("brokered.invalid_bindings", err.to_string()),
            };
            if let Some(existing_bytes) = request.existing_mirror {
                let existing = match BrokeredMirror::parse(&existing_bytes.0) {
                    Ok(parsed) => parsed,
                    Err(err) => return refusal("brokered.mirror_mismatch", err.to_string()),
                };
                if existing != mirror {
                    return refusal(
                        "brokered.mirror_mismatch",
                        "shared brokered mirror does not match the project's broker bindings"
                            .to_owned(),
                    );
                }
            }
            let invariants_checked = request.check_invariants.is_some();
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
                    return refusal(invariant_refusal_code(&err), err.to_string());
                }
            }
            let mirror_bytes = match mirror.encode() {
                Ok(bytes) => Bytes(bytes),
                Err(err) => return refusal("brokered.invalid_mirror", err.to_string()),
            };
            json(&Output {
                abi_version: ABI_VERSION,
                has_exposed_bindings: record.has_exposed_bindings(),
                invariants_checked,
                mirror: mirror_bytes,
            })
        })
    }
}

/// Validates a project's broker credentials record against its bindings record.
///
/// Takes an `LPMF` binary frame so credential bytes never pass through JSON or
/// base64 in the caller: field 0 is JSON `{vaultId, bindings, credentials}`
/// naming the 1-based blob indexes for the raw bindings and credentials records.
/// Returns an `LPMF` frame carrying `{abiVersion, credentialCount}` on status 0,
/// or JSON `{abiVersion, code, message}` on status 2/5.
///
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_brokered_validate_credentials(
    input: *const u8,
    length: usize,
) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Request {
        vault_id: String,
        bindings: usize,
        credentials: usize,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output {
        credential_count: usize,
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        frame::respond(
            &BROKERED_FRAME_DOMAIN,
            input,
            length,
            |Object(request): Object<Request>, blobs| {
                if !is_safe_vault_id(&request.vault_id) {
                    return failure(2, "brokered.invalid_input");
                }
                let Some(bindings_bytes) = frame::blob(blobs, request.bindings) else {
                    return failure(2, "brokered.invalid_input");
                };
                let Some(credentials_bytes) = frame::blob(blobs, request.credentials) else {
                    return failure(2, "brokered.invalid_input");
                };
                let bindings = match ProjectBindingsRecord::parse(&request.vault_id, bindings_bytes)
                {
                    Ok(record) => record,
                    Err(err) => {
                        return frame::refused("brokered.invalid_bindings", Some(err.to_string()));
                    }
                };
                let credentials =
                    match ProjectCredentialsRecord::parse(&request.vault_id, credentials_bytes) {
                        Ok(record) => record,
                        Err(err) => {
                            return frame::refused(
                                "brokered.invalid_credentials",
                                Some(err.to_string()),
                            );
                        }
                    };
                if let Err(err) = credentials.validate_against_bindings_validated(&bindings) {
                    return frame::refused("brokered.invalid_credentials", Some(err.to_string()));
                }
                let out = frame::Output::new(BROKERED_FRAME_DOMAIN.serialization);
                out.finish(&Output {
                    credential_count: credentials.credentials.len(),
                })
            },
        )
    }
}

/// Validates and canonically encodes a `ProjectCredentialsRecord` from raw
/// secret blobs so callers never hand-serialize credentials JSON.
///
/// Takes an `LPMF` binary frame: field 0 is JSON `{vaultId, generation,
/// bindings, entries: [{bindingId, secret}]}`, where `bindings` and each
/// `secret` are 1-based blob indexes. Returns an `LPMF` frame with field 0
/// `{abiVersion, credentials: 1, credentialCount}` and blob 1 holding the
/// canonical unescaped JSON bytes (wiped when `lpm_env_release` frees it).
///
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_brokered_encode_credentials(
    input: *const u8,
    length: usize,
) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Entry {
        binding_id: String,
        secret: usize,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Request {
        vault_id: String,
        generation: u64,
        bindings: usize,
        #[serde(default)]
        entries: Vec<Entry>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output {
        credentials: usize,
        credential_count: usize,
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        frame::respond(
            &BROKERED_FRAME_DOMAIN,
            input,
            length,
            |Object(request): Object<Request>, blobs| {
                if !is_safe_vault_id(&request.vault_id)
                    || request.entries.len() > MAX_CREDENTIALS_PER_PROJECT
                {
                    return failure(2, "brokered.invalid_input");
                }
                let Some(bindings_bytes) = frame::blob(blobs, request.bindings) else {
                    return failure(2, "brokered.invalid_input");
                };
                let bindings = match ProjectBindingsRecord::parse(&request.vault_id, bindings_bytes)
                {
                    Ok(record) => record,
                    Err(err) => {
                        return frame::refused("brokered.invalid_bindings", Some(err.to_string()));
                    }
                };
                if request.entries.len() > bindings.bindings.len() {
                    return frame::refused(
                        "brokered.invalid_credentials",
                        Some(
                            "broker credentials record lists more entries than project bindings"
                                .to_owned(),
                        ),
                    );
                }
                let mut credentials_map = BTreeMap::new();
                let mut total_secret_bytes = 0usize;
                for entry in request.entries {
                    let Some(secret_bytes) = frame::blob(blobs, entry.secret) else {
                        return failure(2, "brokered.invalid_input");
                    };
                    if secret_bytes.is_empty() || secret_bytes.len() > MAX_CREDENTIAL_BYTES {
                        return frame::refused(
                            "brokered.invalid_credentials",
                            Some("broker credential size out of range".to_owned()),
                        );
                    }
                    total_secret_bytes = total_secret_bytes.saturating_add(secret_bytes.len());
                    if total_secret_bytes > MAX_CREDENTIALS_RECORD_BYTES {
                        return frame::refused(
                            "brokered.invalid_credentials",
                            Some("the broker credentials record is too large".to_owned()),
                        );
                    }
                    if credentials_map.contains_key(&entry.binding_id) {
                        return frame::refused(
                            "brokered.invalid_credentials",
                            Some(
                                "broker credentials record lists a duplicate binding id".to_owned(),
                            ),
                        );
                    }
                    credentials_map.insert(entry.binding_id, Zeroizing::new(secret_bytes.to_vec()));
                }
                let record = ProjectCredentialsRecord {
                    schema_version: BROKER_CREDENTIALS_SCHEMA_VERSION,
                    vault_id: request.vault_id,
                    generation: request.generation,
                    credentials: credentials_map,
                };
                if let Err(err) = record.validate() {
                    return frame::refused("brokered.invalid_credentials", Some(err.to_string()));
                }
                if let Err(err) = record.validate_against_bindings_validated(&bindings) {
                    return frame::refused("brokered.invalid_credentials", Some(err.to_string()));
                }
                let mut encoded = match record.encode() {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        return frame::refused(
                            "brokered.invalid_credentials",
                            Some(err.to_string()),
                        );
                    }
                };
                let mut out = frame::Output::new(BROKERED_FRAME_DOMAIN.serialization);
                let blob_index = out.blob(std::mem::take(&mut *encoded));
                out.finish(&Output {
                    credentials: blob_index,
                    credential_count: record.credentials.len(),
                })
            },
        )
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
                    if !request.inventory.is_empty() {
                        return failure(2, "brokered.invalid_input");
                    }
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
                                    Mutation::Write { account, mut value } => {
                                        writes.push(WriteOp {
                                            account: account.name(),
                                            bytes: Bytes(std::mem::take(&mut *value)),
                                        })
                                    }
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
                    if request.mirror.is_some() {
                        return failure(2, "brokered.invalid_input");
                    }
                    let mut inventory = Vec::new();
                    for name in &request.inventory {
                        match CompanionAccount::parse(name) {
                            Some(account) => {
                                if account.vault_id() == request.vault_id
                                    && !matches!(account, CompanionAccount::Marker { .. })
                                {
                                    inventory.push(account);
                                }
                            }
                            None if is_in_companion_namespace(name) => {
                                return failure(2, "brokered.invalid_input");
                            }
                            None => {}
                        }
                    }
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

    fn encode_frame(request: &serde_json::Value, blobs: &[&[u8]]) -> Vec<u8> {
        let req_bytes = serde_json::to_vec(request).expect("encode json");
        let mut frame = Vec::new();
        frame.extend_from_slice(&frame::FRAME_MAGIC);
        frame.push(frame::FRAME_VERSION);
        frame.extend_from_slice(&((1 + blobs.len()) as u32).to_be_bytes());
        frame.extend_from_slice(&(req_bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(&req_bytes);
        for blob in blobs {
            frame.extend_from_slice(&(blob.len() as u32).to_be_bytes());
            frame.extend_from_slice(blob);
        }
        frame
    }

    fn call_framed(
        func: unsafe extern "C" fn(*const u8, usize) -> LPMEnvResult,
        request: &serde_json::Value,
        blobs: &[&[u8]],
    ) -> (u32, serde_json::Value, Vec<Vec<u8>>) {
        let input = encode_frame(request, blobs);
        // SAFETY: `input` is a valid live slice for the duration of the FFI call.
        let res = unsafe { func(input.as_ptr(), input.len()) };
        let status = res.status;
        // SAFETY: `res.data` is valid for `res.length` bytes until `lpm_env_release`.
        let out_slice = unsafe { std::slice::from_raw_parts(res.data, res.length) };
        let (parsed, out_blobs) = if status == 0 {
            let decoded = frame::decode_frame(out_slice, 16).expect("valid output frame");
            let json_val: serde_json::Value =
                serde_json::from_slice(decoded.request).expect("valid frame json");
            let copied: Vec<Vec<u8>> = decoded.blobs.iter().map(|b| b.to_vec()).collect();
            (json_val, copied)
        } else {
            let json_val: serde_json::Value =
                serde_json::from_slice(out_slice).expect("valid error json");
            (json_val, Vec::new())
        };
        // SAFETY: `res` was returned by `func` and is released exactly once.
        unsafe { lpm_env_release(res) };
        (status, parsed, out_blobs)
    }

    fn stripe_bindings_record() -> ProjectBindingsRecord {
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
            state: BindingState::Active {},
            policy: BindingPolicy::default_for_production(),
            spec: BindingKind::Http(Box::new(HttpBinding {
                hosts: vec!["api.stripe.com".to_owned()],
                placements: vec![
                    HttpPlacement::AuthorizationBearer {},
                    HttpPlacement::BasicUsername {},
                ],
                path_policy: HttpPathPolicy::DenyList { denied: Vec::new() },
                preset_id: Some("stripe".to_owned()),
                placeholder: HttpPlaceholderKind::Prefixed {
                    prefix: "rk_test_".to_owned(),
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 48,
                },
                upstream_trust: HttpUpstreamTrust::BundledRoots {},
                redact_response_fields: Vec::new(),
                is_admin_class: false,
            })),
        });
        record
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
        let record = stripe_bindings_record();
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
        assert_eq!(out["invariantsChecked"], true);
        let mirror_b64 = out["mirror"].as_str().expect("mirror base64");

        // Omitting checkInvariants reports invariantsChecked=false.
        let (status, out_no_inv) = call(
            lpm_env_brokered_validate_bindings,
            &serde_json::json!({
                "vaultId": "proj-1",
                "bindings": bindings_b64,
                "existingMirror": mirror_b64
            }),
        );
        assert_eq!(status, 0);
        assert_eq!(out_no_inv["invariantsChecked"], false);

        // Cloud sync enabled with bindings is refused with brokered.* code prefix.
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
        assert_eq!(
            err["code"],
            "brokered.cloud_sync_incompatible_with_brokered"
        );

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

        // Disable plan rejects malformed companion-namespace account names in inventory.
        let (status, err) = call(
            lpm_env_brokered_plan,
            &serde_json::json!({
                "action": "disable",
                "vaultId": "proj-1",
                "marker": marker_b64,
                "inventory": ["__vault_companion_v1__:BAD_KIND:not-base64!!!"]
            }),
        );
        assert_eq!(status, 2);
        assert_eq!(err["code"], "brokered.invalid_input");
    }

    #[test]
    fn brokered_framed_encode_and_validate_credentials_handle_slash_heavy_secrets_and_admin_keys() {
        let bindings = stripe_bindings_record();
        let bindings_bytes = bindings.encode().expect("encode bindings");

        // Secret whose standard base64 contains many `/` characters (`?` -> 0x3f -> `/`).
        let slash_heavy_secret = b"???/???/rk_live_example_valid_credential_???";
        let (status, enc_out, enc_blobs) = call_framed(
            lpm_env_brokered_encode_credentials,
            &serde_json::json!({
                "vaultId": "proj-1",
                "generation": 1,
                "bindings": 1,
                "entries": [{"bindingId": "b-stripe", "secret": 2}]
            }),
            &[&bindings_bytes, slash_heavy_secret],
        );
        assert_eq!(status, 0);
        assert_eq!(enc_out["credentialCount"], 1);
        assert_eq!(enc_out["credentials"], 1);
        assert_eq!(enc_blobs.len(), 1);
        let encoded_creds = &enc_blobs[0];
        assert!(
            encoded_creds.contains(&b'/') && !encoded_creds.contains(&b'\\'),
            "encoded credentials must carry unescaped base64 slashes"
        );

        // Validate the encoded credentials blob through the framed validator.
        let (status, val_out, _) = call_framed(
            lpm_env_brokered_validate_credentials,
            &serde_json::json!({
                "vaultId": "proj-1",
                "bindings": 1,
                "credentials": 2
            }),
            &[&bindings_bytes, encoded_creds],
        );
        assert_eq!(status, 0);
        assert_eq!(val_out["credentialCount"], 1);

        // Admin-class key on non-admin binding is refused in both encode and validate
        // and never echoes secret material.
        let admin_secret = b"sk-admin-secret-value-never-echo";
        let (status, err, _) = call_framed(
            lpm_env_brokered_encode_credentials,
            &serde_json::json!({
                "vaultId": "proj-1",
                "generation": 1,
                "bindings": 1,
                "entries": [{"bindingId": "b-stripe", "secret": 2}]
            }),
            &[&bindings_bytes, admin_secret],
        );
        assert_eq!(status, REFUSED);
        assert_eq!(err["code"], "brokered.invalid_credentials");
        assert!(!err["message"].as_str().unwrap().contains("secret-value"));

        // Oversized single secret blob is rejected before copying into a credential entry.
        let oversized = vec![b'x'; MAX_CREDENTIAL_BYTES + 1];
        let (status, err, _) = call_framed(
            lpm_env_brokered_encode_credentials,
            &serde_json::json!({
                "vaultId": "proj-1",
                "generation": 1,
                "bindings": 1,
                "entries": [{"bindingId": "b-stripe", "secret": 2}]
            }),
            &[&bindings_bytes, &oversized],
        );
        assert_eq!(status, REFUSED);
        assert_eq!(err["code"], "brokered.invalid_credentials");
    }
}
