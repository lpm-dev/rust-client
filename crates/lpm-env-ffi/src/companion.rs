//! Companion storage for an app that shares the CLI's credential store: the
//! CLI's account names, marker rules, operation matrix, damage and lifecycle
//! plans, through `lpm-env-companion`, so both clients decide alike. Each
//! function takes one JSON document. Stored bytes travel as standard base64,
//! and nothing here reads or writes a store.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use lpm_common::stored_env::is_safe_vault_id;
use lpm_env_companion::account::CompanionAccount;
use lpm_env_companion::assessment::{
    Assessment, Observed, Repair, assess_gate, gate_of, reads_brokered_record,
    reads_overrides_record, reads_protection_record,
};
use lpm_env_companion::gate::{Damage, Operation, ProjectGate};
use lpm_env_companion::graph::{AccessClass, record_access_class};
use lpm_env_companion::invariants::{Refusal, check_transaction};
use lpm_env_companion::lifecycle::{
    FoundMarker, MarkerChange, Plan, PlannedChange, Resumed, check_move, plan_deletion,
    plan_discard, plan_feature_removal, plan_resume, plan_unlisted_removal,
};
use lpm_env_companion::marker::{
    FeatureEntry, Level, Marker, ProjectState, RestorePhase, is_supported,
};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{ABI_VERSION, LPMEnvResult, OUTPUT_LIMIT, failure, result};

/// The largest request, matching `LPM_ENV_INPUT_LIMIT`.
const INPUT_LIMIT: usize = 2 * 1024 * 1024;
const REFUSED: u32 = 5;

/// Bytes a store holds, as standard base64 in JSON.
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

/// Run `handle` on the JSON request at `input`, inside a panic guard.
///
/// # Safety
/// A non-null pointer must reference readable bytes for its length during the call.
unsafe fn respond<T: DeserializeOwned>(
    input: *const u8,
    length: usize,
    handle: impl FnOnce(T) -> LPMEnvResult,
) -> LPMEnvResult {
    if input.is_null() || length == 0 || length > INPUT_LIMIT {
        return failure(2, "companion.invalid_input");
    }
    // SAFETY: The caller supplies a live readable range; its length was bounded above.
    let bytes = unsafe { std::slice::from_raw_parts(input, length) };
    catch_unwind(AssertUnwindSafe(|| match serde_json::from_slice(bytes) {
        Ok(request) => handle(request),
        Err(_) => failure(2, "companion.invalid_input"),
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

/// The records of `vault_id` among `names`, the marker left out.
fn project_inventory(vault_id: &str, names: &[String]) -> Vec<CompanionAccount> {
    names
        .iter()
        .filter_map(|name| CompanionAccount::parse(name))
        .filter(|account| {
            account.vault_id() == vault_id && !matches!(account, CompanionAccount::Marker { .. })
        })
        .collect()
}

/// Describe each account name: `null` outside the companion namespace,
/// `{valid: false}` for a name in it spelled any other way than the one
/// spelling, else its role, vault ID, kind, part and access class.
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_companion_accounts(
    input: *const u8,
    length: usize,
) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        names: Vec<String>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Described {
        valid: bool,
        #[serde(flatten, skip_serializing_if = "Option::is_none")]
        account: Option<Fields>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Fields {
        role: &'static str,
        vault_id: String,
        kind: Option<String>,
        part: Option<u16>,
        access: &'static str,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output {
        abi_version: u32,
        accounts: Vec<Option<Described>>,
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        respond(input, length, |request: Request| {
            let accounts = request
                .names
                .iter()
                .map(|name| {
                    if !lpm_env_companion::account::is_in_companion_namespace(name) {
                        return None;
                    }
                    let account = CompanionAccount::parse(name).map(|account| {
                        let (role, access) = match &account {
                            CompanionAccount::Marker { .. } => ("marker", AccessClass::Open),
                            CompanionAccount::Record { kind, part, .. } => {
                                ("record", record_access_class(kind, *part))
                            }
                            CompanionAccount::Staged { kind, part, .. } => {
                                ("staged", record_access_class(kind, *part))
                            }
                        };
                        Fields {
                            role,
                            vault_id: account.vault_id().to_owned(),
                            kind: account.kind().map(str::to_owned),
                            part: account.part(),
                            access: match access {
                                AccessClass::Open => "open",
                                AccessClass::FollowsValues => "followsValues",
                            },
                        }
                    });
                    Some(Described {
                        valid: account.is_some(),
                        account,
                    })
                })
                .collect();
            json(&Output {
                abi_version: ABI_VERSION,
                accounts,
            })
        })
    }
}

/// Spell accounts: each `{role, vaultId, kind?, part?}` becomes its one name.
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_companion_account_names(
    input: *const u8,
    length: usize,
) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        accounts: Vec<Spec>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Role {
        Marker,
        Record,
        Staged,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Spec {
        role: Role,
        vault_id: String,
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        part: Option<u16>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output {
        abi_version: u32,
        names: Vec<String>,
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        respond(input, length, |request: Request| {
            let mut names = Vec::with_capacity(request.accounts.len());
            for spec in request.accounts {
                let account = match (spec.role, spec.kind) {
                    (Role::Marker, None) if spec.part.is_none() => CompanionAccount::Marker {
                        vault_id: spec.vault_id,
                    },
                    (Role::Record, Some(kind)) => CompanionAccount::Record {
                        kind,
                        vault_id: spec.vault_id,
                        part: spec.part,
                    },
                    (Role::Staged, Some(kind)) => CompanionAccount::Staged {
                        kind,
                        vault_id: spec.vault_id,
                        part: spec.part,
                    },
                    _ => return failure(2, "companion.invalid_account"),
                };
                let name = account.name();
                if CompanionAccount::parse(&name).as_ref() != Some(&account) {
                    return failure(2, "companion.invalid_account");
                }
                names.push(name);
            }
            json(&Output {
                abi_version: ABI_VERSION,
                names,
            })
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FeatureOutput<'marker> {
    name: &'marker str,
    #[serde(flatten)]
    entry: &'marker FeatureEntry,
    supported: bool,
}

fn features(marker: &Marker) -> Vec<FeatureOutput<'_>> {
    marker
        .features
        .iter()
        .map(|(name, entry)| FeatureOutput {
            name,
            entry,
            supported: is_supported(name, entry.version),
        })
        .collect()
}

/// What a client concludes about one project from what it saw in one lock
/// scope: the marker, the operation matrix's answers, and every damage
/// with its repair.
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_companion_assess(input: *const u8, length: usize) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Request {
        vault_id: String,
        #[serde(default)]
        marker: Option<Bytes>,
        #[serde(default)]
        inventory: Option<Vec<String>>,
        #[serde(default)]
        overrides: Option<Read>,
        #[serde(default)]
        protection: Option<Read>,
        #[serde(default)]
        brokered: Option<Read>,
        #[serde(default)]
        access_damage: Option<String>,
        #[serde(default)]
        unfinished: Option<String>,
        /// Whether the project's values item exists, which only the caller
        /// can tell; a record left without values is never read. Callers
        /// from before personal overrides don't say, which reads nothing.
        #[serde(default)]
        has_values: Option<bool>,
        /// The damage `lpm_env_history_check` found in history's records,
        /// passed on unchanged.
        #[serde(default)]
        history_damage: Vec<HistoryDamage>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Read {
        bytes: Option<Bytes>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct HistoryDamage {
        kind: String,
        reason: String,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Unsupported<'marker> {
        feature: &'marker str,
        version: u16,
        level: Level,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct RepairOutput {
        action: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        feature: Option<String>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct DamageOutput<'damage> {
        code: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        kind: Option<&'damage str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<&'damage str>,
        repair: Option<RepairOutput>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Allows {
        read_excluding_overrides: bool,
        read_applying_overrides: bool,
        write: bool,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output<'assessment> {
        abi_version: u32,
        marker: &'static str,
        state: Option<ProjectState>,
        restore_phase: Option<RestorePhase>,
        needs_resume: bool,
        level: Option<Level>,
        unsupported: Option<Unsupported<'assessment>>,
        features: Vec<FeatureOutput<'assessment>>,
        damage: Vec<DamageOutput<'assessment>>,
        repairs: Vec<RepairOutput>,
        allows: Allows,
        reads_overrides: bool,
        reads_protection: bool,
        reads_brokered: bool,
    }
    fn repair_output(repair: Repair) -> RepairOutput {
        match repair {
            Repair::DiscardProject => RepairOutput {
                action: "discardProject",
                feature: None,
            },
            Repair::RemoveFeature(feature) => RepairOutput {
                action: "removeFeature",
                feature: Some(feature),
            },
            Repair::RemoveUnlisted => RepairOutput {
                action: "removeUnlisted",
                feature: None,
            },
        }
    }
    fn damage_output<'damage>(
        assessment: &Assessment,
        damage: &'damage Damage,
    ) -> DamageOutput<'damage> {
        let (code, kind, reason) = match damage {
            Damage::InvalidMarker(reason) => ("invalidMarker", None, Some(reason.as_str())),
            Damage::MissingRecord { kind } => ("missingRecord", Some(kind.as_str()), None),
            Damage::InvalidRecord { kind, reason } => {
                ("invalidRecord", Some(kind.as_str()), Some(reason.as_str()))
            }
            Damage::UnlistedRecord { kind } => ("unlistedRecord", Some(kind.as_str()), None),
            Damage::Access(reason) => ("access", None, Some(reason.as_str())),
            Damage::Unfinished(reason) => ("unfinishedChange", None, Some(reason.as_str())),
        };
        DamageOutput {
            code,
            kind,
            reason,
            repair: assessment.repair(damage).map(repair_output),
        }
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        respond(input, length, |request: Request| {
            if !is_safe_vault_id(&request.vault_id) {
                return failure(2, "companion.invalid_input");
            }
            let inventory = request
                .inventory
                .as_deref()
                .map(|names| project_inventory(&request.vault_id, names));
            let history: Vec<Damage> = request
                .history_damage
                .iter()
                .map(|damage| Damage::InvalidRecord {
                    kind: damage.kind.clone(),
                    reason: damage.reason.clone(),
                })
                .collect();
            let marker_bytes = request.marker.as_ref().map(|bytes| bytes.0.as_slice());
            let gate = gate_of(&request.vault_id, marker_bytes);
            let reads_overrides = request.has_values == Some(true)
                && reads_overrides_record(
                    &request.vault_id,
                    &gate,
                    inventory.as_deref(),
                    request.access_damage.as_deref(),
                    request.unfinished.as_deref(),
                );
            let reads_protection = request.has_values == Some(true)
                && reads_protection_record(
                    &request.vault_id,
                    &gate,
                    inventory.as_deref(),
                    request.access_damage.as_deref(),
                    request.unfinished.as_deref(),
                );
            let reads_brokered = request.has_values == Some(true)
                && reads_brokered_record(
                    &request.vault_id,
                    &gate,
                    inventory.as_deref(),
                    request.access_damage.as_deref(),
                    request.unfinished.as_deref(),
                );
            let assessment = assess_gate(
                &request.vault_id,
                gate,
                Observed {
                    marker: marker_bytes,
                    inventory: inventory.as_deref(),
                    overrides: request
                        .overrides
                        .as_ref()
                        .filter(|_| reads_overrides)
                        .map(|read| read.bytes.as_ref().map(|bytes| bytes.0.as_slice())),
                    protection: request
                        .protection
                        .as_ref()
                        .filter(|_| reads_protection)
                        .map(|read| read.bytes.as_ref().map(|bytes| bytes.0.as_slice())),
                    brokered: request
                        .brokered
                        .as_ref()
                        .filter(|_| reads_brokered)
                        .map(|read| read.bytes.as_ref().map(|bytes| bytes.0.as_slice())),
                    access: request.access_damage.as_deref(),
                    unfinished: request.unfinished.as_deref(),
                    history: &history,
                },
            );
            let marker = assessment.gate.marker();
            let needs_resume = assessment.needs_resume();
            let allows = |operation| !needs_resume && assessment.authorize(operation).is_ok();
            json(&Output {
                abi_version: ABI_VERSION,
                marker: match &assessment.gate {
                    ProjectGate::Plain => "absent",
                    ProjectGate::Marked(_) => "valid",
                    ProjectGate::Damaged(_) => "invalid",
                },
                state: marker.map(|marker| marker.state),
                restore_phase: marker
                    .and_then(|marker| marker.restore.as_ref())
                    .map(|restore| restore.phase),
                needs_resume,
                level: marker.map(Marker::level),
                unsupported: marker
                    .filter(|marker| marker.level() > Level::Ignore)
                    .and_then(Marker::strictest_unsupported)
                    .map(|(feature, entry)| Unsupported {
                        feature,
                        version: entry.version,
                        level: marker.map_or(Level::Ignore, Marker::level),
                    }),
                features: marker.map(features).unwrap_or_default(),
                damage: assessment
                    .every_damage()
                    .map(|damage| damage_output(&assessment, damage))
                    .collect(),
                repairs: assessment
                    .repairs()
                    .into_iter()
                    .map(repair_output)
                    .collect(),
                allows: Allows {
                    read_excluding_overrides: allows(Operation::ReadExcludingOverrides),
                    read_applying_overrides: allows(Operation::ReadApplyingOverrides),
                    write: allows(Operation::Write),
                },
                reads_overrides,
                reads_protection,
                reads_brokered,
            })
        })
    }
}

/// Plan a lifecycle operation on one project as transactions the caller
/// commits in order, each atomically.
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_companion_plan(input: *const u8, length: usize) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    enum Action {
        Resume,
        Delete,
        Discard,
        RemoveFeature,
        RemoveUnlisted,
        HistoryOff,
        HistoryOn,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Request {
        action: Action,
        vault_id: String,
        #[serde(default)]
        marker: Option<Bytes>,
        inventory: Vec<String>,
        #[serde(default)]
        own_operations: usize,
        #[serde(default)]
        feature: Option<String>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Move {
        staged: String,
        live: String,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct TransactionOutput {
        deletes: Vec<String>,
        moves: Vec<Move>,
        writes_marker: Option<Bytes>,
        deletes_marker: bool,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Notice {
        kind: &'static str,
        features: Vec<String>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output {
        abi_version: u32,
        transactions: Vec<TransactionOutput>,
        result: Option<Bytes>,
        notice: Option<Notice>,
    }
    fn encode(marker: &Marker) -> Result<Bytes, String> {
        marker
            .encode()
            .map(Bytes)
            .map_err(|error| error.to_string())
    }
    fn output(plan: Plan, notice: Option<Notice>) -> Result<Output, String> {
        let mut transactions = Vec::with_capacity(plan.transactions.len());
        for transaction in plan.transactions {
            let mut deletes = Vec::new();
            let mut moves = Vec::new();
            for change in transaction.changes {
                match change {
                    PlannedChange::Delete(account) => deletes.push(account.name()),
                    PlannedChange::Move { staged, live } => moves.push(Move {
                        staged: staged.name(),
                        live: live.name(),
                    }),
                }
            }
            transactions.push(TransactionOutput {
                deletes,
                moves,
                writes_marker: match &transaction.marker {
                    Some(MarkerChange::Write(marker)) => Some(encode(marker)?),
                    Some(MarkerChange::Delete) | None => None,
                },
                deletes_marker: matches!(transaction.marker, Some(MarkerChange::Delete)),
            });
        }
        Ok(Output {
            abi_version: ABI_VERSION,
            transactions,
            result: plan.result.as_ref().map(encode).transpose()?,
            notice,
        })
    }
    fn resume_notice(marker: &Marker) -> Option<Notice> {
        Some(match Resumed::of(marker)? {
            Resumed::Deletion => Notice {
                kind: "deletion",
                features: Vec::new(),
            },
            Resumed::Discard => Notice {
                kind: "discard",
                features: Vec::new(),
            },
            Resumed::RestoreUndone => Notice {
                kind: "restoreUndone",
                features: Vec::new(),
            },
            Resumed::Restore => Notice {
                kind: "restore",
                features: Vec::new(),
            },
            Resumed::FeatureRemoval(features) => Notice {
                kind: "featureRemoval",
                features,
            },
        })
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        respond(input, length, |request: Request| {
            let vault_id = request.vault_id.as_str();
            if !is_safe_vault_id(vault_id) {
                return failure(2, "companion.invalid_input");
            }
            let parsed = request
                .marker
                .as_ref()
                .map(|bytes| Marker::parse(vault_id, &bytes.0));
            let found = match &parsed {
                None => FoundMarker::Absent,
                Some(Err(_)) => FoundMarker::Invalid,
                Some(Ok(marker)) => FoundMarker::Valid(marker),
            };
            let inventory = project_inventory(vault_id, &request.inventory);
            let valid = || match &parsed {
                Some(Ok(marker)) => Ok(marker),
                Some(Err(error)) => Err(format!("the feature marker is invalid: {error}")),
                None => Err("the env project has no feature marker".to_owned()),
            };
            let planned = match request.action {
                Action::Resume => valid().and_then(|marker| {
                    let notice = resume_notice(marker);
                    plan_resume(marker.clone(), inventory).map(|plan| (plan, notice))
                }),
                Action::Delete => plan_deletion(vault_id, found, inventory, request.own_operations)
                    .map(|plan| (plan, None)),
                Action::Discard => {
                    plan_discard(vault_id, found, inventory).map(|plan| (plan, None))
                }
                Action::RemoveFeature => match request.feature.as_deref() {
                    Some(feature) => valid().and_then(|marker| {
                        plan_feature_removal(marker, feature, inventory).map(|plan| (plan, None))
                    }),
                    None => return failure(2, "companion.invalid_input"),
                },
                Action::RemoveUnlisted => valid().and_then(|marker| {
                    plan_unlisted_removal(marker, inventory).map(|plan| (plan, None))
                }),
                Action::HistoryOff => match &parsed {
                    Some(Err(error)) => Err(format!("the feature marker is invalid: {error}")),
                    marker => lpm_env_companion::history::switch::plan_off(
                        vault_id,
                        marker.as_ref().and_then(|marker| marker.as_ref().ok()),
                        inventory,
                    )
                    .map(|plan| (plan, None)),
                },
                Action::HistoryOn => valid().and_then(|marker| {
                    lpm_env_companion::history::switch::plan_on(marker, &inventory)
                        .map(|plan| (plan, None))
                }),
            };
            match planned.and_then(|(plan, notice)| output(plan, notice)) {
                Ok(output) => json(&output),
                Err(message) => refusal("companion.refused", message),
            }
        })
    }
}

/// Check the staged record a resume plan's move activates, just after
/// reading it, the way the CLI checks its own: a move whose record is lost or
/// larger than a record may be can never be made.
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_companion_check_move(
    input: *const u8,
    length: usize,
) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        staged: String,
        length: Option<usize>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output {
        abi_version: u32,
        unfinishable: Option<String>,
    }
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        respond(input, length, |request: Request| {
            let Some(staged @ CompanionAccount::Staged { .. }) =
                CompanionAccount::parse(&request.staged)
            else {
                return failure(2, "companion.invalid_input");
            };
            json(&Output {
                abi_version: ABI_VERSION,
                unfinishable: check_move(&staged, request.length).err(),
            })
        })
    }
}

/// Check one transaction the caller is about to commit, or found committed
/// in its journal, the way the CLI checks its own.
/// # Safety
/// The pointer must reference readable bytes for its length during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lpm_env_companion_check_transaction(
    input: *const u8,
    length: usize,
) -> LPMEnvResult {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Change {
        account: String,
        bytes: Option<Bytes>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        changes: Vec<Change>,
        markers: BTreeMap<String, Option<Bytes>>,
        #[serde(default)]
        names: Option<Vec<String>>,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Output {
        abi_version: u32,
    }
    const MISSING_MARKER: &str = "companion.missing_marker";
    const MISSING_NAMES: &str = "companion.missing_names";
    // SAFETY: Forwarded from this function's contract.
    unsafe {
        respond(input, length, |request: Request| {
            let changes: Vec<(&str, Option<&[u8]>)> = request
                .changes
                .iter()
                .map(|change| {
                    (
                        change.account.as_str(),
                        change.bytes.as_ref().map(|bytes| bytes.0.as_slice()),
                    )
                })
                .collect();
            let live = |vault_id: &str| match request.markers.get(vault_id) {
                Some(marker) => Ok(marker.as_ref().map(|bytes| bytes.0.clone())),
                None => Err(MISSING_MARKER.to_owned()),
            };
            let inventory = |vault_id: &str| match &request.names {
                Some(names) => Ok(project_inventory(vault_id, names)),
                None => Err(MISSING_NAMES.to_owned()),
            };
            match check_transaction(&changes, live, inventory) {
                Ok(()) => json(&Output {
                    abi_version: ABI_VERSION,
                }),
                Err(Refusal::Storage(missing)) if missing == MISSING_NAMES => {
                    failure(2, MISSING_NAMES)
                }
                Err(Refusal::Storage(_)) => failure(2, MISSING_MARKER),
                Err(refused) => refusal("companion.refused", refused.describe("vault transaction")),
            }
        })
    }
}

#[cfg(test)]
mod tests;
