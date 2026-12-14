//! Changing personal overrides: one batch of edits, planned as one
//! transaction against the record and marker a client read inside its lock.
//!
//! The first override a project gets adds the `overrides` feature to its
//! marker, creating the marker when the project has none. Removing the last
//! one deletes the record and the feature entry together, and the marker
//! too when nothing else is left, so a project without overrides is exactly
//! as it was before it had any: no record a gate-aware client must read,
//! nothing the marker discloses, and no refusal an older client could meet.
//!
//! Environments: overrides are this computer's own, so only removing an
//! environment, or the person, removes them. A rename merges the
//! environment's overrides into its new name, each moved one replacing one
//! of the same name there; creating or duplicating an environment changes
//! none, and says how many the name already has, so a client can tell the
//! person about overrides it keeps.

use std::collections::BTreeMap;
use std::fmt;

use lpm_common::stored_env::{is_valid_environment_name, is_valid_variable_name};
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use crate::account::{CompanionAccount, marker_account, record_account};
use crate::budgets::{self, Admission, OverBudget};
use crate::gate::{Damage, GateError, Operation, ProjectGate};
use crate::lifecycle::{Mutation, needs_resume, plan_feature_removal};
use crate::marker::{MAX_RECORD_BYTES, Marker, ProjectState};

use super::{EnvironmentEntry, Keep, OVERRIDES_KIND, VERSION, feature_entry};

/// Minimum byte length for a secret token matched as a substring (raw or
/// percent-decoded) by [`Edit::Purge`]; shorter non-empty tokens are refused
/// so callers cannot silently skip purging short values.
pub const MIN_PURGE_TOKEN_BYTES: usize = 4;

/// Minimum byte length for a purge token to match without word boundaries
/// (matching the secret-masking boundary rule: 4–7 byte tokens require word
/// boundaries, 8+ byte tokens match anywhere).
pub const WORD_BOUNDARY_PURGE_TOKEN_BYTES: usize = 8;

/// One change to a project's personal overrides.
#[derive(Clone)]
pub enum Edit {
    /// Give `key` this computer's own value in `environment`; an empty
    /// string is a value.
    Set {
        environment: String,
        key: String,
        value: Zeroizing<String>,
    },
    /// Remove the project's value for `key` in `environment`, so a run gets
    /// none from the project.
    Unset { environment: String, key: String },
    /// Drop `key`'s override, set or unset, in `environment`.
    Remove { environment: String, key: String },
    /// Drop every override of `environment`.
    ClearEnvironment { environment: String },
    /// Drop every override of every environment.
    ClearAll,
    /// The project's environment `from` is now called `to`.
    EnvironmentRenamed { from: String, to: String },
    /// The project's environment was removed.
    EnvironmentRemoved { environment: String },
    /// The project's environment `from` was copied to `to`.
    EnvironmentDuplicated { from: String, to: String },
    /// The project has a new environment.
    EnvironmentCreated { environment: String },
    /// Environments renamed, `(from, to)`, and removed together, as a
    /// rollback changes them: every renamed and removed environment's
    /// overrides are taken out first, then each renamed one's merge into its
    /// new name, so names that swap or chain keep their own.
    EnvironmentsChanged {
        renamed: Vec<(String, String)>,
        removed: Vec<String>,
    },
    /// Purge every override in `environments` (or every environment when
    /// empty) whose name matches `keys` (set or unset), whose set value
    /// equals one of non-empty `values`, or whose set value contains any
    /// secret token in `tokens` (`>= MIN_PURGE_TOKEN_BYTES` bytes, matched raw
    /// or after URL percent-decoding).
    Purge {
        environments: Vec<String>,
        keys: Vec<String>,
        values: Vec<Zeroizing<String>>,
        tokens: Vec<Zeroizing<String>>,
    },
}

impl fmt::Debug for Edit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Set {
                environment, key, ..
            } => formatter
                .debug_struct("Set")
                .field("environment", environment)
                .field("key", key)
                .finish_non_exhaustive(),
            Self::Unset { environment, key } => formatter
                .debug_struct("Unset")
                .field("environment", environment)
                .field("key", key)
                .finish(),
            Self::Remove { environment, key } => formatter
                .debug_struct("Remove")
                .field("environment", environment)
                .field("key", key)
                .finish(),
            Self::ClearEnvironment { environment } => formatter
                .debug_struct("ClearEnvironment")
                .field("environment", environment)
                .finish(),
            Self::ClearAll => formatter.write_str("ClearAll"),
            Self::EnvironmentRenamed { from, to } => formatter
                .debug_struct("EnvironmentRenamed")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::EnvironmentRemoved { environment } => formatter
                .debug_struct("EnvironmentRemoved")
                .field("environment", environment)
                .finish(),
            Self::EnvironmentDuplicated { from, to } => formatter
                .debug_struct("EnvironmentDuplicated")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::EnvironmentCreated { environment } => formatter
                .debug_struct("EnvironmentCreated")
                .field("environment", environment)
                .finish(),
            Self::EnvironmentsChanged { renamed, removed } => formatter
                .debug_struct("EnvironmentsChanged")
                .field("renamed", renamed)
                .field("removed", removed)
                .finish(),
            Self::Purge {
                environments,
                keys,
                values,
                tokens,
            } => formatter
                .debug_struct("Purge")
                .field("environments", environments)
                .field("keys", keys)
                .field("value_count", &values.len())
                .field("token_count", &tokens.len())
                .finish_non_exhaustive(),
        }
    }
}

/// What a key had before an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Previous {
    None,
    Set,
    Unset,
}

/// What one edit did, for the person: names and counts, never values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// A set, unset or remove of one key. `changed` is false for a set to
    /// the value it had, an unset of a key already unset, and a remove of a
    /// key without an override.
    Key {
        environment: String,
        key: String,
        previous: Previous,
        changed: bool,
    },
    /// A clear of one environment, or of all of them when `None`.
    Cleared {
        environment: Option<String>,
        removed: usize,
    },
    EnvironmentRemoved {
        environment: String,
        removed: usize,
    },
    /// A rename moved `moved` overrides to the new name, where `replaced`
    /// of the same name gave way to them and `kept` others stayed.
    Moved {
        from: String,
        to: String,
        moved: usize,
        replaced: usize,
        kept: usize,
    },
    /// A duplicate copied none of `from`'s `count` overrides; `to` keeps
    /// the `existing` it had.
    NotCopied {
        from: String,
        to: String,
        count: usize,
        existing: usize,
    },
    /// A new environment keeps the `count` overrides its name already had.
    Existing {
        environment: String,
        count: usize,
    },
    /// Environments renamed and removed together: each rename's counts, as
    /// [`Moved`](Self::Moved) gives them, and how many each removal took.
    EnvironmentsChanged {
        moved: Vec<EnvironmentMove>,
        removed: Vec<(String, usize)>,
    },
    /// Overrides purged by key or value match: sorted `(environment, key)`
    /// pairs, never values.
    Purged {
        removed: Vec<(String, String)>,
    },
}

/// One rename of [`Effect::EnvironmentsChanged`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentMove {
    pub from: String,
    pub to: String,
    pub moved: usize,
    pub replaced: usize,
    pub kept: usize,
}

impl Effect {
    /// Whether the edit changed the overrides.
    fn changed(&self) -> bool {
        match self {
            Self::Key { changed, .. } => *changed,
            Self::Cleared { removed, .. } | Self::EnvironmentRemoved { removed, .. } => {
                *removed > 0
            }
            Self::Moved { moved, .. } => *moved > 0,
            Self::NotCopied { .. } | Self::Existing { .. } => false,
            Self::EnvironmentsChanged { moved, removed } => {
                moved.iter().any(|change| change.moved > 0)
                    || removed.iter().any(|(_, count)| *count > 0)
            }
            Self::Purged { removed } => !removed.is_empty(),
        }
    }
}

/// The names-only inventory a plan needs when it creates or deletes the
/// record: the project's companion records, markers excluded, and, to
/// create it, the service's count of companion and staged records.
#[derive(Debug, Clone, Default)]
pub struct Inventory {
    pub project: Vec<CompanionAccount>,
    pub service_records: Option<usize>,
}

/// What a plan asks an [`Inventory`] to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum InventoryNeed {
    /// The project's records, to delete the record.
    Project,
    /// The project's records and the service's count, to create it.
    ProjectAndService,
}

impl Inventory {
    /// The inventory `names`, every account in the service, gives `vault_id`.
    pub fn from_names<'name>(
        vault_id: &str,
        names: impl IntoIterator<Item = &'name str> + Clone,
    ) -> Self {
        Self {
            service_records: Some(budgets::admission_count(names.clone())),
            ..Self::project_from_names(vault_id, names)
        }
    }

    /// The project's records among `names`, without the service's count.
    pub fn project_from_names<'name>(
        vault_id: &str,
        names: impl IntoIterator<Item = &'name str>,
    ) -> Self {
        Self {
            project: names
                .into_iter()
                .filter_map(CompanionAccount::parse)
                .filter(|account| {
                    account.vault_id() == vault_id
                        && !matches!(account, CompanionAccount::Marker { .. })
                })
                .collect(),
            service_records: None,
        }
    }
}

/// The transaction a batch of edits makes, empty when it changes nothing.
#[derive(Debug)]
pub struct ChangePlan {
    /// Commit these together, in one transaction.
    pub mutations: Vec<Mutation>,
    /// What the project's marker says once they're committed.
    pub gate: ProjectGate,
    pub effects: Vec<Effect>,
    /// The batch adds the `overrides` feature: the project had none before.
    pub activated: bool,
    /// The service holds more companion records than its target after the
    /// batch, which the person should hear about.
    pub over_admission_target: bool,
}

/// Why one edit can't be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    InvalidEnvironment(String),
    /// A name that isn't a valid variable name, which is never repeated
    /// back: it may be a value typed in the wrong place.
    InvalidKey,
    DeniedName(String),
    NulValue(String),
    /// A rename, or a copy when `copy`, onto the environment itself.
    SameEnvironment {
        environment: String,
        copy: bool,
    },
    /// Environments changed together name one more than once.
    EnvironmentNamedTwice(String),
    /// A non-empty purge token shorter than [`MIN_PURGE_TOKEN_BYTES`] (never
    /// echoes the token).
    TokenTooShort,
}

impl EditError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidEnvironment(_) => "invalid_environment",
            Self::InvalidKey => "invalid_key",
            Self::DeniedName(_) => "denied_name",
            Self::NulValue(_) => "nul_value",
            Self::SameEnvironment { .. } => "same_environment",
            Self::EnvironmentNamedTwice(_) => "environment_named_twice",
            Self::TokenTooShort => "token_too_short",
        }
    }
}

impl fmt::Display for EditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEnvironment(name) => {
                write!(formatter, "{name:?} isn't a valid environment name")
            }
            Self::InvalidKey => {
                formatter.write_str("a personal override's name must match [A-Za-z_][A-Za-z0-9_]*")
            }
            Self::DeniedName(key) => write!(
                formatter,
                "LPM never passes a value for {key} to a process, so it can't be a personal override"
            ),
            Self::NulValue(key) => write!(
                formatter,
                "the personal override of {key} contains a NUL character, which no process environment can hold"
            ),
            Self::SameEnvironment { environment, copy } => write!(
                formatter,
                "environment {environment:?} can't be {} to itself",
                if *copy { "copied" } else { "renamed" }
            ),
            Self::EnvironmentNamedTwice(environment) => write!(
                formatter,
                "environment {environment:?} is renamed or removed more than once in one change"
            ),
            Self::TokenTooShort => write!(
                formatter,
                "a purge token must be at least {MIN_PURGE_TOKEN_BYTES} bytes long"
            ),
        }
    }
}

/// Why a batch can't be planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// Edit `index` of the batch, counted from 0, can't be made.
    Edit {
        index: usize,
        reason: EditError,
    },
    TooLarge(usize),
    /// The gate refuses writes, for damage or a version this client
    /// doesn't support.
    Refused(GateError),
    NeedsResume,
    /// Ask again with an [`Inventory`] that holds what `need` names: the
    /// batch creates or deletes the record. `effects` are the edits' effects
    /// already, for a client that confirms before it lists the store.
    NeedsInventory {
        need: InventoryNeed,
        effects: Vec<Effect>,
    },
    OverBudget(OverBudget),
    AdmissionRefused(usize),
    /// Removing the last override takes more than the one transaction a
    /// client commits beside its own work, such as when interrupted steps
    /// left staged records; repairing the project removes them.
    RemovalNeedsRepair,
    /// The project has no values on this computer, beside which overrides
    /// live.
    NoValues,
}

impl PlanError {
    /// A stable code for each kind of refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Edit { reason, .. } => reason.code(),
            Self::TooLarge(_) => "too_large",
            Self::Refused(GateError::Damaged(_)) => "damaged",
            Self::Refused(GateError::Unsupported { .. }) => "unsupported",
            Self::NeedsResume => "needs_resume",
            Self::NeedsInventory { .. } => "needs_inventory",
            Self::OverBudget(_) => "over_budget",
            Self::AdmissionRefused(_) => "admission_refused",
            Self::RemovalNeedsRepair => "removal_needs_repair",
            Self::NoValues => "no_values",
        }
    }
}

impl fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Edit { reason, .. } => reason.fmt(formatter),
            Self::TooLarge(bytes) => {
                // Rounded up, so a size past the limit never reads as the limit.
                let tenths = bytes.saturating_mul(10).div_ceil(1024);
                write!(
                    formatter,
                    "the personal overrides would take {}.{} KiB, more than the {} KiB a project's overrides can use",
                    tenths / 10,
                    tenths % 10,
                    MAX_RECORD_BYTES / 1024
                )
            }
            Self::Refused(error) => write!(formatter, "{error}"),
            Self::NeedsResume => {
                formatter.write_str("finish the env project's interrupted change first")
            }
            Self::NeedsInventory { .. } => formatter
                .write_str("the change creates or deletes a record, so it needs an inventory"),
            Self::OverBudget(over) => write!(formatter, "{over}"),
            Self::AdmissionRefused(count) => write!(
                formatter,
                "this computer's env storage holds {count} records of newer data, more than the {} it may; delete env projects you no longer use first",
                budgets::ADMISSION_CAP
            ),
            Self::RemovalNeedsRepair => formatter.write_str(
                "removing the last personal override needs the env project repaired first: run lpm env repair, then try again",
            ),
            Self::NoValues => formatter.write_str(
                "this env project has no values on this computer, so it can't have personal overrides",
            ),
        }
    }
}

/// Plan `edits` for `vault_id`, given the gate and record read in the
/// caller's lock. An edit that changes nothing still reports its effect.
/// After [`PlanError::NeedsInventory`], plan the same edits again with one.
pub fn plan_change(
    vault_id: &str,
    gate: &ProjectGate,
    record: Option<&[u8]>,
    edits: &[Edit],
    inventory: Option<&Inventory>,
) -> Result<ChangePlan, PlanError> {
    plan_change_with_case_policy(vault_id, gate, record, edits, inventory, cfg!(windows))
}

pub(super) fn plan_change_with_case_policy(
    vault_id: &str,
    gate: &ProjectGate,
    record: Option<&[u8]>,
    edits: &[Edit],
    inventory: Option<&Inventory>,
    case_insensitive: bool,
) -> Result<ChangePlan, PlanError> {
    check_writable(gate)?;
    let mut next = Overrides::stored(gate, vault_id, record, case_insensitive)?;
    let mut effects = Vec::with_capacity(edits.len());
    let mut changed = false;
    for (index, edit) in edits.iter().enumerate() {
        let effect = next
            .apply(edit)
            .map_err(|reason| PlanError::Edit { index, reason })?;
        changed |= effect.changed();
        effects.push(effect);
    }

    let unchanged = ChangePlan {
        mutations: Vec::new(),
        gate: gate.clone(),
        effects: Vec::new(),
        activated: false,
        over_admission_target: false,
    };
    let record_account = record_account(OVERRIDES_KIND, vault_id, None);
    let account = CompanionAccount::parse(&record_account)
        .expect("the overrides account is spelled the one valid way");
    match (record.is_some(), next.is_empty()) {
        (false, true) => {
            return Ok(ChangePlan {
                effects,
                ..unchanged
            });
        }
        // A record left with no overrides goes too, even one an edit didn't
        // empty, as another client may have written it.
        (true, true) => {
            let Some(inventory) = inventory else {
                return Err(PlanError::NeedsInventory {
                    need: InventoryNeed::Project,
                    effects,
                });
            };
            let (mutations, gate) = plan_record_removal(gate, vault_id, account, inventory)?;
            return Ok(ChangePlan {
                mutations,
                gate,
                effects,
                ..unchanged
            });
        }
        (_, false) if !changed => {
            return Ok(ChangePlan {
                effects,
                ..unchanged
            });
        }
        (true, false) | (false, false) => {}
    }

    let write = Mutation::Write {
        account: account.clone(),
        value: next.encode(vault_id)?,
    };
    if record.is_some() {
        // The record is written at this client's version, so a marker entry
        // that gives an older one moves with it in the same transaction.
        let Some(marker) = gate
            .marker()
            .filter(|marker| {
                marker
                    .feature(OVERRIDES_KIND)
                    .is_some_and(|entry| entry.version != VERSION)
            })
            .cloned()
        else {
            return Ok(ChangePlan {
                mutations: vec![write],
                effects,
                ..unchanged
            });
        };
        let (marker_write, gate) = with_this_clients_entry(vault_id, marker)?;
        return Ok(ChangePlan {
            mutations: vec![marker_write, write],
            gate,
            effects,
            ..unchanged
        });
    }

    let Some(Inventory {
        project,
        service_records: Some(service_records),
    }) = inventory
    else {
        return Err(PlanError::NeedsInventory {
            need: InventoryNeed::ProjectAndService,
            effects,
        });
    };
    budgets::check_project(project.iter().chain(std::iter::once(&account)))
        .map_err(PlanError::OverBudget)?;
    let marker = gate
        .marker()
        .cloned()
        .unwrap_or_else(|| Marker::empty(vault_id, ProjectState::Active));
    if !marker.features.contains_key(OVERRIDES_KIND)
        && marker.features.len() >= crate::marker::MAX_FEATURES
    {
        return Err(PlanError::OverBudget(OverBudget::Features(
            marker.features.len() + 1,
        )));
    }
    let over_admission_target = match budgets::admit(*service_records, 1) {
        Admission::Admitted => false,
        Admission::OverTarget => true,
        Admission::Refused => {
            return Err(PlanError::AdmissionRefused(*service_records));
        }
    };
    let (marker_write, gate) = with_this_clients_entry(vault_id, marker)?;
    Ok(ChangePlan {
        mutations: vec![marker_write, write],
        gate,
        effects,
        activated: true,
        over_admission_target,
    })
}

/// `marker` with its overrides entry at this client's version: the write
/// that stores it, and the gate it leaves.
fn with_this_clients_entry(
    vault_id: &str,
    mut marker: Marker,
) -> Result<(Mutation, ProjectGate), PlanError> {
    marker
        .features
        .insert(OVERRIDES_KIND.to_owned(), feature_entry());
    let marker_bytes = marker
        .encode()
        .map_err(|error| PlanError::Refused(GateError::Damaged(error.into())))?;
    let write = Mutation::Write {
        account: CompanionAccount::parse(&marker_account(vault_id))
            .expect("the marker account is spelled the one valid way"),
        value: Zeroizing::new(marker_bytes),
    };
    Ok((write, ProjectGate::Marked(marker)))
}

/// Delete the record and its feature entry, and the marker when nothing
/// else is left, in one transaction. The record is deleted whether or not
/// the inventory listed it, and a name listed twice is one record.
fn plan_record_removal(
    gate: &ProjectGate,
    vault_id: &str,
    record: CompanionAccount,
    inventory: &Inventory,
) -> Result<(Vec<Mutation>, ProjectGate), PlanError> {
    // A stored record that passed the gate is listed by the marker.
    let Some(marker) = gate.marker() else {
        return Err(PlanError::Refused(GateError::Damaged(
            Damage::UnlistedRecord {
                kind: OVERRIDES_KIND.to_owned(),
            },
        )));
    };
    let mut project = inventory.project.clone();
    project.push(record);
    project.sort_unstable_by_key(CompanionAccount::name);
    project.dedup();
    let mut plan = plan_feature_removal(marker, OVERRIDES_KIND, project)
        .map_err(|_| PlanError::RemovalNeedsRepair)?;
    if plan.transactions.len() > 1 {
        return Err(PlanError::RemovalNeedsRepair);
    }
    let mutations = match plan.transactions.pop() {
        Some(transaction) => transaction
            .into_deletions(vault_id)
            .map_err(|_| PlanError::RemovalNeedsRepair)?,
        None => Vec::new(),
    };
    Ok((
        mutations,
        plan.result.map_or(ProjectGate::Plain, ProjectGate::Marked),
    ))
}

/// Refuse what a change to the overrides of a project with `gate` is
/// refused for before any edit: an interrupted step it must finish first, or
/// a marker that refuses writes.
pub fn check_writable(gate: &ProjectGate) -> Result<(), PlanError> {
    if gate.marker().is_some_and(needs_resume) {
        return Err(PlanError::NeedsResume);
    }
    gate.authorize(Operation::Write).map_err(PlanError::Refused)
}

/// Refuse a set of `key` in `environment` to `value` whatever the overrides:
/// an invalid environment or key, a name LPM never passes to a process, or a
/// NUL in the value, in that order, as [`check_edit`] does for a set.
pub fn check_set(environment: &str, key: &str, value: &str) -> Result<(), EditError> {
    check_settable(environment, key)?;
    if value.contains('\0') {
        return Err(EditError::NulValue(key.to_owned()));
    }
    Ok(())
}

/// Refuse invalid environments or variable names in a [`Edit::Purge`] edit
/// before any value or token blobs are copied. Denied variable names are
/// allowed so stale overrides can always be purged.
pub fn check_purge_names(environments: &[String], keys: &[String]) -> Result<(), EditError> {
    for environment in environments {
        check_environment(environment)?;
    }
    for key in keys {
        if !is_valid_variable_name(key) {
            return Err(EditError::InvalidKey);
        }
    }
    Ok(())
}

/// Refuse a non-empty purge token shorter than [`MIN_PURGE_TOKEN_BYTES`] (either
/// raw or after URL percent-decoding). Empty tokens are ignored.
pub fn check_purge_token(token: &str) -> Result<(), EditError> {
    if token.is_empty() {
        return Ok(());
    }
    if token.len() < MIN_PURGE_TOKEN_BYTES {
        return Err(EditError::TokenTooShort);
    }
    if token.as_bytes().contains(&b'%') {
        let mut decoded = Zeroizing::new(Vec::new());
        percent_decode_lossy_into(token.as_bytes(), &mut decoded);
        if decoded.len() < MIN_PURGE_TOKEN_BYTES {
            return Err(EditError::TokenTooShort);
        }
    }
    Ok(())
}

/// Refuse what `edit` is refused for whatever overrides a project has: an
/// invalid environment or name, a name LPM never passes to a process, a NUL
/// in a value, or environments changed together that name one twice.
pub fn check_edit(edit: &Edit) -> Result<(), EditError> {
    let mut none = Overrides {
        case_insensitive: cfg!(windows),
        ..Overrides::default()
    };
    none.apply(edit).map(drop)
}

/// What `edits` do to a project that has no overrides, such as one without
/// values beside which none can live: their effects when none of them gives
/// a key an override, so a removal of nothing succeeds and says so; `None`
/// when one does, even if a later one takes it away.
pub fn effects_without_overrides(edits: &[Edit]) -> Result<Option<Vec<Effect>>, PlanError> {
    let mut none = Overrides {
        case_insensitive: cfg!(windows),
        ..Overrides::default()
    };
    let mut effects = Vec::with_capacity(edits.len());
    let mut gives_override = false;
    for (index, edit) in edits.iter().enumerate() {
        effects.push(
            none.apply(edit)
                .map_err(|reason| PlanError::Edit { index, reason })?,
        );
        gives_override |= !none.is_empty();
    }
    Ok((!gives_override).then_some(effects))
}

/// Plan `edits` to a project without values, after the gate checks
/// [`plan_change`] makes: a plan with nothing to commit when none of them
/// gives a key an override, and [`PlanError::NoValues`] when one does, since
/// a project needs values on this computer to have overrides.
pub fn plan_without_values(gate: &ProjectGate, edits: &[Edit]) -> Result<ChangePlan, PlanError> {
    check_writable(gate)?;
    let effects = effects_without_overrides(edits)?.ok_or(PlanError::NoValues)?;
    Ok(ChangePlan {
        mutations: Vec::new(),
        gate: gate.clone(),
        effects,
        activated: false,
        over_admission_target: false,
    })
}

/// What an override decides for one name.
#[derive(Clone, PartialEq, Eq)]
enum Decision {
    Set(Zeroizing<String>),
    Unset,
}

/// One name's override, under the spelling it was given.
#[derive(Clone, PartialEq, Eq)]
struct Named {
    spelling: String,
    decision: Decision,
}

/// Each environment's overrides, keyed by the name the host compares: the
/// name itself, or its ASCII uppercase where the host ignores case.
#[derive(Default)]
struct Overrides {
    environments: BTreeMap<String, BTreeMap<String, Named>>,
    case_insensitive: bool,
}

impl Overrides {
    fn stored(
        gate: &ProjectGate,
        vault_id: &str,
        record: Option<&[u8]>,
        case_insensitive: bool,
    ) -> Result<Self, PlanError> {
        let mut stored = super::evaluate_with(gate, record, |bytes, version| {
            super::read_record(bytes, vault_id, version, case_insensitive, Keep::Every)
                .map(|environments| Self::from_record(environments, case_insensitive))
        })
        .map_err(|damage| PlanError::Refused(GateError::Damaged(damage)))?;
        stored.case_insensitive = case_insensitive;
        Ok(stored)
    }

    fn from_record(
        environments: BTreeMap<String, EnvironmentEntry>,
        case_insensitive: bool,
    ) -> Self {
        let mut overrides = Self {
            environments: BTreeMap::new(),
            case_insensitive,
        };
        for (environment, entry) in environments {
            let names = overrides.environments.entry(environment).or_default();
            for (key, value) in entry.set {
                names.insert(
                    match_key(&key, case_insensitive),
                    Named {
                        spelling: key,
                        decision: Decision::Set(value),
                    },
                );
            }
            for key in entry.unset {
                names.insert(
                    match_key(&key, case_insensitive),
                    Named {
                        spelling: key,
                        decision: Decision::Unset,
                    },
                );
            }
        }
        overrides
    }

    fn is_empty(&self) -> bool {
        self.environments.is_empty()
    }

    fn count(&self, environment: &str) -> usize {
        self.environments.get(environment).map_or(0, BTreeMap::len)
    }

    fn apply(&mut self, edit: &Edit) -> Result<Effect, EditError> {
        match edit {
            Edit::Set {
                environment,
                key,
                value,
            } => {
                check_set(environment, key, value)?;
                Ok(self.decide(environment, key, Some(Decision::Set(value.clone()))))
            }
            Edit::Unset { environment, key } => {
                check_settable(environment, key)?;
                Ok(self.decide(environment, key, Some(Decision::Unset)))
            }
            Edit::Remove { environment, key } => {
                check_environment(environment)?;
                if !is_valid_variable_name(key) {
                    return Err(EditError::InvalidKey);
                }
                Ok(self.decide(environment, key, None))
            }
            Edit::ClearEnvironment { environment } => {
                check_environment(environment)?;
                Ok(Effect::Cleared {
                    environment: Some(environment.clone()),
                    removed: self.take(environment),
                })
            }
            Edit::ClearAll => {
                let removed = self.environments.values().map(BTreeMap::len).sum();
                self.environments.clear();
                Ok(Effect::Cleared {
                    environment: None,
                    removed,
                })
            }
            Edit::EnvironmentRenamed { from, to } => {
                check_two_environments(from, to, false)?;
                let names = self.environments.remove(from).unwrap_or_default();
                let (moved, replaced, kept) = self.merge_into(to, names);
                Ok(Effect::Moved {
                    from: from.clone(),
                    to: to.clone(),
                    moved,
                    replaced,
                    kept,
                })
            }
            Edit::EnvironmentRemoved { environment } => {
                check_environment(environment)?;
                Ok(Effect::EnvironmentRemoved {
                    environment: environment.clone(),
                    removed: self.take(environment),
                })
            }
            Edit::EnvironmentDuplicated { from, to } => {
                check_two_environments(from, to, true)?;
                Ok(Effect::NotCopied {
                    from: from.clone(),
                    to: to.clone(),
                    count: self.count(from),
                    existing: self.count(to),
                })
            }
            Edit::EnvironmentCreated { environment } => {
                check_environment(environment)?;
                Ok(Effect::Existing {
                    environment: environment.clone(),
                    count: self.count(environment),
                })
            }
            Edit::EnvironmentsChanged { renamed, removed } => {
                let mut sources = std::collections::BTreeSet::new();
                let mut targets = std::collections::BTreeSet::new();
                for (from, to) in renamed {
                    check_two_environments(from, to, false)?;
                    if !sources.insert(from.as_str()) {
                        return Err(EditError::EnvironmentNamedTwice(from.clone()));
                    }
                    if !targets.insert(to.as_str()) {
                        return Err(EditError::EnvironmentNamedTwice(to.clone()));
                    }
                }
                for environment in removed {
                    check_environment(environment)?;
                    if !sources.insert(environment.as_str())
                        || targets.contains(environment.as_str())
                    {
                        return Err(EditError::EnvironmentNamedTwice(environment.clone()));
                    }
                }
                let taken: Vec<_> = renamed
                    .iter()
                    .map(|(from, to)| {
                        (from, to, self.environments.remove(from).unwrap_or_default())
                    })
                    .collect();
                let removed = removed
                    .iter()
                    .map(|environment| (environment.clone(), self.take(environment)))
                    .collect();
                let moved = taken
                    .into_iter()
                    .map(|(from, to, names)| {
                        let (moved, replaced, kept) = self.merge_into(to, names);
                        EnvironmentMove {
                            from: from.clone(),
                            to: to.clone(),
                            moved,
                            replaced,
                            kept,
                        }
                    })
                    .collect();
                Ok(Effect::EnvironmentsChanged { moved, removed })
            }
            Edit::Purge {
                environments,
                keys,
                values,
                tokens,
            } => {
                check_purge_names(environments, keys)?;
                for token in tokens {
                    check_purge_token(token.as_str())?;
                }
                if self.environments.is_empty() {
                    return Ok(Effect::Purged {
                        removed: Vec::new(),
                    });
                }
                let value_set: std::collections::HashSet<&str> = values
                    .iter()
                    .map(|value| value.as_str())
                    .filter(|value| !value.is_empty())
                    .collect();

                // Collect both raw and percent-decoded token variants so an
                // encoded token also matches a raw stored value, deduplicated
                // and split by word-boundary requirement (4..8 vs >=8 bytes).
                let mut decoded_token_storage: Vec<Zeroizing<String>> = Vec::new();
                let mut decode_buf = Zeroizing::new(Vec::new());
                for token in tokens {
                    let raw = token.as_str();
                    if raw.is_empty() || !raw.as_bytes().contains(&b'%') {
                        continue;
                    }
                    percent_decode_lossy_into(raw.as_bytes(), &mut decode_buf);
                    if let Ok(decoded_str) = std::str::from_utf8(&decode_buf)
                        && decoded_str.len() >= MIN_PURGE_TOKEN_BYTES
                        && decoded_str != raw
                    {
                        decoded_token_storage.push(Zeroizing::new(decoded_str.to_owned()));
                    }
                }
                let mut seen_tokens: std::collections::HashSet<&str> =
                    std::collections::HashSet::with_capacity(
                        tokens.len() + decoded_token_storage.len(),
                    );
                let mut short_tokens: Vec<&str> = Vec::new();
                let mut long_tokens: Vec<&str> = Vec::new();
                for token in tokens
                    .iter()
                    .map(|token| token.as_str())
                    .chain(decoded_token_storage.iter().map(|token| token.as_str()))
                {
                    if token.len() < MIN_PURGE_TOKEN_BYTES || !seen_tokens.insert(token) {
                        continue;
                    }
                    if token.len() < WORD_BOUNDARY_PURGE_TOKEN_BYTES {
                        short_tokens.push(token);
                    } else {
                        long_tokens.push(token);
                    }
                }
                let has_tokens = !short_tokens.is_empty() || !long_tokens.is_empty();
                if keys.is_empty() && value_set.is_empty() && !has_tokens {
                    return Ok(Effect::Purged {
                        removed: Vec::new(),
                    });
                }
                let key_set: std::collections::HashSet<std::borrow::Cow<'_, str>> = keys
                    .iter()
                    .map(|key| {
                        if self.case_insensitive {
                            std::borrow::Cow::Owned(key.to_ascii_uppercase())
                        } else {
                            std::borrow::Cow::Borrowed(key.as_str())
                        }
                    })
                    .collect();
                let env_filter: Option<std::collections::HashSet<&str>> = if environments.is_empty()
                {
                    None
                } else {
                    Some(environments.iter().map(String::as_str).collect())
                };

                let mut removed = Vec::new();
                let mut env_removed = Vec::new();
                self.environments.retain(|environment, names| {
                    if let Some(filter) = &env_filter
                        && !filter.contains(environment.as_str())
                    {
                        return true;
                    }
                    env_removed.clear();
                    names.retain(|matched, named| {
                        let matches_key = key_set.contains(matched.as_str());
                        let matches_value = match &named.decision {
                            Decision::Set(stored) => {
                                value_set.contains(stored.as_str())
                                    || (has_tokens
                                        && value_matches_any_token(
                                            stored.as_str(),
                                            &short_tokens,
                                            &long_tokens,
                                            &mut decode_buf,
                                        ))
                            }
                            Decision::Unset => false,
                        };
                        if matches_key || matches_value {
                            env_removed.push(named.spelling.clone());
                            false
                        } else {
                            true
                        }
                    });
                    env_removed.sort_unstable();
                    for key in env_removed.drain(..) {
                        removed.push((environment.clone(), key));
                    }
                    !names.is_empty()
                });
                Ok(Effect::Purged { removed })
            }
        }
    }

    /// Merge `names` into `environment`'s overrides, each replacing one of
    /// the same name, and count what moved, what they replaced and what
    /// stayed.
    fn merge_into(
        &mut self,
        environment: &str,
        names: BTreeMap<String, Named>,
    ) -> (usize, usize, usize) {
        let moved = names.len();
        let target = self.environments.entry(environment.to_owned()).or_default();
        let before = target.len();
        let mut replaced = 0;
        for (matched, named) in names {
            replaced += usize::from(target.insert(matched, named).is_some());
        }
        if target.is_empty() {
            self.environments.remove(environment);
        }
        (moved, replaced, before - replaced)
    }

    /// Drop every override of `environment`, and say how many it had.
    fn take(&mut self, environment: &str) -> usize {
        self.environments
            .remove(environment)
            .map_or(0, |names| names.len())
    }

    /// Give `key` `decision` in `environment`, or drop its override for
    /// `None`, replacing a name the host can't tell apart from it.
    fn decide(&mut self, environment: &str, key: &str, decision: Option<Decision>) -> Effect {
        let matched = match_key(key, self.case_insensitive);
        let names = self.environments.entry(environment.to_owned()).or_default();
        let previous = match names.get(&matched).map(|named| &named.decision) {
            None => Previous::None,
            Some(Decision::Set(_)) => Previous::Set,
            Some(Decision::Unset) => Previous::Unset,
        };
        let changed = match decision {
            Some(decision) => {
                let unchanged = names
                    .get(&matched)
                    .is_some_and(|named| named.spelling == key && named.decision == decision);
                if !unchanged {
                    names.insert(
                        matched,
                        Named {
                            spelling: key.to_owned(),
                            decision,
                        },
                    );
                }
                !unchanged
            }
            None => names.remove(&matched).is_some(),
        };
        if names.is_empty() {
            self.environments.remove(environment);
        }
        Effect::Key {
            environment: environment.to_owned(),
            key: key.to_owned(),
            previous,
            changed,
        }
    }

    /// The record's canonical bytes: environments, names and the unset list
    /// in order, so the same overrides always encode alike.
    fn encode(&self, vault_id: &str) -> Result<Zeroizing<Vec<u8>>, PlanError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Record<'a> {
            schema_version: u16,
            vault_id: &'a str,
            environments: BTreeMap<&'a str, Entry<'a>>,
        }
        #[derive(Serialize)]
        struct Entry<'a> {
            set: BTreeMap<&'a str, &'a str>,
            unset: Vec<&'a str>,
        }
        let environments = self
            .environments
            .iter()
            .map(|(environment, names)| {
                let mut entry = Entry {
                    set: BTreeMap::new(),
                    unset: Vec::new(),
                };
                for named in names.values() {
                    match &named.decision {
                        Decision::Set(value) => {
                            entry.set.insert(&named.spelling, value);
                        }
                        Decision::Unset => entry.unset.push(&named.spelling),
                    }
                }
                entry.unset.sort_unstable();
                (environment.as_str(), entry)
            })
            .collect();
        let record = Record {
            schema_version: VERSION,
            vault_id,
            environments,
        };
        // Measured first, so the buffer that holds the values never grows
        // and leaves an unwiped copy behind.
        let mut length = ByteCount(0);
        serde_json::to_writer(&mut length, &record)
            .map_err(|_| PlanError::TooLarge(MAX_RECORD_BYTES + 1))?;
        if length.0 > MAX_RECORD_BYTES {
            return Err(PlanError::TooLarge(length.0));
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(length.0));
        serde_json::to_writer(&mut *bytes, &record)
            .map_err(|_| PlanError::TooLarge(MAX_RECORD_BYTES + 1))?;
        Ok(bytes)
    }
}

/// Counts the bytes written to it.
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn match_key(key: &str, case_insensitive: bool) -> String {
    if case_insensitive {
        key.to_ascii_uppercase()
    } else {
        key.to_owned()
    }
}

#[inline]
fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn contains_with_word_boundary(haystack: &str, token: &str) -> bool {
    let pat_first_word = token.chars().next().is_none_or(is_word_char);
    let pat_last_word = token.chars().next_back().is_none_or(is_word_char);
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].find(token) {
        let start = offset + rel;
        let end = start + token.len();
        let left_ok = !pat_first_word
            || haystack[..start]
                .chars()
                .next_back()
                .is_none_or(|ch| !is_word_char(ch));
        let right_ok = !pat_last_word
            || haystack[end..]
                .chars()
                .next()
                .is_none_or(|ch| !is_word_char(ch));
        if left_ok && right_ok {
            return true;
        }
        offset = start + haystack[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

fn str_matches_any_token(haystack: &str, short_tokens: &[&str], long_tokens: &[&str]) -> bool {
    long_tokens.iter().any(|token| haystack.contains(token))
        || short_tokens
            .iter()
            .any(|token| contains_with_word_boundary(haystack, token))
}

/// Whether `stored` contains any secret token, checking the raw value first and
/// falling back to a wiped percent-decoded copy (reusing `decode_buf`) when
/// `stored` contains `%`. Uses Two-Way `str::contains` over `utf8_chunks()` so
/// matching stays linear in `|stored| + |token|`.
fn value_matches_any_token(
    stored: &str,
    short_tokens: &[&str],
    long_tokens: &[&str],
    decode_buf: &mut Zeroizing<Vec<u8>>,
) -> bool {
    if str_matches_any_token(stored, short_tokens, long_tokens) {
        return true;
    }
    if !stored.as_bytes().contains(&b'%') {
        return false;
    }
    percent_decode_lossy_into(stored.as_bytes(), decode_buf);
    decode_buf
        .utf8_chunks()
        .any(|chunk| str_matches_any_token(chunk.valid(), short_tokens, long_tokens))
}

fn percent_decode_lossy_into(bytes: &[u8], out: &mut Zeroizing<Vec<u8>>) {
    if out.capacity() < bytes.len() {
        out.zeroize();
        out.reserve(bytes.len());
    } else {
        out.clear();
    }
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
}

#[inline]
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn check_two_environments(from: &str, to: &str, copy: bool) -> Result<(), EditError> {
    check_environment(from)?;
    check_environment(to)?;
    if from == to {
        return Err(EditError::SameEnvironment {
            environment: from.to_owned(),
            copy,
        });
    }
    Ok(())
}

fn check_environment(environment: &str) -> Result<(), EditError> {
    if is_valid_environment_name(environment) {
        Ok(())
    } else {
        Err(EditError::InvalidEnvironment(environment.to_owned()))
    }
}

/// A name a set or unset may give: valid, and one LPM passes to processes.
/// A remove takes any valid name, so an override a later deny list caught
/// can still be removed.
fn check_settable(environment: &str, key: &str) -> Result<(), EditError> {
    check_environment(environment)?;
    if !is_valid_variable_name(key) {
        return Err(EditError::InvalidKey);
    }
    if lpm_env::is_denied_env_var(key) {
        return Err(EditError::DeniedName(key.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
