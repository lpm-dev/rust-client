//! Finishing what a deletion, a discard, a feature removal or a restore
//! started, as a plan of transactions each client commits to its own
//! storage. Planning is content-agnostic: it deletes records and moves
//! staged records to their live accounts, so a client finishes what a later
//! client began.
//!
//! A step's marker change is in its last transaction, so a crash between
//! transactions leaves a state the next client plans again. Every
//! transaction stays within [`MAX_TRANSACTION_OPERATIONS`] operations and
//! [`MAX_TRANSACTION_PAYLOAD_BYTES`] of written bytes, counting a move as
//! the largest record a store accepts, since a names-only inventory doesn't
//! say how large a record is. [`execute`] knows each record's size once it
//! reads it, so it commits a step's changes in as few transactions as their
//! actual sizes allow.

use std::collections::{BTreeSet, HashSet};

use crate::account::CompanionAccount;
use crate::graph::SHARED_KEY_KIND;
use crate::invariants::is_listed;
use zeroize::Zeroizing;

use crate::marker::{FeatureState, MAX_RECORD_BYTES, Marker, ProjectState, RestorePhase};

pub const MAX_TRANSACTION_OPERATIONS: usize = 32;
pub const MAX_TRANSACTION_PAYLOAD_BYTES: usize = 1024 * 1024;

/// A change one transaction makes to a store. Written bytes are wiped when
/// dropped: a record can hold the history key or personal values.
#[derive(Clone, PartialEq, Eq)]
pub enum Mutation {
    Write {
        account: CompanionAccount,
        value: Zeroizing<Vec<u8>>,
    },
    Delete {
        account: CompanionAccount,
    },
}

impl std::fmt::Debug for Mutation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Write { account, value } => formatter
                .debug_struct("Write")
                .field("account", account)
                .field("bytes", &value.len())
                .finish(),
            Self::Delete { account } => formatter
                .debug_struct("Delete")
                .field("account", account)
                .finish(),
        }
    }
}

impl Mutation {
    pub fn account(&self) -> &CompanionAccount {
        match self {
            Self::Write { account, .. } | Self::Delete { account } => account,
        }
    }

    pub fn payload_bytes(&self) -> usize {
        match self {
            Self::Write { value, .. } => value.len(),
            Self::Delete { .. } => 0,
        }
    }
}

/// The storage a plan runs against, inside the caller's lock.
pub trait LifecycleStore {
    fn read(&mut self, account: &CompanionAccount) -> Result<Option<Vec<u8>>, String>;
    /// Apply `mutations` as one crash-atomic transaction.
    fn commit(&mut self, mutations: Vec<Mutation>) -> Result<(), String>;
}

/// One change a planned transaction makes besides the marker's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PlannedChange {
    /// Delete a companion or staged record.
    Delete(CompanionAccount),
    /// Write a staged record's bytes to its live account and delete the
    /// staged record, in the same transaction.
    Move {
        staged: CompanionAccount,
        live: CompanionAccount,
    },
}

impl PlannedChange {
    fn operations(&self) -> usize {
        match self {
            Self::Delete(_) => 1,
            Self::Move { .. } => 2,
        }
    }

    fn payload_bound(&self) -> usize {
        match self {
            Self::Delete(_) => 0,
            Self::Move { .. } => MAX_RECORD_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkerChange {
    Write(Marker),
    Delete,
}

/// One crash-atomic transaction: its changes, then the marker's change, if
/// it ends a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub changes: Vec<PlannedChange>,
    pub marker: Option<MarkerChange>,
}

impl Transaction {
    /// The mutations of a transaction that moves nothing, such as a
    /// deletion's first, which a client commits beside its own changes.
    pub fn into_deletions(self, vault_id: &str) -> Result<Vec<Mutation>, String> {
        let mut mutations = Vec::with_capacity(self.changes.len() + 1);
        for change in self.changes {
            match change {
                PlannedChange::Delete(account) => mutations.push(Mutation::Delete { account }),
                PlannedChange::Move { .. } => {
                    return Err(
                        "a transaction a client commits beside its own moves a record".to_owned(),
                    );
                }
            }
        }
        let marker = CompanionAccount::Marker {
            vault_id: vault_id.to_owned(),
        };
        match self.marker {
            Some(MarkerChange::Write(next)) => mutations.push(Mutation::Write {
                account: marker,
                value: next.encode().map_err(|error| error.to_string())?.into(),
            }),
            Some(MarkerChange::Delete) => mutations.push(Mutation::Delete { account: marker }),
            None => {}
        }
        Ok(mutations)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub vault_id: String,
    pub transactions: Vec<Transaction>,
    /// The marker the project is left with, or `None` when it's gone.
    pub result: Option<Marker>,
}

/// What finishing a marker's interrupted step does, for the notice a client
/// shows once it's done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resumed {
    Deletion,
    Discard,
    /// A restore interrupted while staging, rolled back, so the person runs
    /// it again.
    RestoreUndone,
    Restore,
    /// The features marked `removing`, by name.
    FeatureRemoval(Vec<String>),
}

impl Resumed {
    /// What resuming `marker` finishes or undoes, or `None` when it
    /// describes nothing to finish.
    pub fn of(marker: &Marker) -> Option<Self> {
        Some(match marker.state {
            ProjectState::Deleting => Self::Deletion,
            ProjectState::Discarding => Self::Discard,
            ProjectState::Restoring => match marker.restore.as_ref().map(|restore| restore.phase) {
                Some(RestorePhase::Staging) => Self::RestoreUndone,
                _ => Self::Restore,
            },
            ProjectState::Active => {
                let removing: Vec<String> = marker
                    .features
                    .iter()
                    .filter(|(_, entry)| entry.state == FeatureState::Removing)
                    .map(|(name, _)| name.clone())
                    .collect();
                if removing.is_empty() {
                    return None;
                }
                Self::FeatureRemoval(removing)
            }
        })
    }
}

/// Whether `marker` describes work a client must finish before anything else.
pub fn needs_resume(marker: &Marker) -> bool {
    marker.state != ProjectState::Active
        || marker
            .features
            .values()
            .any(|entry| entry.state == FeatureState::Removing)
}

/// Every transaction that finishes the lifecycle work `marker` describes,
/// given the project's companion and staged records from one names-only
/// inventory.
pub fn plan_resume(
    mut marker: Marker,
    mut inventory: Vec<CompanionAccount>,
) -> Result<Plan, String> {
    let mut plan = Plan {
        vault_id: marker.vault_id.clone(),
        transactions: Vec::new(),
        result: None,
    };
    loop {
        let step = match marker.state {
            ProjectState::Deleting => remove_everything(std::mem::take(&mut inventory), None),
            ProjectState::Discarding => {
                remove_everything(std::mem::take(&mut inventory), off_only(&marker))
            }
            ProjectState::Restoring => {
                let phase = marker
                    .restore
                    .as_ref()
                    .map(|restore| restore.phase)
                    .ok_or_else(|| {
                        "a restoring feature marker must describe the restore".to_owned()
                    })?;
                let replaces_features = marker
                    .restore
                    .as_ref()
                    .is_some_and(|restore| !restore.replaces.is_empty());
                match phase {
                    RestorePhase::Staging => roll_back_restore(&marker, &mut inventory),
                    RestorePhase::Activating if replaces_features => {
                        remove_replaced_records(&marker, &mut inventory)?
                    }
                    RestorePhase::Activating => move_staged_records(&marker, &mut inventory)?,
                }
            }
            ProjectState::Active => {
                let Some(name) = marker
                    .features
                    .iter()
                    .find(|(_, entry)| entry.state == FeatureState::Removing)
                    .map(|(name, _)| name.clone())
                else {
                    plan.result = Some(marker);
                    return Ok(plan);
                };
                remove_feature(&marker, &name, &mut inventory)?
            }
        };
        let next = match &step.marker {
            MarkerChange::Write(next) => Some(next.clone()),
            MarkerChange::Delete => None,
        };
        pack(step, &mut plan.transactions)?;
        match next {
            Some(next) => marker = next,
            None => return Ok(plan),
        }
    }
}

/// Commit every transaction of `plan` and return the marker it leaves.
/// Each staged record a move needs is read just before the transaction that
/// moves it. A step's planned transactions are joined wherever their records'
/// actual sizes fit one transaction, and each marker change ends a commit, so
/// the next step plans on the marker it leaves.
pub fn execute(store: &mut impl LifecycleStore, plan: Plan) -> Result<Option<Marker>, String> {
    run(store, plan).map_err(ResumeError::into_message)
}

/// Whether a move can activate `staged`, given the length of the record
/// stored there, `None` when it's missing. A staged record that's lost, or
/// larger than a record may be, can never be moved, so the step that moves
/// it can never be finished.
pub fn check_move(staged: &CompanionAccount, length: Option<usize>) -> Result<(), String> {
    match length {
        None => Err("a restore lost a staged record before it was activated".to_owned()),
        Some(length) if length > MAX_RECORD_BYTES => Err(format!(
            "a restore's staged {} record holds {length} bytes, more than the {MAX_RECORD_BYTES} a record may",
            staged.kind().unwrap_or("record"),
        )),
        Some(_) => Ok(()),
    }
}

/// Why an interrupted step wasn't finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeError {
    /// It can never be finished as it stands: its plan is refused, or a
    /// staged record it moves is missing or larger than a record may be.
    /// Only discarding the project's newer data gets past it.
    Unfinishable(String),
    /// The store failed; trying again may finish it.
    Storage(String),
}

impl ResumeError {
    pub fn into_message(self) -> String {
        match self {
            Self::Unfinishable(reason) | Self::Storage(reason) => reason,
        }
    }
}

fn run(store: &mut impl LifecycleStore, plan: Plan) -> Result<Option<Marker>, ResumeError> {
    let marker_account = CompanionAccount::Marker {
        vault_id: plan.vault_id,
    };
    let mut batch = Batch::default();
    for transaction in plan.transactions {
        for change in transaction.changes {
            match change {
                PlannedChange::Delete(account) => {
                    batch
                        .add(store, [Mutation::Delete { account }])
                        .map_err(ResumeError::Storage)?;
                }
                PlannedChange::Move { staged, live } => {
                    let value = store.read(&staged).map_err(ResumeError::Storage)?;
                    check_move(&staged, value.as_ref().map(Vec::len))
                        .map_err(ResumeError::Unfinishable)?;
                    let value = value.unwrap_or_default();
                    batch
                        .add(
                            store,
                            [
                                Mutation::Write {
                                    account: live,
                                    value: value.into(),
                                },
                                Mutation::Delete { account: staged },
                            ],
                        )
                        .map_err(ResumeError::Storage)?;
                }
            }
        }
        let marker = match transaction.marker {
            Some(MarkerChange::Write(marker)) => Mutation::Write {
                account: marker_account.clone(),
                value: marker
                    .encode()
                    .map_err(|error| ResumeError::Unfinishable(error.to_string()))?
                    .into(),
            },
            Some(MarkerChange::Delete) => Mutation::Delete {
                account: marker_account.clone(),
            },
            None => continue,
        };
        batch.add(store, [marker]).map_err(ResumeError::Storage)?;
        batch.commit(store).map_err(ResumeError::Storage)?;
    }
    batch.commit(store).map_err(ResumeError::Storage)?;
    Ok(plan.result)
}

/// Mutations [`execute`] gathers into one transaction.
#[derive(Default)]
struct Batch {
    mutations: Vec<Mutation>,
    payload: usize,
}

impl Batch {
    /// Add `mutations`, which must commit together, after committing what the
    /// batch holds when they wouldn't fit beside it.
    fn add<const N: usize>(
        &mut self,
        store: &mut impl LifecycleStore,
        mutations: [Mutation; N],
    ) -> Result<(), String> {
        let payload: usize = mutations.iter().map(Mutation::payload_bytes).sum();
        if self.mutations.len() + N > MAX_TRANSACTION_OPERATIONS
            || self.payload + payload > MAX_TRANSACTION_PAYLOAD_BYTES
        {
            self.commit(store)?;
        }
        self.mutations.extend(mutations);
        self.payload += payload;
        Ok(())
    }

    fn commit(&mut self, store: &mut impl LifecycleStore) -> Result<(), String> {
        if self.mutations.is_empty() {
            return Ok(());
        }
        self.payload = 0;
        store.commit(std::mem::take(&mut self.mutations))
    }
}

/// [`plan_resume`], then [`execute`].
pub fn resume(
    store: &mut impl LifecycleStore,
    marker: Marker,
    inventory: Vec<CompanionAccount>,
) -> Result<Option<Marker>, ResumeError> {
    run(
        store,
        plan_resume(marker, inventory).map_err(ResumeError::Unfinishable)?,
    )
}

/// What a client found at a project's marker account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundMarker<'marker> {
    Absent,
    Invalid,
    Valid(&'marker Marker),
}

impl<'marker> FoundMarker<'marker> {
    /// What `gate` found at the marker account.
    pub fn of(gate: &'marker crate::gate::ProjectGate) -> Self {
        match gate {
            crate::gate::ProjectGate::Plain => Self::Absent,
            crate::gate::ProjectGate::Damaged(_) => Self::Invalid,
            crate::gate::ProjectGate::Marked(marker) => Self::Valid(marker),
        }
    }
}

/// Plan deleting `vault_id`'s companion records with its project, given a
/// names-only inventory taken after any resume. The first transaction
/// leaves room for `own_operations` of the client's own, which it commits
/// with it: deleting the values item and the project's metadata. When
/// everything fits, that transaction deletes every record and the marker.
/// Otherwise it deletes the shared key first, then as many single records as
/// fit, and writes a `deleting` marker that later transactions finish. Fails
/// when `own_operations` leave no room for that marker.
pub fn plan_deletion(
    vault_id: &str,
    found: FoundMarker<'_>,
    inventory: Vec<CompanionAccount>,
    own_operations: usize,
) -> Result<Plan, String> {
    plan_removal(
        ProjectState::Deleting,
        vault_id,
        found,
        inventory,
        own_operations,
    )
}

/// Plan discarding a damaged project's companion data, project-wide, as a
/// project whose marker is invalid or whose records have no marker needs.
/// The values item stays.
pub fn plan_discard(
    vault_id: &str,
    found: FoundMarker<'_>,
    inventory: Vec<CompanionAccount>,
) -> Result<Plan, String> {
    plan_removal(ProjectState::Discarding, vault_id, found, inventory, 0)
}

/// Plan removing `feature` and the records only it lists, as discarding a
/// damaged feature of a valid marker does. More than one transaction first
/// marks the feature `removing`, so an interruption finishes the removal.
pub fn plan_feature_removal(
    marker: &Marker,
    feature: &str,
    inventory: Vec<CompanionAccount>,
) -> Result<Plan, String> {
    if needs_resume(marker) {
        return Err("finish the env project's interrupted change first".to_owned());
    }
    let mut removing = marker.clone();
    removing
        .features
        .get_mut(feature)
        .ok_or_else(|| format!("feature {feature:?} isn't in the feature marker"))?
        .state = FeatureState::Removing;
    let mut plan = plan_resume(removing.clone(), inventory)?;
    if plan.transactions.len() > 1 {
        plan.transactions.insert(
            0,
            Transaction {
                changes: Vec::new(),
                marker: Some(MarkerChange::Write(removing)),
            },
        );
    }
    Ok(plan)
}

/// Plan deleting the records of `marker`'s project that no feature lists, as
/// repairing that damage does. The marker stays as it is.
pub fn plan_unlisted_removal(
    marker: &Marker,
    inventory: Vec<CompanionAccount>,
) -> Result<Plan, String> {
    if needs_resume(marker) {
        return Err("finish the env project's interrupted change first".to_owned());
    }
    let unlisted = inventory
        .into_iter()
        .filter(|account| {
            !is_listed(Some(marker), account)
                && !account
                    .kind()
                    .is_some_and(|kind| crate::graph::PROTECTED.kinds.contains(&kind))
        })
        .collect();
    let mut plan = Plan {
        vault_id: marker.vault_id.clone(),
        transactions: Vec::new(),
        result: Some(marker.clone()),
    };
    pack_changes(deletions(unlisted), None, &mut plan.transactions)?;
    Ok(plan)
}

/// A deletion or a discard. A `deleting` or `discarding` marker covers every
/// record of its project, listed or not, since none is read for its content
/// again, so it keeps the current marker's features as they are.
fn plan_removal(
    state: ProjectState,
    vault_id: &str,
    found: FoundMarker<'_>,
    mut inventory: Vec<CompanionAccount>,
    own_operations: usize,
) -> Result<Plan, String> {
    let room = MAX_TRANSACTION_OPERATIONS
        .checked_sub(own_operations)
        .filter(|room| *room > 0)
        .ok_or_else(|| {
            "a deletion's own changes leave no room in its first transaction".to_owned()
        })?;
    inventory.sort_by_key(deletion_order);
    let mut plan = Plan {
        vault_id: vault_id.to_owned(),
        transactions: Vec::new(),
        result: None,
    };
    let kept_off = match (state, found) {
        (ProjectState::Discarding, FoundMarker::Valid(current)) => off_only(current),
        _ => None,
    };
    let ending = || match &kept_off {
        Some(off) => MarkerChange::Write(off.clone()),
        None => MarkerChange::Delete,
    };
    let marker = (found != FoundMarker::Absent).then(ending);
    if inventory.len() + usize::from(marker.is_some()) <= room {
        if marker.is_some() || !inventory.is_empty() {
            plan.transactions.push(Transaction {
                changes: inventory.into_iter().map(PlannedChange::Delete).collect(),
                marker,
            });
        }
        plan.result = kept_off;
        return Ok(plan);
    }
    let first = inventory
        .iter()
        .take_while(|account| deletion_order(account).0 < PART_RANK)
        .take(room - 1)
        .count();
    let rest = inventory.split_off(first);
    let mut marker = match found {
        FoundMarker::Valid(current) => current.clone(),
        FoundMarker::Absent | FoundMarker::Invalid => Marker::empty(vault_id, state),
    };
    marker.state = state;
    marker.restore = None;
    plan.transactions.push(Transaction {
        changes: inventory.into_iter().map(PlannedChange::Delete).collect(),
        marker: Some(MarkerChange::Write(marker)),
    });
    pack(
        Step {
            changes: rest.into_iter().map(PlannedChange::Delete).collect(),
            marker: ending(),
        },
        &mut plan.transactions,
    )?;
    plan.result = kept_off;
    Ok(plan)
}

/// The marker a discard leaves when the project's history is off: only the
/// `history-off` entry, so discarding newer data never turns history back
/// on. Deleting the project removes it with everything else.
fn off_only(marker: &Marker) -> Option<Marker> {
    let entry = marker.features.get(crate::graph::HISTORY_OFF.name)?;
    let mut off = Marker::empty(&marker.vault_id, ProjectState::Active);
    off.features
        .insert(crate::graph::HISTORY_OFF.name.to_owned(), entry.clone());
    Some(off)
}

/// One lifecycle step before it's split into transactions: its changes,
/// then the marker change that ends it.
struct Step {
    changes: Vec<PlannedChange>,
    marker: MarkerChange,
}

/// Split `step` into transactions within the limits, the marker's change in
/// the last.
fn pack(step: Step, transactions: &mut Vec<Transaction>) -> Result<(), String> {
    pack_changes(step.changes, Some(step.marker), transactions)
}

/// Split `changes` into transactions within the limits, with `marker`'s
/// change, if any, in the last.
fn pack_changes(
    changes: Vec<PlannedChange>,
    marker: Option<MarkerChange>,
    transactions: &mut Vec<Transaction>,
) -> Result<(), String> {
    let (marker_operations, marker_bytes) = match &marker {
        Some(MarkerChange::Write(marker)) => {
            (1, marker.encode().map_err(|error| error.to_string())?.len())
        }
        Some(MarkerChange::Delete) => (1, 0),
        None => (0, 0),
    };
    let mut current = Vec::new();
    let (mut operations, mut payload) = (0, 0);
    for change in changes {
        let (more_operations, more_payload) = (change.operations(), change.payload_bound());
        if !current.is_empty()
            && (operations + more_operations > MAX_TRANSACTION_OPERATIONS
                || payload + more_payload > MAX_TRANSACTION_PAYLOAD_BYTES)
        {
            transactions.push(Transaction {
                changes: std::mem::take(&mut current),
                marker: None,
            });
            (operations, payload) = (0, 0);
        }
        operations += more_operations;
        payload += more_payload;
        current.push(change);
    }
    if !current.is_empty()
        && (operations + marker_operations > MAX_TRANSACTION_OPERATIONS
            || payload + marker_bytes > MAX_TRANSACTION_PAYLOAD_BYTES)
    {
        transactions.push(Transaction {
            changes: std::mem::take(&mut current),
            marker: None,
        });
    }
    if !current.is_empty() || marker.is_some() {
        transactions.push(Transaction {
            changes: current,
            marker,
        });
    }
    Ok(())
}

/// The rank [`deletion_order`] gives parts of every kind but the shared key.
const PART_RANK: u8 = 2;

/// Deletions in key-first order: every shared key record, then single
/// records, then parts.
fn deletion_order(account: &CompanionAccount) -> (u8, Option<u16>) {
    let rank = match (account.kind(), account.part()) {
        (Some(SHARED_KEY_KIND), _) => 0,
        (_, None) => 1,
        (_, Some(_)) => PART_RANK,
    };
    (rank, account.part())
}

fn deletions(mut accounts: Vec<CompanionAccount>) -> Vec<PlannedChange> {
    accounts.sort_by_key(deletion_order);
    accounts.into_iter().map(PlannedChange::Delete).collect()
}

/// A step that removes the marker when it leaves no feature and no record,
/// and otherwise writes `next`.
fn ending(next: Marker, leaves_records: bool) -> MarkerChange {
    if next.features.is_empty() && !leaves_records {
        MarkerChange::Delete
    } else {
        MarkerChange::Write(next)
    }
}

fn remove_everything(inventory: Vec<CompanionAccount>, kept: Option<Marker>) -> Step {
    Step {
        changes: deletions(inventory),
        marker: kept.map_or(MarkerChange::Delete, MarkerChange::Write),
    }
}

fn remove_feature(
    marker: &Marker,
    name: &str,
    inventory: &mut Vec<CompanionAccount>,
) -> Result<Step, String> {
    if name == crate::graph::PROTECTED.name
        && marker.features.contains_key(crate::graph::BROKERED.name)
    {
        return Err(
            "cannot remove protected while brokered feature is still present; disable brokered first"
                .to_owned(),
        );
    }
    let entry = marker
        .features
        .get(name)
        .ok_or_else(|| format!("feature {name:?} isn't in the feature marker"))?;
    let still_listed: HashSet<&str> = marker
        .features
        .iter()
        .filter(|(other, _)| other.as_str() != name)
        .flat_map(|(_, other)| other.kinds.iter().map(String::as_str))
        .collect();
    let mut owned: HashSet<&str> = entry
        .kinds
        .iter()
        .map(String::as_str)
        .filter(|kind| !still_listed.contains(kind))
        .collect();
    // `brokered` uses a recordless sentinel kind while `protected` lists the
    // `brokered` mirror kind for older CLIs' repair compatibility. Removing
    // `brokered` (including crash-recovery of `brokered: removing`) must always
    // delete the `brokered` mirror before dropping the feature entry.
    if name == crate::graph::BROKERED.name {
        owned.insert(crate::protection::BROKERED_KIND);
    }
    let (doomed, kept): (Vec<CompanionAccount>, Vec<CompanionAccount>) =
        std::mem::take(inventory).into_iter().partition(|account| {
            matches!(account, CompanionAccount::Record { kind, .. } if owned.contains(kind.as_str()))
        });
    *inventory = kept;
    let mut next = marker.clone();
    next.features.remove(name);
    Ok(Step {
        changes: deletions(doomed),
        marker: ending(next, !inventory.is_empty()),
    })
}

fn roll_back_restore(marker: &Marker, inventory: &mut Vec<CompanionAccount>) -> Step {
    let (staged, kept): (Vec<CompanionAccount>, Vec<CompanionAccount>) = std::mem::take(inventory)
        .into_iter()
        .partition(|account| matches!(account, CompanionAccount::Staged { .. }));
    *inventory = kept;
    let mut next = marker.clone();
    next.state = ProjectState::Active;
    next.restore = None;
    Step {
        changes: deletions(staged),
        marker: ending(next, !inventory.is_empty()),
    }
}

/// The first activation step: delete the live records of replaced features
/// that no staged record replaces, and drop the replaced features from the
/// marker with `replaces` emptied. Once moves begin, a moved record can't be
/// told from a stale one by the records alone, so the steps stay apart.
fn remove_replaced_records(
    marker: &Marker,
    inventory: &mut Vec<CompanionAccount>,
) -> Result<Step, String> {
    let restore = marker
        .restore
        .as_ref()
        .ok_or_else(|| "a restoring feature marker must describe the restore".to_owned())?;
    let replaced: BTreeSet<&str> = restore.replaces.iter().map(String::as_str).collect();
    let kept_kinds: HashSet<&str> = marker
        .features
        .iter()
        .filter(|(name, _)| !replaced.contains(name.as_str()))
        .flat_map(|(_, entry)| entry.kinds.iter().map(String::as_str))
        .collect();
    let replaced_kinds: HashSet<&str> = marker
        .features
        .iter()
        .filter(|(name, _)| replaced.contains(name.as_str()))
        .flat_map(|(_, entry)| entry.kinds.iter().map(String::as_str))
        .filter(|kind| !kept_kinds.contains(kind))
        .collect();
    let incoming: HashSet<CompanionAccount> = inventory
        .iter()
        .filter_map(CompanionAccount::activated)
        .collect();
    let (stale, kept): (Vec<CompanionAccount>, Vec<CompanionAccount>) =
        std::mem::take(inventory).into_iter().partition(|account| {
            matches!(account, CompanionAccount::Record { kind, .. } if replaced_kinds.contains(kind.as_str()))
                && !incoming.contains(account)
        });
    *inventory = kept;
    let mut next = marker.clone();
    for name in &replaced {
        next.features.remove(*name);
    }
    if let Some(restore) = next.restore.as_mut() {
        restore.replaces.clear();
    }
    Ok(Step {
        changes: deletions(stale),
        marker: MarkerChange::Write(next),
    })
}

/// The second activation step: move every staged record to its live
/// account, `key` first, and write the post-state marker.
fn move_staged_records(
    marker: &Marker,
    inventory: &mut Vec<CompanionAccount>,
) -> Result<Step, String> {
    let restore = marker
        .restore
        .as_ref()
        .ok_or_else(|| "a restoring feature marker must describe the restore".to_owned())?;
    let (mut staged, mut kept): (Vec<CompanionAccount>, Vec<CompanionAccount>) =
        std::mem::take(inventory)
            .into_iter()
            .partition(|account| matches!(account, CompanionAccount::Staged { .. }));
    staged.sort_by_key(deletion_order);
    let mut changes = Vec::with_capacity(staged.len());
    let mut live_accounts: HashSet<CompanionAccount> = kept.iter().cloned().collect();
    for account in staged {
        let live = account
            .activated()
            .ok_or_else(|| "a staged record has no live account".to_owned())?;
        if live_accounts.insert(live.clone()) {
            kept.push(live.clone());
        }
        changes.push(PlannedChange::Move {
            staged: account,
            live,
        });
    }
    *inventory = kept;
    let mut next = marker.clone();
    next.features = marker.post_restore_features(restore);
    next.state = ProjectState::Active;
    next.restore = None;
    Ok(Step {
        changes,
        marker: MarkerChange::Write(next),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::marker::{FeatureEntry, Level, Restore};

    /// Committed records, and how many more commits succeed before a crash.
    #[derive(Default)]
    struct MemoryStore {
        records: BTreeMap<CompanionAccount, Vec<u8>>,
        commits: usize,
        crash_after: Option<usize>,
        largest_transaction: usize,
        transactions: Vec<Vec<Mutation>>,
    }

    impl LifecycleStore for MemoryStore {
        fn read(&mut self, account: &CompanionAccount) -> Result<Option<Vec<u8>>, String> {
            Ok(self.records.get(account).cloned())
        }

        fn commit(&mut self, mutations: Vec<Mutation>) -> Result<(), String> {
            if self.crash_after == Some(self.commits) {
                return Err("simulated crash".to_owned());
            }
            assert!(mutations.len() <= MAX_TRANSACTION_OPERATIONS);
            assert!(
                mutations.iter().map(Mutation::payload_bytes).sum::<usize>()
                    <= MAX_TRANSACTION_PAYLOAD_BYTES
            );
            self.largest_transaction = self.largest_transaction.max(mutations.len());
            self.transactions.push(mutations.clone());
            let unlisted_before: Vec<CompanionAccount> = self.unlisted();
            let written: Vec<CompanionAccount> = mutations
                .iter()
                .filter_map(|mutation| match mutation {
                    Mutation::Write { account, .. } => Some(account.clone()),
                    Mutation::Delete { .. } => None,
                })
                .collect();
            for mutation in mutations {
                match mutation {
                    Mutation::Write { account, value } => {
                        self.records.insert(account, value.to_vec());
                    }
                    Mutation::Delete { account } => {
                        self.records.remove(&account);
                    }
                }
            }
            self.commits += 1;
            crate::invariants::check_written(self.marker().as_ref(), &written)
                .expect("every record a commit writes is listed");
            for account in self.unlisted() {
                assert!(
                    unlisted_before.contains(&account),
                    "a commit left {} without a feature that lists it",
                    account.name()
                );
            }
            Ok(())
        }
    }

    impl MemoryStore {
        /// The stored marker, or `None` when it's absent or invalid, which
        /// lists nothing either way.
        fn marker(&self) -> Option<Marker> {
            self.records
                .get(&marker_account())
                .and_then(|bytes| Marker::parse("proj", bytes).ok())
        }

        fn unlisted(&self) -> Vec<CompanionAccount> {
            let marker = self.marker();
            self.records
                .keys()
                .filter(|account| !crate::invariants::is_listed(marker.as_ref(), account))
                .cloned()
                .collect()
        }

        fn inventory(&self) -> Vec<CompanionAccount> {
            self.records
                .keys()
                .filter(|account| !matches!(account, CompanionAccount::Marker { .. }))
                .cloned()
                .collect()
        }

        fn store_marker(&mut self, marker: &Marker) {
            self.records
                .insert(marker_account(), marker.encode().expect("valid marker"));
        }

        /// Resume until done, crashing after every commit once, the way a
        /// sequence of interrupted clients would.
        fn resume_through_crashes(&mut self) -> Option<Marker> {
            let mut crash_point = self.commits;
            loop {
                let marker = self.marker()?;
                if !needs_resume(&marker) {
                    return Some(marker);
                }
                self.crash_after = Some(crash_point);
                let inventory = self.inventory();
                match resume(self, marker, inventory) {
                    Ok(result) => {
                        self.crash_after = None;
                        return result;
                    }
                    Err(_) => crash_point = self.commits + 1,
                }
            }
        }
    }

    fn marker_account() -> CompanionAccount {
        CompanionAccount::Marker {
            vault_id: "proj".to_owned(),
        }
    }

    fn record(kind: &str, part: Option<u16>) -> CompanionAccount {
        CompanionAccount::Record {
            kind: kind.to_owned(),
            vault_id: "proj".to_owned(),
            part,
        }
    }

    fn staged(kind: &str, part: Option<u16>) -> CompanionAccount {
        CompanionAccount::Staged {
            kind: kind.to_owned(),
            vault_id: "proj".to_owned(),
            part,
        }
    }

    fn entry(kinds: &[&str], state: FeatureState) -> FeatureEntry {
        FeatureEntry {
            version: 1,
            if_unsupported: Level::Ignore,
            kinds: kinds.iter().map(|kind| (*kind).to_owned()).collect(),
            state,
        }
    }

    fn history_store(parts: u16) -> MemoryStore {
        let mut store = MemoryStore::default();
        let mut marker = Marker::empty("proj", ProjectState::Active);
        marker.features.insert(
            "history".to_owned(),
            entry(&["history-head", "history", "key"], FeatureState::Active),
        );
        marker.features.insert(
            "releases".to_owned(),
            entry(&["releases-head", "releases", "key"], FeatureState::Active),
        );
        marker.features.insert(
            "overrides".to_owned(),
            entry(&["overrides"], FeatureState::Active),
        );
        store.store_marker(&marker);
        store
            .records
            .insert(record("key", None), b"old-key".to_vec());
        store
            .records
            .insert(record("history-head", None), b"head".to_vec());
        store
            .records
            .insert(record("releases-head", None), b"head".to_vec());
        store
            .records
            .insert(record("overrides", None), b"mine".to_vec());
        for part in 0..parts {
            store
                .records
                .insert(record("history", Some(part)), vec![b'h'; 90 * 1024]);
            store
                .records
                .insert(record("releases", Some(part % 8)), b"r".to_vec());
        }
        store
    }

    #[test]
    fn a_deletion_interrupted_after_any_commit_ends_with_nothing_left() {
        for crash in 0..4 {
            let mut store = history_store(40);
            let mut marker = store.marker().expect("marker");
            marker.state = ProjectState::Deleting;
            store.store_marker(&marker);
            store.crash_after = Some(crash);
            let inventory = store.inventory();
            let _ = resume(&mut store, marker, inventory);
            store.crash_after = None;
            assert_eq!(store.resume_through_crashes(), None, "crash {crash}");
            assert!(store.records.is_empty(), "crash {crash}");
        }
    }

    #[test]
    fn deletion_removes_the_shared_key_in_its_first_transaction() {
        let mut store = history_store(16);
        let mut marker = store.marker().expect("marker");
        marker.state = ProjectState::Deleting;
        let inventory = store.inventory();
        resume(&mut store, marker, inventory).expect("deletion finishes");
        assert_eq!(
            store.transactions[0].first(),
            Some(&Mutation::Delete {
                account: record("key", None)
            })
        );
    }

    /// The first transaction of a deletion plan, with `own` deletions of the
    /// client's in front, as a client commits it.
    fn first_with_own(plan: &Plan, own: usize) -> Vec<Mutation> {
        let first = &plan.transactions[0];
        let mut mutations: Vec<Mutation> = (0..own)
            .map(|index| Mutation::Delete {
                account: record(&format!("own{index}"), None),
            })
            .collect();
        mutations.extend(first.changes.iter().map(|change| match change {
            PlannedChange::Delete(account) => Mutation::Delete {
                account: account.clone(),
            },
            PlannedChange::Move { .. } => panic!("a deletion moves nothing"),
        }));
        match &first.marker {
            Some(MarkerChange::Write(marker)) => mutations.push(Mutation::Write {
                account: marker_account(),
                value: marker.encode().expect("valid marker").into(),
            }),
            Some(MarkerChange::Delete) => mutations.push(Mutation::Delete {
                account: marker_account(),
            }),
            None => {}
        }
        mutations
    }

    #[test]
    fn a_planned_deletion_shreds_the_key_with_the_project_and_finishes_through_crashes() {
        let store = history_store(40);
        let current = store.marker().expect("marker");
        let plan = plan_deletion("proj", FoundMarker::Valid(&current), store.inventory(), 3)
            .expect("a plan");
        let first = &plan.transactions[0];
        assert_eq!(
            first.changes.first(),
            Some(&PlannedChange::Delete(record("key", None)))
        );
        assert!(first.changes.iter().all(
            |change| matches!(change, PlannedChange::Delete(account) if account.part().is_none())
        ));
        assert!(first.changes.len() <= MAX_TRANSACTION_OPERATIONS - 4);
        assert!(matches!(
            &first.marker,
            Some(MarkerChange::Write(marker)) if marker.state == ProjectState::Deleting
                && marker.features == current.features
        ));
        assert_eq!(plan.result, None);
        for crash in 0..4 {
            let mut store = history_store(40);
            store.crash_after = Some(crash);
            let mut transactions = plan.transactions.clone();
            transactions.remove(0);
            if store.commit(first_with_own(&plan, 0)).is_err() {
                assert_eq!(store.marker(), Some(current.clone()), "crash {crash}");
                continue;
            }
            let _ = execute(
                &mut store,
                Plan {
                    transactions,
                    ..plan.clone()
                },
            );
            store.crash_after = None;
            assert_eq!(store.resume_through_crashes(), None, "crash {crash}");
            assert!(store.records.is_empty(), "crash {crash}");
        }
    }

    #[test]
    fn a_deletion_that_fits_deletes_the_marker_in_its_only_transaction() {
        let mut store = MemoryStore::default();
        let mut marker = Marker::empty("proj", ProjectState::Active);
        marker.features.insert(
            "overrides".to_owned(),
            entry(&["overrides"], FeatureState::Active),
        );
        store.store_marker(&marker);
        store
            .records
            .insert(record("overrides", None), b"mine".to_vec());
        let plan = plan_deletion("proj", FoundMarker::Valid(&marker), store.inventory(), 2)
            .expect("a plan");
        assert_eq!(
            plan.transactions,
            [Transaction {
                changes: vec![PlannedChange::Delete(record("overrides", None))],
                marker: Some(MarkerChange::Delete),
            }]
        );
        store
            .commit(first_with_own(&plan, 2))
            .expect("one transaction");
        assert!(store.records.is_empty());
    }

    #[test]
    fn a_deletion_that_fits_takes_one_transaction_even_with_parts() {
        let store = history_store(2);
        let current = store.marker().expect("marker");
        let inventory = store.inventory();
        let records = inventory.len();
        let plan =
            plan_deletion("proj", FoundMarker::Valid(&current), inventory, 4).expect("a plan");
        assert_eq!(plan.transactions.len(), 1);
        assert_eq!(plan.transactions[0].changes.len(), records);
        assert_eq!(plan.transactions[0].marker, Some(MarkerChange::Delete));
        assert_eq!(
            plan.transactions[0].changes.first(),
            Some(&PlannedChange::Delete(record("key", None)))
        );
    }

    #[test]
    fn a_deletion_shreds_every_key_record_first_even_one_in_parts() {
        let mut store = history_store(40);
        for part in 0..2 {
            store
                .records
                .insert(record("key", Some(part)), b"key-part".to_vec());
        }
        let current = store.marker().expect("marker");
        let plan = plan_deletion("proj", FoundMarker::Valid(&current), store.inventory(), 1)
            .expect("a plan");
        assert_eq!(
            plan.transactions[0].changes[..4],
            [
                PlannedChange::Delete(record("key", None)),
                PlannedChange::Delete(record("key", Some(0))),
                PlannedChange::Delete(record("key", Some(1))),
                PlannedChange::Delete(record("history-head", None)),
            ]
        );
    }

    #[test]
    fn a_deletion_refuses_own_operations_that_leave_no_room_for_its_marker() {
        let store = history_store(40);
        let current = store.marker().expect("marker");
        for own in [MAX_TRANSACTION_OPERATIONS, usize::MAX] {
            assert!(
                plan_deletion("proj", FoundMarker::Valid(&current), store.inventory(), own)
                    .is_err(),
                "{own}"
            );
        }
        let own = MAX_TRANSACTION_OPERATIONS - 1;
        let plan = plan_deletion("proj", FoundMarker::Valid(&current), store.inventory(), own)
            .expect("a plan");
        assert_eq!(first_with_own(&plan, own).len(), MAX_TRANSACTION_OPERATIONS);
    }

    #[test]
    fn a_deletion_without_a_marker_writes_none_unless_records_outlast_the_first_transaction() {
        let single = vec![record("future-kind", None)];
        let plan = plan_deletion("proj", FoundMarker::Absent, single.clone(), 1).expect("a plan");
        assert_eq!(
            plan.transactions,
            [Transaction {
                changes: vec![PlannedChange::Delete(record("future-kind", None))],
                marker: None,
            }]
        );
        assert!(
            plan_deletion("proj", FoundMarker::Absent, Vec::new(), 1)
                .expect("a plan")
                .transactions
                .is_empty()
        );
        assert_eq!(
            plan_deletion("proj", FoundMarker::Invalid, Vec::new(), 1)
                .expect("a plan")
                .transactions,
            [Transaction {
                changes: Vec::new(),
                marker: Some(MarkerChange::Delete),
            }]
        );
        let mut with_parts = single;
        with_parts.extend(
            (0..MAX_TRANSACTION_OPERATIONS as u16).map(|part| record("future-log", Some(part))),
        );
        let plan = plan_deletion("proj", FoundMarker::Invalid, with_parts, 1).expect("a plan");
        assert_eq!(plan.transactions.len(), 3);
        let Some(MarkerChange::Write(deleting)) = &plan.transactions[0].marker else {
            panic!("a deleting marker first");
        };
        assert_eq!(deleting.state, ProjectState::Deleting);
        assert!(deleting.features.is_empty());
        deleting.validate().expect("the deleting marker validates");
        assert_eq!(
            plan.transactions[0].changes,
            [PlannedChange::Delete(record("future-kind", None))]
        );
        let later = plan.transactions[1..]
            .iter()
            .map(|transaction| transaction.changes.len())
            .sum::<usize>();
        assert_eq!(later, MAX_TRANSACTION_OPERATIONS);
        assert!(
            plan.transactions[1..2]
                .iter()
                .all(|transaction| transaction.marker.is_none())
        );
        assert_eq!(plan.transactions[2].marker, Some(MarkerChange::Delete));
    }

    #[test]
    fn a_project_wide_discard_keeps_nothing_but_the_values_through_crashes() {
        for crash in 0..4 {
            let mut store = history_store(40);
            store
                .records
                .insert(marker_account(), b"not a marker".to_vec());
            store.crash_after = Some(crash);
            let plan =
                plan_discard("proj", FoundMarker::Invalid, store.inventory()).expect("a plan");
            assert!(matches!(
                &plan.transactions[0].marker,
                Some(MarkerChange::Write(marker)) if marker.state == ProjectState::Discarding
            ));
            let _ = execute(&mut store, plan);
            store.crash_after = None;
            if crash > 0 {
                assert_eq!(store.resume_through_crashes(), None, "crash {crash}");
                assert!(store.records.is_empty(), "crash {crash}");
            }
        }
    }

    #[test]
    fn removing_one_feature_marks_it_removing_only_when_it_takes_more_than_one_transaction() {
        let store = history_store(2);
        let marker = store.marker().expect("marker");
        let small = plan_feature_removal(&marker, "overrides", store.inventory()).expect("a plan");
        assert_eq!(small.transactions.len(), 1);
        assert_eq!(
            small.transactions[0].changes,
            [PlannedChange::Delete(record("overrides", None))]
        );
        assert!(
            small
                .result
                .as_ref()
                .is_some_and(|result| !result.features.contains_key("overrides"))
        );

        for crash in 0..4 {
            let mut store = history_store(40);
            let marker = store.marker().expect("marker");
            let large =
                plan_feature_removal(&marker, "history", store.inventory()).expect("a plan");
            assert!(matches!(
                &large.transactions[0],
                Transaction { changes, marker: Some(MarkerChange::Write(removing)) }
                    if changes.is_empty()
                        && removing.features["history"].state == FeatureState::Removing
            ));
            store.crash_after = Some(crash);
            let _ = execute(&mut store, large);
            store.crash_after = None;
            let result = store.resume_through_crashes().expect("marker remains");
            if crash > 0 {
                assert!(!result.features.contains_key("history"), "crash {crash}");
                assert!(
                    !store
                        .records
                        .keys()
                        .any(|account| account.kind() == Some("history")),
                    "crash {crash}"
                );
            }
            assert!(
                store.records.contains_key(&record("key", None)),
                "crash {crash}"
            );
        }
    }

    #[test]
    fn removing_unlisted_records_keeps_every_listed_one_and_the_marker() {
        let mut store = history_store(2);
        store
            .records
            .insert(record("notes", None), b"stray".to_vec());
        store
            .records
            .insert(staged("overrides", None), b"stray".to_vec());
        for part in 0..40 {
            store
                .records
                .insert(record("future-log", Some(part)), b"stray".to_vec());
        }
        let marker = store.marker().expect("marker");
        let listed = history_store(2).records;
        let plan = plan_unlisted_removal(&marker, store.inventory()).expect("a plan");
        assert!(plan.transactions.len() >= 2);
        assert!(
            plan.transactions
                .iter()
                .all(|transaction| transaction.marker.is_none())
        );
        assert_eq!(plan.result.as_ref(), Some(&marker));
        assert_eq!(execute(&mut store, plan), Ok(Some(marker)));
        assert_eq!(store.records, listed);
        let nothing =
            plan_unlisted_removal(&store.marker().unwrap(), store.inventory()).expect("a plan");
        assert!(nothing.transactions.is_empty());
    }

    #[test]
    fn a_feature_removal_waits_for_an_interrupted_change() {
        let store = history_store(2);
        let mut marker = store.marker().expect("marker");
        marker.state = ProjectState::Deleting;
        assert!(plan_feature_removal(&marker, "overrides", store.inventory()).is_err());
        let active = store.marker().expect("marker");
        assert!(plan_feature_removal(&active, "details", store.inventory()).is_err());
    }

    #[test]
    fn removing_a_feature_keeps_the_key_another_feature_lists() {
        let mut store = history_store(4);
        let mut marker = store.marker().expect("marker");
        marker.features.get_mut("history").unwrap().state = FeatureState::Removing;
        store.store_marker(&marker);
        let result = store.resume_through_crashes().expect("marker remains");
        assert!(!result.features.contains_key("history"));
        assert!(store.records.contains_key(&record("key", None)));
        assert!(!store.records.contains_key(&record("history-head", None)));
        assert!(
            !store
                .records
                .keys()
                .any(|account| account.kind() == Some("history"))
        );
        assert!(store.records.contains_key(&record("releases-head", None)));
    }

    #[test]
    fn removing_the_last_feature_removes_the_marker_with_its_records() {
        let mut store = MemoryStore::default();
        let mut marker = Marker::empty("proj", ProjectState::Active);
        marker.features.insert(
            "overrides".to_owned(),
            entry(&["overrides"], FeatureState::Removing),
        );
        store.store_marker(&marker);
        store
            .records
            .insert(record("overrides", None), b"x".to_vec());
        assert_eq!(store.resume_through_crashes(), None);
        assert!(store.records.is_empty());
    }

    fn restoring_store(
        phase: RestorePhase,
        staged_parts: u16,
    ) -> (MemoryStore, BTreeMap<CompanionAccount, Vec<u8>>) {
        let mut store = history_store(16);
        let before = store.records.clone();
        let mut marker = store.marker().expect("marker");
        marker.state = ProjectState::Restoring;
        marker.restore = Some(Restore {
            phase,
            replaces: vec![
                "history".to_owned(),
                "releases".to_owned(),
                "overrides".to_owned(),
            ],
            features: [
                (
                    "history".to_owned(),
                    entry(&["history-head", "history", "key"], FeatureState::Active),
                ),
                (
                    "overrides".to_owned(),
                    entry(&["overrides"], FeatureState::Active),
                ),
            ]
            .into(),
        });
        store.store_marker(&marker);
        store
            .records
            .insert(staged("key", None), b"new-key".to_vec());
        store
            .records
            .insert(staged("history-head", None), b"new-head".to_vec());
        store
            .records
            .insert(staged("overrides", None), b"theirs".to_vec());
        for part in 0..staged_parts {
            store
                .records
                .insert(staged("history", Some(part)), vec![b'n'; 100 * 1024]);
        }
        (store, before)
    }

    #[test]
    fn a_staged_record_moves_only_when_it_is_there_and_within_the_record_limit() {
        let account = staged("overrides", None);
        assert_eq!(check_move(&account, Some(MAX_RECORD_BYTES)), Ok(()));
        assert_eq!(
            check_move(&account, None),
            Err("a restore lost a staged record before it was activated".to_owned())
        );
        assert_eq!(
            check_move(&account, Some(MAX_RECORD_BYTES + 1)),
            Err(format!(
                "a restore's staged overrides record holds {} bytes, more than the {MAX_RECORD_BYTES} a record may",
                MAX_RECORD_BYTES + 1
            ))
        );
    }

    #[test]
    fn a_restore_whose_staged_record_is_lost_or_over_the_limit_can_never_finish() {
        let (mut store, _) = restoring_store(RestorePhase::Activating, 0);
        store
            .records
            .insert(staged("overrides", None), vec![b'x'; MAX_RECORD_BYTES + 1]);
        let marker = store.marker().expect("marker");
        let inventory = store.inventory();
        assert_eq!(
            resume(&mut store, marker, inventory),
            Err(ResumeError::Unfinishable(
                check_move(&staged("overrides", None), Some(MAX_RECORD_BYTES + 1)).unwrap_err()
            ))
        );

        let (mut store, _) = restoring_store(RestorePhase::Activating, 0);
        let marker = store.marker().expect("marker");
        let inventory = store.inventory();
        store.records.remove(&staged("overrides", None));
        assert_eq!(
            resume(&mut store, marker, inventory),
            Err(ResumeError::Unfinishable(
                "a restore lost a staged record before it was activated".to_owned()
            ))
        );

        let (mut store, _) = restoring_store(RestorePhase::Activating, 0);
        store.crash_after = Some(0);
        let marker = store.marker().expect("marker");
        let inventory = store.inventory();
        assert!(
            matches!(
                resume(&mut store, marker, inventory),
                Err(ResumeError::Storage(_))
            ),
            "a store that fails may finish it next time"
        );
    }

    #[test]
    fn an_interrupted_staging_rolls_back_to_exactly_the_records_before_it() {
        for crash in 0..3 {
            let (mut store, before) = restoring_store(RestorePhase::Staging, 3);
            store.crash_after = Some(crash);
            let marker = store.marker().expect("marker");
            let inventory = store.inventory();
            let _ = resume(&mut store, marker, inventory);
            store.crash_after = None;
            let result = store.resume_through_crashes().expect("marker remains");
            assert_eq!(result.state, ProjectState::Active);
            assert!(result.restore.is_none());
            let mut expected = before.clone();
            expected.insert(marker_account(), result.encode().unwrap());
            assert_eq!(store.records, expected, "crash {crash}");
        }
    }

    #[test]
    fn an_interrupted_activation_finishes_exactly_the_reviewed_post_state() {
        for crash in 0..8 {
            let (mut store, _) = restoring_store(RestorePhase::Activating, 14);
            store.crash_after = Some(crash);
            let marker = store.marker().expect("marker");
            let inventory = store.inventory();
            let _ = resume(&mut store, marker, inventory);
            store.crash_after = None;
            let result = store.resume_through_crashes().expect("marker remains");
            assert_eq!(result.state, ProjectState::Active);
            assert_eq!(
                result.features.keys().collect::<Vec<_>>(),
                ["history", "overrides"]
            );
            let accounts: Vec<_> = store.records.keys().cloned().collect();
            let mut expected = vec![
                marker_account(),
                record("history-head", None),
                record("key", None),
                record("overrides", None),
            ];
            expected.extend((0..14).map(|part| record("history", Some(part))));
            expected.sort();
            assert_eq!(accounts, expected, "crash {crash}");
            assert_eq!(store.records[&record("key", None)], b"new-key");
            assert_eq!(store.records[&record("overrides", None)], b"theirs");
            assert_eq!(
                store.records[&record("history", Some(13))],
                vec![b'n'; 100 * 1024]
            );
        }
    }

    #[test]
    fn activations_split_by_the_largest_record_and_keep_moves_whole() {
        let (store, _) = restoring_store(RestorePhase::Activating, 30);
        let marker = store.marker().expect("marker");
        let plan = plan_resume(marker, store.inventory()).expect("a plan");
        let moves: usize = plan
            .transactions
            .iter()
            .flat_map(|transaction| &transaction.changes)
            .filter(|change| matches!(change, PlannedChange::Move { .. }))
            .count();
        assert_eq!(moves, 33);
        for transaction in &plan.transactions {
            let operations: usize = transaction
                .changes
                .iter()
                .map(PlannedChange::operations)
                .sum::<usize>()
                + usize::from(transaction.marker.is_some());
            let bound: usize = transaction
                .changes
                .iter()
                .map(PlannedChange::payload_bound)
                .sum();
            assert!(operations <= MAX_TRANSACTION_OPERATIONS);
            assert!(bound <= MAX_TRANSACTION_PAYLOAD_BYTES);
        }
        let marker_changes = plan
            .transactions
            .iter()
            .filter(|transaction| transaction.marker.is_some())
            .count();
        assert_eq!(marker_changes, 2, "one marker change per activation step");
        assert!(plan.transactions.last().unwrap().marker.is_some());
    }

    #[test]
    fn an_activation_commits_its_moves_by_their_actual_size() {
        let (mut store, _) = restoring_store(RestorePhase::Activating, 0);
        for part in 0..11 {
            store
                .records
                .insert(staged("history", Some(part)), b"tiny".to_vec());
        }
        let marker = store.marker().expect("marker");
        let plan = plan_resume(marker, store.inventory()).expect("a plan");
        assert_eq!(plan.transactions.len(), 3, "sized for the largest records");
        execute(&mut store, plan).expect("activation finishes");
        assert_eq!(store.transactions.len(), 2, "one commit per step");
        assert!(store.marker().is_some_and(|marker| !needs_resume(&marker)));
    }

    #[test]
    fn a_marker_with_nothing_to_finish_plans_nothing() {
        let store = history_store(2);
        let marker = store.marker().expect("marker");
        let plan = plan_resume(marker.clone(), store.inventory()).expect("a plan");
        assert!(plan.transactions.is_empty());
        assert_eq!(plan.result, Some(marker));
    }

    fn off_entry() -> FeatureEntry {
        entry(&["history-off"], FeatureState::Active)
    }

    #[test]
    fn a_project_wide_discard_keeps_history_off() {
        let mut store = history_store(2);
        let mut marker = store.marker().expect("marker");
        marker.features.remove("history");
        marker
            .features
            .insert("history-off".to_owned(), off_entry());
        store.store_marker(&marker);
        let plan =
            plan_discard("proj", FoundMarker::Valid(&marker), store.inventory()).expect("a plan");
        let result = execute(&mut store, plan).expect("discarded");
        let kept = result.expect("the marker stays");
        assert_eq!(kept.features.keys().collect::<Vec<_>>(), ["history-off"]);
        assert_eq!(store.inventory(), Vec::<CompanionAccount>::new());
        assert_eq!(store.marker(), Some(kept));
    }

    #[test]
    fn a_discard_split_across_transactions_still_ends_with_history_off() {
        let mut store = history_store(40);
        let mut marker = store.marker().expect("marker");
        marker
            .features
            .insert("history-off".to_owned(), off_entry());
        store.store_marker(&marker);
        let plan =
            plan_discard("proj", FoundMarker::Valid(&marker), store.inventory()).expect("a plan");
        assert!(plan.transactions.len() > 1);
        store.crash_after = Some(1);
        assert!(
            execute(&mut store, plan).is_err(),
            "crashes after the first commit"
        );
        assert_eq!(
            store.marker().map(|marker| marker.state),
            Some(ProjectState::Discarding)
        );
        let result = store.resume_through_crashes().expect("the marker stays");
        assert_eq!(result.features.keys().collect::<Vec<_>>(), ["history-off"]);
        assert_eq!(result.state, ProjectState::Active);
        assert!(store.inventory().is_empty());
    }

    #[test]
    fn deleting_a_project_removes_history_off_with_everything_else() {
        let mut store = history_store(2);
        let mut marker = store.marker().expect("marker");
        marker
            .features
            .insert("history-off".to_owned(), off_entry());
        store.store_marker(&marker);
        let plan = plan_deletion("proj", FoundMarker::Valid(&marker), store.inventory(), 2)
            .expect("a plan");
        assert_eq!(execute(&mut store, plan).expect("deleted"), None);
        assert!(store.records.is_empty());
    }
}
