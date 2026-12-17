//! Reviewing and repairing a project's damaged companion data from the CLI,
//! which is the only client on Linux, Windows and Macs without LPM Vault.
//! The engine decides what's damaged and how each damage is repaired; a
//! repair runs only against the state the person reviewed.

use super::account::CompanionAccount;
use super::assessment::{
    Observed, Repair, assess_gate, gate_of, raw_marker_mentions_protected, reads_brokered_record,
    reads_overrides_record, reads_protection_record,
};
use super::graph::{BROKERED, BROKERED_SENTINEL_KIND, PROTECTED};
use super::lifecycle::{FoundMarker, execute, plan_discard};
use super::marker::Marker;
use super::overrides::OVERRIDES_KIND;
use super::{Checked, CompanionBackend, Opened};

/// What's damaged in one project's newer data, and how each problem is
/// repaired, in the order the engine found them. A repair runs it only on
/// the project it reviewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionReview {
    vault_id: String,
    pub problems: Vec<CompanionProblem>,
    /// The repairs that set every problem right, as the engine decides them.
    repairs: Vec<CompanionRepair>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionProblem {
    /// What's damaged, without any record's contents.
    pub description: String,
    /// The repair, or `None` when only switching the project's CLI approval
    /// in LPM Vault sets it right.
    pub repair: Option<CompanionRepair>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanionRepair {
    /// Delete every companion record of the project. Its values stay.
    DiscardProject,
    /// Remove one feature and the records only it lists.
    RemoveFeature(String),
    /// Delete the records no feature lists.
    RemoveUnlisted,
}

impl CompanionRepair {
    /// What the repair does, as an instruction.
    pub fn describe(&self) -> String {
        match self {
            Self::DiscardProject => {
                "discard this env project's newer data; its values stay".to_owned()
            }
            Self::RemoveFeature(feature) => format!(
                "remove {} and the records only it uses",
                super::gate::feature_description(feature)
            ),
            Self::RemoveUnlisted => "delete the records no feature lists".to_owned(),
        }
    }
}

impl From<Repair> for CompanionRepair {
    fn from(repair: Repair) -> Self {
        match repair {
            Repair::DiscardProject => Self::DiscardProject,
            Repair::RemoveFeature(feature) => Self::RemoveFeature(feature),
            Repair::RemoveUnlisted => Self::RemoveUnlisted,
        }
    }
}

impl CompanionReview {
    /// A review of one problem that only discarding the newer data repairs,
    /// such as an interrupted change that can't be finished.
    pub(crate) fn discard(vault_id: &str, description: String) -> Self {
        Self {
            vault_id: vault_id.to_owned(),
            problems: vec![CompanionProblem {
                description,
                repair: Some(CompanionRepair::DiscardProject),
            }],
            repairs: vec![CompanionRepair::DiscardProject],
        }
    }

    /// A review of one problem that the CLI refuses to repair (Vault-only),
    /// such as damaged protection records or an unreadable marker beside a
    /// `protection` or `brokered` record.
    pub(crate) fn unrepairable(vault_id: &str, description: String) -> Self {
        Self {
            vault_id: vault_id.to_owned(),
            problems: vec![CompanionProblem {
                description,
                repair: None,
            }],
            repairs: Vec::new(),
        }
    }

    /// The distinct repairs to run, a project-wide discard alone when one
    /// is needed, since it removes everything the others would.
    pub fn repairs(&self) -> &[CompanionRepair] {
        &self.repairs
    }

    /// The project this reviewed.
    pub(crate) fn vault_id(&self) -> &str {
        &self.vault_id
    }
}

pub(crate) const CHANGED_SINCE_REVIEW: &str =
    "this env project's newer data changed since you reviewed it; run lpm env repair again";

fn marker_account(vault_id: &str) -> CompanionAccount {
    CompanionAccount::Marker {
        vault_id: vault_id.to_owned(),
    }
}

pub(crate) fn inventory_has_protection(inventory: &[CompanionAccount]) -> bool {
    inventory.iter().any(|account| {
        account
            .kind()
            .is_some_and(|kind| PROTECTED.kinds.contains(&kind) || kind == BROKERED_SENTINEL_KIND)
    })
}

/// Review `vault_id`'s companion data as the engine judges it, after its
/// interrupted steps were finished. `access` is why the store found the
/// project's access damaged, if it did, and `opened` what opening the
/// project found in this lock scope: its gate, or why its interrupted step
/// can never be finished. Records aren't read with damaged access or such a
/// step, since the approval that protects them can't be told, or what they
/// hold can't be trusted. Otherwise the overrides and protection records (both
/// following values) are read only where the listing shows each record and the
/// engine judges what it holds, and only beside values.
pub(crate) fn review(
    backend: &mut impl CompanionBackend,
    vault_id: &str,
    access: Option<&str>,
    opened: Opened,
) -> Result<CompanionReview, String> {
    let (gate, raw_marker, unfinished) = match opened {
        Opened::Gate(gate) => {
            let raw_marker = if matches!(gate, super::gate::ProjectGate::Damaged(_)) {
                match backend.read_checked(&marker_account(vault_id))? {
                    Checked::Present(bytes) => Some(bytes),
                    Checked::Absent | Checked::Unreadable(_) => None,
                }
            } else {
                None
            };
            (gate, raw_marker, None)
        }
        Opened::Unfinished(reason) => {
            let raw_marker = match backend.read_checked(&marker_account(vault_id))? {
                Checked::Present(bytes) => Some(bytes),
                Checked::Absent | Checked::Unreadable(_) => None,
            };
            let gate = gate_of(vault_id, raw_marker.as_deref().map(Vec::as_slice));
            (gate, raw_marker, Some(reason))
        }
    };
    let unfinished = unfinished.as_deref();
    let inventory = backend.inventory(vault_id)?;
    let contents_are_judged =
        reads_overrides_record(vault_id, &gate, Some(&inventory), access, unfinished);
    let mut unreadable_overrides = None;
    let overrides = if contents_are_judged {
        backend
            .read_overrides_beside_values(vault_id)?
            .map(|checked| match checked {
                Checked::Present(bytes) => Some(bytes),
                Checked::Absent => None,
                // Content that won't decrypt won't open as a record either, so
                // the engine judges it as it judges any record it can't open.
                Checked::Unreadable(reason) => {
                    unreadable_overrides = Some(reason);
                    Some(zeroize::Zeroizing::new(Vec::new()))
                }
            })
    } else {
        None
    };
    let protection_is_judged =
        reads_protection_record(vault_id, &gate, Some(&inventory), access, unfinished);
    let mut unreadable_protection = None;
    let protection = if protection_is_judged {
        backend
            .read_protection_beside_values(vault_id)?
            .map(|checked| match checked {
                Checked::Present(bytes) => Some(bytes),
                Checked::Absent => None,
                Checked::Unreadable(reason) => {
                    unreadable_protection = Some(reason);
                    Some(zeroize::Zeroizing::new(Vec::new()))
                }
            })
    } else {
        None
    };
    let brokered_is_judged =
        reads_brokered_record(vault_id, &gate, Some(&inventory), access, unfinished);
    let mut unreadable_brokered = None;
    let brokered = if brokered_is_judged {
        backend
            .read_brokered_beside_values(vault_id)?
            .map(|checked| match checked {
                Checked::Present(bytes) => Some(bytes),
                Checked::Absent => None,
                Checked::Unreadable(reason) => {
                    unreadable_brokered = Some(reason);
                    Some(zeroize::Zeroizing::new(Vec::new()))
                }
            })
    } else {
        None
    };
    let history = match (unfinished, gate.marker()) {
        (None, Some(parsed)) => history_damage(backend, vault_id, parsed)?,
        _ => Vec::new(),
    };
    let assessment = assess_gate(
        vault_id,
        gate,
        Observed {
            marker: raw_marker.as_deref().map(Vec::as_slice),
            inventory: Some(&inventory),
            overrides: overrides
                .as_ref()
                .map(|record| record.as_deref().map(Vec::as_slice)),
            protection: protection
                .as_ref()
                .map(|record| record.as_deref().map(Vec::as_slice)),
            brokered: brokered
                .as_ref()
                .map(|record| record.as_deref().map(Vec::as_slice)),
            access,
            unfinished,
            history: &history,
        },
    );
    let described = |damage: &super::gate::Damage| match damage {
        super::gate::Damage::InvalidRecord { kind, .. } if kind == OVERRIDES_KIND => {
            if let Some(reason) = &unreadable_overrides {
                super::gate::Damage::InvalidRecord {
                    kind: kind.clone(),
                    reason: format!("it can't be read: {reason}"),
                }
                .to_string()
            } else {
                damage.to_string()
            }
        }
        super::gate::Damage::InvalidRecord { kind, .. }
            if kind == super::protection::PROTECTION_KIND =>
        {
            if let Some(reason) = &unreadable_protection {
                super::gate::Damage::InvalidRecord {
                    kind: kind.clone(),
                    reason: format!("it can't be read: {reason}"),
                }
                .to_string()
            } else {
                damage.to_string()
            }
        }
        super::gate::Damage::InvalidRecord { kind, .. }
            if kind == super::protection::BROKERED_KIND =>
        {
            if let Some(reason) = &unreadable_brokered {
                super::gate::Damage::InvalidRecord {
                    kind: kind.clone(),
                    reason: format!("it can't be read: {reason}"),
                }
                .to_string()
            } else {
                damage.to_string()
            }
        }
        _ => damage.to_string(),
    };
    Ok(CompanionReview {
        vault_id: vault_id.to_owned(),
        problems: assessment
            .every_damage()
            .map(|damage| CompanionProblem {
                description: described(damage),
                repair: assessment.repair(damage).map(CompanionRepair::from),
            })
            .collect(),
        repairs: assessment
            .repairs()
            .into_iter()
            .map(CompanionRepair::from)
            .collect(),
    })
}

/// What's wrong with local history's records beyond what the listing shows,
/// while the marker has history v1 on. A record the store holds but can't
/// read is damage; a store that failed fails the review, so a locked
/// Keychain or a cancelled prompt never offers to delete history.
fn history_damage(
    backend: &mut impl CompanionBackend,
    vault_id: &str,
    marker: &Marker,
) -> Result<Vec<super::gate::Damage>, String> {
    use lpm_env_companion::history::switch::MarkerHistory;
    use lpm_env_companion::history::{head_account, key_account, part_account};
    if MarkerHistory::of(Some(marker)) != MarkerHistory::On {
        return Ok(Vec::new());
    }
    let unreadable = |kind: &str, reason: String| super::gate::Damage::InvalidRecord {
        kind: kind.to_owned(),
        reason: format!("it can't be read: {reason}"),
    };
    let failed = |error: String| format!("local history couldn't be read: {error}");
    let head = match backend
        .read_checked(&head_account(vault_id))
        .map_err(failed)?
    {
        Checked::Present(head) => Some(head),
        Checked::Absent => None,
        Checked::Unreadable(reason) => return Ok(vec![unreadable("history-head", reason)]),
    };
    let key = match backend
        .read_checked(&key_account(vault_id))
        .map_err(failed)?
    {
        Checked::Present(key) => Some(key),
        Checked::Absent => None,
        Checked::Unreadable(reason) => return Ok(vec![unreadable("key", reason)]),
    };
    let mut failure = None;
    let damage = lpm_env_companion::history::read::check_records(
        vault_id,
        head.as_deref().map(Vec::as_slice),
        key.as_deref().map(Vec::as_slice),
        |part| match backend.read_checked(&part_account(vault_id, part)) {
            Ok(Checked::Present(mut sealed)) => {
                Some(std::borrow::Cow::Owned(std::mem::take(&mut *sealed)))
            }
            Ok(Checked::Absent) => None,
            // Content that won't decrypt won't open as a part either.
            Ok(Checked::Unreadable(_)) => Some(std::borrow::Cow::Owned(Vec::new())),
            Err(error) => {
                failure.get_or_insert(error);
                None
            }
        },
    );
    match failure {
        Some(error) => Err(failed(error)),
        None => Ok(damage),
    }
}

/// Run every repair `reviewed` lists, after checking `vault_id` still shows
/// exactly that damage. Returns the repairs it ran.
#[cfg(target_os = "macos")]
pub(crate) fn repair(
    backend: &mut impl CompanionBackend,
    vault_id: &str,
    access: Option<&str>,
    opened: Opened,
    reviewed: &CompanionReview,
) -> Result<Vec<CompanionRepair>, String> {
    if review(backend, vault_id, access, opened)? != *reviewed {
        return Err(CHANGED_SINCE_REVIEW.to_owned());
    }
    run_repairs(backend, vault_id, reviewed)
}

/// Run every repair `reviewed` lists, for a caller that checked in this lock
/// scope that `vault_id` still shows exactly that damage. A discard runs on
/// the marker as it stands, so it never needs the interrupted step finished.
pub(crate) fn run_repairs(
    backend: &mut impl CompanionBackend,
    vault_id: &str,
    reviewed: &CompanionReview,
) -> Result<Vec<CompanionRepair>, String> {
    let repairs = reviewed.repairs().to_vec();
    for repair in &repairs {
        let inventory = backend.inventory(vault_id)?;
        let has_protected_inventory = inventory_has_protection(&inventory);
        if matches!(repair, CompanionRepair::DiscardProject) && has_protected_inventory {
            return Err(
                "refusing to discard secret protection data from the CLI; repair it in LPM Vault"
                    .to_owned(),
            );
        }
        if matches!(
            repair,
            CompanionRepair::RemoveFeature(feature)
                if feature == PROTECTED.name || feature == BROKERED.name
        ) {
            return Err(
                "refusing to remove secret protection from the CLI; repair it in LPM Vault"
                    .to_owned(),
            );
        }
        let raw_marker = match backend.read_checked(&marker_account(vault_id))? {
            Checked::Present(bytes) => Some(Ok(bytes)),
            Checked::Absent => None,
            Checked::Unreadable(_) => Some(Err(())),
        };
        let marker = raw_marker.as_ref().map(|entry| match entry {
            Ok(bytes) => Marker::parse(vault_id, bytes).map_err(|_| ()),
            Err(()) => Err(()),
        });
        let has_protected_marker = match (&raw_marker, &marker) {
            (_, Some(Ok(parsed))) => {
                parsed.feature(PROTECTED.name).is_some()
                    || parsed.feature(BROKERED.name).is_some()
                    || parsed.restore.as_ref().is_some_and(|r| {
                        r.features.contains_key(PROTECTED.name)
                            || r.features.contains_key(BROKERED.name)
                    })
            }
            (Some(Ok(bytes)), Some(Err(()))) => raw_marker_mentions_protected(bytes),
            _ => false,
        };
        let valid = || match &marker {
            Some(Ok(marker)) => Ok(marker),
            _ => Err(CHANGED_SINCE_REVIEW.to_owned()),
        };
        let plan = match repair {
            CompanionRepair::DiscardProject => {
                if has_protected_marker {
                    return Err(
                        "refusing to discard secret protection data from the CLI; repair it in LPM Vault"
                            .to_owned(),
                    );
                }
                let found = match &marker {
                    None => FoundMarker::Absent,
                    Some(Err(_)) => FoundMarker::Invalid,
                    Some(Ok(marker)) => FoundMarker::Valid(marker),
                };
                plan_discard(vault_id, found, inventory)?
            }
            CompanionRepair::RemoveFeature(feature) => {
                super::lifecycle::plan_feature_removal(valid()?, feature, inventory)?
            }
            CompanionRepair::RemoveUnlisted => {
                super::lifecycle::plan_unlisted_removal(valid()?, inventory)?
            }
        };
        execute(backend, plan)?;
    }
    super::forget(vault_id);
    Ok(repairs)
}
