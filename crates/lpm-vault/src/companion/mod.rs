//! Companion storage: records kept next to an env project's values item,
//! never inside it, with a feature marker that tells every client what they
//! are and what a client that doesn't support them may do.
//!
//! The values payload stays exactly `{"environments": …}`. Every operation
//! reads the project's marker inside its lock, finishes any interrupted
//! lifecycle step, and applies the operation matrix before touching values.

pub(crate) use lpm_env_companion::{
    account, assessment, brokered, gate, graph, invariants, lifecycle, marker, overrides,
    protection,
};

#[cfg(debug_assertions)]
pub(crate) mod debug_states;
pub(crate) mod repair;

use std::cell::RefCell;
use std::collections::HashMap;

use account::CompanionAccount;
use gate::{Damage, Operation, ProjectGate};
use lifecycle::LifecycleStore;
use marker::Marker;
use zeroize::Zeroizing;

/// Whether `account` names a project's personal-overrides companion record.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[inline]
pub(crate) fn is_overrides_record_account(account: &str) -> bool {
    matches!(
        CompanionAccount::parse(account),
        Some(CompanionAccount::Record { kind, .. }) if kind == overrides::OVERRIDES_KIND
    )
}

/// A store of one platform's companion records.
pub(crate) trait CompanionBackend: LifecycleStore {
    /// The companion records and staged records of `vault_id`, by name only.
    fn inventory(&mut self, vault_id: &str) -> Result<Vec<CompanionAccount>, String>;

    /// One record, for a damage check: content the store holds but can't
    /// read is told apart from a store that failed, which may work when
    /// tried again and so is never damage.
    fn read_checked(&mut self, account: &CompanionAccount) -> Result<Checked, String> {
        Ok(match self.read(account)? {
            Some(bytes) => Checked::Present(Zeroizing::new(bytes)),
            None => Checked::Absent,
        })
    }

    /// `vault_id`'s personal overrides record, read as every reader of it
    /// reads it, for a damage check; `None` when the project has no values:
    /// a record left without them is one LPM Vault collects, never reads.
    fn read_overrides_beside_values(&mut self, vault_id: &str) -> Result<Option<Checked>, String>;

    /// `vault_id`'s `protection` record (which follows values), read beside
    /// values for a damage check; `None` when the project has no values.
    fn read_protection_beside_values(&mut self, vault_id: &str) -> Result<Option<Checked>, String>;

    /// `vault_id`'s `brokered` mirror record (which follows values), read
    /// beside values for a damage check; `None` when the project has no values.
    fn read_brokered_beside_values(&mut self, _vault_id: &str) -> Result<Option<Checked>, String> {
        Ok(None)
    }
}

/// A record as a damage check found it. A present record may be a key, so
/// its bytes are wiped when dropped and never printed.
pub(crate) enum Checked {
    Present(Zeroizing<Vec<u8>>),
    Absent,
    /// The store holds it, but its content won't read.
    Unreadable(String),
}

impl std::fmt::Debug for Checked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Present(bytes) => formatter
                .debug_tuple("Present")
                .field(&format_args!("{} bytes", bytes.len()))
                .finish(),
            Self::Absent => formatter.write_str("Absent"),
            Self::Unreadable(reason) => formatter.debug_tuple("Unreadable").field(reason).finish(),
        }
    }
}

thread_local! {
    /// Each project's marker state, for the outermost vault lock this thread
    /// holds. `None` outside a lock.
    static LOCK_SCOPE: RefCell<Option<HashMap<String, ProjectGate>>> = const { RefCell::new(None) };
}

/// Remembers marker states until the outermost vault lock is released.
pub(crate) struct LockScope {
    outermost: bool,
}

impl LockScope {
    pub(crate) fn enter() -> Self {
        let outermost = LOCK_SCOPE.with_borrow_mut(|scope| {
            if scope.is_some() {
                false
            } else {
                *scope = Some(HashMap::new());
                true
            }
        });
        Self { outermost }
    }
}

impl LockScope {
    pub(crate) fn is_outermost(&self) -> bool {
        self.outermost
    }
}

impl Drop for LockScope {
    fn drop(&mut self) {
        if self.outermost {
            LOCK_SCOPE.with_borrow_mut(|scope| *scope = None);
        }
    }
}

fn remembered(vault_id: &str) -> Option<ProjectGate> {
    LOCK_SCOPE.with_borrow(|scope| {
        scope
            .as_ref()
            .and_then(|gates| gates.get(vault_id).cloned())
    })
}

/// Whether this lock scope already opened `vault_id`, so its interrupted
/// changes are finished.
pub(crate) fn is_open(vault_id: &str) -> bool {
    LOCK_SCOPE.with_borrow(|scope| {
        scope
            .as_ref()
            .is_some_and(|gates| gates.contains_key(vault_id))
    })
}

/// Make the next operation on `vault_id` in this lock scope open it again,
/// after a change failed partway and may have left a journal.
pub(crate) fn forget(vault_id: &str) {
    LOCK_SCOPE.with_borrow_mut(|scope| {
        if let Some(gates) = scope.as_mut() {
            gates.remove(vault_id);
        }
    });
}

/// Clears every cached marker gate in the active lock scope after the vault
/// transaction lock was temporarily released around an interactive prompt.
pub(crate) fn forget_all() {
    LOCK_SCOPE.with_borrow_mut(|scope| {
        if let Some(gates) = scope.as_mut() {
            gates.clear();
        }
    });
}

/// Replace what this lock scope knows about `vault_id`, after a change to its
/// marker or records.
/// The marker state this lock already read for `vault_id`, if it has.
pub(crate) fn known_gate(vault_id: &str) -> Option<ProjectGate> {
    remembered(vault_id)
}

pub(crate) fn remember(vault_id: &str, gate: &ProjectGate) {
    LOCK_SCOPE.with_borrow_mut(|scope| {
        if let Some(gates) = scope.as_mut() {
            gates.insert(vault_id.to_owned(), gate.clone());
        }
    });
}

/// Read `vault_id`'s marker, finishing any lifecycle step it describes. A
/// step that can never be finished refuses as damage only a discard repairs.
pub(crate) fn open_project(
    backend: &mut impl CompanionBackend,
    vault_id: &str,
) -> Result<ProjectGate, String> {
    match open_project_or_unfinished(backend, vault_id)? {
        Opened::Gate(gate) => Ok(gate),
        Opened::Unfinished(reason) => Err(damaged(Damage::Unfinished(reason))),
    }
}

/// What opening a project found.
pub(crate) enum Opened {
    Gate(ProjectGate),
    /// An interrupted step that can never be finished, and why.
    Unfinished(String),
}

/// [`open_project`], telling a step that can never be finished apart from
/// a store that failed.
pub(crate) fn open_project_or_unfinished(
    backend: &mut impl CompanionBackend,
    vault_id: &str,
) -> Result<Opened, String> {
    if let Some(gate) = remembered(vault_id) {
        return Ok(Opened::Gate(gate));
    }
    let marker_account = CompanionAccount::Marker {
        vault_id: vault_id.to_owned(),
    };
    // A marker the store holds but can't read, such as one past its size or
    // one that won't decrypt, damages the project, which a repair discards.
    let gate = match backend.read_checked(&marker_account)? {
        Checked::Absent => ProjectGate::Plain,
        Checked::Unreadable(reason) => ProjectGate::Damaged(Damage::InvalidMarker(reason)),
        Checked::Present(bytes) => match Marker::parse(vault_id, &bytes) {
            Err(error) => ProjectGate::Damaged(error.into()),
            Ok(marker) if lifecycle::needs_resume(&marker) => {
                // Finishing or undoing a step can change the project's
                // overrides, so every lpm above this one is told first.
                crate::override_marker::report_access(crate::override_marker::Access::Change {
                    vault_id,
                })?;
                let notice = resume_notice(&marker);
                let inventory = backend.inventory(vault_id)?;
                let gate = match lifecycle::resume(backend, marker, inventory) {
                    Ok(Some(marker)) => ProjectGate::Marked(marker),
                    Ok(None) => ProjectGate::Plain,
                    Err(lifecycle::ResumeError::Unfinishable(reason)) => {
                        return Ok(Opened::Unfinished(reason));
                    }
                    Err(lifecycle::ResumeError::Storage(error)) => return Err(error),
                };
                if let Some(notice) = notice {
                    tracing::warn!("{notice}");
                }
                gate
            }
            Ok(marker) => ProjectGate::Marked(marker),
        },
    };
    remember(vault_id, &gate);
    Ok(Opened::Gate(gate))
}

/// What the notice after a resume says it finished or undid. The project is
/// the one the operation reads, so it's "this env project".
fn resume_notice(marker: &Marker) -> Option<String> {
    const UNFINISHED: &str = "which an earlier run left unfinished";
    Some(match lifecycle::Resumed::of(marker)? {
        lifecycle::Resumed::Deletion => {
            format!("finished deleting this env project's newer data, {UNFINISHED}")
        }
        lifecycle::Resumed::Discard => {
            format!("finished discarding this env project's newer data, {UNFINISHED}")
        }
        lifecycle::Resumed::RestoreUndone => "undid a restore of this env project's newer data that an earlier run left unfinished; run the restore again".to_owned(),
        lifecycle::Resumed::Restore => {
            format!("finished restoring this env project's newer data, {UNFINISHED}")
        }
        lifecycle::Resumed::FeatureRemoval(features) => {
            let features: Vec<String> = features
                .iter()
                .map(|feature| gate::feature_description(feature))
                .collect();
            format!(
                "finished removing {} from this env project's newer data, {UNFINISHED}",
                features.join(" and ")
            )
        }
    })
}

/// Whether a change to `account` can change what its project's personal
/// overrides are: the overrides record, or the feature marker that says
/// whether they apply.
pub(crate) fn changes_overrides(account: &CompanionAccount) -> bool {
    match account {
        CompanionAccount::Marker { .. } => true,
        CompanionAccount::Record { kind, .. } => kind == overrides::OVERRIDES_KIND,
        _ => false,
    }
}

/// Tell every `lpm` above this one that a journal an earlier run committed
/// changes `vault_id`'s overrides, before it's replayed: one that can't be
/// told leaves the journal for one that can.
pub(crate) fn report_replayed_change(vault_id: &str) -> Result<(), String> {
    crate::override_marker::report_access(crate::override_marker::Access::Change { vault_id })
}

/// [`open_project`], then the operation matrix.
pub(crate) fn authorize(
    backend: &mut impl CompanionBackend,
    vault_id: &str,
    operation: Operation,
) -> Result<ProjectGate, String> {
    let gate = open_project(backend, vault_id)?;
    gate.authorize(operation)
        .map_err(|error| error.to_string())?;
    Ok(gate)
}

/// Fail an Apply read on damage it found, in the gate's own words.
pub(crate) fn damaged(damage: Damage) -> String {
    gate::GateError::Damaged(damage).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use marker::{FeatureState, ProjectState, RestorePhase};

    #[test]
    fn a_checked_record_never_prints_its_bytes() {
        let checked = Checked::Present(vec![222, 173, 190, 239].into());
        let printed = format!("{checked:?}");
        assert!(!printed.contains("222, 173, 190, 239"), "{printed}");
        assert!(printed.contains("4 bytes"), "{printed}");
    }

    #[cfg(not(miri))]
    #[test]
    fn a_checked_record_wipes_its_bytes_when_dropped() {
        use crate::freed_memory_probe::{MARKER, watch};
        let checked = Checked::Present(MARKER.as_bytes().to_vec().into());
        let ((), found) = watch(move || drop(checked));
        assert!(!found);
    }

    #[test]
    fn resume_notices_name_the_project_in_one_sentence() {
        let mut marker = Marker::empty("proj", ProjectState::Deleting);
        assert_eq!(
            resume_notice(&marker).as_deref(),
            Some(
                "finished deleting this env project's newer data, which an earlier run left unfinished"
            )
        );
        marker.state = ProjectState::Restoring;
        marker.restore = Some(marker::Restore {
            phase: RestorePhase::Staging,
            replaces: Vec::new(),
            features: std::collections::BTreeMap::new(),
        });
        assert_eq!(
            resume_notice(&marker).as_deref(),
            Some(
                "undid a restore of this env project's newer data that an earlier run left unfinished; run the restore again"
            )
        );
        let mut removing = Marker::empty("proj", ProjectState::Active);
        removing.features.insert(
            "overrides".to_owned(),
            marker::FeatureEntry {
                version: 1,
                if_unsupported: marker::Level::Refuse,
                kinds: vec!["overrides".to_owned()],
                state: FeatureState::Removing,
            },
        );
        assert_eq!(
            resume_notice(&removing).as_deref(),
            Some(
                "finished removing personal overrides from this env project's newer data, which an earlier run left unfinished"
            )
        );
    }

    #[test]
    fn the_lock_scope_forgets_marker_states_when_the_outermost_lock_ends() {
        {
            let _outer = LockScope::enter();
            remember("proj", &ProjectGate::Plain);
            {
                let _inner = LockScope::enter();
                assert_eq!(remembered("proj"), Some(ProjectGate::Plain));
            }
            assert_eq!(remembered("proj"), Some(ProjectGate::Plain));
        }
        assert_eq!(remembered("proj"), None);
        remember("proj", &ProjectGate::Plain);
        assert_eq!(remembered("proj"), None);
    }
}
