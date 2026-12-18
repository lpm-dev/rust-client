//! Personal overrides on this computer: every environment's, and changes to
//! them, each in one lock. The engine plans every change, and the store
//! that holds the project's companion records commits it in one
//! transaction, after any interrupted step is finished. Overrides never
//! leave this computer and are never recorded in local history.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

pub use lpm_env_companion::marker::MAX_RECORD_BYTES;
pub use lpm_env_companion::overrides::change::{Edit, Effect, Previous};

use crate::PersonalOverrides;
use crate::companion::gate::ProjectGate;
use crate::companion::overrides::change::{
    ChangePlan, Inventory, InventoryNeed, PlanError, effects_without_overrides, plan_change,
};

/// Why a directory without an env project can't have overrides.
const NO_PROJECT: &str =
    "this directory has no env project yet; store a value first: lpm env set KEY";
use crate::storage_transaction::VaultStorageDirectory;

/// What a batch of edits did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub effects: Vec<Effect>,
    /// The batch gave the project its first override, so an LPM CLI from
    /// before personal overrides would now run it differently.
    pub activated: bool,
    /// This computer's env storage holds more newer data than it should.
    pub over_admission_target: bool,
}

/// Every environment's personal overrides of the env project at
/// `project_dir`, by environment; empty when it has none or no env project.
pub fn read_all(project_dir: &Path) -> Result<BTreeMap<String, PersonalOverrides>, String> {
    read_all_with_protection_flag(project_dir).map(|(overrides, _)| overrides)
}

/// Like [`read_all`], also returning whether secret protection is active (or
/// fail-closed due to marker loss) from the same single vault lock.
pub fn read_all_with_protection_flag(
    project_dir: &Path,
) -> Result<(BTreeMap<String, PersonalOverrides>, bool), String> {
    let Some(vault_id) = crate::checked_linked_vault_id(project_dir)? else {
        crate::override_marker::report_no_project(project_dir)?;
        return Ok((BTreeMap::new(), false));
    };
    let (overrides, identity, is_protected) =
        in_overrides_lock(|directory| read_all_unlocked(directory, &vault_id))?;
    let overrides = reported(&vault_id, overrides, identity, is_protected)?;
    Ok((overrides, is_protected))
}

/// Every environment's personal overrides of a project, with what
/// identifies them, when it has any (see [`crate::OverridesIdentity`]), and
/// whether the project's marker enables secret protection.
pub(crate) type AllOverrides = (
    BTreeMap<String, PersonalOverrides>,
    Option<crate::OverridesIdentity>,
    bool,
);

/// Reports a protected-project override read (for taint classification) to any
/// enclosing task cache marker, HMAC-keyed so raw override digests never leak.
pub(crate) fn report_protected_overrides_access(
    vault_id: &str,
    identity: Option<crate::OverridesIdentity>,
) -> Result<(), String> {
    crate::override_marker::report_access_with(|| {
        match crate::protection_records::get_or_create_cache_hmac_key() {
            Ok(hmac_key) => crate::override_marker::Access::Overrides {
                vault_id,
                overrides: identity.map(|id| id.keyed(&hmac_key)),
            },
            Err(_) => crate::override_marker::Access::Uncertain,
        }
    })
}

/// Like [`report_protected_overrides_access`], using an already-held
/// [`VaultStorageDirectory`] lock so callers inside a vault transaction never
/// re-enter `vault.lock`.
pub(crate) fn report_protected_overrides_access_unlocked(
    directory: &VaultStorageDirectory,
    vault_id: &str,
    identity: Option<crate::OverridesIdentity>,
) -> Result<(), String> {
    crate::override_marker::report_access_with(|| {
        match crate::protection_records::get_or_create_cache_hmac_key_unlocked(directory) {
            Ok(hmac_key) => crate::override_marker::Access::Overrides {
                vault_id,
                overrides: identity.map(|id| id.keyed(&hmac_key)),
            },
            Err(_) => crate::override_marker::Access::Uncertain,
        }
    })
}

/// The overrides of the env project `vault_id`, once every `lpm` above this
/// one knows they were read.
fn reported(
    vault_id: &str,
    overrides: BTreeMap<String, PersonalOverrides>,
    identity: Option<crate::OverridesIdentity>,
    is_protected: bool,
) -> Result<BTreeMap<String, PersonalOverrides>, String> {
    if is_protected {
        report_protected_overrides_access(vault_id, identity)?;
    } else {
        crate::override_marker::report_access(crate::override_marker::Access::Overrides {
            vault_id,
            overrides: identity,
        })?;
    }
    Ok(overrides)
}

/// Change the overrides of the env project `vault_id` with `commit`, once
/// every `lpm` above this one knows: one that can't be told changes nothing.
fn reported_change(
    vault_id: &str,
    commit: impl FnOnce() -> Result<ChangePlan, String>,
) -> Result<Change, String> {
    crate::override_marker::report_access(crate::override_marker::Access::Change { vault_id })?;
    let plan = commit()?;
    Ok(Change {
        effects: plan.effects,
        activated: plan.activated,
        over_admission_target: plan.over_admission_target,
    })
}

/// The env project a command checked or read before it asked for anything,
/// for a change committed to that project alone.
#[derive(Debug)]
pub struct Project {
    vault_id: String,
}

impl Project {
    /// The project `project_dir` names now, refused unless it's this one:
    /// the folder may name another since this one was checked.
    fn still_named(&self, project_dir: &Path, unchanged: &str) -> Result<&str, String> {
        if crate::linked_vault_id(project_dir)?.as_deref() == Some(self.vault_id.as_str()) {
            Ok(&self.vault_id)
        } else {
            Err(format!("this directory's env project changed {unchanged}"))
        }
    }
}

/// Every environment's personal overrides of one env project, as a review
/// read them, for removals to commit to that project alone, only while what
/// they remove is what it read.
#[derive(Debug)]
pub struct Reviewed {
    project: Project,
    pub overrides: BTreeMap<String, PersonalOverrides>,
}

/// Every environment's personal overrides of the env project at
/// `project_dir`, for removals reviewed against them (see
/// [`remove_reviewed`]); `None` without an env project.
pub fn review_all(project_dir: &Path) -> Result<Option<Reviewed>, String> {
    let Some(vault_id) = crate::checked_linked_vault_id(project_dir)? else {
        crate::override_marker::report_no_project(project_dir)?;
        return Ok(None);
    };
    let (overrides, identity, is_protected) =
        in_overrides_lock(|directory| read_all_unlocked(directory, &vault_id))?;
    let overrides = reported(&vault_id, overrides, identity, is_protected)?;
    Ok(Some(Reviewed {
        project: Project { vault_id },
        overrides,
    }))
}

/// Remove the overrides `removals` name, as [`change`] would, refused when
/// `project_dir` names another project than the one `reviewed` read, or when
/// an override it would remove changed since: set to another value, set where
/// it was unset or the reverse, or removed. An override another command added
/// meanwhile stays.
pub fn remove_reviewed(
    project_dir: &Path,
    reviewed: &Reviewed,
    removals: &[(String, String)],
) -> Result<Change, String> {
    const CHANGED: &str = "since its personal overrides were read; nothing was changed";
    let vault_id = reviewed.project.still_named(project_dir, CHANGED)?;
    let edits: Vec<Edit> = removals
        .iter()
        .map(|(environment, key)| Edit::Remove {
            environment: environment.clone(),
            key: key.clone(),
        })
        .collect();
    let expect = Expect::Reviewed {
        overrides: &reviewed.overrides,
        removals,
    };
    reported_change(vault_id, || {
        in_overrides_lock(|directory| change_unlocked(directory, vault_id, &edits, expect))
    })
}

/// What a change requires of the overrides it plans from, checked against
/// them in its lock, from the record its plan reads.
#[derive(Clone, Copy)]
pub(crate) enum Expect<'e> {
    Nothing,
    /// Every override `removals` names still decides what it did when a
    /// review read `overrides`.
    Reviewed {
        overrides: &'e BTreeMap<String, PersonalOverrides>,
        removals: &'e [(String, String)],
    },
}

impl Expect<'_> {
    /// Check against the overrides `current` gives, read only when there's
    /// something to check.
    pub(crate) fn check(
        self,
        current: impl FnOnce() -> Result<BTreeMap<String, PersonalOverrides>, String>,
    ) -> Result<(), String> {
        let Self::Reviewed {
            overrides,
            removals,
        } = self
        else {
            return Ok(());
        };
        let current = current()?;
        let (before, now) = (Decisions::of(overrides), Decisions::of(&current));
        if removals
            .iter()
            .any(|(environment, key)| before.get(environment, key) != now.get(environment, key))
        {
            return Err(
                "a personal override it asked about changed while it asked; nothing was changed"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// What every environment's overrides decide, each environment's unset
/// names indexed once, so each key is looked up in constant time.
struct Decisions<'all>(HashMap<&'all str, (&'all PersonalOverrides, HashSet<&'all str>)>);

impl<'all> Decisions<'all> {
    fn of(all: &'all BTreeMap<String, PersonalOverrides>) -> Self {
        Self(
            all.iter()
                .map(|(environment, overrides)| {
                    let unset = overrides.unset.iter().map(String::as_str).collect();
                    (environment.as_str(), (overrides, unset))
                })
                .collect(),
        )
    }

    /// What they decide for `key` in `environment`: its value when set, and
    /// whether it's unset; `None` without overrides there.
    fn get(&self, environment: &str, key: &str) -> Option<(Option<&'all str>, bool)> {
        self.0.get(environment).map(|(overrides, unset)| {
            (
                overrides.set.get(key).map(String::as_str),
                unset.contains(key),
            )
        })
    }
}

/// [`change`] for edits to `project`, validated against `check` inside the
/// vault lock before committing.
pub fn change_checked_with_schema(
    project_dir: &Path,
    project: &Project,
    edits: &[Edit],
    check: &crate::SchemaWriteCheck<'_>,
) -> Result<Change, crate::ValidatedWriteError> {
    let vault_id = project
        .still_named(
            project_dir,
            "while its values were read or asked for; nothing was stored",
        )
        .map_err(crate::ValidatedWriteError::Storage)?;
    reported_change_validated(vault_id, || {
        in_overrides_lock_validated(|directory| {
            change_with_schema_unlocked(directory, vault_id, edits, Expect::Nothing, check)
        })
    })
}

/// [`change`] validated against `check` inside the vault lock before committing.
pub fn change_with_schema(
    project_dir: &Path,
    edits: &[Edit],
    check: &crate::SchemaWriteCheck<'_>,
) -> Result<Change, crate::ValidatedWriteError> {
    let Some(vault_id) =
        crate::checked_linked_vault_id(project_dir).map_err(crate::ValidatedWriteError::Storage)?
    else {
        crate::override_marker::report_no_project(project_dir)
            .map_err(crate::ValidatedWriteError::Storage)?;
        return match effects_without_overrides(edits)
            .map_err(|error| crate::ValidatedWriteError::Storage(error.to_string()))?
        {
            Some(effects) => Ok(Change {
                effects,
                activated: false,
                over_admission_target: false,
            }),
            None => Err(crate::ValidatedWriteError::Storage(NO_PROJECT.to_owned())),
        };
    };
    reported_change_validated(&vault_id, || {
        in_overrides_lock_validated(|directory| {
            change_with_schema_unlocked(directory, &vault_id, edits, Expect::Nothing, check)
        })
    })
}

/// [`change`] for edits to `project`, the one [`check_before_values`]
/// checked, refused when `project_dir` names another project since.
pub fn change_checked(
    project_dir: &Path,
    project: &Project,
    edits: &[Edit],
) -> Result<Change, String> {
    let vault_id = project.still_named(
        project_dir,
        "while its values were read or asked for; nothing was stored",
    )?;
    let no_schema = crate::SchemaWriteCheck {
        schema: None,
        verify_snapshot: None,
        expected_payload_digest: None,
    };
    reported_change(vault_id, || {
        in_overrides_lock(|directory| {
            change_with_schema_unlocked(directory, vault_id, edits, Expect::Nothing, &no_schema)
                .map_err(validated_error_message)
        })
    })
}

/// Apply `edits` to the personal overrides of the env project at
/// `project_dir`, all of them or none. A project needs values to have
/// overrides, which take their approval and live beside them; without
/// either, edits that give no key an override remove nothing and say so.
pub fn change(project_dir: &Path, edits: &[Edit]) -> Result<Change, String> {
    let Some(vault_id) = crate::checked_linked_vault_id(project_dir)? else {
        crate::override_marker::report_no_project(project_dir)?;
        return match effects_without_overrides(edits).map_err(|error| error.to_string())? {
            Some(effects) => Ok(Change {
                effects,
                activated: false,
                over_admission_target: false,
            }),
            None => Err(NO_PROJECT.to_owned()),
        };
    };
    let no_schema = crate::SchemaWriteCheck {
        schema: None,
        verify_snapshot: None,
        expected_payload_digest: None,
    };
    reported_change(&vault_id, || {
        in_overrides_lock(|directory| {
            change_with_schema_unlocked(directory, &vault_id, edits, Expect::Nothing, &no_schema)
                .map_err(validated_error_message)
        })
    })
}

fn validated_error_message(error: crate::ValidatedWriteError) -> String {
    match error {
        crate::ValidatedWriteError::Storage(msg)
        | crate::ValidatedWriteError::SourceChanged(msg)
        | crate::ValidatedWriteError::PayloadChanged(msg) => msg,
        crate::ValidatedWriteError::Validation(_) => "schema validation failed".to_owned(),
    }
}

/// Purge personal overrides matching any key in `keys`, any non-empty set
/// value in `values`, or any secret token (`>= 4` bytes, raw or percent-decoded)
/// in `tokens`, scoped to `environments` (or every environment when empty).
pub fn purge(
    project_dir: &Path,
    environments: &[&str],
    keys: &[&str],
    values: &[&str],
    tokens: &[&str],
) -> Result<Change, String> {
    let edit = Edit::Purge {
        environments: environments.iter().map(|s| (*s).to_owned()).collect(),
        keys: keys.iter().map(|s| (*s).to_owned()).collect(),
        values: values
            .iter()
            .map(|s| zeroize::Zeroizing::new((*s).to_owned()))
            .collect(),
        tokens: tokens
            .iter()
            .map(|s| zeroize::Zeroizing::new((*s).to_owned()))
            .collect(),
    };
    change(project_dir, &[edit])
}

/// Refuse what `edits` are refused for whatever project they change: an
/// invalid environment or name, or a name LPM never passes to a process.
/// Nothing is read.
pub fn check_edits(edits: &[Edit]) -> Result<(), String> {
    effects_without_overrides(edits)
        .map(drop)
        .map_err(|error| error.to_string())
}

/// Refuse what a set or unset of `keys` in `environment` is refused for
/// whatever their values, before any value is read or asked for: an invalid
/// environment or name, a name LPM never passes to a process, no env project
/// here or no values for it on this computer, an interrupted step that can't
/// be finished, or newer data that refuses the change. It reads only the
/// marker and attributes; only finishing an interrupted step can ask for
/// approval. The project it checked is the one [`change_checked`] commits
/// to.
pub fn check_before_values(
    project_dir: &Path,
    environment: &str,
    keys: &[&str],
) -> Result<Project, String> {
    let edits: Vec<Edit> = keys
        .iter()
        .map(|key| Edit::Unset {
            environment: environment.to_owned(),
            key: (*key).to_owned(),
        })
        .collect();
    check_edits(&edits)?;
    let Some(vault_id) = crate::checked_linked_vault_id(project_dir)? else {
        crate::override_marker::report_no_project(project_dir)?;
        return Err(NO_PROJECT.to_owned());
    };
    crate::with_project_vault_transaction(|directory| {
        check_unlocked(directory, &vault_id, &edits, Some((environment, keys)))
    })?;
    Ok(Project { vault_id })
}

/// Plan `edits` once the overrides `record` holds are as `expect` says,
/// listing the store's companion records with `inventory` only when the
/// batch creates or deletes the record, and only what that needs.
pub(crate) fn plan(
    vault_id: &str,
    gate: &ProjectGate,
    record: Option<&[u8]>,
    edits: &[Edit],
    expect: Expect<'_>,
    inventory: impl FnOnce(InventoryNeed) -> Result<Inventory, String>,
) -> Result<ChangePlan, String> {
    expect.check(|| {
        crate::companion::overrides::evaluate_all(gate, vault_id, record)
            .map_err(crate::companion::damaged)
    })?;
    match plan_change(vault_id, gate, record, edits, None) {
        Err(PlanError::NeedsInventory { need, .. }) => {
            let inventory = inventory(need)?;
            plan_change(vault_id, gate, record, edits, Some(&inventory))
        }
        planned => planned,
    }
    .map_err(|error| error.to_string())
}

/// `edits` to a project without values, and so without overrides, once
/// that's as `expect` says, as the engine plans them: those that give no key
/// an override remove nothing and say so; any other is refused, with the
/// ways to get values.
pub(crate) fn plan_without_values(
    gate: &ProjectGate,
    edits: &[Edit],
    expect: Expect<'_>,
) -> Result<ChangePlan, String> {
    expect.check(|| Ok(BTreeMap::new()))?;
    crate::companion::overrides::change::plan_without_values(gate, edits).map_err(|error| {
        match error {
            PlanError::NoValues => format!(
                "{error}; get its values with lpm env pull, or store one with lpm env set KEY"
            ),
            error => error.to_string(),
        }
    })
}

/// Run `operation` inside the values lock as an overrides command: on
/// macOS, its one approval prompt says it's for the personal overrides.
fn in_overrides_lock<T>(
    operation: impl FnOnce(&VaultStorageDirectory) -> Result<T, String>,
) -> Result<T, String> {
    #[cfg(target_os = "macos")]
    {
        crate::macos_keychain::prompting_for_personal_overrides(|| {
            crate::with_project_vault_transaction(operation)
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        crate::with_project_vault_transaction(operation)
    }
}

pub(crate) fn read_all_unlocked(
    directory: &VaultStorageDirectory,
    vault_id: &str,
) -> Result<AllOverrides, String> {
    read_all_scoped_unlocked(
        directory,
        vault_id,
        crate::broker::EnvironmentScope::AllProjectEnvironments,
    )
}

pub(crate) fn read_all_scoped_unlocked(
    directory: &VaultStorageDirectory,
    vault_id: &str,
    scope: crate::broker::EnvironmentScope,
) -> Result<AllOverrides, String> {
    crate::broker::with_operation_scope(vault_id, scope, || {
        if crate::force_file_vault_backend() {
            return crate::fallback::companion::read_all_overrides_unlocked(directory, vault_id);
        }
        #[cfg(target_os = "macos")]
        {
            let _ = directory;
            crate::keychain::overrides::read_all_unlocked(vault_id)
        }
        #[cfg(not(target_os = "macos"))]
        {
            crate::fallback::companion::read_all_overrides_unlocked(directory, vault_id)
        }
    })
}

fn reported_change_validated(
    vault_id: &str,
    commit: impl FnOnce() -> Result<ChangePlan, crate::ValidatedWriteError>,
) -> Result<Change, crate::ValidatedWriteError> {
    crate::override_marker::report_access(crate::override_marker::Access::Change { vault_id })
        .map_err(crate::ValidatedWriteError::Storage)?;
    let plan = commit()?;
    Ok(Change {
        effects: plan.effects,
        activated: plan.activated,
        over_admission_target: plan.over_admission_target,
    })
}

fn in_overrides_lock_validated<T>(
    operation: impl FnOnce(&VaultStorageDirectory) -> Result<T, crate::ValidatedWriteError>,
) -> Result<T, crate::ValidatedWriteError> {
    let mut inner_err: Option<crate::ValidatedWriteError> = None;
    let outer = in_overrides_lock(|directory| match operation(directory) {
        Ok(value) => Ok(Some(value)),
        Err(error) => {
            inner_err = Some(error);
            Ok(None)
        }
    });
    match outer {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Err(inner_err.expect("inner validation error")),
        Err(error) => Err(crate::ValidatedWriteError::Storage(error)),
    }
}

fn validate_override_edits_unlocked(
    directory: &VaultStorageDirectory,
    vault_id: &str,
    edits: &[Edit],
    check: &crate::SchemaWriteCheck<'_>,
) -> Result<Option<crate::storage_transaction::VaultLockPinGuard>, crate::ValidatedWriteError> {
    let has_sets = edits.iter().any(|edit| matches!(edit, Edit::Set { .. }));
    let has_non_default_sets = edits.iter().any(|edit| {
        matches!(edit, Edit::Set { environment, .. } if environment != lpm_env::DEFAULT_ENVIRONMENT)
    });
    let needs_digest_check = check.expected_payload_digest.is_some();

    if !has_sets && !needs_digest_check {
        if let Some(verify) = check.verify_snapshot {
            verify().map_err(crate::ValidatedWriteError::SourceChanged)?;
        }
        return Ok(None);
    }

    // Without an envSchema, only non-default sets on protected projects need
    // vault values to determine whether `default` brokered bindings apply.
    let needs_full_read = check.schema.is_some()
        || (has_non_default_sets
            && !matches!(
                crate::project_protection_marker_state_for_vault_id(vault_id),
                crate::ProjectMarkerProtection::Unprotected
            ));

    if !needs_full_read {
        let Some(expected) = check.expected_payload_digest else {
            if let Some(verify) = check.verify_snapshot {
                verify().map_err(crate::ValidatedWriteError::SourceChanged)?;
            }
            return Ok(None);
        };
        let gen_before = crate::storage_transaction::vault_lock_release_generation();
        let mut actual = crate::vault_payload_digest_unlocked(directory, vault_id)
            .map_err(crate::ValidatedWriteError::Storage)?;
        let pin = crate::storage_transaction::enter_vault_lock_pin();
        if crate::storage_transaction::vault_lock_release_generation() != gen_before {
            #[cfg(target_os = "macos")]
            if !crate::force_file_vault_backend() {
                crate::keychain::recover_project_transaction_unlocked()
                    .map_err(crate::ValidatedWriteError::Storage)?;
            }
            let now_protected = !matches!(
                crate::project_protection_marker_state_for_vault_id(vault_id),
                crate::ProjectMarkerProtection::Unprotected
            );
            if has_non_default_sets && now_protected {
                let stored = crate::read_all_run_environments_unlocked(directory, vault_id)
                    .map_err(crate::ValidatedWriteError::Storage)?;
                if stored.values_projected {
                    return Err(crate::ValidatedWriteError::Storage(
                        crate::broker::format_env_broker_error(&crate::broker::BrokerError::new(
                            crate::broker::BrokerErrorCode::ScopeDenied,
                            "refusing to validate personal overrides against a projected partial view; approve all environment classes in LPM Vault",
                        )),
                    ));
                }
                if expected != stored.payload_digest {
                    return Err(crate::ValidatedWriteError::PayloadChanged(
                        "stored vault values changed before saving; retry the command".to_owned(),
                    ));
                }
                if let Some(verify) = check.verify_snapshot {
                    verify().map_err(crate::ValidatedWriteError::SourceChanged)?;
                }
                crate::check_override_edits_against_effective_brokered(
                    &stored.brokered,
                    edits,
                    stored.values.as_ref(),
                )
                .map_err(crate::ValidatedWriteError::Storage)?;
                return Ok(Some(pin));
            }
            actual = crate::vault_payload_digest_unlocked(directory, vault_id)
                .map_err(crate::ValidatedWriteError::Storage)?;
        }
        if expected != actual {
            return Err(crate::ValidatedWriteError::PayloadChanged(
                "stored vault values changed before saving; retry the command".to_owned(),
            ));
        }
        if let Some(verify) = check.verify_snapshot {
            verify().map_err(crate::ValidatedWriteError::SourceChanged)?;
        }
        return Ok(Some(pin));
    }

    let gen_before = crate::storage_transaction::vault_lock_release_generation();
    let mut stored = crate::read_all_run_environments_unlocked(directory, vault_id)
        .map_err(crate::ValidatedWriteError::Storage)?;
    let pin = crate::storage_transaction::enter_vault_lock_pin();
    if crate::storage_transaction::vault_lock_release_generation() != gen_before {
        #[cfg(target_os = "macos")]
        if !crate::force_file_vault_backend() {
            crate::keychain::recover_project_transaction_unlocked()
                .map_err(crate::ValidatedWriteError::Storage)?;
        }
        stored = crate::read_all_run_environments_unlocked(directory, vault_id)
            .map_err(crate::ValidatedWriteError::Storage)?;
    }

    if (check.schema.is_some() || check.expected_payload_digest.is_some())
        && stored.values_projected
    {
        return Err(crate::ValidatedWriteError::Storage(
            crate::broker::format_env_broker_error(&crate::broker::BrokerError::new(
                crate::broker::BrokerErrorCode::ScopeDenied,
                "refusing to validate personal overrides against a projected partial view; approve all environment classes in LPM Vault",
            )),
        ));
    }

    if let Some(expected) = check.expected_payload_digest
        && expected != stored.payload_digest
    {
        return Err(crate::ValidatedWriteError::PayloadChanged(
            "stored vault values changed before saving; retry the command".to_owned(),
        ));
    }

    if let Some(verify) = check.verify_snapshot {
        verify().map_err(crate::ValidatedWriteError::SourceChanged)?;
    }

    if !has_sets {
        return Ok(Some(pin));
    }

    crate::check_override_edits_against_effective_brokered(
        &stored.brokered,
        edits,
        stored.values.as_ref(),
    )
    .map_err(crate::ValidatedWriteError::Storage)?;

    let Some(schema) = check.schema else {
        return Ok(Some(pin));
    };

    let default_brokered =
        crate::brokered_keys_for_env(&stored.brokered, lpm_env::DEFAULT_ENVIRONMENT)
            .map_err(crate::ValidatedWriteError::Storage)?;

    let mut touched_by_env: BTreeMap<&str, Vec<&Edit>> = BTreeMap::new();
    for edit in edits {
        if let Edit::Set { environment, .. } = edit {
            touched_by_env
                .entry(environment.as_str())
                .or_default()
                .push(edit);
        }
    }

    let validator = lpm_env::EnvValidator::new(schema);
    let default_env = stored
        .values
        .as_ref()
        .and_then(|envs| envs.get(lpm_env::DEFAULT_ENVIRONMENT));
    let empty_overrides = PersonalOverrides::default();
    for (env, env_edits) in touched_by_env {
        let env_brokered = crate::brokered_keys_for_env(&stored.brokered, env)
            .map_err(crate::ValidatedWriteError::Storage)?;
        let current = stored.overrides.get(env).unwrap_or(&empty_overrides);
        let mut candidate_set = crate::ZeroizingSecretMap(current.set.clone());
        let mut candidate_unset = current.unset.clone();
        let mut touched_keys = std::collections::BTreeSet::new();
        for edit in env_edits {
            if let Edit::Set { key, value, .. } = edit {
                candidate_unset.retain(|u| u != key);
                if let Some(mut old) = candidate_set.0.insert(key.clone(), (**value).clone()) {
                    use zeroize::Zeroize as _;
                    old.zeroize();
                }
                touched_keys.insert(key.clone());
            }
        }
        let current_layer = lpm_env::PersonalOverrideLayer {
            set: &current.set,
            unset: &current.unset,
        };
        let candidate_layer = lpm_env::PersonalOverrideLayer {
            set: &candidate_set.0,
            unset: &candidate_unset,
        };
        let own_env = stored.values.as_ref().and_then(|envs| envs.get(env));
        let preview = lpm_env::preview_override_write_env(
            &validator,
            env,
            own_env,
            default_env,
            current_layer,
            candidate_layer,
            &touched_keys,
            &env_brokered,
            &default_brokered,
            lpm_env::EnvStage::Runtime,
            None,
        )
        .map_err(|conflict| crate::ValidatedWriteError::Storage(conflict.to_string()))?;
        drop(candidate_set);
        if let Some(shadowed) = preview.shadowed_brokered.first() {
            return Err(crate::ValidatedWriteError::Storage(
                crate::format_converted_key_refusal(env, shadowed),
            ));
        }
        if !preview.blocking.is_empty() {
            return Err(crate::ValidatedWriteError::Validation(Box::new(preview)));
        }
    }
    Ok(Some(pin))
}

fn change_with_schema_unlocked(
    directory: &VaultStorageDirectory,
    vault_id: &str,
    edits: &[Edit],
    expect: Expect<'_>,
    check: &crate::SchemaWriteCheck<'_>,
) -> Result<ChangePlan, crate::ValidatedWriteError> {
    let _pin = validate_override_edits_unlocked(directory, vault_id, edits, check)?;
    change_unlocked(directory, vault_id, edits, expect).map_err(crate::ValidatedWriteError::Storage)
}

fn check_unlocked(
    directory: &VaultStorageDirectory,
    vault_id: &str,
    edits: &[Edit],
    brokered_set_keys: Option<(&str, &[&str])>,
) -> Result<(), String> {
    crate::broker::with_operation_scope(
        vault_id,
        crate::broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if crate::force_file_vault_backend() {
                crate::fallback::companion::check_overrides_unlocked(
                    directory,
                    vault_id,
                    edits,
                    brokered_set_keys,
                )?;
            } else {
                #[cfg(target_os = "macos")]
                {
                    crate::keychain::overrides::check_unlocked(vault_id, edits, brokered_set_keys)?;
                }
                #[cfg(not(target_os = "macos"))]
                {
                    crate::fallback::companion::check_overrides_unlocked(
                        directory,
                        vault_id,
                        edits,
                        brokered_set_keys,
                    )?;
                }
            }
            Ok(())
        },
    )
}

fn change_unlocked(
    directory: &VaultStorageDirectory,
    vault_id: &str,
    edits: &[Edit],
    expect: Expect<'_>,
) -> Result<ChangePlan, String> {
    crate::broker::with_operation_scope(
        vault_id,
        crate::broker::EnvironmentScope::AllProjectEnvironments,
        || {
            let result = if crate::force_file_vault_backend() {
                crate::fallback::companion::change_overrides_unlocked(
                    directory, vault_id, edits, expect,
                )
            } else {
                #[cfg(target_os = "macos")]
                {
                    let _ = directory;
                    crate::keychain::overrides::change_unlocked(vault_id, edits, expect)
                }
                #[cfg(not(target_os = "macos"))]
                {
                    crate::fallback::companion::change_overrides_unlocked(
                        directory, vault_id, edits, expect,
                    )
                }
            };
            match result {
                Ok((plan, mutated)) => {
                    if mutated {
                        let is_protected = crate::broker::was_vault_protected_in_scope(vault_id)
                            || crate::companion::known_gate(vault_id).is_some_and(|gate| {
                                crate::companion::protection::is_protected_marker(gate.marker())
                            });
                        crate::broker::notify_project_changed(
                            vault_id,
                            crate::broker::EnvironmentScope::AllProjectEnvironments,
                            is_protected,
                        );
                    }
                    Ok(plan)
                }
                Err(error) => Err(error),
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fallback::tests::{force_file_vault, with_temp_vault_home};
    use crate::history::{Action, Source};

    fn store_value_and_override(dir: &Path) {
        crate::set(dir, &[("A", "1")], &Source::new(Action::Set)).expect("a value");
        change(
            dir,
            &[Edit::Set {
                environment: "default".to_owned(),
                key: "A".to_owned(),
                value: zeroize::Zeroizing::new("mine".to_owned()),
            }],
        )
        .expect("an override");
    }

    #[test]
    fn every_read_and_override_command_in_a_folder_without_an_env_project_reports_the_folder() {
        use crate::override_marker::{Reported, reporting_to};
        let folder = tempfile::tempdir().expect("folder");
        let dir = folder.path();
        let remove = [Edit::Remove {
            environment: "default".to_owned(),
            key: "A".to_owned(),
        }];
        let commands: [(&str, &dyn Fn()); 7] = [
            ("run", &|| {
                let read = crate::try_get_run_environment(dir, None).expect("run");
                assert!(read.values.is_empty());
            }),
            ("check", &|| {
                let read = crate::try_get_all_run_environments(dir).expect("check");
                assert!(read.values.is_empty());
            }),
            ("list", &|| assert!(read_all(dir).expect("list").is_empty())),
            ("clear", &|| {
                assert!(review_all(dir).expect("review").is_none())
            }),
            ("remove", &|| {
                drop(change(dir, &remove).expect("nothing to remove"))
            }),
            ("set", &|| {
                assert_eq!(
                    check_before_values(dir, "default", &["A"]).map(drop),
                    Err(NO_PROJECT.to_owned())
                );
            }),
            ("repair", &|| {
                assert!(crate::review_companion_data(dir).expect("review").is_none());
            }),
        ];
        for (command, run) in commands {
            let marker = tempfile::tempdir().expect("marker");
            reporting_to(vec![marker.path().to_owned()], run);
            let reported: Vec<_> = std::fs::read_dir(marker.path())
                .expect("list")
                .map(|entry| {
                    Reported::of_entry(&entry.expect("entry").file_name().to_string_lossy())
                })
                .collect();
            assert_eq!(reported, [Some(Reported::NoProject)], "{command}");
        }
    }

    #[test]
    fn a_reviewed_removal_reads_the_overrides_once_in_its_lock() {
        use crate::fallback::companion::OVERRIDES_RECORD_READS;

        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            store_value_and_override(&dir);
            let reviewed = review_all(&dir).expect("review").expect("a project");
            OVERRIDES_RECORD_READS.with(|reads| reads.set(0));

            remove_reviewed(&dir, &reviewed, &[("default".to_owned(), "A".to_owned())])
                .expect("removed");

            assert_eq!(OVERRIDES_RECORD_READS.with(std::cell::Cell::get), 1);
            assert!(read_all(&dir).expect("read").is_empty());
        });
    }

    #[test]
    fn a_reviewed_removal_is_refused_once_what_it_removes_changed() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            store_value_and_override(&dir);
            let reviewed = review_all(&dir).expect("review").expect("a project");
            change(
                &dir,
                &[
                    Edit::Unset {
                        environment: "default".to_owned(),
                        key: "A".to_owned(),
                    },
                    Edit::Set {
                        environment: "default".to_owned(),
                        key: "B".to_owned(),
                        value: zeroize::Zeroizing::new("added".to_owned()),
                    },
                ],
            )
            .expect("another command changes A");

            let refused =
                remove_reviewed(&dir, &reviewed, &[("default".to_owned(), "A".to_owned())])
                    .expect_err("A changed since the review");

            assert!(refused.contains("changed while it asked"), "{refused}");
            let now = read_all(&dir).expect("read");
            assert_eq!(now["default"].unset, ["A"]);
            assert_eq!(now["default"].set["B"], "added");
        });
    }

    #[test]
    fn a_reviewed_change_is_refused_once_the_directory_names_another_project() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            store_value_and_override(&dir);
            let reviewed = review_all(&dir).expect("review").expect("a project");
            assert!(reviewed.overrides.contains_key("default"));
            let manifest = dir.join("lpm.json");
            let reviewed_manifest = std::fs::read(&manifest).expect("the reviewed project");
            std::fs::write(&manifest, r#"{"vault":"another-project"}"#)
                .expect("another project takes the folder");
            store_value_and_override(&dir);

            let refused =
                remove_reviewed(&dir, &reviewed, &[("default".to_owned(), "A".to_owned())])
                    .expect_err("the review read another project");

            assert!(refused.contains("nothing was changed"), "{refused}");
            assert_eq!(read_all(&dir).expect("read")["default"].set["A"], "mine");
            std::fs::write(&manifest, reviewed_manifest).expect("the reviewed project returns");
            assert_eq!(
                read_all(&dir).expect("read")["default"].set["A"],
                "mine",
                "the reviewed project keeps its override too"
            );
        });
    }

    #[test]
    fn purge_removes_matching_keys_and_value_aliases_and_cleans_empty_record() {
        with_temp_vault_home(|home| {
            force_file_vault();
            let dir = home.join("project");
            std::fs::create_dir_all(&dir).expect("project dir");
            crate::set(&dir, &[("DB_URL", "v0")], &Source::new(Action::Set)).expect("base value");
            change(
                &dir,
                &[
                    Edit::Set {
                        environment: "default".to_owned(),
                        key: "DB_URL".to_owned(),
                        value: zeroize::Zeroizing::new("secret-login".to_owned()),
                    },
                    Edit::Set {
                        environment: "default".to_owned(),
                        key: "DIRECT_URL".to_owned(),
                        value: zeroize::Zeroizing::new("secret-login".to_owned()),
                    },
                    Edit::Set {
                        environment: "default".to_owned(),
                        key: "KEEP".to_owned(),
                        value: zeroize::Zeroizing::new("other".to_owned()),
                    },
                ],
            )
            .expect("seed overrides");

            let purged = purge(&dir, &[], &["DB_URL"], &["secret-login"], &[]).expect("purge");
            assert_eq!(
                purged.effects,
                vec![Effect::Purged {
                    removed: vec![
                        ("default".to_owned(), "DB_URL".to_owned()),
                        ("default".to_owned(), "DIRECT_URL".to_owned()),
                    ],
                }]
            );
            let remaining = read_all(&dir).expect("read remaining");
            assert_eq!(remaining["default"].set.len(), 1);
            assert_eq!(remaining["default"].set["KEEP"], "other");

            let purged_last = purge(&dir, &["default"], &["KEEP"], &[], &[]).expect("purge last");
            assert_eq!(
                purged_last.effects,
                vec![Effect::Purged {
                    removed: vec![("default".to_owned(), "KEEP".to_owned())],
                }]
            );
            assert!(read_all(&dir).expect("empty after last purge").is_empty());
        });
    }
}
