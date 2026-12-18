//! Personal overrides in the macOS Keychain: every environment's, read after
//! the Apply gate, and a batch of changes the engine plans and the
//! transaction journal commits, so the record takes the values item's
//! verified approval.

use std::collections::BTreeMap;

use crate::companion::account::record_account;
use crate::companion::gate::{Operation, ProjectGate};
use crate::companion::lifecycle::LifecycleStore as _;
use crate::companion::overrides::change::{ChangePlan, Edit, Inventory, InventoryNeed};
use crate::companion::overrides::{self, OVERRIDES_KIND};
use crate::macos_keychain::ClaimedAccess;
use crate::overrides::Expect;

use super::companion_gate::{
    KeychainCompanion, authorize, contradictory_record, read_overrides_record,
    values_demand_approval,
};
use super::{ListedStorage, ProjectStorage};

pub(crate) fn read_all_unlocked(vault_id: &str) -> Result<crate::overrides::AllOverrides, String> {
    read_all_with_storage(&mut super::KeychainProjectStorage, vault_id)
}

pub(super) fn read_all_with_storage(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<crate::overrides::AllOverrides, String> {
    super::validate_vault_id(vault_id)?;
    let gate = authorize(storage, vault_id, Operation::ReadApplyingOverrides)?;
    let is_protected = crate::companion::protection::is_protected_marker(gate.marker())
        || !matches!(
            super::companion_gate::has_unlisted_protection_or_brokered(storage, vault_id),
            Ok(false)
        );
    // Overrides live beside values: a project without them has none.
    let Some(protected_values) = values_demand_approval(storage, vault_id)? else {
        return Ok((BTreeMap::new(), None, is_protected));
    };
    let record = read_overrides_record(storage, vault_id, protected_values)?;
    let overrides = overrides::evaluate_all(
        &gate,
        vault_id,
        record.as_ref().map(|bytes| bytes.as_slice()),
    )
    .map_err(crate::companion::damaged)?;
    Ok((
        overrides,
        record.map(|record| crate::OverridesIdentity::of(&record)),
        is_protected,
    ))
}

/// Refuse what `edits` to `vault_id`'s overrides are refused for whatever
/// their values: an interrupted step that can't be finished, a gate that
/// refuses writes, no values, which overrides need, or a record whose
/// approval attributes contradict each other. It reads only the marker and
/// attributes; only finishing an interrupted step first can ask for approval.
pub(crate) fn check_unlocked(
    vault_id: &str,
    edits: &[Edit],
    brokered_set_keys: Option<(&str, &[&str])>,
) -> Result<(), String> {
    check_with_storage(
        &mut super::KeychainProjectStorage,
        vault_id,
        edits,
        brokered_set_keys,
    )
}

pub(super) fn check_with_storage(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    edits: &[Edit],
    brokered_set_keys: Option<(&str, &[&str])>,
) -> Result<(), String> {
    super::validate_vault_id(vault_id)?;
    let mut listed = ListedStorage::new(storage);
    let gate = crate::companion::authorize(
        &mut KeychainCompanion(&mut listed),
        vault_id,
        Operation::Write,
    )?;
    // Whether values exist is all it needs, which their attributes say;
    // the change verifies their approval when it reads.
    match listed.claimed_access(vault_id)? {
        None => crate::overrides::plan_without_values(&gate, edits, Expect::Nothing).map(drop),
        Some(ClaimedAccess::Contradictory) => Err(crate::companion::damaged(
            crate::companion::gate::Damage::Access(
                super::companion_gate::CONTRADICTORY_VALUES.to_owned(),
            ),
        )),
        Some(values_access) => {
            if let Some(ClaimedAccess::Contradictory) =
                listed.claimed_access(&record_account(OVERRIDES_KIND, vault_id, None))?
            {
                return Err(contradictory_record());
            }
            if let Some((environment, keys)) = brokered_set_keys
                && !keys.is_empty()
            {
                let brokered = super::companion_gate::read_keychain_brokered(
                    &mut listed,
                    gate.marker(),
                    vault_id,
                    Some(values_access),
                );
                crate::check_keys_against_brokered(&brokered, environment, keys)?;
            }
            Ok(())
        }
    }
}

pub(crate) fn change_unlocked(
    vault_id: &str,
    edits: &[Edit],
    expect: Expect<'_>,
) -> Result<(ChangePlan, bool), String> {
    change_with_storage(&mut super::KeychainProjectStorage, vault_id, edits, expect)
}

/// Plan and commit `edits` through one listing of the service: the gate,
/// the inventory a plan asks for and the commit's own check all read it.
pub(super) fn change_with_storage(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    edits: &[Edit],
    expect: Expect<'_>,
) -> Result<(ChangePlan, bool), String> {
    super::validate_vault_id(vault_id)?;
    let gen_before = crate::storage_transaction::vault_lock_release_generation();
    let mut listed = ListedStorage::new(storage);
    let mut plan = plan_listed(&mut listed, vault_id, edits, expect)?;
    let _pin = crate::storage_transaction::enter_vault_lock_pin();
    if crate::storage_transaction::vault_lock_release_generation() != gen_before {
        super::recover_project_transaction(storage)?;
        listed = ListedStorage::new(storage);
        plan = plan_listed(&mut listed, vault_id, edits, expect)?;
    }
    if edits.iter().any(|edit| matches!(edit, Edit::Set { .. })) {
        let values_access = if crate::companion::protection::is_protected_marker(plan.gate.marker())
        {
            listed.claimed_access(vault_id)?
        } else {
            None
        };
        let brokered = super::companion_gate::read_keychain_brokered(
            &mut listed,
            plan.gate.marker(),
            vault_id,
            values_access,
        );
        let has_non_default_sets = edits.iter().any(|edit| {
            matches!(edit, Edit::Set { environment, .. } if environment != lpm_env::DEFAULT_ENVIRONMENT)
        });
        if has_non_default_sets && brokered.is_present() {
            let raw_values =
                super::companion_gate::read_values_excluding_overrides(&mut listed, vault_id)?;
            let (values_projected, _) = crate::broker::take_current_scope_values_projection();
            if values_projected {
                return Err(crate::broker::format_env_broker_error(
                    &crate::broker::BrokerError::new(
                        crate::broker::BrokerErrorCode::ScopeDenied,
                        "refusing to validate personal overrides against a projected partial view; approve all environment classes in LPM Vault",
                    ),
                ));
            }
            let values_map = raw_values
                .map(|text| {
                    crate::selected_environment::parse_all_exact(&text)
                        .map_err(|error| format!("vault keychain data is not valid JSON: {error}"))
                })
                .transpose()?
                .map(crate::ZeroizingEnvironments);
            crate::check_override_edits_against_effective_brokered(
                &brokered,
                edits,
                values_map.as_ref().map(|z| &z.0),
            )?;
        } else {
            crate::check_override_edits_against_brokered(&brokered, edits)?;
        }
    }
    let mutations = std::mem::take(&mut plan.mutations);
    let mutated = !mutations.is_empty();
    if mutated {
        if let Err(error) = KeychainCompanion(&mut listed).commit(mutations) {
            crate::companion::forget(vault_id);
            return Err(error);
        }
        crate::companion::remember(vault_id, &plan.gate);
    }
    Ok((plan, mutated))
}

/// Whether a change may write the project's overrides, and what it needs to.
enum Writable {
    WithoutValues(ProjectGate),
    WithValues {
        gate: ProjectGate,
        protected_values: bool,
    },
}

fn writable<S: ProjectStorage>(
    listed: &mut ListedStorage<'_, S>,
    vault_id: &str,
) -> Result<Writable, String> {
    let gate = crate::companion::authorize(
        &mut KeychainCompanion(&mut *listed),
        vault_id,
        Operation::Write,
    )?;
    super::companion_gate::note_authorized_gate(vault_id, &gate, Operation::Write);
    Ok(match values_demand_approval(listed, vault_id)? {
        None => Writable::WithoutValues(gate),
        Some(protected_values) => Writable::WithValues {
            gate,
            protected_values,
        },
    })
}

/// Plan `edits` without committing them, through `listed`, which a values
/// write that commits them in its own transaction goes on to use.
pub(super) fn plan_listed<S: ProjectStorage>(
    listed: &mut ListedStorage<'_, S>,
    vault_id: &str,
    edits: &[Edit],
    expect: Expect<'_>,
) -> Result<ChangePlan, String> {
    let (gate, protected_values) = match writable(listed, vault_id)? {
        Writable::WithoutValues(gate) => {
            return crate::overrides::plan_without_values(&gate, edits, expect);
        }
        Writable::WithValues {
            gate,
            protected_values,
        } => (gate, protected_values),
    };
    let record = read_overrides_record(listed, vault_id, protected_values)?;
    if crate::broker::take_current_scope_overrides_projection() {
        return Err(crate::broker::format_env_broker_error(
            &crate::broker::BrokerError::new(
                crate::broker::BrokerErrorCode::ScopeDenied,
                "refusing to read-modify-write personal overrides from a projected partial view; approve all environment classes in LPM Vault",
            ),
        ));
    }
    crate::overrides::plan(
        vault_id,
        &gate,
        record.as_ref().map(|bytes| bytes.as_slice()),
        edits,
        expect,
        |need| {
            let names = listed.account_names()?;
            let names = names.iter().map(String::as_str);
            Ok(match need {
                InventoryNeed::Project => Inventory::project_from_names(vault_id, names),
                InventoryNeed::ProjectAndService => Inventory::from_names(vault_id, names),
            })
        },
    )
}
