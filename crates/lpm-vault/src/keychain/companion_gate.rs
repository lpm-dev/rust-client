//! Companion storage on the macOS Keychain: the gate, lifecycle resume
//! through the transaction journal, and the read that applies personal
//! overrides.

use crate::companion::account::{CompanionAccount, marker_account, record_account};
use crate::companion::gate::{Damage, Operation, ProjectGate};
use crate::companion::lifecycle::{LifecycleStore, Mutation};
use crate::companion::overrides::OVERRIDES_KIND;
use crate::companion::{CompanionBackend, damaged};
use crate::macos_keychain::{ClaimedAccess, ProbeOutcome};

use super::{
    PROJECT_INDEX_MARKER_ACCOUNT, ProjectStorage, ProjectStorageMutation,
    apply_project_transaction_after_recovery,
};

pub(super) struct KeychainCompanion<'storage, S: ProjectStorage>(pub(super) &'storage mut S);

impl<S: ProjectStorage> LifecycleStore for KeychainCompanion<'_, S> {
    fn read(&mut self, account: &CompanionAccount) -> Result<Option<Vec<u8>>, String> {
        self.0.read(&account.name())
    }

    fn commit(&mut self, mutations: Vec<Mutation>) -> Result<(), String> {
        apply_project_transaction_after_recovery(
            self.0,
            mutations.into_iter().map(storage_mutation).collect(),
        )
    }
}

impl<S: ProjectStorage> CompanionBackend for KeychainCompanion<'_, S> {
    /// Never read with less approval than the values demand.
    fn read_overrides_beside_values(
        &mut self,
        vault_id: &str,
    ) -> Result<Option<crate::companion::Checked>, String> {
        use crate::companion::Checked;
        let Some(protected) = values_demand_approval(self.0, vault_id)? else {
            return Ok(None);
        };
        Ok(Some(
            read_overrides_record(self.0, vault_id, protected)?
                .map_or(Checked::Absent, Checked::Present),
        ))
    }

    /// Never read `protection` with less approval than the values demand.
    fn read_protection_beside_values(
        &mut self,
        vault_id: &str,
    ) -> Result<Option<crate::companion::Checked>, String> {
        use crate::companion::Checked;
        let Some(protected) = values_demand_approval(self.0, vault_id)? else {
            return Ok(None);
        };
        Ok(Some(
            read_record_following_values(
                self.0,
                vault_id,
                crate::companion::protection::PROTECTION_KIND,
                "secret protection record",
                CONTRADICTORY_PROTECTION,
                protected,
            )?
            .map_or(Checked::Absent, Checked::Present),
        ))
    }

    /// Never read `brokered` with less approval than the values demand.
    fn read_brokered_beside_values(
        &mut self,
        vault_id: &str,
    ) -> Result<Option<crate::companion::Checked>, String> {
        use crate::companion::Checked;
        let Some(protected) = values_demand_approval(self.0, vault_id)? else {
            return Ok(None);
        };
        Ok(Some(
            read_record_following_values(
                self.0,
                vault_id,
                crate::companion::protection::BROKERED_KIND,
                "brokered key mirror",
                CONTRADICTORY_BROKERED,
                protected,
            )?
            .map_or(Checked::Absent, Checked::Present),
        ))
    }

    fn inventory(&mut self, vault_id: &str) -> Result<Vec<CompanionAccount>, String> {
        let encoded = lpm_env_companion::account::encode_vault_id(vault_id);
        Ok(self
            .0
            .account_names_containing(&encoded)?
            .iter()
            .filter_map(|name| CompanionAccount::parse(name))
            .filter(|account| {
                account.vault_id() == vault_id
                    && !matches!(account, CompanionAccount::Marker { .. })
            })
            .collect())
    }
}

pub(super) fn storage_mutation(mutation: Mutation) -> ProjectStorageMutation {
    match mutation {
        Mutation::Write { account, value } => ProjectStorageMutation::Write {
            account: account.name(),
            value,
        },
        Mutation::Delete { account } => ProjectStorageMutation::delete(account.name()),
    }
}

pub(super) fn note_authorized_gate(vault_id: &str, gate: &ProjectGate, operation: Operation) {
    if matches!(operation, Operation::Write) {
        let marker_state = match gate.marker() {
            Some(marker) => match marker.encode() {
                Ok(bytes) => crate::broker::ExistingMarkerState::Present(bytes),
                Err(_) => crate::broker::ExistingMarkerState::Unknown,
            },
            None => crate::broker::ExistingMarkerState::Absent,
        };
        crate::broker::note_current_scope_marker(vault_id, marker_state);
    }
    if crate::companion::protection::is_protected_marker(gate.marker())
        || crate::companion::brokered::is_brokered_marker(gate.marker())
    {
        crate::broker::mark_current_scope_protected(vault_id);
    }
}

pub(super) fn authorize(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    operation: Operation,
) -> Result<ProjectGate, String> {
    let gate = crate::companion::authorize(
        &mut KeychainCompanion(&mut super::ListedStorage::new(storage)),
        vault_id,
        operation,
    )?;
    note_authorized_gate(vault_id, &gate, operation);
    Ok(gate)
}

/// The values item's bytes and the personal overrides record, read in one
/// lock scope on one thread, so one approval covers both, with the gate that
/// decides what the record means.
pub(super) struct RunRead {
    pub(super) values: Option<zeroize::Zeroizing<Vec<u8>>>,
    pub(super) gate: ProjectGate,
    pub(super) overrides_record: Option<zeroize::Zeroizing<Vec<u8>>>,
    pub(super) protection: crate::EffectiveProtection,
    pub(super) brokered: crate::EffectiveBrokered,
    pub(super) values_blob_projected: bool,
    pub(super) values_projected: bool,
    pub(super) cross_class_tainted_keys: std::collections::BTreeSet<(String, String)>,
}

impl RunRead {
    pub(super) fn effective_protection(&self, _vault_id: &str) -> crate::EffectiveProtection {
        self.protection.clone()
    }

    pub(super) fn brokered(&self) -> &crate::EffectiveBrokered {
        &self.brokered
    }
    /// `environment`'s personal overrides for a run. A project without
    /// values has none: overrides live beside values, and a record left
    /// without them is one LPM Vault collects, never applies.
    pub(super) fn overrides(
        &self,
        vault_id: &str,
        environment: &str,
    ) -> Result<crate::PersonalOverrides, String> {
        if self.values.is_none() {
            return Ok(crate::PersonalOverrides::default());
        }
        crate::companion::overrides::evaluate(
            &self.gate,
            vault_id,
            environment,
            self.overrides_record.as_ref().map(|bytes| bytes.as_slice()),
        )
        .map_err(damaged)
    }

    /// The values item's payload as text, wiped when dropped.
    pub(super) fn into_values_text(self) -> Result<Option<zeroize::Zeroizing<String>>, String> {
        self.values
            .map(|mut bytes| {
                crate::zeroizing_text(std::mem::take(&mut *bytes))
                    .map_err(|_| "vault keychain data is not valid UTF-8".to_owned())
            })
            .transpose()
    }

    /// Every environment's personal overrides for a run, as
    /// [`overrides`](Self::overrides) gives one environment's.
    pub(super) fn all_overrides(
        &self,
        vault_id: &str,
    ) -> Result<std::collections::BTreeMap<String, crate::PersonalOverrides>, String> {
        if self.values.is_none() {
            return Ok(std::collections::BTreeMap::new());
        }
        crate::companion::overrides::evaluate_all(
            &self.gate,
            vault_id,
            self.overrides_record.as_ref().map(|bytes| bytes.as_slice()),
        )
        .map_err(damaged)
    }
}

/// Why the values item damages a project's access, when its approval
/// attributes contradict each other.
pub(super) const CONTRADICTORY_VALUES: &str =
    "the values' approval attributes contradict each other";

/// Why an approval couldn't be verified while the Keychain is locked.
pub(super) const APPROVAL_UNCONFIRMED: &str = "the macOS Keychain is unavailable, so env approval couldn't be confirmed; retry once the Mac is unlocked";

/// Why the overrides record damages a project's access, when its approval
/// attributes contradict each other.
pub(super) const CONTRADICTORY_RECORD: &str =
    "the personal overrides' approval attributes contradict each other";

/// Why the protection record damages a project's access, when its approval
/// attributes contradict each other.
pub(super) const CONTRADICTORY_PROTECTION: &str =
    "the secret protection record's approval attributes contradict each other";

/// Why the brokered mirror damages a project's access, when its approval
/// attributes contradict each other.
pub(super) const CONTRADICTORY_BROKERED: &str =
    "the brokered key mirror's approval attributes contradict each other";

pub(super) fn contradictory_record() -> String {
    damaged(Damage::Access(CONTRADICTORY_RECORD.to_owned()))
}

/// The values item's bytes, wiped when dropped, with the approval they claim.
type ValuesRead = (zeroize::Zeroizing<Vec<u8>>, ClaimedAccess);

/// The values item's bytes with the approval they claim, read in one call.
/// Approval attributes that contradict each other damage the project's
/// access, which refuses every read.
fn read_values(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<Option<ValuesRead>, String> {
    match storage.read_with_access(vault_id)? {
        None => Ok(None),
        Some((bytes, access)) => {
            let bytes = zeroize::Zeroizing::new(bytes);
            if access == ClaimedAccess::Contradictory {
                return Err(damaged(Damage::Access(CONTRADICTORY_VALUES.to_owned())));
            }
            Ok(Some((bytes, access)))
        }
    }
}

pub(super) type ValuesPayloadWithAccess = (zeroize::Zeroizing<String>, ClaimedAccess);

/// The values item's payload for a read that excludes personal overrides,
/// wiped when dropped, together with its authorized gate and claimed access.
/// Adds zero extra Keychain reads beyond `read_values_excluding_overrides`.
pub(super) fn read_values_excluding_overrides_with_gate(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<(ProjectGate, Option<ValuesPayloadWithAccess>), String> {
    let gate = authorize(storage, vault_id, Operation::ReadExcludingOverrides)?;
    let values = read_values(storage, vault_id)?
        .map(|(mut bytes, access)| {
            let text = crate::zeroizing_text(std::mem::take(&mut *bytes))
                .map_err(|_| "vault keychain data is not UTF-8".to_owned())?;
            Ok::<_, String>((text, access))
        })
        .transpose()?;
    Ok((gate, values))
}

/// The values item's payload for a read that excludes personal overrides,
/// wiped when dropped. Does not read protection or brokered companion records.
pub(super) fn read_values_excluding_overrides(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<Option<zeroize::Zeroizing<String>>, String> {
    let (_, values) = read_values_excluding_overrides_with_gate(storage, vault_id)?;
    Ok(values.map(|(text, _)| text))
}

fn marker_declares_brokered(marker: Option<&crate::companion::marker::Marker>) -> bool {
    marker.is_some_and(|marker| {
        marker
            .feature(crate::companion::brokered::BROKERED_FEATURE)
            .is_some()
            || marker
                .feature(crate::companion::protection::PROTECTION_FEATURE)
                .is_some_and(|entry| {
                    entry
                        .kinds
                        .iter()
                        .any(|kind| kind == crate::companion::protection::BROKERED_KIND)
                })
    })
}

struct BatchedProtectionInputs<'a> {
    values_access: Option<ClaimedAccess>,
    prot_account: &'a str,
    brokered_account: Option<&'a str>,
    prot_read: crate::macos_keychain::KeychainItemWithAccess,
    brokered_read: Option<crate::macos_keychain::KeychainItemWithAccess>,
}

fn evaluate_batched_protection_and_brokered(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    gate: &ProjectGate,
    inputs: BatchedProtectionInputs<'_>,
) -> Result<(crate::EffectiveProtection, crate::EffectiveBrokered), String> {
    let BatchedProtectionInputs {
        values_access,
        prot_account,
        brokered_account,
        prot_read,
        brokered_read,
    } = inputs;
    let prot_record = match prot_read {
        None => None,
        Some((bytes, access)) => {
            match access {
                ClaimedAccess::Contradictory => {
                    return Err(damaged(Damage::Access(CONTRADICTORY_PROTECTION.to_owned())));
                }
                ClaimedAccess::Automatic
                    if values_access == Some(ClaimedAccess::RequireApproval) =>
                {
                    match_values_approval(storage, vault_id, prot_account)?;
                }
                ClaimedAccess::Automatic | ClaimedAccess::RequireApproval => {}
            }
            Some(bytes)
        }
    };
    let protection = crate::companion::protection::evaluate(
        vault_id,
        gate,
        prot_record.as_ref().map(|bytes| bytes.as_slice()),
    );

    let owned_brokered_account;
    let brokered_acct = match brokered_account {
        Some(acct) => acct,
        None => {
            owned_brokered_account =
                record_account(crate::companion::protection::BROKERED_KIND, vault_id, None);
            &owned_brokered_account
        }
    };
    let brokered = match brokered_read {
        None => {
            // Marker did not declare brokered: check non-interactively that no
            // unlisted brokered record exists.
            match storage.entry_exists_non_interactive(brokered_acct) {
                Ok(false) => crate::EffectiveBrokered::None,
                Ok(true) => crate::EffectiveBrokered::FailClosed {
                    reason: "unlisted brokered record present without a protecting marker"
                        .to_owned(),
                },
                Err(reason) => crate::EffectiveBrokered::FailClosed { reason },
            }
        }
        Some(None) => {
            if crate::companion::brokered::is_brokered_marker(gate.marker()) {
                crate::EffectiveBrokered::FailClosed {
                    reason: "missing brokered key mirror for brokered project".to_owned(),
                }
            } else {
                crate::EffectiveBrokered::None
            }
        }
        Some(Some((bytes, access))) => {
            if access == ClaimedAccess::Contradictory {
                crate::EffectiveBrokered::FailClosed {
                    reason: "brokered mirror approval attributes contradict each other".to_owned(),
                }
            } else if access == ClaimedAccess::Automatic
                && values_access == Some(ClaimedAccess::RequireApproval)
                && let Err(reason) = match_values_approval(storage, vault_id, brokered_acct)
            {
                crate::EffectiveBrokered::FailClosed { reason }
            } else {
                crate::companion::protection::evaluate_brokered(Some(bytes.as_slice()))
            }
        }
    };
    Ok((protection, brokered))
}

pub(super) fn read_values_excluding_overrides_with_protection(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<
    (
        Option<zeroize::Zeroizing<String>>,
        crate::EffectiveProtection,
        crate::EffectiveBrokered,
    ),
    String,
> {
    let gate = authorize(storage, vault_id, Operation::ReadExcludingOverrides)?;
    let is_protected = crate::companion::protection::is_protected_marker(gate.marker());
    if !is_protected {
        let values = read_values(storage, vault_id)?;
        let values_access = values.as_ref().map(|(_, access)| *access);
        if let Some(access) = values_access {
            crate::broker::note_current_scope_values_approval(
                vault_id,
                access == ClaimedAccess::RequireApproval,
            );
        }
        let (protection, brokered) =
            read_keychain_protection_and_brokered(storage, vault_id, &gate, values_access)?;
        let text = values
            .map(|(mut bytes, _)| {
                crate::zeroizing_text(std::mem::take(&mut *bytes))
                    .map_err(|_| "vault keychain data is not UTF-8".to_owned())
            })
            .transpose()?;
        return Ok((text, protection, brokered));
    }

    // Protected project: read values, protection, and (if declared) brokered
    // in a single batched call so approval-On and locked-screen reads cost one
    // broker round trip.
    let prot_account = record_account(
        crate::companion::protection::PROTECTION_KIND,
        vault_id,
        None,
    );
    let declares_brokered = marker_declares_brokered(gate.marker());
    let brokered_account = declares_brokered
        .then(|| record_account(crate::companion::protection::BROKERED_KIND, vault_id, None));
    let mut accounts: Vec<&str> = Vec::with_capacity(if declares_brokered { 3 } else { 2 });
    accounts.push(vault_id);
    accounts.push(&prot_account);
    if let Some(brokered_acct) = brokered_account.as_deref() {
        accounts.push(brokered_acct);
    }
    let mut results = storage.read_batch_with_access(&accounts)?.into_iter();
    let values_raw = results.next().unwrap_or(None);
    let prot_raw = results.next().unwrap_or(None);
    let brokered_raw = if declares_brokered {
        Some(results.next().unwrap_or(None))
    } else {
        None
    };

    let values = match values_raw {
        None => None,
        Some((bytes, access)) => {
            if access == ClaimedAccess::Contradictory {
                return Err(damaged(Damage::Access(CONTRADICTORY_VALUES.to_owned())));
            }
            crate::broker::note_current_scope_values_approval(
                vault_id,
                access == ClaimedAccess::RequireApproval,
            );
            Some((bytes, access))
        }
    };
    let values_access = values.as_ref().map(|(_, access)| *access);
    let (protection, brokered) = evaluate_batched_protection_and_brokered(
        storage,
        vault_id,
        &gate,
        BatchedProtectionInputs {
            values_access,
            prot_account: &prot_account,
            brokered_account: brokered_account.as_deref(),
            prot_read: prot_raw,
            brokered_read: brokered_raw,
        },
    )?;
    let text = values
        .map(|(mut bytes, _)| {
            crate::zeroizing_text(std::mem::take(&mut *bytes))
                .map_err(|_| "vault keychain data is not UTF-8".to_owned())
        })
        .transpose()?;
    Ok((text, protection, brokered))
}

pub(super) fn has_unlisted_protection_or_brokered(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<bool, String> {
    let prot_account = record_account(
        crate::companion::protection::PROTECTION_KIND,
        vault_id,
        None,
    );
    if storage.entry_exists_non_interactive(&prot_account)? {
        return Ok(true);
    }
    let brokered_account =
        record_account(crate::companion::protection::BROKERED_KIND, vault_id, None);
    storage.entry_exists_non_interactive(&brokered_account)
}

pub(super) fn read_effective_protection_only(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<crate::EffectiveProtection, String> {
    let gate = authorize(storage, vault_id, Operation::ReadExcludingOverrides)?;
    if !crate::companion::protection::is_protected_marker(gate.marker()) {
        return match has_unlisted_protection_or_brokered(storage, vault_id) {
            Ok(false) => Ok(crate::EffectiveProtection::Unprotected),
            Ok(true) => Ok(crate::companion::protection::evaluate(
                vault_id,
                &gate,
                Some(&[]),
            )),
            Err(reason) => Ok(crate::EffectiveProtection::FailClosed { reason }),
        };
    }
    let values_access = match storage.claimed_access(vault_id)? {
        Some(ClaimedAccess::Contradictory) => {
            return Err(damaged(Damage::Access(CONTRADICTORY_VALUES.to_owned())));
        }
        other => other,
    };
    read_keychain_effective_protection(storage, vault_id, &gate, values_access)
}

fn read_keychain_protection_and_brokered(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    gate: &ProjectGate,
    values_access: Option<ClaimedAccess>,
) -> Result<(crate::EffectiveProtection, crate::EffectiveBrokered), String> {
    if !crate::companion::protection::is_protected_marker(gate.marker()) {
        if crate::companion::brokered::is_brokered_marker(gate.marker()) {
            let reason =
                "brokered feature is present in the marker without active protection".to_owned();
            return Ok((
                crate::EffectiveProtection::FailClosed {
                    reason: reason.clone(),
                },
                crate::EffectiveBrokered::FailClosed { reason },
            ));
        }
        let prot_account = record_account(
            crate::companion::protection::PROTECTION_KIND,
            vault_id,
            None,
        );
        let brokered_account =
            record_account(crate::companion::protection::BROKERED_KIND, vault_id, None);
        let prot_exists = storage.entry_exists_non_interactive(&prot_account);
        let brokered_exists = storage.entry_exists_non_interactive(&brokered_account);
        let protection = match (&prot_exists, &brokered_exists) {
            (Ok(false), Ok(false)) => crate::EffectiveProtection::Unprotected,
            (Ok(true), _) | (_, Ok(true)) => {
                crate::companion::protection::evaluate(vault_id, gate, Some(&[]))
            }
            (Err(reason), _) | (_, Err(reason)) => crate::EffectiveProtection::FailClosed {
                reason: reason.clone(),
            },
        };
        let brokered = match brokered_exists {
            Ok(false) => crate::EffectiveBrokered::None,
            Ok(true) => crate::EffectiveBrokered::FailClosed {
                reason: "unlisted brokered record present without a protecting marker".to_owned(),
            },
            Err(reason) => crate::EffectiveBrokered::FailClosed { reason },
        };
        return Ok((protection, brokered));
    }
    let protection = read_keychain_effective_protection(storage, vault_id, gate, values_access)?;
    let brokered = read_keychain_brokered(storage, gate.marker(), vault_id, values_access);
    Ok((protection, brokered))
}

fn read_keychain_effective_protection(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    gate: &ProjectGate,
    values_access: Option<ClaimedAccess>,
) -> Result<crate::EffectiveProtection, String> {
    if !crate::companion::protection::is_protected_marker(gate.marker()) {
        if crate::companion::brokered::is_brokered_marker(gate.marker()) {
            return Ok(crate::EffectiveProtection::FailClosed {
                reason: "brokered feature is present in the marker without active protection"
                    .to_owned(),
            });
        }
        return match has_unlisted_protection_or_brokered(storage, vault_id) {
            Ok(false) => Ok(crate::EffectiveProtection::Unprotected),
            Ok(true) => Ok(crate::companion::protection::evaluate(
                vault_id,
                gate,
                Some(&[]),
            )),
            Err(reason) => Ok(crate::EffectiveProtection::FailClosed { reason }),
        };
    }
    let prot_account = record_account(
        crate::companion::protection::PROTECTION_KIND,
        vault_id,
        None,
    );
    let record = match storage.read_with_access(&prot_account)? {
        None => None,
        Some((bytes, access)) => {
            let bytes = zeroize::Zeroizing::new(bytes);
            match access {
                ClaimedAccess::Contradictory => {
                    return Err(damaged(Damage::Access(CONTRADICTORY_PROTECTION.to_owned())));
                }
                ClaimedAccess::Automatic
                    if values_access == Some(ClaimedAccess::RequireApproval) =>
                {
                    match_values_approval(storage, vault_id, &prot_account)?;
                }
                ClaimedAccess::Automatic | ClaimedAccess::RequireApproval => {}
            }
            Some(bytes)
        }
    };
    Ok(crate::companion::protection::evaluate(
        vault_id,
        gate,
        record.as_ref().map(|bytes| bytes.as_slice()),
    ))
}

pub(super) fn read_keychain_brokered(
    storage: &mut impl ProjectStorage,
    marker: Option<&crate::companion::marker::Marker>,
    vault_id: &str,
    values_access: Option<ClaimedAccess>,
) -> crate::EffectiveBrokered {
    let brokered_feature_present = crate::companion::brokered::is_brokered_marker(marker);
    if brokered_feature_present && !crate::companion::protection::is_protected_marker(marker) {
        return crate::EffectiveBrokered::FailClosed {
            reason: "brokered feature is present in the marker without active protection"
                .to_owned(),
        };
    }
    let brokered_account =
        record_account(crate::companion::protection::BROKERED_KIND, vault_id, None);
    if !marker_declares_brokered(marker) {
        return match storage.entry_exists_non_interactive(&brokered_account) {
            Ok(false) => crate::EffectiveBrokered::None,
            Ok(true) => crate::EffectiveBrokered::FailClosed {
                reason: "unlisted brokered record present without a protecting marker".to_owned(),
            },
            Err(reason) => crate::EffectiveBrokered::FailClosed { reason },
        };
    }
    match storage.read_with_access(&brokered_account) {
        Ok(None) => {
            if brokered_feature_present {
                crate::EffectiveBrokered::FailClosed {
                    reason: "missing brokered key mirror for brokered project".to_owned(),
                }
            } else {
                crate::EffectiveBrokered::None
            }
        }
        Ok(Some((bytes, access))) => {
            let bytes = zeroize::Zeroizing::new(bytes);
            if access == ClaimedAccess::Contradictory {
                return crate::EffectiveBrokered::FailClosed {
                    reason: "brokered mirror approval attributes contradict each other".to_owned(),
                };
            }
            if access == ClaimedAccess::Automatic
                && values_access == Some(ClaimedAccess::RequireApproval)
                && let Err(reason) = match_values_approval(storage, vault_id, &brokered_account)
            {
                return crate::EffectiveBrokered::FailClosed { reason };
            }
            crate::companion::protection::evaluate_brokered(Some(bytes.as_slice()))
        }
        Err(reason) => crate::EffectiveBrokered::FailClosed { reason },
    }
}

/// Evaluates `EffectiveBrokered` once for a write gate so callers performing
/// key checks + commit do not duplicate Keychain/XPC reads.
pub(super) fn read_keychain_brokered_for_write_with_gate(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    gate: &ProjectGate,
) -> Result<crate::EffectiveBrokered, String> {
    if !crate::companion::protection::is_protected_marker(gate.marker())
        && !crate::companion::brokered::is_brokered_marker(gate.marker())
    {
        let brokered_account =
            record_account(crate::companion::protection::BROKERED_KIND, vault_id, None);
        return Ok(
            match storage.entry_exists_non_interactive(&brokered_account) {
                Ok(false) => crate::EffectiveBrokered::None,
                Ok(true) => crate::EffectiveBrokered::FailClosed {
                    reason: "unlisted brokered record present without a protecting marker"
                        .to_owned(),
                },
                Err(reason) => crate::EffectiveBrokered::FailClosed { reason },
            },
        );
    }
    let values_access = match storage.claimed_access(vault_id)? {
        Some(ClaimedAccess::Contradictory) => {
            return Err(damaged(Damage::Access(CONTRADICTORY_VALUES.to_owned())));
        }
        other => other,
    };
    Ok(read_keychain_brokered(
        storage,
        gate.marker(),
        vault_id,
        values_access,
    ))
}

pub(super) fn read_for_run(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<RunRead, String> {
    let gate = authorize(storage, vault_id, Operation::ReadApplyingOverrides)?;
    let is_protected = crate::companion::protection::is_protected_marker(gate.marker());
    let overrides_account = record_account(OVERRIDES_KIND, vault_id, None);
    let prot_account = is_protected.then(|| {
        record_account(
            crate::companion::protection::PROTECTION_KIND,
            vault_id,
            None,
        )
    });
    let declares_brokered = is_protected && marker_declares_brokered(gate.marker());
    let brokered_account = declares_brokered
        .then(|| record_account(crate::companion::protection::BROKERED_KIND, vault_id, None));

    // Batch values + overrides (+ protection + brokered when protected) into
    // one broker round trip when approval is On or the screen is locked.
    let mut accounts: Vec<&str> = Vec::with_capacity(if declares_brokered {
        4
    } else if is_protected {
        3
    } else {
        2
    });
    accounts.push(vault_id);
    accounts.push(&overrides_account);
    if let Some(prot_acct) = prot_account.as_deref() {
        accounts.push(prot_acct);
        if let Some(brokered_acct) = brokered_account.as_deref() {
            accounts.push(brokered_acct);
        }
    }

    let mut results = storage.read_batch_with_access(&accounts)?.into_iter();
    let values_raw = results.next().unwrap_or(None);
    let overrides_raw = results.next().unwrap_or(None);
    let prot_raw = if is_protected {
        results.next().unwrap_or(None)
    } else {
        None
    };
    let brokered_raw = if declares_brokered {
        Some(results.next().unwrap_or(None))
    } else {
        None
    };
    let (values_blob_projected, cross_class_tainted_keys) =
        crate::broker::take_current_scope_values_projection();
    let values_projected =
        values_blob_projected || crate::broker::take_current_scope_overrides_projection();

    let values = match values_raw {
        None => None,
        Some((bytes, access)) => {
            if access == ClaimedAccess::Contradictory {
                return Err(damaged(Damage::Access(CONTRADICTORY_VALUES.to_owned())));
            }
            crate::broker::note_current_scope_values_approval(
                vault_id,
                access == ClaimedAccess::RequireApproval,
            );
            Some((bytes, access))
        }
    };

    let Some((values, values_access)) = values else {
        let (protection, brokered) = if let Some(prot_acct) = prot_account.as_deref() {
            evaluate_batched_protection_and_brokered(
                storage,
                vault_id,
                &gate,
                BatchedProtectionInputs {
                    values_access: None,
                    prot_account: prot_acct,
                    brokered_account: brokered_account.as_deref(),
                    prot_read: prot_raw,
                    brokered_read: brokered_raw,
                },
            )?
        } else {
            read_keychain_protection_and_brokered(storage, vault_id, &gate, None)?
        };
        return Ok(RunRead {
            values: None,
            gate,
            overrides_record: None,
            protection,
            brokered,
            values_blob_projected,
            values_projected,
            cross_class_tainted_keys,
        });
    };

    let record = match overrides_raw {
        None => None,
        Some((bytes, access)) => {
            match access {
                ClaimedAccess::Contradictory => return Err(contradictory_record()),
                // The values were just read under their approval, in this
                // lock scope on this thread, so a weaker record's bytes
                // expose nothing more; it's strengthened before they're used,
                // and a failure returns none of them.
                ClaimedAccess::Automatic if values_access == ClaimedAccess::RequireApproval => {
                    match_values_approval(storage, vault_id, &overrides_account)?;
                }
                ClaimedAccess::Automatic | ClaimedAccess::RequireApproval => {}
            }
            Some(bytes)
        }
    };
    let (protection, brokered) = if let Some(prot_acct) = prot_account.as_deref() {
        evaluate_batched_protection_and_brokered(
            storage,
            vault_id,
            &gate,
            BatchedProtectionInputs {
                values_access: Some(values_access),
                prot_account: prot_acct,
                brokered_account: brokered_account.as_deref(),
                prot_read: prot_raw,
                brokered_read: brokered_raw,
            },
        )?
    } else {
        read_keychain_protection_and_brokered(storage, vault_id, &gate, Some(values_access))?
    };
    Ok(RunRead {
        values: Some(values),
        gate,
        overrides_record: record,
        protection,
        brokered,
        values_blob_projected,
        values_projected,
        cross_class_tainted_keys,
    })
}

/// Whether the values item demands approval, for a read of what follows it
/// that doesn't read the values themselves: as its attributes claim when
/// they claim approval, and as a probe verifies it when they claim none, so
/// a record never takes less approval than the values really demand. `None`
/// without values; attributes that contradict each other damage the
/// project's access.
pub(super) fn values_demand_approval(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<Option<bool>, String> {
    match storage.claimed_access(vault_id)? {
        None => Ok(None),
        Some(ClaimedAccess::Contradictory) => {
            Err(damaged(Damage::Access(CONTRADICTORY_VALUES.to_owned())))
        }
        Some(ClaimedAccess::RequireApproval) => Ok(Some(true)),
        Some(ClaimedAccess::Automatic) => {
            let marker = marker_account(vault_id);
            match storage.probe(vault_id, &[PROJECT_INDEX_MARKER_ACCOUNT, marker.as_str()]) {
                ProbeOutcome::Automatic => Ok(Some(false)),
                ProbeOutcome::Protected => Ok(Some(true)),
                ProbeOutcome::Absent => Ok(None),
                ProbeOutcome::Inconclusive => Err(APPROVAL_UNCONFIRMED.to_owned()),
            }
        }
    }
}

/// The personal overrides record for a list or a change, its bytes never
/// read with less approval than the values demand when `protected_values`
/// (see [`values_demand_approval`]). An absent record or one whose
/// attributes contradict each other is settled from its attributes without
/// a read. Whatever a record claims, a probe verifies its approval, and it's
/// strengthened when it has none, before it's read: a claim can be wrong
/// either way. Bytes read from a record that claimed approval but reads as
/// claiming none, as another process could leave it in between, are refused.
pub(super) fn read_overrides_record(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    protected_values: bool,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    read_record_following_values(
        storage,
        vault_id,
        OVERRIDES_KIND,
        "personal overrides",
        CONTRADICTORY_RECORD,
        protected_values,
    )
}

fn read_record_following_values(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    kind: &str,
    label: &str,
    contradictory: &'static str,
    protected_values: bool,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let account = record_account(kind, vault_id, None);
    let mut claimed = None;
    if protected_values {
        match storage.claimed_access(&account)? {
            None => return Ok(None),
            Some(ClaimedAccess::Contradictory) => {
                return Err(damaged(Damage::Access(contradictory.to_owned())));
            }
            Some(claim) => {
                // A record just strengthened claims approval, so a read that
                // finds it claiming none was weakened in between.
                let strengthened = match_values_approval(storage, vault_id, &account)?;
                claimed = Some(if strengthened {
                    ClaimedAccess::RequireApproval
                } else {
                    claim
                });
            }
        }
    }
    match storage.read_with_access(&account)? {
        None => Ok(None),
        Some((bytes, access)) => {
            let bytes = zeroize::Zeroizing::new(bytes);
            match access {
                ClaimedAccess::Contradictory => {
                    Err(damaged(Damage::Access(contradictory.to_owned())))
                }
                ClaimedAccess::Automatic if claimed == Some(ClaimedAccess::RequireApproval) => Err(
                    format!("the {label}'s approval changed while it was read; try again"),
                ),
                ClaimedAccess::Automatic | ClaimedAccess::RequireApproval => Ok(Some(bytes)),
            }
        }
    }
}

/// A record that follows values but claims no approval while the values item
/// requires it, as a client that predates this check leaves it after turning
/// approval on: strengthen it before its bytes are used. True when it was
/// strengthened, rather than protected already.
pub(super) fn match_values_approval(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    account: &str,
) -> Result<bool, String> {
    let marker = marker_account(vault_id);
    let open = [PROJECT_INDEX_MARKER_ACCOUNT, marker.as_str()];
    match storage.probe(account, &open) {
        ProbeOutcome::Protected => Ok(false),
        ProbeOutcome::Automatic => storage.require_approval(account, &open).map(|()| true),
        ProbeOutcome::Absent => Err(format!("{account} disappeared while it was read")),
        ProbeOutcome::Inconclusive => Err(APPROVAL_UNCONFIRMED.to_owned()),
    }
}
