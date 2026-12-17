//! What a client concludes about a project from what it saw inside one lock
//! scope: the marker's bytes, and when it has them a names-only listing of
//! the project's records, the overrides record and the access it verified.
//! The CLI sees only the marker and, on Apply reads, the overrides record;
//! the app's listing also sees records no feature lists and required
//! records that are missing. Either may find, resuming, that an interrupted
//! step can never be finished.

use std::collections::HashSet;

use crate::account::CompanionAccount;
use crate::gate::{Damage, GateError, Operation, ProjectGate};
use crate::graph::{
    BROKERED, BROKERED_SENTINEL_KIND, HISTORY, HISTORY_OFF, OVERRIDES, PROTECTED, SHARED_KEY_KIND,
    known_feature,
};
use crate::invariants::is_listed;
use crate::lifecycle::needs_resume;
use crate::marker::{FeatureState, Marker};
use crate::overrides;
use crate::protection;

/// What a client saw of one project.
#[derive(Debug, Clone, Copy, Default)]
pub struct Observed<'a> {
    /// The bytes at the marker account, or `None` when it's absent.
    pub marker: Option<&'a [u8]>,
    /// The project's companion and staged records from a names-only listing
    /// taken in the same lock scope, or `None` without one.
    pub inventory: Option<&'a [CompanionAccount]>,
    /// The overrides record when the client read it, found or not.
    pub overrides: Option<Option<&'a [u8]>>,
    /// The protection record when the client read it, found or not.
    pub protection: Option<Option<&'a [u8]>>,
    /// The brokered mirror record when the client read it, found or not.
    pub brokered: Option<Option<&'a [u8]>>,
    /// Why the client found the project's access damaged, if it did.
    pub access: Option<&'a str>,
    /// Why the project's interrupted step can never be finished, when the
    /// client's resume found it can't.
    pub unfinished: Option<&'a str>,
    /// Damage the client found reading local history's records, from
    /// [`crate::history::read::check_records`].
    pub history: &'a [Damage],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// The marker's state, which the operation matrix applies to.
    pub gate: ProjectGate,
    /// Every way the project is damaged beyond an invalid marker, each once,
    /// in the order found.
    pub damage: Vec<Damage>,
    /// True when the marker lists `protected`, the inventory holds a
    /// `protection` or `brokered` record, or a `protection` record was read.
    /// Suppresses CLI repairs that would discard or remove protection data.
    protected_present: bool,
}

/// How a person repairs one damage, after fresh authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Repair {
    /// Discard every companion record of the project, keeping its values.
    DiscardProject,
    /// Remove one feature and the records only it lists.
    RemoveFeature(String),
    /// Delete the records no feature lists.
    RemoveUnlisted,
}

/// The gate the marker bytes `marker`, or none, give `vault_id`.
pub fn gate_of(vault_id: &str, marker: Option<&[u8]>) -> ProjectGate {
    match marker {
        None => ProjectGate::Plain,
        Some(bytes) => match Marker::parse(vault_id, bytes) {
            Ok(marker) => ProjectGate::Marked(marker),
            Err(error) => ProjectGate::Damaged(error.into()),
        },
    }
}

/// Whether [`assess`] judges the overrides record by what it holds, under
/// `gate`: only while its marker lets records be read and lists overrides,
/// active, at a version this engine supports. Anywhere else, only whether
/// the record is there counts, which a names-only listing tells, so a
/// client doesn't read it.
pub fn judges_overrides(gate: &ProjectGate) -> bool {
    gate.marker().is_some_and(|marker| {
        !needs_resume(marker)
            && marker
                .feature(overrides::OVERRIDES_KIND)
                .is_some_and(|entry| {
                    entry.state == FeatureState::Active
                        && OVERRIDES.supported_versions.contains(&entry.version)
                })
    })
}

/// [`judges_overrides`] under the marker bytes `marker`, or none.
pub fn judges_overrides_content(vault_id: &str, marker: Option<&[u8]>) -> bool {
    judges_overrides(&gate_of(vault_id, marker))
}

/// Whether a client reads `vault_id`'s overrides record for an assessment:
/// only where [`judges_overrides`] holds under `gate`, the names-only
/// listing `inventory` shows the record, and nothing makes what it holds, or
/// the approval that protects it, untrustworthy: no `access` damage and no
/// step that can't be finished (`unfinished`). A record left without values
/// isn't read either, which the client tells itself.
pub fn reads_overrides_record(
    vault_id: &str,
    gate: &ProjectGate,
    inventory: Option<&[CompanionAccount]>,
    access: Option<&str>,
    unfinished: Option<&str>,
) -> bool {
    access.is_none()
        && unfinished.is_none()
        && inventory.is_some_and(|inventory| {
            inventory.iter().any(|account| {
                matches!(
                    account,
                    CompanionAccount::Record { kind, vault_id: owner, part: None }
                        if kind == overrides::OVERRIDES_KIND && owner == vault_id
                )
            })
        })
        && judges_overrides(gate)
}

/// Whether `gate` judges the `protection` record's contents: only when no
/// interrupted step is pending and `protected` is active at the schema version
/// this engine understands. Future versions are judged only as unsupported.
pub fn judges_protection(gate: &ProjectGate) -> bool {
    gate.marker().is_some_and(|marker| {
        !needs_resume(marker)
            && marker.feature(PROTECTED.name).is_some_and(|entry| {
                entry.state == FeatureState::Active
                    && entry.version == protection::PROTECTION_VERSION
            })
    })
}

/// Whether a client reads `vault_id`'s `protection` record for an assessment:
/// only where [`judges_protection`] holds under `gate`, the names-only listing
/// `inventory` shows the record, and neither `access` damage nor an
/// unfinishable step (`unfinished`) is reported. A record left without values
/// isn't read either, which the client tells itself.
pub fn reads_protection_record(
    vault_id: &str,
    gate: &ProjectGate,
    inventory: Option<&[CompanionAccount]>,
    access: Option<&str>,
    unfinished: Option<&str>,
) -> bool {
    access.is_none()
        && unfinished.is_none()
        && inventory.is_some_and(|inventory| {
            inventory.iter().any(|account| {
                matches!(
                    account,
                    CompanionAccount::Record { kind, vault_id: owner, part: None }
                        if kind == protection::PROTECTION_KIND && owner == vault_id
                )
            })
        })
        && judges_protection(gate)
}

/// Whether `gate` judges the `brokered` mirror record's contents: only when no
/// interrupted step is pending, `protected` is active at v1, and (if the
/// `brokered` feature entry is present) its version is supported and active.
pub fn judges_brokered(gate: &ProjectGate) -> bool {
    gate.marker().is_some_and(|marker| {
        if needs_resume(marker) {
            return false;
        }
        let protected_active = marker.feature(PROTECTED.name).is_some_and(|entry| {
            entry.state == FeatureState::Active && entry.version == protection::PROTECTION_VERSION
        });
        if !protected_active {
            return false;
        }
        match marker.feature(BROKERED.name) {
            None => true,
            Some(entry) => {
                entry.state == FeatureState::Active
                    && BROKERED.supported_versions.contains(&entry.version)
            }
        }
    })
}

/// Whether a client reads `vault_id`'s `brokered` mirror record for an
/// assessment: only where [`judges_brokered`] holds under `gate`, the
/// names-only listing `inventory` shows the record, and neither `access` damage
/// nor an unfinishable step (`unfinished`) is reported.
pub fn reads_brokered_record(
    vault_id: &str,
    gate: &ProjectGate,
    inventory: Option<&[CompanionAccount]>,
    access: Option<&str>,
    unfinished: Option<&str>,
) -> bool {
    access.is_none()
        && unfinished.is_none()
        && inventory.is_some_and(|inventory| {
            inventory.iter().any(|account| {
                matches!(
                    account,
                    CompanionAccount::Record { kind, vault_id: owner, part: None }
                        if kind == protection::BROKERED_KIND && owner == vault_id
                )
            })
        })
        && judges_brokered(gate)
}

pub fn assess(vault_id: &str, observed: Observed<'_>) -> Assessment {
    assess_gate(vault_id, gate_of(vault_id, observed.marker), observed)
}

/// Whether raw unparsed marker bytes appear to mention the `"protected"`
/// or `"brokered"` feature key. Used as a fail-closed guard so an unparseable
/// future marker (for example `schemaVersion: 2` or an unknown field) is never
/// discarded by CLI repair even when no `protection` or `brokered` record is
/// listed.
#[inline]
pub fn raw_marker_mentions_protected(bytes: &[u8]) -> bool {
    const PROTECTED_NEEDLE: &[u8] = b"\"protected\"";
    const BROKERED_NEEDLE: &[u8] = b"\"brokered\"";
    bytes
        .windows(PROTECTED_NEEDLE.len())
        .any(|window| window == PROTECTED_NEEDLE)
        || bytes
            .windows(BROKERED_NEEDLE.len())
            .any(|window| window == BROKERED_NEEDLE)
}

/// [`assess`] under `gate`, the one `observed`'s marker gives, parsed once
/// by a caller that needed it first; `observed.marker` isn't read again.
pub fn assess_gate(vault_id: &str, gate: ProjectGate, observed: Observed<'_>) -> Assessment {
    let mut damage = Vec::new();
    let mut seen = HashSet::new();
    let mut found = |found: Damage| {
        if seen.insert(found.clone()) {
            damage.push(found);
        }
    };
    if let Some(reason) = observed.unfinished {
        found(Damage::Unfinished(reason.to_owned()));
    }
    if let Some(marker) = gate.marker()
        && marker
            .feature(HISTORY.name)
            .is_some_and(|entry| entry.state == FeatureState::Active)
        && marker.feature(HISTORY_OFF.name).is_some()
    {
        found(Damage::InvalidRecord {
            kind: HISTORY_OFF.name.to_owned(),
            reason: "local history is both on and off".to_owned(),
        });
    }
    if let Some(marker) = gate.marker()
        && marker.feature(BROKERED.name).is_some()
        && marker.feature(PROTECTED.name).is_none()
    {
        found(Damage::InvalidRecord {
            kind: protection::BROKERED_KIND.to_owned(),
            reason: "brokered credentials require secret protection".to_owned(),
        });
    }
    let records_are_read = match &gate {
        ProjectGate::Plain => true,
        ProjectGate::Marked(marker) => !needs_resume(marker),
        ProjectGate::Damaged(_) => false,
    };
    if records_are_read {
        if let Some(inventory) = observed.inventory {
            let project = || {
                inventory.iter().filter(|account| {
                    account.vault_id() == vault_id
                        && !matches!(account, CompanionAccount::Marker { .. })
                })
            };
            for account in project() {
                if !is_listed(gate.marker(), account)
                    && let Some(kind) = account.kind()
                {
                    found(Damage::UnlistedRecord {
                        kind: kind.to_owned(),
                    });
                }
            }
            for (name, entry) in gate
                .marker()
                .map(|marker| &marker.features)
                .into_iter()
                .flatten()
            {
                let Some(known) = known_feature(name).filter(|known| {
                    entry.state == FeatureState::Active
                        && known.supported_versions.contains(&entry.version)
                }) else {
                    continue;
                };
                for required in known.required {
                    let present = project().any(|account| {
                        matches!(account, CompanionAccount::Record { kind, part: None, .. } if kind == required)
                    });
                    if !present {
                        found(Damage::MissingRecord {
                            kind: (*required).to_owned(),
                        });
                    }
                }
            }
            if let Some(marker) = gate.marker()
                && marker.feature(BROKERED.name).is_some_and(|entry| {
                    entry.state == FeatureState::Active
                        && BROKERED.supported_versions.contains(&entry.version)
                })
                && !project().any(|account| {
                    matches!(
                        account,
                        CompanionAccount::Record { kind, part: None, .. }
                            if kind == protection::BROKERED_KIND
                    )
                })
            {
                found(Damage::MissingRecord {
                    kind: protection::BROKERED_KIND.to_owned(),
                });
            }
        }
        let overrides_are_supported = gate
            .marker()
            .and_then(|marker| marker.feature(overrides::OVERRIDES_KIND))
            .is_none_or(|entry| OVERRIDES.supported_versions.contains(&entry.version));
        // A record read despite damaged access or a step that can't be
        // finished says nothing that can be trusted.
        if overrides_are_supported
            && observed.access.is_none()
            && observed.unfinished.is_none()
            && let Some(record) = observed.overrides
            && let Err(damaged) = overrides::evaluate_all(&gate, vault_id, record)
        {
            found(damaged);
        }
        if observed.access.is_none()
            && observed.unfinished.is_none()
            && judges_protection(&gate)
            && let Some(record) = observed.protection
        {
            match record {
                None => found(Damage::MissingRecord {
                    kind: protection::PROTECTION_KIND.to_owned(),
                }),
                Some(bytes) => {
                    if let Err(err) = protection::ProtectionRecord::parse(vault_id, bytes) {
                        found(Damage::InvalidRecord {
                            kind: protection::PROTECTION_KIND.to_owned(),
                            reason: err.to_string(),
                        });
                    }
                }
            }
        }
        if observed.access.is_none()
            && observed.unfinished.is_none()
            && judges_brokered(&gate)
            && let Some(record) = observed.brokered
        {
            match record {
                None => {
                    if gate.marker().is_some_and(|marker| {
                        marker.feature(BROKERED.name).is_some_and(|entry| {
                            entry.state == FeatureState::Active
                                && BROKERED.supported_versions.contains(&entry.version)
                        })
                    }) {
                        found(Damage::MissingRecord {
                            kind: protection::BROKERED_KIND.to_owned(),
                        });
                    }
                }
                Some(bytes) => {
                    if let Err(err) = protection::BrokeredMirror::parse(bytes) {
                        found(Damage::InvalidRecord {
                            kind: protection::BROKERED_KIND.to_owned(),
                            reason: err.to_string(),
                        });
                    }
                }
            }
        }
    }
    for damage in observed.history {
        found(damage.clone());
    }
    if let Some(reason) = observed.access {
        found(Damage::Access(reason.to_owned()));
    }
    let has_protected_marker = match gate.marker() {
        Some(marker) => {
            marker.feature(PROTECTED.name).is_some()
                || marker.feature(BROKERED.name).is_some()
                || marker.restore.as_ref().is_some_and(|restore| {
                    restore.features.contains_key(PROTECTED.name)
                        || restore.features.contains_key(BROKERED.name)
                })
        }
        None => observed.marker.is_some_and(raw_marker_mentions_protected),
    };
    let has_protected_inventory = observed.inventory.is_some_and(|inventory| {
        inventory.iter().any(|account| {
            account.vault_id() == vault_id
                && account.kind().is_some_and(|kind| {
                    PROTECTED.kinds.contains(&kind) || kind == BROKERED_SENTINEL_KIND
                })
        })
    });
    let has_protected_record =
        observed.protection.flatten().is_some() || observed.brokered.flatten().is_some();
    let protected_present = has_protected_marker || has_protected_inventory || has_protected_record;
    Assessment {
        gate,
        damage,
        protected_present,
    }
}

impl Assessment {
    /// Whether an interrupted lifecycle step must be finished before
    /// anything but maintenance runs.
    pub fn needs_resume(&self) -> bool {
        self.gate.marker().is_some_and(needs_resume)
    }

    /// The operation matrix over the marker and every damage found. Damage
    /// to local history alone never stops values reads and writes; history
    /// operations check [`Assessment::history_damage`] themselves.
    pub fn authorize(&self, operation: Operation) -> Result<(), GateError> {
        self.gate.authorize(operation)?;
        self.damage
            .iter()
            .filter(|damage| !self.is_history_damage(damage))
            .try_for_each(|damage| ProjectGate::Damaged(damage.clone()).authorize(operation))
    }

    /// Whether `damage` touches local history only: its head, parts, or
    /// "off" setting, or the shared key while history alone lists it. An
    /// unlisted record is project damage, except a `history-off` record,
    /// which is never listed: a record no feature owns is never scoped
    /// away by its kind alone.
    pub fn is_history_damage(&self, damage: &Damage) -> bool {
        let kind = match damage {
            Damage::UnlistedRecord { kind } => return kind == HISTORY_OFF.name,
            Damage::MissingRecord { kind } | Damage::InvalidRecord { kind, .. } => kind.as_str(),
            Damage::InvalidMarker(_) | Damage::Access(_) | Damage::Unfinished(_) => return false,
        };
        if kind == SHARED_KEY_KIND {
            let Some(marker) = self.gate.marker() else {
                return false;
            };
            let listers: Vec<&str> = marker
                .features
                .iter()
                .filter(|(_, entry)| entry.kinds.iter().any(|listed| listed == SHARED_KEY_KIND))
                .map(|(name, _)| name.as_str())
                .collect();
            return listers == [HISTORY.name];
        }
        HISTORY.kinds.contains(&kind) || kind == HISTORY_OFF.name
    }

    /// The first damage to local history, which stops every history
    /// operation but turning it off and repairing it.
    pub fn history_damage(&self) -> Option<&Damage> {
        self.damage
            .iter()
            .find(|damage| self.is_history_damage(damage))
    }

    /// Every damage, an invalid marker first.
    pub fn every_damage(&self) -> impl Iterator<Item = &Damage> {
        match &self.gate {
            ProjectGate::Damaged(damage) => Some(damage),
            ProjectGate::Plain | ProjectGate::Marked(_) => None,
        }
        .into_iter()
        .chain(&self.damage)
    }

    /// The repairs that set every damage right, each once, in the order
    /// their damage was found: a project-wide discard alone when any damage
    /// needs one, since it removes everything the others would. Damaged
    /// access has none.
    pub fn repairs(&self) -> Vec<Repair> {
        let mut repairs = Vec::new();
        for repair in self.every_damage().filter_map(|damage| self.repair(damage)) {
            if repair == Repair::DiscardProject {
                return vec![Repair::DiscardProject];
            }
            if !repairs.contains(&repair) {
                repairs.push(repair);
            }
        }
        repairs
    }

    /// The repair for `damage`, or `None` for damaged access or any repair
    /// that would discard or delete protection records or a `protected` marker,
    /// which only LPM Vault repairs.
    pub fn repair(&self, damage: &Damage) -> Option<Repair> {
        let marker = self.gate.marker();
        let repair = match damage {
            Damage::Access(_) => None,
            // Damage to `protection`, `brokered`, or `brokered-active` (whether
            // missing, invalid, or unlisted) is Vault-only so CLI repair can
            // never weaken protection.
            Damage::MissingRecord { kind }
            | Damage::InvalidRecord { kind, .. }
            | Damage::UnlistedRecord { kind }
                if PROTECTED.kinds.contains(&kind.as_str()) || kind == BROKERED_SENTINEL_KIND =>
            {
                None
            }
            Damage::InvalidMarker(_) | Damage::Unfinished(_) => Some(Repair::DiscardProject),
            Damage::UnlistedRecord { .. } if marker.is_none() => Some(Repair::DiscardProject),
            Damage::UnlistedRecord { .. } => Some(Repair::RemoveUnlisted),
            // History both on and off: removing history keeps it off.
            Damage::InvalidRecord { kind, .. } if kind == HISTORY_OFF.name => {
                Some(Repair::RemoveFeature(HISTORY.name.to_owned()))
            }
            Damage::MissingRecord { kind } | Damage::InvalidRecord { kind, .. } => Some(
                marker
                    .and_then(|marker| {
                        marker
                            .features
                            .iter()
                            .find(|(_, entry)| entry.kinds.iter().any(|listed| listed == kind))
                    })
                    .map_or(Repair::DiscardProject, |(name, _)| {
                        Repair::RemoveFeature(name.clone())
                    }),
            ),
        }?;
        match &repair {
            Repair::DiscardProject if self.protected_present => None,
            Repair::RemoveFeature(feature)
                if feature == PROTECTED.name || feature == BROKERED.name =>
            {
                None
            }
            _ => Some(repair),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OVERRIDES_MARKER: &[u8] = br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"overrides":{"version":1,"ifUnsupported":"refuse","kinds":["overrides"],"state":"active"}}}"#;
    const RECORD: &[u8] = br#"{"schemaVersion":1,"vaultId":"proj","environments":{"default":{"set":{"A":"1"},"unset":[]}}}"#;

    fn record(kind: &str, part: Option<u16>) -> CompanionAccount {
        CompanionAccount::Record {
            kind: kind.to_owned(),
            vault_id: "proj".to_owned(),
            part,
        }
    }

    #[test]
    fn the_overrides_record_is_judged_by_its_contents_exactly_where_the_engine_says() {
        let marker = |state: &str, feature: &str| {
            format!(
                r#"{{"schemaVersion":1,"vaultId":"proj","state":"{state}","features":{{{feature}}}}}"#
            )
            .into_bytes()
        };
        let overrides = |version: u16, state: &str| {
            format!(
                r#""overrides":{{"version":{version},"ifUnsupported":"refuse","kinds":["overrides"],"state":"{state}"}}"#
            )
        };
        let judged = marker("active", &overrides(1, "active"));
        let unjudged: [(&str, Option<Vec<u8>>); 6] = [
            ("no marker", None),
            ("an invalid marker", Some(b"not a marker".to_vec())),
            ("a marker without overrides", Some(marker("active", ""))),
            (
                "a newer version",
                Some(marker("active", &overrides(9, "active"))),
            ),
            (
                "a feature being removed",
                Some(marker("active", &overrides(1, "removing"))),
            ),
            (
                "an interrupted deletion",
                Some(marker("deleting", &overrides(1, "active"))),
            ),
        ];
        let inventory = [record("overrides", None)];
        let assessed = |marker: Option<&[u8]>, record: &[u8]| {
            assess(
                "proj",
                Observed {
                    marker,
                    inventory: Some(&inventory),
                    overrides: Some(Some(record)),
                    ..Observed::default()
                },
            )
        };

        assert!(judges_overrides_content("proj", Some(&judged)));
        assert_ne!(
            assessed(Some(&judged), RECORD),
            assessed(Some(&judged), b"not a record"),
            "the contents decide the assessment"
        );
        for (case, marker) in unjudged {
            let marker = marker.as_deref();
            assert!(!judges_overrides_content("proj", marker), "{case}");
            assert_eq!(
                assessed(marker, RECORD),
                assessed(marker, b"not a record"),
                "{case}: the contents decide nothing"
            );
            let unread = assess(
                "proj",
                Observed {
                    marker,
                    inventory: Some(&inventory),
                    ..Observed::default()
                },
            );
            assert_eq!(
                unread,
                assessed(marker, RECORD),
                "{case}: the listing alone tells as much"
            );
        }
    }

    #[test]
    fn the_overrides_record_is_read_only_where_the_listing_shows_it_and_nothing_makes_it_untrustworthy()
     {
        let judged = gate_of("proj", Some(OVERRIDES_MARKER));
        let listed = [record("overrides", None)];
        let other = [CompanionAccount::Record {
            kind: "overrides".to_owned(),
            vault_id: "other".to_owned(),
            part: None,
        }];

        assert!(reads_overrides_record(
            "proj",
            &judged,
            Some(&listed),
            None,
            None
        ));
        for (case, inventory, access, unfinished) in [
            ("no listing", None, None, None),
            ("not listed", Some(&[][..]), None, None),
            ("another project's record", Some(&other[..]), None, None),
            (
                "damaged access",
                Some(&listed[..]),
                Some("contradictory"),
                None,
            ),
            (
                "a step that can't be finished",
                Some(&listed[..]),
                None,
                Some("stuck"),
            ),
        ] {
            assert!(
                !reads_overrides_record("proj", &judged, inventory, access, unfinished),
                "{case}"
            );
        }
        assert!(!reads_overrides_record(
            "proj",
            &ProjectGate::Plain,
            Some(&listed),
            None,
            None
        ));
    }

    #[test]
    fn a_record_handed_over_with_damaged_access_or_an_unfinished_step_is_never_judged() {
        let inventory = [record("overrides", None)];
        for (access, unfinished) in [(Some("contradictory"), None), (None, Some("stuck"))] {
            let assessment = assess(
                "proj",
                Observed {
                    marker: Some(OVERRIDES_MARKER),
                    inventory: Some(&inventory),
                    overrides: Some(Some(b"not a record")),
                    protection: None,
                    brokered: None,
                    access,
                    unfinished,
                    history: &[],
                },
            );

            assert!(
                !assessment
                    .every_damage()
                    .any(|damage| matches!(damage, Damage::InvalidRecord { .. })),
                "{:?}",
                assessment.damage
            );
        }
    }

    #[test]
    fn overrides_of_a_version_this_client_doesnt_support_are_never_judged() {
        let marker = br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"overrides":{"version":3,"ifUnsupported":"refuse","kinds":["overrides"],"state":"active"}}}"#;
        let inventory = [record("overrides", None)];
        for overrides in [
            Some(&br#"{"schemaVersion":3,"vaultId":"proj","layers":[]}"#[..]),
            None,
        ] {
            let assessment = assess(
                "proj",
                Observed {
                    marker: Some(marker),
                    inventory: Some(&inventory),
                    overrides: Some(overrides),
                    protection: None,
                    brokered: None,
                    access: None,
                    unfinished: None,
                    history: &[],
                },
            );
            assert!(assessment.damage.is_empty(), "{:?}", assessment.damage);
            assert!(
                assessment
                    .authorize(Operation::ReadApplyingOverrides)
                    .is_err()
            );
        }
    }

    #[test]
    fn a_healthy_project_allows_everything() {
        let inventory = [record("overrides", None)];
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(OVERRIDES_MARKER),
                inventory: Some(&inventory),
                overrides: Some(Some(RECORD)),
                protection: None,
                brokered: None,
                access: None,
                unfinished: None,
                history: &[],
            },
        );
        assert!(assessment.damage.is_empty());
        assert!(!assessment.needs_resume());
        for operation in [
            Operation::ReadExcludingOverrides,
            Operation::ReadApplyingOverrides,
            Operation::Write,
        ] {
            assert_eq!(assessment.authorize(operation), Ok(()));
        }
        assert_eq!(assess("proj", Observed::default()).gate, ProjectGate::Plain);
    }

    #[test]
    fn records_without_a_marker_are_damage_only_a_project_wide_discard_repairs() {
        let inventory = [record("future-kind", None), record("overrides", None)];
        let assessment = assess(
            "proj",
            Observed {
                inventory: Some(&inventory),
                overrides: Some(Some(RECORD)),
                ..Observed::default()
            },
        );
        assert_eq!(
            assessment.damage,
            [
                Damage::UnlistedRecord {
                    kind: "future-kind".to_owned()
                },
                Damage::UnlistedRecord {
                    kind: "overrides".to_owned()
                },
            ]
        );
        assert!(
            assessment
                .authorize(Operation::ReadExcludingOverrides)
                .is_err()
        );
        assert_eq!(
            assessment.repair(&assessment.damage[0]),
            Some(Repair::DiscardProject)
        );
    }

    #[test]
    fn only_damaged_overrides_still_allow_reads_that_exclude_them() {
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(OVERRIDES_MARKER),
                inventory: Some(&[]),
                ..Observed::default()
            },
        );
        assert_eq!(
            assessment.damage,
            [Damage::MissingRecord {
                kind: "overrides".to_owned()
            }]
        );
        assert_eq!(
            assessment.authorize(Operation::ReadExcludingOverrides),
            Ok(())
        );
        assert!(
            assessment
                .authorize(Operation::ReadApplyingOverrides)
                .is_err()
        );
        assert!(assessment.authorize(Operation::Write).is_err());
        assert_eq!(
            assessment.repair(&assessment.damage[0]),
            Some(Repair::RemoveFeature("overrides".to_owned()))
        );
        let invalid = assess(
            "proj",
            Observed {
                marker: Some(OVERRIDES_MARKER),
                overrides: Some(Some(b"[]")),
                ..Observed::default()
            },
        );
        assert!(matches!(
            invalid.damage.as_slice(),
            [Damage::InvalidRecord { kind, .. }] if kind == "overrides"
        ));
    }

    #[test]
    fn a_stray_record_next_to_a_valid_marker_is_removed_alone() {
        let inventory = [record("overrides", None), record("notes", None)];
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(OVERRIDES_MARKER),
                inventory: Some(&inventory),
                ..Observed::default()
            },
        );
        assert_eq!(
            assessment.damage,
            [Damage::UnlistedRecord {
                kind: "notes".to_owned()
            }]
        );
        assert_eq!(
            assessment.repair(&assessment.damage[0]),
            Some(Repair::RemoveUnlisted)
        );
        assert!(
            assessment
                .authorize(Operation::ReadExcludingOverrides)
                .is_err()
        );
    }

    #[test]
    fn an_invalid_marker_is_the_only_damage_and_blocks_everything_but_maintenance() {
        let inventory = [record("notes", None)];
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(b"{}"),
                inventory: Some(&inventory),
                ..Observed::default()
            },
        );
        assert!(assessment.damage.is_empty());
        let every: Vec<&Damage> = assessment.every_damage().collect();
        assert!(matches!(every.as_slice(), [Damage::InvalidMarker(_)]));
        assert_eq!(assessment.repair(every[0]), Some(Repair::DiscardProject));
        assert!(
            assessment
                .authorize(Operation::ReadExcludingOverrides)
                .is_err()
        );
        assert_eq!(assessment.authorize(Operation::Maintenance), Ok(()));
    }

    #[test]
    fn an_interrupted_step_is_resumed_before_records_are_judged() {
        let deleting = br#"{"schemaVersion":1,"vaultId":"proj","state":"deleting","features":{}}"#;
        let inventory = [record("notes", None)];
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(deleting),
                inventory: Some(&inventory),
                ..Observed::default()
            },
        );
        assert!(assessment.needs_resume());
        assert!(assessment.damage.is_empty());
    }

    #[test]
    fn damaged_access_blocks_reads_and_has_no_repair() {
        let assessment = assess(
            "proj",
            Observed {
                access: Some("the values' approval attributes contradict each other"),
                ..Observed::default()
            },
        );
        assert!(
            assessment
                .authorize(Operation::ReadExcludingOverrides)
                .is_err()
        );
        assert_eq!(assessment.repair(&assessment.damage[0]), None);
    }

    #[test]
    fn an_unsupported_version_has_no_required_records_this_client_knows() {
        let newer = br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"overrides":{"version":3,"ifUnsupported":"refuse","kinds":["overrides"],"state":"active"}}}"#;
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(newer),
                inventory: Some(&[]),
                ..Observed::default()
            },
        );
        assert!(assessment.damage.is_empty());
        assert!(matches!(
            assessment.authorize(Operation::ReadExcludingOverrides),
            Err(GateError::Unsupported { .. })
        ));
    }
    #[test]
    fn repairs_run_once_each_and_a_discard_supersedes_the_others() {
        let marker = br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"overrides":{"version":1,"ifUnsupported":"refuse","kinds":["overrides"],"state":"active"},"history":{"version":1,"ifUnsupported":"ignore","kinds":["history-head","history","key"],"state":"active"}}}"#;
        let inventory = [
            record("notes", None),
            record("history", Some(0)),
            record("future-log", Some(0)),
        ];
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(marker),
                inventory: Some(&inventory),
                ..Observed::default()
            },
        );
        assert_eq!(
            assessment.repairs(),
            [
                Repair::RemoveUnlisted,
                Repair::RemoveFeature("history".to_owned()),
                Repair::RemoveFeature("overrides".to_owned()),
            ],
            "two unlisted kinds need one removal; history v1 misses its head and key"
        );

        let invalid = assess(
            "proj",
            Observed {
                marker: Some(b"{}"),
                inventory: Some(&inventory),
                ..Observed::default()
            },
        );
        assert_eq!(invalid.repairs(), [Repair::DiscardProject]);
        let access = assess(
            "proj",
            Observed {
                marker: Some(OVERRIDES_MARKER),
                inventory: Some(&[record("overrides", None)]),
                access: Some("contradicts"),
                ..Observed::default()
            },
        );
        assert_eq!(access.repairs(), [], "damaged access has no repair here");
    }

    #[test]
    fn an_interrupted_step_that_can_never_finish_is_damage_a_discard_repairs() {
        let deleting = std::str::from_utf8(OVERRIDES_MARKER).unwrap().replace(
            r#""state":"active","features""#,
            r#""state":"deleting","features""#,
        );
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(deleting.as_bytes()),
                inventory: Some(&[record("overrides", None)]),
                access: Some("contradicts"),
                unfinished: Some("a restore lost a staged record before it was activated"),
                ..Observed::default()
            },
        );
        assert!(assessment.needs_resume());
        assert_eq!(
            assessment.damage,
            [
                Damage::Unfinished(
                    "a restore lost a staged record before it was activated".to_owned()
                ),
                Damage::Access("contradicts".to_owned()),
            ],
            "what can't be finished comes first"
        );
        assert_eq!(assessment.repairs(), [Repair::DiscardProject]);
        assert_eq!(assessment.authorize(Operation::Maintenance), Ok(()));
        assert!(assessment.authorize(Operation::Write).is_err());
    }

    fn history_marker(extra: &str) -> Vec<u8> {
        format!(
            r#"{{"schemaVersion":1,"vaultId":"proj","state":"active","features":{{"history":{{"version":1,"ifUnsupported":"ignore","kinds":["history-head","history","key"],"state":"active"}}{extra}}}}}"#
        )
        .into_bytes()
    }

    #[test]
    fn history_damage_never_stops_values_but_is_reported_for_history_operations() {
        let marker = history_marker("");
        let inventory = [record("history", Some(0))];
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(&marker),
                inventory: Some(&inventory),
                ..Observed::default()
            },
        );
        assert!(
            !assessment.damage.is_empty(),
            "the head and key are missing"
        );
        for operation in [
            Operation::ReadExcludingOverrides,
            Operation::ReadApplyingOverrides,
            Operation::Write,
        ] {
            assert_eq!(assessment.authorize(operation), Ok(()), "{operation:?}");
        }
        assert!(assessment.history_damage().is_some());
        assert_eq!(
            assessment.repairs(),
            [Repair::RemoveFeature("history".to_owned())]
        );
    }

    #[test]
    fn a_missing_key_is_history_damage_only_while_history_alone_lists_it() {
        let shared = history_marker(
            r#","future":{"version":1,"ifUnsupported":"ignore","kinds":["future-log","key"],"state":"active"}"#,
        );
        let inventory = [record("history-head", None)];
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(&shared),
                inventory: Some(&inventory),
                ..Observed::default()
            },
        );
        let missing_key = Damage::MissingRecord {
            kind: "key".to_owned(),
        };
        assert!(assessment.damage.contains(&missing_key));
        assert!(!assessment.is_history_damage(&missing_key));
        assert!(assessment.authorize(Operation::Write).is_err());
    }

    #[test]
    fn history_both_on_and_off_is_history_damage_whose_repair_keeps_it_off() {
        let marker = history_marker(
            r#","history-off":{"version":1,"ifUnsupported":"ignore","kinds":["history-off"],"state":"active"}"#,
        );
        let inventory = [
            record("history-head", None),
            record("key", None),
            record("history", Some(0)),
        ];
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(&marker),
                inventory: Some(&inventory),
                ..Observed::default()
            },
        );
        assert_eq!(
            assessment.history_damage(),
            Some(&Damage::InvalidRecord {
                kind: "history-off".to_owned(),
                reason: "local history is both on and off".to_owned()
            })
        );
        assert_eq!(assessment.authorize(Operation::Write), Ok(()));
        assert_eq!(
            assessment.repairs(),
            [Repair::RemoveFeature("history".to_owned())]
        );
    }

    #[test]
    fn a_history_off_record_is_unlisted_history_damage_that_its_removal_repairs() {
        let marker = br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"history-off":{"version":1,"ifUnsupported":"ignore","kinds":["history-off"],"state":"active"}}}"#;
        let inventory = [record("history-off", None)];
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(marker),
                inventory: Some(&inventory),
                ..Observed::default()
            },
        );
        assert_eq!(
            assessment.damage,
            [Damage::UnlistedRecord {
                kind: "history-off".to_owned()
            }]
        );
        assert!(assessment.history_damage().is_some());
        assert_eq!(
            assessment.authorize(Operation::ReadApplyingOverrides),
            Ok(())
        );
        assert_eq!(assessment.repairs(), [Repair::RemoveUnlisted]);
        assert!(
            crate::invariants::check_written(
                Marker::parse("proj", marker).ok().as_ref(),
                &inventory
            )
            .is_err(),
            "no transaction may write one"
        );
    }

    #[test]
    fn an_unlisted_history_record_without_history_is_project_damage() {
        let overrides_only = br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"overrides":{"version":1,"ifUnsupported":"ignore","kinds":["overrides"],"state":"active"}}}"#;
        for marker in [None, Some(&overrides_only[..])] {
            for stray in [record("history", Some(0)), record("history-head", None)] {
                let mut inventory = vec![stray];
                if marker.is_some() {
                    inventory.push(record("overrides", None));
                }
                let assessment = assess(
                    "proj",
                    Observed {
                        marker,
                        inventory: Some(&inventory),
                        overrides: marker.map(|_| Some(RECORD)),
                        ..Observed::default()
                    },
                );
                assert!(
                    matches!(assessment.damage[..], [Damage::UnlistedRecord { .. }]),
                    "{:?}",
                    assessment.damage
                );
                assert!(assessment.history_damage().is_none());
                for operation in [Operation::ReadExcludingOverrides, Operation::Write] {
                    assert!(
                        assessment.authorize(operation).is_err(),
                        "{marker:?} {inventory:?} {operation:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn corrupt_brokered_mirror_and_brokered_without_protected_have_no_cli_repair() {
        let protected_marker = br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"protected":{"version":1,"ifUnsupported":"refuse","kinds":["protection","brokered"],"state":"active"}}}"#;
        let prot_bytes = crate::protection::ProtectionRecord::empty("proj")
            .encode()
            .expect("encode prot");
        let inv = [record("protection", None), record("brokered", None)];
        let assessment = assess(
            "proj",
            Observed {
                marker: Some(protected_marker),
                inventory: Some(&inv),
                protection: Some(Some(&prot_bytes)),
                brokered: Some(Some(b"{corrupt")),
                ..Observed::default()
            },
        );
        assert!(
            assessment.damage.iter().any(|d| matches!(
                d,
                Damage::InvalidRecord { kind, .. } if kind == "brokered"
            )),
            "{:?}",
            assessment.damage
        );
        assert!(assessment.repairs().is_empty());

        // `brokered` feature without `protected` is damaged and unrepairable from CLI.
        let brokered_only_marker = br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"brokered":{"version":1,"ifUnsupported":"refuse","kinds":["brokered-active"],"state":"active"}}}"#;
        let brokered_only = assess(
            "proj",
            Observed {
                marker: Some(brokered_only_marker),
                inventory: Some(&[]),
                ..Observed::default()
            },
        );
        assert!(
            brokered_only.damage.iter().any(|d| matches!(
                d,
                Damage::InvalidRecord { kind, .. } if kind == "brokered"
            )),
            "{:?}",
            brokered_only.damage
        );
        assert!(brokered_only.repairs().is_empty());
    }
}
