//! Restore ordering and downgrade safeguards for encrypted backups.
//!
//! Every backup restore executes four mandatory stages in order:
//! 1. Write the active `protected` feature marker first, then the protection
//!    record directly (never staged or replaced through `marker.restore`),
//!    before any broker item or value.
//! 2. Stage disabled broker bindings and credentials.
//! 3. Write project environment values.
//! 4. Activate the staged broker items.
//!
//! Before any stage runs, [`plan_restore`] fails closed and refuses restores that:
//! - omit a [`LocalProjectState`] entry for any backup project (every backup
//!   project must explicitly report whether it exists on this Mac);
//! - target a project whose local protection/conversion state is unknown or
//!   contradictory;
//! - would write raw values into a project (or environment key) converted on
//!   this Mac;
//! - would drop protection on a locally protected project; or
//! - carry inconsistent broker items without protection.
//!
//! For every protected project admitted by the guard, [`RestorePlan::write_generations`]
//! returns a strictly monotonic generation (`max(local, backup) + 1`) so
//! restoring an older backup over a newer local record never regresses
//! generation or fails stage 1.
//!
//! Callers remain responsible for resolving URL/component aliases across key
//! names when computing `raw_keys` and `converted_keys`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use lpm_common::stored_env::{is_safe_vault_id, is_valid_environment_name, is_valid_variable_name};

use crate::payload::MAX_PROJECTS;

/// Maximum generation accepted for protection records (`i64::MAX`, matching
/// `lpm_env_companion::protection::MAX_GENERATION`).
pub const MAX_GENERATION: u64 = i64::MAX as u64;

/// One stage of a backup restore, executed strictly in [`RESTORE_ORDER`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreStage {
    /// Write the active `protected` feature marker first, then the protection
    /// record directly (never staged records), so no older client or unguarded
    /// read can observe restored values unprotected.
    ProtectionAndMarker,
    /// Stage broker bindings and credentials in a disabled state.
    StageDisabledBrokerItems,
    /// Write environment values for projects admitted by the restore guard.
    WriteValues,
    /// Activate staged broker bindings and credentials once all prior stages succeed.
    ActivateBrokerItems,
}

impl RestoreStage {
    /// Stable wire identifier for FFI and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectionAndMarker => "protectionAndMarker",
            Self::StageDisabledBrokerItems => "stageDisabledBrokerItems",
            Self::WriteValues => "writeValues",
            Self::ActivateBrokerItems => "activateBrokerItems",
        }
    }
}

/// The mandatory four-stage restore order.
pub const RESTORE_ORDER: [RestoreStage; 4] = [
    RestoreStage::ProtectionAndMarker,
    RestoreStage::StageDisabledBrokerItems,
    RestoreStage::WriteValues,
    RestoreStage::ActivateBrokerItems,
];

/// Summary of one project contained in a backup being restored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupProjectRestore {
    pub vault_id: String,
    /// Whether the backup contains any raw environment values for this project.
    pub has_raw_values: bool,
    /// Per-environment raw variable names present in the backup for this
    /// project. Any non-empty key list implies `has_raw_values`.
    pub raw_keys: BTreeMap<String, Vec<String>>,
    /// Whether the backup carries broker items/credentials for this project.
    pub has_broker_items: bool,
    /// Whether the backup carries a protection record for this project.
    pub has_protection: bool,
    /// The backup's protection record generation, when `has_protection` is true.
    pub backup_generation: Option<u64>,
}

/// Local protection and conversion state of one project on this Mac.
///
/// Every project in `backup_projects` must have a matching entry in
/// `local_states` so callers cannot accidentally fail open by omitting local
/// state; projects absent from this Mac pass `exists: false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProjectState {
    pub vault_id: String,
    /// Whether this project already exists on this Mac.
    pub exists: bool,
    /// Whether hiding (levels 1–2 or 3) is active locally on this Mac.
    pub is_protected: bool,
    /// Whether any credential is converted to level-3 locally on this Mac.
    /// Non-empty `converted_keys` implies `is_converted`.
    pub is_converted: bool,
    /// Per-environment keys converted to level-3 on this Mac. When
    /// `is_converted` is true and this map is empty, any raw value for the
    /// project is refused (fail closed).
    pub converted_keys: BTreeMap<String, Vec<String>>,
    /// True when the local marker, protection record, or broker mirror is
    /// damaged or unreadable. Always fails closed.
    pub state_unknown: bool,
    /// The local protection record's current generation, when locally protected.
    pub local_generation: Option<u64>,
}

/// Validated restore plan returned by [`plan_restore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePlan {
    /// The four restore stages, always in [`RESTORE_ORDER`].
    pub stages: [RestoreStage; 4],
    /// Vault IDs admitted for restore, in backup order.
    pub projects: Vec<String>,
    /// Strictly monotonic protection record generation (`max(local, backup) + 1`)
    /// to write in stage 1 for each protected project in `projects`.
    pub write_generations: BTreeMap<String, u64>,
}

/// Why a restore is refused before any stage runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreGuardError {
    TooManyProjects,
    InvalidVaultId,
    InvalidEnvironmentName,
    InvalidVariableName,
    InvalidGeneration,
    DuplicateProject {
        vault_id: String,
    },
    /// A backup project carries broker items without a protection record.
    InconsistentBackupProject {
        vault_id: String,
    },
    /// Local protection or conversion state could not be verified (or was
    /// omitted for a backup project). Always fails closed.
    UnknownLocalState {
        vault_id: String,
    },
    /// Restoring a backup without protection would drop hiding on a locally
    /// protected project.
    ProtectedProjectDowngrade {
        vault_id: String,
    },
    /// Restoring would write raw environment values into a project or
    /// environment key that is already converted on this Mac.
    ConvertedProjectWouldReceiveRawValues {
        vault_id: String,
    },
}

impl RestoreGuardError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TooManyProjects => "too_many_projects",
            Self::InvalidVaultId => "invalid_vault_id",
            Self::InvalidEnvironmentName => "invalid_environment_name",
            Self::InvalidVariableName => "invalid_variable_name",
            Self::InvalidGeneration => "invalid_generation",
            Self::DuplicateProject { .. } => "duplicate_project",
            Self::InconsistentBackupProject { .. } => "inconsistent_project",
            Self::UnknownLocalState { .. } => "unknown_local_state",
            Self::ProtectedProjectDowngrade { .. } => "protected_project_downgrade",
            Self::ConvertedProjectWouldReceiveRawValues { .. } => "converted_project_raw_values",
        }
    }
}

impl fmt::Display for RestoreGuardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyProjects => {
                write!(formatter, "restore lists more than {MAX_PROJECTS} projects")
            }
            Self::InvalidVaultId => formatter.write_str("restore contains an invalid vault id"),
            Self::InvalidEnvironmentName => {
                formatter.write_str("restore contains an invalid environment name")
            }
            Self::InvalidVariableName => {
                formatter.write_str("restore contains an invalid variable name")
            }
            Self::InvalidGeneration => {
                formatter.write_str("restore contains an out-of-range protection generation")
            }
            Self::DuplicateProject { vault_id } => {
                write!(formatter, "duplicate vault id in restore: {vault_id:?}")
            }
            Self::InconsistentBackupProject { vault_id } => write!(
                formatter,
                "backup project {vault_id:?} has broker items without protection"
            ),
            Self::UnknownLocalState { vault_id } => write!(
                formatter,
                "cannot restore project {vault_id:?} because its local protection state is damaged or unknown"
            ),
            Self::ProtectedProjectDowngrade { vault_id } => write!(
                formatter,
                "cannot restore unprotected backup over protected project {vault_id:?}"
            ),
            Self::ConvertedProjectWouldReceiveRawValues { vault_id } => write!(
                formatter,
                "cannot restore raw values into project {vault_id:?} because it is converted on this Mac"
            ),
        }
    }
}

impl std::error::Error for RestoreGuardError {}

fn validate_env_keys(map: &BTreeMap<String, Vec<String>>) -> Result<(), RestoreGuardError> {
    for (env, keys) in map {
        if !is_valid_environment_name(env) {
            return Err(RestoreGuardError::InvalidEnvironmentName);
        }
        for key in keys {
            if !is_valid_variable_name(key) {
                return Err(RestoreGuardError::InvalidVariableName);
            }
        }
    }
    Ok(())
}

fn validate_optional_generation(generation: Option<u64>) -> Result<(), RestoreGuardError> {
    if let Some(value) = generation
        && (value == 0 || value > MAX_GENERATION)
    {
        return Err(RestoreGuardError::InvalidGeneration);
    }
    Ok(())
}

/// Validate a backup restore against local project states on this Mac and
/// return the mandatory four-stage restore plan.
pub fn plan_restore(
    backup_projects: &[BackupProjectRestore],
    local_states: &[LocalProjectState],
) -> Result<RestorePlan, RestoreGuardError> {
    if backup_projects.len() > MAX_PROJECTS || local_states.len() > MAX_PROJECTS {
        return Err(RestoreGuardError::TooManyProjects);
    }

    let mut local_map: HashMap<&str, &LocalProjectState> =
        HashMap::with_capacity(local_states.len());
    for local in local_states {
        if !is_safe_vault_id(&local.vault_id) {
            return Err(RestoreGuardError::InvalidVaultId);
        }
        validate_env_keys(&local.converted_keys)?;
        validate_optional_generation(local.local_generation)?;
        if local_map.insert(local.vault_id.as_str(), local).is_some() {
            return Err(RestoreGuardError::DuplicateProject {
                vault_id: local.vault_id.clone(),
            });
        }
    }

    let mut seen_backup: HashSet<&str> = HashSet::with_capacity(backup_projects.len());
    let mut projects = Vec::with_capacity(backup_projects.len());
    let mut write_generations = BTreeMap::new();

    for project in backup_projects {
        if !is_safe_vault_id(&project.vault_id) {
            return Err(RestoreGuardError::InvalidVaultId);
        }
        validate_env_keys(&project.raw_keys)?;
        validate_optional_generation(project.backup_generation)?;
        if !seen_backup.insert(project.vault_id.as_str()) {
            return Err(RestoreGuardError::DuplicateProject {
                vault_id: project.vault_id.clone(),
            });
        }
        if (project.has_broker_items && !project.has_protection)
            || (project.has_protection != project.backup_generation.is_some())
        {
            return Err(RestoreGuardError::InconsistentBackupProject {
                vault_id: project.vault_id.clone(),
            });
        }

        // Fail closed: every backup project must have an explicit local state entry.
        let Some(local) = local_map.get(project.vault_id.as_str()) else {
            return Err(RestoreGuardError::UnknownLocalState {
                vault_id: project.vault_id.clone(),
            });
        };
        if local.state_unknown {
            return Err(RestoreGuardError::UnknownLocalState {
                vault_id: project.vault_id.clone(),
            });
        }
        let local_converted_any =
            local.is_converted || local.converted_keys.values().any(|k| !k.is_empty());
        let local_protected_declared = local.is_protected || local_converted_any;
        let local_protected_any = local_protected_declared || local.local_generation.is_some();

        if (!local.exists && local_protected_any)
            || (local.exists && local_protected_declared != local.local_generation.is_some())
        {
            return Err(RestoreGuardError::UnknownLocalState {
                vault_id: project.vault_id.clone(),
            });
        }

        if local.exists {
            if local_protected_any && !project.has_protection {
                return Err(RestoreGuardError::ProtectedProjectDowngrade {
                    vault_id: project.vault_id.clone(),
                });
            }

            if local_converted_any {
                let puts_raw = project.has_raw_values
                    || project.raw_keys.values().any(|keys| !keys.is_empty());
                if puts_raw {
                    let local_itemized = local.converted_keys.values().any(|k| !k.is_empty());
                    let backup_itemized = project.raw_keys.values().any(|k| !k.is_empty());
                    if !project.has_broker_items || !local_itemized || !backup_itemized {
                        return Err(RestoreGuardError::ConvertedProjectWouldReceiveRawValues {
                            vault_id: project.vault_id.clone(),
                        });
                    }
                    for (env, raw_env_keys) in &project.raw_keys {
                        if let Some(converted_env_keys) = local.converted_keys.get(env) {
                            let converted_set: HashSet<&str> =
                                converted_env_keys.iter().map(String::as_str).collect();
                            if raw_env_keys
                                .iter()
                                .any(|key| converted_set.contains(key.as_str()))
                            {
                                return Err(
                                    RestoreGuardError::ConvertedProjectWouldReceiveRawValues {
                                        vault_id: project.vault_id.clone(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        if project.has_protection {
            let local_gen = if local.exists {
                local.local_generation.unwrap_or(0)
            } else {
                0
            };
            let backup_gen = project.backup_generation.unwrap_or(0);
            let next_gen = local_gen
                .max(backup_gen)
                .checked_add(1)
                .filter(|&g| g <= MAX_GENERATION)
                .ok_or(RestoreGuardError::InvalidGeneration)?;
            write_generations.insert(project.vault_id.clone(), next_gen);
        }

        projects.push(project.vault_id.clone());
    }

    Ok(RestorePlan {
        stages: RESTORE_ORDER,
        projects,
        write_generations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_map(entries: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        entries
            .iter()
            .map(|(env, keys)| {
                (
                    (*env).to_owned(),
                    keys.iter().map(|k| (*k).to_owned()).collect(),
                )
            })
            .collect()
    }

    fn backup_project(
        vault_id: &str,
        has_raw_values: bool,
        raw_keys: &[(&str, &[&str])],
        has_broker_items: bool,
        has_protection: bool,
    ) -> BackupProjectRestore {
        BackupProjectRestore {
            vault_id: vault_id.to_owned(),
            has_raw_values,
            raw_keys: env_map(raw_keys),
            has_broker_items,
            has_protection,
            backup_generation: has_protection.then_some(1),
        }
    }

    fn absent_local(vault_id: &str) -> LocalProjectState {
        LocalProjectState {
            vault_id: vault_id.to_owned(),
            exists: false,
            is_protected: false,
            is_converted: false,
            converted_keys: BTreeMap::new(),
            state_unknown: false,
            local_generation: None,
        }
    }

    fn local_state(
        vault_id: &str,
        is_protected: bool,
        is_converted: bool,
        converted_keys: &[(&str, &[&str])],
        state_unknown: bool,
    ) -> LocalProjectState {
        LocalProjectState {
            vault_id: vault_id.to_owned(),
            exists: true,
            is_protected,
            is_converted,
            converted_keys: env_map(converted_keys),
            state_unknown,
            local_generation: is_protected.then_some(1),
        }
    }

    #[test]
    fn restore_plan_always_emits_mandatory_four_stage_order() {
        let plan = plan_restore(
            &[backup_project(
                "proj-1",
                true,
                &[("default", &["API_KEY"])],
                false,
                false,
            )],
            &[absent_local("proj-1")],
        )
        .expect("unprotected project absent locally restores");
        assert_eq!(plan.stages, RESTORE_ORDER);
        assert_eq!(plan.projects, vec!["proj-1"]);
        assert!(plan.write_generations.is_empty());
    }

    #[test]
    fn omits_local_state_entry_fails_closed_with_unknown_local_state() {
        let err = plan_restore(
            &[backup_project(
                "proj-1",
                true,
                &[("default", &["API_KEY"])],
                false,
                false,
            )],
            &[],
        )
        .expect_err("omitting local state must fail closed");
        assert_eq!(
            err,
            RestoreGuardError::UnknownLocalState {
                vault_id: "proj-1".to_owned()
            }
        );
    }

    #[test]
    fn older_protected_backup_over_newer_local_record_yields_strictly_higher_generation() {
        let mut backup = backup_project("proj-1", false, &[], false, true);
        backup.backup_generation = Some(3);
        let mut local = local_state("proj-1", true, false, &[], false);
        local.local_generation = Some(10);

        let plan = plan_restore(&[backup], &[local]).expect("protected restore succeeds");
        assert_eq!(plan.write_generations.get("proj-1"), Some(&11));

        // Omitting local_generation on an existing locally protected project fails closed.
        let mut missing_local_gen = local_state("proj-1", true, false, &[], false);
        missing_local_gen.local_generation = None;
        assert_eq!(
            plan_restore(
                &[backup_project("proj-1", false, &[], false, true)],
                &[missing_local_gen],
            ),
            Err(RestoreGuardError::UnknownLocalState {
                vault_id: "proj-1".to_owned()
            })
        );

        // Omitting backup_generation on a protected backup, or passing one on an
        // unprotected backup, fails closed as InconsistentBackupProject.
        let mut missing_backup_gen = backup_project("proj-1", false, &[], false, true);
        missing_backup_gen.backup_generation = None;
        assert_eq!(
            plan_restore(&[missing_backup_gen], &[absent_local("proj-1")]),
            Err(RestoreGuardError::InconsistentBackupProject {
                vault_id: "proj-1".to_owned()
            })
        );
        let mut stray_backup_gen = backup_project("proj-1", false, &[], false, false);
        stray_backup_gen.backup_generation = Some(2);
        assert_eq!(
            plan_restore(&[stray_backup_gen], &[absent_local("proj-1")]),
            Err(RestoreGuardError::InconsistentBackupProject {
                vault_id: "proj-1".to_owned()
            })
        );
    }

    #[test]
    fn refuses_unprotected_backup_over_locally_protected_project() {
        let err = plan_restore(
            &[backup_project(
                "proj-1",
                true,
                &[("default", &["API_KEY"])],
                false,
                false,
            )],
            &[local_state("proj-1", true, false, &[], false)],
        )
        .expect_err("must refuse protection downgrade");
        assert_eq!(
            err,
            RestoreGuardError::ProtectedProjectDowngrade {
                vault_id: "proj-1".to_owned()
            }
        );
    }

    #[test]
    fn refuses_inconsistent_brokered_backup_without_protection_and_unknown_local_state() {
        assert_eq!(
            plan_restore(
                &[backup_project("proj-1", false, &[], true, false)],
                &[absent_local("proj-1")],
            ),
            Err(RestoreGuardError::InconsistentBackupProject {
                vault_id: "proj-1".to_owned()
            })
        );
        assert_eq!(
            plan_restore(
                &[backup_project("proj-1", false, &[], true, true)],
                &[local_state("proj-1", true, false, &[], true)],
            ),
            Err(RestoreGuardError::UnknownLocalState {
                vault_id: "proj-1".to_owned()
            })
        );
    }

    #[test]
    fn refuses_raw_values_into_converted_project_and_allows_disjoint_environments() {
        // Unbrokered backup with protection over converted project -> refused.
        assert_eq!(
            plan_restore(
                &[backup_project(
                    "proj-1",
                    true,
                    &[("production", &["DATABASE_URL"])],
                    false,
                    true,
                )],
                &[local_state(
                    "proj-1",
                    true,
                    true,
                    &[("production", &["DATABASE_URL"])],
                    false,
                )],
            ),
            Err(RestoreGuardError::ConvertedProjectWouldReceiveRawValues {
                vault_id: "proj-1".to_owned()
            })
        );

        // Same key converted in production, raw in production -> refused.
        assert_eq!(
            plan_restore(
                &[backup_project(
                    "proj-1",
                    true,
                    &[("production", &["APP_URL", "DATABASE_URL"])],
                    true,
                    true,
                )],
                &[local_state(
                    "proj-1",
                    true,
                    true,
                    &[("production", &["DATABASE_URL"])],
                    false,
                )],
            ),
            Err(RestoreGuardError::ConvertedProjectWouldReceiveRawValues {
                vault_id: "proj-1".to_owned()
            })
        );

        // Same key converted in production ONLY, raw in development ONLY -> allowed!
        let plan = plan_restore(
            &[backup_project(
                "proj-1",
                true,
                &[
                    ("development", &["DATABASE_URL"]),
                    ("production", &["APP_URL"]),
                ],
                true,
                true,
            )],
            &[local_state(
                "proj-1",
                true,
                true,
                &[("production", &["DATABASE_URL"])],
                false,
            )],
        )
        .expect("per-environment disjoint raw/converted keys restore cleanly");
        assert_eq!(plan.projects, vec!["proj-1"]);
        assert_eq!(plan.stages, RESTORE_ORDER);
        assert_eq!(plan.write_generations.get("proj-1"), Some(&2));
    }

    #[test]
    fn validates_environment_variable_names_and_generation_bounds() {
        assert_eq!(
            plan_restore(
                &[backup_project(
                    "proj-1",
                    true,
                    &[("bad env!", &["A"])],
                    false,
                    false,
                )],
                &[absent_local("proj-1")],
            ),
            Err(RestoreGuardError::InvalidEnvironmentName)
        );
        assert_eq!(
            plan_restore(
                &[backup_project(
                    "proj-1",
                    true,
                    &[("default", &["1BAD"])],
                    false,
                    false,
                )],
                &[absent_local("proj-1")],
            ),
            Err(RestoreGuardError::InvalidVariableName)
        );
        let mut overflow_backup = backup_project("proj-1", false, &[], false, true);
        overflow_backup.backup_generation = Some(MAX_GENERATION);
        assert_eq!(
            plan_restore(&[overflow_backup], &[absent_local("proj-1")]),
            Err(RestoreGuardError::InvalidGeneration)
        );
    }
}
