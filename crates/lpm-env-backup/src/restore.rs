//! Restore ordering and downgrade safeguards for encrypted backups.
//!
//! Every backup restore executes four mandatory stages in order:
//! 1. Write the protection record and feature marker first.
//! 2. Stage disabled broker bindings and credentials.
//! 3. Write project environment values.
//! 4. Activate the staged broker items.
//!
//! A restore that would put raw values into a project that is converted on this
//! Mac is refused before any stage runs.

use std::collections::{HashMap, HashSet};
use std::fmt;

use lpm_common::stored_env::is_safe_vault_id;

/// One stage of a backup restore, executed strictly in [`RESTORE_ORDER`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreStage {
    /// Write protection records and feature markers before any value is written.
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
    /// Raw environment variable names present in the backup for this project.
    /// Non-empty implies `has_raw_values`.
    pub raw_keys: Vec<String>,
    /// Whether the backup carries broker items/credentials for this project.
    pub has_broker_items: bool,
    /// Whether the backup carries a protection record for this project.
    pub has_protection: bool,
}

/// A project that already has level-3 converted credentials on this Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalConvertedProject {
    pub vault_id: String,
    /// Keys converted to level-3 on this Mac. When empty, the entire project is
    /// treated as converted and any raw values from the backup are refused.
    pub converted_keys: Vec<String>,
}

/// Validated restore plan returned by [`plan_restore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePlan {
    /// The four restore stages, always in [`RESTORE_ORDER`].
    pub stages: [RestoreStage; 4],
    /// Vault IDs admitted for restore, in backup order.
    pub projects: Vec<String>,
}

/// Why a restore is refused before any stage runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreGuardError {
    InvalidVaultId(String),
    DuplicateProject(String),
    /// Restoring would write raw environment values into a project that is
    /// already converted on this Mac.
    ConvertedProjectWouldReceiveRawValues {
        vault_id: String,
    },
}

impl RestoreGuardError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidVaultId(_) => "invalid_vault_id",
            Self::DuplicateProject(_) => "duplicate_project",
            Self::ConvertedProjectWouldReceiveRawValues { .. } => "converted_project_raw_values",
        }
    }
}

impl fmt::Display for RestoreGuardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVaultId(id) => write!(formatter, "invalid vault id: {id:?}"),
            Self::DuplicateProject(id) => {
                write!(formatter, "duplicate vault id in restore: {id:?}")
            }
            Self::ConvertedProjectWouldReceiveRawValues { vault_id } => write!(
                formatter,
                "cannot restore raw values into project {vault_id:?} because it is converted on this Mac"
            ),
        }
    }
}

impl std::error::Error for RestoreGuardError {}

/// Validate a backup restore against locally converted projects on this Mac
/// and return the mandatory four-stage restore plan.
pub fn plan_restore(
    backup_projects: &[BackupProjectRestore],
    local_converted: &[LocalConvertedProject],
) -> Result<RestorePlan, RestoreGuardError> {
    let mut converted_map: HashMap<&str, &LocalConvertedProject> =
        HashMap::with_capacity(local_converted.len());
    for local in local_converted {
        if !is_safe_vault_id(&local.vault_id) {
            return Err(RestoreGuardError::InvalidVaultId(local.vault_id.clone()));
        }
        if converted_map
            .insert(local.vault_id.as_str(), local)
            .is_some()
        {
            return Err(RestoreGuardError::DuplicateProject(local.vault_id.clone()));
        }
    }

    let mut seen_backup: HashSet<&str> = HashSet::with_capacity(backup_projects.len());
    let mut projects = Vec::with_capacity(backup_projects.len());

    for project in backup_projects {
        if !is_safe_vault_id(&project.vault_id) {
            return Err(RestoreGuardError::InvalidVaultId(project.vault_id.clone()));
        }
        if !seen_backup.insert(project.vault_id.as_str()) {
            return Err(RestoreGuardError::DuplicateProject(
                project.vault_id.clone(),
            ));
        }

        if let Some(local) = converted_map.get(project.vault_id.as_str()) {
            let puts_raw = project.has_raw_values || !project.raw_keys.is_empty();
            if puts_raw {
                // Fail closed when local keys aren't itemized, the backup isn't
                // brokered, the backup's raw keys aren't itemized, or any raw
                // key overlaps a locally converted key.
                if local.converted_keys.is_empty()
                    || !project.has_broker_items
                    || project.raw_keys.is_empty()
                {
                    return Err(RestoreGuardError::ConvertedProjectWouldReceiveRawValues {
                        vault_id: project.vault_id.clone(),
                    });
                }
                let converted_set: HashSet<&str> =
                    local.converted_keys.iter().map(String::as_str).collect();
                if project
                    .raw_keys
                    .iter()
                    .any(|key| converted_set.contains(key.as_str()))
                {
                    return Err(RestoreGuardError::ConvertedProjectWouldReceiveRawValues {
                        vault_id: project.vault_id.clone(),
                    });
                }
            }
        }

        projects.push(project.vault_id.clone());
    }

    Ok(RestorePlan {
        stages: RESTORE_ORDER,
        projects,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backup_project(
        vault_id: &str,
        has_raw_values: bool,
        raw_keys: &[&str],
        has_broker_items: bool,
    ) -> BackupProjectRestore {
        BackupProjectRestore {
            vault_id: vault_id.to_owned(),
            has_raw_values,
            raw_keys: raw_keys.iter().map(|s| (*s).to_owned()).collect(),
            has_broker_items,
            has_protection: has_broker_items,
        }
    }

    fn local_converted(vault_id: &str, keys: &[&str]) -> LocalConvertedProject {
        LocalConvertedProject {
            vault_id: vault_id.to_owned(),
            converted_keys: keys.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn restore_plan_always_emits_mandatory_four_stage_order() {
        let plan = plan_restore(&[backup_project("proj-1", true, &["API_KEY"], false)], &[])
            .expect("unconverted project restores");
        assert_eq!(
            plan.stages,
            [
                RestoreStage::ProtectionAndMarker,
                RestoreStage::StageDisabledBrokerItems,
                RestoreStage::WriteValues,
                RestoreStage::ActivateBrokerItems,
            ]
        );
        assert_eq!(plan.projects, vec!["proj-1"]);
    }

    #[test]
    fn refuses_unbrokered_backup_putting_raw_values_into_converted_project() {
        let err = plan_restore(
            &[backup_project("proj-1", true, &["DATABASE_URL"], false)],
            &[local_converted("proj-1", &["DATABASE_URL"])],
        )
        .expect_err("v1 or unbrokered raw values must not overwrite converted project");
        assert_eq!(
            err,
            RestoreGuardError::ConvertedProjectWouldReceiveRawValues {
                vault_id: "proj-1".to_owned()
            }
        );
        assert_eq!(err.code(), "converted_project_raw_values");
    }

    #[test]
    fn refuses_whole_project_converted_when_backup_has_any_raw_values() {
        let err = plan_restore(
            &[backup_project("proj-1", true, &["APP_URL"], true)],
            &[local_converted("proj-1", &[])],
        )
        .expect_err("empty local converted_keys fails closed on any raw value");
        assert_eq!(
            err,
            RestoreGuardError::ConvertedProjectWouldReceiveRawValues {
                vault_id: "proj-1".to_owned()
            }
        );
    }

    #[test]
    fn refuses_brokered_backup_when_raw_key_overlaps_converted_key() {
        let err = plan_restore(
            &[backup_project(
                "proj-1",
                true,
                &["APP_URL", "DATABASE_URL"],
                true,
            )],
            &[local_converted("proj-1", &["DATABASE_URL"])],
        )
        .expect_err("overlapping raw key must be refused");
        assert_eq!(
            err,
            RestoreGuardError::ConvertedProjectWouldReceiveRawValues {
                vault_id: "proj-1".to_owned()
            }
        );
    }

    #[test]
    fn allows_brokered_v2_backup_with_disjoint_non_converted_keys_or_no_raw_values() {
        let plan = plan_restore(
            &[
                backup_project("proj-1", true, &["APP_URL"], true),
                backup_project("proj-2", false, &[], true),
            ],
            &[
                local_converted("proj-1", &["DATABASE_URL"]),
                local_converted("proj-2", &[]),
            ],
        )
        .expect("disjoint non-converted keys and empty-raw brokered projects restore cleanly");
        assert_eq!(plan.projects, vec!["proj-1", "proj-2"]);
        assert_eq!(plan.stages, RESTORE_ORDER);
    }
}
