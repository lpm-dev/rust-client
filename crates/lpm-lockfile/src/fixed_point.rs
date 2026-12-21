//! Structural fixed-point verification for `--frozen-lockfile` installs.
//!
//! Catches silent bad clean git text merges where `lpm.lock` parses as valid
//! TOML with no conflict markers, yet its union projections, standalone
//! layout, or package ordering are no longer a fixed point of LPM's canonical
//! lockfile representation.

use crate::error::LockfileError;
use crate::model::{LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES, Lockfile, ValidatedLockfile};

/// Verify that a parsed lockfile is a canonical structural fixed point.
///
/// Under `--frozen-lockfile`, this rejects silent bad git text merges that
/// leave mixed standalone + workspace-union sections, stray importers in a
/// standalone lockfile, unsorted standalone rows, or non-canonical workspace
/// projections.
pub fn verify_frozen_fixed_point(lockfile: &Lockfile) -> Result<(), LockfileError> {
    if lockfile.metadata.lockfile_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
        return Ok(());
    }

    if lockfile.has_workspace_projections() {
        if !lockfile.packages.is_empty() {
            return Err(LockfileError::Deserialize(
                "Frozen lockfile fixed-point check failed: workspace union lockfile also contains top-level [[packages]] entries. Run `lpm install` to regenerate lpm.lock.".to_string(),
            ));
        }
        lockfile.validate_workspace_projections().map_err(|err| {
            LockfileError::Deserialize(format!(
                "Frozen lockfile fixed-point check failed: {err}. Run `lpm install` to regenerate lpm.lock."
            ))
        })?;
        // Re-project every importer and verify that the content-addressed union
        // is invariant under projection + re-absorption (f(L) == L).
        let resolver = lockfile
            .metadata
            .resolved_with
            .as_deref()
            .unwrap_or(crate::DEFAULT_RESOLVED_WITH);
        let mut rebuilt = Lockfile::new_with_resolver(resolver);
        rebuilt.metadata.lockfile_version = lockfile.metadata.lockfile_version;
        for importer in lockfile.importers.keys() {
            let projected = lockfile.project_validated_importer(importer)?;
            rebuilt.absorb_importer(importer, projected)?;
        }
        if rebuilt.workspace_packages.len() != lockfile.workspace_packages.len()
            || rebuilt
                .workspace_packages
                .keys()
                .ne(lockfile.workspace_packages.keys())
        {
            return Err(LockfileError::Deserialize(
                "Frozen lockfile fixed-point check failed: workspace package table is not canonical (likely a stale or partial merge). Run `lpm install` to regenerate lpm.lock.".to_string(),
            ));
        }
        for (importer, snapshot) in &lockfile.importers {
            let rebuilt_snapshot = rebuilt.importers.get(importer).ok_or_else(|| {
                LockfileError::Deserialize(format!(
                    "Frozen lockfile fixed-point check failed: importer {importer:?} disappeared during canonical re-projection. Run `lpm install` to regenerate lpm.lock."
                ))
            })?;
            if rebuilt_snapshot.locked_packages != snapshot.locked_packages {
                return Err(LockfileError::Deserialize(format!(
                    "Frozen lockfile fixed-point check failed: workspace importer {importer:?} projection is not canonical. Run `lpm install` to regenerate lpm.lock."
                )));
            }
        }
        return Ok(());
    }

    if !lockfile.workspace_packages.is_empty() {
        return Err(LockfileError::Deserialize(
            "Frozen lockfile fixed-point check failed: standalone lockfile contains [workspace-packages] entries. Run `lpm install` to regenerate lpm.lock.".to_string(),
        ));
    }
    if lockfile.importers.keys().any(|key| key != ".") {
        let extra: Vec<&str> = lockfile
            .importers
            .keys()
            .filter(|key| key.as_str() != ".")
            .map(String::as_str)
            .collect();
        return Err(LockfileError::Deserialize(format!(
            "Frozen lockfile fixed-point check failed: standalone lockfile contains unexpected workspace importer(s) {}. Run `lpm install` to regenerate lpm.lock.",
            extra.join(", ")
        )));
    }
    Lockfile::validate_standalone_package_order(&lockfile.packages).map_err(|err| {
        LockfileError::Deserialize(format!(
            "Frozen lockfile fixed-point check failed: {err}. Run `lpm install` to regenerate lpm.lock."
        ))
    })?;
    lockfile.validate_instance_graph().map_err(|err| {
        LockfileError::Deserialize(format!(
            "Frozen lockfile fixed-point check failed: {err}. Run `lpm install` to regenerate lpm.lock."
        ))
    })?;
    let _ = ValidatedLockfile::from_toml(&lockfile.to_toml()?).map_err(|err| {
        LockfileError::Deserialize(format!(
            "Frozen lockfile fixed-point check failed during canonical round-trip: {err}. Run `lpm install` to regenerate lpm.lock."
        ))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ImporterSnapshot, LockedPackage, LockedRootResolution};
    use std::collections::BTreeMap;

    fn sample_pkg(name: &str, version: &str, path: &str) -> LockedPackage {
        let source = "registry+https://registry.npmjs.org";
        LockedPackage {
            instance_id: Some(lpm_common::PackageInstanceId::derive(
                name, version, source, path,
            )),
            name: name.to_string(),
            version: version.to_string(),
            integrity: Some(
                "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    .to_string(),
            ),
            source: Some(source.to_string()),
            ..Default::default()
        }
    }

    fn valid_standalone(name: &str, version: &str) -> Lockfile {
        let mut lf = Lockfile::new();
        let pkg = sample_pkg(name, version, &format!("root/{name}"));
        lf.root_resolutions.insert(
            name.to_string(),
            LockedRootResolution {
                instance_id: pkg.instance_id,
                package: name.to_string(),
                version: version.to_string(),
                source: pkg.source.clone(),
            },
        );
        lf.packages.push(pkg);
        let mut snap = ImporterSnapshot::default();
        snap.dependencies
            .insert(name.to_string(), format!("^{version}"));
        lf.importers.insert(".".to_string(), snap);
        lf
    }

    #[test]
    fn canonical_standalone_and_workspace_lockfiles_pass_fixed_point_check() {
        let standalone = valid_standalone("alpha", "1.0.0");
        verify_frozen_fixed_point(&standalone).expect("valid standalone must pass");

        let mut union = Lockfile::new();
        union.absorb_importer(".", standalone).unwrap();
        union
            .absorb_importer("packages/a", valid_standalone("beta", "2.0.0"))
            .unwrap();
        verify_frozen_fixed_point(&union).expect("valid workspace union must pass");
    }

    #[test]
    fn mixed_workspace_union_and_standalone_packages_fails_fixed_point_check() {
        let mut union = Lockfile::new();
        union
            .absorb_importer("packages/a", valid_standalone("beta", "2.0.0"))
            .unwrap();
        union
            .packages
            .push(sample_pkg("stray", "1.0.0", "root/stray"));
        let err = verify_frozen_fixed_point(&union).unwrap_err().to_string();
        assert!(err.contains("fixed-point"), "{err}");
    }

    #[test]
    fn standalone_lockfile_with_stray_workspace_importer_fails_fixed_point_check() {
        let mut standalone = valid_standalone("alpha", "1.0.0");
        standalone.importers.insert(
            "packages/ghost".to_string(),
            ImporterSnapshot {
                dependencies: BTreeMap::new(),
                ..Default::default()
            },
        );
        let err = verify_frozen_fixed_point(&standalone)
            .unwrap_err()
            .to_string();
        assert!(err.contains("fixed-point"), "{err}");
    }
}
