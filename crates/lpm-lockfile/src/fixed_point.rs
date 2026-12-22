//! Structural fixed-point verification for `--frozen-lockfile` installs.
//!
//! Catches silent bad clean git text merges where `lpm.lock` parses as valid
//! TOML with no conflict markers, yet mixes standalone and workspace-union
//! sections, carries stray importers in a standalone project, or records
//! contradictory integrity digests for the same artifact.

use std::collections::HashMap;

use crate::error::LockfileError;
use crate::model::{LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES, LockedPackage, Lockfile};

const DEFAULT_REGISTRY_SOURCE: &str = "registry+https://registry.npmjs.org";

/// Verify that a parsed lockfile satisfies canonical fixed-point invariants.
pub fn verify_frozen_fixed_point(lockfile: &Lockfile) -> Result<(), LockfileError> {
    verify_frozen_fixed_point_for_layout(lockfile, None)
}

/// Verify canonical fixed-point invariants with an optional expected layout
/// (`Some(true)` for a workspace union, `Some(false)` for a standalone project).
///
/// Runs in O(P) time and zero lockfile cloning/re-serialization: parse-time
/// validation already guarantees content-address fidelity, importer order,
/// reachability, and instance-graph integrity, so this check focuses on the
/// cross-section and cross-row invariants a clean git text merge can break.
pub fn verify_frozen_fixed_point_for_layout(
    lockfile: &Lockfile,
    expect_workspace: Option<bool>,
) -> Result<(), LockfileError> {
    if lockfile.metadata.lockfile_version < LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES {
        return Ok(());
    }

    if expect_workspace == Some(false) {
        if !lockfile.workspace_packages.is_empty() {
            return Err(LockfileError::Deserialize(
                "Frozen lockfile fixed-point check failed: standalone lockfile contains [workspace-packages] entries. Run `lpm install` to regenerate lpm.lock.".to_string(),
            ));
        }
        if lockfile.workspace_root_peer_providers_fingerprint.is_some() {
            return Err(LockfileError::Deserialize(
                "Frozen lockfile fixed-point check failed: standalone lockfile contains top-level workspace-root-peer-providers-fingerprint. Run `lpm install` to regenerate lpm.lock.".to_string(),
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
    }

    if lockfile.has_workspace_projections() || expect_workspace == Some(true) {
        let mut mixed_sections: Vec<&'static str> = Vec::new();
        if !lockfile.packages.is_empty() {
            mixed_sections.push("[[packages]]");
        }
        if !lockfile.root_resolutions.is_empty() {
            mixed_sections.push("[root-resolutions]");
        }
        if !lockfile.root_aliases.is_empty() {
            mixed_sections.push("[root-aliases]");
        }
        if !lockfile.ambient_peer_installs.is_empty() {
            mixed_sections.push("ambient-peer-installs");
        }
        if !lockfile.patches.is_empty() {
            mixed_sections.push("[patches]");
        }
        if !lockfile.catalogs.is_empty() {
            mixed_sections.push("[catalogs]");
        }
        if !lockfile.provenance.is_empty() {
            mixed_sections.push("[provenance]");
        }
        if !lockfile.removed_peers.is_empty() {
            mixed_sections.push("removed-peers");
        }
        if !mixed_sections.is_empty() {
            return Err(LockfileError::Deserialize(format!(
                "Frozen lockfile fixed-point check failed: workspace union lockfile also contains standalone top-level section(s) {}. Run `lpm install` to regenerate lpm.lock.",
                mixed_sections.join(", ")
            )));
        }
        verify_artifact_consistency(lockfile.workspace_packages.values())?;
        return Ok(());
    }

    if expect_workspace != Some(true)
        && let Some(root_snapshot) = lockfile.importers.get(".")
        && *root_snapshot != root_snapshot.without_projection()
    {
        return Err(LockfileError::Deserialize(
            "Frozen lockfile fixed-point check failed: standalone lockfile importer \".\" contains workspace-projection fields. Run `lpm install` to regenerate lpm.lock.".to_string(),
        ));
    }
    verify_artifact_consistency(lockfile.packages.iter())?;
    Ok(())
}

type ArtifactKey<'a> = (&'a str, &'a str, &'a str);

/// Reject lockfiles where two rows representing the exact same remote/registry
/// artifact `(name, version, normalized_source)` record contradictory integrity
/// digests for the same SRI algorithm.
///
/// Member-relative local tarballs (`tarball+file:`) are excluded because two
/// workspace members can legitimately declare `file:./vendor.tgz` pointing to
/// distinct local files.
pub(crate) fn verify_artifact_consistency<'a>(
    packages: impl IntoIterator<Item = &'a LockedPackage>,
) -> Result<(), LockfileError> {
    let iter = packages.into_iter();
    let mut seen: HashMap<ArtifactKey<'a>, Vec<(&'a str, &'a str)>> =
        HashMap::with_capacity(iter.size_hint().0);
    for pkg in iter {
        let normalized_source = pkg
            .source
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_REGISTRY_SOURCE);
        if normalized_source.starts_with("tarball+")
            || normalized_source.starts_with("directory+")
            || normalized_source.starts_with("link+")
        {
            continue;
        }
        let Some(integrity) = pkg.integrity.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        let key = (pkg.name.as_str(), pkg.version.as_str(), normalized_source);
        let recorded = seen.entry(key).or_default();
        for token in integrity.split_ascii_whitespace() {
            let Some((algo, digest)) = token.split_once('-') else {
                continue;
            };
            if algo.is_empty() || digest.is_empty() {
                continue;
            }
            if let Some((_, prev_digest)) = recorded
                .iter()
                .find(|(prev_algo, _)| prev_algo.eq_ignore_ascii_case(algo))
            {
                if *prev_digest != digest {
                    return Err(LockfileError::Deserialize(format!(
                        "Frozen lockfile fixed-point check failed: package {}@{} has conflicting {algo} integrity hashes. Run `lpm install` to regenerate lpm.lock.",
                        pkg.name, pkg.version
                    )));
                }
            } else {
                recorded.push((algo, digest));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ImporterSnapshot, LockedPackage, LockedRootResolution};
    use std::collections::BTreeMap;

    fn sample_pkg(name: &str, version: &str, path: &str) -> LockedPackage {
        let source = DEFAULT_REGISTRY_SOURCE;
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
        verify_frozen_fixed_point_for_layout(&standalone, Some(false))
            .expect("valid standalone must pass");

        let mut union = Lockfile::new();
        union.absorb_importer(".", standalone).unwrap();
        union
            .absorb_importer("packages/a", valid_standalone("beta", "2.0.0"))
            .unwrap();
        verify_frozen_fixed_point_for_layout(&union, Some(true))
            .expect("valid workspace union must pass");
    }

    #[test]
    fn mixed_workspace_union_and_standalone_sections_fail_fixed_point_check() {
        let mut union = Lockfile::new();
        union
            .absorb_importer("packages/a", valid_standalone("beta", "2.0.0"))
            .unwrap();
        union
            .root_aliases
            .insert("alias".to_string(), "beta".to_string());
        let err = verify_frozen_fixed_point_for_layout(&union, Some(true))
            .unwrap_err()
            .to_string();
        assert!(err.contains("root-aliases"), "{err}");
    }

    #[test]
    fn empty_standalone_lockfile_with_ghost_workspace_importer_fails_fixed_point_check() {
        let mut standalone = Lockfile::new();
        standalone
            .importers
            .insert(".".to_string(), ImporterSnapshot::default());
        standalone.importers.insert(
            "packages/ghost".to_string(),
            ImporterSnapshot {
                dependencies: BTreeMap::new(),
                ..Default::default()
            },
        );
        let err = verify_frozen_fixed_point_for_layout(&standalone, Some(false))
            .unwrap_err()
            .to_string();
        assert!(err.contains("packages/ghost"), "{err}");
    }

    #[test]
    fn conflicting_integrity_hashes_for_same_artifact_fail_fixed_point_check() {
        let mut lf_a = valid_standalone("alpha", "1.0.0");
        let mut lf_b = valid_standalone("alpha", "1.0.0");
        lf_b.packages[0].integrity = Some(
            "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
                .to_string(),
        );
        lf_a.packages[0].instance_id = Some(lpm_common::PackageInstanceId::derive(
            "alpha",
            "1.0.0",
            DEFAULT_REGISTRY_SOURCE,
            "root/a/alpha",
        ));
        lf_a.root_resolutions.get_mut("alpha").unwrap().instance_id = lf_a.packages[0].instance_id;
        lf_b.packages[0].instance_id = Some(lpm_common::PackageInstanceId::derive(
            "alpha",
            "1.0.0",
            DEFAULT_REGISTRY_SOURCE,
            "root/b/alpha",
        ));
        lf_b.root_resolutions.get_mut("alpha").unwrap().instance_id = lf_b.packages[0].instance_id;

        let mut union = Lockfile::new();
        union.absorb_importer("packages/a", lf_a).unwrap();
        union.absorb_importer("packages/b", lf_b).unwrap();
        let err = verify_frozen_fixed_point_for_layout(&union, Some(true))
            .unwrap_err()
            .to_string();
        assert!(err.contains("conflicting sha512 integrity hashes"), "{err}");
    }

    #[test]
    fn member_relative_local_tarballs_with_distinct_hashes_pass_fixed_point_check() {
        let mut pkg_a = sample_pkg("vendor", "1.0.0", "root/a/vendor");
        pkg_a.source = Some("tarball+file:./vendor.tgz".to_string());
        let mut pkg_b = sample_pkg("vendor", "1.0.0", "root/b/vendor");
        pkg_b.source = Some("tarball+file:./vendor.tgz".to_string());
        pkg_b.integrity = Some(
            "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
                .to_string(),
        );
        verify_artifact_consistency([&pkg_a, &pkg_b])
            .expect("distinct member-relative local tarballs must not conflict");
    }

    #[test]
    fn omitted_source_normalizes_to_default_npm_registry_for_consistency() {
        let mut pkg_a = sample_pkg("alpha", "1.0.0", "root/a/alpha");
        pkg_a.source = None;
        let mut pkg_b = sample_pkg("alpha", "1.0.0", "root/b/alpha");
        pkg_b.integrity = Some(
            "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
                .to_string(),
        );
        let err = verify_artifact_consistency([&pkg_a, &pkg_b])
            .unwrap_err()
            .to_string();
        assert!(err.contains("conflicting sha512 integrity hashes"), "{err}");
    }

    #[test]
    fn mixed_sri_algorithms_do_not_falsely_contradict_and_different_tarball_hints_pass() {
        let mut pkg_a = sample_pkg("alpha", "1.0.0", "root/a/alpha");
        pkg_a.integrity = Some("sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string());
        pkg_a.tarball = Some("https://mirror-a.example/alpha-1.0.0.tgz?sig=secret".to_string());
        let mut pkg_b = sample_pkg("alpha", "1.0.0", "root/b/alpha");
        pkg_b.tarball = Some("https://mirror-b.example/alpha-1.0.0.tgz".to_string());
        verify_artifact_consistency([&pkg_a, &pkg_b])
            .expect("upgraded sha1->sha512 and differing mirror tarball hints must pass");
    }

    #[test]
    fn empty_workspace_union_with_root_projection_metadata_passes_when_workspace_expected() {
        let mut lf = Lockfile::new();
        let mut snap = ImporterSnapshot::default();
        snap.root_aliases
            .insert("alias".to_string(), "target".to_string());
        lf.importers.insert(".".to_string(), snap);
        verify_frozen_fixed_point_for_layout(&lf, Some(true))
            .expect("single-importer workspace union with projection metadata must pass");
    }
}
