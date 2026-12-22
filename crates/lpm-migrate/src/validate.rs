//! Post-conversion validation for migrated lockfiles.
//!
//! Checks completeness, integrity format, and root dependency coverage.
//! Returns a `Vec<String>` of warnings (empty = valid).

use lpm_lockfile::Lockfile;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Accepted integrity hash prefixes (SRI format).
///
/// `sha1-` is intentionally absent — old yarn-v1 / npm lockfiles
/// commonly carry sha1 entries, and migrating them verbatim silently
/// downgrades supply-chain assurance for unique-version packages that
/// aren't re-resolved. `lpm_common::integrity::Integrity::parse` also
/// rejects sha1 at install time, so a sha1 entry in the migrated
/// lockfile would block `lpm install` later with a less actionable
/// error than the migrate-time warning emitted here.
const VALID_INTEGRITY_PREFIXES: &[&str] = &["sha256-", "sha384-", "sha512-"];

/// Threshold for "huge lockfile" warning.
const HUGE_LOCKFILE_THRESHOLD: usize = 100_000;

/// Validate a converted lockfile for completeness and correctness.
///
/// Checks:
/// 1. Every dep reference in `dependencies` must exist as a package entry.
/// 2. All root deps from `package.json` should have lockfile entries.
/// 3. Integrity hashes must use valid SRI format.
/// 4. Warns on very large lockfiles (>100k packages).
pub fn validate(lockfile: &Lockfile, project_dir: &Path) -> Vec<String> {
    let mut warnings = Vec::new();

    check_completeness(lockfile, &mut warnings);
    check_root_deps(lockfile, project_dir, &mut warnings);
    check_integrity_format(lockfile, &mut warnings);
    check_cycles(lockfile, &mut warnings);
    check_size(lockfile, &mut warnings);

    warnings
}

/// Check that every dependency reference points to an existing package entry.
fn check_completeness(lockfile: &Lockfile, warnings: &mut Vec<String>) {
    // Build a set of (name, version) pairs for fast lookup
    let known: HashSet<(&str, &str)> = lockfile
        .packages
        .iter()
        .map(|p| (p.name.as_str(), p.version.as_str()))
        .collect();

    for pkg in &lockfile.packages {
        for dep_str in &pkg.dependencies {
            // Dependencies are formatted as "name@version"
            let Some((dep_name, dep_version)) = parse_dep_ref(dep_str) else {
                continue;
            };
            let target = pkg
                .alias_dependencies
                .iter()
                .find(|[local, _]| local == dep_name)
                .map_or(dep_name, |[_, target]| target.as_str());
            if !known.contains(&(target, dep_version)) {
                warnings.push(format!(
                    "missing dependency: {} requires {}@{} but it is not in the lockfile",
                    pkg.name, target, dep_version,
                ));
            }
        }
    }
}

/// The package a root dependency installs: the target of an `npm:` alias,
/// split at its last `@` as LPM's resolver splits it, or the dependency
/// itself.
fn root_dependency_target<'a>(name: &'a str, spec: Option<&'a str>) -> &'a str {
    let Some(body) = spec
        .and_then(|spec| spec.trim().strip_prefix("npm:"))
        .filter(|body| !body.is_empty())
    else {
        return name;
    };
    match body.rfind('@') {
        Some(0) | None => body,
        Some(at) => &body[..at],
    }
}

/// Check that all deps from package.json are present in the lockfile.
fn check_root_deps(lockfile: &Lockfile, project_dir: &Path, warnings: &mut Vec<String>) {
    #[derive(serde::Deserialize, Default)]
    #[serde(rename_all = "camelCase")]
    struct RootDepsManifest {
        #[serde(default)]
        dependencies: Option<serde_json::Value>,
        #[serde(default)]
        dev_dependencies: Option<serde_json::Value>,
    }

    let pkg_json_path = project_dir.join("package.json");
    let content = match lpm_common::read_text_file_capped(
        &pkg_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(c) => c,
        Err(_) => return, // No package.json — nothing to check
    };

    let manifest: RootDepsManifest =
        match serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)) {
            Ok(j) => j,
            Err(_) => return, // Malformed — skip
        };

    let lockfile_names: HashSet<&str> = lockfile.packages.iter().map(|p| p.name.as_str()).collect();

    // Check both dependencies and devDependencies
    for (field, section) in [
        ("dependencies", manifest.dependencies.as_ref()),
        ("devDependencies", manifest.dev_dependencies.as_ref()),
    ] {
        if let Some(deps) = section.and_then(|d| d.as_object()) {
            for (dep_name, spec) in deps {
                let target = root_dependency_target(dep_name, spec.as_str());
                if !lockfile_names.contains(target) {
                    warnings.push(format!(
                        "root dependency '{}' from package.json ({}) not found in lockfile",
                        dep_name, field,
                    ));
                }
            }
        }
    }
}

/// Check that integrity hashes use an accepted SRI prefix.
///
/// `sha1-` entries are surfaced with a dedicated message because they
/// are common in legacy lockfiles and the install pipeline will reject
/// them with a less actionable error — flagging the weakness at
/// migrate time gives the user a chance to refresh the affected
/// packages before depending on the migrated lockfile.
fn check_integrity_format(lockfile: &Lockfile, warnings: &mut Vec<String>) {
    for pkg in &lockfile.packages {
        if let Some(ref integrity) = pkg.integrity {
            if integrity.starts_with("sha1-") {
                warnings.push(format!(
                    "weak integrity hash for {}@{}: '{}' uses SHA-1, which lpm install will reject; \
                     re-resolve this package against the upstream registry to obtain a sha256-/sha512- entry",
                    pkg.name, pkg.version, integrity,
                ));
                continue;
            }
            let valid = VALID_INTEGRITY_PREFIXES
                .iter()
                .any(|prefix| integrity.starts_with(prefix));
            if !valid {
                warnings.push(format!(
                    "invalid integrity format for {}@{}: '{}' (expected sha256-/sha384-/sha512- prefix)",
                    pkg.name, pkg.version, integrity,
                ));
            }
        }
    }
}

/// Check for dependency cycles in the lockfile.
///
/// Uses iterative DFS with explicit coloring to detect back-edges.
/// Cycles in a lockfile typically indicate a corrupt or hand-edited file.
fn check_cycles(lockfile: &Lockfile, warnings: &mut Vec<String>) {
    let n = lockfile.packages.len();
    let mut id_to_idx: HashMap<(&str, &str), usize> = HashMap::with_capacity(n);
    for (i, pkg) in lockfile.packages.iter().enumerate() {
        id_to_idx.insert((pkg.name.as_str(), pkg.version.as_str()), i);
    }

    let adj_idx: Vec<Vec<usize>> = lockfile
        .packages
        .iter()
        .map(|p| {
            p.dependencies
                .iter()
                .filter_map(|dep| parse_dep_ref(dep).and_then(|pair| id_to_idx.get(&pair).copied()))
                .collect()
        })
        .collect();

    // DFS with three colors: White (unvisited), Gray (in current path), Black (fully explored)
    #[derive(Clone, Copy, PartialEq)]
    enum Color {
        White,
        Gray,
        Black,
    }

    let mut color = vec![Color::White; n];
    let mut cycle_found = false;

    for start in 0..n {
        if color[start] != Color::White {
            continue;
        }
        // Iterative DFS
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)]; // (node, next_child_idx)
        color[start] = Color::Gray;

        while let Some((node, child_idx)) = stack.last_mut() {
            if *child_idx >= adj_idx[*node].len() {
                color[*node] = Color::Black;
                stack.pop();
                continue;
            }
            let neighbor = adj_idx[*node][*child_idx];
            *child_idx += 1;

            match color[neighbor] {
                Color::White => {
                    color[neighbor] = Color::Gray;
                    stack.push((neighbor, 0));
                }
                Color::Gray => {
                    // Back-edge: cycle detected
                    if !cycle_found {
                        let cycle_pkg = &lockfile.packages[neighbor];
                        warnings.push(format!(
                            "dependency cycle detected involving {}@{} — \
                             this may indicate a corrupt lockfile",
                            cycle_pkg.name, cycle_pkg.version,
                        ));
                        cycle_found = true;
                    }
                }
                Color::Black => {} // Already fully explored, cross-edge
            }
        }

        if cycle_found {
            break; // One warning is enough
        }
    }
}

/// Warn if the lockfile is unusually large.
fn check_size(lockfile: &Lockfile, warnings: &mut Vec<String>) {
    if lockfile.packages.len() > HUGE_LOCKFILE_THRESHOLD {
        warnings.push(format!(
            "very large lockfile: {} packages (consider auditing for unnecessary dependencies)",
            lockfile.packages.len(),
        ));
    }
}

/// Parse a dep ref like "name@version" into (name, version).
#[inline]
fn parse_dep_ref(s: &str) -> Option<(&str, &str)> {
    let (name, version) = s.rsplit_once('@')?;
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name, version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_lockfile::{LOCKFILE_VERSION, LockedPackage, LockfileMetadata};

    fn make_lockfile(packages: Vec<LockedPackage>) -> Lockfile {
        Lockfile {
            metadata: LockfileMetadata {
                lockfile_version: LOCKFILE_VERSION,
                resolved_with: Some("migrate".to_string()),
                auto_isolated_peer_conflicts: false,
            },
            importers: lpm_lockfile::ImporterSnapshots::new(),
            patches: lpm_lockfile::LockfilePatches::new(),
            catalogs: lpm_lockfile::CatalogSnapshots::new(),
            provenance: std::collections::BTreeMap::new(),
            packages,
            workspace_packages: std::collections::BTreeMap::new(),
            workspace_root_peer_providers_fingerprint: None,
            root_aliases: std::collections::BTreeMap::new(),
            root_resolutions: lpm_lockfile::RootResolutions::new(),
            ambient_peer_installs: Vec::new(),
            removed_peers: std::collections::BTreeMap::new(),
            runtimes: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn root_dependencies_are_read_from_a_package_json_with_a_byte_order_mark() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            "\u{FEFF}{\"dependencies\": {\"express\": \"^4.0.0\"}}",
        )
        .unwrap();
        let mut warnings = Vec::new();

        check_root_deps(&make_lockfile(Vec::new()), dir.path(), &mut warnings);

        assert_eq!(
            warnings,
            ["root dependency 'express' from package.json (dependencies) not found in lockfile"]
        );
    }

    #[test]
    fn valid_passes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies": {"express": "^4.0.0"}}"#,
        )
        .unwrap();

        let lockfile = make_lockfile(vec![
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "express".to_string(),
                version: "4.22.1".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
                integrity: Some("sha512-abc".to_string()),
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["accepts@1.3.8".to_string()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "accepts".to_string(),
                version: "1.3.8".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
                integrity: Some("sha512-def".to_string()),
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
        ]);

        let warnings = validate(&lockfile, dir.path());
        assert!(
            warnings.is_empty(),
            "expected no warnings, got: {:?}",
            warnings
        );
    }

    #[test]
    fn missing_dep_detected() {
        let dir = tempfile::tempdir().unwrap();

        let lockfile = make_lockfile(vec![LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "express".to_string(),
            version: "4.22.1".to_string(),
            source: None,
            integrity: Some("sha512-abc".to_string()),
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,

            dependencies: vec!["missing-dep@1.0.0".to_string()],
            alias_dependencies: vec![],
            optional_dependencies: Vec::new(),
            peers: vec![],
            peer_edges: Vec::new(),
            tarball: None,
        }]);

        let warnings = validate(&lockfile, dir.path());
        assert!(warnings.iter().any(|w| w.contains("missing dependency")));
        assert!(warnings.iter().any(|w| w.contains("missing-dep")));
    }

    #[test]
    fn missing_root_dep() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies": {"express": "^4.0.0", "lodash": "^4.0.0"}}"#,
        )
        .unwrap();

        let lockfile = make_lockfile(vec![LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "express".to_string(),
            version: "4.22.1".to_string(),
            source: None,
            integrity: Some("sha512-abc".to_string()),
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,

            dependencies: vec![],
            alias_dependencies: vec![],
            optional_dependencies: Vec::new(),
            peers: vec![],
            peer_edges: Vec::new(),
            tarball: None,
        }]);

        let warnings = validate(&lockfile, dir.path());
        assert!(warnings.iter().any(|w| w.contains("lodash")));
        assert!(warnings.iter().any(|w| w.contains("root dependency")));
    }

    #[test]
    fn aliased_dependencies_count_as_present_under_the_package_they_install() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies": {"utils": "npm:@corp/utils@^1.0.0", "app-lib": "^2.0.0"}}"#,
        )
        .unwrap();
        let package =
            |name: &str, version: &str, published_as: Option<&str>| crate::MigratedPackage {
                lockfile_key: None,
                name: name.to_owned(),
                version: version.to_owned(),
                resolved: None,
                integrity: None,
                dependencies: Vec::new(),
                is_optional: false,
                is_dev: false,
                published_as: published_as.map(str::to_owned),
                fetched_from: crate::FetchedFrom::Registry,
            };
        let mut dependent = package("app-lib", "2.0.0", None);
        dependent.dependencies = vec![("utils".to_owned(), "1.0.0".to_owned())];
        let (lockfile, _) = crate::normalize::to_lockfile(vec![
            dependent,
            package("utils", "1.0.0", Some("@corp/utils")),
        ])
        .unwrap();

        let warnings = validate(&lockfile, dir.path());
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn invalid_integrity() {
        let dir = tempfile::tempdir().unwrap();

        let lockfile = make_lockfile(vec![LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "bad-pkg".to_string(),
            version: "1.0.0".to_string(),
            source: None,
            integrity: Some("md5-notvalid".to_string()),
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,

            dependencies: vec![],
            alias_dependencies: vec![],
            optional_dependencies: Vec::new(),
            peers: vec![],
            peer_edges: Vec::new(),
            tarball: None,
        }]);

        let warnings = validate(&lockfile, dir.path());
        assert!(warnings.iter().any(|w| w.contains("invalid integrity")));
    }

    #[test]
    fn no_package_json_no_root_warnings() {
        let dir = tempfile::tempdir().unwrap();
        // Don't create package.json

        let lockfile = make_lockfile(vec![LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "express".to_string(),
            version: "4.22.1".to_string(),
            source: None,
            integrity: Some("sha512-abc".to_string()),
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,

            dependencies: vec![],
            alias_dependencies: vec![],
            optional_dependencies: Vec::new(),
            peers: vec![],
            peer_edges: Vec::new(),
            tarball: None,
        }]);

        let warnings = validate(&lockfile, dir.path());
        // Should have no root dep warnings (no package.json to compare against)
        assert!(
            !warnings.iter().any(|w| w.contains("root dependency")),
            "unexpected root dep warnings: {:?}",
            warnings
        );
    }

    #[test]
    fn huge_lockfile_no_warning_below_threshold() {
        let mut warnings = Vec::new();
        let lockfile = make_lockfile(Vec::new());
        check_size(&lockfile, &mut warnings);
        assert!(warnings.is_empty(), "empty lockfile should not warn");
    }

    #[test]
    fn huge_lockfile_warns_above_threshold() {
        let mut warnings = Vec::new();
        // Build a lockfile that exceeds the threshold
        let packages: Vec<LockedPackage> = (0..HUGE_LOCKFILE_THRESHOLD + 1)
            .map(|i| LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: format!("pkg-{i}"),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            })
            .collect();
        let lockfile = make_lockfile(packages);
        check_size(&lockfile, &mut warnings);
        assert!(
            warnings.iter().any(|w| w.contains("very large lockfile")),
            "should warn about huge lockfile"
        );
    }

    #[test]
    fn sha256_sha384_sha512_prefixes_accepted_without_warning() {
        let dir = tempfile::tempdir().unwrap();

        let lockfile = make_lockfile(vec![
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "a".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: Some("sha256-abc".to_string()),
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "b".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: Some("sha384-def".to_string()),
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "c".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: Some("sha512-ghi".to_string()),
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
        ]);

        let warnings = validate(&lockfile, dir.path());
        assert!(
            !warnings.iter().any(|w| w.contains("integrity")),
            "got unexpected integrity warnings: {:?}",
            warnings,
        );
    }

    /// SHA-1 entries surface a dedicated weak-hash warning so the user
    /// can re-resolve before install (where the integrity parser will
    /// hard-reject the entry with a less actionable message). Pre-fix,
    /// `sha1-` was on the accepted-prefix list and migrated lockfiles
    /// silently carried the weaker hash forward.
    #[test]
    fn sha1_integrity_surfaces_weak_hash_warning() {
        let dir = tempfile::tempdir().unwrap();

        let lockfile = make_lockfile(vec![LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "legacy-pkg".to_string(),
            version: "1.0.0".to_string(),
            source: None,
            integrity: Some("sha1-abcdef".to_string()),
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,

            dependencies: vec![],
            alias_dependencies: vec![],
            optional_dependencies: Vec::new(),
            peers: vec![],
            peer_edges: Vec::new(),
            tarball: None,
        }]);

        let warnings = validate(&lockfile, dir.path());
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("legacy-pkg") && w.contains("SHA-1")),
            "expected weak-hash warning for legacy-pkg, got: {:?}",
            warnings,
        );
    }

    #[test]
    fn parse_dep_ref_regular() {
        let (name, ver) = parse_dep_ref("express@4.22.1").unwrap();
        assert_eq!(name, "express");
        assert_eq!(ver, "4.22.1");
    }

    #[test]
    fn parse_dep_ref_scoped() {
        let (name, ver) = parse_dep_ref("@babel/core@7.24.0").unwrap();
        assert_eq!(name, "@babel/core");
        assert_eq!(ver, "7.24.0");
    }

    #[test]
    fn cycle_detection_finds_direct_cycle() {
        let dir = tempfile::tempdir().unwrap();

        let lockfile = make_lockfile(vec![
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "a".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["b@1.0.0".to_string()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "b".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["a@1.0.0".to_string()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
        ]);

        let warnings = validate(&lockfile, dir.path());
        assert!(
            warnings.iter().any(|w| w.contains("cycle")),
            "expected cycle warning, got: {:?}",
            warnings,
        );
    }

    #[test]
    fn cycle_detection_finds_transitive_cycle() {
        let dir = tempfile::tempdir().unwrap();

        let lockfile = make_lockfile(vec![
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "a".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["b@1.0.0".to_string()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "b".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["c@1.0.0".to_string()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "c".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["a@1.0.0".to_string()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
        ]);

        let warnings = validate(&lockfile, dir.path());
        assert!(
            warnings.iter().any(|w| w.contains("cycle")),
            "expected cycle warning, got: {:?}",
            warnings,
        );
    }

    #[test]
    fn no_cycle_in_dag() {
        let dir = tempfile::tempdir().unwrap();

        let lockfile = make_lockfile(vec![
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "a".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["b@1.0.0".to_string(), "c@1.0.0".to_string()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "b".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec!["c@1.0.0".to_string()],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
            LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: "c".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                integrity: None,
                unpacked_size: None,
                manifest_fingerprint: None,
                registry_signatures: Vec::new(),
                registry_published_at: None,
                os: Vec::new(),
                cpu: Vec::new(),
                libc: Vec::new(),
                node_engine: None,
                optional: false,

                dependencies: vec![],
                alias_dependencies: vec![],
                optional_dependencies: Vec::new(),
                peers: vec![],
                peer_edges: Vec::new(),
                tarball: None,
            },
        ]);

        let warnings = validate(&lockfile, dir.path());
        assert!(
            !warnings.iter().any(|w| w.contains("cycle")),
            "unexpected cycle warning: {:?}",
            warnings,
        );
    }

    #[test]
    fn scoped_package_cycle_is_detected_without_false_negatives() {
        let dir = tempfile::tempdir().unwrap();
        let make_pkg = |name: &str, version: &str, dep: &str| LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: name.to_string(),
            version: version.to_string(),
            source: None,
            integrity: Some("sha512-abc".to_string()),
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,
            dependencies: vec![dep.to_string()],
            alias_dependencies: vec![],
            optional_dependencies: Vec::new(),
            peers: vec![],
            peer_edges: Vec::new(),
            tarball: None,
        };
        let lockfile = make_lockfile(vec![
            make_pkg("@scope/a", "1.0.0", "@scope/b@2.0.0"),
            make_pkg("@scope/b", "2.0.0", "@scope/a@1.0.0"),
        ]);

        let warnings = validate(&lockfile, dir.path());
        assert!(
            warnings.iter().any(|w| w.contains("dependency cycle")),
            "expected cycle warning for scoped packages, got: {warnings:?}"
        );
    }
}
