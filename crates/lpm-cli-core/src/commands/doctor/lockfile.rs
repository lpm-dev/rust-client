use std::path::Path;

use crate::doctor_catalog;

use super::check::Check;

pub(super) enum DiagnosticLockfile {
    Loaded(Box<lpm_lockfile::ProjectLockfile>),
    Missing,
    Invalid(String),
}

impl DiagnosticLockfile {
    pub(super) fn load(project_dir: &Path) -> Self {
        match lpm_lockfile::Lockfile::read_for_project(project_dir) {
            Ok(mut project) => {
                project.content = String::new();
                Self::Loaded(Box::new(project))
            }
            Err(lpm_lockfile::LockfileError::NotFound(_)) => Self::Missing,
            Err(error) => Self::Invalid(error.to_string()),
        }
    }
}

pub(super) fn check_lockfile_state(lockfile: &DiagnosticLockfile) -> Vec<Check> {
    let mut checks = Vec::new();

    match lockfile {
        DiagnosticLockfile::Loaded(project) => {
            checks.push(Check::pass(&doctor_catalog::LOCKFILE_PRESENT, "lpm.lock"));
            let binary_path = project
                .path
                .with_file_name(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME);
            if std::fs::symlink_metadata(&binary_path).is_ok() {
                checks.push(Check::warn(
                    &doctor_catalog::LOCKFILE_BINARY_OBSOLETE,
                    "lpm.lockb is no longer used — run lpm doctor --fix to remove it",
                ));
            }
        }
        DiagnosticLockfile::Missing => checks.push(Check::warn(
            &doctor_catalog::LOCKFILE_MISSING,
            "not found — run: lpm install to generate",
        )),
        DiagnosticLockfile::Invalid(error) => {
            checks.push(Check::fail(&doctor_catalog::LOCKFILE_CORRUPT, error))
        }
    }

    checks
}

/// Fix: remove the obsolete `lpm.lockb` beside the project's `lpm.lock`.
pub(super) fn fix_obsolete_binary_lockfile(project_dir: &Path) -> Result<(), lpm_common::LpmError> {
    use lpm_common::LpmError;
    let expected_lock_path =
        lpm_lockfile::Lockfile::locate_for_project(project_dir).map_err(|error| match error {
            lpm_lockfile::LockfileError::NotFound(_) => {
                LpmError::NotFound("lpm.lock not found — cannot locate lpm.lockb".into())
            }
            error => lockfile_read_failure(project_dir, error),
        })?;
    let lock_root = expected_lock_path.parent().ok_or_else(|| {
        LpmError::Internal(format!(
            "cannot determine the project root for {}",
            expected_lock_path.display()
        ))
    })?;
    lpm_common::with_exclusive_lock(lpm_common::project_install_lock(lock_root), || {
        let lock_path = lpm_lockfile::Lockfile::locate_for_project(project_dir)
            .map_err(|error| lockfile_read_failure(project_dir, error))?;
        if lock_path != expected_lock_path {
            return Err(LpmError::ProjectFile(format!(
                "the owning lockfile changed from {} to {} while waiting for the install transaction; retry lpm doctor --fix",
                expected_lock_path.display(),
                lock_path.display(),
            )));
        }
        lpm_lockfile::remove_obsolete_binary_lockfile(&lock_path)
            .map_err(|error| LpmError::Io(std::io::Error::other(error.to_string())))
    })
}

/// A failure locating the project's `lpm.lock`, which reads and parses it: a
/// missing lockfile is `not_found`, a filesystem failure `io`, with the
/// operating system's kind when the read failed, and a file that isn't a
/// valid lockfile `lockfile`.
fn lockfile_read_failure(
    project_dir: &Path,
    error: lpm_lockfile::LockfileError,
) -> lpm_common::LpmError {
    use lpm_common::LpmError;
    let message = format!(
        "read lpm.lock for {} failed: {error}",
        project_dir.display()
    );
    match error {
        lpm_lockfile::LockfileError::NotFound(_) => LpmError::NotFound(message),
        lpm_lockfile::LockfileError::Read { kind, .. } => {
            LpmError::Io(std::io::Error::new(kind, message))
        }
        lpm_lockfile::LockfileError::Io(_) => LpmError::Io(std::io::Error::other(message)),
        _ => LpmError::Lockfile(message),
    }
}

pub(super) fn check_deps_in_sync(
    package: &lpm_workspace::PackageJson,
    lockfile: &DiagnosticLockfile,
) -> Option<Check> {
    let DiagnosticLockfile::Loaded(project) = lockfile else {
        return None;
    };
    let root_drift = importer_deps_drift(package, project.lockfile.importers.get("."));
    let mut member_drift_details = Vec::new();

    if project.importer == "."
        && let Ok(full) = lpm_lockfile::ValidatedLockfile::read_fast(&project.path)
    {
        let root_dir = project.path.parent().unwrap_or_else(|| Path::new("."));
        if full.as_lockfile().has_workspace_projections() {
            for (importer_key, snapshot) in &full.as_lockfile().importers {
                if importer_key == "." {
                    continue;
                }
                let member_pkg_path = root_dir.join(importer_key).join("package.json");
                let member_pkg = match lpm_common::read_text_regular_file_capped_with_metadata(
                    &member_pkg_path,
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                ) {
                    Ok((content, _)) => match serde_json::from_str::<lpm_workspace::PackageJson>(
                        lpm_common::strip_utf8_bom_str(&content),
                    ) {
                        Ok(pkg) => pkg,
                        Err(_) => {
                            member_drift_details
                                .push(format!("{importer_key} (invalid package.json)"));
                            continue;
                        }
                    },
                    Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                        member_drift_details.push(format!("{importer_key} (missing package.json)"));
                        continue;
                    }
                    Err(_) => {
                        member_drift_details
                            .push(format!("{importer_key} (unreadable package.json)"));
                        continue;
                    }
                };
                let changed = changed_dependency_sections(&member_pkg, snapshot);
                if !changed.is_empty() {
                    member_drift_details.push(format!("{importer_key} ({})", changed.join(", ")));
                }
            }
        }
        if let Ok(Some(workspace)) = lpm_workspace::discover_workspace(root_dir)
            && lpm_workspace::is_same_directory(&workspace.root, root_dir)
        {
            for member in &workspace.members {
                let Some(importer_key) = crate::commands::licenses::workspace_member_importer_key(
                    &workspace.root,
                    &member.path,
                ) else {
                    continue;
                };
                if importer_key != "." && !full.as_lockfile().importers.contains_key(&importer_key)
                {
                    member_drift_details.push(format!("{importer_key} (missing from lpm.lock)"));
                }
            }
        }
    }

    if root_drift.is_none() && member_drift_details.is_empty() {
        Some(Check::pass(
            &doctor_catalog::DEPS_SYNC_CLEAN,
            "lockfile matches package.json",
        ))
    } else if member_drift_details.is_empty()
        && let Some(detail) = root_drift
    {
        Some(Check::warn(&doctor_catalog::DEPS_SYNC_DRIFT, &detail))
    } else {
        let mut all_details = Vec::with_capacity(member_drift_details.len() + 1);
        if root_drift.is_some() {
            let root_summary = match project.lockfile.importers.get(".") {
                Some(snapshot) => {
                    let changed = changed_dependency_sections(package, snapshot);
                    if changed.is_empty() {
                        ". (manifest changed)".to_string()
                    } else {
                        format!(". ({})", changed.join(", "))
                    }
                }
                None => ". (missing from lpm.lock)".to_string(),
            };
            all_details.push(root_summary);
        }
        all_details.extend(member_drift_details);
        Some(Check::warn(
            &doctor_catalog::DEPS_SYNC_DRIFT,
            &format!(
                "lockfile differs in {} — run: lpm install",
                all_details.join("; ")
            ),
        ))
    }
}

fn importer_deps_drift(
    package: &lpm_workspace::PackageJson,
    snapshot: Option<&lpm_lockfile::ImporterSnapshot>,
) -> Option<String> {
    let expected = [
        ("dependencies", &package.dependencies),
        ("devDependencies", &package.dev_dependencies),
        ("optionalDependencies", &package.optional_dependencies),
        ("peerDependencies", &package.peer_dependencies),
    ];
    let Some(snapshot) = snapshot else {
        if expected
            .iter()
            .all(|(_, dependencies)| dependencies.is_empty())
        {
            return None;
        }
        return Some(
            "lockfile has no direct-dependency importer snapshot — run: lpm install".to_string(),
        );
    };
    let changed = changed_dependency_sections(package, snapshot);
    if changed.is_empty() {
        None
    } else {
        Some(format!(
            "lockfile importer differs in {} — run: lpm install",
            changed.join(", ")
        ))
    }
}

fn changed_dependency_sections(
    package: &lpm_workspace::PackageJson,
    snapshot: &lpm_lockfile::ImporterSnapshot,
) -> Vec<&'static str> {
    let expected = [
        ("dependencies", &package.dependencies),
        ("devDependencies", &package.dev_dependencies),
        ("optionalDependencies", &package.optional_dependencies),
        ("peerDependencies", &package.peer_dependencies),
    ];
    let actual = [
        ("dependencies", &snapshot.dependencies),
        ("devDependencies", &snapshot.dev_dependencies),
        ("optionalDependencies", &snapshot.optional_dependencies),
        ("peerDependencies", &snapshot.peer_dependencies),
    ];
    expected
        .iter()
        .zip(actual.iter())
        .filter_map(|((name, expected), (_, actual))| {
            (!maps_match(expected, actual)).then_some(*name)
        })
        .collect()
}

fn maps_match(
    expected: &std::collections::HashMap<String, String>,
    actual: &std::collections::BTreeMap<String, String>,
) -> bool {
    expected.len() == actual.len()
        && expected
            .iter()
            .all(|(name, spec)| actual.get(name) == Some(spec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor_catalog::Severity;

    fn structured_peers_lockfile() -> lpm_lockfile::Lockfile {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;
        lockfile
    }

    #[test]
    fn locate_for_project_matches_read_for_project_for_standalone_and_workspace_member() {
        let tmp = tempfile::tempdir().unwrap();
        let member = tmp.path().join("packages").join("app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        let mut lock = structured_peers_lockfile();
        lock.importers.insert(
            "packages/app".to_string(),
            lpm_lockfile::ImporterSnapshot::default(),
        );
        lock.write_to_file(&tmp.path().join(lpm_lockfile::LOCKFILE_NAME))
            .unwrap();

        let root_located = lpm_lockfile::Lockfile::locate_for_project(tmp.path()).unwrap();
        let root_read = lpm_lockfile::Lockfile::read_for_project(tmp.path())
            .unwrap()
            .path;
        assert_eq!(root_located, root_read);

        let member_located = lpm_lockfile::Lockfile::locate_for_project(&member).unwrap();
        let member_read = lpm_lockfile::Lockfile::read_for_project(&member)
            .unwrap()
            .path;
        assert_eq!(member_located, member_read);
        assert_eq!(member_located, tmp.path().join(lpm_lockfile::LOCKFILE_NAME));
    }

    fn check_deps_in_sync_at(project_dir: &Path) -> Option<Check> {
        let package = lpm_workspace::read_package_json(&project_dir.join("package.json")).ok()?;
        let lockfile = DiagnosticLockfile::load(project_dir);
        check_deps_in_sync(&package, &lockfile)
    }

    fn check_lockfile_state_at(project_dir: &Path) -> Vec<Check> {
        check_lockfile_state(&DiagnosticLockfile::load(project_dir))
    }

    #[test]
    fn deps_sync_uses_exact_name_matching() {
        // Bug: naive string search with `contains("name = \"a\"")` would match
        // a package named "react" if we searched for "a" because "a" appears inside "react".
        // The old code used `lock_content.contains(...)` which is too loose.
        // With proper lockfile parsing via find_package(), only exact matches work.
        let dir = tempfile::tempdir().unwrap();

        // Create package.json with dep "a"
        let pkg_json = serde_json::json!({
            "dependencies": {
                "a": "^1.0.0"
            }
        });
        std::fs::write(
            dir.path().join("package.json"),
            serde_json::to_string_pretty(&pkg_json).unwrap(),
        )
        .unwrap();

        // Create lockfile with "react" but NOT "a"
        let mut lockfile = structured_peers_lockfile();
        lockfile.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([(
                    "react".to_string(),
                    "18.0.0".to_string(),
                )]),
                ..Default::default()
            },
        );
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "react".to_string(),
            version: "18.0.0".to_string(),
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
        });
        lockfile
            .write_to_file(&dir.path().join("lpm.lock"))
            .unwrap();

        let result = check_deps_in_sync_at(dir.path());
        let check = result.expect("should return a check");
        // "a" should be reported as missing — it is NOT in the lockfile
        assert!(
            matches!(check.severity, Severity::Warn),
            "dep 'a' should be missing from lockfile"
        );
        assert!(check.detail.contains("dependencies"), "{}", check.detail);
    }

    #[test]
    fn deps_sync_finds_exact_match() {
        let dir = tempfile::tempdir().unwrap();

        let pkg_json = serde_json::json!({
            "dependencies": {
                "react": "^18.0.0"
            }
        });
        std::fs::write(
            dir.path().join("package.json"),
            serde_json::to_string_pretty(&pkg_json).unwrap(),
        )
        .unwrap();

        let mut lockfile = structured_peers_lockfile();
        lockfile.importers.insert(
            ".".to_string(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([(
                    "react".to_string(),
                    "^18.0.0".to_string(),
                )]),
                ..Default::default()
            },
        );
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "react".to_string(),
            version: "18.0.0".to_string(),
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
        });
        lockfile
            .write_to_file(&dir.path().join("lpm.lock"))
            .unwrap();

        let result = check_deps_in_sync_at(dir.path());
        let check = result.expect("should return a check");
        assert!(
            matches!(check.severity, Severity::Pass),
            "react should be found in lockfile"
        );
    }

    fn write_lockfile_with_importer(
        directory: &Path,
        snapshot: lpm_lockfile::ImporterSnapshot,
        packages: Vec<lpm_lockfile::LockedPackage>,
    ) {
        let mut lockfile = structured_peers_lockfile();
        lockfile.importers.insert(".".to_string(), snapshot);
        lockfile.packages = packages;
        lockfile.write_to_file(&directory.join("lpm.lock")).unwrap();
    }

    #[test]
    fn deps_sync_detects_changed_requested_range() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"react":"^18.0.0"}}"#,
        )
        .unwrap();
        write_lockfile_with_importer(
            dir.path(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([(
                    "react".to_string(),
                    "^17.0.0".to_string(),
                )]),
                ..Default::default()
            },
            Vec::new(),
        );

        let check = check_deps_in_sync_at(dir.path()).expect("dependency sync check");
        assert!(matches!(check.severity, Severity::Warn), "{}", check.detail);
        assert!(check.detail.contains("dependencies"), "{}", check.detail);
    }

    #[test]
    fn deps_sync_detects_removed_direct_dependency() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"empty"}"#).unwrap();
        write_lockfile_with_importer(
            dir.path(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([(
                    "removed".to_string(),
                    "^1.0.0".to_string(),
                )]),
                ..Default::default()
            },
            Vec::new(),
        );

        let check = check_deps_in_sync_at(dir.path()).expect("dependency sync check");
        assert!(matches!(check.severity, Severity::Warn), "{}", check.detail);
    }

    #[test]
    fn deps_sync_does_not_treat_a_transitive_package_as_a_direct_binding() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"react":"^18.0.0"}}"#,
        )
        .unwrap();
        let mut transitive = structured_peers_lockfile();
        transitive.add_package(lpm_lockfile::LockedPackage {
            name: "react".to_string(),
            version: "18.0.0".to_string(),
            ..Default::default()
        });
        write_lockfile_with_importer(
            dir.path(),
            lpm_lockfile::ImporterSnapshot::default(),
            transitive.packages,
        );

        let check = check_deps_in_sync_at(dir.path()).expect("dependency sync check");
        assert!(matches!(check.severity, Severity::Warn), "{}", check.detail);
    }

    #[test]
    fn deps_sync_detects_optional_dependency_drift() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"optionalDependencies":{"fsevents":"^2.3.3"}}"#,
        )
        .unwrap();
        write_lockfile_with_importer(
            dir.path(),
            lpm_lockfile::ImporterSnapshot::default(),
            Vec::new(),
        );

        let check = check_deps_in_sync_at(dir.path()).expect("dependency sync check");
        assert!(matches!(check.severity, Severity::Warn), "{}", check.detail);
        assert!(
            check.detail.contains("optionalDependencies"),
            "{}",
            check.detail
        );
    }

    // ── Lockfile state checks ───────────────────────────────────────────

    #[test]
    fn lockfile_check_no_lockfile_warns() {
        let dir = tempfile::tempdir().unwrap();
        let checks = check_lockfile_state_at(dir.path());
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].name(), "Lockfile");
        assert!(matches!(checks[0].severity, Severity::Warn));
        assert!(checks[0].detail.contains("not found"));
    }

    #[test]
    fn lockfile_check_existing_corrupt_toml_is_not_reported_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lpm.lock"), b"not = [valid").unwrap();

        let checks = check_lockfile_state_at(dir.path());
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].code(), "lockfile_corrupt");
        assert!(
            checks[0].detail.contains("failed to parse"),
            "{}",
            checks[0].detail
        );
    }

    #[test]
    fn lockfile_check_without_a_binary_lockfile_reports_only_the_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        lpm_lockfile::Lockfile::new()
            .write_to_file(&dir.path().join("lpm.lock"))
            .unwrap();

        let checks = check_lockfile_state_at(dir.path());
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].code(), "lockfile_present");
        assert!(matches!(checks[0].severity, Severity::Pass));
    }

    #[test]
    fn lockfile_check_warns_about_a_leftover_binary_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        lpm_lockfile::Lockfile::new()
            .write_to_file(&dir.path().join("lpm.lock"))
            .unwrap();
        std::fs::write(dir.path().join("lpm.lockb"), b"LPMB leftover").unwrap();

        let checks = check_lockfile_state_at(dir.path());
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[1].code(), "lockfile_binary_obsolete");
        assert!(matches!(checks[1].severity, Severity::Warn));
    }

    // ── Fix execution tests ─────────────────────────────────────────────

    #[test]
    fn fix_obsolete_binary_lockfile_removes_it_and_leaves_the_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        let lockfile_path = dir.path().join("lpm.lock");
        lpm_lockfile::Lockfile::new()
            .write_to_file(&lockfile_path)
            .unwrap();
        let lockfile_bytes = std::fs::read(&lockfile_path).unwrap();
        std::fs::write(dir.path().join("lpm.lockb"), b"LPMB leftover").unwrap();

        fix_obsolete_binary_lockfile(dir.path()).unwrap();

        assert!(!dir.path().join("lpm.lockb").exists());
        assert_eq!(std::fs::read(&lockfile_path).unwrap(), lockfile_bytes);
    }

    #[test]
    fn fix_obsolete_binary_lockfile_waits_for_the_install_transaction() {
        let dir = tempfile::tempdir().unwrap();
        lpm_lockfile::Lockfile::new()
            .write_to_file(&dir.path().join("lpm.lock"))
            .unwrap();
        let project_dir = dir.path().to_path_buf();
        let binary_path = project_dir.join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME);
        std::fs::write(&binary_path, b"LPMB leftover").unwrap();
        let lock_path = lpm_common::project_install_lock(&project_dir);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();

        lpm_common::with_exclusive_lock(&lock_path, || {
            let repair_project_dir = project_dir.clone();
            std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                finished_tx
                    .send(fix_obsolete_binary_lockfile(&repair_project_dir))
                    .unwrap();
            });
            started_rx.recv().unwrap();
            assert!(
                finished_rx
                    .recv_timeout(std::time::Duration::from_millis(200))
                    .is_err(),
                "the removal must wait for the active install transaction"
            );
            assert!(binary_path.exists());
            Ok::<_, lpm_common::LpmError>(())
        })
        .unwrap();

        finished_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the removal must finish after the install transaction releases its lock")
            .unwrap();
        assert!(!binary_path.exists());
    }

    #[test]
    fn fix_obsolete_binary_lockfile_fails_without_a_lockfile() {
        let dir = tempfile::tempdir().unwrap();

        let error = fix_obsolete_binary_lockfile(dir.path()).unwrap_err();

        assert_eq!(error.error_code(), "not_found");
        assert!(error.to_string().contains("not found"));
    }

    #[test]
    fn fix_obsolete_binary_lockfile_keeps_the_kind_of_a_lockfile_read_failure() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("lpm.lock");
        std::fs::create_dir(&lock_path).unwrap();
        std::fs::write(dir.path().join("lpm.lockb"), b"LPMB leftover").unwrap();
        let read_failure = lpm_common::read_text_regular_file_capped_with_metadata(
            &lock_path,
            lpm_lockfile::TOML_LOCKFILE_SIZE_CAP_BYTES,
        )
        .expect_err("a directory is not a readable lockfile");
        assert_ne!(read_failure.kind(), std::io::ErrorKind::Other);

        let error = fix_obsolete_binary_lockfile(dir.path()).unwrap_err();

        assert!(
            matches!(&error, lpm_common::LpmError::Io(io) if io.kind() == read_failure.kind()),
            "the read's kind must survive: {error:?}"
        );
        assert!(dir.path().join("lpm.lockb").exists());
    }

    #[test]
    fn fix_obsolete_binary_lockfile_reports_a_corrupt_lockfile_as_a_lockfile_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("lpm.lock"), "this is = not [ a lockfile\n").unwrap();
        std::fs::write(dir.path().join("lpm.lockb"), b"LPMB leftover").unwrap();

        let error = fix_obsolete_binary_lockfile(dir.path()).unwrap_err();

        assert_eq!(error.error_code(), "lockfile", "{error}");
        assert!(
            error
                .to_string()
                .contains(&dir.path().display().to_string()),
            "the error must name the project: {error}"
        );
        assert!(dir.path().join("lpm.lockb").exists());
    }

    #[test]
    fn fix_obsolete_binary_lockfile_reports_a_lockfile_corrupted_during_the_wait_as_a_lockfile_error()
     {
        let dir = tempfile::tempdir().unwrap();
        let project_dir = dir.path().to_path_buf();
        let lockfile_path = project_dir.join("lpm.lock");
        lpm_lockfile::Lockfile::new()
            .write_to_file(&lockfile_path)
            .unwrap();
        std::fs::write(project_dir.join("lpm.lockb"), b"LPMB leftover").unwrap();
        let lock_path = lpm_common::project_install_lock(&project_dir);
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();

        lpm_common::with_exclusive_lock(&lock_path, || {
            let repair_project_dir = project_dir.clone();
            std::thread::spawn(move || {
                finished_tx
                    .send(fix_obsolete_binary_lockfile(&repair_project_dir))
                    .unwrap();
            });
            assert!(
                finished_rx
                    .recv_timeout(std::time::Duration::from_millis(200))
                    .is_err(),
                "the removal must wait for the active install transaction"
            );
            std::fs::write(&lockfile_path, "this is = not [ a lockfile\n").unwrap();
            Ok::<_, lpm_common::LpmError>(())
        })
        .unwrap();

        let error = finished_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the removal must finish after the install transaction releases its lock")
            .unwrap_err();
        assert_eq!(error.error_code(), "lockfile", "{error}");
        assert!(project_dir.join("lpm.lockb").exists());
    }

    #[test]
    fn check_deps_in_sync_detects_workspace_member_drift_at_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let member = root.join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            member.join("package.json"),
            r#"{"name":"app","version":"1.0.0","dependencies":{"ms":"^2.1.3","lodash":"^4.17.21"}}"#,
        )
        .unwrap();

        let mut member_lock = structured_peers_lockfile();
        member_lock.importers.insert(
            ".".into(),
            lpm_lockfile::ImporterSnapshot {
                dependencies: std::collections::BTreeMap::from([("ms".into(), "^2.1.3".into())]),
                ..Default::default()
            },
        );
        let mut ws_lock = structured_peers_lockfile();
        ws_lock
            .absorb_importer("packages/app", member_lock)
            .unwrap();
        ws_lock.write_all(&root.join("lpm.lock")).unwrap();

        let root_pkg = lpm_workspace::read_package_json(&root.join("package.json")).unwrap();
        let diag = DiagnosticLockfile::load(root);
        let check = check_deps_in_sync(&root_pkg, &diag).expect("sync check");
        assert_eq!(check.code(), doctor_catalog::DEPS_SYNC_DRIFT.code);
        assert!(
            check.detail.contains("packages/app"),
            "drift check should name out-of-sync member: {}",
            check.detail
        );

        // Newly added workspace member absent from lpm.lock must also be flagged,
        // and simultaneous root + member drift must not nest `— run: lpm install`.
        let new_member = root.join("packages/new-pkg");
        std::fs::create_dir_all(&new_member).unwrap();
        std::fs::write(
            new_member.join("package.json"),
            r#"{"name":"new-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"],"dependencies":{"chalk":"^5.0.0"}}"#,
        )
        .unwrap();
        let updated_root_pkg =
            lpm_workspace::read_package_json(&root.join("package.json")).unwrap();
        let updated_check = check_deps_in_sync(&updated_root_pkg, &diag).expect("sync check");
        assert_eq!(updated_check.code(), doctor_catalog::DEPS_SYNC_DRIFT.code);
        assert!(
            updated_check
                .detail
                .contains("packages/new-pkg (missing from lpm.lock)"),
            "expected newly added member missing from lpm.lock: {}",
            updated_check.detail
        );
        assert_eq!(
            updated_check.detail.matches("run: lpm install").count(),
            1,
            "root + member drift must not nest multiple remediation hints: {}",
            updated_check.detail
        );
    }

    #[test]
    fn check_deps_in_sync_detects_first_workspace_member_missing_from_root_only_lockfile() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let first_member = root.join("packages/first");
        std::fs::create_dir_all(&first_member).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            first_member.join("package.json"),
            r#"{"name":"@ws/first","version":"1.0.0"}"#,
        )
        .unwrap();

        // Root-only lockfile with no workspace projections yet.
        let mut root_only_lock = structured_peers_lockfile();
        root_only_lock
            .importers
            .insert(".".into(), lpm_lockfile::ImporterSnapshot::default());
        root_only_lock.write_all(&root.join("lpm.lock")).unwrap();
        assert!(!root_only_lock.has_workspace_projections());

        let root_pkg = lpm_workspace::read_package_json(&root.join("package.json")).unwrap();
        let diag = DiagnosticLockfile::load(root);
        let check = check_deps_in_sync(&root_pkg, &diag).expect("sync check");
        assert_eq!(check.code(), doctor_catalog::DEPS_SYNC_DRIFT.code);
        assert!(
            check
                .detail
                .contains("packages/first (missing from lpm.lock)"),
            "expected first newly added workspace member to be flagged even on root-only lockfile: {}",
            check.detail
        );
    }
}
