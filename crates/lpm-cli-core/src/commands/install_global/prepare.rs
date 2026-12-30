use super::resolve::ResolvedSpec;
use lpm_common::Timestamp;
use lpm_common::{GlobalInstallsDirectory, LpmError, LpmRoot};
use lpm_global::{
    AliasEntry, IntentPayload, PackageEntry, PackageSource, PendingEntry, TxKind, WalRecord,
    WalWriter, read_for, read_marker, validated_install_root_relative, write_for,
};
use lpm_semver::Version;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub(super) struct PriorActiveSnapshot {
    pub(super) entry: PackageEntry,
    pub(super) aliases: BTreeMap<String, AliasEntry>,
    pub(super) prior_active_row_json: serde_json::Value,
    pub(super) prior_aliases_json: serde_json::Value,
    pub(super) was_pending_script_review: bool,
    pub(super) has_pending_commands: bool,
    pub(super) pending_aliases: BTreeMap<String, String>,
    pub(super) pending_replace: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct PrepResult {
    pub(super) tx_id: String,
    pub(super) name: String,
    pub(super) requested_spec: String,
    pub(super) version: Version,
    pub(super) saved_spec: String,
    pub(super) integrity: String,
    pub(super) source: PackageSource,
    pub(super) install_root: PathBuf,
    pub(super) install_root_relative: String,
    pub(super) prior_upgrade: Option<PriorActiveSnapshot>,
}

pub(super) fn prepare_locked(
    root: &LpmRoot,
    resolved: &ResolvedSpec,
    tx_id: String,
    allow_upgrade_existing: bool,
) -> Result<PrepResult, LpmError> {
    let mut manifest = read_for(root)?;

    let prior_upgrade = if let Some(active) = manifest.packages.get(&resolved.name).cloned() {
        if !allow_upgrade_existing {
            let update_target = if resolved.requested_spec.is_empty() {
                resolved.name.as_str()
            } else {
                resolved.requested_spec.as_str()
            };
            return Err(LpmError::Global(format!(
                "'{}' is already installed globally. Use `lpm global update {}` to upgrade or \
                 `lpm uninstall -g {}` first. (Use `lpm global update` to upgrade in-place.)",
                resolved.name, update_target, resolved.name
            )));
        }
        if active.source == PackageSource::LocalLink {
            return Err(LpmError::Global(format!(
                "'{}' is a local global link. Edit the linked checkout directly, or run \
                 `lpm global unlink {}` before installing from the registry.",
                resolved.name, resolved.name
            )));
        }
        let aliases: BTreeMap<String, AliasEntry> = manifest
            .aliases
            .iter()
            .filter(|(_, entry)| entry.package == resolved.name)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let prior_active_row_json = serde_json::json!({
            "saved_spec": active.saved_spec,
            "resolved": active.resolved,
            "integrity": active.integrity,
            "source": serde_json::to_value(active.source).unwrap_or(serde_json::Value::Null),
            "installed_at": active.installed_at.to_rfc3339(),
            "root": active.root,
            "commands": active.commands,
        });
        let prior_aliases_json = {
            let mut obj = serde_json::Map::new();
            for (alias_name, entry) in &aliases {
                obj.insert(
                    alias_name.clone(),
                    serde_json::json!({
                        "package": entry.package,
                        "bin": entry.bin,
                    }),
                );
            }
            serde_json::Value::Object(obj)
        };
        let prior_marker = validated_install_root_relative(&root.global_root(), &active.root)
            .ok()
            .and_then(|active_root| read_marker(&active_root).ok().flatten());
        let was_pending_script_review = prior_marker
            .as_ref()
            .is_some_and(lpm_global::InstallReadyMarker::is_pending_script_review);
        let has_pending_commands = prior_marker
            .as_ref()
            .is_some_and(lpm_global::InstallReadyMarker::has_pending_commands);
        let (pending_aliases, pending_replace) = prior_marker
            .filter(lpm_global::InstallReadyMarker::has_pending_commands)
            .map(|marker| (marker.pending_aliases, marker.pending_replace))
            .unwrap_or_default();
        Some(PriorActiveSnapshot {
            entry: active,
            aliases,
            prior_active_row_json,
            prior_aliases_json,
            was_pending_script_review,
            has_pending_commands,
            pending_aliases,
            pending_replace,
        })
    } else {
        None
    };
    if manifest.pending.contains_key(&resolved.name) {
        return Err(LpmError::Global(format!(
            "'{}' is already being installed by another process. Wait for it to finish or \
             check `~/.lpm/global/.tx.lock.pid` for a stale lock.",
            resolved.name
        )));
    }

    let base_install_root = root.install_root_for(&resolved.name, &resolved.version.to_string());
    let base_leaf = base_install_root
        .file_name()
        .ok_or_else(|| {
            LpmError::Global(format!(
                "global install root has no final path component: {}",
                base_install_root.display()
            ))
        })?
        .to_string_lossy()
        .into_owned();
    let base_relative = format!("installs/{base_leaf}");
    let (install_root, install_root_relative) = if prior_upgrade
        .as_ref()
        .is_some_and(|prior| prior.entry.root == base_relative)
        || manifest.install_root_is_referenced(&base_relative)
    {
        let staged_leaf = format!("{base_leaf}-u-{tx_id}");
        (
            root.global_installs().join(&staged_leaf),
            format!("installs/{staged_leaf}"),
        )
    } else {
        (base_install_root, base_relative)
    };

    // pre-install path-budget guard. Reject the
    // install up front if the chosen install root would push us over the
    // 247-char budget — failing fast with an actionable LPM_HOME hint
    // beats failing mid-extraction with cryptic platform errors. No-op
    // on POSIX; load-bearing for Windows (and for any scenario where
    // third-party tooling does not honour `\\?\` long-path prefixes).
    lpm_common::check_install_path_budget(&install_root)?;
    let install_leaf = install_root.file_name().ok_or_else(|| {
        LpmError::Global(format!(
            "global install root has no final path component: {}",
            install_root.display()
        ))
    })?;
    GlobalInstallsDirectory::open_or_create(root)?.open_or_create_install(install_leaf)?;
    // Remove any stale ready marker before reusing an unreferenced install
    // directory, failing closed on any I/O error other than NotFound so WAL
    // and manifest are never mutated with a stale marker still present.
    let stale_marker =
        lpm_common::as_extended_path(&install_root.join(lpm_common::INSTALL_READY_MARKER));
    match std::fs::remove_file(&stale_marker) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(LpmError::Io(error)),
    }

    // Write Intent + pending atomically: Intent first (fsynced), then
    // pending row. Crash between the two = recovery sees Intent without
    // pending, treats it as orphan (Case C).
    let mut wal = WalWriter::open(root.global_wal())?;
    let mut new_row_json = serde_json::json!({
        "saved_spec": resolved.saved_spec,
        "resolved": resolved.version.to_string(),
        "integrity": resolved.integrity,
        "source": serde_json::to_value(resolved.source).unwrap(),
        "started_at": Timestamp::now().to_rfc3339(),
        "root": install_root_relative,
        // commands: discovered at step 2; the marker is authoritative.
        "commands": Vec::<String>::new(),
    });
    let (kind, prior_active_row_json, prior_command_ownership_json, new_aliases_json, replaces) =
        if let Some(ref prior) = prior_upgrade {
            new_row_json["replaces_version"] =
                serde_json::Value::String(prior.entry.resolved.clone());
            (
                TxKind::Upgrade,
                Some(prior.prior_active_row_json.clone()),
                serde_json::json!({ "aliases": prior.prior_aliases_json }),
                prior.prior_aliases_json.clone(),
                Some(prior.entry.resolved.clone()),
            )
        } else {
            (
                TxKind::Install,
                None,
                serde_json::json!({}),
                serde_json::json!({}),
                None,
            )
        };
    wal.append(&WalRecord::Intent(Box::new(IntentPayload {
        tx_id: tx_id.clone(),
        kind,
        package: resolved.name.clone(),
        new_root_path: install_root.clone(),
        new_row_json,
        prior_active_row_json,
        prior_command_ownership_json,
        new_aliases_json,
        // Populated at commit-time if the user resolved collisions via
        // flags. prepare_locked runs before marker discovery, so
        // no collisions are known yet — empty delta here is correct.
        ownership_delta: Vec::new(),
        // Install never prunes trust, so the field stays empty and
        // serializes away via `skip_serializing_if`.
        uninstall_trust_prune: Vec::new(),
    })))?;

    manifest.pending.insert(
        resolved.name.clone(),
        PendingEntry {
            saved_spec: resolved.saved_spec.clone(),
            resolved: resolved.version.to_string(),
            integrity: resolved.integrity.clone(),
            source: resolved.source,
            started_at: Timestamp::now(),
            root: install_root_relative.clone(),
            commands: Vec::new(),
            replaces_version: replaces,
        },
    );
    write_for(root, &manifest)?;

    Ok(PrepResult {
        tx_id,
        name: resolved.name.clone(),
        requested_spec: resolved.requested_spec.clone(),
        version: resolved.version.clone(),
        saved_spec: resolved.saved_spec.clone(),
        integrity: resolved.integrity.clone(),
        source: resolved.source,
        install_root,
        install_root_relative,
        prior_upgrade,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn prepare_refuses_symlinked_install_root_before_writing_transaction_state() {
        let home = TempDir::new().unwrap();
        let victim = TempDir::new().unwrap();
        let root = LpmRoot::from_dir(home.path());
        std::fs::create_dir_all(root.global_installs()).unwrap();
        std::fs::write(victim.path().join("sentinel"), "keep").unwrap();
        symlink(victim.path(), root.install_root_for("pkg", "1.0.0")).unwrap();
        let resolved = ResolvedSpec {
            name: "pkg".into(),
            requested_spec: "pkg@1.0.0".into(),
            version: Version::parse("1.0.0").unwrap(),
            integrity: "sha512-test".into(),
            source: PackageSource::LpmDev,
            saved_spec: "^1.0.0".into(),
        };

        let error = prepare_locked(&root, &resolved, "tx-test".into(), false).unwrap_err();

        assert!(error.to_string().contains("global install root"));
        assert_eq!(
            std::fs::read_to_string(victim.path().join("sentinel")).unwrap(),
            "keep"
        );
        assert!(read_for(&root).unwrap().pending.is_empty());
        assert!(!root.global_wal().exists());
    }
}

#[cfg(test)]
mod portable_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn prepare_fails_closed_when_stale_ready_marker_cannot_be_removed() {
        let home = TempDir::new().unwrap();
        let root = LpmRoot::from_dir(home.path());
        let install_root = root.install_root_for("pkg", "1.0.0");
        // Place a directory at `.lpm-install-ready` so `remove_file` fails with non-NotFound.
        std::fs::create_dir_all(install_root.join(lpm_common::INSTALL_READY_MARKER)).unwrap();
        let resolved = ResolvedSpec {
            name: "pkg".into(),
            requested_spec: "pkg@1.0.0".into(),
            version: Version::parse("1.0.0").unwrap(),
            integrity: "sha512-test".into(),
            source: PackageSource::LpmDev,
            saved_spec: "^1.0.0".into(),
        };

        let err = prepare_locked(&root, &resolved, "tx-stale-marker".into(), false).unwrap_err();
        assert!(
            matches!(err, LpmError::Io(_)),
            "expected I/O error when stale marker cannot be removed, got: {err}"
        );
        assert!(read_for(&root).unwrap().pending.is_empty());
        assert!(!root.global_wal().exists());
    }
}
