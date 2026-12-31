pub(super) mod fs;

use super::*;
type ManifestDirectoryIdentities =
    BTreeMap<PathBuf, crate::commands::publish_common::DirectoryIdentity>;
pub(super) use fs::*;

#[cfg(test)]
pub(crate) fn write_planned_manifests(
    workspace_root: &Path,
    manifests: &[PlannedManifest],
    operation: ReleaseTransactionOperation,
) -> Result<(), LpmError> {
    if manifests.is_empty() {
        return Ok(());
    }
    let transaction = apply_planned_manifests_with(
        workspace_root,
        manifests,
        operation,
        None,
        write_manifest_target_durable,
    )?;
    transaction.commit()
}

pub(super) struct AppliedReleaseTransaction {
    canonical_root: PathBuf,
    root: cap_std::fs::Dir,
    state: ReleaseStateDirectory,
    allowed_manifests: Vec<PathBuf>,
    journal_bytes: Vec<u8>,
    commit: ReleaseApplyCommit,
    expected_version_parent: Option<cap_std::fs::Dir>,
    expected_member_parents: ManifestDirectoryIdentities,
}

impl AppliedReleaseTransaction {
    pub(super) fn commit(self) -> Result<(), LpmError> {
        if let Err(error) = persist_release_commit_in(&self.state, &self.commit)
            && let Some(failure) =
                undurable_commit_failure(&self.state, &self.journal_bytes, &error)
        {
            return Err(LpmError::Release(format!(
                "release manifests were written but the durable commit marker failed: {failure}; the transaction journal was preserved for recovery"
            )));
        }
        super::fault_injection::abort_after_release_commit();
        if let Err(error) =
            remove_committed_release_journal_in(&self.state, &self.journal_bytes, &self.commit)
        {
            return Err(LpmError::Release(format!(
                "release transaction committed, but its recovery journal could not be cleaned up: {}; retry the same operation to confirm completion",
                release_detail(&error)
            )));
        }
        Ok(())
    }

    /// Where this transaction's journal stands, for an error that leaves
    /// it in place.
    pub(super) fn journal_state(&self) -> String {
        release_journal_state(&self.state)
    }

    pub(super) fn rollback<T>(self, primary: LpmError) -> Result<T, LpmError> {
        rollback_after_apply_error(
            &self.canonical_root,
            &self.root,
            &self.state,
            &self.allowed_manifests,
            &self.journal_bytes,
            self.expected_version_parent.as_ref(),
            &self.expected_member_parents,
            &[],
            primary,
        )
    }
}

#[cfg(test)]
pub(super) fn apply_planned_manifests_with(
    workspace_root: &Path,
    manifests: &[PlannedManifest],
    operation: ReleaseTransactionOperation,
    version_git: Option<VersionGitTransaction>,
    write_manifest: impl FnMut(&ManifestTarget, &[u8]) -> std::io::Result<()>,
) -> Result<AppliedReleaseTransaction, LpmError> {
    apply_planned_release_with(
        workspace_root,
        manifests,
        &[],
        operation,
        version_git,
        write_manifest,
    )
}

#[cfg(test)]
pub(super) fn apply_planned_release_with(
    workspace_root: &Path,
    manifests: &[PlannedManifest],
    change_files: &[ChangeFileWrite],
    operation: ReleaseTransactionOperation,
    version_git: Option<VersionGitTransaction>,
    write_manifest: impl FnMut(&ManifestTarget, &[u8]) -> std::io::Result<()>,
) -> Result<AppliedReleaseTransaction, LpmError> {
    let canonical_root = canonical_workspace_root(workspace_root)?;
    let root = open_root_directory_nofollow(&canonical_root)?;
    let state = open_release_state_directory_from_open_root(&canonical_root, &root, true)?
        .ok_or_else(|| {
            LpmError::Release("could not create the release transaction directory".into())
        })?;
    ensure_no_pending_release_transaction_in(&state)?;
    let resolved = resolve_planned_manifests_from_open_root(&canonical_root, &root, manifests)?;
    apply_resolved_manifests_with(
        ReleaseWriteContext {
            canonical_root,
            root,
            state,
            expected_version_parent: None,
        },
        resolved,
        change_files,
        operation,
        version_git,
        write_manifest,
    )
}

pub(super) struct ReleaseWriteContext {
    pub(super) canonical_root: PathBuf,
    pub(super) root: cap_std::fs::Dir,
    pub(super) state: ReleaseStateDirectory,
    pub(super) expected_version_parent: Option<cap_std::fs::Dir>,
}

/// Writes `resolved` manifests, then `change_files`, under one journal: a
/// failure or an interruption before the commit marker puts all of them
/// back, and after it none is written again.
pub(super) fn apply_resolved_manifests_with(
    context: ReleaseWriteContext,
    resolved: Vec<ResolvedPlannedManifest<'_>>,
    change_files: &[ChangeFileWrite],
    operation: ReleaseTransactionOperation,
    version_git: Option<VersionGitTransaction>,
    mut write_manifest: impl FnMut(&ManifestTarget, &[u8]) -> std::io::Result<()>,
) -> Result<AppliedReleaseTransaction, LpmError> {
    let ReleaseWriteContext {
        canonical_root,
        root,
        state,
        expected_version_parent,
    } = context;
    let expected_member_parents = resolved
        .iter()
        .map(|manifest| {
            crate::commands::publish_common::DirectoryIdentity::from_directory(
                &manifest.target.parent,
            )
            .map(|identity| (manifest.relative.clone(), identity))
            .map_err(LpmError::Io)
        })
        .collect::<Result<ManifestDirectoryIdentities, LpmError>>()?;
    let (journal_bytes, commit) =
        serialize_planned_release_journal(&resolved, change_files, operation, version_git)?;
    ensure_change_files_unchanged(&root, change_files)?;
    persist_release_journal_in(&state, &journal_bytes)?;
    let all_change_files: Vec<OsString> =
        change_files.iter().map(|file| file.name.clone()).collect();
    let allowed_manifests = resolved
        .iter()
        .map(|manifest| manifest.target.display.clone())
        .collect::<Vec<_>>();

    let mut pending = resolved.into_iter().enumerate();
    while let Some((index, resolved_manifest)) = pending.next() {
        let manifest = resolved_manifest.manifest;
        let result = (|| {
            let named = open_manifest_target(&root, &canonical_root, &resolved_manifest.relative)?;
            validate_member_parent(
                &named,
                &resolved_manifest.relative,
                Some(&expected_member_parents),
            )?;
            let current = read_manifest_target(&resolved_manifest.target)?;
            if current.as_slice() != manifest.original_bytes.as_ref() {
                return Err(LpmError::Release(format!(
                    "{} changed after the release journal was created",
                    resolved_manifest.target.display.display()
                )));
            }
            write_manifest(&resolved_manifest.target, &manifest.updated_bytes).map_err(LpmError::Io)
        })();
        if let Err(error) = result {
            drop(resolved_manifest);
            drop(pending);
            return rollback_after_apply_error(
                &canonical_root,
                &root,
                &state,
                &allowed_manifests,
                &journal_bytes,
                expected_version_parent.as_ref(),
                &expected_member_parents,
                &all_change_files,
                error,
            );
        }
        super::fault_injection::abort_after_manifest_write(index + 1);
    }
    for relative in expected_member_parents.keys() {
        let result = open_manifest_target(&root, &canonical_root, relative).and_then(|target| {
            validate_member_parent(&target, relative, Some(&expected_member_parents))
        });
        if let Err(error) = result {
            return rollback_after_apply_error(
                &canonical_root,
                &root,
                &state,
                &allowed_manifests,
                &journal_bytes,
                expected_version_parent.as_ref(),
                &expected_member_parents,
                &all_change_files,
                error,
            );
        }
    }
    if let Err(failure) = write_change_files(&root, change_files) {
        return rollback_after_apply_error(
            &canonical_root,
            &root,
            &state,
            &allowed_manifests,
            &journal_bytes,
            expected_version_parent.as_ref(),
            &expected_member_parents,
            &all_change_files[failure.written..],
            failure.error,
        );
    }
    super::fault_injection::abort_after_change_files();

    Ok(AppliedReleaseTransaction {
        canonical_root,
        root,
        state,
        allowed_manifests,
        journal_bytes,
        commit,
        expected_version_parent,
        expected_member_parents,
    })
}

/// Refuses a release whose change files no longer hold what it planned
/// from, before it writes anything.
fn ensure_change_files_unchanged(
    root: &cap_std::fs::Dir,
    files: &[ChangeFileWrite],
) -> Result<(), LpmError> {
    use cap_fs_ext::DirExt as _;

    if files.is_empty() {
        return Ok(());
    }
    let changes = root.open_dir_nofollow(CHANGES_DIR).map_err(LpmError::Io)?;
    files
        .iter()
        .try_for_each(|file| ensure_change_file_unchanged(&changes, file))
}

fn ensure_change_file_unchanged(
    changes: &cap_std::fs::Dir,
    file: &ChangeFileWrite,
) -> Result<(), LpmError> {
    let display = format!("{CHANGES_DIR}/{}", file.name.to_string_lossy());
    if read_change_file(changes, &file.name, &display)? != file.original {
        return Err(LpmError::Release(format!(
            "{display} changed during the release; run the release again"
        )));
    }
    Ok(())
}

/// A failure partway through [`write_change_files`]: the files from
/// `written` on hold what they held before it ran.
pub(super) struct ChangeFilesFailure {
    pub(super) written: usize,
    pub(super) error: LpmError,
}

/// Writes what stays of each change file, or removes it, durably, after
/// checking it still holds what the release planned from, and that
/// `lpm-changes/` is still the directory written, so a replaced one isn't
/// left holding the entries the release reports as applied.
pub(super) fn write_change_files(
    root: &cap_std::fs::Dir,
    files: &[ChangeFileWrite],
) -> Result<(), Box<ChangeFilesFailure>> {
    use crate::commands::publish_common::DirectoryIdentity;
    use cap_fs_ext::DirExt as _;

    if files.is_empty() {
        return Ok(());
    }
    let failure =
        |written: usize| move |error: LpmError| Box::new(ChangeFilesFailure { written, error });
    let changes = root
        .open_dir_nofollow(CHANGES_DIR)
        .map_err(LpmError::Io)
        .map_err(failure(0))?;
    let identity = DirectoryIdentity::from_directory(&changes)
        .map_err(LpmError::Io)
        .map_err(failure(0))?;
    for (index, file) in files.iter().enumerate() {
        ensure_change_file_unchanged(&changes, file).map_err(failure(index))?;
        match &file.kept {
            Some(kept) => write_change_file(&changes, &file.name, kept.as_bytes()),
            None => changes.remove_file(&file.name),
        }
        .map_err(LpmError::Io)
        .map_err(failure(index))?;
        #[cfg(test)]
        AFTER_CHANGE_FILE_WRITE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
    }
    let written = files.len();
    sync_cap_directory(&changes)
        .map_err(LpmError::Io)
        .map_err(failure(written))?;
    let named = root
        .open_dir_nofollow(CHANGES_DIR)
        .and_then(|named| DirectoryIdentity::from_directory(&named));
    if named.map_err(LpmError::Io).map_err(failure(written))? != identity {
        return Err(failure(written)(LpmError::Release(format!(
            "{CHANGES_DIR}/ was replaced during the release; run the release again"
        ))));
    }
    Ok(())
}

/// Replaces or creates the change file `name`, its content synced; the
/// caller syncs the directory once for all of them.
fn write_change_file(
    changes: &cap_std::fs::Dir,
    name: &OsStr,
    bytes: &[u8],
) -> std::io::Result<()> {
    lpm_common::write_file_atomic_in_dir_with_options(
        changes,
        name,
        lpm_common::AtomicWriteOptions::new().sync_file(),
        |file| file.write_all(bytes),
    )
}

/// A change file an interrupted release consumed, and whether recovery
/// puts its original back.
struct RecoveryChangeFile {
    name: OsString,
    original: Vec<u8>,
    restore: bool,
}

/// Checks every change file an interrupted release journaled, before
/// anything is put back: each holds its original, or what the release
/// wrote there, and nothing else. A file in `unwritten`, which the release
/// running in this process never wrote, is left as it is, whatever it
/// holds.
fn validate_recovery_change_files(
    root: &cap_std::fs::Dir,
    journal_files: Vec<RecoveryChangeFileEntry<'_>>,
    unwritten: &[OsString],
) -> Result<Vec<RecoveryChangeFile>, LpmError> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use cap_fs_ext::DirExt as _;

    if journal_files.is_empty() {
        return Ok(Vec::new());
    }
    let changes = match root.open_dir_nofollow(CHANGES_DIR) {
        Ok(changes) => Some(changes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(LpmError::Io(error)),
    };
    let mut total_original_bytes = 0usize;
    let mut previous: Option<OsString> = None;
    let mut files = Vec::with_capacity(journal_files.len());
    for entry in journal_files {
        if !valid_sha256_hex(entry.original_sha256)
            || entry
                .kept_sha256
                .is_some_and(|kept| !valid_sha256_hex(kept))
        {
            return Err(LpmError::Release(
                "release journal contains an invalid SHA-256 digest".into(),
            ));
        }
        let original = STANDARD.decode(entry.original_base64).map_err(|error| {
            LpmError::Release(format!(
                "release journal contains invalid change file backup encoding: {error}"
            ))
        })?;
        if original.len() as u64 > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES
            || sha256_hex(&original) != entry.original_sha256
        {
            return Err(LpmError::Release(
                "release journal change file backup failed integrity validation".into(),
            ));
        }
        total_original_bytes = total_original_bytes
            .checked_add(original.len())
            .ok_or_else(|| LpmError::Internal("release journal size overflow".into()))?;
        if total_original_bytes > MAX_RELEASE_ORIGINAL_BYTES {
            return Err(LpmError::Release(
                "release journal change file backups exceed the aggregate limit".into(),
            ));
        }
        let path = decode_relative_path(entry.path)?;
        let mut components = path.components();
        let (Some(std::path::Component::Normal(name)), None) =
            (components.next(), components.next())
        else {
            return Err(LpmError::Release(format!(
                "release journal change file is not a file in {CHANGES_DIR}/: {}",
                path.display()
            )));
        };
        let name = name.to_os_string();
        if previous.as_ref().is_some_and(|previous| previous >= &name) {
            return Err(LpmError::Release(
                "release journal change files must be unique and sorted".into(),
            ));
        }
        previous = Some(name.clone());
        if unwritten.contains(&name) {
            files.push(RecoveryChangeFile {
                name,
                original,
                restore: false,
            });
            continue;
        }
        let display = format!("{CHANGES_DIR}/{}", name.to_string_lossy());
        let current = match &changes {
            Some(changes) => match read_change_file(changes, &name, &display) {
                Ok(current) => Some(current.into_bytes()),
                Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        let restore = match (&current, entry.kept_sha256) {
            (Some(current), _) if *current == original => false,
            (Some(current), Some(kept)) if sha256_hex(current) == kept => true,
            (None, None) => true,
            _ => {
                return Err(LpmError::Release(format!(
                    "{display} changed outside the interrupted release transaction; no files were restored and the journal was preserved"
                )));
            }
        };
        files.push(RecoveryChangeFile {
            name,
            original,
            restore,
        });
    }
    Ok(files)
}

fn restore_change_files(
    root: &cap_std::fs::Dir,
    files: &[RecoveryChangeFile],
) -> Result<(), LpmError> {
    use cap_fs_ext::DirExt as _;

    if !files.iter().any(|file| file.restore) {
        return Ok(());
    }
    let changes = match root.open_dir_nofollow(CHANGES_DIR) {
        Ok(changes) => changes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            root.create_dir(CHANGES_DIR).map_err(LpmError::Io)?;
            root.open_dir_nofollow(CHANGES_DIR).map_err(LpmError::Io)?
        }
        Err(error) => return Err(LpmError::Io(error)),
    };
    for file in files.iter().filter(|file| file.restore) {
        write_change_file(&changes, &file.name, &file.original).map_err(|error| {
            LpmError::Release(format!(
                "interrupted release rollback could not restore {CHANGES_DIR}/{}: {error}; the journal was preserved for retry",
                file.name.to_string_lossy()
            ))
        })?;
    }
    sync_cap_directory(&changes).map_err(|error| {
        LpmError::Release(format!(
            "interrupted release rollback could not sync {CHANGES_DIR}/: {error}; the journal was preserved for retry"
        ))
    })
}

#[cfg(test)]
pub(super) fn write_planned_manifests_with(
    workspace_root: &Path,
    manifests: &[PlannedManifest],
    write_manifest: impl FnMut(&ManifestTarget, &[u8]) -> std::io::Result<()>,
) -> Result<(), LpmError> {
    if manifests.is_empty() {
        return Ok(());
    }
    apply_planned_manifests_with(
        workspace_root,
        manifests,
        test_transaction_operation(),
        None,
        write_manifest,
    )?
    .commit()
}

pub(crate) fn ensure_no_pending_release_transaction(workspace_root: &Path) -> Result<(), LpmError> {
    let canonical_root = canonical_workspace_root(workspace_root)?;
    let Some(state) = open_release_state_directory(&canonical_root, false)? else {
        return Ok(());
    };
    ensure_no_pending_release_transaction_in(&state)
}

/// Variant for `lpm install` / `lpm ci`: silently clears an orphaned journal
/// (when no live `lpm version` holds the install lock) if every journaled
/// manifest already matches its original bytes; otherwise emits an error
/// naming `lpm version --abort`.
pub(crate) fn ensure_no_pending_release_transaction_for_install(
    workspace_root: &Path,
    holds_install_lock: bool,
) -> Result<(), LpmError> {
    let canonical_root = canonical_workspace_root(workspace_root)?;
    let root = open_root_directory_nofollow(&canonical_root)?;
    let Some(state) = open_release_state_directory_from_open_root(&canonical_root, &root, false)?
    else {
        return Ok(());
    };
    let Some(journal_bytes) = read_existing_release_journal_bytes_in(&state)? else {
        return Ok(());
    };
    let journal = parse_recovery_release_journal(&state, &journal_bytes)?;
    validate_recovery_release_journal_header(&journal)?;
    if journal.state == ReleaseApplyJournalState::Complete
        || release_commit_is_durable_in(&state, &journal_bytes)?
    {
        return Ok(());
    }

    let try_clear_if_reverted = || -> Result<bool, LpmError> {
        // Re-read the journal under the exclusive Install lock to avoid TOCTOU
        // races with a release/version command that finished or started right
        // before we acquired the lock.
        let Some(locked_bytes) = read_existing_release_journal_bytes_in(&state)? else {
            return Ok(true);
        };
        let locked_journal = parse_recovery_release_journal(&state, &locked_bytes)?;
        validate_recovery_release_journal_header(&locked_journal)?;
        if locked_journal.state == ReleaseApplyJournalState::Complete
            || release_commit_is_durable_in(&state, &locked_bytes)?
        {
            return Ok(true);
        }
        if !locked_journal.change_files.is_empty()
            || locked_journal.version_git.is_some()
            || locked_journal.entries.is_empty()
        {
            return Ok(false);
        }
        for entry in &locked_journal.entries {
            if !valid_sha256_hex(entry.original_sha256) {
                return Ok(false);
            }
            let relative = decode_relative_path(entry.path)?;
            let target = open_manifest_target(&root, &canonical_root, &relative)?;
            let current = read_manifest_target(&target)?;
            if sha256_hex(&current) != entry.original_sha256 {
                return Ok(false);
            }
        }
        remove_release_journal_in(&state)?;
        Ok(true)
    };

    let cleared = if holds_install_lock {
        try_clear_if_reverted()?
    } else if let Ok(lock_dir) =
        lpm_common::ProjectLockDirectory::open_or_create(&root, &canonical_root)
    {
        lpm_common::try_with_project_exclusive_lock(
            lock_dir,
            lpm_common::ProjectLockKind::Install,
            try_clear_if_reverted,
        )?
        .unwrap_or(false)
    } else {
        false
    };
    if cleared {
        return Ok(());
    }

    Err(pending_release_transaction_error(
        &state,
        journal.operation.kind,
    ))
}

fn pending_release_transaction_error(
    state: &ReleaseStateDirectory,
    kind: ReleaseTransactionOperationKind,
) -> LpmError {
    let journal_path = state.display.join(RELEASE_JOURNAL_FILE);
    match kind {
        ReleaseTransactionOperationKind::Version => LpmError::Release(format!(
            "an interrupted version transaction is pending at {}. Run `lpm version --abort` to drop the pending journal and keep your current files, or re-run `lpm version` to finish recovering it.",
            journal_path.display()
        )),
        ReleaseTransactionOperationKind::ReleaseApply => LpmError::Release(format!(
            "an interrupted release manifest transaction is pending at {}. Re-run `lpm release apply` to finish recovering it.",
            journal_path.display()
        )),
    }
}

pub(crate) fn abort_pending_release_transaction_in(
    canonical_root: &Path,
    root: &cap_std::fs::Dir,
    state: &ReleaseStateDirectory,
) -> Result<bool, LpmError> {
    let journal_bytes = read_existing_release_journal_bytes_in(state)?;
    let commit_bytes =
        read_private_state_file_capped(state, RELEASE_COMMIT_FILE, MAX_RELEASE_COMMIT_BYTES)?;
    if journal_bytes.is_none() && commit_bytes.is_none() {
        return Ok(false);
    }
    let mut encoded_entry_paths: Vec<String> = Vec::new();
    let mut has_change_files = false;
    if let Some(ref bytes) = journal_bytes {
        let journal_path = state.display.join(RELEASE_JOURNAL_FILE);
        match parse_recovery_release_journal(state, bytes) {
            Ok(journal) => {
                if let Err(header_err) = validate_recovery_release_journal_header(&journal) {
                    if journal.schema_version != RELEASE_JOURNAL_SCHEMA_VERSION
                        || journal.operation.kind != ReleaseTransactionOperationKind::Version
                    {
                        return Err(header_err);
                    }
                    // Keep unsupported-platform or foreign path-encoding journals
                    // intact if the caller cannot safely verify their provenance.
                    if journal.path_encoding != release_path_encoding() {
                        return Err(header_err);
                    }
                } else if journal.operation.kind != ReleaseTransactionOperationKind::Version {
                    return Err(LpmError::Release(format!(
                        "cannot abort a pending `lpm release apply` transaction at {} with `lpm version --abort`; re-run `lpm release apply` to recover it.",
                        journal_path.display()
                    )));
                }
                encoded_entry_paths
                    .extend(journal.entries.iter().map(|entry| entry.path.to_string()));
                has_change_files = !journal.change_files.is_empty();
            }
            Err(_) => {
                // Leniently inspect JSON structure before deleting so a newer
                // schema, unknown kind, or partially damaged `release apply`
                // journal is never silently discarded by `lpm version --abort`.
                if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) {
                    let schema_ok = value
                        .get("schema_version")
                        .and_then(serde_json::Value::as_u64)
                        == Some(u64::from(RELEASE_JOURNAL_SCHEMA_VERSION));
                    if !schema_ok {
                        return Err(LpmError::Release(format!(
                            "cannot abort pending transaction at {} with unsupported schema_version using `lpm version --abort`",
                            journal_path.display()
                        )));
                    }
                    let kind = value
                        .get("operation")
                        .and_then(|op| op.get("kind"))
                        .and_then(serde_json::Value::as_str);
                    match kind {
                        Some("version") => {
                            if let Some(enc) = value
                                .get("path_encoding")
                                .and_then(serde_json::Value::as_str)
                                && enc != release_path_encoding()
                            {
                                return Err(LpmError::Release(format!(
                                    "cannot abort pending transaction at {} with mismatched path_encoding `{enc}` using `lpm version --abort`",
                                    journal_path.display()
                                )));
                            }
                        }
                        Some("release_apply") => {
                            return Err(LpmError::Release(format!(
                                "cannot abort a pending `lpm release apply` transaction at {} with `lpm version --abort`; re-run `lpm release apply` to recover it.",
                                journal_path.display()
                            )));
                        }
                        _ => {
                            return Err(LpmError::Release(format!(
                                "cannot abort pending transaction at {} with `lpm version --abort`: journal is not an `lpm version` transaction",
                                journal_path.display()
                            )));
                        }
                    }
                }
            }
        }
    }
    if let Some(ref bytes) = commit_bytes {
        let commit_path = state.display.join(RELEASE_COMMIT_FILE);
        match serde_json::from_slice::<ReleaseApplyCommit>(bytes) {
            Ok(commit) => {
                if commit.schema_version != RELEASE_JOURNAL_SCHEMA_VERSION {
                    return Err(LpmError::Release(format!(
                        "cannot abort pending completion receipt at {} with unsupported schema_version using `lpm version --abort`",
                        commit_path.display()
                    )));
                }
                if commit
                    .operation
                    .as_ref()
                    .is_none_or(|op| op.kind != ReleaseTransactionOperationKind::Version)
                {
                    return Err(LpmError::Release(format!(
                        "cannot abort a pending `lpm release apply` completion receipt at {} with `lpm version --abort`; re-run `lpm release apply` to recover it.",
                        commit_path.display()
                    )));
                }
            }
            Err(_) => {
                if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) {
                    let schema_ok = value
                        .get("schema_version")
                        .and_then(serde_json::Value::as_u64)
                        == Some(u64::from(RELEASE_JOURNAL_SCHEMA_VERSION));
                    let is_version = value
                        .get("operation")
                        .and_then(|op| op.get("kind"))
                        .and_then(serde_json::Value::as_str)
                        == Some("version");
                    if !schema_ok || !is_version {
                        return Err(LpmError::Release(format!(
                            "cannot abort a pending `lpm release apply` completion receipt at {} with `lpm version --abort`; re-run `lpm release apply` to recover it.",
                            commit_path.display()
                        )));
                    }
                }
            }
        }
    }
    if !encoded_entry_paths.is_empty() {
        sweep_abort_journal_manifest_dirs(canonical_root, root, &encoded_entry_paths);
    }
    sweep_changes_dir_temporaries_if_present(root, has_change_files);
    if journal_bytes.is_some() {
        remove_release_journal_in(state)?;
    }
    if let Some(bytes) = commit_bytes {
        remove_release_commit_receipt_in(state, &bytes)?;
    }
    let _ = sweep_atomic_temporaries_in_dir(&state.dir);
    Ok(true)
}

fn sweep_abort_journal_manifest_dirs(
    canonical_root: &Path,
    root: &cap_std::fs::Dir,
    encoded_paths: &[String],
) {
    let mut swept_dirs: HashSet<PathBuf> = HashSet::with_capacity(encoded_paths.len());
    for encoded in encoded_paths {
        let Ok(relative) = decode_relative_path(encoded) else {
            continue;
        };
        let parent_key = relative.parent().unwrap_or(Path::new("")).to_path_buf();
        if !swept_dirs.insert(parent_key) {
            continue;
        }
        if let Ok(target) = open_manifest_target(root, canonical_root, &relative) {
            let _ = sweep_atomic_temporaries_in_dir(&target.parent);
        }
    }
}

pub(crate) fn ensure_no_pending_release_transaction_from_open_root(
    canonical_root: &Path,
    root: &cap_std::fs::Dir,
) -> Result<(), LpmError> {
    let Some(state) = open_release_state_directory_from_open_root(canonical_root, root, false)?
    else {
        return Ok(());
    };
    ensure_no_pending_release_transaction_in(&state)
}

pub(super) fn ensure_no_pending_release_transaction_in(
    state: &ReleaseStateDirectory,
) -> Result<(), LpmError> {
    let Some(journal_bytes) = read_existing_release_journal_bytes_in(state)? else {
        return Ok(());
    };
    let journal = parse_recovery_release_journal(state, &journal_bytes)?;
    validate_recovery_release_journal_header(&journal)?;
    if journal.state == ReleaseApplyJournalState::Complete
        || release_commit_is_durable_in(state, &journal_bytes)?
    {
        return Ok(());
    }
    Err(pending_release_transaction_error(
        state,
        journal.operation.kind,
    ))
}

pub(crate) fn has_release_transaction_from_open_root(
    canonical_root: &Path,
    root: &cap_std::fs::Dir,
) -> Result<bool, LpmError> {
    let Some(state) = open_release_state_directory_from_open_root(canonical_root, root, false)?
    else {
        return Ok(false);
    };
    Ok(release_journal_exists_in(&state)? || release_commit_exists_in(&state)?)
}

#[cfg(test)]
pub(crate) fn recover_pending_release_transaction(
    workspace_root: &Path,
    allowed_manifests: &[PathBuf],
) -> Result<bool, LpmError> {
    Ok(!matches!(
        recover_pending_release_transaction_inner(workspace_root, allowed_manifests)?,
        RecoveryOutcome::None
    ))
}

pub(crate) fn recover_pending_release_transaction_from_open_root(
    canonical_root: &Path,
    root: &cap_std::fs::Dir,
    allowed_manifests: &[PathBuf],
) -> Result<bool, LpmError> {
    let Some(state) = open_release_state_directory_from_open_root(canonical_root, root, false)?
    else {
        return Ok(false);
    };
    Ok(!matches!(
        recover_pending_release_transaction_in_open_root(
            canonical_root,
            root,
            &state,
            allowed_manifests,
        )?,
        RecoveryOutcome::None
    ))
}

#[cfg(test)]
pub(crate) fn recover_pending_operation_transaction(
    workspace_root: &Path,
    allowed_manifests: &[PathBuf],
    expected_operation: &ReleaseTransactionOperation,
) -> Result<ReleaseOperationRecoveryOutcome, LpmError> {
    match recover_pending_release_transaction_inner(workspace_root, allowed_manifests)? {
        RecoveryOutcome::Completed { operation, tag } if operation == *expected_operation => {
            Ok(ReleaseOperationRecoveryOutcome::Completed { tag })
        }
        RecoveryOutcome::None | RecoveryOutcome::RolledBack | RecoveryOutcome::Completed { .. } => {
            Ok(ReleaseOperationRecoveryOutcome::Continue)
        }
    }
}

pub(super) enum RecoveryOutcome {
    None,
    RolledBack,
    Completed {
        operation: ReleaseTransactionOperation,
        tag: Option<String>,
    },
}

#[cfg(test)]
pub(super) fn recover_pending_release_transaction_inner(
    workspace_root: &Path,
    allowed_manifests: &[PathBuf],
) -> Result<RecoveryOutcome, LpmError> {
    recover_pending_release_transaction_inner_with_hook(workspace_root, allowed_manifests, || {})
}

#[cfg(test)]
pub(super) fn recover_pending_release_transaction_inner_with_hook(
    workspace_root: &Path,
    allowed_manifests: &[PathBuf],
    after_root_open: impl FnOnce(),
) -> Result<RecoveryOutcome, LpmError> {
    let canonical_root = canonical_workspace_root(workspace_root)?;
    let root = open_root_directory_nofollow(&canonical_root)?;
    after_root_open();
    let Some(state) = open_release_state_directory_from_open_root(&canonical_root, &root, false)?
    else {
        return Ok(RecoveryOutcome::None);
    };
    recover_pending_release_transaction_in(&canonical_root, &root, &state, allowed_manifests)
}

pub(super) fn recover_pending_release_transaction_in(
    canonical_root: &Path,
    root: &cap_std::fs::Dir,
    state: &ReleaseStateDirectory,
    allowed_manifests: &[PathBuf],
) -> Result<RecoveryOutcome, LpmError> {
    recover_pending_release_transaction_in_open_root(canonical_root, root, state, allowed_manifests)
}

fn recover_pending_release_transaction_in_open_root(
    canonical_root: &Path,
    root: &cap_std::fs::Dir,
    state: &ReleaseStateDirectory,
    allowed_manifests: &[PathBuf],
) -> Result<RecoveryOutcome, LpmError> {
    recover_pending_release_transaction_with_parent(
        canonical_root,
        root,
        state,
        allowed_manifests,
        None,
        None,
        &[],
    )
}

fn recover_pending_release_transaction_with_parent(
    canonical_root: &Path,
    root: &cap_std::fs::Dir,
    state: &ReleaseStateDirectory,
    allowed_manifests: &[PathBuf],
    expected_version_parent: Option<&cap_std::fs::Dir>,
    expected_member_parents: Option<&ManifestDirectoryIdentities>,
    unwritten_change_files: &[OsString],
) -> Result<RecoveryOutcome, LpmError> {
    let Some(journal_bytes) = read_existing_release_journal_bytes_in(state)? else {
        return recover_commit_marker_without_journal_in(state);
    };
    let journal = parse_recovery_release_journal(state, &journal_bytes)?;
    validate_recovery_release_journal_header(&journal)?;
    let commit = release_commit_for_parts(
        journal.operation.clone(),
        journal.version_git.as_ref().map(|git| git.tag.clone()),
        &journal_bytes,
    );
    if journal.state == ReleaseApplyJournalState::Complete
        || release_commit_is_durable_in(state, &journal_bytes)?
    {
        sweep_journal_entry_temporaries_from_open_root(
            canonical_root,
            root,
            &journal.entries,
            allowed_manifests,
        );
        sweep_changes_dir_temporaries_if_present(root, !journal.change_files.is_empty());
        let _ = sweep_atomic_temporaries_in_dir(&state.dir);
        let outcome = RecoveryOutcome::Completed {
            operation: journal.operation,
            tag: journal.version_git.map(|git| git.tag),
        };
        remove_committed_release_journal_in(state, &journal_bytes, &commit)?;
        return Ok(outcome);
    }
    let operation = journal.operation;
    let version_git = journal.version_git;
    let entries = validate_recovery_entries_from_open_root(
        canonical_root,
        root,
        journal.entries,
        allowed_manifests,
        expected_version_parent,
        expected_member_parents,
    )?;
    let change_files =
        validate_recovery_change_files(root, journal.change_files, unwritten_change_files)?;

    if let Some(git) = version_git
        && recover_version_git_transaction(canonical_root, &git, &entries)?
            == VersionGitRecoveryState::Completed
    {
        if let Err(error) = persist_release_commit_in(state, &commit)
            && let Some(failure) = undurable_commit_failure(state, &journal_bytes, &error)
        {
            return Err(LpmError::Release(format!(
                "the Git version transaction completed but its durable release marker failed: {failure}; the journal was preserved for recovery"
            )));
        }
        sweep_validated_entry_temporaries(&entries);
        sweep_changes_dir_temporaries_if_present(root, !change_files.is_empty());
        let _ = sweep_atomic_temporaries_in_dir(&state.dir);
        remove_committed_release_journal_in(state, &journal_bytes, &commit)?;
        return Ok(RecoveryOutcome::Completed {
            operation,
            tag: Some(git.tag),
        });
    }

    for entry in entries.iter().filter(|entry| entry.restore) {
        write_manifest_target_durable(&entry.target, &entry.original).map_err(|error| {
            LpmError::Release(format!(
                "interrupted release rollback could not restore {}: {error}; the journal was preserved for retry",
                entry.target.display.display()
            ))
        })?;
    }
    restore_change_files(root, &change_files)?;
    sweep_validated_entry_temporaries(&entries);
    sweep_changes_dir_temporaries_if_present(root, !change_files.is_empty());
    let _ = sweep_atomic_temporaries_in_dir(&state.dir);

    if let Err(error) = remove_release_journal_in(state) {
        let _ = persist_release_journal_in(state, &journal_bytes);
        return Err(error);
    }
    Ok(RecoveryOutcome::RolledBack)
}

fn sweep_validated_entry_temporaries(entries: &[RecoveryEntry]) {
    let mut swept_dirs: HashSet<PathBuf> = HashSet::with_capacity(entries.len());
    for entry in entries {
        let parent_key = entry
            .target
            .display
            .parent()
            .unwrap_or(&entry.target.display)
            .to_path_buf();
        if swept_dirs.insert(parent_key) {
            let _ = sweep_atomic_temporaries_in_dir(&entry.target.parent);
        }
    }
}

fn sweep_journal_entry_temporaries_from_open_root(
    canonical_root: &Path,
    root: &cap_std::fs::Dir,
    entries: &[RecoveryApplyJournalEntry<'_>],
    allowed_manifests: &[PathBuf],
) {
    let allowed: HashSet<PathBuf> = allowed_manifests
        .iter()
        .filter_map(|path| planned_manifest_relative_path(canonical_root, path).ok())
        .collect();
    let mut swept_dirs: HashSet<PathBuf> = HashSet::with_capacity(entries.len());
    for entry in entries {
        let Ok(relative) = decode_relative_path(entry.path) else {
            continue;
        };
        if !allowed.contains(&relative) {
            continue;
        }
        let parent_key = relative.parent().unwrap_or(Path::new("")).to_path_buf();
        if !swept_dirs.insert(parent_key) {
            continue;
        }
        if let Ok(target) = open_manifest_target(root, canonical_root, &relative) {
            let _ = sweep_atomic_temporaries_in_dir(&target.parent);
        }
    }
}

fn sweep_changes_dir_temporaries_if_present(root: &cap_std::fs::Dir, has_change_files: bool) {
    use cap_fs_ext::DirExt as _;

    if !has_change_files {
        return;
    }
    if let Ok(changes_dir) = root.open_dir_nofollow(super::planning::CHANGES_DIR) {
        let _ = sweep_atomic_temporaries_in_dir(&changes_dir);
    }
}

pub(super) fn recover_commit_marker_without_journal_in(
    state: &ReleaseStateDirectory,
) -> Result<RecoveryOutcome, LpmError> {
    let Some((commit_bytes, mut commit)) = read_release_commit_in(state)? else {
        return Ok(RecoveryOutcome::None);
    };
    let operation = commit.operation.take().ok_or_else(|| {
        LpmError::Release(format!(
            "release completion marker at {} predates self-contained recovery and its journal is missing; preserve the marker and use the LPM version that created it",
            state.display.join(RELEASE_COMMIT_FILE).display()
        ))
    })?;
    let _ = sweep_atomic_temporaries_in_dir(&state.dir);
    remove_release_commit_receipt_in(state, &commit_bytes)?;
    Ok(RecoveryOutcome::Completed {
        operation,
        tag: commit.tag,
    })
}

/// Puts back what the failed release wrote. `unwritten_change_files` names
/// the change files it never wrote, which keep whatever they hold.
#[expect(
    clippy::too_many_arguments,
    reason = "rollback retains the same transaction and directory identity context as apply"
)]
pub(super) fn rollback_after_apply_error<T>(
    canonical_root: &Path,
    root: &cap_std::fs::Dir,
    state: &ReleaseStateDirectory,
    allowed_manifests: &[PathBuf],
    trusted_journal_bytes: &[u8],
    expected_version_parent: Option<&cap_std::fs::Dir>,
    expected_member_parents: &ManifestDirectoryIdentities,
    unwritten_change_files: &[OsString],
    primary: LpmError,
) -> Result<T, LpmError> {
    match recover_pending_release_transaction_with_parent(
        canonical_root,
        root,
        state,
        allowed_manifests,
        expected_version_parent,
        Some(expected_member_parents),
        unwritten_change_files,
    ) {
        Ok(RecoveryOutcome::RolledBack | RecoveryOutcome::Completed { .. }) => Err(primary),
        Ok(RecoveryOutcome::None) | Err(_) => {
            let rollback_failure =
                if let Err(error) = persist_release_journal_in(state, trusted_journal_bytes) {
                    format!(
                        "rollback journal could not be restored: {}",
                        release_detail(&error)
                    )
                } else {
                    match recover_pending_release_transaction_with_parent(
                        canonical_root,
                        root,
                        state,
                        allowed_manifests,
                        expected_version_parent,
                        Some(expected_member_parents),
                        unwritten_change_files,
                    ) {
                        Ok(RecoveryOutcome::RolledBack | RecoveryOutcome::Completed { .. }) => {
                            return Err(primary);
                        }
                        Ok(RecoveryOutcome::None) => {
                            "rollback journal disappeared before recovery".to_string()
                        }
                        Err(rollback) => {
                            format!("rollback incomplete: {}", release_detail(&rollback))
                        }
                    }
                };
            Err(LpmError::Release(format!(
                "{}; {rollback_failure}; {}",
                release_detail(&primary),
                release_journal_state(state)
            )))
        }
    }
}

/// The text of `error` for embedding in a `Release` message, without a
/// second "release error:" prefix.
pub(super) fn release_detail(error: &LpmError) -> String {
    match error {
        LpmError::Release(detail) => detail.clone(),
        other => other.to_string(),
    }
}

/// Where a failure that could not finish its rollback or restore left
/// the release journal, for the error that reports it.
pub(super) fn release_journal_state(state: &ReleaseStateDirectory) -> String {
    match release_journal_exists_in(state) {
        Ok(true) => format!(
            "the release journal was preserved at {}; re-run a mutating release apply, release publish, or version command to recover it",
            state.display.join(RELEASE_JOURNAL_FILE).display()
        ),
        Ok(false) | Err(_) => format!(
            "the release journal at {} could not be restored, so the workspace may be half-written",
            state.display.join(RELEASE_JOURNAL_FILE).display()
        ),
    }
}

#[cfg(test)]
pub(super) fn read_release_journal(
    path: &Path,
) -> Result<(Vec<u8>, ReleaseApplyJournal), LpmError> {
    let bytes = lpm_common::read_file_capped(path, MAX_RELEASE_JOURNAL_BYTES)?;
    let journal = serde_json::from_slice(&bytes).map_err(|error| {
        LpmError::Release(format!(
            "cannot recover interrupted release transaction from {}: {error}",
            path.display()
        ))
    })?;
    Ok((bytes, journal))
}

pub(super) fn read_existing_release_journal_bytes_in(
    state: &ReleaseStateDirectory,
) -> Result<Option<Vec<u8>>, LpmError> {
    let Some(bytes) =
        read_private_state_file_capped(state, RELEASE_JOURNAL_FILE, MAX_RELEASE_JOURNAL_BYTES)?
    else {
        return Ok(None);
    };
    Ok(Some(bytes))
}

fn parse_recovery_release_journal<'a>(
    state: &ReleaseStateDirectory,
    bytes: &'a [u8],
) -> Result<RecoveryApplyJournal<'a>, LpmError> {
    serde_json::from_slice(bytes).map_err(|error| {
        LpmError::Release(format!(
            "cannot recover interrupted release transaction from {}: {error}",
            state.display.join(RELEASE_JOURNAL_FILE).display()
        ))
    })
}

fn validate_recovery_release_journal_header(
    journal: &RecoveryApplyJournal<'_>,
) -> Result<(), LpmError> {
    validate_release_journal_header_fields(
        journal.schema_version,
        journal.transaction_id,
        journal.path_encoding,
    )
}

fn validate_release_journal_header_fields(
    schema_version: u32,
    transaction_id: &str,
    path_encoding: &str,
) -> Result<(), LpmError> {
    if schema_version != RELEASE_JOURNAL_SCHEMA_VERSION {
        return Err(LpmError::Release(format!(
            "release journal schema {} is unsupported; preserve the journal and use a compatible LPM version",
            schema_version
        )));
    }
    if transaction_id.len() != RELEASE_TRANSACTION_ID_HEX_BYTES
        || !transaction_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(LpmError::Release(
            "release journal contains an invalid transaction ID".into(),
        ));
    }
    if path_encoding != release_path_encoding() {
        return Err(LpmError::Release(format!(
            "release journal path encoding `{}` is not valid on this platform",
            path_encoding
        )));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn resolve_planned_manifests<'a>(
    canonical_root: &Path,
    manifests: &'a [PlannedManifest],
) -> Result<Vec<ResolvedPlannedManifest<'a>>, LpmError> {
    let root_dir = open_root_directory_nofollow(canonical_root)?;
    resolve_planned_manifests_from_open_root(canonical_root, &root_dir, manifests)
}

pub(super) fn resolve_planned_manifests_from_open_root<'a>(
    canonical_root: &Path,
    root_dir: &cap_std::fs::Dir,
    manifests: &'a [PlannedManifest],
) -> Result<Vec<ResolvedPlannedManifest<'a>>, LpmError> {
    if manifests.len() > MAX_RELEASE_JOURNAL_ENTRIES {
        return Err(LpmError::Release(format!(
            "release plan changes {} manifests, exceeding the transaction limit of {MAX_RELEASE_JOURNAL_ENTRIES}",
            manifests.len()
        )));
    }

    let mut resolved = Vec::with_capacity(manifests.len());
    let mut serialized_bytes = empty_release_journal_serialized_len();
    let mut total_original_bytes = 0usize;
    let mut total_updated_bytes = 0usize;
    for manifest in manifests {
        validate_manifest_size(
            &manifest.path,
            manifest.original_bytes.as_ref(),
            "original package.json",
        )?;
        validate_manifest_size(
            &manifest.path,
            &manifest.updated_bytes,
            "updated package.json",
        )?;
        total_updated_bytes =
            checked_total_updated_bytes(total_updated_bytes, manifest.updated_bytes.len())?;
        let relative = planned_manifest_relative_path(canonical_root, &manifest.path)?;
        let encoded_path = encode_relative_path(&relative)?;
        total_original_bytes = total_original_bytes
            .checked_add(manifest.original_bytes.len())
            .ok_or_else(|| LpmError::Internal("release journal size overflow".into()))?;
        if total_original_bytes > MAX_RELEASE_ORIGINAL_BYTES {
            return Err(LpmError::Release(format!(
                "release manifest originals exceed the {} MiB durable transaction limit",
                MAX_RELEASE_ORIGINAL_BYTES / (1024 * 1024)
            )));
        }
        let encoded_original_len = base64::encoded_len(manifest.original_bytes.len(), true)
            .ok_or_else(|| LpmError::Internal("release journal size overflow".into()))?;
        serialized_bytes = release_journal_size_after_entry(
            serialized_bytes,
            resolved.len(),
            encoded_path.len(),
            encoded_original_len,
        )?;
        if serialized_bytes > MAX_RELEASE_JOURNAL_BYTES as usize {
            return Err(LpmError::Release(format!(
                "release journal exceeds the {} MiB transaction limit",
                MAX_RELEASE_JOURNAL_BYTES / (1024 * 1024)
            )));
        }
        let target = open_manifest_target(root_dir, canonical_root, &relative)?;
        let current = read_manifest_target(&target)?;
        if current.as_slice() != manifest.original_bytes.as_ref() {
            return Err(LpmError::Release(format!(
                "{} changed since it was read; retry the release command",
                manifest.path.display()
            )));
        }
        resolved.push(ResolvedPlannedManifest {
            relative,
            encoded_path,
            target,
            manifest,
        });
    }
    resolved.sort_by(|left, right| left.relative.cmp(&right.relative));
    if let Some(duplicate) = resolved
        .windows(2)
        .find(|pair| pair[0].relative == pair[1].relative)
    {
        return Err(LpmError::Internal(format!(
            "release plan contains duplicate manifest path {}",
            duplicate[1].target.display.display()
        )));
    }
    Ok(resolved)
}

pub(super) fn validate_manifest_size(
    path: &Path,
    bytes: &[u8],
    description: &str,
) -> Result<(), LpmError> {
    if bytes.len() as u64 > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
        return Err(manifest_size_error(path, description));
    }
    Ok(())
}

struct StreamingReleaseJournalEntries<'a, 'manifest> {
    manifests: &'a [ResolvedPlannedManifest<'manifest>],
}

impl Serialize for StreamingReleaseJournalEntries<'_, '_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use serde::ser::SerializeSeq as _;

        #[derive(Serialize)]
        struct Entry<'a> {
            path: &'a str,
            original_sha256: String,
            original_base64: String,
            updated_sha256: String,
        }

        let mut entries = serializer.serialize_seq(Some(self.manifests.len()))?;
        for resolved in self.manifests {
            let manifest = resolved.manifest;
            entries.serialize_element(&Entry {
                path: &resolved.encoded_path,
                original_sha256: sha256_hex(manifest.original_bytes.as_ref()),
                original_base64: STANDARD.encode(manifest.original_bytes.as_ref()),
                updated_sha256: sha256_hex(&manifest.updated_bytes),
            })?;
        }
        entries.end()
    }
}

struct StreamingReleaseJournalChangeFiles<'a> {
    files: &'a [ChangeFileWrite],
}

impl StreamingReleaseJournalChangeFiles<'_> {
    fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

impl Serialize for StreamingReleaseJournalChangeFiles<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use serde::ser::SerializeSeq as _;

        #[derive(Serialize)]
        struct Entry {
            path: String,
            original_sha256: String,
            original_base64: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            kept_sha256: Option<String>,
        }

        let mut entries = serializer.serialize_seq(Some(self.files.len()))?;
        for file in self.files {
            entries.serialize_element(&Entry {
                path: encode_relative_path(Path::new(&file.name))
                    .map_err(serde::ser::Error::custom)?,
                original_sha256: sha256_hex(file.original.as_bytes()),
                original_base64: STANDARD.encode(file.original.as_bytes()),
                kept_sha256: file.kept.as_ref().map(|kept| sha256_hex(kept.as_bytes())),
            })?;
        }
        entries.end()
    }
}

#[derive(Serialize)]
struct StreamingReleaseApplyJournal<'a, 'manifest> {
    schema_version: u32,
    transaction_id: &'a str,
    operation: &'a ReleaseTransactionOperation,
    state: ReleaseApplyJournalState,
    path_encoding: &'static str,
    entries: StreamingReleaseJournalEntries<'a, 'manifest>,
    #[serde(skip_serializing_if = "StreamingReleaseJournalChangeFiles::is_empty")]
    change_files: StreamingReleaseJournalChangeFiles<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_git: Option<&'a VersionGitJournal>,
}

pub(super) fn serialize_planned_release_journal(
    manifests: &[ResolvedPlannedManifest<'_>],
    change_files: &[ChangeFileWrite],
    operation: ReleaseTransactionOperation,
    version_git: Option<VersionGitTransaction>,
) -> Result<(Vec<u8>, ReleaseApplyCommit), LpmError> {
    let transaction_id = new_release_transaction_id();
    let version_git = version_git.map(|git| VersionGitJournal {
        old_head: git.old_head,
        tag: git.tag,
    });
    let journal = StreamingReleaseApplyJournal {
        schema_version: RELEASE_JOURNAL_SCHEMA_VERSION,
        transaction_id: &transaction_id,
        operation: &operation,
        state: ReleaseApplyJournalState::Applying,
        path_encoding: release_path_encoding(),
        entries: StreamingReleaseJournalEntries { manifests },
        change_files: StreamingReleaseJournalChangeFiles {
            files: change_files,
        },
        version_git: version_git.as_ref(),
    };
    let journal_bytes = serialize_release_journal_value(&journal)?;
    let commit = release_commit_for_parts(
        operation,
        version_git.as_ref().map(|git| git.tag.clone()),
        &journal_bytes,
    );
    Ok((journal_bytes, commit))
}

#[cfg(test)]
pub(super) fn build_release_journal(
    manifests: &mut [ResolvedPlannedManifest<'_>],
) -> Result<ReleaseApplyJournal, LpmError> {
    build_release_journal_with_version_git(manifests, test_transaction_operation(), None)
}

#[cfg(test)]
pub(super) fn build_release_journal_with_version_git(
    manifests: &mut [ResolvedPlannedManifest<'_>],
    operation: ReleaseTransactionOperation,
    version_git: Option<VersionGitTransaction>,
) -> Result<ReleaseApplyJournal, LpmError> {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let mut total_original_bytes = 0usize;
    let mut serialized_bytes = empty_release_journal_serialized_len();
    let mut entries = Vec::with_capacity(manifests.len());
    for resolved in manifests {
        let manifest = resolved.manifest;
        total_original_bytes = total_original_bytes
            .checked_add(manifest.original_bytes.len())
            .ok_or_else(|| LpmError::Internal("release journal size overflow".into()))?;
        if total_original_bytes > MAX_RELEASE_ORIGINAL_BYTES {
            return Err(LpmError::Release(format!(
                "release manifest originals exceed the {} MiB durable transaction limit",
                MAX_RELEASE_ORIGINAL_BYTES / (1024 * 1024)
            )));
        }
        let encoded_path = std::mem::take(&mut resolved.encoded_path);
        let encoded_original_len = base64::encoded_len(manifest.original_bytes.len(), true)
            .ok_or_else(|| LpmError::Internal("release journal size overflow".into()))?;
        serialized_bytes = release_journal_size_after_entry(
            serialized_bytes,
            entries.len(),
            encoded_path.len(),
            encoded_original_len,
        )?;
        if serialized_bytes > MAX_RELEASE_JOURNAL_BYTES as usize {
            return Err(LpmError::Release(format!(
                "release journal exceeds the {} MiB transaction limit",
                MAX_RELEASE_JOURNAL_BYTES / (1024 * 1024)
            )));
        }
        entries.push(ReleaseApplyJournalEntry {
            path: encoded_path,
            original_sha256: sha256_hex(manifest.original_bytes.as_ref()),
            original_base64: STANDARD.encode(manifest.original_bytes.as_ref()),
            updated_sha256: sha256_hex(&manifest.updated_bytes),
        });
    }

    Ok(ReleaseApplyJournal {
        schema_version: RELEASE_JOURNAL_SCHEMA_VERSION,
        transaction_id: new_release_transaction_id(),
        operation,
        state: ReleaseApplyJournalState::Applying,
        path_encoding: release_path_encoding().to_string(),
        entries,
        change_files: Vec::new(),
        version_git: version_git.map(|git| VersionGitJournal {
            old_head: git.old_head,
            tag: git.tag,
        }),
    })
}

pub(super) fn empty_release_journal_serialized_len() -> usize {
    br#"{"schema_version":1,"transaction_id":"00000000000000000000000000000000","operation":{"kind":"release_apply","fingerprint":"0000000000000000000000000000000000000000000000000000000000000000"},"state":"applying","path_encoding":"","entries":[]}"#.len()
        + release_path_encoding().len()
}

pub(super) fn new_release_transaction_id() -> String {
    use rand::Rng as _;

    let mut bytes = [0u8; RELEASE_TRANSACTION_ID_BYTES];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
pub(super) fn test_transaction_operation() -> ReleaseTransactionOperation {
    ReleaseTransactionOperation::new(
        ReleaseTransactionOperationKind::ReleaseApply,
        b"release-plan-unit-test",
    )
}

pub(super) fn release_journal_size_after_entry(
    current: usize,
    entry_count: usize,
    encoded_path_len: usize,
    encoded_original_len: usize,
) -> Result<usize, LpmError> {
    let fixed_entry_bytes =
        br#"{"path":"","original_sha256":"","original_base64":"","updated_sha256":""}"#.len() + 128;
    current
        .checked_add(usize::from(entry_count != 0))
        .and_then(|size| size.checked_add(fixed_entry_bytes))
        .and_then(|size| size.checked_add(encoded_path_len))
        .and_then(|size| size.checked_add(encoded_original_len))
        .ok_or_else(|| LpmError::Internal("release journal size overflow".into()))
}

#[cfg(test)]
pub(super) fn serialize_release_journal(
    journal: &ReleaseApplyJournal,
) -> Result<Vec<u8>, LpmError> {
    serialize_release_journal_value(journal)
}

fn serialize_release_journal_value(journal: &impl Serialize) -> Result<Vec<u8>, LpmError> {
    let bytes = serde_json::to_vec(journal)?;
    if bytes.len() as u64 > MAX_RELEASE_JOURNAL_BYTES {
        return Err(LpmError::Release(format!(
            "release journal exceeds the {} MiB transaction limit",
            MAX_RELEASE_JOURNAL_BYTES / (1024 * 1024)
        )));
    }
    Ok(bytes)
}

#[cfg(test)]
pub(super) fn persist_release_journal(canonical_root: &Path, bytes: &[u8]) -> Result<(), LpmError> {
    let state = open_release_state_directory(canonical_root, true)?.ok_or_else(|| {
        LpmError::Release("could not create the release transaction directory".into())
    })?;
    #[cfg(test)]
    AFTER_RELEASE_STATE_RESOLUTION.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    persist_release_journal_in(&state, bytes)
}

pub(super) fn persist_release_journal_in(
    state: &ReleaseStateDirectory,
    bytes: &[u8],
) -> Result<(), LpmError> {
    write_private_state_file_atomic(state, RELEASE_JOURNAL_FILE, bytes)
}

#[cfg(test)]
std::thread_local! {
    pub(super) static AFTER_RELEASE_STATE_RESOLUTION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    pub(super) static AFTER_CHANGE_FILE_WRITE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
    pub(super) static FAIL_NEXT_COMMIT_PERSIST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static FAIL_NEXT_JOURNAL_REMOVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static FAIL_NEXT_COMMIT_REMOVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static FAIL_NEXT_CLEANUP_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static FAIL_NEXT_STATE_WRITE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn persist_release_commit(
    canonical_root: &Path,
    journal_bytes: &[u8],
) -> Result<(), LpmError> {
    let state = open_release_state_directory(canonical_root, true)?.ok_or_else(|| {
        LpmError::Release("could not open the release transaction directory".into())
    })?;
    let journal: ReleaseApplyJournal = serde_json::from_slice(journal_bytes)?;
    let commit = release_commit_for_journal(&journal, journal_bytes);
    persist_release_commit_in(&state, &commit)
}

pub(super) fn persist_release_commit_in(
    state: &ReleaseStateDirectory,
    commit: &ReleaseApplyCommit,
) -> Result<(), LpmError> {
    let bytes = serde_json::to_vec(commit)?;
    write_private_state_file_atomic(state, RELEASE_COMMIT_FILE, &bytes)?;
    #[cfg(test)]
    if FAIL_NEXT_COMMIT_PERSIST.with(|fail| fail.replace(false)) {
        return Err(LpmError::Io(std::io::Error::other(
            "injected post-replacement commit persistence failure",
        )));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn release_commit_for_journal(
    journal: &ReleaseApplyJournal,
    journal_bytes: &[u8],
) -> ReleaseApplyCommit {
    release_commit_for_parts(
        journal.operation.clone(),
        journal.version_git.as_ref().map(|git| git.tag.clone()),
        journal_bytes,
    )
}

fn release_commit_for_parts(
    operation: ReleaseTransactionOperation,
    tag: Option<String>,
    journal_bytes: &[u8],
) -> ReleaseApplyCommit {
    ReleaseApplyCommit {
        schema_version: RELEASE_JOURNAL_SCHEMA_VERSION,
        journal_sha256: sha256_hex(journal_bytes),
        operation: Some(operation),
        tag,
    }
}

/// Describes why persisting the commit marker failed with `error`, or
/// returns `None` when the marker reached disk anyway. A failed check
/// joins the write failure instead of replacing it.
fn undurable_commit_failure(
    state: &ReleaseStateDirectory,
    journal_bytes: &[u8],
    error: &LpmError,
) -> Option<String> {
    match release_commit_is_durable_in(state, journal_bytes) {
        Ok(true) => None,
        Ok(false) => Some(release_detail(error)),
        Err(check) => Some(format!(
            "{}; checking the marker also failed: {}",
            release_detail(error),
            release_detail(&check)
        )),
    }
}

pub(super) fn release_commit_is_durable_in(
    state: &ReleaseStateDirectory,
    journal_bytes: &[u8],
) -> Result<bool, LpmError> {
    let Some((_bytes, commit)) = read_release_commit_in(state)? else {
        return Ok(false);
    };
    Ok(commit.journal_sha256 == sha256_hex(journal_bytes))
}

pub(super) fn read_release_commit_in(
    state: &ReleaseStateDirectory,
) -> Result<Option<(Vec<u8>, ReleaseApplyCommit)>, LpmError> {
    let Some(bytes) =
        read_private_state_file_capped(state, RELEASE_COMMIT_FILE, MAX_RELEASE_COMMIT_BYTES)?
    else {
        return Ok(None);
    };
    let commit: ReleaseApplyCommit = serde_json::from_slice(&bytes).map_err(|error| {
        LpmError::Release(format!(
            "cannot validate release commit marker at {}: {error}",
            state.display.join(RELEASE_COMMIT_FILE).display()
        ))
    })?;
    if commit.schema_version != RELEASE_JOURNAL_SCHEMA_VERSION
        || !valid_sha256_hex(&commit.journal_sha256)
        || commit
            .operation
            .as_ref()
            .is_some_and(|operation| !valid_sha256_hex(&operation.fingerprint))
    {
        return Err(LpmError::Release(format!(
            "release commit marker is invalid: {}",
            state.display.join(RELEASE_COMMIT_FILE).display()
        )));
    }
    Ok(Some((bytes, commit)))
}

pub(super) fn release_commit_exists_in(state: &ReleaseStateDirectory) -> Result<bool, LpmError> {
    Ok(open_private_state_file(state, RELEASE_COMMIT_FILE)?.is_some())
}

#[cfg(test)]
pub(super) fn existing_release_journal_path(
    canonical_root: &Path,
) -> Result<Option<PathBuf>, LpmError> {
    let Some(state) = open_release_state_directory(canonical_root, false)? else {
        return Ok(None);
    };
    Ok(release_journal_exists_in(&state)?.then(|| state.display.join(RELEASE_JOURNAL_FILE)))
}

pub(super) fn release_journal_exists_in(state: &ReleaseStateDirectory) -> Result<bool, LpmError> {
    Ok(open_private_state_file(state, RELEASE_JOURNAL_FILE)?.is_some())
}

#[cfg(test)]
pub(super) fn remove_release_journal(canonical_root: &Path) -> Result<(), LpmError> {
    let Some(state) = open_release_state_directory(canonical_root, false)? else {
        return Ok(());
    };
    remove_release_journal_in(&state)
}

pub(super) fn remove_release_journal_in(state: &ReleaseStateDirectory) -> Result<(), LpmError> {
    if !release_journal_exists_in(state)? {
        return Ok(());
    }
    #[cfg(test)]
    if FAIL_NEXT_JOURNAL_REMOVE.with(|fail| fail.replace(false)) {
        return Err(LpmError::Io(std::io::Error::other(
            "injected release journal cleanup failure",
        )));
    }
    state
        .dir
        .remove_file(RELEASE_JOURNAL_FILE)
        .map_err(LpmError::Io)?;
    #[cfg(test)]
    if FAIL_NEXT_COMMIT_REMOVE.with(|fail| fail.replace(false)) {
        return Err(LpmError::Io(std::io::Error::other(
            "injected release commit-marker cleanup failure",
        )));
    }
    match state.dir.remove_file(RELEASE_COMMIT_FILE) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(LpmError::Io(error)),
    }
    #[cfg(test)]
    if FAIL_NEXT_CLEANUP_SYNC.with(|fail| fail.replace(false)) {
        return Err(LpmError::Io(std::io::Error::other(
            "injected release state-directory sync failure",
        )));
    }
    sync_cap_directory(&state.dir).map_err(LpmError::Io)
}

pub(super) fn remove_committed_release_journal_in(
    state: &ReleaseStateDirectory,
    journal_bytes: &[u8],
    commit: &ReleaseApplyCommit,
) -> Result<(), LpmError> {
    let Err(cleanup_error) = remove_release_journal_in(state) else {
        return Ok(());
    };
    let restore_result = persist_release_journal_in(state, journal_bytes)
        .and_then(|()| persist_release_commit_in(state, commit))
        .and_then(|()| {
            release_commit_is_durable_in(state, journal_bytes)?
                .then_some(())
                .ok_or_else(|| {
                    LpmError::Release("restored release completion marker is not durable".into())
                })
        });
    match restore_result {
        Ok(()) => Err(cleanup_error),
        Err(restore_error) => Err(LpmError::Release(format!(
            "{}; release completion receipt could not be restored: {}; {}",
            release_detail(&cleanup_error),
            release_detail(&restore_error),
            release_journal_state(state)
        ))),
    }
}

pub(super) fn remove_release_commit_receipt_in(
    state: &ReleaseStateDirectory,
    commit_bytes: &[u8],
) -> Result<(), LpmError> {
    match state.dir.remove_file(RELEASE_COMMIT_FILE) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(LpmError::Io(error)),
    }
    let synced = sync_cap_directory(&state.dir);
    #[cfg(test)]
    let synced = if FAIL_NEXT_CLEANUP_SYNC.with(|fail| fail.replace(false)) {
        Err(std::io::Error::other(
            "injected release state-directory sync failure",
        ))
    } else {
        synced
    };
    if let Err(error) = synced {
        if let Err(restore_error) =
            write_private_state_file_atomic(state, RELEASE_COMMIT_FILE, commit_bytes)
        {
            return Err(LpmError::Release(format!(
                "release completion marker cleanup failed: {error}; the marker could not be restored: {}; the earlier release completed, so check the package versions before running it again",
                release_detail(&restore_error)
            )));
        }
        return Err(LpmError::Io(error));
    }
    Ok(())
}

fn validate_recovery_entries_from_open_root(
    canonical_root: &Path,
    root_dir: &cap_std::fs::Dir,
    journal_entries: Vec<RecoveryApplyJournalEntry<'_>>,
    allowed_manifests: &[PathBuf],
    expected_version_parent: Option<&cap_std::fs::Dir>,
    expected_member_parents: Option<&ManifestDirectoryIdentities>,
) -> Result<Vec<RecoveryEntry>, LpmError> {
    if journal_entries.is_empty() || journal_entries.len() > MAX_RELEASE_JOURNAL_ENTRIES {
        return Err(LpmError::Release(format!(
            "release journal entry count {} is outside the supported range 1..={MAX_RELEASE_JOURNAL_ENTRIES}",
            journal_entries.len()
        )));
    }

    use base64::{Engine, engine::general_purpose::STANDARD};

    let max_encoded_manifest = (lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize).div_ceil(3) * 4;
    let allowed_manifests = allowed_release_manifest_paths(canonical_root, allowed_manifests)?;
    let mut total_original_bytes = 0usize;
    let mut previous_path: Option<PathBuf> = None;
    let mut entries = Vec::with_capacity(journal_entries.len());
    for entry in journal_entries {
        if !valid_sha256_hex(entry.original_sha256) || !valid_sha256_hex(entry.updated_sha256) {
            return Err(LpmError::Release(
                "release journal contains an invalid SHA-256 digest".into(),
            ));
        }
        if entry.original_base64.len() > max_encoded_manifest {
            return Err(LpmError::Release(
                "release journal contains an oversized manifest backup".into(),
            ));
        }
        let original = STANDARD.decode(entry.original_base64).map_err(|error| {
            LpmError::Release(format!(
                "release journal contains invalid manifest backup encoding: {error}"
            ))
        })?;
        if original.len() as u64 > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES
            || sha256_hex(&original) != entry.original_sha256
        {
            return Err(LpmError::Release(
                "release journal manifest backup failed integrity validation".into(),
            ));
        }
        total_original_bytes = total_original_bytes
            .checked_add(original.len())
            .ok_or_else(|| LpmError::Internal("release journal size overflow".into()))?;
        if total_original_bytes > MAX_RELEASE_ORIGINAL_BYTES {
            return Err(LpmError::Release(
                "release journal manifest backups exceed the aggregate limit".into(),
            ));
        }

        let relative = decode_relative_path(entry.path)?;
        if !allowed_manifests.contains(&relative) {
            return Err(LpmError::Release(format!(
                "release journal target is not a release manifest: {}",
                relative.display()
            )));
        }
        if previous_path
            .as_ref()
            .is_some_and(|previous| previous >= &relative)
        {
            return Err(LpmError::Release(
                "release journal paths must be unique and sorted".into(),
            ));
        }
        previous_path = Some(relative.clone());
        let target = recovery_manifest_target(root_dir, canonical_root, &relative)?;
        validate_member_parent(&target, &relative, expected_member_parents)?;
        if let Some(expected) = expected_version_parent {
            version_scope::same_directory(&target.parent, expected, &target.display)?;
        }
        let current = read_manifest_target(&target)?;
        let restore = if current == original {
            false
        } else if sha256_hex(&current) == entry.updated_sha256 {
            true
        } else {
            return Err(LpmError::Release(format!(
                "{} changed outside the interrupted release transaction; no files were restored and the journal was preserved",
                target.display.display()
            )));
        };
        entries.push(RecoveryEntry {
            target,
            original,
            updated_sha256: entry.updated_sha256.to_owned(),
            restore,
        });
    }
    Ok(entries)
}

pub(super) fn allowed_release_manifest_paths(
    canonical_root: &Path,
    allowed_manifests: &[PathBuf],
) -> Result<BTreeSet<PathBuf>, LpmError> {
    let mut allowed = BTreeSet::new();
    for manifest in allowed_manifests {
        if manifest.file_name().and_then(|name| name.to_str()) != Some("package.json") {
            return Err(LpmError::Internal(format!(
                "release manifest allow-list contains a non-package manifest: {}",
                manifest.display()
            )));
        }
        allowed.insert(planned_manifest_relative_path(canonical_root, manifest)?);
    }
    Ok(allowed)
}

fn validate_member_parent(
    target: &ManifestTarget,
    relative: &Path,
    expected: Option<&ManifestDirectoryIdentities>,
) -> Result<(), LpmError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let identity =
        crate::commands::publish_common::DirectoryIdentity::from_directory(&target.parent)
            .map_err(LpmError::Io)?;
    if expected.get(relative) != Some(&identity) {
        return Err(LpmError::Release(format!(
            "release member directory changed: {}; the transaction journal was preserved",
            target.display.display()
        )));
    }
    Ok(())
}
