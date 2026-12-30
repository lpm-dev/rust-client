use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};

use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
use cap_std::fs::Dir;
use lpm_common::LpmError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod cancellation;
mod moves;
mod source;
pub use cancellation::cancellation_flag;

pub(crate) const DIRECTORY: &str = "install-recovery";
const COMMITTED: &str = "committed";
const RECORD_LIMIT: u64 = 32 * 1024 * 1024;
const TOTAL_LIMIT: usize = 128 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedPlaceholder {
    pub section: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_spec: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema_version: u32,
    path: PathBuf,
    original: String,
    written: Vec<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    staged_placeholders: Vec<StagedPlaceholder>,
}

impl Record {
    fn accepts(&self, bytes: &[u8]) -> bool {
        bytes == self.original.as_bytes() || self.written.contains(&digest(bytes))
    }

    fn name(&self) -> String {
        format!(
            "{}.json",
            hex::encode(digest(self.path.as_os_str().as_encoded_bytes()))
        )
    }
}

struct Recovery {
    root: PathBuf,
    directory: Dir,
    records: HashMap<PathBuf, Record>,
    total_bytes: usize,
    sources: Option<source::Sources>,
    moves: Option<moves::Moves>,
    finished: bool,
}

tokio::task_local! {
    static ACTIVE: Arc<Mutex<Recovery>>;
    static DISCARD_MANIFEST_CONFLICTS: bool;
}

pub async fn with_discard_manifest_conflicts<F, T>(discard: bool, future: F) -> T
where
    F: Future<Output = T>,
{
    if discard {
        DISCARD_MANIFEST_CONFLICTS.scope(true, future).await
    } else {
        future.await
    }
}

fn discard_manifest_conflicts_active() -> bool {
    DISCARD_MANIFEST_CONFLICTS
        .try_with(|discard| *discard)
        .unwrap_or(false)
}

#[derive(Clone)]
pub struct SpawnedRecoveryScope {
    active: Option<Arc<Mutex<Recovery>>>,
    cancelled: Option<Arc<AtomicBool>>,
}

pub fn capture_spawned_scope() -> SpawnedRecoveryScope {
    SpawnedRecoveryScope {
        active: ACTIVE.try_with(Arc::clone).ok(),
        cancelled: cancellation::capture_flag(),
    }
}

pub async fn with_spawned_scope<F, T>(scope_ctx: SpawnedRecoveryScope, future: F) -> T
where
    F: Future<Output = T>,
{
    let inner = async move {
        match scope_ctx.active {
            Some(active) => ACTIVE.scope(active, future).await,
            None => future.await,
        }
    };
    match scope_ctx.cancelled {
        Some(flag) => cancellation::with_flag(flag, inner).await,
        None => inner.await,
    }
}

pub fn pending(root: &Path) -> bool {
    !matches!(std::fs::symlink_metadata(root.join(".lpm").join(DIRECTORY)), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn open_parent(root: &Dir, relative: &Path) -> io::Result<Dir> {
    if relative.file_name() != Some(OsStr::new("package.json")) {
        return Err(invalid("install recovery only accepts package.json files"));
    }
    let components: Vec<_> = relative.components().collect();
    for component in &components {
        let Component::Normal(name) = component else {
            return Err(invalid(
                "install recovery contains an invalid relative path",
            ));
        };
        if *name == OsStr::new("node_modules") || *name == OsStr::new(".lpm") {
            return Err(invalid("install recovery contains a non-project manifest"));
        }
    }
    let mut parent = root.try_clone()?;
    for component in &components[..components.len() - 1] {
        if let Component::Normal(name) = component {
            parent = parent.open_dir_nofollow(name)?;
        }
    }
    Ok(parent)
}

fn read_regular(directory: &Dir, name: &OsStr, limit: u64) -> io::Result<Vec<u8>> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = directory.open_with(name, &options)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > limit {
        return Err(invalid("install recovery requires a bounded regular file"));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid("install recovery file exceeds its size limit"));
    }
    Ok(bytes)
}

#[cfg_attr(
    not(unix),
    expect(
        clippy::unnecessary_wraps,
        reason = "Unix syncs the directory, which can fail"
    )
)]
fn sync_directory(directory: &Dir) -> io::Result<()> {
    #[cfg(unix)]
    directory.open(".")?.sync_all()?;
    #[cfg(not(unix))]
    let _ = directory;
    Ok(())
}

fn write_record(directory: &Dir, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
    lpm_common::write_file_atomic_in_dir_with(directory, name, |file| {
        #[cfg(unix)]
        {
            use cap_std::fs::PermissionsExt as _;
            file.set_permissions(cap_std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()
    })?;
    sync_directory(directory)
}

impl Recovery {
    fn state_directory(&self, create: bool) -> io::Result<Option<Dir>> {
        let lpm = self.directory.open_dir_nofollow(".lpm")?;
        if create {
            lpm_common::keep_state_dir_ignored_or_warn(&lpm, &self.root.join(".lpm"));
        }
        match lpm.open_dir_nofollow(DIRECTORY) {
            Ok(directory) => Ok(Some(directory)),
            Err(error) if error.kind() == io::ErrorKind::NotFound && !create => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let builder = cap_std::fs::DirBuilder::new();
                #[cfg(unix)]
                let builder = {
                    use cap_std::fs::DirBuilderExt as _;
                    let mut builder = builder;
                    builder.mode(0o700);
                    builder
                };
                lpm.create_dir_with(DIRECTORY, &builder)?;
                sync_directory(&lpm)?;
                lpm.open_dir_nofollow(DIRECTORY).map(Some)
            }
            Err(error) => Err(error),
        }
    }

    fn conflict(&self, path: &Path, can_force_discard: bool) -> io::Error {
        let advice = if can_force_discard {
            "Reconcile the manifest with that backup, or run `lpm install --force` to keep your current edits and clear recovery."
        } else {
            "Reconcile the manifest with that backup before running `lpm install` again."
        };
        invalid(format!(
            "Interrupted install recovery found later edits in {}. Your edits were preserved. Original manifests are saved in {}. {advice}",
            self.root.join(path).display(),
            self.root.join(".lpm").join(DIRECTORY).display(),
        ))
    }

    fn recover(&mut self, discard_manifest_conflicts: bool) -> io::Result<()> {
        let Some(state) = self.state_directory(false)? else {
            return Ok(());
        };
        let committed = match read_regular(&state, OsStr::new(COMMITTED), 16) {
            Ok(bytes) if bytes == b"1\n" => true,
            Ok(_) => return Err(invalid("invalid install recovery commit marker")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        let mut names = Vec::new();
        let mut records = Vec::new();
        let mut total_bytes = 0usize;
        let source_directory = match state.open_dir_nofollow(source::DIRECTORY) {
            Ok(directory) => Some(directory),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let mut checkpoints = BTreeSet::new();
        let move_directory = match state.open_dir_nofollow(moves::DIRECTORY) {
            Ok(directory) => Some(directory),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let mut move_journal = move_directory
            .as_ref()
            .map(moves::Moves::load)
            .transpose()?;
        for entry in state.entries()? {
            let entry = entry?;
            let name = entry.file_name();
            if name == OsStr::new(COMMITTED)
                || name == OsStr::new(source::DIRECTORY)
                || name == OsStr::new(moves::DIRECTORY)
            {
                continue;
            }
            if name
                .to_str()
                .is_some_and(lpm_common::atomic_write::is_atomic_temp_name)
            {
                state.remove_file(&name)?;
                continue;
            }
            if let Some(value) = name
                .to_str()
                .and_then(|name| name.strip_prefix(source::CHECKPOINT_PREFIX))
            {
                let sequence: u64 = value
                    .parse()
                    .map_err(|_| invalid("invalid source checkpoint sequence"))?;
                if name != OsStr::new(&source::checkpoint_name(sequence))
                    || checkpoints.len() >= 10_000
                {
                    return Err(invalid("invalid source checkpoint"));
                }
                state.open_dir_nofollow(&name)?;
                checkpoints.insert(sequence);
                continue;
            }
            let bytes = read_regular(&state, &name, RECORD_LIMIT)?;
            total_bytes = total_bytes.saturating_add(bytes.len());
            if total_bytes > TOTAL_LIMIT || names.len() >= 10_000 {
                return Err(invalid("install recovery exceeds its size limit"));
            }
            let record: Record = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            if record.schema_version != 1
                || name != OsStr::new(&record.name())
                || record.written.is_empty()
                || record.written.len() > 256
                || record.original.len() as u64 > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES
            {
                return Err(invalid("invalid install recovery record"));
            }
            let parent = match open_parent(&self.directory, &record.path) {
                Ok(parent) => Some(parent),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };
            names.push(name);
            records.push((record, parent));
        }
        if !committed {
            let manifest_only =
                source_directory.is_none() && checkpoints.is_empty() && move_journal.is_none();
            let allow_manifest_discard = discard_manifest_conflicts && manifest_only;
            if !allow_manifest_discard {
                for (record, parent) in &records {
                    let Some(parent) = parent else {
                        return Err(self.conflict(&record.path, manifest_only));
                    };
                    let current = match read_regular(
                        parent,
                        OsStr::new("package.json"),
                        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                    ) {
                        Ok(bytes) => bytes,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {
                            return Err(self.conflict(&record.path, manifest_only));
                        }
                        Err(error) => return Err(error),
                    };
                    if !record.accepts(&current) {
                        return Err(self.conflict(&record.path, manifest_only));
                    }
                }
            }
            if let Some(directory) = &source_directory {
                source::recover(
                    &self.directory,
                    directory,
                    &self
                        .root
                        .join(".lpm")
                        .join(DIRECTORY)
                        .join(source::DIRECTORY),
                )?;
            }
            // Each checkpoint precedes its move. Replay their shared order in reverse.
            for &sequence in checkpoints.iter().rev() {
                if let (Some(journal), Some(directory)) = (&mut move_journal, &move_directory) {
                    journal.undo_from(&self.directory, directory, sequence)?;
                }
                let directory = state.open_dir_nofollow(source::checkpoint_name(sequence))?;
                source::recover(
                    &self.directory,
                    &directory,
                    &self
                        .root
                        .join(".lpm")
                        .join(DIRECTORY)
                        .join(source::checkpoint_name(sequence)),
                )?;
            }
            if let (Some(journal), Some(directory)) = (&mut move_journal, &move_directory) {
                journal.undo(&self.directory, directory)?;
            }
            for (record, parent) in &records {
                let Some(parent) = parent else {
                    if allow_manifest_discard {
                        continue;
                    }
                    return Err(self.conflict(&record.path, manifest_only));
                };
                let current = match read_regular(
                    parent,
                    OsStr::new("package.json"),
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                ) {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        if allow_manifest_discard {
                            invalidate_hash(parent)?;
                            continue;
                        }
                        return Err(self.conflict(&record.path, manifest_only));
                    }
                    Err(error) => return Err(error),
                };
                if !record.accepts(&current) {
                    if allow_manifest_discard {
                        if let Ok(cleaned) = strip_staged_placeholders_from_current(
                            &record.original,
                            &current,
                            &record.staged_placeholders,
                        ) && let Some(cleaned_bytes) = cleaned
                        {
                            lpm_common::write_file_atomic_in_dir_with(
                                parent,
                                OsStr::new("package.json"),
                                |file| {
                                    file.write_all(&cleaned_bytes)?;
                                    file.sync_all()
                                },
                            )?;
                            sync_directory(parent)?;
                        }
                        invalidate_hash(parent)?;
                        continue;
                    }
                    return Err(self.conflict(&record.path, manifest_only));
                }
                if current != record.original.as_bytes() {
                    lpm_common::write_file_atomic_in_dir_with(
                        parent,
                        OsStr::new("package.json"),
                        |file| {
                            file.write_all(record.original.as_bytes())?;
                            file.sync_all()
                        },
                    )?;
                    sync_directory(parent)?;
                }
                invalidate_hash(parent)?;
            }
            invalidate_hash(&self.directory)?;
            write_record(&state, OsStr::new(COMMITTED), b"1\n")?;
        }
        if let (Some(journal), Some(directory)) = (move_journal, move_directory) {
            journal.cleanup(&self.directory, &directory)?;
            directory.remove_open_dir()?;
            sync_directory(&state)?;
        }
        if let Some(directory) = source_directory {
            source::cleanup(directory)?;
        }
        for sequence in checkpoints {
            source::cleanup(state.open_dir_nofollow(source::checkpoint_name(sequence))?)?;
        }
        for name in names {
            state.remove_file(name)?;
        }
        // Persist cleanup before retiring its commit marker, including after power loss.
        sync_directory(&state)?;
        state.remove_file(COMMITTED)?;
        sync_directory(&state)?;
        let lpm = self.directory.open_dir_nofollow(".lpm")?;
        state.remove_open_dir()?;
        sync_directory(&lpm)
    }

    fn ensure_not_finished(&self) -> io::Result<()> {
        if self.finished {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "install recovery scope has already finished",
            ));
        }
        Ok(())
    }

    fn write_with_verified_hook(
        &mut self,
        path: &Path,
        expected: &str,
        contents: &[u8],
        staged_placeholders: &[StagedPlaceholder],
        on_verified_before_write: impl FnOnce(),
    ) -> io::Result<()> {
        self.ensure_not_finished()?;
        let canonical_parent = path
            .parent()
            .ok_or_else(|| invalid("manifest has no parent"))?
            .canonicalize()?;
        let canonical_path = canonical_parent.join("package.json");
        let relative = canonical_path
            .strip_prefix(&self.root)
            .map_err(|_| invalid("install manifest is outside the locked project"))?
            .to_path_buf();
        let parent = open_parent(&self.directory, &relative)?;
        let current = read_regular(
            &parent,
            OsStr::new("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )?;
        if current != expected.as_bytes()
            || self.records.get(&relative).is_some_and(|record| {
                record
                    .written
                    .last()
                    .is_some_and(|expected| *expected != digest(&current))
            })
        {
            return Err(self.conflict(&relative, false));
        }
        if !self.records.contains_key(&relative) {
            self.total_bytes = self.total_bytes.saturating_add(current.len());
            if self.total_bytes > TOTAL_LIMIT / 2 {
                return Err(invalid("install recovery exceeds its size limit"));
            }
            self.records.insert(
                relative.clone(),
                Record {
                    schema_version: 1,
                    path: relative.clone(),
                    original: expected.to_owned(),
                    written: Vec::with_capacity(3),
                    staged_placeholders: Vec::new(),
                },
            );
        }
        let record = self
            .records
            .get_mut(&relative)
            .ok_or_else(|| invalid("missing install recovery record"))?;
        for placeholder in staged_placeholders {
            if !record.staged_placeholders.contains(placeholder) {
                record.staged_placeholders.push(placeholder.clone());
            }
        }
        let fingerprint = digest(contents);
        if !record.written.contains(&fingerprint) {
            if record.written.len() >= 256 {
                return Err(invalid("too many staged manifest revisions"));
            }
            record.written.push(fingerprint);
        }
        let name = record.name();
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        if bytes.len() as u64 > RECORD_LIMIT {
            return Err(invalid("install recovery record exceeds its size limit"));
        }
        let state = self
            .state_directory(true)?
            .ok_or_else(|| invalid("missing install recovery directory"))?;
        // Persist the intended bytes before replacement so interruption in either write is recoverable.
        write_record(&state, OsStr::new(&name), &bytes)?;
        on_verified_before_write();
        lpm_common::write_file_atomic_in_dir_with(&parent, OsStr::new("package.json"), |file| {
            file.write_all(contents)
        })
    }

    fn write_merging_concurrent_edit(
        &mut self,
        path: &Path,
        expected_current: &str,
        rollback_baseline: &str,
        merged_contents: Option<&[u8]>,
        on_record_persisted: impl FnOnce(),
    ) -> io::Result<()> {
        self.ensure_not_finished()?;
        let canonical_parent = path
            .parent()
            .ok_or_else(|| invalid("manifest has no parent"))?
            .canonicalize()?;
        let canonical_path = canonical_parent.join("package.json");
        let relative = canonical_path
            .strip_prefix(&self.root)
            .map_err(|_| invalid("install manifest is outside the locked project"))?
            .to_path_buf();
        let parent = open_parent(&self.directory, &relative)?;
        let current = read_regular(
            &parent,
            OsStr::new("package.json"),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )?;
        if current != expected_current.as_bytes() {
            return Err(self.conflict(&relative, false));
        }
        let current_fingerprint = digest(&current);
        let target_bytes = merged_contents.unwrap_or(current.as_slice());
        let target_fingerprint = digest(target_bytes);
        let mut required_digests = Vec::with_capacity(2);
        required_digests.push(current_fingerprint);
        if target_fingerprint != required_digests[0] {
            required_digests.push(target_fingerprint);
        }
        let (candidate, next_total_bytes) = if let Some(existing) = self.records.get(&relative) {
            let mut updated = existing.clone();
            let old_len = updated.original.len();
            updated.original = rollback_baseline.to_owned();
            let next_total = self
                .total_bytes
                .saturating_sub(old_len)
                .saturating_add(updated.original.len());
            if next_total > TOTAL_LIMIT / 2 {
                return Err(invalid("install recovery exceeds its size limit"));
            }
            for fp in required_digests {
                if let Some(pos) = updated.written.iter().position(|d| *d == fp) {
                    updated.written.remove(pos);
                } else if updated.written.len() >= 256 {
                    return Err(invalid("too many staged manifest revisions"));
                }
                updated.written.push(fp);
            }
            (updated, next_total)
        } else {
            let next_total = self.total_bytes.saturating_add(rollback_baseline.len());
            if next_total > TOTAL_LIMIT / 2 {
                return Err(invalid("install recovery exceeds its size limit"));
            }
            let fresh = Record {
                schema_version: 1,
                path: relative.clone(),
                original: rollback_baseline.to_owned(),
                written: required_digests,
                staged_placeholders: Vec::new(),
            };
            (fresh, next_total)
        };
        let name = candidate.name();
        let bytes = serde_json::to_vec(&candidate).map_err(io::Error::other)?;
        if bytes.len() as u64 > RECORD_LIMIT {
            return Err(invalid("install recovery record exceeds its size limit"));
        }
        let state = self
            .state_directory(true)?
            .ok_or_else(|| invalid("missing install recovery directory"))?;
        write_record(&state, OsStr::new(&name), &bytes)?;
        self.total_bytes = next_total_bytes;
        self.records.insert(relative, candidate);
        on_record_persisted();
        if let Some(merged) = merged_contents {
            lpm_common::write_file_atomic_in_dir_with(
                &parent,
                OsStr::new("package.json"),
                |file| file.write_all(merged),
            )?;
        }
        Ok(())
    }

    fn finish(&mut self, success: bool) -> io::Result<()> {
        self.finished = true;
        if self.records.is_empty() && self.sources.is_none() && self.moves.is_none() {
            return Ok(());
        }
        if success && let Some(state) = self.state_directory(false)? {
            write_record(&state, OsStr::new(COMMITTED), b"1\n")?;
            test_pause("after-source-commit");
        }
        self.recover(false)
    }
}

fn invalidate_hash(parent: &Dir) -> io::Result<()> {
    let lpm = match parent.open_dir_nofollow(".lpm") {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    match lpm.remove_file("install-hash") {
        Ok(()) => sync_directory(&lpm),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Returns `true` when no install recovery scope is active, or when `path`
/// lies within the active recovery scope's locked project root.
pub fn is_manifest_within_active_scope(path: &Path) -> bool {
    ACTIVE
        .try_with(|recovery| {
            let recovery = recovery.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(parent) = path.parent().and_then(|parent| parent.canonicalize().ok()) else {
                return false;
            };
            let canonical = parent.join(path.file_name().unwrap_or_default());
            canonical.strip_prefix(&recovery.root).is_ok()
        })
        .unwrap_or(true)
}

pub fn write_manifest(path: &Path, expected: &str, contents: impl AsRef<[u8]>) -> io::Result<()> {
    write_manifest_with_verified_hook_and_placeholders(path, expected, contents, &[], || {})
}

pub fn write_manifest_with_staged_placeholders(
    path: &Path,
    expected: &str,
    contents: impl AsRef<[u8]>,
    staged_placeholders: &[StagedPlaceholder],
) -> io::Result<()> {
    write_manifest_with_verified_hook_and_placeholders(
        path,
        expected,
        contents,
        staged_placeholders,
        || {},
    )
}

/// Write `contents` to `path` via install recovery, invoking
/// `on_verified_before_write` strictly after recovery confirms the on-disk
/// manifest still equals `expected` and persists its recovery record.
pub fn write_manifest_with_verified_hook(
    path: &Path,
    expected: &str,
    contents: impl AsRef<[u8]>,
    on_verified_before_write: impl FnOnce(),
) -> io::Result<()> {
    write_manifest_with_verified_hook_and_placeholders(
        path,
        expected,
        contents,
        &[],
        on_verified_before_write,
    )
}

fn write_manifest_with_verified_hook_and_placeholders(
    path: &Path,
    expected: &str,
    contents: impl AsRef<[u8]>,
    staged_placeholders: &[StagedPlaceholder],
    on_verified_before_write: impl FnOnce(),
) -> io::Result<()> {
    let mut hook = Some(on_verified_before_write);
    match ACTIVE.try_with(|recovery| {
        recovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write_with_verified_hook(
                path,
                expected,
                contents.as_ref(),
                staged_placeholders,
                || {
                    if let Some(callback) = hook.take() {
                        callback();
                    }
                },
            )
    }) {
        Ok(result) => result,
        Err(_) => {
            if let Some(callback) = hook.take() {
                callback();
            }
            lpm_common::write_file_atomic(path, contents)
        }
    }
}

/// Rebase the active recovery record for `path` after reconciling a concurrent
/// user edit (recording `rollback_baseline` as the rollback target) and, when
/// `merged_contents` is `Some`, atomically write `merged_contents` to `path`.
/// When `merged_contents` is `None`, `path` on disk is left untouched.
/// `on_record_persisted` runs only after the recovery record is durably written
/// and immediately before any atomic manifest write so rollback snapshots stay
/// aligned if the write fails.
pub fn write_manifest_merging_concurrent_edit(
    path: &Path,
    expected_current: &str,
    rollback_baseline: &str,
    merged_contents: Option<&[u8]>,
    on_record_persisted: impl FnOnce(),
) -> io::Result<()> {
    let mut hook = Some(on_record_persisted);
    match ACTIVE.try_with(|recovery| {
        recovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write_merging_concurrent_edit(
                path,
                expected_current,
                rollback_baseline,
                merged_contents,
                || {
                    if let Some(callback) = hook.take() {
                        callback();
                    }
                },
            )
    }) {
        Ok(result) => result,
        Err(_) => {
            if let Some(callback) = hook.take() {
                callback();
            }
            match merged_contents {
                Some(bytes) => lpm_common::write_file_atomic(path, bytes),
                None => Ok(()),
            }
        }
    }
}

pub fn may_restore(path: &Path) -> bool {
    ACTIVE
        .try_with(|recovery| {
            let recovery = recovery.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(parent) = path.parent().and_then(|parent| parent.canonicalize().ok()) else {
                return false;
            };
            let canonical = parent.join(path.file_name().unwrap_or_default());
            if canonical
                .strip_prefix(&recovery.root)
                .is_ok_and(|relative| {
                    recovery
                        .sources
                        .as_ref()
                        .is_some_and(|sources| sources.contains(&recovery.root, relative))
                })
            {
                return false;
            }
            let Some(record) = canonical
                .strip_prefix(&recovery.root)
                .ok()
                .and_then(|relative| recovery.records.get(relative))
            else {
                return true;
            };
            open_parent(&recovery.directory, &record.path)
                .and_then(|parent| {
                    read_regular(
                        &parent,
                        OsStr::new("package.json"),
                        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                    )
                })
                .is_ok_and(|current| record.accepts(&current))
        })
        .unwrap_or(true)
}

pub fn source_moves_active() -> bool {
    ACTIVE.try_with(|_| ()).is_ok()
}

pub fn register_source_archive(path: &Path) -> io::Result<()> {
    ACTIVE
        .try_with(|active| {
            let mut recovery = active.lock().unwrap_or_else(PoisonError::into_inner);
            recovery.ensure_not_finished()?;
            let relative = path
                .strip_prefix(&recovery.root)
                .map_err(|_| invalid("source archive is outside the locked project"))?
                .to_path_buf();
            let state = recovery
                .state_directory(true)?
                .ok_or_else(|| invalid("missing source recovery directory"))?;
            let state = moves::directory(&state)?;
            let root = recovery.directory.try_clone()?;
            recovery
                .moves
                .get_or_insert_with(Default::default)
                .register_archive(&root, &state, &relative)
        })
        .unwrap_or(Ok(()))
}

pub fn move_source(source: &Path, destination: &Path, mode: Option<u32>) -> io::Result<()> {
    ACTIVE
        .try_with(|active| {
            let mut recovery = active.lock().unwrap_or_else(PoisonError::into_inner);
            recovery.ensure_not_finished()?;
            let source = source
                .strip_prefix(&recovery.root)
                .map_err(|_| invalid("source move is outside the locked project"))?
                .to_path_buf();
            let destination = destination
                .strip_prefix(&recovery.root)
                .map_err(|_| invalid("source move is outside the locked project"))?
                .to_path_buf();
            let state = recovery
                .state_directory(true)?
                .ok_or_else(|| invalid("missing source recovery directory"))?;
            let sequence = recovery
                .moves
                .get_or_insert_with(Default::default)
                .reserve_sequence()?;
            if source::checkpoint(&state, sequence)?
                && let Some(sources) = recovery.sources.take()
            {
                recovery.sources = Some(sources.next_epoch());
            }
            let state = moves::directory(&state)?;
            let root = recovery.directory.try_clone()?;
            recovery.moves.get_or_insert_with(Default::default).execute(
                &root,
                &state,
                &source,
                &destination,
                mode,
                sequence,
            )
        })
        .map_err(|_| invalid("source move requires active recovery"))?
}

pub fn prune_source_directory(project: &Path, relative: &Path, expected: &Dir) -> io::Result<bool> {
    if expected.entries()?.next().transpose()?.is_some() {
        return Ok(false);
    }
    let archive = ACTIVE.with(|active| {
        let recovery = active.lock().unwrap_or_else(PoisonError::into_inner);
        recovery.ensure_not_finished()?;
        let project_relative = project
            .strip_prefix(&recovery.root)
            .map_err(|_| invalid("source cleanup is outside the locked project"))?;
        Ok::<_, io::Error>(
            recovery
                .moves
                .as_ref()
                .and_then(|journal| journal.archive_for_project(project_relative))
                .map(|path| recovery.root.join(path)),
        )
    })?;
    let archive = match archive {
        Some(path) => path,
        None => {
            let archive = tempfile::Builder::new()
                .prefix(".source-remove-")
                .tempdir_in(project.join(".lpm"))?;
            register_source_archive(archive.path())?;
            archive.keep()
        }
    };
    let entry_name = ACTIVE
        .with(|active| {
            active
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .moves
                .as_ref()
                .map(moves::Moves::next_directory_name)
        })
        .ok_or_else(|| invalid("missing source move journal"))?;
    let destination = archive.join(entry_name);
    let source = project.join(relative);
    let expected_identity = crate::directory_transaction::directory_identity(expected)?;
    move_source(&source, &destination, None)?;
    let archive_directory = Dir::open_ambient_dir(&archive, cap_std::ambient_authority())?;
    let staged = crate::directory_transaction::open_directory_for_publication(
        &archive_directory,
        destination
            .file_name()
            .ok_or_else(|| invalid("source archive entry has no name"))?,
    )?;
    let still_empty = staged.entries()?.next().transpose()?.is_none();
    let same_identity =
        crate::directory_transaction::directory_identity(&staged)? == expected_identity;
    drop(staged);
    if !still_empty || !same_identity {
        ACTIVE.with(|active| {
            let mut recovery = active.lock().unwrap_or_else(PoisonError::into_inner);
            let state = recovery
                .state_directory(false)?
                .ok_or_else(|| invalid("missing source recovery directory"))?;
            let state = moves::directory(&state)?;
            let root = recovery.directory.try_clone()?;
            recovery
                .moves
                .as_mut()
                .ok_or_else(|| invalid("missing source move journal"))?
                .undo_last(&root, &state)
        })?;
        return Ok(false);
    }
    test_pause("after-source-directory");
    Ok(true)
}

pub fn test_pause(stage: &str) {
    if !cfg!(debug_assertions)
        || std::env::var("LPM_TEST_SOURCE_RECOVERY_STAGE").as_deref() != Ok(stage)
    {
        return;
    }
    let Ok(marker) = std::env::var("LPM_TEST_SOURCE_RECOVERY_MARKER") else {
        return;
    };
    let marker = PathBuf::from(marker);
    std::fs::write(&marker, b"ready").expect("write source recovery test marker");
    let resume = marker.with_extension("resume");
    for _ in 0..1_000 {
        if resume.exists() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!(
        "timed out waiting for source recovery test marker {}",
        resume.display()
    );
}

pub fn enable_source_recovery() {
    let _ = ACTIVE.try_with(|recovery| {
        recovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sources
            .get_or_insert_with(Default::default);
    });
}

/// Records the directories `lpm add` is about to create for source files,
/// under their real paths, so a rollback removes the ones still empty.
pub fn record_source_directories(paths: &[PathBuf]) -> io::Result<()> {
    ACTIVE
        .try_with(|recovery| {
            let mut recovery = recovery.lock().unwrap_or_else(PoisonError::into_inner);
            recovery.ensure_not_finished()?;
            if recovery.sources.is_none() || paths.is_empty() {
                return Ok(());
            }
            let relative = paths
                .iter()
                .map(|path| {
                    path.strip_prefix(&recovery.root)
                        .map(Path::to_path_buf)
                        .map_err(|_| invalid("source directory is outside the locked project"))
                })
                .collect::<io::Result<Vec<_>>>()?;
            let state = recovery
                .state_directory(true)?
                .ok_or_else(|| invalid("missing recovery directory"))?;
            let state = source::directory(&state)?;
            recovery
                .sources
                .as_mut()
                .ok_or_else(|| invalid("missing source recovery"))?
                .record_directories(&state, &relative)
        })
        .unwrap_or(Ok(()))
}

pub fn write_source_with<T>(
    path: &Path,
    mode: Option<u32>,
    write: impl FnOnce(&mut std::fs::File) -> io::Result<T>,
) -> io::Result<T> {
    let enabled = ACTIVE
        .try_with(|recovery| {
            recovery
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .sources
                .is_some()
        })
        .unwrap_or(false);
    if !enabled {
        let options = mode.map_or(lpm_common::AtomicWriteOptions::new(), |mode| {
            lpm_common::AtomicWriteOptions::new().unix_mode(mode)
        });
        return lpm_common::write_file_atomic_with(path, options, write);
    }
    ACTIVE.with(|recovery| {
        let mut recovery = recovery.lock().unwrap_or_else(PoisonError::into_inner);
        recovery.ensure_not_finished()?;
        let relative = path
            .strip_prefix(&recovery.root)
            .map_err(|_| invalid("source file is outside the locked project"))?
            .to_path_buf();
        let state = recovery
            .state_directory(true)?
            .ok_or_else(|| invalid("missing recovery directory"))?;
        let state = source::directory(&state)?;
        let Recovery {
            directory, sources, ..
        } = &mut *recovery;
        sources
            .as_mut()
            .ok_or_else(|| invalid("missing source recovery"))?
            .write(directory, &state, relative, mode, write)
    })
}

pub fn remove_source(path: &Path) -> io::Result<()> {
    let enabled = ACTIVE
        .try_with(|recovery| {
            recovery
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .sources
                .is_some()
        })
        .unwrap_or(false);
    if !enabled {
        return std::fs::remove_file(path);
    }
    ACTIVE.with(|recovery| {
        let mut recovery = recovery.lock().unwrap_or_else(PoisonError::into_inner);
        recovery.ensure_not_finished()?;
        let relative = path
            .strip_prefix(&recovery.root)
            .map_err(|_| invalid("source file is outside the locked project"))?
            .to_path_buf();
        let state = recovery
            .state_directory(true)?
            .ok_or_else(|| invalid("missing recovery directory"))?;
        let state = source::directory(&state)?;
        let Recovery {
            directory, sources, ..
        } = &mut *recovery;
        sources
            .as_mut()
            .ok_or_else(|| invalid("missing source recovery"))?
            .remove(directory, &state, relative)
    })
}

/// Run pending install recovery synchronously (used by commands such as
/// `lpm version` before reading `package.json`).
pub fn recover_pending_sync(root: &Path, directory: Dir) -> Result<(), LpmError> {
    let mut recovery = Recovery {
        root: root.to_path_buf(),
        directory,
        records: HashMap::new(),
        total_bytes: 0,
        sources: None,
        moves: None,
        finished: false,
    };
    recovery.recover(false).map_err(LpmError::Io)
}

fn strip_staged_placeholders_from_current(
    original: &str,
    current_bytes: &[u8],
    staged_placeholders: &[StagedPlaceholder],
) -> io::Result<Option<Vec<u8>>> {
    if staged_placeholders.is_empty() {
        return Ok(None);
    }
    let Ok(current_text) = std::str::from_utf8(current_bytes) else {
        return Ok(None);
    };
    let Ok(orig_doc) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(original))
    else {
        return Ok(None);
    };
    let Ok(mut cur_doc) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(current_text))
    else {
        return Ok(None);
    };
    let mut mutated = false;
    for placeholder in staged_placeholders {
        let section = placeholder.section.as_str();
        let name = placeholder.name.as_str();
        let orig_section = orig_doc.get(section).and_then(serde_json::Value::as_object);
        let Some(cur_section) = cur_doc
            .get_mut(section)
            .and_then(serde_json::Value::as_object_mut)
        else {
            continue;
        };
        let Some(cur_value) = cur_section.get(name) else {
            continue;
        };
        let is_staged_placeholder = match placeholder.staged_spec.as_deref() {
            Some(expected_spec) => cur_value.as_str() == Some(expected_spec),
            None => matches!(cur_value.as_str(), Some("*" | "latest")),
        };
        if !is_staged_placeholder {
            continue;
        }
        let orig_value = orig_section.and_then(|map| map.get(name));
        if orig_value == Some(cur_value) {
            continue;
        }
        match orig_value {
            Some(original_val) => {
                cur_section.insert(name.to_string(), original_val.clone());
            }
            None => {
                cur_section.shift_remove(name);
            }
        }
        mutated = true;
        if cur_section.is_empty()
            && orig_section.is_none()
            && let Some(root) = cur_doc.as_object_mut()
        {
            root.shift_remove(section);
        }
    }
    if !mutated {
        return Ok(None);
    }
    let formatted = lpm_common::json_edit::format_json_like_original(current_text, &cur_doc)
        .map_err(|e| invalid(e.to_string()))?;
    Ok(Some(formatted.into_bytes()))
}

pub async fn scope<F, T>(root: &Path, directory: Dir, future: F) -> Result<T, LpmError>
where
    F: Future<Output = Result<T, LpmError>>,
{
    let mut recovery = Recovery {
        root: root.to_path_buf(),
        directory,
        records: HashMap::new(),
        total_bytes: 0,
        sources: None,
        moves: None,
        finished: false,
    };
    recovery.recover(discard_manifest_conflicts_active())?;
    #[cfg(unix)]
    let trap_hangup = !cancellation::hangup_is_ignored();
    // Declared first so that it outlives the handlers below.
    #[cfg(unix)]
    let _handled = if trap_hangup {
        lpm_common::termination::HandledSignals::enter(&[
            lpm_common::termination::Signal::Interrupt,
            lpm_common::termination::Signal::Terminate,
            lpm_common::termination::Signal::HangUp,
        ])
    } else {
        lpm_common::termination::HandledSignals::enter(&[
            lpm_common::termination::Signal::Interrupt,
            lpm_common::termination::Signal::Terminate,
        ])
    };
    #[cfg(not(unix))]
    let _handled = lpm_common::termination::HandledSignals::enter(&[
        lpm_common::termination::Signal::Interrupt,
        lpm_common::termination::Signal::Terminate,
    ]);
    let cancellation = cancellation::SignalCancellation::new()?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut hangup = if trap_hangup {
        Some(tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::hangup(),
        )?)
    } else {
        None
    };
    cancellation.scope(ACTIVE.scope(Arc::new(Mutex::new(recovery)), async {
        let result = {
            tokio::pin!(future);
            #[cfg(unix)]
            let cancelled = async {
                let hangup_fut = async {
                    match hangup.as_mut() {
                        Some(sig) => {
                            let _ = sig.recv().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    _ = interrupt.recv() => {},
                    _ = terminate.recv() => {},
                    _ = hangup_fut => {},
                }
            };
            #[cfg(not(unix))]
            let cancelled = tokio::signal::ctrl_c();
            tokio::select! {
                biased;
                _ = cancelled => Err(LpmError::Io(io::Error::new(io::ErrorKind::Interrupted, "Install interrupted. Retry the install to reconcile node_modules."))),
                result = &mut future => result,
            }
        };
        ACTIVE.with(|recovery| {
            recovery
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .finish(result.is_ok())
        })?;
        result
    })).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn spawned_install_recovery_scope_propagates_journal_and_rejects_post_finish_writes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".lpm")).unwrap();
        let manifest_path = root.join("package.json");
        let original = r#"{"name":"demo","version":"1.0.0"}"#;
        let updated = r#"{"name":"demo","version":"1.0.0","dependencies":{"a":"^1.0.0"}}"#;
        std::fs::write(&manifest_path, original).unwrap();

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let leaked_scope = Arc::new(Mutex::new(None));
        let leaked_slot = Arc::clone(&leaked_scope);
        let manifest_for_spawn = manifest_path.clone();
        let manifest_for_scope = manifest_path.clone();

        let outcome: Result<(), LpmError> = scope(&root, root_dir, async move {
            let captured = capture_spawned_scope();
            assert!(
                captured.active.is_some(),
                "capture_spawned_scope must capture active recovery scope"
            );
            *leaked_slot.lock().unwrap() = Some(captured.clone());

            tokio::spawn(with_spawned_scope(captured, async move {
                write_manifest(&manifest_for_spawn, original, updated.as_bytes())
                    .expect("spawned worker writes through shared recovery journal");
            }))
            .await
            .unwrap();

            assert_eq!(
                std::fs::read_to_string(&manifest_for_scope).unwrap(),
                updated
            );
            Err(LpmError::Registry("simulated install failure".into()))
        })
        .await;

        let err_msg = outcome
            .expect_err("simulated error must propagate")
            .to_string();
        assert!(
            err_msg.contains("simulated install failure"),
            "unexpected scope error: {err_msg}"
        );
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            original,
            "failed install must roll back manifest written by a spawned worker"
        );

        let finished_scope = leaked_scope.lock().unwrap().take().unwrap();
        let late_write = with_spawned_scope(finished_scope, async {
            write_manifest(&manifest_path, original, updated.as_bytes())
        })
        .await;
        let err = late_write.expect_err("writes after recovery finish must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert_eq!(std::fs::read_to_string(&manifest_path).unwrap(), original);
    }

    #[tokio::test]
    async fn force_recovery_discards_manifest_conflict_and_preserves_user_edits() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".lpm").join(DIRECTORY)).unwrap();
        let manifest_path = root.join("package.json");
        let original = r#"{"name":"demo","version":"1.0.0"}"#;
        let staged = r#"{"name":"demo","version":"1.0.0","dependencies":{"a":"^1.0.0"}}"#;
        let later_user_edit = r#"{"name":"demo","version":"1.0.0","dependencies":{"b":"^2.0.0"}}"#;
        std::fs::write(&manifest_path, later_user_edit).unwrap();

        let record = Record {
            schema_version: 1,
            path: PathBuf::from("package.json"),
            original: original.to_string(),
            written: vec![digest(staged.as_bytes())],
            staged_placeholders: Vec::new(),
        };
        std::fs::write(
            root.join(".lpm").join(DIRECTORY).join(record.name()),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let normal_err = scope(&root, root_dir, async { Ok::<(), LpmError>(()) })
            .await
            .expect_err("without --force, later manifest edits must report a recovery conflict");
        assert!(
            normal_err.to_string().contains("lpm install --force"),
            "conflict message should explain --force recovery: {normal_err}"
        );
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            later_user_edit
        );

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        with_discard_manifest_conflicts(
            true,
            scope(&root, root_dir, async { Ok::<(), LpmError>(()) }),
        )
        .await
        .expect("with --force, manifest-only recovery conflict should clear while keeping edits");
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            later_user_edit,
            "user's later edits must be preserved"
        );
        assert!(
            !pending(&root),
            "stale recovery directory must be removed after forced recovery"
        );
    }

    #[tokio::test]
    async fn deleted_workspace_member_directory_reports_conflict_without_force_and_clears_with_force()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".lpm").join(DIRECTORY)).unwrap();

        let original = r#"{"name":"@ws/deleted","version":"1.0.0"}"#;
        let staged = r#"{"name":"@ws/deleted","version":"1.0.0","dependencies":{"a":"^1.0.0"}}"#;
        // `packages/deleted` directory does not exist (simulates deleted workspace member).
        let record = Record {
            schema_version: 1,
            path: PathBuf::from("packages/deleted/package.json"),
            original: original.to_string(),
            written: vec![digest(staged.as_bytes())],
            staged_placeholders: Vec::new(),
        };
        std::fs::write(
            root.join(".lpm").join(DIRECTORY).join(record.name()),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let normal_err = scope(&root, root_dir, async { Ok::<(), LpmError>(()) })
            .await
            .expect_err("without --force, deleted workspace member must report a conflict");
        assert!(
            normal_err.to_string().contains("lpm install --force"),
            "expected actionable conflict recommending --force, got: {normal_err}"
        );
        assert!(
            pending(&root),
            "recovery directory must remain intact until conflict is resolved"
        );

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        with_discard_manifest_conflicts(
            true,
            scope(&root, root_dir, async { Ok::<(), LpmError>(()) }),
        )
        .await
        .expect("with --force, orphaned manifest-only recovery entry should clear cleanly");
        assert!(
            !pending(&root),
            "recovery directory must be removed after forced discard"
        );
    }

    #[tokio::test]
    async fn deleted_manifest_file_reports_conflict_without_force_and_clears_with_force() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".lpm").join(DIRECTORY)).unwrap();
        std::fs::create_dir_all(root.join("packages/kept-dir")).unwrap();

        let original = r#"{"name":"@ws/kept-dir","version":"1.0.0"}"#;
        let staged = r#"{"name":"@ws/kept-dir","version":"1.0.0","dependencies":{"a":"^1.0.0"}}"#;
        // Directory exists, but `package.json` inside it was deleted.
        let record = Record {
            schema_version: 1,
            path: PathBuf::from("packages/kept-dir/package.json"),
            original: original.to_string(),
            written: vec![digest(staged.as_bytes())],
            staged_placeholders: Vec::new(),
        };
        std::fs::write(
            root.join(".lpm").join(DIRECTORY).join(record.name()),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let normal_err = scope(&root, root_dir, async { Ok::<(), LpmError>(()) })
            .await
            .expect_err("without --force, deleted package.json must report a conflict");
        assert!(
            normal_err.to_string().contains("lpm install --force"),
            "expected actionable conflict recommending --force, got: {normal_err}"
        );

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        with_discard_manifest_conflicts(
            true,
            scope(&root, root_dir, async { Ok::<(), LpmError>(()) }),
        )
        .await
        .expect("with --force, missing package.json recovery entry should clear cleanly");
        assert!(!pending(&root));
    }

    #[tokio::test]
    async fn may_restore_blocks_transaction_fallback_for_parent_directory_and_filename_case_aliases()
     {
        let dir = tempfile::tempdir().unwrap();
        let root_canonical = dir.path().canonicalize().unwrap();
        if !lpm_common::project_git::directory_ignores_case(&root_canonical) {
            return;
        }
        let ui = root_canonical.join("src/ui");
        std::fs::create_dir_all(&ui).unwrap();
        let file = ui.join("Foo.tsx");
        std::fs::write(&file, b"orig").unwrap();

        let root_dir =
            Dir::open_ambient_dir(&root_canonical, cap_std::ambient_authority()).unwrap();
        let _ = scope(&root_canonical, root_dir, async {
            enable_source_recovery();
            // Remove through a parent-directory case alias (`src/UI/Foo.tsx`).
            remove_source(&root_canonical.join("src/UI/Foo.tsx")).unwrap();
            // `may_restore` canonicalizes `src/UI` -> `src/ui`, and must still
            // see that `Sources` owns both the canonical parent and filename alias.
            assert!(!may_restore(&root_canonical.join("src/ui/Foo.tsx")));
            assert!(!may_restore(&root_canonical.join("src/UI/Foo.tsx")));
            assert!(!may_restore(&root_canonical.join("src/ui/foo.tsx")));
            Err::<(), LpmError>(LpmError::Registry("abort to restore".into()))
        })
        .await;
        assert_eq!(std::fs::read(&file).unwrap(), b"orig");
    }

    #[tokio::test]
    async fn concurrent_merge_records_both_current_and_merged_digests_for_crash_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".lpm")).unwrap();
        let pkg_path = root.join("package.json");
        let original = r#"{"name":"merge-app","version":"1.0.0","dependencies":{}}"#;
        let user_edited =
            r#"{"name":"merge-app","version":"1.0.0","description":"user","dependencies":{}}"#;
        let merged = r#"{"name":"merge-app","version":"1.0.0","description":"user","dependencies":{"a":"^1.0.0"}}"#;
        std::fs::write(&pkg_path, user_edited).unwrap();

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let mut hook_called = false;
        let result = scope(&root, root_dir, async {
            write_manifest_merging_concurrent_edit(
                &pkg_path,
                user_edited,
                user_edited,
                Some(merged.as_bytes()),
                || hook_called = true,
            )
            .unwrap();
            assert!(hook_called);
            // Simulate a crash/write-failure leaving the pre-write `user_edited`
            // bytes on disk while the recovery record is already persisted.
            std::fs::write(&pkg_path, user_edited).unwrap();
            let rec_dir = root.join(".lpm").join(DIRECTORY);
            let rec_file = std::fs::read_dir(&rec_dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| p.extension().and_then(OsStr::to_str) == Some("json"))
                .expect("recovery record written");
            let record: Record =
                serde_json::from_slice(&std::fs::read(&rec_file).unwrap()).unwrap();
            assert!(
                record.written.contains(&digest(user_edited.as_bytes())),
                "recovery record must include pre-write current digest"
            );
            assert_eq!(
                record.written.last(),
                Some(&digest(merged.as_bytes())),
                "recovery record must leave merged target digest as the latest revision"
            );
            assert_eq!(record.original, user_edited);
            assert_ne!(record.original, original);
            Err::<(), LpmError>(LpmError::Registry("simulated failure".into()))
        })
        .await;
        assert!(result.is_err());
        assert!(hook_called, "concurrent merge hook must run inside scope");

        assert!(
            !pending(&root),
            "rollback must recover cleanly without reporting a conflict"
        );
        assert_eq!(std::fs::read_to_string(&pkg_path).unwrap(), user_edited);
    }
}
