use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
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
const RETIRED_PREFIX: &str = "install-recovery-retired-";
const COMMITTED: &str = "committed";
const RECORD_LIMIT: u64 = 32 * 1024 * 1024;
const TOTAL_LIMIT: usize = 128 * 1024 * 1024;
static RETIRED_SEQUENCE: AtomicU64 = AtomicU64::new(0);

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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    originally_absent: bool,
}

impl Record {
    fn accepts(&self, bytes: &[u8]) -> bool {
        (!self.originally_absent && bytes == self.original.as_bytes())
            || self.written.contains(&digest(bytes))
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
    mutation_started: Arc<AtomicBool>,
    dir_full_synced: bool,
    finished: bool,
}

/// Record that filesystem or manifest mutations have started for the active
/// install recovery scope (including workspace members and nested
/// `node_modules`).
pub fn mark_mutation_started() {
    let _ = ACTIVE.try_with(|recovery| {
        recovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mutation_started
            .store(true, std::sync::atomic::Ordering::Release);
    });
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

fn sync_directory_ordered(directory: &Dir) -> io::Result<()> {
    lpm_common::atomic_write::sync_cap_dir_ordered(directory)
}

fn rename_in_dir_with_retry(dir: &Dir, from: &str, to: &str) -> io::Result<()> {
    #[cfg(not(windows))]
    {
        dir.rename(from, dir, to)
    }
    #[cfg(windows)]
    {
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const BACKOFF_MS: [u64; 5] = [2, 4, 8, 16, 32];

        for delay_ms in BACKOFF_MS {
            match dir.rename(from, dir, to) {
                Ok(()) => return Ok(()),
                Err(err)
                    if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
                        || (err.raw_os_error() == Some(ERROR_ACCESS_DENIED)
                            && dir.symlink_metadata(to).is_err()) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                Err(err) => return Err(err),
            }
        }
        dir.rename(from, dir, to)
    }
}

fn is_retired_recovery_dir_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(RETIRED_PREFIX) else {
        return false;
    };
    let Some((pid, seq)) = rest.split_once('-') else {
        return false;
    };
    !pid.is_empty()
        && !seq.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && seq.bytes().all(|b| b.is_ascii_digit())
}

fn is_recognized_manifest_recovery_file(name: &OsStr) -> bool {
    if name == OsStr::new(COMMITTED) {
        return true;
    }
    let Some(s) = name.to_str() else {
        return false;
    };
    if lpm_common::atomic_write::is_atomic_temp_name(s) {
        return true;
    }
    s.strip_suffix(".json").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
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

fn write_record_ordered(directory: &Dir, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
    write_record_ordered_with_sync(directory, name, bytes, sync_directory_ordered)
}

fn write_record_ordered_with_sync(
    directory: &Dir,
    name: &OsStr,
    bytes: &[u8],
    sync_dir: impl FnOnce(&Dir) -> io::Result<()>,
) -> io::Result<()> {
    lpm_common::write_file_atomic_in_dir_with_options(
        directory,
        name,
        lpm_common::AtomicWriteOptions::new()
            .unix_mode(0o600)
            .durability(lpm_common::atomic_write::Durability::Ordered),
        |file| file.write_all(bytes),
    )?;
    sync_dir(directory)
}

fn remove_retired_directory(lpm: &Dir, name: &OsStr) -> io::Result<()> {
    let retired = match lpm.open_dir_nofollow(name) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let mut has_unrecognized = false;
    for entry in retired.entries()? {
        let entry = entry?;
        let entry_name = entry.file_name();
        if !is_recognized_manifest_recovery_file(&entry_name) {
            has_unrecognized = true;
            continue;
        }
        let meta = match retired.symlink_metadata(&entry_name) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            has_unrecognized = true;
            continue;
        }
        match retired.remove_file(&entry_name) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    if has_unrecognized {
        return Ok(());
    }
    match retired.remove_open_dir() {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

impl Recovery {
    fn state_directory(&mut self, create: bool) -> io::Result<Option<Dir>> {
        self.state_directory_with_sync(create, true)
    }

    fn state_directory_with_sync(
        &mut self,
        create: bool,
        full_sync: bool,
    ) -> io::Result<Option<Dir>> {
        let lpm = self.directory.open_dir_nofollow(".lpm")?;
        if create {
            lpm_common::keep_state_dir_ignored_or_warn(&lpm, &self.root.join(".lpm"));
        }
        match lpm.open_dir_nofollow(DIRECTORY) {
            Ok(directory) => {
                if create && full_sync && !self.dir_full_synced {
                    sync_directory(&directory)?;
                    sync_directory(&lpm)?;
                    self.dir_full_synced = true;
                }
                Ok(Some(directory))
            }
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
                if full_sync {
                    sync_directory(&lpm)?;
                    self.dir_full_synced = true;
                } else {
                    sync_directory_ordered(&lpm)?;
                }
                lpm.open_dir_nofollow(DIRECTORY).map(Some)
            }
            Err(error) => Err(error),
        }
    }

    fn cleanup_retired_directories(&self) -> io::Result<()> {
        let lpm = match self.directory.open_dir_nofollow(".lpm") {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        for entry in lpm.entries()? {
            let entry = entry?;
            let name = entry.file_name();
            if !name.to_str().is_some_and(is_retired_recovery_dir_name) {
                continue;
            }
            let Ok(meta) = lpm.symlink_metadata(&name) else {
                continue;
            };
            if !meta.is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            let _ = remove_retired_directory(&lpm, &name);
        }
        Ok(())
    }

    fn retire_manifest_recovery(&self) -> bool {
        self.retire_manifest_recovery_with(rename_in_dir_with_retry)
    }

    fn retire_manifest_recovery_with(
        &self,
        rename_fn: impl FnMut(&Dir, &str, &str) -> io::Result<()>,
    ) -> bool {
        self.retire_manifest_recovery_with_sync(rename_fn, sync_directory_ordered)
    }

    fn retire_manifest_recovery_with_sync(
        &self,
        mut rename_fn: impl FnMut(&Dir, &str, &str) -> io::Result<()>,
        mut sync_fn: impl FnMut(&Dir) -> io::Result<()>,
    ) -> bool {
        let lpm = match self.directory.open_dir_nofollow(".lpm") {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return true,
            Err(_) => return false,
        };
        for _ in 0..32 {
            let seq = RETIRED_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let candidate = format!("{RETIRED_PREFIX}{}-{seq}", std::process::id());
            match rename_fn(&lpm, DIRECTORY, &candidate) {
                Ok(()) => {
                    // The manifest is already committed and the journal is retired
                    // by the rename; keep the post-retire barrier best-effort so a
                    // sync error cannot fail a committed install or skip cleanup.
                    let _ = sync_fn(&lpm);
                    let _ = remove_retired_directory(&lpm, OsStr::new(&candidate));
                    return true;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => return true,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty
                    ) =>
                {
                    continue;
                }
                Err(_) => return false,
            }
        }
        false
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
        self.cleanup_retired_directories()?;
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
                        if record.originally_absent {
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
                            if record.originally_absent {
                                continue;
                            }
                            return Err(self.conflict(&record.path, manifest_only));
                        }
                        Err(error) => return Err(error),
                    };
                    if !record.accepts(&current) {
                        // A manifest created during this install had no prior
                        // baseline; if the user edited it before a pre-finalize
                        // failure, preserve their edits without blocking rollback.
                        if record.originally_absent {
                            continue;
                        }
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
                    if allow_manifest_discard || record.originally_absent {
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
                        if allow_manifest_discard || record.originally_absent {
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
                    if record.originally_absent {
                        invalidate_hash(parent)?;
                        continue;
                    }
                    return Err(self.conflict(&record.path, manifest_only));
                }
                if record.originally_absent {
                    match parent.remove_file(OsStr::new("package.json")) {
                        Ok(()) => sync_directory(parent)?,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                } else if current != record.original.as_bytes() {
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

    fn create_originally_absent(
        &mut self,
        path: &Path,
        contents: &[u8],
        on_created: impl FnOnce(),
    ) -> io::Result<()> {
        self.create_originally_absent_with_before_open(path, contents, || {}, on_created)
    }

    fn create_originally_absent_with_before_open(
        &mut self,
        path: &Path,
        contents: &[u8],
        on_before_open: impl FnOnce(),
        on_created: impl FnOnce(),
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
        if !matches!(
            parent.symlink_metadata(OsStr::new("package.json")),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        ) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists", path.display()),
            ));
        }
        let record = Record {
            schema_version: 1,
            path: relative.clone(),
            original: String::new(),
            // Accept both an empty file (crash between `create_new` and `write_all`)
            // and the intended minimal manifest contents during recovery.
            written: vec![digest(b""), digest(contents)],
            staged_placeholders: Vec::new(),
            originally_absent: true,
        };
        let name = record.name();
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        if bytes.len() as u64 > RECORD_LIMIT {
            return Err(invalid("install recovery record exceeds its size limit"));
        }
        let state = self
            .state_directory_with_sync(true, self.sources.is_some() || self.moves.is_some())?
            .ok_or_else(|| invalid("missing install recovery directory"))?;
        if self.sources.is_some() || self.moves.is_some() {
            write_record(&state, OsStr::new(&name), &bytes)?;
        } else {
            write_record_ordered(&state, OsStr::new(&name), &bytes)?;
        }

        on_before_open();

        let mut options = cap_std::fs::OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .follow(FollowSymlinks::No);
        let mut file = match parent.open_with(OsStr::new("package.json"), &options) {
            Ok(file) => file,
            Err(error) => {
                let _ = state.remove_file(&name);
                let _ = sync_directory(&state);
                if self.records.is_empty() && self.sources.is_none() && self.moves.is_none() {
                    let _ = state.remove_open_dir();
                    if let Ok(lpm) = self.directory.open_dir_nofollow(".lpm") {
                        let _ = sync_directory(&lpm);
                    }
                }
                return Err(error);
            }
        };
        self.records.insert(relative, record);
        on_created();
        file.write_all(contents)
    }

    fn write_with_verified_hook(
        &mut self,
        path: &Path,
        expected: &str,
        contents: &[u8],
        staged_placeholders: &[StagedPlaceholder],
        on_verified_before_write: impl FnOnce(),
    ) -> io::Result<()> {
        self.write_with_hooks(
            path,
            expected,
            contents,
            staged_placeholders,
            sync_directory_ordered,
            on_verified_before_write,
        )
    }

    fn write_with_hooks(
        &mut self,
        path: &Path,
        expected: &str,
        contents: &[u8],
        staged_placeholders: &[StagedPlaceholder],
        sync_ordered_record_dir: impl FnOnce(&Dir) -> io::Result<()>,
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
                    originally_absent: false,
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
            .state_directory_with_sync(true, self.sources.is_some() || self.moves.is_some())?
            .ok_or_else(|| invalid("missing install recovery directory"))?;
        // Persist the intended bytes before replacement so interruption in either write is recoverable.
        if self.sources.is_some() || self.moves.is_some() {
            write_record(&state, OsStr::new(&name), &bytes)?;
        } else {
            write_record_ordered_with_sync(
                &state,
                OsStr::new(&name),
                &bytes,
                sync_ordered_record_dir,
            )?;
        }
        self.mutation_started
            .store(true, std::sync::atomic::Ordering::Release);
        on_verified_before_write();
        lpm_common::write_file_atomic_in_dir_with(&parent, OsStr::new("package.json"), |file| {
            file.write_all(contents)
        })
        .map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("{err} at path {}", canonical_path.display()),
            )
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
            updated.originally_absent = false;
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
                originally_absent: false,
            };
            (fresh, next_total)
        };
        let name = candidate.name();
        let bytes = serde_json::to_vec(&candidate).map_err(io::Error::other)?;
        if bytes.len() as u64 > RECORD_LIMIT {
            return Err(invalid("install recovery record exceeds its size limit"));
        }
        let state = self
            .state_directory_with_sync(true, self.sources.is_some() || self.moves.is_some())?
            .ok_or_else(|| invalid("missing install recovery directory"))?;
        if self.sources.is_some() || self.moves.is_some() {
            write_record(&state, OsStr::new(&name), &bytes)?;
        } else {
            write_record_ordered(&state, OsStr::new(&name), &bytes)?;
        }
        self.total_bytes = next_total_bytes;
        self.records.insert(relative, candidate);
        on_record_persisted();
        if let Some(merged) = merged_contents {
            lpm_common::write_file_atomic_in_dir_with(
                &parent,
                OsStr::new("package.json"),
                |file| file.write_all(merged),
            )
            .map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!("{err} at path {}", canonical_path.display()),
                )
            })?;
        }
        Ok(())
    }

    fn finish(&mut self, success: bool) -> io::Result<()> {
        self.finish_with_retire(success, |recovery| recovery.retire_manifest_recovery())
    }

    fn finish_with_retire(
        &mut self,
        success: bool,
        retire: impl FnOnce(&Self) -> bool,
    ) -> io::Result<()> {
        self.finished = true;
        if self.records.is_empty() && self.sources.is_none() && self.moves.is_none() {
            return Ok(());
        }
        if success {
            if self.sources.is_none() && self.moves.is_none() && retire(self) {
                return Ok(());
            }
            if let Some(state) = self.state_directory(false)? {
                write_record(&state, OsStr::new(COMMITTED), b"1\n")?;
                test_pause("after-source-commit");
            }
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

/// Returns `true` when an active install recovery scope already tracks `path`.
pub fn has_active_record(path: &Path) -> bool {
    ACTIVE
        .try_with(|recovery| {
            let recovery = recovery.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(parent) = path.parent().and_then(|parent| parent.canonicalize().ok()) else {
                return false;
            };
            let canonical = parent.join(path.file_name().unwrap_or_default());
            canonical
                .strip_prefix(&recovery.root)
                .ok()
                .is_some_and(|relative| recovery.records.contains_key(relative))
        })
        .unwrap_or(false)
}

/// Exclusively creates a new `package.json` in a directory that had none and
/// records it with active install recovery as originally absent so rollback or
/// crash recovery removes it cleanly without raising a missing-file conflict.
pub fn create_originally_absent_manifest(
    path: &Path,
    contents: &[u8],
    on_created: impl FnOnce(),
) -> io::Result<()> {
    let mut hook = Some(on_created);
    match ACTIVE.try_with(|recovery| {
        recovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .create_originally_absent(path, contents, || {
                if let Some(callback) = hook.take() {
                    callback();
                }
            })
    }) {
        Ok(result) => result,
        Err(_) => {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?;
            if let Some(callback) = hook.take() {
                callback();
            }
            file.write_all(contents)
        }
    }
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
        dir_full_synced: false,
        finished: false,
        mutation_started: Arc::new(AtomicBool::new(false)),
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

const INTERRUPTED_PRE_MUTATION_MESSAGE: &str = "Install interrupted";
const INTERRUPTED_POST_MUTATION_MESSAGE: &str =
    "Install interrupted. Retry the install to reconcile node_modules.";

#[derive(Clone, Debug, PartialEq, Eq)]
struct EntryFingerprint {
    exists: bool,
    is_dir: bool,
    len: u64,
    modified: Option<cap_std::time::SystemTime>,
}

impl EntryFingerprint {
    fn capture(directory: &Dir, path: &str) -> Self {
        match directory.symlink_metadata(path) {
            Ok(meta) => Self {
                exists: true,
                is_dir: meta.is_dir(),
                len: meta.len(),
                modified: meta.modified().ok(),
            },
            Err(_) => Self {
                exists: false,
                is_dir: false,
                len: 0,
                modified: None,
            },
        }
    }
}

struct MutationSnapshot {
    node_modules: EntryFingerprint,
    virtual_store: EntryFingerprint,
    lockfile: EntryFingerprint,
    install_hash: EntryFingerprint,
}

impl MutationSnapshot {
    fn capture(directory: &Dir) -> Self {
        Self {
            node_modules: EntryFingerprint::capture(directory, "node_modules"),
            virtual_store: EntryFingerprint::capture(directory, "node_modules/.lpm"),
            lockfile: EntryFingerprint::capture(directory, "lpm.lock"),
            install_hash: EntryFingerprint::capture(directory, ".lpm/install-hash"),
        }
    }

    fn changed(&self, directory: &Dir) -> bool {
        self.node_modules != EntryFingerprint::capture(directory, "node_modules")
            || self.virtual_store != EntryFingerprint::capture(directory, "node_modules/.lpm")
            || self.lockfile != EntryFingerprint::capture(directory, "lpm.lock")
            || self.install_hash != EntryFingerprint::capture(directory, ".lpm/install-hash")
    }
}

fn cancellation_message(mutation_started: bool) -> &'static str {
    if mutation_started {
        INTERRUPTED_POST_MUTATION_MESSAGE
    } else {
        INTERRUPTED_PRE_MUTATION_MESSAGE
    }
}

fn interrupted_error(mutation_started: bool, exit_code: i32) -> LpmError {
    LpmError::Interrupted {
        message: cancellation_message(mutation_started).to_string(),
        exit_code,
    }
}

enum ScopeOutcome<T> {
    Completed(Result<T, LpmError>),
    Cancelled { exit_code: i32 },
}

fn promote_signal_cancellation<T>(
    outcome: ScopeOutcome<T>,
    cancelled_exit_code: Option<i32>,
) -> ScopeOutcome<T> {
    match (outcome, cancelled_exit_code) {
        (ScopeOutcome::Completed(_) | ScopeOutcome::Cancelled { .. }, Some(exit_code)) => {
            ScopeOutcome::Cancelled { exit_code }
        }
        (outcome, None) => outcome,
    }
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
        mutation_started: Arc::new(AtomicBool::new(false)),
        dir_full_synced: false,
        finished: false,
    };
    recovery.recover(discard_manifest_conflicts_active())?;
    let pre_mutation = MutationSnapshot::capture(&recovery.directory);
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
    cancellation
        .scope(ACTIVE.scope(Arc::new(Mutex::new(recovery)), async {
            let outcome = {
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
                        _ = interrupt.recv() => 128 + libc::SIGINT,
                        _ = terminate.recv() => 128 + libc::SIGTERM,
                        _ = hangup_fut => 128 + libc::SIGHUP,
                    }
                };
                #[cfg(not(unix))]
                let cancelled = async {
                    let _ = tokio::signal::ctrl_c().await;
                    130i32
                };
                tokio::select! {
                    biased;
                    exit_code = cancelled => {
                        lpm_cli_ui::install_ui::clear_active_progress();
                        ScopeOutcome::Cancelled {
                            exit_code: cancellation.cancelled_exit_code().unwrap_or(exit_code),
                        }
                    }
                    result = &mut future => ScopeOutcome::Completed(result),
                }
            };
            let outcome = promote_signal_cancellation(outcome, cancellation.cancelled_exit_code());
            match outcome {
                ScopeOutcome::Completed(result) => {
                    ACTIVE.with(|recovery| {
                        recovery
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .finish(result.is_ok())
                    })?;
                    result
                }
                ScopeOutcome::Cancelled { exit_code } => {
                    // Clear any progress UI again after `future` has dropped so
                    // nothing can redraw beneath notices or the cancellation line.
                    lpm_cli_ui::install_ui::clear_active_progress();
                    let mutation_started = ACTIVE.with(|recovery| {
                        let mut recovery = recovery.lock().unwrap_or_else(PoisonError::into_inner);
                        let explicit_mutation = recovery
                            .mutation_started
                            .load(std::sync::atomic::Ordering::Acquire);
                        let recorded_mutation = !recovery.records.is_empty()
                            || recovery.sources.is_some()
                            || recovery.moves.is_some();
                        let fs_mutation = pre_mutation.changed(&recovery.directory);
                        recovery.finish(false)?;
                        Ok::<bool, io::Error>(explicit_mutation || recorded_mutation || fs_mutation)
                    })?;
                    Err(interrupted_error(mutation_started, exit_code))
                }
            }
        }))
        .await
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
            originally_absent: false,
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
            originally_absent: false,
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
            originally_absent: false,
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

    #[test]
    fn interrupted_error_distinguishes_pre_and_post_mutation_and_signal_exit_codes() {
        assert_eq!(cancellation_message(false), "Install interrupted");
        assert_eq!(
            cancellation_message(true),
            "Install interrupted. Retry the install to reconcile node_modules."
        );

        let pre = interrupted_error(false, 130);
        assert!(
            matches!(
                &pre,
                LpmError::Interrupted { message, exit_code: 130 }
                    if message == "Install interrupted"
            ),
            "{pre:?}"
        );
        let post = interrupted_error(true, 143);
        assert!(
            matches!(
                &post,
                LpmError::Interrupted { message, exit_code: 143 }
                    if message == "Install interrupted. Retry the install to reconcile node_modules."
            ),
            "{post:?}"
        );

        // When a signal (e.g. SIGTERM -> 143) fires while a guarded prompt
        // returns `ExitCode(130)` or `Ok(())`, signal cancellation wins.
        let promoted_err = promote_signal_cancellation::<()>(
            ScopeOutcome::Completed(Err(LpmError::ExitCode(130))),
            Some(143),
        );
        assert!(matches!(
            promoted_err,
            ScopeOutcome::Cancelled { exit_code: 143 }
        ));
        let promoted_ok = promote_signal_cancellation(ScopeOutcome::Completed(Ok(())), Some(129));
        assert!(matches!(
            promoted_ok,
            ScopeOutcome::Cancelled { exit_code: 129 }
        ));
        let uncancelled = promote_signal_cancellation::<()>(
            ScopeOutcome::Completed(Err(LpmError::ExitCode(130))),
            None,
        );
        assert!(matches!(
            uncancelled,
            ScopeOutcome::Completed(Err(LpmError::ExitCode(130)))
        ));
    }

    #[tokio::test]
    async fn mark_mutation_started_flags_active_recovery_scope_and_spawned_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".lpm")).unwrap();
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();

        scope(&root, root_dir, async move {
            let before = ACTIVE.with(|r| {
                r.lock()
                    .unwrap()
                    .mutation_started
                    .load(std::sync::atomic::Ordering::Acquire)
            });
            assert!(!before);

            let spawned = capture_spawned_scope();
            tokio::spawn(with_spawned_scope(spawned, async {
                mark_mutation_started();
            }))
            .await
            .unwrap();

            let after = ACTIVE.with(|r| {
                r.lock()
                    .unwrap()
                    .mutation_started
                    .load(std::sync::atomic::Ordering::Acquire)
            });
            assert!(after);
            Ok::<(), LpmError>(())
        })
        .await
        .unwrap();
    }

    #[test]
    fn mutation_snapshot_detects_node_modules_and_lockfile_changes() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = Dir::open_ambient_dir(dir.path(), cap_std::ambient_authority()).unwrap();
        let snapshot = MutationSnapshot::capture(&root_dir);
        assert!(!snapshot.changed(&root_dir));

        std::fs::create_dir_all(dir.path().join("node_modules")).unwrap();
        assert!(snapshot.changed(&root_dir));

        let after_nm = MutationSnapshot::capture(&root_dir);
        assert!(!after_nm.changed(&root_dir));

        std::fs::write(dir.path().join("lpm.lock"), "lockfileVersion = 1\n").unwrap();
        assert!(after_nm.changed(&root_dir));
    }

    #[tokio::test]
    async fn nested_recovery_scopes_isolate_mutation_started_tracking() {
        let outer_dir_tmp = tempfile::tempdir().unwrap();
        let outer_root = outer_dir_tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(outer_root.join(".lpm")).unwrap();
        let outer_dir = Dir::open_ambient_dir(&outer_root, cap_std::ambient_authority()).unwrap();

        let inner_dir_tmp = tempfile::tempdir().unwrap();
        let inner_root = inner_dir_tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(inner_root.join(".lpm")).unwrap();
        let inner_dir = Dir::open_ambient_dir(&inner_root, cap_std::ambient_authority()).unwrap();

        scope(&outer_root, outer_dir, async move {
            let outer_before = ACTIVE.with(|r| {
                r.lock()
                    .unwrap()
                    .mutation_started
                    .load(std::sync::atomic::Ordering::Acquire)
            });
            assert!(!outer_before);

            scope(&inner_root, inner_dir, async move {
                mark_mutation_started();
                let inner_after = ACTIVE.with(|r| {
                    r.lock()
                        .unwrap()
                        .mutation_started
                        .load(std::sync::atomic::Ordering::Acquire)
                });
                assert!(inner_after);
                Ok::<(), LpmError>(())
            })
            .await
            .unwrap();

            let outer_after = ACTIVE.with(|r| {
                r.lock()
                    .unwrap()
                    .mutation_started
                    .load(std::sync::atomic::Ordering::Acquire)
            });
            assert!(
                !outer_after,
                "inner scope mutation_started must not leak to outer scope"
            );
            Ok::<(), LpmError>(())
        })
        .await
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sigterm_wakes_guarded_prompt_on_non_main_thread_restores_terminal_and_exits_143() {
        use std::io::{Read, Write};
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::time::{Duration, Instant};

        if std::env::var_os("LPM_RECOVERY_PTY_SIGTERM_CHILD").is_some() {
            // Become session leader with the PTY slave as controlling terminal.
            // SAFETY: child-only test process before spawning worker threads.
            unsafe {
                let _ = libc::setsid();
                let _ = libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0);
            }
            // Mirror `main.rs`: run the Tokio runtime and synchronous guarded
            // prompt on a non-main thread (`lpm-async-main`) while the main
            // thread waits to join it with SIGTERM unblocked, so a process-wide
            // SIGTERM can land on the main thread instead of the prompt thread.
            let prompt_woke = Arc::new(AtomicBool::new(false));
            let prompt_woke_worker = Arc::clone(&prompt_woke);
            let worker = std::thread::Builder::new()
                .name("lpm-async-main".to_string())
                .spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("build runtime");

                    let dir = tempfile::tempdir().unwrap();
                    let root = dir.path().canonicalize().unwrap();
                    std::fs::create_dir_all(root.join(".lpm")).unwrap();
                    let root_dir =
                        Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();

                    rt.block_on(scope(&root, root_dir, async move {
                        lpm_cli_ui::prompt::run_guarded(|| {
                            let mut ios = std::mem::MaybeUninit::<libc::termios>::uninit();
                            // SAFETY: STDIN_FILENO is an open PTY slave.
                            assert_eq!(
                                unsafe { libc::tcgetattr(libc::STDIN_FILENO, ios.as_mut_ptr()) },
                                0
                            );
                            // SAFETY: initialized by `tcgetattr`.
                            let mut raw = unsafe { ios.assume_init() };
                            // SAFETY: valid termios struct.
                            unsafe { libc::cfmakeraw(&mut raw) };
                            // SAFETY: applying raw mode to STDIN_FILENO.
                            assert_eq!(
                                unsafe {
                                    libc::tcsetattr(
                                        libc::STDIN_FILENO,
                                        libc::TCSANOW,
                                        &raw const raw,
                                    )
                                },
                                0
                            );
                            // Notify parent that the non-main prompt thread is armed and about to block.
                            let _ = std::io::stdout().write_all(b"PROMPT_ARMED\n");
                            let _ = std::io::stdout().flush();

                            let mut byte = 0u8;
                            // SAFETY: reading 1 byte from STDIN_FILENO into valid stack buffer.
                            let rc = unsafe {
                                libc::read(libc::STDIN_FILENO, (&raw mut byte).cast(), 1)
                            };
                            prompt_woke_worker.store(true, std::sync::atomic::Ordering::Release);
                            if rc < 0 {
                                Err(io::Error::last_os_error())
                            } else {
                                Ok(())
                            }
                        })
                        .map_err(lpm_cli_ui::prompt::prompt_err)
                    }))
                })
                .expect("spawn lpm-async-main");

            let outcome = worker.join().expect("lpm-async-main must not panic");
            assert!(
                prompt_woke.load(std::sync::atomic::Ordering::Acquire),
                "blocked prompt thread itself must wake on SIGTERM"
            );

            let mut after = std::mem::MaybeUninit::<libc::termios>::uninit();
            // SAFETY: STDIN_FILENO is still open.
            assert_eq!(
                unsafe { libc::tcgetattr(libc::STDIN_FILENO, after.as_mut_ptr()) },
                0
            );
            // SAFETY: initialized by `tcgetattr`.
            let after = unsafe { after.assume_init() };
            assert_eq!(
                after.c_lflag & (libc::ICANON | libc::ECHO),
                libc::ICANON | libc::ECHO,
                "cooked mode (ICANON | ECHO) must be restored after SIGTERM, lflag={:#x}",
                after.c_lflag
            );

            match outcome {
                Err(LpmError::Interrupted { exit_code: 143, .. }) => std::process::exit(0),
                other => {
                    panic!("expected LpmError::Interrupted with exit_code 143, got: {other:?}")
                }
            }
        }

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: `openpty` writes two valid descriptors on zero return.
        assert_eq!(
            unsafe {
                libc::openpty(
                    &raw mut master,
                    &raw mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0
        );
        for fd in [master, slave] {
            // SAFETY: `fd` is an open descriptor just created by `openpty`.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0);
            // SAFETY: setting `FD_CLOEXEC` prevents child inheritance of `master`.
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) },
                0
            );
        }
        // SAFETY: owned descriptors created by `openpty`.
        let master = unsafe { OwnedFd::from_raw_fd(master) };
        // SAFETY: owned descriptor created by `openpty`.
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        let slave_stdout = slave.try_clone().expect("clone slave for stdout");

        let exe = std::env::current_exe().expect("current test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "install_recovery::tests::sigterm_wakes_guarded_prompt_on_non_main_thread_restores_terminal_and_exits_143",
                "--nocapture",
            ])
            .env("LPM_RECOVERY_PTY_SIGTERM_CHILD", "1")
            .stdin(std::process::Stdio::from(slave))
            .stdout(std::process::Stdio::from(slave_stdout))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn PTY SIGTERM child");

        let mut master_file = std::fs::File::from(master);
        let mut seen = Vec::new();
        let wait_started = Instant::now();
        while !seen.windows(12).any(|w| w == b"PROMPT_ARMED") {
            assert!(
                wait_started.elapsed() < Duration::from_secs(5),
                "child did not arm guarded prompt; output: {:?}",
                String::from_utf8_lossy(&seen)
            );
            let mut pfd = libc::pollfd {
                fd: master_file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid single-element `pollfd`.
            if unsafe { libc::poll(&raw mut pfd, 1, 50) } > 0 {
                let mut buf = [0u8; 256];
                if let Ok(n) = master_file.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    seen.extend_from_slice(&buf[..n]);
                }
            }
        }
        // Give the prompt thread a brief moment to enter `read(STDIN_FILENO)`.
        std::thread::sleep(Duration::from_millis(50));

        let sent_at = Instant::now();
        // SAFETY: sending SIGTERM to our own child test process.
        assert_eq!(
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
            0
        );

        let mut after_sig = Vec::new();
        let status = loop {
            let mut pfd = libc::pollfd {
                fd: master_file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid single-element `pollfd`.
            if unsafe { libc::poll(&raw mut pfd, 1, 10) } > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut buf = [0u8; 256];
                if let Ok(n) = master_file.read(&mut buf)
                    && n > 0
                {
                    after_sig.extend_from_slice(&buf[..n]);
                }
            }
            if let Some(status) = child.try_wait().expect("poll child status") {
                break status;
            }
            if sent_at.elapsed() >= Duration::from_secs(2) {
                let _ = child.kill();
                let _ = child.wait();
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                panic!(
                    "guarded prompt on non-main thread did not wake within 2s after SIGTERM\nstderr:\n{stderr}"
                );
            }
        };

        // Drain any trailing cursor-restore bytes from the PTY master.
        for _ in 0..5 {
            let mut pfd = libc::pollfd {
                fd: master_file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid single-element `pollfd`.
            if unsafe { libc::poll(&raw mut pfd, 1, 10) } > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut buf = [0u8; 256];
                if let Ok(n) = master_file.read(&mut buf)
                    && n > 0
                {
                    after_sig.extend_from_slice(&buf[..n]);
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        if !status.success() {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!(
                "child failed after SIGTERM ({status})\npty after sig: {:?}\nstderr:\n{stderr}",
                String::from_utf8_lossy(&after_sig)
            );
        }
        assert!(
            after_sig.windows(6).any(|w| w == b"\x1b[?25h"),
            "cursor-show escape sequence must be emitted on SIGTERM: {:?}",
            String::from_utf8_lossy(&after_sig)
        );
    }

    #[test]
    fn promote_signal_cancellation_prefers_recorded_signal_exit_code_over_select_branch() {
        let promoted: ScopeOutcome<()> =
            promote_signal_cancellation(ScopeOutcome::Cancelled { exit_code: 130 }, Some(143));
        assert!(
            matches!(promoted, ScopeOutcome::Cancelled { exit_code: 143 }),
            "recorded triggering signal exit code must take precedence over select branch"
        );
    }

    #[tokio::test]
    async fn originally_absent_manifest_rolls_back_without_missing_file_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".lpm")).unwrap();
        let pkg_path = root.join("package.json");
        let minimal = "{\n  \"dependencies\": {}\n}\n";
        let finalized = "{\n  \"dependencies\": {\n    \"foo\": \"^1.0.0\"\n  }\n}\n";

        // Case 1: ManifestTransaction removes newly created package.json before recovery finishes.
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let err = scope(&root, root_dir, async {
            create_originally_absent_manifest(&pkg_path, minimal.as_bytes(), || {}).unwrap();
            write_manifest(&pkg_path, minimal, finalized.as_bytes()).unwrap();
            // Simulate ManifestTransaction::Drop removing the newly created package.json.
            std::fs::remove_file(&pkg_path).unwrap();
            Err::<(), LpmError>(LpmError::Registry("damaged tarball".into()))
        })
        .await
        .expect_err("original install error must be returned");
        assert!(
            err.to_string().contains("damaged tarball"),
            "original error must not be masked by a recovery conflict: {err}"
        );
        assert!(!pkg_path.exists());
        assert!(
            !pending(&root),
            "recovery directory must be cleaned up after absent-manifest rollback"
        );

        // Case 2: Process crashes leaving finalized package.json on disk; next scope removes it cleanly.
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let crash_err = scope(&root, root_dir, async {
            create_originally_absent_manifest(&pkg_path, minimal.as_bytes(), || {}).unwrap();
            write_manifest(&pkg_path, minimal, finalized.as_bytes()).unwrap();
            Err::<(), LpmError>(LpmError::Registry("simulated crash".into()))
        })
        .await
        .expect_err("simulated crash error must surface");
        assert!(crash_err.to_string().contains("simulated crash"));
        assert!(
            !pkg_path.exists(),
            "recovery must delete the originally absent package.json"
        );
        assert!(!pending(&root));

        // Case 3: Crash between `create_new` and `write_all` leaves an empty 0-byte file;
        // recovery must accept empty bytes and delete it instead of wedging.
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let empty_crash = scope(&root, root_dir, async {
            create_originally_absent_manifest(&pkg_path, minimal.as_bytes(), || {}).unwrap();
            std::fs::write(&pkg_path, b"").unwrap();
            Err::<(), LpmError>(LpmError::Registry("power loss before write_all".into()))
        })
        .await
        .expect_err("simulated crash error must surface");
        assert!(empty_crash.to_string().contains("power loss"));
        assert!(!pkg_path.exists());
        assert!(!pending(&root));

        // Case 4: Concurrent creation racing between recovery record persistence and
        // `open_with(create_new)` must clean up BOTH the record and empty `.lpm/install-recovery`.
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let pkg_for_race = pkg_path.clone();
        let already_exists = scope(&root, root_dir, async {
            ACTIVE
                .try_with(|recovery| {
                    recovery
                        .lock()
                        .unwrap()
                        .create_originally_absent_with_before_open(
                            &pkg_path,
                            minimal.as_bytes(),
                            || {
                                std::fs::write(&pkg_for_race, "{\"name\":\"concurrent\"}\n")
                                    .unwrap();
                            },
                            || panic!("on_created must not run on AlreadyExists"),
                        )
                })
                .unwrap()
                .map_err(LpmError::Io)
        })
        .await
        .expect_err("raced package.json must fail with AlreadyExists");
        assert!(
            matches!(already_exists, LpmError::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists)
        );
        assert!(
            !pending(&root),
            "empty .lpm/install-recovery must be removed when create_new hits AlreadyExists"
        );
        assert_eq!(
            std::fs::read_to_string(&pkg_path).unwrap(),
            "{\"name\":\"concurrent\"}\n"
        );
        std::fs::remove_file(&pkg_path).unwrap();

        // Case 4b: Concurrent edit to a newly created package.json during resolution
        // merges cleanly via `write_manifest_merging_concurrent_edit` on success and leaves
        // no pending recovery state.
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let user_edited_ok =
            "{\n  \"description\": \"added during resolve\",\n  \"dependencies\": {}\n}\n";
        let merged_ok = "{\n  \"description\": \"added during resolve\",\n  \"dependencies\": {\n    \"foo\": \"^1.0.0\"\n  }\n}\n";
        scope(&root, root_dir, async {
            create_originally_absent_manifest(&pkg_path, minimal.as_bytes(), || {})?;
            std::fs::write(&pkg_path, user_edited_ok)?;
            write_manifest_merging_concurrent_edit(
                &pkg_path,
                user_edited_ok,
                user_edited_ok,
                Some(merged_ok.as_bytes()),
                || {},
            )?;
            Ok::<(), LpmError>(())
        })
        .await
        .expect("concurrent edit to newly created package.json must merge cleanly");
        assert_eq!(std::fs::read_to_string(&pkg_path).unwrap(), merged_ok);
        assert!(!pending(&root));
        std::fs::remove_file(&pkg_path).unwrap();

        // Case 5: Concurrent user edit merged into newly created package.json followed by
        // install failure must preserve user edits across BOTH ManifestTransaction and recovery.
        let user_edited = "{\n  \"description\": \"keep me\",\n  \"dependencies\": {}\n}\n";
        let merged = "{\n  \"description\": \"keep me\",\n  \"dependencies\": {\n    \"foo\": \"^1.0.0\"\n  }\n}\n";
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let merged_err = scope(&root, root_dir, async {
            let mut tx = crate::manifest_tx::ManifestTransaction::snapshot_install_state(
                &[],
                &[pkg_path.as_path()],
                &[],
            )?;
            let manifest_written = Arc::new(AtomicBool::new(false));
            let rebased_original: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
            tx.defer_restore_until_written_with_rebase(
                &pkg_path,
                Arc::clone(&manifest_written),
                Arc::clone(&rebased_original),
            )?;
            create_originally_absent_manifest(&pkg_path, minimal.as_bytes(), || {
                manifest_written.store(true, std::sync::atomic::Ordering::Release);
            })?;
            // User edits the newly created package.json concurrently, then finalizer merges it.
            std::fs::write(&pkg_path, user_edited)?;
            write_manifest_merging_concurrent_edit(
                &pkg_path,
                user_edited,
                user_edited,
                Some(merged.as_bytes()),
                || {
                    *rebased_original.lock().unwrap() = Some(user_edited.as_bytes().to_vec());
                },
            )?;
            // Install fails; tx drops first, then recovery finishes.
            drop(tx);
            Err::<(), LpmError>(LpmError::Registry("tarball failed".into()))
        })
        .await
        .expect_err("install failure must surface");
        assert!(
            merged_err.to_string().contains("tarball failed"),
            "must not mask original error with recovery conflict: {merged_err}"
        );
        assert_eq!(
            std::fs::read_to_string(&pkg_path).unwrap(),
            user_edited,
            "concurrent user edits on newly created package.json must survive rollback"
        );
        assert!(!pending(&root));
    }

    #[tokio::test]
    async fn retired_manifest_recovery_directory_commits_without_rollback_and_cleans_up_on_startup()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let lpm_dir = root.join(".lpm");
        std::fs::create_dir_all(&lpm_dir).unwrap();
        let manifest_path = root.join("package.json");
        let original = r#"{"name":"demo","version":"1.0.0"}"#;
        let updated = r#"{"name":"demo","version":"1.0.0","dependencies":{"nanoid":"^5.1.5"}}"#;
        std::fs::write(&manifest_path, original).unwrap();

        // Successful manifest-only scope commits via retire-rename and leaves no recovery dirs.
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        scope(&root, root_dir, async {
            write_manifest(&manifest_path, original, updated.as_bytes())?;
            Ok::<(), LpmError>(())
        })
        .await
        .expect("manifest-only install scope must commit cleanly");
        assert_eq!(std::fs::read_to_string(&manifest_path).unwrap(), updated);
        assert!(!pending(&root));
        let leftover: Vec<_> = std::fs::read_dir(&lpm_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n == DIRECTORY || n.starts_with(RETIRED_PREFIX))
            })
            .collect();
        assert!(
            leftover.is_empty(),
            "committed scope must remove retired recovery directory"
        );

        // Simulate a crash after the atomic retire-rename but before unlinking the retired dir.
        let retired_dir = lpm_dir.join(format!("{RETIRED_PREFIX}99999-0"));
        std::fs::create_dir_all(&retired_dir).unwrap();
        let record = Record {
            schema_version: 1,
            path: PathBuf::from("package.json"),
            original: original.to_string(),
            written: vec![digest(updated.as_bytes())],
            staged_placeholders: Vec::new(),
            originally_absent: false,
        };
        std::fs::write(
            retired_dir.join(record.name()),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();

        // Retired directory does not mark recovery pending and startup cleans it without rolling back.
        assert!(!pending(&root));
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        recover_pending_sync(&root, root_dir).expect("startup cleanup must succeed");
        assert!(
            !retired_dir.exists(),
            "startup recovery must remove leftover retired directories"
        );
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            updated,
            "leftover retired directory must never roll back a committed manifest"
        );

        // Symlinks with the retired prefix must not be followed or removed through their targets.
        #[cfg(unix)]
        {
            let victim_dir = dir.path().join("outside-target");
            std::fs::create_dir_all(&victim_dir).unwrap();
            let victim_file = victim_dir.join("keep.txt");
            std::fs::write(&victim_file, "preserve").unwrap();
            let retired_link = lpm_dir.join(format!("{RETIRED_PREFIX}symlink"));
            std::os::unix::fs::symlink(&victim_dir, &retired_link).unwrap();
            let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
            recover_pending_sync(&root, root_dir).expect("startup recovery must ignore symlinks");
            assert!(
                victim_file.exists(),
                "startup cleanup must never follow a retired-prefix symlink"
            );
        }
    }

    #[test]
    fn cleanup_retired_directories_preserves_arbitrary_files_and_user_named_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let lpm_dir = root.join(".lpm");
        std::fs::create_dir_all(&lpm_dir).unwrap();

        // User-named directory sharing the retired prefix must be left untouched.
        let user_backup_dir = lpm_dir.join(format!("{RETIRED_PREFIX}backup"));
        std::fs::create_dir_all(&user_backup_dir).unwrap();
        let user_keep = user_backup_dir.join("keep.txt");
        std::fs::write(&user_keep, "do-not-delete").unwrap();

        // Even a pid-seq retired directory containing an unrecognized file must
        // preserve that file and stay non-empty while cleaning recognized records.
        let mixed_retired_dir = lpm_dir.join(format!("{RETIRED_PREFIX}42424-7"));
        std::fs::create_dir_all(&mixed_retired_dir).unwrap();
        let mixed_keep = mixed_retired_dir.join("keep.txt");
        std::fs::write(&mixed_keep, "preserve-me").unwrap();
        let record = Record {
            schema_version: 1,
            path: PathBuf::from("package.json"),
            original: "{}".to_string(),
            written: vec![digest(b"{}")],
            staged_placeholders: Vec::new(),
            originally_absent: false,
        };
        let record_path = mixed_retired_dir.join(record.name());
        std::fs::write(&record_path, serde_json::to_vec(&record).unwrap()).unwrap();

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        recover_pending_sync(&root, root_dir).expect("startup recovery must succeed");

        assert!(
            user_keep.exists(),
            "user-named retired-prefix directory contents must never be unlinked"
        );
        assert!(
            mixed_keep.exists(),
            "unrecognized files inside a retired directory must never be unlinked"
        );
        assert!(
            mixed_retired_dir.is_dir(),
            "retired directory containing preserved files must not be removed"
        );
        assert!(
            !record_path.exists(),
            "recognized manifest recovery records inside a pid-seq retired dir should still clean up"
        );
    }

    #[test]
    fn retire_manifest_recovery_rename_error_falls_back_to_committed_marker() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let lpm_dir = root.join(".lpm");
        std::fs::create_dir_all(&lpm_dir).unwrap();
        let manifest_path = root.join("package.json");
        let original = r#"{"name":"demo","version":"1.0.0"}"#;
        let updated = r#"{"name":"demo","version":"1.0.0","dependencies":{"nanoid":"^5.1.5"}}"#;
        std::fs::write(&manifest_path, original).unwrap();

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let mut recovery = Recovery {
            root: root.clone(),
            directory: root_dir,
            records: HashMap::new(),
            total_bytes: 0,
            sources: None,
            moves: None,
            mutation_started: Arc::new(AtomicBool::new(false)),
            dir_full_synced: false,
            finished: false,
        };
        recovery
            .write_with_verified_hook(&manifest_path, original, updated.as_bytes(), &[], || {})
            .expect("manifest recovery write must succeed");
        assert!(pending(&root));

        let retired = recovery.retire_manifest_recovery_with(|_, _, _| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated Windows sharing lock",
            ))
        });
        assert!(!retired, "rename error must fall back to COMMITTED marker");
        assert!(
            pending(&root),
            "install-recovery directory must still exist for COMMITTED fallback"
        );

        recovery
            .finish_with_retire(true, |r| {
                r.retire_manifest_recovery_with(|_, _, _| {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "simulated Windows sharing lock",
                    ))
                })
            })
            .expect("finish must fall back to COMMITTED marker and clean up cleanly");
        assert!(
            !pending(&root),
            "COMMITTED fallback must clean up install-recovery directory"
        );
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            updated,
            "COMMITTED fallback must preserve the committed manifest without rolling back"
        );
    }

    #[test]
    fn ordered_recovery_record_syncs_recovery_directory_after_publish_and_before_manifest_mutation()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let lpm_dir = root.join(".lpm");
        std::fs::create_dir_all(&lpm_dir).unwrap();
        let manifest_path = root.join("package.json");
        let original = r#"{"name":"demo","version":"1.0.0"}"#;
        let updated = r#"{"name":"demo","version":"1.0.0","dependencies":{"nanoid":"^5.1.5"}}"#;
        std::fs::write(&manifest_path, original).unwrap();

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let mut recovery = Recovery {
            root,
            directory: root_dir,
            records: HashMap::new(),
            total_bytes: 0,
            sources: None,
            moves: None,
            mutation_started: Arc::new(AtomicBool::new(false)),
            dir_full_synced: false,
            finished: false,
        };

        let expected_record_name = Record {
            schema_version: 1,
            path: PathBuf::from("package.json"),
            original: original.to_string(),
            written: vec![digest(updated.as_bytes())],
            staged_placeholders: Vec::new(),
            originally_absent: false,
        }
        .name();

        let events = std::cell::RefCell::new(Vec::new());
        recovery
            .write_with_hooks(
                &manifest_path,
                original,
                updated.as_bytes(),
                &[],
                |state_dir| {
                    assert!(
                        state_dir.exists(&expected_record_name),
                        "recovery record must already be renamed into place before directory barrier"
                    );
                    assert_eq!(
                        std::fs::read_to_string(&manifest_path).unwrap(),
                        original,
                        "package.json must not be mutated before the recovery directory barrier runs"
                    );
                    events.borrow_mut().push("record_dir_synced");
                    sync_directory_ordered(state_dir)
                },
                || {
                    events.borrow_mut().push("before_manifest_write");
                },
            )
            .expect("ordered manifest write must succeed");
        assert_eq!(
            *events.borrow(),
            vec!["record_dir_synced", "before_manifest_write"],
            "recovery directory barrier must run after publishing the record and before mutating package.json"
        );
        assert_eq!(std::fs::read_to_string(&manifest_path).unwrap(), updated);

        // If the publication barrier fails, the write aborts before mutating package.json.
        let updated_again =
            r#"{"name":"demo","version":"1.0.0","dependencies":{"nanoid":"^5.1.6"}}"#;
        let err = recovery
            .write_with_hooks(
                &manifest_path,
                updated,
                updated_again.as_bytes(),
                &[],
                |_| Err(io::Error::other("simulated recovery directory sync error")),
                || panic!("manifest write hook must not run when publication barrier fails"),
            )
            .expect_err("publication barrier error must abort before mutating package.json");
        assert!(
            err.to_string()
                .contains("simulated recovery directory sync error")
        );
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            updated,
            "package.json must stay untouched when the recovery directory publication barrier fails"
        );
    }

    #[test]
    fn post_retire_directory_sync_error_does_not_fail_committed_install_or_skip_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let lpm_dir = root.join(".lpm");
        std::fs::create_dir_all(&lpm_dir).unwrap();
        let manifest_path = root.join("package.json");
        let original = r#"{"name":"demo","version":"1.0.0"}"#;
        let updated = r#"{"name":"demo","version":"1.0.0","dependencies":{"nanoid":"^5.1.5"}}"#;
        std::fs::write(&manifest_path, original).unwrap();

        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let mut recovery = Recovery {
            root: root.clone(),
            directory: root_dir,
            records: HashMap::new(),
            total_bytes: 0,
            sources: None,
            moves: None,
            mutation_started: Arc::new(AtomicBool::new(false)),
            dir_full_synced: false,
            finished: false,
        };
        recovery
            .write_with_verified_hook(&manifest_path, original, updated.as_bytes(), &[], || {})
            .expect("manifest recovery write must succeed");
        assert!(pending(&root));

        let mut sync_called = false;
        recovery
            .finish_with_retire(true, |r| {
                r.retire_manifest_recovery_with_sync(rename_in_dir_with_retry, |_| {
                    sync_called = true;
                    Err(io::Error::other("simulated post-retire sync failure"))
                })
            })
            .expect("post-retire sync failure must not fail an already-committed install");

        assert!(sync_called, "post-retire sync must still be attempted");
        assert!(
            !pending(&root),
            "install-recovery directory must be retired"
        );
        let leftover: Vec<_> = std::fs::read_dir(&lpm_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n == DIRECTORY || n.starts_with(RETIRED_PREFIX))
            })
            .collect();
        assert!(
            leftover.is_empty(),
            "retired directory cleanup must still run after a post-retire sync failure"
        );
        assert_eq!(
            std::fs::read_to_string(&manifest_path).unwrap(),
            updated,
            "committed manifest must be preserved"
        );
    }
}
