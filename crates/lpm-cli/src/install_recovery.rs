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
pub(crate) use cancellation::cancellation_flag;

const DIRECTORY: &str = "install-recovery";
const COMMITTED: &str = "committed";
const RECORD_LIMIT: u64 = 32 * 1024 * 1024;
const TOTAL_LIMIT: usize = 128 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema_version: u32,
    path: PathBuf,
    original: String,
    written: Vec<[u8; 32]>,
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
    source_cleanups: Vec<SourceCleanup>,
    finished: bool,
}

/// Work a failed scope does once it has restored the source files it
/// recorded, such as removing the directories that held them.
pub(crate) type SourceCleanup = Box<dyn FnOnce() + Send>;

tokio::task_local! {
    static ACTIVE: Arc<Mutex<Recovery>>;
}

#[derive(Clone)]
pub(crate) struct SpawnedRecoveryScope {
    active: Option<Arc<Mutex<Recovery>>>,
    cancelled: Option<Arc<AtomicBool>>,
}

pub(crate) fn capture_spawned_scope() -> SpawnedRecoveryScope {
    SpawnedRecoveryScope {
        active: ACTIVE.try_with(Arc::clone).ok(),
        cancelled: cancellation::capture_flag(),
    }
}

pub(crate) async fn with_spawned_scope<F, T>(scope_ctx: SpawnedRecoveryScope, future: F) -> T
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

pub(crate) fn pending(root: &Path) -> bool {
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
    let mut parent = root.try_clone()?;
    let components: Vec<_> = relative.components().collect();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            return Err(invalid(
                "install recovery contains an invalid relative path",
            ));
        };
        if *name == OsStr::new("node_modules") || *name == OsStr::new(".lpm") {
            return Err(invalid("install recovery contains a non-project manifest"));
        }
        if index + 1 < components.len() {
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

    fn conflict(&self, path: &Path) -> io::Error {
        invalid(format!(
            "Interrupted install recovery found later edits in {}. Your edits were preserved. Original manifests are saved in {}. Reconcile the manifest with that backup, then retry the install.",
            self.root.join(path).display(),
            self.root.join(".lpm").join(DIRECTORY).display(),
        ))
    }

    fn recover(&mut self) -> io::Result<()> {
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
                || record.written.len() > 32
                || record.original.len() as u64 > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES
            {
                return Err(invalid("invalid install recovery record"));
            }
            let parent = open_parent(&self.directory, &record.path)?;
            if !committed {
                let current = read_regular(
                    &parent,
                    OsStr::new("package.json"),
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                )?;
                if !record.accepts(&current) {
                    return Err(self.conflict(&record.path));
                }
            }
            names.push(name);
            records.push((record, parent));
        }
        if !committed {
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
                let current = read_regular(
                    parent,
                    OsStr::new("package.json"),
                    lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
                )?;
                if !record.accepts(&current) {
                    return Err(self.conflict(&record.path));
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

    fn write(&mut self, path: &Path, expected: &str, contents: &[u8]) -> io::Result<()> {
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
            return Err(self.conflict(&relative));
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
                },
            );
        }
        let record = self
            .records
            .get_mut(&relative)
            .ok_or_else(|| invalid("missing install recovery record"))?;
        let fingerprint = digest(contents);
        if !record.written.contains(&fingerprint) {
            if record.written.len() >= 32 {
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
        lpm_common::write_file_atomic_in_dir_with(&parent, OsStr::new("package.json"), |file| {
            file.write_all(contents)
        })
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
        self.recover()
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

pub(crate) fn write_manifest(
    path: &Path,
    expected: &str,
    contents: impl AsRef<[u8]>,
) -> io::Result<()> {
    match ACTIVE.try_with(|recovery| {
        recovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(path, expected, contents.as_ref())
    }) {
        Ok(result) => result,
        Err(_) => lpm_common::write_file_atomic(path, contents),
    }
}

pub(crate) fn may_restore(path: &Path) -> bool {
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
                        .is_some_and(|sources| sources.contains(relative))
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

pub(crate) fn source_moves_active() -> bool {
    ACTIVE.try_with(|_| ()).is_ok()
}

pub(crate) fn register_source_archive(path: &Path) -> io::Result<()> {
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

pub(crate) fn move_source(source: &Path, destination: &Path, mode: Option<u32>) -> io::Result<()> {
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

pub(crate) fn prune_source_directory(
    project: &Path,
    relative: &Path,
    expected: &Dir,
) -> io::Result<bool> {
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

pub(crate) fn test_pause(stage: &str) {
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

pub(crate) fn enable_source_recovery() {
    let _ = ACTIVE.try_with(|recovery| {
        recovery
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sources
            .get_or_insert_with(Default::default);
    });
}

/// Defers `cleanup` until a failed scope has restored its source files: a
/// transaction rollback leaves those files to this recovery, so until then
/// the directories that hold them aren't empty. Hands `cleanup` back when
/// no source recovery is active, for the caller to run with its rollback.
pub(crate) fn after_failed_source_restore(cleanup: SourceCleanup) -> Option<SourceCleanup> {
    let mut cleanup = Some(cleanup);
    let _ = ACTIVE.try_with(|recovery| {
        let mut recovery = recovery.lock().unwrap_or_else(PoisonError::into_inner);
        if !recovery.finished && recovery.sources.is_some() {
            recovery.source_cleanups.extend(cleanup.take());
        }
    });
    cleanup
}

pub(crate) fn record_source_directories(paths: &[PathBuf]) -> io::Result<()> {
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

pub(crate) fn write_source_with<T>(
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

pub(crate) fn remove_source(path: &Path) -> io::Result<()> {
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

pub(crate) async fn scope<F, T>(root: &Path, directory: Dir, future: F) -> Result<T, LpmError>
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
        source_cleanups: Vec::new(),
        finished: false,
    };
    recovery.recover()?;
    let cancellation = cancellation::SignalCancellation::new()?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    cancellation.scope(ACTIVE.scope(Arc::new(Mutex::new(recovery)), async {
        let result = {
            tokio::pin!(future);
            #[cfg(unix)]
            let cancelled = async { tokio::select! { _ = interrupt.recv() => {}, _ = terminate.recv() => {} } };
            #[cfg(not(unix))]
            let cancelled = tokio::signal::ctrl_c();
            tokio::select! {
                biased;
                _ = cancelled => Err(LpmError::Io(io::Error::new(io::ErrorKind::Interrupted, "Install interrupted. Retry the install to reconcile node_modules."))),
                result = &mut future => result,
            }
        };
        let (finished, cleanups) = ACTIVE.with(|recovery| {
            let mut recovery = recovery.lock().unwrap_or_else(PoisonError::into_inner);
            let cleanups = std::mem::take(&mut recovery.source_cleanups);
            (recovery.finish(result.is_ok()), cleanups)
        });
        finished?;
        if result.is_err() {
            for cleanup in cleanups.into_iter().rev() {
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(cleanup)).is_err() {
                    tracing::error!("source recovery cleanup panicked");
                }
            }
        }
        result
    })).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `body` in a recovery scope with source recovery on, in a fresh
    /// project that has a delivered file, registering a cleanup after it.
    /// Returns the project's directory and root, the scope's result, and
    /// what the cleanup saw: `None` when it didn't run, else whether the
    /// delivered file was still there.
    async fn scope_with_source_cleanup(
        body: impl FnOnce(&Path) -> Result<(), LpmError>,
    ) -> (
        tempfile::TempDir,
        PathBuf,
        Result<(), LpmError>,
        Arc<Mutex<Option<bool>>>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".lpm")).unwrap();
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
        let seen = Arc::new(Mutex::new(None));
        let observed = Arc::clone(&seen);
        let delivered = root.join("delivered.ts");
        let outcome = scope(&root, root_dir, async move {
            enable_source_recovery();
            write_source_with(&delivered, None, |file| file.write_all(b"copied"))
                .map_err(LpmError::Io)?;
            let watched = delivered.clone();
            let deferred = after_failed_source_restore(Box::new(move || {
                *observed.lock().unwrap() = Some(watched.exists());
            }));
            assert!(
                deferred.is_none(),
                "an active source recovery keeps the cleanup"
            );
            body(&delivered)
        })
        .await;
        (dir, root, outcome, seen)
    }

    #[test]
    fn a_source_cleanup_is_handed_back_when_no_source_recovery_is_active() {
        let cleanup = after_failed_source_restore(Box::new(|| {}));

        assert!(cleanup.is_some());
    }

    #[tokio::test]
    async fn a_source_cleanup_is_handed_back_in_a_scope_without_source_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".lpm")).unwrap();
        let root_dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();

        let handed_back = scope(&root, root_dir, async {
            Ok::<_, LpmError>(after_failed_source_restore(Box::new(|| {})).is_some())
        })
        .await
        .unwrap();

        assert!(handed_back);
    }

    #[tokio::test]
    async fn a_source_cleanup_runs_after_a_failed_scope_restores_its_sources() {
        let (_dir, root, outcome, seen) =
            scope_with_source_cleanup(|_| Err(LpmError::Registry("failed add".into()))).await;

        assert!(outcome.is_err());
        assert_eq!(
            *seen.lock().unwrap(),
            Some(false),
            "the cleanup runs once the copied file is gone"
        );
        assert!(!root.join("delivered.ts").exists());
    }

    #[tokio::test]
    async fn a_source_cleanup_never_runs_after_a_successful_scope() {
        let (_dir, root, outcome, seen) = scope_with_source_cleanup(|_| Ok(())).await;

        assert!(outcome.is_ok());
        assert_eq!(*seen.lock().unwrap(), None);
        assert!(root.join("delivered.ts").exists());
    }

    #[tokio::test]
    async fn a_source_cleanup_is_skipped_when_the_source_restore_fails() {
        let (_dir, root, outcome, seen) = scope_with_source_cleanup(|delivered| {
            std::fs::write(delivered, "edited meanwhile").unwrap();
            Err(LpmError::Registry("failed add".into()))
        })
        .await;

        assert!(outcome.is_err());
        assert_eq!(
            *seen.lock().unwrap(),
            None,
            "a restore that preserved an edit leaves the directories to the user"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("delivered.ts")).unwrap(),
            "edited meanwhile"
        );
    }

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
}
