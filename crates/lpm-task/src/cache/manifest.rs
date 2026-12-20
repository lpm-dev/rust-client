use super::*;
use rayon::prelude::*;
use std::io::{Read, Seek, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) const OUTPUTS_MANIFEST_NAME: &str = "outputs.manifest";
const MANIFEST_MAGIC: &[u8; 8] = b"LPMOMN02";
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_PATH_BYTES: usize = 16 * 1024;
const MAX_MANIFEST_KEY_BYTES: usize = 256;
const PARALLEL_VERIFY_THRESHOLD: usize = 32;
const MAX_HELD_RETIME_HANDLES: usize = 64;

#[cfg(test)]
thread_local! {
    static FAST_NOOP_RESTORES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn take_fast_noop_restores() -> usize {
    FAST_NOOP_RESTORES.with(|count| count.replace(0))
}

pub(super) struct OutputManifestEntry {
    pub(super) relative: PathBuf,
    pub(super) size: u64,
    pub(super) mtime_secs: u64,
    pub(super) mode: u32,
    pub(super) blake3: [u8; 32],
}

pub(super) struct OutputManifest {
    pub(super) cache_key: String,
    pub(super) archive_size: u64,
    pub(super) archive_blake3: [u8; 32],
    pub(super) entries: Vec<OutputManifestEntry>,
}

impl OutputManifest {
    /// Encodes the manifest, returning `None` if it exceeds the bounded
    /// sidecar caps so storing the optional fast-path manifest never fails
    /// cache publication.
    pub(super) fn encode(&self) -> Option<Vec<u8>> {
        let key_bytes = self.cache_key.as_bytes();
        if key_bytes.is_empty() || key_bytes.len() > MAX_MANIFEST_KEY_BYTES {
            return None;
        }
        let key_len = u16::try_from(key_bytes.len()).ok()?;
        let entry_count = u32::try_from(self.entries.len()).ok()?;
        if self.entries.len() > MAX_CACHE_ARCHIVE_ENTRIES {
            return None;
        }

        let max_bytes = usize::try_from(MAX_MANIFEST_BYTES).unwrap_or(usize::MAX);
        let initial_cap = (54 + key_bytes.len())
            .saturating_add(self.entries.len().saturating_mul(96))
            .min(max_bytes)
            .min(16 * 1024 * 1024);
        let mut buf = Vec::with_capacity(initial_cap);
        buf.extend_from_slice(MANIFEST_MAGIC);
        buf.extend_from_slice(&key_len.to_le_bytes());
        buf.extend_from_slice(key_bytes);
        buf.extend_from_slice(&self.archive_size.to_le_bytes());
        buf.extend_from_slice(&self.archive_blake3);
        buf.extend_from_slice(&entry_count.to_le_bytes());

        for entry in &self.entries {
            let path_bytes = restore::restore_journal_path_bytes(&entry.relative);
            if path_bytes.is_empty() || path_bytes.len() > MAX_MANIFEST_PATH_BYTES {
                return None;
            }
            let path_len = u32::try_from(path_bytes.len()).ok()?;
            let record_len = 4usize
                .saturating_add(path_bytes.len())
                .saturating_add(8 + 8 + 4 + 32);
            if buf.len().saturating_add(record_len) > max_bytes {
                return None;
            }
            buf.extend_from_slice(&path_len.to_le_bytes());
            buf.extend_from_slice(&path_bytes);
            buf.extend_from_slice(&entry.size.to_le_bytes());
            buf.extend_from_slice(&entry.mtime_secs.to_le_bytes());
            buf.extend_from_slice(&entry.mode.to_le_bytes());
            buf.extend_from_slice(&entry.blake3);
        }
        Some(buf)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 10 || &bytes[..8] != MANIFEST_MAGIC {
            return None;
        }
        let mut cursor = 8usize;
        let key_len = u16::from_le_bytes(bytes.get(cursor..cursor + 2)?.try_into().ok()?) as usize;
        cursor += 2;
        if key_len == 0 || key_len > MAX_MANIFEST_KEY_BYTES {
            return None;
        }
        let key_end = cursor.checked_add(key_len)?;
        let cache_key = std::str::from_utf8(bytes.get(cursor..key_end)?)
            .ok()?
            .to_owned();
        cursor = key_end;

        let archive_size_end = cursor.checked_add(8)?;
        let archive_size =
            u64::from_le_bytes(bytes.get(cursor..archive_size_end)?.try_into().ok()?);
        cursor = archive_size_end;

        let blake3_end = cursor.checked_add(32)?;
        let archive_blake3: [u8; 32] = bytes.get(cursor..blake3_end)?.try_into().ok()?;
        cursor = blake3_end;

        let count_end = cursor.checked_add(4)?;
        let entry_count =
            u32::from_le_bytes(bytes.get(cursor..count_end)?.try_into().ok()?) as usize;
        cursor = count_end;
        if entry_count > MAX_CACHE_ARCHIVE_ENTRIES {
            return None;
        }

        let mut entries = Vec::with_capacity(entry_count.min(4096));
        for _ in 0..entry_count {
            let path_len_end = cursor.checked_add(4)?;
            let path_len =
                u32::from_le_bytes(bytes.get(cursor..path_len_end)?.try_into().ok()?) as usize;
            cursor = path_len_end;
            if path_len == 0 || path_len > MAX_MANIFEST_PATH_BYTES {
                return None;
            }
            let path_end = cursor.checked_add(path_len)?;
            let path_bytes = bytes.get(cursor..path_end)?;
            let relative = restore::restore_journal_path_from_bytes(path_bytes).ok()?;
            cursor = path_end;

            let fixed_end = cursor.checked_add(8 + 8 + 4 + 32)?;
            let fixed = bytes.get(cursor..fixed_end)?;
            let size = u64::from_le_bytes(fixed[0..8].try_into().ok()?);
            let mtime_secs = u64::from_le_bytes(fixed[8..16].try_into().ok()?);
            let mode = u32::from_le_bytes(fixed[16..20].try_into().ok()?);
            let blake3: [u8; 32] = fixed[20..52].try_into().ok()?;
            cursor = fixed_end;

            entries.push(OutputManifestEntry {
                relative,
                size,
                mtime_secs,
                mode,
                blake3,
            });
        }
        if cursor != bytes.len() {
            return None;
        }

        Some(Self {
            cache_key,
            archive_size,
            archive_blake3,
            entries,
        })
    }
}

pub(super) struct HashingReader<R> {
    inner: R,
    hasher: blake3::Hasher,
}

impl<R> HashingReader<R> {
    pub(super) fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
        }
    }

    pub(super) fn into_inner_and_hash(self) -> (R, [u8; 32]) {
        (self.inner, *self.hasher.finalize().as_bytes())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

pub(super) struct HashingWriter<W> {
    inner: W,
    hasher: blake3::Hasher,
    bytes_written: u64,
}

impl<W> HashingWriter<W> {
    pub(super) fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
            bytes_written: 0,
        }
    }

    pub(super) fn into_inner_and_summary(self) -> (W, [u8; 32], u64) {
        (
            self.inner,
            *self.hasher.finalize().as_bytes(),
            self.bytes_written,
        )
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_written = self.bytes_written.saturating_add(n as u64);
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct RetimedOutput {
    relative: PathBuf,
    identity: lpm_common::FileIdentity,
    size: u64,
    original: SystemTime,
    archived: SystemTime,
    held_file: Option<std::fs::File>,
}

enum OutputVerification {
    Exact,
    Retimed(RetimedOutput),
    Mismatch,
}

/// Validates an optional `outputs.manifest` sidecar if present during cache
/// entry verification. Missing manifests remain valid for older entries.
pub(super) fn validate_entry_manifest_if_present(
    entry: &OpenCacheEntry,
    expected_key: &str,
    expected_count: usize,
    archive_size: Option<u64>,
) -> Result<(), LpmError> {
    let Some(manifest_file) =
        open_cache_entry_file(entry, OUTPUTS_MANIFEST_NAME, "task cache output manifest")?
    else {
        return Ok(());
    };
    let manifest_path = entry.path.join(OUTPUTS_MANIFEST_NAME);
    let (manifest_bytes, _) = lpm_common::read_file_capped_from_open_file(
        manifest_file,
        &manifest_path,
        MAX_MANIFEST_BYTES,
    )
    .map_err(|error| {
        LpmError::Task(format!(
            "failed to read task cache output manifest: {error}"
        ))
    })?;
    let manifest = OutputManifest::decode(&manifest_bytes).ok_or_else(|| {
        LpmError::Task(format!(
            "task cache output manifest is corrupt: {}",
            manifest_path.display()
        ))
    })?;
    if manifest.cache_key != expected_key
        || manifest.entries.len() != expected_count
        || archive_size.is_some_and(|size| manifest.archive_size != size)
    {
        return Err(LpmError::Task(format!(
            "task cache output manifest does not match entry metadata: {}",
            manifest_path.display()
        )));
    }
    Ok(())
}

/// Attempts to satisfy a local restore without decompressing `outputs.tar.zst`
/// or creating a staging directory when every declared output on disk already
/// matches the cached archive's manifest.
///
/// Returns `Ok(None)` whenever anything does not match (or cannot be verified
/// via the manifest), leaving `archive` rewound so the caller falls back to the
/// full transactional staging restore.
#[expect(
    clippy::too_many_arguments,
    reason = "internal fast-path helper matching restore_cache_locked_if context"
)]
pub(super) fn try_fast_noop_restore(
    root: &LpmRoot,
    entry: &OpenCacheEntry,
    entry_key: &str,
    archive: &mut std::fs::File,
    expected_count: usize,
    project: &OpenProject,
    output_globs: &[String],
    validate: impl FnOnce() -> Result<bool, LpmError>,
) -> Result<Option<bool>, LpmError> {
    #[cfg(test)]
    if restore::has_active_restore_test_hooks(&entry.path.join(OUTPUTS_ARCHIVE_NAME), &project.path)
    {
        return Ok(None);
    }

    // Any missing, non-regular, or unreadable sidecar falls back cleanly to the
    // full archive restore instead of failing.
    let Ok(Some(manifest_file)) =
        open_cache_entry_file(entry, OUTPUTS_MANIFEST_NAME, "task cache output manifest")
    else {
        return Ok(None);
    };
    let manifest_path = entry.path.join(OUTPUTS_MANIFEST_NAME);
    let Ok((manifest_bytes, _)) = lpm_common::read_file_capped_from_open_file(
        manifest_file,
        &manifest_path,
        MAX_MANIFEST_BYTES,
    ) else {
        return Ok(None);
    };
    let Some(manifest) = OutputManifest::decode(&manifest_bytes) else {
        return Ok(None);
    };
    if manifest.cache_key != entry_key || manifest.entries.len() != expected_count {
        return Ok(None);
    }

    // Cheap fstat size check before any directory walk or file hashing.
    let Ok(archive_meta) = archive.metadata() else {
        return Ok(None);
    };
    if archive_meta.len() != manifest.archive_size {
        return Ok(None);
    }

    // If an interrupted restore left a recovery record, defer to the full path
    // so `recover_interrupted_restore` completes before verifying outputs.
    if restore::has_pending_restore_registration(root, &project.path)? {
        return Ok(None);
    }

    let mut short_named = ShortNamedDirectories::default();
    let mut git_directories = GitDirectories::default();
    let mut previous_path: Option<&Path> = None;
    let mut total_manifest_bytes: u64 = 0;
    for item in &manifest.entries {
        if validate_archive_path(&item.relative, "task cache archive").is_err() {
            return Ok(None);
        }
        let Ok(normalized) = normalize_archive_path(&item.relative, "task cache archive") else {
            return Ok(None);
        };
        if normalized != item.relative {
            return Ok(None);
        }
        if check_archive_size_limits(
            item.size,
            &mut total_manifest_bytes,
            &item.relative,
            "task cache archive",
        )
        .is_err()
        {
            return Ok(None);
        }
        if let Some(prev) = previous_path
            && prev >= item.relative.as_path()
        {
            return Ok(None);
        }
        previous_path = Some(&item.relative);
        if short_named.reaches_withheld(&project.path, &item.relative)
            || git_directories.contain(&project.path, &item.relative)
        {
            return Ok(None);
        }
    }

    verify_open_directory_path(&project.dir, &project.path, "task cache project directory")?;
    let stored_outputs = collect_output_files(&project.path, output_globs)?;
    verify_open_directory_path(&project.dir, &project.path, "task cache project directory")?;

    if stored_outputs.len() != manifest.entries.len() {
        return Ok(None);
    }
    for (stored, expected) in stored_outputs.iter().zip(&manifest.entries) {
        if stored != &expected.relative {
            return Ok(None);
        }
    }

    let aborted = AtomicBool::new(false);
    let held_handles = AtomicUsize::new(0);
    let verify_one = |item: &OutputManifestEntry,
                      cached_parent: &mut Option<(PathBuf, Dir)>,
                      buf: &mut Vec<u8>|
     -> OutputVerification {
        if aborted.load(Ordering::Relaxed) {
            return OutputVerification::Mismatch;
        }
        let outcome =
            verify_existing_project_output(&project.dir, item, cached_parent, buf, &held_handles);
        if matches!(outcome, OutputVerification::Mismatch) {
            aborted.store(true, Ordering::Relaxed);
        }
        outcome
    };

    let outcomes: Vec<OutputVerification> = if manifest.entries.len() >= PARALLEL_VERIFY_THRESHOLD {
        manifest
            .entries
            .par_iter()
            .map_init(
                || (None::<(PathBuf, Dir)>, vec![0u8; ARCHIVE_IO_BUFFER_BYTES]),
                |(cached_parent, buf), item| verify_one(item, cached_parent, buf),
            )
            .collect()
    } else {
        let mut cached_parent = None;
        let mut buf = vec![0u8; ARCHIVE_IO_BUFFER_BYTES];
        manifest
            .entries
            .iter()
            .map(|item| verify_one(item, &mut cached_parent, &mut buf))
            .collect()
    };

    if aborted.load(Ordering::Relaxed) {
        return Ok(None);
    }

    let mut retimed_plan: Vec<RetimedOutput> = Vec::new();
    for outcome in outcomes {
        match outcome {
            OutputVerification::Exact => {}
            OutputVerification::Retimed(retimed) => retimed_plan.push(retimed),
            OutputVerification::Mismatch => return Ok(None),
        }
    }

    // Verify `outputs.tar.zst` integrity only after workspace outputs match, so
    // cold/stale restores never waste I/O hashing the archive twice.
    if !verify_archive_matches_manifest(archive, &manifest)? {
        archive.rewind()?;
        return Ok(None);
    }

    let mut applied_retimes: Vec<RetimedOutput> = Vec::with_capacity(retimed_plan.len());
    let mut cached_parent: Option<(PathBuf, Dir)> = None;
    for mut item in retimed_plan {
        let applied = apply_verified_retime(&project.dir, &mut cached_parent, &mut item);
        if !applied {
            rollback_retimes(&project.dir, &mut applied_retimes);
            return Ok(None);
        }
        applied_retimes.push(item);
    }

    match validate() {
        Ok(true) => {
            #[cfg(test)]
            FAST_NOOP_RESTORES.with(|count| count.set(count.get() + 1));
            Ok(Some(true))
        }
        Ok(false) => {
            rollback_retimes(&project.dir, &mut applied_retimes);
            Ok(Some(false))
        }
        Err(error) => {
            rollback_retimes(&project.dir, &mut applied_retimes);
            Err(error)
        }
    }
}

fn apply_verified_retime(
    project: &Dir,
    cached_parent: &mut Option<(PathBuf, Dir)>,
    item: &mut RetimedOutput,
) -> bool {
    if let Some(file) = item.held_file.as_ref() {
        return lpm_common::link_count(file).is_ok_and(|links| links == 1)
            && file.set_modified(item.archived).is_ok();
    }
    let Ok((file, metadata)) = open_project_file_nofollow_cached(
        project,
        cached_parent,
        &item.relative,
        "task cache output",
    ) else {
        return false;
    };
    let same_file = lpm_common::FileIdentity::from_open_file(&file)
        .is_ok_and(|id| id == item.identity)
        && lpm_common::link_count(&file).is_ok_and(|links| links == 1)
        && metadata.len() == item.size
        && metadata
            .modified()
            .is_ok_and(|mtime| mtime == item.original);
    if !same_file {
        return false;
    }
    file.set_modified(item.archived).is_ok()
}

fn rollback_retimes(project: &Dir, retimes: &mut [RetimedOutput]) {
    let mut cached_parent: Option<(PathBuf, Dir)> = None;
    for item in retimes.iter_mut().rev() {
        if let Some(file) = item.held_file.as_ref() {
            if let Err(error) = file.set_modified(item.original) {
                tracing::warn!(
                    "failed to roll back task output timestamp for {}: {error}",
                    item.relative.display()
                );
            }
            continue;
        }
        match open_project_file_nofollow_cached(
            project,
            &mut cached_parent,
            &item.relative,
            "task cache output",
        ) {
            Ok((file, _)) => {
                let same_file = lpm_common::FileIdentity::from_open_file(&file)
                    .is_ok_and(|id| id == item.identity)
                    && lpm_common::link_count(&file).is_ok_and(|links| links == 1);
                if same_file && let Err(error) = file.set_modified(item.original) {
                    tracing::warn!(
                        "failed to roll back task output timestamp for {}: {error}",
                        item.relative.display()
                    );
                }
            }
            Err(error) => {
                tracing::warn!(
                    "failed to reopen task output {} during timestamp rollback: {error}",
                    item.relative.display()
                );
            }
        }
    }
}

fn verify_archive_matches_manifest(
    archive: &mut std::fs::File,
    manifest: &OutputManifest,
) -> Result<bool, LpmError> {
    let metadata = archive.metadata()?;
    if metadata.len() != manifest.archive_size {
        return Ok(false);
    }
    archive.rewind()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; ARCHIVE_IO_BUFFER_BYTES];
    let mut remaining = manifest.archive_size;
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = archive.read(&mut buf[..to_read])?;
        if n == 0 {
            archive.rewind()?;
            return Ok(false);
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let mut extra = [0u8; 1];
    if archive.read(&mut extra)? != 0 {
        archive.rewind()?;
        return Ok(false);
    }
    archive.rewind()?;
    let digest: [u8; 32] = *hasher.finalize().as_bytes();
    Ok(digest == manifest.archive_blake3)
}

fn verify_existing_project_output(
    project: &Dir,
    expected: &OutputManifestEntry,
    cached_parent: &mut Option<(PathBuf, Dir)>,
    buf: &mut [u8],
    held_handles: &AtomicUsize,
) -> OutputVerification {
    let Ok((mut file, metadata)) = open_project_file_nofollow_cached(
        project,
        cached_parent,
        &expected.relative,
        "task cache output",
    ) else {
        return OutputVerification::Mismatch;
    };
    if !metadata.is_file() || metadata.len() != expected.size {
        return OutputVerification::Mismatch;
    }
    if !permissions_match_manifest(&metadata, expected.mode) {
        return OutputVerification::Mismatch;
    }
    let Ok(original) = metadata.modified() else {
        return OutputVerification::Mismatch;
    };
    let Some(archived) = UNIX_EPOCH.checked_add(Duration::from_secs(expected.mtime_secs)) else {
        return OutputVerification::Mismatch;
    };
    let needs_retime = if original == archived {
        false
    } else if std_archived_time_settable_in_place(&metadata, original, archived) {
        true
    } else {
        return OutputVerification::Mismatch;
    };

    let mut hasher = blake3::Hasher::new();
    let mut remaining = expected.size;
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let Ok(n) = file.read(&mut buf[..to_read]) else {
            return OutputVerification::Mismatch;
        };
        if n == 0 {
            return OutputVerification::Mismatch;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let mut extra = [0u8; 1];
    if !matches!(file.read(&mut extra), Ok(0)) {
        return OutputVerification::Mismatch;
    }
    let digest: [u8; 32] = *hasher.finalize().as_bytes();
    if digest != expected.blake3 {
        return OutputVerification::Mismatch;
    }

    if !needs_retime {
        return OutputVerification::Exact;
    }
    let Ok(identity) = lpm_common::FileIdentity::from_open_file(&file) else {
        return OutputVerification::Mismatch;
    };
    let held_file = if held_handles.fetch_add(1, Ordering::Relaxed) < MAX_HELD_RETIME_HANDLES {
        Some(file)
    } else {
        None
    };
    OutputVerification::Retimed(RetimedOutput {
        relative: expected.relative.clone(),
        identity,
        size: expected.size,
        original,
        archived,
        held_file,
    })
}

#[cfg(unix)]
fn permissions_match_manifest(metadata: &std::fs::Metadata, expected_mode: u32) -> bool {
    use std::os::unix::fs::PermissionsExt as _;

    metadata.permissions().mode() & 0o7777 == expected_mode & 0o777
}

#[cfg(not(unix))]
fn permissions_match_manifest(metadata: &std::fs::Metadata, _expected_mode: u32) -> bool {
    !metadata.permissions().readonly()
}

#[cfg(unix)]
fn std_archived_time_settable_in_place(
    metadata: &std::fs::Metadata,
    original: SystemTime,
    archived: SystemTime,
) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    metadata.nlink() == 1
        && original
            .duration_since(archived)
            .is_ok_and(|finer| finer < Duration::from_secs(1))
}

#[cfg(not(unix))]
fn std_archived_time_settable_in_place(
    _metadata: &std::fs::Metadata,
    _original: SystemTime,
    _archived: SystemTime,
) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_sample_project(count: usize) -> (tempfile::TempDir, LpmRoot, tempfile::TempDir) {
        let root_dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(root_dir.path());
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("dist")).unwrap();
        let whole_second = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for i in 0..count {
            let path = project.path().join(format!("dist/file-{i:02}.js"));
            std::fs::write(&path, format!("export const n = {i:02};\n")).unwrap();
            // Whole-second mtime matches tar granularity on every platform,
            // including Windows where in-place retime is disabled.
            let _ = std::fs::File::options()
                .write(true)
                .open(&path)
                .and_then(|f| f.set_modified(whole_second));
        }
        (root_dir, root, project)
    }

    fn store_sample(root: &LpmRoot, key: &str, project: &Path) {
        let globs = vec!["dist/**".to_string()];
        store_cache_with_root(
            root,
            key,
            project,
            "build",
            &globs,
            "built",
            "",
            5,
            &[],
            &|| true,
        )
        .unwrap();
    }

    #[test]
    fn warm_noop_restore_reuses_matching_outputs_without_staging() {
        let (_root_dir, root, project) = create_sample_project(40);
        let key = "b".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let _ = take_fast_noop_restores();
        let hit = restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(hit.stdout, "built");
        assert_eq!(take_fast_noop_restores(), 1);
        assert!(
            !project.path().join(".lpm").exists(),
            "warm no-op restore should not create project staging directory"
        );
    }

    #[test]
    fn warm_noop_restore_falls_back_on_same_size_content_change() {
        let (_root_dir, root, project) = create_sample_project(4);
        let key = "c".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let target = project.path().join("dist/file-00.js");
        let original_mtime = std::fs::metadata(&target).unwrap().modified().unwrap();
        std::fs::write(&target, "export const n = 99;\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(original_mtime)
            .unwrap();

        let _ = take_fast_noop_restores();
        restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(take_fast_noop_restores(), 0);
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "export const n = 00;\n"
        );
    }

    #[test]
    fn warm_noop_restore_falls_back_on_extra_output_file() {
        let (_root_dir, root, project) = create_sample_project(4);
        let key = "d".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let extra = project.path().join("dist/stale.js");
        std::fs::write(&extra, "stale").unwrap();

        let _ = take_fast_noop_restores();
        restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(take_fast_noop_restores(), 0);
        assert!(!extra.exists(), "full restore must remove extra output");
    }

    #[cfg(unix)]
    #[test]
    fn warm_noop_restore_falls_back_on_mode_change() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_root_dir, root, project) = create_sample_project(2);
        let key = "e".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let target = project.path().join("dist/file-00.js");
        let original_mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        let flipped_mode = original_mode ^ 0o100;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(flipped_mode)).unwrap();

        let _ = take_fast_noop_restores();
        restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(take_fast_noop_restores(), 0);
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            original_mode
        );
    }

    #[cfg(unix)]
    #[test]
    fn warm_noop_restore_falls_back_on_hardlinked_output_with_subsecond_mtime() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key = "f".repeat(64);
        let globs = vec!["dist/**".to_string()];
        let target = project.path().join("dist/file-00.js");
        let subsecond = UNIX_EPOCH + Duration::new(1_700_000_000, 500_000_000);
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(subsecond)
            .unwrap();
        store_sample(&root, &key, project.path());

        // Creating a second hard link must prevent in-place retime on the fast
        // path so the external link's mtime is never mutated.
        let alias = project.path().join("outside-alias.js");
        std::fs::hard_link(&target, &alias).unwrap();

        let _ = take_fast_noop_restores();
        restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(take_fast_noop_restores(), 0);
        assert_eq!(
            std::fs::metadata(&alias).unwrap().modified().unwrap(),
            subsecond
        );
    }

    #[cfg(unix)]
    #[test]
    fn warm_noop_restore_rolls_back_subsecond_retime_when_validate_declines() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key = "1".repeat(64);
        let globs = vec!["dist/**".to_string()];
        let target = project.path().join("dist/file-00.js");
        let subsecond = UNIX_EPOCH + Duration::new(1_700_000_000, 500_000_000);
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(subsecond)
            .unwrap();
        store_sample(&root, &key, project.path());

        let _ = take_fast_noop_restores();
        let declined = restore_cache_with_root_if(
            &root,
            &key,
            project.path(),
            &globs,
            |_| true,
            |_| Ok(false),
        )
        .unwrap();
        assert!(matches!(declined, LocalRestore::Declined));
        assert_eq!(
            std::fs::metadata(&target).unwrap().modified().unwrap(),
            subsecond,
            "declined fast restore must roll back in-place subsecond retime"
        );
    }

    #[test]
    fn warm_noop_restore_falls_back_when_manifest_is_corrupt_or_for_another_key() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key = "2".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let manifest_path = root.cache_tasks().join(&key).join(OUTPUTS_MANIFEST_NAME);
        std::fs::write(&manifest_path, b"corrupt-manifest").unwrap();

        let _ = take_fast_noop_restores();
        restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(take_fast_noop_restores(), 0);
    }

    #[test]
    fn warm_noop_restore_does_not_bypass_corrupted_archive() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key = "3".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let archive_path = root.cache_tasks().join(&key).join(OUTPUTS_ARCHIVE_NAME);
        std::fs::write(&archive_path, b"corrupted-not-zstd").unwrap();
        assert!(
            restore_cache_with_root(&root, &key, project.path(), &globs).is_err(),
            "corrupted archive must not be bypassed by manifest fast path"
        );
    }

    #[test]
    fn remote_artifact_import_populates_manifest_for_warm_noop_restore() {
        let (_src_root_dir, src_root, project) = create_sample_project(4);
        let (_dst_root_dir, dst_root, _) = create_sample_project(0);
        let key = "4".repeat(64);
        let globs = vec!["dist/**".to_string()];
        let StoredCacheEntry::Published(published) = store_cache_with_root(
            &src_root,
            &key,
            project.path(),
            "build",
            &globs,
            "built",
            "",
            5,
            &[],
            &|| true,
        )
        .unwrap() else {
            panic!("expected published entry");
        };

        let mut artifact = tempfile::tempfile().unwrap();
        artifact::write_remote_artifact_from_local_entry_with_root(
            &src_root,
            &published,
            &mut artifact,
        )
        .unwrap();
        artifact::store_cache_from_remote_artifact_with_root(&dst_root, &key, artifact).unwrap();

        let _ = take_fast_noop_restores();
        let hit = restore_cache_with_root(&dst_root, &key, project.path(), &globs).unwrap();
        assert_eq!(hit.stdout, "built");
        assert_eq!(take_fast_noop_restores(), 1);
    }
}
