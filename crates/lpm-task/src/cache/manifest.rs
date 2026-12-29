use super::*;
use rayon::prelude::*;
use std::io::{Read, Seek, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) const OUTPUTS_MANIFEST_NAME: &str = "outputs.manifest";
const MANIFEST_MAGIC: &[u8; 8] = b"LPMOMN03";
const MANIFEST_CHECKSUM_BYTES: usize = 32;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_PATH_BYTES: usize = 16 * 1024;
const MAX_MANIFEST_KEY_BYTES: usize = 256;
const MAX_MANIFEST_PATH_DEPTH: usize = 256;
const PARALLEL_VERIFY_THRESHOLD: usize = 32;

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
    /// Encodes the manifest with a trailing 32-byte BLAKE3 integrity checksum,
    /// returning `None` if it exceeds bounded sidecar caps so storing the
    /// optional fast-path manifest never fails cache publication.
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
        let max_payload = max_bytes.checked_sub(MANIFEST_CHECKSUM_BYTES)?;
        let initial_cap = (54 + key_bytes.len() + MANIFEST_CHECKSUM_BYTES)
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
            if entry.relative.components().count() > MAX_MANIFEST_PATH_DEPTH {
                return None;
            }
            let path_bytes = restore::restore_journal_path_bytes(&entry.relative);
            if path_bytes.is_empty() || path_bytes.len() > MAX_MANIFEST_PATH_BYTES {
                return None;
            }
            let path_len = u32::try_from(path_bytes.len()).ok()?;
            let record_len = 4usize
                .saturating_add(path_bytes.len())
                .saturating_add(8 + 8 + 4 + 32);
            if buf.len().saturating_add(record_len) > max_payload {
                return None;
            }
            buf.extend_from_slice(&path_len.to_le_bytes());
            buf.extend_from_slice(&path_bytes);
            buf.extend_from_slice(&entry.size.to_le_bytes());
            buf.extend_from_slice(&entry.mtime_secs.to_le_bytes());
            buf.extend_from_slice(&entry.mode.to_le_bytes());
            buf.extend_from_slice(&entry.blake3);
        }
        let checksum = blake3::hash(&buf);
        buf.extend_from_slice(checksum.as_bytes());
        Some(buf)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 10 + MANIFEST_CHECKSUM_BYTES || &bytes[..8] != MANIFEST_MAGIC {
            return None;
        }
        let payload_len = bytes.len() - MANIFEST_CHECKSUM_BYTES;
        let (payload, expected_checksum) = bytes.split_at(payload_len);
        if blake3::hash(payload).as_bytes() != expected_checksum {
            return None;
        }

        let mut cursor = 8usize;
        let key_len =
            u16::from_le_bytes(payload.get(cursor..cursor + 2)?.try_into().ok()?) as usize;
        cursor += 2;
        if key_len == 0 || key_len > MAX_MANIFEST_KEY_BYTES {
            return None;
        }
        let key_end = cursor.checked_add(key_len)?;
        let cache_key = std::str::from_utf8(payload.get(cursor..key_end)?)
            .ok()?
            .to_owned();
        cursor = key_end;

        let archive_size_end = cursor.checked_add(8)?;
        let archive_size =
            u64::from_le_bytes(payload.get(cursor..archive_size_end)?.try_into().ok()?);
        cursor = archive_size_end;

        let blake3_end = cursor.checked_add(32)?;
        let archive_blake3: [u8; 32] = payload.get(cursor..blake3_end)?.try_into().ok()?;
        cursor = blake3_end;

        let count_end = cursor.checked_add(4)?;
        let entry_count =
            u32::from_le_bytes(payload.get(cursor..count_end)?.try_into().ok()?) as usize;
        cursor = count_end;
        if entry_count > MAX_CACHE_ARCHIVE_ENTRIES {
            return None;
        }

        let mut entries = Vec::with_capacity(entry_count.min(4096));
        for _ in 0..entry_count {
            let path_len_end = cursor.checked_add(4)?;
            let path_len =
                u32::from_le_bytes(payload.get(cursor..path_len_end)?.try_into().ok()?) as usize;
            cursor = path_len_end;
            if path_len == 0 || path_len > MAX_MANIFEST_PATH_BYTES {
                return None;
            }
            let path_end = cursor.checked_add(path_len)?;
            let path_bytes = payload.get(cursor..path_end)?;
            let relative = restore::restore_journal_path_from_bytes(path_bytes).ok()?;
            if relative.components().count() > MAX_MANIFEST_PATH_DEPTH {
                return None;
            }
            cursor = path_end;

            let fixed_end = cursor.checked_add(8 + 8 + 4 + 32)?;
            let fixed = payload.get(cursor..fixed_end)?;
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
        if cursor != payload.len() {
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

struct VerifiedOutput {
    relative: PathBuf,
    identity: lpm_common::FileIdentity,
    size: u64,
    mode: u32,
    original_mtime: SystemTime,
    owned_stamp: Option<owned::OwnedFileStamp>,
    owned_identity: Option<owned::OwnedFileIdentity>,
    #[cfg(unix)]
    original_ctime: (i64, i64),
    archived_retime: Option<SystemTime>,
}

struct AppliedRetime {
    relative: PathBuf,
    identity: lpm_common::FileIdentity,
    size: u64,
    original_mtime: SystemTime,
    archived_mtime: SystemTime,
    #[cfg(unix)]
    post_retime_ctime: (i64, i64),
}

enum OutputVerification {
    Matched(VerifiedOutput),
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
        || archive_size.is_none_or(|size| manifest.archive_size != size)
    {
        return Err(LpmError::Task(format!(
            "task cache output manifest does not match entry metadata: {}",
            manifest_path.display()
        )));
    }
    Ok(())
}

pub(super) enum FastNoopAttempt {
    Resolved(restore::ApplyOutcome),
    Fallback {
        sidecar_hashes: Option<std::collections::BTreeMap<PathBuf, [u8; 32]>>,
        expected_archive: Option<(u64, [u8; 32])>,
    },
}

fn manifest_sidecar_fallback(
    manifest: OutputManifest,
    include_hashes: bool,
    archive_already_verified: bool,
) -> FastNoopAttempt {
    if !include_hashes {
        return FastNoopAttempt::Fallback {
            sidecar_hashes: None,
            expected_archive: None,
        };
    }
    let expected_archive =
        (!archive_already_verified).then_some((manifest.archive_size, manifest.archive_blake3));
    let hashes = manifest
        .entries
        .into_iter()
        .map(|entry| (entry.relative, entry.blake3))
        .collect();
    FastNoopAttempt::Fallback {
        sidecar_hashes: Some(hashes),
        expected_archive,
    }
}

/// Attempts to satisfy a local restore without decompressing `outputs.tar.zst`
/// or creating a staging directory when every declared output on disk already
/// matches the cached archive's manifest.
///
/// Returns `FastNoopAttempt::Fallback` whenever anything does not match (or
/// cannot be verified via the manifest), leaving `archive` rewound so the
/// caller falls back to the full transactional staging restore while reusing
/// validated sidecar digests without re-hashing staged files.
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
    empty_dirs: &[PathBuf],
    owned_manifest: Option<&owned::OwnedOutputsManifest>,
    sibling_owned: &owned::LazySiblingOwned<'_>,
    track_owned: bool,
    validate: impl FnOnce() -> Result<bool, LpmError>,
) -> Result<FastNoopAttempt, LpmError> {
    let fallback_none = || FastNoopAttempt::Fallback {
        sidecar_hashes: None,
        expected_archive: None,
    };
    #[cfg(test)]
    if restore::has_active_restore_test_hooks(&entry.path.join(OUTPUTS_ARCHIVE_NAME), &project.path)
    {
        return Ok(fallback_none());
    }

    // Any missing, non-regular, or unreadable sidecar falls back cleanly to the
    // full archive restore instead of failing.
    let Ok(Some(manifest_file)) =
        open_cache_entry_file(entry, OUTPUTS_MANIFEST_NAME, "task cache output manifest")
    else {
        return Ok(fallback_none());
    };
    let manifest_path = entry.path.join(OUTPUTS_MANIFEST_NAME);
    let Ok((manifest_bytes, _)) = lpm_common::read_file_capped_from_open_file(
        manifest_file,
        &manifest_path,
        MAX_MANIFEST_BYTES,
    ) else {
        return Ok(fallback_none());
    };
    let Some(manifest) = OutputManifest::decode(&manifest_bytes) else {
        return Ok(fallback_none());
    };
    if manifest.cache_key != entry_key || manifest.entries.len() != expected_count {
        return Ok(fallback_none());
    }

    let Ok(archive_meta) = archive.metadata() else {
        return Ok(fallback_none());
    };
    if archive_meta.len() != manifest.archive_size {
        return Ok(fallback_none());
    }

    // If an interrupted restore left a recovery record, defer to the full path
    // so `recover_interrupted_restore` completes before verifying outputs.
    if restore::has_pending_restore_registration(root, &project.path)? {
        return Ok(fallback_none());
    }

    let mut short_named = ShortNamedDirectories::default();
    let mut git_directories = GitDirectories::default();
    let mut previous_path: Option<&Path> = None;
    let mut total_manifest_bytes: u64 = 0;
    for item in &manifest.entries {
        if item.relative.components().count() > MAX_MANIFEST_PATH_DEPTH {
            return Ok(fallback_none());
        }
        if validate_archive_path(&item.relative, "task cache archive").is_err() {
            return Ok(fallback_none());
        }
        let Ok(normalized) = normalize_archive_path(&item.relative, "task cache archive") else {
            return Ok(fallback_none());
        };
        if normalized != item.relative {
            return Ok(fallback_none());
        }
        if check_archive_size_limits(
            item.size,
            &mut total_manifest_bytes,
            &item.relative,
            "task cache archive",
        )
        .is_err()
        {
            return Ok(fallback_none());
        }
        if let Some(prev) = previous_path
            && prev >= item.relative.as_path()
        {
            return Ok(fallback_none());
        }
        previous_path = Some(&item.relative);
        if short_named.reaches_withheld(&project.path, &item.relative)
            || git_directories.contain(&project.path, &item.relative)
        {
            return Ok(fallback_none());
        }
    }

    verify_open_directory_path(&project.dir, &project.path, "task cache project directory")?;
    let stored_outputs = collect_output_files(&project.path, output_globs)?;
    verify_open_directory_path(&project.dir, &project.path, "task cache project directory")?;

    let untracked_outputs: Vec<String> = if let Some(owned) = owned_manifest {
        let stored_set: HashSet<&Path> = stored_outputs.iter().map(PathBuf::as_path).collect();
        if !manifest
            .entries
            .iter()
            .all(|e| stored_set.contains(e.relative.as_path()))
        {
            return Ok(manifest_sidecar_fallback(manifest, track_owned, false));
        }
        let manifest_set: HashSet<&Path> = manifest
            .entries
            .iter()
            .map(|e| e.relative.as_path())
            .collect();
        let mut untracked = Vec::new();
        for extra in &stored_outputs {
            if manifest_set.contains(extra.as_path()) {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(project.path.join(extra))
                && !lpm_common::is_symlink_or_junction(&meta)
                && let Some(disk_stamp) = owned::OwnedFileStamp::from_metadata(&meta)
            {
                if owned.entries.get(extra) == Some(&disk_stamp) {
                    return Ok(manifest_sidecar_fallback(manifest, track_owned, false));
                }
                if !sibling_owned.contains_live_stamp(extra, disk_stamp) {
                    untracked.push(owned::path_display_slash(extra));
                }
            } else {
                untracked.push(owned::path_display_slash(extra));
            }
        }
        untracked.sort_unstable();
        untracked
    } else {
        if stored_outputs.len() != manifest.entries.len() {
            return Ok(manifest_sidecar_fallback(manifest, track_owned, false));
        }
        for (stored, expected) in stored_outputs.iter().zip(&manifest.entries) {
            if stored != &expected.relative {
                return Ok(manifest_sidecar_fallback(manifest, track_owned, false));
            }
        }
        Vec::new()
    };

    for dir in empty_dirs {
        match std::fs::symlink_metadata(project.path.join(dir)) {
            Ok(meta) if !lpm_common::is_symlink_or_junction(&meta) && meta.is_dir() => {}
            Ok(_) => {
                if owned_manifest.is_some() {
                    return Ok(FastNoopAttempt::Resolved(restore::ApplyOutcome::Conflict(
                        vec![dir.clone()],
                    )));
                }
                return Ok(manifest_sidecar_fallback(manifest, track_owned, false));
            }
            Err(_) => {
                return Ok(manifest_sidecar_fallback(manifest, track_owned, false));
            }
        }
    }

    let aborted = AtomicBool::new(false);
    let verify_one = |item: &OutputManifestEntry,
                      cached_parent: &mut Option<(PathBuf, Dir)>,
                      buf: &mut Vec<u8>|
     -> OutputVerification {
        if aborted.load(Ordering::Relaxed) {
            return OutputVerification::Mismatch;
        }
        let outcome =
            verify_existing_project_output(&project.dir, item, cached_parent, buf, &aborted);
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
        return Ok(manifest_sidecar_fallback(manifest, track_owned, false));
    }

    let mut verified_outputs: Vec<VerifiedOutput> = Vec::with_capacity(outcomes.len());
    for outcome in outcomes {
        match outcome {
            OutputVerification::Matched(verified) => verified_outputs.push(verified),
            OutputVerification::Mismatch => {
                return Ok(manifest_sidecar_fallback(manifest, track_owned, false));
            }
        }
    }

    // Verify `outputs.tar.zst` integrity only after workspace outputs match, so
    // cold/stale restores never waste I/O hashing the archive twice.
    if !verify_archive_matches_manifest(archive, &manifest)? {
        archive.rewind()?;
        return Ok(fallback_none());
    }

    let mut precomputed_stamps = if owned_manifest.is_some() {
        let mut stamps = HashMap::with_capacity(verified_outputs.len());
        for verified in &verified_outputs {
            if let Some(stamp) = verified.owned_stamp {
                stamps.insert(verified.relative.clone(), (stamp, verified.owned_identity));
            }
        }
        Some(stamps)
    } else {
        None
    };

    // Re-verify every matched output's live path, identity, and metadata
    // before committing or retiming so concurrent replacement during hashing
    // falls back cleanly to the transactional restore.
    let (exact_outputs, retime_outputs): (Vec<_>, Vec<_>) = verified_outputs
        .into_iter()
        .partition(|item| item.archived_retime.is_none());

    let exact_ok = if exact_outputs.len() >= PARALLEL_VERIFY_THRESHOLD {
        let exact_aborted = AtomicBool::new(false);
        exact_outputs.par_iter().all(|verified| {
            if exact_aborted.load(Ordering::Relaxed) {
                return false;
            }
            let ok = reverify_exact_output(&project.dir, verified);
            if !ok {
                exact_aborted.store(true, Ordering::Relaxed);
            }
            ok
        })
    } else {
        exact_outputs
            .iter()
            .all(|verified| reverify_exact_output(&project.dir, verified))
    };
    if !exact_ok {
        return Ok(manifest_sidecar_fallback(manifest, track_owned, true));
    }

    let mut applied_retimes: Vec<AppliedRetime> = Vec::with_capacity(retime_outputs.len());
    for verified in retime_outputs {
        let Some(retimed) = reverify_and_apply_retime(&project.dir, verified) else {
            rollback_retimes(&project.dir, &applied_retimes)?;
            return Ok(manifest_sidecar_fallback(manifest, track_owned, true));
        };
        applied_retimes.push(retimed);
    }

    if verify_open_directory_path(&project.dir, &project.path, "task cache project directory")
        .is_err()
    {
        rollback_retimes(&project.dir, &applied_retimes)?;
        return Ok(manifest_sidecar_fallback(manifest, track_owned, true));
    }

    if !applied_retimes.is_empty() {
        precomputed_stamps = None;
    }

    let mut restored_files = Vec::with_capacity(manifest.entries.len());
    let mut restored_hashes = std::collections::BTreeMap::new();
    for entry in manifest.entries {
        restored_hashes.insert(entry.relative.clone(), entry.blake3);
        restored_files.push(entry.relative);
    }
    match validate() {
        Ok(true) => {
            #[cfg(test)]
            FAST_NOOP_RESTORES.with(|count| count.set(count.get() + 1));
            Ok(FastNoopAttempt::Resolved(restore::ApplyOutcome::Applied {
                restored_files,
                restored_hashes,
                untracked_outputs,
                precomputed_stamps,
            }))
        }
        Ok(false) => {
            if let Err(rollback_error) = rollback_retimes(&project.dir, &applied_retimes) {
                tracing::warn!(
                    "failed to roll back task output timestamps after declined validation: {rollback_error}"
                );
            }
            Ok(FastNoopAttempt::Resolved(restore::ApplyOutcome::Declined))
        }
        Err(error) => {
            if let Err(rollback_error) = rollback_retimes(&project.dir, &applied_retimes) {
                tracing::warn!(
                    "failed to roll back task output timestamps after validation error: {rollback_error}"
                );
            }
            Err(error)
        }
    }
}

fn reverify_exact_output(project: &Dir, verified: &VerifiedOutput) -> bool {
    let mut no_parent_cache = None;
    let Ok((file, metadata)) = open_project_file_nofollow_cached(
        project,
        &mut no_parent_cache,
        &verified.relative,
        "task cache output",
    ) else {
        return false;
    };
    file_matches_verified(&file, &metadata, verified)
}

fn reverify_and_apply_retime(project: &Dir, verified: VerifiedOutput) -> Option<AppliedRetime> {
    let archived_mtime = verified.archived_retime?;
    let mut no_parent_cache = None;
    let Ok((file, metadata)) = open_project_file_nofollow_cached(
        project,
        &mut no_parent_cache,
        &verified.relative,
        "task cache output",
    ) else {
        return None;
    };
    if !file_matches_verified(&file, &metadata, &verified) {
        return None;
    }
    if !metadata_has_single_link(&file, &metadata) {
        return None;
    }
    if file.set_modified(archived_mtime).is_err() {
        return None;
    }
    #[cfg(unix)]
    let post_retime_ctime = match file.metadata() {
        Ok(post_meta) => unix_ctime(&post_meta),
        Err(_) => {
            let _ = file.set_modified(verified.original_mtime);
            return None;
        }
    };
    Some(AppliedRetime {
        relative: verified.relative,
        identity: verified.identity,
        size: verified.size,
        original_mtime: verified.original_mtime,
        archived_mtime,
        #[cfg(unix)]
        post_retime_ctime,
    })
}

#[cfg_attr(
    unix,
    expect(
        clippy::unnecessary_wraps,
        reason = "Windows handle identity query can fail"
    )
)]
fn file_identity_from_handle_and_meta(
    file: &std::fs::File,
    metadata: &std::fs::Metadata,
) -> Option<lpm_common::FileIdentity> {
    #[cfg(unix)]
    {
        let _ = file;
        Some(lpm_common::FileIdentity::from_unix_metadata(metadata))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        lpm_common::FileIdentity::from_open_file(file).ok()
    }
}

fn metadata_has_single_link(file: &std::fs::File, metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let _ = file;
        metadata.nlink() == 1
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        lpm_common::link_count(file).is_ok_and(|links| links == 1)
    }
}

fn file_matches_verified(
    file: &std::fs::File,
    metadata: &std::fs::Metadata,
    verified: &VerifiedOutput,
) -> bool {
    if !file_identity_from_handle_and_meta(file, metadata).is_some_and(|id| id == verified.identity)
    {
        return false;
    }
    if metadata.len() != verified.size || !permissions_match_manifest(metadata, verified.mode) {
        return false;
    }
    if !metadata
        .modified()
        .is_ok_and(|mtime| mtime == verified.original_mtime)
    {
        return false;
    }
    #[cfg(unix)]
    if unix_ctime(metadata) != verified.original_ctime {
        return false;
    }
    true
}

fn rollback_retimes(project: &Dir, retimes: &[AppliedRetime]) -> Result<(), LpmError> {
    let mut first_error: Option<LpmError> = None;
    for item in retimes.iter().rev() {
        let mut no_parent_cache = None;
        let result = (|| -> Result<(), LpmError> {
            let (file, metadata) = open_project_file_nofollow_cached(
                project,
                &mut no_parent_cache,
                &item.relative,
                "task cache output",
            )?;
            let unchanged = file_identity_from_handle_and_meta(&file, &metadata)
                .is_some_and(|id| id == item.identity)
                && metadata_has_single_link(&file, &metadata)
                && metadata.len() == item.size
                && metadata
                    .modified()
                    .is_ok_and(|mtime| mtime == item.archived_mtime)
                && {
                    #[cfg(unix)]
                    {
                        unix_ctime(&metadata) == item.post_retime_ctime
                    }
                    #[cfg(not(unix))]
                    {
                        true
                    }
                };
            if !unchanged {
                return Err(LpmError::Task(format!(
                    "task output changed during validation; skipped timestamp rollback for {}",
                    item.relative.display()
                )));
            }
            file.set_modified(item.original_mtime).map_err(|error| {
                LpmError::Task(format!(
                    "failed to roll back task output timestamp for {}: {error}",
                    item.relative.display()
                ))
            })
        })();
        if let Err(error) = result
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn read_retrying_interrupted(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match reader.read(buf) {
            Ok(n) => return Ok(n),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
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
        let n = read_retrying_interrupted(archive, &mut buf[..to_read])?;
        if n == 0 {
            archive.rewind()?;
            return Ok(false);
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let mut extra = [0u8; 1];
    if read_retrying_interrupted(archive, &mut extra)? != 0 {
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
    aborted: &AtomicBool,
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
    let Ok(original_mtime) = metadata.modified() else {
        return OutputVerification::Mismatch;
    };
    let Some(archived) = UNIX_EPOCH.checked_add(Duration::from_secs(expected.mtime_secs)) else {
        return OutputVerification::Mismatch;
    };
    let archived_retime = if original_mtime == archived {
        None
    } else if std_archived_time_settable_in_place(&metadata, original_mtime, archived) {
        Some(archived)
    } else {
        return OutputVerification::Mismatch;
    };
    let Some(identity) = file_identity_from_handle_and_meta(&file, &metadata) else {
        return OutputVerification::Mismatch;
    };
    #[cfg(unix)]
    let original_ctime = unix_ctime(&metadata);

    let mut hasher = blake3::Hasher::new();
    let mut remaining = expected.size;
    while remaining > 0 {
        if aborted.load(Ordering::Relaxed) {
            return OutputVerification::Mismatch;
        }
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let Ok(n) = read_retrying_interrupted(&mut file, &mut buf[..to_read]) else {
            return OutputVerification::Mismatch;
        };
        if n == 0 {
            return OutputVerification::Mismatch;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let mut extra = [0u8; 1];
    if !matches!(read_retrying_interrupted(&mut file, &mut extra), Ok(0)) {
        return OutputVerification::Mismatch;
    }
    let digest: [u8; 32] = *hasher.finalize().as_bytes();
    if digest != expected.blake3 {
        return OutputVerification::Mismatch;
    }

    OutputVerification::Matched(VerifiedOutput {
        relative: expected.relative.clone(),
        identity,
        size: expected.size,
        mode: expected.mode,
        original_mtime,
        owned_stamp: owned::OwnedFileStamp::from_metadata(&metadata),
        owned_identity: owned::OwnedFileIdentity::from_open_file_and_metadata(&file, &metadata),
        #[cfg(unix)]
        original_ctime,
        archived_retime,
    })
}

#[cfg(unix)]
fn unix_ctime(metadata: &std::fs::Metadata) -> (i64, i64) {
    use std::os::unix::fs::MetadataExt as _;

    (metadata.ctime(), metadata.ctime_nsec())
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
            let path = project.path().join(format!("dist/file-{i:03}.js"));
            std::fs::write(&path, format!("export const n = {i:03};\n")).unwrap();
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

    #[cfg(unix)]
    #[test]
    fn warm_noop_restore_retimes_subsecond_outputs_and_hits_exact_on_repeat() {
        let (_root_dir, root, project) = create_sample_project(70);
        let key = "a".repeat(64);
        let globs = vec!["dist/**".to_string()];
        let subsecond = UNIX_EPOCH + Duration::new(1_700_000_000, 500_000_000);
        let whole_second = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for i in 0..70 {
            let path = project.path().join(format!("dist/file-{i:03}.js"));
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(subsecond)
                .unwrap();
        }
        store_sample(&root, &key, project.path());

        let _ = take_fast_noop_restores();
        restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(take_fast_noop_restores(), 1);
        let last_file = project.path().join("dist/file-069.js");
        let after_first_meta = std::fs::metadata(&last_file).unwrap();
        assert_eq!(after_first_meta.modified().unwrap(), whole_second);
        assert!(!project.path().join(".lpm").exists());

        restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(take_fast_noop_restores(), 1);
        let after_second_meta = std::fs::metadata(&last_file).unwrap();
        assert_eq!(after_second_meta.modified().unwrap(), whole_second);
        assert_eq!(
            unix_ctime(&after_second_meta),
            unix_ctime(&after_first_meta)
        );
    }

    #[test]
    fn warm_noop_restore_falls_back_on_same_size_content_change() {
        let (_root_dir, root, project) = create_sample_project(4);
        let key = "c".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let target = project.path().join("dist/file-000.js");
        let original_mtime = std::fs::metadata(&target).unwrap().modified().unwrap();
        std::fs::write(&target, "export const n = 999;\n").unwrap();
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
            "export const n = 000;\n"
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

        let target = project.path().join("dist/file-000.js");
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
        let target = project.path().join("dist/file-000.js");
        let subsecond = UNIX_EPOCH + Duration::new(1_700_000_000, 500_000_000);
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(subsecond)
            .unwrap();
        store_sample(&root, &key, project.path());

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
        let target = project.path().join("dist/file-000.js");
        let subsecond = UNIX_EPOCH + Duration::new(1_700_000_000, 500_000_000);
        let whole_second = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(subsecond)
            .unwrap();
        store_sample(&root, &key, project.path());

        let mut saw_retimed_in_validate = false;
        let declined = restore_cache_with_root_if(
            &root,
            &key,
            project.path(),
            &globs,
            |_| true,
            |_| {
                saw_retimed_in_validate =
                    std::fs::metadata(&target).unwrap().modified().unwrap() == whole_second;
                Ok(false)
            },
        )
        .unwrap();
        assert!(matches!(declined, LocalRestore::Declined));
        assert!(
            saw_retimed_in_validate && !project.path().join(".lpm").exists(),
            "decline must exercise the fast retime path"
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().modified().unwrap(),
            subsecond,
            "declined fast restore must roll back in-place subsecond retime"
        );
    }

    #[cfg(unix)]
    #[test]
    fn warm_noop_restore_rollback_skips_output_modified_during_validation() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key = "0".repeat(64);
        let globs = vec!["dist/**".to_string()];
        let target = project.path().join("dist/file-000.js");
        let subsecond = UNIX_EPOCH + Duration::new(1_700_000_000, 500_000_000);
        let later = UNIX_EPOCH + Duration::from_secs(1_700_000_500);
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(subsecond)
            .unwrap();
        store_sample(&root, &key, project.path());

        let declined = restore_cache_with_root_if(
            &root,
            &key,
            project.path(),
            &globs,
            |_| true,
            |_| {
                std::fs::write(&target, "export const n = 777;\n").unwrap();
                std::fs::File::options()
                    .write(true)
                    .open(&target)
                    .unwrap()
                    .set_modified(later)
                    .unwrap();
                Ok(false)
            },
        )
        .unwrap();
        assert!(matches!(declined, LocalRestore::Declined));
        assert_eq!(
            std::fs::metadata(&target).unwrap().modified().unwrap(),
            later,
            "rollback must not clobber mtime of an output modified during validate"
        );
    }

    #[test]
    fn warm_noop_restore_falls_back_on_manifest_record_bitflip() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key = "2".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let manifest_path = root.cache_tasks().join(&key).join(OUTPUTS_MANIFEST_NAME);
        let mut bytes = std::fs::read(&manifest_path).unwrap();
        // Flip a bit in the last entry's mode field (not its blake3 digest) so
        // only the trailing manifest checksum rejects the corrupted record.
        let mode_byte_idx = bytes.len() - MANIFEST_CHECKSUM_BYTES - 34;
        bytes[mode_byte_idx] ^= 0x01;
        assert!(
            OutputManifest::decode(&bytes).is_none(),
            "trailing BLAKE3 checksum must reject any payload bitflip"
        );
        std::fs::write(&manifest_path, &bytes).unwrap();

        let _ = take_fast_noop_restores();
        restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(take_fast_noop_restores(), 0);
    }

    #[test]
    fn warm_noop_restore_falls_back_when_manifest_belongs_to_another_key() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key_a = "5".repeat(64);
        let key_b = "6".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key_a, project.path());
        store_sample(&root, &key_b, project.path());

        let other_manifest =
            std::fs::read(root.cache_tasks().join(&key_b).join(OUTPUTS_MANIFEST_NAME)).unwrap();
        std::fs::write(
            root.cache_tasks().join(&key_a).join(OUTPUTS_MANIFEST_NAME),
            other_manifest,
        )
        .unwrap();

        let _ = take_fast_noop_restores();
        restore_cache_with_root(&root, &key_a, project.path(), &globs).unwrap();
        assert_eq!(take_fast_noop_restores(), 0);
    }

    #[test]
    fn warm_noop_restore_falls_back_and_rewinds_when_manifest_archive_digest_mismatches() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key = "7".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let manifest_path = root.cache_tasks().join(&key).join(OUTPUTS_MANIFEST_NAME);
        let mut manifest = OutputManifest::decode(&std::fs::read(&manifest_path).unwrap()).unwrap();
        manifest.archive_blake3[0] ^= 0xff;
        std::fs::write(&manifest_path, manifest.encode().unwrap()).unwrap();

        let _ = take_fast_noop_restores();
        let hit = restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(hit.stdout, "built");
        assert_eq!(take_fast_noop_restores(), 0);
    }

    #[test]
    fn warm_noop_restore_does_not_bypass_same_size_corrupted_archive() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key = "3".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let archive_path = root.cache_tasks().join(&key).join(OUTPUTS_ARCHIVE_NAME);
        let mut bytes = std::fs::read(&archive_path).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xff;
        std::fs::write(&archive_path, &bytes).unwrap();
        assert!(
            restore_cache_with_root(&root, &key, project.path(), &globs).is_err(),
            "same-size corrupted archive must be caught by manifest digest check and fail restore"
        );
    }

    #[test]
    fn validate_local_cache_entry_rejects_corrupt_manifest() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key = "8".repeat(64);
        store_sample(&root, &key, project.path());

        let manifest_path = root.cache_tasks().join(&key).join(OUTPUTS_MANIFEST_NAME);
        std::fs::write(&manifest_path, b"corrupt").unwrap();

        let cache = open_task_cache(&root, false).unwrap().unwrap();
        assert!(validate_local_cache_entry(&cache, &key).is_err());
    }

    #[test]
    fn warm_noop_restore_defers_when_pending_restore_registration_exists() {
        let (_root_dir, root, project) = create_sample_project(2);
        let key = "9".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_sample(&root, &key, project.path());

        let canonical_project = std::fs::canonicalize(project.path()).unwrap();
        let reg_dir = root.cache_root().join(".task-restores");
        std::fs::create_dir_all(&reg_dir).unwrap();
        let mut hasher = Sha256::new();
        hash_path_identity(&mut hasher, &canonical_project);
        let reg_path = reg_dir.join(format!("{}.bin", hex::encode(hasher.finalize())));
        std::fs::write(&reg_path, b"pending-marker").unwrap();

        let _ = take_fast_noop_restores();
        let _ = restore_cache_with_root(&root, &key, project.path(), &globs);
        assert_eq!(take_fast_noop_restores(), 0);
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
