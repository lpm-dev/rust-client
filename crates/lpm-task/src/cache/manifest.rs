use super::*;
use rayon::prelude::*;
use std::io::{Read, Seek, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) const OUTPUTS_MANIFEST_NAME: &str = "outputs.manifest";
const MANIFEST_MAGIC: &[u8; 8] = b"LPMOMN01";
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_PATH_BYTES: usize = 16 * 1024;
const PARALLEL_VERIFY_THRESHOLD: usize = 32;

pub(super) struct OutputManifestEntry {
    pub(super) relative: PathBuf,
    pub(super) size: u64,
    pub(super) mtime_secs: u64,
    pub(super) mode: u32,
    pub(super) sha256: [u8; 32],
}

pub(super) struct OutputManifest {
    pub(super) archive_size: u64,
    pub(super) archive_sha256: [u8; 32],
    pub(super) entries: Vec<OutputManifestEntry>,
}

impl OutputManifest {
    pub(super) fn encode(&self) -> Result<Vec<u8>, LpmError> {
        let entry_count = u32::try_from(self.entries.len())
            .map_err(|_| LpmError::Task("task cache output count exceeds manifest limit".into()))?;

        let mut buf = Vec::with_capacity(52 + self.entries.len().saturating_mul(96));
        buf.extend_from_slice(MANIFEST_MAGIC);
        buf.extend_from_slice(&self.archive_size.to_le_bytes());
        buf.extend_from_slice(&self.archive_sha256);
        buf.extend_from_slice(&entry_count.to_le_bytes());

        for entry in &self.entries {
            let path_bytes = restore::restore_journal_path_bytes(&entry.relative);
            let path_len = u32::try_from(path_bytes.len()).map_err(|_| {
                LpmError::Task(format!(
                    "task cache output path is too long for manifest: {}",
                    entry.relative.display()
                ))
            })?;
            buf.extend_from_slice(&path_len.to_le_bytes());
            buf.extend_from_slice(&path_bytes);
            buf.extend_from_slice(&entry.size.to_le_bytes());
            buf.extend_from_slice(&entry.mtime_secs.to_le_bytes());
            buf.extend_from_slice(&entry.mode.to_le_bytes());
            buf.extend_from_slice(&entry.sha256);
        }
        Ok(buf)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 52 || &bytes[..8] != MANIFEST_MAGIC {
            return None;
        }
        let mut cursor = 8usize;
        let archive_size = u64::from_le_bytes(bytes.get(cursor..cursor + 8)?.try_into().ok()?);
        cursor += 8;
        let archive_sha256: [u8; 32] = bytes.get(cursor..cursor + 32)?.try_into().ok()?;
        cursor += 32;

        let entry_count =
            u32::from_le_bytes(bytes.get(cursor..cursor + 4)?.try_into().ok()?) as usize;
        cursor += 4;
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
            let sha256: [u8; 32] = fixed[20..52].try_into().ok()?;
            cursor = fixed_end;

            entries.push(OutputManifestEntry {
                relative,
                size,
                mtime_secs,
                mode,
                sha256,
            });
        }
        if cursor != bytes.len() {
            return None;
        }

        Some(Self {
            archive_size,
            archive_sha256,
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

enum OutputVerification {
    Exact,
    Retimed {
        relative: PathBuf,
        original: SystemTime,
        archived: SystemTime,
    },
    Mismatch,
}

/// Attempts to satisfy a local restore without decompressing `outputs.tar.zst`
/// or creating a staging directory when every declared output on disk already
/// matches the cached archive's manifest.
///
/// Returns `Ok(None)` whenever anything does not match (or cannot be verified
/// via the manifest), leaving `archive` rewound so the caller falls back to the
/// full transactional staging restore.
pub(super) fn try_fast_noop_restore(
    root: &LpmRoot,
    entry: &OpenCacheEntry,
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

    let Some(manifest_file) =
        open_cache_entry_file(entry, OUTPUTS_MANIFEST_NAME, "task cache output manifest")?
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
    if manifest.entries.len() != expected_count {
        return Ok(None);
    }

    // If an interrupted restore left a recovery record, defer to the full path
    // so `recover_interrupted_restore` completes before verifying outputs.
    if restore::has_pending_restore_registration(root, &project.path)? {
        return Ok(None);
    }

    // Verify `outputs.tar.zst` has not been modified or corrupted since the
    // manifest was written. Any mismatch falls through so the full archive
    // path reports the exact archive error.
    if !verify_archive_matches_manifest(archive, &manifest)? {
        archive.rewind()?;
        return Ok(None);
    }

    let mut short_named = ShortNamedDirectories::default();
    let mut git_directories = GitDirectories::default();
    let mut previous_path: Option<&Path> = None;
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

    let verify_one = |item: &OutputManifestEntry,
                      cached_parent: &mut Option<(PathBuf, Dir)>,
                      buf: &mut Vec<u8>|
     -> Result<OutputVerification, LpmError> {
        verify_existing_project_output(&project.dir, item, cached_parent, buf)
    };

    let outcomes: Vec<OutputVerification> = if manifest.entries.len() >= PARALLEL_VERIFY_THRESHOLD {
        manifest
            .entries
            .par_iter()
            .map_init(
                || (None::<(PathBuf, Dir)>, vec![0u8; ARCHIVE_IO_BUFFER_BYTES]),
                |(cached_parent, buf), item| verify_one(item, cached_parent, buf),
            )
            .collect::<Result<Vec<_>, LpmError>>()?
    } else {
        let mut cached_parent = None;
        let mut buf = vec![0u8; ARCHIVE_IO_BUFFER_BYTES];
        manifest
            .entries
            .iter()
            .map(|item| verify_one(item, &mut cached_parent, &mut buf))
            .collect::<Result<Vec<_>, LpmError>>()?
    };

    let mut retimed_plan: Vec<(PathBuf, SystemTime, SystemTime)> = Vec::new();
    for outcome in outcomes {
        match outcome {
            OutputVerification::Exact => {}
            OutputVerification::Retimed {
                relative,
                original,
                archived,
            } => retimed_plan.push((relative, original, archived)),
            OutputVerification::Mismatch => return Ok(None),
        }
    }

    let mut applied_retimes: Vec<(PathBuf, SystemTime)> = Vec::with_capacity(retimed_plan.len());
    let mut cached_parent: Option<(PathBuf, Dir)> = None;
    for (relative, original, archived) in retimed_plan {
        let Ok(file) = open_project_file_nofollow_cached(
            &project.dir,
            &mut cached_parent,
            &relative,
            "task cache output",
        ) else {
            rollback_retimes(&project.dir, &applied_retimes);
            return Ok(None);
        };
        if file.set_modified(archived).is_err() {
            rollback_retimes(&project.dir, &applied_retimes);
            return Ok(None);
        }
        applied_retimes.push((relative, original));
    }

    match validate() {
        Ok(true) => Ok(Some(true)),
        Ok(false) => {
            rollback_retimes(&project.dir, &applied_retimes);
            Ok(Some(false))
        }
        Err(error) => {
            rollback_retimes(&project.dir, &applied_retimes);
            Err(error)
        }
    }
}

fn rollback_retimes(project: &Dir, retimes: &[(PathBuf, SystemTime)]) {
    let mut cached_parent: Option<(PathBuf, Dir)> = None;
    for (relative, original) in retimes.iter().rev() {
        if let Ok(file) = open_project_file_nofollow_cached(
            project,
            &mut cached_parent,
            relative,
            "task cache output",
        ) {
            let _ = file.set_modified(*original);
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
    let mut buf = [0u8; ARCHIVE_IO_BUFFER_BYTES];
    loop {
        let n = archive.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    archive.rewind()?;
    let digest: [u8; 32] = *hasher.finalize().as_bytes();
    Ok(digest == manifest.archive_sha256)
}

fn verify_existing_project_output(
    project: &Dir,
    expected: &OutputManifestEntry,
    cached_parent: &mut Option<(PathBuf, Dir)>,
    buf: &mut [u8],
) -> Result<OutputVerification, LpmError> {
    let Ok(mut file) = open_project_file_nofollow_cached(
        project,
        cached_parent,
        &expected.relative,
        "task cache output",
    ) else {
        return Ok(OutputVerification::Mismatch);
    };
    let Ok(metadata) = file.metadata() else {
        return Ok(OutputVerification::Mismatch);
    };
    if !metadata.is_file() || metadata.len() != expected.size {
        return Ok(OutputVerification::Mismatch);
    }
    if !permissions_match_manifest(&metadata, expected.mode) {
        return Ok(OutputVerification::Mismatch);
    }
    let Ok(original) = metadata.modified() else {
        return Ok(OutputVerification::Mismatch);
    };
    let Some(archived) = UNIX_EPOCH.checked_add(Duration::from_secs(expected.mtime_secs)) else {
        return Ok(OutputVerification::Mismatch);
    };
    let timing = if original == archived {
        OutputVerification::Exact
    } else if std_archived_time_settable_in_place(&metadata, original, archived) {
        OutputVerification::Retimed {
            relative: expected.relative.clone(),
            original,
            archived,
        }
    } else {
        return Ok(OutputVerification::Mismatch);
    };

    let mut hasher = blake3::Hasher::new();
    let mut remaining = expected.size;
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            return Ok(OutputVerification::Mismatch);
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let mut extra = [0u8; 1];
    if file.read(&mut extra)? != 0 {
        return Ok(OutputVerification::Mismatch);
    }
    let digest: [u8; 32] = *hasher.finalize().as_bytes();
    if digest != expected.sha256 {
        return Ok(OutputVerification::Mismatch);
    }
    Ok(timing)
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

    #[test]
    fn manifest_round_trip_and_corrupt_archive_fallback_rejects_tampering() {
        let root_dir = tempfile::tempdir().unwrap();
        let root = LpmRoot::from_dir(root_dir.path());
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("dist")).unwrap();
        for i in 0..40 {
            std::fs::write(
                project.path().join(format!("dist/file-{i:02}.js")),
                format!("export const n = {i};\n"),
            )
            .unwrap();
        }
        let key = "b".repeat(64);
        let globs = vec!["dist/**".to_string()];
        store_cache_with_root(
            &root,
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
        .unwrap();

        // Warm no-op hit does not even create a `.lpm` staging directory.
        let hit = restore_cache_with_root(&root, &key, project.path(), &globs).unwrap();
        assert_eq!(hit.stdout, "built");
        assert!(
            !project.path().join(".lpm").exists(),
            "warm no-op restore should not create project staging directory"
        );

        // Declined validate returns Declined cleanly.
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

        // Corrupting outputs.tar.zst must still fail even when outputs on disk match manifest.
        let archive_path = root.cache_tasks().join(&key).join(OUTPUTS_ARCHIVE_NAME);
        std::fs::write(&archive_path, b"corrupted-not-zstd").unwrap();
        assert!(
            restore_cache_with_root(&root, &key, project.path(), &globs).is_err(),
            "corrupted archive must not be bypassed by manifest fast path"
        );
    }
}
