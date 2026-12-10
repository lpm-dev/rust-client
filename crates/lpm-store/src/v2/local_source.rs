use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::SecurityAnalysisPolicy;
use lpm_common::LpmError;
#[cfg(any(unix, windows))]
use sha2::{Digest, Sha256};

use super::fs_util::{create_fs_symlink, ensure_store_tier_dir_locked, tmp_sibling};
use super::integrity::{
    OBJECT_INTEGRITY_FILENAME, has_local_source_sentinel, is_complete_object_dir,
    local_source_sentinel_path, remove_object_metadata_dir_best_effort,
    write_tree_object_integrity,
};
use super::tree_hash::{is_object_metadata_sidecar_file_name, is_object_metadata_sidecar_name};

const LOCAL_SOURCE_FINGERPRINT_FILENAME: &str = "local-source-fingerprint-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LocalSourceFingerprint(String);

impl LocalSourceFingerprint {
    pub(crate) fn into_string(self) -> String {
        self.0
    }
}

pub(crate) fn local_source_fingerprint_path(object_dir: &Path) -> Result<PathBuf, LpmError> {
    let sentinel = local_source_sentinel_path(object_dir)?;
    let parent = sentinel.parent().ok_or_else(|| {
        LpmError::Store(format!(
            "virtual-store local-source sentinel has no parent: {}",
            sentinel.display()
        ))
    })?;
    Ok(parent.join(LOCAL_SOURCE_FINGERPRINT_FILENAME))
}

pub(crate) fn stored_local_source_fingerprint_matches(
    object_dir: &Path,
    fingerprint: &LocalSourceFingerprint,
) -> bool {
    let Ok(path) = local_source_fingerprint_path(object_dir) else {
        return false;
    };
    std::fs::read_to_string(path)
        .ok()
        .is_some_and(|stored| stored.trim() == fingerprint.0)
}

pub(crate) fn write_local_source_fingerprint(
    object_dir: &Path,
    fingerprint: &LocalSourceFingerprint,
) -> Result<(), LpmError> {
    let path = local_source_fingerprint_path(object_dir)?;
    lpm_common::write_file_atomic(&path, format!("{}\n", fingerprint.0)).map_err(|error| {
        LpmError::Store(format!(
            "failed to write virtual-store local-source fingerprint at {}: {error}",
            path.display()
        ))
    })
}

/// A stat-only fingerprint of the files a store copy of the folder at
/// `source_root` holds: the entries [`super::Store::populate_object_from_local_source`]
/// copies, each by name, kind, identity, size, mode and timestamps. Editing,
/// adding, removing or renaming any of them changes it; reading them doesn't.
///
/// `None` when this platform can't fingerprint a folder this way or the walk
/// fails. Callers treat that as a folder that may have changed.
pub fn local_source_fingerprint(source_root: &Path) -> Option<String> {
    compute_local_source_fingerprint(source_root)
        .ok()
        .flatten()
        .map(|fingerprint| fingerprint.0)
}

#[cfg(unix)]
pub(crate) fn compute_local_source_fingerprint(
    source_root: &Path,
) -> Result<Option<LocalSourceFingerprint>, LpmError> {
    let mut hasher = Sha256::new();
    hash_local_source_metadata(source_root, &mut hasher, 0)?;
    Ok(Some(LocalSourceFingerprint(format!(
        "sha256-{}",
        hex::encode(hasher.finalize())
    ))))
}

#[cfg(windows)]
pub(crate) fn compute_local_source_fingerprint(
    source_root: &Path,
) -> Result<Option<LocalSourceFingerprint>, LpmError> {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-local-source-win-v2\0");
    if !hash_local_source_metadata_windows(source_root, &mut hasher, 0)? {
        return Ok(None);
    }
    Ok(Some(LocalSourceFingerprint(format!(
        "sha256-{}",
        hex::encode(hasher.finalize())
    ))))
}

#[cfg(not(any(unix, windows)))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the Unix/Windows implementation, which walks the source"
)]
pub(crate) fn compute_local_source_fingerprint(
    _source_root: &Path,
) -> Result<Option<LocalSourceFingerprint>, LpmError> {
    Ok(None)
}

#[cfg(windows)]
fn hash_local_source_metadata_windows(
    source_dir: &Path,
    hasher: &mut Sha256,
    depth: usize,
) -> Result<bool, LpmError> {
    use std::os::windows::ffi::OsStrExt;

    if depth > MAX_LOCAL_SOURCE_OBJECT_DEPTH {
        return Err(LpmError::Store(format!(
            "virtual-store local-source object exceeds maximum walk depth ({MAX_LOCAL_SOURCE_OBJECT_DEPTH}) at {}",
            source_dir.display()
        )));
    }

    let entries = read_snapshot_entries(source_dir, |_, name| {
        is_excluded_local_source_entry_at(depth, name)
    })?;
    hasher.update(
        u64::try_from(entries.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    let mut source_path = source_dir.to_path_buf();
    for entry in entries {
        let name: Vec<u8> = entry
            .name
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect();
        hasher.update(u64::try_from(name.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(&name);
        source_path.push(&entry.name);
        let file_type = entry.metadata.file_type();
        // Match walk_local_source_object classification (std file_type treats
        // cloud/ProjFS reparse-point directories as directories, not links).
        if file_type.is_dir() {
            hasher.update(*b"d");
            if !hash_local_source_metadata_windows(&source_path, hasher, depth + 1)? {
                return Ok(false);
            }
            hasher.update(*b"E");
        } else if file_type.is_file() {
            hasher.update(*b"f");
            if !hash_windows_path_identity(hasher, &source_path, &entry.metadata, false) {
                return Ok(false);
            }
        } else if file_type.is_symlink() {
            hasher.update(*b"l");
            if !hash_windows_path_identity(hasher, &source_path, &entry.metadata, false) {
                return Ok(false);
            }
            let resolved = source_path
                .canonicalize()
                .unwrap_or_else(|_| source_path.clone());
            match std::fs::metadata(&resolved) {
                Ok(metadata) if metadata.is_file() => {
                    hasher.update(*b"f");
                    if !hash_windows_path_identity(hasher, &resolved, &metadata, true) {
                        return Ok(false);
                    }
                }
                _ => {
                    hasher.update(*b"l");
                    let target: Vec<u8> = resolved
                        .as_os_str()
                        .encode_wide()
                        .flat_map(u16::to_le_bytes)
                        .collect();
                    hasher.update(
                        u64::try_from(target.len())
                            .unwrap_or(u64::MAX)
                            .to_le_bytes(),
                    );
                    hasher.update(&target);
                }
            }
        } else {
            hasher.update(*b"o");
            if !hash_windows_path_identity(hasher, &source_path, &entry.metadata, false) {
                return Ok(false);
            }
        }
        source_path.pop();
    }
    Ok(true)
}

#[cfg(windows)]
fn hash_windows_path_identity(
    hasher: &mut Sha256,
    path: &Path,
    metadata: &std::fs::Metadata,
    follow_reparse: bool,
) -> bool {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN,
        FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM,
        FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileBasicInfo,
        GetFileInformationByHandle, GetFileInformationByHandleEx,
    };

    const STABLE_ATTR_MASK: u32 = FILE_ATTRIBUTE_READONLY
        | FILE_ATTRIBUTE_HIDDEN
        | FILE_ATTRIBUTE_SYSTEM
        | FILE_ATTRIBUTE_DIRECTORY
        | FILE_ATTRIBUTE_REPARSE_POINT;

    let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
    if !follow_reparse {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    let Ok(file) = std::fs::OpenOptions::new()
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(flags)
        .open(path)
    else {
        return false;
    };
    let handle = file.as_raw_handle();
    let mut handle_info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` comes from the open file above and `handle_info` is writable.
    if unsafe { GetFileInformationByHandle(handle, &mut handle_info) } == 0 {
        return false;
    }
    let mut basic_info = FILE_BASIC_INFO::default();
    // SAFETY: `handle` is live and `basic_info` is writable storage of `FILE_BASIC_INFO`.
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            std::ptr::addr_of_mut!(basic_info).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    } == 0
    {
        return false;
    }
    let file_index =
        (u64::from(handle_info.nFileIndexHigh) << 32) | u64::from(handle_info.nFileIndexLow);
    let file_size =
        (u64::from(handle_info.nFileSizeHigh) << 32) | u64::from(handle_info.nFileSizeLow);
    let stable_attrs = metadata.file_attributes() & STABLE_ATTR_MASK;

    hasher.update(handle_info.dwVolumeSerialNumber.to_le_bytes());
    hasher.update(file_index.to_le_bytes());
    hasher.update(file_size.to_le_bytes());
    hasher.update(stable_attrs.to_le_bytes());
    hasher.update(basic_info.CreationTime.to_le_bytes());
    hasher.update(basic_info.LastWriteTime.to_le_bytes());
    hasher.update(basic_info.ChangeTime.to_le_bytes());
    true
}

#[cfg(unix)]
fn hash_local_source_metadata(
    source_dir: &Path,
    hasher: &mut Sha256,
    depth: usize,
) -> Result<(), LpmError> {
    use std::os::unix::ffi::OsStrExt;

    if depth > MAX_LOCAL_SOURCE_OBJECT_DEPTH {
        return Err(LpmError::Store(format!(
            "virtual-store local-source object exceeds maximum walk depth ({MAX_LOCAL_SOURCE_OBJECT_DEPTH}) at {}",
            source_dir.display()
        )));
    }

    let entries = read_snapshot_entries(source_dir, |_, name| {
        is_excluded_local_source_entry_at(depth, name)
    })?;
    hasher.update(
        u64::try_from(entries.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    let mut source_path = source_dir.to_path_buf();
    for entry in entries {
        let name = entry.name.as_bytes();
        hasher.update(u64::try_from(name.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(name);
        source_path.push(&entry.name);
        let file_type = entry.metadata.file_type();
        if file_type.is_dir() {
            hasher.update(*b"d");
            hash_local_source_metadata(&source_path, hasher, depth + 1)?;
            hasher.update(*b"E");
        } else if file_type.is_file() {
            hasher.update(*b"f");
            hash_unix_file_metadata(hasher, &entry.metadata);
        } else if file_type.is_symlink() {
            hasher.update(*b"l");
            hash_unix_file_metadata(hasher, &entry.metadata);
            let resolved = source_path
                .canonicalize()
                .unwrap_or_else(|_| source_path.clone());
            match std::fs::metadata(&resolved) {
                Ok(metadata) if metadata.is_file() => {
                    hasher.update(*b"f");
                    hash_unix_file_metadata(hasher, &metadata);
                }
                _ => {
                    hasher.update(*b"l");
                    let target = resolved.as_os_str().as_bytes();
                    hasher.update(
                        u64::try_from(target.len())
                            .unwrap_or(u64::MAX)
                            .to_le_bytes(),
                    );
                    hasher.update(target);
                }
            }
        } else {
            hasher.update(*b"o");
            hash_unix_file_metadata(hasher, &entry.metadata);
        }
        source_path.pop();
    }
    Ok(())
}

#[cfg(unix)]
fn hash_unix_file_metadata(hasher: &mut Sha256, metadata: &std::fs::Metadata) {
    use std::os::unix::fs::MetadataExt;

    hasher.update(metadata.dev().to_le_bytes());
    hasher.update(metadata.ino().to_le_bytes());
    hasher.update(metadata.size().to_le_bytes());
    hasher.update(metadata.mode().to_le_bytes());
    hasher.update(metadata.mtime().to_le_bytes());
    hasher.update(metadata.mtime_nsec().to_le_bytes());
    hasher.update(metadata.ctime().to_le_bytes());
    hasher.update(metadata.ctime_nsec().to_le_bytes());
}

fn is_complete_local_source_object_dir(dir: &Path) -> bool {
    is_complete_object_dir(dir) && has_local_source_sentinel(dir)
}

fn write_local_source_sentinel(object_dir: &Path) -> Result<(), LpmError> {
    let path = local_source_sentinel_path(object_dir)?;
    if let Some(parent) = path.parent() {
        ensure_store_tier_dir_locked(parent).map_err(|e| {
            LpmError::Store(format!(
                "failed to create virtual-store local-source metadata dir at {}: {e}",
                parent.display()
            ))
        })?;
    }
    // Only its presence counts; a path here would name this machine's
    // directories in a store a deploy output commits.
    std::fs::write(&path, b"").map_err(|e| {
        LpmError::Store(format!(
            "failed to write virtual-store local-source sentinel at {}: {e}",
            path.display()
        ))
    })
}

pub(crate) fn replace_local_source_object(
    tmp_dir: &Path,
    object_dir: &Path,
) -> Result<(), LpmError> {
    if !object_dir.exists() {
        return finish_local_source_object_rename(tmp_dir, object_dir);
    }

    // An unchanged source tree produces a byte-identical snapshot.
    // Keeping the published object avoids the backup/replace rename
    // window, which a concurrent reader (validation or linking in a
    // sibling install) could otherwise observe as a mixed tree.
    if existing_snapshot_matches_replacement(tmp_dir, object_dir) {
        let _ = std::fs::remove_dir_all(tmp_dir);
        write_local_source_sentinel(object_dir)?;
        return Ok(());
    }

    write_local_source_sentinel(object_dir)?;

    let backup_dir = tmp_sibling(object_dir);
    if backup_dir.exists() {
        let _ = std::fs::remove_dir_all(&backup_dir);
    }

    match std::fs::rename(object_dir, &backup_dir) {
        Ok(()) => {}
        Err(_) if !object_dir.exists() => {
            return finish_local_source_object_rename(tmp_dir, object_dir);
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(tmp_dir);
            return Err(LpmError::Store(format!(
                "failed to move previous virtual-store local-source object at {} aside: {e}",
                object_dir.display()
            )));
        }
    }

    match std::fs::rename(tmp_dir, object_dir) {
        Ok(()) => {
            if let Err(e) = std::fs::remove_dir_all(&backup_dir) {
                tracing::warn!(
                    target = %backup_dir.display(),
                    "virtual-store local-source object: failed to remove replaced object backup: {e}"
                );
            }
            Ok(())
        }
        Err(e) if is_complete_local_source_object_dir(object_dir) => {
            let _ = std::fs::remove_dir_all(tmp_dir);
            let _ = std::fs::remove_dir_all(&backup_dir);
            tracing::debug!(
                target = %object_dir.display(),
                "virtual-store local-source object: concurrent refresh completed first: {e}"
            );
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(tmp_dir);
            if !object_dir.exists() {
                let _ = std::fs::rename(&backup_dir, object_dir);
            } else {
                let _ = std::fs::remove_dir_all(&backup_dir);
            }
            Err(LpmError::Store(format!(
                "failed to atomically refresh virtual-store local-source object at {}: {e}",
                object_dir.display()
            )))
        }
    }
}

fn existing_snapshot_matches_replacement(tmp_dir: &Path, object_dir: &Path) -> bool {
    if !is_complete_local_source_object_dir(object_dir) {
        return false;
    }
    let content_integrity = |dir: &Path| {
        std::fs::read_to_string(dir.join(OBJECT_INTEGRITY_FILENAME))
            .map(|raw| raw.trim().to_owned())
            .ok()
    };
    match (content_integrity(tmp_dir), content_integrity(object_dir)) {
        (Some(fresh), Some(existing)) => fresh == existing,
        _ => false,
    }
}

fn finish_local_source_object_rename(tmp_dir: &Path, object_dir: &Path) -> Result<(), LpmError> {
    write_local_source_sentinel(object_dir)?;
    match std::fs::rename(tmp_dir, object_dir) {
        Ok(()) => Ok(()),
        Err(_) if is_complete_local_source_object_dir(object_dir) => {
            let _ = std::fs::remove_dir_all(tmp_dir);
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(tmp_dir);
            remove_object_metadata_dir_best_effort(object_dir);
            Err(LpmError::Store(format!(
                "failed to atomically install virtual-store local-source object: {e}"
            )))
        }
    }
}

const MAX_LOCAL_SOURCE_OBJECT_DEPTH: usize = 256;

/// Whether a store copy of a local folder leaves out the entry `name`,
/// `depth` directories below the folder: besides what
/// [`is_excluded_local_source_entry`] leaves out everywhere, a name in the
/// folder itself that the store uses for an object's metadata, which the
/// copy must never take from the folder (nor write through, if it is a link).
#[inline]
fn is_excluded_local_source_entry_at(depth: usize, name: &OsStr) -> bool {
    is_excluded_local_source_entry(name)
        || (depth == 0 && is_object_metadata_sidecar_file_name(name))
}

#[inline]
fn is_excluded_local_source_entry(name: &OsStr) -> bool {
    name == "node_modules"
        || name == ".git"
        // LPM updates these VCS sidecars during installs; including them makes
        // recursive workspace package snapshots invalidate themselves.
        || name == ".gitignore"
        || name == ".gitattributes"
        || name == ".lpm"
        || name == "lpm.lock"
        || name == "lpm.lockb"
        || name
            .to_str()
            .is_some_and(lpm_common::atomic_write::is_atomic_temp_name)
}

pub(crate) fn local_source_snapshot_matches(
    source_root: &Path,
    object_root: &Path,
) -> Result<bool, LpmError> {
    if !is_complete_local_source_object_dir(object_root) {
        return Ok(false);
    }
    local_source_snapshot_dirs_match(source_root, source_root, object_root, object_root, 0)
}

fn local_source_snapshot_dirs_match(
    source_root: &Path,
    source_dir: &Path,
    object_dir: &Path,
    object_root: &Path,
    depth: usize,
) -> Result<bool, LpmError> {
    if depth > MAX_LOCAL_SOURCE_OBJECT_DEPTH {
        return Err(LpmError::Store(format!(
            "virtual-store local-source object exceeds maximum walk depth ({MAX_LOCAL_SOURCE_OBJECT_DEPTH}) at {}",
            source_dir.display()
        )));
    }

    let source_entries = read_snapshot_entries(source_dir, |_, name| {
        is_excluded_local_source_entry_at(depth, name)
    })?;
    let object_entries = read_snapshot_entries(object_dir, |dir, name| {
        is_object_metadata_sidecar_name(object_root, dir, name)
    })?;
    if source_entries.len() != object_entries.len() {
        return Ok(false);
    }

    let mut source_path = source_dir.to_path_buf();
    let mut object_path = object_dir.to_path_buf();
    for (source, object) in source_entries.iter().zip(&object_entries) {
        if source.name != object.name {
            return Ok(false);
        }
        source_path.push(&source.name);
        object_path.push(&object.name);

        let source_type = source.metadata.file_type();
        let object_type = object.metadata.file_type();
        let matches = if source_type.is_dir() {
            object_type.is_dir()
                && local_source_snapshot_dirs_match(
                    source_root,
                    &source_path,
                    &object_path,
                    object_root,
                    depth + 1,
                )?
        } else if source_type.is_file() {
            object_type.is_file()
                && regular_files_match(
                    &source_path,
                    &source.metadata,
                    &object_path,
                    &object.metadata,
                )?
        } else if source_type.is_symlink() {
            symlink_snapshot_entry_matches(
                source_root,
                &source_path,
                &object_path,
                &object.metadata,
            )?
        } else {
            false
        };

        source_path.pop();
        object_path.pop();
        if !matches {
            return Ok(false);
        }
    }
    Ok(true)
}

struct SnapshotEntry {
    name: OsString,
    metadata: std::fs::Metadata,
}

fn read_snapshot_entries(
    dir: &Path,
    exclude: impl Fn(&Path, &OsStr) -> bool,
) -> Result<Vec<SnapshotEntry>, LpmError> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|error| {
        LpmError::Store(format!(
            "failed to read local-source snapshot directory {}: {error}",
            dir.display()
        ))
    })? {
        let entry = entry.map_err(|error| {
            LpmError::Store(format!(
                "failed to enumerate local-source snapshot entry: {error}"
            ))
        })?;
        let name = entry.file_name();
        if exclude(dir, &name) {
            continue;
        }
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            LpmError::Store(format!(
                "failed to inspect local-source snapshot entry {}: {error}",
                path.display()
            ))
        })?;
        entries.push(SnapshotEntry { name, metadata });
    }
    entries.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    Ok(entries)
}

fn symlink_snapshot_entry_matches(
    source_root: &Path,
    source_path: &Path,
    object_path: &Path,
    object_metadata: &std::fs::Metadata,
) -> Result<bool, LpmError> {
    match local_source_symlink(source_root, source_path) {
        LocalSourceSymlink::File(target) => {
            if !object_metadata.file_type().is_file() {
                return Ok(false);
            }
            let Ok(source_metadata) = std::fs::metadata(&target) else {
                return Ok(false);
            };
            regular_files_match(&target, &source_metadata, object_path, object_metadata)
        }
        LocalSourceSymlink::Link(target) if object_metadata.file_type().is_symlink() => {
            std::fs::read_link(object_path)
                .map(|recorded| recorded == target)
                .map_err(|error| {
                    LpmError::Store(format!(
                        "failed to inspect local-source snapshot symlink {}: {error}",
                        object_path.display()
                    ))
                })
        }
        LocalSourceSymlink::Link(_) => Ok(false),
    }
}

/// How a store copy of a local folder holds one of the folder's symlinks.
enum LocalSourceSymlink {
    /// A link to a file inside the folder: the copy holds the file itself,
    /// so Node keeps the module's real path inside the copy.
    File(PathBuf),
    /// Any other link: the copy holds a link to the same place. A link out
    /// of the folder is never read through, so the copy takes nothing from
    /// outside the folder; a dangling one keeps its own target rather than
    /// pointing back at the folder's link.
    Link(PathBuf),
}

fn local_source_symlink(source_root: &Path, link: &Path) -> LocalSourceSymlink {
    match link.canonicalize() {
        Ok(target) if target.starts_with(source_root) && target.is_file() => {
            LocalSourceSymlink::File(target)
        }
        Ok(target) => LocalSourceSymlink::Link(target),
        Err(_) => {
            let raw = std::fs::read_link(link).unwrap_or_default();
            let target = if raw.is_absolute() {
                raw
            } else {
                link.parent()
                    .map_or_else(|| raw.clone(), |parent| lexically_joined(parent, &raw))
            };
            LocalSourceSymlink::Link(target)
        }
    }
}

/// `base` joined with `relative`, `..` and `.` components folded away
/// without touching the file system (the path need not exist).
fn lexically_joined(base: &Path, relative: &Path) -> PathBuf {
    let mut joined = base.to_path_buf();
    for component in relative.components() {
        match component {
            std::path::Component::ParentDir => {
                joined.pop();
            }
            std::path::Component::CurDir => {}
            other => joined.push(other),
        }
    }
    joined
}

fn regular_files_match(
    source_path: &Path,
    source_metadata: &std::fs::Metadata,
    object_path: &Path,
    object_metadata: &std::fs::Metadata,
) -> Result<bool, LpmError> {
    if !regular_file_metadata_matches(source_metadata, object_metadata) {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        if source_metadata.dev() == object_metadata.dev()
            && source_metadata.ino() == object_metadata.ino()
        {
            return Ok(true);
        }
    }

    let mut source = std::fs::File::open(source_path).map_err(|error| {
        LpmError::Store(format!(
            "failed to read local source file {}: {error}",
            source_path.display()
        ))
    })?;
    let mut object = std::fs::File::open(object_path).map_err(|error| {
        LpmError::Store(format!(
            "failed to read local-source snapshot file {}: {error}",
            object_path.display()
        ))
    })?;
    let mut source_buffer = [0u8; 8192];
    let mut object_buffer = [0u8; 8192];
    loop {
        let source_read = source.read(&mut source_buffer).map_err(|error| {
            LpmError::Store(format!(
                "failed to read local source file {}: {error}",
                source_path.display()
            ))
        })?;
        let object_read = object.read(&mut object_buffer).map_err(|error| {
            LpmError::Store(format!(
                "failed to read local-source snapshot file {}: {error}",
                object_path.display()
            ))
        })?;
        if source_read != object_read
            || source_buffer[..source_read] != object_buffer[..object_read]
        {
            return Ok(false);
        }
        if source_read == 0 {
            break;
        }
    }

    let source_after = source.metadata().map_err(|error| {
        LpmError::Store(format!(
            "failed to recheck local source file {}: {error}",
            source_path.display()
        ))
    })?;
    let object_after = object.metadata().map_err(|error| {
        LpmError::Store(format!(
            "failed to recheck local-source snapshot file {}: {error}",
            object_path.display()
        ))
    })?;
    Ok(metadata_unchanged(source_metadata, &source_after)
        && metadata_unchanged(object_metadata, &object_after))
}

fn regular_file_metadata_matches(
    source_metadata: &std::fs::Metadata,
    object_metadata: &std::fs::Metadata,
) -> bool {
    if source_metadata.len() != object_metadata.len() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        source_metadata.permissions().mode() & 0o7777
            == object_metadata.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        source_metadata.permissions().readonly() == object_metadata.permissions().readonly()
    }
}

fn metadata_unchanged(before: &std::fs::Metadata, after: &std::fs::Metadata) -> bool {
    if before.len() != after.len()
        || before.permissions().readonly() != after.permissions().readonly()
        || before.modified().ok() != after.modified().ok()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.mode() == after.mode()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub(crate) fn populate_local_source_object_into(
    source_root: &Path,
    tmp_dir: &Path,
    sri: &str,
    security_analysis_policy: SecurityAnalysisPolicy,
) -> Result<(), LpmError> {
    walk_local_source_object(source_root, source_root, tmp_dir, 0)?;
    if security_analysis_policy.is_enabled() {
        let analysis = lpm_security::behavioral::analyze_package(tmp_dir);
        if let Err(e) = lpm_security::behavioral::write_cached_analysis_atomic(tmp_dir, &analysis) {
            tracing::warn!(
                "virtual-store local-source object: failed to write .lpm-security.json: {e}"
            );
        }
    }

    write_tree_object_integrity(tmp_dir)?;
    lpm_common::write_file_atomic(&tmp_dir.join(".integrity"), sri).map_err(|e| {
        LpmError::Store(format!(
            "failed to write virtual-store local-source .integrity at {}: {e}",
            tmp_dir.display()
        ))
    })?;
    Ok(())
}

fn walk_local_source_object(
    source_root: &Path,
    src: &Path,
    dst: &Path,
    depth: usize,
) -> Result<(), LpmError> {
    if depth > MAX_LOCAL_SOURCE_OBJECT_DEPTH {
        return Err(LpmError::Store(format!(
            "virtual-store local-source object exceeds maximum walk depth ({MAX_LOCAL_SOURCE_OBJECT_DEPTH}) at {}",
            src.display()
        )));
    }
    std::fs::create_dir_all(dst).map_err(|e| {
        LpmError::Store(format!(
            "failed to create virtual-store local-source object dir at {}: {e}",
            dst.display()
        ))
    })?;

    for entry in std::fs::read_dir(src).map_err(|e| {
        LpmError::Store(format!(
            "failed to read local source directory {}: {e}",
            src.display()
        ))
    })? {
        let entry = entry
            .map_err(|e| LpmError::Store(format!("failed to enumerate local source entry: {e}")))?;
        let name = entry.file_name();
        if is_excluded_local_source_entry_at(depth, &name) {
            continue;
        }

        let entry_src = entry.path();
        let entry_dst = dst.join(&name);
        let metadata = std::fs::symlink_metadata(&entry_src).map_err(|e| {
            LpmError::Store(format!(
                "failed to stat local source entry {}: {e}",
                entry_src.display()
            ))
        })?;
        let ft = metadata.file_type();
        if ft.is_dir() {
            walk_local_source_object(source_root, &entry_src, &entry_dst, depth + 1)?;
        } else if ft.is_file() {
            materialize_local_source_file(&entry_src, &entry_dst)?;
        } else if ft.is_symlink() {
            match local_source_symlink(source_root, &entry_src) {
                LocalSourceSymlink::File(target) => {
                    materialize_local_source_file(&target, &entry_dst)?;
                }
                LocalSourceSymlink::Link(target) => {
                    create_fs_symlink(&target, &entry_dst).map_err(|e| {
                        LpmError::Store(format!(
                            "failed to stage virtual-store local-source symlink {} → {}: {e}",
                            entry_dst.display(),
                            target.display()
                        ))
                    })?;
                }
            }
        }
    }

    Ok(())
}

fn materialize_local_source_file(src: &Path, dst: &Path) -> Result<(), LpmError> {
    #[cfg(target_os = "linux")]
    {
        super::fs_util::linux_copy::copy_file(src, dst)
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::copy(src, dst).map_err(|copy_err| {
            LpmError::Store(format!(
                "failed to copy virtual-store local-source file {} → {}: {copy_err}",
                src.display(),
                dst.display()
            ))
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{is_excluded_local_source_entry, local_source_fingerprint};
    use std::ffi::OsStr;

    #[test]
    fn atomic_write_temporary_files_are_excluded_from_local_source_snapshots() {
        assert!(is_excluded_local_source_entry(OsStr::new(
            ".lpm-0123456789abcdef"
        )));
    }

    #[cfg(any(unix, windows))]
    fn folder_with_files() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"a"}"#).unwrap();
        std::fs::create_dir(dir.path().join("lib")).unwrap();
        std::fs::write(dir.path().join("lib/index.js"), "one").unwrap();
        dir
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn local_source_fingerprint_is_stable_while_the_folder_is_unchanged() {
        let dir = folder_with_files();
        let first = local_source_fingerprint(dir.path()).expect("fingerprint");
        let _ = std::fs::read(dir.path().join("lib/index.js")).unwrap();
        assert_eq!(local_source_fingerprint(dir.path()), Some(first));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn local_source_fingerprint_changes_when_a_nested_file_is_edited_added_or_removed() {
        let dir = folder_with_files();
        let initial = local_source_fingerprint(dir.path()).unwrap();
        std::fs::write(dir.path().join("lib/index.js"), "two!").unwrap();
        let edited = local_source_fingerprint(dir.path()).unwrap();
        assert_ne!(edited, initial);
        std::fs::write(dir.path().join("lib/extra.js"), "").unwrap();
        let added = local_source_fingerprint(dir.path()).unwrap();
        assert_ne!(added, edited);
        std::fs::remove_file(dir.path().join("lib/extra.js")).unwrap();
        assert_ne!(local_source_fingerprint(dir.path()).unwrap(), added);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn local_source_fingerprint_ignores_what_a_store_copy_leaves_out() {
        let dir = folder_with_files();
        let initial = local_source_fingerprint(dir.path()).unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules/dep")).unwrap();
        std::fs::write(dir.path().join("node_modules/dep/index.js"), "").unwrap();
        std::fs::create_dir(dir.path().join(".lpm")).unwrap();
        std::fs::write(dir.path().join(".lpm/install-hash"), "").unwrap();
        std::fs::write(dir.path().join("lpm.lock"), "").unwrap();
        assert_eq!(local_source_fingerprint(dir.path()), Some(initial));
    }

    #[test]
    fn local_source_fingerprint_of_a_missing_folder_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(local_source_fingerprint(&dir.path().join("missing")), None);
    }
}
