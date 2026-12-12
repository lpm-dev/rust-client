use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::SecurityAnalysisPolicy;
use lpm_common::LpmError;
#[cfg(any(unix, windows))]
use sha2::{Digest, Sha256};

use super::fs_util::{create_fs_symlink, ensure_store_tier_dir_locked, tmp_sibling};
use super::integrity::{
    OBJECT_INTEGRITY_FILENAME, TREE_SNAPSHOT_FILENAME, has_local_source_sentinel,
    is_complete_object_dir, local_source_sentinel_path, remove_object_metadata_dir_best_effort,
    write_tree_object_integrity,
};
use super::object_record::name_may_fold_to_another;
use super::tree_hash::{is_object_metadata_name_ignoring_case, is_object_metadata_sidecar_name};

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod confined;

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

/// The fingerprint of the files the local-source object at `object_dir` was
/// made from, as it recorded it.
pub(crate) fn stored_local_source_fingerprint(object_dir: &Path) -> Option<String> {
    let path = local_source_fingerprint_path(object_dir).ok()?;
    std::fs::read_to_string(path)
        .ok()
        .map(|stored| stored.trim().to_owned())
        .filter(|stored| !stored.is_empty())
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

// The representation a fingerprint describes is part of it: a copy made
// before links out of the folder were kept as links, or before root entries
// the volume folds to a store name were left out, must not pass for one made
// after, so its fingerprint (in a store object or an install record) never
// matches a current one.
#[cfg(unix)]
pub(crate) fn compute_local_source_fingerprint(
    source_root: &Path,
) -> Result<Option<LocalSourceFingerprint>, LpmError> {
    use std::os::unix::fs::MetadataExt;

    let mut hasher = Sha256::new();
    hasher.update(b"lpm-local-source-unix-v3\0");
    let root = std::fs::metadata(source_root).map_err(|error| {
        LpmError::Store(format!(
            "failed to inspect local source {}: {error}",
            source_root.display()
        ))
    })?;
    hasher.update(root.dev().to_le_bytes());
    hasher.update(root.ino().to_le_bytes());
    hash_local_source_metadata(source_root, source_root, &mut hasher, 0)?;
    Ok(Some(LocalSourceFingerprint(format!(
        "unix-v3-sha256-{}",
        hex::encode(hasher.finalize())
    ))))
}

#[cfg(windows)]
pub(crate) fn compute_local_source_fingerprint(
    source_root: &Path,
) -> Result<Option<LocalSourceFingerprint>, LpmError> {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-local-source-win-v4\0");
    if !hash_local_source_metadata_windows(source_root, source_root, &mut hasher, 0)? {
        return Ok(None);
    }
    Ok(Some(LocalSourceFingerprint(format!(
        "windows-v4-sha256-{}",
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
    source_root: &Path,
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

    let entries = read_snapshot_entries(source_dir, |dir, name| {
        is_excluded_local_source_entry_at(dir, depth, name)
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
            // A directory moved away and back keeps its files' identities but
            // not its own change time.
            if !hash_windows_path_identity(hasher, &source_path, &entry.metadata, false)
                || !hash_local_source_metadata_windows(
                    source_root,
                    &source_path,
                    hasher,
                    depth + 1,
                )?
            {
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
            let wide = |path: &Path| -> Vec<u8> {
                path.as_os_str()
                    .encode_wide()
                    .flat_map(u16::to_le_bytes)
                    .collect()
            };
            match local_source_symlink(source_root, &source_path)? {
                LocalSourceSymlink::File(target) => {
                    let Ok(metadata) = std::fs::metadata(&target) else {
                        return Ok(false);
                    };
                    hasher.update(*b"f");
                    if !hash_windows_path_identity(hasher, &target, &metadata, true) {
                        return Ok(false);
                    }
                }
                LocalSourceSymlink::Dir { relative, .. } => {
                    hasher.update(*b"r");
                    hash_length_prefixed(hasher, &wide(&relative));
                }
                LocalSourceSymlink::Link(target) => {
                    hasher.update(*b"l");
                    hash_length_prefixed(hasher, &wide(&target));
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

#[cfg(any(unix, windows))]
fn hash_length_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(bytes);
}

#[cfg(unix)]
fn hash_local_source_metadata(
    source_root: &Path,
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

    let entries = read_snapshot_entries(source_dir, |dir, name| {
        is_excluded_local_source_entry_at(dir, depth, name)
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
            // A directory moved away and back keeps its files' identities but
            // not its own change time.
            hash_unix_file_metadata(hasher, &entry.metadata);
            hash_local_source_metadata(source_root, &source_path, hasher, depth + 1)?;
            hasher.update(*b"E");
        } else if file_type.is_file() {
            hasher.update(*b"f");
            hash_unix_file_metadata(hasher, &entry.metadata);
        } else if file_type.is_symlink() {
            hasher.update(*b"l");
            hash_unix_file_metadata(hasher, &entry.metadata);
            // Hashed as a copy holds the link, so nothing outside the folder
            // is ever inspected.
            match local_source_symlink(source_root, &source_path)? {
                LocalSourceSymlink::File(target) => match std::fs::metadata(&target) {
                    Ok(metadata) => {
                        hasher.update(*b"f");
                        hash_unix_file_metadata(hasher, &metadata);
                    }
                    Err(_) => {
                        hasher.update(*b"l");
                        hash_length_prefixed(hasher, target.as_os_str().as_bytes());
                    }
                },
                LocalSourceSymlink::Dir { relative, .. } => {
                    hasher.update(*b"r");
                    hash_length_prefixed(hasher, relative.as_os_str().as_bytes());
                }
                LocalSourceSymlink::Link(target) => {
                    hasher.update(*b"l");
                    hash_length_prefixed(hasher, target.as_os_str().as_bytes());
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

/// Whether a store copy of a local folder leaves out the entry `name` in
/// `dir`, `depth` directories below the folder: besides what
/// [`is_excluded_local_source_entry`] leaves out everywhere, a name in the
/// folder itself that the store uses for an object's metadata, in any
/// letter case or in a spelling the folder's volume resolves to it, which
/// the copy must never take from the folder (nor write through, if it is a
/// link).
#[inline]
fn is_excluded_local_source_entry_at(dir: &Path, depth: usize, name: &OsStr) -> bool {
    is_excluded_local_source_entry(name)
        || (depth == 0
            && (is_object_metadata_name_ignoring_case(name) || folds_to_object_metadata(dir, name)))
}

/// Names the store opens in an object's root.
const OBJECT_METADATA_FILE_NAMES: [&str; 4] = [
    ".integrity",
    ".lpm-security.json",
    OBJECT_INTEGRITY_FILENAME,
    TREE_SNAPSHOT_FILENAME,
];

/// Whether the volume holding `dir` resolves `name` to the same entry as a
/// store metadata name: a spelling lowercasing misses, such as
/// `.lpm-ſecurity.json` on APFS or `.lpm-security.json.` on Windows.
fn folds_to_object_metadata(dir: &Path, name: &OsStr) -> bool {
    if !name_may_fold_to_another(name) {
        return false;
    }
    let Some(entry) = entry_identity(&dir.join(name)) else {
        return false;
    };
    OBJECT_METADATA_FILE_NAMES
        .iter()
        .any(|store_name| entry_identity(&dir.join(store_name)) == Some(entry))
}

#[cfg(unix)]
fn entry_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::symlink_metadata(path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

#[cfg(not(unix))]
fn entry_identity(path: &Path) -> Option<lpm_common::FileIdentity> {
    let file = lpm_common::open_nofollow(path).ok()?;
    lpm_common::FileIdentity::from_open_file(&file).ok()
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

    let source_entries = read_snapshot_entries(source_dir, |dir, name| {
        is_excluded_local_source_entry_at(dir, depth, name)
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
    let recorded_link = || {
        std::fs::read_link(object_path).map_err(|error| {
            LpmError::Store(format!(
                "failed to inspect local-source snapshot symlink {}: {error}",
                object_path.display()
            ))
        })
    };
    match local_source_symlink(source_root, source_path)? {
        LocalSourceSymlink::File(target) => {
            if !object_metadata.file_type().is_file() {
                return Ok(false);
            }
            let Ok(source_metadata) = std::fs::metadata(&target) else {
                return Ok(false);
            };
            regular_files_match(&target, &source_metadata, object_path, object_metadata)
        }
        LocalSourceSymlink::Dir { relative, target } => {
            if !object_metadata.file_type().is_symlink() {
                return Ok(false);
            }
            let recorded = recorded_link()?;
            // Windows without the right to create symbolic links keeps the
            // directory link absolute (see `stage_local_source_dir_link`).
            Ok(recorded == relative || (cfg!(windows) && recorded == target))
        }
        LocalSourceSymlink::Link(target) if object_metadata.file_type().is_symlink() => {
            Ok(recorded_link()? == target)
        }
        LocalSourceSymlink::Link(_) => Ok(false),
    }
}

/// How a store copy of a local folder holds one of the folder's symlinks.
enum LocalSourceSymlink {
    /// A link to a file inside the folder: the copy holds the file itself,
    /// so Node keeps the module's real path inside the copy.
    File(PathBuf),
    /// A link to a directory the copy holds: the copy links to its own copy
    /// of that directory, by `relative` from the link's directory (`target`
    /// is the folder's directory it names).
    Dir { relative: PathBuf, target: PathBuf },
    /// Any other link: the copy holds a link to the same place. A link out
    /// of the folder is never read through, so the copy takes nothing from
    /// outside the folder; a dangling one keeps the path the folder's link
    /// names, from that link's directory.
    Link(PathBuf),
}

fn local_source_symlink(source_root: &Path, link: &Path) -> Result<LocalSourceSymlink, LpmError> {
    let raw = std::fs::read_link(link).map_err(|error| {
        LpmError::Store(format!(
            "failed to read local source link {}: {error}",
            link.display()
        ))
    })?;
    Ok(classify_local_source_symlink(source_root, link, raw))
}

/// How a copy holds the link at `link` in the folder at `source_root` (a
/// canonical path, as `link`'s directory is), which points to `raw`.
fn classify_local_source_symlink(
    source_root: &Path,
    link: &Path,
    raw: PathBuf,
) -> LocalSourceSymlink {
    let Ok(target) = link.canonicalize() else {
        // Dangling. Joined without folding `..`: past a directory link,
        // `link/../x` is not `x` beside the link.
        let target = match link.parent() {
            Some(parent) if raw.is_relative() => parent.join(raw),
            _ => raw,
        };
        return LocalSourceSymlink::Link(target);
    };
    let Ok(inside) = target.strip_prefix(source_root) else {
        return LocalSourceSymlink::Link(target);
    };
    if target.is_file() {
        return LocalSourceSymlink::File(target);
    }
    let copied = inside
        .components()
        .enumerate()
        .all(|(depth, component)| match component {
            std::path::Component::Normal(name) => {
                !is_excluded_local_source_entry_at(source_root, depth, name)
            }
            _ => false,
        });
    match link.parent() {
        Some(parent) if copied && target.is_dir() => LocalSourceSymlink::Dir {
            relative: relative_path(parent, &target),
            target,
        },
        _ => LocalSourceSymlink::Link(target),
    }
}

/// The path from the directory `from` to `to`, both absolute and free of
/// links, `.` and `..`.
fn relative_path(from: &Path, to: &Path) -> PathBuf {
    let from: Vec<_> = from.components().collect();
    let to: Vec<_> = to.components().collect();
    let shared = from
        .iter()
        .zip(&to)
        .take_while(|(left, right)| left == right)
        .count();
    let mut relative: PathBuf =
        std::iter::repeat_n(std::path::Component::ParentDir, from.len() - shared)
            .chain(to[shared..].iter().copied())
            .collect();
    if relative.as_os_str().is_empty() {
        relative.push(".");
    }
    relative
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
    walk_local_source_object(source_root, tmp_dir)?;
    remove_copies_resolving_to_object_metadata(tmp_dir)?;
    if security_analysis_policy.is_enabled() {
        let analysis = lpm_security::behavioral::analyze_package(tmp_dir);
        if let Err(e) =
            lpm_security::behavioral::write_cached_analysis_atomic(tmp_dir, &analysis, sri)
        {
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

fn check_local_source_walk_depth(depth: usize, dir: &Path) -> Result<(), LpmError> {
    if depth > MAX_LOCAL_SOURCE_OBJECT_DEPTH {
        return Err(LpmError::Store(format!(
            "virtual-store local-source object exceeds maximum walk depth ({MAX_LOCAL_SOURCE_OBJECT_DEPTH}) at {}",
            dir.display()
        )));
    }
    Ok(())
}

fn create_local_source_object_dir(dir: &Path) -> Result<(), LpmError> {
    std::fs::create_dir_all(dir).map_err(|e| {
        LpmError::Store(format!(
            "failed to create virtual-store local-source object dir at {}: {e}",
            dir.display()
        ))
    })
}

fn changed_while_copied(path: &Path, error: &std::io::Error) -> LpmError {
    LpmError::Store(format!(
        "failed to read {} from a local folder being copied (did it change meanwhile?): {error}",
        path.display()
    ))
}

fn stage_local_source_link(target: &Path, link: &Path) -> Result<(), LpmError> {
    create_fs_symlink(target, link).map_err(|e| {
        LpmError::Store(format!(
            "failed to stage virtual-store local-source symlink {} → {}: {e}",
            link.display(),
            target.display()
        ))
    })
}

/// Stages the copy's link to its own copy of the folder's directory
/// `target`, by `relative`.
fn stage_local_source_dir_link(
    relative: &Path,
    target: &Path,
    link: &Path,
) -> Result<(), LpmError> {
    #[cfg(windows)]
    {
        // A junction (what Windows falls back to without the right to create
        // symbolic links) can't be relative; the copy then links to the
        // folder's directory, as copies did before.
        if std::os::windows::fs::symlink_dir(relative, link).is_ok() {
            return Ok(());
        }
        stage_local_source_link(target, link)
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        stage_local_source_link(relative, link)
    }
}

/// Removes any copied entry that a store metadata name now resolves to. The
/// walk leaves out the names the folder's volume folds to a store name, but
/// the store's volume can fold a spelling the folder's keeps apart.
fn remove_copies_resolving_to_object_metadata(tmp_dir: &Path) -> Result<(), LpmError> {
    for name in OBJECT_METADATA_FILE_NAMES {
        let path = tmp_dir.join(name);
        let removed = match remove_copied_entry(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            removed => removed,
        };
        removed.map_err(|error| {
            LpmError::Store(format!(
                "failed to remove {} from local-source object: {error}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

fn remove_copied_entry(path: &Path) -> std::io::Result<()> {
    match lpm_common::remove_path_entry(path) {
        // The copy keeps a file's read-only attribute, which stops Windows
        // from deleting it.
        #[cfg(windows)]
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            clear_read_only(path)?;
            lpm_common::remove_path_entry(path)
        }
        removed => removed,
    }
}

#[cfg(windows)]
fn clear_read_only(path: &Path) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if lpm_common::is_symlink_or_junction(&metadata) {
        return Ok(());
    }
    if metadata.is_dir() {
        for entry in std::fs::read_dir(path)? {
            clear_read_only(&entry?.path())?;
        }
    }
    let mut permissions = metadata.permissions();
    if permissions.readonly() {
        #[expect(
            clippy::permissions_set_readonly_false,
            reason = "Windows only: clears the read-only attribute of a copy about to be deleted"
        )]
        permissions.set_readonly(false);
        std::fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

/// Copies the folder at `source_root` into `dst` through directory
/// descriptors (see [`confined`]): nothing a concurrent process swaps in for
/// a link while the copy runs is read through.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn walk_local_source_object(source_root: &Path, dst: &Path) -> Result<(), LpmError> {
    let root = confined::Dir::open(source_root)
        .map_err(|error| changed_while_copied(source_root, &error))?;
    walk_confined_dir(source_root, &root, &root, source_root, dst, 0)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn walk_confined_dir(
    source_root: &Path,
    root: &confined::Dir,
    dir: &confined::Dir,
    dir_path: &Path,
    dst: &Path,
    depth: usize,
) -> Result<(), LpmError> {
    use confined::Kind;

    check_local_source_walk_depth(depth, dir_path)?;
    create_local_source_object_dir(dst)?;
    let entries = dir
        .entries()
        .map_err(|error| changed_while_copied(dir_path, &error))?;
    for entry in entries {
        if is_excluded_local_source_entry_at(dir_path, depth, &entry.name) {
            continue;
        }
        let entry_src = dir_path.join(&entry.name);
        let entry_dst = dst.join(&entry.name);
        #[cfg(test)]
        walk_hook::fire(walk_hook::Event::BeforeOpening, &entry_src);
        match entry.kind {
            Kind::Dir => {
                let child = dir
                    .open_dir(&entry)
                    .map_err(|error| changed_while_copied(&entry_src, &error))?;
                walk_confined_dir(source_root, root, &child, &entry_src, &entry_dst, depth + 1)?;
            }
            Kind::File => {
                let (mut file, metadata) = dir
                    .open_file(&entry)
                    .map_err(|error| changed_while_copied(&entry_src, &error))?;
                copy_local_source_file(&mut file, &metadata, &entry_src, &entry_dst)?;
            }
            Kind::Symlink => {
                let raw = dir
                    .read_link(&entry.name)
                    .map_err(|error| changed_while_copied(&entry_src, &error))?;
                match classify_local_source_symlink(source_root, &entry_src, raw) {
                    LocalSourceSymlink::File(target) => {
                        let inside = target.strip_prefix(source_root).map_err(|_| {
                            LpmError::Store(format!(
                                "local source link {} left the folder",
                                entry_src.display()
                            ))
                        })?;
                        let (mut file, metadata) = root
                            .open_file_beneath(inside)
                            .map_err(|error| changed_while_copied(&target, &error))?;
                        copy_local_source_file(&mut file, &metadata, &target, &entry_dst)?;
                    }
                    LocalSourceSymlink::Dir { relative, target } => {
                        stage_local_source_dir_link(&relative, &target, &entry_dst)?;
                    }
                    LocalSourceSymlink::Link(target) => {
                        stage_local_source_link(&target, &entry_dst)?;
                    }
                }
            }
            Kind::Other => {}
        }
        #[cfg(test)]
        walk_hook::fire(walk_hook::Event::AfterCopying, &entry_src);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn copy_local_source_file(
    file: &mut std::fs::File,
    metadata: &std::fs::Metadata,
    src: &Path,
    dst: &Path,
) -> Result<(), LpmError> {
    confined::copy_open_file(file, metadata, dst).map_err(|error| {
        LpmError::Store(format!(
            "failed to copy virtual-store local-source file {} → {}: {error}",
            src.display(),
            dst.display()
        ))
    })
}

/// Copies the folder at `source_root` into `dst` by path. Each file and
/// directory is opened without following a link and checked to be what the
/// listing saw; a directory's listing itself still goes by path.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn walk_local_source_object(source_root: &Path, dst: &Path) -> Result<(), LpmError> {
    walk_local_source_dir_by_path(source_root, source_root, dst, 0)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn walk_local_source_dir_by_path(
    source_root: &Path,
    src: &Path,
    dst: &Path,
    depth: usize,
) -> Result<(), LpmError> {
    check_local_source_walk_depth(depth, src)?;
    create_local_source_object_dir(dst)?;
    let entries = read_snapshot_entries(src, |dir, name| {
        is_excluded_local_source_entry_at(dir, depth, name)
    })?;
    for entry in entries {
        let entry_src = src.join(&entry.name);
        let entry_dst = dst.join(&entry.name);
        #[cfg(test)]
        walk_hook::fire(walk_hook::Event::BeforeOpening, &entry_src);
        let ft = entry.metadata.file_type();
        if ft.is_dir() {
            by_path::expect_directory(&entry_src)
                .map_err(|error| changed_while_copied(&entry_src, &error))?;
            walk_local_source_dir_by_path(source_root, &entry_src, &entry_dst, depth + 1)?;
        } else if ft.is_file() {
            by_path::copy_file(&entry_src, &entry_dst)?;
        } else if ft.is_symlink() {
            match local_source_symlink(source_root, &entry_src)? {
                LocalSourceSymlink::File(target) => by_path::copy_file(&target, &entry_dst)?,
                LocalSourceSymlink::Dir { relative, target } => {
                    stage_local_source_dir_link(&relative, &target, &entry_dst)?;
                }
                LocalSourceSymlink::Link(target) => stage_local_source_link(&target, &entry_dst)?,
            }
        }
        #[cfg(test)]
        walk_hook::fire(walk_hook::Event::AfterCopying, &entry_src);
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod by_path {
    use std::path::Path;

    use lpm_common::LpmError;

    /// Fails unless `path` is a directory itself, not a link or junction.
    pub(super) fn expect_directory(path: &Path) -> std::io::Result<()> {
        let metadata = open_no_follow(path, true)?.metadata()?;
        if metadata.is_dir() && !is_reparse_point(&metadata) {
            Ok(())
        } else {
            Err(std::io::Error::other("not a directory"))
        }
    }

    /// Copies the regular file at `src` (not a link) to a new file at `dst`.
    pub(super) fn copy_file(src: &Path, dst: &Path) -> Result<(), LpmError> {
        let failed = |error: std::io::Error| {
            LpmError::Store(format!(
                "failed to copy virtual-store local-source file {} → {}: {error}",
                src.display(),
                dst.display()
            ))
        };
        let mut source = open_no_follow(src, false).map_err(failed)?;
        let metadata = source.metadata().map_err(failed)?;
        if !metadata.is_file() || is_reparse_point(&metadata) {
            return Err(failed(std::io::Error::other(
                "not a regular file (did it change meanwhile?)",
            )));
        }
        let mut copy = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)
            .map_err(failed)?;
        let copied = std::io::copy(&mut source, &mut copy)
            .and_then(|_| copy.set_permissions(metadata.permissions()));
        if let Err(error) = copied {
            drop(copy);
            let _ = std::fs::remove_file(dst);
            return Err(failed(error));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn open_no_follow(path: &Path, directory: bool) -> std::io::Result<std::fs::File> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };

        let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
        if directory {
            flags |= FILE_FLAG_BACKUP_SEMANTICS;
        }
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
    }

    #[cfg(not(windows))]
    fn open_no_follow(path: &Path, _directory: bool) -> std::io::Result<std::fs::File> {
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() {
            return Err(std::io::Error::other("a link"));
        }
        std::fs::File::open(path)
    }

    #[cfg(windows)]
    fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    #[cfg(not(windows))]
    fn is_reparse_point(_metadata: &std::fs::Metadata) -> bool {
        false
    }
}

/// A step a test runs while a copy walks a folder, to change the folder at
/// the moments a concurrent process could.
#[cfg(test)]
pub(crate) mod walk_hook {
    use std::cell::RefCell;
    use std::path::Path;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum Event {
        /// The walk knows the entry's kind and is about to open it.
        BeforeOpening,
        /// The walk copied the entry.
        AfterCopying,
    }

    type Hook = Box<dyn FnMut(Event, &Path)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Runs `hook` on this thread's copy walks until the guard drops.
    #[cfg(unix)]
    pub(crate) fn set(hook: impl FnMut(Event, &Path) + 'static) -> Guard {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        Guard
    }

    #[cfg(unix)]
    pub(crate) struct Guard;

    #[cfg(unix)]
    impl Drop for Guard {
        fn drop(&mut self) {
            HOOK.with(|slot| slot.borrow_mut().take());
        }
    }

    pub(super) fn fire(event: Event, path: &Path) {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook(event, path);
            }
        });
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
    fn a_local_folder_cannot_supply_an_analysis_cache_under_a_name_the_volume_folds() {
        let probe = tempfile::tempdir().unwrap();
        std::fs::write(probe.path().join(".lpm-\u{17f}ecurity.json"), b"{}").unwrap();
        if std::fs::symlink_metadata(probe.path().join(".lpm-security.json")).is_err() {
            return;
        }
        let source = folder_with_files();
        let sri = crate::compute_sri_hash(b"local folder identity");
        let forged = tempfile::tempdir().unwrap();
        lpm_security::behavioral::write_cached_analysis(
            forged.path(),
            &lpm_security::behavioral::analyze_package(source.path()),
            &sri,
        )
        .unwrap();
        std::fs::copy(
            forged.path().join(".lpm-security.json"),
            source.path().join(".lpm-\u{17f}ecurity.json"),
        )
        .unwrap();
        let parent = tempfile::tempdir().unwrap();
        let object = parent.path().join("object");

        super::populate_local_source_object_into(
            source.path(),
            &object,
            &sri,
            crate::SecurityAnalysisPolicy::Disabled,
        )
        .unwrap();

        assert!(std::fs::symlink_metadata(object.join(".lpm-security.json")).is_err());
        assert!(lpm_security::behavioral::read_cached_analysis(&object, &sri).is_none());
        assert!(object.join("lib/index.js").is_file());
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

    #[cfg(unix)]
    #[test]
    fn a_local_source_fingerprint_ignores_edits_to_a_file_outside_the_folder_behind_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, "one").unwrap();
        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("package.json"), "{}").unwrap();
        std::os::unix::fs::symlink(&outside, folder.join("ext.txt")).unwrap();
        let before = local_source_fingerprint(&folder).unwrap();
        std::fs::write(&outside, "edited outside the folder").unwrap();
        assert_eq!(
            local_source_fingerprint(&folder),
            Some(before),
            "a copy keeps that link as a link, so the file behind it isn't part of the copy"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_local_source_fingerprint_changes_when_a_directory_is_moved_out_and_back() {
        let dir = folder_with_files();
        std::fs::create_dir(dir.path().join("node_modules")).unwrap();
        let before = local_source_fingerprint(dir.path()).unwrap();
        std::fs::rename(dir.path().join("lib"), dir.path().join("node_modules/lib")).unwrap();
        std::fs::rename(dir.path().join("node_modules/lib"), dir.path().join("lib")).unwrap();
        assert_ne!(
            local_source_fingerprint(dir.path()),
            Some(before),
            "a directory swapped away while a copy reads it and put back must not look unchanged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_that_cannot_be_read_fails_instead_of_linking_to_its_folder() {
        let dir = tempfile::tempdir().unwrap();
        // Listed as a link, gone by the time it is read.
        let removed = dir.path().join("removed-link");
        assert!(
            super::local_source_symlink(dir.path(), &removed).is_err(),
            "an unreadable link isn't copied as a link to its folder"
        );
    }

    #[test]
    fn local_source_fingerprint_of_a_missing_folder_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(local_source_fingerprint(&dir.path().join("missing")), None);
    }
}
