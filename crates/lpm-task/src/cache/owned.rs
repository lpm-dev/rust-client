use super::{
    MAX_CACHE_ARCHIVE_ENTRIES, collect_output_empty_dirs, collect_output_files,
    open_or_create_directory_with, open_task_cache_raw, random_private_name,
};
use cap_fs_ext::DirExt;
use lpm_common::{LpmError, LpmRoot};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub(crate) const OWNED_OUTPUTS_DIR_NAME: &str = ".owned-outputs";
const ACTIVE_RUNS_DIR_NAME: &str = ".active";
const ACTIVE_COORD_LOCK_FILE: &str = ".coord.lock";
const OWNED_MANIFEST_MAGIC_V1: &[u8; 8] = b"LPMOWN01";
const OWNED_MANIFEST_MAGIC_V2: &[u8; 8] = b"LPMOWN02";
const OWNED_MANIFEST_MAGIC_V3: &[u8; 8] = b"LPMOWN03";
const OWNED_MANIFEST_MAGIC_V4: &[u8; 8] = b"LPMOWN04";
const OWNED_MANIFEST_MAGIC_V5: &[u8; 8] = b"LPMOWN05";
const CHILD_CLAIM_MAGIC: &[u8; 8] = b"LPMCLD02";
const ACTIVE_RUN_MAGIC: &[u8; 8] = b"LPMACT03";
const ACTIVE_RUN_FAIL_CLOSED_MAGIC: &[u8; 8] = b"LPMACFC1";
const OVERLAP_NOTICE_MAGIC: &[u8; 8] = b"LPMOVL01";
const OVERLAP_NOTICE_FAIL_CLOSED_MAGIC: &[u8; 8] = b"LPMOVFC1";
const OWNED_CHECKSUM_BYTES: usize = 32;
const MAX_OWNED_MANIFEST_BYTES: u64 = 24 * 1024 * 1024;
const MAX_ACTIVE_RECORD_BYTES: u64 = 256 * 1024;
const MAX_CHILD_CLAIM_FILES: usize = 1_024;
const MAX_ACTIVE_SCAN_FILES: usize = 1_024;
const MAX_ACTIVE_ANCESTORS: usize = 256;
const MAX_ACTIVE_GLOBS: usize = 4_096;
const MAX_OWNED_PATH_BYTES: usize = 16 * 1024;
const PARALLEL_STAT_THRESHOLD: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OwnedFileStamp {
    pub size: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
}

impl OwnedFileStamp {
    pub(super) fn from_metadata(metadata: &std::fs::Metadata) -> Option<Self> {
        if !metadata.is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Some(Self {
                size: metadata.len(),
                mtime_secs: metadata.mtime(),
                mtime_nanos: u32::try_from(metadata.mtime_nsec()).unwrap_or(0),
            })
        }
        #[cfg(not(unix))]
        {
            let modified = metadata.modified().ok()?;
            let (secs, nanos) = system_time_to_unix_floor(modified)?;
            Some(Self {
                size: metadata.len(),
                mtime_secs: secs,
                mtime_nanos: nanos,
            })
        }
    }

    pub(super) fn from_cap_metadata(metadata: &cap_std::fs::Metadata) -> Option<Self> {
        if !metadata.is_file() {
            return None;
        }
        let modified = metadata.modified().ok()?.into_std();
        let (secs, nanos) = system_time_to_unix_floor(modified)?;
        Some(Self {
            size: metadata.len(),
            mtime_secs: secs,
            mtime_nanos: nanos,
        })
    }
}

fn system_time_to_unix_floor(time: std::time::SystemTime) -> Option<(i64, u32)> {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(dur) => Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos())),
        Err(err) => {
            let dur = err.duration();
            let secs = i64::try_from(dur.as_secs()).ok()?;
            if dur.subsec_nanos() == 0 {
                Some((-secs, 0))
            } else {
                Some(((-secs).checked_sub(1)?, 1_000_000_000 - dur.subsec_nanos()))
            }
        }
    }
}

#[cfg(windows)]
fn windows_handle_change_time(file: &std::fs::File) -> Option<i64> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandleEx,
    };

    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: `file` is live and `basic` is writable storage of `FILE_BASIC_INFO`.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileBasicInfo,
            (&raw mut basic).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    } != 0
        && basic.ChangeTime != 0
    {
        Some(basic.ChangeTime)
    } else {
        None
    }
}

#[cfg(windows)]
fn windows_path_change_time(path: &Path) -> Option<i64> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    windows_handle_change_time(&file)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OwnedFileIdentity {
    pub(super) ctime_secs: i64,
    pub(super) ctime_nanos: u32,
    pub(super) inode: u64,
}

impl OwnedFileIdentity {
    pub(super) fn from_open_file_and_metadata(
        file: &std::fs::File,
        metadata: &std::fs::Metadata,
    ) -> Option<Self> {
        if !metadata.is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            let _ = file;
            use std::os::unix::fs::MetadataExt as _;
            Some(Self {
                ctime_secs: metadata.ctime(),
                ctime_nanos: u32::try_from(metadata.ctime_nsec()).unwrap_or(0),
                inode: metadata.ino(),
            })
        }
        #[cfg(windows)]
        {
            windows_handle_change_time(file).map(|ct| Self {
                ctime_secs: ct,
                ctime_nanos: 0,
                inode: 0,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = file;
            None
        }
    }

    pub(super) fn from_path_and_metadata(
        path: &Path,
        metadata: &std::fs::Metadata,
        query_windows_change_time: bool,
    ) -> Option<Self> {
        if !metadata.is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            let _ = (path, query_windows_change_time);
            use std::os::unix::fs::MetadataExt as _;
            Some(Self {
                ctime_secs: metadata.ctime(),
                ctime_nanos: u32::try_from(metadata.ctime_nsec()).unwrap_or(0),
                inode: metadata.ino(),
            })
        }
        #[cfg(windows)]
        {
            query_windows_change_time
                .then(|| windows_path_change_time(path))
                .flatten()
                .map(|ct| Self {
                    ctime_secs: ct,
                    ctime_nanos: 0,
                    inode: 0,
                })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, query_windows_change_time);
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DetailedFileStamp {
    stamp: OwnedFileStamp,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_secs: i64,
    #[cfg(unix)]
    ctime_nanos: u32,
    #[cfg(windows)]
    change_time: Option<i64>,
}

impl DetailedFileStamp {
    fn from_path_and_metadata(
        path: &Path,
        metadata: &std::fs::Metadata,
        query_windows_change_time: bool,
    ) -> Option<Self> {
        let stamp = OwnedFileStamp::from_metadata(metadata)?;
        #[cfg(unix)]
        {
            let _ = (path, query_windows_change_time);
            use std::os::unix::fs::MetadataExt as _;
            Some(Self {
                stamp,
                ino: metadata.ino(),
                ctime_secs: metadata.ctime(),
                ctime_nanos: u32::try_from(metadata.ctime_nsec()).unwrap_or(0),
            })
        }
        #[cfg(windows)]
        {
            Some(Self {
                stamp,
                change_time: query_windows_change_time
                    .then(|| windows_path_change_time(path))
                    .flatten(),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, query_windows_change_time);
            Some(Self { stamp })
        }
    }

    #[cfg_attr(
        unix,
        expect(
            clippy::unnecessary_wraps,
            reason = "Windows ChangeTime is optional and other platforms return None"
        )
    )]
    fn identity(self) -> Option<OwnedFileIdentity> {
        #[cfg(unix)]
        {
            Some(OwnedFileIdentity {
                ctime_secs: self.ctime_secs,
                ctime_nanos: self.ctime_nanos,
                inode: self.ino,
            })
        }
        #[cfg(windows)]
        {
            self.change_time.map(|ct| OwnedFileIdentity {
                ctime_secs: ct,
                ctime_nanos: 0,
                inode: 0,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            None
        }
    }

    fn data_identity_changed(self, other: Self) -> bool {
        #[cfg(unix)]
        {
            self.stamp != other.stamp || self.ino != other.ino
        }
        #[cfg(not(unix))]
        {
            self.stamp != other.stamp
        }
    }

    fn ctime_changed(self, other: Self) -> bool {
        #[cfg(unix)]
        {
            self.ctime_secs != other.ctime_secs || self.ctime_nanos != other.ctime_nanos
        }
        #[cfg(windows)]
        {
            self.change_time.is_some() && self.change_time != other.change_time
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = other;
            false
        }
    }
}

pub(super) fn active_output_globs(output_globs: &[String]) -> Vec<String> {
    output_globs
        .iter()
        .filter(|pattern| lpm_common::validate_project_glob(pattern).is_ok())
        .cloned()
        .collect()
}

fn sanitize_run_id(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 128 {
        return None;
    }
    if raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(raw.to_owned())
    } else {
        None
    }
}

fn generate_run_id() -> String {
    let seq = NEXT_ACTIVE_RUN_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut rand = [0u8; 8];
    let _ = getrandom::fill(&mut rand);
    format!("run-{}-{seq}-{}", std::process::id(), hex::encode(rand))
}

fn is_ancestor_or_descendant(
    self_id: &str,
    self_ancestors: &[String],
    other_id: &str,
    other_ancestors: &[String],
) -> bool {
    self_id == other_id
        || self_ancestors.iter().any(|id| id == other_id)
        || other_ancestors.iter().any(|id| id == self_id)
}

#[cfg(any(target_os = "macos", windows))]
fn folded_literal_prefix_segment(segment: &str) -> Option<String> {
    if segment.is_ascii() {
        return Some(segment.to_ascii_lowercase());
    }
    let folded = lpm_common::project_glob::fold_case_insensitive_literal(segment);
    let mut out = String::with_capacity(segment.len());
    for tok in folded {
        match tok {
            lpm_common::project_glob::FoldedGlobChar::Literal(c) => out.push(c),
            lpm_common::project_glob::FoldedGlobChar::Wildcard => return None,
        }
    }
    Some(out)
}

fn literal_glob_segments(pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    for segment in pattern.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment.contains(['*', '?', '[', ']', '{', '}']) {
            break;
        }
        #[cfg(any(target_os = "macos", windows))]
        {
            let Some(folded) = folded_literal_prefix_segment(segment) else {
                break;
            };
            out.push(folded);
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            out.push(segment.to_owned());
        }
    }
    out
}

fn glob_lists_may_overlap(a: &[String], b: &[String]) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let mut a_prefixes: Vec<Vec<String>> = Vec::with_capacity(a.len());
    for pattern in a {
        let segs = literal_glob_segments(pattern);
        if segs.is_empty() {
            return true;
        }
        a_prefixes.push(segs);
    }
    let mut b_prefixes: Vec<Vec<String>> = Vec::with_capacity(b.len());
    for pattern in b {
        let segs = literal_glob_segments(pattern);
        if segs.is_empty() {
            return true;
        }
        b_prefixes.push(segs);
    }
    a_prefixes.sort_unstable();
    a_prefixes.dedup();
    b_prefixes.sort_unstable();
    b_prefixes.dedup();

    let (mut i, mut j) = (0usize, 0usize);
    while i < a_prefixes.len() && j < b_prefixes.len() {
        let ap = &a_prefixes[i];
        let bp = &b_prefixes[j];
        if ap.starts_with(bp) || bp.starts_with(ap) {
            return true;
        }
        if ap < bp {
            i += 1;
        } else {
            j += 1;
        }
    }
    false
}

#[derive(Clone, Debug, Default)]
pub(super) struct ConcurrentSiblingState {
    pub(super) globs: Vec<Vec<String>>,
    pub(super) fail_closed: bool,
}

#[derive(Debug)]
struct ActiveRunSlot {
    run_id: String,
    ancestor_run_ids: Vec<String>,
    active_globs: Vec<String>,
    oversized: bool,
    state: std::sync::Arc<std::sync::Mutex<ConcurrentSiblingState>>,
}

static NEXT_ACTIVE_RUN_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static ACTIVE_TASK_RUNS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<PathBuf, Vec<ActiveRunSlot>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn push_unique_glob_list(target: &mut Vec<Vec<String>>, globs: Vec<String>) {
    if globs.is_empty() {
        return;
    }
    if !target.contains(&globs) {
        target.push(globs);
    }
}

fn encode_string_list(
    buf: &mut Vec<u8>,
    items: &[String],
    max_items: usize,
    max_payload: usize,
) -> Option<()> {
    if items.len() > max_items {
        return None;
    }
    let count = u32::try_from(items.len()).ok()?;
    if buf.len().saturating_add(4) > max_payload {
        return None;
    }
    buf.extend_from_slice(&count.to_le_bytes());
    for item in items {
        let bytes = item.as_bytes();
        if bytes.len() > MAX_OWNED_PATH_BYTES {
            return None;
        }
        let len = u32::try_from(bytes.len()).ok()?;
        if buf.len().saturating_add(4 + bytes.len()) > max_payload {
            return None;
        }
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(bytes);
    }
    Some(())
}

fn decode_string_list(payload: &[u8], cursor: &mut usize, max_items: usize) -> Option<Vec<String>> {
    let count = u32::from_le_bytes(payload.get(*cursor..*cursor + 4)?.try_into().ok()?) as usize;
    *cursor += 4;
    if count > max_items {
        return None;
    }
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let len = u32::from_le_bytes(payload.get(*cursor..*cursor + 4)?.try_into().ok()?) as usize;
        *cursor += 4;
        if len > MAX_OWNED_PATH_BYTES {
            return None;
        }
        let end = cursor.checked_add(len)?;
        let s = std::str::from_utf8(payload.get(*cursor..end)?)
            .ok()?
            .to_owned();
        *cursor = end;
        out.push(s);
    }
    Some(out)
}

enum DecodedActiveRunRecord {
    Full {
        run_id: String,
        ancestors: Vec<String>,
        active_globs: Vec<String>,
    },
    FailClosed {
        run_id: String,
        ancestors: Vec<String>,
    },
}

fn encode_active_run_record(
    run_id: &str,
    ancestor_run_ids: &[String],
    task_name: &str,
    active_globs: &[String],
) -> Option<Vec<u8>> {
    let max_bytes = usize::try_from(MAX_ACTIVE_RECORD_BYTES).unwrap_or(usize::MAX);
    let max_payload = max_bytes.checked_sub(OWNED_CHECKSUM_BYTES)?;
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(ACTIVE_RUN_MAGIC);
    encode_string_list(
        &mut buf,
        &[run_id.to_owned(), task_name.to_owned()],
        2,
        max_payload,
    )?;
    encode_string_list(
        &mut buf,
        ancestor_run_ids,
        MAX_ACTIVE_ANCESTORS,
        max_payload,
    )?;
    encode_string_list(&mut buf, active_globs, MAX_ACTIVE_GLOBS, max_payload)?;
    let checksum = blake3::hash(&buf);
    buf.extend_from_slice(checksum.as_bytes());
    Some(buf)
}

fn encode_active_run_fail_closed_record(
    run_id: &str,
    ancestor_run_ids: &[String],
    task_name: &str,
) -> Option<Vec<u8>> {
    let max_bytes = usize::try_from(MAX_ACTIVE_RECORD_BYTES).unwrap_or(usize::MAX);
    let max_payload = max_bytes.checked_sub(OWNED_CHECKSUM_BYTES)?;
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(ACTIVE_RUN_FAIL_CLOSED_MAGIC);
    encode_string_list(
        &mut buf,
        &[run_id.to_owned(), task_name.to_owned()],
        2,
        max_payload,
    )?;
    let capped_ancestors = &ancestor_run_ids[..ancestor_run_ids.len().min(MAX_ACTIVE_ANCESTORS)];
    encode_string_list(
        &mut buf,
        capped_ancestors,
        MAX_ACTIVE_ANCESTORS,
        max_payload,
    )?;
    let checksum = blake3::hash(&buf);
    buf.extend_from_slice(checksum.as_bytes());
    Some(buf)
}

fn decode_active_run_record(bytes: &[u8]) -> Option<DecodedActiveRunRecord> {
    if bytes.len() < 12 + OWNED_CHECKSUM_BYTES {
        return None;
    }
    let magic = &bytes[..8];
    let is_fail_closed = if magic == ACTIVE_RUN_MAGIC {
        false
    } else if magic == ACTIVE_RUN_FAIL_CLOSED_MAGIC {
        true
    } else {
        return None;
    };
    let payload_len = bytes.len() - OWNED_CHECKSUM_BYTES;
    let (payload, expected_checksum) = bytes.split_at(payload_len);
    if blake3::hash(payload).as_bytes() != expected_checksum {
        return None;
    }
    let mut cursor = 8usize;
    let header = decode_string_list(payload, &mut cursor, 2)?;
    if header.len() != 2 {
        return None;
    }
    let run_id = sanitize_run_id(&header[0])?;
    let ancestors = decode_string_list(payload, &mut cursor, MAX_ACTIVE_ANCESTORS)?;
    if is_fail_closed {
        if cursor != payload.len() {
            return None;
        }
        return Some(DecodedActiveRunRecord::FailClosed { run_id, ancestors });
    }
    let active_globs = decode_string_list(payload, &mut cursor, MAX_ACTIVE_GLOBS)?;
    if cursor != payload.len() {
        return None;
    }
    Some(DecodedActiveRunRecord::Full {
        run_id,
        ancestors,
        active_globs,
    })
}

enum DecodedOverlapNotice {
    Globs(Vec<String>),
    FailClosed,
}

fn encode_overlap_notice(active_globs: &[String]) -> Option<Vec<u8>> {
    let max_bytes = usize::try_from(MAX_ACTIVE_RECORD_BYTES).unwrap_or(usize::MAX);
    let max_payload = max_bytes.checked_sub(OWNED_CHECKSUM_BYTES)?;
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(OVERLAP_NOTICE_MAGIC);
    encode_string_list(&mut buf, active_globs, MAX_ACTIVE_GLOBS, max_payload)?;
    let checksum = blake3::hash(&buf);
    buf.extend_from_slice(checksum.as_bytes());
    Some(buf)
}

fn encode_overlap_fail_closed_notice() -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + OWNED_CHECKSUM_BYTES);
    buf.extend_from_slice(OVERLAP_NOTICE_FAIL_CLOSED_MAGIC);
    let checksum = blake3::hash(&buf);
    buf.extend_from_slice(checksum.as_bytes());
    buf
}

fn decode_overlap_notice(bytes: &[u8]) -> Option<DecodedOverlapNotice> {
    if bytes.len() < 8 + OWNED_CHECKSUM_BYTES {
        return None;
    }
    let payload_len = bytes.len() - OWNED_CHECKSUM_BYTES;
    let (payload, expected_checksum) = bytes.split_at(payload_len);
    if blake3::hash(payload).as_bytes() != expected_checksum {
        return None;
    }
    let magic = &payload[..8];
    if magic == OVERLAP_NOTICE_FAIL_CLOSED_MAGIC {
        if payload.len() != 8 {
            return None;
        }
        return Some(DecodedOverlapNotice::FailClosed);
    }
    if magic != OVERLAP_NOTICE_MAGIC || payload.len() < 12 {
        return None;
    }
    let mut cursor = 8usize;
    let globs = decode_string_list(payload, &mut cursor, MAX_ACTIVE_GLOBS)?;
    if cursor != payload.len() {
        return None;
    }
    Some(DecodedOverlapNotice::Globs(globs))
}

fn lock_coord_file(active_dir: &Path) -> Option<std::fs::File> {
    let lock_path = active_dir.join(ACTIVE_COORD_LOCK_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&lock_path)
        && (lpm_common::is_symlink_or_junction(&meta) || !meta.is_file())
    {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path).ok()?;
    let meta = std::fs::symlink_metadata(&lock_path).ok()?;
    if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() {
        return None;
    }
    file.lock().ok()?;
    Some(file)
}

fn create_private_single_dir(path: &Path) -> bool {
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    match builder.create(path) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::symlink_metadata(path)
                .is_ok_and(|meta| !lpm_common::is_symlink_or_junction(&meta) && meta.is_dir())
        }
        Err(_) => false,
    }
}

fn write_private_atomic_file(dir: &Path, final_name: &str, bytes: &[u8]) -> bool {
    let Ok(tmp_name) = random_private_name(".tmp-") else {
        return false;
    };
    let tmp_path = dir.join(&tmp_name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let Ok(mut file) = options.open(&tmp_path) else {
        return false;
    };
    if file.write_all(bytes).is_err() {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return false;
    }
    drop(file);
    let final_path = dir.join(final_name);
    if std::fs::rename(&tmp_path, &final_path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return false;
    }
    true
}

fn open_or_create_active_dir(root: &LpmRoot, canonical_project: &Path) -> Option<PathBuf> {
    let Ok(Some(cache)) = open_task_cache_raw(root, true) else {
        return None;
    };
    let Ok(Some(owned_root)) = open_or_create_directory_with(
        &cache.tasks,
        OWNED_OUTPUTS_DIR_NAME,
        true,
        false,
        "owned outputs manifest directory",
    ) else {
        return None;
    };
    let project_dir_name = project_subfolder_name(canonical_project);
    let Ok(Some(project_dir)) = open_or_create_directory_with(
        &owned_root,
        &project_dir_name,
        true,
        false,
        "project owned outputs manifest directory",
    ) else {
        return None;
    };
    if project_dir
        .symlink_metadata(OWNED_OUTPUTS_PROJECT_ROOT_FILE)
        .is_err()
        && let Some(root_bytes) = encode_project_root_bytes(canonical_project)
        && let Ok(tmp_root) = random_private_name(".root-tmp-")
        && let Ok(mut file) = super::create_private_cache_file(&project_dir, &tmp_root)
    {
        let ok = file.write_all(&root_bytes).is_ok();
        drop(file);
        if !ok
            || project_dir
                .rename(&tmp_root, &project_dir, OWNED_OUTPUTS_PROJECT_ROOT_FILE)
                .is_err()
        {
            let _ = project_dir.remove_file(&tmp_root);
        }
    }
    let Ok(Some(_active)) = open_or_create_directory_with(
        &project_dir,
        ACTIVE_RUNS_DIR_NAME,
        true,
        false,
        "active task runs directory",
    ) else {
        return None;
    };
    Some(project_manifests_dir_path(root, canonical_project).join(ACTIVE_RUNS_DIR_NAME))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveScanMode {
    Register,
    Peek,
    Finish,
}

fn scan_active_dir(
    active_dir: &Path,
    self_run_id: &str,
    self_ancestors: &[String],
    self_active_globs: &[String],
    self_oversized: bool,
    mode: ActiveScanMode,
    state: &mut ConcurrentSiblingState,
) {
    let Ok(meta) = std::fs::symlink_metadata(active_dir) else {
        state.fail_closed = true;
        return;
    };
    if lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir() {
        state.fail_closed = true;
        return;
    }
    let Ok(entries) = std::fs::read_dir(active_dir) else {
        state.fail_closed = true;
        return;
    };
    let mut live_ids = HashSet::new();
    let mut other_live_count = 0usize;
    let mut overlap_notices = Vec::new();
    let mut overflow_notices = Vec::new();
    let mut scanned = 0usize;
    let mut hit_scan_cap = false;
    for entry in entries {
        let Ok(entry) = entry else {
            state.fail_closed = true;
            continue;
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == ACTIVE_COORD_LOCK_FILE {
            continue;
        }
        if name_str.starts_with(".tmp-") {
            // Safe to prune because all writers create and rename `.tmp-*` under `.coord.lock`.
            let _ = std::fs::remove_file(entry.path());
            continue;
        }
        if name_str.starts_with('.') {
            continue;
        }
        if name_str.starts_with("ov.overflow.") && name_str.ends_with(".bin") {
            overflow_notices.push(entry.path());
            state.fail_closed = true;
            continue;
        }
        scanned += 1;
        if scanned > MAX_ACTIVE_SCAN_FILES {
            state.fail_closed = true;
            hit_scan_cap = true;
            let overflow_name = format!("ov.overflow.{self_run_id}.bin");
            let notice = encode_overlap_fail_closed_notice();
            let _ = write_private_atomic_file(active_dir, &overflow_name, &notice);
            break;
        }
        if let Some(other_id) = name_str.strip_suffix(".lock") {
            if other_id == self_run_id {
                live_ids.insert(other_id.to_owned());
                continue;
            }
            let lock_path = entry.path();
            let Ok(lock_meta) = std::fs::symlink_metadata(&lock_path) else {
                continue;
            };
            if lpm_common::is_symlink_or_junction(&lock_meta) || !lock_meta.is_file() {
                state.fail_closed = true;
                continue;
            }
            let Ok(probe_file) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock_path)
            else {
                state.fail_closed = true;
                continue;
            };
            match probe_file.try_lock() {
                Ok(()) => {
                    // Unlocked file belongs to a crashed or finished process; prune it.
                    drop(probe_file);
                    let _ = std::fs::remove_file(&lock_path);
                    let _ = std::fs::remove_file(active_dir.join(format!("{other_id}.run")));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    live_ids.insert(other_id.to_owned());
                    other_live_count += 1;
                    let run_path = active_dir.join(format!("{other_id}.run"));
                    let Ok((bytes, _)) =
                        lpm_common::read_file_capped_unlinked(&run_path, MAX_ACTIVE_RECORD_BYTES)
                    else {
                        state.fail_closed = true;
                        continue;
                    };
                    let Some(decoded) = decode_active_run_record(&bytes) else {
                        state.fail_closed = true;
                        continue;
                    };
                    let (rec_id, other_ancestors, other_globs) = match decoded {
                        DecodedActiveRunRecord::Full {
                            run_id,
                            ancestors,
                            active_globs,
                        } => (run_id, ancestors, Some(active_globs)),
                        DecodedActiveRunRecord::FailClosed { run_id, ancestors } => {
                            (run_id, ancestors, None)
                        }
                    };
                    if is_ancestor_or_descendant(
                        self_run_id,
                        self_ancestors,
                        &rec_id,
                        &other_ancestors,
                    ) {
                        continue;
                    }
                    let may_overlap = self_oversized
                        || other_globs
                            .as_ref()
                            .is_none_or(|globs| glob_lists_may_overlap(self_active_globs, globs));
                    if self_oversized {
                        state.fail_closed = true;
                    } else {
                        match other_globs {
                            Some(globs) => push_unique_glob_list(&mut state.globs, globs),
                            None => state.fail_closed = true,
                        }
                    }
                    if mode == ActiveScanMode::Register && may_overlap {
                        let notice_bytes = if self_oversized {
                            encode_overlap_fail_closed_notice()
                        } else {
                            encode_overlap_notice(self_active_globs)
                                .unwrap_or_else(encode_overlap_fail_closed_notice)
                        };
                        let digest = hex::encode(&blake3::hash(&notice_bytes).as_bytes()[..8]);
                        let notice_name = format!("ov.{rec_id}.{digest}.bin");
                        if !write_private_atomic_file(active_dir, &notice_name, &notice_bytes) {
                            state.fail_closed = true;
                        }
                    }
                }
                Err(_) => {
                    state.fail_closed = true;
                }
            }
        } else if name_str.starts_with("ov.") && name_str.ends_with(".bin") {
            overlap_notices.push((name_str.to_owned(), entry.path()));
        }
    }

    let self_notice_prefix = format!("ov.{self_run_id}.");
    for (name_str, path) in overlap_notices {
        if name_str.starts_with(&self_notice_prefix) {
            if self_oversized {
                state.fail_closed = true;
            } else {
                match lpm_common::read_file_capped_unlinked(&path, MAX_ACTIVE_RECORD_BYTES)
                    .ok()
                    .and_then(|(bytes, _)| decode_overlap_notice(&bytes))
                {
                    Some(DecodedOverlapNotice::Globs(globs)) => {
                        push_unique_glob_list(&mut state.globs, globs);
                    }
                    Some(DecodedOverlapNotice::FailClosed) | None => {
                        state.fail_closed = true;
                    }
                }
            }
            if mode != ActiveScanMode::Register {
                let _ = std::fs::remove_file(&path);
            }
        } else if let Some(rest) = name_str
            .strip_prefix("ov.")
            .and_then(|s| s.strip_suffix(".bin"))
            && let Some((target_id, _sender_id)) = rest.split_once('.')
            && !live_ids.contains(target_id)
            && !active_dir.join(format!("{target_id}.lock")).exists()
        {
            let _ = std::fs::remove_file(&path);
        }
    }

    if !hit_scan_cap && other_live_count == 0 {
        for path in overflow_notices {
            let sender_dead = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix("ov.overflow."))
                .and_then(|n| n.strip_suffix(".bin"))
                .is_some_and(|sender| {
                    sender == self_run_id || !active_dir.join(format!("{sender}.lock")).exists()
                });
            if mode == ActiveScanMode::Finish || sender_dead {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

#[derive(Debug)]
struct ActiveTaskRunGuard {
    run_id: String,
    ancestor_run_ids: Vec<String>,
    canonical_project: PathBuf,
    active_globs: Vec<String>,
    self_oversized: bool,
    state: std::sync::Arc<std::sync::Mutex<ConcurrentSiblingState>>,
    active_dir: Option<PathBuf>,
    lock_file: std::sync::Mutex<Option<std::fs::File>>,
    finished: std::sync::atomic::AtomicBool,
}

impl ActiveTaskRunGuard {
    fn register(
        root: Option<&LpmRoot>,
        canonical_project: PathBuf,
        task_name: &str,
        output_globs: &[String],
        run_id: Option<&str>,
        ancestor_run_ids: &[String],
    ) -> std::sync::Arc<Self> {
        let active_globs = active_output_globs(output_globs);
        let run_id = run_id
            .and_then(sanitize_run_id)
            .unwrap_or_else(generate_run_id);
        let ancestor_run_ids: Vec<String> = ancestor_run_ids
            .iter()
            .filter_map(|id| sanitize_run_id(id))
            .collect();
        let (encoded_full_record, self_oversized) = if active_globs.len() > MAX_ACTIVE_GLOBS {
            (None, true)
        } else if root.is_some() && !active_globs.is_empty() {
            match encode_active_run_record(&run_id, &ancestor_run_ids, task_name, &active_globs) {
                Some(bytes) => (Some(bytes), false),
                None => (None, true),
            }
        } else {
            (None, false)
        };
        let state = std::sync::Arc::new(std::sync::Mutex::new(ConcurrentSiblingState::default()));

        {
            let mut map = ACTIVE_TASK_RUNS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let slots = map.entry(canonical_project.clone()).or_default();
            let mut self_state = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for existing in slots.iter() {
                if is_ancestor_or_descendant(
                    &run_id,
                    &ancestor_run_ids,
                    &existing.run_id,
                    &existing.ancestor_run_ids,
                ) {
                    continue;
                }
                if existing.oversized || self_oversized {
                    self_state.fail_closed = true;
                } else {
                    push_unique_glob_list(&mut self_state.globs, existing.active_globs.clone());
                }
                let mut existing_state = existing
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self_oversized || existing.oversized {
                    existing_state.fail_closed = true;
                } else {
                    push_unique_glob_list(&mut existing_state.globs, active_globs.clone());
                }
            }
            slots.push(ActiveRunSlot {
                run_id: run_id.clone(),
                ancestor_run_ids: ancestor_run_ids.clone(),
                active_globs: active_globs.clone(),
                oversized: self_oversized,
                state: std::sync::Arc::clone(&state),
            });
        }

        let mut active_dir = None;
        let mut lock_file = None;
        if let Some(root) = root
            && !active_globs.is_empty()
        {
            let mut registered = false;
            if let Some(dir) = open_or_create_active_dir(root, &canonical_project)
                && let Some(_coord_lock) = lock_coord_file(&dir)
            {
                let lock_path = dir.join(format!("{run_id}.lock"));
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true).write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    opts.mode(0o600);
                }
                if let Ok(file) = opts.open(&lock_path)
                    && file.try_lock().is_ok()
                {
                    let record_bytes = encoded_full_record.or_else(|| {
                        encode_active_run_fail_closed_record(&run_id, &ancestor_run_ids, task_name)
                    });
                    if let Some(bytes) = record_bytes
                        && write_private_atomic_file(&dir, &format!("{run_id}.run"), &bytes)
                    {
                        let mut self_state = state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        scan_active_dir(
                            &dir,
                            &run_id,
                            &ancestor_run_ids,
                            &active_globs,
                            self_oversized,
                            ActiveScanMode::Register,
                            &mut self_state,
                        );
                        active_dir = Some(dir);
                        lock_file = Some(file);
                        registered = true;
                    } else {
                        drop(file);
                        let _ = std::fs::remove_file(&lock_path);
                    }
                }
            }
            if !registered {
                let mut self_state = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                self_state.fail_closed = true;
            }
        }

        std::sync::Arc::new(Self {
            run_id,
            ancestor_run_ids,
            canonical_project,
            active_globs,
            self_oversized,
            state,
            active_dir,
            lock_file: std::sync::Mutex::new(lock_file),
            finished: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn peek_concurrent_sibling_state(&self) -> ConcurrentSiblingState {
        if !self.finished.load(std::sync::atomic::Ordering::Acquire)
            && let Some(dir) = &self.active_dir
        {
            if let Some(_coord_lock) = lock_coord_file(dir) {
                let mut self_state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                scan_active_dir(
                    dir,
                    &self.run_id,
                    &self.ancestor_run_ids,
                    &self.active_globs,
                    self.self_oversized,
                    ActiveScanMode::Peek,
                    &mut self_state,
                );
            } else {
                let mut self_state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                self_state.fail_closed = true;
            }
        }
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn collect_concurrent_sibling_state_and_finish(&self) -> ConcurrentSiblingState {
        self.finish();
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn finish(&self) {
        if self
            .finished
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        {
            let mut map = ACTIVE_TASK_RUNS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(slots) = map.get_mut(&self.canonical_project) {
                slots.retain(|slot| slot.run_id != self.run_id);
                if slots.is_empty() {
                    map.remove(&self.canonical_project);
                }
            }
        }
        if let Some(dir) = &self.active_dir {
            if let Some(_coord_lock) = lock_coord_file(dir) {
                {
                    let mut self_state = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    scan_active_dir(
                        dir,
                        &self.run_id,
                        &self.ancestor_run_ids,
                        &self.active_globs,
                        self.self_oversized,
                        ActiveScanMode::Finish,
                        &mut self_state,
                    );
                }
                let _ = std::fs::remove_file(dir.join(format!("{}.run", self.run_id)));
                if let Ok(entries) = std::fs::read_dir(dir) {
                    let prefix = format!("ov.{}.", self.run_id);
                    for entry in entries.flatten() {
                        if entry
                            .file_name()
                            .to_str()
                            .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".bin"))
                        {
                            let _ = std::fs::remove_file(entry.path());
                        }
                    }
                }
                // Drop the OS lock handle before unlinking `.lock` so Windows permits deletion.
                let held = self
                    .lock_file
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                drop(held);
                let _ = std::fs::remove_file(dir.join(format!("{}.lock", self.run_id)));
            } else {
                let mut self_state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                self_state.fail_closed = true;
                let held = self
                    .lock_file
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                drop(held);
            }
        } else {
            let held = self
                .lock_file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            drop(held);
        }
    }
}

impl Drop for ActiveTaskRunGuard {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Snapshot of files and empty directories matching a task's output globs taken
/// immediately before the task executes so hand-written files and pre-existing
/// empty directories are never archived into the cache.
#[derive(Clone, Debug, Default)]
pub struct PreExecutionOutputSnapshot {
    files: HashMap<PathBuf, DetailedFileStamp>,
    pre_run_hashes: HashMap<PathBuf, [u8; 32]>,
    captured_wall_clock_secs: i64,
    empty_dirs: HashSet<PathBuf>,
    pre_run_bang_roots: Vec<String>,
    active_run: Option<std::sync::Arc<ActiveTaskRunGuard>>,
}

impl PreExecutionOutputSnapshot {
    pub fn capture(project_dir: &Path, output_globs: &[String]) -> Result<Self, LpmError> {
        Self::capture_inner(None, project_dir, "", output_globs, None, &[]).map_err(|boxed| boxed.0)
    }

    pub fn capture_for_task(
        root: &LpmRoot,
        project_dir: &Path,
        task_name: &str,
        output_globs: &[String],
        run_id: Option<&str>,
        ancestor_run_ids: &[String],
    ) -> Result<Self, LpmError> {
        Self::capture_inner(
            Some(root),
            project_dir,
            task_name,
            output_globs,
            run_id,
            ancestor_run_ids,
        )
        .map_err(|boxed| boxed.0)
    }

    /// Captures a pre-execution snapshot while retaining the active-run writer
    /// registration even if scanning outputs fails (for example due to a
    /// pre-existing symlink), so concurrent siblings still detect this writer.
    pub fn capture_for_task_retaining_writer(
        root: &LpmRoot,
        project_dir: &Path,
        task_name: &str,
        output_globs: &[String],
        run_id: Option<&str>,
        ancestor_run_ids: &[String],
    ) -> Result<Self, Box<(LpmError, Self)>> {
        Self::capture_inner(
            Some(root),
            project_dir,
            task_name,
            output_globs,
            run_id,
            ancestor_run_ids,
        )
    }

    /// Registers an uncached (`cache: false`) writer with declared `outputs` in
    /// active-run coordination without scanning the output tree so concurrent
    /// cached tasks never archive its files.
    pub fn register_active_writer(
        root: &LpmRoot,
        project_dir: &Path,
        task_name: &str,
        output_globs: &[String],
        run_id: Option<&str>,
        ancestor_run_ids: &[String],
    ) -> Result<Self, LpmError> {
        if output_globs.is_empty() {
            return Ok(Self::default());
        }
        let canonical_project = super::canonical_project_dir(project_dir)?;
        let active_run = Some(ActiveTaskRunGuard::register(
            Some(root),
            canonical_project,
            task_name,
            output_globs,
            run_id,
            ancestor_run_ids,
        ));
        Ok(Self {
            files: HashMap::new(),
            pre_run_hashes: HashMap::new(),
            captured_wall_clock_secs: system_time_to_unix_floor(std::time::SystemTime::now())
                .map_or(0, |(secs, _)| secs),
            empty_dirs: HashSet::new(),
            pre_run_bang_roots: Vec::new(),
            active_run,
        })
    }

    fn capture_inner(
        root: Option<&LpmRoot>,
        project_dir: &Path,
        task_name: &str,
        output_globs: &[String],
        run_id: Option<&str>,
        ancestor_run_ids: &[String],
    ) -> Result<Self, Box<(LpmError, Self)>> {
        if output_globs.is_empty() {
            return Ok(Self::default());
        }
        let canonical_project = match super::canonical_project_dir(project_dir) {
            Ok(dir) => dir,
            Err(error) => return Err(Box::new((error, Self::default()))),
        };
        let captured_wall_clock_secs =
            system_time_to_unix_floor(std::time::SystemTime::now()).map_or(0, |(secs, _)| secs);
        let active_run = Some(ActiveTaskRunGuard::register(
            root,
            canonical_project.clone(),
            task_name,
            output_globs,
            run_id,
            ancestor_run_ids,
        ));
        let pre_run_bang_roots = if output_globs.iter().any(|g| is_negated_output_pattern(g)) {
            project_top_level_bang_roots(&canonical_project)
        } else {
            Vec::new()
        };
        let existing = match collect_output_files(project_dir, output_globs) {
            Ok(files) => files,
            Err(error) => {
                return Err(Box::new((
                    error,
                    Self {
                        files: HashMap::new(),
                        pre_run_hashes: HashMap::new(),
                        captured_wall_clock_secs,
                        empty_dirs: HashSet::new(),
                        pre_run_bang_roots,
                        active_run,
                    },
                )));
            }
        };
        let previous = if !existing.is_empty()
            && let Some(root) = root
            && !task_name.is_empty()
        {
            Some(load_owned_manifest(root, &canonical_project, task_name))
        } else {
            None
        };
        let mut files = HashMap::with_capacity(existing.len());
        let mut pre_hash_queue = Vec::new();
        for relative in existing {
            let full = project_dir.join(&relative);
            #[cfg(windows)]
            let query_change_time = previous.as_ref().is_some_and(|prev| {
                prev.entries.contains_key(&relative) || prev.contested.contains_key(&relative)
            });
            #[cfg(not(windows))]
            let query_change_time = false;
            if let Ok(meta) = std::fs::symlink_metadata(&full)
                && let Some(detailed) =
                    DetailedFileStamp::from_path_and_metadata(&full, &meta, query_change_time)
            {
                if let Some(prev) = &previous {
                    let pre_id = detailed.identity();
                    let needs_owned_hash = prev.entries.get(&relative) == Some(&detailed.stamp)
                        && prev
                            .entry_identities
                            .get(&relative)
                            .copied()
                            .is_none_or(|saved_id| pre_id != Some(saved_id));
                    let needs_contested_hash = prev.contested.get(&relative)
                        == Some(&detailed.stamp)
                        && (!prev.contested_hashes.contains_key(&relative)
                            || prev
                                .contested_identities
                                .get(&relative)
                                .copied()
                                .is_none_or(|saved_id| pre_id != Some(saved_id)));
                    if needs_owned_hash || needs_contested_hash {
                        pre_hash_queue.push(relative.clone());
                    }
                }
                files.insert(relative, detailed);
            }
        }
        let mut pre_run_hashes = HashMap::with_capacity(pre_hash_queue.len());
        if !pre_hash_queue.is_empty() {
            for (rel, res) in hash_files_blake3_parallel(&canonical_project, &pre_hash_queue) {
                if let Ok((digest, _)) = res {
                    pre_run_hashes.insert(rel, digest);
                }
            }
        }
        let empty_dirs: HashSet<PathBuf> =
            match collect_output_empty_dirs(project_dir, output_globs) {
                Ok(dirs) => dirs.into_iter().map(PathBuf::from).collect(),
                Err(error) => {
                    return Err(Box::new((
                        error,
                        Self {
                            files: HashMap::new(),
                            pre_run_hashes: HashMap::new(),
                            captured_wall_clock_secs,
                            empty_dirs: HashSet::new(),
                            pre_run_bang_roots,
                            active_run,
                        },
                    )));
                }
            };
        Ok(Self {
            files,
            pre_run_hashes,
            captured_wall_clock_secs,
            empty_dirs,
            pre_run_bang_roots,
            active_run,
        })
    }

    pub(super) fn pre_snapshot_files(&self) -> &HashMap<PathBuf, DetailedFileStamp> {
        &self.files
    }

    pub(super) fn captured_wall_clock_secs(&self) -> i64 {
        self.captured_wall_clock_secs
    }

    pub(super) fn pre_run_bang_roots(&self) -> &[String] {
        &self.pre_run_bang_roots
    }

    pub(super) fn peek_concurrent_sibling_state(&self) -> ConcurrentSiblingState {
        self.active_run
            .as_ref()
            .map_or_else(ConcurrentSiblingState::default, |guard| {
                guard.peek_concurrent_sibling_state()
            })
    }

    pub(super) fn collect_concurrent_sibling_state_and_finish(&self) -> ConcurrentSiblingState {
        self.active_run
            .as_ref()
            .map_or_else(ConcurrentSiblingState::default, |guard| {
                guard.collect_concurrent_sibling_state_and_finish()
            })
    }

    pub(super) fn finish_active_run(&self) {
        if let Some(guard) = &self.active_run {
            guard.finish();
        }
    }
}

/// Outputs created, restored, or verified by nested child `lpm run` invocations
/// executing inside an enclosing outer task. Each claimed file is bound to the
/// exact stamp written or confirmed by the child.
#[derive(Clone, Debug, Default)]
pub struct ChildClaimedOutputs {
    pub files: HashSet<(PathBuf, OwnedFileStamp)>,
    pub empty_dirs: HashSet<PathBuf>,
}

fn encode_child_claim_record(
    canonical_project: &Path,
    files: &[(PathBuf, OwnedFileStamp)],
    empty_dirs: &[PathBuf],
) -> Option<Vec<u8>> {
    if files.len() > MAX_CACHE_ARCHIVE_ENTRIES || empty_dirs.len() > MAX_CACHE_ARCHIVE_ENTRIES {
        return None;
    }
    let root_bytes = encode_project_root_bytes(canonical_project)?;
    let root_len = u32::try_from(root_bytes.len()).ok()?;
    let file_count = u32::try_from(files.len()).ok()?;
    let dir_count = u32::try_from(empty_dirs.len()).ok()?;
    let max_bytes = usize::try_from(MAX_OWNED_MANIFEST_BYTES).unwrap_or(usize::MAX);
    let max_payload = max_bytes.checked_sub(OWNED_CHECKSUM_BYTES)?;
    let mut buf = Vec::with_capacity(
        (20 + root_bytes.len() + OWNED_CHECKSUM_BYTES + files.len().saturating_mul(48))
            .min(max_bytes),
    );
    buf.extend_from_slice(CHILD_CLAIM_MAGIC);
    buf.extend_from_slice(&root_len.to_le_bytes());
    buf.extend_from_slice(&root_bytes);
    buf.extend_from_slice(&file_count.to_le_bytes());
    for (rel, stamp) in files {
        let path_bytes = super::restore::restore_journal_path_bytes(rel);
        if path_bytes.is_empty() || path_bytes.len() > MAX_OWNED_PATH_BYTES {
            return None;
        }
        let path_len = u32::try_from(path_bytes.len()).ok()?;
        let record_len = 4usize.saturating_add(path_bytes.len()).saturating_add(20);
        if buf.len().saturating_add(record_len) > max_payload {
            return None;
        }
        buf.extend_from_slice(&path_len.to_le_bytes());
        buf.extend_from_slice(&path_bytes);
        buf.extend_from_slice(&stamp.size.to_le_bytes());
        buf.extend_from_slice(&stamp.mtime_secs.to_le_bytes());
        buf.extend_from_slice(&stamp.mtime_nanos.to_le_bytes());
    }
    if buf.len().saturating_add(4) > max_payload {
        return None;
    }
    buf.extend_from_slice(&dir_count.to_le_bytes());
    for rel in empty_dirs {
        let path_bytes = super::restore::restore_journal_path_bytes(rel);
        if path_bytes.is_empty() || path_bytes.len() > MAX_OWNED_PATH_BYTES {
            return None;
        }
        let path_len = u32::try_from(path_bytes.len()).ok()?;
        if buf.len().saturating_add(4 + path_bytes.len()) > max_payload {
            return None;
        }
        buf.extend_from_slice(&path_len.to_le_bytes());
        buf.extend_from_slice(&path_bytes);
    }
    let checksum = blake3::hash(&buf);
    buf.extend_from_slice(checksum.as_bytes());
    Some(buf)
}

type DecodedChildClaim = (PathBuf, Vec<(PathBuf, OwnedFileStamp)>, Vec<PathBuf>);

fn decode_child_claim_record(bytes: &[u8]) -> Option<DecodedChildClaim> {
    if bytes.len() < 12 + OWNED_CHECKSUM_BYTES || &bytes[..8] != CHILD_CLAIM_MAGIC {
        return None;
    }
    let payload_len = bytes.len() - OWNED_CHECKSUM_BYTES;
    let (payload, expected_checksum) = bytes.split_at(payload_len);
    if blake3::hash(payload).as_bytes() != expected_checksum {
        return None;
    }
    let mut cursor = 8usize;
    let root_len = u32::from_le_bytes(payload.get(cursor..cursor + 4)?.try_into().ok()?) as usize;
    cursor += 4;
    let root_end = cursor.checked_add(root_len)?;
    let recorded_root = decode_project_root_bytes(payload.get(cursor..root_end)?)?;
    cursor = root_end;

    let file_count = u32::from_le_bytes(payload.get(cursor..cursor + 4)?.try_into().ok()?) as usize;
    cursor += 4;
    if file_count > MAX_CACHE_ARCHIVE_ENTRIES {
        return None;
    }
    let mut files = Vec::with_capacity(file_count.min(4096));
    for _ in 0..file_count {
        let path_len =
            u32::from_le_bytes(payload.get(cursor..cursor + 4)?.try_into().ok()?) as usize;
        cursor += 4;
        if path_len == 0 || path_len > MAX_OWNED_PATH_BYTES {
            return None;
        }
        let path_end = cursor.checked_add(path_len)?;
        let rel =
            super::restore::restore_journal_path_from_bytes(payload.get(cursor..path_end)?).ok()?;
        cursor = path_end;
        let fixed_end = cursor.checked_add(20)?;
        let fixed = payload.get(cursor..fixed_end)?;
        let stamp = OwnedFileStamp {
            size: u64::from_le_bytes(fixed[0..8].try_into().ok()?),
            mtime_secs: i64::from_le_bytes(fixed[8..16].try_into().ok()?),
            mtime_nanos: u32::from_le_bytes(fixed[16..20].try_into().ok()?),
        };
        cursor = fixed_end;
        files.push((rel, stamp));
    }

    let dir_count = u32::from_le_bytes(payload.get(cursor..cursor + 4)?.try_into().ok()?) as usize;
    cursor += 4;
    if dir_count > MAX_CACHE_ARCHIVE_ENTRIES {
        return None;
    }
    let mut empty_dirs = Vec::with_capacity(dir_count.min(4096));
    for _ in 0..dir_count {
        let path_len =
            u32::from_le_bytes(payload.get(cursor..cursor + 4)?.try_into().ok()?) as usize;
        cursor += 4;
        if path_len == 0 || path_len > MAX_OWNED_PATH_BYTES {
            return None;
        }
        let path_end = cursor.checked_add(path_len)?;
        let rel =
            super::restore::restore_journal_path_from_bytes(payload.get(cursor..path_end)?).ok()?;
        cursor = path_end;
        empty_dirs.push(rel);
    }
    if cursor != payload.len() {
        return None;
    }
    Some((recorded_root, files, empty_dirs))
}

pub fn write_child_claimed_outputs(
    claim_dirs: &[PathBuf],
    project_dir: &Path,
    files: &[(PathBuf, OwnedFileStamp)],
    empty_dirs: &[PathBuf],
) {
    if claim_dirs.is_empty() || (files.is_empty() && empty_dirs.is_empty()) {
        return;
    }
    let Ok(canonical_project) = super::canonical_project_dir(project_dir) else {
        return;
    };
    let Some(encoded) = encode_child_claim_record(&canonical_project, files, empty_dirs) else {
        return;
    };
    for dir in claim_dirs {
        if !dir.is_absolute() {
            continue;
        }
        // Never recreate a deleted parent marker directory via `create_dir_all`.
        let Some(parent) = dir.parent() else {
            continue;
        };
        let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
            continue;
        };
        if lpm_common::is_symlink_or_junction(&parent_meta) || !parent_meta.is_dir() {
            continue;
        }
        if !create_private_single_dir(dir) {
            continue;
        }
        let Ok(final_name) = random_private_name("claim-") else {
            continue;
        };
        let final_name = format!("{final_name}.bin");
        let _ = write_private_atomic_file(dir, &final_name, &encoded);
    }
}

pub fn read_child_claimed_outputs(claim_dir: &Path, project_dir: &Path) -> ChildClaimedOutputs {
    let Ok(dir_meta) = std::fs::symlink_metadata(claim_dir) else {
        return ChildClaimedOutputs::default();
    };
    if lpm_common::is_symlink_or_junction(&dir_meta) || !dir_meta.is_dir() {
        return ChildClaimedOutputs::default();
    }
    let Ok(entries) = std::fs::read_dir(claim_dir) else {
        return ChildClaimedOutputs::default();
    };
    let Ok(canonical_project) = super::canonical_project_dir(project_dir) else {
        return ChildClaimedOutputs::default();
    };
    let mut claimed = ChildClaimedOutputs::default();
    let mut files_read = 0usize;
    for entry in entries.flatten() {
        if files_read >= MAX_CHILD_CLAIM_FILES {
            break;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".bin") || name_str.starts_with('.') {
            continue;
        }
        files_read += 1;
        let Ok((bytes, _)) =
            lpm_common::read_file_capped_unlinked(&entry.path(), MAX_OWNED_MANIFEST_BYTES)
        else {
            continue;
        };
        if let Some((recorded_root, files, empty_dirs)) = decode_child_claim_record(&bytes)
            && recorded_root == canonical_project
        {
            for (path, stamp) in files {
                if claimed.files.len() >= MAX_CACHE_ARCHIVE_ENTRIES {
                    break;
                }
                claimed.files.insert((path, stamp));
            }
            for dir in empty_dirs {
                if claimed.empty_dirs.len() >= MAX_CACHE_ARCHIVE_ENTRIES {
                    break;
                }
                claimed.empty_dirs.insert(dir);
            }
        }
    }
    claimed
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct OwnedOutputsManifest {
    pub(super) entries: BTreeMap<PathBuf, OwnedFileStamp>,
    pub(super) empty_dirs: BTreeSet<PathBuf>,
    pub(super) contested: BTreeMap<PathBuf, OwnedFileStamp>,
    pub(super) content_hashes: BTreeMap<PathBuf, [u8; 32]>,
    pub(super) contested_hashes: BTreeMap<PathBuf, [u8; 32]>,
    pub(super) entry_identities: BTreeMap<PathBuf, OwnedFileIdentity>,
    pub(super) contested_identities: BTreeMap<PathBuf, OwnedFileIdentity>,
}

impl OwnedOutputsManifest {
    pub(super) fn encode(&self) -> Option<Vec<u8>> {
        self.encode_with_hashes(true)
    }

    pub(super) fn encode_without_hashes(&self) -> Option<Vec<u8>> {
        self.encode_with_hashes(false)
    }

    fn encode_with_hashes(&self, include_hashes: bool) -> Option<Vec<u8>> {
        if self.entries.len() > MAX_CACHE_ARCHIVE_ENTRIES
            || self.empty_dirs.len() > MAX_CACHE_ARCHIVE_ENTRIES
            || self.contested.len() > MAX_CACHE_ARCHIVE_ENTRIES
        {
            return None;
        }
        let count = u32::try_from(self.entries.len()).ok()?;
        let dir_count = u32::try_from(self.empty_dirs.len()).ok()?;
        let contested_count = u32::try_from(self.contested.len()).ok()?;
        let max_bytes = usize::try_from(MAX_OWNED_MANIFEST_BYTES).unwrap_or(usize::MAX);
        let max_payload = max_bytes.checked_sub(OWNED_CHECKSUM_BYTES)?;
        let per_entry_est = if include_hashes { 105 } else { 53 };
        let mut buf = Vec::with_capacity(
            (20 + OWNED_CHECKSUM_BYTES
                + self.entries.len().saturating_mul(per_entry_est)
                + self.empty_dirs.len().saturating_mul(24)
                + self.contested.len().saturating_mul(72))
            .min(max_bytes),
        );
        buf.extend_from_slice(OWNED_MANIFEST_MAGIC_V5);
        buf.extend_from_slice(&count.to_le_bytes());
        for (relative, stamp) in &self.entries {
            let path_bytes = super::restore::restore_journal_path_bytes(relative);
            if path_bytes.is_empty() || path_bytes.len() > MAX_OWNED_PATH_BYTES {
                return None;
            }
            let path_len = u32::try_from(path_bytes.len()).ok()?;
            let digest = include_hashes
                .then(|| self.content_hashes.get(relative))
                .flatten();
            let identity = include_hashes
                .then(|| self.entry_identities.get(relative))
                .flatten();
            let hash_extra = if digest.is_some() { 33 } else { 1 };
            let identity_extra = if identity.is_some() { 21 } else { 1 };
            let record_len = 4usize
                .saturating_add(path_bytes.len())
                .saturating_add(20)
                .saturating_add(hash_extra)
                .saturating_add(identity_extra);
            if buf.len().saturating_add(record_len) > max_payload {
                return None;
            }
            buf.extend_from_slice(&path_len.to_le_bytes());
            buf.extend_from_slice(&path_bytes);
            buf.extend_from_slice(&stamp.size.to_le_bytes());
            buf.extend_from_slice(&stamp.mtime_secs.to_le_bytes());
            buf.extend_from_slice(&stamp.mtime_nanos.to_le_bytes());
            if let Some(digest) = digest {
                buf.push(1);
                buf.extend_from_slice(digest);
            } else {
                buf.push(0);
            }
            if let Some(identity) = identity {
                buf.push(1);
                buf.extend_from_slice(&identity.ctime_secs.to_le_bytes());
                buf.extend_from_slice(&identity.ctime_nanos.to_le_bytes());
                buf.extend_from_slice(&identity.inode.to_le_bytes());
            } else {
                buf.push(0);
            }
        }
        if buf.len().saturating_add(4) > max_payload {
            return None;
        }
        buf.extend_from_slice(&dir_count.to_le_bytes());
        for relative in &self.empty_dirs {
            let path_bytes = super::restore::restore_journal_path_bytes(relative);
            if path_bytes.is_empty() || path_bytes.len() > MAX_OWNED_PATH_BYTES {
                return None;
            }
            let path_len = u32::try_from(path_bytes.len()).ok()?;
            let record_len = 4usize.saturating_add(path_bytes.len());
            if buf.len().saturating_add(record_len) > max_payload {
                return None;
            }
            buf.extend_from_slice(&path_len.to_le_bytes());
            buf.extend_from_slice(&path_bytes);
        }
        if buf.len().saturating_add(4) > max_payload {
            return None;
        }
        buf.extend_from_slice(&contested_count.to_le_bytes());
        for (relative, stamp) in &self.contested {
            let path_bytes = super::restore::restore_journal_path_bytes(relative);
            if path_bytes.is_empty() || path_bytes.len() > MAX_OWNED_PATH_BYTES {
                return None;
            }
            let path_len = u32::try_from(path_bytes.len()).ok()?;
            let digest = include_hashes
                .then(|| self.contested_hashes.get(relative))
                .flatten();
            let identity = include_hashes
                .then(|| self.contested_identities.get(relative))
                .flatten();
            let hash_extra = if digest.is_some() { 33 } else { 1 };
            let identity_extra = if identity.is_some() { 21 } else { 1 };
            let record_len = 4usize
                .saturating_add(path_bytes.len())
                .saturating_add(20)
                .saturating_add(hash_extra)
                .saturating_add(identity_extra);
            if buf.len().saturating_add(record_len) > max_payload {
                return None;
            }
            buf.extend_from_slice(&path_len.to_le_bytes());
            buf.extend_from_slice(&path_bytes);
            buf.extend_from_slice(&stamp.size.to_le_bytes());
            buf.extend_from_slice(&stamp.mtime_secs.to_le_bytes());
            buf.extend_from_slice(&stamp.mtime_nanos.to_le_bytes());
            if let Some(digest) = digest {
                buf.push(1);
                buf.extend_from_slice(digest);
            } else {
                buf.push(0);
            }
            if let Some(identity) = identity {
                buf.push(1);
                buf.extend_from_slice(&identity.ctime_secs.to_le_bytes());
                buf.extend_from_slice(&identity.ctime_nanos.to_le_bytes());
                buf.extend_from_slice(&identity.inode.to_le_bytes());
            } else {
                buf.push(0);
            }
        }
        let checksum = blake3::hash(&buf);
        buf.extend_from_slice(checksum.as_bytes());
        Some(buf)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 12 + OWNED_CHECKSUM_BYTES {
            return None;
        }
        let version: u8 = match &bytes[..8] {
            magic if magic == OWNED_MANIFEST_MAGIC_V5 => 5,
            magic if magic == OWNED_MANIFEST_MAGIC_V4 => 4,
            magic if magic == OWNED_MANIFEST_MAGIC_V3 => 3,
            magic if magic == OWNED_MANIFEST_MAGIC_V2 => 2,
            magic if magic == OWNED_MANIFEST_MAGIC_V1 => 1,
            _ => return None,
        };
        let payload_len = bytes.len() - OWNED_CHECKSUM_BYTES;
        let (payload, expected_checksum) = bytes.split_at(payload_len);
        if blake3::hash(payload).as_bytes() != expected_checksum {
            return None;
        }
        let count = u32::from_le_bytes(payload[8..12].try_into().ok()?) as usize;
        if count > MAX_CACHE_ARCHIVE_ENTRIES {
            return None;
        }
        let mut cursor = 12usize;
        let mut entries = BTreeMap::new();
        let mut content_hashes = BTreeMap::new();
        let mut entry_identities = BTreeMap::new();
        for _ in 0..count {
            let len_end = cursor.checked_add(4)?;
            let path_len =
                u32::from_le_bytes(payload.get(cursor..len_end)?.try_into().ok()?) as usize;
            cursor = len_end;
            if path_len == 0 || path_len > MAX_OWNED_PATH_BYTES {
                return None;
            }
            let path_end = cursor.checked_add(path_len)?;
            let relative =
                super::restore::restore_journal_path_from_bytes(payload.get(cursor..path_end)?)
                    .ok()?;
            cursor = path_end;
            let fixed_end = cursor.checked_add(20)?;
            let fixed = payload.get(cursor..fixed_end)?;
            let size = u64::from_le_bytes(fixed[0..8].try_into().ok()?);
            let mtime_secs = i64::from_le_bytes(fixed[8..16].try_into().ok()?);
            let mtime_nanos = u32::from_le_bytes(fixed[16..20].try_into().ok()?);
            cursor = fixed_end;
            if version >= 4 {
                let has_hash = *payload.get(cursor)?;
                cursor += 1;
                match has_hash {
                    0 => {}
                    1 => {
                        let hash_end = cursor.checked_add(32)?;
                        let digest: [u8; 32] = payload.get(cursor..hash_end)?.try_into().ok()?;
                        cursor = hash_end;
                        content_hashes.insert(relative.clone(), digest);
                    }
                    _ => return None,
                }
            }
            if version >= 5 {
                let has_identity = *payload.get(cursor)?;
                cursor += 1;
                match has_identity {
                    0 => {}
                    1 => {
                        let id_end = cursor.checked_add(20)?;
                        let id_bytes = payload.get(cursor..id_end)?;
                        cursor = id_end;
                        entry_identities.insert(
                            relative.clone(),
                            OwnedFileIdentity {
                                ctime_secs: i64::from_le_bytes(id_bytes[0..8].try_into().ok()?),
                                ctime_nanos: u32::from_le_bytes(id_bytes[8..12].try_into().ok()?),
                                inode: u64::from_le_bytes(id_bytes[12..20].try_into().ok()?),
                            },
                        );
                    }
                    _ => return None,
                }
            }
            entries.insert(
                relative,
                OwnedFileStamp {
                    size,
                    mtime_secs,
                    mtime_nanos,
                },
            );
        }
        let mut empty_dirs = BTreeSet::new();
        if version >= 2 {
            let dir_count_end = cursor.checked_add(4)?;
            let dir_count =
                u32::from_le_bytes(payload.get(cursor..dir_count_end)?.try_into().ok()?) as usize;
            cursor = dir_count_end;
            if dir_count > MAX_CACHE_ARCHIVE_ENTRIES {
                return None;
            }
            for _ in 0..dir_count {
                let len_end = cursor.checked_add(4)?;
                let path_len =
                    u32::from_le_bytes(payload.get(cursor..len_end)?.try_into().ok()?) as usize;
                cursor = len_end;
                if path_len == 0 || path_len > MAX_OWNED_PATH_BYTES {
                    return None;
                }
                let path_end = cursor.checked_add(path_len)?;
                let relative =
                    super::restore::restore_journal_path_from_bytes(payload.get(cursor..path_end)?)
                        .ok()?;
                cursor = path_end;
                empty_dirs.insert(relative);
            }
        }
        let mut contested = BTreeMap::new();
        let mut contested_hashes = BTreeMap::new();
        let mut contested_identities = BTreeMap::new();
        if version >= 3 {
            let contested_count_end = cursor.checked_add(4)?;
            let contested_count =
                u32::from_le_bytes(payload.get(cursor..contested_count_end)?.try_into().ok()?)
                    as usize;
            cursor = contested_count_end;
            if contested_count > MAX_CACHE_ARCHIVE_ENTRIES {
                return None;
            }
            for _ in 0..contested_count {
                let len_end = cursor.checked_add(4)?;
                let path_len =
                    u32::from_le_bytes(payload.get(cursor..len_end)?.try_into().ok()?) as usize;
                cursor = len_end;
                if path_len == 0 || path_len > MAX_OWNED_PATH_BYTES {
                    return None;
                }
                let path_end = cursor.checked_add(path_len)?;
                let relative =
                    super::restore::restore_journal_path_from_bytes(payload.get(cursor..path_end)?)
                        .ok()?;
                cursor = path_end;
                let fixed_end = cursor.checked_add(20)?;
                let fixed = payload.get(cursor..fixed_end)?;
                let stamp = OwnedFileStamp {
                    size: u64::from_le_bytes(fixed[0..8].try_into().ok()?),
                    mtime_secs: i64::from_le_bytes(fixed[8..16].try_into().ok()?),
                    mtime_nanos: u32::from_le_bytes(fixed[16..20].try_into().ok()?),
                };
                cursor = fixed_end;
                if version >= 5 {
                    let has_hash = *payload.get(cursor)?;
                    cursor += 1;
                    match has_hash {
                        0 => {}
                        1 => {
                            let hash_end = cursor.checked_add(32)?;
                            let digest: [u8; 32] =
                                payload.get(cursor..hash_end)?.try_into().ok()?;
                            cursor = hash_end;
                            contested_hashes.insert(relative.clone(), digest);
                        }
                        _ => return None,
                    }
                    let has_identity = *payload.get(cursor)?;
                    cursor += 1;
                    match has_identity {
                        0 => {}
                        1 => {
                            let id_end = cursor.checked_add(20)?;
                            let id_bytes = payload.get(cursor..id_end)?;
                            cursor = id_end;
                            contested_identities.insert(
                                relative.clone(),
                                OwnedFileIdentity {
                                    ctime_secs: i64::from_le_bytes(id_bytes[0..8].try_into().ok()?),
                                    ctime_nanos: u32::from_le_bytes(
                                        id_bytes[8..12].try_into().ok()?,
                                    ),
                                    inode: u64::from_le_bytes(id_bytes[12..20].try_into().ok()?),
                                },
                            );
                        }
                        _ => return None,
                    }
                }
                contested.insert(relative, stamp);
            }
        }
        if cursor != payload.len() {
            return None;
        }
        Some(Self {
            entries,
            empty_dirs,
            contested,
            content_hashes,
            contested_hashes,
            entry_identities,
            contested_identities,
        })
    }
}

const OWNED_OUTPUTS_PROJECT_ROOT_FILE: &str = ".project-root";

fn project_subfolder_name(canonical_project: &Path) -> String {
    let mut hasher = Sha256::new();
    super::hash_path_identity(&mut hasher, canonical_project);
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

fn task_manifest_file_name(task_name: &str) -> String {
    let mut task_hasher = Sha256::new();
    task_hasher.update(task_name.as_bytes());
    let task_digest = task_hasher.finalize();
    format!("{}.bin", hex::encode(&task_digest[..16]))
}

pub(super) fn project_manifests_dir_path(root: &LpmRoot, canonical_project: &Path) -> PathBuf {
    root.cache_tasks()
        .join(OWNED_OUTPUTS_DIR_NAME)
        .join(project_subfolder_name(canonical_project))
}

pub(super) fn manifest_file_path(
    root: &LpmRoot,
    canonical_project: &Path,
    task_name: &str,
) -> PathBuf {
    project_manifests_dir_path(root, canonical_project).join(task_manifest_file_name(task_name))
}

fn encode_project_root_bytes(canonical_project: &Path) -> Option<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let bytes = canonical_project.as_os_str().as_bytes();
        (!bytes.is_empty() && bytes.len() <= 64 * 1024).then(|| bytes.to_vec())
    }
    #[cfg(not(unix))]
    {
        let text = canonical_project.to_str()?;
        let bytes = text.as_bytes();
        (!bytes.is_empty() && bytes.len() <= 64 * 1024).then(|| bytes.to_vec())
    }
}

fn decode_project_root_bytes(bytes: &[u8]) -> Option<PathBuf> {
    if bytes.is_empty() || bytes.len() > 64 * 1024 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

pub(super) fn prune_stale_owned_manifests(tasks_dir: &cap_std::fs::Dir) -> Result<(), LpmError> {
    let owned_dir = match tasks_dir.open_dir_nofollow(OWNED_OUTPUTS_DIR_NAME) {
        Ok(dir) => dir,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Ok(()),
    };
    let Ok(meta) = owned_dir.dir_metadata() else {
        return Ok(());
    };
    if !meta.is_dir() || super::cap_metadata_is_link_or_reparse(&meta) {
        return Ok(());
    }
    for entry in owned_dir.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let Ok(entry_meta) = owned_dir.symlink_metadata(&name) else {
            continue;
        };
        if !entry_meta.is_dir() || super::cap_metadata_is_link_or_reparse(&entry_meta) {
            continue;
        }
        let Ok(project_dir) = owned_dir.open_dir_nofollow(&name) else {
            continue;
        };
        let is_missing = match project_dir.read(OWNED_OUTPUTS_PROJECT_ROOT_FILE) {
            Ok(bytes) => decode_project_root_bytes(&bytes).is_some_and(|recorded| {
                matches!(
                    std::fs::symlink_metadata(&recorded),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                )
            }),
            Err(_) => false,
        };
        drop(project_dir);
        if is_missing {
            let _ = super::remove_open_directory_entry_inner(&owned_dir, &name, false);
        }
    }
    Ok(())
}

pub(super) fn load_owned_manifest(
    root: &LpmRoot,
    canonical_project: &Path,
    task_name: &str,
) -> OwnedOutputsManifest {
    let path = manifest_file_path(root, canonical_project, task_name);
    let Ok(bytes) = lpm_common::read_file_capped(&path, MAX_OWNED_MANIFEST_BYTES) else {
        return OwnedOutputsManifest::default();
    };
    OwnedOutputsManifest::decode(&bytes).unwrap_or_default()
}

pub(super) struct LazySiblingOwned<'a> {
    root: &'a LpmRoot,
    canonical_project: &'a Path,
    task_name: Option<&'a str>,
    loaded: std::cell::OnceCell<HashSet<(PathBuf, OwnedFileStamp)>>,
}

impl<'a> LazySiblingOwned<'a> {
    pub(super) fn new(
        root: &'a LpmRoot,
        canonical_project: &'a Path,
        task_name: Option<&'a str>,
    ) -> Self {
        Self {
            root,
            canonical_project,
            task_name,
            loaded: std::cell::OnceCell::new(),
        }
    }

    pub(super) fn contains_live_stamp(&self, relative: &Path, stamp: OwnedFileStamp) -> bool {
        let Some(task_name) = self.task_name else {
            return false;
        };
        let stamped = self.loaded.get_or_init(|| {
            load_sibling_owned_stamped(self.root, self.canonical_project, task_name)
        });
        stamped.contains(&(relative.to_path_buf(), stamp))
    }
}

pub(super) fn load_sibling_owned_stamped(
    root: &LpmRoot,
    canonical_project: &Path,
    current_task_name: &str,
) -> HashSet<(PathBuf, OwnedFileStamp)> {
    let dir_path = project_manifests_dir_path(root, canonical_project);
    let Ok(entries) = std::fs::read_dir(&dir_path) else {
        return HashSet::new();
    };
    let self_name = task_manifest_file_name(current_task_name);
    let mut stamped = HashSet::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".bin") || name_str == self_name {
            continue;
        }
        let Ok(bytes) = lpm_common::read_file_capped(&entry.path(), MAX_OWNED_MANIFEST_BYTES)
        else {
            continue;
        };
        if let Some(manifest) = OwnedOutputsManifest::decode(&bytes) {
            for (path, stamp) in manifest.entries {
                stamped.insert((path, stamp));
            }
        }
    }
    stamped
}

pub(super) fn remove_owned_manifest_if_exists(
    root: &LpmRoot,
    canonical_project: &Path,
    task_name: &str,
) {
    let path = manifest_file_path(root, canonical_project, task_name);
    if std::fs::symlink_metadata(&path).is_ok() {
        let _ = std::fs::remove_file(&path);
    }
}

pub(super) fn save_owned_manifest(
    root: &LpmRoot,
    canonical_project: &Path,
    task_name: &str,
    manifest: &OwnedOutputsManifest,
) {
    let Some(bytes) = manifest
        .encode()
        .or_else(|| manifest.encode_without_hashes())
    else {
        remove_owned_manifest_if_exists(root, canonical_project, task_name);
        return;
    };
    let Ok(Some(cache)) = open_task_cache_raw(root, true) else {
        return;
    };
    let Ok(Some(owned_root)) = open_or_create_directory_with(
        &cache.tasks,
        OWNED_OUTPUTS_DIR_NAME,
        true,
        false,
        "owned outputs manifest directory",
    ) else {
        return;
    };
    let project_dir_name = project_subfolder_name(canonical_project);
    let Ok(Some(dir)) = open_or_create_directory_with(
        &owned_root,
        &project_dir_name,
        true,
        false,
        "project owned outputs manifest directory",
    ) else {
        return;
    };
    if dir
        .symlink_metadata(OWNED_OUTPUTS_PROJECT_ROOT_FILE)
        .is_err()
        && let Some(root_bytes) = encode_project_root_bytes(canonical_project)
        && let Ok(tmp_root) = random_private_name(".root-tmp-")
        && let Ok(mut file) = super::create_private_cache_file(&dir, &tmp_root)
    {
        let ok = file.write_all(&root_bytes).is_ok();
        drop(file);
        if !ok
            || dir
                .rename(&tmp_root, &dir, OWNED_OUTPUTS_PROJECT_ROOT_FILE)
                .is_err()
        {
            let _ = dir.remove_file(&tmp_root);
        }
    }
    let final_name = task_manifest_file_name(task_name);
    let Ok(tmp_name) = random_private_name(".owned-tmp-") else {
        return;
    };
    let Ok(mut file) = super::create_private_cache_file(&dir, &tmp_name) else {
        return;
    };
    if file.write_all(&bytes).is_err() {
        let _ = dir.remove_file(&tmp_name);
        return;
    }
    drop(file);
    if dir.rename(&tmp_name, &dir, &final_name).is_err() {
        let _ = dir.remove_file(&tmp_name);
    }
}

pub(super) fn save_owned_manifest_if_changed(
    root: &LpmRoot,
    canonical_project: &Path,
    task_name: &str,
    previous: Option<&OwnedOutputsManifest>,
    updated: &OwnedOutputsManifest,
) {
    if manifest_file_path(root, canonical_project, task_name).is_file()
        && let Some(prev) = previous
    {
        if prev == updated {
            return;
        }
        if prev.content_hashes.is_empty()
            && prev.contested_hashes.is_empty()
            && prev.entry_identities.is_empty()
            && prev.contested_identities.is_empty()
            && prev.entries == updated.entries
            && prev.empty_dirs == updated.empty_dirs
            && prev.contested == updated.contested
            && updated.encode().is_none()
        {
            return;
        }
    }
    save_owned_manifest(root, canonical_project, task_name, updated);
}

pub(super) fn capture_manifest_for_files(
    canonical_project: &Path,
    files: &[PathBuf],
    empty_dirs: &[PathBuf],
    precomputed_stamps: Option<&HashMap<PathBuf, (OwnedFileStamp, Option<OwnedFileIdentity>)>>,
    restored_hashes: Option<&BTreeMap<PathBuf, [u8; 32]>>,
) -> OwnedOutputsManifest {
    let inspect_one =
        |relative: &PathBuf| -> Option<(PathBuf, OwnedFileStamp, Option<OwnedFileIdentity>)> {
            if let Some((stamp, identity)) =
                precomputed_stamps.and_then(|map| map.get(relative).copied())
            {
                return Some((relative.clone(), stamp, identity));
            }
            let full = canonical_project.join(relative);
            let meta = std::fs::symlink_metadata(&full).ok()?;
            if lpm_common::is_symlink_or_junction(&meta) {
                return None;
            }
            let stamp = OwnedFileStamp::from_metadata(&meta)?;
            let query_windows_change_time =
                restored_hashes.is_some_and(|hashes| hashes.contains_key(relative));
            let identity =
                OwnedFileIdentity::from_path_and_metadata(&full, &meta, query_windows_change_time);
            Some((relative.clone(), stamp, identity))
        };

    let inspected: Vec<_> =
        if precomputed_stamps.is_none() && files.len() >= PARALLEL_STAT_THRESHOLD {
            files.par_iter().filter_map(inspect_one).collect()
        } else {
            files.iter().filter_map(inspect_one).collect()
        };

    let mut entries = BTreeMap::new();
    let mut content_hashes = BTreeMap::new();
    let mut entry_identities = BTreeMap::new();
    for (relative, stamp, identity) in inspected {
        if let Some(&hash) = restored_hashes.and_then(|hashes| hashes.get(&relative)) {
            content_hashes.insert(relative.clone(), hash);
        }
        if let Some(identity) = identity {
            entry_identities.insert(relative.clone(), identity);
        }
        entries.insert(relative, stamp);
    }
    let empty_dirs: BTreeSet<PathBuf> = empty_dirs.iter().cloned().collect();
    OwnedOutputsManifest {
        entries,
        empty_dirs,
        contested: BTreeMap::new(),
        content_hashes,
        contested_hashes: BTreeMap::new(),
        entry_identities,
        contested_identities: BTreeMap::new(),
    }
}

pub(super) struct SelectedOwnedOutputs {
    pub(super) owned_files: Vec<PathBuf>,
    pub(super) owned_empty_dirs: Vec<String>,
    pub(super) untouched_unowned_files: Vec<PathBuf>,
    pub(super) manifest: OwnedOutputsManifest,
}

pub(super) struct PostArchiveSiblingCheck {
    pub(super) contested_paths: Vec<PathBuf>,
    pub(super) skip_without_contesting: Vec<PathBuf>,
}

impl PostArchiveSiblingCheck {
    pub(super) fn has_blockers(&self) -> bool {
        !self.contested_paths.is_empty() || !self.skip_without_contesting.is_empty()
    }
}

#[cfg(test)]
thread_local! {
    static SIBLING_PER_PATTERN_COMPILES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn take_sibling_per_pattern_compiles() -> usize {
    SIBLING_PER_PATTERN_COMPILES.with(|count| count.replace(0))
}

fn strip_leading_dot_slash(pattern: &str) -> Option<&str> {
    pattern
        .strip_prefix("./")
        .or_else(|| pattern.strip_prefix(".\\"))
}

fn project_top_level_bang_roots(canonical_project: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(canonical_project) else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with('!')
        {
            roots.push(name.to_owned());
        }
    }
    roots.sort_unstable();
    roots.dedup();
    roots
}

fn is_negated_output_pattern(pattern: &str) -> bool {
    let mut rest = pattern;
    while let Some(stripped) = strip_leading_dot_slash(rest) {
        rest = stripped;
    }
    rest.starts_with('!')
}

fn bang_root_list_matches_segment(seg: &PreTokenizedSeg, roots: &[String]) -> bool {
    roots
        .iter()
        .any(|name| seg.intersects(&PreTokenizedSeg::from_segment(name.clone())))
}

fn is_inactive_negated_pattern(
    pattern: &str,
    canonical_project: &Path,
    pre_run_bang_roots: &[String],
    owned_bang_roots: &[String],
    disk_bang_roots: &mut Option<Vec<String>>,
) -> bool {
    if !is_negated_output_pattern(pattern) {
        return false;
    }
    let mut rest = pattern;
    while let Some(stripped) = strip_leading_dot_slash(rest) {
        rest = stripped;
    }
    let trimmed_end = rest.trim_end_matches(['/', '\\']);
    let stripped = trimmed_end
        .strip_suffix("\\**\\*")
        .or_else(|| trimmed_end.strip_suffix("\\**"))
        .unwrap_or(trimmed_end)
        .trim_end_matches(['/', '\\']);
    #[cfg(windows)]
    let first_seg = stripped.split(['/', '\\']).next().unwrap_or("");
    #[cfg(not(windows))]
    let first_seg = stripped.split('/').next().unwrap_or("");
    if first_seg.is_empty() {
        return true;
    }
    let seg_matcher = PreTokenizedSeg::from_segment(first_seg.to_owned());
    if bang_root_list_matches_segment(&seg_matcher, owned_bang_roots)
        || bang_root_list_matches_segment(&seg_matcher, pre_run_bang_roots)
    {
        return false;
    }
    if first_seg.contains(['*', '?', '[', ']', '{', '}']) {
        let live_roots =
            disk_bang_roots.get_or_insert_with(|| project_top_level_bang_roots(canonical_project));
        return !bang_root_list_matches_segment(&seg_matcher, live_roots);
    }
    std::fs::symlink_metadata(canonical_project.join(first_seg)).is_err()
}

#[cfg(any(target_os = "macos", windows))]
fn fold_ascii_case_mask(mut ascii: u128) -> u128 {
    let lower_mask: u128 = ((1u128 << 26) - 1) << (b'a' as u32);
    let upper_mask: u128 = ((1u128 << 26) - 1) << (b'A' as u32);
    let lower_bits = (ascii & lower_mask) >> (b'a' as u32);
    let upper_bits = (ascii & upper_mask) >> (b'A' as u32);
    let combined = lower_bits | upper_bits;
    ascii |= (combined << (b'a' as u32)) | (combined << (b'A' as u32));
    ascii
}

fn push_normalized_literal_run(tokens: &mut Vec<SegToken>, run: &str) {
    if run.is_empty() {
        return;
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        for folded in lpm_common::project_glob::fold_case_insensitive_literal(run) {
            match folded {
                lpm_common::project_glob::FoldedGlobChar::Literal(c) => {
                    tokens.push(SegToken::Literal(c));
                }
                lpm_common::project_glob::FoldedGlobChar::Wildcard => {
                    if !matches!(tokens.last(), Some(SegToken::AnySeq)) {
                        tokens.push(SegToken::AnySeq);
                    }
                }
            }
        }
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        for c in run.chars() {
            tokens.push(SegToken::Literal(c));
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum SegToken {
    Literal(char),
    AnyChar,
    AnySeq,
    CharClass { ascii: u128, non_ascii: bool },
}

impl SegToken {
    fn intersects_single(self, other: Self) -> bool {
        match (self, other) {
            (Self::AnyChar, _) | (_, Self::AnyChar) | (Self::AnySeq, _) | (_, Self::AnySeq) => true,
            (Self::Literal(a), Self::Literal(b)) => a == b,
            (Self::Literal(c), Self::CharClass { ascii, non_ascii })
            | (Self::CharClass { ascii, non_ascii }, Self::Literal(c)) => {
                if c.is_ascii() {
                    (ascii & (1u128 << (c as u32))) != 0
                } else {
                    non_ascii
                }
            }
            (
                Self::CharClass {
                    ascii: a1,
                    non_ascii: n1,
                },
                Self::CharClass {
                    ascii: a2,
                    non_ascii: n2,
                },
            ) => (a1 & a2) != 0 || (n1 && n2),
        }
    }
}

fn parse_ascii_char_class(chars: &[char], open_idx: usize) -> Option<(SegToken, usize)> {
    let mut idx = open_idx + 1;
    if idx >= chars.len() {
        return None;
    }
    let negated = chars[idx] == '!';
    if negated {
        idx += 1;
    }
    if idx >= chars.len() {
        return None;
    }
    let mut ascii = 0u128;
    let mut has_item = false;
    if chars[idx] == ']' {
        if idx + 2 < chars.len() && chars[idx + 1] == '-' && chars[idx + 2] != ']' {
            let end = chars[idx + 2];
            if !end.is_ascii() || ']' > end {
                return None;
            }
            for byte in b']'..=(end as u8) {
                ascii |= 1u128 << (byte as u32);
            }
            has_item = true;
            idx += 3;
        } else {
            ascii |= 1u128 << (b']' as u32);
            has_item = true;
            idx += 1;
        }
    }
    while idx < chars.len() && chars[idx] != ']' {
        let ch = chars[idx];
        if !ch.is_ascii() {
            return None;
        }
        if idx + 2 < chars.len() && chars[idx + 1] == '-' && chars[idx + 2] != ']' {
            let end = chars[idx + 2];
            if !end.is_ascii() || ch > end {
                return None;
            }
            for byte in (ch as u8)..=(end as u8) {
                ascii |= 1u128 << (byte as u32);
            }
            has_item = true;
            idx += 3;
        } else {
            ascii |= 1u128 << (ch as u32);
            has_item = true;
            idx += 1;
        }
    }
    if idx >= chars.len() || chars[idx] != ']' || !has_item {
        return None;
    }
    let final_ascii = if negated { !ascii } else { ascii };
    #[cfg(any(target_os = "macos", windows))]
    let final_ascii = fold_ascii_case_mask(final_ascii);
    let token = SegToken::CharClass {
        ascii: final_ascii,
        non_ascii: negated,
    };
    Some((token, idx + 1))
}

fn tokenize_glob_segment(seg: &str) -> Vec<SegToken> {
    let chars: Vec<char> = seg.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut literal_run = String::new();
    let mut idx = 0usize;
    while idx < chars.len() {
        match chars[idx] {
            '*' => {
                push_normalized_literal_run(&mut tokens, &literal_run);
                literal_run.clear();
                idx += 1;
                if !matches!(tokens.last(), Some(SegToken::AnySeq)) {
                    tokens.push(SegToken::AnySeq);
                }
            }
            '?' => {
                push_normalized_literal_run(&mut tokens, &literal_run);
                literal_run.clear();
                idx += 1;
                tokens.push(SegToken::AnyChar);
            }
            '[' => {
                push_normalized_literal_run(&mut tokens, &literal_run);
                literal_run.clear();
                if let Some((class_tok, next_idx)) = parse_ascii_char_class(&chars, idx) {
                    idx = next_idx;
                    tokens.push(class_tok);
                } else {
                    let mut scan = idx + 1;
                    if scan < chars.len() && chars[scan] == '!' {
                        scan += 1;
                    }
                    if scan < chars.len() && chars[scan] == ']' {
                        scan += 1;
                    }
                    if let Some(rel_close) = chars[scan..].iter().position(|&c| c == ']') {
                        idx = scan + rel_close + 1;
                    } else {
                        idx = chars.len();
                    }
                    if !matches!(tokens.last(), Some(SegToken::AnySeq)) {
                        tokens.push(SegToken::AnySeq);
                    }
                }
            }
            '{' => {
                push_normalized_literal_run(&mut tokens, &literal_run);
                literal_run.clear();
                let mut depth = 1usize;
                idx += 1;
                while idx < chars.len() && depth > 0 {
                    match chars[idx] {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        _ => {}
                    }
                    idx += 1;
                }
                if !matches!(tokens.last(), Some(SegToken::AnySeq)) {
                    tokens.push(SegToken::AnySeq);
                }
            }
            c => {
                idx += 1;
                literal_run.push(c);
            }
        }
    }
    push_normalized_literal_run(&mut tokens, &literal_run);
    tokens
}

const MAX_DP_TOKENS: usize = 128;
const MAX_DP_SEGMENTS: usize = 64;

fn tokens_may_intersect(ta: &[SegToken], tb: &[SegToken], widen_wildcards: bool) -> bool {
    let (m, n) = (ta.len(), tb.len());
    if m > MAX_DP_TOKENS || n > MAX_DP_TOKENS {
        return true;
    }
    let norm = |t: SegToken| {
        if widen_wildcards && matches!(t, SegToken::AnyChar | SegToken::CharClass { .. }) {
            SegToken::AnySeq
        } else {
            t
        }
    };
    let mut next_row = [false; MAX_DP_TOKENS + 1];
    let mut cur_row = [false; MAX_DP_TOKENS + 1];
    next_row[n] = true;
    for j in (0..n).rev() {
        next_row[j] = matches!(norm(tb[j]), SegToken::AnySeq) && next_row[j + 1];
    }
    for i in (0..m).rev() {
        let a_tok = norm(ta[i]);
        cur_row[n] = matches!(a_tok, SegToken::AnySeq) && next_row[n];
        for j in (0..n).rev() {
            let b_tok = norm(tb[j]);
            cur_row[j] = match (a_tok, b_tok) {
                (SegToken::AnySeq, SegToken::AnySeq) => {
                    next_row[j] || cur_row[j + 1] || next_row[j + 1]
                }
                (SegToken::AnySeq, _) => next_row[j] || cur_row[j + 1],
                (_, SegToken::AnySeq) => cur_row[j + 1] || next_row[j],
                (x, y) => x.intersects_single(y) && next_row[j + 1],
            };
        }
        std::mem::swap(&mut cur_row, &mut next_row);
    }
    next_row[0]
}

enum PreTokenizedSeg {
    AnyTree,
    Single {
        raw: String,
        glob: Vec<SegToken>,
        literal_brackets: Option<Vec<SegToken>>,
    },
}

impl PreTokenizedSeg {
    fn from_segment(seg: String) -> Self {
        if seg == "**" {
            return Self::AnyTree;
        }
        let glob = tokenize_glob_segment(&seg);
        let literal_brackets = seg.contains(['[', ']']).then(|| {
            let mut toks = Vec::with_capacity(seg.len());
            push_normalized_literal_run(&mut toks, &seg);
            toks
        });
        Self::Single {
            raw: seg,
            glob,
            literal_brackets,
        }
    }

    fn intersects(&self, other: &Self) -> bool {
        let (
            Self::Single {
                raw: ra,
                glob: ga,
                literal_brackets: la,
            },
            Self::Single {
                raw: rb,
                glob: gb,
                literal_brackets: lb,
            },
        ) = (self, other)
        else {
            return true;
        };
        if ra == rb || ra == "*" || rb == "*" {
            return true;
        }
        #[cfg(any(target_os = "macos", windows))]
        if !ra.contains(['[', ']'])
            && !rb.contains(['[', ']'])
            && ra.is_ascii()
            && rb.is_ascii()
            && ra.eq_ignore_ascii_case(rb)
        {
            return true;
        }
        #[cfg(any(target_os = "macos", windows))]
        let widen_wildcards = !ra.is_ascii() || !rb.is_ascii();
        #[cfg(not(any(target_os = "macos", windows)))]
        let widen_wildcards = false;
        if tokens_may_intersect(ga, gb, widen_wildcards) {
            return true;
        }
        if let Some(al) = la
            && tokens_may_intersect(al, gb, widen_wildcards)
        {
            return true;
        }
        if let Some(bl) = lb
            && tokens_may_intersect(ga, bl, widen_wildcards)
        {
            return true;
        }
        if let (Some(al), Some(bl)) = (la, lb)
            && tokens_may_intersect(al, bl, widen_wildcards)
        {
            return true;
        }
        false
    }
}

struct NormalizedGlob {
    raw: String,
    literal_prefix: Vec<String>,
    segments: Vec<PreTokenizedSeg>,
}

impl NormalizedGlob {
    fn parse(pattern: &str, canonical_project: Option<&Path>) -> Self {
        #[cfg(windows)]
        let normalized_owned = pattern.replace('\\', "/");
        #[cfg(windows)]
        let mut rest: &str = &normalized_owned;
        #[cfg(not(windows))]
        let mut rest: &str = pattern;

        while let Some(stripped) = strip_leading_dot_slash(rest) {
            rest = stripped;
        }

        let had_trailing_sep = rest.ends_with(['/', '\\']);
        let trimmed_end = rest.trim_end_matches(['/', '\\']);
        let stripped_backslash_tree = trimmed_end
            .strip_suffix("\\**\\*")
            .or_else(|| trimmed_end.strip_suffix("\\**"));
        let (body, forced_tree) = match stripped_backslash_tree {
            Some(prefix) => (prefix, true),
            None => (trimmed_end, false),
        };
        let trailing_slash = forced_tree || had_trailing_sep;
        let trimmed = body.trim_end_matches(['/', '\\']);
        let trailing_dot = trimmed == "." || trimmed.ends_with("/.") || trimmed.ends_with("\\.");

        let mut targets_tree =
            trailing_slash || trailing_dot || super::pattern_targets_directory_tree(trimmed);
        if targets_tree
            && !trailing_slash
            && !trailing_dot
            && !trimmed.contains(['*', '?', '[', ']', '{', '}'])
            && let Some(project) = canonical_project
            && std::fs::symlink_metadata(project.join(trimmed))
                .is_ok_and(|meta| !lpm_common::is_symlink_or_junction(&meta) && meta.is_file())
        {
            targets_tree = false;
        }

        let mut raw_segs: Vec<String> = trimmed
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .map(ToOwned::to_owned)
            .collect();
        raw_segs.dedup_by(|a, b| a == "**" && b == "**");
        if targets_tree && raw_segs.last().map(String::as_str) != Some("**") {
            raw_segs.push("**".to_string());
        }

        let mut literal_prefix = Vec::new();
        for seg in &raw_segs {
            if seg.contains(['*', '?', '[', ']', '{', '}']) {
                break;
            }
            #[cfg(any(target_os = "macos", windows))]
            {
                let Some(folded) = folded_literal_prefix_segment(seg) else {
                    break;
                };
                literal_prefix.push(folded);
            }
            #[cfg(not(any(target_os = "macos", windows)))]
            literal_prefix.push(seg.clone());
        }
        let segments = raw_segs
            .into_iter()
            .map(PreTokenizedSeg::from_segment)
            .collect();

        Self {
            raw: pattern.to_owned(),
            literal_prefix,
            segments,
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    fn parse_literal_path(relative: &Path, as_tree: bool) -> Self {
        let mut literal_prefix = Vec::new();
        let mut prefix_open = true;
        let mut segments = Vec::new();
        for component in relative.components() {
            let std::path::Component::Normal(part) = component else {
                continue;
            };
            if let Some(text) = part.to_str() {
                if prefix_open {
                    if let Some(folded) = folded_literal_prefix_segment(text) {
                        literal_prefix.push(folded);
                    } else {
                        prefix_open = false;
                    }
                }
                let mut toks = Vec::with_capacity(text.len());
                push_normalized_literal_run(&mut toks, text);
                segments.push(PreTokenizedSeg::Single {
                    raw: text.to_owned(),
                    glob: toks,
                    literal_brackets: None,
                });
            } else {
                prefix_open = false;
                segments.push(PreTokenizedSeg::Single {
                    raw: String::new(),
                    glob: vec![SegToken::AnySeq],
                    literal_brackets: None,
                });
            }
        }
        if as_tree {
            segments.push(PreTokenizedSeg::AnyTree);
        }
        Self {
            raw: String::new(),
            literal_prefix,
            segments,
        }
    }
}

fn normalized_globs_may_intersect(a: &NormalizedGlob, b: &NormalizedGlob) -> bool {
    if !a.literal_prefix.is_empty()
        && !b.literal_prefix.is_empty()
        && !a.literal_prefix.starts_with(&b.literal_prefix)
        && !b.literal_prefix.starts_with(&a.literal_prefix)
    {
        return false;
    }
    let (m, n) = (a.segments.len(), b.segments.len());
    if m == 0 || n == 0 || m > MAX_DP_SEGMENTS || n > MAX_DP_SEGMENTS {
        return true;
    }
    let mut next_row = [false; MAX_DP_SEGMENTS + 1];
    let mut cur_row = [false; MAX_DP_SEGMENTS + 1];
    next_row[n] = true;
    for j in (0..n).rev() {
        next_row[j] = matches!(b.segments[j], PreTokenizedSeg::AnyTree) && next_row[j + 1];
    }
    for i in (0..m).rev() {
        cur_row[n] = matches!(a.segments[i], PreTokenizedSeg::AnyTree) && next_row[n];
        for j in (0..n).rev() {
            cur_row[j] = match (&a.segments[i], &b.segments[j]) {
                (PreTokenizedSeg::AnyTree, PreTokenizedSeg::AnyTree) => {
                    next_row[j] || cur_row[j + 1] || next_row[j + 1]
                }
                (PreTokenizedSeg::AnyTree, _) => next_row[j] || cur_row[j + 1],
                (_, PreTokenizedSeg::AnyTree) => cur_row[j + 1] || next_row[j],
                (sa, sb) => sa.intersects(sb) && next_row[j + 1],
            };
        }
        std::mem::swap(&mut cur_row, &mut next_row);
    }
    next_row[0]
}

#[cfg(test)]
pub(super) fn globs_may_intersect_for_test(a: &str, b: &str) -> bool {
    let ga = NormalizedGlob::parse(a, None);
    let gb = NormalizedGlob::parse(b, None);
    normalized_globs_may_intersect(&ga, &gb)
}

pub(super) type HashedFileResult = std::io::Result<([u8; 32], Option<OwnedFileIdentity>)>;

pub(super) fn hash_file_blake3_and_identity_nofollow(
    canonical_project: &Path,
    relative: &Path,
) -> HashedFileResult {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};
    let dir = cap_std::fs::Dir::open_ambient_dir(canonical_project, cap_std::ambient_authority())?;
    let mut opts = cap_std::fs::OpenOptions::new();
    opts.read(true).follow(FollowSymlinks::No).nonblock(true);
    let cap_file = dir.open_with(relative, &opts)?;
    let mut file = cap_file.into_std();
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let identity = OwnedFileIdentity::from_open_file_and_metadata(&file, &opened_meta);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((*hasher.finalize().as_bytes(), identity))
}

pub(super) fn hash_files_blake3_parallel(
    canonical_project: &Path,
    paths: &[PathBuf],
) -> Vec<(PathBuf, HashedFileResult)> {
    if paths.len() > 1 {
        paths
            .par_iter()
            .map(|rel| {
                (
                    rel.clone(),
                    hash_file_blake3_and_identity_nofollow(canonical_project, rel),
                )
            })
            .collect()
    } else {
        paths
            .iter()
            .map(|rel| {
                (
                    rel.clone(),
                    hash_file_blake3_and_identity_nofollow(canonical_project, rel),
                )
            })
            .collect()
    }
}

pub(super) fn same_mtime_as_known(
    relative: &Path,
    post_stamp: OwnedFileStamp,
    previous: Option<&OwnedOutputsManifest>,
    pre_snapshot_files: &HashMap<PathBuf, DetailedFileStamp>,
    captured_wall_clock_secs: i64,
) -> bool {
    if captured_wall_clock_secs > 2
        && post_stamp.mtime_secs < captured_wall_clock_secs.saturating_sub(2)
    {
        return true;
    }
    let mtime_eq = |stamp: OwnedFileStamp| {
        stamp.mtime_secs == post_stamp.mtime_secs && stamp.mtime_nanos == post_stamp.mtime_nanos
    };
    previous.is_some_and(|prev| {
        prev.entries.get(relative).copied().is_some_and(mtime_eq)
            || prev.contested.get(relative).copied().is_some_and(mtime_eq)
    }) || pre_snapshot_files
        .get(relative)
        .is_some_and(|before| mtime_eq(before.stamp))
}

struct CompiledSiblingOverlap {
    combined_matcher: Option<crate::watch::OutputGlobs>,
    fallback_matchers: Vec<crate::watch::OutputGlobs>,
    positive_self: Vec<NormalizedGlob>,
    positive_siblings: Vec<NormalizedGlob>,
    #[cfg(any(target_os = "macos", windows))]
    has_non_ascii_sibling: bool,
    fail_closed: bool,
}

impl CompiledSiblingOverlap {
    fn compile(
        canonical_project: &Path,
        self_output_globs: &[String],
        concurrent: &ConcurrentSiblingState,
        previous: Option<&OwnedOutputsManifest>,
        pre_run_bang_roots: &[String],
    ) -> Self {
        if !concurrent.fail_closed && concurrent.globs.is_empty() {
            return Self {
                combined_matcher: None,
                fallback_matchers: Vec::new(),
                positive_self: Vec::new(),
                positive_siblings: Vec::new(),
                #[cfg(any(target_os = "macos", windows))]
                has_non_ascii_sibling: false,
                fail_closed: false,
            };
        }
        let mut owned_bang_roots: Vec<String> = Vec::new();
        if let Some(prev) = previous {
            for p in prev.entries.keys().chain(prev.empty_dirs.iter()) {
                if let Some(first) = p.components().next()
                    && let Some(name) = first.as_os_str().to_str()
                    && name.starts_with('!')
                {
                    owned_bang_roots.push(name.to_owned());
                }
            }
            owned_bang_roots.sort_unstable();
            owned_bang_roots.dedup();
        }
        let mut disk_bang_roots = None;

        let positive_self: Vec<NormalizedGlob> = active_output_globs(self_output_globs)
            .into_iter()
            .filter(|g| {
                !is_inactive_negated_pattern(
                    g,
                    canonical_project,
                    pre_run_bang_roots,
                    &owned_bang_roots,
                    &mut disk_bang_roots,
                )
            })
            .map(|g| NormalizedGlob::parse(&g, Some(canonical_project)))
            .collect();
        let mut all_sibling_globs = Vec::new();
        let mut positive_siblings = Vec::new();
        let mut seen = HashSet::new();
        for globs in &concurrent.globs {
            for glob in globs {
                if !seen.insert(glob.as_str()) {
                    continue;
                }
                all_sibling_globs.push(glob.clone());
                if !is_inactive_negated_pattern(
                    glob,
                    canonical_project,
                    pre_run_bang_roots,
                    &owned_bang_roots,
                    &mut disk_bang_roots,
                ) {
                    positive_siblings.push(NormalizedGlob::parse(glob, Some(canonical_project)));
                }
            }
        }
        #[cfg(any(target_os = "macos", windows))]
        let has_non_ascii_sibling = positive_siblings.iter().any(|g| !g.raw.is_ascii());

        let mut fail_closed = concurrent.fail_closed;
        if all_sibling_globs.is_empty() {
            return Self {
                combined_matcher: None,
                fallback_matchers: Vec::new(),
                positive_self,
                positive_siblings,
                #[cfg(any(target_os = "macos", windows))]
                has_non_ascii_sibling,
                fail_closed,
            };
        }

        match crate::watch::OutputGlobs::new_for_sibling_overlap(
            canonical_project,
            &all_sibling_globs,
        ) {
            Ok(matcher) => Self {
                combined_matcher: Some(matcher),
                fallback_matchers: Vec::new(),
                positive_self,
                positive_siblings,
                #[cfg(any(target_os = "macos", windows))]
                has_non_ascii_sibling,
                fail_closed,
            },
            Err(_) => {
                let mut fallback_matchers = Vec::new();
                for glob in &all_sibling_globs {
                    match crate::watch::OutputGlobs::new_for_sibling_overlap(
                        canonical_project,
                        std::slice::from_ref(glob),
                    ) {
                        Ok(matcher) => fallback_matchers.push(matcher),
                        Err(_) => {
                            if !is_inactive_negated_pattern(
                                glob,
                                canonical_project,
                                pre_run_bang_roots,
                                &owned_bang_roots,
                                &mut disk_bang_roots,
                            ) {
                                let parsed = NormalizedGlob::parse(glob, Some(canonical_project));
                                if positive_self.iter().any(|self_glob| {
                                    normalized_globs_may_intersect(self_glob, &parsed)
                                }) {
                                    fail_closed = true;
                                }
                            }
                        }
                    }
                }
                Self {
                    combined_matcher: None,
                    fallback_matchers,
                    positive_self,
                    positive_siblings,
                    #[cfg(any(target_os = "macos", windows))]
                    has_non_ascii_sibling,
                    fail_closed,
                }
            }
        }
    }

    fn matches_explicit_sibling(&self, relative: &Path) -> bool {
        self.matches_explicit_sibling_inner(relative, false)
    }

    fn matches_explicit_sibling_dir(&self, relative: &Path) -> bool {
        self.matches_explicit_sibling_inner(relative, true)
    }

    fn matches_explicit_sibling_inner(&self, relative: &Path, is_dir: bool) -> bool {
        if let Some(matcher) = &self.combined_matcher {
            if matcher.contains(relative) || matcher.contains_tree(relative) {
                return true;
            }
        } else if self
            .fallback_matchers
            .iter()
            .any(|matcher| matcher.contains(relative) || matcher.contains_tree(relative))
        {
            return true;
        }
        #[cfg(any(target_os = "macos", windows))]
        if !self.positive_siblings.is_empty() {
            let path_is_non_ascii = relative.to_str().is_none_or(|text| !text.is_ascii());
            if path_is_non_ascii || self.has_non_ascii_sibling {
                let path_norm = NormalizedGlob::parse_literal_path(relative, is_dir);
                if self
                    .positive_siblings
                    .iter()
                    .any(|sib| normalized_globs_may_intersect(sib, &path_norm))
                {
                    return true;
                }
            }
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        let _ = is_dir;
        false
    }
}

fn append_missing_and_wiped_overlap_skips(
    canonical_project: &Path,
    compiled: &CompiledSiblingOverlap,
    surviving_files: &[PathBuf],
    surviving_empty_dirs: &[String],
    previous: Option<&OwnedOutputsManifest>,
    already_flagged: &[PathBuf],
    out_skips: &mut Vec<PathBuf>,
) {
    if !compiled.fail_closed && compiled.positive_siblings.is_empty() {
        return;
    }

    let surviving_file_set: HashSet<&Path> = surviving_files.iter().map(PathBuf::as_path).collect();
    let surviving_dir_paths: Vec<PathBuf> =
        surviving_empty_dirs.iter().map(PathBuf::from).collect();
    let surviving_dir_set: HashSet<&Path> =
        surviving_dir_paths.iter().map(PathBuf::as_path).collect();

    if let Some(prev) = previous {
        for prev_rel in prev.entries.keys() {
            if !surviving_file_set.contains(prev_rel.as_path())
                && (compiled.fail_closed || compiled.matches_explicit_sibling(prev_rel))
            {
                out_skips.push(prev_rel.clone());
            }
        }
        for prev_dir in &prev.empty_dirs {
            if !surviving_dir_set.contains(prev_dir.as_path())
                && (compiled.fail_closed || compiled.matches_explicit_sibling_dir(prev_dir))
            {
                out_skips.push(prev_dir.clone());
            }
        }
    }

    if !out_skips.is_empty() || !already_flagged.is_empty() {
        return;
    }

    let any_path_matches = |matcher: &crate::watch::OutputGlobs| -> bool {
        surviving_files
            .iter()
            .chain(surviving_dir_paths.iter())
            .any(|p| matcher.contains(p) || matcher.contains_tree(p))
    };

    let mut self_overlaps = vec![compiled.fail_closed; compiled.positive_self.len()];
    let mut sib_overlaps = vec![false; compiled.positive_siblings.len()];
    for (si, self_glob) in compiled.positive_self.iter().enumerate() {
        for (bi, sib_glob) in compiled.positive_siblings.iter().enumerate() {
            if normalized_globs_may_intersect(self_glob, sib_glob) {
                self_overlaps[si] = true;
                sib_overlaps[bi] = true;
            }
        }
    }

    for (self_glob, overlaps) in compiled.positive_self.iter().zip(self_overlaps) {
        if !overlaps {
            continue;
        }
        let has_match = match crate::watch::OutputGlobs::new_expanding_bare_dirs_additive_in(
            canonical_project,
            std::slice::from_ref(&self_glob.raw),
        ) {
            Ok(matcher) => any_path_matches(&matcher),
            Err(_) => false,
        };
        if !has_match {
            out_skips.push(PathBuf::from(&self_glob.raw));
            return;
        }
    }

    for (sib_glob, overlaps) in compiled.positive_siblings.iter().zip(sib_overlaps) {
        if !overlaps {
            continue;
        }
        #[cfg(test)]
        SIBLING_PER_PATTERN_COMPILES.with(|count| count.set(count.get() + 1));
        if let Ok(sib_matcher) = crate::watch::OutputGlobs::new_for_sibling_overlap(
            canonical_project,
            std::slice::from_ref(&sib_glob.raw),
        ) && !any_path_matches(&sib_matcher)
        {
            out_skips.push(PathBuf::from(&sib_glob.raw));
            return;
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "post-archive sibling verification needs project path, sibling state, globs, outputs, manifest hashes, and pre-run snapshot metadata"
)]
pub(super) fn find_concurrent_sibling_conflicts(
    canonical_project: &Path,
    concurrent: &ConcurrentSiblingState,
    output_globs: &[String],
    files: &[PathBuf],
    empty_dirs: &[String],
    previous: Option<&OwnedOutputsManifest>,
    current_entries: Option<&BTreeMap<PathBuf, OwnedFileStamp>>,
    archived_hashes: Option<&BTreeMap<PathBuf, [u8; 32]>>,
    pre_snapshot_files: &HashMap<PathBuf, DetailedFileStamp>,
    pre_run_bang_roots: &[String],
) -> PostArchiveSiblingCheck {
    if !concurrent.fail_closed && concurrent.globs.is_empty() {
        return PostArchiveSiblingCheck {
            contested_paths: Vec::new(),
            skip_without_contesting: Vec::new(),
        };
    }
    let compiled = CompiledSiblingOverlap::compile(
        canonical_project,
        output_globs,
        concurrent,
        previous,
        pre_run_bang_roots,
    );
    let mut contested_paths = Vec::new();
    let mut skip_without_contesting = Vec::new();
    let mut live_verify_queue: Vec<(PathBuf, [u8; 32])> = Vec::new();

    for rel in files {
        let matches_explicit = compiled.matches_explicit_sibling(rel);
        let is_unchanged_prev_owned = previous.is_some_and(|prev| {
            prev.entries.get(rel).is_some_and(|prev_stamp| {
                current_entries.and_then(|e| e.get(rel)) == Some(prev_stamp)
            })
        });
        if is_unchanged_prev_owned {
            if matches_explicit || compiled.fail_closed {
                if let Some(expected) =
                    previous.and_then(|prev| prev.content_hashes.get(rel).copied())
                {
                    let archived_ok = archived_hashes
                        .and_then(|hashes| hashes.get(rel).copied())
                        .is_none_or(|h| h == expected);
                    if !archived_ok {
                        contested_paths.push(rel.clone());
                    } else {
                        live_verify_queue.push((rel.clone(), expected));
                    }
                } else {
                    let full = canonical_project.join(rel);
                    let ctime_or_data_changed =
                        pre_snapshot_files.get(rel).is_some_and(|&before| {
                            #[cfg(windows)]
                            let query_ct = before.change_time.is_some();
                            #[cfg(not(windows))]
                            let query_ct = false;
                            std::fs::symlink_metadata(&full)
                                .ok()
                                .and_then(|m| {
                                    DetailedFileStamp::from_path_and_metadata(&full, &m, query_ct)
                                })
                                .is_some_and(|live| {
                                    before.data_identity_changed(live) || before.ctime_changed(live)
                                })
                        });
                    if ctime_or_data_changed {
                        contested_paths.push(rel.clone());
                    } else {
                        skip_without_contesting.push(rel.clone());
                    }
                }
            }
            continue;
        }
        if matches_explicit {
            contested_paths.push(rel.clone());
        } else if compiled.fail_closed {
            skip_without_contesting.push(rel.clone());
        }
    }
    if !live_verify_queue.is_empty() {
        let verify_paths: Vec<PathBuf> = live_verify_queue
            .iter()
            .map(|(rel, _)| rel.clone())
            .collect();
        let results = hash_files_blake3_parallel(canonical_project, &verify_paths);
        for ((rel, expected), (_, hash_res)) in live_verify_queue.into_iter().zip(results) {
            match hash_res {
                Ok((live, _)) if live == expected => {
                    skip_without_contesting.push(rel);
                }
                Ok(_) => {
                    contested_paths.push(rel);
                }
                Err(_) => {
                    skip_without_contesting.push(rel);
                }
            }
        }
    }
    for dir_str in empty_dirs {
        let rel = PathBuf::from(dir_str);
        let matches_explicit = compiled.matches_explicit_sibling_dir(&rel);
        let is_unchanged_prev_owned = previous.is_some_and(|prev| prev.empty_dirs.contains(&rel));
        if is_unchanged_prev_owned {
            if matches_explicit || compiled.fail_closed {
                skip_without_contesting.push(rel);
            }
            continue;
        }
        if matches_explicit {
            contested_paths.push(rel);
        } else if compiled.fail_closed {
            skip_without_contesting.push(rel);
        }
    }
    append_missing_and_wiped_overlap_skips(
        canonical_project,
        &compiled,
        files,
        empty_dirs,
        previous,
        &contested_paths,
        &mut skip_without_contesting,
    );
    contested_paths.sort_unstable();
    contested_paths.dedup();
    skip_without_contesting.sort_unstable();
    skip_without_contesting.dedup();
    PostArchiveSiblingCheck {
        contested_paths,
        skip_without_contesting,
    }
}

/// Filters post-execution output files and empty directories against
/// `pre_snapshot`, nested child claims, concurrent sibling output globs, and
/// the previous owned-output manifest so only files and empty directories
/// unambiguously attributable to this task enter the cache archive and
/// owned-output manifest.
pub(super) fn select_owned_outputs_after_run(
    root: &LpmRoot,
    canonical_project: &Path,
    task_name: &str,
    output_globs: &[String],
    pre_snapshot: &PreExecutionOutputSnapshot,
    child_claimed: &ChildClaimedOutputs,
) -> Result<SelectedOwnedOutputs, LpmError> {
    let all_files = collect_output_files(canonical_project, output_globs)?;
    let all_empty_dirs = collect_output_empty_dirs(canonical_project, output_globs)?;
    let previous = load_owned_manifest(root, canonical_project, task_name);
    let mut live_files = Vec::with_capacity(all_files.len());
    for relative in all_files {
        let full = canonical_project.join(&relative);
        #[cfg(windows)]
        let query_change_time = pre_snapshot
            .files
            .get(&relative)
            .is_some_and(|b| b.change_time.is_some());
        #[cfg(not(windows))]
        let query_change_time = false;
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        let Some(after) =
            DetailedFileStamp::from_path_and_metadata(&full, &meta, query_change_time)
        else {
            continue;
        };
        live_files.push((relative, after));
    }

    let concurrent = pre_snapshot.peek_concurrent_sibling_state();
    let compiled = CompiledSiblingOverlap::compile(
        canonical_project,
        output_globs,
        &concurrent,
        Some(&previous),
        &pre_snapshot.pre_run_bang_roots,
    );
    let sibling_stamped = load_sibling_owned_stamped(root, canonical_project, task_name);
    let mut owned_files = Vec::with_capacity(live_files.len());
    let mut untouched_unowned_files = Vec::new();
    enum DeferredHashCheck {
        ContestedLive {
            relative: PathBuf,
            post_id: Option<OwnedFileIdentity>,
        },
        ContestedRefresh {
            relative: PathBuf,
            post_id: Option<OwnedFileIdentity>,
            saved_hash: Option<[u8; 32]>,
            saved_id: Option<OwnedFileIdentity>,
        },
        OwnedCtimeHashed {
            relative: PathBuf,
            stamp: OwnedFileStamp,
            prev_hash: [u8; 32],
            saved_id: Option<OwnedFileIdentity>,
            post_id: Option<OwnedFileIdentity>,
            sibling_blocked: bool,
            pre_matches_saved: bool,
            pre_hash: Option<[u8; 32]>,
        },
        OwnedCtimeHashlessShifted {
            relative: PathBuf,
            stamp: OwnedFileStamp,
            post_id: Option<OwnedFileIdentity>,
            pre_hash: Option<[u8; 32]>,
        },
        OwnedOverlapVerify {
            relative: PathBuf,
            stamp: OwnedFileStamp,
            expected: [u8; 32],
            saved_id: Option<OwnedFileIdentity>,
            post_id: Option<OwnedFileIdentity>,
            sibling_blocked: bool,
        },
        ContestedRecovery {
            relative: PathBuf,
            stamp: OwnedFileStamp,
            baseline_hash: [u8; 32],
            saved_hash: Option<[u8; 32]>,
            saved_id: Option<OwnedFileIdentity>,
            post_id: Option<OwnedFileIdentity>,
        },
    }

    let mut entries = BTreeMap::new();
    let mut contested = BTreeMap::new();
    let mut content_hashes = BTreeMap::new();
    let mut contested_hashes = BTreeMap::new();
    let mut entry_identities = BTreeMap::new();
    let mut contested_identities = BTreeMap::new();
    let mut deferred_checks: Vec<DeferredHashCheck> = Vec::new();

    for (relative, after) in live_files {
        let matches_explicit = compiled.matches_explicit_sibling(&relative);
        let sibling_blocked = matches_explicit || compiled.fail_closed;
        let is_child_claimed = !sibling_blocked
            && child_claimed
                .files
                .contains(&(relative.clone(), after.stamp));
        let prev_owned_same_stamp = previous.entries.get(&relative) == Some(&after.stamp);
        let before_opt = pre_snapshot.files.get(&relative).copied();
        let (data_changed, ctime_changed) = match before_opt {
            None => (true, false),
            Some(before) => (
                before.data_identity_changed(after),
                before.ctime_changed(after),
            ),
        };
        let pre_identity = before_opt.and_then(DetailedFileStamp::identity);
        let post_identity = after.identity();
        let is_sibling_owned_stamp = sibling_stamped.contains(&(relative.clone(), after.stamp));
        let still_contested = previous.contested.get(&relative) == Some(&after.stamp);

        if is_child_claimed {
            entries.insert(relative.clone(), after.stamp);
            if let Some(id) = post_identity {
                entry_identities.insert(relative.clone(), id);
            }
            owned_files.push(relative);
        } else if data_changed {
            if matches_explicit || is_sibling_owned_stamp {
                contested.insert(relative.clone(), after.stamp);
                if let Some(id) = post_identity {
                    contested_identities.insert(relative.clone(), id);
                }
                if same_mtime_as_known(
                    &relative,
                    after.stamp,
                    Some(&previous),
                    &pre_snapshot.files,
                    pre_snapshot.captured_wall_clock_secs,
                ) {
                    deferred_checks.push(DeferredHashCheck::ContestedLive {
                        relative: relative.clone(),
                        post_id: post_identity,
                    });
                }
                untouched_unowned_files.push(relative);
            } else if compiled.fail_closed {
                untouched_unowned_files.push(relative);
            } else {
                entries.insert(relative.clone(), after.stamp);
                if let Some(id) = post_identity {
                    entry_identities.insert(relative.clone(), id);
                }
                owned_files.push(relative);
            }
        } else if prev_owned_same_stamp && ctime_changed {
            let saved_identity = previous.entry_identities.get(&relative).copied();
            let pre_matches_saved = pre_identity.is_some() && pre_identity == saved_identity;
            let stored_hash = previous.content_hashes.get(&relative).copied();
            let pre_hash = pre_snapshot.pre_run_hashes.get(&relative).copied();
            if let Some(prev_hash) = stored_hash {
                deferred_checks.push(DeferredHashCheck::OwnedCtimeHashed {
                    relative,
                    stamp: after.stamp,
                    prev_hash,
                    saved_id: saved_identity,
                    post_id: post_identity,
                    sibling_blocked,
                    pre_matches_saved,
                    pre_hash,
                });
            } else if sibling_blocked {
                contested.insert(relative.clone(), after.stamp);
                if let Some(id) = post_identity {
                    contested_identities.insert(relative.clone(), id);
                }
                deferred_checks.push(DeferredHashCheck::ContestedLive {
                    relative: relative.clone(),
                    post_id: post_identity,
                });
                untouched_unowned_files.push(relative);
            } else if !pre_matches_saved {
                deferred_checks.push(DeferredHashCheck::OwnedCtimeHashlessShifted {
                    relative,
                    stamp: after.stamp,
                    post_id: post_identity,
                    pre_hash,
                });
            } else {
                entries.insert(relative.clone(), after.stamp);
                if let Some(id) = post_identity {
                    entry_identities.insert(relative.clone(), id);
                }
                owned_files.push(relative);
            }
        } else if prev_owned_same_stamp {
            let saved_identity = previous.entry_identities.get(&relative).copied();
            let pre_matches_saved = pre_identity.is_some() && pre_identity == saved_identity;
            let stored_hash = previous.content_hashes.get(&relative).copied();
            let pre_hash = pre_snapshot.pre_run_hashes.get(&relative).copied();
            if stored_hash.is_none() && saved_identity.is_some() && !pre_matches_saved {
                contested.insert(relative.clone(), after.stamp);
                if let Some(id) = post_identity {
                    contested_identities.insert(relative.clone(), id);
                }
                deferred_checks.push(DeferredHashCheck::ContestedLive {
                    relative: relative.clone(),
                    post_id: post_identity,
                });
                untouched_unowned_files.push(relative);
            } else if let Some(expected) = stored_hash
                && !pre_matches_saved
                && pre_hash != Some(expected)
            {
                if let Some(actual) = pre_hash {
                    contested.insert(relative.clone(), after.stamp);
                    contested_hashes.insert(relative.clone(), actual);
                    if let Some(id) = post_identity {
                        contested_identities.insert(relative.clone(), id);
                    }
                    untouched_unowned_files.push(relative);
                } else {
                    deferred_checks.push(DeferredHashCheck::OwnedOverlapVerify {
                        relative,
                        stamp: after.stamp,
                        expected,
                        saved_id: saved_identity,
                        post_id: post_identity,
                        sibling_blocked,
                    });
                }
            } else if sibling_blocked {
                if let Some(expected) = stored_hash {
                    deferred_checks.push(DeferredHashCheck::OwnedOverlapVerify {
                        relative,
                        stamp: after.stamp,
                        expected,
                        saved_id: saved_identity,
                        post_id: post_identity,
                        sibling_blocked: true,
                    });
                } else {
                    entries.insert(relative.clone(), after.stamp);
                    if let Some(id) = saved_identity {
                        entry_identities.insert(relative.clone(), id);
                    }
                    owned_files.push(relative.clone());
                    untouched_unowned_files.push(relative);
                }
            } else {
                entries.insert(relative.clone(), after.stamp);
                if let Some(hash) = stored_hash {
                    content_hashes.insert(relative.clone(), hash);
                }
                let resolved_identity = if stored_hash.is_some() && pre_hash == stored_hash {
                    post_identity.or(saved_identity)
                } else {
                    saved_identity
                };
                if let Some(id) = resolved_identity {
                    entry_identities.insert(relative.clone(), id);
                }
                owned_files.push(relative);
            }
        } else if still_contested {
            let saved_contested_id = previous.contested_identities.get(&relative).copied();
            let saved_contested_hash = previous.contested_hashes.get(&relative).copied();
            let pre_matches_saved = pre_identity.is_some() && pre_identity == saved_contested_id;
            let pre_hash = pre_snapshot.pre_run_hashes.get(&relative).copied();
            let baseline_hash = if pre_matches_saved {
                saved_contested_hash.or(pre_hash)
            } else {
                pre_hash
            };
            let identity_shifted =
                ctime_changed || (pre_identity.is_some() && pre_identity != saved_contested_id);
            if !sibling_blocked
                && ctime_changed
                && let Some(baseline_hash) = baseline_hash
            {
                deferred_checks.push(DeferredHashCheck::ContestedRecovery {
                    relative,
                    stamp: after.stamp,
                    baseline_hash,
                    saved_hash: saved_contested_hash,
                    saved_id: saved_contested_id,
                    post_id: post_identity,
                });
            } else {
                contested.insert(relative.clone(), after.stamp);
                if identity_shifted {
                    deferred_checks.push(DeferredHashCheck::ContestedRefresh {
                        relative: relative.clone(),
                        post_id: post_identity,
                        saved_hash: saved_contested_hash,
                        saved_id: saved_contested_id,
                    });
                } else {
                    if let Some(hash) = saved_contested_hash.or(pre_hash) {
                        contested_hashes.insert(relative.clone(), hash);
                    }
                    if let Some(id) = saved_contested_id.or(post_identity) {
                        contested_identities.insert(relative.clone(), id);
                    }
                }
                untouched_unowned_files.push(relative);
            }
        } else if !is_sibling_owned_stamp {
            untouched_unowned_files.push(relative);
        }
    }

    if !deferred_checks.is_empty() {
        let paths_to_hash: Vec<PathBuf> = deferred_checks
            .iter()
            .map(|check| match check {
                DeferredHashCheck::ContestedLive { relative, .. }
                | DeferredHashCheck::ContestedRefresh { relative, .. }
                | DeferredHashCheck::OwnedCtimeHashed { relative, .. }
                | DeferredHashCheck::OwnedCtimeHashlessShifted { relative, .. }
                | DeferredHashCheck::OwnedOverlapVerify { relative, .. }
                | DeferredHashCheck::ContestedRecovery { relative, .. } => relative.clone(),
            })
            .collect();
        let hash_results = hash_files_blake3_parallel(canonical_project, &paths_to_hash);
        for (check, (_, hash_res)) in deferred_checks.into_iter().zip(hash_results) {
            match check {
                DeferredHashCheck::ContestedLive { relative, post_id } => {
                    if let Ok((live, open_id)) = hash_res {
                        contested_hashes.insert(relative.clone(), live);
                        if let Some(id) = open_id.or(post_id) {
                            contested_identities.insert(relative, id);
                        }
                    }
                }
                DeferredHashCheck::ContestedRefresh {
                    relative,
                    post_id,
                    saved_hash,
                    saved_id,
                } => match hash_res {
                    Ok((live, open_id)) => {
                        contested_hashes.insert(relative.clone(), live);
                        if let Some(id) = open_id.or(post_id) {
                            contested_identities.insert(relative, id);
                        }
                    }
                    Err(_) => {
                        if let Some(hash) = saved_hash {
                            contested_hashes.insert(relative.clone(), hash);
                        }
                        if let Some(id) = saved_id {
                            contested_identities.insert(relative, id);
                        }
                    }
                },
                DeferredHashCheck::OwnedCtimeHashed {
                    relative,
                    stamp,
                    prev_hash,
                    saved_id,
                    post_id,
                    sibling_blocked,
                    pre_matches_saved,
                    pre_hash,
                } => match hash_res {
                    Ok((live, open_id)) if live == prev_hash => {
                        entries.insert(relative.clone(), stamp);
                        content_hashes.insert(relative.clone(), prev_hash);
                        if let Some(id) = open_id.or(post_id) {
                            entry_identities.insert(relative.clone(), id);
                        }
                        owned_files.push(relative.clone());
                        if sibling_blocked {
                            untouched_unowned_files.push(relative);
                        }
                    }
                    Ok((live, open_id)) => {
                        if !sibling_blocked
                            && (pre_matches_saved || pre_hash.is_some_and(|ph| live != ph))
                        {
                            entries.insert(relative.clone(), stamp);
                            content_hashes.insert(relative.clone(), live);
                            if let Some(id) = open_id.or(post_id) {
                                entry_identities.insert(relative.clone(), id);
                            }
                            owned_files.push(relative);
                        } else {
                            contested.insert(relative.clone(), stamp);
                            contested_hashes.insert(relative.clone(), live);
                            if let Some(id) = open_id.or(post_id) {
                                contested_identities.insert(relative.clone(), id);
                            }
                            untouched_unowned_files.push(relative);
                        }
                    }
                    Err(_) => {
                        entries.insert(relative.clone(), stamp);
                        content_hashes.insert(relative.clone(), prev_hash);
                        if let Some(id) = saved_id {
                            entry_identities.insert(relative.clone(), id);
                        }
                        owned_files.push(relative.clone());
                        untouched_unowned_files.push(relative);
                    }
                },
                DeferredHashCheck::OwnedCtimeHashlessShifted {
                    relative,
                    stamp,
                    post_id,
                    pre_hash,
                } => match hash_res {
                    Ok((live, open_id)) if pre_hash.is_some_and(|ph| live != ph) => {
                        entries.insert(relative.clone(), stamp);
                        content_hashes.insert(relative.clone(), live);
                        if let Some(id) = open_id.or(post_id) {
                            entry_identities.insert(relative.clone(), id);
                        }
                        owned_files.push(relative);
                    }
                    Ok((live, open_id)) => {
                        contested.insert(relative.clone(), stamp);
                        contested_hashes.insert(relative.clone(), live);
                        if let Some(id) = open_id.or(post_id) {
                            contested_identities.insert(relative.clone(), id);
                        }
                        untouched_unowned_files.push(relative);
                    }
                    Err(_) => {
                        contested.insert(relative.clone(), stamp);
                        untouched_unowned_files.push(relative);
                    }
                },
                DeferredHashCheck::OwnedOverlapVerify {
                    relative,
                    stamp,
                    expected,
                    saved_id,
                    post_id,
                    sibling_blocked,
                } => match hash_res {
                    Ok((live, open_id)) if live == expected => {
                        entries.insert(relative.clone(), stamp);
                        content_hashes.insert(relative.clone(), expected);
                        if let Some(id) = open_id.or(post_id) {
                            entry_identities.insert(relative.clone(), id);
                        }
                        owned_files.push(relative.clone());
                        if sibling_blocked {
                            untouched_unowned_files.push(relative);
                        }
                    }
                    Ok((live, open_id)) => {
                        contested.insert(relative.clone(), stamp);
                        contested_hashes.insert(relative.clone(), live);
                        if let Some(id) = open_id.or(post_id) {
                            contested_identities.insert(relative.clone(), id);
                        }
                        untouched_unowned_files.push(relative);
                    }
                    Err(_) => {
                        entries.insert(relative.clone(), stamp);
                        content_hashes.insert(relative.clone(), expected);
                        if let Some(id) = saved_id {
                            entry_identities.insert(relative.clone(), id);
                        }
                        owned_files.push(relative.clone());
                        untouched_unowned_files.push(relative);
                    }
                },
                DeferredHashCheck::ContestedRecovery {
                    relative,
                    stamp,
                    baseline_hash,
                    saved_hash,
                    saved_id,
                    post_id,
                } => match hash_res {
                    Ok((live, open_id)) if live != baseline_hash => {
                        entries.insert(relative.clone(), stamp);
                        content_hashes.insert(relative.clone(), live);
                        if let Some(id) = open_id.or(post_id) {
                            entry_identities.insert(relative.clone(), id);
                        }
                        owned_files.push(relative);
                    }
                    Ok((live, open_id)) => {
                        contested.insert(relative.clone(), stamp);
                        contested_hashes.insert(relative.clone(), live);
                        if let Some(id) = open_id.or(post_id) {
                            contested_identities.insert(relative.clone(), id);
                        }
                        untouched_unowned_files.push(relative);
                    }
                    Err(_) => {
                        contested.insert(relative.clone(), stamp);
                        if let Some(hash) = saved_hash {
                            contested_hashes.insert(relative.clone(), hash);
                        }
                        if let Some(id) = saved_id {
                            contested_identities.insert(relative.clone(), id);
                        }
                        untouched_unowned_files.push(relative);
                    }
                },
            }
        }
        owned_files.sort_unstable();
    }

    let mut owned_empty_dirs = Vec::with_capacity(all_empty_dirs.len());
    let mut empty_dir_set = BTreeSet::new();
    for dir_str in all_empty_dirs {
        let rel = PathBuf::from(&dir_str);
        let matches_explicit = compiled.matches_explicit_sibling_dir(&rel);
        let sibling_blocked = matches_explicit || compiled.fail_closed;
        let is_child_claimed_dir = !sibling_blocked && child_claimed.empty_dirs.contains(&rel);
        let newly_created = !pre_snapshot.empty_dirs.contains(&rel);
        if is_child_claimed_dir {
            empty_dir_set.insert(rel);
            owned_empty_dirs.push(dir_str);
        } else if newly_created {
            if sibling_blocked {
                untouched_unowned_files.push(rel);
            } else {
                empty_dir_set.insert(rel);
                owned_empty_dirs.push(dir_str);
            }
        } else if previous.empty_dirs.contains(&rel) {
            empty_dir_set.insert(rel.clone());
            owned_empty_dirs.push(dir_str);
            if sibling_blocked {
                untouched_unowned_files.push(rel);
            }
        }
    }

    append_missing_and_wiped_overlap_skips(
        canonical_project,
        &compiled,
        &owned_files,
        &owned_empty_dirs,
        Some(&previous),
        &[],
        &mut untouched_unowned_files,
    );

    untouched_unowned_files.sort_unstable();
    untouched_unowned_files.dedup();
    owned_empty_dirs.sort_unstable();

    Ok(SelectedOwnedOutputs {
        owned_files,
        owned_empty_dirs,
        untouched_unowned_files,
        manifest: OwnedOutputsManifest {
            entries,
            empty_dirs: empty_dir_set,
            contested,
            content_hashes,
            contested_hashes,
            entry_identities,
            contested_identities,
        },
    })
}

pub(super) fn populate_missing_windows_entry_identities(
    canonical_project: &Path,
    manifest: &mut OwnedOutputsManifest,
) {
    #[cfg(windows)]
    {
        let missing: Vec<PathBuf> = manifest
            .entries
            .keys()
            .filter(|rel| {
                !manifest.content_hashes.contains_key(*rel)
                    && !manifest.entry_identities.contains_key(*rel)
            })
            .cloned()
            .collect();
        if missing.is_empty() {
            return;
        }
        let query_one = |rel: &PathBuf| -> Option<(PathBuf, OwnedFileIdentity)> {
            let full = canonical_project.join(rel);
            let meta = std::fs::symlink_metadata(&full).ok()?;
            let id = OwnedFileIdentity::from_path_and_metadata(&full, &meta, true)?;
            Some((rel.clone(), id))
        };
        let ids: Vec<_> = if missing.len() >= PARALLEL_STAT_THRESHOLD {
            missing.par_iter().filter_map(query_one).collect()
        } else {
            missing.iter().filter_map(query_one).collect()
        };
        for (rel, id) in ids {
            manifest.entry_identities.insert(rel, id);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (canonical_project, manifest);
    }
}

/// Removes a task's stale owned-output manifest if one exists, used when a
/// task with `outputs: []` runs uncached (`--no-cache` or `cache: false`).
pub fn remove_owned_manifest_if_exists_for_project(project_dir: &Path, task_name: &str) {
    let Ok(root) = LpmRoot::from_env() else {
        return;
    };
    if !root.cache_tasks().join(OWNED_OUTPUTS_DIR_NAME).exists() {
        return;
    }
    let Ok(canonical_project) = super::canonical_project_dir(project_dir) else {
        return;
    };
    remove_owned_manifest_if_exists(&root, &canonical_project, task_name);
}

/// Updates the local owned-output manifest after an uncached (`--no-cache`)
/// or failed execution of a task with configured `outputs`, so subsequent
/// cached runs recognize files written by this task while never claiming
/// hand-written files.
pub fn record_uncached_task_outputs(
    project_dir: &Path,
    task_name: &str,
    output_globs: &[String],
    pre_snapshot: &PreExecutionOutputSnapshot,
    child_claimed: &ChildClaimedOutputs,
    parent_claim_dirs: &[PathBuf],
) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()
        .map_err(|error| LpmError::Task(format!("could not determine LPM home: {error}")))?;
    let canonical_project = super::canonical_project_dir(project_dir)?;
    if output_globs.is_empty() {
        remove_owned_manifest_if_exists(&root, &canonical_project, task_name);
        pre_snapshot.finish_active_run();
        return Ok(());
    }
    let previous = load_owned_manifest(&root, &canonical_project, task_name);
    let mut selected = select_owned_outputs_after_run(
        &root,
        &canonical_project,
        task_name,
        output_globs,
        pre_snapshot,
        child_claimed,
    )?;
    pre_snapshot.finish_active_run();
    populate_missing_windows_entry_identities(&canonical_project, &mut selected.manifest);
    save_owned_manifest_if_changed(
        &root,
        &canonical_project,
        task_name,
        Some(&previous),
        &selected.manifest,
    );
    let owned_file_stamps: Vec<(PathBuf, OwnedFileStamp)> = selected
        .manifest
        .entries
        .iter()
        .map(|(path, stamp)| (path.clone(), *stamp))
        .collect();
    let owned_empty_dir_paths: Vec<PathBuf> = selected
        .owned_empty_dirs
        .iter()
        .map(PathBuf::from)
        .collect();
    write_child_claimed_outputs(
        parent_claim_dirs,
        &canonical_project,
        &owned_file_stamps,
        &owned_empty_dir_paths,
    );
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum DiskEntryState {
    Missing,
    SymlinkOrNonFile,
    File(OwnedFileStamp),
}

fn inspect_disk_entry(canonical_project: &Path, relative: &Path) -> DiskEntryState {
    let full = canonical_project.join(relative);
    match std::fs::symlink_metadata(&full) {
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            DiskEntryState::Missing
        }
        Err(_) => DiskEntryState::SymlinkOrNonFile,
        Ok(meta) => {
            if lpm_common::is_symlink_or_junction(&meta) {
                DiskEntryState::SymlinkOrNonFile
            } else if let Some(stamp) = OwnedFileStamp::from_metadata(&meta) {
                DiskEntryState::File(stamp)
            } else {
                DiskEntryState::SymlinkOrNonFile
            }
        }
    }
}

fn blake3_of_regular_file(
    canonical_project: &Path,
    relative: &Path,
    expected_stamp: OwnedFileStamp,
) -> Option<[u8; 32]> {
    let full = canonical_project.join(relative);
    let meta = std::fs::symlink_metadata(&full).ok()?;
    if lpm_common::is_symlink_or_junction(&meta)
        || OwnedFileStamp::from_metadata(&meta) != Some(expected_stamp)
    {
        return None;
    }
    let mut file = std::fs::File::open(&full).ok()?;
    let open_meta = file.metadata().ok()?;
    if OwnedFileStamp::from_metadata(&open_meta) != Some(expected_stamp) {
        return None;
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Some(*hasher.finalize().as_bytes())
}

pub(super) struct RestoreOwnershipPlan {
    pub(super) conflicts: Vec<PathBuf>,
    pub(super) safe_stale_to_remove: Vec<PathBuf>,
    pub(super) untracked_outputs: Vec<PathBuf>,
    pub(super) expected_stamps: HashMap<PathBuf, Option<OwnedFileStamp>>,
}

pub(super) fn plan_restore_ownership(
    owned: &OwnedOutputsManifest,
    sibling_owned: &LazySiblingOwned<'_>,
    canonical_project: &Path,
    archive_files: &[PathBuf],
    empty_dirs: &[PathBuf],
    disk_outputs: &[PathBuf],
    archive_content_digest: &(dyn Fn(&Path, u64) -> Option<[u8; 32]> + Sync),
) -> RestoreOwnershipPlan {
    let mut conflicts = Vec::new();
    let archive_set: HashSet<&PathBuf> = archive_files.iter().collect();

    // Check strict ancestor directories of all targets for file/symlink collisions.
    let mut ancestors: BTreeSet<PathBuf> = BTreeSet::new();
    for target in archive_files.iter().chain(empty_dirs.iter()) {
        let mut cursor = target.parent();
        while let Some(anc) = cursor {
            if anc.as_os_str().is_empty() {
                break;
            }
            if !ancestors.insert(anc.to_path_buf()) {
                break;
            }
            cursor = anc.parent();
        }
    }
    for anc in ancestors {
        if let Ok(meta) = std::fs::symlink_metadata(canonical_project.join(&anc))
            && (lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir())
        {
            conflicts.push(anc);
        }
    }

    // Single lstat per unique path across archive targets and existing outputs.
    let mut unique_paths: Vec<&PathBuf> =
        Vec::with_capacity(archive_files.len() + disk_outputs.len());
    let mut seen_unique: HashSet<&PathBuf> =
        HashSet::with_capacity(archive_files.len() + disk_outputs.len());
    for p in archive_files.iter().chain(disk_outputs.iter()) {
        if seen_unique.insert(p) {
            unique_paths.push(p);
        }
    }

    let inspected: Vec<(&PathBuf, DiskEntryState)> =
        if unique_paths.len() >= PARALLEL_STAT_THRESHOLD {
            unique_paths
                .par_iter()
                .map(|&p| (p, inspect_disk_entry(canonical_project, p)))
                .collect()
        } else {
            unique_paths
                .iter()
                .map(|&p| (p, inspect_disk_entry(canonical_project, p)))
                .collect()
        };

    let state_map: HashMap<&PathBuf, DiskEntryState> = inspected.into_iter().collect();
    let mut expected_stamps: HashMap<PathBuf, Option<OwnedFileStamp>> =
        HashMap::with_capacity(archive_files.len() + disk_outputs.len());

    for relative in archive_files {
        match state_map
            .get(relative)
            .copied()
            .unwrap_or(DiskEntryState::Missing)
        {
            DiskEntryState::Missing => {
                expected_stamps.insert(relative.clone(), None);
            }
            DiskEntryState::SymlinkOrNonFile => {
                conflicts.push(relative.clone());
            }
            DiskEntryState::File(disk_stamp) => {
                if owned.entries.get(relative) == Some(&disk_stamp) {
                    expected_stamps.insert(relative.clone(), Some(disk_stamp));
                } else if let Some(expected_digest) =
                    archive_content_digest(relative, disk_stamp.size)
                    && blake3_of_regular_file(canonical_project, relative, disk_stamp)
                        == Some(expected_digest)
                {
                    expected_stamps.insert(relative.clone(), Some(disk_stamp));
                } else {
                    conflicts.push(relative.clone());
                }
            }
        }
    }

    for dir in empty_dirs {
        let full = canonical_project.join(dir);
        if let Ok(meta) = std::fs::symlink_metadata(&full)
            && (lpm_common::is_symlink_or_junction(&meta) || !meta.is_dir())
        {
            conflicts.push(dir.clone());
        }
    }

    let mut safe_stale_to_remove = Vec::new();
    let mut untracked_outputs = Vec::new();
    for relative in disk_outputs {
        if archive_set.contains(relative) {
            continue;
        }
        match state_map
            .get(relative)
            .copied()
            .unwrap_or(DiskEntryState::Missing)
        {
            DiskEntryState::File(disk_stamp)
                if owned.entries.get(relative) == Some(&disk_stamp) =>
            {
                expected_stamps.insert(relative.clone(), Some(disk_stamp));
                safe_stale_to_remove.push(relative.clone());
            }
            DiskEntryState::Missing => {}
            DiskEntryState::File(disk_stamp) => {
                if !sibling_owned.contains_live_stamp(relative, disk_stamp) {
                    untracked_outputs.push(relative.clone());
                }
            }
            DiskEntryState::SymlinkOrNonFile => {
                untracked_outputs.push(relative.clone());
            }
        }
    }

    conflicts.sort_unstable();
    conflicts.dedup();
    safe_stale_to_remove.sort_unstable();
    untracked_outputs.sort_unstable();

    RestoreOwnershipPlan {
        conflicts,
        safe_stale_to_remove,
        untracked_outputs,
        expected_stamps,
    }
}

pub(super) fn path_display_slash(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}
