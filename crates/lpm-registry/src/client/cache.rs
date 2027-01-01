use super::projection::{
    MetadataProjection, ProjectionFacts, ProjectionSource, projection_path,
    read_projection_with_query,
};
use super::*;

mod write_buffer;

use write_buffer::{BufferLimit, MetadataCacheBuffer};

/// Returns `true` when `dir` lives on a networked or VM-shared filesystem
/// (NFS, SMB/CIFS, AFP, FUSE/virtiofs, 9p/DrvFs) where doing an inline
/// `symlink_metadata` on the Tokio worker thread before `spawn_blocking`
/// adds a slow remote round-trip and risks stalling async workers.
fn cache_dir_avoids_inline_stat(dir: &std::path::Path) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static PATH_CACHE: OnceLock<Mutex<HashMap<std::path::PathBuf, bool>>> = OnceLock::new();
    let path_cache = PATH_CACHE.get_or_init(Default::default);
    if let Some(&cached) = path_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(dir)
    {
        return cached;
    }

    let mut probe = dir;
    while !probe.exists() {
        match probe.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
            _ => {
                probe = std::path::Path::new(".");
                break;
            }
        }
    }

    #[cfg(unix)]
    let dev_id = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(probe).ok().map(|meta| meta.dev())
    };
    #[cfg(unix)]
    static DEV_CACHE: OnceLock<Mutex<HashMap<u64, bool>>> = OnceLock::new();
    #[cfg(unix)]
    if let Some(dev) = dev_id
        && let Some(&cached) = DEV_CACHE
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&dev)
    {
        let mut guard = path_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(dir.to_path_buf(), cached);
        return cached;
    }

    #[allow(unused_mut)]
    let mut remote = matches!(lpm_common::is_local_fs(probe), lpm_common::FsKind::Network);
    #[cfg(target_os = "linux")]
    if !remote {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;
        const V9FS_MAGIC: u64 = 0x0102_1997;

        if let Ok(c_path) = CString::new(probe.as_os_str().as_bytes()) {
            let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
            // SAFETY: `c_path` is NUL-terminated and `buf` is writable.
            if unsafe { libc::statfs(c_path.as_ptr(), buf.as_mut_ptr()) } == 0 {
                // SAFETY: `statfs` initialized `buf` on success.
                let fs_type = unsafe { buf.assume_init().f_type } as u64;
                if matches!(fs_type, FUSE_SUPER_MAGIC | V9FS_MAGIC) {
                    remote = true;
                }
            }
        }
    }

    #[cfg(unix)]
    if let Some(dev) = dev_id {
        DEV_CACHE
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(dev, remote);
    }
    let mut guard = path_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() >= 256 {
        guard.clear();
    }
    guard.insert(dir.to_path_buf(), remote);
    remote
}

pub(super) const METADATA_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// Max bytes accepted from a single on-disk metadata cache entry.
///
/// The cache lives under `~/.lpm/cache/metadata/` (the trust boundary
/// documented above the magic constant); but a same-user process that
/// can plant a multi-GB file there would force every fresh-path read
/// to allocate it before serde even noticed the bytes were nonsense.
/// This ceiling remains wider than the on-the-wire metadata cap so existing
/// cache entries continue to decode after a transport-limit reduction, while
/// pathological files collapse to a cache miss before any decode work happens.
pub(super) const METADATA_CACHE_FILE_CAP: u64 = 100 * 1024 * 1024;
pub(super) const METADATA_CACHE_ETAG_LINE_CAP: u64 = 8 * 1024;
const METADATA_CACHE_FRESHNESS_LINE_CAP: u64 = 20;
pub(super) const MAX_PENDING_METADATA_CACHE_BYTES: usize = 128 * 1024 * 1024;
// MessagePack reserves 0xc1, so older readers treat tagged fallback entries as misses.
// Payloads starting with `[0xc1, ZSTD_FRAME_MAGIC...]` are zstd-compressed named MessagePack;
// other `0xc1`-prefixed payloads are JSON fallback entries (valid JSON never starts with 0x28).
pub(super) const METADATA_CACHE_JSON_MARKER: u8 = 0xc1;
pub(super) const ZSTD_FRAME_MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];
const ZSTD_COMPRESS_THRESHOLD: usize = 32 * 1024;
const ZSTD_COMPRESS_LEVEL: i32 = 1;
pub(super) const ZSTD_WINDOW_LOG_MAX: u32 = 23;

/// Magic header for the manifest cache file format. Replaces the
/// per-payload HMAC-SHA256 that used to run on every write. The cache
/// lives at `~/.lpm/cache/metadata/` inside the user's home; if an
/// attacker can write there they own the install anyway, so signing
/// the bytes adds no real security boundary.
///
/// On format change, bump the trailing version number — old cache
/// entries fail the magic match and are silently treated as misses.
///
/// V9 adds zstd-framed named MessagePack compression for larger payloads and
/// omits empty optional fields on serialization.
/// The magic also salts cache filenames, so schema-old entries cannot make
/// the resolver's stat-only batch probe disagree with the typed reader.
pub(super) const METADATA_CACHE_MAGIC: &[u8] = b"LPM-MD-V9\n";
const METADATA_CACHE_CONTENT_ID_LEN: u64 = 32;

/// When an asynchronous cache write hands the caller its answer back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CacheWriteAnswer {
    /// As soon as the entry is encoded; the file lands in the background.
    Encoded,
    /// Once the entry is on disk.
    OnDisk,
}

/// Why an entry's freshness is restarted without rewriting it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CacheRefresh {
    /// The registry just answered with a 304 for the document stored under
    /// `content_id`.
    RegistryValidated {
        stale_reuse: StaleReuse,
        content_id: u128,
    },
    /// Its content was found current without asking the registry.
    Unvalidated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MetadataCacheDirective {
    Unspecified,
    Store {
        fresh_for: std::time::Duration,
    },
    /// Store for `fresh_for`, but once stale answer only after the registry
    /// validates it again: `no-cache`, `must-revalidate`, or an answer a
    /// shared cache held for longer than its lifetime here.
    StoreUntilStale {
        fresh_for: std::time::Duration,
    },
    /// [`Self::Unspecified`] lifetime, with [`Self::StoreUntilStale`]'s rule
    /// once stale: `must-revalidate` without `max-age`.
    UnspecifiedUntilStale,
    NoStore,
}

impl MetadataCacheDirective {
    pub(super) fn local_freshness(self) -> Option<std::time::Duration> {
        match self {
            Self::Unspecified | Self::UnspecifiedUntilStale => Some(METADATA_CACHE_TTL),
            Self::Store { fresh_for } | Self::StoreUntilStale { fresh_for } => {
                Some(fresh_for.min(METADATA_CACHE_TTL))
            }
            Self::NoStore => None,
        }
    }

    /// The directive a 304 carrying `self` leaves on the stored entry
    /// `cached`. A 304 without `Cache-Control` keeps the entry's lifetime and
    /// its rule once stale; an entry written before that rule was recorded
    /// is treated as forbidding stale answers until the registry says
    /// otherwise.
    pub(super) fn after_not_modified(self, cached: &MetadataCacheHeader) -> Self {
        match self {
            Self::Unspecified if cached.validated_at.is_some() => Self::Store {
                fresh_for: cached.fresh_for,
            },
            Self::Unspecified | Self::UnspecifiedUntilStale => Self::StoreUntilStale {
                fresh_for: cached.fresh_for,
            },
            directive => directive,
        }
    }

    /// What a 304 carrying this directive says about answering from the
    /// entry once it is stale.
    pub(super) fn stale_reuse(self) -> StaleReuse {
        match self {
            Self::Unspecified => StaleReuse::Keep,
            Self::Store { .. } => StaleReuse::Allow,
            Self::StoreUntilStale { .. } | Self::UnspecifiedUntilStale | Self::NoStore => {
                StaleReuse::Forbid
            }
        }
    }
}

/// Whether the registry lets an entry answer once it is stale.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StaleReuse {
    Allow,
    Forbid,
    /// As the entry already records.
    Keep,
}

/// Freshness state of a disk-cached resolution document read under
/// `MetadataFreshness` and optional `--prefer-offline` staleness bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ResolutionCacheFreshness {
    /// Entry is within its normal HTTP/local freshness lifetime.
    Fresh,
    /// Entry is expired, accepted by `MetadataFreshness::ValidatedWithin`.
    ExpiredReleaseAge,
    /// Entry is expired, accepted solely by `--prefer-offline`.
    ExpiredPreferOffline,
}

pub fn ensure_private_metadata_cache_dir(path: &std::path::Path) -> std::io::Result<()> {
    let wrap = |e: std::io::Error| {
        let kind = e.kind();
        if matches!(
            kind,
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
        ) {
            std::io::Error::new(
                kind,
                format!(
                    "cannot access cache directory {}: {e} (set LPM_HOME to a writable directory)",
                    path.display()
                ),
            )
        } else {
            std::io::Error::new(
                kind,
                format!("cannot access cache directory {}: {e}", path.display()),
            )
        }
    };
    std::fs::create_dir_all(path).map_err(wrap)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(wrap)?;
    }
    Ok(())
}

#[cfg(unix)]
type VerifiedCacheDirMap = std::collections::HashMap<std::path::PathBuf, (u64, u64)>;

#[cfg(not(unix))]
type VerifiedCacheDirMap = std::collections::HashSet<std::path::PathBuf>;

fn verified_private_metadata_cache_dirs() -> &'static std::sync::RwLock<VerifiedCacheDirMap> {
    static DIRS: std::sync::OnceLock<std::sync::RwLock<VerifiedCacheDirMap>> =
        std::sync::OnceLock::new();
    DIRS.get_or_init(|| std::sync::RwLock::new(VerifiedCacheDirMap::new()))
}

fn non_empty_metadata_cache_dirs()
-> &'static std::sync::RwLock<std::collections::HashSet<std::path::PathBuf>> {
    static DIRS: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashSet<std::path::PathBuf>>,
    > = std::sync::OnceLock::new();
    DIRS.get_or_init(|| std::sync::RwLock::new(std::collections::HashSet::new()))
}

pub(super) fn mark_metadata_cache_dir_non_empty(dir: &std::path::Path) {
    let dirs = non_empty_metadata_cache_dirs();
    if dirs
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(dir)
    {
        return;
    }
    let mut guard = dirs
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() >= 256 {
        guard.clear();
    }
    guard.insert(dir.to_path_buf());
}

fn metadata_cache_disk_write_slots() -> &'static Arc<tokio::sync::Semaphore> {
    static SLOTS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| {
        let permits = lpm_common::resources::effective_cpu_count()
            .div_ceil(2)
            .clamp(2, 4);
        Arc::new(tokio::sync::Semaphore::new(permits))
    })
}

pub(super) fn ensure_private_metadata_cache_dir_cached(
    path: &std::path::Path,
) -> std::io::Result<()> {
    let dirs = verified_private_metadata_cache_dirs();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        if let Some(&(expected_dev, expected_ino)) = dirs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(path)
            && let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.is_dir()
            && meta.dev() == expected_dev
            && meta.ino() == expected_ino
            && (meta.mode() & 0o777) == 0o700
        {
            return Ok(());
        }
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "metadata cache directory must not be a symlink",
            ));
        }
        ensure_private_metadata_cache_dir(path)?;
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.is_dir()
            && (meta.mode() & 0o777) == 0o700
        {
            let mut guard = dirs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.len() >= 1024 {
                guard.clear();
            }
            guard.insert(path.to_path_buf(), (meta.dev(), meta.ino()));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if dirs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(path)
        {
            return Ok(());
        }
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "metadata cache directory must not be a symlink",
            ));
        }
        ensure_private_metadata_cache_dir(path)?;
        let mut guard = dirs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= 1024 {
            guard.clear();
        }
        guard.insert(path.to_path_buf());
        Ok(())
    }
}

pub(super) fn forget_private_metadata_cache_dir(path: &std::path::Path) {
    verified_private_metadata_cache_dirs()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(path);
}

fn write_metadata_cache_file(
    path: &std::path::Path,
    content: &MetadataCacheBuffer,
    expires_at: std::time::SystemTime,
) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "cache path has no parent")
    })?;
    ensure_private_metadata_cache_dir_cached(parent)?;

    let mut retried_dir = false;
    loop {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(path) {
            Ok(mut file) => {
                content.write_to(&mut file)?;
                set_metadata_cache_file_expiry(&file, expires_at)?;
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !retried_dir => {
                retried_dir = true;
                forget_private_metadata_cache_dir(parent);
                ensure_private_metadata_cache_dir_cached(parent)?;
                continue;
            }
            Err(error) => return Err(error),
        }
    }

    let mut file = match tempfile::NamedTempFile::new_in(parent) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            forget_private_metadata_cache_dir(parent);
            ensure_private_metadata_cache_dir_cached(parent)?;
            tempfile::NamedTempFile::new_in(parent)?
        }
        Err(error) => return Err(error),
    };
    content.write_to(&mut file)?;
    set_metadata_cache_file_expiry(file.as_file(), expires_at)?;
    file.persist(path).map(|_| ()).map_err(|error| error.error)
}

fn set_metadata_cache_file_expiry(
    file: &std::fs::File,
    expires_at: std::time::SystemTime,
) -> std::io::Result<()> {
    file.set_times(std::fs::FileTimes::new().set_modified(expires_at))
}

pub(super) fn reserve_pending_metadata_cache_bytes(
    budget: &Arc<tokio::sync::Semaphore>,
    bytes: usize,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let permits = u32::try_from(bytes).ok()?;
    Arc::clone(budget).try_acquire_many_owned(permits).ok()
}

pub(super) fn remaining_cache_freshness(
    modified: std::time::SystemTime,
) -> Option<std::time::Duration> {
    let remaining = modified.duration_since(std::time::SystemTime::now()).ok()?;
    (!remaining.is_zero()).then_some(remaining)
}

fn read_bounded_cache_line<R: std::io::BufRead>(reader: &mut R, cap: u64) -> Option<Vec<u8>> {
    use std::io::{BufRead as _, Read as _};

    let mut line = Vec::with_capacity(64);
    let bytes_read = reader
        .by_ref()
        .take(cap + 1)
        .read_until(b'\n', &mut line)
        .ok()?;
    if bytes_read == 0 || line.last().copied() != Some(b'\n') {
        return None;
    }
    line.pop();
    if line.len() as u64 > cap {
        return None;
    }
    Some(line)
}

#[derive(Clone)]
pub(super) struct MetadataCacheHeader {
    pub(super) fresh_for: std::time::Duration,
    /// When the registry last answered for this entry, with a 200 or a 304,
    /// if it may answer once stale.
    pub(super) validated_at: Option<std::time::SystemTime>,
    /// Whether the entry has room for a validation time, which a 304 can
    /// then update in place. Entries written before these were recorded
    /// don't.
    pub(super) records_validation: bool,
    pub(super) etag: Option<String>,
    pub(super) content_id: u128,
}

/// Digits of the validation time on the freshness line, fixed so a 304 can
/// rewrite it in place.
const METADATA_CACHE_VALIDATED_AT_DIGITS: usize = 10;

/// The freshness line: the lifetime in seconds, then optionally a space and
/// the Unix second the registry last validated the entry.
fn parse_metadata_cache_freshness_line(line: &[u8]) -> Option<(u64, Option<u64>)> {
    let line = std::str::from_utf8(line).ok()?;
    let (fresh_for, validated_at) = match line.split_once(' ') {
        Some((fresh_for, validated_at)) => {
            if validated_at.len() != METADATA_CACHE_VALIDATED_AT_DIGITS
                || !validated_at.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            (fresh_for, Some(validated_at.parse::<u64>().ok()?))
        }
        None => (line, None),
    };
    let fresh_for = fresh_for.parse::<u64>().ok()?;
    (fresh_for <= METADATA_CACHE_TTL.as_secs()).then_some((fresh_for, validated_at))
}

/// The freshness line for an entry the registry validates now. An entry the
/// registry forbids answering from once stale records no validation time
/// (all zeros), so no window ever reuses it.
fn metadata_cache_freshness_line(
    fresh_for: std::time::Duration,
    stale_reuse: StaleReuse,
) -> String {
    format!(
        "{} {:0width$}",
        fresh_for.as_secs(),
        validation_seconds(stale_reuse == StaleReuse::Forbid),
        width = METADATA_CACHE_VALIDATED_AT_DIGITS
    )
}

/// The Unix second recorded for a validation now, or zero for an entry that
/// mustn't answer once stale.
fn validation_seconds(forbid_stale_reuse: bool) -> u64 {
    if forbid_stale_reuse {
        return 0;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since_epoch| since_epoch.as_secs())
}

/// Restart the freshness of the entry at `path` after a 304 and record the
/// validation with `stale_reuse` from that answer, through one handle and
/// only while the file still holds the document the 304 answered for
/// (`content_id`): another process may have replaced it since. Returns
/// false, touching nothing, when the entry was replaced, predates recorded
/// validation times, or isn't a metadata cache entry.
fn refresh_validated_metadata_cache_entry(
    path: &std::path::Path,
    content_id: u128,
    stale_reuse: StaleReuse,
    expires_at: std::time::SystemTime,
) -> bool {
    use std::io::{Read as _, Seek as _, Write as _};

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let Ok(mut file) = opts.open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    let (line_len, recorded) = {
        const HEADER_READ_BUF_BYTES: usize = 256;
        let mut reader = std::io::BufReader::with_capacity(HEADER_READ_BUF_BYTES, &file);
        let mut magic = [0u8; METADATA_CACHE_MAGIC.len()];
        if reader.read_exact(&mut magic).is_err() || magic != *METADATA_CACHE_MAGIC {
            return false;
        }
        let Some(freshness_line) =
            read_bounded_cache_line(&mut reader, METADATA_CACHE_FRESHNESS_LINE_CAP)
        else {
            return false;
        };
        let Some((_, Some(recorded))) = parse_metadata_cache_freshness_line(&freshness_line) else {
            return false;
        };
        let current_content_id = read_bounded_cache_line(&mut reader, METADATA_CACHE_ETAG_LINE_CAP)
            .and_then(|_| read_bounded_cache_line(&mut reader, METADATA_CACHE_CONTENT_ID_LEN))
            .and_then(|line| parse_content_id(&line));
        if current_content_id != Some(content_id) {
            return false;
        }
        (freshness_line.len(), recorded)
    };
    let forbid = match stale_reuse {
        StaleReuse::Allow => false,
        StaleReuse::Forbid => true,
        StaleReuse::Keep => recorded == 0,
    };
    let offset = METADATA_CACHE_MAGIC.len() + line_len - METADATA_CACHE_VALIDATED_AT_DIGITS;
    let digits = format!(
        "{:0width$}",
        validation_seconds(forbid),
        width = METADATA_CACHE_VALIDATED_AT_DIGITS
    );
    file.seek(std::io::SeekFrom::Start(offset as u64)).is_ok()
        && file.write_all(digits.as_bytes()).is_ok()
        && file
            .set_times(std::fs::FileTimes::new().set_modified(expires_at))
            .is_ok()
}

/// Make every metadata cache entry under `dir` look as if the registry last
/// validated it at `validated_at`: its recorded validation time and its
/// expiry move together. Entries without a recorded validation, or that
/// forbid stale answers, only get the expiry; other files are left alone.
/// For tests that age a cache.
#[doc(hidden)]
pub fn set_metadata_cache_validation_time(
    dir: &std::path::Path,
    validated_at: std::time::SystemTime,
) {
    use std::io::{Read as _, Seek as _, Write as _};

    let seconds = validated_at
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since_epoch| since_epoch.as_secs());
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let Ok(mut file) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
            else {
                continue;
            };
            let mut head =
                [0u8; METADATA_CACHE_MAGIC.len() + METADATA_CACHE_FRESHNESS_LINE_CAP as usize + 1];
            let read = file.read(&mut head).unwrap_or(0);
            let freshness =
                head[..read]
                    .strip_prefix(METADATA_CACHE_MAGIC)
                    .and_then(|after_magic| {
                        let line_end = after_magic.iter().position(|&byte| byte == b'\n')?;
                        Some((
                            line_end,
                            parse_metadata_cache_freshness_line(&after_magic[..line_end])?,
                        ))
                    });
            let expiry = match freshness {
                None => continue,
                Some((_, (fresh_for, Some(0) | None))) => {
                    validated_at + std::time::Duration::from_secs(fresh_for)
                }
                Some((line_end, (fresh_for, Some(_)))) => {
                    let offset =
                        METADATA_CACHE_MAGIC.len() + line_end - METADATA_CACHE_VALIDATED_AT_DIGITS;
                    let digits = format!(
                        "{seconds:0width$}",
                        width = METADATA_CACHE_VALIDATED_AT_DIGITS
                    );
                    if file.seek(std::io::SeekFrom::Start(offset as u64)).is_err()
                        || file.write_all(digits.as_bytes()).is_err()
                    {
                        continue;
                    }
                    validated_at + std::time::Duration::from_secs(fresh_for)
                }
            };
            let _ = file.set_times(std::fs::FileTimes::new().set_modified(expiry));
        }
    }
}

fn read_metadata_cache_header<R: std::io::BufRead>(reader: &mut R) -> Option<MetadataCacheHeader> {
    let freshness_line = read_bounded_cache_line(reader, METADATA_CACHE_FRESHNESS_LINE_CAP)?;
    let (fresh_for_secs, validated_at) = parse_metadata_cache_freshness_line(&freshness_line)?;
    let etag_line = read_bounded_cache_line(reader, METADATA_CACHE_ETAG_LINE_CAP)?;
    let etag = std::str::from_utf8(&etag_line)
        .ok()
        .filter(|value| !value.is_empty())
        .and_then(|value| reqwest::header::HeaderValue::from_str(value).ok())
        .and_then(|value| value.to_str().ok().map(str::to_owned));
    if !etag_line.is_empty() && etag.is_none() {
        return None;
    }
    let content_id = parse_content_id(&read_bounded_cache_line(
        reader,
        METADATA_CACHE_CONTENT_ID_LEN,
    )?)?;
    Some(MetadataCacheHeader {
        fresh_for: std::time::Duration::from_secs(fresh_for_secs),
        validated_at: validated_at
            .filter(|seconds| *seconds != 0)
            .map(|seconds| std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds)),
        records_validation: validated_at.is_some(),
        etag,
        content_id,
    })
}

fn parse_content_id(line: &[u8]) -> Option<u128> {
    if line.len() as u64 != METADATA_CACHE_CONTENT_ID_LEN || !line.iter().all(u8::is_ascii_hexdigit)
    {
        return None;
    }
    u128::from_str_radix(std::str::from_utf8(line).ok()?, 16).ok()
}

pub(super) type MetadataCacheReader = std::io::BufReader<std::io::Take<std::fs::File>>;

pub(super) struct OpenedMetadataCacheEntry {
    pub(super) reader: MetadataCacheReader,
    pub(super) header: MetadataCacheHeader,
    pub(super) modified: std::time::SystemTime,
}

/// Open a regular cache file without following symlinks or Windows reparse
/// points, returning the opened file handle and its metadata.
pub fn open_regular_cache_file(
    path: &std::path::Path,
) -> Option<(std::fs::File, std::fs::Metadata)> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
        }
    }
    Some((file, metadata))
}

pub(super) fn open_metadata_cache_entry(
    path: &std::path::Path,
) -> Option<OpenedMetadataCacheEntry> {
    use std::io::Read as _;

    let (file, file_metadata) = open_regular_cache_file(path)?;
    if file_metadata.len() > METADATA_CACHE_FILE_CAP {
        tracing::warn!(
            path = %path.display(),
            size = file_metadata.len(),
            cap = METADATA_CACHE_FILE_CAP,
            "metadata cache entry exceeds size cap — treating as miss"
        );
        return None;
    }
    const HEADER_READ_BUF_BYTES: usize = 512;
    let mut reader = std::io::BufReader::with_capacity(
        HEADER_READ_BUF_BYTES,
        std::io::Read::take(file, METADATA_CACHE_FILE_CAP),
    );
    let mut magic = [0u8; METADATA_CACHE_MAGIC.len()];
    reader.read_exact(&mut magic).ok()?;
    if magic != *METADATA_CACHE_MAGIC {
        return None;
    }
    let header = read_metadata_cache_header(&mut reader)?;
    Some(OpenedMetadataCacheEntry {
        reader,
        header,
        modified: file_metadata.modified().ok()?,
    })
}

fn open_metadata_cache_header(
    path: &std::path::Path,
    warn_on_oversize: bool,
) -> Option<(MetadataCacheHeader, std::fs::Metadata)> {
    use std::io::Read as _;

    const HEADER_READ_BUF_BYTES: usize = 256;
    let (file, file_metadata) = open_regular_cache_file(path)?;
    if file_metadata.len() > METADATA_CACHE_FILE_CAP {
        if warn_on_oversize {
            tracing::warn!(
                path = %path.display(),
                size = file_metadata.len(),
                cap = METADATA_CACHE_FILE_CAP,
                "metadata cache entry exceeds size cap — treating as miss"
            );
        }
        return None;
    }
    let mut reader = std::io::BufReader::with_capacity(
        HEADER_READ_BUF_BYTES,
        std::io::Read::take(file, METADATA_CACHE_FILE_CAP),
    );
    let mut magic = [0u8; METADATA_CACHE_MAGIC.len()];
    reader.read_exact(&mut magic).ok()?;
    if magic != *METADATA_CACHE_MAGIC {
        return None;
    }
    let header = read_metadata_cache_header(&mut reader)?;
    Some((header, file_metadata))
}

/// Read only the header `content_id` of an on-disk metadata cache entry using a
/// small header buffer instead of allocating a full payload `BufReader`.
pub(super) fn read_metadata_cache_content_id(path: &std::path::Path) -> Option<u128> {
    Some(open_metadata_cache_header(path, false)?.0.content_id)
}

/// Validate an on-disk metadata cache entry's header and freshness (including
/// optional `--prefer-offline` staleness window) using the canonical
/// `lpm-registry` freshness rules, returning its `content_id` when reusable.
pub fn valid_metadata_cache_content_id(
    path: &std::path::Path,
    prefer_offline_max_staleness: Option<std::time::Duration>,
) -> Option<u128> {
    let (header, file_metadata) = open_metadata_cache_header(path, false)?;
    let modified = file_metadata.modified().ok()?;
    effective_remaining_freshness_for(&header, modified, prefer_offline_max_staleness)?;
    Some(header.content_id)
}

const ZSTD_POOL_MAX: usize = 8;
const ZSTD_DECODE_SCRATCH_CAP: usize = 1024 * 1024;
const ZSTD_DECODE_SCRATCH_RETAIN_CAP: usize = 64 * 1024;
const ZSTD_STREAM_OUTPUT_BUF_BYTES: usize = 64 * 1024;

fn zstd_decode_ctx_pool() -> &'static std::sync::Mutex<Vec<zstd::zstd_safe::DCtx<'static>>> {
    static POOL: std::sync::OnceLock<std::sync::Mutex<Vec<zstd::zstd_safe::DCtx<'static>>>> =
        std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(ZSTD_POOL_MAX)))
}

fn zstd_encode_ctx_pool() -> &'static std::sync::Mutex<Vec<zstd::zstd_safe::CCtx<'static>>> {
    static POOL: std::sync::OnceLock<std::sync::Mutex<Vec<zstd::zstd_safe::CCtx<'static>>>> =
        std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(ZSTD_POOL_MAX)))
}

fn zstd_decode_scratch_pool() -> &'static std::sync::Mutex<Vec<Vec<u8>>> {
    static POOL: std::sync::OnceLock<std::sync::Mutex<Vec<Vec<u8>>>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Mutex::new(Vec::with_capacity(ZSTD_POOL_MAX)))
}

struct PooledZstdDCtx(Option<zstd::zstd_safe::DCtx<'static>>);

impl PooledZstdDCtx {
    fn acquire() -> Self {
        let ctx = zstd_decode_ctx_pool()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
            .unwrap_or_else(zstd::zstd_safe::DCtx::create);
        Self(Some(ctx))
    }

    fn as_mut(&mut self) -> &mut zstd::zstd_safe::DCtx<'static> {
        self.0.as_mut().expect("pooled DCtx present until drop")
    }
}

impl Drop for PooledZstdDCtx {
    fn drop(&mut self) {
        if let Some(ctx) = self.0.take() {
            let mut pool = zstd_decode_ctx_pool()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if pool.len() < ZSTD_POOL_MAX {
                pool.push(ctx);
            }
        }
    }
}

struct PooledZstdCCtx(Option<zstd::zstd_safe::CCtx<'static>>);

impl PooledZstdCCtx {
    fn acquire() -> Self {
        let ctx = zstd_encode_ctx_pool()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
            .unwrap_or_else(zstd::zstd_safe::CCtx::create);
        Self(Some(ctx))
    }

    fn as_mut(&mut self) -> &mut zstd::zstd_safe::CCtx<'static> {
        self.0.as_mut().expect("pooled CCtx present until drop")
    }
}

impl Drop for PooledZstdCCtx {
    fn drop(&mut self) {
        if let Some(ctx) = self.0.take() {
            let mut pool = zstd_encode_ctx_pool()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if pool.len() < ZSTD_POOL_MAX {
                pool.push(ctx);
            }
        }
    }
}

struct PooledDecodeScratch(Option<Vec<u8>>);

impl PooledDecodeScratch {
    fn acquire() -> Self {
        let mut buf = zstd_decode_scratch_pool()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
            .unwrap_or_default();
        buf.clear();
        Self(Some(buf))
    }

    fn as_mut(&mut self) -> &mut Vec<u8> {
        self.0
            .as_mut()
            .expect("pooled decode scratch present until drop")
    }
}

impl Drop for PooledDecodeScratch {
    fn drop(&mut self) {
        if let Some(mut buf) = self.0.take() {
            buf.clear();
            if buf.capacity() > ZSTD_DECODE_SCRATCH_RETAIN_CAP {
                buf.shrink_to(ZSTD_DECODE_SCRATCH_RETAIN_CAP);
            }
            let mut pool = zstd_decode_scratch_pool()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if pool.len() < ZSTD_POOL_MAX {
                pool.push(buf);
            }
        }
    }
}

enum ZstdScratchDecode<'a> {
    InScratch,
    Overflow {
        extra: [u8; 1],
        extra_read: usize,
        limited: std::io::Take<zstd::stream::read::Decoder<'a, &'a mut dyn std::io::BufRead>>,
    },
}

fn decode_zstd_prefix_into_scratch<'a>(
    reader: &'a mut dyn std::io::BufRead,
    dctx: &'a mut zstd::zstd_safe::DCtx<'static>,
    scratch: &mut Vec<u8>,
) -> Option<ZstdScratchDecode<'a>> {
    use std::io::Read as _;

    scratch.clear();
    if let Ok(peek) = reader.fill_buf()
        && let Ok(Some(content_size)) = zstd::zstd_safe::get_frame_content_size(peek)
        && content_size > 0
        && content_size <= ZSTD_DECODE_SCRATCH_CAP as u64
    {
        scratch.reserve_exact(content_size as usize);
    }

    dctx.reset(zstd::zstd_safe::ResetDirective::SessionAndParameters)
        .ok()?;
    dctx.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(
        ZSTD_WINDOW_LOG_MAX,
    ))
    .ok()?;
    let decoder = zstd::stream::read::Decoder::with_context(reader, dctx);
    let mut limited = std::io::Read::take(decoder, METADATA_CACHE_FILE_CAP + 1);

    std::io::copy(
        &mut std::io::Read::take(&mut limited, ZSTD_DECODE_SCRATCH_CAP as u64),
        scratch,
    )
    .ok()?;

    let mut extra = [0u8; 1];
    let extra_read = limited.read(&mut extra).ok()?;
    if extra_read == 0 {
        Some(ZstdScratchDecode::InScratch)
    } else {
        Some(ZstdScratchDecode::Overflow {
            extra,
            extra_read,
            limited,
        })
    }
}

fn decode_msgpack_slice_with_seed<T, S>(slice: &[u8], seed: S) -> Option<T>
where
    S: for<'de> serde::de::DeserializeSeed<'de, Value = T>,
{
    let mut deserializer = rmp_serde::Deserializer::from_read_ref(slice);
    let value = seed.deserialize(&mut deserializer).ok()?;
    // Non-recursive marker probe: rejects every non-empty trailing byte
    // sequence (including truncated containers like 0x91 / 0x81) and accepts
    // only clean EOF before the next marker.
    match <u8 as serde::Deserialize>::deserialize(&mut deserializer) {
        Err(rmp_serde::decode::Error::InvalidMarkerRead(error))
            if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
        _ => return None,
    }
    Some(value)
}

#[inline(never)]
fn decode_msgpack_stream_with_seed<T, S>(reader: &mut dyn std::io::Read, seed: S) -> Option<T>
where
    S: for<'de> serde::de::DeserializeSeed<'de, Value = T>,
{
    let mut deserializer = rmp_serde::Deserializer::new(&mut *reader);
    let value = seed.deserialize(&mut deserializer).ok()?;
    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing).ok()? != 0 {
        return None;
    }
    Some(value)
}

#[cold]
#[inline(never)]
fn decode_json_stream_with_seed<T, S>(
    head: &[u8],
    reader: &mut MetadataCacheReader,
    seed: S,
) -> Option<T>
where
    S: for<'de> serde::de::DeserializeSeed<'de, Value = T>,
{
    let chained = std::io::Read::chain(head, reader);
    let buffered = std::io::BufReader::with_capacity(16 * 1024, chained);
    let mut deserializer = serde_json::Deserializer::from_reader(buffered);
    let value = seed.deserialize(&mut deserializer).ok()?;
    deserializer.end().ok()?;
    Some(value)
}

fn decode_zstd_msgpack_with_dctx<T, S>(
    reader: &mut dyn std::io::BufRead,
    seed: S,
    dctx: &mut zstd::zstd_safe::DCtx<'static>,
    scratch: &mut Vec<u8>,
) -> Option<T>
where
    S: for<'de> serde::de::DeserializeSeed<'de, Value = T>,
{
    match decode_zstd_prefix_into_scratch(reader, dctx, scratch)? {
        ZstdScratchDecode::InScratch => decode_msgpack_slice_with_seed(scratch.as_slice(), seed),
        ZstdScratchDecode::Overflow {
            extra,
            extra_read,
            limited,
        } => {
            let buffered_tail =
                std::io::BufReader::with_capacity(ZSTD_STREAM_OUTPUT_BUF_BYTES, limited);
            let mut chained = std::io::Read::chain(
                std::io::Read::chain(scratch.as_slice(), &extra[..extra_read]),
                buffered_tail,
            );
            let value = decode_msgpack_stream_with_seed(&mut chained, seed)?;
            if chained.into_inner().1.into_inner().limit() == 0 {
                return None;
            }
            Some(value)
        }
    }
}

pub(super) fn decode_zstd_msgpack_with_seed<T, S>(
    reader: &mut dyn std::io::BufRead,
    seed: S,
) -> Option<T>
where
    S: for<'de> serde::de::DeserializeSeed<'de, Value = T>,
{
    let mut dctx = PooledZstdDCtx::acquire();
    let mut scratch = PooledDecodeScratch::acquire();
    decode_zstd_msgpack_with_dctx(reader, seed, dctx.as_mut(), scratch.as_mut())
}

#[cfg(test)]
pub(super) fn decode_zstd_msgpack_payload<T: serde::de::DeserializeOwned>(
    mut data: &[u8],
) -> Option<T> {
    decode_zstd_msgpack_with_seed(&mut data, std::marker::PhantomData::<T>)
}

const ZSTD_FRAME_HEADER_MAX_BYTES: usize = 18;

enum MetadataCacheEncoding {
    Zstd {
        head: [u8; ZSTD_FRAME_HEADER_MAX_BYTES],
        read_len: usize,
    },
    Json {
        head: [u8; ZSTD_FRAME_HEADER_MAX_BYTES],
        read_len: usize,
    },
    PlainMsgpack,
}

fn sniff_metadata_cache_encoding(
    reader: &mut MetadataCacheReader,
) -> Option<MetadataCacheEncoding> {
    use std::io::{BufRead as _, Read as _};

    if reader.fill_buf().ok()?.first() != Some(&METADATA_CACHE_JSON_MARKER) {
        return Some(MetadataCacheEncoding::PlainMsgpack);
    }
    reader.consume(1);
    let mut head = [0u8; ZSTD_FRAME_HEADER_MAX_BYTES];
    let mut read_len = 0usize;
    while read_len < ZSTD_FRAME_MAGIC.len() {
        match reader.read(&mut head[read_len..ZSTD_FRAME_MAGIC.len()]) {
            Ok(0) => break,
            Ok(n) => read_len += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if read_len == ZSTD_FRAME_MAGIC.len() && head[..ZSTD_FRAME_MAGIC.len()] == *ZSTD_FRAME_MAGIC {
        while read_len < head.len() {
            match reader.read(&mut head[read_len..]) {
                Ok(0) => break,
                Ok(n) => read_len += n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        Some(MetadataCacheEncoding::Zstd { head, read_len })
    } else {
        Some(MetadataCacheEncoding::Json { head, read_len })
    }
}

pub(super) fn decode_metadata_cache_payload_with_seed<T, S>(
    reader: &mut MetadataCacheReader,
    seed: S,
) -> Option<T>
where
    S: for<'de> serde::de::DeserializeSeed<'de, Value = T>,
{
    match sniff_metadata_cache_encoding(reader)? {
        MetadataCacheEncoding::Zstd { head, read_len } => {
            let chained = std::io::Read::chain(&head[..read_len], reader);
            let mut buffered = std::io::BufReader::with_capacity(16 * 1024, chained);
            decode_zstd_msgpack_with_seed(&mut buffered, seed)
        }
        MetadataCacheEncoding::Json { head, read_len } => {
            decode_json_stream_with_seed(&head[..read_len], reader, seed)
        }
        MetadataCacheEncoding::PlainMsgpack => {
            let mut buffered = std::io::BufReader::with_capacity(16 * 1024, &mut *reader);
            decode_msgpack_stream_with_seed(&mut buffered, seed)
        }
    }
}

pub(super) fn decode_metadata_cache_payload<T: serde::de::DeserializeOwned>(
    reader: &mut MetadataCacheReader,
) -> Option<T> {
    decode_metadata_cache_payload_with_seed(reader, std::marker::PhantomData::<T>)
}

fn remaining_freshness_for(
    header: &MetadataCacheHeader,
    modified: std::time::SystemTime,
) -> Option<std::time::Duration> {
    remaining_cache_freshness(modified).filter(|remaining| *remaining <= header.fresh_for)
}

fn remaining_staleness_window_for(
    header: &MetadataCacheHeader,
    window: std::time::Duration,
) -> Option<std::time::Duration> {
    let now = std::time::SystemTime::now();
    let age = header
        .validated_at
        .filter(|validated_at| *validated_at <= now)
        .and_then(|validated_at| validated_at.checked_sub(header.fresh_for))
        .and_then(|reflected_at| now.duration_since(reflected_at).ok())?;
    window
        .checked_sub(age)
        .filter(|remaining| !remaining.is_zero())
}

fn effective_remaining_freshness_for(
    header: &MetadataCacheHeader,
    modified: std::time::SystemTime,
    prefer_offline_max_staleness: Option<std::time::Duration>,
) -> Option<std::time::Duration> {
    if let Some(remaining) = remaining_freshness_for(header, modified) {
        return Some(remaining);
    }
    prefer_offline_max_staleness
        .and_then(|window| remaining_staleness_window_for(header, window))
        .map(|remaining| remaining.min(METADATA_CACHE_TTL))
}

impl OpenedMetadataCacheEntry {
    /// Remaining freshness, when the entry is fresh and its expiry is within
    /// the freshness it was written with.
    pub(super) fn remaining_freshness(&self) -> Option<std::time::Duration> {
        remaining_freshness_for(&self.header, self.modified)
    }

    /// Remaining freshness for a `UseFresh` read, falling back to the bounded
    /// `--prefer-offline` staleness window when enabled and the registry did
    /// not forbid stale reuse (`no-cache` / `must-revalidate`).
    pub(super) fn effective_remaining_freshness(
        &self,
        prefer_offline_max_staleness: Option<std::time::Duration>,
    ) -> Option<std::time::Duration> {
        effective_remaining_freshness_for(&self.header, self.modified, prefer_offline_max_staleness)
    }

    /// Whether this entry shows the registry as it stood no longer than
    /// `window` ago: it records when the registry last validated it, and a
    /// shared cache in front of the registry may have held that answer for
    /// up to `fresh_for` before. An entry without a recorded validation, or
    /// with one in the future, shows nothing.
    pub(super) fn reflects_registry_within(&self, window: std::time::Duration) -> bool {
        let now = std::time::SystemTime::now();
        self.header
            .validated_at
            .filter(|validated_at| *validated_at <= now)
            .and_then(|validated_at| validated_at.checked_sub(self.header.fresh_for))
            .and_then(|reflected_at| now.duration_since(reflected_at).ok())
            .is_some_and(|age| age <= window)
    }

    /// The stored projection of this document, or else the decoded document.
    pub(super) fn resolve<T: serde::de::DeserializeOwned, P: MetadataProjection>(
        self,
        path: &std::path::Path,
        mutation: Arc<MetadataCacheMutation>,
        content_revision: u64,
    ) -> Option<CachedResolution<T, P>> {
        self.resolve_with_query(path, mutation, content_revision, &P::Query::default())
    }

    pub(super) fn resolve_with_query<T: serde::de::DeserializeOwned, P: MetadataProjection>(
        mut self,
        path: &std::path::Path,
        mutation: Arc<MetadataCacheMutation>,
        content_revision: u64,
        query: &P::Query,
    ) -> Option<CachedResolution<T, P>> {
        let source = ProjectionSource {
            entry: path.to_path_buf(),
            content_id: self.header.content_id,
            mutation,
            content_revision,
            write_revision: None,
        };
        if let Some((value, facts, is_partial)) =
            read_projection_with_query::<P>(path, self.header.content_id, query)
        {
            return Some(CachedResolution::Projected {
                value,
                facts,
                source: (!is_partial).then_some(source),
            });
        }
        let value = decode_metadata_cache_payload(&mut self.reader)?;
        Some(CachedResolution::Document {
            value,
            source: Some(source),
        })
    }
}

/// A cached document, or the stored projection bound to it.
pub(super) enum CachedResolution<T, P> {
    Document {
        value: T,
        /// The entry holding the document, absent when it was not persisted.
        source: Option<ProjectionSource>,
    },
    Projected {
        value: P,
        facts: ProjectionFacts,
        /// Present only for complete projections; withheld for partial slices
        /// so a partial view can never overwrite a complete on-disk projection.
        source: Option<ProjectionSource>,
    },
}

/// The outcome of a dispatched metadata cache write.
pub(super) struct MetadataCacheWrite {
    pub(super) fresh_for: std::time::Duration,
    /// The entry being written, absent when the write was skipped.
    pub(super) source: Option<ProjectionSource>,
}

fn sanitize_url_without_secrets(raw: &str) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(raw) else {
        return lpm_common::safe_url_origin(raw);
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return lpm_common::safe_url_origin(raw);
    }
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_query(None);
    parsed.set_fragment(None);
    let rendered = parsed.to_string();
    if !raw.ends_with('/') && parsed.path() == "/" {
        rendered.trim_end_matches('/').to_string()
    } else {
        rendered
    }
}

fn sanitize_cache_key_for_log(key: &str) -> String {
    // Handle length-prefixed routed memory keys:
    //   direct:<len>:<url>:<pkg>
    //   worker:<principal>:<len>:<url>:<pkg>
    //   custom:<principal>:<len>:<url>:<pkg>
    for prefix in ["direct:", "worker:", "custom:"] {
        if let Some(after_prefix) = key.strip_prefix(prefix) {
            let (lead, len_and_rest) = if prefix == "direct:" {
                ("", after_prefix)
            } else if let Some((principal, rest)) = after_prefix.split_once(':') {
                (principal, rest)
            } else {
                break;
            };
            if let Some((len_str, rest)) = len_and_rest.split_once(':')
                && let Ok(url_len) = len_str.parse::<usize>()
                && url_len <= rest.len()
                && rest.is_char_boundary(url_len)
            {
                let (raw_url, tail) = rest.split_at(url_len);
                let safe_url = sanitize_url_without_secrets(raw_url);
                let safe_tail = tail.split(['?', '#']).next().unwrap_or(tail);
                return if lead.is_empty() {
                    format!("{prefix}{safe_url}{safe_tail}")
                } else {
                    format!("{prefix}{lead}:{safe_url}{safe_tail}")
                };
            }
        }
    }
    // Handle storage keys like `npm:<principal>:<url>` or raw URLs.
    if let Some(scheme_pos) = key.find("://") {
        let prefix = &key[..scheme_pos];
        let scheme = prefix
            .rsplit(':')
            .next()
            .filter(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
            .unwrap_or("https");
        let url_start = scheme_pos.saturating_sub(scheme.len());
        let before_url = &key[..url_start];
        let raw_url = &key[url_start..];
        let safe_url = sanitize_url_without_secrets(raw_url);
        return format!("{before_url}{safe_url}");
    }
    key.split(['?', '#']).next().unwrap_or(key).to_string()
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct CachedPlatformVersion {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub os: Vec<String>,
    #[serde(default)]
    pub cpu: Vec<String>,
    #[serde(default)]
    pub libc: Vec<String>,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct CachedPlatformMetadata {
    pub name: String,
    #[serde(default, rename = "dist-tags")]
    pub dist_tags: HashMap<String, String>,
    #[serde(default)]
    pub versions: HashMap<String, CachedPlatformVersion>,
}

#[derive(Debug, Clone, Default)]
pub struct CachedVersionManifestSummary {
    pub peer_dependencies: HashMap<String, String>,
    pub peer_dependencies_meta: HashMap<String, PeerDependencyMeta>,
    pub optional_dependencies: HashMap<String, String>,
    pub bundle_dependencies: Vec<String>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct PartialDepsVersion {
    #[serde(default)]
    name: String,
    #[serde(default)]
    dependencies: HashMap<String, String>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: HashMap<String, String>,
    #[serde(default, rename = "bundleDependencies")]
    bundle_dependencies: Vec<String>,
    #[serde(default, rename = "bundledDependencies")]
    bundled_dependencies: Vec<String>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct PartialDepsPackument {
    name: String,
    #[serde(default)]
    versions: HashMap<String, PartialDepsVersion>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct PartialManifestVersion {
    #[serde(default)]
    name: String,
    #[serde(default, rename = "peerDependencies")]
    peer_dependencies: HashMap<String, String>,
    #[serde(default, rename = "peerDependenciesMeta")]
    peer_dependencies_meta: HashMap<String, PeerDependencyMeta>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: HashMap<String, String>,
    #[serde(default, rename = "bundleDependencies")]
    bundle_dependencies: Vec<String>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct PartialManifestPackument {
    name: String,
    #[serde(default)]
    versions: HashMap<String, PartialManifestVersion>,
}

impl RegistryClient {
    // ─── Metadata Cache ──────────────────────────────────────────────

    pub(super) fn direct_metadata_memory_cache_key(&self, cache_key: &str) -> String {
        use std::fmt::Write as _;

        let registry = &self.npm_registry_url;
        let mut key = String::with_capacity(registry.len() + cache_key.len() + 32);
        write!(key, "direct:{}:", registry.len())
            .expect("writing registry length to a String cannot fail");
        key.push_str(registry);
        key.push(':');
        key.push_str(cache_key);
        key
    }

    fn worker_principal_fingerprint(&self) -> Option<String> {
        use sha2::{Digest as _, Sha256};

        let identity_fp = self.http.identity_fp_for_url(&self.base_url);
        let bearer = self
            .current_bearer(super::auth::AuthPosture::PackageRead)
            .ok()?;
        if bearer.is_none() && identity_fp.is_none() {
            return Some("anon".to_string());
        }
        let mut hasher = Sha256::new();
        hasher.update(b"lpm-worker:");
        if let Some(bearer) = bearer.as_deref() {
            hasher.update(bearer.as_bytes());
        }
        hasher.update(b"\0id:");
        if let Some(id) = identity_fp {
            hasher.update(id.as_bytes());
        }
        Some(hex::encode(&hasher.finalize()[..16]))
    }

    /// Capture the current command-cache principal fingerprint for `route`
    /// prior to issuing a metadata fetch so seeding can bind to the exact
    /// principal that authorized the response.
    pub fn capture_command_cache_principal(&self, route: &crate::UpstreamRoute) -> Option<String> {
        match route {
            crate::UpstreamRoute::NpmDirect => Some("anon".to_string()),
            crate::UpstreamRoute::LpmWorker => self.worker_principal_fingerprint(),
            crate::UpstreamRoute::Custom { target, auth } => {
                Some(super::auth::principal_fingerprint(
                    auth.as_deref(),
                    self.http.identity_fp_for_url(&target.base_url),
                ))
            }
        }
    }

    fn routed_metadata_memory_cache_key(
        &self,
        name: &str,
        route: &crate::UpstreamRoute,
    ) -> Option<String> {
        use std::fmt::Write as _;

        match route {
            crate::UpstreamRoute::NpmDirect => {
                let access = self.memoized_npm_access_for_package(name, PublicNpmAccess::ANONYMOUS);
                let cache_key = self.npm_direct_metadata_cache_key(name, access);
                Some(self.direct_metadata_memory_cache_key(&cache_key))
            }
            crate::UpstreamRoute::LpmWorker => {
                let principal = self.worker_principal_fingerprint()?;
                let mut key =
                    String::with_capacity(self.base_url.len() + name.len() + principal.len() + 28);
                write!(key, "worker:{principal}:{}:", self.base_url.len())
                    .expect("writing registry length to a String cannot fail");
                key.push_str(&self.base_url);
                key.push(':');
                key.push_str(name);
                Some(key)
            }
            crate::UpstreamRoute::Custom { target, auth } => {
                if let Some(access) = self.public_npm_access(route) {
                    let effective = self.memoized_npm_access_for_package(name, access);
                    let cache_key = self.npm_direct_metadata_cache_key(name, effective);
                    return Some(self.direct_metadata_memory_cache_key(&cache_key));
                }
                let package_url = format!("{}/{name}", target.base_url.trim_end_matches('/'));
                let principal = super::auth::principal_fingerprint(
                    auth.as_deref(),
                    self.http.identity_fp_for_url(&package_url),
                );
                let mut key = String::with_capacity(
                    target.base_url.len() + name.len() + principal.len() + 28,
                );
                write!(key, "custom:{principal}:{}:", target.base_url.len())
                    .expect("writing registry length to a String cannot fail");
                key.push_str(&target.base_url);
                key.push(':');
                key.push_str(name);
                Some(key)
            }
        }
    }

    pub(super) fn read_metadata_memory_cache(&self, key: &str) -> Option<PackageMetadata> {
        self.read_metadata_memory_cache_arc(key)
            .map(|metadata| metadata.as_ref().clone())
    }

    pub(super) fn read_metadata_memory_cache_arc(&self, key: &str) -> Option<Arc<PackageMetadata>> {
        self.read_metadata_memory_cache_arc_with_remaining(key)
            .map(|(value, _)| value)
    }

    pub(super) fn read_metadata_memory_cache_arc_with_remaining(
        &self,
        key: &str,
    ) -> Option<(Arc<PackageMetadata>, std::time::Duration)> {
        let mut cache = self
            .metadata_memory_cache
            .as_ref()?
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = std::time::Instant::now();
        if cache.get(key).is_some_and(|entry| entry.expires_at <= now) {
            cache.remove(key);
            return None;
        }
        cache.get(key).map(|entry| {
            (
                Arc::clone(&entry.value),
                entry.expires_at.saturating_duration_since(now),
            )
        })
    }

    /// Returns immutable command-scoped direct-registry metadata without
    /// cloning the packument.
    pub fn npm_metadata_direct_memory_cache(&self, name: &str) -> Option<Arc<PackageMetadata>> {
        self.npm_metadata_memory_cache(name, &crate::UpstreamRoute::NpmDirect)
    }

    /// Return immutable metadata seeded for one route during the current command.
    pub fn npm_metadata_memory_cache(
        &self,
        name: &str,
        route: &crate::UpstreamRoute,
    ) -> Option<Arc<PackageMetadata>> {
        self.metadata_memory_cache.as_ref()?;
        let memory_cache_key = self.routed_metadata_memory_cache_key(name, route)?;
        let cached = self.read_metadata_memory_cache_arc(&memory_cache_key);
        if cached.is_some() {
            crate::timing::record_metadata_request(name);
            crate::timing::record_metadata_cache_hit();
        }
        cached
    }

    /// Read fresh routed metadata without issuing a network request.
    /// Exact-version documents are excluded because they do not establish tag state.
    pub fn cached_package_metadata<'fut>(
        &'fut self,
        name: &'fut str,
        route: &'fut crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Option<Arc<PackageMetadata>>> {
        Box::pin(async move {
            if let Some(metadata) = self.npm_metadata_memory_cache(name, route) {
                return Some(metadata);
            }
            let key = self
                .routed_metadata_storage_cache_key_async(name, route)
                .await?;
            let read_valid = |metadata: PackageMetadata| -> Option<Arc<PackageMetadata>> {
                if metadata.name != name
                    || metadata
                        .versions
                        .values()
                        .any(|version| version.name != name)
                {
                    return None;
                }
                Some(Arc::new(metadata))
            };
            if let Some((metadata, _)) = self.read_metadata_cache_async(&key).await
                && let Some(valid) = read_valid(metadata)
            {
                return Some(valid);
            }
            // Mixed scopes can have public siblings cached under the anonymous
            // namespace even when a private-scope marker exists.
            let anon_key = match route {
                crate::UpstreamRoute::NpmDirect => {
                    Some(self.npm_direct_metadata_cache_key(name, PublicNpmAccess::ANONYMOUS))
                }
                crate::UpstreamRoute::Custom { target, auth }
                    if auth.is_none() && self.is_npm_registry(&target.base_url) =>
                {
                    Some(self.npm_direct_metadata_cache_key(name, PublicNpmAccess::ANONYMOUS))
                }
                _ => None,
            };
            if let Some(anon_key) = anon_key
                && anon_key != key
                && let Some((metadata, _)) = self.read_metadata_cache_async(&anon_key).await
            {
                return read_valid(metadata);
            }
            None
        })
    }

    /// Read a cached full packument (including `time` and trust metadata)
    /// without issuing a network request. Consults only genuine full-packument
    /// cache keys (never abbreviated metadata) and prefers the freshest valid
    /// entry when multiple full cache entries exist.
    pub fn cached_full_package_metadata<'fut>(
        &'fut self,
        name: &'fut str,
        route: &'fut crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Option<Arc<PackageMetadata>>> {
        Box::pin(async move {
            let mut candidate_keys: Vec<String> = Vec::with_capacity(2);
            match route {
                crate::UpstreamRoute::LpmWorker => {
                    if let Ok(key) = self.npm_worker_full_metadata_cache_key(name) {
                        candidate_keys.push(key);
                    }
                }
                crate::UpstreamRoute::NpmDirect => {
                    candidate_keys.push(self.npm_direct_full_metadata_cache_key(name));
                    candidate_keys.push(self.npm_direct_full_resolver_metadata_cache_key(name));
                    if let Some(access) = self.cached_npm_fallback_access_for_package(name).await {
                        candidate_keys.push(self.npm_access_cache_key(
                            "npm-direct-full",
                            name,
                            access,
                        ));
                        candidate_keys.push(self.npm_access_cache_key(
                            "npm-direct-full-resolver",
                            name,
                            access,
                        ));
                    }
                }
                crate::UpstreamRoute::Custom { target, auth } => {
                    if auth.is_none() && self.is_npm_registry(&target.base_url) {
                        candidate_keys.push(self.npm_direct_full_metadata_cache_key(name));
                        candidate_keys.push(self.npm_direct_full_resolver_metadata_cache_key(name));
                        if let Some(access) =
                            self.cached_npm_fallback_access_for_package(name).await
                        {
                            candidate_keys.push(self.npm_access_cache_key(
                                "npm-direct-full",
                                name,
                                access,
                            ));
                            candidate_keys.push(self.npm_access_cache_key(
                                "npm-direct-full-resolver",
                                name,
                                access,
                            ));
                        }
                    }
                    let base_url = target.base_url.trim_end_matches('/');
                    if let Ok(destination) = super::RequestDestination::parse(
                        &super::metadata::npm_packument_url(base_url, name),
                    ) {
                        let url = destination.as_str();
                        candidate_keys.push(format!(
                            "npm-full:{}:{url}",
                            super::principal_fingerprint(
                                auth.as_deref(),
                                self.http.identity_fp_for_destination(&destination)
                            )
                        ));
                    }
                    if let Some(key) = self.npm_custom_full_resolver_metadata_cache_key(
                        base_url,
                        name,
                        auth.as_deref(),
                    ) {
                        candidate_keys.push(key);
                    }
                }
            }
            let existing_paths: Vec<std::path::PathBuf> = candidate_keys
                .into_iter()
                .filter_map(|key| self.existing_cache_path(&key))
                .collect();
            if existing_paths.is_empty() {
                return None;
            }
            let expected_name = name.to_string();
            tokio::task::spawn_blocking(move || {
                let now = std::time::SystemTime::now();
                let mut ranked: Vec<(
                    Option<std::time::SystemTime>,
                    std::time::Duration,
                    std::path::PathBuf,
                )> = Vec::with_capacity(existing_paths.len());
                for path in existing_paths {
                    let Some((header, file_metadata)) = open_metadata_cache_header(&path, true)
                    else {
                        continue;
                    };
                    let modified = file_metadata.modified().ok();
                    let validated_at = header
                        .validated_at
                        .or_else(|| modified.and_then(|m| m.checked_sub(header.fresh_for)));
                    let remaining_freshness = modified
                        .and_then(|m| m.duration_since(now).ok())
                        .unwrap_or_default();
                    ranked.push((validated_at, remaining_freshness, path));
                }
                ranked.sort_by_key(|a| std::cmp::Reverse((a.0, a.1)));
                for (_, _, path) in ranked {
                    let Some(mut entry) = open_metadata_cache_entry(&path) else {
                        continue;
                    };
                    let Some(metadata) =
                        decode_metadata_cache_payload::<PackageMetadata>(&mut entry.reader)
                    else {
                        continue;
                    };
                    if metadata.name != expected_name
                        || !metadata
                            .versions
                            .values()
                            .all(|version| version.name == expected_name)
                    {
                        continue;
                    }
                    return Some(Arc::new(metadata));
                }
                None
            })
            .await
            .ok()
            .flatten()
        })
    }

    /// Read cached release timestamps (`time` map) without issuing a network
    /// request. Consults route-specific release-time cache keys and honors the
    /// client's configured `--prefer-offline` / offline staleness window.
    pub fn cached_release_times<'fut>(
        &'fut self,
        name: &'fut str,
        route: &'fut crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Option<ReleaseTimeMetadata>> {
        Box::pin(async move {
            let mut candidate_keys: Vec<String> = Vec::with_capacity(2);
            match route {
                crate::UpstreamRoute::LpmWorker => {
                    if let Ok(key) = self.npm_worker_release_times_cache_key(name) {
                        candidate_keys.push(key);
                    }
                }
                crate::UpstreamRoute::NpmDirect => {
                    if let Some(access) = self.cached_npm_fallback_access_for_package(name).await {
                        candidate_keys.push(self.npm_access_cache_key(
                            "npm-direct-release-times",
                            name,
                            access,
                        ));
                    }
                    candidate_keys.push(self.npm_direct_release_times_cache_key(name));
                }
                crate::UpstreamRoute::Custom { target, auth } => {
                    let base_url = target.base_url.trim_end_matches('/');
                    if let Ok(destination) = super::RequestDestination::parse(
                        &super::metadata::npm_packument_url(base_url, name),
                    ) {
                        let url = destination.as_str();
                        candidate_keys.push(format!(
                            "npm-release-times:{}:{url}",
                            super::principal_fingerprint(
                                auth.as_deref(),
                                self.http.identity_fp_for_destination(&destination)
                            )
                        ));
                    }
                    if self.is_npm_registry(&target.base_url) {
                        if let Some(auth) = auth.as_deref() {
                            candidate_keys.push(self.npm_access_cache_key(
                                "npm-direct-release-times",
                                name,
                                PublicNpmAccess::with_auth(Some(auth)),
                            ));
                        } else {
                            if let Some(access) =
                                self.cached_npm_fallback_access_for_package(name).await
                            {
                                candidate_keys.push(self.npm_access_cache_key(
                                    "npm-direct-release-times",
                                    name,
                                    access,
                                ));
                            }
                            candidate_keys.push(self.npm_direct_release_times_cache_key(name));
                        }
                    }
                }
            }
            for key in candidate_keys {
                if let Some((cached, _etag)) = self
                    .read_metadata_cache_as_async::<ReleaseTimeMetadata>(&key)
                    .await
                    && cached.matches_package(name)
                    && !cached.time.is_empty()
                {
                    return Some(cached);
                }
            }
            None
        })
    }

    /// Read only the `dist-tags` and per-version `os`/`cpu`/`libc` fields of a
    /// cached packument without decoding full `PackageMetadata`.
    pub fn cached_platform_metadata<'fut>(
        &'fut self,
        name: &'fut str,
        route: &'fut crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Option<CachedPlatformMetadata>> {
        Box::pin(async move {
            if let Some(metadata) = self.npm_metadata_memory_cache(name, route) {
                let versions = metadata
                    .versions
                    .iter()
                    .map(|(ver, meta)| {
                        (
                            ver.clone(),
                            CachedPlatformVersion {
                                name: meta.name.clone(),
                                os: meta.os.clone(),
                                cpu: meta.cpu.clone(),
                                libc: meta.libc.clone(),
                            },
                        )
                    })
                    .collect();
                return Some(CachedPlatformMetadata {
                    name: metadata.name.clone(),
                    dist_tags: metadata.dist_tags.clone(),
                    versions,
                });
            }
            let key = self
                .routed_metadata_storage_cache_key_async(name, route)
                .await?;
            let (metadata, _) = self
                .read_metadata_cache_as_async::<CachedPlatformMetadata>(&key)
                .await?;
            if metadata.name != name
                || metadata
                    .versions
                    .values()
                    .any(|version| version.name != name)
            {
                return None;
            }
            Some(metadata)
        })
    }

    /// Read only the peer/optional/bundled dependency fields for one cached
    /// package version via streaming partial-struct deserialization.
    pub fn cached_version_manifest_summary<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        route: &'fut crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Option<CachedVersionManifestSummary>> {
        Box::pin(async move {
            if let Some(metadata) = self.npm_metadata_memory_cache(name, route) {
                let version_meta = metadata.version(version)?;
                return Some(CachedVersionManifestSummary {
                    peer_dependencies: version_meta.peer_dependencies.clone(),
                    peer_dependencies_meta: version_meta.peer_dependencies_meta.clone(),
                    optional_dependencies: version_meta.optional_dependencies.clone(),
                    bundle_dependencies: version_meta.bundle_dependencies.clone(),
                });
            }
            let key = self
                .routed_metadata_storage_cache_key_async(name, route)
                .await?;
            let (mut metadata, _) = self
                .read_metadata_cache_as_async::<PartialManifestPackument>(&key)
                .await?;
            if metadata.name != name {
                return None;
            }
            let version_meta = metadata.versions.remove(version)?;
            if version_meta.name != name {
                return None;
            }
            Some(CachedVersionManifestSummary {
                peer_dependencies: version_meta.peer_dependencies,
                peer_dependencies_meta: version_meta.peer_dependencies_meta,
                optional_dependencies: version_meta.optional_dependencies,
                bundle_dependencies: version_meta.bundle_dependencies,
            })
        })
    }

    /// Read only the `dependencies` and `optionalDependencies` ranges (excluding
    /// bundled dependencies) for one cached package version without hitting the
    /// network.
    pub fn cached_version_dependencies<'fut>(
        &'fut self,
        name: &'fut str,
        version: &'fut str,
        route: &'fut crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Option<HashMap<String, String>>> {
        Box::pin(async move {
            if let Some(metadata) = self.npm_metadata_memory_cache(name, route) {
                let version_meta = metadata.version(version)?;
                let bundled: std::collections::HashSet<&str> = version_meta
                    .bundle_dependencies
                    .iter()
                    .map(String::as_str)
                    .collect();
                let mut out = HashMap::with_capacity(
                    version_meta.dependencies.len() + version_meta.optional_dependencies.len(),
                );
                for (dep, range) in &version_meta.optional_dependencies {
                    if !bundled.contains(dep.as_str()) {
                        out.insert(dep.clone(), range.clone());
                    }
                }
                for (dep, range) in &version_meta.dependencies {
                    if !bundled.contains(dep.as_str()) {
                        out.insert(dep.clone(), range.clone());
                    }
                }
                return Some(out);
            }
            let key = self
                .routed_metadata_storage_cache_key_async(name, route)
                .await?;
            let (mut metadata, _) = self
                .read_metadata_cache_as_async::<PartialDepsPackument>(&key)
                .await?;
            if metadata.name != name {
                return None;
            }
            let version_meta = metadata.versions.remove(version)?;
            if version_meta.name != name {
                return None;
            }
            let bundled: std::collections::HashSet<String> = version_meta
                .bundle_dependencies
                .into_iter()
                .chain(version_meta.bundled_dependencies)
                .collect();
            let mut out = HashMap::with_capacity(
                version_meta.dependencies.len() + version_meta.optional_dependencies.len(),
            );
            for (dep, range) in version_meta.optional_dependencies {
                if !bundled.contains(&dep) {
                    out.insert(dep, range);
                }
            }
            for (dep, range) in version_meta.dependencies {
                if !bundled.contains(&dep) {
                    out.insert(dep, range);
                }
            }
            Some(out)
        })
    }

    /// Seed one immutable, already-validated packument for later resolver use.
    pub fn seed_metadata_for_command(
        &self,
        name: &str,
        route: &crate::UpstreamRoute,
        metadata: Arc<PackageMetadata>,
    ) -> bool {
        let Some(cache) = &self.metadata_memory_cache else {
            return false;
        };
        if name.starts_with("@lpm.dev/") && !matches!(route, crate::UpstreamRoute::LpmWorker) {
            return false;
        }
        if metadata.name != name
            || metadata
                .versions
                .values()
                .any(|version| version.name != name)
        {
            return false;
        }

        let route_mode = match route {
            crate::UpstreamRoute::LpmWorker => Some(crate::RouteMode::Proxy),
            crate::UpstreamRoute::NpmDirect => Some(crate::RouteMode::Direct),
            crate::UpstreamRoute::Custom { target, .. }
                if self.is_npm_registry(&target.base_url) =>
            {
                Some(crate::RouteMode::Direct)
            }
            crate::UpstreamRoute::Custom { .. } => None,
        };
        if let Some(route_mode) = route_mode {
            let Some(overrides) = &self.metadata_route_overrides else {
                return false;
            };
            let mut overrides = overrides
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match overrides.entry(name.to_string()) {
                std::collections::hash_map::Entry::Occupied(entry)
                    if *entry.get() != route_mode =>
                {
                    return false;
                }
                std::collections::hash_map::Entry::Occupied(_) => {}
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(route_mode);
                }
            }
        }

        let Some(key) = self.routed_metadata_memory_cache_key(name, route) else {
            return false;
        };
        let expires_at = self.command_cache_expiry_for_seed(name, route);
        let Some(expires_at) = expires_at else {
            self.forget_metadata_for_command(&key);
            return true;
        };
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                key,
                MetadataMemoryEntry {
                    value: metadata,
                    expires_at,
                },
            );
        true
    }

    /// Seed command metadata only when the current principal still matches the
    /// principal captured before fetching the response.
    pub fn seed_metadata_for_command_for_principal(
        &self,
        name: &str,
        route: &crate::UpstreamRoute,
        expected_principal: Option<&str>,
        metadata: Arc<PackageMetadata>,
    ) -> bool {
        let Some(expected) = expected_principal else {
            return false;
        };
        if self.capture_command_cache_principal(route).as_deref() != Some(expected) {
            return false;
        }
        self.seed_metadata_for_command(name, route, metadata)
    }

    fn command_cache_expiry_for_seed(
        &self,
        name: &str,
        route: &crate::UpstreamRoute,
    ) -> Option<std::time::Instant> {
        let now = std::time::Instant::now();
        let Some(cache_key) = self.routed_metadata_storage_cache_key(name, route) else {
            return Some(now + METADATA_CACHE_TTL);
        };
        let policy = self
            .metadata_command_cache_policies
            .as_ref()
            .and_then(|policies| {
                policies
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&cache_key)
                    .copied()
            });
        match policy {
            Some(MetadataCommandCachePolicy::NoStore) => None,
            Some(MetadataCommandCachePolicy::StoreUntil(expires_at)) if expires_at <= now => None,
            Some(MetadataCommandCachePolicy::StoreUntil(expires_at)) => Some(expires_at),
            None => Some(now + METADATA_CACHE_TTL),
        }
    }

    /// Opaque identity of the registry and credential principal used for a package.
    /// A missing identity prevents reuse across invocations.
    pub fn routed_cache_identity(
        &self,
        name: &str,
        route: &crate::UpstreamRoute,
    ) -> Option<String> {
        use sha2::{Digest, Sha256};
        self.routed_metadata_storage_cache_key(name, route)
            .map(|key| hex::encode(Sha256::digest(key.as_bytes())))
    }

    /// Async counterpart to [`Self::routed_cache_identity`] that resolves any
    /// persisted private-scope fallback credential before deriving the principal
    /// fingerprint, preventing private cache entries from landing under `:anon:`.
    pub fn routed_cache_identity_async<'fut>(
        &'fut self,
        name: &'fut str,
        route: &'fut crate::UpstreamRoute,
    ) -> lpm_common::BoxFuture<'fut, Option<String>> {
        Box::pin(async move {
            use sha2::{Digest, Sha256};
            self.routed_metadata_storage_cache_key_async(name, route)
                .await
                .map(|key| hex::encode(Sha256::digest(key.as_bytes())))
        })
    }

    async fn routed_metadata_storage_cache_key_async(
        &self,
        name: &str,
        route: &crate::UpstreamRoute,
    ) -> Option<String> {
        match route {
            crate::UpstreamRoute::NpmDirect => {
                let access = self
                    .effective_npm_access_for_cached_read(name, PublicNpmAccess::ANONYMOUS)
                    .await;
                Some(self.npm_direct_metadata_cache_key(name, access))
            }
            crate::UpstreamRoute::Custom { .. } => {
                if let Some(access) = self.public_npm_access(route) {
                    let effective = self
                        .effective_npm_access_for_cached_read(name, access)
                        .await;
                    return Some(self.npm_direct_metadata_cache_key(name, effective));
                }
                self.routed_metadata_storage_cache_key(name, route)
            }
            crate::UpstreamRoute::LpmWorker => self.routed_metadata_storage_cache_key(name, route),
        }
    }

    fn routed_metadata_storage_cache_key(
        &self,
        name: &str,
        route: &crate::UpstreamRoute,
    ) -> Option<String> {
        match route {
            crate::UpstreamRoute::NpmDirect => {
                let access = self.memoized_npm_access_for_package(name, PublicNpmAccess::ANONYMOUS);
                Some(self.npm_direct_metadata_cache_key(name, access))
            }
            crate::UpstreamRoute::LpmWorker if name.starts_with("@lpm.dev/") => {
                self.lpm_metadata_cache_key(name).ok()
            }
            crate::UpstreamRoute::LpmWorker => self.npm_worker_metadata_cache_key(name).ok(),
            crate::UpstreamRoute::Custom { target, auth } => {
                if let Some(access) = self.public_npm_access(route) {
                    let effective = self.memoized_npm_access_for_package(name, access);
                    return Some(self.npm_direct_metadata_cache_key(name, effective));
                }
                let destination =
                    RequestDestination::parse(&format!("{}/{name}", target.base_url)).ok()?;
                let url = destination.as_str();
                Some(format!(
                    "npm:{}:{url}",
                    principal_fingerprint(
                        auth.as_deref(),
                        self.http.identity_fp_for_destination(&destination)
                    )
                ))
            }
        }
    }

    /// Return the package routes pinned by validated command-scoped metadata.
    pub fn metadata_route_overrides(&self) -> Option<HashMap<String, crate::RouteMode>> {
        self.metadata_route_overrides.as_ref().map(|overrides| {
            overrides
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        })
    }

    pub(super) fn remember_metadata_for_command(
        &self,
        key: &str,
        metadata: &PackageMetadata,
        fresh_for: std::time::Duration,
    ) {
        if fresh_for.is_zero() {
            self.forget_metadata_for_command(key);
            return;
        }
        if self.metadata_memory_cache.is_none() {
            return;
        }
        self.remember_metadata_for_command_arc(key, Arc::new(metadata.clone()), fresh_for);
    }

    pub(super) fn remember_metadata_for_command_arc(
        &self,
        key: &str,
        metadata: Arc<PackageMetadata>,
        fresh_for: std::time::Duration,
    ) {
        if fresh_for.is_zero() {
            self.forget_metadata_for_command(key);
            return;
        }
        let Some(cache) = &self.metadata_memory_cache else {
            return;
        };
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                key.to_owned(),
                MetadataMemoryEntry {
                    value: metadata,
                    expires_at: std::time::Instant::now() + fresh_for,
                },
            );
    }

    pub(super) fn forget_metadata_for_command(&self, key: &str) {
        if let Some(cache) = &self.metadata_memory_cache {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(key);
        }
    }

    pub fn clear_metadata_memory_cache(&self) {
        if let Some(cache) = &self.metadata_memory_cache {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        if let Some(cache) = &self.release_time_memory_cache {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        self.selective_raw_bodies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    pub(super) fn read_release_time_memory_cache(
        &self,
        key: &str,
    ) -> Option<Arc<ReleaseTimeMetadata>> {
        let mut cache = self
            .release_time_memory_cache
            .as_ref()?
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache
            .get(key)
            .is_some_and(|entry| entry.expires_at <= std::time::Instant::now())
        {
            cache.remove(key);
            return None;
        }
        cache.get(key).map(|entry| Arc::clone(&entry.value))
    }

    pub(super) fn remember_release_times_for_command(
        &self,
        key: &str,
        metadata: Arc<ReleaseTimeMetadata>,
        fresh_for: std::time::Duration,
    ) {
        if fresh_for.is_zero() {
            if let Some(cache) = &self.release_time_memory_cache {
                cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(key);
            }
            return;
        }
        let Some(cache) = &self.release_time_memory_cache else {
            return;
        };
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                key.to_owned(),
                MetadataMemoryEntry {
                    value: metadata,
                    expires_at: std::time::Instant::now() + fresh_for,
                },
            );
    }

    fn invalidate_metadata_memory_cache(&self, key: &str) {
        if let Some(cache) = &self.metadata_memory_cache {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(key);
        }
        if let Some(cache) = &self.release_time_memory_cache {
            cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(key);
        }
    }

    pub(super) fn metadata_cache_mutation_in(
        mutations: &std::sync::Mutex<
            super::state::WeakEntryMap<std::path::PathBuf, MetadataCacheMutation>,
        >,
        path: &std::path::Path,
    ) -> Arc<MetadataCacheMutation> {
        let mut guard = mutations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get_or_insert(path, || Arc::new(MetadataCacheMutation::new()))
    }

    pub(super) fn metadata_cache_mutation(
        &self,
        path: &std::path::Path,
    ) -> Arc<MetadataCacheMutation> {
        Self::metadata_cache_mutation_in(&self.metadata_cache_mutations, path)
    }

    fn invalidate_metadata_cache_path(&self, path: &std::path::Path) {
        use std::sync::atomic::Ordering;

        let mutation = self.metadata_cache_mutation(path);
        let revision = mutation.revision.fetch_add(1, Ordering::AcqRel) + 1;
        let content_revision = mutation.content_revision.fetch_add(1, Ordering::AcqRel) + 1;
        remove_metadata_cache_files_locked(path, &mutation, revision, content_revision);
    }

    fn invalidate_metadata_cache_key_in_memory(&self, key: &str) {
        if let Some(policies) = &self.metadata_command_cache_policies {
            policies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(key);
        }
        self.invalidate_metadata_memory_cache(key);
        let direct_memory_key = self.direct_metadata_memory_cache_key(key);
        self.invalidate_metadata_memory_cache(&direct_memory_key);
        self.invalidate_metadata_memory_cache(&format!("custom:{key}"));
        self.selective_raw_bodies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .evict(key);
    }

    pub(super) fn invalidate_metadata_cache_key(&self, key: &str) {
        self.invalidate_metadata_cache_key_in_memory(key);
        if let Some(path) = self.cache_path(key) {
            self.invalidate_metadata_cache_path(&path);
        }
    }

    /// Whether the metadata cache directory holds anything, so a caller can
    /// skip lookups that could only find expired entries in it.
    pub fn has_metadata_cache_entries(&self) -> bool {
        self.cache_dir
            .as_deref()
            .and_then(|dir| std::fs::read_dir(dir).ok())
            .is_some_and(|mut entries| entries.next().is_some())
    }

    pub(super) fn cache_path(&self, key: &str) -> Option<std::path::PathBuf> {
        let dir = self.cache_dir.as_ref()?;
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(METADATA_CACHE_MAGIC);
        hasher.update(key.as_bytes());
        let hash = hex::encode(hasher.finalize());
        Some(dir.join(&hash[..16]))
    }

    /// Invalidate cached packuments for the current Worker principal and the
    /// configured direct npm origin.
    ///
    /// Used when a tarball download returns 404 — the cached metadata
    /// likely references an unpublished version. Deleting the cache
    /// forces a fresh fetch on the next request.
    ///
    /// Custom-registry metadata (served by
    /// `get_npm_metadata_from`) is keyed by
    /// `npm:<auth_fingerprint>:<full_url>` — neither the URL nor the
    /// auth is recoverable from `package_name` alone, so this method
    /// cannot invalidate those entries. Callers on the custom-registry
    /// path MUST use [`Self::invalidate_custom_metadata_cache`] instead.
    pub fn invalidate_metadata_cache(&self, package_name: &str) {
        self.history_cache.invalidate();
        if package_name.starts_with("@lpm.dev/") {
            if let Ok(key) = self.lpm_metadata_cache_key(package_name) {
                self.invalidate_metadata_cache_key(&key);
            }
        } else {
            self.invalidate_public_npm_metadata(package_name, PublicNpmAccess::ANONYMOUS);
            if let Ok(worker_key) = self.npm_worker_metadata_cache_key(package_name) {
                self.invalidate_metadata_cache_key(&worker_key);
            }
            if let Ok(worker_full_key) = self.npm_worker_full_metadata_cache_key(package_name) {
                self.invalidate_metadata_cache_key(&worker_full_key);
            }
        }
        tracing::debug!("invalidated metadata cache for {package_name}");
    }

    fn invalidate_public_npm_metadata_for_access(
        &self,
        package_name: &str,
        access: PublicNpmAccess<'_>,
    ) {
        let full_resolver_key =
            self.npm_access_cache_key("npm-direct-full-resolver", package_name, access);
        let full_resolver_memory_key = self.direct_metadata_memory_cache_key(&full_resolver_key);
        self.invalidate_metadata_memory_cache(&full_resolver_memory_key);
        for key in [
            self.npm_direct_metadata_cache_key(package_name, access),
            self.npm_preferred_metadata_cache_key(package_name, access),
            self.npm_latest_metadata_cache_key(package_name, access),
            self.npm_access_cache_key("npm-direct-release-times", package_name, access),
            self.npm_access_cache_key("npm-direct-full", package_name, access),
            full_resolver_key,
        ] {
            self.invalidate_metadata_cache_key(&key);
        }
    }

    fn invalidate_public_npm_metadata(&self, package_name: &str, access: PublicNpmAccess<'_>) {
        self.invalidate_public_npm_metadata_for_access(package_name, access);
        if access.is_anonymous()
            && package_name.starts_with('@')
            && let Some(resolved) = self.initialized_npm_fallback_credential()
        {
            self.invalidate_public_npm_metadata_for_access(
                package_name,
                PublicNpmAccess::with_auth(Some(&resolved.auth)),
            );
        }
    }

    fn invalidate_public_npm_version_metadata(
        &self,
        package_name: &str,
        version: &str,
        access: PublicNpmAccess<'_>,
    ) {
        for key in [
            self.npm_direct_version_metadata_cache_key(package_name, version, access),
            self.npm_selected_history_cache_key(package_name, version, access),
            self.npm_latest_metadata_cache_key(package_name, access),
        ] {
            self.invalidate_metadata_cache_key(&key);
        }
        if access.is_anonymous()
            && package_name.starts_with('@')
            && let Some(resolved) = self.initialized_npm_fallback_credential()
        {
            let fallback = PublicNpmAccess::with_auth(Some(&resolved.auth));
            for key in [
                self.npm_direct_version_metadata_cache_key(package_name, version, fallback),
                self.npm_selected_history_cache_key(package_name, version, fallback),
                self.npm_latest_metadata_cache_key(package_name, fallback),
            ] {
                self.invalidate_metadata_cache_key(&key);
            }
        }
    }

    /// Invalidate what `route` cached for `package_name`, including the
    /// exact-version documents for `version` when one is given.
    pub fn invalidate_routed_metadata_cache(
        &self,
        route: &crate::UpstreamRoute,
        package_name: &str,
        version: Option<&str>,
    ) {
        if self.metadata_memory_cache.is_some()
            && let Some(memory_key) = self.routed_metadata_memory_cache_key(package_name, route)
        {
            self.invalidate_metadata_memory_cache(&memory_key);
        }
        match route {
            crate::UpstreamRoute::Custom { target, auth } => {
                self.invalidate_custom_metadata_cache(
                    &target.base_url,
                    package_name,
                    auth.as_deref(),
                );
                if let Some(access) = self.public_npm_access(route)
                    && let Some(version) = version
                {
                    self.invalidate_public_npm_version_metadata(package_name, version, access);
                }
            }
            crate::UpstreamRoute::NpmDirect | crate::UpstreamRoute::LpmWorker => {
                self.invalidate_metadata_cache(package_name);
                if let Some(version) = version {
                    self.invalidate_npm_version_metadata_cache(package_name, version);
                }
            }
        }
    }

    /// Invalidate cached entries for `package_name` (and optional exact `version`)
    /// that exceed this client's `--prefer-offline` staleness cap or forbid stale
    /// reuse (`no-cache` / `must-revalidate`), while preserving eligible entries
    /// within the bounded window.
    pub fn invalidate_routed_metadata_cache_if_stale_beyond_prefer_offline(
        &self,
        route: &crate::UpstreamRoute,
        package_name: &str,
        version: Option<&str>,
    ) {
        let Some(window) = self.prefer_offline_max_staleness else {
            self.invalidate_routed_metadata_cache(route, package_name, version);
            return;
        };
        let mut keys = Vec::new();
        match route {
            crate::UpstreamRoute::Custom { target, auth } => {
                if let Some(access) = self.public_npm_access(route) {
                    let mut accesses = vec![access];
                    if access.is_anonymous()
                        && package_name.starts_with('@')
                        && let Some(resolved) = self.initialized_npm_fallback_credential()
                    {
                        accesses.push(PublicNpmAccess::with_auth(Some(&resolved.auth)));
                    }
                    for acc in accesses {
                        keys.push(self.npm_direct_metadata_cache_key(package_name, acc));
                        keys.push(self.npm_preferred_metadata_cache_key(package_name, acc));
                        keys.push(self.npm_latest_metadata_cache_key(package_name, acc));
                        keys.push(self.npm_access_cache_key(
                            "npm-direct-release-times",
                            package_name,
                            acc,
                        ));
                        keys.push(self.npm_access_cache_key("npm-direct-full", package_name, acc));
                        keys.push(self.npm_access_cache_key(
                            "npm-direct-full-resolver",
                            package_name,
                            acc,
                        ));
                        if let Some(version) = version {
                            keys.push(self.npm_direct_version_metadata_cache_key(
                                package_name,
                                version,
                                acc,
                            ));
                            keys.push(self.npm_selected_history_cache_key(
                                package_name,
                                version,
                                acc,
                            ));
                        }
                    }
                    if let Some(custom_resolver_key) = self
                        .npm_custom_full_resolver_metadata_cache_key(
                            &target.base_url,
                            package_name,
                            auth.as_deref(),
                        )
                    {
                        keys.push(custom_resolver_key);
                    }
                } else if let Ok(destination) =
                    RequestDestination::parse(&format!("{}/{package_name}", target.base_url))
                {
                    let url = destination.as_str();
                    keys.push(format!(
                        "npm:{}:{url}",
                        principal_fingerprint(
                            auth.as_deref(),
                            self.http.identity_fp_for_destination(&destination),
                        )
                    ));
                    if let Some(custom_resolver_key) = self
                        .npm_custom_full_resolver_metadata_cache_key(
                            &target.base_url,
                            package_name,
                            auth.as_deref(),
                        )
                    {
                        keys.push(custom_resolver_key);
                    }
                }
            }
            crate::UpstreamRoute::NpmDirect | crate::UpstreamRoute::LpmWorker => {
                if package_name.starts_with("@lpm.dev/") {
                    if let Ok(key) = self.lpm_metadata_cache_key(package_name) {
                        keys.push(key);
                    }
                } else {
                    let access = PublicNpmAccess::ANONYMOUS;
                    let mut accesses = vec![access];
                    if package_name.starts_with('@')
                        && let Some(resolved) = self.initialized_npm_fallback_credential()
                    {
                        accesses.push(PublicNpmAccess::with_auth(Some(&resolved.auth)));
                    }
                    for acc in accesses {
                        keys.push(self.npm_direct_metadata_cache_key(package_name, acc));
                        keys.push(self.npm_preferred_metadata_cache_key(package_name, acc));
                        keys.push(self.npm_latest_metadata_cache_key(package_name, acc));
                        keys.push(self.npm_access_cache_key(
                            "npm-direct-release-times",
                            package_name,
                            acc,
                        ));
                        keys.push(self.npm_access_cache_key("npm-direct-full", package_name, acc));
                        keys.push(self.npm_access_cache_key(
                            "npm-direct-full-resolver",
                            package_name,
                            acc,
                        ));
                        if let Some(version) = version {
                            keys.push(self.npm_direct_version_metadata_cache_key(
                                package_name,
                                version,
                                acc,
                            ));
                            keys.push(self.npm_selected_history_cache_key(
                                package_name,
                                version,
                                acc,
                            ));
                        }
                    }
                    if let Ok(worker_key) = self.npm_worker_metadata_cache_key(package_name) {
                        keys.push(worker_key);
                    }
                    if let Ok(worker_full_key) =
                        self.npm_worker_full_metadata_cache_key(package_name)
                    {
                        keys.push(worker_full_key);
                    }
                }
            }
        }
        let mut invalidated_any = false;
        for key in keys {
            let Some(path) = self.cache_path(&key) else {
                continue;
            };
            if !path.exists() {
                continue;
            }
            let eligible = open_metadata_cache_entry(&path)
                .and_then(|entry| entry.effective_remaining_freshness(Some(window)))
                .is_some();
            if !eligible {
                self.invalidate_metadata_cache_key(&key);
                invalidated_any = true;
            }
        }
        if invalidated_any {
            self.history_cache.invalidate();
            if self.metadata_memory_cache.is_some()
                && let Some(memory_key) = self.routed_metadata_memory_cache_key(package_name, route)
            {
                self.invalidate_metadata_memory_cache(&memory_key);
            }
            let direct_resolver_key =
                self.npm_direct_full_resolver_metadata_cache_key(package_name);
            let direct_resolver_mem = self.direct_metadata_memory_cache_key(&direct_resolver_key);
            self.invalidate_metadata_memory_cache(&direct_resolver_mem);
            if let crate::UpstreamRoute::Custom { target, auth } = route
                && let Some(custom_resolver_key) = self.npm_custom_full_resolver_metadata_cache_key(
                    &target.base_url,
                    package_name,
                    auth.as_deref(),
                )
            {
                self.invalidate_metadata_memory_cache(&format!("custom:{custom_resolver_key}"));
            }
        }
    }

    /// Invalidate a direct-npm exact-version metadata document.
    ///
    /// Exact version documents are cached separately from packuments so they
    /// cannot satisfy broad ranges. Stale tarball recovery knows the concrete
    /// version that failed and clears this cache alongside the package-level
    /// metadata cache.
    pub fn invalidate_npm_version_metadata_cache(&self, package_name: &str, version: &str) {
        self.history_cache.invalidate();
        self.invalidate_public_npm_version_metadata(
            package_name,
            version,
            PublicNpmAccess::ANONYMOUS,
        );
        tracing::debug!("invalidated npm version metadata cache for {package_name}@{version}");
    }

    /// Invalidate a cached custom-registry metadata entry.
    ///
    /// `base_url` and `auth` MUST match exactly the values that were
    /// passed to [`Self::get_npm_metadata_from`] when the entry was
    /// written; the cache key is host- and path- and auth-fingerprint-
    /// derived, so a name-only call (like
    /// [`Self::invalidate_metadata_cache`]) cannot reach these entries.
    pub fn invalidate_custom_metadata_cache(
        &self,
        base_url: &str,
        name: &str,
        auth: Option<&crate::npmrc::RegistryAuth>,
    ) {
        if let Some(custom_resolver_key) =
            self.npm_custom_full_resolver_metadata_cache_key(base_url, name, auth)
        {
            self.invalidate_metadata_memory_cache(&format!("custom:{custom_resolver_key}"));
            self.invalidate_metadata_cache_key(&custom_resolver_key);
        }
        if self.is_npm_registry(base_url) {
            self.history_cache.invalidate();
            self.invalidate_public_npm_metadata(name, PublicNpmAccess::with_auth(auth));
            return;
        }
        let Ok(destination) =
            RequestDestination::parse(&super::metadata::npm_packument_url(base_url, name))
        else {
            return;
        };
        let url = destination.as_str();
        let cache_key = format!(
            "npm:{}:{url}",
            principal_fingerprint(auth, self.http.identity_fp_for_destination(&destination))
        );
        self.invalidate_metadata_memory_cache(&cache_key);
        self.invalidate_metadata_memory_cache(&format!("custom:{cache_key}"));
        if let Some(path) = self.cache_path(&cache_key) {
            self.invalidate_metadata_cache_path(&path);
            let safe_base = sanitize_url_without_secrets(base_url);
            tracing::debug!("invalidated custom metadata cache for {name} at {safe_base}");
        }
    }

    /// Lightweight check: is there a usable metadata cache entry for this package?
    ///
    /// Does a `stat()` syscall first. When `--prefer-offline` is enabled and the
    /// mtime has expired past normal TTL, falls back to reading the small header
    /// line to check whether the entry is still within the bounded staleness cap.
    /// Used by the resolver's batch-prefetch logic to skip HTTP requests for
    /// packages already on disk from a prior batch.
    pub fn is_metadata_fresh(&self, package_name: &str) -> bool {
        if self.force_revalidate_metadata {
            return false;
        }
        let cache_key = match self.batch_metadata_cache_key(package_name) {
            Some(key) => key,
            None => return false,
        };
        let Some(path) = self.cache_path(&cache_key) else {
            return false;
        };
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return false;
        };
        if !meta.file_type().is_file() {
            return false;
        }
        if meta
            .modified()
            .ok()
            .and_then(remaining_cache_freshness)
            .is_some()
        {
            return true;
        }
        let Some(window) = self.prefer_offline_max_staleness else {
            return false;
        };
        open_metadata_cache_entry(&path)
            .and_then(|entry| entry.effective_remaining_freshness(Some(window)))
            .is_some()
    }

    /// Async batch variant of [`Self::is_metadata_fresh`] for Worker-routed
    /// packages: filters `names` down to those that do NOT already have a usable
    /// cached entry, offloading header reads to `spawn_blocking` under
    /// `--prefer-offline`.
    pub fn filter_uncached_worker_names<'fut>(
        &'fut self,
        names: Vec<String>,
    ) -> lpm_common::BoxFuture<'fut, Vec<String>> {
        Box::pin(async move {
            if names.is_empty() || !self.prefer_offline() {
                return names;
            }
            let fallback = names.clone();
            let window = self.prefer_offline_max_staleness;
            let items: Vec<(String, Option<std::path::PathBuf>)> = names
                .into_iter()
                .map(|name| {
                    let path = self
                        .batch_metadata_cache_key(&name)
                        .and_then(|key| self.cache_path(&key));
                    (name, path)
                })
                .collect();
            tokio::task::spawn_blocking(move || {
                items
                    .into_iter()
                    .filter_map(|(name, path)| {
                        let usable = path.as_deref().is_some_and(|p| {
                            let Ok(meta) = std::fs::symlink_metadata(p) else {
                                return false;
                            };
                            if !meta.file_type().is_file() {
                                return false;
                            }
                            if meta
                                .modified()
                                .ok()
                                .and_then(remaining_cache_freshness)
                                .is_some()
                            {
                                return true;
                            }
                            window.is_some_and(|w| {
                                open_metadata_cache_entry(p)
                                    .and_then(|entry| entry.effective_remaining_freshness(Some(w)))
                                    .is_some()
                            })
                        });
                        (!usable).then_some(name)
                    })
                    .collect()
            })
            .await
            .unwrap_or(fallback)
        })
    }

    /// Read cached metadata if it exists, is within TTL, and starts with
    /// the expected magic header.
    ///
    /// Returns `(PackageMetadata, Option<etag>)`. The ETag (if present) can be
    /// sent as `If-None-Match` on the next request to enable 304 responses.
    ///
    /// Cache format (v9): `LPM-MD-V9\n{freshness_seconds}\n{ETag}\n{content_id}\n{payload}`
    /// - Bytes 0..MAGIC.len(): magic header (ends in `\n`)
    /// - After magic, up to next `\n`: local freshness in seconds
    /// - Next line: ETag string (empty if absent)
    /// - Next line: 32 hex digits naming this write, which projections bind to
    /// - Remainder: named MessagePack, `0xc1` + zstd-framed named MessagePack,
    ///   or `0xc1` followed by JSON after an encoding failure
    ///
    /// Old cache files written in the `HMAC\nETag\ndata` format fail the
    /// magic check and are silently treated as misses — the next fetch
    /// rewrites the entry in the new format.
    #[cfg(test)]
    pub(super) fn read_metadata_cache(
        &self,
        key: &str,
    ) -> Option<(PackageMetadata, Option<String>)> {
        self.read_metadata_cache_as(key)
    }

    pub(super) async fn read_metadata_cache_async(
        &self,
        key: &str,
    ) -> Option<(PackageMetadata, Option<String>)> {
        self.read_metadata_cache_as_async(key).await
    }

    fn cache_dir_is_empty_or_missing_local(dir: &std::path::Path) -> bool {
        let dirs = non_empty_metadata_cache_dirs();
        if dirs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(dir)
        {
            return false;
        }
        match std::fs::read_dir(dir) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    mark_metadata_cache_dir_non_empty(dir);
                    false
                } else {
                    true
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    }

    /// Returns `true` only when the metadata cache directory is absent or
    /// confirmed empty on a local filesystem. Network/VM filesystems and
    /// unreadable directories (e.g. mode `0300`, where direct file lookups
    /// still work) return `false` so callers never skip valid cache hits or
    /// stall async workers on remote directory reads.
    pub fn cache_dir_is_empty_or_missing(&self) -> bool {
        let Some(dir) = self.cache_dir.as_deref() else {
            return true;
        };
        if cache_dir_avoids_inline_stat(dir) {
            return false;
        }
        Self::cache_dir_is_empty_or_missing_local(dir)
    }

    /// Return the cache path for `key`, skipping `spawn_blocking` on local
    /// filesystems when the entry is absent (~0.5 µs negative-dentry lookup).
    /// On remote or VM-shared filesystems (NFS, SMB, virtiofs/FUSE, 9p/DrvFs),
    /// skip the synchronous Tokio-worker `symlink_metadata` probe so warm hits
    /// avoid a redundant VM/network round-trip and never stall async workers.
    #[inline]
    pub(super) fn existing_cache_path(&self, key: &str) -> Option<std::path::PathBuf> {
        let dir = self.cache_dir.as_ref()?;
        let path = self.cache_path(key)?;
        if cache_dir_avoids_inline_stat(dir) {
            return Some(path);
        }
        if Self::cache_dir_is_empty_or_missing_local(dir) {
            return None;
        }
        let meta = std::fs::symlink_metadata(&path).ok()?;
        meta.file_type().is_file().then_some(path)
    }

    pub(super) async fn read_fresh_metadata_cache_content_id(&self, key: &str) -> Option<u128> {
        if self.force_revalidate_metadata {
            return None;
        }
        let path = self.existing_cache_path(key)?;
        tokio::task::spawn_blocking(move || {
            let opened = open_metadata_cache_entry(&path)?;
            remaining_cache_freshness(opened.modified)?;
            Some(opened.header.content_id)
        })
        .await
        .ok()
        .flatten()
    }

    pub(super) async fn read_fresh_metadata_cache_as_async<
        T: serde::de::DeserializeOwned + Send + 'static,
    >(
        &self,
        key: &str,
    ) -> Option<(T, Option<String>)> {
        let entry = self.read_fresh_metadata_cache_entry_as_async(key).await?;
        Some((entry.value, entry.etag))
    }

    pub(super) async fn read_fresh_metadata_cache_entry_as_async<
        T: serde::de::DeserializeOwned + Send + 'static,
    >(
        &self,
        key: &str,
    ) -> Option<MetadataCacheEntry<T>> {
        if self.force_revalidate_metadata {
            return None;
        }
        let path = self.existing_cache_path(key)?;
        tokio::task::spawn_blocking(move || {
            Self::read_metadata_cache_path_entry_with_staleness_as::<T>(&path, None)
        })
        .await
        .ok()
        .flatten()
    }

    pub(super) async fn read_metadata_cache_as_async<
        T: serde::de::DeserializeOwned + Send + 'static,
    >(
        &self,
        key: &str,
    ) -> Option<(T, Option<String>)> {
        let entry = self.read_metadata_cache_entry_as_async(key).await?;
        Some((entry.value, entry.etag))
    }

    pub(super) async fn read_metadata_cache_entry_as_async<
        T: serde::de::DeserializeOwned + Send + 'static,
    >(
        &self,
        key: &str,
    ) -> Option<MetadataCacheEntry<T>> {
        if self.force_revalidate_metadata {
            return None;
        }
        let path = self.existing_cache_path(key)?;
        let prefer_offline_max_staleness = self.prefer_offline_max_staleness;
        let span = tracing::debug_span!(target: "lpm_install_timeline", "metadata_cache_read");
        tracing::event!(name: "enqueue", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, {});
        let worker_span = span.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _entered = worker_span.enter();
            tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            let result = Self::read_metadata_cache_path_entry_with_staleness_as::<T>(
                &path,
                prefer_offline_max_staleness,
            );
            tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, cached = result.is_some());
            result
        }).await;
        tracing::event!(name: "await_resume", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, success = result.is_ok());
        result.ok().flatten()
    }

    /// Generic variant of [`Self::read_metadata_cache`]: deserializes the cached
    /// metadata bytes into any `T: DeserializeOwned` instead of always
    /// allocating a full [`PackageMetadata`].
    ///
    /// Callers that need only a subset of fields (e.g., the blocked-set capture
    /// path) can pass a minimal struct so serde skips allocating unneeded fields.
    ///
    /// **Streaming deserialization**: uses `BufReader<File>` + `rmp_serde::decode::from_read`
    /// instead of `fs::read` to avoid allocating a `Vec<u8>` for the full file
    /// content (~68 KB × N packages on every blocked-set capture call). Old caches
    /// in JSON or positional-array msgpack format trigger a cache miss here (returns
    /// `None`) and are rewritten in named-format msgpack on the next fetch.
    #[cfg(test)]
    pub(super) fn read_metadata_cache_as<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> Option<(T, Option<String>)> {
        let path = self.cache_path(key)?;
        Self::read_metadata_cache_path_as(&path)
    }

    #[cfg(test)]
    pub(super) fn read_metadata_cache_path_as<T: serde::de::DeserializeOwned>(
        path: &std::path::Path,
    ) -> Option<(T, Option<String>)> {
        let entry = Self::read_metadata_cache_path_entry_as(path)?;
        Some((entry.value, entry.etag))
    }

    pub(super) fn read_metadata_cache_path_entry_as<T: serde::de::DeserializeOwned>(
        path: &std::path::Path,
    ) -> Option<MetadataCacheEntry<T>> {
        Self::read_metadata_cache_path_entry_with_staleness_as(path, None)
    }

    pub(super) fn read_metadata_cache_path_entry_with_staleness_as<
        T: serde::de::DeserializeOwned,
    >(
        path: &std::path::Path,
        prefer_offline_max_staleness: Option<std::time::Duration>,
    ) -> Option<MetadataCacheEntry<T>> {
        let mut entry = open_metadata_cache_entry(path)?;
        let remaining_freshness =
            entry.effective_remaining_freshness(prefer_offline_max_staleness)?;
        let value = decode_metadata_cache_payload(&mut entry.reader)?;
        Some(MetadataCacheEntry {
            value,
            etag: entry.header.etag,
            remaining_freshness,
        })
    }

    /// [`Self::read_metadata_cache_path_entry_as`] whatever the entry's age,
    /// for facts that never change once published. An expired entry reports
    /// no remaining freshness.
    pub(super) fn read_metadata_cache_path_entry_of_any_age_as<T: serde::de::DeserializeOwned>(
        path: &std::path::Path,
    ) -> Option<MetadataCacheEntry<T>> {
        let mut entry = open_metadata_cache_entry(path)?;
        let remaining_freshness = entry.remaining_freshness().unwrap_or_default();
        let value = decode_metadata_cache_payload(&mut entry.reader)?;
        Some(MetadataCacheEntry {
            value,
            etag: entry.header.etag,
            remaining_freshness,
        })
    }

    pub(super) async fn read_stale_metadata_cache_entry_as_async<
        T: serde::de::DeserializeOwned + Send + 'static,
    >(
        &self,
        key: &str,
    ) -> Option<MetadataCacheEntry<T>> {
        let path = self.existing_cache_path(key)?;
        tokio::task::spawn_blocking(move || {
            let (value, etag, fresh_for) = Self::read_stale_metadata_cache_path_as::<T>(&path)?;
            Some(MetadataCacheEntry {
                value,
                etag,
                remaining_freshness: fresh_for,
            })
        })
        .await
        .ok()
        .flatten()
    }

    pub(super) fn read_stale_metadata_cache_path_as<T: serde::de::DeserializeOwned>(
        path: &std::path::Path,
    ) -> Option<(T, Option<String>, std::time::Duration)> {
        let mut entry = open_metadata_cache_entry(path)?;
        let value = decode_metadata_cache_payload(&mut entry.reader)?;
        Some((value, entry.header.etag, entry.header.fresh_for))
    }

    /// Read a fresh entry as the stored projection `P` bound to it, or else
    /// as the document `T`.
    pub(super) async fn read_metadata_cache_resolution_async<
        T: serde::de::DeserializeOwned + Send + 'static,
        P: MetadataProjection,
    >(
        &self,
        key: &str,
    ) -> Option<MetadataCacheEntry<CachedResolution<T, P>>> {
        if self.force_revalidate_metadata {
            return None;
        }
        let path = self.existing_cache_path(key)?;
        let mutation = self.metadata_cache_mutation(&path);
        let prefer_offline_max_staleness = self.prefer_offline_max_staleness;
        let span = tracing::debug_span!(target: "lpm_install_timeline", "metadata_cache_read");
        tracing::event!(name: "enqueue", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, {});
        let worker_span = span.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _entered = worker_span.enter();
            tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            let content_revision = mutation
                .content_revision
                .load(std::sync::atomic::Ordering::Acquire);
            let result = open_metadata_cache_entry(&path).and_then(|entry| {
                let remaining_freshness =
                    entry.effective_remaining_freshness(prefer_offline_max_staleness)?;
                let etag = entry.header.etag.clone();
                Some(MetadataCacheEntry {
                    value: entry.resolve(&path, Arc::clone(&mutation), content_revision)?,
                    etag,
                    remaining_freshness,
                })
            });
            tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, cached = result.is_some());
            result
        })
        .await;
        tracing::event!(name: "await_resume", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, success = result.is_ok());
        result.ok().flatten()
    }

    /// [`Self::read_metadata_cache_resolution_async`] under `freshness`, in
    /// one read: a fresh entry, an expired one accepted under
    /// [`MetadataFreshness::ValidatedWithin`], or an expired one accepted under
    /// `--prefer-offline`'s bounded staleness window.
    ///
    /// Returns [`ResolutionCacheFreshness`] distinguishing `Fresh`,
    /// `ExpiredReleaseAge`, and `ExpiredPreferOffline` so callers can defer
    /// expired disk entries behind newer in-memory entries while keeping
    /// `expired_within_window` scoped to release-age windows.
    pub(super) async fn read_metadata_cache_resolution_under_async<
        T: serde::de::DeserializeOwned + Send + 'static,
        P: MetadataProjection,
    >(
        &self,
        key: &str,
        freshness: MetadataFreshness,
    ) -> Option<(CachedResolution<T, P>, ResolutionCacheFreshness)> {
        if self.force_revalidate_metadata {
            return None;
        }
        let path = self.existing_cache_path(key)?;
        let mutation = self.metadata_cache_mutation(&path);
        let prefer_offline_max_staleness = self.prefer_offline_max_staleness;
        let span = tracing::debug_span!(target: "lpm_install_timeline", "metadata_cache_read");
        tracing::event!(name: "enqueue", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, {});
        let worker_span = span.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _entered = worker_span.enter();
            tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            let content_revision = mutation
                .content_revision
                .load(std::sync::atomic::Ordering::Acquire);
            let result = open_metadata_cache_entry(&path).and_then(|entry| {
                let state = if entry.remaining_freshness().is_some() {
                    ResolutionCacheFreshness::Fresh
                } else if matches!(freshness, MetadataFreshness::ValidatedWithin(window)
                    if entry.reflects_registry_within(window))
                {
                    ResolutionCacheFreshness::ExpiredReleaseAge
                } else if prefer_offline_max_staleness
                    .is_some_and(|window| entry.reflects_registry_within(window))
                {
                    ResolutionCacheFreshness::ExpiredPreferOffline
                } else {
                    return None;
                };
                Some((
                    entry.resolve(&path, Arc::clone(&mutation), content_revision)?,
                    state,
                ))
            });
            tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, cached = result.is_some());
            result
        })
        .await;
        tracing::event!(name: "await_resume", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, success = result.is_ok());
        result.ok().flatten()
    }

    /// Read the ETag and raw data bytes from a cached entry without
    /// deserializing.
    ///
    /// Returns `(Option<etag>, raw_data_bytes)`. The data bytes can be
    /// deserialized by the caller on a 304 response, avoiding a second file
    /// read. Does NOT check TTL — used for conditional requests where the
    /// cache may be stale.
    #[cfg(test)]
    pub(super) fn read_cache_content(&self, key: &str) -> Option<CacheContent> {
        let path = self.cache_path(key)?;
        Self::read_cache_content_path(&path)
    }

    #[cfg(test)]
    pub(super) fn read_cache_content_path(path: &std::path::Path) -> Option<CacheContent> {
        let content = match lpm_common::read_file_capped(path, METADATA_CACHE_FILE_CAP) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::TooLarge { .. }) => {
                tracing::warn!(
                    path = %path.display(),
                    cap = METADATA_CACHE_FILE_CAP,
                    "metadata cache entry exceeds size cap — treating as miss"
                );
                return None;
            }
            Err(_) => return None,
        };
        let (fresh_for, etag, data) = parse_cached_metadata_blob(&content)?;

        Some(CacheContent {
            etag,
            fresh_for,
            data: data.to_vec(),
        })
    }

    /// Read only the ETag from a cached entry for a conditional request.
    ///
    /// Unlike [`Self::read_cache_content`], this avoids reading the cached
    /// packument payload before the HTTP response is known. If the server
    /// returns 304, the caller can hydrate the cached body then.
    #[cfg(test)]
    pub(super) fn read_cache_validator(&self, key: &str) -> Option<CacheValidator> {
        let path = self.cache_path(key)?;
        Self::read_cache_validator_path(&path)
    }

    pub(super) async fn read_cache_validator_async(&self, key: &str) -> Option<CacheValidator> {
        let path = self.existing_cache_path(key)?;
        tokio::task::spawn_blocking(move || Self::read_cache_validator_path(&path))
            .await
            .ok()
            .flatten()
    }

    pub(super) fn read_cache_validator_path(path: &std::path::Path) -> Option<CacheValidator> {
        let (header, file_metadata) = open_metadata_cache_header(path, true)?;
        let modified = file_metadata.modified().ok()?;
        let validated_at = header
            .validated_at
            .or_else(|| modified.checked_sub(header.fresh_for))?;
        let age_seconds = std::time::SystemTime::now()
            .duration_since(validated_at)
            .ok()
            .map(|age| age.as_secs());

        Some(CacheValidator {
            etag: header.etag,
            age_seconds,
        })
    }

    /// Write metadata to cache with a magic-header marker and optional ETag.
    ///
    /// Serializes to MessagePack (binary, ~40-60% smaller than JSON).
    /// Falls back to JSON if MessagePack serialization fails.
    ///
    /// Serialization runs on the calling thread (CPU-fast), but the
    /// blocking `std::fs::write` is dispatched onto tokio's
    /// `spawn_blocking` pool so it never stalls a runtime worker. Falls
    /// back to in-place sync write when no tokio runtime is available
    /// (unit tests).
    #[cfg(test)]
    pub(super) fn write_metadata_cache<T: serde::Serialize + 'static>(
        &self,
        key: &str,
        metadata: &T,
        etag: Option<&str>,
    ) {
        let _ = self.write_metadata_cache_with_directive(
            key,
            metadata,
            etag,
            MetadataCacheDirective::Unspecified,
        );
    }

    pub(super) fn metadata_cache_directive(
        headers: &reqwest::header::HeaderMap,
    ) -> MetadataCacheDirective {
        let mut no_store = false;
        let mut no_cache = false;
        let mut must_revalidate = false;
        let mut max_age: Option<u64> = None;

        for value in headers.get_all(reqwest::header::CACHE_CONTROL) {
            let Ok(value) = value.to_str() else {
                no_cache = true;
                max_age = Some(0);
                continue;
            };
            for directive in value.split(',') {
                let directive = directive.trim();
                let (name, argument) = directive
                    .split_once('=')
                    .map_or((directive, None), |(name, value)| {
                        (name.trim(), Some(value.trim()))
                    });
                if name.eq_ignore_ascii_case("no-store") {
                    no_store = true;
                } else if name.eq_ignore_ascii_case("no-cache") {
                    no_cache = true;
                } else if name.eq_ignore_ascii_case("must-revalidate") {
                    must_revalidate = true;
                } else if name.eq_ignore_ascii_case("max-age") {
                    let parsed = argument
                        .and_then(|argument| {
                            if argument.starts_with('"') && argument.ends_with('"') {
                                argument.get(1..argument.len().saturating_sub(1))
                            } else if argument.contains('"') {
                                None
                            } else {
                                Some(argument)
                            }
                        })
                        .and_then(|argument| argument.parse::<u64>().ok())
                        .unwrap_or(0)
                        .min(METADATA_CACHE_TTL.as_secs());
                    max_age = Some(max_age.map_or(parsed, |current| current.min(parsed)));
                }
            }
        }

        let directive = if no_store {
            MetadataCacheDirective::NoStore
        } else if no_cache {
            MetadataCacheDirective::StoreUntilStale {
                fresh_for: std::time::Duration::ZERO,
            }
        } else if let Some(max_age) = max_age {
            let fresh_for = std::time::Duration::from_secs(max_age);
            if must_revalidate {
                MetadataCacheDirective::StoreUntilStale { fresh_for }
            } else {
                MetadataCacheDirective::Store { fresh_for }
            }
        } else if must_revalidate {
            MetadataCacheDirective::UnspecifiedUntilStale
        } else {
            MetadataCacheDirective::Unspecified
        };
        // A stale-reuse window counts a shared cache holding the answer for up
        // to the entry's lifetime here; an answer that had already sat longer
        // doesn't show the registry as recently as that.
        let age_secs = headers
            .get(reqwest::header::AGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0);
        match directive {
            MetadataCacheDirective::Store { fresh_for } if age_secs > fresh_for.as_secs() => {
                MetadataCacheDirective::StoreUntilStale { fresh_for }
            }
            MetadataCacheDirective::Unspecified if age_secs > METADATA_CACHE_TTL.as_secs() => {
                MetadataCacheDirective::UnspecifiedUntilStale
            }
            directive => directive,
        }
    }

    pub(super) fn write_metadata_cache_with_directive<T: serde::Serialize + 'static>(
        &self,
        key: &str,
        metadata: &T,
        etag: Option<&str>,
        directive: MetadataCacheDirective,
    ) -> Option<std::time::Duration> {
        self.write_metadata_cache_entry(key, metadata, etag, directive)
            .map(|write| write.fresh_for)
    }

    /// Write one entry and report its content ID, so the caller can bind a
    /// projection of `metadata` to it.
    pub(super) fn write_metadata_cache_entry<T: serde::Serialize + 'static>(
        &self,
        key: &str,
        metadata: &T,
        etag: Option<&str>,
        directive: MetadataCacheDirective,
    ) -> Option<MetadataCacheWrite> {
        self.write_metadata_cache_entry_at_generation(key, metadata, etag, directive, None)
    }

    fn prepare_metadata_cache_write(
        &self,
        key: &str,
        etag: Option<&str>,
        directive: MetadataCacheDirective,
        history_generation: Option<u64>,
    ) -> PreparedMetadataCacheAction {
        use std::sync::atomic::Ordering;

        if history_generation
            .is_some_and(|generation| !self.history_cache.is_generation(generation))
        {
            return PreparedMetadataCacheAction::Skip;
        }
        let fresh_for = match directive.local_freshness() {
            Some(fresh_for) => {
                // Any direct write to `key` supersedes an older stashed selective
                // raw body (covers `no-cache`, `max-age=0`, shorter TTLs, and
                // `cache_dir == None`).
                self.selective_raw_bodies
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .evict(key);
                let record = || {
                    self.remember_command_cache_policy(
                        key,
                        MetadataCommandCachePolicy::StoreUntil(
                            std::time::Instant::now() + fresh_for,
                        ),
                    );
                };
                if let Some(generation) = history_generation {
                    self.history_cache.with_generation(generation, record);
                    if !self.history_cache.is_generation(generation) {
                        return PreparedMetadataCacheAction::Skip;
                    }
                } else {
                    record();
                }
                fresh_for
            }
            None => {
                let mut disk_invalidation = None;
                let mut record_no_store = || {
                    self.invalidate_metadata_cache_key_in_memory(key);
                    self.remember_command_cache_policy(key, MetadataCommandCachePolicy::NoStore);
                    if let Some(path) = self.cache_path(key) {
                        let mutation = self.metadata_cache_mutation(&path);
                        // Advance revision before releasing the generation lock so any
                        // in-flight write for this key observes the invalidation, and a
                        // subsequent newer write is never clobbered by a queued removal.
                        let revision = mutation.revision.fetch_add(1, Ordering::AcqRel) + 1;
                        let content_revision =
                            mutation.content_revision.fetch_add(1, Ordering::AcqRel) + 1;
                        disk_invalidation = Some((path, mutation, revision, content_revision));
                    }
                };
                if let Some(generation) = history_generation {
                    self.history_cache
                        .with_generation(generation, record_no_store);
                } else {
                    record_no_store();
                }
                return match disk_invalidation {
                    Some((path, mutation, revision, content_revision)) => {
                        PreparedMetadataCacheAction::NoStore {
                            path,
                            mutation,
                            revision,
                            content_revision,
                        }
                    }
                    None => PreparedMetadataCacheAction::Skip,
                };
            }
        };
        // Freshness counts from the response, however long the write waits.
        // Floor to whole seconds so the file mtime never exceeds the whole-second
        // `fresh_for` header checked by `OpenedMetadataCacheEntry::remaining_freshness`.
        let now = std::time::SystemTime::now();
        let fresh_for = std::time::Duration::from_secs(fresh_for.as_secs());
        let expires_at = now.checked_add(fresh_for).unwrap_or(now);
        let Some(path) = self.cache_path(key) else {
            return PreparedMetadataCacheAction::Skip;
        };
        let mutation = self.metadata_cache_mutation(&path);
        let revision = mutation.revision.fetch_add(1, Ordering::AcqRel) + 1;
        let content_revision = mutation.content_revision.fetch_add(1, Ordering::AcqRel) + 1;

        let etag_str = sanitize_cache_etag(etag).to_owned();
        let freshness = metadata_cache_freshness_line(
            fresh_for,
            if matches!(
                directive,
                MetadataCacheDirective::StoreUntilStale { .. }
                    | MetadataCacheDirective::UnspecifiedUntilStale
            ) {
                StaleReuse::Forbid
            } else {
                StaleReuse::Allow
            },
        );
        let content_id = rand::random::<u128>();
        let content_id_line = format!("{content_id:032x}\n");
        let written = MetadataCacheWrite {
            fresh_for,
            source: Some(ProjectionSource {
                entry: path.clone(),
                content_id,
                mutation: Arc::clone(&mutation),
                content_revision,
                write_revision: Some(revision),
            }),
        };
        let history_guard =
            history_generation.map(|generation| (Arc::clone(&self.history_cache), generation));

        PreparedMetadataCacheAction::Write {
            prepared: Box::new(PreparedMetadataCacheWrite {
                fresh_for,
                expires_at,
                path,
                mutation,
                revision,
                content_revision,
                etag_str,
                freshness,
                content_id_line,
                history_guard,
                completed: false,
                handed_out_projection_source: false,
            }),
            written,
        }
    }

    pub(super) fn write_metadata_cache_entry_at_generation<T: serde::Serialize + 'static>(
        &self,
        key: &str,
        metadata: &T,
        etag: Option<&str>,
        directive: MetadataCacheDirective,
        history_generation: Option<u64>,
    ) -> Option<MetadataCacheWrite> {
        let (mut prepared, written) =
            match self.prepare_metadata_cache_write(key, etag, directive, history_generation) {
                PreparedMetadataCacheAction::Skip => return None,
                PreparedMetadataCacheAction::NoStore {
                    path,
                    mutation,
                    revision,
                    content_revision,
                } => {
                    remove_metadata_cache_files_locked(
                        &path,
                        &mutation,
                        revision,
                        content_revision,
                    );
                    return None;
                }
                PreparedMetadataCacheAction::Write { prepared, written } => (prepared, written),
            };
        let (content, prefix_len, used_json_fallback) = match encode_metadata_cache_buffer(
            &self.pending_cache_write_bytes,
            key,
            &prepared.freshness,
            &prepared.etag_str,
            &prepared.content_id_line,
            metadata,
        ) {
            Ok(encoded) => encoded,
            Err(Some(BufferLimit::Budget)) => {
                tracing::debug!(
                    "skipping best-effort metadata cache write because the allocation budget is full"
                );
                return Some(MetadataCacheWrite {
                    fresh_for: prepared.fresh_for,
                    source: None,
                });
            }
            Err(Some(BufferLimit::FileSize) | None) => return None,
        };

        let runtime_handle = tokio::runtime::Handle::try_current();
        if self.synchronous_cache_writes || runtime_handle.is_err() {
            finish_metadata_cache_write(
                key,
                content,
                prefix_len,
                used_json_fallback,
                &self.pending_cache_write_bytes,
                &mut prepared,
            );
            return Some(written);
        }

        let handle = runtime_handle.unwrap();
        let key_owned = key.to_owned();
        let budget = Arc::clone(&self.pending_cache_write_bytes);
        let pending_guard = self.pending_cache_writes.enter();
        let span = tracing::debug_span!(target: "lpm_install_timeline", "metadata_cache_write");
        tracing::event!(name: "enqueue", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, {});
        prepared.handed_out_projection_source = true;
        handle.spawn_blocking(move || {
            let _pending_guard = pending_guard;
            let _entered = span.enter();
            tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            finish_metadata_cache_write(
                &key_owned,
                content,
                prefix_len,
                used_json_fallback,
                &budget,
                &mut prepared,
            );
            tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        });
        Some(written)
    }

    /// Encode and persist a shared metadata cache entry completely off the
    /// caller's async path. When running on a Tokio runtime with asynchronous
    /// cache writes enabled, returns immediately without waiting for MessagePack
    /// encoding or disk I/O while keeping the write registered with
    /// `pending_cache_writes` for clean shutdown flushing.
    pub(super) async fn write_metadata_cache_entry_arc_async<
        T: serde::Serialize + Send + Sync + 'static,
    >(
        &self,
        key: &str,
        metadata: Arc<T>,
        etag: Option<&str>,
        directive: MetadataCacheDirective,
        history_generation: Option<u64>,
    ) -> Result<(Arc<T>, Option<MetadataCacheWrite>), LpmError> {
        let runtime_handle = tokio::runtime::Handle::try_current();
        let (mut prepared, written) =
            match self.prepare_metadata_cache_write(key, etag, directive, history_generation) {
                PreparedMetadataCacheAction::Skip => return Ok((metadata, None)),
                PreparedMetadataCacheAction::NoStore {
                    path,
                    mutation,
                    revision,
                    content_revision,
                } => {
                    if !self.synchronous_cache_writes
                        && let Ok(handle) = runtime_handle
                    {
                        let pending_guard = self.pending_cache_writes.enter();
                        let _ = handle
                            .spawn_blocking(move || {
                                let _pending_guard = pending_guard;
                                remove_metadata_cache_files_locked(
                                    &path,
                                    &mutation,
                                    revision,
                                    content_revision,
                                );
                            })
                            .await;
                    } else {
                        remove_metadata_cache_files_locked(
                            &path,
                            &mutation,
                            revision,
                            content_revision,
                        );
                    }
                    return Ok((metadata, None));
                }
                PreparedMetadataCacheAction::Write { prepared, written } => (prepared, written),
            };

        if self.synchronous_cache_writes || runtime_handle.is_err() {
            let encoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                encode_metadata_cache_buffer(
                    &self.pending_cache_write_bytes,
                    key,
                    &prepared.freshness,
                    &prepared.etag_str,
                    &prepared.content_id_line,
                    metadata.as_ref(),
                )
            }));
            let written = match encoded {
                Ok(Ok((content, prefix_len, used_json_fallback))) => {
                    prepared.handed_out_projection_source = true;
                    let finished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        finish_metadata_cache_write(
                            key,
                            content,
                            prefix_len,
                            used_json_fallback,
                            &self.pending_cache_write_bytes,
                            &mut prepared,
                        );
                    }));
                    if finished.is_err() {
                        let key_for_log = sanitize_cache_key_for_log(key);
                        tracing::warn!("metadata cache write panicked for {key_for_log}");
                        None
                    } else {
                        Some(written)
                    }
                }
                Ok(Err(Some(BufferLimit::Budget))) => Some(MetadataCacheWrite {
                    fresh_for: prepared.fresh_for,
                    source: None,
                }),
                Ok(Err(Some(BufferLimit::FileSize) | None)) => None,
                Err(_) => {
                    let key_for_log = sanitize_cache_key_for_log(key);
                    tracing::warn!("metadata cache serialization panicked for {key_for_log}");
                    None
                }
            };
            return Ok((metadata, written));
        }

        // Bound concurrent `spawn_blocking` packument serialization/compression
        // via an async semaphore without dropping writes under cold-install
        // bursts. `_pending_guard` is declared first inside the spawned task so
        // it drops last, waking `flush_pending_cache_writes` only after
        // `metadata_for_bg`, `prepared`, and `_slot_permit` have all dropped.
        let handle = runtime_handle.unwrap();
        let handle_for_blocking = handle.clone();
        let disk_write_slots = Arc::clone(metadata_cache_disk_write_slots());
        let arc_write_slots = self.pending_cache_writes.arc_write_slots();
        let key_owned = key.to_owned();
        let budget = Arc::clone(&self.pending_cache_write_bytes);
        let pending_guard = self.pending_cache_writes.enter();
        let metadata_for_bg = Arc::clone(&metadata);
        prepared.handed_out_projection_source = true;
        let span = tracing::debug_span!(target: "lpm_install_timeline", "metadata_cache_write");
        tracing::event!(name: "enqueue", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, {});
        handle.spawn(async move {
            let _pending_guard = pending_guard;
            let Ok(slot_permit) = disk_write_slots.acquire_owned().await else {
                return;
            };
            let Ok(_arc_permit) = arc_write_slots.acquire_owned().await else {
                return;
            };
            let _ = handle_for_blocking
                .spawn_blocking(move || {
                    let _slot_permit = slot_permit;
                    let mut prepared = prepared;
                    let metadata_for_bg = metadata_for_bg;
                    let _entered = span.enter();
                    tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                    let encoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        encode_metadata_cache_buffer(
                            &budget,
                            &key_owned,
                            &prepared.freshness,
                            &prepared.etag_str,
                            &prepared.content_id_line,
                            metadata_for_bg.as_ref(),
                        )
                    }));
                    match encoded {
                        Ok(Ok((content, prefix_len, used_json_fallback))) => {
                            finish_metadata_cache_write(
                                &key_owned,
                                content,
                                prefix_len,
                                used_json_fallback,
                                &budget,
                                &mut prepared,
                            );
                        }
                        Ok(Err(Some(BufferLimit::Budget))) => {
                            tracing::debug!(
                                "skipping best-effort metadata cache write because the allocation budget is full"
                            );
                        }
                        Ok(Err(Some(BufferLimit::FileSize) | None)) => {}
                        Err(_) => {
                            let key_for_log = sanitize_cache_key_for_log(&key_owned);
                            tracing::warn!(
                                "metadata cache serialization panicked for {key_for_log}"
                            );
                        }
                    }
                    tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                })
                .await;
        });
        Ok((metadata, Some(written)))
    }

    /// Encode and persist a best-effort metadata cache entry without failing
    /// the fetch, offloading serialization, zstd compression, and disk I/O to
    /// the blocking pool so sibling async futures on the caller's task are
    /// never stalled.
    pub(super) async fn write_metadata_cache_entry_async<T: serde::Serialize + Send + 'static>(
        &self,
        key: &str,
        metadata: T,
        etag: Option<&str>,
        directive: MetadataCacheDirective,
        history_generation: Option<u64>,
    ) -> Result<(T, Option<MetadataCacheWrite>), LpmError> {
        self.write_metadata_cache_entry_async_answering(
            key,
            metadata,
            etag,
            directive,
            history_generation,
            || {},
            CacheWriteAnswer::Encoded,
            true,
        )
        .await
    }

    /// [`Self::write_metadata_cache_entry_async`], answering only once the
    /// entry is on disk, for a caller whose next read has to find it.
    pub(super) async fn write_metadata_cache_entry_on_disk_async<
        T: serde::Serialize + Send + 'static,
    >(
        &self,
        key: &str,
        metadata: T,
        etag: Option<&str>,
        directive: MetadataCacheDirective,
    ) -> Result<(T, Option<MetadataCacheWrite>), LpmError> {
        self.write_metadata_cache_entry_async_answering(
            key,
            metadata,
            etag,
            directive,
            None,
            || {},
            CacheWriteAnswer::OnDisk,
            true,
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn write_metadata_cache_entry_async_with_hook<
        T: serde::Serialize + Send + 'static,
    >(
        &self,
        key: &str,
        metadata: T,
        etag: Option<&str>,
        directive: MetadataCacheDirective,
        history_generation: Option<u64>,
        before_finish: impl FnOnce() + Send + 'static,
    ) -> Result<(T, Option<MetadataCacheWrite>), LpmError> {
        self.write_metadata_cache_entry_async_answering(
            key,
            metadata,
            etag,
            directive,
            history_generation,
            before_finish,
            CacheWriteAnswer::Encoded,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_metadata_cache_entry_async_answering<T: serde::Serialize + Send + 'static>(
        &self,
        key: &str,
        metadata: T,
        etag: Option<&str>,
        directive: MetadataCacheDirective,
        history_generation: Option<u64>,
        before_finish: impl FnOnce() + Send + 'static,
        answer: CacheWriteAnswer,
        bound_disk_write: bool,
    ) -> Result<(T, Option<MetadataCacheWrite>), LpmError> {
        let runtime_handle = tokio::runtime::Handle::try_current();
        let (mut prepared, written) =
            match self.prepare_metadata_cache_write(key, etag, directive, history_generation) {
                PreparedMetadataCacheAction::Skip => return Ok((metadata, None)),
                PreparedMetadataCacheAction::NoStore {
                    path,
                    mutation,
                    revision,
                    content_revision,
                } => {
                    if !self.synchronous_cache_writes
                        && let Ok(handle) = runtime_handle
                    {
                        let pending_guard = self.pending_cache_writes.enter();
                        let _ = handle
                            .spawn_blocking(move || {
                                let _pending_guard = pending_guard;
                                remove_metadata_cache_files_locked(
                                    &path,
                                    &mutation,
                                    revision,
                                    content_revision,
                                );
                            })
                            .await;
                    } else {
                        remove_metadata_cache_files_locked(
                            &path,
                            &mutation,
                            revision,
                            content_revision,
                        );
                    }
                    return Ok((metadata, None));
                }
                PreparedMetadataCacheAction::Write { prepared, written } => (prepared, written),
            };

        if self.synchronous_cache_writes || runtime_handle.is_err() {
            let encoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                encode_metadata_cache_buffer(
                    &self.pending_cache_write_bytes,
                    key,
                    &prepared.freshness,
                    &prepared.etag_str,
                    &prepared.content_id_line,
                    &metadata,
                )
            }));
            let written = match encoded {
                Ok(Ok((content, prefix_len, used_json_fallback))) => {
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        finish_metadata_cache_write(
                            key,
                            content,
                            prefix_len,
                            used_json_fallback,
                            &self.pending_cache_write_bytes,
                            &mut prepared,
                        );
                    }))
                    .is_err()
                    {
                        let key_for_log = sanitize_cache_key_for_log(key);
                        tracing::warn!("metadata cache write panicked for {key_for_log}");
                        None
                    } else {
                        Some(written)
                    }
                }
                Ok(Err(Some(BufferLimit::Budget))) => {
                    tracing::debug!(
                        "skipping best-effort metadata cache write because the allocation budget is full"
                    );
                    Some(MetadataCacheWrite {
                        fresh_for: prepared.fresh_for,
                        source: None,
                    })
                }
                Ok(Err(Some(BufferLimit::FileSize) | None)) => None,
                Err(_) => {
                    let key_for_log = sanitize_cache_key_for_log(key);
                    tracing::warn!("metadata cache serialization panicked for {key_for_log}");
                    None
                }
            };
            return Ok((metadata, written));
        }

        let handle = runtime_handle.unwrap();
        let handle_for_blocking = handle.clone();
        let key_owned = key.to_owned();
        let budget = Arc::clone(&self.pending_cache_write_bytes);
        let pending_guard = self.pending_cache_writes.enter();
        let span = tracing::debug_span!(target: "lpm_install_timeline", "metadata_cache_write");
        tracing::event!(name: "enqueue", target: "lpm_install_timeline", parent: &span, tracing::Level::DEBUG, {});
        if answer == CacheWriteAnswer::Encoded {
            // Version documents are ~2 KiB; encoding them inline keeps the
            // resolver critical path off Tokio's blocking pool while zstd and
            // disk writes stay bounded behind `metadata_cache_disk_write_slots`.
            let inline_encode = (&metadata as &dyn std::any::Any).is::<VersionMetadata>();
            let (metadata, encoded, mut prepared) = if inline_encode {
                let encoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    encode_metadata_cache_buffer(
                        &budget,
                        &key_owned,
                        &prepared.freshness,
                        &prepared.etag_str,
                        &prepared.content_id_line,
                        &metadata,
                    )
                }));
                (metadata, encoded, prepared)
            } else {
                let budget_for_encode = Arc::clone(&budget);
                let key_for_encode = key_owned.clone();
                let encode_span = span.clone();
                handle
                    .spawn_blocking(move || {
                        let _entered = encode_span.enter();
                        let encoded =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                encode_metadata_cache_buffer(
                                    &budget_for_encode,
                                    &key_for_encode,
                                    &prepared.freshness,
                                    &prepared.etag_str,
                                    &prepared.content_id_line,
                                    &metadata,
                                )
                            }));
                        (metadata, encoded, prepared)
                    })
                    .await
                    .map_err(|error| {
                        LpmError::Internal(format!(
                            "metadata cache worker failed unexpectedly: {error}"
                        ))
                    })?
            };
            return match encoded {
                Ok(Ok((content, prefix_len, used_json_fallback))) => {
                    prepared.handed_out_projection_source = true;
                    let disk_write_slots =
                        bound_disk_write.then(|| Arc::clone(metadata_cache_disk_write_slots()));
                    handle.spawn(async move {
                        let _pending_guard = pending_guard;
                        let slot_permit = match disk_write_slots {
                            Some(slots) => match slots.acquire_owned().await {
                                Ok(permit) => Some(permit),
                                Err(_) => return,
                            },
                            None => None,
                        };
                        let _ = handle_for_blocking
                            .spawn_blocking(move || {
                                let _slot_permit = slot_permit;
                                let mut prepared = prepared;
                                let _entered = span.enter();
                                tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                                before_finish();
                                finish_metadata_cache_write(
                                    &key_owned,
                                    content,
                                    prefix_len,
                                    used_json_fallback,
                                    &budget,
                                    &mut prepared,
                                );
                                tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
                            })
                            .await;
                    });
                    Ok((metadata, Some(written)))
                }
                Ok(Err(Some(BufferLimit::Budget))) => {
                    tracing::debug!(
                        "skipping best-effort metadata cache write because the allocation budget is full"
                    );
                    Ok((
                        metadata,
                        Some(MetadataCacheWrite {
                            fresh_for: prepared.fresh_for,
                            source: None,
                        }),
                    ))
                }
                Ok(Err(Some(BufferLimit::FileSize) | None)) => Ok((metadata, None)),
                Err(_) => {
                    let key_for_log = sanitize_cache_key_for_log(&key_owned);
                    tracing::warn!("metadata cache serialization panicked for {key_for_log}");
                    Ok((metadata, None))
                }
            };
        }

        let slot_permit = if bound_disk_write {
            Arc::clone(metadata_cache_disk_write_slots())
                .acquire_owned()
                .await
                .ok()
        } else {
            None
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        handle.spawn_blocking(move || {
            let _pending_guard = pending_guard;
            let _slot_permit = slot_permit;
            let _entered = span.enter();
            tracing::event!(name: "work_start", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
            let encoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                encode_metadata_cache_buffer(
                    &budget,
                    &key_owned,
                    &prepared.freshness,
                    &prepared.etag_str,
                    &prepared.content_id_line,
                    &metadata,
                )
            }));
            match encoded {
                Ok(Ok((content, prefix_len, used_json_fallback))) => {
                    prepared.handed_out_projection_source = true;
                    let written = (metadata, Some(written));
                    before_finish();
                    finish_metadata_cache_write(
                        &key_owned,
                        content,
                        prefix_len,
                        used_json_fallback,
                        &budget,
                        &mut prepared,
                    );
                    let _ = tx.send(written);
                }
                Ok(Err(Some(BufferLimit::Budget))) => {
                    tracing::debug!(
                        "skipping best-effort metadata cache write because the allocation budget is full"
                    );
                    let _ = tx.send((
                        metadata,
                        Some(MetadataCacheWrite {
                            fresh_for: prepared.fresh_for,
                            source: None,
                        }),
                    ));
                }
                Ok(Err(Some(BufferLimit::FileSize) | None)) => {
                    let _ = tx.send((metadata, None));
                }
                Err(_) => {
                    let key_for_log = sanitize_cache_key_for_log(&key_owned);
                    tracing::warn!("metadata cache serialization panicked for {key_for_log}");
                    let _ = tx.send((metadata, None));
                }
            }
            tracing::event!(name: "work_end", target: "lpm_install_timeline", tracing::Level::DEBUG, {});
        });
        rx.await.map_err(|error| {
            LpmError::Internal(format!(
                "metadata cache worker failed unexpectedly: {error}"
            ))
        })
    }

    #[cfg(test)]
    pub(super) fn refresh_metadata_cache_freshness(
        &self,
        key: &str,
        fresh_for: std::time::Duration,
    ) -> Option<std::time::Duration> {
        use std::sync::atomic::Ordering;

        let fresh_for = fresh_for.min(METADATA_CACHE_TTL);
        self.remember_command_cache_policy(
            key,
            MetadataCommandCachePolicy::StoreUntil(std::time::Instant::now() + fresh_for),
        );
        let path = self.cache_path(key)?;
        let mutation = self.metadata_cache_mutation(&path);
        let revision = mutation.revision.fetch_add(1, Ordering::AcqRel) + 1;
        let _state = mutation
            .operation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        mutation
            .completed_revision
            .fetch_max(revision, Ordering::AcqRel);
        if mutation.revision.load(Ordering::Acquire) != revision {
            return Some(fresh_for);
        }

        let now = std::time::SystemTime::now();
        let expires_at = now.checked_add(fresh_for).unwrap_or(now);
        if let Err(error) =
            std::fs::set_times(&path, std::fs::FileTimes::new().set_modified(expires_at))
        {
            tracing::warn!(%error, "failed to refresh metadata cache freshness");
        }
        Some(fresh_for)
    }

    pub(super) fn refresh_metadata_cache_freshness_async(
        &self,
        key: &str,
        fresh_for: std::time::Duration,
        validation: CacheRefresh,
    ) -> std::time::Duration {
        self.refresh_metadata_cache_freshness_at_generation_async(key, fresh_for, None, validation)
            .unwrap_or(std::time::Duration::ZERO)
    }

    pub(super) fn refresh_metadata_cache_freshness_at_generation_async(
        &self,
        key: &str,
        fresh_for: std::time::Duration,
        history_generation: Option<u64>,
        validation: CacheRefresh,
    ) -> Option<std::time::Duration> {
        use std::sync::atomic::Ordering;

        if history_generation
            .is_some_and(|generation| !self.history_cache.is_generation(generation))
        {
            return None;
        }
        let fresh_for = fresh_for.min(METADATA_CACHE_TTL);
        if fresh_for.is_zero() && validation == CacheRefresh::Unvalidated {
            return Some(fresh_for);
        }
        let validated = match validation {
            CacheRefresh::RegistryValidated {
                stale_reuse,
                content_id,
            } => Some((stale_reuse, content_id)),
            CacheRefresh::Unvalidated => None,
        };
        let record_policy = || {
            self.remember_command_cache_policy(
                key,
                MetadataCommandCachePolicy::StoreUntil(std::time::Instant::now() + fresh_for),
            );
        };
        if let Some(generation) = history_generation {
            self.history_cache
                .with_generation(generation, record_policy);
            if !self.history_cache.is_generation(generation) {
                return None;
            }
        } else {
            record_policy();
        }
        let path = self.cache_path(key)?;
        let mutation = self.metadata_cache_mutation(&path);
        let revision = mutation.revision.fetch_add(1, Ordering::AcqRel) + 1;
        let history_guard =
            history_generation.map(|generation| (Arc::clone(&self.history_cache), generation));
        let refresh = move || {
            let _state = mutation
                .operation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            mutation
                .completed_revision
                .fetch_max(revision, Ordering::AcqRel);
            if mutation.revision.load(Ordering::Acquire) != revision
                || history_guard
                    .as_ref()
                    .is_some_and(|(hc, generation)| !hc.is_generation(*generation))
            {
                return;
            }
            let now = std::time::SystemTime::now();
            let expires_at = now.checked_add(fresh_for).unwrap_or(now);
            if let Some((stale_reuse, content_id)) = validated {
                refresh_validated_metadata_cache_entry(&path, content_id, stale_reuse, expires_at);
                return;
            }
            match std::fs::set_times(&path, std::fs::FileTimes::new().set_modified(expires_at)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    tracing::debug!(%error, "metadata cache entry removed before freshness refresh");
                }
                Err(error) => {
                    tracing::warn!(%error, "failed to refresh metadata cache freshness");
                }
            }
        };
        if self.synchronous_cache_writes {
            refresh();
            return Some(fresh_for);
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let pending_guard = self.pending_cache_writes.enter();
                runtime.spawn_blocking(move || {
                    let _pending_guard = pending_guard;
                    refresh();
                });
            }
            Err(_) => refresh(),
        }
        Some(fresh_for)
    }

    fn remember_command_cache_policy(&self, key: &str, policy: MetadataCommandCachePolicy) {
        if let Some(policies) = &self.metadata_command_cache_policies {
            policies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key.to_owned(), policy);
        }
    }

    /// Drain and await every pending fire-and-forget metadata cache
    /// write spawned by this client (or any clone sharing its
    /// `pending_cache_writes` tracker).
    pub fn flush_pending_cache_writes<'fut>(&'fut self) -> lpm_common::BoxFuture<'fut, ()> {
        Box::pin(async move {
            self.pending_cache_writes.flush().await;
        })
    }
}

fn sanitize_cache_etag(etag: Option<&str>) -> &str {
    etag.filter(|etag| etag.len() as u64 <= METADATA_CACHE_ETAG_LINE_CAP)
        .and_then(|etag| {
            reqwest::header::HeaderValue::from_str(etag)
                .ok()
                .map(|_| etag)
        })
        .unwrap_or("")
}

#[derive(serde::Serialize)]
struct SparseDistInfo<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    tarball: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    integrity: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shasum: &'a Option<String>,
    #[serde(rename = "unpackedSize", skip_serializing_if = "Option::is_none")]
    unpacked_size: &'a Option<std::num::NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signatures: &'a Option<Vec<crate::types::RegistrySignature>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attestations: &'a Option<crate::types::AttestationRef>,
}

impl<'a> From<&'a crate::types::DistInfo> for SparseDistInfo<'a> {
    fn from(dist: &'a crate::types::DistInfo) -> Self {
        let crate::types::DistInfo {
            tarball,
            integrity,
            shasum,
            unpacked_size,
            signatures,
            attestations,
        } = dist;
        Self {
            tarball,
            integrity,
            shasum,
            unpacked_size,
            signatures,
            attestations,
        }
    }
}

#[derive(serde::Serialize)]
struct SparseVersionMetadata<'a> {
    name: &'a str,
    version: &'a str,
    #[serde(rename = "publicationStatus", skip_serializing_if = "Option::is_none")]
    publication_status: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    license: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    homepage: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bin: Option<&'a HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deprecated: &'a Option<serde_json::Value>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    dependencies: &'a HashMap<String, String>,
    #[serde(rename = "devDependencies", skip_serializing_if = "HashMap::is_empty")]
    dev_dependencies: &'a HashMap<String, String>,
    #[serde(rename = "peerDependencies", skip_serializing_if = "HashMap::is_empty")]
    peer_dependencies: &'a HashMap<String, String>,
    #[serde(
        rename = "peerDependenciesMeta",
        skip_serializing_if = "HashMap::is_empty"
    )]
    peer_dependencies_meta: &'a HashMap<String, crate::types::PeerDependencyMeta>,
    #[serde(rename = "bundleDependencies", skip_serializing_if = "Vec::is_empty")]
    bundle_dependencies: &'a Vec<String>,
    #[serde(
        rename = "optionalDependencies",
        skip_serializing_if = "HashMap::is_empty"
    )]
    optional_dependencies: &'a HashMap<String, String>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    engines: &'a HashMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    os: &'a Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cpu: &'a Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    libc: &'a Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dist: Option<SparseDistInfo<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    readme: &'a Option<String>,
    #[serde(rename = "lpmConfig", skip_serializing_if = "Option::is_none")]
    lpm_config: &'a Option<serde_json::Value>,
    #[serde(rename = "_ecosystem", skip_serializing_if = "Option::is_none")]
    ecosystem: &'a Option<String>,
    #[serde(rename = "_swiftMeta", skip_serializing_if = "Option::is_none")]
    swift_meta: &'a Option<Box<crate::types::SwiftMeta>>,
    #[serde(rename = "_npmUser", skip_serializing_if = "Option::is_none")]
    npm_user: &'a Option<Box<crate::types::NpmUserMetadata>>,
    #[serde(rename = "_behavioralTags", skip_serializing_if = "Option::is_none")]
    behavioral_tags: &'a Option<crate::types::BehavioralTags>,
    #[serde(rename = "_testOnlyTags", skip_serializing_if = "Option::is_none")]
    test_only_tags: &'a Option<Vec<String>>,
    #[serde(rename = "_lifecycleScripts", skip_serializing_if = "Option::is_none")]
    lifecycle_scripts: &'a Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scripts: &'a Option<HashMap<String, String>>,
    #[serde(rename = "hasInstallScript", skip_serializing_if = "Option::is_none")]
    has_install_script: &'a Option<bool>,
    #[serde(rename = "_securityFindings", skip_serializing_if = "Option::is_none")]
    security_findings: &'a Option<Vec<crate::types::SecurityFinding>>,
    #[serde(rename = "_qualityScore", skip_serializing_if = "Option::is_none")]
    quality_score: &'a Option<u32>,
}

impl<'a> From<&'a VersionMetadata> for SparseVersionMetadata<'a> {
    fn from(version_meta: &'a VersionMetadata) -> Self {
        let VersionMetadata {
            name,
            version,
            publication_status,
            description,
            display,
            deprecated,
            dependencies,
            dev_dependencies,
            peer_dependencies,
            peer_dependencies_meta,
            bundle_dependencies,
            optional_dependencies,
            engines,
            os,
            cpu,
            libc,
            dist,
            readme,
            lpm_config,
            ecosystem,
            swift_meta,
            npm_user,
            behavioral_tags,
            test_only_tags,
            lifecycle_scripts,
            scripts,
            has_install_script,
            security_findings,
            quality_score,
        } = version_meta;
        Self {
            name: name.as_str(),
            version: version.as_str(),
            publication_status,
            description,
            license: display.as_deref().and_then(|d| d.license.as_deref()),
            homepage: display.as_deref().and_then(|d| d.homepage.as_deref()),
            bin: display.as_deref().map(|d| &d.bin).filter(|b| !b.is_empty()),
            deprecated,
            dependencies,
            dev_dependencies,
            peer_dependencies,
            peer_dependencies_meta,
            bundle_dependencies,
            optional_dependencies,
            engines,
            os,
            cpu,
            libc,
            dist: dist.as_ref().map(SparseDistInfo::from),
            readme,
            lpm_config,
            ecosystem,
            swift_meta,
            npm_user,
            behavioral_tags,
            test_only_tags,
            lifecycle_scripts,
            scripts,
            has_install_script,
            security_findings,
            quality_score,
        }
    }
}

struct SparseVersionMap<'a>(&'a HashMap<String, VersionMetadata>);

impl serde::Serialize for SparseVersionMap<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in self.0 {
            map.serialize_entry(k, &SparseVersionMetadata::from(v))?;
        }
        map.end()
    }
}

#[derive(serde::Serialize)]
struct SparsePackageMetadata<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    license: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    homepage: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    modified: &'a Option<String>,
    #[serde(rename = "dist-tags", skip_serializing_if = "HashMap::is_empty")]
    dist_tags: &'a HashMap<String, String>,
    #[serde(skip_serializing_if = "sparse_versions_is_empty")]
    versions: SparseVersionMap<'a>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    time: &'a HashMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    downloads: &'a Option<u64>,
    #[serde(rename = "distributionMode", skip_serializing_if = "Option::is_none")]
    distribution_mode: &'a Option<String>,
    #[serde(rename = "packageType", skip_serializing_if = "Option::is_none")]
    package_type: &'a Option<String>,
    #[serde(rename = "latestVersion", skip_serializing_if = "Option::is_none")]
    latest_version: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ecosystem: &'a Option<String>,
}

fn sparse_versions_is_empty(versions: &SparseVersionMap<'_>) -> bool {
    versions.0.is_empty()
}

impl<'a> From<&'a PackageMetadata> for SparsePackageMetadata<'a> {
    fn from(pkg: &'a PackageMetadata) -> Self {
        let PackageMetadata {
            name,
            description,
            license,
            homepage,
            modified,
            dist_tags,
            versions,
            time,
            downloads,
            distribution_mode,
            package_type,
            latest_version,
            latest_hint: _,
            ecosystem,
        } = pkg;
        Self {
            name: name.as_str(),
            description,
            license,
            homepage,
            modified,
            dist_tags,
            versions: SparseVersionMap(versions),
            time,
            downloads,
            distribution_mode,
            package_type,
            latest_version,
            ecosystem,
        }
    }
}

fn encode_metadata_cache_buffer<T: serde::Serialize + 'static>(
    budget: &Arc<tokio::sync::Semaphore>,
    key: &str,
    freshness: &str,
    etag_str: &str,
    content_id_line: &str,
    metadata: &T,
) -> Result<(MetadataCacheBuffer, usize, bool), Option<BufferLimit>> {
    use std::io::Write as _;

    let prefix = [
        METADATA_CACHE_MAGIC,
        freshness.as_bytes(),
        b"\n",
        etag_str.as_bytes(),
        b"\n",
        content_id_line.as_bytes(),
    ];
    let prefix_len: usize = prefix.iter().map(|part| part.len()).sum();
    let mut content = MetadataCacheBuffer::new(budget, &prefix).map_err(Some)?;
    let serialization =
        tracing::debug_span!(target: "lpm_install_timeline", "metadata_cache_serialization")
            .entered();
    let mut used_json_fallback = false;
    let any_value: &dyn std::any::Any = metadata;
    let msgpack_result = if let Some(pkg) = any_value.downcast_ref::<PackageMetadata>() {
        rmp_serde::encode::write_named(&mut content, &SparsePackageMetadata::from(pkg))
    } else if let Some(ver) = any_value.downcast_ref::<VersionMetadata>() {
        rmp_serde::encode::write_named(&mut content, &SparseVersionMetadata::from(ver))
    } else {
        rmp_serde::encode::write_named(&mut content, metadata)
    };
    if let Err(messagepack_error) = msgpack_result {
        if let Some(limit) = content.exhausted() {
            return Err(Some(limit));
        }
        drop(content);
        content = MetadataCacheBuffer::new(budget, &prefix).map_err(Some)?;
        content
            .write_all(&[METADATA_CACHE_JSON_MARKER])
            .map_err(|_| content.exhausted())?;
        if let Err(json_error) = serde_json::to_writer(&mut content, metadata) {
            if let Some(limit) = content.exhausted() {
                return Err(Some(limit));
            }
            let safe_key = sanitize_cache_key_for_log(key);
            tracing::warn!(
                "metadata cache serialization failed for {safe_key}: MessagePack: {messagepack_error}; JSON: {json_error}"
            );
            return Err(None);
        }
        used_json_fallback = true;
    }
    if content.len() == prefix_len {
        return Err(None);
    }

    tracing::event!(name: "serialized", target: "lpm_install_timeline", tracing::Level::DEBUG, bytes = content.len() as u64);
    drop(serialization);
    Ok((content, prefix_len, used_json_fallback))
}

fn compress_metadata_cache_with_cctx(
    content: &MetadataCacheBuffer,
    prefix_len: usize,
    payload_len: usize,
    compressed_buf: MetadataCacheBuffer,
    cctx: &mut zstd::zstd_safe::CCtx<'static>,
) -> Option<MetadataCacheBuffer> {
    cctx.reset(zstd::zstd_safe::ResetDirective::SessionAndParameters)
        .ok()?;
    cctx.set_parameter(zstd::zstd_safe::CParameter::CompressionLevel(
        ZSTD_COMPRESS_LEVEL,
    ))
    .ok()?;
    let mut encoder = zstd::stream::write::Encoder::with_context(compressed_buf, cctx);
    encoder
        .set_pledged_src_size(Some(payload_len as u64))
        .ok()?;
    content.write_payload_to(prefix_len, &mut encoder).ok()?;
    encoder.finish().ok()
}

fn compress_metadata_cache_buffer(
    mut content: MetadataCacheBuffer,
    prefix_len: usize,
    used_json_fallback: bool,
    budget: &Arc<tokio::sync::Semaphore>,
    freshness: &str,
    etag_str: &str,
    content_id_line: &str,
) -> MetadataCacheBuffer {
    let payload_len = content.len().saturating_sub(prefix_len);
    if !used_json_fallback && payload_len >= ZSTD_COMPRESS_THRESHOLD {
        let compressed_prefix = [
            METADATA_CACHE_MAGIC,
            freshness.as_bytes(),
            b"\n",
            etag_str.as_bytes(),
            b"\n",
            content_id_line.as_bytes(),
            &[METADATA_CACHE_JSON_MARKER],
        ];
        if let Ok(compressed_buf) = MetadataCacheBuffer::with_limit(
            budget,
            &compressed_prefix,
            content.len().saturating_sub(1),
        ) {
            let mut cctx = PooledZstdCCtx::acquire();
            if let Some(compressed) = compress_metadata_cache_with_cctx(
                &content,
                prefix_len,
                payload_len,
                compressed_buf,
                cctx.as_mut(),
            ) {
                content = compressed;
            }
        }
    }
    content
}

enum PreparedMetadataCacheAction {
    Skip,
    NoStore {
        path: std::path::PathBuf,
        mutation: Arc<MetadataCacheMutation>,
        revision: u64,
        content_revision: u64,
    },
    Write {
        prepared: Box<PreparedMetadataCacheWrite>,
        written: MetadataCacheWrite,
    },
}

fn remove_metadata_cache_files_locked(
    path: &std::path::Path,
    mutation: &MetadataCacheMutation,
    revision: u64,
    content_revision: u64,
) {
    use std::sync::atomic::Ordering;

    let mut state = mutation
        .operation
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    mutation
        .completed_revision
        .fetch_max(revision, Ordering::AcqRel);
    mutation
        .completed_content_revision
        .fetch_max(content_revision, Ordering::AcqRel);
    // Only a newer write that actually published replacement bytes on disk
    // supersedes this removal; 304 freshness refreshes or failed/budget-skipped
    // writes must never leave a `no-store` file behind.
    if mutation.published_revision.load(Ordering::Acquire) > revision {
        return;
    }
    state.pending_projections.clear();
    mutation
        .projection_invalidation_epoch
        .fetch_add(1, Ordering::AcqRel);
    let mut paths_to_remove = vec![path.to_path_buf(), projection_path(path)];
    for &format in super::projection::KNOWN_SUFFIXED_PROJECTION_FORMATS {
        paths_to_remove.push(super::projection::projection_path_for_format(path, format));
    }
    for format in super::projection::extra_written_projection_formats() {
        paths_to_remove.push(super::projection::projection_path_for_format(path, format));
    }
    for path in paths_to_remove {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::debug!(%error, "failed to invalidate metadata cache entry"),
        }
    }
}

struct PreparedMetadataCacheWrite {
    fresh_for: std::time::Duration,
    expires_at: std::time::SystemTime,
    path: std::path::PathBuf,
    mutation: Arc<MetadataCacheMutation>,
    revision: u64,
    content_revision: u64,
    etag_str: String,
    freshness: String,
    content_id_line: String,
    history_guard: Option<(Arc<super::history_cache::HistoryCache>, u64)>,
    completed: bool,
    handed_out_projection_source: bool,
}

impl Drop for PreparedMetadataCacheWrite {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;

        if self.completed {
            return;
        }
        // Always record completion lock-free so early admission/budget failures
        // on a caller thread never deadlock against `mutation.operation`.
        if self.handed_out_projection_source {
            let mut state = self
                .mutation
                .operation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.mutation
                .completed_revision
                .fetch_max(self.revision, Ordering::AcqRel);
            self.mutation
                .completed_content_revision
                .fetch_max(self.content_revision, Ordering::AcqRel);
            state
                .pending_projections
                .retain(|_, pending| pending.packument_revision > self.revision);
        } else {
            self.mutation
                .completed_revision
                .fetch_max(self.revision, Ordering::AcqRel);
            self.mutation
                .completed_content_revision
                .fetch_max(self.content_revision, Ordering::AcqRel);
        }
    }
}

fn finish_metadata_cache_write(
    key: &str,
    content: MetadataCacheBuffer,
    prefix_len: usize,
    used_json_fallback: bool,
    budget: &Arc<tokio::sync::Semaphore>,
    prepared: &mut PreparedMetadataCacheWrite,
) {
    use std::sync::atomic::Ordering;

    let content = compress_metadata_cache_buffer(
        content,
        prefix_len,
        used_json_fallback,
        budget,
        &prepared.freshness,
        &prepared.etag_str,
        &prepared.content_id_line,
    );
    let mut state = prepared
        .mutation
        .operation
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    prepared.completed = true;
    prepared
        .mutation
        .completed_revision
        .fetch_max(prepared.revision, Ordering::AcqRel);
    prepared
        .mutation
        .completed_content_revision
        .fetch_max(prepared.content_revision, Ordering::AcqRel);
    let ready_formats: Vec<&'static str> = state
        .pending_projections
        .iter()
        .filter(|(_, pending)| pending.packument_revision <= prepared.revision)
        .map(|(&format, _)| format)
        .collect();
    let mut pending_projections = Vec::with_capacity(ready_formats.len());
    for format in ready_formats {
        if let Some(pending) = state.pending_projections.remove(format) {
            pending_projections.push(pending);
        }
    }
    if prepared.mutation.revision.load(Ordering::Acquire) == prepared.revision
        && prepared
            .history_guard
            .as_ref()
            .is_none_or(|(hc, generation)| hc.is_generation(*generation))
    {
        match write_metadata_cache_file(&prepared.path, &content, prepared.expires_at) {
            Ok(()) => {
                if let Some(dir) = prepared.path.parent() {
                    mark_metadata_cache_dir_non_empty(dir);
                }
                prepared
                    .mutation
                    .published_revision
                    .store(prepared.revision, Ordering::Release);
                for pending in pending_projections {
                    if pending.packument_revision == prepared.revision
                        && pending.content_revision == prepared.content_revision
                        && prepared.mutation.projection_revision_matches(
                            pending.format,
                            pending.projection_revision,
                            pending.invalidation_epoch,
                        )
                        && let Err(error) = super::projection::write_projection_file(
                            &pending.entry,
                            &pending.header,
                            &pending.body,
                        )
                    {
                        tracing::debug!(%error, "failed to write parked metadata projection");
                    }
                }
            }
            Err(e) => {
                let key_for_log = sanitize_cache_key_for_log(key);
                tracing::warn!("failed to write metadata cache for {key_for_log}: {e}");
            }
        }
    }
}

#[cfg(test)]
mod pending_write_budget_tests {
    use super::*;

    struct PausedSerialization {
        started: std::sync::mpsc::SyncSender<()>,
        resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        value: serde_json::Value,
    }

    impl serde::Serialize for PausedSerialization {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.started.send(()).unwrap();
            self.resume.lock().unwrap().recv().unwrap();
            self.value.serialize(serializer)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn newer_cache_mutations_win_over_an_older_paused_serializer() {
        for action in ["invalidate", "no-store", "replace"] {
            let cache_dir = tempfile::tempdir().unwrap();
            let client =
                Arc::new(RegistryClient::new().with_cache_dir(Some(cache_dir.path().into())));
            let (started, observed) = std::sync::mpsc::sync_channel(1);
            let (resume, resumed) = std::sync::mpsc::sync_channel(1);
            let old_client = client.clone();
            let older = tokio::task::spawn_blocking(move || {
                old_client.write_metadata_cache(
                    "ordered",
                    &PausedSerialization {
                        started,
                        resume: std::sync::Mutex::new(resumed),
                        value: serde_json::json!({"name":"older"}),
                    },
                    None,
                );
            });
            observed
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            match action {
                "invalidate" => client.invalidate_metadata_cache_key("ordered"),
                "no-store" => {
                    client.write_metadata_cache_with_directive(
                        "ordered",
                        &serde_json::json!({"name":"newer"}),
                        None,
                        MetadataCacheDirective::NoStore,
                    );
                }
                _ => client.write_metadata_cache(
                    "ordered",
                    &serde_json::json!({"name":"newer"}),
                    None,
                ),
            }
            resume.send(()).unwrap();
            older.await.unwrap();
            client.flush_pending_cache_writes().await;
            if action == "replace" {
                let (value, _) = client
                    .read_metadata_cache_as::<serde_json::Value>("ordered")
                    .unwrap();
                assert_eq!(value["name"], "newer");
            } else {
                assert!(
                    !client.cache_path("ordered").unwrap().exists(),
                    "{action} was overwritten by older serialization"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn older_serialization_budget_failure_cannot_cancel_a_newer_queued_write() {
        let cache_dir = tempfile::tempdir().unwrap();
        let mut client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().into()));
        client.pending_cache_write_bytes = Arc::new(tokio::sync::Semaphore::new(12_000));
        let client = Arc::new(client);
        let (started, observed) = std::sync::mpsc::sync_channel(1);
        let (resume, resumed) = std::sync::mpsc::sync_channel(1);
        let (finished, completed) = std::sync::mpsc::sync_channel(1);
        let old_client = client.clone();
        let older = tokio::task::spawn_blocking(move || {
            old_client.write_metadata_cache(
                "ordered",
                &PausedSerialization {
                    started,
                    resume: std::sync::Mutex::new(resumed),
                    value: serde_json::json!({"name":"older", "payload":"x".repeat(8192)}),
                },
                None,
            );
            finished.send(()).unwrap();
        });
        observed
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let mutation = client.metadata_cache_mutation(&client.cache_path("ordered").unwrap());
        {
            let _operation = mutation.operation.lock().unwrap();
            client.write_metadata_cache("ordered", &serde_json::json!({"name":"newer"}), None);
            resume.send(()).unwrap();
            completed
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        }
        older.await.unwrap();
        client.flush_pending_cache_writes().await;
        let (value, _) = client
            .read_metadata_cache_as::<serde_json::Value>("ordered")
            .unwrap();
        assert_eq!(value["name"], "newer");
        assert_eq!(client.pending_cache_write_bytes.available_permits(), 12_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn newer_admission_failure_supersedes_an_older_queued_write() {
        let cache_dir = tempfile::tempdir().unwrap();
        let mut client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().into()));
        client.pending_cache_write_bytes = Arc::new(tokio::sync::Semaphore::new(5000));
        let path = client.cache_path("ordered").unwrap();
        let mutation = client.metadata_cache_mutation(&path);
        {
            let _operation = mutation.operation.lock().unwrap();
            client.write_metadata_cache("ordered", &serde_json::json!({"name":"older"}), None);
            client.write_metadata_cache("ordered", &serde_json::json!({"name":"newer"}), None);
        }
        client.flush_pending_cache_writes().await;
        assert!(!path.exists());
        assert_eq!(client.pending_cache_write_bytes.available_permits(), 5000);
    }

    #[tokio::test]
    async fn exhausted_cache_budget_skips_serialization_before_allocating_a_buffer() {
        struct CountSerialization(std::sync::atomic::AtomicUsize);
        impl serde::Serialize for CountSerialization {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                serializer.serialize_str("metadata")
            }
        }
        let cache_dir = tempfile::tempdir().unwrap();
        let mut client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().into()));
        client.pending_cache_write_bytes = Arc::new(tokio::sync::Semaphore::new(1024));
        let metadata = CountSerialization(std::sync::atomic::AtomicUsize::new(0));

        client.write_metadata_cache("no-admission", &metadata, None);
        client.flush_pending_cache_writes().await;

        assert_eq!(metadata.0.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(!client.cache_path("no-admission").unwrap().exists());
        assert_eq!(client.pending_cache_write_bytes.available_permits(), 1024);
    }

    #[tokio::test]
    async fn cache_buffer_growth_exhaustion_does_not_retry_json_serialization() {
        struct LargeSerialization(std::sync::atomic::AtomicUsize);
        impl serde::Serialize for LargeSerialization {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                serializer.serialize_bytes(&[0x5a; 8192])
            }
        }
        let cache_dir = tempfile::tempdir().unwrap();
        let mut client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().into()));
        client.pending_cache_write_bytes = Arc::new(tokio::sync::Semaphore::new(8192));
        let metadata = LargeSerialization(std::sync::atomic::AtomicUsize::new(0));

        client.write_metadata_cache("growth-denied", &metadata, None);
        client.flush_pending_cache_writes().await;

        assert_eq!(metadata.0.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(!client.cache_path("growth-denied").unwrap().exists());
        assert_eq!(client.pending_cache_write_bytes.available_permits(), 8192);
    }

    #[tokio::test]
    async fn genuine_messagepack_failure_preserves_json_cache_fallback() {
        struct JsonOnly;
        impl serde::Serialize for JsonOnly {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                if !serializer.is_human_readable() {
                    return Err(serde::ser::Error::custom(
                        "requires a human-readable format",
                    ));
                }
                serializer.serialize_str("json fallback")
            }
        }
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().into()));

        client.write_metadata_cache("json-fallback", &JsonOnly, Some("\"v1\""));
        client.flush_pending_cache_writes().await;

        let (value, etag) = client
            .read_metadata_cache_as::<String>("json-fallback")
            .unwrap();
        assert_eq!(value, "json fallback");
        let raw = client.read_cache_content("json-fallback").unwrap().data;
        assert_eq!(raw.first(), Some(&METADATA_CACHE_JSON_MARKER));
        assert_eq!(
            RegistryClient::deserialize_cached_metadata_as::<String>(&raw),
            Some(value.clone())
        );
        let (stale, _, _) = RegistryClient::read_stale_metadata_cache_path_as::<String>(
            &client.cache_path("json-fallback").unwrap(),
        )
        .unwrap();
        assert_eq!(stale, value);
        assert_eq!(etag.as_deref(), Some("\"v1\""));
        assert_eq!(
            client.pending_cache_write_bytes.available_permits(),
            MAX_PENDING_METADATA_CACHE_BYTES
        );
    }

    #[test]
    fn malformed_tagged_json_cache_payloads_are_misses() {
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().into()));
        let path = client.cache_path("malformed").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for payload in [b"".as_slice(), b"{", b"null trailing"] {
            let mut contents = METADATA_CACHE_MAGIC.to_vec();
            contents.extend_from_slice(b"300\n\n0123456789abcdef0123456789abcdef\n");
            contents.push(METADATA_CACHE_JSON_MARKER);
            contents.extend_from_slice(payload);
            std::fs::write(&path, contents).unwrap();
            std::fs::set_times(
                &path,
                std::fs::FileTimes::new()
                    .set_modified(std::time::SystemTime::now() + METADATA_CACHE_TTL),
            )
            .unwrap();
            assert!(
                client
                    .read_metadata_cache_as::<serde_json::Value>("malformed")
                    .is_none()
            );
            assert!(
                RegistryClient::read_stale_metadata_cache_path_as::<serde_json::Value>(&path)
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn queued_metadata_cache_write_budget_covers_spare_buffer_capacity() {
        let cache_dir = tempfile::tempdir().unwrap();
        let mut client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().to_path_buf()));
        client.pending_cache_write_bytes = Arc::new(tokio::sync::Semaphore::new(1024));
        let key = "small-metadata-large-allocation";

        client.write_metadata_cache(key, &serde_json::json!({ "name": "small" }), None);
        client.flush_pending_cache_writes().await;

        assert!(
            !client.cache_path(key).unwrap().exists(),
            "the 4 KiB serialization buffer must not fit a 1 KiB pending allocation budget"
        );
        assert_eq!(client.pending_cache_write_bytes.available_permits(), 1024);
    }

    #[test]
    fn queued_metadata_cache_writes_cannot_exceed_the_byte_budget() {
        let budget = Arc::new(tokio::sync::Semaphore::new(
            MAX_PENDING_METADATA_CACHE_BYTES,
        ));
        let first = MAX_PENDING_METADATA_CACHE_BYTES * 3 / 4;
        let remaining = MAX_PENDING_METADATA_CACHE_BYTES - first;
        let retained = reserve_pending_metadata_cache_bytes(&budget, first)
            .expect("the first write must fit in the byte budget");

        assert!(
            reserve_pending_metadata_cache_bytes(&budget, remaining + 1024 * 1024).is_none(),
            "a queued write must not exceed the remaining byte budget"
        );
        assert_eq!(budget.available_permits(), remaining);

        drop(retained);
        assert_eq!(budget.available_permits(), MAX_PENDING_METADATA_CACHE_BYTES);
    }

    #[tokio::test]
    async fn metadata_cache_persists_packument_larger_than_eight_mib() {
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().to_path_buf()));
        let key = "large-packument-over-8mib";
        let payload = "x".repeat(12 * 1024 * 1024);

        client.write_metadata_cache(key, &payload, Some("\"v-large\""));
        client.flush_pending_cache_writes().await;

        let (cached, etag) = client
            .read_metadata_cache_as::<String>(key)
            .expect("12 MiB packument must persist within the pending cache byte budget");
        assert_eq!(cached.len(), payload.len());
        assert_eq!(etag.as_deref(), Some("\"v-large\""));
        assert_eq!(
            client.pending_cache_write_bytes.available_permits(),
            MAX_PENDING_METADATA_CACHE_BYTES
        );
    }

    #[tokio::test]
    async fn zstd_framed_cache_entries_shrink_large_packuments_and_roundtrip_losslessly() {
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().to_path_buf()));
        let mut versions = HashMap::new();
        let mut time = HashMap::new();
        for patch in 0..200 {
            let version = format!("1.0.{patch}");
            versions.insert(
                version.clone(),
                VersionMetadata {
                    name: "compressible".to_owned(),
                    version: version.clone(),
                    dependencies: HashMap::from([
                        ("dep-alpha".to_owned(), "^1.2.3".to_owned()),
                        ("dep-beta".to_owned(), "^4.5.6".to_owned()),
                    ]),
                    dist: Some(DistInfo {
                        tarball: Some(format!(
                            "https://registry.npmjs.org/compressible/-/compressible-{version}.tgz"
                        )),
                        integrity: Some("sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==".to_owned()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
            time.insert(version, format!("2025-01-01T00:00:{:02}Z", patch % 60));
        }
        let metadata = PackageMetadata {
            name: "compressible".to_owned(),
            description: Some("compressible test package".to_owned()),
            license: None,
            homepage: None,
            modified: Some("2025-01-02T00:00:00Z".to_owned()),
            dist_tags: HashMap::from([("latest".to_owned(), "1.0.199".to_owned())]),
            versions,
            time,
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: None,
            latest_hint: Default::default(),
            ecosystem: None,
        };
        let raw_msgpack_len = rmp_serde::to_vec_named(&metadata).unwrap().len();
        assert!(raw_msgpack_len >= ZSTD_COMPRESS_THRESHOLD);

        let key = "compressible-packument";
        client.write_metadata_cache(key, &metadata, Some("\"etag-zstd\""));
        client.flush_pending_cache_writes().await;

        let content = client.read_cache_content(key).unwrap();
        assert_eq!(content.data.first(), Some(&METADATA_CACHE_JSON_MARKER));
        assert_eq!(
            content.data.get(1..1 + ZSTD_FRAME_MAGIC.len()),
            Some(ZSTD_FRAME_MAGIC)
        );
        assert!(
            content.data.len() < raw_msgpack_len / 2,
            "expected zstd cache payload ({}) to be under half raw MessagePack ({})",
            content.data.len(),
            raw_msgpack_len
        );

        let (decoded, etag) = client.read_metadata_cache_async(key).await.unwrap();
        assert_eq!(etag.as_deref(), Some("\"etag-zstd\""));
        assert_eq!(
            serde_json::to_value(&decoded).unwrap(),
            serde_json::to_value(&metadata).unwrap()
        );
        let decoded_slice =
            RegistryClient::deserialize_cached_metadata_as::<PackageMetadata>(&content.data)
                .unwrap();
        assert_eq!(decoded_slice.versions.len(), 200);

        let path = client.cache_path(key).unwrap();
        let mut opened = open_metadata_cache_entry(&path).unwrap();
        let single = decode_metadata_cache_payload_with_seed(
            &mut opened.reader,
            super::metadata::version_selection::SingleVersionPackumentSeed {
                expected_name: "compressible".to_owned(),
                target_version: "1.0.42".to_owned(),
            },
        )
        .unwrap();
        assert_eq!(single.versions.len(), 1);
        assert!(single.versions.contains_key("1.0.42"));
        assert_eq!(single.time.len(), 1);
        assert!(single.time.contains_key("1.0.42"));
    }

    #[test]
    fn zstd_framed_cache_payload_rejects_decompression_above_file_cap() {
        use std::io::Write as _;

        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().to_path_buf()));
        let path = client.cache_path("zstd-bomb").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();

        let bomb_len = (METADATA_CACHE_FILE_CAP as usize) + 1024;
        let mut compressed = Vec::new();
        {
            let mut encoder = zstd::stream::write::Encoder::new(&mut compressed, 1).unwrap();
            // MessagePack str32 header claiming > METADATA_CACHE_FILE_CAP bytes of 'a'.
            encoder.write_all(&[0xdb]).unwrap();
            encoder.write_all(&(bomb_len as u32).to_be_bytes()).unwrap();
            let block = [b'a'; 64 * 1024];
            let mut remaining = bomb_len;
            while remaining > 0 {
                let n = remaining.min(block.len());
                encoder.write_all(&block[..n]).unwrap();
                remaining -= n;
            }
            encoder.finish().unwrap();
        }
        assert!(compressed.len() < 128 * 1024);

        let mut file_bytes = METADATA_CACHE_MAGIC.to_vec();
        file_bytes.extend_from_slice(b"300\n\n0123456789abcdef0123456789abcdef\n");
        file_bytes.push(METADATA_CACHE_JSON_MARKER);
        file_bytes.extend_from_slice(&compressed);
        std::fs::write(&path, file_bytes).unwrap();
        std::fs::set_times(
            &path,
            std::fs::FileTimes::new()
                .set_modified(std::time::SystemTime::now() + METADATA_CACHE_TTL),
        )
        .unwrap();

        assert!(
            client
                .read_metadata_cache_as::<String>("zstd-bomb")
                .is_none(),
            "decompression exceeding METADATA_CACHE_FILE_CAP must be treated as a cache miss"
        );
    }

    #[test]
    fn uncompressed_msgpack_cache_payload_with_trailing_byte_is_rejected() {
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().to_path_buf()));
        let path = client.cache_path("plain-trailing").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();

        let encoded = rmp_serde::to_vec(&"ok").unwrap();
        let mut valid_file = METADATA_CACHE_MAGIC.to_vec();
        valid_file.extend_from_slice(b"300\n\n0123456789abcdef0123456789abcdef\n");
        valid_file.extend_from_slice(&encoded);
        std::fs::write(&path, &valid_file).unwrap();
        std::fs::set_times(
            &path,
            std::fs::FileTimes::new()
                .set_modified(std::time::SystemTime::now() + METADATA_CACHE_TTL),
        )
        .unwrap();
        assert_eq!(
            client
                .read_metadata_cache_as::<String>("plain-trailing")
                .map(|(value, _)| value),
            Some("ok".to_string())
        );

        let mut trailing_file = valid_file;
        trailing_file.push(0x00);
        std::fs::write(&path, &trailing_file).unwrap();
        std::fs::set_times(
            &path,
            std::fs::FileTimes::new()
                .set_modified(std::time::SystemTime::now() + METADATA_CACHE_TTL),
        )
        .unwrap();
        assert!(
            client
                .read_metadata_cache_as::<String>("plain-trailing")
                .is_none(),
            "uncompressed MessagePack cache payload with trailing byte must be rejected"
        );
    }

    #[test]
    fn overflow_zstd_msgpack_cache_payload_with_trailing_byte_is_rejected() {
        use std::io::Write as _;

        let big = "a".repeat(ZSTD_DECODE_SCRATCH_CAP + 4096);
        let encoded = rmp_serde::to_vec(&big).unwrap();
        assert!(encoded.len() > ZSTD_DECODE_SCRATCH_CAP);

        let compress = |bytes: &[u8]| {
            let mut out = Vec::new();
            let mut encoder = zstd::stream::write::Encoder::new(&mut out, 1).unwrap();
            encoder.write_all(bytes).unwrap();
            encoder.finish().unwrap();
            out
        };

        let valid = compress(&encoded);
        assert_eq!(
            decode_zstd_msgpack_payload::<String>(&valid).as_deref(),
            Some(big.as_str())
        );

        let mut with_trailing = encoded;
        with_trailing.push(0x00);
        let rejected = compress(&with_trailing);
        assert!(
            decode_zstd_msgpack_payload::<String>(&rejected).is_none(),
            "overflow zstd MessagePack payload with trailing byte must be rejected"
        );
    }

    #[test]
    fn overflow_zstd_msgpack_cache_payload_ending_at_cap_plus_one_is_rejected() {
        use std::io::Write as _;

        let compress_str32 = |total_len: usize| {
            // MessagePack str32 header is 1 marker byte (0xdb) + 4 length bytes.
            let str_len = total_len - 5;
            let mut compressed = Vec::new();
            let mut encoder = zstd::stream::write::Encoder::new(&mut compressed, 1).unwrap();
            encoder.write_all(&[0xdb]).unwrap();
            encoder.write_all(&(str_len as u32).to_be_bytes()).unwrap();
            let block = [b'a'; 64 * 1024];
            let mut remaining = str_len;
            while remaining > 0 {
                let n = remaining.min(block.len());
                encoder.write_all(&block[..n]).unwrap();
                remaining -= n;
            }
            encoder.finish().unwrap();
            compressed
        };

        let at_cap = compress_str32(METADATA_CACHE_FILE_CAP as usize);
        assert!(
            decode_zstd_msgpack_payload::<serde::de::IgnoredAny>(&at_cap).is_some(),
            "zstd MessagePack payload ending at exact METADATA_CACHE_FILE_CAP must be accepted"
        );

        let at_cap_plus_one = compress_str32(METADATA_CACHE_FILE_CAP as usize + 1);
        assert!(
            decode_zstd_msgpack_payload::<serde::de::IgnoredAny>(&at_cap_plus_one).is_none(),
            "zstd MessagePack payload ending at METADATA_CACHE_FILE_CAP + 1 must be rejected by limit() == 0"
        );
    }

    #[tokio::test]
    async fn metadata_cache_mutations_reclaim_entries_after_writes_complete() {
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().to_path_buf()));
        for index in 0..96 {
            client.write_metadata_cache(
                &format!("pkg-{index}"),
                &serde_json::json!({"i": index}),
                None,
            );
            client.flush_pending_cache_writes().await;
        }
        let retained = client.metadata_cache_mutations.lock().unwrap().len();
        assert!(
            retained < 64,
            "expected completed mutation locks to be pruned below 64, found {retained}"
        );
    }

    #[test]
    fn weak_entry_map_prunes_amortized_logarithmically_when_all_keys_remain_live() {
        let mut map = super::state::WeakEntryMap::<String, ()>::new();
        let mut live = Vec::with_capacity(512);
        for index in 0..512 {
            live.push(map.get_or_insert(&format!("live-{index}"), || Arc::new(())));
        }
        assert_eq!(map.len(), 512);
        assert!(
            map.prune_count() <= 4,
            "expected O(log N) prunes for 512 live entries, got {}",
            map.prune_count()
        );
        drop(live);
        let _ = map.get_or_insert("trigger-cleanup", || Arc::new(()));
        assert!(map.len() < 512);
    }

    #[test]
    fn public_metadata_types_preserve_json_fields_and_positional_msgpack_round_trip() {
        let dist = crate::types::DistInfo {
            tarball: None,
            integrity: Some("sha512-only".to_string()),
            shasum: None,
            unpacked_size: std::num::NonZeroU64::new(4096),
            signatures: None,
            attestations: None,
        };
        let positional = rmp_serde::to_vec(&dist).expect("positional encode");
        let decoded: crate::types::DistInfo =
            rmp_serde::from_slice(&positional).expect("positional decode");
        assert_eq!(decoded.tarball, None);
        assert_eq!(decoded.integrity.as_deref(), Some("sha512-only"));
        assert_eq!(decoded.unpacked_size, std::num::NonZeroU64::new(4096));

        let pkg = PackageMetadata {
            name: "shape-test".to_string(),
            description: None,
            license: None,
            homepage: None,
            modified: None,
            dist_tags: HashMap::new(),
            versions: HashMap::from([(
                "1.0.0".to_string(),
                VersionMetadata {
                    name: "shape-test".to_string(),
                    version: "1.0.0".to_string(),
                    ..VersionMetadata::default()
                },
            )]),
            time: HashMap::new(),
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: None,
            latest_hint: Default::default(),
            ecosystem: None,
        };
        let json = serde_json::to_value(&pkg).expect("json serialize");
        assert!(
            json.get("description").is_some(),
            "description key must stay present"
        );
        let ver = &json["versions"]["1.0.0"];
        assert!(
            ver.get("dependencies").is_some(),
            "dependencies key must stay present"
        );
        assert!(ver.get("os").is_some(), "os key must stay present");
        assert!(ver.get("dist").is_some(), "dist key must stay present");
    }

    #[tokio::test]
    async fn panicking_cache_serializer_returns_fetched_metadata_without_error() {
        struct PanickingSerialize(String);
        impl serde::Serialize for PanickingSerialize {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                panic!("simulated cache serializer panic");
            }
        }

        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new().with_cache_dir(Some(cache_dir.path().to_path_buf()));
        let (returned, written) = client
            .write_metadata_cache_entry_async(
                "panic-pkg",
                PanickingSerialize("payload-kept".to_string()),
                None,
                MetadataCacheDirective::Unspecified,
                None,
            )
            .await
            .expect("best-effort cache write must never fail a successful fetch");
        assert_eq!(returned.0, "payload-kept");
        assert!(written.is_none());
    }

    #[test]
    fn zstd_cache_decoder_rejects_truncated_trailing_and_oversized_window_frames() {
        use std::io::Write as _;

        // Valid compressed payload round-trips cleanly.
        let payload = rmp_serde::to_vec_named(&"hello-zstd".to_string()).unwrap();
        let mut valid_frame = Vec::new();
        {
            let mut enc = zstd::stream::write::Encoder::new(&mut valid_frame, 1).unwrap();
            enc.window_log(ZSTD_WINDOW_LOG_MAX).unwrap();
            enc.write_all(&payload).unwrap();
            enc.finish().unwrap();
        }
        assert_eq!(
            decode_zstd_msgpack_payload::<String>(&valid_frame).as_deref(),
            Some("hello-zstd")
        );

        // Truncated zstd frame must be rejected.
        let truncated = &valid_frame[..valid_frame.len().saturating_sub(4)];
        assert!(decode_zstd_msgpack_payload::<String>(truncated).is_none());

        // Compressed payload with trailing decoded bytes after one MessagePack value must be rejected.
        let mut trailing_frame = Vec::new();
        {
            let mut enc = zstd::stream::write::Encoder::new(&mut trailing_frame, 1).unwrap();
            enc.window_log(ZSTD_WINDOW_LOG_MAX).unwrap();
            enc.write_all(&payload).unwrap();
            enc.write_all(&rmp_serde::to_vec_named(&"extra").unwrap())
                .unwrap();
            enc.finish().unwrap();
        }
        assert!(decode_zstd_msgpack_payload::<String>(&trailing_frame).is_none());

        // Frame requesting a decoder window larger than ZSTD_WINDOW_LOG_MAX must be rejected.
        let mut wide_window_frame = Vec::new();
        {
            let mut enc = zstd::stream::write::Encoder::new(&mut wide_window_frame, 1).unwrap();
            enc.window_log(ZSTD_WINDOW_LOG_MAX + 2).unwrap();
            enc.write_all(&payload).unwrap();
            enc.finish().unwrap();
        }
        assert!(decode_zstd_msgpack_payload::<String>(&wide_window_frame).is_none());
    }
}

#[cfg(test)]
mod cache_control_tests {
    use super::*;

    fn directive(cache_control: &str, age: Option<&str>) -> MetadataCacheDirective {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::CACHE_CONTROL,
            reqwest::header::HeaderValue::from_str(cache_control).unwrap(),
        );
        if let Some(age) = age {
            headers.insert(
                reqwest::header::AGE,
                reqwest::header::HeaderValue::from_str(age).unwrap(),
            );
        }
        RegistryClient::metadata_cache_directive(&headers)
    }

    #[test]
    fn a_freshness_line_carries_an_optional_ten_digit_validation_time() {
        assert_eq!(
            parse_metadata_cache_freshness_line(b"300"),
            Some((300, None))
        );
        assert_eq!(
            parse_metadata_cache_freshness_line(b"300 1765000000"),
            Some((300, Some(1_765_000_000)))
        );
        assert_eq!(
            parse_metadata_cache_freshness_line(b"0 0000000000"),
            Some((0, Some(0)))
        );
        for malformed in [
            &b"300 176500000"[..],
            b"300 17650000000",
            b"300 -765000000",
            b"301",
        ] {
            assert_eq!(
                parse_metadata_cache_freshness_line(malformed),
                None,
                "{}",
                String::from_utf8_lossy(malformed)
            );
        }
    }

    #[test]
    fn cache_control_no_store_takes_precedence_over_other_directives() {
        assert_eq!(
            directive("max-age=120, no-cache, no-store", None),
            MetadataCacheDirective::NoStore
        );
    }

    #[test]
    fn cache_control_no_cache_requires_immediate_revalidation() {
        assert_eq!(
            directive("max-age=120, no-cache", None),
            MetadataCacheDirective::StoreUntilStale {
                fresh_for: std::time::Duration::ZERO
            }
        );
    }

    #[test]
    fn cache_control_max_age_is_capped_at_five_minutes_without_subtracting_age() {
        assert_eq!(
            directive("max-age=3600", Some("299")),
            MetadataCacheDirective::Store {
                fresh_for: METADATA_CACHE_TTL
            }
        );
    }

    #[test]
    fn an_answer_a_shared_cache_held_past_its_lifetime_here_keeps_it_but_never_answers_once_stale()
    {
        assert_eq!(
            directive("max-age=3600", Some("3599")),
            MetadataCacheDirective::StoreUntilStale {
                fresh_for: METADATA_CACHE_TTL
            }
        );
        assert_eq!(
            directive("max-age=60", Some("61")),
            MetadataCacheDirective::StoreUntilStale {
                fresh_for: std::time::Duration::from_secs(60)
            }
        );
        assert_eq!(
            directive("public", Some("301")),
            MetadataCacheDirective::UnspecifiedUntilStale
        );
    }

    #[test]
    fn bare_must_revalidate_keeps_the_default_lifetime_and_forbids_stale_answers() {
        let bare = directive("must-revalidate", None);
        assert_eq!(bare, MetadataCacheDirective::UnspecifiedUntilStale);
        assert_eq!(bare.local_freshness(), Some(METADATA_CACHE_TTL));
        assert_eq!(bare.stale_reuse(), StaleReuse::Forbid);
    }

    fn header(fresh_for: u64, validated_at: Option<u64>) -> MetadataCacheHeader {
        MetadataCacheHeader {
            fresh_for: std::time::Duration::from_secs(fresh_for),
            validated_at: validated_at
                .filter(|seconds| *seconds != 0)
                .map(|seconds| std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds)),
            records_validation: validated_at.is_some(),
            etag: None,
            content_id: 0,
        }
    }

    #[test]
    fn a_304_without_cache_control_keeps_the_stored_lifetime_and_rule_once_stale() {
        let unspecified = MetadataCacheDirective::Unspecified;
        assert_eq!(
            unspecified.after_not_modified(&header(10, Some(1_765_000_000))),
            MetadataCacheDirective::Store {
                fresh_for: std::time::Duration::from_secs(10)
            }
        );
        for forbidding in [header(10, Some(0)), header(0, None)] {
            assert_eq!(
                unspecified.after_not_modified(&forbidding),
                MetadataCacheDirective::StoreUntilStale {
                    fresh_for: forbidding.fresh_for
                },
                "an entry that forbids stale answers, or predates the rule, keeps forbidding them"
            );
        }
        assert_eq!(
            MetadataCacheDirective::UnspecifiedUntilStale
                .after_not_modified(&header(10, Some(1_765_000_000))),
            MetadataCacheDirective::StoreUntilStale {
                fresh_for: std::time::Duration::from_secs(10)
            },
            "bare must-revalidate on a 304 keeps the stored lifetime"
        );
    }

    #[test]
    fn a_late_304_never_marks_an_entry_another_writer_replaced() {
        let cache = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_cache_dir(Some(cache.path().to_path_buf()))
            .with_synchronous_cache_writes(true);
        let fresh_for = std::time::Duration::from_secs(300);
        client.write_metadata_cache_with_directive(
            "entry",
            &serde_json::json!({ "name": "pkg", "v": 1 }),
            Some("\"v1\""),
            MetadataCacheDirective::Store { fresh_for },
        );
        let path = client.cache_path("entry").unwrap();
        let answered_for = open_metadata_cache_entry(&path).unwrap().header.content_id;
        client.write_metadata_cache_with_directive(
            "entry",
            &serde_json::json!({ "name": "pkg", "v": 2 }),
            Some("\"v2\""),
            MetadataCacheDirective::StoreUntilStale { fresh_for },
        );
        let replaced_expiry = std::fs::metadata(&path).unwrap().modified().unwrap();

        let refreshed = refresh_validated_metadata_cache_entry(
            &path,
            answered_for,
            StaleReuse::Allow,
            std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
        );

        let replacement = open_metadata_cache_entry(&path).unwrap();
        assert!(!refreshed);
        assert_eq!(
            replacement.header.validated_at, None,
            "still forbids stale answers"
        );
        assert_eq!(replacement.modified, replaced_expiry);
    }

    #[test]
    fn cache_control_must_revalidate_keeps_the_declared_freshness_window_and_forbids_stale_answers()
    {
        assert_eq!(
            directive("max-age=60, must-revalidate", None),
            MetadataCacheDirective::StoreUntilStale {
                fresh_for: std::time::Duration::from_secs(60)
            }
        );
    }

    #[test]
    fn malformed_cache_control_max_age_requires_immediate_revalidation() {
        assert_eq!(
            directive("max-age=not-a-number", None),
            MetadataCacheDirective::Store {
                fresh_for: std::time::Duration::ZERO
            }
        );
    }

    #[test]
    fn missing_cache_control_uses_the_five_minute_local_default() {
        assert_eq!(
            RegistryClient::metadata_cache_directive(&reqwest::header::HeaderMap::new()),
            MetadataCacheDirective::Unspecified
        );
    }

    #[test]
    fn repeated_cache_control_headers_use_the_shortest_quoted_max_age() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            reqwest::header::CACHE_CONTROL,
            reqwest::header::HeaderValue::from_static("public, MAX-AGE=\"120\""),
        );
        headers.append(
            reqwest::header::CACHE_CONTROL,
            reqwest::header::HeaderValue::from_static("max-age=30, must-revalidate"),
        );

        assert_eq!(
            RegistryClient::metadata_cache_directive(&headers),
            MetadataCacheDirective::StoreUntilStale {
                fresh_for: std::time::Duration::from_secs(30)
            }
        );
    }

    #[test]
    fn overflowing_cache_control_max_age_requires_immediate_revalidation() {
        assert_eq!(
            directive("max-age=18446744073709551616", None),
            MetadataCacheDirective::Store {
                fresh_for: std::time::Duration::ZERO
            }
        );
    }

    #[test]
    fn oversized_cache_etag_line_is_rejected_without_reading_the_payload() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("oversized-etag");
        let mut content = Vec::with_capacity(METADATA_CACHE_ETAG_LINE_CAP as usize + 32);
        content.extend_from_slice(METADATA_CACHE_MAGIC);
        content.extend_from_slice(b"300\n");
        content.resize(
            content.len() + METADATA_CACHE_ETAG_LINE_CAP as usize + 1,
            b'x',
        );
        content.extend_from_slice(b"\npayload");
        std::fs::write(&path, content).unwrap();

        assert!(RegistryClient::read_cache_validator_path(&path).is_none());
    }

    #[test]
    fn oversized_cache_freshness_line_is_rejected_without_reading_the_payload() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("oversized-freshness");
        let mut content = METADATA_CACHE_MAGIC.to_vec();
        content.resize(
            content.len() + METADATA_CACHE_FRESHNESS_LINE_CAP as usize + 1,
            b'1',
        );
        content.extend_from_slice(b"\n\npayload");
        std::fs::write(&path, content).unwrap();

        assert!(RegistryClient::read_cache_validator_path(&path).is_none());
    }
}

#[cfg(test)]
mod metadata_cache_schema_tests {
    use super::*;

    fn package_metadata_fields(metadata: PackageMetadata) {
        let PackageMetadata {
            name: _,
            description: _,
            license: _,
            homepage: _,
            modified: _,
            dist_tags: _,
            versions: _,
            time: _,
            downloads: _,
            distribution_mode: _,
            package_type: _,
            latest_version: _,
            latest_hint: _,
            ecosystem: _,
        } = metadata;
    }

    fn version_metadata_fields(metadata: VersionMetadata) {
        let VersionMetadata {
            name: _,
            version: _,
            description: _,
            display: _,
            deprecated: _,
            dependencies: _,
            dev_dependencies: _,
            peer_dependencies: _,
            peer_dependencies_meta: _,
            bundle_dependencies: _,
            optional_dependencies: _,
            engines: _,
            os: _,
            cpu: _,
            libc: _,
            dist: _,
            readme: _,
            lpm_config: _,
            ecosystem: _,
            swift_meta: _,
            npm_user: _,
            behavioral_tags: _,
            test_only_tags: _,
            lifecycle_scripts: _,
            scripts: _,
            has_install_script: _,
            security_findings: _,
            quality_score: _,
            publication_status: _,
        } = metadata;
    }

    fn peer_dependency_meta_fields(metadata: PeerDependencyMeta) {
        let PeerDependencyMeta { optional: _ } = metadata;
    }

    fn behavioral_tags_fields(tags: BehavioralTags) {
        let BehavioralTags {
            eval: _,
            child_process: _,
            shell: _,
            network: _,
            filesystem: _,
            crypto: _,
            dynamic_require: _,
            native_bindings: _,
            environment_vars: _,
            web_socket: _,
            obfuscated: _,
            high_entropy_strings: _,
            minified: _,
            telemetry: _,
            url_strings: _,
            trivial: _,
            protestware: _,
            git_dependency: _,
            http_dependency: _,
            wildcard_dependency: _,
            copyleft_license: _,
            no_license: _,
            custom_license: _,
        } = tags;
    }

    fn security_finding_fields(finding: SecurityFinding) {
        let SecurityFinding {
            severity: _,
            description: _,
            file: _,
        } = finding;
    }

    fn swift_meta_fields(metadata: SwiftMeta) {
        let SwiftMeta {
            products: _,
            platforms: _,
            required_capabilities: _,
            manifest_set: _,
        } = metadata;
    }

    fn swift_manifest_set_fields(set: crate::SwiftManifestSet) {
        let crate::SwiftManifestSet {
            schema_version: _,
            manifests: _,
        } = set;
    }
    fn swift_manifest_fields(manifest: crate::SwiftManifest) {
        let crate::SwiftManifest {
            filename: _,
            tools_version: _,
            products: _,
            platforms: _,
        } = manifest;
    }
    fn swift_product_fields(product: SwiftProduct) {
        let SwiftProduct {
            name: _,
            product_type: _,
            targets: _,
        } = product;
    }

    fn swift_platform_fields(platform: SwiftPlatform) {
        let SwiftPlatform {
            platform_name: _,
            version: _,
        } = platform;
    }

    fn dist_info_fields(dist: DistInfo) {
        let DistInfo {
            tarball: _,
            integrity: _,
            shasum: _,
            unpacked_size: _,
            signatures: _,
            attestations: _,
        } = dist;
    }

    fn npm_user_metadata_fields(metadata: NpmUserMetadata) {
        let NpmUserMetadata {
            trusted_publisher: _,
            approver: _,
        } = metadata;
    }

    fn registry_signature_fields(signature: RegistrySignature) {
        let RegistrySignature { keyid: _, sig: _ } = signature;
    }

    fn attestation_ref_fields(attestation: AttestationRef) {
        let AttestationRef {
            url: _,
            provenance: _,
        } = attestation;
    }

    fn release_time_metadata_fields(metadata: ReleaseTimeMetadata) {
        let ReleaseTimeMetadata {
            name: _,
            time: _,
            versions: _,
        } = metadata;
    }

    fn release_time_version_metadata_fields(metadata: ReleaseTimeVersionMetadata) {
        let ReleaseTimeVersionMetadata {
            os: _,
            cpu: _,
            libc: _,
        } = metadata;
    }

    #[test]
    fn persisted_metadata_schema_fields_are_exhaustive() {
        assert_eq!(METADATA_CACHE_MAGIC, b"LPM-MD-V9\n");
        let _: fn(PackageMetadata) = package_metadata_fields;
        let _: fn(VersionMetadata) = version_metadata_fields;
        let _: fn(PeerDependencyMeta) = peer_dependency_meta_fields;
        let _: fn(BehavioralTags) = behavioral_tags_fields;
        let _: fn(SecurityFinding) = security_finding_fields;
        let _: fn(SwiftMeta) = swift_meta_fields;
        let _: fn(crate::SwiftManifestSet) = swift_manifest_set_fields;
        let _: fn(crate::SwiftManifest) = swift_manifest_fields;
        let _: fn(SwiftProduct) = swift_product_fields;
        let _: fn(SwiftPlatform) = swift_platform_fields;
        let _: fn(DistInfo) = dist_info_fields;
        let _: fn(NpmUserMetadata) = npm_user_metadata_fields;
        let _: fn(RegistrySignature) = registry_signature_fields;
        let _: fn(AttestationRef) = attestation_ref_fields;
        let _: fn(ReleaseTimeMetadata) = release_time_metadata_fields;
        let _: fn(ReleaseTimeVersionMetadata) = release_time_version_metadata_fields;
    }
}

#[cfg(test)]
mod command_metadata_seed_tests {
    use super::*;

    fn package_metadata(name: &str) -> Arc<PackageMetadata> {
        Arc::new(
            serde_json::from_value(serde_json::json!({
                "name": name,
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": { "name": name, "version": "1.0.0" }
                }
            }))
            .expect("valid package metadata"),
        )
    }

    #[test]
    fn command_memory_cache_shares_arc_without_cloning_and_clears_release_times() {
        let client = RegistryClient::new().clone_with_metadata_memory_cache();
        let meta = package_metadata("shared-pkg");
        client.remember_metadata_for_command_arc(
            "npm:shared-pkg",
            Arc::clone(&meta),
            std::time::Duration::from_secs(60),
        );
        let hit = client
            .read_metadata_memory_cache_arc("npm:shared-pkg")
            .expect("memory cache hit");
        assert!(Arc::ptr_eq(&meta, &hit));

        let release_times = Arc::new(ReleaseTimeMetadata {
            name: Some("shared-pkg".into()),
            time: HashMap::from([("1.0.0".into(), "2025-01-01T00:00:00Z".into())]),
            versions: None,
        });
        client.remember_release_times_for_command(
            "rt:shared-pkg",
            Arc::clone(&release_times),
            std::time::Duration::from_secs(60),
        );
        assert!(
            client
                .read_release_time_memory_cache("rt:shared-pkg")
                .is_some()
        );

        client.clear_metadata_memory_cache();
        assert!(
            client
                .read_metadata_memory_cache_arc("npm:shared-pkg")
                .is_none()
        );
        assert!(
            client
                .read_release_time_memory_cache("rt:shared-pkg")
                .is_none()
        );
    }

    #[tokio::test]
    async fn cached_metadata_is_fresh_route_scoped_and_identity_checked() {
        let directory = tempfile::tempdir().unwrap();
        let client = RegistryClient::new().with_cache_dir(Some(directory.path().into()));
        let route = crate::UpstreamRoute::NpmDirect;
        let name = "cached-peer-provider";
        let key = client
            .routed_metadata_storage_cache_key(name, &route)
            .unwrap();
        client.write_metadata_cache(&key, package_metadata(name).as_ref(), None);
        client.flush_pending_cache_writes().await;
        assert_eq!(
            client
                .cached_package_metadata(name, &route)
                .await
                .unwrap()
                .latest_version_tag(),
            Some("1.0.0")
        );
        assert!(
            client
                .cached_package_metadata(name, &crate::UpstreamRoute::LpmWorker)
                .await
                .is_none()
        );

        client.write_metadata_cache(&key, package_metadata("different-package").as_ref(), None);
        client.flush_pending_cache_writes().await;
        assert!(client.cached_package_metadata(name, &route).await.is_none());

        client.write_metadata_cache_with_directive(
            &key,
            package_metadata(name).as_ref(),
            None,
            MetadataCacheDirective::Store {
                fresh_for: std::time::Duration::ZERO,
            },
        );
        client.flush_pending_cache_writes().await;
        assert!(client.cached_package_metadata(name, &route).await.is_none());
    }

    #[test]
    fn command_metadata_seed_rejects_conflicting_routes_for_one_package() {
        let client = RegistryClient::new().clone_with_metadata_memory_cache();
        let package = "shared-canonical-package";

        assert!(client.seed_metadata_for_command(
            package,
            &crate::UpstreamRoute::NpmDirect,
            package_metadata(package),
        ));
        assert!(!client.seed_metadata_for_command(
            package,
            &crate::UpstreamRoute::LpmWorker,
            package_metadata(package),
        ));
        assert_eq!(
            client
                .metadata_route_overrides()
                .expect("command cache has route overrides")
                .get(package),
            Some(&crate::RouteMode::Direct)
        );
        assert!(
            client
                .npm_metadata_memory_cache(package, &crate::UpstreamRoute::LpmWorker)
                .is_none(),
            "rejected metadata must not remain reachable under the conflicting route"
        );
    }

    #[test]
    fn command_metadata_seed_does_not_retain_no_store_response() {
        let client = RegistryClient::new()
            .with_cache_dir(None)
            .clone_with_metadata_memory_cache();
        let package = "no-store-command-seed";
        let metadata = package_metadata(package);
        let cache_key = client.npm_direct_metadata_cache_key(package, PublicNpmAccess::ANONYMOUS);

        client.write_metadata_cache_with_directive(
            &cache_key,
            metadata.as_ref(),
            None,
            MetadataCacheDirective::NoStore,
        );
        assert!(client.seed_metadata_for_command(
            package,
            &crate::UpstreamRoute::NpmDirect,
            metadata,
        ));

        assert!(
            client.npm_metadata_direct_memory_cache(package).is_none(),
            "no-store metadata must not enter the command-scoped cache"
        );
    }

    #[test]
    fn command_metadata_seed_does_not_retain_revalidation_required_response() {
        let client = RegistryClient::new()
            .with_cache_dir(None)
            .clone_with_metadata_memory_cache();
        let package = "no-cache-command-seed";
        let metadata = package_metadata(package);
        let cache_key = client.npm_direct_metadata_cache_key(package, PublicNpmAccess::ANONYMOUS);

        client.write_metadata_cache_with_directive(
            &cache_key,
            metadata.as_ref(),
            None,
            MetadataCacheDirective::Store {
                fresh_for: std::time::Duration::ZERO,
            },
        );
        assert!(client.seed_metadata_for_command(
            package,
            &crate::UpstreamRoute::NpmDirect,
            metadata,
        ));

        assert!(
            client.npm_metadata_direct_memory_cache(package).is_none(),
            "metadata requiring revalidation must not enter the command-scoped cache"
        );
    }

    #[test]
    fn routed_invalidation_removes_seeded_worker_and_custom_metadata() {
        let client = RegistryClient::new()
            .with_base_url("https://lpm.example")
            .with_token("token-a")
            .with_cache_dir(None)
            .clone_with_metadata_memory_cache();
        let pkg = "@lpm.dev/owner.pkg";
        let worker_route = crate::UpstreamRoute::LpmWorker;
        assert!(client.seed_metadata_for_command(pkg, &worker_route, package_metadata(pkg)));
        assert!(
            client
                .npm_metadata_memory_cache(pkg, &worker_route)
                .is_some()
        );
        client.invalidate_routed_metadata_cache(&worker_route, pkg, None);
        assert!(
            client
                .npm_metadata_memory_cache(pkg, &worker_route)
                .is_none(),
            "routed invalidation must evict seeded Worker command metadata"
        );

        let custom_pkg = "custom-pkg";
        let custom_route = crate::UpstreamRoute::Custom {
            target: crate::npmrc::RegistryTarget::from_npmrc_url("https://corp.example/npm")
                .unwrap(),
            auth: None,
        };
        assert!(client.seed_metadata_for_command(
            custom_pkg,
            &custom_route,
            package_metadata(custom_pkg)
        ));
        assert!(
            client
                .npm_metadata_memory_cache(custom_pkg, &custom_route)
                .is_some()
        );
        client.invalidate_routed_metadata_cache(&custom_route, custom_pkg, None);
        assert!(
            client
                .npm_metadata_memory_cache(custom_pkg, &custom_route)
                .is_none(),
            "routed invalidation must evict seeded Custom command metadata"
        );
    }

    #[test]
    fn same_principal_clone_retains_command_cache_and_changed_principal_keeps_caching_enabled() {
        let client_a = RegistryClient::new()
            .with_base_url("https://lpm.example")
            .with_token("token-a")
            .clone_with_metadata_memory_cache();
        let route = crate::UpstreamRoute::LpmWorker;
        let pkg = "@lpm.dev/owner.pkg";
        assert!(client_a.seed_metadata_for_command(pkg, &route, package_metadata(pkg)));

        let same_clone = client_a.clone_with_static_token("token-a");
        assert!(
            same_clone.npm_metadata_memory_cache(pkg, &route).is_some(),
            "reapplying the same static token should retain command metadata cache"
        );

        let diff_clone = client_a.clone_with_static_token("token-b");
        assert!(
            diff_clone.npm_metadata_memory_cache(pkg, &route).is_none(),
            "changed principal must not see previous principal's metadata"
        );
        assert!(
            diff_clone.seed_metadata_for_command(pkg, &route, package_metadata(pkg)),
            "changed principal clone should keep command caching enabled with a fresh isolated cache"
        );
    }

    #[test]
    fn sanitize_cache_key_for_log_preserves_registry_and_package_without_secrets() {
        let rendered = super::sanitize_cache_key_for_log(
            "npm:anon:https://user:secret@corp.example:8443/npm/pkg?sig=topsecret#frag",
        );
        for secret in ["secret", "topsecret", "frag"] {
            assert!(!rendered.contains(secret), "leaked {secret}: {rendered}");
        }
        assert!(
            rendered.contains("https://corp.example:8443/npm/pkg"),
            "expected registry and package path to survive: {rendered}"
        );

        let worker_rendered = super::sanitize_cache_key_for_log(
            "worker:abc123:31:https://corp.example:8443/lpm:@lpm.dev/owner.pkg",
        );
        assert!(
            worker_rendered.contains("https://corp.example:8443/lpm")
                && worker_rendered.contains("@lpm.dev/owner.pkg"),
            "expected worker key to preserve registry and package: {worker_rendered}"
        );

        let direct_rendered =
            super::sanitize_cache_key_for_log("direct:26:https://registry.npmjs.org:lodash");
        assert!(
            direct_rendered.contains("https://registry.npmjs.org")
                && direct_rendered.contains("lodash"),
            "expected authority-only direct key to preserve registry and package: {direct_rendered}"
        );
    }
}

/// Parse a cached metadata blob.
///
/// Validates the magic header, freshness, and ETag lines, then returns the
/// freshness duration, parsed ETag, and payload bytes. Returns `None` on any
/// shape mismatch. Old-format cache entries fail the magic check here and are
/// silently re-fetched.
#[cfg(test)]
pub(super) fn parse_cached_metadata_blob(
    content: &[u8],
) -> Option<(std::time::Duration, Option<String>, &[u8])> {
    if content.len() < METADATA_CACHE_MAGIC.len() {
        return None;
    }
    if !content.starts_with(METADATA_CACHE_MAGIC) {
        return None;
    }
    let after_magic = &content[METADATA_CACHE_MAGIC.len()..];
    let freshness_end = after_magic.iter().position(|&b| b == b'\n')?;
    if freshness_end as u64 > METADATA_CACHE_FRESHNESS_LINE_CAP {
        return None;
    }
    let (fresh_for_secs, _) = parse_metadata_cache_freshness_line(&after_magic[..freshness_end])?;
    let after_freshness = &after_magic[freshness_end + 1..];
    let etag_end = after_freshness.iter().position(|&b| b == b'\n')?;
    if etag_end as u64 > METADATA_CACHE_ETAG_LINE_CAP {
        return None;
    }
    let etag = std::str::from_utf8(&after_freshness[..etag_end])
        .ok()
        .filter(|value| !value.is_empty())
        .and_then(|value| reqwest::header::HeaderValue::from_str(value).ok())
        .and_then(|value| value.to_str().ok().map(str::to_owned));
    if etag_end != 0 && etag.is_none() {
        return None;
    }
    let after_etag = &after_freshness[etag_end + 1..];
    let content_id_end = after_etag.iter().position(|&b| b == b'\n')?;
    parse_content_id(&after_etag[..content_id_end])?;
    Some((
        std::time::Duration::from_secs(fresh_for_secs),
        etag,
        &after_etag[content_id_end + 1..],
    ))
}

#[cfg(test)]
mod timeline_tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt as _;

    struct TraceRecords(Arc<std::sync::Mutex<Vec<(&'static str, &'static str)>>>);

    impl<S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>>
        tracing_subscriber::Layer<S> for TraceRecords
    {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if event.metadata().target() == "lpm_install_timeline" {
                self.0
                    .lock()
                    .unwrap()
                    .push(("event", event.metadata().name()));
            }
        }
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _: &tracing::Id,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if attrs.metadata().target() == "lpm_install_timeline" {
                self.0
                    .lock()
                    .unwrap()
                    .push(("open", attrs.metadata().name()));
            }
        }
        fn on_close(&self, id: tracing::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
            if let Some(span) = ctx.span(&id)
                && span.metadata().target() == "lpm_install_timeline"
            {
                self.0
                    .lock()
                    .unwrap()
                    .push(("close", span.metadata().name()));
            }
        }
    }

    #[test]
    fn cache_serialization_budget_skip_finishes_its_trace_operation() {
        let dir = tempfile::tempdir().unwrap();
        let mut client = RegistryClient::new().with_cache_dir(Some(dir.path().to_owned()));
        client.pending_cache_write_bytes = Arc::new(tokio::sync::Semaphore::new(8192));
        let records = Arc::new(std::sync::Mutex::new(Vec::new()));
        // A second dispatcher prevents tracing's single-subscriber cache from
        // registering shared callsites through another test's empty dispatcher.
        let _other_dispatcher =
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let subscriber = tracing_subscriber::registry().with(TraceRecords(Arc::clone(&records)));
        tracing::subscriber::with_default(subscriber, || {
            client.write_metadata_cache(
                "skip",
                &serde_json::json!({"payload": "x".repeat(8192)}),
                None,
            );
        });
        assert!(!client.cache_path("skip").unwrap().exists());
        let records = records.lock().unwrap();
        if records.contains(&("event", "cache_serialize_start")) {
            assert!(
                records.contains(&("event", "cache_serialize_end")),
                "{records:?}"
            );
        }
        assert!(
            records.contains(&("open", "metadata_cache_serialization")),
            "{records:?}"
        );
        assert!(
            records.contains(&("close", "metadata_cache_serialization")),
            "{records:?}"
        );
    }

    #[test]
    fn zstd_cache_frame_uses_compact_window_and_preserves_sparse_and_legacy_named_decode() {
        use std::io::Read as _;

        let dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_cache_dir(Some(dir.path().to_owned()))
            .with_synchronous_cache_writes(true);

        let mut versions = HashMap::new();
        for i in 0..250 {
            let ver = format!("1.0.{i}");
            let mut deps = HashMap::new();
            deps.insert("dep-a".to_string(), "^1.0.0".to_string());
            versions.insert(
                ver.clone(),
                VersionMetadata {
                    name: "sparse-pkg".to_string(),
                    version: ver,
                    description: (i % 2 == 0).then(|| "even description".to_string()),
                    dependencies: deps,
                    dist: Some(crate::types::DistInfo {
                        tarball: Some(format!("https://example.invalid/sparse-pkg-1.0.{i}.tgz")),
                        integrity: Some("sha512-abc".to_string()),
                        shasum: None,
                        unpacked_size: std::num::NonZeroU64::new(1024),
                        signatures: None,
                        attestations: None,
                    }),
                    quality_score: Some(95),
                    ..VersionMetadata::default()
                },
            );
        }
        let mut dist_tags = HashMap::new();
        dist_tags.insert("latest".to_string(), "1.0.249".to_string());
        let pkg = PackageMetadata {
            name: "sparse-pkg".to_string(),
            description: Some("middle field omitted elsewhere".to_string()),
            license: None,
            homepage: None,
            modified: None,
            dist_tags,
            versions,
            time: HashMap::new(),
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: None,
            latest_hint: crate::types::LatestVersionHint::FromMetadata,
            ecosystem: Some("npm".to_string()),
        };

        client.write_metadata_cache("sparse-pkg", &pkg, None);
        let cache_path = client.cache_path("sparse-pkg").unwrap();
        let mut opened = open_metadata_cache_entry(&cache_path).unwrap();
        let mut payload = Vec::new();
        opened.reader.read_to_end(&mut payload).unwrap();
        assert_eq!(payload[0], METADATA_CACHE_JSON_MARKER);
        assert!(payload[1..].starts_with(ZSTD_FRAME_MAGIC));

        // Verify zstd frame declares single-segment content size (no 8 MiB forced window).
        let frame_header_descriptor = payload[1 + ZSTD_FRAME_MAGIC.len()];
        let single_segment_flag = (frame_header_descriptor & 0x20) != 0;
        assert!(
            single_segment_flag,
            "pledged source size should produce a compact single-segment zstd frame (fhd={frame_header_descriptor:#x})"
        );

        let (decoded, _) = client
            .read_metadata_cache_as::<PackageMetadata>("sparse-pkg")
            .unwrap();
        assert_eq!(decoded.name, "sparse-pkg");
        assert_eq!(decoded.versions.len(), 250);
        assert_eq!(decoded.versions["1.0.0"].quality_score, Some(95));
        assert_eq!(decoded.versions["1.0.1"].description, None);
        assert_eq!(decoded.ecosystem.as_deref(), Some("npm"));

        // Verify full named MessagePack encoding (pre-sparse cache format) still deserializes cleanly.
        let legacy_named = rmp_serde::to_vec_named(&pkg).unwrap();
        let from_legacy: PackageMetadata = rmp_serde::from_slice(&legacy_named).unwrap();
        assert_eq!(from_legacy.name, "sparse-pkg");
        assert_eq!(from_legacy.versions.len(), 250);
        assert_eq!(from_legacy.ecosystem.as_deref(), Some("npm"));
    }

    #[tokio::test]
    async fn async_no_store_directive_invalidates_cached_entry_off_worker_thread() {
        let dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new().with_cache_dir(Some(dir.path().to_owned()));
        let (_, written) = client
            .write_metadata_cache_entry_async(
                "no-store-pkg",
                serde_json::json!({"name": "no-store-pkg"}),
                None,
                MetadataCacheDirective::Unspecified,
                None,
            )
            .await
            .unwrap();
        assert!(written.is_some());
        client.flush_pending_cache_writes().await;
        let path = client.cache_path("no-store-pkg").unwrap();
        assert!(path.exists());

        let (returned, no_store_written) = client
            .write_metadata_cache_entry_async(
                "no-store-pkg",
                serde_json::json!({"name": "no-store-pkg", "fresh": true}),
                None,
                MetadataCacheDirective::NoStore,
                None,
            )
            .await
            .unwrap();
        assert_eq!(returned["fresh"], true);
        assert!(no_store_written.is_none());
        assert!(
            !path.exists(),
            "NoStore directive must remove existing cache file before the async call returns"
        );
    }

    #[tokio::test]
    async fn no_store_removal_is_not_cancelled_by_freshness_refresh_or_unpublished_write() {
        use std::sync::atomic::Ordering;

        let dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_cache_dir(Some(dir.path().to_owned()))
            .with_synchronous_cache_writes(true);
        client.write_metadata_cache(
            "stale-pkg",
            &serde_json::json!({"name": "stale-pkg", "v": 1}),
            Some("\"v1\""),
        );
        let path = client.cache_path("stale-pkg").unwrap();
        assert!(path.exists());

        let mutation = client.metadata_cache_mutation(&path);
        let no_store_rev = mutation.revision.fetch_add(1, Ordering::AcqRel) + 1;
        let no_store_content_rev = mutation.content_revision.fetch_add(1, Ordering::AcqRel) + 1;
        // Simulate a 304 freshness refresh and an unpublished write advancing `revision`
        // without publishing a replacement file on disk.
        let _ = client.refresh_metadata_cache_freshness_async(
            "stale-pkg",
            std::time::Duration::from_secs(60),
            CacheRefresh::RegistryValidated {
                stale_reuse: StaleReuse::Allow,
                content_id: 0,
            },
        );
        let _unpublished_rev = mutation.revision.fetch_add(1, Ordering::AcqRel) + 1;

        remove_metadata_cache_files_locked(&path, &mutation, no_store_rev, no_store_content_rev);
        assert!(
            !path.exists(),
            "freshness refresh and unpublished write must not suppress pending NoStore removal"
        );

        // Once a newer write actually publishes to disk, an older NoStore must not clobber it.
        client.write_metadata_cache(
            "stale-pkg",
            &serde_json::json!({"name": "stale-pkg", "v": 2}),
            Some("\"v2\""),
        );
        assert!(path.exists());
        remove_metadata_cache_files_locked(&path, &mutation, no_store_rev, no_store_content_rev);
        assert!(
            path.exists(),
            "older NoStore removal must not clobber a newer published cache file"
        );
    }

    #[test]
    fn zstd_msgpack_decode_rejects_trailing_valid_and_invalid_bytes() {
        let payload = serde_json::json!({"name": "demo", "versions": {"1.0.0": {}}});
        let encoded = rmp_serde::to_vec_named(&payload).unwrap();

        let valid_zstd = zstd::stream::encode_all(encoded.as_slice(), ZSTD_COMPRESS_LEVEL).unwrap();
        let decoded: serde_json::Value = decode_zstd_msgpack_payload(&valid_zstd).unwrap();
        assert_eq!(decoded, payload);

        let mut with_valid_trailing = encoded.clone();
        with_valid_trailing.push(0x00);
        let zstd_valid_trailing =
            zstd::stream::encode_all(with_valid_trailing.as_slice(), ZSTD_COMPRESS_LEVEL).unwrap();
        assert!(decode_zstd_msgpack_payload::<serde_json::Value>(&zstd_valid_trailing).is_none());

        let mut with_invalid_trailing = encoded.clone();
        with_invalid_trailing.push(0xc1);
        let zstd_invalid_trailing =
            zstd::stream::encode_all(with_invalid_trailing.as_slice(), ZSTD_COMPRESS_LEVEL)
                .unwrap();
        assert!(decode_zstd_msgpack_payload::<serde_json::Value>(&zstd_invalid_trailing).is_none());

        for truncated_marker in [0x91u8, 0x81u8, 0xccu8] {
            let mut with_truncated = encoded.clone();
            with_truncated.push(truncated_marker);
            let zstd_truncated =
                zstd::stream::encode_all(with_truncated.as_slice(), ZSTD_COMPRESS_LEVEL).unwrap();
            assert!(
                decode_zstd_msgpack_payload::<serde_json::Value>(&zstd_truncated).is_none(),
                "truncated trailing marker 0x{truncated_marker:02x} must be rejected"
            );
        }
    }

    #[test]
    fn cached_private_metadata_cache_dir_recovers_after_external_directory_removal() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().join("metadata");
        let budget = Arc::new(tokio::sync::Semaphore::new(1024 * 1024));
        let buf = MetadataCacheBuffer::with_limit(&budget, &[b"hello"], 1024).unwrap();
        let now = std::time::SystemTime::now();

        let first = cache_dir.join("entry-a");
        write_metadata_cache_file(&first, &buf, now).unwrap();
        assert!(first.exists());

        std::fs::remove_dir_all(&cache_dir).unwrap();
        assert!(!cache_dir.exists());

        let second = cache_dir.join("entry-b");
        write_metadata_cache_file(&second, &buf, now).unwrap();
        assert!(second.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[cfg(unix)]
    #[test]
    fn cached_private_metadata_cache_dir_re_enforces_0700_after_chmod_or_replacement() {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().join("metadata");
        ensure_private_metadata_cache_dir_cached(&cache_dir).unwrap();
        assert_eq!(
            std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_metadata_cache_dir_cached(&cache_dir).unwrap();
        assert_eq!(
            std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        std::fs::remove_dir_all(&cache_dir).unwrap();
        std::fs::create_dir(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_metadata_cache_dir_cached(&cache_dir).unwrap();
        assert_eq!(
            std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let target = temp.path().join("unrelated-target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(&cache_dir).unwrap();
        std::os::unix::fs::symlink(&target, &cache_dir).unwrap();
        assert!(ensure_private_metadata_cache_dir_cached(&cache_dir).is_err());
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o755,
            "symlinked cache directory must be refused without altering target permissions"
        );
    }

    #[tokio::test]
    async fn invalidate_routed_metadata_cache_clears_full_resolver_keys_and_isolates_abbreviated_memory()
     {
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_registry_url("https://registry.npmjs.org")
            .with_cache_dir(Some(cache_dir.path().to_path_buf()))
            .clone_with_metadata_memory_cache();

        let sample_meta = || {
            serde_json::from_str::<PackageMetadata>(
                r#"{"name":"sample-pkg","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"sample-pkg","version":"1.0.0"}}}"#,
            )
            .unwrap()
        };

        // 1) Direct full-resolver cache entry is flushed asynchronously and
        // cleared by `invalidate_routed_metadata_cache(NpmDirect, ...)`.
        let direct_key = client.npm_direct_full_resolver_metadata_cache_key("sample-pkg");
        let direct_mem = client.direct_metadata_memory_cache_key(&direct_key);
        let abbr_key =
            client.npm_direct_metadata_cache_key("sample-pkg", PublicNpmAccess::ANONYMOUS);
        let abbr_mem = client.direct_metadata_memory_cache_key(&abbr_key);

        let (arc_meta, written) = client
            .write_metadata_cache_entry_arc_async(
                &direct_key,
                Arc::new(sample_meta()),
                Some("\"etag-1\""),
                MetadataCacheDirective::Unspecified,
                None,
            )
            .await
            .unwrap();
        assert!(written.is_some());
        client.remember_metadata_for_command_arc(
            &direct_mem,
            Arc::clone(&arc_meta),
            std::time::Duration::from_secs(60),
        );
        client.flush_pending_cache_writes().await;
        assert!(
            client
                .read_metadata_cache_async(&direct_key)
                .await
                .is_some(),
            "flushed background Arc write must be readable on disk"
        );
        assert!(
            client.read_metadata_memory_cache(&abbr_mem).is_none(),
            "direct full-resolver cache must not populate abbreviated memory key"
        );

        client.invalidate_routed_metadata_cache(
            &crate::UpstreamRoute::NpmDirect,
            "sample-pkg",
            None,
        );
        assert!(
            client
                .read_metadata_cache_async(&direct_key)
                .await
                .is_none(),
            "NpmDirect invalidation must clear npm-direct-full-resolver disk entry"
        );
        assert!(
            client.read_metadata_memory_cache(&direct_mem).is_none(),
            "NpmDirect invalidation must clear npm-direct-full-resolver memory entry"
        );

        // 2) Custom full-resolver cache entry is cleared by custom routed invalidation
        // even when base_url carries a trailing slash.
        let custom_base = "https://custom.example.test/npm/";
        let custom_key = client
            .npm_custom_full_resolver_metadata_cache_key(custom_base, "sample-pkg", None)
            .unwrap();
        let custom_mem = format!("custom:{custom_key}");
        let (custom_arc, _) = client
            .write_metadata_cache_entry_arc_async(
                &custom_key,
                Arc::new(sample_meta()),
                None,
                MetadataCacheDirective::Unspecified,
                None,
            )
            .await
            .unwrap();
        client.remember_metadata_for_command_arc(
            &custom_mem,
            custom_arc,
            std::time::Duration::from_secs(60),
        );
        client.flush_pending_cache_writes().await;
        assert!(
            client
                .read_metadata_cache_async(&custom_key)
                .await
                .is_some()
        );

        let custom_route = crate::UpstreamRoute::Custom {
            target: crate::RegistryTarget::from_npmrc_url(custom_base).unwrap(),
            auth: None,
        };
        client.invalidate_routed_metadata_cache(&custom_route, "sample-pkg", None);
        assert!(
            client
                .read_metadata_cache_async(&custom_key)
                .await
                .is_none(),
            "Custom invalidation must clear npm-full-resolver disk entry"
        );
        assert!(
            client.read_metadata_memory_cache(&custom_mem).is_none(),
            "Custom invalidation must clear npm-full-resolver memory entry"
        );

        // 3) NoStore directive must not persist anything on disk.
        let (_, no_store_written) = client
            .write_metadata_cache_entry_arc_async(
                &direct_key,
                Arc::new(sample_meta()),
                None,
                MetadataCacheDirective::NoStore,
                None,
            )
            .await
            .unwrap();
        assert!(no_store_written.is_none());
        client.flush_pending_cache_writes().await;
        assert!(
            client
                .read_metadata_cache_async(&direct_key)
                .await
                .is_none(),
            "NoStore write must not create a disk entry"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_arc_metadata_cache_burst_persists_all_entries_without_dropping() {
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_registry_url("https://registry.npmjs.org")
            .with_cache_dir(Some(cache_dir.path().to_path_buf()));

        let mut keys = Vec::new();
        for i in 0..24usize {
            let name = format!("burst-pkg-{i:02}");
            let key = client.npm_direct_full_resolver_metadata_cache_key(&name);
            let meta: PackageMetadata = serde_json::from_str(&format!(
                r#"{{"name":"{name}","dist-tags":{{"latest":"1.0.0"}},"versions":{{"1.0.0":{{"name":"{name}","version":"1.0.0"}}}}}}"#
            ))
            .unwrap();
            let (_, written) = client
                .write_metadata_cache_entry_arc_async(
                    &key,
                    Arc::new(meta),
                    None,
                    MetadataCacheDirective::Unspecified,
                    None,
                )
                .await
                .unwrap();
            assert!(
                written.as_ref().and_then(|w| w.source.as_ref()).is_some(),
                "burst write {i} must not drop its cache/projection source"
            );
            keys.push((name, key));
        }
        client.flush_pending_cache_writes().await;
        for (name, key) in keys {
            let cached = client
                .read_metadata_cache_async(&key)
                .await
                .unwrap_or_else(|| panic!("burst write for {name} must be persisted on disk"));
            assert_eq!(cached.0.name, name);
        }
    }

    #[tokio::test]
    async fn full_resolver_fetch_isolates_abbreviated_memory_and_refetches_after_invalidation() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let body = r#"{
            "name": "trust-pkg",
            "dist-tags": {"latest": "1.0.0"},
            "time": {"1.0.0": "2026-01-01T00:00:00.000Z"},
            "versions": {
                "1.0.0": {
                    "name": "trust-pkg",
                    "version": "1.0.0",
                    "_behavioralTags": {"network": true},
                    "dist": {"tarball": "https://example.test/trust-pkg-1.0.0.tgz", "integrity": "sha512-AA=="}
                }
            }
        }"#;
        Mock::given(method("GET"))
            .and(path("/trust-pkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(body, "application/json")
                    .insert_header("cache-control", "max-age=300"),
            )
            .expect(2)
            .mount(&server)
            .await;

        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(Some(cache_dir.path().to_path_buf()))
            .clone_with_metadata_memory_cache();

        let first = client
            .get_npm_metadata_routed_full_for_resolver("trust-pkg", crate::UpstreamRoute::NpmDirect)
            .await
            .unwrap();
        assert_eq!(first.name, "trust-pkg");
        assert!(first.versions["1.0.0"].behavioral_tags.is_none());
        client.flush_pending_cache_writes().await;

        let abbr_key =
            client.npm_direct_metadata_cache_key("trust-pkg", PublicNpmAccess::ANONYMOUS);
        let abbr_mem = client.direct_metadata_memory_cache_key(&abbr_key);
        assert!(
            client.read_metadata_memory_cache(&abbr_mem).is_none(),
            "real full-resolver fetch must never populate the abbreviated memory key"
        );

        client.invalidate_routed_metadata_cache(
            &crate::UpstreamRoute::NpmDirect,
            "trust-pkg",
            None,
        );
        let second = client
            .get_npm_metadata_routed_full_for_resolver("trust-pkg", crate::UpstreamRoute::NpmDirect)
            .await
            .unwrap();
        assert_eq!(second.name, "trust-pkg");
    }

    #[tokio::test]
    async fn cached_full_package_metadata_rejects_abbreviated_entries_and_prefers_fresher_full_entry()
     {
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_registry_url("https://registry.npmjs.org")
            .with_cache_dir(Some(cache_dir.path().to_path_buf()));

        let abbreviated_only: PackageMetadata = serde_json::from_str(
            r#"{
                "name": "abbr-only-pkg",
                "dist-tags": { "latest": "1.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "abbr-only-pkg",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": "https://registry.npmjs.org/abbr-only-pkg/-/abbr-only-pkg-1.0.0.tgz",
                            "integrity": "sha512-abc",
                            "attestations": {
                                "url": "https://registry.npmjs.org/-/npm/v1/attestations/abbr-only-pkg@1.0.0"
                            }
                        }
                    }
                }
            }"#,
        )
        .unwrap();
        let abbr_key = client
            .routed_metadata_storage_cache_key("abbr-only-pkg", &crate::UpstreamRoute::NpmDirect)
            .unwrap();
        client.write_metadata_cache(&abbr_key, &abbreviated_only, None);
        client.flush_pending_cache_writes().await;
        assert!(
            client
                .cached_full_package_metadata("abbr-only-pkg", &crate::UpstreamRoute::NpmDirect)
                .await
                .is_none(),
            "abbreviated metadata cache entry must never satisfy offline full packument lookup"
        );

        let older_full: PackageMetadata = serde_json::from_str(
            r#"{
                "name": "fresh-pref-pkg",
                "dist-tags": { "latest": "1.0.0" },
                "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
                "versions": {
                    "1.0.0": {
                        "name": "fresh-pref-pkg",
                        "version": "1.0.0",
                        "dist": { "tarball": "https://registry.npmjs.org/fresh-pref-pkg/-/fresh-pref-pkg-1.0.0.tgz" }
                    }
                }
            }"#,
        )
        .unwrap();
        let newer_full: PackageMetadata = serde_json::from_str(
            r#"{
                "name": "fresh-pref-pkg",
                "dist-tags": { "latest": "1.1.0" },
                "time": {
                    "1.0.0": "2025-01-01T00:00:00.000Z",
                    "1.1.0": "2025-02-01T00:00:00.000Z"
                },
                "versions": {
                    "1.0.0": {
                        "name": "fresh-pref-pkg",
                        "version": "1.0.0",
                        "dist": { "tarball": "https://registry.npmjs.org/fresh-pref-pkg/-/fresh-pref-pkg-1.0.0.tgz" }
                    },
                    "1.1.0": {
                        "name": "fresh-pref-pkg",
                        "version": "1.1.0",
                        "dist": { "tarball": "https://registry.npmjs.org/fresh-pref-pkg/-/fresh-pref-pkg-1.1.0.tgz" }
                    }
                }
            }"#,
        )
        .unwrap();
        let first_full_key = client.npm_direct_full_metadata_cache_key("fresh-pref-pkg");
        let second_full_key = client.npm_direct_full_resolver_metadata_cache_key("fresh-pref-pkg");
        let _ = client.write_metadata_cache_with_directive(
            &first_full_key,
            &older_full,
            None,
            MetadataCacheDirective::Store {
                fresh_for: std::time::Duration::from_secs(0),
            },
        );
        client.flush_pending_cache_writes().await;
        let first_path = client.existing_cache_path(&first_full_key).unwrap();
        let older_mtime = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        let _ = std::fs::File::options()
            .write(true)
            .open(&first_path)
            .and_then(|f| f.set_modified(older_mtime));
        let _ = client.write_metadata_cache_with_directive(
            &second_full_key,
            &newer_full,
            None,
            MetadataCacheDirective::Store {
                fresh_for: std::time::Duration::from_secs(300),
            },
        );
        client.flush_pending_cache_writes().await;

        let chosen = client
            .cached_full_package_metadata("fresh-pref-pkg", &crate::UpstreamRoute::NpmDirect)
            .await
            .expect("must return fresher full entry");
        assert!(
            chosen.versions.contains_key("1.1.0"),
            "must select the fresher full cache entry containing 1.1.0"
        );
    }

    #[tokio::test]
    async fn cached_full_package_metadata_ranks_by_validation_time_with_unequal_ttls() {
        let cache_dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new()
            .with_npm_registry_url("https://registry.npmjs.org")
            .with_cache_dir(Some(cache_dir.path().to_path_buf()));

        let older_long_ttl: PackageMetadata = serde_json::from_str(
            r#"{
                "name": "ttl-order-pkg",
                "dist-tags": { "latest": "1.0.0" },
                "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
                "versions": {
                    "1.0.0": {
                        "name": "ttl-order-pkg",
                        "version": "1.0.0",
                        "dist": { "tarball": "https://registry.npmjs.org/ttl-order-pkg/-/ttl-order-pkg-1.0.0.tgz" }
                    }
                }
            }"#,
        )
        .unwrap();
        let newer_short_ttl: PackageMetadata = serde_json::from_str(
            r#"{
                "name": "ttl-order-pkg",
                "dist-tags": { "latest": "1.1.0" },
                "time": {
                    "1.0.0": "2025-01-01T00:00:00.000Z",
                    "1.1.0": "2025-02-01T00:00:00.000Z"
                },
                "versions": {
                    "1.0.0": {
                        "name": "ttl-order-pkg",
                        "version": "1.0.0",
                        "dist": { "tarball": "https://registry.npmjs.org/ttl-order-pkg/-/ttl-order-pkg-1.0.0.tgz" }
                    },
                    "1.1.0": {
                        "name": "ttl-order-pkg",
                        "version": "1.1.0",
                        "dist": { "tarball": "https://registry.npmjs.org/ttl-order-pkg/-/ttl-order-pkg-1.1.0.tgz" }
                    }
                }
            }"#,
        )
        .unwrap();

        let key_a = client.npm_direct_full_metadata_cache_key("ttl-order-pkg");
        let key_b = client.npm_direct_full_resolver_metadata_cache_key("ttl-order-pkg");

        // Entry A: validated at T0 with 5m TTL (StoreUntilStale omits header.validated_at,
        // so validation time must be derived from modified - fresh_for = T0).
        let _ = client.write_metadata_cache_with_directive(
            &key_a,
            &older_long_ttl,
            None,
            MetadataCacheDirective::StoreUntilStale {
                fresh_for: std::time::Duration::from_secs(300),
            },
        );
        // Entry B: validated at T0 + 60s with 1m TTL (expiry = T0 + 120s < T0 + 300s).
        let _ = client.write_metadata_cache_with_directive(
            &key_b,
            &newer_short_ttl,
            None,
            MetadataCacheDirective::StoreUntilStale {
                fresh_for: std::time::Duration::from_secs(60),
            },
        );
        client.flush_pending_cache_writes().await;

        let t0 = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
        let path_a = client.existing_cache_path(&key_a).unwrap();
        let path_b = client.existing_cache_path(&key_b).unwrap();
        let (header_a, _) = open_metadata_cache_header(&path_a, false).unwrap();
        let (header_b, _) = open_metadata_cache_header(&path_b, false).unwrap();
        assert_eq!(header_a.validated_at, None);
        assert_eq!(header_b.validated_at, None);
        std::fs::File::options()
            .write(true)
            .open(&path_a)
            .unwrap()
            .set_modified(t0 + std::time::Duration::from_secs(300))
            .unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path_b)
            .unwrap()
            .set_modified(t0 + std::time::Duration::from_secs(120))
            .unwrap();

        let chosen = client
            .cached_full_package_metadata("ttl-order-pkg", &crate::UpstreamRoute::NpmDirect)
            .await
            .expect("must return cached full entry");
        assert!(
            chosen.versions.contains_key("1.1.0"),
            "entry validated later with a shorter TTL must outrank an older entry with a longer TTL"
        );

        // Mixed directives: Store (with explicit validated_at = T0 + 60s, 1m TTL) vs
        // StoreUntilStale (validated_at = None, modified - 5m = T0).
        let _ = client.write_metadata_cache_with_directive(
            &key_b,
            &newer_short_ttl,
            None,
            MetadataCacheDirective::Store {
                fresh_for: std::time::Duration::from_secs(60),
            },
        );
        client.flush_pending_cache_writes().await;
        let path_b = client.existing_cache_path(&key_b).unwrap();
        let (header_b_mixed, _) = open_metadata_cache_header(&path_b, false).unwrap();
        assert!(header_b_mixed.validated_at.is_some());
        let chosen_mixed = client
            .cached_full_package_metadata("ttl-order-pkg", &crate::UpstreamRoute::NpmDirect)
            .await
            .expect("must return cached full entry for mixed directives");
        assert!(
            chosen_mixed.versions.contains_key("1.1.0"),
            "fresher Store entry must outrank older StoreUntilStale entry with longer TTL"
        );
    }

    #[tokio::test]
    async fn empty_or_missing_metadata_cache_dir_skips_probes_until_entry_written() {
        let root = tempfile::tempdir().unwrap();
        let missing_dir = root.path().join("fresh-metadata-cache");
        let client = RegistryClient::new().with_cache_dir(Some(missing_dir.clone()));

        if cache_dir_avoids_inline_stat(root.path()) {
            assert!(!client.cache_dir_is_empty_or_missing());
            assert!(client.existing_cache_path("npm:alpha").is_some());
        } else {
            assert!(client.cache_dir_is_empty_or_missing());
            assert!(client.existing_cache_path("npm:alpha").is_none());

            std::fs::create_dir_all(&missing_dir).unwrap();
            assert!(client.cache_dir_is_empty_or_missing());
            assert!(client.existing_cache_path("npm:alpha").is_none());
        }

        let version_doc: VersionMetadata = serde_json::from_value(serde_json::json!({
            "name": "alpha",
            "version": "1.0.0",
            "dist": {
                "tarball": "https://registry.npmjs.org/alpha/-/alpha-1.0.0.tgz",
                "integrity": "sha512-alpha100"
            }
        }))
        .unwrap();
        let (_returned, written) = client
            .write_metadata_cache_entry_async(
                "npm:alpha",
                version_doc,
                None,
                MetadataCacheDirective::Unspecified,
                None,
            )
            .await
            .unwrap();
        assert!(written.is_some());
        client.flush_pending_cache_writes().await;

        assert!(!client.cache_dir_is_empty_or_missing());
        assert!(client.existing_cache_path("npm:alpha").is_some());
    }

    #[tokio::test]
    async fn concurrent_async_version_doc_cache_writes_flush_without_dropping_entries() {
        let dir = tempfile::tempdir().unwrap();
        let client = Arc::new(RegistryClient::new().with_cache_dir(Some(dir.path().to_path_buf())));
        let mut handles = Vec::new();
        for idx in 0..16 {
            let client = Arc::clone(&client);
            handles.push(tokio::spawn(async move {
                let key = format!("npm-direct-version:pkg-{idx}@1.0.0");
                let doc: VersionMetadata = serde_json::from_value(serde_json::json!({
                    "name": format!("pkg-{idx}"),
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("https://registry.npmjs.org/pkg-{idx}/-/pkg-{idx}-1.0.0.tgz"),
                        "integrity": format!("sha512-pkg{idx}")
                    }
                }))
                .unwrap();
                let (returned, written) = client
                    .write_metadata_cache_entry_async(
                        &key,
                        doc,
                        None,
                        MetadataCacheDirective::Unspecified,
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(returned.version, "1.0.0");
                assert!(written.is_some());
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
        client.flush_pending_cache_writes().await;
        for idx in 0..16 {
            let key = format!("npm-direct-version:pkg-{idx}@1.0.0");
            let cached: Option<(VersionMetadata, Option<String>)> =
                client.read_metadata_cache_as_async(&key).await;
            assert!(
                cached.is_some_and(|(doc, _)| doc.version == "1.0.0"),
                "expected version doc cache entry {key} to persist on disk"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unreadable_metadata_cache_dir_is_not_treated_as_empty() {
        use std::os::unix::fs::PermissionsExt as _;

        // Root ignores mode 0300 directory read restrictions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let writer_dir = tempfile::tempdir().unwrap();
        let writer_client = RegistryClient::new()
            .with_cache_dir(Some(writer_dir.path().to_path_buf()))
            .with_synchronous_cache_writes(true);
        let key = "npm:alpha-unreadable";
        let version_doc: VersionMetadata = serde_json::from_value(serde_json::json!({
            "name": "alpha-unreadable",
            "version": "1.0.0",
            "dist": {
                "tarball": "https://registry.npmjs.org/alpha-unreadable/-/alpha-unreadable-1.0.0.tgz",
                "integrity": "sha512-alpha100"
            }
        }))
        .unwrap();
        let _ = writer_client
            .write_metadata_cache_entry_async(
                key,
                version_doc,
                None,
                MetadataCacheDirective::Unspecified,
                None,
            )
            .await
            .unwrap();
        let written_path = writer_client.existing_cache_path(key).unwrap();
        let file_name = written_path.file_name().unwrap().to_owned();

        // Copy into a brand-new dir not yet recorded in `non_empty_metadata_cache_dirs`,
        // build the client, and then restrict the dir to `0o300` (execute+write without
        // read): `read_dir` fails with PermissionDenied while direct file lookups still
        // succeed.
        let unreadable_dir = tempfile::tempdir().unwrap();
        std::fs::copy(&written_path, unreadable_dir.path().join(&file_name)).unwrap();
        let reader_client =
            RegistryClient::new().with_cache_dir(Some(unreadable_dir.path().to_path_buf()));
        std::fs::set_permissions(
            unreadable_dir.path(),
            std::fs::Permissions::from_mode(0o300),
        )
        .unwrap();
        let is_empty = reader_client.cache_dir_is_empty_or_missing();
        let found = reader_client.existing_cache_path(key);

        // Restore permissions before assertions so tempdir cleanup always succeeds.
        std::fs::set_permissions(
            unreadable_dir.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();

        assert!(
            !is_empty,
            "0300 metadata cache directory must not be treated as confirmed empty"
        );
        assert!(
            found.is_some(),
            "direct file lookup must still find cached entries inside a 0300 directory"
        );
    }
}
