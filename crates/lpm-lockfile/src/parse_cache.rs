//! Reuse parsed lockfiles across reads of identical text.
//!
//! One install reads `lpm.lock` from several independent phases. Parsing and
//! validating is a pure function of the text, so a repeated read of the same
//! bytes shares the first result instead of parsing again. Entries are keyed
//! by exact length plus SHA-256 digest so raw multi-MB TOML text is not
//! retained in memory after parsing, while edited files always parse afresh.
//!
//! Disk reads via [`Lockfile::read_shared`] also consult a weak-referenced
//! `(file-stamp, libc-generation)` fast path when the file's modification and
//! status-change timestamps are strictly older than a coarse-granularity racy
//! window, avoiding redundant multi-MB file reads and SHA-256 passes on
//! unchanged lockfiles without retaining extra parsed documents.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::{Lockfile, LockfileError};

/// Distinct lockfile texts kept per process; a command reads one or two.
const CAPACITY: usize = 4;

static GLOBAL: ParseCache = ParseCache::new();

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CacheKey {
    len: usize,
    digest: [u8; 32],
    /// Recorded `libc` verifications change what an older lockfile parses to.
    libc_generation: u64,
}

impl CacheKey {
    fn new(text: &str, libc_generation: u64) -> Self {
        let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
        Self {
            len: text.len(),
            digest,
            libc_generation,
        }
    }
}

/// How many lockfile parses the process performed and avoided.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParseCacheStats {
    /// Texts parsed and validated.
    pub parses: u64,
    /// Reads answered by an earlier parse of identical text.
    pub reuses: u64,
}

/// Parse counters for this process.
pub fn parse_cache_stats() -> ParseCacheStats {
    GLOBAL.stats()
}

pub(crate) fn parse_shared(text: &str) -> Result<Arc<Lockfile>, LockfileError> {
    parse_shared_with_generation(text, crate::libc_verification::generation())
}

pub(crate) fn parse_shared_with_generation(
    text: &str,
    libc_generation: u64,
) -> Result<Arc<Lockfile>, LockfileError> {
    GLOBAL.parse(text, libc_generation, Lockfile::parse_uncached)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    len: u64,
    #[cfg(unix)]
    mtime_sec: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(windows)]
    stamp: lpm_common::WindowsFileStamp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PathCacheKey {
    stamp: FileStamp,
    libc_generation: u64,
}

struct PathEntry {
    key: PathCacheKey,
    lockfile: Weak<Lockfile>,
}

/// Racy-window guard for sub-second timestamps (ext4, APFS, NTFS).
const STAT_CACHE_RACY_WINDOW_SUBSECOND_NANOS: u128 = 1_000_000_000;

/// Racy-window guard when either timestamp has zero sub-second component,
/// covering 1-second (ext2/ext3/HFS+/NFSv3) and 2-second (FAT/exFAT) filesystems.
const STAT_CACHE_RACY_WINDOW_COARSE_NANOS: u128 = 2_100_000_000;

fn is_timestamp_past_racy_window(mtime_nanos: u128, ctime_nanos: u128, now_nanos: u128) -> bool {
    let window =
        if mtime_nanos.is_multiple_of(1_000_000_000) || ctime_nanos.is_multiple_of(1_000_000_000) {
            STAT_CACHE_RACY_WINDOW_COARSE_NANOS
        } else {
            STAT_CACHE_RACY_WINDOW_SUBSECOND_NANOS
        };
    mtime_nanos.saturating_add(window) <= now_nanos
        && ctime_nanos.saturating_add(window) <= now_nanos
}

#[cfg(unix)]
fn unix_timestamp_nanos(sec: i64, nsec: i64) -> Option<u128> {
    let sec = u128::try_from(sec).ok()?;
    let nsec = u128::try_from(nsec).ok()?;
    sec.checked_mul(1_000_000_000)?.checked_add(nsec)
}

#[cfg(unix)]
fn safe_file_stamp_from_metadata_at(
    metadata: &std::fs::Metadata,
    now_nanos: u128,
) -> Option<FileStamp> {
    use std::os::unix::fs::MetadataExt as _;

    if !metadata.is_file() || metadata.len() > crate::TOML_LOCKFILE_SIZE_CAP_BYTES {
        return None;
    }
    let mtime_nanos = unix_timestamp_nanos(metadata.mtime(), metadata.mtime_nsec())?;
    let ctime_nanos = unix_timestamp_nanos(metadata.ctime(), metadata.ctime_nsec())?;
    if !is_timestamp_past_racy_window(mtime_nanos, ctime_nanos, now_nanos) {
        return None;
    }
    Some(FileStamp {
        dev: metadata.dev(),
        ino: metadata.ino(),
        len: metadata.len(),
        mtime_sec: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        ctime_sec: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
    })
}

#[cfg(unix)]
fn safe_file_stamp_from_metadata(metadata: &std::fs::Metadata) -> Option<FileStamp> {
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_nanos();
    safe_file_stamp_from_metadata_at(metadata, now_nanos)
}

#[cfg(unix)]
fn safe_file_stamp_from_path(path: &Path) -> Option<FileStamp> {
    let metadata = std::fs::metadata(path).ok()?;
    safe_file_stamp_from_metadata(&metadata)
}

#[cfg(windows)]
fn safe_file_stamp_from_path(path: &Path) -> Option<FileStamp> {
    let stamp = lpm_common::windows_regular_file_stamp_from_path(path)?;
    if stamp.len > crate::TOML_LOCKFILE_SIZE_CAP_BYTES {
        return None;
    }
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_nanos();
    if !is_timestamp_past_racy_window(
        u128::from(stamp.mtime_ns),
        u128::from(stamp.ctime_ns),
        now_nanos,
    ) {
        return None;
    }
    Some(FileStamp { stamp })
}

#[cfg(not(any(unix, windows)))]
fn safe_file_stamp_from_path(_path: &Path) -> Option<FileStamp> {
    None
}

pub(crate) enum PathLookup {
    Hit(Arc<Lockfile>),
    Miss(Option<FileStamp>),
}

pub(crate) fn lookup_path_shared_or_stamp(path: &Path, libc_generation: u64) -> PathLookup {
    let Some(stamp) = safe_file_stamp_from_path(path) else {
        return PathLookup::Miss(None);
    };
    let key = PathCacheKey {
        stamp,
        libc_generation,
    };
    if let Some(lockfile) = GLOBAL.lookup_path(key) {
        GLOBAL.reuses.fetch_add(1, Ordering::Relaxed);
        return PathLookup::Hit(lockfile);
    }
    PathLookup::Miss(Some(stamp))
}

#[cfg(unix)]
pub(crate) fn record_path_shared_with_metadata(
    path: &Path,
    metadata: &std::fs::Metadata,
    content_len: usize,
    libc_generation: u64,
    lockfile: &Arc<Lockfile>,
) {
    if content_len as u64 != metadata.len()
        || crate::libc_verification::generation() != libc_generation
    {
        return;
    }
    let (Some(pre_stamp), Some(post_stamp)) = (
        safe_file_stamp_from_metadata(metadata),
        safe_file_stamp_from_path(path),
    ) else {
        return;
    };
    if pre_stamp != post_stamp {
        return;
    }
    let key = PathCacheKey {
        stamp: post_stamp,
        libc_generation,
    };
    GLOBAL.insert_path(key, lockfile);
}

#[cfg(not(unix))]
pub(crate) fn record_path_shared_from_path(
    path: &Path,
    before: Option<FileStamp>,
    libc_generation: u64,
    lockfile: &Arc<Lockfile>,
) {
    if crate::libc_verification::generation() != libc_generation {
        return;
    }
    let (Some(before), Some(after)) = (before, safe_file_stamp_from_path(path)) else {
        return;
    };
    if before == after {
        let key = PathCacheKey {
            stamp: after,
            libc_generation,
        };
        GLOBAL.insert_path(key, lockfile);
    }
}

struct Entry {
    key: CacheKey,
    lockfile: Arc<Lockfile>,
}

struct InFlightParse {
    state: Mutex<InFlightState>,
    ready: Condvar,
    #[cfg(test)]
    waiters: std::sync::atomic::AtomicUsize,
}

enum InFlightState {
    Pending,
    Done(Result<Arc<Lockfile>, LockfileError>),
    Aborted,
}

struct InFlightGuard<'a> {
    cache: &'a ParseCache,
    key: CacheKey,
    flight: Arc<InFlightParse>,
    result: Option<Result<Arc<Lockfile>, LockfileError>>,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        {
            let mut in_flight = self
                .cache
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(in_flight) = in_flight.as_mut() {
                in_flight.remove(&self.key);
            }
        }
        let mut state = self
            .flight
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *state = match self.result.take() {
            Some(result) => InFlightState::Done(result),
            None => InFlightState::Aborted,
        };
        self.flight.ready.notify_all();
    }
}

struct ParseCache {
    /// Most recently used first.
    entries: Mutex<Vec<Entry>>,
    path_entries: Mutex<Vec<PathEntry>>,
    in_flight: Mutex<Option<HashMap<CacheKey, Arc<InFlightParse>>>>,
    parses: AtomicU64,
    reuses: AtomicU64,
}

impl ParseCache {
    const fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            path_entries: Mutex::new(Vec::new()),
            in_flight: Mutex::new(None),
            parses: AtomicU64::new(0),
            reuses: AtomicU64::new(0),
        }
    }

    fn parse(
        &self,
        text: &str,
        libc_generation: u64,
        parse: impl FnOnce(&str) -> Result<Lockfile, LockfileError>,
    ) -> Result<Arc<Lockfile>, LockfileError> {
        let key = CacheKey::new(text, libc_generation);
        loop {
            if let Some(lockfile) = self.lookup(key) {
                self.reuses.fetch_add(1, Ordering::Relaxed);
                return Ok(lockfile);
            }
            let existing_flight = {
                let mut map_slot = self
                    .in_flight
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let map = map_slot.get_or_insert_with(HashMap::new);
                if let Some(flight) = map.get(&key) {
                    Err(Arc::clone(flight))
                } else {
                    let flight = Arc::new(InFlightParse {
                        state: Mutex::new(InFlightState::Pending),
                        ready: Condvar::new(),
                        #[cfg(test)]
                        waiters: std::sync::atomic::AtomicUsize::new(0),
                    });
                    map.insert(key, Arc::clone(&flight));
                    Ok(flight)
                }
            };
            match existing_flight {
                Ok(flight) => {
                    let mut guard = InFlightGuard {
                        cache: self,
                        key,
                        flight,
                        result: None,
                    };
                    // Re-check LRU cache in case a peer finished between lookup and flight insert.
                    if let Some(lockfile) = self.lookup(key) {
                        guard.result = Some(Ok(Arc::clone(&lockfile)));
                        self.reuses.fetch_add(1, Ordering::Relaxed);
                        return Ok(lockfile);
                    }
                    match parse(text) {
                        Ok(parsed) => {
                            let lockfile = Arc::new(parsed);
                            self.parses.fetch_add(1, Ordering::Relaxed);
                            self.insert(key, &lockfile);
                            guard.result = Some(Ok(Arc::clone(&lockfile)));
                            return Ok(lockfile);
                        }
                        Err(error) => {
                            guard.result = Some(Err(error.clone()));
                            return Err(error);
                        }
                    }
                }
                Err(flight) => {
                    let mut state = flight.state.lock().unwrap_or_else(PoisonError::into_inner);
                    #[cfg(test)]
                    let mut counted_waiter = false;
                    loop {
                        match &*state {
                            InFlightState::Pending => {
                                #[cfg(test)]
                                if !counted_waiter {
                                    flight.waiters.fetch_add(1, Ordering::SeqCst);
                                    counted_waiter = true;
                                }
                                state = flight
                                    .ready
                                    .wait(state)
                                    .unwrap_or_else(PoisonError::into_inner);
                            }
                            InFlightState::Done(Ok(lockfile)) => {
                                self.reuses.fetch_add(1, Ordering::Relaxed);
                                return Ok(Arc::clone(lockfile));
                            }
                            InFlightState::Done(Err(error)) => {
                                return Err(error.clone());
                            }
                            InFlightState::Aborted => break,
                        }
                    }
                }
            }
        }
    }

    fn lookup(&self, key: CacheKey) -> Option<Arc<Lockfile>> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let index = entries.iter().position(|entry| entry.key == key)?;
        let entry = entries.remove(index);
        let lockfile = Arc::clone(&entry.lockfile);
        entries.insert(0, entry);
        Some(lockfile)
    }

    fn insert(&self, key: CacheKey, lockfile: &Arc<Lockfile>) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.iter().any(|entry| entry.key == key) {
            return;
        }
        entries.insert(
            0,
            Entry {
                key,
                lockfile: Arc::clone(lockfile),
            },
        );
        entries.truncate(CAPACITY);
    }

    fn lookup_path(&self, key: PathCacheKey) -> Option<Arc<Lockfile>> {
        let mut entries = self
            .path_entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let index = entries.iter().position(|entry| entry.key == key)?;
        let entry = entries.remove(index);
        let lockfile = entry.lockfile.upgrade()?;
        entries.insert(0, entry);
        Some(lockfile)
    }

    fn insert_path(&self, key: PathCacheKey, lockfile: &Arc<Lockfile>) {
        let mut entries = self
            .path_entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        entries.retain(|entry| entry.lockfile.strong_count() > 0 && entry.key != key);
        entries.insert(
            0,
            PathEntry {
                key,
                lockfile: Arc::downgrade(lockfile),
            },
        );
        entries.truncate(CAPACITY);
    }

    fn stats(&self) -> ParseCacheStats {
        ParseCacheStats {
            parses: self.parses.load(Ordering::Relaxed),
            reuses: self.reuses.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn lockfile_text(version: &str) -> String {
        let mut lockfile = Lockfile::new();
        lockfile.metadata.lockfile_version = crate::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;
        lockfile.add_package(crate::LockedPackage {
            name: "left-pad".to_string(),
            version: version.to_string(),
            ..crate::LockedPackage::default()
        });
        lockfile.to_toml().unwrap()
    }

    fn counting_parse(
        calls: &Cell<usize>,
    ) -> impl Fn(&str) -> Result<Lockfile, LockfileError> + '_ {
        |text| {
            calls.set(calls.get() + 1);
            Lockfile::parse_uncached(text)
        }
    }

    #[test]
    fn identical_text_shares_the_first_parse() {
        let cache = ParseCache::new();
        let calls = Cell::new(0);
        let first = cache
            .parse(&lockfile_text("1.0.0"), 0, counting_parse(&calls))
            .unwrap();
        let second = cache
            .parse(&lockfile_text("1.0.0"), 0, counting_parse(&calls))
            .unwrap();

        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(calls.get(), 1);
        assert_eq!(
            cache.stats(),
            ParseCacheStats {
                parses: 1,
                reuses: 1
            }
        );
    }

    #[test]
    fn edited_text_is_parsed_again() {
        let cache = ParseCache::new();
        let calls = Cell::new(0);

        let first = cache
            .parse(&lockfile_text("1.0.0"), 0, counting_parse(&calls))
            .unwrap();
        let edited = cache
            .parse(&lockfile_text("1.0.1"), 0, counting_parse(&calls))
            .unwrap();

        assert_eq!(calls.get(), 2);
        assert_eq!(first.packages[0].version, "1.0.0");
        assert_eq!(edited.packages[0].version, "1.0.1");
    }

    #[test]
    fn failed_parses_are_not_kept() {
        let cache = ParseCache::new();
        let calls = Cell::new(0);

        for _ in 0..2 {
            assert!(
                cache
                    .parse("packages = [", 0, counting_parse(&calls))
                    .is_err()
            );
        }

        assert_eq!(calls.get(), 2);
        assert_eq!(cache.stats(), ParseCacheStats::default());
    }

    #[test]
    fn least_recently_used_text_is_evicted_beyond_capacity() {
        let cache = ParseCache::new();
        let calls = Cell::new(0);
        let texts: Vec<_> = (0..=CAPACITY)
            .map(|patch| lockfile_text(&format!("1.0.{patch}")))
            .collect();
        for text in &texts[..CAPACITY] {
            cache.parse(text, 0, counting_parse(&calls)).unwrap();
        }
        cache.parse(&texts[0], 0, counting_parse(&calls)).unwrap();
        cache
            .parse(&texts[CAPACITY], 0, counting_parse(&calls))
            .unwrap();
        assert_eq!(calls.get(), CAPACITY + 1);

        cache.parse(&texts[0], 0, counting_parse(&calls)).unwrap();
        assert_eq!(calls.get(), CAPACITY + 1, "recently used text was evicted");
        cache.parse(&texts[1], 0, counting_parse(&calls)).unwrap();
        assert_eq!(calls.get(), CAPACITY + 2, "oldest text was kept");
    }

    #[test]
    fn concurrent_identical_misses_coalesce_into_a_single_parse() {
        use std::sync::Barrier;
        use std::sync::atomic::AtomicUsize;

        let cache = Arc::new(ParseCache::new());
        let text = Arc::new(lockfile_text("2.0.0"));
        let barrier = Arc::new(Barrier::new(4));
        let parse_calls = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(4);
        for _ in 0..4 {
            let cache = Arc::clone(&cache);
            let text = Arc::clone(&text);
            let barrier = Arc::clone(&barrier);
            let parse_calls = Arc::clone(&parse_calls);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                cache
                    .parse(&text, 0, |input| {
                        parse_calls.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(25));
                        Lockfile::parse_uncached(input)
                    })
                    .unwrap()
            }));
        }

        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();

        assert_eq!(parse_calls.load(Ordering::SeqCst), 1);
        for result in &results[1..] {
            assert!(Arc::ptr_eq(&results[0], result));
        }
        assert_eq!(
            cache.stats(),
            ParseCacheStats {
                parses: 1,
                reuses: 3,
            }
        );
    }

    #[test]
    fn concurrent_corrupt_lockfile_reads_share_one_failure_and_do_not_cache_errors() {
        use std::sync::atomic::AtomicUsize;

        let cache = Arc::new(ParseCache::new());
        let corrupt = Arc::new("not valid toml === [[[".to_string());
        let key = CacheKey::new(&corrupt, 0);
        let parse_calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);

        let leader = {
            let cache = Arc::clone(&cache);
            let corrupt = Arc::clone(&corrupt);
            let parse_calls = Arc::clone(&parse_calls);
            std::thread::spawn(move || {
                cache.parse(&corrupt, 0, |input| {
                    parse_calls.fetch_add(1, Ordering::SeqCst);
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Lockfile::parse_uncached(input)
                })
            })
        };

        // Ensure the leader holds the `in_flight` slot before spawning followers.
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("leader must enter parse");

        let mut followers = Vec::with_capacity(3);
        for _ in 0..3 {
            let cache = Arc::clone(&cache);
            let corrupt = Arc::clone(&corrupt);
            let parse_calls = Arc::clone(&parse_calls);
            followers.push(std::thread::spawn(move || {
                cache.parse(&corrupt, 0, |input| {
                    parse_calls.fetch_add(1, Ordering::SeqCst);
                    Lockfile::parse_uncached(input)
                })
            }));
        }

        // Deterministically wait until all 3 followers are parked on the leader's Condvar.
        let flight = {
            let map = cache.in_flight.lock().unwrap();
            Arc::clone(map.as_ref().unwrap().get(&key).unwrap())
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while flight.waiters.load(Ordering::SeqCst) < 3 {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for followers to park on in-flight parse"
            );
            std::thread::yield_now();
        }
        release_tx.send(()).unwrap();

        assert!(leader.join().unwrap().is_err());
        for handle in followers {
            assert!(
                handle.join().unwrap().is_err(),
                "every concurrent reader of corrupt text must receive the parse error"
            );
        }
        assert_eq!(
            parse_calls.load(Ordering::SeqCst),
            1,
            "concurrent waiters on the same corrupt text must share a single parse failure"
        );

        // Retrying the exact same corrupt text must re-parse (errors are never cached).
        let retry = cache.parse(&corrupt, 0, |input| {
            parse_calls.fetch_add(1, Ordering::SeqCst);
            Lockfile::parse_uncached(input)
        });
        assert!(retry.is_err());
        assert_eq!(
            parse_calls.load(Ordering::SeqCst),
            2,
            "parse errors must not be cached for subsequent calls"
        );

        let valid = lockfile_text("3.0.0");
        assert!(cache.parse(&valid, 0, Lockfile::parse_uncached).is_ok());
    }

    #[test]
    fn racy_window_requires_over_two_seconds_for_coarse_timestamps_and_one_second_for_subsecond() {
        let sec = 1_000_000_000u128;
        // Whole-second timestamps (nsec == 0): 300ms and 2.0s are still racy; 2.1s is safe.
        assert!(!is_timestamp_past_racy_window(
            10 * sec,
            10 * sec,
            10 * sec + 300_000_000
        ));
        assert!(!is_timestamp_past_racy_window(10 * sec, 10 * sec, 12 * sec));
        assert!(is_timestamp_past_racy_window(
            10 * sec,
            10 * sec,
            12 * sec + 100_000_000
        ));
        // Mixed: one coarse timestamp triggers the coarse window.
        assert!(!is_timestamp_past_racy_window(
            10 * sec + 123,
            10 * sec,
            11 * sec + 500_000_000
        ));
        // Sub-second timestamps: 999ms is racy; 1.0s is safe.
        assert!(!is_timestamp_past_racy_window(
            10 * sec + 5,
            10 * sec + 5,
            10 * sec + 999_999_999
        ));
        assert!(is_timestamp_past_racy_window(
            10 * sec + 5,
            10 * sec + 5,
            11 * sec + 5
        ));
    }

    #[test]
    fn freshly_written_lockfile_bypasses_stat_cache_until_past_racy_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.lock");
        let first_text = lockfile_text("1.0.0");
        let second_text = lockfile_text("2.0.0");
        assert_eq!(first_text.len(), second_text.len());
        std::fs::write(&path, &first_text).unwrap();

        let first = Lockfile::read_shared(&path).unwrap();
        assert_eq!(first.packages[0].version, "1.0.0");

        // Same-length immediate in-place overwrite must never return a stale stat-cached copy.
        std::fs::write(&path, &second_text).unwrap();
        let second = Lockfile::read_shared(&path).unwrap();
        assert_eq!(second.packages[0].version, "2.0.0");
        assert!(!Arc::ptr_eq(&first, &second));
    }

    #[cfg(unix)]
    #[test]
    fn path_cache_respects_libc_generation_and_weak_eviction_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.lock");
        let text_a = lockfile_text("4.0.0");
        std::fs::write(&path, &text_a).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let now_far_future = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            + 10_000_000_000;
        let stamp = safe_file_stamp_from_metadata_at(&metadata, now_far_future)
            .expect("aged stamp should be cacheable");

        let cache = ParseCache::new();
        let parsed = cache.parse(&text_a, 7, Lockfile::parse_uncached).unwrap();
        let key_g7 = PathCacheKey {
            stamp,
            libc_generation: 7,
        };
        let key_g8 = PathCacheKey {
            stamp,
            libc_generation: 8,
        };
        cache.insert_path(key_g7, &parsed);
        assert!(Arc::ptr_eq(&cache.lookup_path(key_g7).unwrap(), &parsed));
        assert!(
            cache.lookup_path(key_g8).is_none(),
            "advancing libc_generation must invalidate path cache entries"
        );

        // Evicting from the strong content cache must allow the Weak path entry to drop.
        let weak = Arc::downgrade(&parsed);
        drop(parsed);
        for version in ["5.0.0", "6.0.0", "7.0.0", "8.0.0"] {
            cache
                .parse(&lockfile_text(version), 7, Lockfile::parse_uncached)
                .unwrap();
        }
        assert!(
            weak.upgrade().is_none(),
            "path cache must not retain strong references past content cache eviction"
        );
        assert!(cache.lookup_path(key_g7).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn read_shared_does_not_cache_parse_errors_and_follows_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.lock");
        let link = dir.path().join("lpm.lock");
        std::fs::write(&target, "not valid toml = [[[").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(Lockfile::read_shared(&link).is_err());
        std::fs::write(&target, lockfile_text("9.0.0")).unwrap();
        let ok = Lockfile::read_shared(&link).unwrap();
        assert_eq!(ok.packages[0].version, "9.0.0");
    }
}
