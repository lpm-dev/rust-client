//! Process-wide registry of active secret-masking pattern sets.
//!
//! Unprotected projects register nothing and pay only a single atomic load on
//! every output sink. Protected runs register an [`Arc<PatternSet>`] via an
//! RAII [`ActiveMaskGuard`] (or pin it into an outer [`ActiveMaskSession`]) so
//! panic hooks, error printers, task-cache replay, dev dashboard events,
//! inspector captures, tool JSON, and MCP stderr tails mask active secrets
//! without threading handles everywhere.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, PoisonError, RwLock, TryLockError};

use super::{Masker, PatternSet, Release, mask_bytes_cow, mask_str, matches_any};

struct ActiveRegistry {
    entries: Vec<(u64, Arc<PatternSet>)>,
    sessions: Vec<(u64, Vec<Arc<PatternSet>>)>,
    snapshot: Arc<Vec<Arc<PatternSet>>>,
    merged: Arc<PatternSet>,
}

impl ActiveRegistry {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            sessions: Vec::new(),
            snapshot: Arc::new(Vec::new()),
            merged: Arc::clone(&EMPTY_PATTERN_SET),
        }
    }

    fn same_pattern_set(a: &Arc<PatternSet>, b: &Arc<PatternSet>) -> bool {
        Arc::ptr_eq(a, b) || a.content_fingerprint() == b.content_fingerprint()
    }

    fn rebuild_snapshot(&mut self) {
        let mut sets: Vec<Arc<PatternSet>> = Vec::with_capacity(
            self.entries.len() + self.sessions.iter().map(|(_, s)| s.len()).sum::<usize>(),
        );
        for (_, set) in &self.entries {
            if !set.is_empty()
                && !sets
                    .iter()
                    .any(|existing| Self::same_pattern_set(existing, set))
            {
                sets.push(Arc::clone(set));
            }
        }
        for (_, session_sets) in &self.sessions {
            for set in session_sets {
                if !set.is_empty()
                    && !sets
                        .iter()
                        .any(|existing| Self::same_pattern_set(existing, set))
                {
                    sets.push(Arc::clone(set));
                }
            }
        }
        self.merged = match sets.len() {
            0 => Arc::clone(&EMPTY_PATTERN_SET),
            1 => Arc::clone(&sets[0]),
            _ => PatternSet::merge(&sets),
        };
        ACTIVE_COUNT.store(sets.len(), Ordering::Release);
        self.snapshot = Arc::new(sets);
    }
}

static ACTIVE_COUNT: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_REGISTRY: LazyLock<RwLock<ActiveRegistry>> =
    LazyLock::new(|| RwLock::new(ActiveRegistry::new()));
static NEXT_GUARD_ID: AtomicU64 = AtomicU64::new(1);
static EMPTY_SNAPSHOT: LazyLock<Arc<Vec<Arc<PatternSet>>>> = LazyLock::new(|| Arc::new(Vec::new()));
static EMPTY_PATTERN_SET: LazyLock<Arc<PatternSet>> = LazyLock::new(|| PatternSet::build(&[]));

/// Replacement emitted if a panic occurs while the active-pattern registry's
/// write lock is held on the same thread (fail-closed rather than leaking raw
/// panic payloads).
pub const LOCKED_MASKER_FALLBACK: &str =
    "[hidden: output suppressed while secret masker was locked]";

/// RAII handle that unregisters a pattern set from the process-wide registry on
/// drop.
pub struct ActiveMaskGuard {
    id: u64,
}

impl ActiveMaskGuard {
    /// An inactive guard that performs no registration and no work on drop.
    #[inline]
    pub const fn inactive() -> Self {
        Self { id: 0 }
    }

    /// Whether this guard currently holds an active non-empty pattern set.
    #[inline]
    pub const fn is_active(&self) -> bool {
        self.id != 0
    }
}

impl Drop for ActiveMaskGuard {
    fn drop(&mut self) {
        if self.id == 0 {
            return;
        }
        let mut reg = ACTIVE_REGISTRY
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let before = reg.entries.len();
        reg.entries.retain(|(entry_id, _)| *entry_id != self.id);
        if reg.entries.len() != before {
            reg.rebuild_snapshot();
        }
    }
}

/// Scoped session that retains pattern sets activated via
/// [`activate_for_session`] until the session itself drops.
///
/// The CLI enters one session at process entry so patterns loaded inside inner
/// runners stay active after `?` unwinds through outer error printers, JSON
/// envelope formatters, parallel failure summaries, and shutdown drains, while
/// unit tests without an active session keep strict guard-scoped lifetimes.
pub struct ActiveMaskSession {
    id: u64,
}

impl ActiveMaskSession {
    /// Starts a new session scope on the process-wide registry.
    pub fn enter() -> Self {
        let id = NEXT_GUARD_ID.fetch_add(1, Ordering::Relaxed);
        let mut reg = ACTIVE_REGISTRY
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        reg.sessions.push((id, Vec::new()));
        Self { id }
    }
}

impl Drop for ActiveMaskSession {
    fn drop(&mut self) {
        let mut reg = ACTIVE_REGISTRY
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let before = reg.sessions.len();
        reg.sessions
            .retain(|(session_id, _)| *session_id != self.id);
        if reg.sessions.len() != before {
            reg.rebuild_snapshot();
        }
    }
}

/// Fast-path predicate: returns `false` with one atomic load and zero locks
/// when no non-empty pattern sets are active.
#[inline]
pub fn has_active_patterns() -> bool {
    ACTIVE_COUNT.load(Ordering::Acquire) != 0
}

/// Registers `patterns` as active strictly until the returned guard is dropped.
///
/// Empty pattern sets are a zero-cost no-op so unprotected projects never
/// touch the registry lock or flip [`has_active_patterns`].
pub fn register_active_patterns(patterns: Arc<PatternSet>) -> ActiveMaskGuard {
    if patterns.is_empty() {
        return ActiveMaskGuard::inactive();
    }
    let id = NEXT_GUARD_ID.fetch_add(1, Ordering::Relaxed);
    let mut reg = ACTIVE_REGISTRY
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    reg.entries.push((id, patterns));
    reg.rebuild_snapshot();
    ActiveMaskGuard { id }
}

/// Activates `patterns` for the current [`ActiveMaskSession`] if one is open,
/// otherwise registers a strictly guard-scoped [`ActiveMaskGuard`].
///
/// When a session is active, `patterns` remain active until the session drops
/// (even after inner runner functions return `Err`), and the returned guard is
/// inactive so dropping it early does not tear down masking before outer error
/// printers or shutdown drains run.
pub fn activate_for_session(patterns: Arc<PatternSet>) -> ActiveMaskGuard {
    if patterns.is_empty() {
        return ActiveMaskGuard::inactive();
    }
    let mut reg = ACTIVE_REGISTRY
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some((_, session_sets)) = reg.sessions.last_mut() {
        if !session_sets
            .iter()
            .any(|existing| ActiveRegistry::same_pattern_set(existing, &patterns))
        {
            session_sets.push(patterns);
            reg.rebuild_snapshot();
        }
        return ActiveMaskGuard::inactive();
    }
    let id = NEXT_GUARD_ID.fetch_add(1, Ordering::Relaxed);
    reg.entries.push((id, patterns));
    reg.rebuild_snapshot();
    ActiveMaskGuard { id }
}

/// Returns a cheap, pre-deduplicated immutable snapshot of all currently active
/// pattern sets (one `Arc::clone`, zero `Vec` allocations).
#[inline]
pub fn active_pattern_snapshot() -> Arc<Vec<Arc<PatternSet>>> {
    if !has_active_patterns() {
        return Arc::clone(&EMPTY_SNAPSHOT);
    }
    let reg = ACTIVE_REGISTRY
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    Arc::clone(&reg.snapshot)
}

/// Non-blocking snapshot for panic hooks: returns `None` if the registry write
/// lock is currently held (so callers fail closed to [`LOCKED_MASKER_FALLBACK`]).
pub fn try_active_pattern_snapshot() -> Option<Arc<Vec<Arc<PatternSet>>>> {
    if !has_active_patterns() {
        return Some(Arc::clone(&EMPTY_SNAPSHOT));
    }
    match ACTIVE_REGISTRY.try_read() {
        Ok(reg) => Some(Arc::clone(&reg.snapshot)),
        Err(TryLockError::Poisoned(poisoned)) => Some(Arc::clone(&poisoned.into_inner().snapshot)),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// Returns the single unified [`PatternSet`] covering all currently active
/// registrations (one `Arc::clone`, zero rebuild on read).
#[inline]
pub fn active_merged_pattern_set() -> Arc<PatternSet> {
    if !has_active_patterns() {
        return Arc::clone(&EMPTY_PATTERN_SET);
    }
    let reg = ACTIVE_REGISTRY
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    Arc::clone(&reg.merged)
}

/// Non-blocking merged snapshot for panic hooks: returns `None` if the
/// registry write lock is currently held.
pub fn try_active_merged_pattern_set() -> Option<Arc<PatternSet>> {
    if !has_active_patterns() {
        return Some(Arc::clone(&EMPTY_PATTERN_SET));
    }
    match ACTIVE_REGISTRY.try_read() {
        Ok(reg) => Some(Arc::clone(&reg.merged)),
        Err(TryLockError::Poisoned(poisoned)) => Some(Arc::clone(&poisoned.into_inner().merged)),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// Clones the currently registered non-empty pattern sets, deduplicated by
/// pointer identity.
pub fn active_pattern_sets() -> Vec<Arc<PatternSet>> {
    let snapshot = active_pattern_snapshot();
    (*snapshot).clone()
}

/// Applies `sets` to `input` using a single unified automaton, borrowing with
/// zero heap allocations when `sets.len() <= 1` and nothing matches.
///
/// Callers masking multiple fields should pre-merge once (via
/// [`active_merged_pattern_set`] or [`collect_effective_pattern_sets`], which
/// returns at most one merged set) so no automaton is rebuilt per field.
pub fn apply_pattern_sets_bytes<'a>(sets: &[Arc<PatternSet>], input: &'a [u8]) -> Cow<'a, [u8]> {
    if sets.is_empty() || input.is_empty() {
        return Cow::Borrowed(input);
    }
    if sets.len() == 1 {
        return mask_bytes_cow(&sets[0], input);
    }
    let merged = PatternSet::merge(sets);
    mask_bytes_cow(&merged, input)
}

/// Applies `sets` to `input` using a single unified automaton, borrowing with
/// zero heap allocations when `sets.len() <= 1` and nothing matches.
///
/// Callers masking multiple fields should pre-merge once (via
/// [`active_merged_pattern_set`] or [`collect_effective_pattern_sets`], which
/// returns at most one merged set) so no automaton is rebuilt per field.
pub fn apply_pattern_sets_str<'a>(sets: &[Arc<PatternSet>], input: &'a str) -> Cow<'a, str> {
    if sets.is_empty() || input.is_empty() {
        return Cow::Borrowed(input);
    }
    if sets.len() == 1 {
        return mask_str(&sets[0], input);
    }
    let merged = PatternSet::merge(sets);
    mask_str(&merged, input)
}

/// Masks `input` against all currently active pattern sets, borrowing on the
/// fast path or when nothing matches.
#[inline]
pub fn mask_active_bytes<'a>(input: &'a [u8]) -> Cow<'a, [u8]> {
    if input.is_empty() || !has_active_patterns() {
        return Cow::Borrowed(input);
    }
    let merged = active_merged_pattern_set();
    mask_bytes_cow(&merged, input)
}

/// Masks `input` against all currently active pattern sets, borrowing on the
/// fast path or when nothing matches.
#[inline]
pub fn mask_active_str<'a>(input: &'a str) -> Cow<'a, str> {
    if input.is_empty() || !has_active_patterns() {
        return Cow::Borrowed(input);
    }
    let merged = active_merged_pattern_set();
    mask_str(&merged, input)
}

/// Masks an owned `String` in place, returning the original allocation
/// untouched when no patterns are active or nothing matches.
#[inline]
pub fn mask_active_string(input: String) -> String {
    if input.is_empty() || !has_active_patterns() {
        return input;
    }
    match mask_active_str(&input) {
        Cow::Borrowed(_) => input,
        Cow::Owned(masked) => masked,
    }
}

/// Zero-allocation check for whether `input` matches any currently active
/// pattern set.
#[inline]
pub fn matches_any_active(input: &[u8]) -> bool {
    if input.is_empty() || !has_active_patterns() {
        return false;
    }
    let merged = active_merged_pattern_set();
    matches_any(&merged, input)
}

/// Panic-safe masking for panic hooks: never blocks on the registry lock and
/// fails closed to [`LOCKED_MASKER_FALLBACK`] if the write lock is currently
/// held.
pub fn mask_active_str_panic_safe<'a>(input: &'a str) -> Cow<'a, str> {
    if input.is_empty() || !has_active_patterns() {
        return Cow::Borrowed(input);
    }
    let Some(merged) = try_active_merged_pattern_set() else {
        return Cow::Borrowed(LOCKED_MASKER_FALLBACK);
    };
    mask_str(&merged, input)
}

fn effective_pattern_set(extra: Option<&Arc<PatternSet>>) -> Option<Arc<PatternSet>> {
    let extra = extra.filter(|p| !p.is_empty());
    let has_active = has_active_patterns();
    if extra.is_none() && !has_active {
        return None;
    }
    if !has_active {
        return extra.cloned();
    }
    let reg = ACTIVE_REGISTRY
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    if reg.merged.is_empty() {
        return extra.cloned();
    }
    match extra {
        None => Some(Arc::clone(&reg.merged)),
        Some(e) => {
            if ActiveRegistry::same_pattern_set(e, &reg.merged)
                || reg
                    .snapshot
                    .iter()
                    .any(|s| ActiveRegistry::same_pattern_set(e, s))
            {
                Some(Arc::clone(&reg.merged))
            } else {
                let merged = Arc::clone(&reg.merged);
                drop(reg);
                Some(PatternSet::merge(&[Arc::clone(e), merged]))
            }
        }
    }
}

/// Collects `extra` plus all globally active patterns into a single pre-merged
/// [`PatternSet`] (0 or 1 element), so downstream per-field calls to
/// [`apply_pattern_sets_str`] / [`apply_pattern_sets_bytes`] never recompile
/// the automaton per field.
pub fn collect_effective_pattern_sets(extra: Option<&Arc<PatternSet>>) -> Vec<Arc<PatternSet>> {
    effective_pattern_set(extra).into_iter().collect()
}

/// Masks `input` with an optional caller-owned pattern set plus all globally
/// active pattern sets using a single unified automaton.
pub fn mask_bytes_with_active<'a>(
    extra: Option<&Arc<PatternSet>>,
    input: &'a [u8],
) -> Cow<'a, [u8]> {
    if input.is_empty() {
        return Cow::Borrowed(input);
    }
    let Some(merged) = effective_pattern_set(extra) else {
        return Cow::Borrowed(input);
    };
    mask_bytes_cow(&merged, input)
}

/// Masks `input` with an optional caller-owned pattern set plus all globally
/// active pattern sets using a single unified automaton.
pub fn mask_str_with_active<'a>(extra: Option<&Arc<PatternSet>>, input: &'a str) -> Cow<'a, str> {
    if input.is_empty() {
        return Cow::Borrowed(input);
    }
    let Some(merged) = effective_pattern_set(extra) else {
        return Cow::Borrowed(input);
    };
    mask_str(&merged, input)
}

/// Masks every string leaf, matching JSON number, and matching object key
/// inside an untrusted JSON value using all currently active pattern sets,
/// preserving valid JSON syntax.
#[inline]
pub fn mask_json_value(value: &mut serde_json::Value) {
    mask_json_value_inner(None, value, true);
}

/// Masks every string leaf and matching JSON number inside an LPM-authored
/// JSON envelope while preserving contract object keys.
#[inline]
pub fn mask_json_values_only(value: &mut serde_json::Value) {
    mask_json_value_inner(None, value, false);
}

/// Like [`mask_json_value`], also applying an optional caller-owned pattern set.
pub fn mask_json_value_with(extra: Option<&Arc<PatternSet>>, value: &mut serde_json::Value) {
    mask_json_value_inner(extra, value, true);
}

/// Like [`mask_json_values_only`], also applying an optional caller-owned
/// pattern set.
pub fn mask_json_values_only_with(extra: Option<&Arc<PatternSet>>, value: &mut serde_json::Value) {
    mask_json_value_inner(extra, value, false);
}

fn mask_json_value_inner(
    extra: Option<&Arc<PatternSet>>,
    value: &mut serde_json::Value,
    mask_keys: bool,
) {
    let Some(merged) = effective_pattern_set(extra) else {
        return;
    };

    struct StackStr<const N: usize> {
        buf: [u8; N],
        len: usize,
    }
    impl<const N: usize> StackStr<N> {
        fn new() -> Self {
            Self {
                buf: [0u8; N],
                len: 0,
            }
        }
        fn as_str(&self) -> &str {
            std::str::from_utf8(&self.buf[..self.len]).expect("JSON number formatting is ASCII")
        }
    }
    impl<const N: usize> std::fmt::Write for StackStr<N> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            let bytes = s.as_bytes();
            if self.len + bytes.len() > N {
                return Err(std::fmt::Error);
            }
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            Ok(())
        }
    }

    let mut stack: Vec<&mut serde_json::Value> = vec![value];
    while let Some(node) = stack.pop() {
        match node {
            serde_json::Value::String(text) => {
                if let Cow::Owned(masked) = mask_str(&merged, text) {
                    *text = masked;
                }
            }
            serde_json::Value::Number(num) => {
                use std::fmt::Write as _;
                let mut buf = StackStr::<64>::new();
                if write!(buf, "{num}").is_ok() {
                    let rendered = buf.as_str();
                    if rendered.len() >= super::MIN_PATTERN_BYTES
                        && let Cow::Owned(masked) = mask_str(&merged, rendered)
                    {
                        *node = serde_json::Value::String(masked);
                    }
                } else {
                    let rendered = num.to_string();
                    if let Cow::Owned(masked) = mask_str(&merged, &rendered) {
                        *node = serde_json::Value::String(masked);
                    }
                }
            }
            serde_json::Value::Array(items) => {
                stack.extend(items.iter_mut());
            }
            serde_json::Value::Object(map) => {
                if mask_keys {
                    let mut changed_keys: Vec<(String, String)> = Vec::new();
                    for key in map.keys() {
                        if let Cow::Owned(masked) = mask_str(&merged, key) {
                            changed_keys.push((key.clone(), masked));
                        }
                    }
                    if !changed_keys.is_empty() {
                        for (old_key, new_key) in changed_keys {
                            if let Some(val) = map.remove(&old_key) {
                                map.insert(new_key, val);
                            }
                        }
                    }
                }
                stack.extend(map.values_mut());
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) => {}
        }
    }
}

/// Stateful streaming masker backed by a single unified automaton over the
/// captured snapshot of active pattern sets.
///
/// Using one merged automaton avoids chained-masker idle-release leaks and
/// registration-order dependence when multiple pattern sets are active.
pub struct ActiveStreamMasker {
    masker: Option<Masker>,
}

impl ActiveStreamMasker {
    /// Captures the currently active pattern snapshot for a stream.
    pub fn capture_active() -> Self {
        Self::from_pattern_set(active_merged_pattern_set())
    }

    /// Captures the currently active pattern snapshot with an explicit initial
    /// buffer capacity.
    pub fn capture_active_with_capacity(capacity: usize) -> Self {
        Self::from_pattern_set_with_capacity(active_merged_pattern_set(), capacity)
    }

    /// Builds a streaming masker from a single unified [`PatternSet`].
    pub fn from_pattern_set(set: Arc<PatternSet>) -> Self {
        let masker = (!set.is_empty()).then(|| Masker::new(set));
        Self { masker }
    }

    /// Builds a streaming masker from a single unified [`PatternSet`] with an
    /// explicit initial buffer capacity.
    pub fn from_pattern_set_with_capacity(set: Arc<PatternSet>, capacity: usize) -> Self {
        let masker = (!set.is_empty()).then(|| Masker::with_capacity(set, capacity));
        Self { masker }
    }

    /// Builds a streaming masker from a pre-captured slice of pattern sets
    /// (merging them into one unified automaton when multiple sets are present).
    pub fn from_snapshot(sets: &[Arc<PatternSet>]) -> Self {
        Self::from_pattern_set(PatternSet::merge(sets))
    }

    /// Builds a streaming masker from a pre-captured slice of pattern sets with
    /// an explicit initial buffer capacity.
    pub fn from_snapshot_with_capacity(sets: &[Arc<PatternSet>], capacity: usize) -> Self {
        Self::from_pattern_set_with_capacity(PatternSet::merge(sets), capacity)
    }

    /// Whether this stream masker has any active patterns.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.masker.is_some()
    }

    /// Configures the minimum visible-text partial-match length held back
    /// (e.g. `4` during active terminal typing).
    #[inline]
    pub fn set_min_hold(&mut self, bytes: usize) {
        if let Some(masker) = &mut self.masker {
            masker.set_min_hold(bytes);
        }
    }

    /// Bytes currently held awaiting resolution or idle release.
    #[inline]
    pub fn pending(&self) -> usize {
        self.masker.as_ref().map_or(0, Masker::pending)
    }

    /// Active visible-text partial-match length.
    #[inline]
    pub fn partial_len(&self) -> usize {
        self.masker.as_ref().map_or(0, Masker::partial_len)
    }

    /// Feeds raw bytes through the unified masker, writing committed output
    /// bytes into `out`.
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
        if input.is_empty() {
            return;
        }
        match &mut self.masker {
            None => out.extend_from_slice(input),
            Some(masker) => masker.feed(input, out),
        }
    }

    /// Releases held partial bytes without discarding matching context.
    pub fn release(&mut self, how: Release, out: &mut Vec<u8>) {
        if let Some(masker) = &mut self.masker {
            masker.release(how, out);
        }
    }

    /// Flushes all held streaming state at EOF into `out`.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if let Some(masker) = &mut self.masker {
            masker.finish(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_mask::SecretInput;

    #[test]
    fn empty_pattern_set_registration_is_a_noop_guard() {
        let _serial = lock_active_tests();
        let empty = PatternSet::build(&[]);
        let guard = register_active_patterns(empty);
        assert!(!guard.is_active());
    }

    static ACTIVE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_active_tests() -> std::sync::MutexGuard<'static, ()> {
        ACTIVE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn active_guard_masks_str_bytes_and_json_while_held_and_releases_on_drop() {
        let _serial = lock_active_tests();
        let secret = "super-unique-active-guard-secret-998877";
        let patterns = PatternSet::build(&[SecretInput::value("GUARD_TEST_SECRET", secret)]);

        assert_eq!(
            mask_active_str(&format!("before {secret}")),
            format!("before {secret}")
        );

        let guard = register_active_patterns(Arc::clone(&patterns));
        assert!(guard.is_active());
        assert!(has_active_patterns());
        assert_eq!(
            mask_active_str(&format!("leak={secret}")),
            "leak=[hidden:GUARD_TEST_SECRET]"
        );
        assert_eq!(
            mask_active_bytes(format!("leak={secret}").as_bytes()).as_ref(),
            b"leak=[hidden:GUARD_TEST_SECRET]"
        );
        assert_eq!(
            mask_active_str_panic_safe(&format!("panic: {secret}")),
            "panic: [hidden:GUARD_TEST_SECRET]"
        );

        let mut payload = serde_json::json!({
            "error": format!("failed with {secret}"),
            "nested": [format!("val={secret}")],
            secret: "key-carried-secret",
        });
        mask_json_value(&mut payload);
        assert_eq!(payload["error"], "failed with [hidden:GUARD_TEST_SECRET]");
        assert_eq!(payload["nested"][0], "val=[hidden:GUARD_TEST_SECRET]");
        assert_eq!(payload["[hidden:GUARD_TEST_SECRET]"], "key-carried-secret");
        assert!(payload.get(secret).is_none());

        drop(guard);
        assert_eq!(
            mask_active_str(&format!("after {secret}")),
            format!("after {secret}")
        );
    }

    #[test]
    fn active_mask_session_retains_patterns_after_inner_guard_drops() {
        let _serial = lock_active_tests();
        let secret = "session-retained-secret-554433";
        let patterns = PatternSet::build(&[SecretInput::value("SESSION_SECRET", secret)]);
        let session = ActiveMaskSession::enter();
        {
            let inner = activate_for_session(patterns);
            assert!(!inner.is_active());
        }
        assert!(has_active_patterns());
        assert_eq!(
            mask_active_str(&format!("err={secret}")),
            "err=[hidden:SESSION_SECRET]"
        );
        drop(session);
        assert_eq!(
            mask_active_str(&format!("err={secret}")),
            format!("err={secret}")
        );
    }

    #[test]
    fn active_mask_session_deduplicates_distinct_pattern_sets_with_identical_content() {
        let _serial = lock_active_tests();
        let session = ActiveMaskSession::enter();
        let first = PatternSet::build(&[
            SecretInput::value("DEDUP_A", "dedup-alpha-secret-1111"),
            SecretInput::value("DEDUP_B", "dedup-beta-secret-2222"),
            SecretInput::value("DEDUP_C", "dedup-gamma-secret-3333"),
        ]);
        let reversed = PatternSet::build(&[
            SecretInput::value("DEDUP_C", "dedup-gamma-secret-3333"),
            SecretInput::value("DEDUP_A", "dedup-alpha-secret-1111"),
            SecretInput::value("DEDUP_B", "dedup-beta-secret-2222"),
        ]);
        let _ = activate_for_session(first);
        let _ = activate_for_session(reversed);
        assert_eq!(
            active_pattern_snapshot().len(),
            1,
            "identical multi-secret pattern sets built in different orders must deduplicate to 1 entry"
        );

        // Two long secrets (> 64 KiB) sharing the same 64 KiB prefix trigger
        // but differing in their `prefix_pool` tail must NOT collide.
        let shared_prefix = "P".repeat(70 * 1024);
        let long_a = PatternSet::build(&[SecretInput::value(
            "LONG_SECRET",
            format!("{shared_prefix}tail-alpha"),
        )]);
        let long_b = PatternSet::build(&[SecretInput::value(
            "LONG_SECRET",
            format!("{shared_prefix}tail-beta"),
        )]);
        assert_ne!(
            long_a.content_fingerprint(),
            long_b.content_fingerprint(),
            "distinct prefix_pool tails must produce distinct content fingerprints"
        );
        let _ = activate_for_session(long_a);
        let _ = activate_for_session(long_b);
        assert_eq!(active_pattern_snapshot().len(), 3);
        drop(session);
    }

    #[test]
    fn mask_json_values_only_preserves_contract_keys_and_masks_forced_numbers() {
        let patterns = PatternSet::build(&[
            SecretInput::value("SHORT_KEY", "error"),
            SecretInput::forced_value("PIN_CODE", "987654"),
        ]);
        let mut envelope = serde_json::json!({
            "error": "pin was 987654",
            "pin_number": 987654,
            "ok_number": 200,
        });
        mask_json_values_only_with(Some(&patterns), &mut envelope);
        assert!(
            envelope.get("error").is_some(),
            "contract key must stay intact"
        );
        assert_eq!(envelope["error"], "pin was [hidden:PIN_CODE]");
        assert_eq!(envelope["pin_number"], "[hidden:PIN_CODE]");
        assert_eq!(envelope["ok_number"], 200);
    }

    #[test]
    fn mask_active_string_reuses_original_buffer_when_unchanged() {
        let _serial = lock_active_tests();
        let original = String::from("no secrets in this line");
        let ptr = original.as_ptr();
        let out = mask_active_string(original);
        assert_eq!(out.as_ptr(), ptr);
    }

    #[test]
    fn active_stream_masker_masks_multiline_secret_even_after_guard_drops() {
        let _serial = lock_active_tests();
        let secret = "aa1\nbb2\ncc3\ndd4";
        let patterns = PatternSet::build(&[SecretInput::value("MULTI_SHORT", secret)]);
        let guard = register_active_patterns(patterns);
        let mut stream = ActiveStreamMasker::capture_active();
        drop(guard);

        let mut out = Vec::new();
        for chunk in [b"log: aa1\n" as &[u8], b"bb2\n", b"cc3\n", b"dd4\n"] {
            stream.feed(chunk, &mut out);
        }
        stream.finish(&mut out);
        let rendered = String::from_utf8(out).expect("utf8");
        assert_eq!(rendered, "log: [hidden:MULTI_SHORT]\n");
    }

    #[test]
    fn json_masking_preserves_valid_json_when_secret_contains_quotes_and_backslashes() {
        let secret = r#"s3cr3t"with\quotes"#;
        let patterns = PatternSet::build(&[SecretInput::value("QUOTED_SECRET", secret)]);
        let mut payload = serde_json::json!({
            "stdout": format!("line: {secret}\n"),
            "stderr": format!("err: {secret}"),
        });
        mask_json_value_with(Some(&patterns), &mut payload);
        let serialized = serde_json::to_string(&payload).expect("valid json");
        let reparsed: serde_json::Value =
            serde_json::from_str(&serialized).expect("parses cleanly");
        assert_eq!(reparsed["stdout"], "line: [hidden:QUOTED_SECRET]\n");
        assert_eq!(reparsed["stderr"], "err: [hidden:QUOTED_SECRET]");
        assert!(!serialized.contains("s3cr3t"));
    }

    #[test]
    fn active_stream_masker_release_and_min_hold_cascade_across_multiple_pattern_sets() {
        let p1 = PatternSet::build(&[SecretInput::value("FIRST_KEY", "alpha_secret_1111")]);
        let p2 = PatternSet::build(&[SecretInput::value("SECOND_KEY", "beta_secret_2222")]);
        let mut stream = ActiveStreamMasker::from_snapshot_with_capacity(&[p1, p2], 16 * 1024);

        // Under min_hold = 4, a 3-byte prefix of either pattern passes through
        // immediately while a 5-byte prefix is held and released masked.
        stream.set_min_hold(4);
        let mut out = Vec::new();
        stream.feed(b"bet", &mut out);
        assert_eq!(out, b"bet");
        assert!(stream.partial_len() >= 3);

        stream.feed(b"a_", &mut out);
        assert_eq!(
            out, b"bet",
            "4+ byte partial must be held even under min_hold=4"
        );
        assert!(stream.pending() > 0);
        assert!(stream.partial_len() >= 5);

        stream.release(Release::Raw, &mut out);
        assert_eq!(
            out, b"bet[hidden]",
            "partial >= 4 bytes upgrades raw release to masked"
        );

        stream.feed(b"secret_2222 done", &mut out);
        stream.finish(&mut out);
        let text = String::from_utf8(out).expect("utf8");
        assert!(!text.contains("beta_secret_2222"), "secret leaked: {text}");
        assert!(text.ends_with(" done"), "trailing text preserved: {text}");
    }

    #[test]
    fn active_stream_masker_multi_set_idle_release_and_substring_overlap_never_leak_in_either_order()
     {
        let a_secret = "Xq7m-alpha-token-0001";
        let b_secret = "abcdeXyz123-bravo-secret-9999";
        let sub_secret = "Xyz123-bravo";

        let set_a = PatternSet::build(&[SecretInput::value("A_KEY", a_secret)]);
        let set_b = PatternSet::build(&[SecretInput::value("B_KEY", b_secret)]);
        let set_sub = PatternSet::build(&[SecretInput::value("SUB_KEY", sub_secret)]);

        for sets in [
            vec![Arc::clone(&set_a), Arc::clone(&set_b)],
            vec![Arc::clone(&set_b), Arc::clone(&set_a)],
        ] {
            // 1. Idle release mid-secret when set A holds the last byte (`X`)
            //    while set B holds a 6-byte prefix (`abcdeX`).
            let mut stream = ActiveStreamMasker::from_snapshot(&sets);
            let mut out = Vec::new();
            stream.feed(b"tok=abcdeX", &mut out);
            stream.release(Release::Masked, &mut out);
            stream.feed(b"yz123-bravo-secret-9999 end\n", &mut out);
            stream.finish(&mut out);
            let rendered = String::from_utf8(out).expect("utf8");
            assert!(
                !rendered.contains("abcde") && !rendered.contains("bravo-secret"),
                "idle release leaked across two sets: {rendered:?}"
            );
            assert!(rendered.starts_with("tok=[hidden"), "{rendered:?}");
            assert!(rendered.ends_with(" end\n"), "{rendered:?}");

            // 2. One-byte trickle with idle release after every byte: at most 3
            //    prefix bytes may ever appear.
            let mut trickle = ActiveStreamMasker::from_snapshot(&sets);
            let mut trickle_out = Vec::new();
            for &byte in b_secret.as_bytes() {
                trickle.feed(&[byte], &mut trickle_out);
                trickle.release(Release::Raw, &mut trickle_out);
            }
            trickle.finish(&mut trickle_out);
            let trickle_text = String::from_utf8(trickle_out).expect("utf8");
            assert!(
                !trickle_text.contains(&b_secret[..4]) && !trickle_text.contains("bravo-secret"),
                "trickle leaked across two sets: {trickle_text:?}"
            );
        }

        // 3. Single-chunk feed with substring overlap between two sets must
        //    mask the full outer secret regardless of registration order.
        for sets in [
            vec![Arc::clone(&set_sub), Arc::clone(&set_b)],
            vec![Arc::clone(&set_b), Arc::clone(&set_sub)],
        ] {
            let mut stream = ActiveStreamMasker::from_snapshot(&sets);
            let mut out = Vec::new();
            stream.feed(format!("tok={b_secret} end\n").as_bytes(), &mut out);
            stream.finish(&mut out);
            let rendered = String::from_utf8(out).expect("utf8");
            assert!(
                !rendered.contains("abcde") && !rendered.contains("secret-9999"),
                "overlapping substring set leaked outer secret parts: {rendered:?}"
            );
        }
    }

    #[test]
    fn mask_with_active_and_collect_effective_merge_overlapping_sets_without_order_leaks() {
        let _serial = lock_active_tests();
        let inner_val = "inner-sub-secret-88";
        let outer_val = format!("LEFTPART-{inner_val}-RIGHTPART");
        let set_inner = PatternSet::build(&[SecretInput::value("INNER", inner_val)]);
        let set_outer = PatternSet::build(&[SecretInput::value("OUTER", outer_val.clone())]);

        // 1. INNER registered globally, OUTER passed as `extra`.
        {
            let _g = register_active_patterns(Arc::clone(&set_inner));
            let effective = collect_effective_pattern_sets(Some(&set_outer));
            assert_eq!(
                effective.len(),
                1,
                "collect_effective_pattern_sets must return a single pre-merged set"
            );
            let masked_str = mask_str_with_active(Some(&set_outer), &outer_val);
            assert_eq!(masked_str, "[hidden:OUTER]");
            let masked_bytes = mask_bytes_with_active(Some(&set_outer), outer_val.as_bytes());
            assert_eq!(masked_bytes.as_ref(), b"[hidden:OUTER]");
        }

        // 2. OUTER registered globally, INNER passed as `extra`.
        {
            let _g = register_active_patterns(Arc::clone(&set_outer));
            let effective = collect_effective_pattern_sets(Some(&set_inner));
            assert_eq!(effective.len(), 1);
            let masked_str = mask_str_with_active(Some(&set_inner), &outer_val);
            assert_eq!(masked_str, "[hidden:OUTER]");
            let masked_bytes = mask_bytes_with_active(Some(&set_inner), outer_val.as_bytes());
            assert_eq!(masked_bytes.as_ref(), b"[hidden:OUTER]");
        }
    }

    #[test]
    fn effective_pattern_set_reuses_merged_arc_when_extra_already_registered_among_multiple_sets() {
        let _serial = lock_active_tests();
        let set_a = PatternSet::build(&[SecretInput::value("KEY_A", "secret-alpha-1111")]);
        let set_b = PatternSet::build(&[SecretInput::value("KEY_B", "secret-beta-2222")]);

        let _ga = register_active_patterns(Arc::clone(&set_a));
        let _gb = register_active_patterns(Arc::clone(&set_b));

        let merged = active_merged_pattern_set();
        let effective = collect_effective_pattern_sets(Some(&set_a));
        assert_eq!(effective.len(), 1);
        assert!(
            Arc::ptr_eq(&effective[0], &merged),
            "effective_pattern_set must reuse the pre-merged Arc without rebuilding the NFA"
        );
    }
}
