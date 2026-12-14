//! Process-wide registry of active secret-masking pattern sets.
//!
//! Unprotected projects register nothing and pay only a single atomic load on
//! every output sink. Protected runs register an [`Arc<PatternSet>`] via an
//! RAII [`ActiveMaskGuard`] so panic hooks, error printers, task-cache replay,
//! dev dashboard events, inspector captures, tool JSON, and MCP stderr tails
//! mask active secrets automatically without threading handles everywhere.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock, TryLockError};

use super::{PatternSet, mask_bytes, mask_str};

static ACTIVE_COUNT: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_PATTERNS: RwLock<Vec<(u64, Arc<PatternSet>)>> = RwLock::new(Vec::new());
static NEXT_GUARD_ID: AtomicU64 = AtomicU64::new(1);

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
        let mut guard = ACTIVE_PATTERNS
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let before = guard.len();
        guard.retain(|(entry_id, _)| *entry_id != self.id);
        let removed = before.saturating_sub(guard.len());
        if removed > 0 {
            ACTIVE_COUNT.fetch_sub(removed, Ordering::Release);
        }
    }
}

/// Fast-path predicate: returns `false` with one atomic load and zero locks
/// when no non-empty pattern sets are active.
#[inline]
pub fn has_active_patterns() -> bool {
    ACTIVE_COUNT.load(Ordering::Acquire) != 0
}

/// Registers `patterns` as active until the returned guard is dropped.
///
/// Empty pattern sets are a zero-cost no-op so unprotected projects never
/// touch the registry lock or flip [`has_active_patterns`].
pub fn register_active_patterns(patterns: Arc<PatternSet>) -> ActiveMaskGuard {
    if patterns.is_empty() {
        return ActiveMaskGuard::inactive();
    }
    let id = NEXT_GUARD_ID.fetch_add(1, Ordering::Relaxed);
    let mut guard = ACTIVE_PATTERNS
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    guard.push((id, patterns));
    ACTIVE_COUNT.fetch_add(1, Ordering::Release);
    ActiveMaskGuard { id }
}

/// Clones the currently registered non-empty pattern sets, deduplicated by
/// pointer identity.
pub fn active_pattern_sets() -> Vec<Arc<PatternSet>> {
    if !has_active_patterns() {
        return Vec::new();
    }
    let guard = ACTIVE_PATTERNS
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    dedup_pattern_sets(&guard)
}

fn dedup_pattern_sets(entries: &[(u64, Arc<PatternSet>)]) -> Vec<Arc<PatternSet>> {
    let mut sets: Vec<Arc<PatternSet>> = Vec::with_capacity(entries.len());
    for (_, set) in entries {
        if !set.is_empty() && !sets.iter().any(|existing| Arc::ptr_eq(existing, set)) {
            sets.push(Arc::clone(set));
        }
    }
    sets
}

fn apply_sets_bytes<'a>(sets: &[Arc<PatternSet>], input: &'a [u8]) -> Cow<'a, [u8]> {
    if sets.is_empty() || input.is_empty() {
        return Cow::Borrowed(input);
    }
    let mut current: Cow<'a, [u8]> = Cow::Borrowed(input);
    for set in sets {
        if set.is_empty() {
            continue;
        }
        let masked = mask_bytes(set, current.as_ref());
        if masked.as_slice() != current.as_ref() {
            current = Cow::Owned(masked);
        }
    }
    current
}

fn apply_sets_str<'a>(sets: &[Arc<PatternSet>], input: &'a str) -> Cow<'a, str> {
    if sets.is_empty() || input.is_empty() {
        return Cow::Borrowed(input);
    }
    let mut current: Cow<'a, str> = Cow::Borrowed(input);
    for set in sets {
        if set.is_empty() {
            continue;
        }
        if let Cow::Owned(masked) = mask_str(set, current.as_ref()) {
            current = Cow::Owned(masked);
        }
    }
    current
}

/// Masks `input` against all currently active pattern sets, borrowing on the
/// fast path or when nothing matches.
#[inline]
pub fn mask_active_bytes<'a>(input: &'a [u8]) -> Cow<'a, [u8]> {
    if input.is_empty() || !has_active_patterns() {
        return Cow::Borrowed(input);
    }
    let sets = active_pattern_sets();
    apply_sets_bytes(&sets, input)
}

/// Masks `input` against all currently active pattern sets, borrowing on the
/// fast path or when nothing matches.
#[inline]
pub fn mask_active_str<'a>(input: &'a str) -> Cow<'a, str> {
    if input.is_empty() || !has_active_patterns() {
        return Cow::Borrowed(input);
    }
    let sets = active_pattern_sets();
    apply_sets_str(&sets, input)
}

/// Panic-safe masking for panic hooks: never blocks on the registry lock and
/// fails closed to [`LOCKED_MASKER_FALLBACK`] if the write lock is currently
/// held.
pub fn mask_active_str_panic_safe<'a>(input: &'a str) -> Cow<'a, str> {
    if input.is_empty() || !has_active_patterns() {
        return Cow::Borrowed(input);
    }
    let sets = match ACTIVE_PATTERNS.try_read() {
        Ok(guard) => dedup_pattern_sets(&guard),
        Err(TryLockError::Poisoned(poisoned)) => dedup_pattern_sets(&poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => return Cow::Borrowed(LOCKED_MASKER_FALLBACK),
    };
    apply_sets_str(&sets, input)
}

/// Masks `input` with an optional caller-owned pattern set plus all globally
/// active pattern sets, avoiding duplicate scans when `extra` is also
/// registered globally.
pub fn mask_bytes_with_active<'a>(
    extra: Option<&Arc<PatternSet>>,
    input: &'a [u8],
) -> Cow<'a, [u8]> {
    let extra = extra.filter(|p| !p.is_empty());
    if input.is_empty() || (extra.is_none() && !has_active_patterns()) {
        return Cow::Borrowed(input);
    }
    let mut current = match extra {
        Some(set) => {
            let masked = mask_bytes(set, input);
            if masked.as_slice() == input {
                Cow::Borrowed(input)
            } else {
                Cow::Owned(masked)
            }
        }
        None => Cow::Borrowed(input),
    };
    if has_active_patterns() {
        for set in active_pattern_sets() {
            if extra.is_some_and(|e| Arc::ptr_eq(e, &set)) {
                continue;
            }
            let masked = mask_bytes(&set, current.as_ref());
            if masked.as_slice() != current.as_ref() {
                current = Cow::Owned(masked);
            }
        }
    }
    current
}

/// Masks `input` with an optional caller-owned pattern set plus all globally
/// active pattern sets, avoiding duplicate scans when `extra` is also
/// registered globally.
pub fn mask_str_with_active<'a>(extra: Option<&Arc<PatternSet>>, input: &'a str) -> Cow<'a, str> {
    let extra = extra.filter(|p| !p.is_empty());
    if input.is_empty() || (extra.is_none() && !has_active_patterns()) {
        return Cow::Borrowed(input);
    }
    let mut current = match extra {
        Some(set) => mask_str(set, input),
        None => Cow::Borrowed(input),
    };
    if has_active_patterns() {
        for set in active_pattern_sets() {
            if extra.is_some_and(|e| Arc::ptr_eq(e, &set)) {
                continue;
            }
            if let Cow::Owned(masked) = mask_str(&set, current.as_ref()) {
                current = Cow::Owned(masked);
            }
        }
    }
    current
}

/// Masks every string leaf (and any matching object keys) inside a JSON value
/// using all currently active pattern sets, preserving valid JSON syntax.
///
/// Uses an explicit work stack so arbitrarily nested JSON cannot overflow the
/// call stack.
#[inline]
pub fn mask_json_value(value: &mut serde_json::Value) {
    mask_json_value_with(None, value);
}

/// Like [`mask_json_value`], also applying an optional caller-owned pattern set.
pub fn mask_json_value_with(extra: Option<&Arc<PatternSet>>, value: &mut serde_json::Value) {
    let extra = extra.filter(|p| !p.is_empty());
    if extra.is_none() && !has_active_patterns() {
        return;
    }
    let mut sets = Vec::new();
    if let Some(set) = extra {
        sets.push(Arc::clone(set));
    }
    if has_active_patterns() {
        for set in active_pattern_sets() {
            if !sets.iter().any(|existing| Arc::ptr_eq(existing, &set)) {
                sets.push(set);
            }
        }
    }
    if sets.is_empty() {
        return;
    }

    let mut stack: Vec<&mut serde_json::Value> = vec![value];
    while let Some(node) = stack.pop() {
        match node {
            serde_json::Value::String(text) => {
                if let Cow::Owned(masked) = apply_sets_str(&sets, text) {
                    *text = masked;
                }
            }
            serde_json::Value::Array(items) => {
                stack.extend(items.iter_mut());
            }
            serde_json::Value::Object(map) => {
                let any_key_changes = map
                    .keys()
                    .any(|key| matches!(apply_sets_str(&sets, key), Cow::Owned(_)));
                if any_key_changes {
                    let old = std::mem::take(map);
                    for (key, val) in old {
                        let masked_key = apply_sets_str(&sets, &key).into_owned();
                        map.insert(masked_key, val);
                    }
                }
                stack.extend(map.values_mut());
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_mask::SecretInput;

    #[test]
    fn empty_pattern_set_registration_is_a_noop_guard() {
        let empty = PatternSet::build(&[]);
        let guard = register_active_patterns(empty);
        assert!(!guard.is_active());
    }

    #[test]
    fn active_guard_masks_str_bytes_and_json_while_held_and_releases_on_drop() {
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
}
