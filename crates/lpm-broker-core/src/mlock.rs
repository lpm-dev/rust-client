//! Best-effort `mlock`-pinned, zeroized secret byte buffer.
//!
//! Pins the heap allocation in non-swappable RAM on Unix (`mlock`) when OS
//! limits permit, refcounts shared OS pages so `munlock` of one small buffer
//! never unlocks sibling secrets on the same page on Linux, and always wipes
//! the buffer with `zeroize` before releasing the page lock on drop.

use std::fmt;

use zeroize::Zeroize as _;

/// Fixed-capacity heap buffer for secrets pinned with `mlock` on Unix and
/// zeroized on drop.
pub struct LockedBytes {
    buf: Box<[u8]>,
    locked: bool,
}

impl LockedBytes {
    /// Creates a `LockedBytes` buffer from an owned `Vec<u8>` without redundant
    /// intermediate copies, locking its backing pages in RAM on Unix.
    pub fn new(mut data: Vec<u8>) -> Self {
        let mut buf = if data.len() == data.capacity() {
            data.into_boxed_slice()
        } else {
            let mut exact = vec![0u8; data.len()].into_boxed_slice();
            exact.copy_from_slice(&data);
            data.zeroize();
            exact
        };
        let locked = lock_slice(&mut buf);
        Self { buf, locked }
    }

    /// Creates a `LockedBytes` buffer by copying `slice` once into an exact
    /// heap allocation and pinning its backing pages in RAM on Unix.
    pub fn from_slice(slice: &[u8]) -> Self {
        let mut buf = vec![0u8; slice.len()].into_boxed_slice();
        buf.copy_from_slice(slice);
        let locked = lock_slice(&mut buf);
        Self { buf, locked }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub fn is_mlocked(&self) -> bool {
        self.locked
    }
}

impl Clone for LockedBytes {
    fn clone(&self) -> Self {
        Self::from_slice(&self.buf)
    }
}

impl fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedBytes")
            .field("len", &self.buf.len())
            .field("locked", &self.locked)
            .finish()
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        self.buf.zeroize();
        if self.locked {
            unlock_slice(&self.buf);
        }
    }
}

#[cfg(unix)]
mod unix_pages {
    use std::collections::BTreeMap;
    use std::sync::{LazyLock, Mutex};

    static PAGE_SIZE: LazyLock<usize> = LazyLock::new(|| {
        // SAFETY: POSIX `sysconf(_SC_PAGESIZE)` has no preconditions.
        let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if sz > 0 { sz as usize } else { 4096 }
    });

    static LOCKED_PAGE_REFS: LazyLock<Mutex<BTreeMap<usize, usize>>> =
        LazyLock::new(|| Mutex::new(BTreeMap::new()));

    fn page_range(ptr: *const u8, len: usize) -> Option<(usize, usize, usize)> {
        if len == 0 {
            return None;
        }
        let ps = *PAGE_SIZE;
        let start = ptr as usize;
        let end = start.checked_add(len)?;
        let first_page = start & !(ps - 1);
        let last_page = (end - 1) & !(ps - 1);
        Some((ps, first_page, last_page))
    }

    pub fn lock_slice(slice: &mut [u8]) -> bool {
        let Some((ps, first_page, last_page)) = page_range(slice.as_ptr(), slice.len()) else {
            return false;
        };
        let mut refs = LOCKED_PAGE_REFS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut page = first_page;
        loop {
            let count = refs.entry(page).or_insert(0);
            if *count == 0 {
                // SAFETY: `page` is page-aligned and contains part of live `slice`.
                let rc = unsafe { libc::mlock(page as *const libc::c_void, ps) };
                if rc != 0 {
                    refs.remove(&page);
                    // Roll back EVERY page in `first_page..page` that this call
                    // incremented (both newly-locked and previously-locked pages).
                    let mut prev = first_page;
                    while prev < page {
                        if let Some(c) = refs.get_mut(&prev) {
                            *c = c.saturating_sub(1);
                            if *c == 0 {
                                refs.remove(&prev);
                                // SAFETY: Last reference on `prev` dropped during rollback.
                                let _ = unsafe { libc::munlock(prev as *const libc::c_void, ps) };
                            }
                        }
                        prev += ps;
                    }
                    return false;
                }
            }
            *count += 1;
            if page == last_page {
                break;
            }
            page += ps;
        }
        true
    }

    pub fn unlock_slice(slice: &[u8]) {
        let Some((ps, first_page, last_page)) = page_range(slice.as_ptr(), slice.len()) else {
            return;
        };
        let mut refs = LOCKED_PAGE_REFS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut page = first_page;
        loop {
            if let Some(count) = refs.get_mut(&page) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    refs.remove(&page);
                    // SAFETY: Last live `LockedBytes` on this page dropped; safe to `munlock`.
                    let _ = unsafe { libc::munlock(page as *const libc::c_void, ps) };
                }
            }
            if page == last_page {
                break;
            }
            page += ps;
        }
    }
}

#[cfg(unix)]
use unix_pages::{lock_slice, unlock_slice};

#[cfg(not(unix))]
fn lock_slice(_slice: &mut [u8]) -> bool {
    false
}

#[cfg(not(unix))]
fn unlock_slice(_slice: &[u8]) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_bytes_preserves_contents_and_redacts_debug_output() {
        let secret = LockedBytes::from_slice(b"top-secret-key-material");
        assert_eq!(secret.as_slice(), b"top-secret-key-material");
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("top-secret-key-material"));
    }

    #[test]
    fn dropping_one_locked_bytes_keeps_sibling_alive_and_intact() {
        let a = LockedBytes::from_slice(b"secret-alpha-0123456789");
        let b = LockedBytes::from_slice(b"secret-bravo-9876543210");
        drop(a);
        assert_eq!(b.as_slice(), b"secret-bravo-9876543210");
    }
}
