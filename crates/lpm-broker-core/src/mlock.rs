//! Best-effort `mlock`-pinned, zeroized secret byte buffer.
//!
//! Pins the heap allocation in non-swappable RAM on Unix (`mlock`) when OS
//! limits permit, and always wipes the buffer with `zeroize` before calling
//! `munlock` and freeing on drop.

use std::fmt;

use zeroize::Zeroize as _;

/// Fixed-capacity heap buffer for secrets pinned with `mlock` on Unix and
/// zeroized on drop.
pub struct LockedBytes {
    buf: Box<[u8]>,
    locked: bool,
}

impl LockedBytes {
    /// Creates a `LockedBytes` buffer from `data`, locking its backing pages
    /// in RAM on Unix (best-effort if `RLIMIT_MEMLOCK` refuses).
    pub fn new(mut data: Vec<u8>) -> Self {
        let mut buf = data.clone().into_boxed_slice();
        data.zeroize();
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
        let mut buf = self.buf.clone();
        let locked = lock_slice(&mut buf);
        Self { buf, locked }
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
fn lock_slice(slice: &mut [u8]) -> bool {
    if slice.is_empty() {
        return false;
    }
    // SAFETY: `slice.as_ptr()` is valid for `slice.len()` bytes and `mlock`
    // does not retain the pointer past `munlock` in `Drop`.
    unsafe { libc::mlock(slice.as_ptr().cast(), slice.len()) == 0 }
}

#[cfg(unix)]
fn unlock_slice(slice: &[u8]) {
    if slice.is_empty() {
        return;
    }
    // SAFETY: Matches the exact pointer and length locked in `lock_slice`.
    let _ = unsafe { libc::munlock(slice.as_ptr().cast(), slice.len()) };
}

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
        let secret = LockedBytes::new(b"top-secret-key-material".to_vec());
        assert_eq!(secret.as_slice(), b"top-secret-key-material");
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("top-secret-key-material"));
    }
}
