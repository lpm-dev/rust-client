//! The global allocator on macOS: the system allocator, except that blocks of
//! [`MAPPED_BLOCK_MIN_BYTES`] or more get pages of their own.
//!
//! macOS malloc keeps the pages of a freed block dirty, and counted in the
//! process's footprint, until the kernel reclaims them under memory pressure.
//! Nothing a process can call returns them sooner: `malloc_zone_pressure_relief`
//! releases nothing. An install frees hundreds of MiB of packument bodies,
//! tarball buffers and decompression output, so its footprint stays near the
//! sum of everything it ever held rather than what it holds at once. A block
//! mapped on its own goes back to the system the moment it's freed. Small
//! blocks stay with malloc, where packing them is worth far more than the
//! system call each mapping costs.

use std::alloc::{GlobalAlloc, Layout, System};

/// Blocks at least this large are mapped on their own. At 16 KiB the page
/// rounding and system calls made installs slower and peak higher; from 64
/// to 256 KiB the peaks stayed within a few MiB of each other, and this maps
/// fewer blocks than 64 KiB for the same saving.
pub(crate) const MAPPED_BLOCK_MIN_BYTES: usize = 128 * 1024;

/// `VM_MEMORY_APPLICATION_SPECIFIC_1` from `<mach/vm_statistics.h>`.
const VM_MEMORY_APPLICATION_SPECIFIC_1: u32 = 240;

/// Marks the mapped blocks so `vmmap` lists them apart from other mappings
/// (`VM_MAKE_TAG`, passed as the descriptor of an anonymous mapping).
const MAPPED_BLOCK_TAG: libc::c_int = (VM_MEMORY_APPLICATION_SPECIFIC_1 << 24) as libc::c_int;

pub(crate) struct SystemWithMappedLargeBlocks;

#[inline]
fn page_size() -> usize {
    // SAFETY: the system sets `vm_page_size` before any code of ours runs and
    // never changes it.
    unsafe { libc::vm_page_size }
}

#[inline]
fn is_mapped(size: usize, align: usize) -> bool {
    size >= MAPPED_BLOCK_MIN_BYTES && align <= page_size()
}

/// The length of the mapping that holds a block of `size` bytes. A `Layout`'s
/// size is at most `isize::MAX`, so rounding it up to a page can't overflow.
#[inline]
fn mapping_len(size: usize) -> usize {
    let page = page_size();
    (size + page - 1) & !(page - 1)
}

/// `len` bytes of fresh, zeroed anonymous pages: at `hint` when that range is
/// free, anywhere otherwise, and null when the system has no room.
unsafe fn map_pages(hint: *mut u8, len: usize) -> *mut u8 {
    // SAFETY: an anonymous private mapping without `MAP_FIXED` never replaces
    // an existing mapping; `hint` only says where to look first.
    let pages = unsafe {
        libc::mmap(
            hint.cast(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            MAPPED_BLOCK_TAG,
            0,
        )
    };
    if pages == libc::MAP_FAILED {
        std::ptr::null_mut()
    } else {
        pages.cast()
    }
}

unsafe fn unmap_pages(start: *mut u8, len: usize) {
    // SAFETY: the callers pass a page-aligned range this allocator mapped and
    // nothing else uses. Unmapping a range we own only fails for arguments
    // we never pass, and a failure would leave the pages mapped, not freed
    // twice.
    unsafe {
        libc::munmap(start.cast(), len);
    }
}

unsafe impl GlobalAlloc for SystemWithMappedLargeBlocks {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if is_mapped(layout.size(), layout.align()) {
            // SAFETY: a null hint maps wherever the system finds room.
            unsafe { map_pages(std::ptr::null_mut(), mapping_len(layout.size())) }
        } else {
            // SAFETY: forwarded with the caller's guarantees.
            unsafe { System.alloc(layout) }
        }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if is_mapped(layout.size(), layout.align()) {
            // SAFETY: fresh anonymous pages are zeroed, and left unwritten
            // they cost nothing until touched.
            unsafe { map_pages(std::ptr::null_mut(), mapping_len(layout.size())) }
        } else {
            // SAFETY: forwarded with the caller's guarantees.
            unsafe { System.alloc_zeroed(layout) }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if is_mapped(layout.size(), layout.align()) {
            // SAFETY: a block of this layout came from `map_pages` with this
            // length, or kept it through `realloc`.
            unsafe { unmap_pages(ptr, mapping_len(layout.size())) }
        } else {
            // SAFETY: a block of this layout came from the system allocator.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let align = layout.align();
        let old_size = layout.size();
        match (is_mapped(old_size, align), is_mapped(new_size, align)) {
            // SAFETY: both sizes belong to the system allocator.
            (false, false) => unsafe { System.realloc(ptr, layout, new_size) },
            // SAFETY: `ptr` holds a mapped block of `old_size` bytes.
            (true, true) => unsafe { resize_mapped(ptr, old_size, new_size) },
            _ => {
                // SAFETY: `realloc`'s contract makes `new_size` with this
                // alignment a valid layout.
                let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, align) };
                // SAFETY: moved between the system allocator and a mapping;
                // `alloc` and `dealloc` pick the side by size.
                unsafe {
                    let moved = self.alloc(new_layout);
                    if !moved.is_null() {
                        std::ptr::copy_nonoverlapping(ptr, moved, old_size.min(new_size));
                        self.dealloc(ptr, layout);
                    }
                    moved
                }
            }
        }
    }
}

/// Resizes a mapped block in place when its pages allow it: a shrink unmaps
/// the pages it no longer needs, and a growth maps the pages right after it
/// when they are free. Otherwise the block moves to a new mapping.
unsafe fn resize_mapped(ptr: *mut u8, old_size: usize, new_size: usize) -> *mut u8 {
    let old_len = mapping_len(old_size);
    let new_len = mapping_len(new_size);
    if new_len == old_len {
        return ptr;
    }
    if new_len < old_len {
        // SAFETY: the tail pages belong to this block and hold nothing the
        // smaller block keeps.
        unsafe { unmap_pages(ptr.add(new_len), old_len - new_len) };
        return ptr;
    }
    // SAFETY: `ptr + old_len` is the end of this block's mapping.
    let tail = unsafe { ptr.add(old_len) };
    // SAFETY: asks for the pages right after the block without replacing
    // anything mapped there.
    let grown = unsafe { map_pages(tail, new_len - old_len) };
    if grown == tail {
        return ptr;
    }
    if !grown.is_null() {
        // SAFETY: the system placed the pages elsewhere; they are ours to drop.
        unsafe { unmap_pages(grown, new_len - old_len) };
    }
    // SAFETY: a fresh mapping for the whole block, then the old one goes.
    unsafe {
        let moved = map_pages(std::ptr::null_mut(), new_len);
        if !moved.is_null() {
            std::ptr::copy_nonoverlapping(ptr, moved, old_size);
            unmap_pages(ptr, old_len);
        }
        moved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn footprint_bytes() -> u64 {
        let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v4>::zeroed();
        // SAFETY: `proc_pid_rusage` fills a `rusage_info_v4` for this process.
        let status = unsafe {
            libc::proc_pid_rusage(
                libc::getpid(),
                libc::RUSAGE_INFO_V4,
                usage.as_mut_ptr().cast(),
            )
        };
        assert_eq!(status, 0, "proc_pid_rusage failed");
        // SAFETY: filled by the successful call above.
        unsafe { usage.assume_init() }.ri_phys_footprint
    }

    fn from_malloc(ptr: *const u8) -> bool {
        // SAFETY: only looks the pointer up in the registered malloc zones.
        !unsafe { libc::malloc_zone_from_ptr(ptr.cast()) }.is_null()
    }

    fn patterned(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8 | 1).collect()
    }

    fn assert_patterned(bytes: &[u8]) {
        let wrong = bytes
            .iter()
            .enumerate()
            .find(|(index, byte)| **byte != ((index % 251) as u8 | 1));
        assert_eq!(wrong, None, "a resize changed the block's bytes");
    }

    #[test]
    fn freed_large_blocks_leave_the_process_footprint() {
        const BLOCKS: usize = 16;
        const BLOCK_BYTES: usize = 4 * 1024 * 1024;
        let blocks: Vec<Vec<u8>> = (0..BLOCKS).map(|_| vec![0xA5; BLOCK_BYTES]).collect();
        let held = footprint_bytes();
        drop(blocks);
        let released = held.saturating_sub(footprint_bytes());
        let freed = (BLOCKS * BLOCK_BYTES) as u64;
        assert!(
            released >= freed / 2,
            "freeing {freed} bytes of large blocks released only {released} bytes of footprint"
        );
    }

    #[test]
    fn large_blocks_get_their_own_pages_and_small_ones_stay_with_malloc() {
        let small = vec![1_u8; MAPPED_BLOCK_MIN_BYTES - 1];
        let large = vec![1_u8; MAPPED_BLOCK_MIN_BYTES];
        let tiny = Box::new([0_u8; 256]);
        assert!(from_malloc(small.as_ptr()), "a small block left malloc");
        assert!(from_malloc(tiny.as_ptr()), "a tiny block left malloc");
        assert!(
            !from_malloc(large.as_ptr()),
            "a large block stayed with malloc"
        );
        assert_eq!(large.as_ptr() as usize % page_size(), 0);
    }

    #[test]
    fn resizing_across_and_within_mapped_sizes_keeps_the_bytes() {
        fn grow_to(bytes: &mut Vec<u8>, len: usize) {
            bytes.reserve_exact(len - bytes.len());
            bytes.extend((bytes.len()..len).map(|index| (index % 251) as u8 | 1));
        }
        let threshold = MAPPED_BLOCK_MIN_BYTES;
        let mut bytes = patterned(1024);
        assert!(from_malloc(bytes.as_ptr()));

        grow_to(&mut bytes, 2 * threshold + 3);
        assert!(
            !from_malloc(bytes.as_ptr()),
            "growing past the threshold kept malloc"
        );
        assert_patterned(&bytes);

        grow_to(&mut bytes, 8 * threshold);
        assert_patterned(&bytes);

        bytes.truncate(threshold + threshold / 2);
        bytes.shrink_to_fit();
        assert!(!from_malloc(bytes.as_ptr()));
        assert_patterned(&bytes);

        bytes.truncate(threshold / 16);
        bytes.shrink_to_fit();
        assert!(
            from_malloc(bytes.as_ptr()),
            "shrinking below the threshold stayed mapped"
        );
        assert_patterned(&bytes);
    }

    #[test]
    fn shrinking_a_large_block_returns_the_pages_it_no_longer_needs() {
        const HELD_BYTES: usize = 64 * 1024 * 1024;
        const KEPT_BYTES: usize = 1024 * 1024;
        let mut bytes = vec![7_u8; HELD_BYTES];
        let held = footprint_bytes();
        bytes.truncate(KEPT_BYTES);
        bytes.shrink_to_fit();
        let released = held.saturating_sub(footprint_bytes());
        assert!(
            released >= (HELD_BYTES / 2) as u64,
            "shrinking a {HELD_BYTES}-byte block to {KEPT_BYTES} released only {released} bytes"
        );
        assert!(bytes.iter().all(|byte| *byte == 7));
    }

    #[test]
    fn zeroed_large_blocks_read_as_zero() {
        let zeroed = vec![0_u8; 3 * MAPPED_BLOCK_MIN_BYTES + 5];
        assert!(!from_malloc(zeroed.as_ptr()));
        assert!(zeroed.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn over_aligned_large_blocks_stay_with_malloc() {
        let align = page_size() * 4;
        let layout = Layout::from_size_align(MAPPED_BLOCK_MIN_BYTES * 2, align).unwrap();
        let allocator = SystemWithMappedLargeBlocks;
        // SAFETY: allocated and freed with the same layout.
        unsafe {
            let block = allocator.alloc(layout);
            assert!(!block.is_null());
            assert_eq!(block as usize % align, 0);
            assert!(from_malloc(block), "an over-aligned block was mapped");
            block.write_bytes(3, layout.size());
            allocator.dealloc(block, layout);
        }
    }
}
