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
//!
//! A mapped block costs about 35–45 µs per MiB to allocate, touch and free,
//! against malloc reusing pages it holds: fine for packument bodies and
//! tarball buffers, not for a buffer of 128 KiB or more allocated afresh in
//! a hot loop.

use std::alloc::{GlobalAlloc, Layout, System};

/// Blocks at least this large are mapped on their own. At 16 KiB the page
/// rounding and system calls made installs slower and peak higher; from 64
/// to 256 KiB the peaks stayed within a few MiB of each other, and this maps
/// fewer blocks than 64 KiB for the same saving.
pub(crate) const MAPPED_BLOCK_MIN_BYTES: usize = 128 * 1024;

/// The smallest page size macOS uses. A mapping satisfies any alignment up
/// to it, so checking a block's alignment needn't read `vm_page_size`.
const SMALLEST_PAGE_SIZE: usize = 4096;

/// `VM_MEMORY_APPLICATION_SPECIFIC_1` from `<mach/vm_statistics.h>`.
const VM_MEMORY_APPLICATION_SPECIFIC_1: u32 = 240;

/// Marks the mapped blocks so `vmmap` lists them apart from other mappings
/// (`VM_MAKE_TAG`, passed as the descriptor of an anonymous mapping and in
/// the flags of `vm_allocate`).
const MAPPED_BLOCK_TAG: libc::c_int = (VM_MEMORY_APPLICATION_SPECIFIC_1 << 24) as libc::c_int;

/// `VM_FLAGS_FIXED` from `<mach/vm_statistics.h>`: allocate exactly at the
/// given address, failing if anything is mapped there.
const VM_FLAGS_FIXED: libc::c_int = 0;

unsafe extern "C" {
    /// The task port `mach_task_self()` returns.
    static mach_task_self_: libc::mach_port_t;
}

pub(crate) struct SystemWithMappedLargeBlocks;

#[inline]
fn page_size() -> usize {
    // SAFETY: the system sets `vm_page_size` before any code of ours runs and
    // never changes it.
    unsafe { libc::vm_page_size }
}

#[inline]
fn is_mapped(size: usize, align: usize) -> bool {
    size >= MAPPED_BLOCK_MIN_BYTES && (align <= SMALLEST_PAGE_SIZE || align <= page_size())
}

/// The length of the mapping that holds a block of `size` bytes. A `Layout`'s
/// size is at most `isize::MAX`, so rounding it up to a page can't overflow.
#[inline]
fn mapping_len(size: usize) -> usize {
    let page = page_size();
    (size + page - 1) & !(page - 1)
}

/// `len` bytes of fresh, zeroed anonymous pages, or null when the system has
/// no room.
unsafe fn map_pages(len: usize) -> *mut u8 {
    // SAFETY: an anonymous private mapping at an address the system picks
    // never replaces an existing mapping.
    let pages = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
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

/// Maps `len` bytes of fresh pages exactly at `start`; false when any of that
/// range is already mapped, which it then leaves alone.
unsafe fn map_pages_at(start: *mut u8, len: usize) -> bool {
    let mut address = start as libc::vm_address_t;
    // SAFETY: a fixed allocation without `VM_FLAGS_OVERWRITE` fails rather
    // than replace anything mapped in the range.
    let status = unsafe {
        libc::vm_allocate(
            mach_task_self_,
            &raw mut address,
            len as libc::vm_size_t,
            VM_FLAGS_FIXED | MAPPED_BLOCK_TAG,
        )
    };
    status == libc::KERN_SUCCESS
}

unsafe fn unmap_pages(start: *mut u8, len: usize) {
    // SAFETY: the callers pass a page-aligned range this allocator mapped and
    // nothing else uses.
    let status = unsafe { libc::munmap(start.cast(), len) };
    if cfg!(debug_assertions) && status != 0 {
        // A panic mustn't unwind out of the global allocator, and formatting
        // one would allocate inside it.
        const FAILED: &[u8] = b"lpm: unmapping a mapped block failed\n";
        // SAFETY: writes a static buffer to stderr.
        unsafe { libc::write(libc::STDERR_FILENO, FAILED.as_ptr().cast(), FAILED.len()) };
        std::process::abort();
    }
}

#[cold]
#[inline(never)]
unsafe fn map_block(size: usize) -> *mut u8 {
    // SAFETY: fresh pages for a block no one else holds.
    unsafe { map_pages(mapping_len(size)) }
}

#[cold]
#[inline(never)]
unsafe fn unmap_block(ptr: *mut u8, size: usize) {
    // SAFETY: a block of this size came from `map_block` with this length,
    // or kept it through `realloc`.
    unsafe { unmap_pages(ptr, mapping_len(size)) }
}

// The entry points stay out of line: inlined into every allocation and drop
// site, the size check grew the binary by about 1 MB, for no measurable gain.
unsafe impl GlobalAlloc for SystemWithMappedLargeBlocks {
    #[inline(never)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if is_mapped(layout.size(), layout.align()) {
            // SAFETY: `map_block` returns fresh pages or null.
            unsafe { map_block(layout.size()) }
        } else {
            // SAFETY: forwarded with the caller's guarantees.
            unsafe { System.alloc(layout) }
        }
    }

    #[inline(never)]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if is_mapped(layout.size(), layout.align()) {
            // SAFETY: fresh anonymous pages are zeroed, and left unwritten
            // they cost nothing until touched.
            unsafe { map_block(layout.size()) }
        } else {
            // SAFETY: forwarded with the caller's guarantees.
            unsafe { System.alloc_zeroed(layout) }
        }
    }

    #[inline(never)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if is_mapped(layout.size(), layout.align()) {
            // SAFETY: `is_mapped` is a function of the layout, which is the
            // one the block was mapped or last resized with.
            unsafe { unmap_block(ptr, layout.size()) }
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
/// when they are free. Otherwise the block moves to a new mapping, and on
/// failure stays where it was.
#[cold]
#[inline(never)]
unsafe fn resize_mapped(ptr: *mut u8, old_size: usize, new_size: usize) -> *mut u8 {
    let old_len = mapping_len(old_size);
    let new_len = mapping_len(new_size);
    if new_len == old_len {
        return ptr;
    }
    if new_len < old_len {
        // SAFETY: the tail pages belong to this block and hold nothing the
        // smaller block keeps.
        unsafe { unmap_pages(ptr.wrapping_add(new_len), old_len - new_len) };
        return ptr;
    }
    // SAFETY: the range right after this block's mapping, taken only if free.
    if unsafe { map_pages_at(ptr.wrapping_add(old_len), new_len - old_len) } {
        return ptr;
    }
    // SAFETY: a fresh mapping for the whole block; the old one goes only once
    // its bytes are copied.
    unsafe {
        let moved = map_pages(new_len);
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

    /// Set in the child process a footprint test re-runs itself in.
    const ALONE_IN_PROCESS: &str = "LPM_ALLOCATOR_TEST_ALONE_IN_PROCESS";

    /// Runs the calling test again, alone, in a fresh process, so the
    /// footprint it measures can't move with other tests' allocations.
    /// Returns true in that child, where the test does its work.
    fn alone_in_process(test: &str) -> bool {
        if std::env::var_os(ALONE_IN_PROCESS).is_some() {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                &format!("macos_allocator::tests::{test}"),
                "--exact",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(ALONE_IN_PROCESS, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{test} failed alone in its own process:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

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
        if !alone_in_process("freed_large_blocks_leave_the_process_footprint") {
            return;
        }
        const BLOCKS: usize = 16;
        const BLOCK_BYTES: usize = 4 * 1024 * 1024;
        let blocks: Vec<Vec<u8>> = (0..BLOCKS).map(|_| vec![0xA5; BLOCK_BYTES]).collect();
        std::hint::black_box(&blocks);
        let held = footprint_bytes();
        drop(blocks);
        let released = held.saturating_sub(footprint_bytes());
        let freed = (BLOCKS * BLOCK_BYTES) as u64;
        assert!(
            released >= freed * 9 / 10,
            "freeing {freed} bytes of large blocks released only {released} bytes of footprint"
        );
    }

    #[test]
    fn shrinking_a_large_block_returns_the_pages_it_no_longer_needs() {
        if !alone_in_process("shrinking_a_large_block_returns_the_pages_it_no_longer_needs") {
            return;
        }
        const HELD_BYTES: usize = 64 * 1024 * 1024;
        const KEPT_BYTES: usize = 1024 * 1024;
        let mut bytes = vec![7_u8; HELD_BYTES];
        std::hint::black_box(&bytes);
        let held = footprint_bytes();
        bytes.truncate(KEPT_BYTES);
        bytes.shrink_to_fit();
        let released = held.saturating_sub(footprint_bytes());
        assert!(
            released >= ((HELD_BYTES - KEPT_BYTES) * 9 / 10) as u64,
            "shrinking a {HELD_BYTES}-byte block to {KEPT_BYTES} released only {released} bytes"
        );
        assert!(bytes.iter().all(|byte| *byte == 7));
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
    fn a_growing_block_moves_when_the_pages_after_it_are_taken() {
        let allocator = SystemWithMappedLargeBlocks;
        let page = page_size();
        let layout = Layout::from_size_align(MAPPED_BLOCK_MIN_BYTES, 1).unwrap();
        // SAFETY: allocated, resized and freed with matching layouts; the
        // blocker is mapped and unmapped here.
        unsafe {
            // A block whose next page this test can take, so the growth below
            // must move it.
            let mut passed_over = Vec::new();
            let (block, tail) = loop {
                let block = allocator.alloc(layout);
                assert!(!block.is_null());
                let tail = block.wrapping_add(mapping_len(layout.size()));
                if map_pages_at(tail, page) {
                    break (block, tail);
                }
                passed_over.push(block);
                assert!(
                    passed_over.len() < 64,
                    "never found a block with a free page after it"
                );
            };
            for other in passed_over {
                allocator.dealloc(other, layout);
            }
            std::ptr::copy_nonoverlapping(patterned(layout.size()).as_ptr(), block, layout.size());

            let grown = allocator.realloc(block, layout, layout.size() + 3 * page);
            assert!(!grown.is_null());
            assert_ne!(grown, block, "grew over a page someone else mapped");
            unmap_pages(tail, page);
            assert_patterned(std::slice::from_raw_parts(grown, layout.size()));
            allocator.dealloc(
                grown,
                Layout::from_size_align(layout.size() + 3 * page, 1).unwrap(),
            );
        }
    }

    #[test]
    fn resizing_within_the_same_pages_keeps_the_block_in_place() {
        let allocator = SystemWithMappedLargeBlocks;
        let layout = Layout::from_size_align(MAPPED_BLOCK_MIN_BYTES + 1, 1).unwrap();
        // SAFETY: allocated, resized and freed with matching layouts.
        unsafe {
            let block = allocator.alloc(layout);
            assert!(!block.is_null());
            block.write_bytes(9, layout.size());
            let same_pages = mapping_len(layout.size()) - 1;
            let resized = allocator.realloc(block, layout, same_pages);
            assert_eq!(resized, block);
            assert!(
                std::slice::from_raw_parts(resized, layout.size())
                    .iter()
                    .all(|byte| *byte == 9)
            );
            allocator.dealloc(resized, Layout::from_size_align(same_pages, 1).unwrap());
        }
    }

    #[test]
    fn zeroed_large_blocks_read_as_zero() {
        let zeroed = vec![0_u8; 3 * MAPPED_BLOCK_MIN_BYTES + 5];
        assert!(!from_malloc(zeroed.as_ptr()));
        assert!(zeroed.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn over_aligned_large_blocks_stay_with_malloc_through_a_resize() {
        let align = page_size() * 4;
        let layout = Layout::from_size_align(MAPPED_BLOCK_MIN_BYTES * 2, align).unwrap();
        let allocator = SystemWithMappedLargeBlocks;
        // SAFETY: allocated, resized and freed with matching layouts.
        unsafe {
            let block = allocator.alloc(layout);
            assert!(!block.is_null());
            assert_eq!(block as usize % align, 0);
            assert!(from_malloc(block), "an over-aligned block was mapped");
            block.write_bytes(3, layout.size());
            let grown_size = layout.size() * 2;
            let grown = allocator.realloc(block, layout, grown_size);
            assert!(!grown.is_null());
            assert_eq!(grown as usize % align, 0);
            assert!(from_malloc(grown), "resizing mapped an over-aligned block");
            assert!(
                std::slice::from_raw_parts(grown, layout.size())
                    .iter()
                    .all(|byte| *byte == 3)
            );
            allocator.dealloc(grown, Layout::from_size_align(grown_size, align).unwrap());
        }
    }
}
