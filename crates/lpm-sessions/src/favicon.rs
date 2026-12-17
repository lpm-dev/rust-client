//! Local, zero-network project favicon discovery and deterministic fallback icons.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// Maximum favicon file size read from a checkout.
pub const MAX_FAVICON_BYTES: usize = 256 * 1024;
/// Maximum decoded width or height accepted for a project favicon, preventing
/// highly-compressed decompression bombs from stalling the UI thread.
pub const MAX_FAVICON_DIMENSION: u32 = 1024;
const MAX_CACHED_PROJECTS: usize = 64;
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(30);
const FOUND_RECHECK_TTL: Duration = Duration::from_secs(30);

const CANDIDATE_PATHS: &[&str] = &[
    "app/icon.png",
    "src/app/icon.png",
    "app/apple-icon.png",
    "src/app/apple-icon.png",
    "public/favicon.png",
    "public/apple-touch-icon.png",
    "public/icon.png",
    "public/favicon.ico",
    "static/favicon.png",
    "static/favicon.ico",
    "assets/favicon.png",
    "assets/icon.png",
    "assets/favicon.ico",
    "app/favicon.ico",
    "src/app/favicon.ico",
    "favicon.png",
    "favicon.ico",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
        }
    }
}

#[derive(Debug, Clone)]
enum CachedEntry {
    Found {
        rel_path: &'static str,
        stamp: FileStamp,
        bytes: Arc<[u8]>,
        checked_at: Instant,
    },
    Missing {
        checked_at: Instant,
    },
}

impl CachedEntry {
    fn checked_at(&self) -> Instant {
        match self {
            Self::Found { checked_at, .. } | Self::Missing { checked_at } => *checked_at,
        }
    }
}

/// Caches validated raster favicon bytes per project directory so refreshes
/// avoid repeatedly probing the filesystem.
#[derive(Debug, Default)]
pub struct FaviconCache {
    entries: HashMap<PathBuf, CachedEntry>,
}

impl FaviconCache {
    /// Returns validated raster favicon bytes for `project_dir`, if a safe
    /// PNG or ICO file exists at one of the standard project locations.
    pub fn load(&mut self, project_dir: &Path) -> Option<Arc<[u8]>> {
        self.load_at(project_dir, Instant::now())
    }

    fn load_at(&mut self, project_dir: &Path, now: Instant) -> Option<Arc<[u8]>> {
        if let Some(entry) = self.entries.get_mut(project_dir) {
            match entry {
                CachedEntry::Found {
                    rel_path,
                    stamp,
                    bytes,
                    checked_at,
                } => {
                    if now.saturating_duration_since(*checked_at) < FOUND_RECHECK_TTL {
                        if stat_safe_candidate(project_dir, rel_path) == Some(*stamp) {
                            return Some(Arc::clone(bytes));
                        }
                    } else {
                        // Only check higher-priority candidates on TTL expiry; if none appeared
                        // and the current file's stamp matches, keep the existing Arc pointer
                        // so downstream image caches never thrash.
                        if let Some((better_rel, better_stamp, better_bytes)) =
                            discover_favicon_before(project_dir, rel_path)
                        {
                            let better_arc: Arc<[u8]> = Arc::from(better_bytes);
                            *entry = CachedEntry::Found {
                                rel_path: better_rel,
                                stamp: better_stamp,
                                bytes: Arc::clone(&better_arc),
                                checked_at: now,
                            };
                            return Some(better_arc);
                        }
                        if stat_safe_candidate(project_dir, rel_path) == Some(*stamp) {
                            *checked_at = now;
                            return Some(Arc::clone(bytes));
                        }
                    }
                }
                CachedEntry::Missing { checked_at } => {
                    if now.saturating_duration_since(*checked_at) < NEGATIVE_CACHE_TTL {
                        return None;
                    }
                }
            }
        }

        if self.entries.len() >= MAX_CACHED_PROJECTS && !self.entries.contains_key(project_dir) {
            self.evict_oldest();
        }

        match discover_favicon(project_dir) {
            Some((rel_path, stamp, bytes)) => {
                let bytes: Arc<[u8]> = Arc::from(bytes);
                self.entries.insert(
                    project_dir.to_path_buf(),
                    CachedEntry::Found {
                        rel_path,
                        stamp,
                        bytes: Arc::clone(&bytes),
                        checked_at: now,
                    },
                );
                Some(bytes)
            }
            None => {
                self.entries.insert(
                    project_dir.to_path_buf(),
                    CachedEntry::Missing { checked_at: now },
                );
                None
            }
        }
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest_key) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.checked_at())
            .map(|(path, _)| path.clone())
        {
            self.entries.remove(&oldest_key);
        }
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&Path) -> bool) {
        self.entries.retain(|path, _| keep(path.as_path()));
    }
}

/// Curated, legible sRGB tile palette for projects without a raster favicon.
const FALLBACK_PALETTE: &[(f64, f64, f64)] = &[
    (0.91, 0.35, 0.16),
    (0.15, 0.45, 0.88),
    (0.11, 0.62, 0.45),
    (0.42, 0.34, 0.85),
    (0.84, 0.52, 0.10),
    (0.12, 0.58, 0.68),
    (0.80, 0.24, 0.45),
    (0.36, 0.43, 0.53),
];

/// Returns an uppercase initial and deterministic sRGB tile color for `name`.
pub fn project_monogram(name: &str) -> (char, (f64, f64, f64)) {
    let initial = name
        .chars()
        .find(|ch| ch.is_ascii_alphanumeric())
        .map_or('L', |ch| ch.to_ascii_uppercase());
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let color = FALLBACK_PALETTE[(hash as usize) % FALLBACK_PALETTE.len()];
    (initial, color)
}

/// Validates that `bytes` represent a supported PNG or ICO favicon whose
/// declared pixel dimensions stay within [`MAX_FAVICON_DIMENSION`].
pub fn is_supported_raster_image(bytes: &[u8]) -> bool {
    is_valid_bounded_png(bytes) || is_valid_bounded_ico(bytes)
}

fn is_valid_bounded_png(bytes: &[u8]) -> bool {
    // 8-byte PNG signature + 4-byte IHDR length + 4-byte "IHDR" + 13-byte IHDR body + 4-byte CRC.
    if bytes.len() < 33 {
        return false;
    }
    if !bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return false;
    }
    let ihdr_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if ihdr_len != 13 || &bytes[12..16] != b"IHDR" {
        return false;
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let bit_depth = bytes[24];
    let color_type = bytes[25];
    let compression = bytes[26];
    let filter = bytes[27];
    let interlace = bytes[28];

    if width == 0 || height == 0 || width > MAX_FAVICON_DIMENSION || height > MAX_FAVICON_DIMENSION
    {
        return false;
    }
    if compression != 0 || filter != 0 || interlace > 1 {
        return false;
    }
    matches!(
        (color_type, bit_depth),
        (0, 1 | 2 | 4 | 8 | 16) | (2, 8 | 16) | (3, 1 | 2 | 4 | 8) | (4, 8 | 16) | (6, 8 | 16)
    )
}

fn is_valid_bounded_ico(bytes: &[u8]) -> bool {
    // 6-byte ICONDIR + at least one 16-byte ICONDIRENTRY.
    if bytes.len() < 22 || !bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return false;
    }
    let count = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
    if count == 0 || count > 32 {
        return false;
    }
    let Some(dir_end) = count.checked_mul(16).and_then(|n| n.checked_add(6)) else {
        return false;
    };
    if bytes.len() < dir_end {
        return false;
    }

    let mut has_valid_entry = false;
    for index in 0..count {
        let off = 6 + index * 16;
        let declared_w = match bytes[off] {
            0 => 256u32,
            w => u32::from(w),
        };
        let declared_h = match bytes[off + 1] {
            0 => 256u32,
            h => u32::from(h),
        };
        let img_size = u32::from_le_bytes([
            bytes[off + 8],
            bytes[off + 9],
            bytes[off + 10],
            bytes[off + 11],
        ]) as usize;
        let img_offset = u32::from_le_bytes([
            bytes[off + 12],
            bytes[off + 13],
            bytes[off + 14],
            bytes[off + 15],
        ]) as usize;
        if img_size == 0 || img_offset < dir_end {
            return false;
        }
        let Some(img_end) = img_offset.checked_add(img_size) else {
            return false;
        };
        if img_end > bytes.len() {
            return false;
        }
        let payload = &bytes[img_offset..img_end];
        if payload.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
            if !is_valid_bounded_png(payload) {
                return false;
            }
            has_valid_entry = true;
        } else if payload.len() >= 40 {
            // DIB (BITMAPINFOHEADER): only uncompressed RGB (BI_RGB = 0) with standard bit depths.
            let dib_size = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let dib_w = i32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
            let dib_h = i32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
            let bit_count = u16::from_le_bytes([payload[14], payload[15]]);
            let compression =
                u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
            if dib_size < 40
                || dib_w <= 0
                || dib_h == 0
                || compression != 0
                || !matches!(bit_count, 1 | 4 | 8 | 24 | 32)
            {
                return false;
            }
            let dib_w_u = dib_w as u32;
            let dib_h_u = dib_h.unsigned_abs();
            // ICO DIB heights are commonly 2x the icon height (XOR + AND mask).
            let effective_h = dib_h_u.div_ceil(2);
            if dib_w_u > MAX_FAVICON_DIMENSION
                || effective_h > MAX_FAVICON_DIMENSION
                || declared_w > MAX_FAVICON_DIMENSION
                || declared_h > MAX_FAVICON_DIMENSION
            {
                return false;
            }
            has_valid_entry = true;
        } else {
            return false;
        }
    }
    has_valid_entry
}

fn discover_favicon(project_dir: &Path) -> Option<(&'static str, FileStamp, Vec<u8>)> {
    discover_favicon_in(project_dir, CANDIDATE_PATHS)
}

fn discover_favicon_before(
    project_dir: &Path,
    stop_at: &str,
) -> Option<(&'static str, FileStamp, Vec<u8>)> {
    let idx = CANDIDATE_PATHS.iter().position(|&p| p == stop_at)?;
    discover_favicon_in(project_dir, &CANDIDATE_PATHS[..idx])
}

fn discover_favicon_in(
    project_dir: &Path,
    candidates: &[&'static str],
) -> Option<(&'static str, FileStamp, Vec<u8>)> {
    for &rel in candidates {
        let Some(file) = open_relative_no_symlinks(project_dir, rel) else {
            continue;
        };
        if let Some((stamp, bytes)) = read_safe_favicon(file) {
            return Some((rel, stamp, bytes));
        }
    }
    None
}

fn stat_safe_candidate(project_dir: &Path, rel: &str) -> Option<FileStamp> {
    let file = open_relative_no_symlinks(project_dir, rel)?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_FAVICON_BYTES as u64 {
        return None;
    }
    Some(FileStamp::from_metadata(&meta))
}

/// Opens `rel` under `project_dir` while refusing symlinks at every intermediate
/// directory and at the final file component.
#[cfg(unix)]
fn open_relative_no_symlinks(project_dir: &Path, rel: &str) -> Option<File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let root_c = CString::new(project_dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: `root_c` is a valid NUL-terminated path and `O_RDONLY | O_DIRECTORY | O_CLOEXEC`
    // opens a directory descriptor without following any trailing non-directory.
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return None;
    }
    // SAFETY: `root_fd` is a newly opened owned file descriptor.
    let mut current_dir = unsafe { File::from_raw_fd(root_fd) };
    let mut parts = rel.split('/').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        let part_c = CString::new(part).ok()?;
        let is_last = parts.peek().is_none();
        let flags = if is_last {
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        use std::os::unix::io::AsRawFd;
        // SAFETY: `current_dir` holds a valid open directory fd and `part_c` is a single
        // NUL-terminated path segment; `O_NOFOLLOW` prevents symlink traversal at every hop.
        let next_fd = unsafe { libc::openat(current_dir.as_raw_fd(), part_c.as_ptr(), flags) };
        if next_fd < 0 {
            return None;
        }
        // SAFETY: `next_fd` is a newly opened owned file descriptor.
        let next_file = unsafe { File::from_raw_fd(next_fd) };
        if is_last {
            return Some(next_file);
        }
        current_dir = next_file;
    }
    None
}

#[cfg(not(unix))]
fn open_relative_no_symlinks(project_dir: &Path, rel: &str) -> Option<File> {
    let canonical_root = std::fs::canonicalize(project_dir).ok()?;
    let mut current = canonical_root.clone();
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        current.push(part);
        let meta = std::fs::symlink_metadata(&current).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
    }
    let canonical_candidate = std::fs::canonicalize(&current).ok()?;
    if !canonical_candidate.starts_with(&canonical_root) {
        return None;
    }
    File::open(canonical_candidate).ok()
}

fn read_safe_favicon(file: File) -> Option<(FileStamp, Vec<u8>)> {
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_FAVICON_BYTES as u64 {
        return None;
    }
    let stamp = FileStamp::from_metadata(&meta);
    let mut bytes = Vec::with_capacity(meta.len().min(MAX_FAVICON_BYTES as u64) as usize);
    file.take(MAX_FAVICON_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_FAVICON_BYTES || !is_supported_raster_image(&bytes) {
        return None;
    }
    Some((stamp, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_png(width: u32, height: u32) -> Vec<u8> {
        let mut png = Vec::with_capacity(45);
        png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&width.to_be_bytes());
        png.extend_from_slice(&height.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
        png.extend_from_slice(&[0; 4]); // placeholder CRC
        png
    }

    fn make_ico_with_dib(width: u8, height: u8, dib_w: i32, dib_h: i32) -> Vec<u8> {
        let mut ico = Vec::with_capacity(62);
        ico.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01, 0x00]); // ICONDIR (1 image)
        ico.extend_from_slice(&[width, height, 0, 0, 1, 0, 32, 0]);
        ico.extend_from_slice(&40u32.to_le_bytes()); // size
        ico.extend_from_slice(&22u32.to_le_bytes()); // offset
        // 40-byte BITMAPINFOHEADER
        ico.extend_from_slice(&40u32.to_le_bytes());
        ico.extend_from_slice(&dib_w.to_le_bytes());
        ico.extend_from_slice(&dib_h.to_le_bytes());
        ico.extend_from_slice(&1u16.to_le_bytes()); // planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // 32 bpp
        ico.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
        ico.resize(62, 0);
        ico
    }

    #[test]
    fn discovers_png_before_ico_and_caches_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let public = temp.path().join("public");
        std::fs::create_dir_all(&public).unwrap();
        let png = make_png(32, 32);
        let ico = make_ico_with_dib(16, 16, 16, 32);
        std::fs::write(public.join("favicon.ico"), &ico).unwrap();
        std::fs::write(public.join("favicon.png"), &png).unwrap();

        let mut cache = FaviconCache::default();
        let loaded = cache.load(temp.path()).expect("should find png");
        assert_eq!(&*loaded, &png[..]);
        let cached = cache.load(temp.path()).expect("should return cached");
        assert!(Arc::ptr_eq(&loaded, &cached));
    }

    #[test]
    fn rejects_symlink_on_file_or_intermediate_directory() {
        let temp = tempfile::tempdir().unwrap();
        let outside_dir = temp.path().join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let png = make_png(32, 32);
        std::fs::write(outside_dir.join("favicon.png"), &png).unwrap();

        let project_file_link = temp.path().join("project-file-link");
        let public = project_file_link.join("public");
        std::fs::create_dir_all(&public).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside_dir.join("favicon.png"), public.join("favicon.png"))
            .unwrap();

        let mut cache = FaviconCache::default();
        assert!(cache.load(&project_file_link).is_none());

        let project_dir_link = temp.path().join("project-dir-link");
        std::fs::create_dir_all(&project_dir_link).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_dir, project_dir_link.join("public")).unwrap();
        assert!(cache.load(&project_dir_link).is_none());
    }

    #[test]
    fn rejects_png_decompression_bombs_truncated_headers_and_oversized_files() {
        assert!(!is_supported_raster_image(&[
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13
        ]));
        assert!(!is_supported_raster_image(&make_png(16_384, 16_384)));
        assert!(!is_supported_raster_image(&make_png(0, 32)));
        assert!(is_supported_raster_image(&make_png(512, 512)));
        assert!(is_supported_raster_image(&make_ico_with_dib(
            32, 32, 32, 64
        )));
        assert!(!is_supported_raster_image(&make_ico_with_dib(
            32, 32, 4096, 8192
        )));

        let temp = tempfile::tempdir().unwrap();
        let public = temp.path().join("public");
        std::fs::create_dir_all(&public).unwrap();

        std::fs::write(public.join("favicon.png"), b"<svg><script/></svg>").unwrap();
        let mut cache = FaviconCache::default();
        assert!(cache.load(temp.path()).is_none());

        let mut huge = make_png(32, 32);
        huge.resize(MAX_FAVICON_BYTES + 1, 0);
        std::fs::write(public.join("favicon.png"), &huge).unwrap();
        let mut fresh = FaviconCache::default();
        assert!(fresh.load(temp.path()).is_none());
    }

    #[test]
    fn higher_priority_favicon_added_later_replaces_cached_icon_after_ttl() {
        let temp = tempfile::tempdir().unwrap();
        let public = temp.path().join("public");
        let app = temp.path().join("app");
        std::fs::create_dir_all(&public).unwrap();
        std::fs::create_dir_all(&app).unwrap();
        let ico = make_ico_with_dib(16, 16, 16, 32);
        let png = make_png(64, 64);
        std::fs::write(public.join("favicon.ico"), &ico).unwrap();

        let mut cache = FaviconCache::default();
        let t0 = Instant::now();
        let first = cache.load_at(temp.path(), t0).unwrap();
        assert_eq!(&*first, &ico[..]);

        std::fs::write(app.join("icon.png"), &png).unwrap();
        let upgraded = cache
            .load_at(temp.path(), t0 + FOUND_RECHECK_TTL + Duration::from_secs(1))
            .unwrap();
        assert_eq!(&*upgraded, &png[..]);
    }

    #[test]
    fn unchanged_favicon_preserves_cached_arc_pointer_across_ttl_recheck() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("app");
        std::fs::create_dir_all(&app).unwrap();
        let png = make_png(64, 64);
        std::fs::write(app.join("icon.png"), &png).unwrap();

        let mut cache = FaviconCache::default();
        let t0 = Instant::now();
        let first = cache.load_at(temp.path(), t0).unwrap();
        let rechecked = cache
            .load_at(temp.path(), t0 + FOUND_RECHECK_TTL + Duration::from_secs(1))
            .unwrap();
        assert!(Arc::ptr_eq(&first, &rechecked));
    }

    #[test]
    fn ico_dib_with_compressed_jpeg_or_png_header_is_rejected() {
        let mut jpeg_ico = make_ico_with_dib(32, 32, 32, 64);
        jpeg_ico[22 + 16..22 + 20].copy_from_slice(&4u32.to_le_bytes());
        assert!(!is_supported_raster_image(&jpeg_ico));
    }

    #[test]
    fn cache_evicts_oldest_entry_instead_of_clearing_all_projects() {
        let mut cache = FaviconCache::default();
        let base = Instant::now();
        for index in 0..=MAX_CACHED_PROJECTS {
            let path = PathBuf::from(format!("/nonexistent/project-{index}"));
            cache.load_at(&path, base + Duration::from_millis(index as u64));
        }
        assert_eq!(cache.entries.len(), MAX_CACHED_PROJECTS);
        assert!(
            !cache
                .entries
                .contains_key(&PathBuf::from("/nonexistent/project-0"))
        );
        assert!(cache.entries.contains_key(&PathBuf::from(format!(
            "/nonexistent/project-{MAX_CACHED_PROJECTS}"
        ))));
    }

    #[test]
    fn project_monogram_is_deterministic_and_handles_symbols() {
        let (ch, color) = project_monogram("@acme/storefront");
        assert_eq!(ch, 'A');
        assert_eq!(project_monogram("@acme/storefront"), (ch, color));
        assert_eq!(project_monogram("---").0, 'L');
    }
}
