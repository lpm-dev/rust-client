//! Local, zero-network project favicon discovery and deterministic fallback icons.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// Maximum favicon file size read from a checkout.
pub const MAX_FAVICON_BYTES: usize = 256 * 1024;
const MAX_CACHED_PROJECTS: usize = 64;
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(30);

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
        source: PathBuf,
        stamp: FileStamp,
        bytes: Arc<[u8]>,
    },
    Missing {
        checked_at: Instant,
    },
}

/// Caches validated raster favicon bytes per project directory so refreshes
/// avoid repeatedly probing the filesystem.
#[derive(Debug, Default)]
pub struct FaviconCache {
    entries: HashMap<PathBuf, CachedEntry>,
}

impl FaviconCache {
    /// Returns validated raster favicon bytes for `project_dir`, if a safe
    /// image file exists at one of the standard project locations.
    pub fn load(&mut self, project_dir: &Path) -> Option<Arc<[u8]>> {
        if let Some(entry) = self.entries.get(project_dir) {
            match entry {
                CachedEntry::Found {
                    source,
                    stamp,
                    bytes,
                } => {
                    if let Ok(meta) = std::fs::metadata(source)
                        && meta.is_file()
                        && FileStamp::from_metadata(&meta) == *stamp
                    {
                        return Some(Arc::clone(bytes));
                    }
                }
                CachedEntry::Missing { checked_at } => {
                    if checked_at.elapsed() < NEGATIVE_CACHE_TTL {
                        return None;
                    }
                }
            }
        }

        if self.entries.len() >= MAX_CACHED_PROJECTS && !self.entries.contains_key(project_dir) {
            self.entries.clear();
        }

        match discover_favicon(project_dir) {
            Some((source, stamp, bytes)) => {
                let bytes: Arc<[u8]> = Arc::from(bytes);
                self.entries.insert(
                    project_dir.to_path_buf(),
                    CachedEntry::Found {
                        source,
                        stamp,
                        bytes: Arc::clone(&bytes),
                    },
                );
                Some(bytes)
            }
            None => {
                self.entries.insert(
                    project_dir.to_path_buf(),
                    CachedEntry::Missing {
                        checked_at: Instant::now(),
                    },
                );
                None
            }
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

/// Validates that `bytes` start with a supported raster image header
/// (PNG, ICO, JPEG, GIF, or ICNS).
pub fn is_supported_raster_image(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    // PNG signature
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return true;
    }
    // ICO header: reserved=0, type=1 (icon), count>=1
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) && u16::from_le_bytes([bytes[4], bytes[5]]) >= 1
    {
        return true;
    }
    // JPEG SOI + marker prefix
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return true;
    }
    // GIF87a / GIF89a
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return true;
    }
    // Apple ICNS
    if bytes.starts_with(b"icns") {
        return true;
    }
    false
}

fn discover_favicon(project_dir: &Path) -> Option<(PathBuf, FileStamp, Vec<u8>)> {
    let canonical_root = std::fs::canonicalize(project_dir).ok()?;
    for rel in CANDIDATE_PATHS {
        let candidate = canonical_root.join(rel);
        if std::fs::symlink_metadata(&candidate).is_err() {
            continue;
        }
        let Ok(canonical_candidate) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        if !canonical_candidate.starts_with(&canonical_root) {
            continue;
        }
        if let Some((stamp, bytes)) = read_safe_favicon(&canonical_candidate) {
            return Some((canonical_candidate, stamp, bytes));
        }
    }
    None
}

fn open_regular_nofollow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts.open(path)
}

fn read_safe_favicon(path: &Path) -> Option<(FileStamp, Vec<u8>)> {
    let file = open_regular_nofollow(path).ok()?;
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

    const SAMPLE_PNG: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
    ];
    const SAMPLE_ICO: &[u8] = &[0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10];

    #[test]
    fn discovers_png_before_ico_and_caches_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let public = temp.path().join("public");
        std::fs::create_dir_all(&public).unwrap();
        std::fs::write(public.join("favicon.ico"), SAMPLE_ICO).unwrap();
        std::fs::write(public.join("favicon.png"), SAMPLE_PNG).unwrap();

        let mut cache = FaviconCache::default();
        let loaded = cache.load(temp.path()).expect("should find png");
        assert_eq!(&*loaded, SAMPLE_PNG);
        let cached = cache.load(temp.path()).expect("should return cached");
        assert!(Arc::ptr_eq(&loaded, &cached));
    }

    #[test]
    fn rejects_symlink_escaping_project_root() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside.png");
        std::fs::write(&outside, SAMPLE_PNG).unwrap();
        let project = temp.path().join("project");
        let public = project.join("public");
        std::fs::create_dir_all(&public).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, public.join("favicon.png")).unwrap();

        let mut cache = FaviconCache::default();
        assert!(cache.load(&project).is_none());
    }

    #[test]
    fn rejects_oversized_and_non_raster_files() {
        let temp = tempfile::tempdir().unwrap();
        let public = temp.path().join("public");
        std::fs::create_dir_all(&public).unwrap();

        // SVG disguised as favicon.png must be rejected.
        std::fs::write(public.join("favicon.png"), b"<svg><script/></svg>").unwrap();
        let mut cache = FaviconCache::default();
        assert!(cache.load(temp.path()).is_none());

        // Oversized PNG must be rejected.
        let mut huge = SAMPLE_PNG.to_vec();
        huge.resize(MAX_FAVICON_BYTES + 1, 0);
        std::fs::write(public.join("favicon.png"), &huge).unwrap();
        let mut fresh = FaviconCache::default();
        assert!(fresh.load(temp.path()).is_none());
    }

    #[test]
    fn project_monogram_is_deterministic_and_handles_symbols() {
        let (ch, color) = project_monogram("@acme/storefront");
        assert_eq!(ch, 'A');
        assert_eq!(project_monogram("@acme/storefront"), (ch, color));
        assert_eq!(project_monogram("---").0, 'L');
    }
}
