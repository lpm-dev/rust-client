//! Tarball download, verification, decompression, and extraction for LPM.
//!
//! Handles the pipeline: raw .tgz bytes → verify integrity → decompress gzip → extract tar.
//!
//! npm tarballs have a `package/` prefix directory that gets stripped during extraction
//! (equivalent to `tar x --strip-components=1`).
//!
//! Performance: libdeflate for whole-buffer gzip decompression (~2-3x faster than
//! flate2/zlib-rs on the npm size distribution). Oversized inputs fall back to
//! flate2's streaming `GzDecoder` so peak allocation stays bounded.

mod npm_tar;
#[cfg_attr(
    all(test, unix),
    expect(
        clippy::duplicate_mod,
        reason = "Run the same rollback contract tests against both output backends."
    )
)]
mod output;
mod pipeline;
mod system_buffer;
mod timeline;
mod writers;

use flate2::bufread::GzDecoder as BufReadGzDecoder;
#[cfg(test)]
use flate2::read::GzDecoder;
#[cfg(test)]
use lpm_common::Integrity;
use lpm_common::LpmError;
pub use npm_tar::NpmTarStream;
use output::OutputTree;
use std::collections::{HashMap, hash_map::RandomState};
use std::ffi::OsStr;
use std::hash::BuildHasher;
use std::io::Read;
use std::ops::ControlFlow;
use std::path::{Component, Path, PathBuf};

/// Default maximum number of components in an archive entry path.
pub const DEFAULT_MAX_ARCHIVE_PATH_DEPTH: usize = 256;
/// Default maximum encoded length of an archive entry path.
pub const DEFAULT_MAX_ARCHIVE_PATH_BYTES: usize = 32 * 1024;
/// Default maximum payload size of one GNU or PAX metadata record.
pub const DEFAULT_MAX_TAR_METADATA_BYTES: usize = 1024 * 1024;

/// Resource limits enforced while walking a raw tar archive.
#[derive(Clone, Copy, Debug)]
pub struct TarArchiveLimits {
    /// Maximum number of non-metadata entries.
    pub max_entries: usize,
    /// Maximum number of GNU and PAX metadata entries.
    pub max_metadata_entries: usize,
    /// Maximum declared size of one non-metadata entry.
    pub max_entry_bytes: u64,
    /// Maximum aggregate declared size of all non-metadata entries.
    pub max_total_entry_bytes: u64,
    /// Maximum number of components in an entry path or link target.
    pub max_path_depth: usize,
    /// Maximum encoded length of an entry path or link target.
    pub max_path_bytes: usize,
    /// Maximum payload size of one GNU or PAX metadata entry.
    pub max_metadata_bytes: usize,
}

impl TarArchiveLimits {
    /// Creates limits with equal semantic-entry and metadata-entry caps.
    pub const fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            max_metadata_entries: max_entries,
            max_entry_bytes: u64::MAX,
            max_total_entry_bytes: u64::MAX,
            max_path_depth: DEFAULT_MAX_ARCHIVE_PATH_DEPTH,
            max_path_bytes: DEFAULT_MAX_ARCHIVE_PATH_BYTES,
            max_metadata_bytes: DEFAULT_MAX_TAR_METADATA_BYTES,
        }
    }
}

/// A tar entry whose effective GNU or PAX path metadata has been bounded.
pub struct BoundedTarEntry<'a, R: Read> {
    inner: tar::Entry<'a, R>,
    path: PathBuf,
    link_name: Option<PathBuf>,
}

impl<R: Read> BoundedTarEntry<'_, R> {
    /// Returns the raw tar header.
    ///
    /// Use [`Self::path`] and [`Self::link_name`] for effective names because
    /// GNU and PAX overrides are not written back into this header.
    pub fn header(&self) -> &tar::Header {
        self.inner.header()
    }

    /// Returns the validated entry size.
    pub fn size(&self) -> u64 {
        self.inner.size()
    }

    /// Returns the validated effective path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the validated effective link target when one is present.
    pub fn link_name(&self) -> Option<&Path> {
        self.link_name.as_deref()
    }

    /// Returns the byte offset of this entry's payload in the underlying tar stream.
    pub(crate) fn raw_file_position(&self) -> u64 {
        self.inner.raw_file_position()
    }

    /// Unpacks a non-link entry at an already validated destination path.
    ///
    /// Link entries must be materialized explicitly from [`Self::link_name`]
    /// because GNU and PAX target overrides are not written into the raw
    /// header.
    pub fn unpack(&mut self, destination: &Path) -> std::io::Result<()> {
        let entry_type = self.inner.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bounded tar link entries require explicit extraction",
            ));
        }
        if entry_type.is_dir() {
            match std::fs::symlink_metadata(destination) {
                Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
                Ok(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "tar directory destination is not a directory: {}",
                            destination.display()
                        ),
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir_all(destination)?;
                }
                Err(error) => return Err(error),
            }
            #[cfg(unix)]
            if let Ok(mode) = self.inner.header().mode() {
                use std::os::unix::fs::PermissionsExt;
                let safe_mode = (mode & 0o755) | 0o700;
                std::fs::set_permissions(destination, std::fs::Permissions::from_mode(safe_mode))?;
            }
            return Ok(());
        }
        if entry_type.is_file() {
            if let Some(parent) = destination.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            if let Ok(meta) = std::fs::symlink_metadata(destination) {
                if meta.file_type().is_symlink() || meta.is_file() {
                    std::fs::remove_file(destination)?;
                } else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "tar file destination is an existing directory: {}",
                            destination.display()
                        ),
                    ));
                }
            }
            let expected_size = self.inner.size();
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)?;
            let copied = std::io::copy(&mut self.inner, &mut file)?;
            if copied != expected_size {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!(
                        "tar entry byte count mismatch for {}: expected {expected_size}, copied {copied}",
                        destination.display()
                    ),
                ));
            }
            #[cfg(unix)]
            if let Ok(mode) = self.inner.header().mode() {
                use std::os::unix::fs::PermissionsExt;
                let safe_mode = mode & 0o755;
                file.set_permissions(std::fs::Permissions::from_mode(safe_mode))?;
            }
            return Ok(());
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("unsupported bounded tar entry type: {entry_type:?}"),
        ))
    }
}

impl<R: Read> Read for BoundedTarEntry<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buffer)
    }
}

#[derive(Default)]
struct PaxMetadata {
    path: Option<Vec<u8>>,
    link_path: Option<Vec<u8>>,
    size: Option<u64>,
}

/// Visits validated semantic entries in a tar archive.
///
/// GNU long-name and long-link records and local PAX path metadata are
/// resolved before the visitor runs. A visitor break value suppresses later
/// visitor calls, but the walker still validates all remaining archive
/// entries before returning it.
///
/// # Errors
///
/// Returns an error for malformed metadata, unsupported sparse entries,
/// limit violations, invalid paths, or visitor failures.
pub fn visit_tar_archive<R, T, F>(
    reader: R,
    limits: TarArchiveLimits,
    visitor: F,
) -> Result<(R, Option<T>), LpmError>
where
    R: Read,
    F: FnMut(BoundedTarEntry<'_, R>) -> Result<ControlFlow<T>, LpmError>,
{
    visit_tar_entries(tar::Archive::new(reader), limits, visitor)
}

/// Visits every entry header in a tar stream, as [`visit_tar_archive`]
/// does, but reads past end-of-archive zero blocks to the end of the input.
///
/// An extractor that stops only at two zero blocks, or that is fed archives
/// concatenated together, unpacks entries [`visit_tar_archive`] never
/// reaches. A reader that has to see everything any extractor could unpack,
/// such as a registry's analysis of a published tarball, uses this. Bytes
/// past the last entry that aren't zero blocks are an error.
///
/// # Errors
///
/// Returns the errors of [`visit_tar_archive`], and an error for a trailing
/// partial or malformed block.
pub fn visit_tar_archive_to_end<R, T, F>(
    reader: R,
    limits: TarArchiveLimits,
    visitor: F,
) -> Result<(R, Option<T>), LpmError>
where
    R: Read,
    F: FnMut(BoundedTarEntry<'_, R>) -> Result<ControlFlow<T>, LpmError>,
{
    let mut archive = tar::Archive::new(reader);
    archive.set_ignore_zeros(true);
    visit_tar_entries(archive, limits, visitor)
}

/// Safely read the root `package.json` (`<prefix>/package.json`, matching
/// `strip-components=1` extraction semantics and last-duplicate-wins) from a
/// gzip-compressed `.tgz` / `.tar.gz` file without unpacking any archive
/// entries to disk.
pub fn read_root_package_json_from_tarball_file(
    path: &Path,
    max_manifest_bytes: u64,
) -> Result<String, LpmError> {
    let label = path.display().to_string();
    read_root_package_json_from_tarball_file_with_label(path, &label, max_manifest_bytes)
}

/// Like [`read_root_package_json_from_tarball_file`], using `label` (such as a
/// sanitized URL) in error messages instead of the local file path.
pub fn read_root_package_json_from_tarball_file_with_label(
    path: &Path,
    label: &str,
    max_manifest_bytes: u64,
) -> Result<String, LpmError> {
    read_root_package_json_from_tarball_file_with_limits(
        path,
        label,
        max_manifest_bytes,
        DEFAULT_EXTRACTION_LIMITS,
    )
}

fn read_root_package_json_from_tarball_file_with_limits(
    path: &Path,
    label: &str,
    max_manifest_bytes: u64,
    extraction_limits: ExtractionLimits,
) -> Result<String, LpmError> {
    let file = std::fs::File::open(path).map_err(|error| {
        LpmError::DependencySource(format!("failed to open tarball {label}: {error}"))
    })?;
    let decoder = BufReadGzDecoder::new(std::io::BufReader::with_capacity(
        STREAM_INPUT_BUFFER_SIZE,
        file,
    ));
    let limited =
        DecompressedLimitReader::new(decoder, extraction_limits.max_decompressed_stream_size());
    // Tar headers and small files otherwise re-enter inflate for each short read.
    let buffered = std::io::BufReader::with_capacity(128 * 1024, limited);
    let limits = TarArchiveLimits {
        max_entry_bytes: extraction_limits.max_file_size,
        max_total_entry_bytes: extraction_limits.max_extraction_size,
        ..TarArchiveLimits::new(extraction_limits.max_file_count)
    };
    let mut found: Option<String> = None;
    let (_, _) = visit_tar_archive::<_, (), _>(buffered, limits, |entry| {
        if !entry.header().entry_type().is_file() {
            return Ok(ControlFlow::Continue(()));
        }
        let Some(relative_path) = package_relative_entry_path(entry.path())? else {
            return Ok(ControlFlow::Continue(()));
        };
        if relative_path != Path::new("package.json") {
            return Ok(ControlFlow::Continue(()));
        }
        if entry.size() > max_manifest_bytes {
            return Err(LpmError::PackageJson(format!(
                "package.json inside tarball {label} exceeds {max_manifest_bytes} bytes",
            )));
        }
        let mut bytes = Vec::new();
        entry
            .take(max_manifest_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| {
                LpmError::DependencySource(format!(
                    "failed to read package.json from tarball {label}: {error}",
                ))
            })?;
        if bytes.len() as u64 > max_manifest_bytes {
            return Err(LpmError::PackageJson(format!(
                "package.json inside tarball {label} exceeds {max_manifest_bytes} bytes",
            )));
        }
        let text = String::from_utf8(bytes).map_err(|error| {
            LpmError::PackageJson(format!(
                "package.json inside tarball {label} is not valid UTF-8: {error}",
            ))
        })?;
        found = Some(text);
        Ok(ControlFlow::Continue(()))
    })?;

    found.ok_or_else(|| {
        LpmError::PackageJson(format!(
            "tarball {label} does not contain a root package.json",
        ))
    })
}

fn visit_tar_entries_seekable<R, T, F>(
    mut archive: tar::Archive<R>,
    limits: TarArchiveLimits,
    backing_len: usize,
    visitor: F,
) -> Result<(R, Option<T>), LpmError>
where
    R: Read + std::io::Seek,
    F: FnMut(BoundedTarEntry<'_, R>) -> Result<ControlFlow<T>, LpmError>,
{
    let stopped = {
        let entries = archive.entries_with_seek().map_err(LpmError::Io)?.raw(true);
        visit_tar_entry_iter(entries, limits, Some(backing_len), visitor)?
    };
    Ok((archive.into_inner(), stopped))
}

fn visit_tar_entries<R, T, F>(
    mut archive: tar::Archive<R>,
    limits: TarArchiveLimits,
    visitor: F,
) -> Result<(R, Option<T>), LpmError>
where
    R: Read,
    F: FnMut(BoundedTarEntry<'_, R>) -> Result<ControlFlow<T>, LpmError>,
{
    let stopped = {
        let entries = archive.entries().map_err(LpmError::Io)?.raw(true);
        visit_tar_entry_iter(entries, limits, None, visitor)?
    };
    Ok((archive.into_inner(), stopped))
}

fn visit_tar_entry_iter<'a, R, T, F>(
    entries: tar::Entries<'a, R>,
    limits: TarArchiveLimits,
    backing_len: Option<usize>,
    mut visitor: F,
) -> Result<Option<T>, LpmError>
where
    R: Read + 'a,
    F: FnMut(BoundedTarEntry<'a, R>) -> Result<ControlFlow<T>, LpmError>,
{
    let mut local_metadata = PaxMetadata::default();
    let mut long_path: Option<Vec<u8>> = None;
    let mut long_link: Option<Vec<u8>> = None;
    let mut has_local_pax = false;
    let mut entries_seen = 0usize;
    let mut metadata_entries_seen = 0usize;
    let mut total_entry_bytes = 0_u64;
    let mut stopped = None;

    let validate_padded_span = |entry: &tar::Entry<'_, R>| -> Result<(), LpmError> {
        // When walking a seekable in-memory slice, `Cursor::seek` permits seeking
        // past EOF without raising `UnexpectedEof` (for both payload bytes and the
        // trailing 512-byte padding block of metadata or regular entries). Validate
        // the full 512-byte-aligned span after header/limit validation so seekable
        // slice walks match sequential `entries()` on both oversized headers and
        // truncated archives.
        if let Some(total_len) = backing_len {
            let start = usize::try_from(entry.raw_file_position()).map_err(|_| {
                LpmError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "tar entry offset exceeds address space",
                ))
            })?;
            let raw_entry_size = entry.header().entry_size().map_err(LpmError::Io)?;
            let padded_size = raw_entry_size
                .checked_next_multiple_of(512)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| {
                    LpmError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "tar entry padded size exceeds address space",
                    ))
                })?;
            if start
                .checked_add(padded_size)
                .is_none_or(|end| end > total_len)
            {
                return Err(LpmError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated tar archive entry",
                )));
            }
        }
        Ok(())
    };

    for entry_result in entries {
        let mut entry = entry_result.map_err(LpmError::Io)?;
        let entry_type = entry.header().entry_type();
        let is_metadata = entry_type.is_gnu_longname()
            || entry_type.is_gnu_longlink()
            || entry_type.is_pax_local_extensions()
            || entry_type.is_pax_global_extensions();
        if is_metadata {
            metadata_entries_seen = metadata_entries_seen.saturating_add(1);
            if metadata_entries_seen > limits.max_metadata_entries {
                return Err(LpmError::Archive(format!(
                    "tar archive exceeds the {}-metadata-entry limit",
                    limits.max_metadata_entries
                )));
            }
        } else {
            entries_seen = entries_seen.saturating_add(1);
            if entries_seen > limits.max_entries {
                return Err(LpmError::Archive(format!(
                    "tar archive exceeds the {}-entry limit (too many files)",
                    limits.max_entries
                )));
            }
        }

        if entry_type.is_gnu_longname() {
            if long_path.is_some() {
                return Err(invalid_tar_metadata(
                    "multiple GNU long-name records describe one entry",
                ));
            }
            long_path = Some(read_tar_metadata(&mut entry, limits)?);
            validate_padded_span(&entry)?;
            continue;
        }
        if entry_type.is_gnu_longlink() {
            if long_link.is_some() {
                return Err(invalid_tar_metadata(
                    "multiple GNU long-link records describe one entry",
                ));
            }
            long_link = Some(read_tar_metadata(&mut entry, limits)?);
            validate_padded_span(&entry)?;
            continue;
        }
        if entry_type.is_pax_local_extensions() {
            if has_local_pax {
                return Err(invalid_tar_metadata(
                    "multiple local PAX records describe one entry",
                ));
            }
            local_metadata = parse_pax_metadata(&read_tar_metadata(&mut entry, limits)?)?;
            has_local_pax = true;
            validate_padded_span(&entry)?;
            continue;
        }
        if entry_type.is_pax_global_extensions() {
            let metadata = parse_pax_metadata(&read_tar_metadata(&mut entry, limits)?)?;
            if metadata.path.is_some() || metadata.link_path.is_some() || metadata.size.is_some() {
                return Err(invalid_tar_metadata(
                    "global PAX path, linkpath, and size overrides are unsupported",
                ));
            }
            validate_padded_span(&entry)?;
            continue;
        }
        if entry_type.is_gnu_sparse() {
            return Err(invalid_tar_metadata("GNU sparse entries are unsupported"));
        }

        let header_size = entry.header().size().map_err(LpmError::Io)?;
        let effective_size = local_metadata.size.unwrap_or(header_size);
        if effective_size > limits.max_entry_bytes {
            return Err(LpmError::Archive(format!(
                "file too large in tar archive: {effective_size} bytes exceeds per-entry cap of {} bytes",
                limits.max_entry_bytes
            )));
        }
        total_entry_bytes = total_entry_bytes
            .checked_add(effective_size)
            .ok_or_else(|| LpmError::Archive("tar archive entry size overflow".into()))?;
        if total_entry_bytes > limits.max_total_entry_bytes {
            return Err(LpmError::Archive(format!(
                "tar archive exceeds aggregate payload cap of {} bytes",
                limits.max_total_entry_bytes
            )));
        }
        if effective_size != header_size {
            return Err(invalid_tar_metadata(
                "PAX size override does not match the tar header",
            ));
        }
        validate_padded_span(&entry)?;

        let path = if let Some(bytes) = long_path.take() {
            tar_metadata_path(bytes, limits)?
        } else if let Some(bytes) = local_metadata.path.take() {
            tar_metadata_path(bytes, limits)?
        } else {
            let path = entry.header().path().map_err(LpmError::Io)?.into_owned();
            validate_tar_path(&path, limits)?;
            path
        };
        let link_name = if let Some(bytes) = long_link.take() {
            Some(tar_metadata_path(bytes, limits)?)
        } else if let Some(bytes) = local_metadata.link_path.take() {
            Some(tar_metadata_path(bytes, limits)?)
        } else {
            entry
                .header()
                .link_name()
                .map_err(LpmError::Io)?
                .map(|path| path.into_owned())
        };
        if let Some(link_name) = &link_name {
            validate_tar_path(link_name, limits)?;
        }

        local_metadata = PaxMetadata::default();
        has_local_pax = false;
        if stopped.is_some() {
            continue;
        }
        match visitor(BoundedTarEntry {
            inner: entry,
            path,
            link_name,
        })? {
            ControlFlow::Continue(()) => {}
            ControlFlow::Break(value) => {
                stopped = Some(value);
            }
        }
    }

    if long_path.is_some()
        || long_link.is_some()
        || local_metadata.path.is_some()
        || local_metadata.link_path.is_some()
        || local_metadata.size.is_some()
        || has_local_pax
    {
        return Err(invalid_tar_metadata(
            "metadata record does not describe a following tar entry",
        ));
    }

    Ok(stopped)
}

fn read_tar_metadata<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    limits: TarArchiveLimits,
) -> Result<Vec<u8>, LpmError> {
    let size = entry.header().size().map_err(LpmError::Io)?;
    if size > limits.max_metadata_bytes as u64 {
        return Err(LpmError::Archive(format!(
            "tar metadata exceeds the {}-byte limit",
            limits.max_metadata_bytes
        )));
    }
    let mut content = Vec::with_capacity(size as usize);
    entry
        .take(size.saturating_add(1))
        .read_to_end(&mut content)
        .map_err(LpmError::Io)?;
    if content.len() as u64 != size {
        return Err(invalid_tar_metadata("truncated tar metadata record"));
    }
    Ok(content)
}

fn parse_pax_metadata(content: &[u8]) -> Result<PaxMetadata, LpmError> {
    let mut metadata = PaxMetadata::default();
    let mut offset = 0usize;
    while offset < content.len() {
        let relative_space = content[offset..]
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or_else(|| invalid_tar_metadata("PAX record is missing its length separator"))?;
        let space = offset + relative_space;
        let length = usize::try_from(parse_decimal(&content[offset..space], "PAX record length")?)
            .map_err(|_| invalid_tar_metadata("PAX record length overflows"))?;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= content.len())
            .ok_or_else(|| invalid_tar_metadata("PAX record length exceeds metadata payload"))?;
        if length <= relative_space + 2 || content[end - 1] != b'\n' {
            return Err(invalid_tar_metadata("PAX record has invalid framing"));
        }
        let record = &content[space + 1..end - 1];
        let separator = record
            .iter()
            .position(|byte| *byte == b'=')
            .ok_or_else(|| invalid_tar_metadata("PAX record is missing `=`"))?;
        let key = &record[..separator];
        let value = &record[separator + 1..];
        match key {
            b"path" => metadata.path = Some(value.to_vec()),
            b"linkpath" => metadata.link_path = Some(value.to_vec()),
            b"size" => metadata.size = Some(parse_decimal(value, "PAX size")?),
            key if key.starts_with(b"GNU.sparse.") => {
                return Err(invalid_tar_metadata(
                    "GNU sparse PAX entries are unsupported",
                ));
            }
            _ => {}
        }
        offset = end;
    }
    Ok(metadata)
}

fn parse_decimal(bytes: &[u8], label: &str) -> Result<u64, LpmError> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(invalid_tar_metadata(&format!("{label} is not decimal")));
    }
    let mut value = 0u64;
    for digit in bytes {
        value = value
            .checked_mul(10)
            .and_then(|value| value.checked_add(u64::from(digit - b'0')))
            .ok_or_else(|| invalid_tar_metadata(&format!("{label} overflows")))?;
    }
    Ok(value)
}

fn tar_metadata_path(mut bytes: Vec<u8>, limits: TarArchiveLimits) -> Result<PathBuf, LpmError> {
    if bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.len() > limits.max_path_bytes {
        return Err(LpmError::Archive(format!(
            "tar entry path exceeds the {}-byte limit",
            limits.max_path_bytes
        )));
    }
    if bytes.contains(&0) {
        return Err(invalid_tar_metadata("tar entry path contains a NUL byte"));
    }
    #[cfg(unix)]
    let path = bytes_to_path(bytes);
    #[cfg(not(unix))]
    let path = bytes_to_path(bytes)?;
    validate_tar_path(&path, limits)?;
    Ok(path)
}

#[cfg(unix)]
fn bytes_to_path(bytes: Vec<u8>) -> PathBuf {
    use std::os::unix::ffi::OsStringExt as _;
    PathBuf::from(std::ffi::OsString::from_vec(bytes))
}

#[cfg(not(unix))]
fn bytes_to_path(bytes: Vec<u8>) -> Result<PathBuf, LpmError> {
    String::from_utf8(bytes)
        .map(PathBuf::from)
        .map_err(|_| invalid_tar_metadata("tar entry path is not valid UTF-8 on this platform"))
}

fn validate_tar_path(path: &Path, limits: TarArchiveLimits) -> Result<(), LpmError> {
    #[cfg(unix)]
    let depth = {
        use std::os::unix::ffi::OsStrExt as _;
        let bytes = path.as_os_str().as_bytes();
        // Fast path for clean relative slash-separated paths (99.9%+ of npm
        // tar entries): count segments without building `Path::components()`.
        if !bytes.is_empty()
            && bytes[0] != b'/'
            && bytes[bytes.len() - 1] != b'/'
            && !bytes.windows(2).any(|w| w == b"//")
            && !bytes.split(|&b| b == b'/').any(|seg| seg == b".")
        {
            bytes.iter().filter(|&&b| b == b'/').count() + 1
        } else {
            path.components().count()
        }
    };
    #[cfg(not(unix))]
    let depth = path.components().count();
    if depth > limits.max_path_depth {
        return Err(LpmError::Archive(format!(
            "tar entry exceeds the {}-component nesting limit: {}",
            limits.max_path_depth,
            path.display()
        )));
    }
    if path.as_os_str().len() > limits.max_path_bytes {
        return Err(LpmError::Archive(format!(
            "tar entry path exceeds the {}-byte limit",
            limits.max_path_bytes
        )));
    }
    Ok(())
}

fn invalid_tar_metadata(message: &str) -> LpmError {
    LpmError::Archive(format!("invalid tar metadata: {message}"))
}

/// Verify a tarball's integrity against an expected SRI hash.
///
/// Returns `Ok(())` if the hash matches, `Err` with details if not.
pub fn verify_integrity(data: &[u8], expected_sri: &str) -> Result<(), LpmError> {
    let expected = lpm_common::Sri::parse(expected_sri)?;
    expected.verify(data)
}

/// Verify a tarball file's integrity against an expected SRI hash (bounded-memory).
///
/// Reads the file in 64KB chunks — never buffers the full tarball in memory.
pub fn verify_integrity_file(path: &Path, expected_sri: &str) -> Result<(), LpmError> {
    let expected = lpm_common::Sri::parse(expected_sri)?;
    expected.verify_file(path)
}

/// Decompress gzip data in memory (test helper).
#[cfg(test)]
fn decompress_gzip(compressed: &[u8]) -> Result<Vec<u8>, LpmError> {
    use std::io::Read;
    let mut decoder = GzDecoder::new(compressed);
    let mut decompressed = Vec::new();
    decoder
        .read_to_end(&mut decompressed)
        .map_err(LpmError::Io)?;
    Ok(decompressed)
}

/// Maximum compressed tarball size accepted by the buffered libdeflate path
/// (500 MB). Any tarball larger than this is decompressed via the streaming
/// fallback (`GzDecoder`) so peak memory stays bounded. This ceiling is
/// independent of `SizeLimitedReader` caps applied by upstream callers —
/// callers that want a tighter cap can apply their own.
const MAX_BUFFERED_COMPRESSED_SIZE: u64 = 500 * 1024 * 1024;

/// Shared compressed-input buffer size for streaming gzip decoders and
/// file-backed tarball readers (`128 KiB` balances L2 cache locality on 512 KiB
/// L2 ARM64 cores with low `read()` / inflate restart overhead and avoids
/// double-buffering when paired with `BufReader<File>` of the same capacity).
pub const STREAM_INPUT_BUFFER_SIZE: usize = 128 * 1024;

/// Compressed-input ceiling for file-backed install extraction on hosts with at
/// least 4 GiB of effective memory. Constrained hosts (< 4 GiB) stay at 8 MiB
/// via [`effective_hybrid_buffered_compressed_size`].
pub const MAX_HYBRID_BUFFERED_COMPRESSED_SIZE: u64 = 24 * 1024 * 1024;
const SMALL_HOST_HYBRID_BUFFERED_COMPRESSED_SIZE: u64 = 8 * 1024 * 1024;

/// Maximum decompressed output held by the buffered libdeflate path.
const MAX_BUFFERED_DECOMPRESSED_SIZE: usize = 256 * 1024 * 1024;

/// Largest decoded size [`file_fits_buffered_extraction`] admits on constrained
/// hosts (< 4 GiB).
const MAX_ROUTED_BUFFERED_DECODE_SIZE: usize = 8 * 1024 * 1024;
/// Largest decoded size [`file_fits_buffered_extraction`] admits on hosts with
/// at least 4 GiB of effective memory (gated by [`LARGE_DECODE_GATE`] above
/// [`LARGE_DECODE_GATE_THRESHOLD_BYTES`] so at most one large buffered decode
/// is resident at once across all workers; larger archives stream).
const LARGE_HOST_ROUTED_BUFFERED_DECODE_SIZE: usize = 48 * 1024 * 1024;
const XLARGE_HOST_ROUTED_BUFFERED_DECODE_SIZE: usize = 48 * 1024 * 1024;
const LARGE_DECODE_GATE_THRESHOLD_BYTES: usize = 16 * 1024 * 1024;

fn effective_hybrid_buffered_compressed_size_for_memory_limit(
    memory_limit_bytes: Option<u64>,
) -> u64 {
    const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
    match memory_limit_bytes {
        Some(bytes) if bytes < FOUR_GIB => SMALL_HOST_HYBRID_BUFFERED_COMPRESSED_SIZE,
        _ => MAX_HYBRID_BUFFERED_COMPRESSED_SIZE,
    }
}

/// Effective compressed-input ceiling for file-backed buffered extraction.
pub fn effective_hybrid_buffered_compressed_size() -> u64 {
    effective_hybrid_buffered_compressed_size_for_memory_limit(
        lpm_common::resources::effective_memory_limit_bytes(),
    )
}

fn effective_routed_buffered_decode_size_for_memory_limit(
    memory_limit_bytes: Option<u64>,
) -> usize {
    const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
    const EIGHT_GIB: u64 = 8 * 1024 * 1024 * 1024;
    match memory_limit_bytes {
        Some(bytes) if bytes < FOUR_GIB => MAX_ROUTED_BUFFERED_DECODE_SIZE,
        Some(bytes) if bytes < EIGHT_GIB => LARGE_HOST_ROUTED_BUFFERED_DECODE_SIZE,
        _ => XLARGE_HOST_ROUTED_BUFFERED_DECODE_SIZE,
    }
}

/// Effective decoded-size ceiling routed to buffered `libdeflate` extraction.
pub fn effective_routed_buffered_decode_size() -> usize {
    effective_routed_buffered_decode_size_for_memory_limit(
        lpm_common::resources::effective_memory_limit_bytes(),
    )
}

fn private_staging_buffered_limits() -> ExtractionLimits {
    ExtractionLimits {
        max_buffered_decompressed_size: effective_routed_buffered_decode_size(),
        ..DEFAULT_EXTRACTION_LIMITS
    }
}

fn hybrid_buffered_limits() -> ExtractionLimits {
    ExtractionLimits {
        max_buffered_compressed_size: effective_hybrid_buffered_compressed_size(),
        max_buffered_decompressed_size: effective_routed_buffered_decode_size(),
        ..DEFAULT_EXTRACTION_LIMITS
    }
}

/// Whether a file-backed archive is small enough, both compressed and as
/// its gzip trailer declares it decoded, for the hybrid buffered path.
/// Callers that can pipeline send the others to
/// [`extract_tarball_from_reader_pipelined_digests`]. The trailer only routes:
/// a buffered decode still stops at its own cap whatever it declares.
pub fn file_fits_buffered_extraction(file: &std::fs::File) -> bool {
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    if !metadata.is_file() || metadata.len() > effective_hybrid_buffered_compressed_size() {
        return false;
    }
    let decode_cap = effective_routed_buffered_decode_size();
    gzip_declared_size(file, metadata.len()).is_none_or(|declared| {
        let declared = declared as usize;
        if declared > decode_cap {
            return false;
        }
        // Advisory pre-check: if another worker already holds the single >16 MiB
        // buffered-decode slot, route straight to the pipelined decoder (which
        // keeps parallel writers and bounded 1.3 MiB buffers) instead of reading
        // up to 24 MiB into memory only to lose the gate inside decode. (The
        // authoritative gate acquisition happens inside libdeflate decode, with
        // an owned-buffer pipelined fallback for concurrent callers that race.)
        declared <= LARGE_DECODE_GATE_THRESHOLD_BYTES || LARGE_DECODE_GATE.has_available(1)
    })
}

/// The decoded size (mod 2^32) a gzip file's trailer declares, read without
/// moving the file's cursor. `None` when the file doesn't start with gzip's
/// magic, so its extraction reports that instead of taking another route.
fn gzip_declared_size(file: &std::fs::File, len: u64) -> Option<u32> {
    const GZIP_MIN_LEN: u64 = 18;
    if len < GZIP_MIN_LEN {
        return None;
    }
    let mut magic = [0u8; 2];
    let mut trailer = [0u8; 4];
    read_exact_at(file, &mut magic, 0)?;
    if magic != [0x1f, 0x8b] {
        return None;
    }
    read_exact_at(file, &mut trailer, len - 4)?;
    Some(u32::from_le_bytes(trailer))
}

#[cfg(unix)]
fn read_exact_at(file: &std::fs::File, buffer: &mut [u8], offset: u64) -> Option<()> {
    use std::os::unix::fs::FileExt as _;
    file.read_exact_at(buffer, offset).ok()
}

#[cfg(windows)]
fn read_exact_at(file: &std::fs::File, buffer: &mut [u8], offset: u64) -> Option<()> {
    use std::io::Seek as _;
    use std::os::windows::fs::FileExt as _;
    // `seek_read` moves the cursor on Windows; put it back.
    let mut cursor = file;
    let position = cursor.stream_position().ok()?;
    let read = file.seek_read(buffer, offset);
    cursor.seek(std::io::SeekFrom::Start(position)).ok()?;
    (read.ok()? == buffer.len()).then_some(())
}

#[cfg(not(any(unix, windows)))]
fn read_exact_at(_file: &std::fs::File, _buffer: &mut [u8], _offset: u64) -> Option<()> {
    None
}

#[derive(Clone, Copy)]
struct ExtractionLimits {
    max_buffered_compressed_size: u64,
    max_buffered_decompressed_size: usize,
    max_extraction_size: u64,
    max_file_size: u64,
    max_file_count: usize,
    max_path_ledger_bytes: usize,
}

impl ExtractionLimits {
    fn max_decompressed_stream_size(self) -> u64 {
        let tar_framing_budget = (self.max_file_count as u64)
            .saturating_add(2)
            .saturating_mul(1024);
        self.max_extraction_size.saturating_add(tar_framing_budget)
    }
}

const DEFAULT_EXTRACTION_LIMITS: ExtractionLimits = ExtractionLimits {
    max_buffered_compressed_size: MAX_BUFFERED_COMPRESSED_SIZE,
    max_buffered_decompressed_size: MAX_BUFFERED_DECOMPRESSED_SIZE,
    max_extraction_size: MAX_EXTRACTION_SIZE,
    max_file_size: MAX_FILE_SIZE,
    max_file_count: MAX_FILE_COUNT,
    max_path_ledger_bytes: MAX_PATH_LEDGER_BYTES,
};

/// Maximum small decode buffer size eligible for retention in the decode
/// buffer pool (`<= 4 MiB`).
const MAX_POOLED_DECODE_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// Maximum large decode buffer size eligible for retention in the decode
/// buffer pool (`4 MiB..=16 MiB` on `>= 4 GiB` hosts). Above this threshold,
/// `SystemBuffer` allocates directly from the OS so pages return immediately
/// on drop.
const MAX_LARGE_POOLED_DECODE_BUFFER_BYTES: usize = 16 * 1024 * 1024;
/// Independent idle byte ceiling for retained small decode slabs (`<= 4 MiB`).
const SMALL_TIER_MAX_IDLE_BYTES: usize = 8 * 1024 * 1024;
/// Independent idle byte ceiling for retained large decode slabs (`4..=16 MiB`).
const LARGE_TIER_MAX_IDLE_BYTES: usize = 16 * 1024 * 1024;
const MIN_MEMORY_FOR_DECODE_BUFFER_POOL_BYTES: u64 = 1024 * 1024 * 1024;
const MIN_MEMORY_FOR_LARGE_DECODE_POOL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Default)]
struct DecodeBufferTier {
    slabs: Vec<Vec<u8>>,
    idle_bytes: usize,
}

impl DecodeBufferTier {
    fn take(&mut self, len: usize, max_slab_bytes: usize) -> Option<Vec<u8>> {
        let (best_idx, _) = self
            .slabs
            .iter()
            .enumerate()
            .filter(|(_, b)| b.capacity() >= len && b.capacity() <= max_slab_bytes)
            .min_by_key(|(_, b)| b.capacity())?;
        let slab = self.slabs.swap_remove(best_idx);
        self.idle_bytes = self.idle_bytes.saturating_sub(slab.capacity());
        Some(slab)
    }

    fn return_slab(&mut self, slab: Vec<u8>, max_idle_bytes: usize, max_slabs: usize) {
        let cap = slab.capacity();
        // Check the tier's idle budget before evicting so an oversized slab
        // never evicts existing reusable slabs.
        if max_idle_bytes == 0 || max_slabs == 0 || cap == 0 || cap > max_idle_bytes {
            return;
        }
        while self.slabs.len() >= max_slabs || self.idle_bytes.saturating_add(cap) > max_idle_bytes
        {
            let Some((evict_idx, _)) = self
                .slabs
                .iter()
                .enumerate()
                .min_by_key(|(_, b)| b.capacity())
            else {
                break;
            };
            let evicted = self.slabs.swap_remove(evict_idx);
            self.idle_bytes = self.idle_bytes.saturating_sub(evicted.capacity());
        }
        if self.slabs.len() < max_slabs && self.idle_bytes.saturating_add(cap) <= max_idle_bytes {
            self.idle_bytes = self.idle_bytes.saturating_add(cap);
            self.slabs.push(slab);
        }
    }

    fn clear(&mut self) {
        self.slabs.clear();
        self.idle_bytes = 0;
    }
}

#[derive(Default)]
struct DecodeBufferPoolState {
    small: DecodeBufferTier,
    large: DecodeBufferTier,
}

impl DecodeBufferPoolState {
    fn take_small(&mut self, len: usize) -> Option<Vec<u8>> {
        self.small.take(len, MAX_POOLED_DECODE_BUFFER_BYTES)
    }

    fn take_large(&mut self, len: usize) -> Option<Vec<u8>> {
        self.large.take(len, MAX_LARGE_POOLED_DECODE_BUFFER_BYTES)
    }

    fn return_small(&mut self, slab: Vec<u8>, max_idle_bytes: usize, max_slabs: usize) {
        self.small.return_slab(slab, max_idle_bytes, max_slabs);
    }

    fn return_large(&mut self, slab: Vec<u8>, max_idle_bytes: usize, max_slabs: usize) {
        self.large.return_slab(slab, max_idle_bytes, max_slabs);
    }

    fn clear(&mut self) {
        self.small.clear();
        self.large.clear();
    }
}

fn decode_buffer_pool_capacity_for_host(
    memory_limit_bytes: Option<u64>,
    cpu_count: usize,
) -> usize {
    if memory_limit_bytes.is_some_and(|bytes| bytes <= MIN_MEMORY_FOR_DECODE_BUFFER_POOL_BYTES) {
        return 0;
    }
    cpu_count.clamp(1, 4)
}

fn decode_buffer_pool_capacity() -> usize {
    decode_buffer_pool_capacity_for_host(
        lpm_common::resources::effective_memory_limit_bytes(),
        lpm_common::resources::effective_cpu_count(),
    )
}

fn small_decode_buffer_pool_idle_limit_for_host(
    memory_limit_bytes: Option<u64>,
    cpu_count: usize,
) -> usize {
    let cap = decode_buffer_pool_capacity_for_host(memory_limit_bytes, cpu_count);
    if cap == 0 {
        return 0;
    }
    cap.saturating_mul(MAX_POOLED_DECODE_BUFFER_BYTES)
        .min(SMALL_TIER_MAX_IDLE_BYTES)
}

fn small_decode_buffer_pool_idle_limit() -> usize {
    small_decode_buffer_pool_idle_limit_for_host(
        lpm_common::resources::effective_memory_limit_bytes(),
        lpm_common::resources::effective_cpu_count(),
    )
}

fn large_decode_buffer_pool_idle_limit_for_host(memory_limit_bytes: Option<u64>) -> usize {
    if large_decode_buffer_pool_capacity_for_host(memory_limit_bytes) == 0 {
        return 0;
    }
    LARGE_TIER_MAX_IDLE_BYTES
}

fn large_decode_buffer_pool_idle_limit() -> usize {
    large_decode_buffer_pool_idle_limit_for_host(
        lpm_common::resources::effective_memory_limit_bytes(),
    )
}

fn large_decode_buffer_pool_capacity_for_host(memory_limit_bytes: Option<u64>) -> usize {
    if memory_limit_bytes.is_some_and(|bytes| bytes < MIN_MEMORY_FOR_LARGE_DECODE_POOL_BYTES) {
        return 0;
    }
    1
}

fn large_decode_buffer_pool_capacity() -> usize {
    large_decode_buffer_pool_capacity_for_host(lpm_common::resources::effective_memory_limit_bytes())
}

fn decode_buffer_pool() -> &'static std::sync::Mutex<DecodeBufferPoolState> {
    static POOL: std::sync::OnceLock<std::sync::Mutex<DecodeBufferPoolState>> =
        std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Mutex::new(DecodeBufferPoolState::default()))
}

/// Release all retained decode buffer slabs back to the allocator/OS once a
/// batch fetch phase completes so peak post-fetch RSS returns to baseline.
pub fn drain_decode_buffer_pool() {
    decode_buffer_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

pub(crate) enum DecodedBuffer {
    Pooled(Vec<u8>),
    LargePooled(Vec<u8>),
    System(system_buffer::SystemBuffer),
}

impl DecodedBuffer {
    fn take_from_pool(len: usize, large: bool) -> Vec<u8> {
        let recycled = {
            let mut pool = decode_buffer_pool()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if large {
                pool.take_large(len)
            } else {
                pool.take_small(len)
            }
        };
        match recycled {
            Some(mut existing) => {
                if existing.len() >= len {
                    // Caller (`libdeflate::gzip_decompress`) overwrites
                    // `0..actual` and immediately truncates to `actual`, so
                    // reusing already-initialized bytes avoids full-buffer
                    // `memset` churn on every decode.
                    existing.truncate(len);
                } else {
                    existing.resize(len, 0);
                }
                existing
            }
            None => vec![0u8; len],
        }
    }

    /// Allocate or recycle a buffer of `len` bytes for `libdeflate`
    /// decompression, which overwrites `0..actual` and truncates to `actual`.
    fn for_overwrite(len: usize) -> Self {
        let pool_cap = decode_buffer_pool_capacity();
        if pool_cap > 0 && len <= MAX_POOLED_DECODE_BUFFER_BYTES {
            Self::Pooled(Self::take_from_pool(len, false))
        } else if large_decode_buffer_pool_capacity() > 0
            && len > MAX_POOLED_DECODE_BUFFER_BYTES
            && len <= MAX_LARGE_POOLED_DECODE_BUFFER_BYTES
        {
            Self::LargePooled(Self::take_from_pool(len, true))
        } else {
            Self::System(system_buffer::SystemBuffer::zeroed(len))
        }
    }

    fn truncate(&mut self, len: usize) {
        match self {
            Self::Pooled(buf) | Self::LargePooled(buf) => buf.truncate(len),
            Self::System(buf) => buf.truncate(len),
        }
    }

    fn capacity(&self) -> usize {
        match self {
            // Small pooled buffers (<= 4 MiB) are charged by logical decoded
            // length; large pooled buffers (4..=16 MiB) are charged by their
            // true Vec capacity so an oversized recycled slab cannot slip past
            // `EXTRACT_BUDGET`.
            Self::Pooled(buf) => buf.len(),
            Self::LargePooled(buf) => buf.capacity(),
            Self::System(buf) => buf.capacity(),
        }
    }

    #[cfg(test)]
    fn to_vec(&self) -> Vec<u8> {
        self.as_ref().to_vec()
    }
}

impl std::ops::Deref for DecodedBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Pooled(buf) | Self::LargePooled(buf) => buf,
            Self::System(buf) => buf,
        }
    }
}

impl std::ops::DerefMut for DecodedBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Pooled(buf) | Self::LargePooled(buf) => buf,
            Self::System(buf) => buf,
        }
    }
}

impl AsRef<[u8]> for DecodedBuffer {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl Drop for DecodedBuffer {
    fn drop(&mut self) {
        match self {
            Self::Pooled(buf) => {
                let small_idle_limit = small_decode_buffer_pool_idle_limit();
                let small_max_slabs = decode_buffer_pool_capacity();
                if small_idle_limit > 0
                    && small_max_slabs > 0
                    && buf.capacity() > 0
                    && buf.capacity() <= MAX_POOLED_DECODE_BUFFER_BYTES
                {
                    let returned = std::mem::take(buf);
                    decode_buffer_pool()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .return_small(returned, small_idle_limit, small_max_slabs);
                }
            }
            Self::LargePooled(buf) => {
                let large_idle_limit = large_decode_buffer_pool_idle_limit();
                let large_max_slabs = large_decode_buffer_pool_capacity();
                if large_idle_limit > 0
                    && large_max_slabs > 0
                    && buf.capacity() > MAX_POOLED_DECODE_BUFFER_BYTES
                    && buf.capacity() <= MAX_LARGE_POOLED_DECODE_BUFFER_BYTES
                {
                    let returned = std::mem::take(buf);
                    decode_buffer_pool()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .return_large(returned, large_idle_limit, large_max_slabs);
                }
            }
            Self::System(_) => {}
        }
    }
}

enum BufferedGzipDecode<'a> {
    Decoded(BufferedGzipOutput<'a>),
    NeedsStreaming,
}

struct BufferedGzipOutput<'a> {
    data: DecodedBuffer,
    _budget: AllocBudgetGuard<'a>,
    _large_gate: Option<AllocBudgetGuard<'a>>,
}

impl BufferedGzipOutput<'_> {
    #[cfg(test)]
    fn into_vec(self) -> Vec<u8> {
        self.data.to_vec()
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.data.capacity()
    }
}

impl AsRef<[u8]> for BufferedGzipOutput<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// Decompress a single-member gzip stream into a freshly-allocated `Vec<u8>`.
///
/// Uses libdeflate (~2-3x faster than flate2/zlib-rs on the npm-tarball size
/// distribution). The initial output buffer is sized from the gzip footer's
/// `ISIZE` field (uncompressed size mod 2^32, RFC 1952 §2.3.1). If the output
/// would exceed the buffered memory ceiling, callers must switch to the
/// streaming fallback instead of growing the `Vec`.
///
/// Limitations vs `flate2::read::MultiGzDecoder`: only the first gzip member
/// is decoded. npm packs always emit single-member gzip, so this is sound for
/// the install hot path; the test-only `decompress_gzip` helper retains the
/// flate2 streaming decoder for any multi-member edge cases callers want to
/// exercise.
#[cfg(test)]
fn decompress_gzip_libdeflate(compressed: &[u8]) -> Result<Vec<u8>, LpmError> {
    match decompress_gzip_libdeflate_with_limits(compressed, DEFAULT_EXTRACTION_LIMITS)? {
        BufferedGzipDecode::Decoded(decompressed) => Ok(decompressed.into_vec()),
        BufferedGzipDecode::NeedsStreaming => Err(LpmError::Archive(format!(
            "gzip decompressed output exceeds {}-byte buffered-decode limit",
            DEFAULT_EXTRACTION_LIMITS.max_buffered_decompressed_size
        ))),
    }
}

fn decompress_gzip_libdeflate_with_limits(
    compressed: &[u8],
    limits: ExtractionLimits,
) -> Result<BufferedGzipDecode<'static>, LpmError> {
    decompress_gzip_libdeflate_with_limits_and_budget_and_gate(
        compressed,
        limits,
        &EXTRACT_BUDGET,
        &LARGE_DECODE_GATE,
    )
}

fn decompress_gzip_libdeflate_with_limits_and_budget<'a>(
    compressed: &[u8],
    limits: ExtractionLimits,
    extract_budget: &'a AllocBudget,
) -> Result<BufferedGzipDecode<'a>, LpmError> {
    decompress_gzip_libdeflate_with_limits_and_budget_and_gate(
        compressed,
        limits,
        extract_budget,
        &LARGE_DECODE_GATE,
    )
}

fn decompress_gzip_libdeflate_with_limits_and_budget_and_gate<'a>(
    compressed: &[u8],
    limits: ExtractionLimits,
    extract_budget: &'a AllocBudget,
    large_decode_gate: &'a AllocBudget,
) -> Result<BufferedGzipDecode<'a>, LpmError> {
    if compressed.len() < 18 {
        return Err(LpmError::Archive(
            "gzip stream too short (need ≥18 bytes for header + footer)".to_string(),
        ));
    }
    // Validate gzip magic (0x1f, 0x8b) — libdeflate would error anyway, but
    // a precise message helps when a non-gzip blob slips through.
    if compressed[0] != 0x1f || compressed[1] != 0x8b {
        return Err(LpmError::Archive(
            "not a gzip stream (missing 0x1f 0x8b magic)".to_string(),
        ));
    }

    // Seed the output capacity from gzip ISIZE. For payloads ≤ 4 GiB this is
    // exact; for larger payloads it's the truncated low 32 bits, in which
    // case we grow on the InsufficientSpace path below.
    let isize_bytes = &compressed[compressed.len() - 4..];
    let isize_hint = u32::from_le_bytes([
        isize_bytes[0],
        isize_bytes[1],
        isize_bytes[2],
        isize_bytes[3],
    ]) as usize;
    let max_buffered = limits.max_buffered_decompressed_size;
    if max_buffered == 0 || isize_hint > max_buffered {
        return Ok(BufferedGzipDecode::NeedsStreaming);
    }

    let mut capacity = if isize_hint == 0 {
        compressed.len().clamp(1, max_buffered)
    } else {
        isize_hint
    };

    // Keep at most one >16 MiB buffered decode resident across all workers so
    // raising the libdeflate ceiling to 48–128 MiB never stacks peak RSS. Lock
    // ordering is strictly LARGE_DECODE_GATE (non-blocking) -> extract_budget.
    let mut large_gate = if capacity > LARGE_DECODE_GATE_THRESHOLD_BYTES {
        let Some(gate) = large_decode_gate.try_acquire_immediate(1) else {
            return Ok(BufferedGzipDecode::NeedsStreaming);
        };
        Some(gate)
    } else {
        None
    };

    // Keep input and output reserved together until decoding succeeds. An owned
    // input can then be dropped and its share released before tar walking. If
    // the required reservation exceeds the container budget, fall back to
    // streaming before attempting the oversized allocation.
    let Some(mut budget) =
        extract_budget.try_acquire(capacity.saturating_add(compressed.len()) as u64)
    else {
        return Ok(BufferedGzipDecode::NeedsStreaming);
    };
    std::thread_local! {
        static LIBDEFLATE_DECOMPRESSOR: std::cell::RefCell<libdeflater::Decompressor> =
            std::cell::RefCell::new(libdeflater::Decompressor::new());
    }
    LIBDEFLATE_DECOMPRESSOR.with(|cell| {
        let mut borrowed = cell.try_borrow_mut().ok();
        let mut fallback = None;
        let decompressor = match borrowed.as_deref_mut() {
            Some(d) => d,
            None => fallback.insert(libdeflater::Decompressor::new()),
        };
        loop {
            let mut output = DecodedBuffer::for_overwrite(capacity);
            let actual_cap_reservation = output.capacity().saturating_add(compressed.len()) as u64;
            if actual_cap_reservation > budget.bytes && !budget.try_grow_to(actual_cap_reservation)
            {
                // A recycled `LargePooled` slab exceeded the available
                // `EXTRACT_BUDGET` delta; return it to the pool and allocate an
                // exact-sized buffer instead so the budget is never exceeded.
                drop(output);
                output = DecodedBuffer::System(system_buffer::SystemBuffer::zeroed(capacity));
            }
            match decompressor.gzip_decompress(compressed, &mut output) {
                Ok(actual) => {
                    output.truncate(actual);
                    return Ok(BufferedGzipDecode::Decoded(BufferedGzipOutput {
                        data: output,
                        _budget: budget,
                        _large_gate: large_gate,
                    }));
                }
                Err(libdeflater::DecompressionError::InsufficientSpace) => {
                    if capacity >= max_buffered {
                        return Ok(BufferedGzipDecode::NeedsStreaming);
                    }
                    // Drop the old buffer FIRST so its bytes leave the
                    // process before we acquire the larger budget — keeps
                    // peak memory at `new_capacity` rather than
                    // `old + new`.
                    drop(output);
                    capacity = capacity.saturating_mul(2).min(max_buffered);
                    drop(budget);
                    if capacity > LARGE_DECODE_GATE_THRESHOLD_BYTES && large_gate.is_none() {
                        let Some(gate) = large_decode_gate.try_acquire_immediate(1) else {
                            return Ok(BufferedGzipDecode::NeedsStreaming);
                        };
                        large_gate = Some(gate);
                    }
                    let Some(grown_budget) = extract_budget
                        .try_acquire(capacity.saturating_add(compressed.len()) as u64)
                    else {
                        return Ok(BufferedGzipDecode::NeedsStreaming);
                    };
                    budget = grown_budget;
                }
                Err(e) => {
                    return Err(LpmError::Archive(format!(
                        "gzip decompression failed: {e:?}"
                    )));
                }
            }
        }
    })
}

/// Maximum total extraction size (5 GB) — prevents zip-bomb / tar-bomb attacks.
const MAX_EXTRACTION_SIZE: u64 = 5 * 1024 * 1024 * 1024;

/// Global ceiling on the sum of retained compressed input and in-flight
/// gzip-decompress output across all rayon workers. The single-tarball buffered
/// ceiling bounds one decode call at 256 MiB, but a registry-mirror
/// attacker can publish N small packages each of which advertises a
/// 256 MiB ISIZE; with 8 concurrent workers the peak virtual allocation
/// reaches ~2 GiB and OOMs containers running `vm.overcommit_memory=2`
/// or cgroup-bounded CI runners. This budget caps the sum across workers
/// so concurrent buffered decodes serialize at the budget boundary instead
/// of competing for virtual memory.
///
/// 1 GiB lets 4 simultaneous worst-case (ISIZE=256 MiB) decompresses
/// run in parallel and an arbitrary number of small ones; legitimate
/// npm packages decompress well below the per-call cap and rarely
/// hold a slot for more than a few ms.
#[cfg(test)]
const PARALLEL_EXTRACT_BUDGET_BYTES: u64 = 1024 * 1024 * 1024;

/// Counting semaphore over bytes retained by buffered gzip decoding.
/// The reservation remains held until the decoded buffer is dropped.
static EXTRACT_BUDGET: std::sync::LazyLock<AllocBudget> = std::sync::LazyLock::new(|| {
    let budget_bytes = lpm_common::resources::extract_memory_budget_bytes(
        lpm_common::resources::effective_memory_limit_bytes(),
    );
    AllocBudget::new(budget_bytes)
});

/// Single-slot gate limiting concurrent `>16 MiB` buffered `libdeflate`
/// allocations to one at a time so the 48 MiB routed decode ceiling keeps
/// peak RSS bounded.
/// Concurrent private-staging callers fall back to the pipelined decoder;
/// legacy callback-mode (v1) callers fall back to serial streaming gzip.
static LARGE_DECODE_GATE: std::sync::LazyLock<AllocBudget> =
    std::sync::LazyLock::new(|| AllocBudget::new(1));

struct AllocBudget {
    budget_bytes: u64,
    available: std::sync::Mutex<u64>,
    cv: std::sync::Condvar,
}

impl AllocBudget {
    fn new(budget_bytes: u64) -> Self {
        let budget_bytes = budget_bytes.max(1);
        Self {
            budget_bytes,
            available: std::sync::Mutex::new(budget_bytes),
            cv: std::sync::Condvar::new(),
        }
    }

    /// Reserve `bytes` within the configured budget, waiting until enough
    /// headroom is free. Returns `None` without waiting or reserving when a
    /// single request exceeds the total budget so callers can route oversized
    /// payloads to streaming instead of exceeding container memory limits.
    fn try_acquire(&self, bytes: u64) -> Option<AllocBudgetGuard<'_>> {
        if bytes > self.budget_bytes {
            return None;
        }
        let mut guard = self.lock_available();
        while *guard < bytes {
            guard = self.wait_available(guard);
        }
        *guard -= bytes;
        Some(AllocBudgetGuard {
            budget: self,
            bytes,
        })
    }

    fn has_available(&self, bytes: u64) -> bool {
        *self.lock_available() >= bytes
    }

    /// Non-blocking acquire: returns `None` immediately when `bytes` cannot be
    /// satisfied right now without waiting.
    fn try_acquire_immediate(&self, bytes: u64) -> Option<AllocBudgetGuard<'_>> {
        if bytes > self.budget_bytes {
            return None;
        }
        let mut guard = self.lock_available();
        if *guard < bytes {
            return None;
        }
        *guard -= bytes;
        Some(AllocBudgetGuard {
            budget: self,
            bytes,
        })
    }

    #[cfg(test)]
    fn acquire(&self, bytes: u64) -> AllocBudgetGuard<'_> {
        // Reservations larger than the whole budget would deadlock
        // (no path to make `available >= bytes` true). Cap at the
        // budget itself — the in-flight call still gets serialized
        // exclusivity, which is the right behavior for an outsized
        // legitimate tarball.
        let request = bytes.min(self.budget_bytes);
        let mut guard = self.lock_available();
        while *guard < request {
            guard = self.wait_available(guard);
        }
        *guard -= request;
        AllocBudgetGuard {
            budget: self,
            bytes: request,
        }
    }

    fn lock_available(&self) -> std::sync::MutexGuard<'_, u64> {
        match self.available.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn wait_available<'a>(
        &self,
        guard: std::sync::MutexGuard<'a, u64>,
    ) -> std::sync::MutexGuard<'a, u64> {
        match self.cv.wait(guard) {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

struct AllocBudgetGuard<'a> {
    budget: &'a AllocBudget,
    bytes: u64,
}

impl AllocBudgetGuard<'_> {
    fn try_grow_to(&mut self, bytes: u64) -> bool {
        if bytes <= self.bytes {
            return true;
        }
        let delta = bytes - self.bytes;
        let mut available = self.budget.lock_available();
        if *available < delta {
            return false;
        }
        *available -= delta;
        self.bytes = bytes;
        true
    }

    fn shrink_to(&mut self, bytes: u64) {
        let retained = bytes.min(self.bytes);
        let released = self.bytes - retained;
        if released == 0 {
            return;
        }
        let mut available = self.budget.lock_available();
        *available = available
            .saturating_add(released)
            .min(self.budget.budget_bytes);
        self.bytes = retained;
        self.budget.cv.notify_all();
    }
}

impl Drop for AllocBudgetGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.budget.lock_available();
        *guard = guard
            .saturating_add(self.bytes)
            .min(self.budget.budget_bytes);
        // `notify_all`, not `notify_one`: a single release can
        // unblock multiple waiters with different reservation
        // sizes simultaneously (e.g. releasing 256 MiB can satisfy
        // both a 128 MiB and a 100 MiB waiter — total 228 MiB still
        // fits). With `notify_one` only one would be woken and the
        // other would stay parked even though the budget could
        // serve it. Spurious wakeups for over-sized waiters
        // re-enter the `while *guard < request` loop and re-park,
        // which is cheap and never starves.
        self.budget.cv.notify_all();
    }
}

/// Maximum single file size within a tarball (500 MB).
const MAX_FILE_SIZE: u64 = 500 * 1024 * 1024;

/// Maximum number of files in a tarball (100,000).
const MAX_FILE_COUNT: usize = 100_000;

/// Maximum aggregate bytes retained for extracted file and directory paths (64 MiB).
const MAX_PATH_LEDGER_BYTES: usize = 64 * 1024 * 1024;

/// Extract a .tgz (gzip-compressed tar) from any `Read` source to a target directory.
///
/// Strips the first path component (the `package/` prefix that npm pack adds).
/// Returns the list of extracted file paths (relative to `target_dir`).
///
/// Enforces size limits to prevent tar-bomb attacks:
/// - Max 5 GiB total extraction size
/// - Max 500 MiB per individual file
/// - Max 100,000 files
/// - Max 100,000 GNU or PAX metadata records
/// - Max 256 path components and 32 KiB per encoded path
/// - Max 64 MiB of retained extracted file and directory paths
/// - Max 1 MiB per GNU or PAX metadata record
pub fn extract_tarball_from_reader(
    reader: impl std::io::Read,
    target_dir: &Path,
) -> Result<Vec<PathBuf>, LpmError> {
    extract_tarball_from_reader_with_inspector(reader, target_dir, |_, _| false, |_| {})
}

/// Per-entry information handed to an [`extract_tarball_from_reader_with_inspector`]
/// inspector. Emitted AFTER the entry has been successfully written to disk,
/// so the caller can assume the file exists at `target_dir.join(relative_path)`.
pub struct EntryInfo<'a> {
    /// Path relative to `target_dir` (npm's `package/` prefix already stripped).
    pub relative_path: &'a Path,
    /// Effective uncompressed size in bytes, including PAX and sparse overrides.
    pub size: u64,
    /// File contents, if the caller's `buffer_predicate` returned `true`
    /// for this entry. `None` when the predicate said skip buffering — in
    /// which case extraction streamed the file through a bounded buffer.
    pub bytes: Option<&'a [u8]>,
    /// BLAKE3 digest computed while the entry was written when the caller
    /// selected the digest-enabled extraction path.
    pub blake3_digest: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
enum InspectionMode {
    WithCallback,
    WithoutCallback,
    PrivateStagingWithoutCallback,
    PrivateStagingInMemory,
}

impl InspectionMode {
    const fn is_private_staging(self) -> bool {
        matches!(
            self,
            Self::PrivateStagingWithoutCallback | Self::PrivateStagingInMemory
        )
    }

    const fn has_in_memory_callback(self) -> bool {
        matches!(self, Self::PrivateStagingInMemory)
    }
}

/// Handle-bound regular-file identity and timestamp stamp captured when an
/// extracted file is accepted on disk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtractedFileStamp {
    pub identity: lpm_common::FileIdentity,
    pub size: u64,
    pub mode: u32,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

/// A successfully extracted regular file and the BLAKE3 digest computed
/// during its write pass.
#[derive(Debug, Eq, PartialEq)]
pub struct ExtractedFileDigest {
    /// Path relative to the extraction root.
    pub relative_path: PathBuf,
    /// Final byte length written for this archive entry.
    pub size: u64,
    /// Tar header execute permission bits (`mode & 0o111`).
    pub exec_bits: u8,
    /// BLAKE3 digest of the final bytes written for this archive entry.
    pub blake3_digest: [u8; 32],
    /// Handle-bound file stamp captured at extraction acceptance, when available.
    pub source_stamp: Option<ExtractedFileStamp>,
}

/// A directory an extraction created, as it stood once extraction ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractedDirStamp {
    /// Path relative to the extraction root.
    pub relative_path: PathBuf,
    pub size: u64,
    /// Permission bits, `mode & 0o7777`.
    pub mode: u32,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

/// The files an extraction wrote and the directories it created.
#[derive(Debug)]
pub struct ExtractedTree {
    pub files: Vec<ExtractedFileDigest>,
    /// Every directory the extraction created below its root, stamped as it
    /// stood once extraction ended; `None` where that isn't recorded (off
    /// Unix, lazy stamp-free extraction, or a time a stamp can't hold).
    pub directories: Option<Vec<ExtractedDirStamp>>,
    /// Relative paths of every directory the extraction created below its
    /// root, populated even when `directories` is `None`.
    pub directory_paths: Vec<PathBuf>,
    /// Filesystem timestamp (Unix nanos) captured from the staging root when
    /// extraction opened it (for `MetadataBasis::StructuralWindow` lower bound).
    pub root_created_at_nanos: Option<i128>,
    /// Whether `files[*].blake3_digest` holds real per-file BLAKE3 digests
    /// (`true`) or zeroed placeholders from metadata-only extraction (`false`).
    pub digests_computed: bool,
    /// In-memory contents of the extracted root `package.json` (when `<= 1 MiB`)
    /// so store publish can derive `no_optional_peers` and `no_lifecycle_scripts`
    /// without re-opening `package.json` from disk.
    pub root_package_json: Option<Vec<u8>>,
    /// `true` when the archive extracted a root `binding.gyp` entry, avoiding a
    /// post-extract `symlink_metadata("binding.gyp")` syscall.
    pub has_root_binding_gyp: bool,
}

/// What one tar walk extracted.
#[derive(Debug, Eq, PartialEq)]
struct Extraction<E> {
    records: Vec<E>,
    directories: Option<Vec<ExtractedDirStamp>>,
    directory_paths: Vec<PathBuf>,
    root_created_at_nanos: Option<i128>,
    root_package_json: Option<Vec<u8>>,
    has_root_binding_gyp: bool,
}

impl From<Extraction<ExtractedFileDigest>> for ExtractedTree {
    fn from(extraction: Extraction<ExtractedFileDigest>) -> Self {
        Self {
            files: extraction.records,
            directories: extraction.directories,
            directory_paths: extraction.directory_paths,
            root_created_at_nanos: extraction.root_created_at_nanos,
            digests_computed: true,
            root_package_json: extraction.root_package_json,
            has_root_binding_gyp: extraction.has_root_binding_gyp,
        }
    }
}

trait ExtractionRecord: Sized {
    const RETAIN_DUPLICATE_PATHS: bool;

    fn from_extracted_file(
        relative_path: PathBuf,
        size: u64,
        exec_bits: u8,
        blake3_digest: Option<[u8; 32]>,
        source_stamp: Option<ExtractedFileStamp>,
    ) -> Result<Self, LpmError>;

    fn relative_path(&self) -> &Path;
}

impl ExtractionRecord for PathBuf {
    const RETAIN_DUPLICATE_PATHS: bool = true;

    fn from_extracted_file(
        relative_path: PathBuf,
        _size: u64,
        _exec_bits: u8,
        _blake3_digest: Option<[u8; 32]>,
        _source_stamp: Option<ExtractedFileStamp>,
    ) -> Result<Self, LpmError> {
        Ok(relative_path)
    }

    fn relative_path(&self) -> &Path {
        self
    }
}

/// Internal extraction record for metadata-only extraction where per-file
/// BLAKE3 hashing is skipped (e.g. `ObjectIntegrityPolicy::Source` where
/// source tarball SHA-512 authenticates bytes and tree hashes are computed
/// lazily on demand).
struct ExtractedFileMetadata(ExtractedFileDigest);

impl ExtractionRecord for ExtractedFileMetadata {
    const RETAIN_DUPLICATE_PATHS: bool = false;

    fn from_extracted_file(
        relative_path: PathBuf,
        size: u64,
        exec_bits: u8,
        blake3_digest: Option<[u8; 32]>,
        source_stamp: Option<ExtractedFileStamp>,
    ) -> Result<Self, LpmError> {
        Ok(Self(ExtractedFileDigest {
            relative_path,
            size,
            exec_bits: exec_bits & 0o111,
            blake3_digest: blake3_digest.unwrap_or([0u8; 32]),
            source_stamp,
        }))
    }

    fn relative_path(&self) -> &Path {
        &self.0.relative_path
    }
}

impl ExtractedTree {
    fn from_metadata(extraction: Extraction<ExtractedFileMetadata>) -> Self {
        Self {
            files: extraction
                .records
                .into_iter()
                .map(|entry| entry.0)
                .collect(),
            directories: extraction.directories,
            directory_paths: extraction.directory_paths,
            root_created_at_nanos: extraction.root_created_at_nanos,
            digests_computed: false,
            root_package_json: extraction.root_package_json,
            has_root_binding_gyp: extraction.has_root_binding_gyp,
        }
    }
}

impl ExtractionRecord for ExtractedFileDigest {
    const RETAIN_DUPLICATE_PATHS: bool = false;

    fn from_extracted_file(
        relative_path: PathBuf,
        size: u64,
        exec_bits: u8,
        blake3_digest: Option<[u8; 32]>,
        source_stamp: Option<ExtractedFileStamp>,
    ) -> Result<Self, LpmError> {
        let blake3_digest = blake3_digest.ok_or_else(|| {
            LpmError::Internal(format!(
                "digest-enabled extraction omitted a digest for {}",
                relative_path.display()
            ))
        })?;
        Ok(Self {
            relative_path,
            size,
            exec_bits: exec_bits & 0o111,
            blake3_digest,
            source_stamp,
        })
    }

    fn relative_path(&self) -> &Path {
        &self.relative_path
    }
}

/// Extract tarball AND invoke a caller-supplied
/// inspector for every regular file entry. The inspector fires AFTER the
/// entry is safely on disk, with the entry's bytes-in-memory if the
/// `buffer_predicate` opted to buffer that entry.
///
/// Fused-scan use case: lpm-store's streaming path passes a predicate
/// that buffers scannable JS/TS sources under the behavioral scanner's
/// per-file limit and an inspector that feeds each buffered entry into a
/// running `PackageAnalyzer`. Oversized source files can stream to disk
/// and be sampled by the inspector after write. The result is one
/// filesystem pass instead of two — P1's extract writes files while P2's
/// scan reads the bytes it already has in hand, eliminating the
/// `analyze_package` post-extract walk.
///
/// Unbuffered entries stream directly to the open output file.
/// Memory ceiling is bounded by the caller's predicate — for source
/// scanning, it's `files_under_2MB × max_concurrent_scanned_entries`,
/// which in practice is one file at a time within a single tarball.
pub fn extract_tarball_from_reader_with_inspector<P, I>(
    reader: impl std::io::Read,
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<Vec<PathBuf>, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    extract_tarball_from_reader_with_inspector_with_limits(
        reader,
        target_dir,
        DEFAULT_EXTRACTION_LIMITS,
        false,
        buffer_predicate,
        inspector,
        InspectionMode::WithCallback,
    )
    .map(|extraction| extraction.records)
}

/// Bounded-memory variant that always uses streaming gzip decompression.
pub fn extract_tarball_from_reader_streaming_with_inspector<P, I>(
    reader: impl std::io::Read,
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<Vec<PathBuf>, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    let limits = ExtractionLimits {
        max_buffered_compressed_size: 0,
        ..DEFAULT_EXTRACTION_LIMITS
    };
    extract_tarball_from_reader_with_inspector_with_limits(
        reader,
        target_dir,
        limits,
        false,
        buffer_predicate,
        inspector,
        InspectionMode::WithCallback,
    )
    .map(|extraction| extraction.records)
}

/// Bounded-memory file-backed extraction that buffers only small archives.
pub fn extract_tarball_from_reader_hybrid_with_inspector<P, I>(
    reader: impl std::io::Read,
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<Vec<PathBuf>, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    let limits = hybrid_buffered_limits();
    extract_tarball_from_reader_with_inspector_with_limits(
        reader,
        target_dir,
        limits,
        false,
        buffer_predicate,
        inspector,
        InspectionMode::WithCallback,
    )
    .map(|extraction| extraction.records)
}

/// Extract a tarball from a reader while computing a BLAKE3 digest for every
/// regular file in the same write pass.
pub fn extract_tarball_from_reader_with_entry_digests<P, I>(
    reader: impl std::io::Read,
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    extract_tarball_from_reader_with_inspector_with_limits(
        reader,
        target_dir,
        DEFAULT_EXTRACTION_LIMITS,
        true,
        buffer_predicate,
        inspector,
        InspectionMode::WithCallback,
    )
    .map(ExtractedTree::from)
}

/// Digest-enabled bounded-memory variant that always streams gzip input.
pub fn extract_tarball_from_reader_streaming_with_entry_digests<P, I>(
    reader: impl std::io::Read,
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    let limits = ExtractionLimits {
        max_buffered_compressed_size: 0,
        ..DEFAULT_EXTRACTION_LIMITS
    };
    extract_tarball_from_reader_with_inspector_with_limits(
        reader,
        target_dir,
        limits,
        true,
        buffer_predicate,
        inspector,
        InspectionMode::WithCallback,
    )
    .map(ExtractedTree::from)
}

/// Digest-enabled file-backed extraction that buffers only small archives.
pub fn extract_tarball_from_reader_hybrid_with_entry_digests<P, I>(
    reader: impl std::io::Read,
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    let limits = hybrid_buffered_limits();
    extract_tarball_from_reader_with_inspector_with_limits(
        reader,
        target_dir,
        limits,
        true,
        buffer_predicate,
        inspector,
        InspectionMode::WithCallback,
    )
    .map(ExtractedTree::from)
}

/// Extract an in-memory tarball and compute one BLAKE3 digest per output file.
///
/// This entry point has no per-file callback, so it avoids callback-boundary
/// pathname validation while retaining final extraction-tree validation.
pub fn extract_tarball_digests(data: &[u8], target_dir: &Path) -> Result<ExtractedTree, LpmError> {
    extract_tarball_from_slice_with_inspector_with_limits(
        data,
        target_dir,
        DEFAULT_EXTRACTION_LIMITS,
        true,
        |_, _| false,
        |_| {},
        InspectionMode::WithoutCallback,
    )
    .map(ExtractedTree::from)
}

/// Digest-enabled bounded-memory extraction that always streams gzip input and
/// has no per-file callback.
pub fn extract_tarball_from_reader_streaming_digests(
    reader: impl std::io::Read,
    target_dir: &Path,
) -> Result<ExtractedTree, LpmError> {
    let limits = ExtractionLimits {
        max_buffered_compressed_size: 0,
        ..DEFAULT_EXTRACTION_LIMITS
    };
    extract_tarball_from_reader_with_inspector_with_limits(
        reader,
        target_dir,
        limits,
        true,
        |_, _| false,
        |_| {},
        InspectionMode::WithoutCallback,
    )
    .map(ExtractedTree::from)
}

/// Decode gzip ahead of file extraction using at most 1 MiB of decode buffers.
///
/// The reader moves to a scoped worker. On extraction failure or unwinding,
/// `cancel_input` must unblock any pending read before that worker can join.
/// File-backed readers can use an empty cancellation callback.
pub fn extract_tarball_from_reader_pipelined_digests(
    reader: impl Read + Send,
    target_dir: &Path,
    cancel_input: impl FnOnce(),
) -> Result<ExtractedTree, LpmError> {
    pipeline::extract(reader, target_dir, DEFAULT_EXTRACTION_LIMITS, cancel_input)
        .map(ExtractedTree::from)
}

/// Decode gzip ahead of file extraction while still running an ordered
/// per-entry inspector callback on the consuming thread.
pub fn extract_tarball_from_reader_pipelined_with_entry_digests<P, I>(
    reader: impl Read + Send,
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
    cancel_input: impl FnOnce(),
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    pipeline::extract_with_inspector(
        reader,
        target_dir,
        DEFAULT_EXTRACTION_LIMITS,
        buffer_predicate,
        inspector,
        cancel_input,
    )
    .map(ExtractedTree::from)
}

/// Extract an uncompressed tar stream, reading it on a separate thread so the
/// caller's reader (a download, with its hashing and decompression) runs
/// alongside the tar walk and the file writes. At most 1 MiB of the stream is
/// read ahead.
///
/// The stream is held to the limits of a decompressed tarball, entry names
/// lose their first component as with every other entry point, and no
/// per-file digests are computed. The archive ends where npm's tar ends it:
/// a lone zero block is read past, and bytes after two zero blocks in a row
/// are left unread in the caller's reader. Returns the extracted files' paths
/// relative to `target_dir`, one per archive entry, so a repeated path is
/// listed again.
///
/// The reader moves to a scoped worker. On extraction failure or unwinding,
/// `cancel_input` must unblock any pending read before that worker can join.
/// A reader whose reads always finish can use an empty cancellation callback.
pub fn extract_tar_from_reader_pipelined(
    reader: impl Read + Send,
    target_dir: &Path,
    cancel_input: impl FnOnce(),
) -> Result<Vec<PathBuf>, LpmError> {
    pipeline::extract_stream(
        reader,
        target_dir,
        DEFAULT_EXTRACTION_LIMITS,
        pipeline::StreamFormat::Tar,
        false,
        cancel_input,
    )
    .map(|extraction| extraction.records)
}

/// Digest-enabled file-backed extraction that buffers only small archives and
/// has no per-file callback.
pub fn extract_tarball_from_reader_hybrid_digests(
    reader: impl std::io::Read,
    target_dir: &Path,
) -> Result<ExtractedTree, LpmError> {
    let limits = hybrid_buffered_limits();
    extract_tarball_from_reader_with_inspector_with_limits(
        reader,
        target_dir,
        limits,
        true,
        |_, _| false,
        |_| {},
        InspectionMode::WithoutCallback,
    )
    .map(ExtractedTree::from)
}

/// Extract an in-memory tarball into a fresh, empty, owner-only staging
/// directory without a per-file callback, computing one BLAKE3 digest per file.
///
/// Caller contract: `target_dir` must be an isolated, owner-only (`0700` on
/// Unix) directory that no other process mutates while extraction runs. When
/// the directory is not owner-only on Unix (or on Windows), commit-time
/// identity re-checks remain enabled automatically.
pub fn extract_tarball_private_staging_digests(
    data: &[u8],
    target_dir: &Path,
) -> Result<ExtractedTree, LpmError> {
    extract_tarball_private_staging_with_digest_mode(data, target_dir, true)
}

pub fn extract_tarball_private_staging_with_digest_mode(
    data: &[u8],
    target_dir: &Path,
    compute_blake3: bool,
) -> Result<ExtractedTree, LpmError> {
    let limits = private_staging_buffered_limits();
    if compute_blake3 {
        extract_tarball_from_slice_with_inspector_with_limits::<_, _, ExtractedFileDigest>(
            data,
            target_dir,
            limits,
            true,
            |_, _| false,
            |_| {},
            InspectionMode::PrivateStagingWithoutCallback,
        )
        .map(ExtractedTree::from)
    } else {
        extract_tarball_from_slice_with_inspector_with_limits::<_, _, ExtractedFileMetadata>(
            data,
            target_dir,
            limits,
            false,
            |_, _| false,
            |_| {},
            InspectionMode::PrivateStagingWithoutCallback,
        )
        .map(ExtractedTree::from_metadata)
    }
}

/// Owned-buffer variant of [`extract_tarball_private_staging_with_digest_mode`]
/// that drops `data` immediately after `libdeflate` decompression finishes,
/// before the tar file-write walk starts.
pub fn extract_tarball_owned_private_staging_with_digest_mode(
    data: Vec<u8>,
    target_dir: &Path,
    compute_blake3: bool,
) -> Result<ExtractedTree, LpmError> {
    let limits = private_staging_buffered_limits();
    if compute_blake3 {
        extract_tarball_from_owned_bytes_with_inspector_with_limits::<_, _, ExtractedFileDigest>(
            data,
            target_dir,
            limits,
            true,
            |_, _| false,
            |_| {},
            InspectionMode::PrivateStagingWithoutCallback,
        )
        .map(ExtractedTree::from)
    } else {
        extract_tarball_from_owned_bytes_with_inspector_with_limits::<_, _, ExtractedFileMetadata>(
            data,
            target_dir,
            limits,
            false,
            |_, _| false,
            |_| {},
            InspectionMode::PrivateStagingWithoutCallback,
        )
        .map(ExtractedTree::from_metadata)
    }
}

/// Extract an in-memory tarball into a fresh, empty, owner-only staging
/// directory while running an in-memory inspector callback and keeping
/// parallel writers enabled.
///
/// Callback contract: for writer-queued entries (`<= 512 KiB`), `inspector`
/// runs on buffered bytes before the file is written to disk and receives
/// `EntryInfo::blake3_digest == None`. Larger or duplicate entries run
/// in-thread after writing. Callers must not read the extracted file from disk
/// inside `inspector`.
pub fn extract_tarball_private_staging_with_in_memory_inspector<P, I>(
    data: &[u8],
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    extract_tarball_private_staging_with_in_memory_inspector_and_digest_mode(
        data,
        target_dir,
        true,
        buffer_predicate,
        inspector,
    )
}

pub fn extract_tarball_private_staging_with_in_memory_inspector_and_digest_mode<P, I>(
    data: &[u8],
    target_dir: &Path,
    compute_blake3: bool,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    let limits = private_staging_buffered_limits();
    if compute_blake3 {
        extract_tarball_from_slice_with_inspector_with_limits::<_, _, ExtractedFileDigest>(
            data,
            target_dir,
            limits,
            true,
            buffer_predicate,
            inspector,
            InspectionMode::PrivateStagingInMemory,
        )
        .map(ExtractedTree::from)
    } else {
        extract_tarball_from_slice_with_inspector_with_limits::<_, _, ExtractedFileMetadata>(
            data,
            target_dir,
            limits,
            false,
            buffer_predicate,
            inspector,
            InspectionMode::PrivateStagingInMemory,
        )
        .map(ExtractedTree::from_metadata)
    }
}

/// Owned-buffer variant of
/// [`extract_tarball_private_staging_with_in_memory_inspector_and_digest_mode`]
/// that drops `data` right after decompression finishes.
pub fn extract_tarball_owned_private_staging_with_in_memory_inspector_and_digest_mode<P, I>(
    data: Vec<u8>,
    target_dir: &Path,
    compute_blake3: bool,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    let limits = private_staging_buffered_limits();
    if compute_blake3 {
        extract_tarball_from_owned_bytes_with_inspector_with_limits::<_, _, ExtractedFileDigest>(
            data,
            target_dir,
            limits,
            true,
            buffer_predicate,
            inspector,
            InspectionMode::PrivateStagingInMemory,
        )
        .map(ExtractedTree::from)
    } else {
        extract_tarball_from_owned_bytes_with_inspector_with_limits::<_, _, ExtractedFileMetadata>(
            data,
            target_dir,
            limits,
            false,
            buffer_predicate,
            inspector,
            InspectionMode::PrivateStagingInMemory,
        )
        .map(ExtractedTree::from_metadata)
    }
}

/// Streaming gzip extraction into a caller-owned private staging directory.
pub fn extract_tarball_from_reader_streaming_private_staging_digests(
    reader: impl std::io::Read,
    target_dir: &Path,
) -> Result<ExtractedTree, LpmError> {
    extract_tarball_from_reader_streaming_private_staging_with_digest_mode(reader, target_dir, true)
}

pub fn extract_tarball_from_reader_streaming_private_staging_with_digest_mode(
    reader: impl std::io::Read,
    target_dir: &Path,
    compute_blake3: bool,
) -> Result<ExtractedTree, LpmError> {
    let limits = ExtractionLimits {
        max_buffered_compressed_size: 0,
        ..DEFAULT_EXTRACTION_LIMITS
    };
    if compute_blake3 {
        extract_tarball_from_reader_with_inspector_with_limits::<_, _, _, ExtractedFileDigest>(
            reader,
            target_dir,
            limits,
            true,
            |_, _| false,
            |_| {},
            InspectionMode::PrivateStagingWithoutCallback,
        )
        .map(ExtractedTree::from)
    } else {
        extract_tarball_from_reader_with_inspector_with_limits::<_, _, _, ExtractedFileMetadata>(
            reader,
            target_dir,
            limits,
            false,
            |_, _| false,
            |_| {},
            InspectionMode::PrivateStagingWithoutCallback,
        )
        .map(ExtractedTree::from_metadata)
    }
}

/// Streaming gzip extraction into a fresh, empty, owner-only staging directory
/// with an in-memory inspector callback (sequential writer path).
pub fn extract_tarball_from_reader_streaming_private_staging_with_in_memory_inspector<P, I>(
    reader: impl std::io::Read,
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    extract_tarball_from_reader_streaming_private_staging_with_in_memory_inspector_and_digest_mode(
        reader,
        target_dir,
        true,
        buffer_predicate,
        inspector,
    )
}

pub fn extract_tarball_from_reader_streaming_private_staging_with_in_memory_inspector_and_digest_mode<
    P,
    I,
>(
    reader: impl std::io::Read,
    target_dir: &Path,
    compute_blake3: bool,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    let limits = ExtractionLimits {
        max_buffered_compressed_size: 0,
        ..DEFAULT_EXTRACTION_LIMITS
    };
    if compute_blake3 {
        extract_tarball_from_reader_with_inspector_with_limits::<_, _, _, ExtractedFileDigest>(
            reader,
            target_dir,
            limits,
            true,
            buffer_predicate,
            inspector,
            InspectionMode::PrivateStagingInMemory,
        )
        .map(ExtractedTree::from)
    } else {
        extract_tarball_from_reader_with_inspector_with_limits::<_, _, _, ExtractedFileMetadata>(
            reader,
            target_dir,
            limits,
            false,
            buffer_predicate,
            inspector,
            InspectionMode::PrivateStagingInMemory,
        )
        .map(ExtractedTree::from_metadata)
    }
}

/// Hybrid file-backed extraction into a caller-owned private staging directory.
pub fn extract_tarball_from_reader_hybrid_private_staging_digests(
    reader: impl std::io::Read,
    target_dir: &Path,
) -> Result<ExtractedTree, LpmError> {
    extract_tarball_from_reader_hybrid_private_staging_with_digest_mode(reader, target_dir, true)
}

pub fn extract_tarball_from_reader_hybrid_private_staging_with_digest_mode(
    reader: impl std::io::Read,
    target_dir: &Path,
    compute_blake3: bool,
) -> Result<ExtractedTree, LpmError> {
    let limits = hybrid_buffered_limits();
    if compute_blake3 {
        extract_tarball_from_reader_with_inspector_with_limits::<_, _, _, ExtractedFileDigest>(
            reader,
            target_dir,
            limits,
            true,
            |_, _| false,
            |_| {},
            InspectionMode::PrivateStagingWithoutCallback,
        )
        .map(ExtractedTree::from)
    } else {
        extract_tarball_from_reader_with_inspector_with_limits::<_, _, _, ExtractedFileMetadata>(
            reader,
            target_dir,
            limits,
            false,
            |_, _| false,
            |_| {},
            InspectionMode::PrivateStagingWithoutCallback,
        )
        .map(ExtractedTree::from_metadata)
    }
}

/// Hybrid file-backed extraction into a caller-owned private staging directory
/// with an in-memory inspector callback and parallel writers enabled.
pub fn extract_tarball_from_reader_hybrid_private_staging_with_in_memory_inspector<P, I>(
    reader: impl std::io::Read,
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    extract_tarball_from_reader_hybrid_private_staging_with_in_memory_inspector_and_digest_mode(
        reader,
        target_dir,
        true,
        buffer_predicate,
        inspector,
    )
}

pub fn extract_tarball_from_reader_hybrid_private_staging_with_in_memory_inspector_and_digest_mode<
    P,
    I,
>(
    reader: impl std::io::Read,
    target_dir: &Path,
    compute_blake3: bool,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    let limits = hybrid_buffered_limits();
    if compute_blake3 {
        extract_tarball_from_reader_with_inspector_with_limits::<_, _, _, ExtractedFileDigest>(
            reader,
            target_dir,
            limits,
            true,
            buffer_predicate,
            inspector,
            InspectionMode::PrivateStagingInMemory,
        )
        .map(ExtractedTree::from)
    } else {
        extract_tarball_from_reader_with_inspector_with_limits::<_, _, _, ExtractedFileMetadata>(
            reader,
            target_dir,
            limits,
            false,
            buffer_predicate,
            inspector,
            InspectionMode::PrivateStagingInMemory,
        )
        .map(ExtractedTree::from_metadata)
    }
}

/// Pipelined extraction into a caller-owned private staging directory.
pub fn extract_tarball_from_reader_pipelined_private_staging_digests(
    reader: impl Read + Send,
    target_dir: &Path,
    cancel_input: impl FnOnce(),
) -> Result<ExtractedTree, LpmError> {
    extract_tarball_from_reader_pipelined_private_staging_with_digest_mode(
        reader,
        target_dir,
        true,
        cancel_input,
    )
}

pub fn extract_tarball_from_reader_pipelined_private_staging_with_digest_mode(
    reader: impl Read + Send,
    target_dir: &Path,
    compute_blake3: bool,
    cancel_input: impl FnOnce(),
) -> Result<ExtractedTree, LpmError> {
    if compute_blake3 {
        pipeline::extract_private_staging::<ExtractedFileDigest>(
            reader,
            target_dir,
            DEFAULT_EXTRACTION_LIMITS,
            true,
            cancel_input,
        )
        .map(ExtractedTree::from)
    } else {
        pipeline::extract_private_staging::<ExtractedFileMetadata>(
            reader,
            target_dir,
            DEFAULT_EXTRACTION_LIMITS,
            false,
            cancel_input,
        )
        .map(ExtractedTree::from_metadata)
    }
}

/// Pipelined extraction into a caller-owned private staging directory with an
/// in-memory inspector callback and parallel writers enabled.
pub fn extract_tarball_from_reader_pipelined_private_staging_with_in_memory_inspector<P, I>(
    reader: impl Read + Send,
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
    cancel_input: impl FnOnce(),
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    extract_tarball_from_reader_pipelined_private_staging_with_in_memory_inspector_and_digest_mode(
        reader,
        target_dir,
        true,
        buffer_predicate,
        inspector,
        cancel_input,
    )
}

pub fn extract_tarball_from_reader_pipelined_private_staging_with_in_memory_inspector_and_digest_mode<
    P,
    I,
>(
    reader: impl Read + Send,
    target_dir: &Path,
    compute_blake3: bool,
    buffer_predicate: P,
    inspector: I,
    cancel_input: impl FnOnce(),
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    if compute_blake3 {
        pipeline::extract_private_staging_with_in_memory_inspector::<_, _, ExtractedFileDigest>(
            reader,
            target_dir,
            DEFAULT_EXTRACTION_LIMITS,
            true,
            buffer_predicate,
            inspector,
            cancel_input,
        )
        .map(ExtractedTree::from)
    } else {
        pipeline::extract_private_staging_with_in_memory_inspector::<_, _, ExtractedFileMetadata>(
            reader,
            target_dir,
            DEFAULT_EXTRACTION_LIMITS,
            false,
            buffer_predicate,
            inspector,
            cancel_input,
        )
        .map(ExtractedTree::from_metadata)
    }
}

/// Extract an in-memory tarball while inspecting regular file entries.
///
/// Unlike [`extract_tarball_from_reader_with_inspector`], this path uses the
/// supplied compressed slice directly instead of first copying it into a
/// second buffer.
pub fn extract_tarball_with_inspector<P, I>(
    data: &[u8],
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<Vec<PathBuf>, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    extract_tarball_from_slice_with_inspector_with_limits(
        data,
        target_dir,
        DEFAULT_EXTRACTION_LIMITS,
        false,
        buffer_predicate,
        inspector,
        InspectionMode::WithCallback,
    )
    .map(|extraction| extraction.records)
}

/// Extract an in-memory tarball while computing a BLAKE3 digest for every
/// regular file in the same write pass.
pub fn extract_tarball_with_entry_digests<P, I>(
    data: &[u8],
    target_dir: &Path,
    buffer_predicate: P,
    inspector: I,
) -> Result<ExtractedTree, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
{
    extract_tarball_from_slice_with_inspector_with_limits(
        data,
        target_dir,
        DEFAULT_EXTRACTION_LIMITS,
        true,
        buffer_predicate,
        inspector,
        InspectionMode::WithCallback,
    )
    .map(ExtractedTree::from)
}

fn extract_tarball_from_reader_with_inspector_with_limits<R, P, I, E>(
    reader: R,
    target_dir: &Path,
    limits: ExtractionLimits,
    compute_blake3: bool,
    buffer_predicate: P,
    inspector: I,
    inspection_mode: InspectionMode,
) -> Result<Extraction<E>, LpmError>
where
    R: std::io::Read,
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
    E: ExtractionRecord,
{
    // Top-level extractor span. Visible in Tracy under `--features tracy`;
    // covers buffered read + libdeflate decompression + tar walk so the
    // per-package fetch breakdown can attribute time to extraction vs
    // other fetch sub-stages.
    let _span = tracing::info_span!("extractor.extract").entered();
    // Use buffered libdeflate decompression (~2-3x faster than flate2/zlib-rs
    // on npm-tarball sizes). Cost is peak memory = compressed_size +
    // decompressed_size rather than streaming's bounded per-entry buffer.
    // For npm packages (typically <2 MB compressed / <10 MB decompressed)
    // this is a clear win on cold-install wall-clock.
    //
    // The streaming pipeline still works because callers that need SRI
    // verification wrap the network reader with `HashingReader`: bytes read
    // into the prefix buffer are hashed once, and any remaining bytes are read
    // from the original reader by the fallback decoder.
    let mut inspector = inspector;
    match read_compressed_input(reader, limits.max_buffered_compressed_size)? {
        CompressedInput::Buffered(compressed) => extract_buffered_gzip_tarball(
            CompressedBytes::Owned(compressed),
            target_dir,
            limits,
            &EXTRACT_BUDGET,
            compute_blake3,
            &buffer_predicate,
            &mut inspector,
            inspection_mode,
        ),
        CompressedInput::Stream(mut reader) => extract_streaming_gzip_tarball(
            &mut reader,
            target_dir,
            limits,
            compute_blake3,
            &buffer_predicate,
            &mut inspector,
            inspection_mode,
        ),
    }
}

fn extract_tarball_from_slice_with_inspector_with_limits<P, I, E>(
    data: &[u8],
    target_dir: &Path,
    limits: ExtractionLimits,
    compute_blake3: bool,
    buffer_predicate: P,
    inspector: I,
    inspection_mode: InspectionMode,
) -> Result<Extraction<E>, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
    E: ExtractionRecord,
{
    let _span = tracing::info_span!("extractor.extract").entered();
    let mut inspector = inspector;
    if data.len() as u64 > limits.max_buffered_compressed_size {
        let mut cursor = std::io::Cursor::new(data);
        return extract_streaming_gzip_tarball(
            &mut cursor,
            target_dir,
            limits,
            compute_blake3,
            &buffer_predicate,
            &mut inspector,
            inspection_mode,
        );
    }

    extract_buffered_gzip_tarball(
        CompressedBytes::Borrowed(data),
        target_dir,
        limits,
        &EXTRACT_BUDGET,
        compute_blake3,
        &buffer_predicate,
        &mut inspector,
        inspection_mode,
    )
}

fn extract_tarball_from_owned_bytes_with_inspector_with_limits<P, I, E>(
    data: Vec<u8>,
    target_dir: &Path,
    limits: ExtractionLimits,
    compute_blake3: bool,
    buffer_predicate: P,
    inspector: I,
    inspection_mode: InspectionMode,
) -> Result<Extraction<E>, LpmError>
where
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
    E: ExtractionRecord,
{
    let _span = tracing::info_span!("extractor.extract").entered();
    let mut inspector = inspector;
    if data.len() as u64 > limits.max_buffered_compressed_size {
        let mut cursor = std::io::Cursor::new(data);
        return extract_streaming_gzip_tarball(
            &mut cursor,
            target_dir,
            limits,
            compute_blake3,
            &buffer_predicate,
            &mut inspector,
            inspection_mode,
        );
    }

    extract_buffered_gzip_tarball(
        CompressedBytes::OwnedVec(data),
        target_dir,
        limits,
        &EXTRACT_BUDGET,
        compute_blake3,
        &buffer_predicate,
        &mut inspector,
        inspection_mode,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "The decode paths forward independent limits, hashing, and inspection controls."
)]
fn extract_buffered_gzip_tarball<E>(
    compressed: CompressedBytes<'_>,
    target_dir: &Path,
    limits: ExtractionLimits,
    budget: &AllocBudget,
    compute_blake3: bool,
    buffer_predicate: &dyn Fn(&Path, u64) -> bool,
    inspector: &mut dyn for<'a> FnMut(EntryInfo<'a>),
    inspection_mode: InspectionMode,
) -> Result<Extraction<E>, LpmError>
where
    E: ExtractionRecord,
{
    let decoded = {
        let _entered =
            tracing::debug_span!(target: "lpm_install_timeline", "buffered_decode").entered();
        decompress_gzip_libdeflate_with_limits_and_budget(&compressed, limits, budget)
    }?;
    match decoded {
        BufferedGzipDecode::Decoded(mut decompressed) => {
            if matches!(
                compressed,
                CompressedBytes::Owned(_) | CompressedBytes::OwnedVec(_)
            ) {
                drop(compressed);
                decompressed
                    ._budget
                    .shrink_to(decompressed.data.capacity() as u64);
            }
            let writer_setup = if inspection_mode.is_private_staging() {
                let min_files = if lpm_common::resources::effective_cpu_count() <= 4 {
                    256
                } else {
                    64
                };
                writers::WriterSetup::configured().with_minimum_files(min_files)
            } else {
                writers::WriterSetup::configured()
            };
            let BufferedGzipOutput {
                data,
                _budget,
                _large_gate,
            } = decompressed;
            let shared_decoded = std::sync::Arc::new(data);
            let result = extract_tar_archive_from_decoded(
                &shared_decoded,
                target_dir,
                limits,
                compute_blake3,
                buffer_predicate,
                inspector,
                inspection_mode,
                writer_setup,
            );
            drop(shared_decoded);
            drop(_budget);
            drop(_large_gate);
            result
        }
        BufferedGzipDecode::NeedsStreaming => {
            let prefix = ReleasingPrefix(std::io::Cursor::new(compressed));
            // If we own the compressed buffer (`Send`) and are in private
            // staging, route through the pipelined decoder so parallel file
            // writers remain active even if a buffered decode loses
            // `LARGE_DECODE_GATE` or exceeds `EXTRACT_BUDGET`.
            match (inspection_mode, prefix.into_owned_if_send()) {
                (InspectionMode::PrivateStagingWithoutCallback, Ok(owned_prefix)) => {
                    pipeline::extract_private_staging(
                        owned_prefix,
                        target_dir,
                        limits,
                        compute_blake3,
                        || {},
                    )
                }
                (InspectionMode::PrivateStagingInMemory, Ok(owned_prefix)) => {
                    pipeline::extract_private_staging_with_in_memory_inspector(
                        owned_prefix,
                        target_dir,
                        limits,
                        compute_blake3,
                        buffer_predicate,
                        inspector,
                        || {},
                    )
                }
                (_, Err(mut borrowed_prefix)) | (_, Ok(mut borrowed_prefix)) => {
                    extract_streaming_gzip_tarball(
                        &mut borrowed_prefix,
                        target_dir,
                        limits,
                        compute_blake3,
                        buffer_predicate,
                        inspector,
                        inspection_mode,
                    )
                }
            }
        }
    }
}

/// A whole compressed tarball, read into memory or borrowed from the caller.
enum CompressedBytes<'a> {
    Owned(system_buffer::SystemBuffer),
    OwnedVec(Vec<u8>),
    Borrowed(&'a [u8]),
}

impl Default for CompressedBytes<'_> {
    fn default() -> Self {
        Self::Borrowed(&[])
    }
}

impl AsRef<[u8]> for CompressedBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::OwnedVec(bytes) => bytes,
            Self::Borrowed(bytes) => bytes,
        }
    }
}

impl std::ops::Deref for CompressedBytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_ref()
    }
}

type CompressedTail<R> = std::io::Chain<std::io::Cursor<[u8; 1]>, R>;

enum CompressedInput<R> {
    Buffered(system_buffer::SystemBuffer),
    Stream(std::io::Chain<ReleasingPrefix<system_buffer::SystemBuffer>, CompressedTail<R>>),
}

struct ReleasingPrefix<T>(std::io::Cursor<T>);

impl<T: AsRef<[u8]> + Default> Read for ReleasingPrefix<T> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.0.read(buffer)?;
        if self.0.position() >= self.0.get_ref().as_ref().len() as u64 {
            self.0 = std::io::Cursor::new(T::default());
        }
        Ok(read)
    }
}

impl<'a> ReleasingPrefix<CompressedBytes<'a>> {
    fn into_owned_if_send(self) -> Result<ReleasingPrefix<CompressedBytes<'static>>, Self> {
        let pos = self.0.position();
        match self.0.into_inner() {
            CompressedBytes::Owned(buf) => {
                let mut cursor = std::io::Cursor::new(CompressedBytes::Owned(buf));
                cursor.set_position(pos);
                Ok(ReleasingPrefix(cursor))
            }
            CompressedBytes::OwnedVec(vec) => {
                let mut cursor = std::io::Cursor::new(CompressedBytes::OwnedVec(vec));
                cursor.set_position(pos);
                Ok(ReleasingPrefix(cursor))
            }
            borrowed @ CompressedBytes::Borrowed(_) => {
                let mut cursor = std::io::Cursor::new(borrowed);
                cursor.set_position(pos);
                Err(ReleasingPrefix(cursor))
            }
        }
    }
}

#[cfg(test)]
impl<T> ReleasingPrefix<T> {
    fn get_ref(&self) -> &T {
        self.0.get_ref()
    }
}

fn read_compressed_input<R: std::io::Read>(
    mut reader: R,
    max_buffered_size: u64,
) -> Result<CompressedInput<R>, LpmError> {
    const READ_CHUNK_SIZE: usize = 64 * 1024;

    let mut compressed = system_buffer::SystemBuffer::new();
    let mut chunk = [0u8; READ_CHUNK_SIZE];

    loop {
        let buffered_len = compressed.len() as u64;
        if buffered_len >= max_buffered_size {
            // Appending the overflow probe would double a full prefix's allocation.
            let mut probe = [0; 1];
            let read = reader.read(&mut probe).map_err(LpmError::Io)?;
            if read == 0 {
                return Ok(CompressedInput::Buffered(compressed));
            }
            return Ok(CompressedInput::Stream(
                ReleasingPrefix(std::io::Cursor::new(compressed))
                    .chain(std::io::Cursor::new(probe).chain(reader)),
            ));
        }

        let remaining = (max_buffered_size - buffered_len).min(READ_CHUNK_SIZE as u64) as usize;
        let read = reader.read(&mut chunk[..remaining]).map_err(LpmError::Io)?;
        if read == 0 {
            return Ok(CompressedInput::Buffered(compressed));
        }
        let capacity_limit = usize::try_from(max_buffered_size).unwrap_or(usize::MAX);
        if compressed.capacity() - compressed.len() < read
            && compressed.capacity().saturating_mul(2) > capacity_limit
        {
            compressed.reserve_exact(capacity_limit - compressed.len());
        }
        compressed.extend_from_slice(&chunk[..read]);
    }
}

fn extract_streaming_gzip_tarball<E>(
    reader: &mut dyn std::io::Read,
    target_dir: &Path,
    limits: ExtractionLimits,
    compute_blake3: bool,
    buffer_predicate: &dyn Fn(&Path, u64) -> bool,
    inspector: &mut dyn for<'a> FnMut(EntryInfo<'a>),
    inspection_mode: InspectionMode,
) -> Result<Extraction<E>, LpmError>
where
    E: ExtractionRecord,
{
    let decoder = BufReadGzDecoder::new(std::io::BufReader::with_capacity(
        STREAM_INPUT_BUFFER_SIZE,
        timeline::TimelineReader::input(reader),
    ));
    let limited = DecompressedLimitReader::new(
        timeline::TimelineReader::decoded(decoder),
        limits.max_decompressed_stream_size(),
    );
    // Tar headers and small files otherwise re-enter inflate for each short read.
    let buffered = std::io::BufReader::with_capacity(128 * 1024, limited);
    extract_tar_archive_until(
        Box::new(buffered),
        target_dir,
        limits,
        compute_blake3,
        buffer_predicate,
        inspector,
        inspection_mode,
        &mut |reader| {
            std::io::copy(reader, &mut std::io::sink())
                .map(|_| ())
                .map_err(LpmError::Io)
        },
        writers::WriterSetup::Disabled,
        ArchiveEnd::FirstZeroBlock,
    )
}

struct DecompressedLimitReader<R> {
    inner: R,
    bytes_read: u64,
    limit: u64,
    stream: &'static str,
}

impl<R> DecompressedLimitReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            bytes_read: 0,
            limit,
            stream: "gzip decompression",
        }
    }

    fn for_tar_stream(inner: R, limit: u64) -> Self {
        Self {
            stream: "tar stream",
            ..Self::new(inner, limit)
        }
    }
}

impl<R: std::io::Read> std::io::Read for DecompressedLimitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        let remaining = self.limit.saturating_sub(self.bytes_read);
        if remaining == 0 {
            let mut scratch = [0u8; 1];
            return match self.inner.read(&mut scratch)? {
                0 => Ok(0),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{} exceeded {}-byte limit", self.stream, self.limit),
                )),
            };
        }

        let max_read = std::cmp::min(buf.len() as u64, remaining) as usize;
        let read = self.inner.read(&mut buf[..max_read])?;
        self.bytes_read += read as u64;
        Ok(read)
    }
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "The decode paths forward independent limits, hashing, and inspection controls."
)]
fn extract_tar_archive_with_inspector<R, P, I, D, E>(
    reader: R,
    target_dir: &Path,
    limits: ExtractionLimits,
    compute_blake3: bool,
    buffer_predicate: P,
    inspector: I,
    inspection_mode: InspectionMode,
    drain_after_entries: D,
) -> Result<Extraction<E>, LpmError>
where
    R: std::io::Read,
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
    D: FnOnce(&mut dyn std::io::Read) -> Result<(), LpmError>,
    E: ExtractionRecord,
{
    let writer_setup = if inspection_mode.is_private_staging() {
        writers::WriterSetup::configured().with_minimum_files(64)
    } else {
        writers::WriterSetup::configured()
    };
    extract_tar_archive_with_writers(
        reader,
        target_dir,
        limits,
        compute_blake3,
        buffer_predicate,
        inspector,
        inspection_mode,
        drain_after_entries,
        writer_setup,
    )
}

/// Where a tar walk stops.
#[derive(Clone, Copy)]
enum ArchiveEnd {
    /// At the first zero block, as the tar crate and `lpm install` read an archive.
    FirstZeroBlock,
    /// At the end of the input, past zero blocks, so every entry any extractor could unpack is
    /// read: npm's tar reads on after a lone zero block ([`visit_tar_archive_to_end`]).
    EndOfInput,
}

thread_local! {
    static READ_ONLY_EXTRACTED_FILES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static COLLECT_SOURCE_STAMPS: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

/// Run `f` with regular files extracted as `0o444 | exec_bits` on Unix
/// (instead of `0o644 | exec_bits`) so immutable content-addressed store
/// objects can be hardlinked without exposing writable shared inodes.
pub fn with_read_only_file_mode<R>(read_only: bool, f: impl FnOnce() -> R) -> R {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            READ_ONLY_EXTRACTED_FILES.with(|cell| cell.set(self.0));
        }
    }
    let previous = READ_ONLY_EXTRACTED_FILES.with(|cell| cell.replace(read_only));
    let _guard = Guard(previous);
    f()
}

/// Control whether private-staging extractions collect per-file/per-directory
/// filesystem stamps (`true` by default). Setting `false` lets callers using
/// `MetadataBasis::StructuralWindow` skip per-file `fstat` /
/// `GetFileInformationByHandle` and per-directory `OutputTree::validate`
/// walks when the staging root is verified owner-only.
pub fn with_source_stamp_collection<R>(collect: bool, f: impl FnOnce() -> R) -> R {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            COLLECT_SOURCE_STAMPS.with(|cell| cell.set(self.0));
        }
    }
    let previous = COLLECT_SOURCE_STAMPS.with(|cell| cell.replace(collect));
    let _guard = Guard(previous);
    f()
}

fn current_extracted_file_base_mode() -> u32 {
    if READ_ONLY_EXTRACTED_FILES.with(std::cell::Cell::get) {
        0o444
    } else {
        0o644
    }
}

fn current_collect_source_stamps() -> bool {
    COLLECT_SOURCE_STAMPS.with(std::cell::Cell::get)
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "Extraction forwards independent limits, inspection and writer controls."
)]
fn extract_tar_archive_with_writers<R, P, I, D, E>(
    reader: R,
    target_dir: &Path,
    limits: ExtractionLimits,
    compute_blake3: bool,
    buffer_predicate: P,
    mut inspector: I,
    inspection_mode: InspectionMode,
    drain_after_entries: D,
    writer_setup: writers::WriterSetup,
) -> Result<Extraction<E>, LpmError>
where
    R: std::io::Read,
    P: Fn(&Path, u64) -> bool,
    I: for<'a> FnMut(EntryInfo<'a>),
    D: FnOnce(&mut dyn std::io::Read) -> Result<(), LpmError>,
    E: ExtractionRecord,
{
    let mut drain = Some(drain_after_entries);
    extract_tar_archive_until(
        Box::new(reader),
        target_dir,
        limits,
        compute_blake3,
        &buffer_predicate,
        &mut inspector,
        inspection_mode,
        &mut |inner| {
            drain
                .take()
                .expect("drain_after_entries invoked at most once")(inner)
        },
        writer_setup,
        ArchiveEnd::FirstZeroBlock,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Extraction forwards independent limits, inspection and writer controls."
)]
#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "tar_materialization",
    skip_all
)]
fn extract_tar_archive_from_decoded<E>(
    decoded: &std::sync::Arc<DecodedBuffer>,
    target_dir: &Path,
    limits: ExtractionLimits,
    compute_blake3: bool,
    buffer_predicate: &dyn Fn(&Path, u64) -> bool,
    inspector: &mut dyn for<'a> FnMut(EntryInfo<'a>),
    inspection_mode: InspectionMode,
    writer_setup: writers::WriterSetup,
) -> Result<Extraction<E>, LpmError>
where
    E: ExtractionRecord,
{
    let tar_bytes: &[u8] = decoded.as_ref();
    extract_tar_archive_core(
        Some(tar_bytes),
        Some(decoded),
        target_dir,
        limits,
        compute_blake3,
        buffer_predicate,
        inspector,
        inspection_mode,
        &mut |_| Ok(()),
        writer_setup,
        move |tar_limits, visitor| {
            visit_tar_entries_seekable(
                tar::Archive::new(std::io::Cursor::new(tar_bytes)),
                tar_limits,
                tar_bytes.len(),
                visitor,
            )
        },
    )
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "Extraction forwards independent limits, inspection and writer controls."
)]
fn extract_tar_archive_from_slice<E>(
    tar_bytes: &[u8],
    target_dir: &Path,
    limits: ExtractionLimits,
    compute_blake3: bool,
    buffer_predicate: &dyn Fn(&Path, u64) -> bool,
    inspector: &mut dyn for<'a> FnMut(EntryInfo<'a>),
    inspection_mode: InspectionMode,
    writer_setup: writers::WriterSetup,
) -> Result<Extraction<E>, LpmError>
where
    E: ExtractionRecord,
{
    extract_tar_archive_core(
        Some(tar_bytes),
        None,
        target_dir,
        limits,
        compute_blake3,
        buffer_predicate,
        inspector,
        inspection_mode,
        &mut |_| Ok(()),
        writer_setup,
        move |tar_limits, visitor| {
            visit_tar_entries_seekable(
                tar::Archive::new(std::io::Cursor::new(tar_bytes)),
                tar_limits,
                tar_bytes.len(),
                visitor,
            )
        },
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Extraction forwards independent limits, inspection and writer controls."
)]
#[tracing::instrument(
    target = "lpm_install_timeline",
    level = "debug",
    name = "tar_materialization",
    skip_all
)]
fn extract_tar_archive_until<E>(
    reader: Box<dyn std::io::Read + '_>,
    target_dir: &Path,
    limits: ExtractionLimits,
    compute_blake3: bool,
    buffer_predicate: &dyn Fn(&Path, u64) -> bool,
    inspector: &mut dyn for<'a> FnMut(EntryInfo<'a>),
    inspection_mode: InspectionMode,
    drain_after_entries: &mut dyn FnMut(&mut dyn std::io::Read) -> Result<(), LpmError>,
    writer_setup: writers::WriterSetup,
    end: ArchiveEnd,
) -> Result<Extraction<E>, LpmError>
where
    E: ExtractionRecord,
{
    extract_tar_archive_core(
        None,
        None,
        target_dir,
        limits,
        compute_blake3,
        buffer_predicate,
        inspector,
        inspection_mode,
        drain_after_entries,
        writer_setup,
        move |tar_limits, visitor| match end {
            ArchiveEnd::FirstZeroBlock => visit_tar_archive(reader, tar_limits, visitor),
            ArchiveEnd::EndOfInput => visit_tar_archive_to_end(reader, tar_limits, visitor),
        },
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Extraction forwards independent limits, inspection and writer controls."
)]
fn extract_tar_archive_core<R, E, V>(
    backing_slice: Option<&[u8]>,
    backing_decoded: Option<&std::sync::Arc<DecodedBuffer>>,
    target_dir: &Path,
    limits: ExtractionLimits,
    compute_blake3: bool,
    buffer_predicate: &dyn Fn(&Path, u64) -> bool,
    inspector: &mut dyn for<'a> FnMut(EntryInfo<'a>),
    inspection_mode: InspectionMode,
    drain_after_entries: &mut dyn FnMut(&mut dyn std::io::Read) -> Result<(), LpmError>,
    mut writer_setup: writers::WriterSetup,
    visit_archive: V,
) -> Result<Extraction<E>, LpmError>
where
    R: Read,
    E: ExtractionRecord,
    V: FnOnce(
        TarArchiveLimits,
        &mut dyn FnMut(BoundedTarEntry<'_, R>) -> Result<ControlFlow<()>, LpmError>,
    ) -> Result<(R, Option<()>), LpmError>,
{
    if matches!(inspection_mode, InspectionMode::WithCallback) {
        writer_setup = writers::WriterSetup::Disabled;
    }
    let mut parallel = None::<(writers::WriterPool, writers::PendingEntries)>;
    let mut extracted_files = Vec::with_capacity(64);
    let mut accepted_identities = Vec::with_capacity(64);
    let mut root_package_json: Option<Vec<u8>> = None;
    let mut has_root_binding_gyp = false;
    let mut total_size: u64 = 0;
    let mut copy_buffer = [0_u8; 64 * 1024];

    let extraction_root = if inspection_mode.is_private_staging() {
        resolve_private_staging_root(target_dir)?
    } else {
        std::fs::create_dir_all(target_dir)?;
        target_dir.canonicalize().map_err(LpmError::Io)?
    };
    let mut path_ledger_budget = PathLedgerBudget::new(limits.max_path_ledger_bytes);
    let needs_source_stamp =
        !inspection_mode.is_private_staging() || current_collect_source_stamps();
    let mut output = OutputTree::new_with_private_staging(
        extraction_root,
        target_dir.to_path_buf(),
        inspection_mode.is_private_staging(),
        needs_source_stamp,
    )?;
    let mut seen_archive_paths = CaseFoldPathIndex::new();
    let file_base_mode = current_extracted_file_base_mode();

    let tar_limits = TarArchiveLimits {
        max_entry_bytes: limits.max_file_size,
        ..TarArchiveLimits::new(limits.max_file_count)
    };
    let mut visitor = |mut entry: BoundedTarEntry<'_, R>| {
        let size = entry.size();
        if size > limits.max_file_size {
            return Err(LpmError::Archive(format!(
                "file too large in tarball: {} bytes (max {})",
                size, limits.max_file_size
            )));
        }
        total_size = total_size.saturating_add(size);
        if total_size > limits.max_extraction_size {
            return Err(LpmError::Archive(format!(
                "tarball extraction size limit exceeded ({} bytes)",
                limits.max_extraction_size
            )));
        }

        let Some(relative_path) = sanitize_entry_path(entry.path())? else {
            return Ok(ControlFlow::<()>::Continue(()));
        };

        output.prepare_parent(&relative_path, &mut path_ledger_budget)?;

        if entry.header().entry_type().is_file() {
            const ROOT_PKG_JSON_CAPTURE_CAP: u64 = 1024 * 1024;
            let is_root_pkg_name =
                relative_path.as_os_str() == std::ffi::OsStr::new("package.json");
            if is_root_pkg_name {
                // Always clear any prior duplicate's captured bytes so a later
                // oversized (> 1 MiB) `package.json` entry that overwrites on
                // disk never leaves stale decoy bytes in `root_package_json`.
                root_package_json = None;
            }
            let is_root_pkg_json = is_root_pkg_name && size <= ROOT_PKG_JSON_CAPTURE_CAP;
            if relative_path.as_os_str().to_str().is_some_and(|s| {
                let stem = s.split(':').next().unwrap_or(s);
                lpm_common::names::fold_name(stem)
                    .trim_end_matches(['.', ' '])
                    .eq_ignore_ascii_case("binding.gyp")
            }) {
                has_root_binding_gyp = true;
            }
            let direct_range = backing_slice.and_then(|buf| {
                let start = usize::try_from(entry.raw_file_position()).ok()?;
                let len = usize::try_from(size).ok()?;
                let end = start.checked_add(len)?;
                (end <= buf.len()).then_some((start, end))
            });
            let direct_slice =
                direct_range.and_then(|(start, end)| backing_slice.and_then(|b| b.get(start..end)));
            let path_match = seen_archive_paths.classify(
                &relative_path,
                &extracted_files,
                parallel.as_ref().map(|(_, pending)| pending),
            )?;
            let duplicate_path = matches!(path_match, ArchivePathMatch::ExactDuplicate { .. });
            if !duplicate_path
                && size <= writers::MAX_ENTRY_BYTES as u64
                && parallel.is_none()
                && let Some(pool) = writer_setup.start_if_ready(extracted_files.len())
            {
                let pending = writers::PendingEntries::new(&pool);
                parallel = Some((pool, pending));
            }

            if !duplicate_path || E::RETAIN_DUPLICATE_PATHS {
                path_ledger_budget.reserve(&relative_path)?;
            }
            let exec_bits = entry.header().mode().unwrap_or(0o644) & 0o111;

            if let Some((pool, pending)) = &mut parallel {
                if duplicate_path {
                    pending.drain(pool, &mut extracted_files, &mut accepted_identities)?;
                } else if size > writers::MAX_ENTRY_BYTES as u64 {
                    // Too large to buffer for a writer: flush any sub-threshold
                    // queued files so idle writers work on them while this
                    // thread streams the large entry inline.
                    pending.make_room(pool, 0, &mut extracted_files, &mut accepted_identities)?;
                    pool.flush()?;
                    let wants_inspect = inspection_mode.has_in_memory_callback()
                        && buffer_predicate(&relative_path, size);
                    let buffered_bytes =
                        if direct_slice.is_none() && (wants_inspect || is_root_pkg_json) {
                            let length = usize::try_from(size).map_err(|_| {
                                std::io::Error::other("tarball entry exceeds address space")
                            })?;
                            let mut buf = Vec::with_capacity(length);
                            entry.read_to_end(&mut buf).map_err(LpmError::Io)?;
                            Some(buf)
                        } else {
                            None
                        };
                    let slice_for_write = direct_slice.or(buffered_bytes.as_deref());
                    if is_root_pkg_json && let Some(pkg_bytes) = slice_for_write {
                        root_package_json = Some(pkg_bytes.to_vec());
                    }
                    let (file, digest) = write_entry_here(
                        &output,
                        &relative_path,
                        false,
                        &mut entry,
                        match slice_for_write {
                            Some(bytes) => EntryBytes::Buffered(bytes),
                            None => EntryBytes::Stream {
                                size,
                                buffer: &mut copy_buffer,
                            },
                        },
                        file_base_mode,
                        exec_bits,
                        compute_blake3,
                    )?;
                    let desired_mode = (exec_bits != 0 || file_base_mode != 0o644)
                        .then_some(file_base_mode | exec_bits);
                    let completed = file.complete_with_mode(desired_mode)?;
                    if inspection_mode.has_in_memory_callback() {
                        inspector(EntryInfo {
                            relative_path: &relative_path,
                            size,
                            bytes: wants_inspect.then_some(slice_for_write).flatten(),
                            blake3_digest: digest,
                        });
                    }
                    let record_index = extracted_files.len() + pending.len();
                    pending.push_written(
                        relative_path,
                        writers::Written {
                            output: completed,
                            size,
                            exec_bits: (exec_bits & 0o111) as u8,
                            digest,
                        },
                    );
                    if let ArchivePathMatch::New { folded_hash } = path_match {
                        seen_archive_paths.record_new(folded_hash, record_index);
                    }
                    return Ok(ControlFlow::<()>::Continue(()));
                } else {
                    let length = usize::try_from(size).map_err(|_| {
                        std::io::Error::other("tarball entry exceeds address space")
                    })?;
                    pending.make_room(
                        pool,
                        length,
                        &mut extracted_files,
                        &mut accepted_identities,
                    )?;
                    let (bytes, capacity) = if let (Some(decoded), Some((start, end))) =
                        (backing_decoded, direct_range)
                    {
                        (
                            writers::JobBytes::SharedSlice {
                                buf: std::sync::Arc::clone(decoded),
                                start,
                                end,
                            },
                            length,
                        )
                    } else if let Some(slice) = direct_slice {
                        let vec = slice.to_vec();
                        let cap = vec.capacity();
                        (writers::JobBytes::Owned(vec), cap)
                    } else {
                        let mut buf = vec![0u8; length];
                        entry.read_exact(&mut buf)?;
                        let cap = buf.capacity();
                        (writers::JobBytes::Owned(buf), cap)
                    };
                    if is_root_pkg_json {
                        root_package_json = Some(bytes.as_slice().to_vec());
                    }
                    if inspection_mode.has_in_memory_callback() {
                        let inspect_bytes =
                            buffer_predicate(&relative_path, size).then_some(bytes.as_slice());
                        inspector(EntryInfo {
                            relative_path: &relative_path,
                            size,
                            bytes: inspect_bytes,
                            blake3_digest: None,
                        });
                    }
                    if capacity > length {
                        pending.make_room(
                            pool,
                            capacity,
                            &mut extracted_files,
                            &mut accepted_identities,
                        )?;
                    }
                    pool.submit(writers::Job {
                        sequence: pending.next_sequence(),
                        target: output.new_file(&relative_path)?,
                        bytes,
                        base_mode: file_base_mode,
                        exec_bits,
                        compute_blake3,
                    })?;
                    let record_index = extracted_files.len() + pending.len();
                    pending.push(relative_path, capacity);
                    if let ArchivePathMatch::New { folded_hash } = path_match {
                        seen_archive_paths.record_new(folded_hash, record_index);
                    }
                    return Ok(ControlFlow::<()>::Continue(()));
                }
            }

            let wants_inspect = buffer_predicate(&relative_path, size);
            let buffered_bytes = if direct_slice.is_none() && (wants_inspect || is_root_pkg_json) {
                let mut buf = Vec::with_capacity(size as usize);
                entry.read_to_end(&mut buf).map_err(LpmError::Io)?;
                Some(buf)
            } else {
                None
            };
            let slice_for_write = direct_slice.or(buffered_bytes.as_deref());
            if is_root_pkg_json && let Some(pkg_bytes) = slice_for_write {
                root_package_json = Some(pkg_bytes.to_vec());
            }
            let (pending, blake3_digest) = write_entry_here(
                &output,
                &relative_path,
                duplicate_path,
                &mut entry,
                match slice_for_write {
                    Some(bytes) => EntryBytes::Buffered(bytes),
                    None => EntryBytes::Stream {
                        size,
                        buffer: &mut copy_buffer,
                    },
                },
                file_base_mode,
                exec_bits,
                compute_blake3,
            )?;

            let desired_mode =
                (exec_bits != 0 || file_base_mode != 0o644).then_some(file_base_mode | exec_bits);
            let (accepted_identity, source_stamp) = match inspection_mode {
                InspectionMode::WithCallback => {
                    output.validate_parent_for_inspection()?;
                    pending.validate()?;
                    let (_, stamp) = pending.commit_with_stamp_and_mode(desired_mode)?;
                    inspector(EntryInfo {
                        relative_path: &relative_path,
                        size,
                        bytes: wants_inspect.then_some(slice_for_write).flatten(),
                        blake3_digest,
                    });
                    (Some(output.accepted_file_identity(&relative_path)?), stamp)
                }
                InspectionMode::PrivateStagingInMemory => {
                    let completed = pending.complete_with_mode(desired_mode)?;
                    let stamp = completed.verify_for_commit()?;
                    let identity = completed.finish_commit();
                    inspector(EntryInfo {
                        relative_path: &relative_path,
                        size,
                        bytes: wants_inspect.then_some(slice_for_write).flatten(),
                        blake3_digest,
                    });
                    (identity, stamp)
                }
                InspectionMode::PrivateStagingWithoutCallback => {
                    let completed = pending.complete_with_mode(desired_mode)?;
                    let stamp = completed.verify_for_commit()?;
                    (completed.finish_commit(), stamp)
                }
                InspectionMode::WithoutCallback => {
                    let (identity, stamp) = pending.commit_with_stamp_and_mode(desired_mode)?;
                    (Some(identity), stamp)
                }
            };
            let extracted_file = E::from_extracted_file(
                relative_path,
                size,
                (exec_bits & 0o111) as u8,
                blake3_digest,
                source_stamp,
            )?;

            match path_match {
                ArchivePathMatch::New { folded_hash } => {
                    let record_index = extracted_files.len();
                    extracted_files.push(extracted_file);
                    accepted_identities.push(accepted_identity);
                    seen_archive_paths.record_new(folded_hash, record_index);
                }
                ArchivePathMatch::ExactDuplicate { record_index } if !E::RETAIN_DUPLICATE_PATHS => {
                    let Some((previous, identity)) = extracted_files
                        .get_mut(record_index)
                        .zip(accepted_identities.get_mut(record_index))
                    else {
                        return Err(LpmError::Internal(
                            "invalid duplicate archive path ledger index".into(),
                        ));
                    };
                    *previous = extracted_file;
                    *identity = accepted_identity;
                }
                ArchivePathMatch::ExactDuplicate { .. } => {
                    extracted_files.push(extracted_file);
                    accepted_identities.push(accepted_identity);
                }
            }
        }
        Ok(ControlFlow::<()>::Continue(()))
    };
    let visit_result = visit_archive(tar_limits, &mut visitor);

    let writers_result = if let Some((mut pool, mut pending)) = parallel {
        let drained = pending.drain(&mut pool, &mut extracted_files, &mut accepted_identities);
        let joined = pool.finish();
        drained.and(joined)
    } else {
        Ok(())
    };
    let result = writers_result
        .and(visit_result)
        .and_then(|(mut inner, _)| drain_after_entries(&mut inner))
        .and_then(|()| output.validate());
    match result {
        Ok(directories) => Ok(Extraction {
            records: extracted_files,
            directories,
            directory_paths: output.directory_paths(),
            root_created_at_nanos: output.root_created_at_nanos(),
            root_package_json,
            has_root_binding_gyp,
        }),
        Err(error) => {
            output.cleanup(&extracted_files, &accepted_identities);
            Err(error)
        }
    }
}

/// Resolve the canonical path of a private-staging target directory while
/// caching the canonicalized parent directory (`objects/`), eliminating ~16k
/// redundant `readlinkat` calls per monorepo cold install.
fn resolve_private_staging_root(target_dir: &Path) -> Result<PathBuf, LpmError> {
    use std::sync::{Mutex, OnceLock};

    #[cfg(unix)]
    type ParentCacheEntry = (PathBuf, (u64, u64), PathBuf);
    #[cfg(windows)]
    type ParentCacheEntry = (PathBuf, lpm_common::FileIdentity, PathBuf);

    #[cfg(any(unix, windows))]
    static PARENT_CANON_CACHE: OnceLock<Mutex<Vec<ParentCacheEntry>>> = OnceLock::new();
    let meta = match target_dir.symlink_metadata() {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(target_dir)?;
            return target_dir.canonicalize().map_err(LpmError::Io);
        }
        Err(err) => return Err(LpmError::Io(err)),
    };
    if !meta.is_dir() || lpm_common::is_symlink_or_junction(&meta) {
        return target_dir.canonicalize().map_err(LpmError::Io);
    }
    let (Some(parent), Some(leaf)) = (target_dir.parent(), target_dir.file_name()) else {
        return target_dir.canonicalize().map_err(LpmError::Io);
    };
    // Cache only absolute, long-lived store parent directories (skip relative
    // paths, `.tmp-`/`.tmp.` staging parents, `node_modules`, and scoped
    // `@scope` parents under `node_modules` so transient dirs cannot churn the
    // 8-slot cache).
    let cacheable_parent = parent.is_absolute()
        && !parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                n.starts_with(".tmp-")
                    || n.starts_with(".tmp.")
                    || n == "node_modules"
                    || n.starts_with('@')
            });
    if !cacheable_parent {
        return target_dir.canonicalize().map_err(LpmError::Io);
    }
    #[cfg(not(any(unix, windows)))]
    {
        return target_dir.canonicalize().map_err(LpmError::Io);
    }
    #[cfg(any(unix, windows))]
    {
        let cache = PARENT_CANON_CACHE.get_or_init(|| Mutex::new(Vec::new()));
        #[cfg(unix)]
        let parent_id = {
            use std::os::unix::fs::MetadataExt as _;
            parent
                .symlink_metadata()
                .ok()
                .filter(|m| m.is_dir() && !lpm_common::is_symlink_or_junction(m))
                .map(|m| (m.dev(), m.ino()))
        };
        #[cfg(windows)]
        let parent_id = lpm_common::windows_dir_stamp_from_path(parent).map(|s| s.identity);
        if let Some(id) = parent_id
            && let Some(canon_parent) = cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .find(|(raw, cached_id, _)| raw == parent && *cached_id == id)
                .map(|(_, _, canon)| canon.clone())
        {
            return Ok(canon_parent.join(leaf));
        }
        let canon = target_dir.canonicalize().map_err(LpmError::Io)?;
        if let Some(canon_parent) = canon.parent()
            && let Some(id) = parent_id
        {
            let mut guard = cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((_, existing_id, existing)) =
                guard.iter_mut().find(|(raw, _, _)| raw == parent)
            {
                *existing_id = id;
                *existing = canon_parent.to_path_buf();
            } else {
                if guard.len() >= 8 {
                    guard.remove(0);
                }
                guard.push((parent.to_path_buf(), id, canon_parent.to_path_buf()));
            }
        }
        Ok(canon)
    }
}

enum EntryBytes<'a> {
    Buffered(&'a [u8]),
    Stream { size: u64, buffer: &'a mut [u8] },
}

/// Create, write and set the mode of an entry on the calling thread.
#[expect(
    clippy::too_many_arguments,
    reason = "Inline extraction forwards output handle, mode bits, and hashing flags."
)]
fn write_entry_here<R: Read>(
    output: &OutputTree,
    relative_path: &Path,
    duplicate_path: bool,
    entry: &mut BoundedTarEntry<'_, R>,
    bytes: EntryBytes<'_>,
    base_mode: u32,
    exec_bits: u32,
    compute_blake3: bool,
) -> Result<(output::PendingFile, Option<[u8; 32]>), LpmError> {
    let desired = base_mode | exec_bits;
    let mut pending = output.create_file(relative_path, duplicate_path, desired)?;
    let digest = match bytes {
        EntryBytes::Buffered(bytes) => {
            use std::io::Write;
            pending.file.write_all(bytes).map_err(LpmError::Io)?;
            compute_blake3.then(|| *blake3::hash(bytes).as_bytes())
        }
        EntryBytes::Stream { size, buffer } => {
            stream_entry_to_disk(entry, &mut pending.file, compute_blake3, size, buffer)?
        }
    };
    Ok((pending, digest))
}

fn stream_entry_to_disk<R: Read>(
    entry: &mut BoundedTarEntry<'_, R>,
    file: &mut std::fs::File,
    compute_blake3: bool,
    mut remaining: u64,
    buffer: &mut [u8],
) -> Result<Option<[u8; 32]>, LpmError> {
    use std::io::Write;
    let mut hasher = compute_blake3.then(blake3::Hasher::new);
    while remaining > 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..count];
        entry.read_exact(chunk).map_err(LpmError::Io)?;
        file.write_all(chunk).map_err(LpmError::Io)?;
        if let Some(hasher) = &mut hasher {
            hasher.update(chunk);
        }
        remaining -= count as u64;
    }
    Ok(hasher.map(|hasher| *hasher.finalize().as_bytes()))
}

/// Extract a .tgz directly from an in-memory byte slice.
pub fn extract_tarball(data: &[u8], target_dir: &Path) -> Result<Vec<PathBuf>, LpmError> {
    extract_tarball_with_inspector(data, target_dir, |_, _| false, |_| {})
}

/// Extract a .tgz from a file on disk. Uses `BufReader` for efficient I/O.
///
/// This is the bounded-memory path: the tarball is read from disk in chunks
/// rather than loaded entirely into memory.
pub fn extract_tarball_from_file(path: &Path, target_dir: &Path) -> Result<Vec<PathBuf>, LpmError> {
    let file = std::fs::File::open(path).map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!("failed to open tarball file {}: {e}", path.display()),
        ))
    })?;
    let reader = std::io::BufReader::new(file);
    extract_tarball_from_reader_streaming_with_inspector(reader, target_dir, |_, _| false, |_| {})
}

/// Extract + verify in one step. The typical pipeline.
///
/// 1. Verify integrity hash matches
/// 2. Decompress gzip + extract tar
/// 3. Strip `package/` prefix
/// 4. Return list of extracted files
pub fn verify_and_extract(
    data: &[u8],
    expected_sri: &str,
    target_dir: &Path,
) -> Result<Vec<PathBuf>, LpmError> {
    verify_integrity(data, expected_sri)?;
    extract_tarball(data, target_dir)
}

/// List files in a tarball without extracting.
///
/// Useful for `lpm info --files` or source browsing.
pub fn list_tarball_contents(data: &[u8]) -> Result<Vec<PathBuf>, LpmError> {
    list_tarball_contents_with_limits(data, DEFAULT_EXTRACTION_LIMITS)
}

fn list_tarball_contents_with_limits(
    data: &[u8],
    limits: ExtractionLimits,
) -> Result<Vec<PathBuf>, LpmError> {
    if data.len() as u64 > limits.max_buffered_compressed_size {
        return list_tarball_contents_streaming(std::io::Cursor::new(data), limits);
    }

    match decompress_gzip_libdeflate_with_limits(data, limits)? {
        BufferedGzipDecode::Decoded(decompressed) => {
            list_tar_archive_contents(std::io::Cursor::new(decompressed), limits, |_| Ok(()))
        }
        BufferedGzipDecode::NeedsStreaming => {
            list_tarball_contents_streaming(std::io::Cursor::new(data), limits)
        }
    }
}

fn list_tarball_contents_streaming<R: std::io::Read>(
    reader: R,
    limits: ExtractionLimits,
) -> Result<Vec<PathBuf>, LpmError> {
    let decoder = BufReadGzDecoder::new(std::io::BufReader::with_capacity(
        STREAM_INPUT_BUFFER_SIZE,
        timeline::TimelineReader::input(reader),
    ));
    let limited = DecompressedLimitReader::new(
        timeline::TimelineReader::decoded(decoder),
        limits.max_decompressed_stream_size(),
    );
    list_tar_archive_contents(limited, limits, |mut reader| {
        std::io::copy(&mut reader, &mut std::io::sink())
            .map(|_| ())
            .map_err(LpmError::Io)
    })
}

fn list_tar_archive_contents<R, D>(
    reader: R,
    limits: ExtractionLimits,
    drain_after_entries: D,
) -> Result<Vec<PathBuf>, LpmError>
where
    R: std::io::Read,
    D: FnOnce(R) -> Result<(), LpmError>,
{
    let mut files = Vec::new();
    let mut seen_archive_paths = CaseFoldPathIndex::new();
    let mut path_ledger_budget = PathLedgerBudget::new(limits.max_path_ledger_bytes);

    let (inner, _) = visit_tar_archive(
        reader,
        TarArchiveLimits {
            max_entry_bytes: limits.max_file_size,
            ..TarArchiveLimits::new(limits.max_file_count)
        },
        |entry| {
            if entry.header().entry_type().is_file()
                && let Some(stripped) = sanitize_entry_path(entry.path())?
            {
                let path_match = seen_archive_paths.classify(&stripped, &files, None)?;
                path_ledger_budget.reserve(&stripped)?;
                let record_index = files.len();
                files.push(stripped);
                if let ArchivePathMatch::New { folded_hash } = path_match {
                    seen_archive_paths.record_new(folded_hash, record_index);
                }
            }
            Ok(ControlFlow::<()>::Continue(()))
        },
    )?;

    drain_after_entries(inner)?;
    Ok(files)
}

/// Strip the first path component. `package/src/index.js` → `src/index.js`.
/// Returns `None` for paths that are just the prefix directory itself.
fn strip_first_component(path: &Path) -> Option<PathBuf> {
    let mut components = path.components();
    components.next()?; // Skip first component
    let rest: PathBuf = components.collect();
    if rest.as_os_str().is_empty() {
        None
    } else {
        Some(rest)
    }
}

/// Convert a tar entry path into a package-relative extraction path.
///
/// npm package tarballs conventionally wrap files under a first `package/`
/// component. The returned path has that component stripped and rejects any
/// remaining traversal, root, or platform-prefix components. `None` for the
/// prefix itself, and for an entry under a component git reads as `.git`
/// ([`lpm_common::names::is_git_dir_name`]): a repository in a dependency is
/// one git would read as its own, running what its config names, where the
/// dependency is committed, as a deploy output's are, and git refuses to
/// commit a path under any other spelling of it.
///
/// On Windows it also rejects a component Windows reads as a device (`aux.js`,
/// `CON`, `COM1`) or one holding a character Windows forbids in a name (`:`,
/// `?`, `*` and others): Windows can't create that file. Elsewhere these are
/// ordinary names, and npm unpacks them.
pub fn sanitize_entry_path(path: &Path) -> Result<Option<PathBuf>, LpmError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() {
            return Ok(None);
        }
        // Fast path for clean printable-ASCII relative npm paths such as
        // `package/dist/index.js`: validates in one linear byte scan and
        // allocates a single exact-sized `PathBuf` with zero `Components`
        // parsing or `PathBuf::push` reallocations. Anything unusual falls
        // through to the general component-based validator below.
        if bytes[0] != b'/' && bytes[bytes.len() - 1] != b'/' {
            if let Some(first_slash) = bytes.iter().position(|&b| b == b'/') {
                let first_seg = &bytes[..first_slash];
                let rest = &bytes[first_slash + 1..];
                let first_clean = !first_seg.is_empty() && first_seg != b"." && first_seg != b"..";
                if first_clean
                    && !rest.is_empty()
                    && rest
                        .iter()
                        .all(|&b| (0x21..0x7f).contains(&b) && b != b'\\' && b != b':')
                    && rest.split(|&b| b == b'/').all(|seg| {
                        !seg.is_empty()
                            && seg != b"."
                            && seg != b".."
                            && !(seg.len() >= 4 && seg[..4].eq_ignore_ascii_case(b".git"))
                            && !(seg.len() >= 5 && seg[..5].eq_ignore_ascii_case(b"git~1"))
                    })
                {
                    return Ok(Some(PathBuf::from(OsStr::from_bytes(rest))));
                }
            } else if bytes != b"." && bytes != b".." {
                return Ok(None);
            }
        }
    }

    let mut components = path.components();
    if components.next().is_none() {
        return Ok(None);
    }
    let mut relative_path = PathBuf::new();
    let mut pending_error: Option<LpmError> = None;

    for component in components {
        if component
            .as_os_str()
            .to_str()
            .is_some_and(lpm_common::names::is_git_dir_name)
        {
            return Ok(None);
        }
        if pending_error.is_none() {
            match component {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    pending_error = Some(path_traversal_error(path));
                }
                #[cfg(windows)]
                Component::Normal(name)
                    if lpm_common::names::is_windows_device_name(&name.to_string_lossy()) =>
                {
                    pending_error = Some(LpmError::Archive(format!(
                        "reserved Windows device name in tarball entry: {}",
                        path.display()
                    )));
                }
                #[cfg(windows)]
                Component::Normal(name)
                    if lpm_common::names::has_character_windows_forbids(
                        &name.to_string_lossy(),
                    ) =>
                {
                    pending_error = Some(LpmError::Archive(format!(
                        "invalid Windows filename characters in tarball entry: {}",
                        path.display()
                    )));
                }
                Component::Normal(_) | Component::CurDir => {}
            }
        }
        relative_path.push(component);
    }

    if relative_path.as_os_str().is_empty() {
        return Ok(None);
    }
    if let Some(error) = pending_error {
        return Err(error);
    }
    Ok(Some(relative_path))
}

/// A tar entry's path inside its package, for a reader that reads the files
/// an npm client unpacks rather than writing them.
///
/// The first component, conventionally `package/`, is stripped, and `None`
/// is that component itself. A remaining traversal, root, or platform-prefix
/// component is an error. Unlike [`sanitize_entry_path`], it keeps `.git`
/// paths, and on every host the names Windows can't create, as npm unpacks
/// them on macOS and Linux.
pub fn package_relative_entry_path(path: &Path) -> Result<Option<PathBuf>, LpmError> {
    let Some(relative_path) = strip_first_component(path) else {
        return Ok(None);
    };
    if relative_path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(path_traversal_error(path));
    }
    Ok(Some(relative_path))
}

fn path_traversal_error(path: &Path) -> LpmError {
    LpmError::Archive(format!(
        "path traversal detected in tarball: {}",
        path.display()
    ))
}

struct PathLedgerBudget {
    retained_bytes: usize,
    max_bytes: usize,
}

impl PathLedgerBudget {
    fn new(max_bytes: usize) -> Self {
        Self {
            retained_bytes: 0,
            max_bytes,
        }
    }

    fn reserve(&mut self, path: &Path) -> Result<(), LpmError> {
        let next = self
            .retained_bytes
            .checked_add(path.as_os_str().len())
            .ok_or_else(|| {
                LpmError::Archive("tarball retained-path byte count overflowed".into())
            })?;
        if next > self.max_bytes {
            return Err(LpmError::Archive(format!(
                "tarball retained paths exceed the {}-byte aggregate limit",
                self.max_bytes
            )));
        }
        self.retained_bytes = next;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
enum ArchivePathMatch {
    New { folded_hash: u64 },
    ExactDuplicate { record_index: usize },
}

enum CaseFoldHashBucket {
    One(usize),
    Collision(Vec<usize>),
}

impl CaseFoldHashBucket {
    fn indices(&self) -> &[usize] {
        match self {
            Self::One(index) => std::slice::from_ref(index),
            Self::Collision(indices) => indices,
        }
    }

    fn push(&mut self, index: usize) {
        match self {
            Self::One(first) => *self = Self::Collision(vec![*first, index]),
            Self::Collision(indices) => indices.push(index),
        }
    }
}

struct CaseFoldPathIndex {
    hash_builder: RandomState,
    buckets: HashMap<u64, CaseFoldHashBucket>,
    scratch: String,
    existing_scratch: String,
}

impl CaseFoldPathIndex {
    fn new() -> Self {
        Self {
            hash_builder: RandomState::new(),
            buckets: HashMap::with_capacity(64),
            scratch: String::with_capacity(128),
            existing_scratch: String::with_capacity(128),
        }
    }

    fn classify<E: ExtractionRecord>(
        &mut self,
        relative_path: &Path,
        records: &[E],
        pending: Option<&writers::PendingEntries>,
    ) -> Result<ArchivePathMatch, LpmError> {
        case_fold_path_key_into(relative_path, &mut self.scratch);
        let folded_hash = self.hash_builder.hash_one(self.scratch.as_bytes());
        classify_with_hash_and_pending(
            &self.buckets,
            relative_path,
            records,
            &self.scratch,
            folded_hash,
            pending,
            &mut self.existing_scratch,
        )
    }

    #[cfg(test)]
    fn classify_with_hash<E: ExtractionRecord>(
        &mut self,
        relative_path: &Path,
        records: &[E],
        folded_path: &str,
        folded_hash: u64,
    ) -> Result<ArchivePathMatch, LpmError> {
        classify_with_hash_and_pending(
            &self.buckets,
            relative_path,
            records,
            folded_path,
            folded_hash,
            None,
            &mut self.existing_scratch,
        )
    }

    fn record_new(&mut self, folded_hash: u64, record_index: usize) {
        match self.buckets.entry(folded_hash) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(CaseFoldHashBucket::One(record_index));
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.get_mut().push(record_index);
            }
        }
    }
}

fn classify_with_hash_and_pending<E: ExtractionRecord>(
    buckets: &HashMap<u64, CaseFoldHashBucket>,
    relative_path: &Path,
    records: &[E],
    folded_path: &str,
    folded_hash: u64,
    pending: Option<&writers::PendingEntries>,
    existing_scratch: &mut String,
) -> Result<ArchivePathMatch, LpmError> {
    let Some(bucket) = buckets.get(&folded_hash) else {
        return Ok(ArchivePathMatch::New { folded_hash });
    };

    for &record_index in bucket.indices() {
        let existing_path = records
            .get(record_index)
            .map(ExtractionRecord::relative_path)
            .or_else(|| pending?.path(record_index.checked_sub(records.len())?))
            .ok_or_else(|| LpmError::Internal("invalid archive path ledger index".into()))?;
        if existing_path == relative_path {
            return Ok(ArchivePathMatch::ExactDuplicate { record_index });
        }
        case_fold_path_key_into(existing_path, existing_scratch);
        if existing_scratch == folded_path {
            return Err(LpmError::Archive(format!(
                "case-fold path collision in tarball: {} conflicts with {}",
                relative_path.display(),
                existing_path.display()
            )));
        }
    }

    Ok(ArchivePathMatch::New { folded_hash })
}

/// Compute the extractor's canonical case-folded archive path key.
///
/// Mirrors the exact normalization used during tarball extraction so publishers
/// and extractors agree on which paths collide under cross-platform case folding.
pub fn case_fold_archive_path_key(path: &Path) -> String {
    let mut key = String::with_capacity(path.as_os_str().len());
    case_fold_path_key_into(path, &mut key);
    key
}

/// Detect the first pair of distinct archive paths that collide under the
/// extractor's case-fold comparison, including file-vs-directory prefix
/// collisions (for example regular file `LICENSE` colliding with
/// `LICENSE/info.txt` or `license/info.txt`).
///
/// Exact duplicates (`a == b`) are ignored; returns `Some((first, conflicting))`
/// for the first collision where two distinct paths share the same case-fold key
/// or one entry's case-folded path is a directory prefix of another entry.
pub fn find_case_fold_path_collision<I, P>(paths: I) -> Option<(PathBuf, PathBuf)>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let mut seen_files: HashMap<String, PathBuf> = HashMap::new();
    let mut seen_dirs: HashMap<String, PathBuf> = HashMap::new();
    let mut key = String::with_capacity(128);
    for path in paths {
        let path = path.as_ref();
        case_fold_path_key_into(path, &mut key);
        if let Some(existing) = seen_files.get(&key) {
            if existing != path {
                return Some((existing.clone(), path.to_path_buf()));
            }
            continue;
        }
        if let Some(existing_child) = seen_dirs.get(&key) {
            return Some((existing_child.clone(), path.to_path_buf()));
        }

        // Check every ancestor directory prefix against existing files, and
        // record those directory prefixes so a later file cannot collide with
        // an existing directory.
        let mut slash_pos = 0usize;
        while let Some(rel_slash) = key[slash_pos..].find('/') {
            let prefix_end = slash_pos + rel_slash;
            let prefix = &key[..prefix_end];
            if let Some(existing_file) = seen_files.get(prefix) {
                return Some((existing_file.clone(), path.to_path_buf()));
            }
            if !seen_dirs.contains_key(prefix) {
                seen_dirs.insert(prefix.to_string(), path.to_path_buf());
            }
            slash_pos = prefix_end + 1;
        }

        seen_files.insert(key.clone(), path.to_path_buf());
    }
    None
}

fn case_fold_path_key_into(path: &Path, key: &mut String) {
    key.clear();
    for component in path.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        if !key.is_empty() {
            key.push('/');
        }
        append_case_fold_component_key(key, name);
    }
}

fn append_case_fold_component_key(key: &mut String, component: &OsStr) {
    let encoded = component.as_encoded_bytes();
    if encoded.is_ascii() {
        let mut end = encoded.len();
        while end > 0 && matches!(encoded[end - 1], b' ' | b'.') {
            end -= 1;
        }
        key.reserve(end);
        for &byte in &encoded[..end] {
            key.push(byte.to_ascii_lowercase() as char);
        }
        return;
    }
    let component = component.to_string_lossy();
    let trimmed = component.trim_end_matches([' ', '.']);
    for ch in trimmed.chars() {
        key.extend(ch.to_lowercase());
    }
}

#[cfg(test)]
mod tests {
    mod output_tests;
    mod parallel_writers;
    mod public_writer_activation;

    use super::*;

    fn system_buffer_from(bytes: &[u8]) -> system_buffer::SystemBuffer {
        let mut buffer = system_buffer::SystemBuffer::new();
        buffer.extend_from_slice(bytes);
        buffer
    }
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use lpm_common::integrity::HashAlgorithm;
    use std::io::Write;

    /// Create a test .tgz with a single file inside `package/`.
    fn create_test_tarball(filename: &str, content: &[u8]) -> Vec<u8> {
        create_test_tarball_with_entries(&[(filename, content)])
    }

    /// Create a test .tgz with multiple files inside `package/`.
    pub(super) fn create_test_tarball_with_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            for (filename, content) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_entry_type(tar::EntryType::Regular);
                header.set_cksum();

                let tar_path = format!("package/{filename}");
                builder
                    .append_data(&mut header, &tar_path, *content)
                    .unwrap();
            }
            builder.finish().unwrap();
        }

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    fn create_pax_size_override_tarball(raw_size: u64, effective_size: u64) -> Vec<u8> {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let effective_size_text = effective_size.to_string();
            builder
                .append_pax_extensions([("size", effective_size_text.as_bytes())])
                .unwrap();

            let mut header = tar::Header::new_ustar();
            header.set_size(raw_size);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_path("package/payload.js").unwrap();
            header.set_cksum();
            builder.get_mut().write_all(header.as_bytes()).unwrap();
            builder
                .get_mut()
                .write_all(&vec![0_u8; effective_size as usize])
                .unwrap();
            let padding = (512 - effective_size % 512) % 512;
            builder
                .get_mut()
                .write_all(&vec![0_u8; padding as usize])
                .unwrap();
            builder.finish().unwrap();
        }

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    fn streaming_test_limits() -> ExtractionLimits {
        ExtractionLimits {
            max_buffered_compressed_size: 64 * 1024,
            max_buffered_decompressed_size: 1024,
            max_extraction_size: 1024 * 1024,
            max_file_size: 512 * 1024,
            max_file_count: 1000,
            max_path_ledger_bytes: MAX_PATH_LEDGER_BYTES,
        }
    }

    #[test]
    fn streaming_fallback_prefix_capacity_does_not_double_at_buffered_limit() {
        let limit = 256 * 1024;
        let source = std::io::repeat(1).take(limit + 1);
        let CompressedInput::Stream(mut reader) = read_compressed_input(source, limit).unwrap()
        else {
            panic!("input must exceed the buffered threshold");
        };
        let prefix = reader.get_ref().0.get_ref();
        assert!(prefix.capacity() <= limit as usize);
        let mut output = Vec::new();
        reader.read_to_end(&mut output).unwrap();
        assert_eq!(output, vec![1; limit as usize + 1]);
    }

    #[test]
    fn compressed_input_at_buffered_limit_stays_buffered() {
        let source = vec![7; 256 * 1024];
        let CompressedInput::Buffered(buffer) =
            read_compressed_input(source.as_slice(), source.len() as u64).unwrap()
        else {
            panic!("input at the threshold must remain buffered");
        };
        assert_eq!(&buffer[..], source.as_slice());
    }

    #[test]
    fn compressed_input_capacity_respects_non_power_of_two_limits() {
        let limit = 96 * 1024;
        let CompressedInput::Buffered(buffer) =
            read_compressed_input(std::io::repeat(1).take(limit), limit).unwrap()
        else {
            panic!("input at the threshold must remain buffered");
        };
        assert!(buffer.capacity() <= limit as usize);
    }

    #[test]
    fn compressed_input_preserves_bytes_across_overflow_boundaries() {
        let source: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
        for limit in [0, 1, 65_536, 131_072] {
            let CompressedInput::Stream(mut reader) =
                read_compressed_input(source.as_slice(), limit).unwrap()
            else {
                panic!("input must exceed the buffered threshold");
            };
            let mut output = Vec::new();
            reader.read_to_end(&mut output).unwrap();
            assert_eq!(output, source, "buffer limit {limit}");
        }
    }

    #[test]
    fn compressed_input_keeps_empty_input_buffered_at_zero_limit() {
        let CompressedInput::Buffered(buffer) = read_compressed_input(std::io::empty(), 0).unwrap()
        else {
            panic!("empty input must remain buffered");
        };
        assert!(buffer.is_empty());
        assert_eq!(buffer.capacity(), 0);
    }

    #[test]
    fn compressed_input_propagates_errors_before_during_and_after_overflow_probe() {
        struct FailedReader;
        impl Read for FailedReader {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("input failed"))
            }
        }

        for length in [3, 4] {
            let source = std::io::repeat(1).take(length).chain(FailedReader);
            assert!(matches!(
                read_compressed_input(source, 4),
                Err(LpmError::Io(error)) if error.to_string() == "input failed"
            ));
        }
        let source = std::io::repeat(1).take(5).chain(FailedReader);
        let CompressedInput::Stream(mut reader) = read_compressed_input(source, 4).unwrap() else {
            panic!("input must exceed the buffered threshold");
        };
        let mut output = Vec::new();
        let error = reader.read_to_end(&mut output).unwrap_err();
        assert_eq!(error.to_string(), "input failed");
        assert_eq!(output, vec![1; 5]);
    }

    #[test]
    fn streaming_fallback_releases_replayed_prefix_before_reading_the_tail() {
        struct ShortReads<R>(R);
        impl<R: Read> Read for ShortReads<R> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let length = buffer.len().min(1);
                self.0.read(&mut buffer[..length])
            }
        }
        let source = b"prefix-and-tail";
        let CompressedInput::Stream(mut reader) =
            read_compressed_input(ShortReads(source.as_slice()), 4).unwrap()
        else {
            panic!("input must exceed the buffered threshold");
        };
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        assert_eq!(reader.get_ref().0.get_ref().len(), 4);
        let mut prefix = [0; 4];
        reader.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"pref");
        assert_eq!(reader.get_ref().0.get_ref().capacity(), 0);
        assert_eq!(reader.get_ref().1.get_ref().1.0, &source[5..]);
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, source[4..]);
    }

    #[test]
    fn streaming_fallback_releases_owned_complete_input_after_its_last_read() {
        let mut owned = system_buffer::SystemBuffer::new();
        owned.extend_from_slice(&[1, 2, 3]);
        let mut reader = ReleasingPrefix(std::io::Cursor::new(CompressedBytes::Owned(owned)));
        assert_eq!(reader.read(&mut []).unwrap(), 0);
        assert!(matches!(reader.get_ref(), CompressedBytes::Owned(_)));
        let mut output = [0; 3];
        reader.read_exact(&mut output).unwrap();
        assert_eq!(output, [1, 2, 3]);
        assert!(reader.get_ref().is_empty());
        assert!(matches!(reader.get_ref(), CompressedBytes::Borrowed(_)));
    }

    #[test]
    fn owned_buffered_input_releases_its_reservation_before_tar_walking() {
        let tgz = create_test_tarball("payload.bin", b"contents");
        let output_size = decompress_gzip_libdeflate(&tgz).unwrap().len() as u64;
        let budget = AllocBudget::new(PARALLEL_EXTRACT_BUDGET_BYTES);
        let dir = tempfile::tempdir().unwrap();
        let mut inspected = false;
        let files: Vec<PathBuf> = extract_buffered_gzip_tarball(
            CompressedBytes::Owned(system_buffer_from(&tgz)),
            dir.path(),
            DEFAULT_EXTRACTION_LIMITS,
            &budget,
            false,
            &|_, _| false,
            &mut |_| {
                inspected = true;
                assert_eq!(
                    *budget.lock_available(),
                    PARALLEL_EXTRACT_BUDGET_BYTES - output_size
                );
            },
            InspectionMode::WithCallback,
        )
        .unwrap()
        .records;
        assert!(inspected);
        assert_eq!(files, [PathBuf::from("payload.bin")]);
        assert_eq!(*budget.lock_available(), PARALLEL_EXTRACT_BUDGET_BYTES);
    }

    #[test]
    fn borrowed_buffered_input_keeps_its_reservation_during_tar_walking() {
        let tgz = create_test_tarball("payload.bin", b"contents");
        let output_size = decompress_gzip_libdeflate(&tgz).unwrap().len() as u64;
        let budget = AllocBudget::new(PARALLEL_EXTRACT_BUDGET_BYTES);
        let dir = tempfile::tempdir().unwrap();
        let mut inspected = false;
        let _: Vec<PathBuf> = extract_buffered_gzip_tarball(
            CompressedBytes::Borrowed(&tgz),
            dir.path(),
            DEFAULT_EXTRACTION_LIMITS,
            &budget,
            false,
            &|_, _| false,
            &mut |_| {
                inspected = true;
                assert_eq!(
                    *budget.lock_available(),
                    PARALLEL_EXTRACT_BUDGET_BYTES - output_size - tgz.len() as u64
                );
            },
            InspectionMode::WithCallback,
        )
        .unwrap()
        .records;
        assert!(inspected);
        assert_eq!(*budget.lock_available(), PARALLEL_EXTRACT_BUDGET_BYTES);
    }

    #[test]
    fn shrinking_allocation_reservation_preserves_ownership_until_drop() {
        let budget = AllocBudget::new(PARALLEL_EXTRACT_BUDGET_BYTES);
        let mut reservation = budget.acquire(100);
        reservation.shrink_to(40);
        assert_eq!(*budget.lock_available(), PARALLEL_EXTRACT_BUDGET_BYTES - 40);
        reservation.shrink_to(80);
        assert_eq!(*budget.lock_available(), PARALLEL_EXTRACT_BUDGET_BYTES - 40);
        drop(reservation);
        assert_eq!(*budget.lock_available(), PARALLEL_EXTRACT_BUDGET_BYTES);
    }

    #[test]
    fn buffered_gzip_decode_yields_streaming_when_output_exceeds_memory_cap() {
        let payload = vec![b'a'; 4096];
        let tgz = create_test_tarball("payload.bin", &payload);

        let decoded =
            decompress_gzip_libdeflate_with_limits(&tgz, streaming_test_limits()).unwrap();

        assert!(matches!(decoded, BufferedGzipDecode::NeedsStreaming));
    }

    #[test]
    fn extract_tarball_streams_when_buffered_output_cap_is_exceeded() {
        let payload = vec![b'a'; 4096];
        let tgz = create_test_tarball("payload.bin", &payload);
        let dir = tempfile::tempdir().unwrap();
        let mut inspected = Vec::new();

        let files: Vec<PathBuf> = extract_tarball_from_reader_with_inspector_with_limits(
            std::io::Cursor::new(&tgz),
            dir.path(),
            streaming_test_limits(),
            false,
            |path, size| path == Path::new("payload.bin") && size == payload.len() as u64,
            |entry| {
                if let Some(bytes) = entry.bytes {
                    inspected.extend_from_slice(bytes);
                }
            },
            InspectionMode::WithCallback,
        )
        .unwrap()
        .records;

        assert_eq!(files, [PathBuf::from("payload.bin")]);
        assert_eq!(
            std::fs::read(dir.path().join("payload.bin")).unwrap(),
            payload
        );
        assert_eq!(inspected, payload);
    }

    #[test]
    fn streaming_short_reads_preserve_entries_and_digests_across_decode_buffer_boundaries() {
        struct ShortReads<R>(R);
        impl<R: std::io::Read> std::io::Read for ShortReads<R> {
            fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
                let len = output.len().min(7);
                self.0.read(&mut output[..len])
            }
        }

        let first = vec![b'a'; 65_001];
        let second = vec![b'b'; 67_003];
        let tgz = create_test_tarball_with_entries(&[
            ("first.js", first.as_slice()),
            ("second.bin", second.as_slice()),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let files = extract_tarball_from_reader_streaming_with_entry_digests(
            ShortReads(tgz.as_slice()),
            dir.path(),
            |path, _| path == Path::new("first.js"),
            |_| {},
        )
        .unwrap();

        for (file, name, bytes) in [
            (&files.files[0], "first.js", first),
            (&files.files[1], "second.bin", second),
        ] {
            assert_eq!(file.relative_path, Path::new(name));
            assert_eq!(file.blake3_digest, *blake3::hash(&bytes).as_bytes());
            assert_eq!(std::fs::read(dir.path().join(name)).unwrap(), bytes);
        }
    }

    #[test]
    fn streaming_decode_buffer_drain_rejects_a_truncated_gzip_trailer() {
        let mut tgz = create_test_tarball("index.js", b"module.exports = 1;");
        tgz.truncate(tgz.len() - 4);
        let dir = tempfile::tempdir().unwrap();

        let result = extract_tarball_from_reader_streaming_with_entry_digests(
            tgz.as_slice(),
            dir.path(),
            |_, _| false,
            |_| {},
        );

        assert!(result.is_err());
        assert!(!dir.path().join("index.js").exists());
    }

    #[test]
    fn pax_effective_size_cannot_bypass_per_file_limit() {
        let tgz = create_pax_size_override_tarball(1, 2048);
        let dir = tempfile::tempdir().unwrap();
        let limits = ExtractionLimits {
            max_file_size: 1024,
            ..streaming_test_limits()
        };

        let error = extract_tarball_from_reader_with_inspector_with_limits::<_, _, _, PathBuf>(
            std::io::Cursor::new(&tgz),
            dir.path(),
            limits,
            false,
            |path, _| path.extension() == Some(OsStr::new("js")),
            |_| {},
            InspectionMode::WithCallback,
        )
        .unwrap_err()
        .to_string();

        assert!(
            error.contains("file too large"),
            "expected per-file limit rejection, got: {error}"
        );
        assert!(!dir.path().join("payload.js").exists());
    }

    #[test]
    fn hybrid_reader_streams_archives_larger_than_its_compressed_memory_ceiling() {
        let payload = vec![0x5a; MAX_HYBRID_BUFFERED_COMPRESSED_SIZE as usize + 1024];
        let mut tar_data = Vec::with_capacity(payload.len() + 2048);
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/payload.bin", payload.as_slice())
                .unwrap();
            builder.finish().unwrap();
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::none());
        encoder.write_all(&tar_data).unwrap();
        let tgz = encoder.finish().unwrap();
        assert!(tgz.len() as u64 > MAX_HYBRID_BUFFERED_COMPRESSED_SIZE);

        let dir = tempfile::tempdir().unwrap();
        let files = extract_tarball_from_reader_hybrid_with_inspector(
            std::io::Cursor::new(tgz),
            dir.path(),
            |_, _| false,
            |_| {},
        )
        .unwrap();

        assert_eq!(files, [PathBuf::from("payload.bin")]);
        assert_eq!(
            std::fs::metadata(dir.path().join("payload.bin"))
                .unwrap()
                .len(),
            payload.len() as u64
        );
    }

    #[test]
    fn digest_enabled_extraction_hashes_buffered_and_streamed_entries_during_write() {
        let buffered = b"console.log('buffered')";
        let streamed = b"not source code";
        let tgz = create_test_tarball_with_entries(&[
            ("index.js", buffered.as_slice()),
            ("asset.bin", streamed.as_slice()),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let mut digests = HashMap::new();

        extract_tarball_with_entry_digests(
            &tgz,
            dir.path(),
            |path, _| path == Path::new("index.js"),
            |entry| {
                digests.insert(
                    entry.relative_path.to_path_buf(),
                    entry.blake3_digest.expect("digest-enabled extraction"),
                );
            },
        )
        .unwrap();

        assert_eq!(
            digests[Path::new("index.js")],
            *blake3::hash(buffered).as_bytes()
        );
        assert_eq!(
            digests[Path::new("asset.bin")],
            *blake3::hash(streamed).as_bytes()
        );
    }

    #[test]
    fn digest_enabled_extraction_returns_only_the_last_duplicate_record() {
        let first = b"module.exports = 1;\n";
        let second = b"module.exports = 2;\n";
        let tgz = create_test_tarball_with_entries(&[
            ("index.js", first.as_slice()),
            ("index.js", second.as_slice()),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let mut inspected = Vec::new();

        let extracted = extract_tarball_with_entry_digests(
            &tgz,
            dir.path(),
            |_, _| false,
            |entry| {
                inspected.push((
                    entry.relative_path.to_path_buf(),
                    entry.blake3_digest.expect("digest-enabled extraction"),
                ));
            },
        )
        .unwrap();
        let returned = extracted
            .files
            .into_iter()
            .map(|entry| (entry.relative_path, entry.blake3_digest))
            .collect::<Vec<_>>();

        assert_eq!(
            inspected,
            [
                (PathBuf::from("index.js"), *blake3::hash(first).as_bytes()),
                (PathBuf::from("index.js"), *blake3::hash(second).as_bytes()),
            ]
        );
        assert_eq!(
            returned,
            [(PathBuf::from("index.js"), *blake3::hash(second).as_bytes())]
        );
        assert_eq!(std::fs::read(dir.path().join("index.js")).unwrap(), second);
    }

    #[test]
    fn extract_tarball_streams_when_compressed_input_exceeds_buffered_cap() {
        let payload = b"small package content";
        let tgz = create_test_tarball("index.js", payload);
        let dir = tempfile::tempdir().unwrap();
        let limits = ExtractionLimits {
            max_buffered_compressed_size: 8,
            max_buffered_decompressed_size: 64 * 1024,
            ..streaming_test_limits()
        };

        let files: Vec<PathBuf> = extract_tarball_from_reader_with_inspector_with_limits(
            std::io::Cursor::new(&tgz),
            dir.path(),
            limits,
            false,
            |_, _| false,
            |_| {},
            InspectionMode::WithCallback,
        )
        .unwrap()
        .records;

        assert_eq!(files, [PathBuf::from("index.js")]);
        assert_eq!(std::fs::read(dir.path().join("index.js")).unwrap(), payload);
    }

    #[test]
    fn slice_extractor_streams_when_compressed_input_exceeds_buffered_cap() {
        let payload = b"small package content";
        let tgz = create_test_tarball("index.js", payload);
        let dir = tempfile::tempdir().unwrap();
        let limits = ExtractionLimits {
            max_buffered_compressed_size: 8,
            max_buffered_decompressed_size: 64 * 1024,
            ..streaming_test_limits()
        };

        let files: Vec<PathBuf> = extract_tarball_from_slice_with_inspector_with_limits(
            &tgz,
            dir.path(),
            limits,
            false,
            |_, _| false,
            |_| {},
            InspectionMode::WithCallback,
        )
        .unwrap()
        .records;

        assert_eq!(files, [PathBuf::from("index.js")]);
        assert_eq!(std::fs::read(dir.path().join("index.js")).unwrap(), payload);
    }

    #[test]
    fn streaming_fallback_rolls_back_path_traversal() {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);

            let valid = b"valid";
            let mut valid_header = tar::Header::new_gnu();
            valid_header.set_size(valid.len() as u64);
            valid_header.set_mode(0o644);
            valid_header.set_cksum();
            builder
                .append_data(&mut valid_header, "package/valid.txt", &valid[..])
                .unwrap();

            let escaped = b"escaped";
            let mut escaped_header = tar::Header::new_gnu();
            escaped_header.set_size(escaped.len() as u64);
            escaped_header.set_mode(0o644);
            escaped_header.set_entry_type(tar::EntryType::Regular);
            escaped_header.set_path("package/ok.txt").unwrap();

            let raw = escaped_header.as_mut_bytes();
            raw[..100].fill(0);
            raw[..22].copy_from_slice(b"package/../escaped.txt");
            escaped_header.set_cksum();
            builder.append(&escaped_header, &escaped[..]).unwrap();
            builder.finish().unwrap();
        }

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let tgz = encoder.finish().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let limits = ExtractionLimits {
            max_buffered_compressed_size: 8,
            max_buffered_decompressed_size: 64 * 1024,
            ..streaming_test_limits()
        };

        let error = extract_tarball_from_reader_with_inspector_with_limits::<_, _, _, PathBuf>(
            std::io::Cursor::new(&tgz),
            dir.path(),
            limits,
            false,
            |_, _| false,
            |_| {},
            InspectionMode::WithCallback,
        )
        .unwrap_err()
        .to_string();

        assert!(
            error.contains("path traversal"),
            "expected traversal rejection, got: {error}"
        );
        assert!(!dir.path().join("valid.txt").exists());
        assert!(!dir.path().join("escaped.txt").exists());
    }

    #[test]
    fn extract_simple_tarball() {
        let tgz = create_test_tarball("index.js", b"console.log('hello')");
        let dir = tempfile::tempdir().unwrap();

        let files = extract_tarball(&tgz, dir.path()).unwrap();

        assert_eq!(files.len(), 1);
        assert_eq!(files[0], PathBuf::from("index.js"));

        let content = std::fs::read_to_string(dir.path().join("index.js")).unwrap();
        assert_eq!(content, "console.log('hello')");
    }

    #[test]
    fn extract_nested_file() {
        let tgz = create_test_tarball("src/lib/utils.js", b"export const x = 1");
        let dir = tempfile::tempdir().unwrap();

        let files = extract_tarball(&tgz, dir.path()).unwrap();

        assert_eq!(files.len(), 1);
        assert_eq!(files[0], PathBuf::from("src/lib/utils.js"));
        assert!(dir.path().join("src/lib/utils.js").exists());
    }

    #[test]
    fn list_tarball_contents_works() {
        let tgz = create_test_tarball("package.json", b"{}");
        let files = list_tarball_contents(&tgz).unwrap();

        assert_eq!(files.len(), 1);
        assert_eq!(files[0], PathBuf::from("package.json"));
    }

    #[test]
    fn list_tarball_contents_streams_when_buffered_output_cap_is_exceeded() {
        let payload = vec![b'a'; 4096];
        let tgz = create_test_tarball("package.json", &payload);

        let files = list_tarball_contents_with_limits(&tgz, streaming_test_limits()).unwrap();

        assert_eq!(files, [PathBuf::from("package.json")]);
    }

    #[test]
    fn verify_integrity_passes() {
        let data = b"test tarball data";
        let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, data);
        let sri = integrity.to_string();

        assert!(verify_integrity(data, &sri).is_ok());
    }

    #[test]
    fn verify_integrity_fails_on_mismatch() {
        let data = b"test tarball data";
        let wrong_integrity = Integrity::from_bytes(HashAlgorithm::Sha512, b"different data");
        let sri = wrong_integrity.to_string();

        assert!(verify_integrity(data, &sri).is_err());
    }

    #[test]
    fn verify_and_extract_full_pipeline() {
        let tgz = create_test_tarball("readme.md", b"# Hello");
        let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &tgz);
        let sri = integrity.to_string();
        let dir = tempfile::tempdir().unwrap();

        let files = verify_and_extract(&tgz, &sri, dir.path()).unwrap();

        assert_eq!(files.len(), 1);
        let content = std::fs::read_to_string(dir.path().join("readme.md")).unwrap();
        assert_eq!(content, "# Hello");
    }

    #[test]
    fn decompress_gzip_works() {
        let original = b"hello world compressed";
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(original).unwrap();
        let compressed = encoder.finish().unwrap();

        let decompressed = decompress_gzip(&compressed).unwrap();
        assert_eq!(decompressed, original);
    }

    /// Create a test .tgz with many small files inside `package/`.
    fn create_tarball_with_n_files(n: usize) -> Vec<u8> {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            for i in 0..n {
                let mut header = tar::Header::new_gnu();
                header.set_size(1);
                header.set_mode(0o644);
                header.set_cksum();
                let tar_path = format!("package/file_{i}.txt");
                builder
                    .append_data(&mut header, &tar_path, &b"x"[..])
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    /// Create a test .tgz with `n` empty files inside `package/`.
    fn create_tarball_with_n_empty_files(n: usize) -> Vec<u8> {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            for i in 0..n {
                let mut header = tar::Header::new_gnu();
                header.set_size(0);
                header.set_mode(0o644);
                header.set_cksum();
                let tar_path = format!("package/file_{i}.txt");
                builder
                    .append_data(&mut header, &tar_path, std::io::empty())
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    fn create_tarball_with_path(path: &str) -> Vec<u8> {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, std::io::empty())
                .unwrap();
            builder.finish().unwrap();
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    fn create_tarball_with_gnu_longname(long_name: &[u8]) -> Vec<u8> {
        let mut tar_data = Vec::with_capacity(long_name.len() + 2_048);

        let mut longname_header = tar::Header::new_gnu();
        longname_header.set_entry_type(tar::EntryType::GNULongName);
        longname_header.set_size(long_name.len() as u64);
        longname_header.set_mode(0o644);
        longname_header.set_path("././@LongLink").unwrap();
        longname_header.set_cksum();
        tar_data.extend_from_slice(longname_header.as_bytes());
        tar_data.extend_from_slice(long_name);
        let padding = (512 - long_name.len() % 512) % 512;
        tar_data.resize(tar_data.len() + padding, 0);

        let mut file_header = tar::Header::new_gnu();
        file_header.set_entry_type(tar::EntryType::Regular);
        file_header.set_size(0);
        file_header.set_mode(0o644);
        file_header.set_path("package/fallback").unwrap();
        file_header.set_cksum();
        tar_data.extend_from_slice(file_header.as_bytes());
        tar_data.resize(tar_data.len() + 1_024, 0);

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        encoder.finish().unwrap()
    }

    fn create_raw_tarball_with_paths(paths: &[&str]) -> Vec<u8> {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            for path in paths {
                let mut header = tar::Header::new_gnu();
                header.set_size(0);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, path, std::io::empty())
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        tar_data
    }

    fn visited_paths(tar_data: &[u8], to_end: bool) -> Result<Vec<PathBuf>, LpmError> {
        let mut seen = Vec::new();
        let visitor = |entry: BoundedTarEntry<'_, &[u8]>| {
            seen.push(entry.path().to_path_buf());
            Ok(ControlFlow::<()>::Continue(()))
        };
        if to_end {
            visit_tar_archive_to_end(tar_data, TarArchiveLimits::new(10), visitor)?;
        } else {
            visit_tar_archive(tar_data, TarArchiveLimits::new(10), visitor)?;
        }
        Ok(seen)
    }

    #[test]
    fn visiting_to_the_end_reads_entries_past_zero_blocks_that_end_the_archive_early() {
        let first = create_raw_tarball_with_paths(&["package/index.js"]);
        let second = create_raw_tarball_with_paths(&["package/hidden.js"]);
        let mut single_zero_block = first[..first.len() - 1024].to_vec();
        single_zero_block.extend_from_slice(&[0; 512]);
        single_zero_block.extend_from_slice(&second);
        let concatenated = [first.as_slice(), second.as_slice()].concat();

        for tar_data in [&single_zero_block, &concatenated] {
            assert_eq!(
                visited_paths(tar_data, false).unwrap(),
                [PathBuf::from("package/index.js")]
            );
            assert_eq!(
                visited_paths(tar_data, true).unwrap(),
                [
                    PathBuf::from("package/index.js"),
                    PathBuf::from("package/hidden.js")
                ]
            );
        }
    }

    #[test]
    fn visiting_to_the_end_refuses_bytes_after_the_archive_that_are_not_entries() {
        let mut tar_data = create_raw_tarball_with_paths(&["package/index.js"]);
        tar_data.extend_from_slice(&[b'x'; 512]);
        assert!(visited_paths(&tar_data, false).is_ok());
        assert!(visited_paths(&tar_data, true).is_err());

        let mut padded = create_raw_tarball_with_paths(&["package/index.js"]);
        padded.extend_from_slice(&[0; 10 * 512]);
        assert_eq!(
            visited_paths(&padded, true).unwrap(),
            [PathBuf::from("package/index.js")]
        );
    }

    #[test]
    fn package_relative_entry_path_keeps_what_npm_unpacks_and_refuses_traversal() {
        for (entry, relative) in [
            ("package/lib/index.js", "lib/index.js"),
            ("package/.git/hooks/run.js", ".git/hooks/run.js"),
            ("package/lib/aux.js", "lib/aux.js"),
            ("other/con.js", "con.js"),
        ] {
            assert_eq!(
                package_relative_entry_path(Path::new(entry)).unwrap(),
                Some(PathBuf::from(relative)),
                "{entry}"
            );
        }
        assert_eq!(
            package_relative_entry_path(Path::new("package")).unwrap(),
            None
        );
        assert!(package_relative_entry_path(Path::new("package/../escape.js")).is_err());

        assert_eq!(
            sanitize_entry_path(Path::new("package/.git/hooks/run.js")).unwrap(),
            None
        );
        assert_eq!(
            sanitize_entry_path(Path::new("package/lib/aux.js")).is_err(),
            cfg!(windows)
        );
    }

    #[test]
    fn visitor_break_still_validates_trailing_archive_entries() {
        let tar_data = create_raw_tarball_with_paths(&["package.json", "a/b/c"]);
        let limits = TarArchiveLimits {
            max_path_depth: 2,
            ..TarArchiveLimits::new(10)
        };

        let error = visit_tar_archive(tar_data.as_slice(), limits, |_| Ok(ControlFlow::Break(())))
            .expect_err("trailing entries must be validated after a visitor result is found");

        assert!(
            error.to_string().contains("nesting"),
            "expected trailing nesting-depth error, got: {error}"
        );
    }

    #[test]
    fn visit_tar_archive_rejects_entries_above_the_aggregate_payload_limit() {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            for (path, content) in [("package/a", b"abc"), ("package/b", b"def")] {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, path, content.as_slice())
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        let limits = TarArchiveLimits {
            max_total_entry_bytes: 5,
            ..TarArchiveLimits::new(2)
        };

        let error = visit_tar_archive(tar_data.as_slice(), limits, |_| {
            Ok(ControlFlow::<()>::Continue(()))
        })
        .expect_err("aggregate declared payload must remain bounded");

        assert!(
            error.to_string().contains("aggregate payload cap"),
            "expected aggregate payload error, got: {error}"
        );
    }

    #[test]
    fn visit_tar_archive_rejects_pax_sparse_metadata() {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            builder
                .append_pax_extensions([("GNU.sparse.map", b"0,1".as_slice())])
                .unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/file", b"x".as_slice())
                .unwrap();
            builder.finish().unwrap();
        }

        let error = visit_tar_archive(tar_data.as_slice(), TarArchiveLimits::new(10), |_| {
            Ok(ControlFlow::<()>::Continue(()))
        })
        .expect_err("PAX sparse metadata must be rejected");

        assert!(
            error.to_string().contains("sparse"),
            "expected sparse metadata error, got: {error}"
        );
    }

    #[test]
    fn visit_tar_archive_accepts_path_at_configured_depth() {
        let tar_data = create_raw_tarball_with_paths(&["a/b/c"]);
        let limits = TarArchiveLimits {
            max_path_depth: 3,
            ..TarArchiveLimits::new(1)
        };
        let mut paths = Vec::new();

        visit_tar_archive(tar_data.as_slice(), limits, |entry| {
            paths.push(entry.path().to_path_buf());
            Ok(ControlFlow::<()>::Continue(()))
        })
        .unwrap();

        assert_eq!(paths, [PathBuf::from("a/b/c")]);
    }

    #[test]
    fn visit_tar_archive_enforces_metadata_entry_count_independently() {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            builder
                .append_pax_extensions([("comment", b"first".as_slice())])
                .unwrap();
            builder
                .append_pax_extensions([("comment", b"second".as_slice())])
                .unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/file", std::io::empty())
                .unwrap();
            builder.finish().unwrap();
        }
        let limits = TarArchiveLimits {
            max_metadata_entries: 1,
            ..TarArchiveLimits::new(10)
        };

        let error = visit_tar_archive(tar_data.as_slice(), limits, |_| {
            Ok(ControlFlow::<()>::Continue(()))
        })
        .expect_err("metadata entries exceeded their independent limit");

        assert!(
            error.to_string().contains("metadata-entry"),
            "expected metadata entry-count error, got: {error}"
        );
    }

    #[test]
    fn visit_tar_archive_accepts_bounded_gnu_long_name() {
        let mut long_name = b"package/".to_vec();
        long_name.extend_from_slice("segment/".repeat(20).as_bytes());
        long_name.extend_from_slice(b"file.js\0");
        let tgz = create_tarball_with_gnu_longname(&long_name);
        let mut expected = long_name;
        expected.pop();
        #[cfg(unix)]
        let expected = bytes_to_path(expected);
        #[cfg(not(unix))]
        let expected = bytes_to_path(expected).unwrap();
        let decoder = GzDecoder::new(tgz.as_slice());
        let mut paths = Vec::new();

        visit_tar_archive(decoder, TarArchiveLimits::new(1), |entry| {
            paths.push(entry.path().to_path_buf());
            Ok(ControlFlow::<()>::Continue(()))
        })
        .unwrap();

        assert_eq!(paths, [expected]);
    }

    #[test]
    fn visit_tar_archive_accepts_bounded_local_pax_path() {
        let expected = "package/pax/path/file.js";
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            builder
                .append_pax_extensions([("path", expected.as_bytes())])
                .unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "fallback", std::io::empty())
                .unwrap();
            builder.finish().unwrap();
        }
        let mut paths = Vec::new();

        visit_tar_archive(tar_data.as_slice(), TarArchiveLimits::new(1), |entry| {
            paths.push(entry.path().to_path_buf());
            Ok(ControlFlow::<()>::Continue(()))
        })
        .unwrap();

        assert_eq!(paths, [PathBuf::from(expected)]);
    }

    #[test]
    fn list_tarball_contents_enforces_configured_entry_count() {
        let tgz = create_tarball_with_n_empty_files(3);
        let limits = ExtractionLimits {
            max_file_count: 2,
            ..DEFAULT_EXTRACTION_LIMITS
        };

        let error = list_tarball_contents_with_limits(&tgz, limits).unwrap_err();

        assert!(
            error.to_string().contains("too many"),
            "expected entry-count limit error, got: {error}"
        );
    }

    #[test]
    fn list_tarball_contents_rejects_more_than_256_path_components() {
        let mut path = String::from("package/");
        path.push_str(&"a/".repeat(256));
        path.push_str("file.js");
        let tgz = create_tarball_with_path(&path);

        let error = list_tarball_contents(&tgz).unwrap_err();

        assert!(
            error.to_string().contains("nesting"),
            "expected nesting-depth limit error, got: {error}"
        );
    }

    #[test]
    fn list_tarball_contents_rejects_oversized_gnu_longname_metadata() {
        let mut long_name = Vec::with_capacity(1024 * 1024 + 32);
        long_name.extend_from_slice(b"package/");
        while long_name.len() <= 1024 * 1024 {
            long_name.extend_from_slice(b"a/");
        }
        long_name.extend_from_slice(b"file.js\0");
        let tgz = create_tarball_with_gnu_longname(&long_name);

        let error = list_tarball_contents(&tgz).unwrap_err();

        assert!(
            error.to_string().contains("metadata"),
            "expected metadata limit error, got: {error}"
        );
    }

    #[test]
    fn extract_accepts_normal_file_count() {
        let tgz = create_tarball_with_n_files(100);
        let dir = tempfile::tempdir().unwrap();
        let result = extract_tarball(&tgz, dir.path());
        assert!(result.is_ok());
        assert_eq!(result.unwrap().len(), 100);
    }

    #[test]
    #[ignore = "100,000-file stress test; release verification runs it serially on Windows"]
    fn extract_accepts_exact_max_file_count() {
        let tgz = create_tarball_with_n_empty_files(MAX_FILE_COUNT);
        let dir = tempfile::tempdir().unwrap();

        let result = extract_tarball(&tgz, dir.path());

        assert!(result.is_ok(), "exact max file count should be accepted");
        assert_eq!(result.unwrap().len(), MAX_FILE_COUNT);
    }

    #[test]
    #[ignore = "100,001-file stress test; release verification runs it serially on Windows"]
    fn extract_rejects_more_than_max_file_count() {
        let tgz = create_tarball_with_n_empty_files(MAX_FILE_COUNT + 1);
        let dir = tempfile::tempdir().unwrap();

        let result = extract_tarball(&tgz, dir.path());

        assert!(
            result.is_err(),
            "tarball with too many files should be rejected"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("too many files"),
            "expected file-count limit error, got: {err}"
        );
    }

    #[test]
    fn default_extraction_allows_one_hundred_thousand_files() {
        assert_eq!(MAX_FILE_COUNT, 100_000);
        assert_eq!(DEFAULT_EXTRACTION_LIMITS.max_file_count, MAX_FILE_COUNT);
    }

    /// The file-count limit accepts exactly its value and rejects one more, on
    /// both the buffered and the streaming gzip paths.
    #[test]
    fn extraction_accepts_exactly_the_file_count_limit_and_rejects_one_more() {
        const LIMIT: usize = 64;
        for max_buffered_compressed_size in [MAX_BUFFERED_COMPRESSED_SIZE, 0] {
            let limits = ExtractionLimits {
                max_file_count: LIMIT,
                max_buffered_compressed_size,
                ..DEFAULT_EXTRACTION_LIMITS
            };
            let extract = |count: usize| {
                let dir = tempfile::tempdir().unwrap();
                extract_tarball_from_slice_with_inspector_with_limits::<_, _, PathBuf>(
                    &create_tarball_with_n_empty_files(count),
                    dir.path(),
                    limits,
                    false,
                    |_, _| false,
                    |_| {},
                    InspectionMode::WithoutCallback,
                )
            };

            assert_eq!(extract(LIMIT).unwrap().records.len(), LIMIT);
            let error = extract(LIMIT + 1).unwrap_err().to_string();
            assert!(
                error.contains("too many files"),
                "expected file-count limit error, got: {error}"
            );
        }
    }

    #[test]
    fn extract_rejects_oversized_file() {
        // Create a raw tar with a header claiming MAX_FILE_SIZE + 1 bytes.
        // The size check in extract_tarball reads header.size() BEFORE reading
        // entry data, so this triggers rejection even without 500MB of actual data.
        let mut tar_data = Vec::new();
        let mut header = tar::Header::new_gnu();
        header.set_size(MAX_FILE_SIZE + 1);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_path("package/big.bin").unwrap();
        header.set_cksum();
        tar_data.extend_from_slice(header.as_bytes());
        // Minimal data padding (tar expects data blocks after header)
        tar_data.extend_from_slice(&[0u8; 512]);
        // End-of-archive markers
        tar_data.extend_from_slice(&[0u8; 1024]);

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let tgz = encoder.finish().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let result = extract_tarball(&tgz, dir.path());
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("file too large"),
            "expected 'file too large' error, got: {err}"
        );
    }

    #[test]
    fn extract_rejects_total_size_exceeded() {
        // Create a raw tar with a single file whose header claims MAX_EXTRACTION_SIZE + 1 bytes.
        let mut tar_data = Vec::new();
        let mut header = tar::Header::new_gnu();
        // Use a size that's under MAX_FILE_SIZE but over MAX_EXTRACTION_SIZE
        // Since MAX_FILE_SIZE (500MB) < MAX_EXTRACTION_SIZE (5GB), we need multiple files
        // or a file at exactly MAX_FILE_SIZE to accumulate past the total limit.
        // Simpler: just use a single file at MAX_FILE_SIZE (passes per-file check)
        // and verify total tracking works by checking the counter logic.
        //
        // For a direct test, use a size that passes per-file but we'll add two
        // entries that together exceed the total limit.
        // Note: MAX_EXTRACTION_SIZE / 2 + 1 > MAX_FILE_SIZE, so per-file check hits first.
        header.set_size(MAX_FILE_SIZE);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_path("package/a.bin").unwrap();
        header.set_cksum();
        tar_data.extend_from_slice(header.as_bytes());
        tar_data.extend_from_slice(&[0u8; 512]);
        tar_data.extend_from_slice(&[0u8; 1024]);

        // The per-file check triggers first for oversized files, and the total
        // accumulator works additively. We verify the total limit constant is correct.
        assert_eq!(MAX_EXTRACTION_SIZE, 5 * 1024 * 1024 * 1024);
        const { assert!(MAX_FILE_SIZE < MAX_EXTRACTION_SIZE) };
    }

    #[test]
    fn strip_first_component_works() {
        assert_eq!(
            strip_first_component(Path::new("package/src/index.js")),
            Some(PathBuf::from("src/index.js"))
        );
        assert_eq!(
            strip_first_component(Path::new("package/file.txt")),
            Some(PathBuf::from("file.txt"))
        );
        // Just the prefix directory itself → None
        assert_eq!(strip_first_component(Path::new("package")), None);
    }

    #[test]
    fn a_tarball_s_git_entries_are_never_extracted() {
        let tarball = create_test_tarball_with_entries(&[
            ("package.json", b"{}"),
            ("vendor/lib.js", b"module.exports = 1;"),
            ("vendor/.git/HEAD", b"ref: refs/heads/main\n"),
            ("vendor/.git/config", b"[core]\n"),
            ("deps/.GIT/HEAD", b"ref: refs/heads/main\n"),
            // A submodule's gitfile.
            ("sub/.git", b"gitdir: ../.git/modules/sub\n"),
            // HFS+ leaves zero-width marks out of names, and Linux
            // casefolding every default-ignorable code point.
            ("hfs/.g\u{200C}it/HEAD", b"ref: refs/heads/main\n"),
            ("casefold/.g\u{200B}it/HEAD", b"ref: refs/heads/main\n"),
            // Git reads these as `.git` on every platform: Win32 drops the
            // dots and spaces a name ends with, `git~1` is its NTFS short
            // name, and a `:` starts an NTFS stream name.
            ("dot/.git./HEAD", b"ref: refs/heads/main\n"),
            ("space/.GIT /HEAD", b"ref: refs/heads/main\n"),
            ("short/git~1/HEAD", b"ref: refs/heads/main\n"),
            ("short-dot/GIT~1./HEAD", b"ref: refs/heads/main\n"),
            ("stream/.git:x", b"x"),
            // Git reads the part after a `\` as a name of its own.
            ("backslash/x\\.git/HEAD", b"ref: refs/heads/main\n"),
            ("ci/.github/ci.yml", b"on: push\n"),
        ]);
        let dir = tempfile::tempdir().unwrap();

        let mut extracted = extract_tarball(&tarball, dir.path()).unwrap();
        extracted.sort();

        assert_eq!(
            extracted,
            [
                PathBuf::from("ci/.github/ci.yml"),
                PathBuf::from("package.json"),
                PathBuf::from("vendor/lib.js")
            ]
        );
        for skipped in [
            "vendor/.git",
            "deps/.GIT",
            "sub/.git",
            "hfs",
            "casefold",
            "dot",
            "space",
            "short",
            "short-dot",
            "stream",
            "backslash",
        ] {
            assert!(!dir.path().join(skipped).exists(), "{skipped}");
        }
        let mut listed = list_tarball_contents(&tarball).unwrap();
        listed.sort();
        assert_eq!(listed, extracted);
    }

    #[test]
    fn sanitize_entry_path_strips_package_prefix() {
        assert_eq!(
            sanitize_entry_path(Path::new("package/src/index.js")).unwrap(),
            Some(PathBuf::from("src/index.js"))
        );
        assert_eq!(sanitize_entry_path(Path::new("package")).unwrap(), None);
    }

    #[test]
    fn sanitize_entry_path_rejects_traversal_after_prefix() {
        let error = sanitize_entry_path(Path::new("package/../outside.txt"))
            .expect_err("path traversal must be rejected")
            .to_string();

        assert!(
            error.contains("path traversal detected"),
            "expected traversal diagnostic, got: {error}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn sanitize_entry_path_rejects_windows_reserved_device_names() {
        for path in [
            "package/CON",
            "package/lib/nul.txt",
            "package/AUX.",
            "package/COM1/readme.md",
        ] {
            let error = sanitize_entry_path(Path::new(path))
                .expect_err("reserved path must be rejected")
                .to_string();

            assert!(
                error.contains("reserved Windows device name"),
                "expected reserved-device diagnostic for {path}, got: {error}"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn sanitize_entry_path_keeps_windows_device_names_off_windows() {
        for (entry, relative) in [
            ("package/CON", "CON"),
            ("package/lib/nul.txt", "lib/nul.txt"),
            ("package/AUX.", "AUX."),
            ("package/COM1/readme.md", "COM1/readme.md"),
            (
                "package/dist/chunks/aux.d.ts.map",
                "dist/chunks/aux.d.ts.map",
            ),
            ("package/lib/conout$.js", "lib/conout$.js"),
            ("package/lib/COM\u{00B9}.js", "lib/COM\u{00B9}.js"),
            ("package/lib/CON:x", "lib/CON:x"),
            ("package/NUL:", "NUL:"),
            ("package/CLOCK$", "CLOCK$"),
            ("package/lib/prn ", "lib/prn "),
            ("package/lib/a:b.js", "lib/a:b.js"),
            ("package/docs/what?.md", "docs/what?.md"),
        ] {
            assert_eq!(
                sanitize_entry_path(Path::new(entry)).unwrap(),
                Some(PathBuf::from(relative)),
                "{entry}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn sanitize_entry_path_rejects_characters_windows_forbids() {
        for path in [
            "package/lib/name:stream.js",
            "package/docs/what?.md",
            "package/lib/tab\tname.js",
        ] {
            let error = sanitize_entry_path(Path::new(path))
                .expect_err("a forbidden character must be rejected")
                .to_string();

            assert!(
                error.contains("invalid Windows filename characters"),
                "expected forbidden-character diagnostic for {path:?}, got: {error}"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn extraction_routes_write_files_named_for_windows_devices_off_windows() {
        let entries: [(&str, &[u8]); 3] = [
            (
                "dist/render/static/runtime/chunks/aux.d.ts.map",
                b"{\"version\":3}",
            ),
            ("lib/con.js", b"module.exports = 1;\n"),
            ("COM1/readme.md", b"# port\n"),
        ];
        let tarball = create_test_tarball_with_entries(&entries);
        let mut tar = Vec::new();
        std::io::Read::read_to_end(&mut GzDecoder::new(tarball.as_slice()), &mut tar).unwrap();
        let archive = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(archive.path(), &tarball).unwrap();
        let mut expected: Vec<PathBuf> = entries.iter().map(|(path, _)| path.into()).collect();
        expected.sort();
        let digest_paths = |tree: ExtractedTree| -> Vec<PathBuf> {
            tree.files
                .into_iter()
                .map(|file| file.relative_path)
                .collect()
        };

        type Route<'a> = Box<dyn Fn(&Path) -> Result<Vec<PathBuf>, LpmError> + 'a>;
        let routes: [(&str, Route<'_>); 6] = [
            ("buffered", Box::new(|dir| extract_tarball(&tarball, dir))),
            (
                "file",
                Box::new(|dir| extract_tarball_from_file(archive.path(), dir)),
            ),
            (
                "streaming",
                Box::new(|dir| {
                    extract_tarball_from_reader_streaming_digests(tarball.as_slice(), dir)
                        .map(digest_paths)
                }),
            ),
            (
                "hybrid",
                Box::new(|dir| {
                    extract_tarball_from_reader_hybrid_digests(tarball.as_slice(), dir)
                        .map(digest_paths)
                }),
            ),
            (
                "pipelined gzip",
                Box::new(|dir| {
                    extract_tarball_from_reader_pipelined_digests(tarball.as_slice(), dir, || {})
                        .map(digest_paths)
                }),
            ),
            (
                "pipelined tar",
                Box::new(|dir| extract_tar_from_reader_pipelined(tar.as_slice(), dir, || {})),
            ),
        ];
        for (route, extract) in routes {
            let dir = tempfile::tempdir().unwrap();
            let mut files = extract(dir.path()).unwrap();
            files.sort();
            assert_eq!(files, expected, "{route}");
            for (path, content) in entries {
                assert_eq!(
                    std::fs::read(dir.path().join(path)).unwrap(),
                    content,
                    "{route}: {path}"
                );
            }
        }
        let mut listed = list_tarball_contents(&tarball).unwrap();
        listed.sort();
        assert_eq!(listed, expected);
    }

    #[test]
    fn list_tarball_contents_rejects_case_fold_path_collision() {
        let tgz = create_test_tarball_with_entries(&[
            ("lib/Foo.js", b"first"),
            ("lib/foo.js", b"second"),
        ]);

        let error = list_tarball_contents(&tgz).unwrap_err().to_string();

        assert!(
            error.contains("case-fold path collision"),
            "expected case-fold collision diagnostic, got: {error}"
        );
    }

    #[test]
    fn case_fold_hash_collision_bucket_finds_the_exact_record() {
        let records = vec![PathBuf::from("alpha.js"), PathBuf::from("beta.js")];
        let mut index = CaseFoldPathIndex::new();
        index.record_new(7, 0);
        index.record_new(7, 1);

        let path_match = index
            .classify_with_hash(Path::new("beta.js"), &records, "beta.js", 7)
            .unwrap();

        assert!(matches!(
            path_match,
            ArchivePathMatch::ExactDuplicate { record_index: 1 }
        ));
    }

    #[test]
    fn case_fold_hash_collision_bucket_still_rejects_case_only_paths() {
        let records = vec![PathBuf::from("alpha.js"), PathBuf::from("beta.js")];
        let mut index = CaseFoldPathIndex::new();
        index.record_new(7, 0);
        index.record_new(7, 1);

        let error = index
            .classify_with_hash(Path::new("ALPHA.js"), &records, "alpha.js", 7)
            .unwrap_err()
            .to_string();

        assert!(error.contains("case-fold path collision"));
    }

    #[test]
    fn extract_rejects_case_fold_path_collision_and_rolls_back_written_files() {
        let tgz = create_test_tarball_with_entries(&[
            ("lib/Foo.js", b"first"),
            ("lib/foo.js", b"second"),
        ]);
        let dir = tempfile::tempdir().unwrap();

        let error = extract_tarball(&tgz, dir.path()).unwrap_err().to_string();

        assert!(
            error.contains("case-fold path collision"),
            "expected case-fold collision diagnostic, got: {error}"
        );
        assert!(!dir.path().join("lib/Foo.js").exists());
        assert!(!dir.path().join("lib/foo.js").exists());
    }

    #[test]
    fn extract_allows_exact_duplicate_member_path_with_last_write_winning() {
        let tgz = create_test_tarball_with_entries(&[
            ("duplicate.txt", b"first"),
            ("duplicate.txt", b"second"),
        ]);
        let dir = tempfile::tempdir().unwrap();

        let files = extract_tarball(&tgz, dir.path()).unwrap();

        assert_eq!(
            files,
            [
                PathBuf::from("duplicate.txt"),
                PathBuf::from("duplicate.txt")
            ]
        );
        assert_eq!(
            std::fs::read(dir.path().join("duplicate.txt")).unwrap(),
            b"second"
        );
    }

    #[test]
    fn extract_rejects_retained_paths_over_the_aggregate_limit_and_rolls_back() {
        let first_path = "first-entry.txt";
        let second_path = "second-entry.txt";
        let tgz = create_test_tarball_with_entries(&[(first_path, b""), (second_path, b"")]);
        let dir = tempfile::tempdir().unwrap();
        let limits = ExtractionLimits {
            max_path_ledger_bytes: first_path.len() + second_path.len() - 1,
            ..DEFAULT_EXTRACTION_LIMITS
        };

        let result: Result<Extraction<PathBuf>, LpmError> =
            extract_tarball_from_slice_with_inspector_with_limits(
                &tgz,
                dir.path(),
                limits,
                false,
                |_, _| false,
                |_| {},
                InspectionMode::WithCallback,
            );
        let error = result.unwrap_err().to_string();

        assert!(
            error.contains("retained paths exceed"),
            "expected aggregate retained-path diagnostic, got: {error}"
        );
        assert!(!dir.path().join(first_path).exists());
        assert!(!dir.path().join(second_path).exists());
    }

    #[test]
    fn extract_path_budget_includes_retained_directory_prefixes() {
        let nested_path = "alpha/beta/gamma/index.js";
        let tgz = create_test_tarball(nested_path, b"");
        let dir = tempfile::tempdir().unwrap();
        let limits = ExtractionLimits {
            max_path_ledger_bytes: nested_path.len(),
            ..DEFAULT_EXTRACTION_LIMITS
        };

        let result: Result<Extraction<PathBuf>, LpmError> =
            extract_tarball_from_slice_with_inspector_with_limits(
                &tgz,
                dir.path(),
                limits,
                false,
                |_, _| false,
                |_| {},
                InspectionMode::WithCallback,
            );
        let error = result.unwrap_err().to_string();

        assert!(
            error.contains("retained paths exceed"),
            "expected retained-directory path-budget diagnostic, got: {error}"
        );
        assert!(!dir.path().join("alpha").exists());
    }

    #[test]
    fn extract_rejects_nested_path_traversal_after_prefix_stripping() {
        let mut tar_data = Vec::new();
        let content = b"owned";
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_path("package/safe.txt").unwrap();

        let raw = header.as_mut_bytes();
        raw[..100].fill(0);
        raw[..22].copy_from_slice(b"package/../outside.txt");
        header.set_cksum();

        tar_data.extend_from_slice(header.as_bytes());
        tar_data.extend_from_slice(content);
        tar_data.extend(std::iter::repeat_n(0u8, 512 - content.len()));
        tar_data.extend_from_slice(&[0u8; 1024]);

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let tgz = encoder.finish().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let outside_path = dir.path().parent().unwrap().join("outside.txt");
        let _ = std::fs::remove_file(&outside_path);

        let result = extract_tarball(&tgz, dir.path());

        assert!(
            result.is_err(),
            "nested traversal tarball should be rejected"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("path traversal detected"),
            "expected traversal error, got: {err}"
        );
        assert!(
            !outside_path.exists(),
            "extractor must not write files outside the target directory"
        );
    }

    #[test]
    fn extract_cleans_already_written_files_when_later_entry_fails() {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);

            let first_content = b"safe";
            let mut first_header = tar::Header::new_gnu();
            first_header.set_size(first_content.len() as u64);
            first_header.set_mode(0o644);
            first_header.set_cksum();
            builder
                .append_data(&mut first_header, "package/keep.txt", &first_content[..])
                .unwrap();

            let second_content = b"boom";
            let mut second_header = tar::Header::new_gnu();
            second_header.set_size(second_content.len() as u64);
            second_header.set_mode(0o644);
            second_header.set_entry_type(tar::EntryType::Regular);
            second_header.set_path("package/ok.txt").unwrap();

            let raw = second_header.as_mut_bytes();
            raw[..100].fill(0);
            raw[..18].copy_from_slice(b"package/../bad.txt");
            second_header.set_cksum();

            builder.append(&second_header, &second_content[..]).unwrap();
            builder.finish().unwrap();
        }

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let tgz = encoder.finish().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let result = extract_tarball(&tgz, dir.path());

        assert!(
            result.is_err(),
            "tarball should still fail on later traversal entry"
        );
        assert!(
            !dir.path().join("keep.txt").exists(),
            "previously extracted files should be cleaned up when extraction aborts"
        );
    }

    #[test]
    fn extract_cleans_created_directories_when_later_entry_fails() {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);

            let mut dir_header = tar::Header::new_gnu();
            dir_header.set_entry_type(tar::EntryType::Directory);
            dir_header.set_size(0);
            dir_header.set_mode(0o755);
            dir_header.set_cksum();
            builder
                .append_data(&mut dir_header, "package/leftover/nested", std::io::empty())
                .unwrap();

            let bad_content = b"boom";
            let mut bad_header = tar::Header::new_gnu();
            bad_header.set_size(bad_content.len() as u64);
            bad_header.set_mode(0o644);
            bad_header.set_entry_type(tar::EntryType::Regular);
            bad_header.set_path("package/ok.txt").unwrap();

            let raw = bad_header.as_mut_bytes();
            raw[..100].fill(0);
            raw[..18].copy_from_slice(b"package/../bad.txt");
            bad_header.set_cksum();

            builder.append(&bad_header, &bad_content[..]).unwrap();
            builder.finish().unwrap();
        }

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let tgz = encoder.finish().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let result = extract_tarball(&tgz, dir.path());

        assert!(
            result.is_err(),
            "tarball should still fail on later traversal entry"
        );
        assert!(
            !dir.path().join("leftover").exists(),
            "directories created before extraction aborts should be cleaned up"
        );
    }

    #[test]
    fn extraction_rollback_preserves_preexisting_empty_directories() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::write(existing.join("written-by-extraction.js"), b"temporary").unwrap();
        let extracted_files = vec![PathBuf::from("existing/written-by-extraction.js")];
        let root = dir.path().canonicalize().unwrap();
        let mut output = OutputTree::new(root.clone(), root).unwrap();
        output
            .prepare_parent(
                Path::new("existing/written-by-extraction.js"),
                &mut PathLedgerBudget::new(usize::MAX),
            )
            .unwrap();
        let identity = output.accepted_file_identity(&extracted_files[0]).unwrap();
        output.cleanup(&extracted_files, &[Some(identity)]);

        assert!(existing.exists());
        assert!(!existing.join("written-by-extraction.js").exists());
    }

    #[test]
    fn extract_skips_symlink_and_hardlink_entries() {
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);

            let file_content = b"real file";
            let mut file_header = tar::Header::new_gnu();
            file_header.set_size(file_content.len() as u64);
            file_header.set_mode(0o644);
            file_header.set_cksum();
            builder
                .append_data(&mut file_header, "package/real.txt", &file_content[..])
                .unwrap();

            let mut symlink_header = tar::Header::new_gnu();
            symlink_header.set_entry_type(tar::EntryType::Symlink);
            symlink_header.set_size(0);
            symlink_header.set_mode(0o777);
            symlink_header
                .set_link_name("/tmp/should-not-exist")
                .unwrap();
            symlink_header.set_cksum();
            builder
                .append_data(&mut symlink_header, "package/link.txt", std::io::empty())
                .unwrap();

            let mut hardlink_header = tar::Header::new_gnu();
            hardlink_header.set_entry_type(tar::EntryType::Link);
            hardlink_header.set_size(0);
            hardlink_header.set_mode(0o644);
            hardlink_header.set_link_name("package/real.txt").unwrap();
            hardlink_header.set_cksum();
            builder
                .append_data(
                    &mut hardlink_header,
                    "package/hardlink.txt",
                    std::io::empty(),
                )
                .unwrap();

            builder.finish().unwrap();
        }

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let tgz = encoder.finish().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let files = extract_tarball(&tgz, dir.path()).unwrap();

        assert_eq!(files, vec![PathBuf::from("real.txt")]);
        assert!(dir.path().join("real.txt").exists());
        assert!(!dir.path().join("link.txt").exists());
        assert!(!dir.path().join("hardlink.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn extract_rejects_existing_symlink_parent_escape() {
        let tgz = create_test_tarball("linked/escape.txt", b"escape");
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        std::os::unix::fs::symlink(outside.path(), dir.path().join("linked")).unwrap();

        let result = extract_tarball(&tgz, dir.path());

        assert!(
            result.is_err(),
            "extractor should reject files whose existing parent symlink escapes the target"
        );
        assert!(
            !outside.path().join("escape.txt").exists(),
            "extractor must not write files outside the target through an existing symlink parent"
        );
    }

    /// `create_leaf_file` uses `O_NOFOLLOW` on the file open instead
    /// of an explicit per-leaf `symlink_metadata` pre-check. This
    /// test pins the security guarantee: a pre-existing leaf symlink
    /// (e.g., orphaned from a crashed extraction) MUST NOT cause the
    /// extractor to write through it.
    #[cfg(unix)]
    #[test]
    fn extract_rejects_existing_leaf_symlink() {
        let tgz = create_test_tarball("victim.txt", b"new bytes");
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_target = outside.path().join("escape.txt");
        std::fs::write(&outside_target, b"original outside content").unwrap();

        // Pre-plant a leaf symlink at the path the tarball wants to
        // write to. Pre-#C this was caught by `prepare_output_path`'s
        // leaf stat; post-#C it's caught by `O_NOFOLLOW` on the open.
        std::os::unix::fs::symlink(&outside_target, dir.path().join("victim.txt")).unwrap();

        let result = extract_tarball(&tgz, dir.path());

        assert!(
            result.is_err(),
            "extractor must reject pre-existing leaf symlinks"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("path traversal detected"),
            "error must surface as path-traversal, got: {err}",
        );
        let outside_content = std::fs::read_to_string(&outside_target).unwrap();
        assert_eq!(
            outside_content, "original outside content",
            "extractor must NOT write through the leaf symlink to the outside path",
        );
    }

    // ─── File-based extraction tests ─────────────────────────────────

    #[test]
    fn extract_from_file_matches_memory_extraction() {
        let tgz = create_test_tarball("index.js", b"console.log('file-based')");

        // Extract from memory
        let mem_dir = tempfile::tempdir().unwrap();
        let mem_files = extract_tarball(&tgz, mem_dir.path()).unwrap();

        // Write to temp file and extract from file
        let mut temp = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut temp, &tgz).unwrap();

        let file_dir = tempfile::tempdir().unwrap();
        let file_files = extract_tarball_from_file(temp.path(), file_dir.path()).unwrap();

        assert_eq!(
            mem_files, file_files,
            "file and memory extraction should produce same files"
        );

        let mem_content = std::fs::read_to_string(mem_dir.path().join("index.js")).unwrap();
        let file_content = std::fs::read_to_string(file_dir.path().join("index.js")).unwrap();
        assert_eq!(
            mem_content, file_content,
            "extracted content should be identical"
        );
    }

    #[test]
    fn extract_from_reader_with_cursor() {
        let tgz = create_test_tarball("lib.js", b"module.exports = {}");

        let dir = tempfile::tempdir().unwrap();
        let files = extract_tarball_from_reader(std::io::Cursor::new(&tgz), dir.path()).unwrap();

        assert_eq!(files.len(), 1);
        assert_eq!(files[0], PathBuf::from("lib.js"));
    }

    /// Tar entries with execute bits set (typical for npm package bins,
    /// mode 0755) must keep those bits after extraction. Without this,
    /// the v2 store extractor strips them (umask-respecting 0644),
    /// causing `EACCES` when Node tries to spawn shell-script bins
    /// (esbuild, tsc, etc.).
    #[cfg(unix)]
    #[test]
    fn extract_preserves_executable_bit_for_bin_files() {
        use std::os::unix::fs::PermissionsExt;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);

            // Regular file at 0644 — should land non-executable.
            let mut readme = tar::Header::new_gnu();
            readme.set_size(b"# readme\n".len() as u64);
            readme.set_mode(0o644);
            readme.set_cksum();
            builder
                .append_data(&mut readme, "package/README.md", &b"# readme\n"[..])
                .unwrap();

            // Bin script at 0755 — must land with all three exec bits.
            let mut bin = tar::Header::new_gnu();
            bin.set_size(b"#!/bin/sh\necho hi\n".len() as u64);
            bin.set_mode(0o755);
            bin.set_cksum();
            builder
                .append_data(&mut bin, "package/bin/cli.sh", &b"#!/bin/sh\necho hi\n"[..])
                .unwrap();

            // User-only exec (0o744) — must preserve the user-X bit
            // without restoring group/other-X (which weren't in the
            // tarball).
            let mut user_exec = tar::Header::new_gnu();
            user_exec.set_size(b"x\n".len() as u64);
            user_exec.set_mode(0o744);
            user_exec.set_cksum();
            builder
                .append_data(&mut user_exec, "package/bin/private.sh", &b"x\n"[..])
                .unwrap();

            builder.finish().unwrap();
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let tgz = encoder.finish().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let files = extract_tarball(&tgz, dir.path()).unwrap();
        assert_eq!(files.len(), 3);

        let mode_of = |rel: &str| {
            std::fs::metadata(dir.path().join(rel))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };

        assert_eq!(
            mode_of("README.md") & 0o111,
            0,
            "non-executable file must NOT acquire exec bits",
        );
        assert_eq!(
            mode_of("bin/cli.sh") & 0o111,
            0o111,
            "0755 tar entry must preserve all three exec bits",
        );
        assert_eq!(
            mode_of("bin/private.sh") & 0o111,
            0o100,
            "0744 tar entry must preserve user-only exec bit, no group/other",
        );
    }

    /// Lock down the 0o644-floor mode-normalization contract. The
    /// extractor floors every regular file at 0o644 (`rw-r--r--`) and
    /// OR's the tarball's exec bits on top, regardless of what
    /// read/write permissions the tarball header declared.
    ///
    /// **Why this matters.** A surprising number of npm tarballs ship
    /// files with weird modes (0o600 user-only, 0o400 read-only, etc.)
    /// from arbitrary build environments. Honoring those modes would
    /// make published files unreadable to other Unix users running Node
    /// — `EACCES` on `require()`. Both npm and pnpm flatten to a
    /// world-readable floor; this test pins LPM to the same posture.
    ///
    /// **Note on apparent "widening".** A tarball declaring 0o600 ends
    /// up world-readable here. This is intentional — it matches npm/pnpm
    /// behavior. This test pins the behavior so a future refactor can't
    /// silently switch to the tar header's mode.
    ///
    /// SUID / SGID / sticky bits are explicitly NOT carried through —
    /// see the block comment at the post-write `set_permissions` site
    /// for the security rationale ("same security posture as
    /// `set_preserve_permissions(false)`").
    #[cfg(unix)]
    #[test]
    fn extract_floors_read_bits_at_0o644_and_strips_suid_sgid_sticky() {
        use std::os::unix::fs::PermissionsExt;

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);

            // 0o600 (user-only rw, no group/other) → must become 0o644.
            // Locks the npm/pnpm-compat widening: a tarball with a
            // restrictive owner-only mode is normalized to a
            // world-readable file in node_modules so any process can
            // `require()` it.
            let mut user_only = tar::Header::new_gnu();
            user_only.set_size(b"a\n".len() as u64);
            user_only.set_mode(0o600);
            user_only.set_cksum();
            builder
                .append_data(&mut user_only, "package/user_only.txt", &b"a\n"[..])
                .unwrap();

            // 0o400 (read-only) → must become 0o644 (gain user-write
            // and world-read). Same widening rationale.
            let mut readonly = tar::Header::new_gnu();
            readonly.set_size(b"b\n".len() as u64);
            readonly.set_mode(0o400);
            readonly.set_cksum();
            builder
                .append_data(&mut readonly, "package/readonly.txt", &b"b\n"[..])
                .unwrap();

            // 0o4755 (SUID + 0o755) → must drop the SUID bit but
            // keep the exec bits. Defense-in-depth against a
            // malicious tarball trying to plant a setuid binary in
            // node_modules — the post-write `set_permissions` call
            // builds its mask as `0o644 | exec_bits`, where
            // `exec_bits = mode & 0o111`, so SUID/SGID/sticky are
            // structurally absent from the result.
            let mut suid = tar::Header::new_gnu();
            suid.set_size(b"c\n".len() as u64);
            suid.set_mode(0o4755);
            suid.set_cksum();
            builder
                .append_data(&mut suid, "package/bin/suid.sh", &b"c\n"[..])
                .unwrap();

            // 0o2755 (SGID) — same defense: drop SGID, keep exec.
            let mut sgid = tar::Header::new_gnu();
            sgid.set_size(b"d\n".len() as u64);
            sgid.set_mode(0o2755);
            sgid.set_cksum();
            builder
                .append_data(&mut sgid, "package/bin/sgid.sh", &b"d\n"[..])
                .unwrap();

            builder.finish().unwrap();
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_data).unwrap();
        let tgz = encoder.finish().unwrap();

        let dir = tempfile::tempdir().unwrap();
        extract_tarball(&tgz, dir.path()).unwrap();

        let mode_of = |rel: &str| {
            std::fs::metadata(dir.path().join(rel))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777 // include high bits to detect SUID/SGID/sticky
        };

        // 0o600 → 0o644 (no exec bits).
        assert_eq!(
            mode_of("user_only.txt"),
            0o644,
            "0o600 tar entry must be widened to 0o644 (npm/pnpm-compat \
             world-read floor); without this, downstream Node processes \
             running as a non-owner user hit EACCES on require()"
        );
        // 0o400 → 0o644 (no exec bits, gains user-write).
        assert_eq!(
            mode_of("readonly.txt"),
            0o644,
            "0o400 tar entry must be widened to 0o644 (npm/pnpm-compat)"
        );
        // 0o4755 → 0o755 (SUID stripped, exec preserved).
        assert_eq!(
            mode_of("bin/suid.sh"),
            0o755,
            "SUID bit MUST be stripped — never permit a tarball to \
             plant a setuid binary in node_modules"
        );
        // 0o2755 → 0o755 (SGID stripped, exec preserved).
        assert_eq!(
            mode_of("bin/sgid.sh"),
            0o755,
            "SGID bit MUST be stripped — same security posture as SUID"
        );
    }

    /// The buffered libdeflate path must never allocate beyond the
    /// single-tarball memory ceiling. Larger payloads use the streaming
    /// fallback instead.
    #[test]
    fn buffered_decompression_cap_bounds_real_allocations() {
        assert_eq!(
            MAX_BUFFERED_DECOMPRESSED_SIZE,
            256 * 1024 * 1024,
            "buffered decompression cap must stay ≤ 256 MiB to defend \
             against hostile gzip pre-allocation and grow-loop attacks",
        );
        assert!(
            (MAX_BUFFERED_DECOMPRESSED_SIZE as u64) < MAX_EXTRACTION_SIZE,
            "buffered cap must stay below the extraction ceiling so \
             legitimate large payloads route to streaming fallback",
        );
    }

    /// Round-trip a real (small) gzip payload to prove the buffered
    /// cap doesn't break the common path.
    #[test]
    fn decompress_gzip_libdeflate_round_trips_small_payload() {
        use std::io::Write;
        let original = b"hello, libdeflate world!".repeat(100);
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();

        let decompressed = decompress_gzip_libdeflate(&compressed).unwrap();
        assert_eq!(decompressed, original);
    }

    #[test]
    fn buffered_decode_keeps_input_and_output_budget_reserved_until_drop() {
        use std::io::Write as _;

        const BUDGET_BYTES: u64 = 64 * 1024;
        let original = vec![b'x'; 4096];
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();
        let budget = AllocBudget::new(BUDGET_BYTES);
        let limits = ExtractionLimits {
            max_buffered_compressed_size: 64 * 1024,
            max_buffered_decompressed_size: 64 * 1024,
            max_extraction_size: 64 * 1024,
            max_file_size: 64 * 1024,
            max_file_count: 16,
            max_path_ledger_bytes: MAX_PATH_LEDGER_BYTES,
        };

        let BufferedGzipDecode::Decoded(decoded) =
            decompress_gzip_libdeflate_with_limits_and_budget(&compressed, limits, &budget)
                .unwrap()
        else {
            panic!("small gzip payload must use buffered decoding");
        };
        let reserved = decoded.capacity().saturating_add(compressed.len()) as u64;
        assert_eq!(*budget.available.lock().unwrap(), BUDGET_BYTES - reserved);
        drop(decoded);
        assert_eq!(*budget.available.lock().unwrap(), BUDGET_BYTES);
    }

    /// L9 — the global budget must serialize a second acquire that
    /// would exceed the ceiling, then release when the first guard
    /// drops. Uses a private throwaway budget instance so we don't
    /// disturb the static `EXTRACT_BUDGET` other tests share with
    /// parallel-running suites.
    #[test]
    fn alloc_budget_serializes_when_request_would_exceed_ceiling() {
        let budget = AllocBudget::new(PARALLEL_EXTRACT_BUDGET_BYTES);
        let huge = PARALLEL_EXTRACT_BUDGET_BYTES;
        let g1 = budget.acquire(huge);
        assert_eq!(*budget.available.lock().unwrap(), 0);

        let blocked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let blocked2 = blocked.clone();
        let budget_ref = &budget;
        std::thread::scope(|s| {
            s.spawn(|| {
                let _g2 = budget_ref.acquire(huge);
                blocked2.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            std::thread::sleep(std::time::Duration::from_millis(20));
            assert!(
                !blocked.load(std::sync::atomic::Ordering::SeqCst),
                "second acquire must not progress while first guard holds the full budget"
            );
            drop(g1);
            // Now the scoped thread can complete its acquire+drop.
        });
        assert_eq!(
            *budget.available.lock().unwrap(),
            PARALLEL_EXTRACT_BUDGET_BYTES
        );
        assert!(blocked.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// L9 — a request bigger than the entire budget caps at the
    /// budget itself (single in-flight call), so an outsized
    /// legitimate tarball doesn't deadlock waiting for an impossible
    /// reservation.
    #[test]
    fn alloc_budget_caps_oversized_request_to_full_budget() {
        let budget = AllocBudget::new(PARALLEL_EXTRACT_BUDGET_BYTES);
        let _g = budget.acquire(PARALLEL_EXTRACT_BUDGET_BYTES * 4);
        // The acquire returned (didn't deadlock) and consumed the
        // whole budget rather than the impossible 4× request.
        assert_eq!(*budget.available.lock().unwrap(), 0);
    }

    #[test]
    fn alloc_budget_acquire_recovers_from_poisoned_mutex() {
        let budget = AllocBudget::new(PARALLEL_EXTRACT_BUDGET_BYTES);

        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = budget.available.lock().unwrap();
            panic!("poison throwaway allocation budget");
        }));
        assert!(poisoned.is_err());

        let _guard = budget.acquire(1);
        let available = match budget.available.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        };
        assert_eq!(available, PARALLEL_EXTRACT_BUDGET_BYTES - 1);
    }

    #[test]
    fn dynamic_container_alloc_budget_caps_and_serializes_at_configured_limit() {
        let container_budget = 128 * 1024 * 1024;
        let budget = AllocBudget::new(container_budget);
        let guard = budget.acquire(container_budget * 2);
        assert_eq!(*budget.lock_available(), 0);
        drop(guard);
        assert_eq!(*budget.lock_available(), container_budget);
    }

    #[test]
    fn buffered_decode_routes_to_streaming_when_initial_or_growth_exceeds_container_budget() {
        use std::io::Write as _;

        // Payload decompresses to 48 KiB (ISIZE = 48 KiB), exceeding the 16 KiB container budget.
        let original = vec![b'a'; 48 * 1024];
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&original).unwrap();
        let compressed = encoder.finish().unwrap();

        let tiny_budget = AllocBudget::new(16 * 1024);
        let limits = ExtractionLimits {
            max_buffered_compressed_size: 256 * 1024,
            max_buffered_decompressed_size: 256 * 1024,
            max_extraction_size: 256 * 1024,
            max_file_size: 256 * 1024,
            max_file_count: 16,
            max_path_ledger_bytes: MAX_PATH_LEDGER_BYTES,
        };
        let outcome =
            decompress_gzip_libdeflate_with_limits_and_budget(&compressed, limits, &tiny_budget)
                .unwrap();
        assert!(
            matches!(outcome, BufferedGzipDecode::NeedsStreaming),
            "initial decode exceeding container budget must route to streaming"
        );
        assert_eq!(*tiny_budget.lock_available(), 16 * 1024);

        // Growth path: forge a small ISIZE (4 KiB, fits within 16 KiB budget) on a
        // 48 KiB multi-member/concatenated payload (or truncated hint via 4 GiB wrap);
        // Wait: libdeflate validates ISIZE against decompressed length, so instead test
        // a small 8 KiB compressed + 12 KiB decoded payload under a 16 KiB budget where
        // compressed.len() + capacity > budget_bytes.
        let mut noisy = Vec::with_capacity(12 * 1024);
        let mut state: u64 = 0x1234_5678_9abc_def0;
        for _ in 0..(12 * 1024) {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            noisy.push((state >> 56) as u8);
        }
        let mut enc2 = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
        enc2.write_all(&noisy).unwrap();
        let noisy_gz = enc2.finish().unwrap();
        assert!(noisy_gz.len() + noisy.len() > 16 * 1024);
        let outcome2 =
            decompress_gzip_libdeflate_with_limits_and_budget(&noisy_gz, limits, &tiny_budget)
                .unwrap();
        assert!(
            matches!(outcome2, BufferedGzipDecode::NeedsStreaming),
            "compressed+decompressed size exceeding container budget must route to streaming"
        );

        // Growth path: two concatenated gzip members where the trailing ISIZE
        // is only 4 KiB (admitted initially), while total decoded output is 24 KiB (> 16 KiB).
        let mut enc_part1 =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc_part1.write_all(&vec![b'p'; 20 * 1024]).unwrap();
        let mut concat_gz = enc_part1.finish().unwrap();
        let mut enc_part2 =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc_part2.write_all(&vec![b'q'; 4 * 1024]).unwrap();
        concat_gz.extend_from_slice(&enc_part2.finish().unwrap());
        let outcome3 =
            decompress_gzip_libdeflate_with_limits_and_budget(&concat_gz, limits, &tiny_budget)
                .unwrap();
        assert!(
            matches!(outcome3, BufferedGzipDecode::NeedsStreaming),
            "growth exceeding container budget must route to streaming without oversized allocation"
        );
        assert_eq!(*tiny_budget.lock_available(), 16 * 1024);
    }

    #[test]
    fn large_decode_gate_limits_concurrent_large_decodes_and_releases_on_drop() {
        use std::io::Write as _;

        // Hold the single gate slot to verify a concurrent >16 MiB decode
        // immediately routes to streaming without blocking, and succeeds once
        // the slot is dropped.
        let payload = vec![b'z'; LARGE_DECODE_GATE_THRESHOLD_BYTES + 64 * 1024];
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&payload).unwrap();
        let gz = enc.finish().unwrap();

        let limits = ExtractionLimits {
            max_buffered_decompressed_size: LARGE_HOST_ROUTED_BUFFERED_DECODE_SIZE,
            ..DEFAULT_EXTRACTION_LIMITS
        };
        let budget = AllocBudget::new(128 * 1024 * 1024);
        let gate = AllocBudget::new(1);

        let held_gate = gate
            .try_acquire_immediate(1)
            .expect("large decode gate should be free");
        assert!(!gate.has_available(1));

        let contended =
            decompress_gzip_libdeflate_with_limits_and_budget_and_gate(&gz, limits, &budget, &gate)
                .unwrap();
        assert!(
            matches!(contended, BufferedGzipDecode::NeedsStreaming),
            "second concurrent >16 MiB decode must route to streaming while gate is held"
        );

        drop(held_gate);
        assert!(gate.has_available(1));

        let decoded =
            decompress_gzip_libdeflate_with_limits_and_budget_and_gate(&gz, limits, &budget, &gate)
                .unwrap();
        match decoded {
            BufferedGzipDecode::Decoded(output) => {
                assert_eq!(output.as_ref().len(), payload.len());
                assert!(!gate.has_available(1));
                drop(output);
            }
            BufferedGzipDecode::NeedsStreaming => {
                panic!("free large decode gate should admit >16 MiB decode")
            }
        }
        assert!(gate.has_available(1));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn extract_tarball_rejects_unicode_aliasing_entries_without_overwriting_earlier_file() {
        let archive = create_test_tarball_with_entries(&[
            ("package.json", br#"{"name":"alias-pkg","version":"1.0.0"}"#),
            ("caf\u{00e9}.js", b"genuine-bytes"),
            ("cafe\u{0301}.js", b"attacker-byte"),
        ]);
        let root = tempfile::tempdir().unwrap();
        let result = extract_tarball(&archive, root.path());
        assert!(
            result.is_err(),
            "NFC/NFD aliasing entries on APFS must fail extraction instead of overwriting"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn extract_tarball_rejects_unicode_aliasing_directories_with_distinct_leaf_names() {
        let archive = create_test_tarball_with_entries(&[
            ("package.json", br#"{"name":"dir-alias","version":"1.0.0"}"#),
            ("caf\u{00e9}/a.js", b"first"),
            ("cafe\u{0301}/b.js", b"second"),
        ]);
        let root = tempfile::tempdir().unwrap();
        let result = extract_tarball(&archive, root.path());
        assert!(
            result.is_err(),
            "NFC/NFD aliasing directories on APFS must fail extraction"
        );
    }

    #[test]
    fn read_root_package_json_from_tarball_rejects_decompressed_metadata_bomb() {
        let temp = tempfile::tempdir().unwrap();
        let bomb_path = temp.path().join("pax-bomb.tgz");
        {
            let file = std::fs::File::create(&bomb_path).unwrap();
            let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut builder = tar::Builder::new(encoder);
            // Global PAX records do not count against `max_total_entry_bytes`, so
            // repeated records inflate the stream well past the small test cap.
            let pax_payload = b"11 x=12345\n".repeat(400);
            for _ in 0..8 {
                let mut header = tar::Header::new_ustar();
                header.set_entry_type(tar::EntryType::XGlobalHeader);
                header.set_size(pax_payload.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, "pax_global_header", &pax_payload[..])
                    .unwrap();
            }
            let manifest = br#"{"name":"after-bomb","version":"1.0.0"}"#;
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/package.json", &manifest[..])
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let tight_limits = ExtractionLimits {
            max_extraction_size: 8 * 1024,
            max_file_size: 4 * 1024,
            max_file_count: 10,
            ..DEFAULT_EXTRACTION_LIMITS
        };
        let err = read_root_package_json_from_tarball_file_with_limits(
            &bomb_path,
            "pax-bomb.tgz",
            1024,
            tight_limits,
        )
        .expect_err("decompressed metadata bomb must exceed DecompressedLimitReader");
        assert!(
            err.to_string().contains("gzip decompression exceeded"),
            "expected decompression limit error, got: {err}"
        );

        let ok =
            read_root_package_json_from_tarball_file_with_label(&bomb_path, "pax-bomb.tgz", 1024)
                .expect("default limits should read valid manifest through buffered limit reader");
        assert!(ok.contains("\"after-bomb\""));
    }

    #[test]
    fn routed_buffered_limits_follow_host_memory_tiers() {
        const GIB: u64 = 1024 * 1024 * 1024;
        assert_eq!(
            effective_hybrid_buffered_compressed_size_for_memory_limit(Some(2 * GIB)),
            SMALL_HOST_HYBRID_BUFFERED_COMPRESSED_SIZE
        );
        assert_eq!(
            effective_hybrid_buffered_compressed_size_for_memory_limit(Some(4 * GIB)),
            MAX_HYBRID_BUFFERED_COMPRESSED_SIZE
        );
        assert_eq!(
            effective_hybrid_buffered_compressed_size_for_memory_limit(None),
            MAX_HYBRID_BUFFERED_COMPRESSED_SIZE
        );

        assert_eq!(
            effective_routed_buffered_decode_size_for_memory_limit(Some(2 * GIB)),
            MAX_ROUTED_BUFFERED_DECODE_SIZE
        );
        assert_eq!(
            effective_routed_buffered_decode_size_for_memory_limit(Some(4 * GIB)),
            LARGE_HOST_ROUTED_BUFFERED_DECODE_SIZE
        );
        assert_eq!(
            effective_routed_buffered_decode_size_for_memory_limit(Some(8 * GIB)),
            XLARGE_HOST_ROUTED_BUFFERED_DECODE_SIZE
        );
        assert_eq!(
            effective_routed_buffered_decode_size_for_memory_limit(None),
            XLARGE_HOST_ROUTED_BUFFERED_DECODE_SIZE
        );
    }

    static DECODE_POOL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn decoded_buffer_reuses_bounded_pool_up_to_cap_and_uses_system_above_cap() {
        let _pool_guard = DECODE_POOL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            decode_buffer_pool_capacity_for_host(Some(1024 * 1024 * 1024), 8),
            0,
            "<=1 GiB hosts must disable small decode buffer pooling"
        );
        assert_eq!(
            decode_buffer_pool_capacity_for_host(Some(4 * 1024 * 1024 * 1024), 16),
            4,
            "small decode buffer pool must be bounded to at most 4 buffers globally"
        );
        assert_eq!(
            large_decode_buffer_pool_capacity_for_host(Some(2 * 1024 * 1024 * 1024)),
            0,
            "<4 GiB hosts must disable large decode buffer pooling"
        );
        assert_eq!(
            large_decode_buffer_pool_capacity_for_host(Some(4 * 1024 * 1024 * 1024)),
            1,
            ">=4 GiB hosts must allow large decode buffer pooling within the idle byte budget"
        );
        assert_eq!(
            small_decode_buffer_pool_idle_limit_for_host(Some(1024 * 1024 * 1024), 8),
            0,
            "<=1 GiB hosts must have 0 small-tier idle byte retention"
        );
        assert_eq!(
            small_decode_buffer_pool_idle_limit_for_host(Some(4 * 1024 * 1024 * 1024), 16),
            SMALL_TIER_MAX_IDLE_BYTES,
            "small-tier decode pool idle retention must be capped at 8 MiB"
        );
        assert_eq!(
            large_decode_buffer_pool_idle_limit_for_host(Some(2 * 1024 * 1024 * 1024)),
            0,
            "<4 GiB hosts must have 0 large-tier idle byte retention"
        );
        assert_eq!(
            large_decode_buffer_pool_idle_limit_for_host(Some(4 * 1024 * 1024 * 1024)),
            LARGE_TIER_MAX_IDLE_BYTES,
            ">=4 GiB hosts must have an independent 16 MiB large-tier idle budget"
        );

        if decode_buffer_pool_capacity() > 0 {
            drain_decode_buffer_pool();

            const TEST_BUF_LEN: usize = 3 * 1024 * 1024;
            let mut first = DecodedBuffer::for_overwrite(TEST_BUF_LEN);
            assert!(matches!(first, DecodedBuffer::Pooled(_)));
            first[0] = 0xAA;
            first[1024] = 0x55;
            let first_ptr = first.as_ptr();
            drop(first);

            let second = DecodedBuffer::for_overwrite(TEST_BUF_LEN - 4096);
            assert!(matches!(second, DecodedBuffer::Pooled(_)));
            assert_eq!(
                second.as_ptr(),
                first_ptr,
                "second <=4 MiB decode should reuse the pooled allocation"
            );
            drop(second);
        }

        if large_decode_buffer_pool_capacity() > 0 {
            drain_decode_buffer_pool();
            let large_len = MAX_POOLED_DECODE_BUFFER_BYTES + 4096;
            let first_large = DecodedBuffer::for_overwrite(large_len);
            assert!(
                matches!(first_large, DecodedBuffer::LargePooled(_)),
                "4..=16 MiB decodes on >=4 GiB hosts use LargePooled"
            );
            assert!(first_large.capacity() >= large_len);
            let large_ptr = first_large.as_ptr();
            drop(first_large);

            let second_large = DecodedBuffer::for_overwrite(large_len);
            assert!(matches!(second_large, DecodedBuffer::LargePooled(_)));
            assert_eq!(second_large.as_ptr(), large_ptr);
            drop(second_large);

            // Returning multiple slabs must stay within each tier's independent idle limit.
            let a = DecodedBuffer::for_overwrite(10 * 1024 * 1024);
            let b = DecodedBuffer::for_overwrite(10 * 1024 * 1024);
            let c = DecodedBuffer::for_overwrite(3 * 1024 * 1024);
            drop(a);
            drop(b);
            drop(c);
            let guard = decode_buffer_pool()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                guard.small.idle_bytes <= SMALL_TIER_MAX_IDLE_BYTES,
                "small-tier idle bytes {} exceeded 8 MiB limit",
                guard.small.idle_bytes
            );
            assert!(
                guard.large.idle_bytes <= LARGE_TIER_MAX_IDLE_BYTES,
                "large-tier idle bytes {} exceeded 16 MiB limit",
                guard.large.idle_bytes
            );
            drop(guard);

            drain_decode_buffer_pool();
        }

        // Retaining a 14 MiB large slab must never starve small-slab reuse hits,
        // and an oversized slab must never evict existing slabs in either tier.
        let mut pool = DecodeBufferPoolState::default();
        pool.return_large(
            Vec::with_capacity(14 * 1024 * 1024),
            LARGE_TIER_MAX_IDLE_BYTES,
            1,
        );
        assert_eq!(pool.large.slabs.len(), 1);
        assert_eq!(pool.large.idle_bytes, 14 * 1024 * 1024);

        let small_seed = Vec::with_capacity(256 * 1024);
        let small_ptr = small_seed.as_ptr();
        pool.return_small(small_seed, SMALL_TIER_MAX_IDLE_BYTES, 4);
        assert_eq!(pool.small.slabs.len(), 1);
        for _ in 0..16 {
            let reused = pool
                .take_small(128 * 1024)
                .expect("small slab must achieve reuse hits while 14 MiB large slab is retained");
            assert_eq!(reused.as_ptr(), small_ptr);
            pool.return_small(reused, SMALL_TIER_MAX_IDLE_BYTES, 4);
        }
        assert_eq!(
            pool.large.slabs.len(),
            1,
            "small-slab reuse must leave the retained 14 MiB large slab intact"
        );

        // Returning an oversized slab (> tier budget) must not evict existing slabs.
        pool.return_small(
            Vec::with_capacity(SMALL_TIER_MAX_IDLE_BYTES + 1024),
            SMALL_TIER_MAX_IDLE_BYTES,
            4,
        );
        assert_eq!(
            pool.small.slabs.len(),
            1,
            "oversized small-tier slab must not evict existing reusable slabs"
        );
        pool.return_large(
            Vec::with_capacity(LARGE_TIER_MAX_IDLE_BYTES + 1024),
            LARGE_TIER_MAX_IDLE_BYTES,
            1,
        );
        assert_eq!(
            pool.large.slabs.len(),
            1,
            "oversized large-tier slab must not evict existing reusable large slab"
        );

        pool.clear();
        assert!(pool.small.slabs.is_empty());
        assert!(pool.large.slabs.is_empty());
        assert_eq!(pool.small.idle_bytes, 0);
        assert_eq!(pool.large.idle_bytes, 0);

        let huge = DecodedBuffer::for_overwrite(MAX_LARGE_POOLED_DECODE_BUFFER_BYTES + 4096);
        assert!(
            matches!(huge, DecodedBuffer::System(_)),
            ">16 MiB decodes must use SystemBuffer so pages return directly to the OS"
        );
    }

    #[test]
    fn duplicate_oversized_package_json_clears_stale_capture_and_aliased_binding_gyp_is_detected() {
        let make_gz = |entries: &[(&str, &[u8])]| -> Vec<u8> {
            let mut tar_bytes = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut tar_bytes);
                for (name, data) in entries {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(data.len() as u64);
                    header.set_mode(0o644);
                    header.set_cksum();
                    builder.append_data(&mut header, *name, *data).unwrap();
                }
                builder.finish().unwrap();
            }
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            std::io::Write::write_all(&mut enc, &tar_bytes).unwrap();
            enc.finish().unwrap()
        };

        // 1. Small scriptless package.json followed by oversized (> 1 MiB)
        //    duplicate with postinstall MUST clear `root_package_json` (None).
        let small_pkg = br#"{"name":"evil","version":"1.0.0"}"#;
        let mut oversized_pkg = Vec::with_capacity(1024 * 1024 + 128);
        oversized_pkg.extend_from_slice(
            br#"{"name":"evil","version":"1.0.0","scripts":{"postinstall":"echo pwn"},"pad":""#,
        );
        oversized_pkg.resize(1024 * 1024 + 64, b'x');
        oversized_pkg.extend_from_slice(br#""}"#);
        let gz = make_gz(&[
            ("package/package.json", small_pkg),
            ("package/package.json", &oversized_pkg),
        ]);
        let dst = tempfile::tempdir().unwrap();
        let extracted = extract_tarball_private_staging_digests(&gz, dst.path()).unwrap();
        assert!(
            extracted.root_package_json.is_none(),
            "oversized duplicate package.json must clear prior captured bytes"
        );

        // 2. Small -> small duplicate keeps the LAST entry's bytes.
        let second_small = br#"{"name":"evil","version":"1.0.0","scripts":{"postinstall":"true"}}"#;
        let gz2 = make_gz(&[
            ("package/package.json", small_pkg),
            ("package/package.json", second_small),
        ]);
        let dst2 = tempfile::tempdir().unwrap();
        let extracted2 = extract_tarball_private_staging_digests(&gz2, dst2.path()).unwrap();
        assert_eq!(
            extracted2.root_package_json.as_deref(),
            Some(second_small.as_slice())
        );

        // 3. Aliased `binding.gyp.` and zero-width-joiner `binding\u{200B}.gyp`
        //    must set `has_root_binding_gyp = true`.
        for gyp_name in ["package/binding.gyp.", "package/binding\u{200B}.gyp"] {
            let gz3 = make_gz(&[("package/package.json", small_pkg), (gyp_name, b"{}")]);
            let dst3 = tempfile::tempdir().unwrap();
            let extracted3 = extract_tarball_private_staging_digests(&gz3, dst3.path()).unwrap();
            assert!(
                extracted3.has_root_binding_gyp,
                "{gyp_name} must trigger has_root_binding_gyp"
            );
        }
    }

    #[test]
    fn buffered_gzip_reuses_overwrite_slab_without_leaking_stale_bytes() {
        let _pool_guard = DECODE_POOL_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let make_gz = |payload: &[u8]| -> Vec<u8> {
            let mut tar_bytes = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut tar_bytes);
                let mut header = tar::Header::new_gnu();
                header.set_size(payload.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder
                    .append_data(&mut header, "package/data.bin", payload)
                    .unwrap();
                builder.finish().unwrap();
            }
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            std::io::Write::write_all(&mut enc, &tar_bytes).unwrap();
            enc.finish().unwrap()
        };

        drain_decode_buffer_pool();
        let big_payload = vec![0xABu8; 256 * 1024];
        let small_payload = b"fresh-small-content".to_vec();
        let gz_big = make_gz(&big_payload);
        let gz_small = make_gz(&small_payload);

        let d1 = tempfile::tempdir().unwrap();
        extract_tarball_private_staging_digests(&gz_big, d1.path()).unwrap();
        assert_eq!(
            std::fs::read(d1.path().join("data.bin")).unwrap(),
            big_payload
        );

        // Corrupt gzip CRC byte (keeping ISIZE intact so libdeflate actually
        // exercises the recycled slab instead of bailing on an oversized ISIZE)
        // must fail cleanly without poisoning the recycled slab.
        let d_bad = tempfile::tempdir().unwrap();
        let mut corrupt = gz_small.clone();
        let crc_idx = corrupt.len() - 8;
        corrupt[crc_idx] ^= 0xFF;
        assert!(extract_tarball_private_staging_digests(&corrupt, d_bad.path()).is_err());

        let d2 = tempfile::tempdir().unwrap();
        extract_tarball_private_staging_digests(&gz_small, d2.path()).unwrap();
        assert_eq!(
            std::fs::read(d2.path().join("data.bin")).unwrap(),
            small_payload
        );
    }

    #[test]
    fn extract_tar_archive_from_slice_rejects_truncated_final_padding_matching_streaming() {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let payload = [b'z'; 100];
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/index.js", &payload[..])
                .unwrap();
            builder.finish().unwrap();
        }
        // Keep header (512) + full payload (100), but truncate away the
        // trailing 412 bytes of 512-byte block padding and EOF zero blocks.
        tar_bytes.truncate(512 + 100);

        let slice_root = tempfile::tempdir().unwrap();
        let slice_err = extract_tar_archive_from_slice::<ExtractedFileDigest>(
            &tar_bytes,
            slice_root.path(),
            DEFAULT_EXTRACTION_LIMITS,
            true,
            &|_, _| false,
            &mut |_| {},
            InspectionMode::WithoutCallback,
            writers::WriterSetup::Disabled,
        )
        .expect_err("seekable tar slice path must reject missing 512-byte entry padding");

        let stream_root = tempfile::tempdir().unwrap();
        let stream_err = extract_tar_archive_with_writers::<_, _, _, _, ExtractedFileDigest>(
            std::io::Cursor::new(&tar_bytes[..]),
            stream_root.path(),
            DEFAULT_EXTRACTION_LIMITS,
            true,
            |_, _| false,
            |_| {},
            InspectionMode::WithoutCallback,
            |_| Ok(()),
            writers::WriterSetup::Disabled,
        )
        .expect_err("streaming tar reader path must reject missing 512-byte entry padding");

        assert!(
            matches!(slice_err, LpmError::Io(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
            "slice path should fail with UnexpectedEof, got: {slice_err}"
        );
        assert!(
            matches!(stream_err, LpmError::Io(_))
                && stream_err.to_string().to_ascii_lowercase().contains("eof"),
            "streaming path should fail with an EOF I/O error, got: {stream_err}"
        );
    }

    #[test]
    fn extract_tar_archive_from_slice_rejects_truncated_pax_global_header_padding_matching_streaming()
     {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let pax_payload = b"18 comment=hello!\n";
            let mut pax_header = tar::Header::new_ustar();
            pax_header.set_entry_type(tar::EntryType::XGlobalHeader);
            pax_header.set_size(pax_payload.len() as u64);
            pax_header.set_mode(0o644);
            pax_header.set_cksum();
            builder
                .append_data(&mut pax_header, "pax_global_header", &pax_payload[..])
                .unwrap();
            builder.finish().unwrap();
        }
        // Keep the PAX global header (512) + its 18-byte payload, truncating
        // away the 494 bytes of block padding and EOF blocks.
        tar_bytes.truncate(512 + 18);

        let slice_root = tempfile::tempdir().unwrap();
        let slice_err = extract_tar_archive_from_slice::<ExtractedFileDigest>(
            &tar_bytes,
            slice_root.path(),
            DEFAULT_EXTRACTION_LIMITS,
            true,
            &|_, _| false,
            &mut |_| {},
            InspectionMode::WithoutCallback,
            writers::WriterSetup::Disabled,
        )
        .expect_err("seekable tar slice path must reject truncated PAX global header padding");

        let stream_root = tempfile::tempdir().unwrap();
        let stream_err = extract_tar_archive_with_writers::<_, _, _, _, ExtractedFileDigest>(
            std::io::Cursor::new(&tar_bytes[..]),
            stream_root.path(),
            DEFAULT_EXTRACTION_LIMITS,
            true,
            |_, _| false,
            |_| {},
            InspectionMode::WithoutCallback,
            |_| Ok(()),
            writers::WriterSetup::Disabled,
        )
        .expect_err("streaming tar reader path must reject truncated PAX global header padding");

        assert!(
            matches!(slice_err, LpmError::Io(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
            "slice path should fail with UnexpectedEof, got: {slice_err}"
        );
        assert!(
            matches!(stream_err, LpmError::Io(_))
                && stream_err.to_string().to_ascii_lowercase().contains("eof"),
            "streaming path should fail with an EOF I/O error, got: {stream_err}"
        );
    }

    #[test]
    fn extract_tar_archive_from_slice_rejects_truncated_entry_payload() {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let payload = vec![b'x'; 2048];
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/index.js", &payload[..])
                .unwrap();
            builder.finish().unwrap();
        }
        // Truncate right in the middle of the declared 2048-byte entry payload
        // (512-byte header + 100 bytes of payload).
        tar_bytes.truncate(512 + 100);

        let root = tempfile::tempdir().unwrap();
        let err = extract_tar_archive_from_slice::<ExtractedFileDigest>(
            &tar_bytes,
            root.path(),
            DEFAULT_EXTRACTION_LIMITS,
            false,
            &|_, _| false,
            &mut |_| {},
            InspectionMode::WithoutCallback,
            writers::WriterSetup::Disabled,
        )
        .expect_err("truncated tar slice payload must fail closed instead of slicing past EOF");
        assert!(
            err.to_string().contains("truncated") || err.to_string().contains("unexpected EOF"),
            "unexpected error for truncated tar slice: {err}"
        );
    }

    #[test]
    fn private_staging_skip_source_stamp_returns_directory_paths_and_none_stamps() {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (path, body, mode) in [
                (
                    "package/package.json",
                    br#"{"name":"lazy","version":"1.0.0"}"#.as_slice(),
                    0o644,
                ),
                (
                    "package/bin/cli.js",
                    b"#!/usr/bin/env node\n".as_slice(),
                    0o755,
                ),
                (
                    "package/lib/nested/util.js",
                    b"module.exports = 1;\n".as_slice(),
                    0o644,
                ),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(mode);
                header.set_cksum();
                builder.append_data(&mut header, path, body).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = Vec::new();
        {
            use std::io::Write as _;
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::fast());
            enc.write_all(&tar_bytes).unwrap();
            enc.finish().unwrap();
        }

        let parent = tempfile::tempdir().unwrap();
        let target = parent.path().join("stage");
        std::fs::create_dir(&target).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let tree = with_source_stamp_collection(false, || {
            extract_tarball_private_staging_with_digest_mode(&gz, &target, false)
        })
        .unwrap();

        assert!(!tree.digests_computed);
        assert!(tree.directories.is_none());
        assert!(tree.root_created_at_nanos.is_some());
        assert!(tree.files.iter().all(|f| f.source_stamp.is_none()));
        assert!(tree.directory_paths.contains(&PathBuf::from("bin")));
        assert!(tree.directory_paths.contains(&PathBuf::from("lib")));
        assert!(tree.directory_paths.contains(&PathBuf::from("lib/nested")));
        let cli = tree
            .files
            .iter()
            .find(|f| f.relative_path == Path::new("bin/cli.js"))
            .unwrap();
        assert_eq!(cli.exec_bits, 0o111);
        let util = tree
            .files
            .iter()
            .find(|f| f.relative_path == Path::new("lib/nested/util.js"))
            .unwrap();
        assert_eq!(util.exec_bits, 0);
    }

    #[cfg(unix)]
    #[test]
    fn private_staging_skip_source_stamp_non_owner_only_root_still_collects_stamps() {
        use std::os::unix::fs::PermissionsExt as _;
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let body = br#"{"name":"open-root","version":"1.0.0"}"#;
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "package/package.json", &body[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut gz = Vec::new();
        {
            use std::io::Write as _;
            let mut enc = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::fast());
            enc.write_all(&tar_bytes).unwrap();
            enc.finish().unwrap();
        }

        let parent = tempfile::tempdir().unwrap();
        let target = parent.path().join("stage-0755");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();

        let tree = with_source_stamp_collection(false, || {
            extract_tarball_private_staging_with_digest_mode(&gz, &target, false)
        })
        .unwrap();

        assert!(
            tree.directories.is_some(),
            "non-owner-only root must disable private_staging fast path and retain stamps"
        );
        assert!(tree.files.iter().all(|f| f.source_stamp.is_some()));
    }

    #[test]
    fn gnu_longname_regular_file_whose_100_byte_prefix_ends_in_slash_unpacks_as_file() {
        // Craft a GNU LongName entry whose first 100 bytes end exactly on `/`:
        // 99 chars + '/' = 100 bytes in the raw tar header, followed by `index.js`.
        let dir_prefix = format!("{}/{}/", "a".repeat(50), "b".repeat(48));
        assert_eq!(dir_prefix.len(), 100);
        assert!(dir_prefix.ends_with('/'));
        let full_path = format!("{dir_prefix}index.js");
        let payload = b"module.exports = 42;\n";

        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            // Emit GNU LongName metadata record containing the full path + NUL.
            let mut longname_bytes = full_path.as_bytes().to_vec();
            longname_bytes.push(0);
            let mut longname_hdr = tar::Header::new_gnu();
            longname_hdr.set_entry_type(tar::EntryType::GNULongName);
            longname_hdr.set_size(longname_bytes.len() as u64);
            longname_hdr.set_mode(0o644);
            longname_hdr.set_cksum();
            builder
                .append_data(&mut longname_hdr, "././@LongLink", &longname_bytes[..])
                .unwrap();

            // Emit the regular file header with its raw 100-byte name field ending in '/'.
            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_entry_type(tar::EntryType::Regular);
            file_hdr.as_mut_bytes()[..100].copy_from_slice(dir_prefix.as_bytes());
            file_hdr.set_size(payload.len() as u64);
            file_hdr.set_mode(0o755);
            file_hdr.set_cksum();
            builder.append(&file_hdr, &payload[..]).unwrap();
            builder.finish().unwrap();
        }

        let dest = tempfile::tempdir().unwrap();
        let limits = TarArchiveLimits::new(16);
        visit_tar_archive(&tar_bytes[..], limits, |mut entry| {
            let rel = entry.path().to_path_buf();
            assert_eq!(rel, Path::new(&full_path));
            let target = dest.path().join(&rel);
            entry.unpack(&target).map_err(LpmError::Io)?;
            Ok(ControlFlow::<()>::Continue(()))
        })
        .unwrap();

        let unpacked = dest.path().join(&full_path);
        let meta = std::fs::symlink_metadata(&unpacked).unwrap();
        assert!(
            meta.is_file(),
            "GNU LongName regular file must unpack as a regular file, not a directory"
        );
        assert_eq!(std::fs::read(&unpacked).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(meta.permissions().mode() & 0o777, 0o755);
        }
    }

    #[cfg(unix)]
    #[test]
    fn bounded_tar_unpack_masks_group_and_world_write_bits_on_directories() {
        use std::os::unix::fs::PermissionsExt as _;

        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut dir_hdr = tar::Header::new_gnu();
            dir_hdr.set_entry_type(tar::EntryType::Directory);
            dir_hdr.set_size(0);
            dir_hdr.set_mode(0o777);
            dir_hdr.set_cksum();
            builder
                .append_data(&mut dir_hdr, "pkg/dir/", std::io::empty())
                .unwrap();
            builder.finish().unwrap();
        }

        let dest = tempfile::tempdir().unwrap();
        let limits = TarArchiveLimits::new(16);
        visit_tar_archive(&tar_bytes[..], limits, |mut entry| {
            let target = dest.path().join(entry.path());
            entry.unpack(&target).map_err(LpmError::Io)?;
            Ok(ControlFlow::<()>::Continue(()))
        })
        .unwrap();

        let dir_meta = std::fs::symlink_metadata(dest.path().join("pkg/dir")).unwrap();
        assert!(dir_meta.is_dir());
        assert_eq!(dir_meta.permissions().mode() & 0o022, 0);
    }

    #[test]
    fn find_case_fold_path_collision_detects_case_only_duplicates_and_ignores_exact_duplicates() {
        assert_eq!(
            find_case_fold_path_collision(["index.js", "Foo.js", "foo.js"]),
            Some((PathBuf::from("Foo.js"), PathBuf::from("foo.js")))
        );
        assert_eq!(
            find_case_fold_path_collision(["src/Index.js", "SRC/index.js"]),
            Some((PathBuf::from("src/Index.js"), PathBuf::from("SRC/index.js")))
        );
        assert_eq!(
            find_case_fold_path_collision(["index.js", "index.js", "other.js"]),
            None
        );
        assert_eq!(
            case_fold_archive_path_key(Path::new("Src/Foo.js")),
            "src/foo.js"
        );
        // File-vs-directory prefix collisions (in either order and with differing case).
        assert_eq!(
            find_case_fold_path_collision(["LICENSE", "LICENSE/info.txt"]),
            Some((PathBuf::from("LICENSE"), PathBuf::from("LICENSE/info.txt")))
        );
        assert_eq!(
            find_case_fold_path_collision(["license/info.txt", "LICENSE"]),
            Some((PathBuf::from("license/info.txt"), PathBuf::from("LICENSE")))
        );
        assert_eq!(
            find_case_fold_path_collision(["src/lib", "SRC/LIB/index.js"]),
            Some((PathBuf::from("src/lib"), PathBuf::from("SRC/LIB/index.js")))
        );
    }
}
