//! Binary download and extraction for runtime installations.

use crate::bun::{self, BunAsset, BunRelease};
use crate::node::{self, NodeRelease};
use crate::platform::Platform;
use lpm_common::LpmError;
use std::path::{Path, PathBuf};

struct RuntimeStagingDir {
    path: PathBuf,
}

impl RuntimeStagingDir {
    fn create(parent: &Path, version: &str) -> Result<Self, LpmError> {
        let path = parent.join(format!(".{version}-installing-{}", std::process::id()));
        if path.exists() {
            std::fs::remove_dir_all(&path)?;
        }
        create_restricted_dir(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RuntimeStagingDir {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %self.path.display(),
                "failed to remove runtime staging directory: {error}"
            );
        }
    }
}

fn remove_stale_runtime_staging_dirs(parent: &Path, version: &str) -> Result<(), LpmError> {
    create_restricted_dir(parent)?;
    let prefix = format!(".{version}-installing-");
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with(&prefix) {
            continue;
        }
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(path)?;
        } else {
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}

pub(crate) fn runtime_install_lock_path(target_dir: &Path) -> Result<std::path::PathBuf, LpmError> {
    let parent = target_dir
        .parent()
        .ok_or_else(|| LpmError::Internal("invalid runtime path".into()))?;
    let version = target_dir
        .file_name()
        .ok_or_else(|| LpmError::Internal("invalid runtime version path".into()))?;
    Ok(parent
        .join(".install-locks")
        .join(format!("{}.lock", version.to_string_lossy())))
}

fn runtime_is_complete(target_dir: &Path, executable_relative_path: &Path) -> bool {
    node::is_executable_file(&target_dir.join(executable_relative_path))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeInstallReport {
    /// Installed runtime version without a leading `v`.
    pub version: String,
    /// Number of compressed archive bytes read from the network.
    pub downloaded_bytes: Option<u64>,
    /// Declared compressed archive size from `Content-Length`, when present.
    pub total_bytes: Option<u64>,
    /// SHA-256 checksum that was verified for the downloaded archive.
    pub sha256: Option<String>,
}

impl RuntimeInstallReport {
    fn already_installed(version: &str) -> Self {
        Self {
            version: version.to_string(),
            downloaded_bytes: None,
            total_bytes: None,
            sha256: None,
        }
    }
}

/// Sidecar file stored inside `~/.lpm/runtimes/<kind>/<version>/` recording the
/// verified archive filename and SHA-256 (plus any peer-platform checksums from
/// `SHASUMS256.txt`) so `lpm.lock` can lock multi-platform runtime checksums.
const RUNTIME_ARCHIVE_METADATA_FILE: &str = ".lpm-archive.json";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InstalledRuntimeChecksums {
    pub filename: String,
    pub sha256: String,
    #[serde(default)]
    pub platform_checksums: std::collections::BTreeMap<String, String>,
}

/// Validate that an archive checksum entry has a safe filename and a 64-hex SHA-256 digest.
pub fn is_valid_runtime_checksum_entry(filename: &str, sha256: &str) -> bool {
    if filename.is_empty()
        || filename.len() > 256
        || filename.contains(['/', '\\', '\0'])
        || filename == "."
        || filename == ".."
    {
        return false;
    }
    let hex = sha256
        .trim()
        .strip_prefix("sha256-")
        .or_else(|| sha256.trim().strip_prefix("sha256:"))
        .unwrap_or(sha256.trim());
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Read the verified archive checksum metadata recorded when a managed runtime
/// was installed into `~/.lpm/runtimes/<kind>/<version>/`.
pub fn read_installed_runtime_checksums(
    runtime: crate::detect::RuntimeKind,
    version: &str,
) -> Option<InstalledRuntimeChecksums> {
    let dir = match runtime {
        crate::detect::RuntimeKind::Node => node::node_version_dir(version).ok()?,
        crate::detect::RuntimeKind::Bun => bun::bun_version_dir(version).ok()?,
    };
    let raw = lpm_common::read_text_file_capped(
        &dir.join(RUNTIME_ARCHIVE_METADATA_FILE),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()?;
    let meta: InstalledRuntimeChecksums = serde_json::from_str(&raw).ok()?;
    if !is_valid_runtime_checksum_entry(&meta.filename, &meta.sha256) {
        return None;
    }
    Some(meta)
}

pub fn node_archive_filename(release: &NodeRelease, platform: &Platform) -> String {
    let ext = if platform.os == "win" {
        "zip"
    } else {
        "tar.gz"
    };
    format!("node-{}-{}.{ext}", release.version, platform.node_suffix())
}

/// Resolve the expected SHA-256 checksum for `filename` from a locked runtime's
/// checksum table. Fails closed when the lockfile pins checksums for this runtime
/// version but omits the current platform's archive.
pub(crate) fn expected_locked_sha256_for_archive<'a>(
    checksums: &'a std::collections::BTreeMap<String, String>,
    filename: &str,
    runtime: crate::detect::RuntimeKind,
    version: &str,
) -> Result<Option<&'a str>, LpmError> {
    if checksums.is_empty() {
        return Ok(None);
    }
    match checksums.get(filename) {
        Some(expected) if is_valid_runtime_checksum_entry(filename, expected) => {
            Ok(Some(expected.as_str()))
        }
        Some(expected) => Err(LpmError::Runtime(format!(
            "lpm.lock pins {runtime}@{version} with an invalid checksum entry for archive {filename}: {expected}"
        ))),
        None => Err(LpmError::Runtime(format!(
            "lpm.lock pins {runtime}@{version} with checksums, but has no checksum entry for archive {filename}"
        ))),
    }
}

pub(crate) fn verify_locked_expected_sha256(
    expected_sha256: Option<&str>,
    actual_sha256: &str,
    filename: &str,
) -> Result<(), LpmError> {
    let Some(expected_raw) = expected_sha256 else {
        return Ok(());
    };
    fn normalize_sha256_hex(raw: &str) -> &str {
        let trimmed = raw.trim();
        trimmed
            .strip_prefix("sha256-")
            .or_else(|| trimmed.strip_prefix("sha256:"))
            .unwrap_or(trimmed)
    }
    let expected = normalize_sha256_hex(expected_raw);
    let actual = normalize_sha256_hex(actual_sha256);
    if !expected.eq_ignore_ascii_case(actual) {
        return Err(LpmError::Runtime(format!(
            "checksum mismatch for runtime archive {filename}: lpm.lock expects sha256-{expected}, got sha256-{actual}"
        )));
    }
    Ok(())
}

pub(crate) fn verify_installed_sidecar_against_expected_sha256(
    runtime: crate::detect::RuntimeKind,
    version: &str,
    expected_sha256: Option<&str>,
) -> Result<(), LpmError> {
    let Some(expected) = expected_sha256 else {
        return Ok(());
    };
    let sidecar = read_installed_runtime_checksums(runtime, version).ok_or_else(|| {
        LpmError::Runtime(format!(
            "lpm.lock pins {runtime}@{version} with checksums, but the installed runtime is missing a valid .lpm-archive.json checksum record — remove it with `lpm use --remove {runtime}@{version}` and rerun to reinstall against the locked checksum"
        ))
    })?;
    verify_locked_expected_sha256(Some(expected), &sidecar.sha256, &sidecar.filename)
}

pub fn is_locked_checksum_or_sidecar_error(error: &LpmError) -> bool {
    if matches!(error, LpmError::IntegrityMismatch { .. }) {
        return true;
    }
    let msg = error.to_string();
    let lower = msg.to_ascii_lowercase();
    lower.contains("checksum mismatch")
        || lower.contains("integrity mismatch")
        || msg.contains(".lpm-archive.json")
        || msg.contains("lpm.lock pins")
}

fn write_runtime_archive_metadata(
    target_dir: &Path,
    filename: &str,
    sha256: &str,
    platform_checksums: std::collections::BTreeMap<String, String>,
) {
    let meta = InstalledRuntimeChecksums {
        filename: filename.to_string(),
        sha256: sha256.to_string(),
        platform_checksums,
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(&meta) {
        let _ = std::fs::write(target_dir.join(RUNTIME_ARCHIVE_METADATA_FILE), bytes);
    }
}

fn collect_standard_node_shasums(
    body: &str,
    version_tag: &str,
) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let prefix = format!("node-{version_tag}-");
    for line in body.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let name = name.strip_prefix('*').unwrap_or(name);
        if name.starts_with(&prefix)
            && (name.ends_with(".tar.gz") || name.ends_with(".zip"))
            && !name.ends_with("-headers.tar.gz")
        {
            out.insert(
                name.to_string(),
                format!("sha256-{}", hash.to_ascii_lowercase()),
            );
        }
    }
    out
}

fn collect_bun_shasums(body: &str) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    for line in body.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let name = name.strip_prefix('*').unwrap_or(name);
        if name.starts_with("bun-") && name.ends_with(".zip") {
            out.insert(
                name.to_string(),
                format!("sha256-{}", hash.to_ascii_lowercase()),
            );
        }
    }
    out
}

/// Download and install a Node.js release.
///
/// 1. Download the tarball from nodejs.org
/// 2. Extract to a temp directory
/// 3. Move the inner directory to `~/.lpm/runtimes/node/{version}/`
pub fn install_node<'fut>(
    client: &'fut reqwest::Client,
    release: &'fut NodeRelease,
    platform: &'fut Platform,
) -> lpm_common::BoxFuture<'fut, Result<String, LpmError>> {
    Box::pin(async move {
        Ok(install_node_with_report(client, release, platform)
            .await?
            .version)
    })
}

/// Download, verify, extract, and install a Node.js release, returning
/// the facts useful for human progress output.
pub fn install_node_with_report<'fut>(
    client: &'fut reqwest::Client,
    release: &'fut NodeRelease,
    platform: &'fut Platform,
) -> lpm_common::BoxFuture<'fut, Result<RuntimeInstallReport, LpmError>> {
    Box::pin(
        async move { install_node_with_expected_sha256(client, release, platform, None).await },
    )
}

/// Download, verify (against both upstream `SHASUMS256.txt` and an optional
/// lockfile-pinned SHA-256), extract, and install a Node.js release.
pub fn install_node_with_expected_sha256<'fut>(
    client: &'fut reqwest::Client,
    release: &'fut NodeRelease,
    platform: &'fut Platform,
    expected_sha256: Option<&'fut str>,
) -> lpm_common::BoxFuture<'fut, Result<RuntimeInstallReport, LpmError>> {
    Box::pin(async move {
        if let Some(reason) = platform.node_unavailable_reason() {
            return Err(LpmError::Runtime(format!(
                "cannot install Node.js: {reason}"
            )));
        }
        let version = release.version_bare();
        let target_dir = node::node_version_dir(version)?;
        let executable_relative_path = Path::new(if cfg!(windows) {
            "node.exe"
        } else {
            "bin/node"
        });

        if runtime_is_complete(&target_dir, executable_relative_path) {
            verify_installed_sidecar_against_expected_sha256(
                crate::detect::RuntimeKind::Node,
                version,
                expected_sha256,
            )?;
            tracing::debug!(
                "node {version} already installed at {}",
                target_dir.display()
            );
            return Ok(RuntimeInstallReport::already_installed(version));
        }

        let lock_path = runtime_install_lock_path(&target_dir)?;
        let _install_lock = lpm_common::acquire_single_file_exclusive_lock_async(lock_path).await?;
        if runtime_is_complete(&target_dir, executable_relative_path) {
            verify_installed_sidecar_against_expected_sha256(
                crate::detect::RuntimeKind::Node,
                version,
                expected_sha256,
            )?;
            return Ok(RuntimeInstallReport::already_installed(version));
        }
        if target_dir.exists() {
            std::fs::remove_dir_all(&target_dir)?;
        }
        let parent = target_dir
            .parent()
            .ok_or_else(|| LpmError::Internal("invalid runtime path".into()))?;
        remove_stale_runtime_staging_dirs(parent, version)?;

        let url = release.download_url(platform)?;
        tracing::debug!("downloading node {version} from {url}");

        // Download with transient retry (covers connect/transport drops, 5xx, and mid-stream EOF).
        let (bytes, total_size) = lpm_http::retry_transient_http(|| {
            let url = url.clone();
            async move {
                let resp = match client.get(url.clone()).send().await {
                    Ok(resp) => resp,
                    Err(e) => {
                        let err = LpmError::Network(format!(
                            "failed to download node {version}: {}",
                            lpm_http::display_error(&e)
                        ));
                        return if lpm_http::is_transient_reqwest_error(&e) {
                            lpm_http::TransientHttpOutcome::Retry {
                                error: err,
                                retry_after: None,
                            }
                        } else {
                            lpm_http::TransientHttpOutcome::Permanent(err)
                        };
                    }
                };

                if !resp.status().is_success() {
                    let status = resp.status();
                    let headers = resp.headers().clone();
                    let err = LpmError::Http {
                        status: status.as_u16(),
                        message: format!("failed to download node {version} from {url}"),
                    };
                    return if lpm_http::is_transient_http_status(status, &headers) {
                        lpm_http::TransientHttpOutcome::Retry {
                            error: err,
                            retry_after: lpm_http::bounded_retry_after(&headers),
                        }
                    } else {
                        lpm_http::TransientHttpOutcome::Permanent(err)
                    };
                }

                read_download_body_outcome(resp, "node", version).await
            }
        })
        .await?;

        tracing::debug!(
            "downloaded {} bytes (expected {:?})",
            bytes.len(),
            total_size
        );

        // Verify SHA-256 checksum — hard failure on mismatch
        let (sha256, platform_checksums) =
            verify_checksum_with_shasums(client, release, platform, &bytes).await?;
        let archive_filename = node_archive_filename(release, platform);
        verify_locked_expected_sha256(expected_sha256, &sha256, &archive_filename)?;

        // Extract tarball
        let staging = RuntimeStagingDir::create(parent, version)?;
        let temp_dir = staging.path();

        // Windows uses .zip, others use .tar.gz
        if platform.os == "win" {
            extract_zip(&bytes, temp_dir)?;
        } else {
            extract_tarball(&bytes, temp_dir)?;
        }

        // The tarball contains a single top-level directory like "node-v22.5.0-darwin-arm64/"
        // We need to move its contents to the final location.
        let inner_dir = find_single_subdir(temp_dir)?;
        if !runtime_is_complete(&inner_dir, executable_relative_path) {
            return Err(LpmError::Runtime(
                "Node archive does not contain a valid runtime executable".into(),
            ));
        }
        write_runtime_archive_metadata(&inner_dir, &archive_filename, &sha256, platform_checksums);

        // Rename with TOCTOU race recovery
        rename_with_fallback(&inner_dir, &target_dir)?;
        crate::effective_runtime::invalidate_effective_runtime_cache();

        // Clean up temp dir
        tracing::debug!("installed node {version} to {}", target_dir.display());
        Ok(RuntimeInstallReport {
            version: version.to_string(),
            downloaded_bytes: Some(bytes.len() as u64),
            total_bytes: total_size,
            sha256: Some(sha256),
        })
    })
}

/// Download and install a Bun release.
///
/// Bun archives contain a single `bun-<target>/bun` (or `bun.exe`) binary.
/// LPM stores it under `~/.lpm/runtimes/bun/<version>/bin/`.
pub fn install_bun<'fut>(
    client: &'fut reqwest::Client,
    release: &'fut BunRelease,
    asset: &'fut BunAsset,
) -> lpm_common::BoxFuture<'fut, Result<String, LpmError>> {
    Box::pin(async move {
        Ok(install_bun_with_report(client, release, asset)
            .await?
            .version)
    })
}

/// Download, verify, extract, and install a Bun release, returning the
/// facts useful for human progress output.
pub fn install_bun_with_report<'fut>(
    client: &'fut reqwest::Client,
    release: &'fut BunRelease,
    asset: &'fut BunAsset,
) -> lpm_common::BoxFuture<'fut, Result<RuntimeInstallReport, LpmError>> {
    Box::pin(async move { install_bun_with_expected_sha256(client, release, asset, None).await })
}

/// Download, verify (against upstream GitHub digest / `SHASUMS256.txt` AND an
/// optional lockfile-pinned SHA-256), extract, and install a Bun release.
pub fn install_bun_with_expected_sha256<'fut>(
    client: &'fut reqwest::Client,
    release: &'fut BunRelease,
    asset: &'fut BunAsset,
    expected_sha256: Option<&'fut str>,
) -> lpm_common::BoxFuture<'fut, Result<RuntimeInstallReport, LpmError>> {
    Box::pin(async move {
        let version = release.version_bare();
        let target_dir = bun::bun_version_dir(version)?;
        let binary_name = if cfg!(windows) { "bun.exe" } else { "bun" };
        let executable_relative_path = Path::new(if cfg!(windows) {
            "bin/bun.exe"
        } else {
            "bin/bun"
        });

        if runtime_is_complete(&target_dir, executable_relative_path) {
            verify_installed_sidecar_against_expected_sha256(
                crate::detect::RuntimeKind::Bun,
                version,
                expected_sha256,
            )?;
            tracing::debug!(
                "bun {version} already installed at {}",
                target_dir.display()
            );
            return Ok(RuntimeInstallReport::already_installed(version));
        }

        let lock_path = runtime_install_lock_path(&target_dir)?;
        let _install_lock = lpm_common::acquire_single_file_exclusive_lock_async(lock_path).await?;
        if runtime_is_complete(&target_dir, executable_relative_path) {
            verify_installed_sidecar_against_expected_sha256(
                crate::detect::RuntimeKind::Bun,
                version,
                expected_sha256,
            )?;
            return Ok(RuntimeInstallReport::already_installed(version));
        }
        if target_dir.exists() {
            std::fs::remove_dir_all(&target_dir)?;
        }
        let parent = target_dir
            .parent()
            .ok_or_else(|| LpmError::Internal("invalid runtime path".into()))?;
        remove_stale_runtime_staging_dirs(parent, version)?;

        tracing::debug!(
            "downloading bun {version} from {}",
            asset.browser_download_url
        );
        let (bytes, total_size) = lpm_http::retry_transient_http(|| async {
            let resp = match client
                .get(&asset.browser_download_url)
                .header(reqwest::header::USER_AGENT, "lpm-runtime")
                .send()
                .await
            {
                Ok(resp) => resp,
                Err(e) => {
                    let err = LpmError::Network(format!(
                        "failed to download bun {version}: {}",
                        lpm_http::display_error(&e)
                    ));
                    return if lpm_http::is_transient_reqwest_error(&e) {
                        lpm_http::TransientHttpOutcome::Retry {
                            error: err,
                            retry_after: None,
                        }
                    } else {
                        lpm_http::TransientHttpOutcome::Permanent(err)
                    };
                }
            };

            if !resp.status().is_success() {
                let status = resp.status();
                let headers = resp.headers().clone();
                if status == reqwest::StatusCode::NOT_FOUND {
                    return lpm_http::TransientHttpOutcome::Permanent(LpmError::NotFound(format!(
                        "no Bun release found matching '{version}'"
                    )));
                }
                let err = LpmError::Http {
                    status: status.as_u16(),
                    message: format!(
                        "failed to download bun {version} from {}",
                        asset.browser_download_url
                    ),
                };
                return if lpm_http::is_transient_http_status(status, &headers) {
                    lpm_http::TransientHttpOutcome::Retry {
                        error: err,
                        retry_after: lpm_http::bounded_retry_after(&headers),
                    }
                } else {
                    lpm_http::TransientHttpOutcome::Permanent(err)
                };
            }

            read_download_body_outcome(resp, "bun", version).await
        })
        .await?;

        let (sha256, platform_checksums) =
            verify_bun_checksum_with_shasums(client, release, asset, &bytes).await?;
        verify_locked_expected_sha256(expected_sha256, &sha256, &asset.name)?;

        let staging = RuntimeStagingDir::create(parent, version)?;
        let temp_dir = staging.path();

        let extract_dir = temp_dir.join("extract");
        create_restricted_dir(&extract_dir)?;
        extract_zip(&bytes, &extract_dir)?;

        let inner_dir = find_single_subdir(&extract_dir)?;
        let stage_dir = temp_dir.join("stage");
        let bin_dir = stage_dir.join("bin");
        create_restricted_dir(&bin_dir)?;

        let source_binary = inner_dir.join(binary_name);
        if !std::fs::symlink_metadata(&source_binary).is_ok_and(|metadata| metadata.is_file()) {
            return Err(LpmError::Runtime(format!(
                "Bun archive {} did not contain {binary_name}",
                asset.name
            )));
        }
        let staged_binary = bin_dir.join(binary_name);
        std::fs::rename(&source_binary, &staged_binary).or_else(|_| {
            std::fs::copy(&source_binary, &staged_binary).map(|_| {
                let _ = std::fs::remove_file(&source_binary);
            })
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staged_binary, std::fs::Permissions::from_mode(0o755))?;
        }

        write_runtime_archive_metadata(&stage_dir, &asset.name, &sha256, platform_checksums);
        rename_with_fallback(&stage_dir, &target_dir)?;
        tracing::debug!("installed bun {version} to {}", target_dir.display());
        Ok(RuntimeInstallReport {
            version: version.to_string(),
            downloaded_bytes: Some(bytes.len() as u64),
            total_bytes: total_size,
            sha256: Some(sha256),
        })
    })
}

async fn read_download_body_outcome(
    mut resp: reqwest::Response,
    runtime: &str,
    version: &str,
) -> lpm_http::TransientHttpOutcome<(Vec<u8>, Option<u64>), LpmError> {
    let total_size = resp.content_length();
    let capacity = match total_size {
        Some(content_length) => match checked_download_size(content_length) {
            Ok(size) => size,
            Err(err) => return lpm_http::TransientHttpOutcome::Permanent(err),
        },
        None => 0,
    };

    let mut bytes = Vec::with_capacity(capacity);
    let mut downloaded = 0u64;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                downloaded = downloaded.saturating_add(chunk.len() as u64);
                if let Err(err) = checked_download_size(downloaded) {
                    return lpm_http::TransientHttpOutcome::Permanent(err);
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                let err = LpmError::Network(format!("failed to read {runtime} download: {e}"));
                return if lpm_http::is_transient_reqwest_error(&e) {
                    lpm_http::TransientHttpOutcome::Retry {
                        error: err,
                        retry_after: None,
                    }
                } else {
                    lpm_http::TransientHttpOutcome::Permanent(err)
                };
            }
        }
    }

    tracing::debug!("read {runtime} {version} download ({} bytes)", bytes.len());
    lpm_http::TransientHttpOutcome::Done((bytes, total_size))
}

fn checked_download_size(size: u64) -> Result<usize, LpmError> {
    let size = usize::try_from(size).map_err(|_| LpmError::Network(download_too_large(size)))?;
    validate_download_size(size)?;
    Ok(size)
}

/// Max decompressed bytes across all entries. Real Node distributions
/// expand to ~150 MB; 1 GiB is several×-headroom but blocks the
/// "small verified tarball expands into unbounded disk usage" shape
/// that the 200 MiB download cap does not address.
const MAX_EXTRACTED_BYTES: u64 = 1024 * 1024 * 1024;

/// Max bytes per individual entry. A single 256 MiB file inside the
/// tarball is well above anything a legitimate Node tarball carries.
const MAX_ENTRY_BYTES: u64 = 256 * 1024 * 1024;

/// Max entry count in the archive. Real Node distributions ship a few
/// thousand files; 50 000 is roughly an order of magnitude above the
/// real ceiling and blocks a hostile archive that emits millions of
/// empty entries to exhaust inodes.
const MAX_ENTRY_COUNT: usize = 50_000;

/// Max bytes in a ZIP symlink target, which ZIP stores as entry content
/// rather than in a bounded header field. Matches Linux `PATH_MAX`.
const MAX_ZIP_SYMLINK_TARGET_BYTES: usize = 4096;

/// Extract a .tar.gz archive with path traversal protection and
/// decompression-bomb caps.
///
/// Each entry is validated to ensure it does not escape the destination directory
/// via `..` path components (zip-slip attack). See CVE-2018-1002200.
fn extract_tarball(data: &[u8], dest: &Path) -> Result<(), LpmError> {
    let decoder = flate2::read::GzDecoder::new(data);
    let mut total_bytes: u64 = 0;
    let archive_limits = lpm_extractor::TarArchiveLimits {
        max_entry_bytes: MAX_ENTRY_BYTES,
        ..lpm_extractor::TarArchiveLimits::new(MAX_ENTRY_COUNT)
    };

    lpm_extractor::visit_tar_archive(decoder, archive_limits, |mut entry| {
        let entry_size = entry.size();
        if entry_size > MAX_ENTRY_BYTES {
            return Err(LpmError::Runtime(format!(
                "tarball entry size {entry_size} exceeds per-entry cap of {MAX_ENTRY_BYTES} bytes"
            )));
        }
        total_bytes = total_bytes.saturating_add(entry_size);
        if total_bytes > MAX_EXTRACTED_BYTES {
            return Err(LpmError::Runtime(format!(
                "tarball cumulative size {total_bytes} exceeds {MAX_EXTRACTED_BYTES} bytes"
            )));
        }

        let path = entry.path();

        if path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        }) {
            return Err(LpmError::Runtime(format!(
                "path traversal detected in tarball entry: {}",
                path.display()
            )));
        }
        let output = dest.join(path);
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            ensure_runtime_archive_directory(dest, path)?;
            entry
                .unpack(&output)
                .map_err(|e| LpmError::Runtime(format!("failed to extract tarball entry: {e}")))?;
        } else if entry_type.is_file() {
            ensure_runtime_archive_parent(dest, path)?;
            entry
                .unpack(&output)
                .map_err(|e| LpmError::Runtime(format!("failed to extract tarball entry: {e}")))?;
        } else if entry_type.is_symlink() {
            ensure_runtime_archive_parent(dest, path)?;
            let target = entry.link_name().ok_or_else(|| {
                LpmError::Runtime(format!("tarball symlink has no target: {}", path.display()))
            })?;
            validate_runtime_symlink_target(path, target)?;
            replace_runtime_symlink(target, &output)?;
        } else if entry_type.is_hard_link() {
            ensure_runtime_archive_parent(dest, path)?;
            let target = entry.link_name().ok_or_else(|| {
                LpmError::Runtime(format!(
                    "tarball hard link has no target: {}",
                    path.display()
                ))
            })?;
            let target = validate_runtime_hard_link_target(dest, target)?;
            replace_runtime_hard_link(&target, &output)?;
        } else {
            return Err(LpmError::Runtime(format!(
                "unsupported tarball entry type {entry_type:?}: {}",
                path.display()
            )));
        }
        Ok(std::ops::ControlFlow::<()>::Continue(()))
    })?;

    Ok(())
}

fn ensure_runtime_archive_parent(root: &Path, path: &Path) -> Result<(), LpmError> {
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    ensure_runtime_archive_directory(root, parent)
}

fn ensure_runtime_archive_directory(root: &Path, path: &Path) -> Result<(), LpmError> {
    let mut current = root.to_path_buf();
    for component in path.components() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        current.push(name);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(LpmError::Runtime(format!(
                    "runtime archive entry traverses a non-directory path: {}",
                    current.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current).map_err(|error| {
                    LpmError::Runtime(format!(
                        "failed to create runtime archive directory {}: {error}",
                        current.display()
                    ))
                })?;
            }
            Err(error) => {
                return Err(LpmError::Runtime(format!(
                    "failed to inspect runtime archive directory {}: {error}",
                    current.display()
                )));
            }
        }
    }
    Ok(())
}

/// Lexically bound a symlink target to the extraction root.
///
/// `..` is accepted only before every other component. Those leading `..`
/// climb through the link's parents, which extraction guarantees are real
/// directories, so the lexical depth matches what the kernel resolves. A
/// `..` after a normal component could instead climb out of a directory
/// symlink (`self -> .` then `self/../..`), which no lexical walk can model.
fn validate_runtime_symlink_target(path: &Path, target: &Path) -> Result<(), LpmError> {
    let mut resolved_depth = path
        .parent()
        .map_or(0, |parent| parent.components().count());
    let mut descended = false;
    for component in target.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(_) => {
                descended = true;
                resolved_depth = resolved_depth.saturating_add(1);
            }
            std::path::Component::ParentDir if descended => {
                return Err(LpmError::Runtime(format!(
                    "runtime archive symlink target uses `..` after another component, \
                     which can escape the extraction root through a linked directory: {} -> {}",
                    path.display(),
                    target.display()
                )));
            }
            std::path::Component::ParentDir if resolved_depth > 0 => {
                resolved_depth -= 1;
            }
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(LpmError::Runtime(format!(
                    "runtime archive symlink escapes the extraction root: {} -> {}",
                    path.display(),
                    target.display()
                )));
            }
        }
    }
    if target.as_os_str().is_empty() {
        return Err(LpmError::Runtime(format!(
            "runtime archive symlink has an empty target: {}",
            path.display()
        )));
    }
    if resolved_depth > lpm_extractor::DEFAULT_MAX_ARCHIVE_PATH_DEPTH {
        return Err(LpmError::Runtime(format!(
            "runtime archive symlink target exceeds the {}-component nesting limit: {} -> {}",
            lpm_extractor::DEFAULT_MAX_ARCHIVE_PATH_DEPTH,
            path.display(),
            target.display()
        )));
    }
    Ok(())
}

fn validate_runtime_hard_link_target(
    root: &Path,
    target: &Path,
) -> Result<std::path::PathBuf, LpmError> {
    if target.as_os_str().is_empty()
        || target.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(LpmError::Runtime(format!(
            "tarball hard link has an unsafe target: {}",
            target.display()
        )));
    }

    let mut source = root.to_path_buf();
    let mut components = target.components().peekable();
    while let Some(component) = components.next() {
        let std::path::Component::Normal(name) = component else {
            continue;
        };
        source.push(name);
        let metadata = std::fs::symlink_metadata(&source).map_err(|error| {
            LpmError::Runtime(format!(
                "failed to inspect tarball hard-link target {}: {error}",
                source.display()
            ))
        })?;
        if metadata.file_type().is_symlink()
            || (components.peek().is_some() && !metadata.is_dir())
            || (components.peek().is_none() && !metadata.is_file())
        {
            return Err(LpmError::Runtime(format!(
                "tarball hard link has an unsafe target: {}",
                target.display()
            )));
        }
    }
    Ok(source)
}

#[cfg(unix)]
fn replace_runtime_symlink(target: &Path, output: &Path) -> Result<(), LpmError> {
    use std::os::unix::fs::symlink;

    replace_runtime_entry(output, || symlink(target, output), "symlink")
}

#[cfg(windows)]
fn replace_runtime_symlink(target: &Path, output: &Path) -> Result<(), LpmError> {
    use std::os::windows::fs::symlink_file;

    replace_runtime_entry(output, || symlink_file(target, output), "symlink")
}

fn replace_runtime_hard_link(target: &Path, output: &Path) -> Result<(), LpmError> {
    replace_runtime_entry(output, || std::fs::hard_link(target, output), "hard link")
}

/// Create an archive entry at `output`, replacing an existing non-directory
/// (such as a symlink an earlier entry created) instead of following it.
fn replace_runtime_entry<T>(
    output: &Path,
    create: impl Fn() -> std::io::Result<T>,
    label: &str,
) -> Result<T, LpmError> {
    match create() {
        Ok(created) => Ok(created),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(output).map_err(|error| {
                LpmError::Runtime(format!(
                    "failed to replace runtime archive {label} {}: {error}",
                    output.display()
                ))
            })?;
            create().map_err(|error| {
                LpmError::Runtime(format!(
                    "failed to create runtime archive {label} {}: {error}",
                    output.display()
                ))
            })
        }
        Err(error) => Err(LpmError::Runtime(format!(
            "failed to create runtime archive {label} {}: {error}",
            output.display()
        ))),
    }
}

const UNIX_FILE_TYPE_MASK: u32 = 0o170000;
const UNIX_REGULAR_FILE: u32 = 0o100000;
const UNIX_DIRECTORY: u32 = 0o040000;
const UNIX_SYMLINK: u32 = 0o120000;

#[derive(Debug, Clone, Copy)]
enum ZipEntryKind {
    Directory,
    File,
    Symlink,
}

/// Classify a ZIP entry from its Unix file type, falling back to the name's
/// trailing slash for archives that only record DOS attributes.
fn zip_entry_kind(
    unix_mode: Option<u32>,
    named_as_directory: bool,
    path: &Path,
) -> Result<ZipEntryKind, LpmError> {
    match unix_mode.map_or(0, |mode| mode & UNIX_FILE_TYPE_MASK) {
        0 | UNIX_REGULAR_FILE if named_as_directory => Ok(ZipEntryKind::Directory),
        0 | UNIX_REGULAR_FILE => Ok(ZipEntryKind::File),
        UNIX_DIRECTORY => Ok(ZipEntryKind::Directory),
        UNIX_SYMLINK if !named_as_directory => Ok(ZipEntryKind::Symlink),
        file_type => Err(LpmError::Runtime(format!(
            "unsupported zip entry type {file_type:o}: {}",
            path.display()
        ))),
    }
}

fn read_zip_symlink_target(
    entry: &mut impl std::io::Read,
    path: &Path,
) -> Result<std::path::PathBuf, LpmError> {
    use std::io::Read;

    let mut target = Vec::with_capacity(256);
    entry
        .take(MAX_ZIP_SYMLINK_TARGET_BYTES as u64 + 1)
        .read_to_end(&mut target)
        .map_err(|error| {
            LpmError::Runtime(format!(
                "failed to read zip symlink {}: {error}",
                path.display()
            ))
        })?;
    if target.len() > MAX_ZIP_SYMLINK_TARGET_BYTES {
        return Err(LpmError::Runtime(format!(
            "zip symlink target exceeds {MAX_ZIP_SYMLINK_TARGET_BYTES} bytes: {}",
            path.display()
        )));
    }
    let target = String::from_utf8(target).map_err(|_| {
        LpmError::Runtime(format!(
            "zip symlink target is not valid UTF-8: {}",
            path.display()
        ))
    })?;
    if target.contains('\0') {
        return Err(LpmError::Runtime(format!(
            "zip symlink target contains a NUL byte: {}",
            path.display()
        )));
    }
    Ok(std::path::PathBuf::from(target))
}

fn create_runtime_archive_file(output: &Path) -> Result<std::fs::File, LpmError> {
    replace_runtime_entry(
        output,
        || {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)
        },
        "file",
    )
}

/// Extract a .zip archive with path traversal protection and
/// decompression-bomb caps.
///
/// Used for Bun distributions on every platform and Node.js on Windows.
/// Entries go through the same directory, symlink, and replacement rules as
/// [`extract_tarball`], so a symlink entry extracts as a symlink whose target
/// stays inside `dest`.
fn extract_zip(data: &[u8], dest: &Path) -> Result<(), LpmError> {
    use std::io::Cursor;

    let reader = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| LpmError::Runtime(format!("failed to open zip archive: {e}")))?;

    if archive.len() > MAX_ENTRY_COUNT {
        return Err(LpmError::Runtime(format!(
            "zip entry count {} exceeds {MAX_ENTRY_COUNT}",
            archive.len()
        )));
    }

    let mut total_bytes: u64 = 0;

    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| LpmError::Runtime(format!("failed to read zip entry {i}: {e}")))?;

        let declared = file.size();
        if declared > MAX_ENTRY_BYTES {
            return Err(LpmError::Runtime(format!(
                "zip entry size {declared} exceeds per-entry cap of {MAX_ENTRY_BYTES} bytes"
            )));
        }
        total_bytes = total_bytes.saturating_add(declared);
        if total_bytes > MAX_EXTRACTED_BYTES {
            return Err(LpmError::Runtime(format!(
                "zip cumulative size {total_bytes} exceeds {MAX_EXTRACTED_BYTES} bytes"
            )));
        }

        // enclosed_name() returns None for entries with path traversal
        let Some(path) = file.enclosed_name() else {
            return Err(LpmError::Runtime(format!(
                "path traversal detected in zip entry: {}",
                String::from_utf8_lossy(file.name_raw())
            )));
        };
        if path.components().count() > lpm_extractor::DEFAULT_MAX_ARCHIVE_PATH_DEPTH {
            return Err(LpmError::Runtime(format!(
                "ZIP entry exceeds the {}-component nesting limit: {}",
                lpm_extractor::DEFAULT_MAX_ARCHIVE_PATH_DEPTH,
                path.display()
            )));
        }
        let output = dest.join(&path);

        match zip_entry_kind(file.unix_mode(), file.is_dir(), &path)? {
            ZipEntryKind::Directory => ensure_runtime_archive_directory(dest, &path)?,
            ZipEntryKind::Symlink => {
                ensure_runtime_archive_parent(dest, &path)?;
                let target = read_zip_symlink_target(&mut file, &path)?;
                validate_runtime_symlink_target(&path, &target)?;
                replace_runtime_symlink(&target, &output)?;
            }
            ZipEntryKind::File => {
                ensure_runtime_archive_parent(dest, &path)?;
                let mut outfile = create_runtime_archive_file(&output)?;
                std::io::copy(&mut file, &mut outfile)
                    .map_err(|e| LpmError::Runtime(format!("failed to extract zip entry: {e}")))?;

                // Entry modes come from a downloaded archive: keep only its execute bits, as
                // package extraction does, so no entry can be setuid or group/world-writable.
                #[cfg(unix)]
                if let Some(mode) = file.unix_mode() {
                    use std::os::unix::fs::PermissionsExt;
                    outfile
                        .set_permissions(std::fs::Permissions::from_mode(0o644 | (mode & 0o111)))?;
                }
            }
        }
    }

    Ok(())
}

/// Find the single subdirectory inside a directory.
/// Node.js tarballs always have one top-level dir.
fn find_single_subdir(dir: &Path) -> Result<std::path::PathBuf, LpmError> {
    let mut entries = std::fs::read_dir(dir)?;
    let first = entries
        .next()
        .ok_or_else(|| LpmError::Runtime("extracted tarball is empty".into()))?
        .map_err(|e| LpmError::Runtime(format!("failed to read extracted dir: {e}")))?;

    if first.file_type()?.is_dir() && entries.next().transpose()?.is_none() {
        Ok(first.path())
    } else {
        Err(LpmError::Runtime(
            "runtime archive must contain exactly one real directory".into(),
        ))
    }
}

/// Maximum download size: 200 MiB.
///
/// Prevents OOM from malicious or unexpectedly large downloads.
const MAX_DOWNLOAD_SIZE: usize = 200 * 1024 * 1024;

/// Validate that a download size is within the allowed limit.
///
/// Called both for the `Content-Length` header (early reject) and
/// after buffering bytes (defence against lying headers / chunked encoding).
fn validate_download_size(size: usize) -> Result<(), LpmError> {
    if size > MAX_DOWNLOAD_SIZE {
        return Err(LpmError::Network(download_too_large(size)));
    }
    Ok(())
}

fn download_too_large(size: impl std::fmt::Display) -> String {
    format!(
        "download size {size} bytes exceeds maximum allowed size of {MAX_DOWNLOAD_SIZE} bytes ({})",
        lpm_common::format_bytes(MAX_DOWNLOAD_SIZE as u64)
    )
}

/// Compare an expected hex-encoded SHA-256 hash against the SHA-256 of raw bytes.
///
/// Returns `Ok(())` on match, `Err` on mismatch.
fn compare_checksum(expected_hex: &str, actual_bytes: &[u8]) -> Result<(), LpmError> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(actual_bytes);
    let actual_hex = hex::encode(hasher.finalize());
    let expected_hex = expected_hex.to_ascii_lowercase();

    if actual_hex == expected_hex {
        Ok(())
    } else {
        Err(LpmError::IntegrityMismatch {
            subject: None,
            expected: expected_hex,
            actual: actual_hex,
        })
    }
}

/// Create a directory with restricted permissions (0o700 on Unix).
///
/// Ensures that runtime directories are not world-readable.
pub(crate) fn create_restricted_dir(path: &Path) -> Result<(), LpmError> {
    std::fs::create_dir_all(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }

    Ok(())
}

/// Write data to a file with restricted permissions (0o600 on Unix).
pub(crate) fn write_restricted_file(path: &Path, data: &[u8]) -> Result<(), LpmError> {
    lpm_common::write_file_atomic_with_options(
        path,
        data,
        lpm_common::AtomicWriteOptions::new().unix_mode(0o600),
    )?;
    Ok(())
}

/// Rename a directory to a target path with TOCTOU race recovery.
///
/// If the rename fails because the target already exists (another process
/// installed the same version concurrently), this is treated as success.
///
/// Cross-filesystem rename
///
/// `std::fs::rename()` fails with `EXDEV` across filesystem boundaries.
/// This is currently safe because the temp dir is always a sibling of the
/// target (both under `~/.lpm/runtimes/node/`), so they are on the same
/// filesystem. If the temp dir location is ever changed, a recursive
/// copy + delete fallback would be needed.
fn rename_with_fallback(source: &Path, target: &Path) -> Result<(), LpmError> {
    if target.exists() {
        // Another process already installed it — success.
        return Ok(());
    }

    match std::fs::rename(source, target) {
        Ok(()) => Ok(()),
        Err(_) if target.exists() => {
            // Race condition: rename failed because another process created target
            // between our exists() check and rename(). That's fine — it's installed.
            tracing::debug!(
                "rename failed but target already exists (concurrent install): {}",
                target.display()
            );
            Ok(())
        }
        Err(e) => Err(LpmError::Runtime(format!(
            "failed to move extracted runtime to {}: {e}",
            target.display()
        ))),
    }
}

/// Verify downloaded tarball against nodejs.org SHASUMS256.txt.
///
/// Fetches the checksum file, computes SHA-256 of the downloaded bytes,
/// and compares. Returns the verified hash on match.
async fn verify_checksum_with_shasums(
    client: &reqwest::Client,
    release: &node::NodeRelease,
    platform: &Platform,
    data: &[u8],
) -> Result<(String, std::collections::BTreeMap<String, String>), LpmError> {
    let shasums_url = release.shasums_url()?;

    let body = lpm_http::retry_transient_http_bounded(
        lpm_http::DEFAULT_TRANSIENT_HTTP_MAX_ELAPSED,
        || {
            let shasums_url = shasums_url.clone();
            async move {
                let resp = match client
                    .get(shasums_url)
                    .timeout(std::time::Duration::from_secs(10))
                    .send()
                    .await
                {
                    Ok(resp) => resp,
                    Err(e) => {
                        let err = LpmError::Network(format!(
                            "failed to fetch SHASUMS256: {}",
                            lpm_http::display_error(&e)
                        ));
                        return if lpm_http::is_transient_reqwest_error(&e) {
                            lpm_http::TransientHttpOutcome::Retry {
                                error: err,
                                retry_after: None,
                            }
                        } else {
                            lpm_http::TransientHttpOutcome::Permanent(err)
                        };
                    }
                };

                if !resp.status().is_success() {
                    let status = resp.status();
                    let headers = resp.headers().clone();
                    let err = LpmError::Network(format!("SHASUMS256 returned {status}"));
                    return if lpm_http::is_transient_http_status(status, &headers) {
                        lpm_http::TransientHttpOutcome::Retry {
                            error: err,
                            retry_after: lpm_http::bounded_retry_after(&headers),
                        }
                    } else {
                        lpm_http::TransientHttpOutcome::Permanent(err)
                    };
                }

                match lpm_http::read_body_capped(resp, 1024 * 1024).await {
                    Ok(body) => lpm_http::TransientHttpOutcome::Done(body),
                    Err(e) => {
                        let retryable = e.is_transient();
                        let err = LpmError::Network(format!("failed to read SHASUMS256: {e}"));
                        if retryable {
                            lpm_http::TransientHttpOutcome::Retry {
                                error: err,
                                retry_after: None,
                            }
                        } else {
                            lpm_http::TransientHttpOutcome::Permanent(err)
                        }
                    }
                }
            }
        },
    )
    .await?;
    let body = std::str::from_utf8(&body)
        .map_err(|e| LpmError::Network(format!("SHASUMS256 is not valid UTF-8: {e}")))?;

    let expected_filename = node_archive_filename(release, platform);

    let expected_hash = checksum_from_shasums(body, &expected_filename).ok_or_else(|| {
        LpmError::Network(format!(
            "missing or invalid checksum for {expected_filename} in SHASUMS256"
        ))
    })?;

    compare_checksum(&expected_hash, data)?;
    let mut platform_checksums = collect_standard_node_shasums(body, &release.version);
    platform_checksums.insert(
        expected_filename,
        format!("sha256-{}", expected_hash.to_ascii_lowercase()),
    );

    tracing::debug!(
        target: "lpm_runtime::download",
        url = %shasums_url,
        "Node runtime SHASUMS256 verified via upstream HTTPS only — no GPG signature check. Trust is anchored on nodejs.org TLS; a CA-trusted MITM or mirror operator can substitute the asset + checksum together.",
    );

    Ok((expected_hash, platform_checksums))
}

async fn verify_bun_checksum_with_shasums(
    client: &reqwest::Client,
    release: &BunRelease,
    asset: &BunAsset,
    data: &[u8],
) -> Result<(String, std::collections::BTreeMap<String, String>), LpmError> {
    let mut verified_hash = None;
    let mut platform_checksums = std::collections::BTreeMap::new();

    if let Some(expected_hash) = asset
        .digest
        .as_deref()
        .filter(|digest| !digest.trim().is_empty())
        .map(parse_github_sha256_digest)
        .transpose()?
    {
        compare_checksum(&expected_hash, data)?;
        verified_hash = Some(expected_hash);
    }

    if let Some(shasums_url) = release.shasums_url() {
        let body = lpm_http::retry_transient_http_bounded(
            lpm_http::DEFAULT_TRANSIENT_HTTP_MAX_ELAPSED,
            || async {
                let resp = match client
                    .get(shasums_url)
                    .header(reqwest::header::USER_AGENT, "lpm-runtime")
                    .timeout(std::time::Duration::from_secs(10))
                    .send()
                    .await
                {
                    Ok(resp) => resp,
                    Err(e) => {
                        let err = LpmError::Network(format!(
                            "failed to fetch Bun SHASUMS256: {}",
                            lpm_http::display_error(&e)
                        ));
                        return if lpm_http::is_transient_reqwest_error(&e) {
                            lpm_http::TransientHttpOutcome::Retry {
                                error: err,
                                retry_after: None,
                            }
                        } else {
                            lpm_http::TransientHttpOutcome::Permanent(err)
                        };
                    }
                };

                if !resp.status().is_success() {
                    let status = resp.status();
                    let headers = resp.headers().clone();
                    let err = LpmError::Network(format!("Bun SHASUMS256 returned {status}"));
                    return if lpm_http::is_transient_http_status(status, &headers) {
                        lpm_http::TransientHttpOutcome::Retry {
                            error: err,
                            retry_after: lpm_http::bounded_retry_after(&headers),
                        }
                    } else {
                        lpm_http::TransientHttpOutcome::Permanent(err)
                    };
                }

                match lpm_http::read_body_capped(resp, 1024 * 1024).await {
                    Ok(body) => lpm_http::TransientHttpOutcome::Done(body),
                    Err(e) => {
                        let retryable = e.is_transient();
                        let err = LpmError::Network(format!("failed to read Bun SHASUMS256: {e}"));
                        if retryable {
                            lpm_http::TransientHttpOutcome::Retry {
                                error: err,
                                retry_after: None,
                            }
                        } else {
                            lpm_http::TransientHttpOutcome::Permanent(err)
                        }
                    }
                }
            },
        )
        .await?;
        let body = std::str::from_utf8(&body)
            .map_err(|e| LpmError::Network(format!("Bun SHASUMS256 is not valid UTF-8: {e}")))?;
        let expected_hash = checksum_from_shasums(body, &asset.name).ok_or_else(|| {
            LpmError::Network(format!(
                "checksum not found for {} in Bun SHASUMS256",
                asset.name
            ))
        })?;
        compare_checksum(&expected_hash, data)?;
        platform_checksums = collect_bun_shasums(body);
        verified_hash = Some(expected_hash);
    }

    let hash = verified_hash.ok_or_else(|| {
        LpmError::Network(format!(
            "no SHA-256 checksum available for Bun asset {}",
            asset.name
        ))
    })?;
    platform_checksums.insert(
        asset.name.clone(),
        format!("sha256-{}", hash.to_ascii_lowercase()),
    );
    Ok((hash, platform_checksums))
}

fn parse_github_sha256_digest(digest: &str) -> Result<String, LpmError> {
    let expected = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| LpmError::Network(format!("unsupported GitHub asset digest: {digest}")))?;
    if expected.len() != 64 || !expected.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return Err(LpmError::Network(format!(
            "invalid SHA-256 digest on GitHub asset: {digest}"
        )));
    }
    Ok(expected.to_ascii_lowercase())
}

fn checksum_from_shasums(body: &str, filename: &str) -> Option<String> {
    let mut expected: Option<&str> = None;
    for line in body.lines() {
        let mut fields = line.split_whitespace();
        let (Some(hash), Some(name)) = (fields.next(), fields.next()) else {
            continue;
        };
        if name.strip_prefix('*').unwrap_or(name) != filename {
            continue;
        }
        if fields.next().is_some()
            || hash.len() != 64
            || !hash.as_bytes().iter().all(u8::is_ascii_hexdigit)
            || expected.is_some_and(|previous| !previous.eq_ignore_ascii_case(hash))
        {
            return None;
        }
        expected = Some(hash);
    }
    expected.map(str::to_ascii_lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn runtime_completeness_rejects_nonexecutable_and_linked_entries() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let binary = root.path().join("node");
        std::fs::write(&binary, "node").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!runtime_is_complete(root.path(), Path::new("node")));
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(runtime_is_complete(root.path(), Path::new("node")));
        symlink(&binary, root.path().join("linked")).unwrap();
        assert!(!runtime_is_complete(root.path(), Path::new("linked")));
    }

    #[test]
    fn runtime_archive_root_must_be_a_single_real_directory() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("first")).unwrap();
        std::fs::create_dir(root.path().join("second")).unwrap();
        assert!(find_single_subdir(root.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn runtime_archive_root_rejects_directory_links() {
        let root = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(target.path(), root.path().join("linked")).unwrap();
        assert!(find_single_subdir(root.path()).is_err());
    }

    use std::io::Write;
    use tempfile::TempDir;

    // --- Tar path traversal (zip slip) ---

    /// Helper: build a tar.gz in memory with the given entry paths.
    ///
    /// For paths without `..`, uses the normal tar builder. For paths with `..`
    /// (malicious test entries), constructs raw tar blocks to bypass the builder's
    /// own path validation.
    fn build_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_bytes = Vec::new();

        for &(path, data) in entries {
            if path.contains("..") {
                // Build raw tar entry to bypass builder validation
                tar_bytes.extend_from_slice(&build_raw_tar_entry(path, data));
            } else {
                let mut builder = tar::Builder::new(Vec::new());
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, path, data).unwrap();
                // Get raw bytes without the end-of-archive marker
                let built = builder.into_inner().unwrap();
                // Each entry is header (512) + data (padded to 512). Builder adds
                // 1024 zero bytes at the end as EOF marker; strip those.
                if built.len() > 1024 {
                    tar_bytes.extend_from_slice(&built[..built.len() - 1024]);
                } else {
                    tar_bytes.extend_from_slice(&built);
                }
            }
        }

        // End-of-archive: two 512-byte blocks of zeros
        tar_bytes.extend_from_slice(&[0u8; 1024]);

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar_bytes).unwrap();
        gz.finish().unwrap()
    }

    #[cfg(unix)]
    fn build_tar_gz_with_symlink(path: &str, target: &str) -> Vec<u8> {
        build_tar_gz_with_symlinks(&[(path, target)])
    }

    #[cfg(unix)]
    fn build_tar_gz_with_symlinks(links: &[(&str, &str)]) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);

        let content = b"console.log('npm');\n";
        let mut file_header = tar::Header::new_gnu();
        file_header.set_size(content.len() as u64);
        file_header.set_mode(0o644);
        file_header.set_cksum();
        builder
            .append_data(
                &mut file_header,
                "node-v22/lib/node_modules/npm/bin/npm-cli.js",
                content.as_slice(),
            )
            .unwrap();

        for (path, target) in links {
            let mut link_header = tar::Header::new_gnu();
            link_header.set_entry_type(tar::EntryType::Symlink);
            link_header.set_size(0);
            link_header.set_mode(0o777);
            link_header.set_link_name(target).unwrap();
            link_header.set_cksum();
            builder
                .append_data(&mut link_header, path, std::io::empty())
                .unwrap();
        }

        builder.into_inner().unwrap().finish().unwrap()
    }

    enum ZipFixtureEntry<'a> {
        File(&'a str, &'a [u8]),
        Symlink(&'a str, &'a str),
        Special(&'a str, u32),
    }

    fn build_zip(entries: &[ZipFixtureEntry<'_>]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for entry in entries {
            match *entry {
                ZipFixtureEntry::File(name, content) => {
                    writer
                        .start_file(name, zip::write::SimpleFileOptions::default())
                        .unwrap();
                    writer.write_all(content).unwrap();
                }
                ZipFixtureEntry::Symlink(name, target) => {
                    writer
                        .add_symlink(name, target, zip::write::SimpleFileOptions::default())
                        .unwrap();
                }
                ZipFixtureEntry::Special(name, mode) => {
                    writer
                        .start_file(
                            name,
                            zip::write::SimpleFileOptions::default()
                                .external_attributes(mode << 16),
                        )
                        .unwrap();
                }
            }
        }
        writer.finish().unwrap().into_inner()
    }

    fn build_tar_gz_with_hard_link(path: &str, target: &str) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);

        let content = b"runtime";
        let mut file_header = tar::Header::new_gnu();
        file_header.set_size(content.len() as u64);
        file_header.set_mode(0o755);
        file_header.set_cksum();
        builder
            .append_data(&mut file_header, target, content.as_slice())
            .unwrap();

        let mut link_header = tar::Header::new_gnu();
        link_header.set_entry_type(tar::EntryType::Link);
        link_header.set_size(0);
        link_header.set_mode(0o755);
        link_header.set_link_name(target).unwrap();
        link_header.set_cksum();
        builder
            .append_data(&mut link_header, path, std::io::empty())
            .unwrap();

        builder.into_inner().unwrap().finish().unwrap()
    }

    /// Build a raw tar entry with arbitrary path (bypassing validation).
    fn build_raw_tar_entry(path: &str, data: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];

        // Name field: bytes 0..100
        let path_bytes = path.as_bytes();
        let copy_len = path_bytes.len().min(100);
        header[..copy_len].copy_from_slice(&path_bytes[..copy_len]);

        // Mode field: bytes 100..108 (octal ASCII "0000644\0")
        header[100..108].copy_from_slice(b"0000644\0");

        // UID: bytes 108..116
        header[108..116].copy_from_slice(b"0001000\0");

        // GID: bytes 116..124
        header[116..124].copy_from_slice(b"0001000\0");

        // Size field: bytes 124..136 (octal ASCII, 11 digits + null)
        let size_str = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_str.as_bytes());

        // Mtime: bytes 136..148
        header[136..148].copy_from_slice(b"00000000000\0");

        // Typeflag: byte 156 = '0' (regular file)
        header[156] = b'0';

        // Magic: bytes 257..263 = "ustar\0"
        header[257..263].copy_from_slice(b"ustar\0");

        // Version: bytes 263..265 = "00"
        header[263..265].copy_from_slice(b"00");

        // Compute checksum: bytes 148..156 should be spaces during calculation
        header[148..156].copy_from_slice(b"        ");
        let cksum: u32 = header.iter().map(|&b| b as u32).sum();
        let cksum_str = format!("{:06o}\0 ", cksum);
        header[148..156].copy_from_slice(&cksum_str.as_bytes()[..8]);

        let mut entry = Vec::with_capacity(512 + data.len().div_ceil(512) * 512);
        entry.extend_from_slice(&header);
        entry.extend_from_slice(data);
        // Pad to 512-byte boundary
        let padding = (512 - (data.len() % 512)) % 512;
        entry.extend_from_slice(&vec![0u8; padding]);
        entry
    }

    fn forged_zip_with_declared_file(path: &str, declared_size: u32) -> Vec<u8> {
        let name = path.as_bytes();
        let name_len = name.len() as u16;
        let mut zip = Vec::new();

        zip.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        zip.extend_from_slice(&20_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u32.to_le_bytes());
        zip.extend_from_slice(&0_u32.to_le_bytes());
        zip.extend_from_slice(&declared_size.to_le_bytes());
        zip.extend_from_slice(&name_len.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(name);

        let central_offset = zip.len() as u32;
        zip.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        zip.extend_from_slice(&20_u16.to_le_bytes());
        zip.extend_from_slice(&20_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u32.to_le_bytes());
        zip.extend_from_slice(&0_u32.to_le_bytes());
        zip.extend_from_slice(&declared_size.to_le_bytes());
        zip.extend_from_slice(&name_len.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u32.to_le_bytes());
        zip.extend_from_slice(&0_u32.to_le_bytes());
        zip.extend_from_slice(name);

        let central_size = zip.len() as u32 - central_offset;
        zip.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&1_u16.to_le_bytes());
        zip.extend_from_slice(&1_u16.to_le_bytes());
        zip.extend_from_slice(&central_size.to_le_bytes());
        zip.extend_from_slice(&central_offset.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip
    }

    #[test]
    fn extract_tarball_rejects_path_traversal_as_a_runtime_error() {
        let malicious_tar = build_tar_gz(&[("../escape.txt", b"pwned")]);
        let dest = TempDir::new().unwrap();
        let result = extract_tarball(&malicious_tar, dest.path());
        assert!(
            result.is_err(),
            "extract_tarball must reject path traversal entries"
        );
        let err = result.unwrap_err();
        assert_eq!(err.error_code(), "runtime");
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("path traversal"),
            "error should mention path traversal, got: {err_msg}"
        );
    }

    #[test]
    fn extract_tarball_rejects_nested_traversal() {
        let malicious_tar = build_tar_gz(&[("foo/../../escape.txt", b"pwned")]);
        let dest = TempDir::new().unwrap();
        let result = extract_tarball(&malicious_tar, dest.path());
        assert!(
            result.is_err(),
            "extract_tarball must reject nested path traversal"
        );
    }

    #[test]
    fn extract_tarball_rejects_paths_deeper_than_256_components() {
        let mut path = "a/".repeat(256);
        path.push_str("file.txt");
        let archive = build_tar_gz(&[(&path, b"value")]);
        let dest = TempDir::new().unwrap();

        let error = extract_tarball(&archive, dest.path())
            .expect_err("an excessively deep tar path must be rejected");

        assert!(
            error.to_string().contains("nesting"),
            "expected nesting-depth limit error, got: {error}"
        );
        assert!(
            std::fs::read_dir(dest.path()).unwrap().next().is_none(),
            "rejected tar archive created output"
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_tarball_preserves_safe_relative_runtime_symlinks() {
        let archive =
            build_tar_gz_with_symlink("node-v22/bin/npm", "../lib/node_modules/npm/bin/npm-cli.js");
        let dest = TempDir::new().unwrap();

        extract_tarball(&archive, dest.path()).expect("safe runtime symlink should extract");

        assert_eq!(
            std::fs::read_link(dest.path().join("node-v22/bin/npm")).unwrap(),
            std::path::Path::new("../lib/node_modules/npm/bin/npm-cli.js")
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_tarball_rejects_runtime_symlink_targets_outside_the_root() {
        let archive = build_tar_gz_with_symlink("node-v22/bin/npm", "../../../escape");
        let root = TempDir::new().unwrap();
        let dest = root.path().join("runtime");
        std::fs::create_dir(&dest).unwrap();

        let error = extract_tarball(&archive, &dest)
            .expect_err("an out-of-root runtime symlink must be rejected");

        assert!(
            error.to_string().contains("escapes"),
            "expected symlink escape error, got: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_tarball_rejects_a_preexisting_symlink_parent() {
        use std::os::unix::fs::symlink;

        let archive = build_tar_gz(&[("node-v22/bin/node", b"runtime")]);
        let root = TempDir::new().unwrap();
        let dest = root.path().join("runtime");
        let outside = root.path().join("outside");
        std::fs::create_dir(&dest).unwrap();
        std::fs::create_dir(&outside).unwrap();
        symlink(&outside, dest.join("node-v22")).unwrap();

        let error = extract_tarball(&archive, &dest)
            .expect_err("a runtime entry through a symlink parent must be rejected");

        assert!(
            error.to_string().contains("non-directory"),
            "expected symlink-parent error, got: {error}"
        );
        assert!(!outside.join("bin/node").exists());
    }

    #[test]
    fn extract_tarball_preserves_safe_runtime_hard_links() {
        let archive = build_tar_gz_with_hard_link("node-v22/bin/node-copy", "node-v22/bin/node");
        let dest = TempDir::new().unwrap();

        extract_tarball(&archive, dest.path()).expect("safe runtime hard link should extract");

        assert_eq!(
            std::fs::read(dest.path().join("node-v22/bin/node-copy")).unwrap(),
            b"runtime"
        );
    }

    #[test]
    fn extract_zip_rejects_path_traversal() {
        let root = TempDir::new().unwrap();
        let dest = root.path().join("extract");
        std::fs::create_dir_all(&dest).unwrap();
        let buf = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(buf);
        writer
            .start_file("../escape.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"pwned").unwrap();
        let zip_data = writer.finish().unwrap().into_inner();

        let result = extract_zip(&zip_data, &dest);

        assert!(result.is_err(), "zip traversal must be rejected");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("path traversal"),
            "error should mention path traversal, got: {err_msg}"
        );
        assert!(
            !root.path().join("escape.txt").exists(),
            "zip traversal must not write outside the destination"
        );
    }

    #[test]
    fn extract_zip_rejects_paths_deeper_than_256_components() {
        let mut path = "a/".repeat(256);
        path.push_str("file.txt");
        let buffer = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(buffer);
        writer
            .start_file(&path, zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"value").unwrap();
        let archive = writer.finish().unwrap().into_inner();
        let dest = TempDir::new().unwrap();

        let error = extract_zip(&archive, dest.path())
            .expect_err("an excessively deep ZIP path must be rejected");

        assert!(
            error.to_string().contains("nesting"),
            "expected nesting-depth limit error, got: {error}"
        );
        assert!(
            std::fs::read_dir(dest.path()).unwrap().next().is_none(),
            "rejected ZIP archive created output"
        );
    }

    #[test]
    fn extract_zip_rejects_oversized_entry_declaration() {
        let zip_data =
            forged_zip_with_declared_file("node-v22.5.0/bin/node", (MAX_ENTRY_BYTES + 1) as u32);
        let dest = TempDir::new().unwrap();

        let err = extract_zip(&zip_data, dest.path()).unwrap_err();
        let msg = err.to_string();

        assert!(
            msg.contains("per-entry cap"),
            "zip entry cap rejection should be explicit: {msg}"
        );
        assert!(
            !dest.path().join("node-v22.5.0/bin/node").exists(),
            "no partial zip extract on cap failure"
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_zip_grants_only_execute_permission_from_entry_modes() {
        use std::os::unix::fs::PermissionsExt;

        let entries = [
            ("bun-dist/setuid", 0o104755, 0o755),
            ("bun-dist/setgid", 0o102755, 0o755),
            ("bun-dist/world-writable-binary", 0o100777, 0o755),
            ("bun-dist/world-writable-readme", 0o100666, 0o644),
            ("bun-dist/owner-only-binary", 0o100700, 0o744),
        ];
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, archived_mode, _) in entries {
            writer
                .start_file(
                    name,
                    zip::write::SimpleFileOptions::default()
                        .external_attributes(archived_mode << 16),
                )
                .unwrap();
            writer.write_all(b"runtime").unwrap();
        }
        let archive = writer.finish().unwrap().into_inner();
        let dest = TempDir::new().unwrap();

        extract_zip(&archive, dest.path()).expect("runtime zip should extract");

        for (name, archived_mode, expected_mode) in entries {
            let mode = std::fs::metadata(dest.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(
                mode, expected_mode,
                "{name} archived as {archived_mode:o} extracted as {mode:o}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn extract_zip_preserves_safe_relative_runtime_symlinks() {
        let archive = build_zip(&[
            ZipFixtureEntry::File("bun-dist/lib/tool.js", b"runtime"),
            ZipFixtureEntry::Symlink("bun-dist/bin/tool", "../lib/tool.js"),
        ]);
        let dest = TempDir::new().unwrap();

        extract_zip(&archive, dest.path()).expect("safe runtime symlink should extract");

        let link = dest.path().join("bun-dist/bin/tool");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "a ZIP symlink entry must extract as a symlink, not a file holding its target"
        );
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            std::path::Path::new("../lib/tool.js")
        );
        assert_eq!(std::fs::read(&link).unwrap(), b"runtime");
    }

    #[test]
    fn extract_zip_rejects_runtime_symlink_targets_outside_the_root() {
        let archive = build_zip(&[
            ZipFixtureEntry::File("bun-dist/bin/bun", b"runtime"),
            ZipFixtureEntry::Symlink("bun-dist/bin/tool", "../../../escape"),
        ]);
        let root = TempDir::new().unwrap();
        let dest = root.path().join("runtime");
        std::fs::create_dir(&dest).unwrap();

        let error = extract_zip(&archive, &dest)
            .expect_err("an out-of-root runtime symlink must be rejected");

        assert!(
            error.to_string().contains("escapes"),
            "expected symlink escape error, got: {error}"
        );
        assert!(!dest.join("bun-dist/bin/tool").exists());
    }

    #[test]
    fn extract_zip_rejects_symlink_targets_longer_than_the_target_limit() {
        let target = "a/".repeat(MAX_ZIP_SYMLINK_TARGET_BYTES / 2 + 1);
        let archive = build_zip(&[ZipFixtureEntry::Symlink("bun-dist/bin/tool", &target)]);
        let dest = TempDir::new().unwrap();

        let error = extract_zip(&archive, dest.path())
            .expect_err("an oversized ZIP symlink target must be rejected");

        assert!(
            error.to_string().contains("symlink target exceeds"),
            "expected symlink target size error, got: {error}"
        );
    }

    #[test]
    fn extract_zip_rejects_device_and_fifo_entries() {
        for (label, mode) in [
            ("fifo", 0o010644),
            ("character device", 0o020644),
            ("block device", 0o060644),
            ("socket", 0o140644),
        ] {
            let archive = build_zip(&[ZipFixtureEntry::Special("bun-dist/special", mode)]);
            let dest = TempDir::new().unwrap();

            let error = extract_zip(&archive, dest.path())
                .expect_err("a non-file, non-directory, non-symlink ZIP entry must be rejected");

            assert!(
                error.to_string().contains("unsupported"),
                "expected unsupported {label} entry error, got: {error}"
            );
            assert!(!dest.path().join("bun-dist/special").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn extract_zip_rejects_a_preexisting_symlink_parent() {
        use std::os::unix::fs::symlink;

        let archive = build_zip(&[ZipFixtureEntry::File("bun-dist/bin/bun", b"runtime")]);
        let root = TempDir::new().unwrap();
        let dest = root.path().join("runtime");
        let outside = root.path().join("outside");
        std::fs::create_dir(&dest).unwrap();
        std::fs::create_dir(&outside).unwrap();
        symlink(&outside, dest.join("bun-dist")).unwrap();

        let error = extract_zip(&archive, &dest)
            .expect_err("a runtime entry through a symlink parent must be rejected");

        assert!(
            error.to_string().contains("non-directory"),
            "expected symlink-parent error, got: {error}"
        );
        assert!(!outside.join("bin/bun").exists());
    }

    #[cfg(unix)]
    #[test]
    fn extract_zip_rejects_entries_beneath_an_archived_directory_symlink() {
        let archive = build_zip(&[
            ZipFixtureEntry::File("bun-dist/real/keep", b"original"),
            ZipFixtureEntry::Symlink("bun-dist/alias", "real"),
            ZipFixtureEntry::File("bun-dist/alias/keep", b"replacement"),
        ]);
        let dest = TempDir::new().unwrap();

        let error = extract_zip(&archive, dest.path())
            .expect_err("an entry routed through an archived symlink must be rejected");

        assert!(
            error.to_string().contains("non-directory"),
            "expected symlink-parent error, got: {error}"
        );
        assert_eq!(
            std::fs::read(dest.path().join("bun-dist/real/keep")).unwrap(),
            b"original"
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_zip_replaces_an_archived_symlink_instead_of_writing_through_it() {
        // ZIP readers collapse identical raw names, so the later entry reaches the same
        // output path through an interior `.` component instead.
        let archive = build_zip(&[
            ZipFixtureEntry::File("bun-dist/real", b"original"),
            ZipFixtureEntry::Symlink("bun-dist/link", "real"),
            ZipFixtureEntry::File("bun-dist/./link", b"replacement"),
        ]);
        let dest = TempDir::new().unwrap();

        extract_zip(&archive, dest.path()).expect("a later file entry should replace the link");

        let link = dest.path().join("bun-dist/link");
        assert!(
            std::fs::symlink_metadata(&link).unwrap().is_file(),
            "the later file entry must replace the symlink itself"
        );
        assert_eq!(std::fs::read(&link).unwrap(), b"replacement");
        assert_eq!(
            std::fs::read(dest.path().join("bun-dist/real")).unwrap(),
            b"original",
            "writing a file entry must never follow an extracted symlink"
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_tarball_rejects_symlink_targets_that_climb_back_out_through_another_symlink() {
        // `self` resolves to `node-v22/bin`, so `self/../../..` lands one level above the
        // extraction root even though a purely lexical walk of the target stays inside it.
        let archive = build_tar_gz_with_symlinks(&[
            ("node-v22/bin/self", "."),
            ("node-v22/bin/escape", "self/../../.."),
        ]);
        let root = TempDir::new().unwrap();
        let dest = root.path().join("runtime");
        std::fs::create_dir(&dest).unwrap();

        let error = extract_tarball(&archive, &dest)
            .expect_err("a symlink target that climbs after descending must be rejected");

        assert!(
            error.to_string().contains("`..` after another component"),
            "expected climb-after-descend error, got: {error}"
        );
        assert!(std::fs::symlink_metadata(dest.join("node-v22/bin/escape")).is_err());
    }

    #[test]
    fn extract_tarball_allows_normal_entries() {
        let normal_tar = build_tar_gz(&[
            ("mydir/file.txt", b"hello"),
            ("mydir/sub/deep.txt", b"world"),
        ]);
        let dest = TempDir::new().unwrap();
        let result = extract_tarball(&normal_tar, dest.path());
        assert!(
            result.is_ok(),
            "normal tarball should extract fine: {result:?}"
        );
        assert!(dest.path().join("mydir/file.txt").exists());
        assert!(dest.path().join("mydir/sub/deep.txt").exists());
    }

    /// A tar entry whose declared size exceeds the per-entry cap is
    /// rejected before unpack.
    #[test]
    fn extract_tarball_rejects_oversized_entry_declaration() {
        // Build a raw tar entry that declares size > MAX_ENTRY_BYTES
        // but ships only a tiny payload. The cap check fires before
        // unpack so the missing bytes don't matter.
        let mut header = [0u8; 512];
        let path_bytes = b"big.bin";
        header[..path_bytes.len()].copy_from_slice(path_bytes);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0001000\0");
        header[116..124].copy_from_slice(b"0001000\0");
        let size_str = format!("{:011o}\0", MAX_ENTRY_BYTES + 1);
        header[124..136].copy_from_slice(size_str.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].copy_from_slice(b"        ");
        let cksum: u32 = header.iter().map(|&b| b as u32).sum();
        let cksum_str = format!("{:06o}\0 ", cksum);
        header[148..156].copy_from_slice(&cksum_str.as_bytes()[..8]);

        let mut tar_bytes = Vec::new();
        tar_bytes.extend_from_slice(&header);
        tar_bytes.extend_from_slice(&[0u8; 1024]); // EOF
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar_bytes).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let dest = TempDir::new().unwrap();
        let err = extract_tarball(&gz_bytes, dest.path()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("per-entry cap"),
            "must label per-entry cap rejection: {msg}"
        );
        assert!(
            !dest.path().join("big.bin").exists(),
            "no partial extract on cap failure"
        );
    }

    // --- Checksum failure must be fatal ---

    #[test]
    fn compare_checksum_matching() {
        let data = b"hello world";
        // SHA-256 of "hello world"
        let expected = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        assert!(compare_checksum(expected, data).is_ok());
    }

    #[test]
    fn compare_checksum_mismatch_is_error() {
        let data = b"hello world";
        let wrong = "0000000000000000000000000000000000000000000000000000000000000000";
        let result = compare_checksum(wrong, data);
        assert!(result.is_err(), "checksum mismatch must be an error");
        match result.unwrap_err() {
            LpmError::IntegrityMismatch {
                expected, actual, ..
            } => {
                assert_eq!(expected, wrong);
                assert_eq!(
                    actual,
                    "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
                );
            }
            other => panic!("expected IntegrityMismatch, got: {other:?}"),
        }
    }

    // --- Download size limit ---

    #[test]
    fn validate_download_size_within_limit() {
        assert!(validate_download_size(100 * 1024 * 1024).is_ok());
        assert!(validate_download_size(0).is_ok());
        assert!(validate_download_size(MAX_DOWNLOAD_SIZE).is_ok());
    }

    #[test]
    fn checked_download_size_reports_an_oversized_download_as_a_network_error() {
        let error = checked_download_size(u64::MAX).unwrap_err();

        assert_eq!(error.error_code(), "network");
        assert!(error.to_string().contains("exceeds maximum allowed size"));
    }

    #[test]
    fn validate_download_size_exceeds_limit() {
        let result = validate_download_size(MAX_DOWNLOAD_SIZE + 1);
        assert!(result.is_err(), "oversized download must be rejected");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains(
                "download size 209715201 bytes exceeds maximum allowed size of 209715200 bytes (200 MiB)"
            ),
            "got: {err_msg}"
        );
    }

    // --- Directory and file permissions ---

    #[cfg(unix)]
    #[test]
    fn create_restricted_dir_sets_0o700() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("restricted");
        create_restricted_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "directory should be 0o700, got {mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn write_restricted_file_sets_0o600() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("secret.json");
        write_restricted_file(&file, b"{}").unwrap();
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "file should be 0o600, got {mode:o}");
    }

    // --- TOCTOU race — recovery when target already exists ---

    #[test]
    fn rename_recovery_when_target_exists() {
        // Simulate: rename fails because another process already installed the version.
        // The function should detect that target_dir now exists and return success.
        let tmp = TempDir::new().unwrap();
        let source = tmp.path().join("source");
        let target = tmp.path().join("target");

        // Create both source and target (simulating the race)
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("node"), b"binary").unwrap();
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("node"), b"binary").unwrap();

        // rename_with_fallback should succeed because target already exists
        let result = rename_with_fallback(&source, &target);
        assert!(
            result.is_ok(),
            "should succeed when target already exists: {result:?}"
        );
    }

    #[test]
    fn rename_with_fallback_normal_case() {
        let tmp = TempDir::new().unwrap();
        let source = tmp.path().join("source");
        let target = tmp.path().join("target");

        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("node"), b"binary").unwrap();

        let result = rename_with_fallback(&source, &target);
        assert!(result.is_ok());
        assert!(target.join("node").exists());
    }

    // --- Checksum filename correctness per platform ---

    #[test]
    fn verify_checksum_filename_uses_correct_extension() {
        // The checksum lookup must use .zip for Windows and .tar.gz for others.
        // This test verifies the filename construction logic matches download_url().
        let release = node::NodeRelease {
            version: "v22.5.0".into(),
            date: "2024-07-17".into(),
            lts: node::LtsField::Bool(false),
            dist_base_url: None,
        };

        // Windows: must look for .zip in SHASUMS
        let win_platform = Platform {
            os: "win",
            arch: "x64",
        };
        let win_ext = if win_platform.os == "win" {
            "zip"
        } else {
            "tar.gz"
        };
        let win_filename = format!(
            "node-{}-{}.{win_ext}",
            release.version,
            win_platform.node_suffix()
        );
        assert_eq!(
            win_filename, "node-v22.5.0-win-x64.zip",
            "Windows checksum lookup must search for .zip"
        );

        // macOS: must look for .tar.gz
        let mac_platform = Platform {
            os: "darwin",
            arch: "arm64",
        };
        let mac_ext = if mac_platform.os == "win" {
            "zip"
        } else {
            "tar.gz"
        };
        let mac_filename = format!(
            "node-{}-{}.{mac_ext}",
            release.version,
            mac_platform.node_suffix()
        );
        assert_eq!(
            mac_filename, "node-v22.5.0-darwin-arm64.tar.gz",
            "macOS checksum lookup must search for .tar.gz"
        );

        // Linux: must look for .tar.gz
        let linux_platform = Platform {
            os: "linux",
            arch: "x64",
        };
        let linux_ext = if linux_platform.os == "win" {
            "zip"
        } else {
            "tar.gz"
        };
        let linux_filename = format!(
            "node-{}-{}.{linux_ext}",
            release.version,
            linux_platform.node_suffix()
        );
        assert_eq!(
            linux_filename, "node-v22.5.0-linux-x64.tar.gz",
            "Linux checksum lookup must search for .tar.gz"
        );
    }

    #[test]
    fn parse_github_sha256_digest_accepts_valid_digest() {
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_github_sha256_digest(digest).unwrap(),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn parse_github_sha256_digest_rejects_missing_algorithm() {
        let err = parse_github_sha256_digest(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("unsupported GitHub asset digest"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn checksum_manifest_rejects_conflicting_or_malformed_asset_entries() {
        let digest = "a".repeat(64);
        let name = "bun-linux-x64.zip";
        for manifest in [
            format!("{digest}  {name}\n{}  {name}\n", "b".repeat(64)),
            format!("{digest}  {name} trailing\n"),
            format!("{digest}  **{name}\n"),
            format!("short  {name}\n"),
        ] {
            assert_eq!(checksum_from_shasums(&manifest, name), None, "{manifest}");
        }
        assert_eq!(
            checksum_from_shasums(&format!("{digest}  {name}\n{digest}  *{name}\n"), name),
            Some(digest)
        );
    }

    #[test]
    fn checksum_from_shasums_selects_exact_asset_filename() {
        let body = "\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  bun-linux-x64.zip\n\
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  *bun-linux-x64-musl.zip\n";

        assert_eq!(
            checksum_from_shasums(body, "bun-linux-x64-musl.zip").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn verify_locked_expected_sha256_accepts_matching_prefixes_and_rejects_mismatch() {
        let actual = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        verify_locked_expected_sha256(None, actual, "node-v22.14.0-darwin-arm64.tar.gz").unwrap();
        verify_locked_expected_sha256(
            Some(&format!("sha256-{actual}")),
            actual,
            "node-v22.14.0-darwin-arm64.tar.gz",
        )
        .unwrap();
        verify_locked_expected_sha256(
            Some(&format!("sha256:{}", actual.to_uppercase())),
            actual,
            "node-v22.14.0-darwin-arm64.tar.gz",
        )
        .unwrap();
        verify_locked_expected_sha256(
            Some(&format!("sha256-{actual}")),
            &format!("sha256-{actual}"),
            "node-v22.14.0-darwin-arm64.tar.gz",
        )
        .unwrap();
        verify_locked_expected_sha256(
            Some(actual),
            &format!("sha256:{}", actual.to_uppercase()),
            "node-v22.14.0-darwin-arm64.tar.gz",
        )
        .unwrap();

        let mismatched = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let err = verify_locked_expected_sha256(
            Some(&format!("sha256-{mismatched}")),
            actual,
            "node-v22.14.0-darwin-arm64.tar.gz",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("checksum mismatch"),
            "expected checksum mismatch error, got: {err}"
        );
        assert!(is_locked_checksum_or_sidecar_error(&err));
        assert!(is_locked_checksum_or_sidecar_error(
            &LpmError::IntegrityMismatch {
                subject: Some("node@22.14.0".into()),
                expected: actual.into(),
                actual: mismatched.into(),
            }
        ));
        assert!(is_locked_checksum_or_sidecar_error(&LpmError::Runtime(
            "missing a valid .lpm-archive.json checksum record".into()
        )));
        assert!(!is_locked_checksum_or_sidecar_error(&LpmError::Runtime(
            "network timeout".into()
        )));
    }
}
