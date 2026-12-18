use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use lpm_common::{LpmError, LpmRoot};
use serde::{Deserialize, Serialize};

use crate::commands::config::GlobalConfig;
use crate::commands::self_update;

pub const VERSIONS_DIR_NAME: &str = "versions";
pub const VERIFIED_MANIFEST_FILE_NAME: &str = "verified-manifest.json";
const VERIFIED_MANIFEST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageManagerSwitchRequest {
    pub target_version: lpm_semver::Version,
    pub expected_manifest_sha256: Option<String>,
    pub manifest_path: PathBuf,
    pub offline: bool,
    pub json_output: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedCachedVersionManifest {
    pub schema_version: u32,
    pub version: String,
    pub executable_relpath: String,
    pub manifest_sha256: String,
    pub asset_sha256: String,
    pub signed_at: String,
    pub size: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_relpath: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_mtime_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_mtime_nanos: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLookup {
    Hit(PathBuf),
    Miss,
    /// The cached binary and manifest are structurally valid, but the signed
    /// `SHA256SUMS.txt` digest disagrees with the manifest's `+sha256.<hex>`.
    ManifestDigestMismatch {
        cached: String,
        expected: String,
    },
    Invalid(String),
}

pub fn expected_executable_relpath() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "LPM CLI.app/Contents/MacOS/lpm-rs"
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "lpm"
    }
    #[cfg(windows)]
    {
        "lpm.exe"
    }
}

/// Validates and extracts an optional `+sha256.<64-hex>` manifest digest from a
/// `packageManager` integrity suffix.
///
/// Corepack `+sha512.<128-hex>` suffixes refer to npm tarballs rather than
/// native LPM release binaries and are ignored (full Sigstore verification still
/// runs). Unknown or malformed suffixes are rejected so an intended integrity
/// pin is never silently ignored.
pub fn parse_expected_manifest_sha256(
    integrity_suffix: Option<&str>,
) -> Result<Option<String>, LpmError> {
    let Some(suffix) = integrity_suffix else {
        return Ok(None);
    };
    let trimmed = suffix.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("sha256.") {
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Some(hex.to_string()));
        }
        return Err(LpmError::PackageJson(format!(
            "invalid packageManager `+sha256` suffix `{trimmed}`: expected 64 hexadecimal characters"
        )));
    }
    if let Some(hex) = lower.strip_prefix("sha512.") {
        if hex.len() == 128 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        return Err(LpmError::PackageJson(format!(
            "invalid packageManager `+sha512` suffix `{trimmed}`: expected 128 hexadecimal characters"
        )));
    }
    Err(LpmError::PackageJson(format!(
        "unsupported packageManager integrity suffix `{trimmed}`: expected `+sha256.<64-hex>` (or Corepack `+sha512.<128-hex>`)"
    )))
}

pub fn versions_root(lpm_root: &Path) -> PathBuf {
    lpm_root.join(VERSIONS_DIR_NAME)
}

pub fn version_dir(lpm_root: &Path, version: &lpm_semver::Version) -> PathBuf {
    versions_root(lpm_root).join(version.to_string())
}

fn effective_current_version_from(
    raw_build: &str,
    raw_compat: &str,
) -> Result<lpm_semver::Version, LpmError> {
    let parsed_build = lpm_semver::Version::parse(raw_build).ok();
    let parsed_compat = lpm_semver::Version::parse(raw_compat).ok();
    match (parsed_build, parsed_compat) {
        (Some(b), Some(c)) => Ok(if b >= c { b } else { c }),
        (Some(v), None) | (None, Some(v)) => Ok(v),
        (None, None) => Err(LpmError::Config(format!(
            "invalid running LPM version `{raw_build}`"
        ))),
    }
}

/// Resolves the running LPM version for downgrade comparisons, using the higher
/// of the build version and compatibility base version so nightly builds (e.g.
/// `0.91.0-nightly.*` with compat `0.90.0`) still classify earlier patch
/// releases like `0.90.1` as downgrades.
fn effective_current_version_for_downgrade_check() -> Result<lpm_semver::Version, LpmError> {
    effective_current_version_from(
        crate::build_version::version(),
        crate::build_version::engine_compatibility_version(),
    )
}

fn canonicalize_without_verbatim(path: &Path) -> Result<PathBuf, LpmError> {
    let resolved = std::fs::canonicalize(path).map_err(LpmError::Io)?;
    #[cfg(windows)]
    {
        if let Some(text) = resolved.to_str()
            && let Some(stripped) = text.strip_prefix(r"\\?\")
            && stripped.as_bytes().get(1).is_some_and(|b| *b == b':')
        {
            return Ok(PathBuf::from(stripped));
        }
    }
    Ok(resolved)
}

/// Resolves `lpm_root` to its canonical directory path when it already exists,
/// or canonicalizes the deepest existing ancestor when it does not yet exist,
/// so symlinked `$HOME` mounts (e.g. macOS `/var` -> `/private/var`) work
/// cleanly while rejecting a Windows symlink/junction at `raw_root` itself.
fn canonicalize_lpm_root(raw_root: &Path) -> Result<PathBuf, LpmError> {
    #[cfg(windows)]
    if let Ok(meta) = std::fs::symlink_metadata(raw_root)
        && lpm_common::is_symlink_or_junction(&meta)
    {
        return Err(LpmError::SelfUpdate(format!(
            "{} must not be a symbolic link or junction",
            raw_root.display()
        )));
    }
    if raw_root.exists() {
        return canonicalize_without_verbatim(raw_root);
    }
    let mut suffix = Vec::new();
    let mut cursor = raw_root;
    while !cursor.exists() {
        let Some(name) = cursor.file_name() else {
            return Ok(raw_root.to_path_buf());
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return Ok(raw_root.to_path_buf());
        };
        cursor = parent;
    }
    let mut resolved = canonicalize_without_verbatim(cursor)?;
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum UnixDirModePolicy {
    /// Rejects group- and world-writable (`0022`).
    NotGroupOrWorldWritable,
    /// Strictly owner-only (`0700` or tighter, `mode & 0077 == 0`).
    OwnerOnly,
}

#[cfg(unix)]
fn validate_unix_directory_meta(
    path: &Path,
    meta: &std::fs::Metadata,
    policy: UnixDirModePolicy,
) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    if meta.file_type().is_symlink() {
        return Err(format!("{} must not be a symbolic link", path.display()));
    }
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(format!(
            "{} is owned by uid {}, expected uid {euid}",
            path.display(),
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    match policy {
        UnixDirModePolicy::NotGroupOrWorldWritable => {
            if mode & 0o022 != 0 {
                return Err(format!(
                    "{} must not be group- or world-writable, found mode {mode:04o} (run `chmod go-w {}`)",
                    path.display(),
                    path.display()
                ));
            }
        }
        UnixDirModePolicy::OwnerOnly => {
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{} must be owner-only (0700), found mode {mode:04o} (remove or `chmod 0700 {}`)",
                    path.display(),
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn validate_unix_directory(path: &Path, policy: UnixDirModePolicy) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("could not inspect {}: {e}", path.display()))?;
    validate_unix_directory_meta(path, &meta, policy)
}

#[cfg(unix)]
fn validate_unix_regular_file(
    path: &Path,
    require_read_exec_only: bool,
) -> Result<std::fs::Metadata, String> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("could not inspect {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{} must not be a symbolic link", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(format!(
            "{} is owned by uid {}, expected uid {euid}",
            path.display(),
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if require_read_exec_only {
        if mode != 0o555 {
            return Err(format!(
                "{} must have mode 0555, found mode {mode:04o}",
                path.display()
            ));
        }
    } else if mode & 0o022 != 0 {
        return Err(format!(
            "{} must not be group- or world-writable, found mode {mode:04o}",
            path.display()
        ));
    }
    Ok(meta)
}

#[cfg(windows)]
fn validate_windows_directory(path: &Path, require_owner_only: bool) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt as _;

    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("could not inspect {}: {e}", path.display()))?;
    if lpm_common::is_symlink_or_junction(&meta) {
        return Err(format!(
            "{} must not be a symbolic link or junction",
            path.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    // Verify the directory owner SID is the current user / SYSTEM /
    // Administrators / TrustedInstaller and no untrusted principal has write
    // access (closing foreign-owner DACL spoofing).
    if !self_update::path_entry_is_private_to_current_user(path) {
        return Err(format!(
            "{} is not owned by the current account or grants write access to untrusted principals",
            path.display()
        ));
    }
    if require_owner_only {
        let handle = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|e| format!("could not open {} for ACL inspection: {e}", path.display()))?;
        let private = lpm_common::owner_only::keeps_others_out(&handle)
            .map_err(|e| format!("could not verify ACL on {}: {e}", path.display()))?;
        if !private {
            return Err(format!(
                "{} does not have an owner-only protected ACL",
                path.display()
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn validate_windows_regular_file(
    path: &Path,
    require_readonly: bool,
) -> Result<std::fs::Metadata, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("could not inspect {}: {e}", path.display()))?;
    if lpm_common::is_symlink_or_junction(&meta) {
        return Err(format!(
            "{} must not be a symbolic link or reparse point",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if require_readonly && !meta.permissions().readonly() {
        return Err(format!("{} must be read-only", path.display()));
    }
    Ok(meta)
}

/// On Unix with default `umask 0002` (Ubuntu/Debian/Fedora), an existing
/// `~/.lpm` created by earlier commands may have mode `0775` before
/// `versions/` has ever been created. Tightens `lpm_root` by clearing group
/// write (`mode & !0o022`) ONLY when `versions/` does not exist yet, `lpm_root`
/// is owned by the current euid, and it is not world-writable.
#[cfg(unix)]
fn tighten_fresh_umask_group_writable_lpm_root(lpm_root: &Path) -> Result<(), LpmError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let v_root = versions_root(lpm_root);
    match std::fs::symlink_metadata(&v_root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Ok(()),
    }
    let Ok(meta) = std::fs::symlink_metadata(lpm_root) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != current_euid() {
        return Ok(());
    }
    let raw_mode = meta.permissions().mode();
    if raw_mode & 0o002 == 0 && raw_mode & 0o020 != 0 {
        std::fs::set_permissions(lpm_root, std::fs::Permissions::from_mode(raw_mode & !0o022))?;
    }
    Ok(())
}

/// Validates existing `lpm_root` (and `versions_root` if present) BEFORE any
/// network download or staging begins so invalid roots fail fast without
/// transferring release binaries.
fn validate_cache_roots_before_stage(lpm_root: &Path) -> Result<(), LpmError> {
    #[cfg(unix)]
    tighten_fresh_umask_group_writable_lpm_root(lpm_root)?;
    if lpm_root.exists() {
        #[cfg(unix)]
        validate_unix_directory(lpm_root, UnixDirModePolicy::NotGroupOrWorldWritable)
            .map_err(LpmError::SelfUpdate)?;
        #[cfg(windows)]
        validate_windows_directory(lpm_root, false).map_err(LpmError::SelfUpdate)?;
    }
    let v_root = versions_root(lpm_root);
    if std::fs::symlink_metadata(&v_root).is_ok() {
        #[cfg(unix)]
        validate_unix_directory(&v_root, UnixDirModePolicy::OwnerOnly)
            .map_err(LpmError::SelfUpdate)?;
        #[cfg(windows)]
        validate_windows_directory(&v_root, true).map_err(LpmError::SelfUpdate)?;
    }
    Ok(())
}

fn file_mtime(meta: &std::fs::Metadata) -> Result<(i64, u32), String> {
    let modified = meta
        .modified()
        .map_err(|e| format!("could not read mtime: {e}"))?;
    match modified.duration_since(UNIX_EPOCH) {
        Ok(dur) => {
            let secs = i64::try_from(dur.as_secs())
                .map_err(|_| "mtime seconds out of i64 range".to_string())?;
            Ok((secs, dur.subsec_nanos()))
        }
        Err(err) => {
            let dur = err.duration();
            let secs = i64::try_from(dur.as_secs())
                .map_err(|_| "pre-epoch mtime seconds out of i64 range".to_string())?;
            Ok((-secs, dur.subsec_nanos()))
        }
    }
}

/// Validates a cached version under `<lpm_root>/versions/<version>/` using
/// directory/owner/permission checks and `(size, mtime, inode)` metadata from
/// `verified-manifest.json`, avoiding a full 30 MB SHA-256 re-hash on every run.
pub fn lookup_verified_cached_version(
    lpm_root: &Path,
    version: &lpm_semver::Version,
    expected_manifest_sha256: Option<&str>,
) -> CacheLookup {
    let v_root = versions_root(lpm_root);
    let v_dir = version_dir(lpm_root, version);

    let v_dir_meta = match std::fs::symlink_metadata(&v_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return CacheLookup::Miss,
        Err(err) => {
            return CacheLookup::Invalid(format!(
                "could not inspect cached version directory {}: {err}",
                v_dir.display()
            ));
        }
    };

    #[cfg(unix)]
    {
        if let Err(reason) =
            validate_unix_directory(lpm_root, UnixDirModePolicy::NotGroupOrWorldWritable)
        {
            return CacheLookup::Invalid(reason);
        }
        if let Err(reason) = validate_unix_directory(&v_root, UnixDirModePolicy::OwnerOnly) {
            return CacheLookup::Invalid(reason);
        }
        if let Err(reason) =
            validate_unix_directory_meta(&v_dir, &v_dir_meta, UnixDirModePolicy::OwnerOnly)
        {
            return CacheLookup::Invalid(reason);
        }
    }
    #[cfg(windows)]
    {
        let _ = &v_dir_meta;
        if let Err(reason) = validate_windows_directory(lpm_root, false) {
            return CacheLookup::Invalid(reason);
        }
        if let Err(reason) = validate_windows_directory(&v_root, true) {
            return CacheLookup::Invalid(reason);
        }
        if let Err(reason) = validate_windows_directory(&v_dir, true) {
            return CacheLookup::Invalid(reason);
        }
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        let _ = &v_root;
        if v_dir_meta.file_type().is_symlink() || !v_dir_meta.is_dir() {
            return CacheLookup::Invalid(format!("{} must be a real directory", v_dir.display()));
        }
    }

    let manifest_path = v_dir.join(VERIFIED_MANIFEST_FILE_NAME);
    #[cfg(unix)]
    if let Err(reason) = validate_unix_regular_file(&manifest_path, false) {
        return CacheLookup::Invalid(reason);
    }
    #[cfg(windows)]
    if let Err(reason) = validate_windows_regular_file(&manifest_path, false) {
        return CacheLookup::Invalid(reason);
    }

    let raw_manifest = match lpm_common::read_text_regular_file_capped_with_metadata(
        &manifest_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok((raw, _)) => raw,
        Err(err) => {
            return CacheLookup::Invalid(format!(
                "could not read {}: {err}",
                manifest_path.display()
            ));
        }
    };

    let manifest: VerifiedCachedVersionManifest = match serde_json::from_str(&raw_manifest) {
        Ok(parsed) => parsed,
        Err(err) => {
            return CacheLookup::Invalid(format!("malformed {}: {err}", manifest_path.display()));
        }
    };

    if manifest.schema_version != VERIFIED_MANIFEST_SCHEMA_VERSION {
        return CacheLookup::Invalid(format!(
            "unsupported cached manifest schema_version {}",
            manifest.schema_version
        ));
    }
    if manifest.version != version.to_string() {
        return CacheLookup::Invalid(format!(
            "cached manifest version `{}` does not match directory `{version}`",
            manifest.version
        ));
    }
    if manifest.executable_relpath != expected_executable_relpath() {
        return CacheLookup::Invalid(format!(
            "unexpected cached executable path `{}`",
            manifest.executable_relpath
        ));
    }

    // Walk intermediate path components to ensure no symlink or junction was inserted.
    let rel = Path::new(&manifest.executable_relpath);
    let mut cursor = v_dir.clone();
    let components: Vec<_> = rel.components().collect();
    for comp in components.iter().take(components.len().saturating_sub(1)) {
        cursor.push(comp);
        #[cfg(unix)]
        if let Err(reason) =
            validate_unix_directory(&cursor, UnixDirModePolicy::NotGroupOrWorldWritable)
        {
            return CacheLookup::Invalid(reason);
        }
        #[cfg(windows)]
        if let Err(reason) = validate_windows_directory(&cursor, false) {
            return CacheLookup::Invalid(reason);
        }
        #[cfg(all(not(unix), not(windows)))]
        match std::fs::symlink_metadata(&cursor) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            _ => {
                return CacheLookup::Invalid(format!(
                    "{} must be a real directory",
                    cursor.display()
                ));
            }
        }
    }

    let executable_path = v_dir.join(rel);
    #[cfg(unix)]
    let exe_meta = match validate_unix_regular_file(&executable_path, true) {
        Ok(meta) => meta,
        Err(reason) => return CacheLookup::Invalid(reason),
    };
    #[cfg(windows)]
    let exe_meta = match validate_windows_regular_file(&executable_path, true) {
        Ok(meta) => meta,
        Err(reason) => return CacheLookup::Invalid(reason),
    };
    #[cfg(all(not(unix), not(windows)))]
    let exe_meta = match std::fs::symlink_metadata(&executable_path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => meta,
        _ => {
            return CacheLookup::Invalid(format!(
                "{} must be a regular file",
                executable_path.display()
            ));
        }
    };

    if exe_meta.len() != manifest.size {
        return CacheLookup::Invalid(format!(
            "cached binary size mismatch (expected {}, found {})",
            manifest.size,
            exe_meta.len()
        ));
    }
    let (mtime_secs, mtime_nanos) = match file_mtime(&exe_meta) {
        Ok(ts) => ts,
        Err(reason) => return CacheLookup::Invalid(reason),
    };
    if mtime_secs != manifest.mtime_secs || mtime_nanos != manifest.mtime_nanos {
        return CacheLookup::Invalid("cached binary mtime does not match verified manifest".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if manifest.inode != Some(exe_meta.ino()) {
            return CacheLookup::Invalid(
                "cached binary inode does not match verified manifest".into(),
            );
        }
    }

    #[cfg(windows)]
    {
        let helper_path = v_dir.join("lpm-sandbox-helper.exe");
        match manifest.helper_relpath.as_deref() {
            Some("lpm-sandbox-helper.exe") => {
                let helper_meta = match validate_windows_regular_file(&helper_path, true) {
                    Ok(meta) => meta,
                    Err(reason) => return CacheLookup::Invalid(reason),
                };
                if Some(helper_meta.len()) != manifest.helper_size {
                    return CacheLookup::Invalid(
                        "cached sandbox helper size does not match verified manifest".into(),
                    );
                }
                let (h_secs, h_nanos) = match file_mtime(&helper_meta) {
                    Ok(ts) => ts,
                    Err(reason) => return CacheLookup::Invalid(reason),
                };
                if Some(h_secs) != manifest.helper_mtime_secs
                    || Some(h_nanos) != manifest.helper_mtime_nanos
                {
                    return CacheLookup::Invalid(
                        "cached sandbox helper mtime does not match verified manifest".into(),
                    );
                }
            }
            Some(other) => {
                return CacheLookup::Invalid(format!(
                    "unexpected cached sandbox helper path `{other}`"
                ));
            }
            None => match std::fs::symlink_metadata(&helper_path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => {
                    return CacheLookup::Invalid(
                        "unexpected unverified lpm-sandbox-helper.exe present in cached version directory"
                            .into(),
                    );
                }
                Err(err) => {
                    return CacheLookup::Invalid(format!(
                        "could not inspect {}: {err}",
                        helper_path.display()
                    ));
                }
            },
        }
    }

    // Check declared `+sha256` LAST, after structural integrity passes, so a
    // mismatch against a valid cached entry fails closed immediately without
    // triggering a redundant 30 MB re-download.
    if let Some(expected) = expected_manifest_sha256
        && !manifest.manifest_sha256.eq_ignore_ascii_case(expected)
    {
        return CacheLookup::ManifestDigestMismatch {
            cached: manifest.manifest_sha256,
            expected: expected.to_string(),
        };
    }

    CacheLookup::Hit(executable_path)
}

fn ensure_owner_only_dir(path: &Path) -> Result<(), LpmError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(LpmError::SelfUpdate(format!(
                    "{} must be a real directory",
                    path.display()
                )));
            }
        } else {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(path)?;
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        validate_unix_directory(path, UnixDirModePolicy::OwnerOnly)
            .map_err(LpmError::SelfUpdate)?;
        Ok(())
    }

    #[cfg(windows)]
    {
        if std::fs::symlink_metadata(path).is_err() {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let sddl = lpm_common::owner_only::owner_only_directory_dacl()?;
            match lpm_common::owner_only::create_directory_in_place(path, &sddl) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(LpmError::Io(error)),
            }
        }
        validate_windows_directory(path, true).map_err(LpmError::SelfUpdate)?;
        Ok(())
    }

    #[cfg(all(not(unix), not(windows)))]
    {
        std::fs::create_dir_all(path)?;
        Ok(())
    }
}

fn enforce_lpm_home_git_guard(raw_lpm_root: &Path) -> Result<(), LpmError> {
    if let Err(exposed) = lpm_common::project_state::guard_lpm_home(raw_lpm_root) {
        return Err(LpmError::LpmHome(format!(
            "{exposed}, so git could commit the login state, env secrets and packages saved there; {}",
            exposed.remedy()
        )));
    }
    Ok(())
}

/// Authorizes the switch (minimum security floor + anti-downgrade check),
/// validates cache roots, and attempts to resolve an already-verified cached
/// binary synchronously without starting a Tokio runtime.
///
/// Returns `Ok(Some(exe_path))` on a verified cache hit ready to exec, or
/// `Ok(None)` when async download and Sigstore verification is required.
pub fn authorize_and_try_sync_cache_hit(
    request: &PackageManagerSwitchRequest,
) -> Result<Option<PathBuf>, LpmError> {
    let raw_lpm_root = LpmRoot::from_env()?.root().to_path_buf();
    enforce_lpm_home_git_guard(&raw_lpm_root)?;
    let lpm_root = canonicalize_lpm_root(&raw_lpm_root)?;

    let current = effective_current_version_for_downgrade_check()?;
    let global = GlobalConfig::load_checked()?;

    // Pre-check authorization without emitting an allow audit record yet; on an
    // immediate cache hit we record the single allow audit below, and on a
    // download path `download_and_stage` re-authorizes under the lock and
    // records the single authoritative audit event right before returning.
    crate::security_approval::authorize_package_manager_auto_switch_with_audit(
        &request.target_version,
        &current,
        &global,
        false,
    )?;

    match lookup_verified_cached_version(
        &lpm_root,
        &request.target_version,
        request.expected_manifest_sha256.as_deref(),
    ) {
        CacheLookup::Hit(exe_path) => {
            crate::security_approval::authorize_package_manager_auto_switch_with_audit(
                &request.target_version,
                &current,
                &global,
                true,
            )?;
            Ok(Some(exe_path))
        }
        CacheLookup::ManifestDigestMismatch { cached, expected } => {
            Err(LpmError::SelfUpdate(format!(
                "SHA256SUMS.txt digest for cached lpm@{} ({cached}) does not match declared +sha256.{expected}",
                request.target_version
            )))
        }
        CacheLookup::Miss => {
            if request.offline {
                return Err(LpmError::Network(format!(
                    "cannot auto-switch to lpm@{} while offline: version is not cached in {}",
                    request.target_version,
                    version_dir(&lpm_root, &request.target_version).display()
                )));
            }
            validate_cache_roots_before_stage(&lpm_root)?;
            Ok(None)
        }
        CacheLookup::Invalid(reason) => {
            if request.offline {
                return Err(LpmError::SelfUpdate(format!(
                    "cached lpm@{} failed integrity verification ({reason}) and cannot be re-downloaded while offline",
                    request.target_version
                )));
            }
            validate_cache_roots_before_stage(&lpm_root)?;
            if !request.json_output {
                crate::output::warn(&format!(
                    "cached lpm@{} failed metadata verification ({reason}); re-downloading verified release",
                    request.target_version
                ));
            }
            Ok(None)
        }
    }
}

/// Downloads, cryptographically verifies, and publishes the requested LPM
/// release binary into `~/.lpm/versions/<ver>/`, re-verifies authorization
/// under the per-version lock, and releases the lock before returning the
/// verified executable path to the caller.
pub async fn download_and_stage(
    request: &PackageManagerSwitchRequest,
) -> Result<PathBuf, LpmError> {
    let raw_lpm_root = LpmRoot::from_env()?.root().to_path_buf();
    enforce_lpm_home_git_guard(&raw_lpm_root)?;
    let lpm_root = canonicalize_lpm_root(&raw_lpm_root)?;
    validate_cache_roots_before_stage(&lpm_root)?;

    if !lpm_root.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(&lpm_root)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&lpm_root)?;
    }
    let v_root = versions_root(&lpm_root);
    ensure_owner_only_dir(&v_root)?;

    let lock_path = v_root.join(format!(".{}.lock", request.target_version));
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    let _lock = lpm_common::acquire_single_file_exclusive_lock_from_file(lock_file)?;

    let current = effective_current_version_for_downgrade_check()?;
    let reauthorize = || -> Result<(), LpmError> {
        let global = GlobalConfig::load_checked()?;
        crate::security_approval::authorize_package_manager_auto_switch_with_audit(
            &request.target_version,
            &current,
            &global,
            true,
        )
    };

    // Re-check under the exclusive per-version lock in case another process
    // finished staging the exact same version while we waited.
    match lookup_verified_cached_version(
        &lpm_root,
        &request.target_version,
        request.expected_manifest_sha256.as_deref(),
    ) {
        CacheLookup::Hit(exe_path) => {
            reauthorize()?;
            return Ok(exe_path);
        }
        CacheLookup::ManifestDigestMismatch { cached, expected } => {
            return Err(LpmError::SelfUpdate(format!(
                "SHA256SUMS.txt digest for cached lpm@{} ({cached}) does not match declared +sha256.{expected}",
                request.target_version
            )));
        }
        CacheLookup::Miss | CacheLookup::Invalid(_) => {}
    }

    let staging_temp = tempfile::Builder::new()
        .prefix(&format!(".staging-{}-", request.target_version))
        .tempdir_in(&v_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(staging_temp.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        // Re-create the unique staging path with an explicit owner-only DACL so
        // its ACL stays owner-only after rename to `versions/<ver>`.
        let staged_path = staging_temp.path().to_path_buf();
        std::fs::remove_dir(&staged_path)?;
        let sddl = lpm_common::owner_only::owner_only_directory_dacl()?;
        lpm_common::owner_only::create_directory_in_place(&staged_path, &sddl)?;
    }

    let version_str = request.target_version.to_string();
    let staged_result = self_update::stage_verified_version_into(
        &version_str,
        staging_temp.path(),
        request.expected_manifest_sha256.as_deref(),
        !request.json_output,
    )
    .await;
    let staged = match staged_result {
        Ok(staged) => staged,
        Err(err) => {
            let path = staging_temp.keep();
            let _ = remove_readonly_tree(&path);
            return Err(err);
        }
    };

    let manifest = match build_verified_manifest(&version_str, &staged) {
        Ok(m) => m,
        Err(err) => {
            let path = staging_temp.keep();
            let _ = remove_readonly_tree(&path);
            return Err(err);
        }
    };
    let manifest_json = serde_json::to_vec_pretty(&manifest)?;
    if let Err(err) = lpm_common::atomic_write::write_file_atomic_with_options(
        &staging_temp.path().join(VERIFIED_MANIFEST_FILE_NAME),
        &manifest_json,
        lpm_common::atomic_write::AtomicWriteOptions::new().owner_only(),
    ) {
        let path = staging_temp.keep();
        let _ = remove_readonly_tree(&path);
        return Err(LpmError::Io(err));
    }

    let final_dir = version_dir(&lpm_root, &request.target_version);
    publish_staged_version_dir(staging_temp, &final_dir, &v_root)?;

    let exe_path = match lookup_verified_cached_version(
        &lpm_root,
        &request.target_version,
        request.expected_manifest_sha256.as_deref(),
    ) {
        CacheLookup::Hit(exe_path) => exe_path,
        CacheLookup::ManifestDigestMismatch { cached, expected } => {
            return Err(LpmError::SelfUpdate(format!(
                "newly staged lpm@{version_str} manifest digest ({cached}) does not match declared +sha256.{expected}"
            )));
        }
        CacheLookup::Miss => {
            return Err(LpmError::SelfUpdate(format!(
                "newly staged lpm@{version_str} missing after publish in {}",
                final_dir.display()
            )));
        }
        CacheLookup::Invalid(reason) => {
            return Err(LpmError::SelfUpdate(format!(
                "newly staged lpm@{version_str} failed post-publish verification in {}: {reason}",
                final_dir.display()
            )));
        }
    };

    // Re-authorize immediately before releasing the lock and handing off to
    // exec so a grant that expired/was revoked or a managed policy installed
    // during download cannot slip past.
    reauthorize()?;
    Ok(exe_path)
}

fn build_verified_manifest(
    version: &str,
    staged: &self_update::StagedVersionInstall,
) -> Result<VerifiedCachedVersionManifest, LpmError> {
    let exe_meta = std::fs::symlink_metadata(&staged.executable_path)?;
    let (mtime_secs, mtime_nanos) = file_mtime(&exe_meta).map_err(LpmError::SelfUpdate)?;
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt as _;
        Some(exe_meta.ino())
    };
    #[cfg(not(unix))]
    let inode = None;

    #[cfg(target_os = "macos")]
    let cdhash = Some(staged.cdhash.clone());
    #[cfg(not(target_os = "macos"))]
    let cdhash = None;

    #[cfg(windows)]
    let (helper_relpath, helper_sha256, helper_size, helper_mtime_secs, helper_mtime_nanos) =
        match (&staged.helper_path, &staged.helper_sha256) {
            (Some(path), Some(sha)) => {
                let h_meta = std::fs::symlink_metadata(path)?;
                let (h_secs, h_nanos) = file_mtime(&h_meta).map_err(LpmError::SelfUpdate)?;
                (
                    Some("lpm-sandbox-helper.exe".to_string()),
                    Some(sha.clone()),
                    Some(h_meta.len()),
                    Some(h_secs),
                    Some(h_nanos),
                )
            }
            _ => (None, None, None, None, None),
        };
    #[cfg(not(windows))]
    let (helper_relpath, helper_sha256, helper_size, helper_mtime_secs, helper_mtime_nanos) =
        (None, None, None, None, None);

    Ok(VerifiedCachedVersionManifest {
        schema_version: VERIFIED_MANIFEST_SCHEMA_VERSION,
        version: version.to_string(),
        executable_relpath: expected_executable_relpath().to_string(),
        manifest_sha256: staged.manifest_sha256.clone(),
        asset_sha256: staged.asset_sha256.clone(),
        signed_at: staged.signed_at.clone(),
        size: exe_meta.len(),
        mtime_secs,
        mtime_nanos,
        inode,
        cdhash,
        helper_relpath,
        helper_sha256,
        helper_size,
        helper_mtime_secs,
        helper_mtime_nanos,
    })
}

fn publish_staged_version_dir(
    staging_temp: tempfile::TempDir,
    final_dir: &Path,
    versions_root: &Path,
) -> Result<(), LpmError> {
    let old_aside = if std::fs::symlink_metadata(final_dir).is_ok() {
        let nanos = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let trash = versions_root.join(format!(".replaced-{}-{nanos}", std::process::id()));
        if let Err(err) = std::fs::rename(final_dir, &trash) {
            let staged_path = staging_temp.keep();
            let _ = remove_readonly_tree(&staged_path);
            return Err(LpmError::Io(err));
        }
        Some(trash)
    } else {
        None
    };

    let staged_path = staging_temp.keep();
    if let Err(err) = std::fs::rename(&staged_path, final_dir) {
        if let Some(ref trash) = old_aside {
            let _ = std::fs::rename(trash, final_dir);
        }
        let _ = remove_readonly_tree(&staged_path);
        return Err(LpmError::Io(err));
    }

    if let Some(trash) = old_aside {
        let _ = remove_readonly_tree(&trash);
    }
    Ok(())
}

fn remove_readonly_tree(path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if lpm_common::is_symlink_or_junction(&meta) {
            // Never traverse or chmod through a symlink/junction; remove the
            // link/junction entry itself (`remove_dir` for Windows junctions).
            return lpm_common::remove_path_entry(path);
        }
        if meta.is_dir() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
            }
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    let _ = remove_readonly_tree(&entry.path());
                }
            }
            return std::fs::remove_dir(path);
        }
        #[cfg(windows)]
        {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[expect(
                    clippy::permissions_set_readonly_false,
                    reason = "Windows requires clearing read-only before removing staged files"
                )]
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
        return std::fs::remove_file(path);
    }
    Ok(())
}

/// Replaces the current process (Unix `exec`) or forwards execution (Windows)
/// to the verified cached binary with `LPM_PM_SWITCHED=<target_version>`.
pub fn exec_switched_binary(
    executable_path: &Path,
    target_version: &lpm_semver::Version,
) -> Result<(), LpmError> {
    let mut cmd = std::process::Command::new(executable_path);
    cmd.args(std::env::args_os().skip(1)).env(
        lpm_common::child_env::LPM_PM_SWITCHED_ENV,
        target_version.to_string(),
    );

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        let err = cmd.exec();
        Err(LpmError::SelfUpdate(format!(
            "failed to execute cached lpm@{target_version} at {}: {err}",
            executable_path.display()
        )))
    }

    #[cfg(windows)]
    {
        let status = cmd.status().map_err(|err| {
            LpmError::SelfUpdate(format!(
                "failed to execute cached lpm@{target_version} at {}: {err}",
                executable_path.display()
            ))
        })?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_expected_manifest_sha256_accepts_sha256_ignores_sha512_and_rejects_unknown_suffixes() {
        let valid_hex = "a".repeat(64);
        assert_eq!(
            parse_expected_manifest_sha256(Some(&format!("sha256.{valid_hex}"))).unwrap(),
            Some(valid_hex.clone())
        );
        assert_eq!(
            parse_expected_manifest_sha256(Some(&format!("SHA256.{}", "A".repeat(64)))).unwrap(),
            Some(valid_hex)
        );
        assert_eq!(
            parse_expected_manifest_sha256(Some(&format!("sha512.{}", "b".repeat(128)))).unwrap(),
            None
        );
        assert!(parse_expected_manifest_sha256(Some("sha256.not-hex")).is_err());
        assert!(parse_expected_manifest_sha256(Some("sha256.deadbeef")).is_err());
        assert!(parse_expected_manifest_sha256(Some("sha512.short")).is_err());
        assert!(parse_expected_manifest_sha256(Some("sha384.deadbeef")).is_err());
        assert!(parse_expected_manifest_sha256(Some("build.meta")).is_err());
    }

    #[test]
    fn effective_current_version_uses_higher_of_nightly_build_and_compat_base() {
        let effective =
            effective_current_version_from("0.91.0-nightly.20261218.1", "0.90.0").unwrap();
        let target_between = lpm_semver::Version::parse("0.90.1").unwrap();
        assert!(
            target_between < effective,
            "0.90.1 must be classified as a downgrade relative to {effective}"
        );

        let stable = effective_current_version_from("0.91.0", "0.91.0").unwrap();
        assert_eq!(stable.to_string(), "0.91.0");
    }

    #[cfg(unix)]
    #[test]
    fn cached_version_lookup_hardens_fresh_umask0002_root_and_rejects_group_writable_or_tampered_cache()
     {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let tmp = tempfile::tempdir().unwrap();
        let lpm_root = tmp.path().join(".lpm");
        std::fs::create_dir_all(&lpm_root).unwrap();
        // Fresh ~/.lpm created under Linux umask 0002 (0775) before versions/ exists
        // is automatically tightened to 0755 on pre-stage validation.
        std::fs::set_permissions(&lpm_root, std::fs::Permissions::from_mode(0o775)).unwrap();
        validate_cache_roots_before_stage(&lpm_root).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&lpm_root)
                .unwrap()
                .permissions()
                .mode()
                & 0o022,
            0
        );

        let ver = lpm_semver::Version::parse("0.91.0").unwrap();
        let v_root = versions_root(&lpm_root);
        let v_dir = version_dir(&lpm_root, &ver);
        let exe_path = v_dir.join(expected_executable_relpath());
        std::fs::create_dir_all(exe_path.parent().unwrap()).unwrap();
        std::fs::set_permissions(&v_root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&v_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        std::fs::write(&exe_path, b"#!/bin/sh\necho lpm 0.91.0\n").unwrap();
        std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o555)).unwrap();

        let meta = std::fs::symlink_metadata(&exe_path).unwrap();
        let (mtime_secs, mtime_nanos) = file_mtime(&meta).unwrap();
        let manifest = VerifiedCachedVersionManifest {
            schema_version: VERIFIED_MANIFEST_SCHEMA_VERSION,
            version: ver.to_string(),
            executable_relpath: expected_executable_relpath().to_string(),
            manifest_sha256: "a".repeat(64),
            asset_sha256: "b".repeat(64),
            signed_at: "2026-12-01T00:00:00Z".to_string(),
            size: meta.len(),
            mtime_secs,
            mtime_nanos,
            inode: Some(meta.ino()),
            cdhash: None,
            helper_relpath: None,
            helper_sha256: None,
            helper_size: None,
            helper_mtime_secs: None,
            helper_mtime_nanos: None,
        };
        let manifest_path = v_dir.join(VERIFIED_MANIFEST_FILE_NAME);
        lpm_common::atomic_write::write_file_atomic_with_options(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).unwrap(),
            lpm_common::atomic_write::AtomicWriteOptions::new().owner_only(),
        )
        .unwrap();

        // Valid entry hits on tightened 0755 ~/.lpm + 0700 versions/.
        assert_eq!(
            lookup_verified_cached_version(&lpm_root, &ver, Some(&"a".repeat(64))),
            CacheLookup::Hit(exe_path.clone())
        );

        // Wrong declared +sha256 returns ManifestDigestMismatch (no re-download loop).
        assert_eq!(
            lookup_verified_cached_version(&lpm_root, &ver, Some(&"c".repeat(64))),
            CacheLookup::ManifestDigestMismatch {
                cached: "a".repeat(64),
                expected: "c".repeat(64),
            }
        );

        // Group-writable ~/.lpm (0775) once versions/ exists is rejected on both
        // pre-stage and lookup (shared-group swap defense).
        std::fs::set_permissions(&lpm_root, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(validate_cache_roots_before_stage(&lpm_root).is_err());
        assert!(matches!(
            lookup_verified_cached_version(&lpm_root, &ver, None),
            CacheLookup::Invalid(_)
        ));
        std::fs::set_permissions(&lpm_root, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Writable mode (0755 instead of 0555) rejects.
        std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            lookup_verified_cached_version(&lpm_root, &ver, None),
            CacheLookup::Invalid(_)
        ));

        // Modifying content changes size and rejects even if mode restored to 0555.
        std::fs::write(&exe_path, b"#!/bin/sh\necho tampered!\n").unwrap();
        std::fs::set_permissions(&exe_path, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert!(matches!(
            lookup_verified_cached_version(&lpm_root, &ver, None),
            CacheLookup::Invalid(_)
        ));

        // Group-readable versions_root (0755) rejects.
        std::fs::set_permissions(&v_root, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            lookup_verified_cached_version(&lpm_root, &ver, None),
            CacheLookup::Invalid(_)
        ));
        std::fs::set_permissions(&v_root, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Symlinked version dir rejects.
        let other = tmp.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        let sym_ver = lpm_semver::Version::parse("0.92.0").unwrap();
        std::os::unix::fs::symlink(&other, version_dir(&lpm_root, &sym_ver)).unwrap();
        assert!(matches!(
            lookup_verified_cached_version(&lpm_root, &sym_ver, None),
            CacheLookup::Invalid(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn fresh_lpm_root_tightening_preserves_sticky_bit_and_skips_non_not_found_errors() {
        use std::os::unix::fs::PermissionsExt as _;

        // 1. Sticky bit (01775 -> 01755) is preserved when clearing group-write.
        let tmp_sticky = tempfile::tempdir().unwrap();
        let sticky_root = tmp_sticky.path().join(".lpm");
        std::fs::create_dir_all(&sticky_root).unwrap();
        std::fs::set_permissions(&sticky_root, std::fs::Permissions::from_mode(0o1775)).unwrap();
        let before_mode = std::fs::symlink_metadata(&sticky_root)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(before_mode, 0o1775);

        tighten_fresh_umask_group_writable_lpm_root(&sticky_root).unwrap();
        let after_mode = std::fs::symlink_metadata(&sticky_root)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(after_mode, 0o1755);

        // 2. A non-NotFound error inspecting `versions/` (EACCES when search bit is absent
        // on non-root accounts) leaves `lpm_root` permissions untouched.
        if current_euid() != 0 {
            let tmp_perm = tempfile::tempdir().unwrap();
            let restricted_root = tmp_perm.path().join(".lpm");
            std::fs::create_dir_all(&restricted_root).unwrap();
            std::fs::set_permissions(&restricted_root, std::fs::Permissions::from_mode(0o660))
                .unwrap();

            let probe_err = std::fs::symlink_metadata(versions_root(&restricted_root)).unwrap_err();
            assert_eq!(probe_err.kind(), std::io::ErrorKind::PermissionDenied);

            tighten_fresh_umask_group_writable_lpm_root(&restricted_root).unwrap();
            let unchanged_mode = std::fs::symlink_metadata(&restricted_root)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            // Restore search bit before TempDir cleanup.
            std::fs::set_permissions(&restricted_root, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            assert_eq!(unchanged_mode, 0o660);
        }
    }
}
