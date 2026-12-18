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
/// Corepack `+sha512.<hex>` suffixes refer to npm tarballs rather than native
/// LPM release binaries and are ignored (full Sigstore verification still runs).
pub fn parse_expected_manifest_sha256(
    integrity_suffix: Option<&str>,
) -> Result<Option<String>, LpmError> {
    let Some(suffix) = integrity_suffix else {
        return Ok(None);
    };
    let trimmed = suffix.trim();
    if let Some(hex) = trimmed.strip_prefix("sha256.") {
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Some(hex.to_ascii_lowercase()));
        }
        return Err(LpmError::PackageJson(format!(
            "invalid packageManager `+sha256` suffix `{trimmed}`: expected 64 hexadecimal characters"
        )));
    }
    if trimmed.starts_with("sha512.") {
        return Ok(None);
    }
    Ok(None)
}

pub fn versions_root(lpm_root: &Path) -> PathBuf {
    lpm_root.join(VERSIONS_DIR_NAME)
}

pub fn version_dir(lpm_root: &Path, version: &lpm_semver::Version) -> PathBuf {
    versions_root(lpm_root).join(version.to_string())
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn validate_unix_directory(path: &Path, require_owner_only: bool) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("could not inspect {}: {e}", path.display()))?;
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
    if require_owner_only {
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} must be owner-only (0700), found mode {mode:04o}",
                path.display()
            ));
        }
    } else if mode & 0o022 != 0 {
        return Err(format!(
            "{} must not be group- or world-writable, found mode {mode:04o}",
            path.display()
        ));
    }
    Ok(())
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

    match std::fs::symlink_metadata(&v_dir) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return CacheLookup::Miss,
        Err(err) => {
            return CacheLookup::Invalid(format!(
                "could not inspect cached version directory {}: {err}",
                v_dir.display()
            ));
        }
    }

    #[cfg(unix)]
    {
        if let Err(reason) = validate_unix_directory(lpm_root, false) {
            return CacheLookup::Invalid(reason);
        }
        if let Err(reason) = validate_unix_directory(&v_root, true) {
            return CacheLookup::Invalid(reason);
        }
        if let Err(reason) = validate_unix_directory(&v_dir, true) {
            return CacheLookup::Invalid(reason);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = &v_root;
        match std::fs::symlink_metadata(&v_dir) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            _ => {
                return CacheLookup::Invalid(format!(
                    "{} must be a real directory",
                    v_dir.display()
                ));
            }
        }
    }

    let manifest_path = v_dir.join(VERIFIED_MANIFEST_FILE_NAME);
    #[cfg(unix)]
    if let Err(reason) = validate_unix_regular_file(&manifest_path, false) {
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
    if let Some(expected) = expected_manifest_sha256
        && !manifest.manifest_sha256.eq_ignore_ascii_case(expected)
    {
        return CacheLookup::Invalid(format!(
            "cached manifest SHA-256 ({}) does not match declared +sha256.{expected}",
            manifest.manifest_sha256
        ));
    }

    // Walk intermediate path components to ensure no symlink was inserted.
    let rel = Path::new(&manifest.executable_relpath);
    let mut cursor = v_dir.clone();
    let components: Vec<_> = rel.components().collect();
    for comp in components.iter().take(components.len().saturating_sub(1)) {
        cursor.push(comp);
        #[cfg(unix)]
        if let Err(reason) = validate_unix_directory(&cursor, false) {
            return CacheLookup::Invalid(reason);
        }
        #[cfg(not(unix))]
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
    #[cfg(not(unix))]
    let exe_meta = match std::fs::symlink_metadata(&executable_path) {
        Ok(meta)
            if !meta.file_type().is_symlink()
                && meta.is_file()
                && meta.permissions().readonly() =>
        {
            meta
        }
        Ok(_) => {
            return CacheLookup::Invalid(format!(
                "{} must be a read-only regular file",
                executable_path.display()
            ));
        }
        Err(err) => {
            return CacheLookup::Invalid(format!(
                "could not inspect {}: {err}",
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
    if let Some(helper_rel) = manifest.helper_relpath.as_deref() {
        if helper_rel != "lpm-sandbox-helper.exe" {
            return CacheLookup::Invalid(format!(
                "unexpected cached sandbox helper path `{helper_rel}`"
            ));
        }
        let helper_path = v_dir.join(helper_rel);
        let helper_meta = match std::fs::symlink_metadata(&helper_path) {
            Ok(meta)
                if !meta.file_type().is_symlink()
                    && meta.is_file()
                    && meta.permissions().readonly() =>
            {
                meta
            }
            Ok(_) => {
                return CacheLookup::Invalid(format!(
                    "{} must be a read-only regular file",
                    helper_path.display()
                ));
            }
            Err(err) => {
                return CacheLookup::Invalid(format!(
                    "could not inspect {}: {err}",
                    helper_path.display()
                ));
            }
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

    CacheLookup::Hit(executable_path)
}

fn ensure_owner_only_dir(path: &Path) -> Result<(), LpmError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(LpmError::SelfUpdate(format!(
                "{} must be a real directory",
                path.display()
            )));
        }
    } else {
        std::fs::create_dir_all(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        validate_unix_directory(path, true).map_err(LpmError::SelfUpdate)?;
    }
    Ok(())
}

/// Authorizes the switch (minimum security floor + anti-downgrade check) and
/// attempts to resolve an already-verified cached binary synchronously without
/// starting a Tokio runtime.
///
/// Returns `Ok(Some(exe_path))` on a verified cache hit ready to exec, or
/// `Ok(None)` when async download and Sigstore verification is required.
pub fn authorize_and_try_sync_cache_hit(
    request: &PackageManagerSwitchRequest,
) -> Result<Option<PathBuf>, LpmError> {
    let current_str = crate::build_version::engine_compatibility_version();
    let current = lpm_semver::Version::parse(current_str)
        .or_else(|_| lpm_semver::Version::parse(crate::build_version::version()))
        .map_err(|e| LpmError::Config(format!("invalid running LPM version: {e}")))?;
    let global = GlobalConfig::load_checked()?;

    crate::security_approval::authorize_package_manager_auto_switch(
        &request.target_version,
        &current,
        &global,
    )?;

    let lpm_root = LpmRoot::from_env()?.root().to_path_buf();
    match lookup_verified_cached_version(
        &lpm_root,
        &request.target_version,
        request.expected_manifest_sha256.as_deref(),
    ) {
        CacheLookup::Hit(exe_path) => Ok(Some(exe_path)),
        CacheLookup::Miss => {
            if request.offline {
                return Err(LpmError::Network(format!(
                    "cannot auto-switch to lpm@{} while offline: version is not cached in {}",
                    request.target_version,
                    version_dir(&lpm_root, &request.target_version).display()
                )));
            }
            Ok(None)
        }
        CacheLookup::Invalid(reason) => {
            if request.offline {
                return Err(LpmError::SelfUpdate(format!(
                    "cached lpm@{} failed integrity verification ({reason}) and cannot be re-downloaded while offline",
                    request.target_version
                )));
            }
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

/// Downloads, cryptographically verifies, caches into `~/.lpm/versions/<ver>/`,
/// and executes the requested LPM release binary.
pub async fn download_and_exec(request: &PackageManagerSwitchRequest) -> Result<(), LpmError> {
    if let Some(exe_path) = authorize_and_try_sync_cache_hit(request)? {
        return exec_switched_binary(&exe_path, &request.target_version);
    }

    let lpm_root = LpmRoot::from_env()?.root().to_path_buf();
    if !lpm_root.exists() {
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

    // Re-check under the exclusive per-version lock in case another process
    // finished staging the exact same version while we waited.
    if let CacheLookup::Hit(exe_path) = lookup_verified_cached_version(
        &lpm_root,
        &request.target_version,
        request.expected_manifest_sha256.as_deref(),
    ) {
        return exec_switched_binary(&exe_path, &request.target_version);
    }

    let staging_temp = tempfile::Builder::new()
        .prefix(&format!(".staging-{}-", request.target_version))
        .tempdir_in(&v_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(staging_temp.path(), std::fs::Permissions::from_mode(0o700))?;
    }

    let version_str = request.target_version.to_string();
    let staged = self_update::stage_verified_version_into(
        &version_str,
        staging_temp.path(),
        request.expected_manifest_sha256.as_deref(),
        !request.json_output,
    )
    .await?;

    let manifest = build_verified_manifest(&version_str, &staged)?;
    let manifest_json = serde_json::to_vec_pretty(&manifest)?;
    lpm_common::atomic_write::write_file_atomic(
        &staging_temp.path().join(VERIFIED_MANIFEST_FILE_NAME),
        &manifest_json,
    )?;

    let final_dir = version_dir(&lpm_root, &request.target_version);
    publish_staged_version_dir(staging_temp, &final_dir, &v_root)?;

    match lookup_verified_cached_version(
        &lpm_root,
        &request.target_version,
        request.expected_manifest_sha256.as_deref(),
    ) {
        CacheLookup::Hit(exe_path) => exec_switched_binary(&exe_path, &request.target_version),
        CacheLookup::Miss | CacheLookup::Invalid(_) => Err(LpmError::SelfUpdate(format!(
            "newly staged lpm@{version_str} failed post-publish verification in {}",
            final_dir.display()
        ))),
    }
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
    let staged_path = staging_temp.keep();
    let old_aside = if std::fs::symlink_metadata(final_dir).is_ok() {
        let nanos = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let trash = versions_root.join(format!(".replaced-{}-{nanos}", std::process::id()));
        std::fs::rename(final_dir, &trash)?;
        Some(trash)
    } else {
        None
    };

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
        if meta.is_dir() && !meta.file_type().is_symlink() {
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
    fn parse_expected_manifest_sha256_accepts_sha256_and_ignores_corepack_sha512() {
        let valid_hex = "a".repeat(64);
        assert_eq!(
            parse_expected_manifest_sha256(Some(&format!("sha256.{valid_hex}"))).unwrap(),
            Some(valid_hex)
        );
        assert_eq!(
            parse_expected_manifest_sha256(Some(&format!("sha512.{}", "b".repeat(128)))).unwrap(),
            None
        );
        assert!(parse_expected_manifest_sha256(Some("sha256.not-hex")).is_err());
        assert!(parse_expected_manifest_sha256(Some("sha256.deadbeef")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn cached_version_lookup_accepts_valid_entry_and_rejects_mode_mtime_size_and_symlink_tampering()
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let tmp = tempfile::tempdir().unwrap();
        let lpm_root = tmp.path().join(".lpm");
        std::fs::create_dir_all(&lpm_root).unwrap();
        std::fs::set_permissions(&lpm_root, std::fs::Permissions::from_mode(0o700)).unwrap();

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
        std::fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        // Valid entry hits.
        assert_eq!(
            lookup_verified_cached_version(&lpm_root, &ver, Some(&"a".repeat(64))),
            CacheLookup::Hit(exe_path.clone())
        );

        // Wrong declared +sha256 rejects.
        assert!(matches!(
            lookup_verified_cached_version(&lpm_root, &ver, Some(&"c".repeat(64))),
            CacheLookup::Invalid(_)
        ));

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
}
