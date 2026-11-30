use lpm_common::LpmError;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub(super) fn global_path() -> Result<PathBuf, LpmError> {
    Ok(crate::swift_manifest::paths::configuration_dir()?.join("registries.json"))
}

fn invalid(path: &Path, detail: impl std::fmt::Display) -> LpmError {
    LpmError::Swift(format!(
        "Invalid SwiftPM configuration at {}: {detail}. Correct the existing file before retrying.",
        path.display()
    ))
}

fn validate_object<'a>(
    path: &Path,
    value: &'a Value,
    keys: &[&str],
) -> Result<Option<&'a Value>, LpmError> {
    let mut current = value;
    for key in keys {
        let Some(next) = current.get(key) else {
            return Ok(None);
        };
        current = next;
    }
    if !current.is_object() {
        return Err(invalid(
            path,
            format!("{} must be an object", keys.join(".")),
        ));
    }
    Ok(Some(current))
}

fn validate_string(path: &Path, value: &Value, key: &str, location: &str) -> Result<(), LpmError> {
    if value.get(key).is_some_and(|field| !field.is_string()) {
        return Err(invalid(path, format!("{location}.{key} must be a string")));
    }
    Ok(())
}

/// An `authentication` entry's field path. SwiftPM keys the entries by
/// host, and a key written as a URL loses its userinfo and query, which can
/// hold a credential.
fn authentication_location(authority: &str) -> String {
    format!("authentication.{}", lpm_http::redact_url_secrets(authority))
}

fn validate(path: &Path, value: &Value, host: &str) -> Result<(), LpmError> {
    validate_object(path, value, &[])?;
    if value
        .get("version")
        .is_some_and(|version| version.as_u64() != Some(1))
    {
        return Err(invalid(path, "version must be 1"));
    }
    if let Some(authentication) = validate_object(path, value, &["authentication"])? {
        for (authority, entry) in authentication.as_object().into_iter().flatten() {
            if !entry.is_object() {
                return Err(invalid(
                    path,
                    format!("{} must be an object", authentication_location(authority)),
                ));
            }
            for key in ["type", "loginAPIPath"] {
                validate_string(path, entry, key, &authentication_location(authority))?;
            }
        }
    }
    for keys in [
        &["registries"][..],
        &["registries", "lpmdev"],
        &["security"],
        &["security", "default"],
        &["security", "default", "signing"],
        &["security", "scopeOverrides"],
        &["security", "scopeOverrides", "lpmdev"],
        &["security", "scopeOverrides", "lpmdev", "signing"],
        &["security", "registryOverrides"],
        &["security", "registryOverrides", host],
        &["security", "registryOverrides", host, "signing"],
    ] {
        if let Some(section) = validate_object(path, value, keys)? {
            if keys.last() == Some(&"signing") {
                validate_signing(path, section, &keys.join("."))?;
            }
            if keys == ["registries", "lpmdev"] {
                validate_string(path, section, "url", "registries.lpmdev")?;
                if section
                    .get("supportsAvailability")
                    .is_some_and(|value| !value.is_boolean())
                {
                    return Err(invalid(
                        path,
                        "registries.lpmdev.supportsAvailability must be a boolean",
                    ));
                }
            }
        }
    }
    // SwiftPM compares scopes without regard to case, so `LPMDEV` is the
    // `lpmdev` scope too.
    if let Some(scopes) = validate_object(path, value, &["security", "scopeOverrides"])? {
        for (scope, entry) in scopes.as_object().into_iter().flatten() {
            if !scope.eq_ignore_ascii_case("lpmdev") {
                continue;
            }
            let location = format!("security.scopeOverrides.{scope}");
            if !entry.is_object() {
                return Err(invalid(path, format!("{location} must be an object")));
            }
            if let Some(signing) = entry.get("signing") {
                if !signing.is_object() {
                    return Err(invalid(
                        path,
                        format!("{location}.signing must be an object"),
                    ));
                }
                validate_signing(path, signing, &format!("{location}.signing"))?;
            }
        }
    }
    if let Some(packages) = validate_object(path, value, &["security", "packageOverrides"])? {
        for (identity, entry) in packages.as_object().into_iter().flatten() {
            let is_lpm_package = identity
                .split_once('.')
                .is_some_and(|(scope, _)| scope.eq_ignore_ascii_case("lpmdev"));
            if !is_lpm_package {
                continue;
            }
            let location = format!("security.packageOverrides.{identity}");
            if !entry.is_object() {
                return Err(invalid(path, format!("{location} must be an object")));
            }
            if let Some(signing) = entry.get("signing") {
                if !signing.is_object() {
                    return Err(invalid(
                        path,
                        format!("{location}.signing must be an object"),
                    ));
                }
                validate_signing(path, signing, &format!("{location}.signing"))?;
            }
        }
    }
    Ok(())
}

/// SwiftPM reads a signing field that's `null` as one that's absent.
fn validate_signing(path: &Path, signing: &Value, location: &str) -> Result<(), LpmError> {
    let set = |key: &str| signing.get(key).filter(|value| !value.is_null());
    for key in [
        "onUnsigned",
        "onUntrustedCertificate",
        "trustedRootCertificatesPath",
    ] {
        if set(key).is_some_and(|value| !value.is_string()) {
            return Err(invalid(path, format!("{location}.{key} must be a string")));
        }
    }
    if set("includeDefaultTrustedRootCertificates").is_some_and(|value| !value.is_boolean()) {
        return Err(invalid(
            path,
            format!("{location}.includeDefaultTrustedRootCertificates must be a boolean"),
        ));
    }
    Ok(())
}

fn directory(path: &Path, create: bool) -> Result<(), LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_dir() || lpm_common::is_symlink_or_junction(&metadata) => Err(
            invalid(path, "configuration directory must be a real directory"),
        ),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(());
            }
            let parent = path
                .parent()
                .ok_or_else(|| invalid(path, "missing parent directory"))?;
            directory(parent, true)?;
            match std::fs::create_dir(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(invalid(path, error)),
            }
            directory(path, false)
        }
        Err(error) => Err(invalid(path, error)),
    }
}

fn directories(path: &Path, create: bool) -> Result<(), LpmError> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid(path, "missing parent directory"))?;
    let swiftpm = parent
        .parent()
        .ok_or_else(|| invalid(path, "missing SwiftPM directory"))?;
    directory(swiftpm, create)?;
    directory(parent, create)
}

fn regular_file(path: &Path, metadata: &std::fs::Metadata) -> Result<(), LpmError> {
    if !metadata.is_file() || lpm_common::is_symlink_or_junction(metadata) {
        return Err(invalid(
            path,
            "expected a regular file, not a link or special file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.nlink() != 1 {
            return Err(invalid(
                path,
                "hard-linked configuration files are unsupported",
            ));
        }
    }
    Ok(())
}

pub(super) type FileStamp = (u128, u64);
type CheckedRead = (Option<String>, Option<FileStamp>);

fn metadata_stamp(metadata: &std::fs::Metadata) -> Option<FileStamp> {
    let modified = metadata.modified().ok()?;
    let nanos = modified
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    Some((nanos, metadata.len()))
}

fn open_regular_nofollow(
    path: &Path,
) -> Result<Option<(std::fs::File, std::fs::Metadata)>, LpmError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(invalid(
                path,
                "expected a regular file, not a link or special file",
            ));
        }
        Err(error) => return Err(invalid(path, error)),
    };
    let metadata = file.metadata().map_err(|error| invalid(path, error))?;
    regular_file(path, &metadata)?;
    Ok(Some((file, metadata)))
}

fn read_checked_with_stamp(path: &Path) -> Result<CheckedRead, LpmError> {
    let Some((mut file, metadata)) = open_regular_nofollow(path)? else {
        return Ok((None, None));
    };
    let stamp = metadata_stamp(&metadata);
    let bytes = lpm_common::read_opened_file_capped(
        &mut file,
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        metadata.len(),
    )
    .map_err(|error| invalid(path, error))?;
    let text = String::from_utf8(bytes).map_err(|error| invalid(path, error))?;
    Ok((Some(text), stamp))
}

fn read_checked(path: &Path) -> Result<Option<String>, LpmError> {
    read_checked_with_stamp(path).map(|(text, _)| text)
}

fn read(path: &Path) -> Result<Option<String>, LpmError> {
    directories(path, false)?;
    read_checked(path)
}

pub(super) fn load(path: &Path, host: &str) -> Result<Value, LpmError> {
    parse(path, read(path)?.as_deref(), host)
}

fn parse(path: &Path, original: Option<&str>, host: &str) -> Result<Value, LpmError> {
    let config = match original {
        Some(content) => serde_json::from_str(content).map_err(|error| invalid(path, error))?,
        None => serde_json::json!({"version": 1}),
    };
    validate(path, &config, host)?;
    Ok(config)
}

fn open_lock_file(lock_path: &Path) -> Result<std::fs::File, LpmError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let lock_file = options
        .open(lock_path)
        .map_err(|error| invalid(lock_path, error))?;
    regular_file(lock_path, &lock_file.metadata()?)?;
    Ok(lock_file)
}

/// Holds the lock file at `lock_path`, which must be a regular file and is
/// never followed through a link.
pub(super) fn exclusive_lock(
    lock_path: &Path,
) -> Result<lpm_common::paths::SingleFileExclusiveLockHandle, LpmError> {
    let lock_file = open_lock_file(lock_path)?;
    lpm_common::paths::acquire_single_file_exclusive_lock_from_file(lock_file)
}

/// Holds the lock file at `lock_path`, failing if another process holds it
/// beyond `timeout`.
pub(super) fn exclusive_lock_within(
    lock_path: &Path,
    timeout: std::time::Duration,
) -> Result<lpm_common::paths::SingleFileExclusiveLockHandle, LpmError> {
    let lock_file = open_lock_file(lock_path)?;
    lpm_common::paths::acquire_single_file_exclusive_lock_from_file_within(lock_file, timeout)?
        .ok_or_else(|| {
            LpmError::Swift(format!(
                "Timed out waiting for SwiftPM registry lock at {}",
                lock_path.display()
            ))
        })
}

/// Holds the lock file at `lock_path`, waking promptly if `cancel` is signalled
/// while another process holds the lock.
fn exclusive_lock_cancelable(
    lock_path: &Path,
    cancel: Option<&crate::swift_manifest::ProcessCancellation>,
) -> Result<lpm_common::paths::SingleFileExclusiveLockHandle, LpmError> {
    let Some(cancel) = cancel else {
        return exclusive_lock(lock_path);
    };
    const LOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(15);
    loop {
        if cancel.is_cancelled() {
            return Err(LpmError::Swift(
                "SwiftPM registry configuration update was cancelled".into(),
            ));
        }
        let lock_file = open_lock_file(lock_path)?;
        if let Some(guard) =
            lpm_common::paths::try_acquire_single_file_exclusive_lock_from_file(lock_file)?
        {
            return Ok(guard);
        }
        if cancel.wait_cancelled_for(LOCK_POLL_INTERVAL) {
            return Err(LpmError::Swift(
                "SwiftPM registry configuration update was cancelled".into(),
            ));
        }
    }
}

pub(super) fn update(
    path: &Path,
    host: &str,
    mutate: impl FnOnce(&mut Value) -> Result<(), LpmError>,
) -> Result<bool, LpmError> {
    update_with_post_commit_cancelable_hook(path, host, None, mutate, || {}, |(), _, _| Ok(()))
}

pub(super) fn update_cancelable(
    path: &Path,
    host: &str,
    cancel: Option<&crate::swift_manifest::ProcessCancellation>,
    mutate: impl FnOnce(&mut Value) -> Result<(), LpmError>,
) -> Result<bool, LpmError> {
    update_with_post_commit_cancelable_hook(path, host, cancel, mutate, || {}, |(), _, _| Ok(()))
}

#[cfg(test)]
pub(super) fn update_cancelable_with_before_commit_hook(
    path: &Path,
    host: &str,
    cancel: Option<&crate::swift_manifest::ProcessCancellation>,
    mutate: impl FnOnce(&mut Value) -> Result<(), LpmError>,
    before_commit: impl FnOnce(),
) -> Result<bool, LpmError> {
    update_with_post_commit_cancelable_hook(
        path,
        host,
        cancel,
        mutate,
        before_commit,
        |(), _, _| Ok(()),
    )
}

pub(super) fn update_with_post_commit<T>(
    path: &Path,
    host: &str,
    mutate: impl FnOnce(&mut Value) -> Result<T, LpmError>,
    post_commit: impl FnOnce(T, bool, Option<(u128, u64)>) -> Result<(), LpmError>,
) -> Result<bool, LpmError> {
    update_with_post_commit_cancelable_hook(path, host, None, mutate, || {}, post_commit)
}

fn verify_unchanged_before_commit(
    path: &Path,
    original: Option<&str>,
    original_stamp: Option<FileStamp>,
) -> Result<(), LpmError> {
    let Some((mut file, metadata)) = open_regular_nofollow(path)? else {
        return if original.is_none() && original_stamp.is_none() {
            Ok(())
        } else {
            Err(invalid(path, "file changed during setup"))
        };
    };
    let current_stamp = metadata_stamp(&metadata);
    // Short-circuit on `fstat` stamp mismatch without reading up to 16 MiB.
    if current_stamp != original_stamp {
        return Err(invalid(path, "file changed during setup"));
    }
    let bytes = lpm_common::read_opened_file_capped(
        &mut file,
        path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        metadata.len(),
    )
    .map_err(|error| invalid(path, error))?;
    let current = String::from_utf8(bytes).map_err(|error| invalid(path, error))?;
    if original != Some(current.as_str()) {
        return Err(invalid(path, "file changed during setup"));
    }
    Ok(())
}

fn update_with_post_commit_cancelable_hook<T>(
    path: &Path,
    host: &str,
    cancel: Option<&crate::swift_manifest::ProcessCancellation>,
    mutate: impl FnOnce(&mut Value) -> Result<T, LpmError>,
    before_commit: impl FnOnce(),
    post_commit: impl FnOnce(T, bool, Option<(u128, u64)>) -> Result<(), LpmError>,
) -> Result<bool, LpmError> {
    let check_cancel = || -> Result<(), LpmError> {
        if cancel.is_some_and(crate::swift_manifest::ProcessCancellation::is_cancelled) {
            return Err(LpmError::Swift(
                "SwiftPM registry configuration update was cancelled".into(),
            ));
        }
        Ok(())
    };
    check_cancel()?;
    directories(path, true)?;
    let _guard = exclusive_lock_cancelable(&path.with_file_name(".lpm-registries.lock"), cancel)?;
    check_cancel()?;
    let (original, original_stamp) = read_checked_with_stamp(path)?;
    let mut config = parse(path, original.as_deref(), host)?;
    let before = config.clone();
    let state = mutate(&mut config)?;
    if config == before {
        post_commit(state, false, original_stamp)?;
        return Ok(false);
    }
    validate(path, &config, host)?;
    let rendered = serde_json::to_string_pretty(&config)?;
    if rendered.len() as u64 > lpm_common::CONFIG_FILE_SIZE_CAP_BYTES {
        return Err(invalid(
            path,
            "updated configuration exceeds the size limit",
        ));
    }
    check_cancel()?;
    // Re-validate parent directories after `mutate` (which may run an external
    // `swift` subprocess) so a symlink swap cannot redirect the atomic write.
    directories(path, false)?;
    verify_unchanged_before_commit(path, original.as_deref(), original_stamp)?;
    before_commit();
    check_cancel()?;
    lpm_common::write_file_atomic(path, rendered).map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "failed to write SwiftPM configuration at {}: {error}",
                path.display()
            ),
        ))
    })?;
    post_commit(state, true, original_stamp)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_malformed_authentication_entry_is_named_without_its_credentials() {
        let path = Path::new("registries.json");
        for authority in [
            "https://x-access-token:SWIFT-AUTH-SECRET@registry.example.com/?token=SWIFT-QUERY-SECRET",
            "x-access-token:SWIFT-AUTH-SECRET@registry.example.com",
        ] {
            for entry in [serde_json::json!("token"), serde_json::json!({"type": 7})] {
                let config = serde_json::json!({ "authentication": { (authority): entry } });

                let error = validate(path, &config, "lpm.dev").unwrap_err();

                let message = error.to_string();
                assert!(message.contains("registry.example.com"), "{message}");
                for secret in ["SWIFT-AUTH-SECRET", "SWIFT-QUERY-SECRET", "x-access-token"] {
                    assert!(!message.contains(secret), "{message}");
                }
            }
        }
    }
}
