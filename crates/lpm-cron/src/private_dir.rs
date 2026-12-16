use crate::CronError;
use std::path::Path;

/// Creates `directory` owner-only (`0700` on Unix), rejecting symlinks or
/// directories owned by another user.
#[cfg(unix)]
pub fn ensure_private_directory(directory: &Path) -> Result<(), CronError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

    match std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
    {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(CronError::Io(error)),
    }
    let metadata = std::fs::symlink_metadata(directory)?;
    if !metadata.is_dir() || metadata.uid() != effective_uid() {
        return Err(CronError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} is not a private directory owned by the current user",
                directory.display()
            ),
        )));
    }
    if metadata.mode() & 0o077 != 0 {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(windows)]
pub fn ensure_private_directory(directory: &Path) -> Result<(), CronError> {
    if let Some(parent) = directory.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if !directory.exists() {
        let sddl = lpm_common::owner_only::owner_only_directory_dacl()?;
        match lpm_common::owner_only::create_directory_in_place(directory, &sddl) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(CronError::Io(error)),
        }
    }
    if !std::fs::symlink_metadata(directory)?.is_dir() {
        return Err(CronError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is not a directory", directory.display()),
        )));
    }
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
pub fn ensure_private_directory(directory: &Path) -> Result<(), CronError> {
    std::fs::create_dir_all(directory)?;
    if !std::fs::symlink_metadata(directory)?.is_dir() {
        return Err(CronError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} is not a directory", directory.display()),
        )));
    }
    Ok(())
}

/// Checks whether a project working directory is safe to execute unattended
/// jobs in: must exist, be a real directory, owned by the current user, and
/// not world-writable on Unix.
#[cfg(unix)]
pub fn verify_safe_project_dir(directory: &Path) -> Result<(), CronError> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = std::fs::metadata(directory).map_err(|error| {
        CronError::ProjectMissing(format!("{}: {error}", directory.display()))
    })?;
    if !metadata.is_dir() {
        return Err(CronError::ProjectMissing(format!(
            "{} is not a directory",
            directory.display()
        )));
    }
    if metadata.uid() != effective_uid() {
        return Err(CronError::ProjectMissing(format!(
            "{} is not owned by the current user",
            directory.display()
        )));
    }
    if metadata.mode() & 0o002 != 0 {
        return Err(CronError::ProjectMissing(format!(
            "{} is world-writable; refusing unattended cron execution",
            directory.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn verify_safe_project_dir(directory: &Path) -> Result<(), CronError> {
    let metadata = std::fs::metadata(directory).map_err(|error| {
        CronError::ProjectMissing(format!("{}: {error}", directory.display()))
    })?;
    if !metadata.is_dir() {
        return Err(CronError::ProjectMissing(format!(
            "{} is not a directory",
            directory.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}
