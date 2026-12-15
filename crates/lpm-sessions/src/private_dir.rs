use std::path::Path;

use lpm_common::LpmError;

/// Creates `directory` owner-only, or accepts it when it already is a
/// folder the current user owns and not a link to another one.
#[cfg(unix)]
pub(crate) fn ensure_private_directory(directory: &Path) -> Result<(), LpmError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

    match std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
    {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(LpmError::Io(error)),
    }
    let metadata = std::fs::symlink_metadata(directory)?;
    if !metadata.is_dir() || !owned_by_current_user(&metadata) {
        return Err(not_a_private_directory(directory));
    }
    if metadata.mode() & 0o077 != 0 {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Creates `directory`, or accepts it when it already is a folder and not a
/// link or junction to another one. Files written in it carry their own
/// owner-only access list.
#[cfg(not(unix))]
pub(crate) fn ensure_private_directory(directory: &Path) -> Result<(), LpmError> {
    std::fs::create_dir_all(directory)?;
    if !std::fs::symlink_metadata(directory)?.is_dir() {
        return Err(not_a_private_directory(directory));
    }
    Ok(())
}

/// Whether private state may be read from `directory`: it is missing, or a
/// folder the current user owns and not a link to another one. Unlike
/// [`ensure_private_directory`], it changes nothing.
pub(crate) fn may_read_private_state_in(directory: &Path) -> bool {
    match std::fs::symlink_metadata(directory) {
        Ok(metadata) => metadata.is_dir() && owned_by_current_user(&metadata),
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

#[cfg(unix)]
fn owned_by_current_user(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    metadata.uid() == effective_uid()
}

/// Files in it carry their own owner-only access list.
#[cfg(not(unix))]
fn owned_by_current_user(_metadata: &std::fs::Metadata) -> bool {
    true
}

fn not_a_private_directory(directory: &Path) -> LpmError {
    LpmError::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!(
            "{} is not a folder the current user owns",
            directory.display()
        ),
    ))
}

#[cfg(unix)]
pub(crate) fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}
