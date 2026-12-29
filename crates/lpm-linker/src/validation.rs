use lpm_common::{LpmError, is_symlink_or_junction, validate_portable_command_name};
use std::path::{Component, Path, PathBuf};

/// Remove a legacy project self-link (`node_modules/<self_package_name> -> ..`
/// or `../..`, or an absolute link/junction resolving to `project_dir`) left
/// behind by earlier LPM installs.
///
/// Returns `Ok(true)` only when a verified self-link was removed. Never deletes
/// real directories, declared dependencies, or symlinks pointing anywhere other
/// than `project_dir`, and never traverses a symlinked `node_modules` or
/// `@scope` directory.
pub fn cleanup_stale_self_link(
    project_dir: &Path,
    self_package_name: Option<&str>,
    is_declared_dependency: bool,
) -> Result<bool, LpmError> {
    if is_declared_dependency {
        return Ok(false);
    }
    let Some(self_name) = self_package_name else {
        return Ok(false);
    };
    if !is_safe_node_modules_entry_name(self_name) {
        return Ok(false);
    }

    #[cfg(unix)]
    {
        cleanup_stale_self_link_unix(project_dir, self_name)
    }
    #[cfg(windows)]
    {
        cleanup_stale_self_link_windows(project_dir, self_name)
    }
}

fn self_link_target_points_to_project(
    raw_target: &Path,
    link_path: &Path,
    project_dir: &Path,
    is_scoped: bool,
) -> bool {
    let expected_rel = if is_scoped {
        Path::new("../..")
    } else {
        Path::new("..")
    };
    let is_expected_relative =
        raw_target == expected_rel || (is_scoped && raw_target == Path::new(r"..\.."));
    if is_expected_relative {
        return true;
    }
    raw_target.is_absolute()
        && (lpm_common::link_targets_equivalent(raw_target, link_path, project_dir)
            || project_dir.canonicalize().ok().is_some_and(|canon_proj| {
                lpm_common::link_targets_equivalent(raw_target, link_path, &canon_proj)
                    || raw_target
                        .canonicalize()
                        .ok()
                        .is_some_and(|canon_target| canon_target == canon_proj)
            }))
}

#[cfg(unix)]
fn cleanup_stale_self_link_unix(project_dir: &Path, self_name: &str) -> Result<bool, LpmError> {
    use rustix::fs::{AtFlags, CWD, Mode, OFlags, openat, readlinkat, unlinkat};
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let nm = project_dir.join("node_modules");
    let open_dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(nm_fd) = openat(CWD, &nm, open_dir_flags, Mode::empty()) else {
        return Ok(false);
    };

    let (scope_name, leaf_name) = match self_name.split_once('/') {
        Some((scope, pkg)) => (Some(scope), pkg),
        None => (None, self_name),
    };
    let scope_fd = if let Some(scope) = scope_name {
        match openat(&nm_fd, scope, open_dir_flags, Mode::empty()) {
            Ok(fd) => Some(fd),
            Err(_) => return Ok(false),
        }
    } else {
        None
    };
    let parent_fd = scope_fd.as_ref().unwrap_or(&nm_fd);

    let Ok(raw_target_cstr) = readlinkat(parent_fd, leaf_name, Vec::new()) else {
        // EINVAL / ENOENT / ELOOP: entry is absent or not a symlink.
        return Ok(false);
    };
    let raw_target = PathBuf::from(OsStr::from_bytes(raw_target_cstr.as_bytes()));
    let link_path = nm.join(self_name);
    if !self_link_target_points_to_project(
        &raw_target,
        &link_path,
        project_dir,
        scope_name.is_some(),
    ) {
        return Ok(false);
    }

    match unlinkat(parent_fd, leaf_name, AtFlags::empty()) {
        Ok(()) => {}
        Err(err) if err == rustix::io::Errno::NOENT => return Ok(false),
        Err(err) => {
            return Err(LpmError::Store(format!(
                "failed to remove stale self-link at {}: {err}",
                link_path.display()
            )));
        }
    }

    if let Some(scope) = scope_name {
        drop(scope_fd);
        let _ = unlinkat(&nm_fd, scope, AtFlags::REMOVEDIR);
    }
    Ok(true)
}

#[cfg(windows)]
fn cleanup_stale_self_link_windows(project_dir: &Path, self_name: &str) -> Result<bool, LpmError> {
    let nm = project_dir.join("node_modules");
    let Ok(nm_meta) = nm.symlink_metadata() else {
        return Ok(false);
    };
    if !nm_meta.is_dir() || is_symlink_or_junction(&nm_meta) {
        return Ok(false);
    }

    let scope_dir = if let Some((scope, _)) = self_name.split_once('/') {
        let dir = nm.join(scope);
        let Ok(scope_meta) = dir.symlink_metadata() else {
            return Ok(false);
        };
        if !scope_meta.is_dir() || is_symlink_or_junction(&scope_meta) {
            return Ok(false);
        }
        Some(dir)
    } else {
        None
    };

    let link_path = nm.join(self_name);
    let Ok(link_meta) = link_path.symlink_metadata() else {
        return Ok(false);
    };
    if !is_symlink_or_junction(&link_meta) {
        return Ok(false);
    }

    let Ok(raw_target) = std::fs::read_link(&link_path) else {
        return Ok(false);
    };
    if !self_link_target_points_to_project(
        &raw_target,
        &link_path,
        project_dir,
        scope_dir.is_some(),
    ) {
        return Ok(false);
    }

    match lpm_common::symlink::remove_symlink_or_junction_entry(&link_path) {
        Ok(()) => {}
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound
                && link_path.symlink_metadata().is_err() =>
        {
            return Ok(false);
        }
        Err(err) => {
            return Err(LpmError::Store(format!(
                "failed to remove stale self-link at {}: {err}",
                link_path.display()
            )));
        }
    }

    if let Some(scope_dir) = scope_dir {
        let _ = std::fs::remove_dir(&scope_dir);
    }
    Ok(true)
}

/// Best-effort check of `<project>/package.json` for whether `package_name` is
/// explicitly declared in any dependency table. Used by direct linker callers
/// that do not pass the parsed manifest.
pub(crate) fn manifest_declares_dependency(project_dir: &Path, package_name: &str) -> bool {
    let Ok(raw) = lpm_common::read_text_file_capped_nofollow(
        &project_dir.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw))
    else {
        return false;
    };
    [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ]
    .iter()
    .any(|field| {
        val.get(*field)
            .and_then(|v| v.as_object())
            .is_some_and(|map| map.contains_key(package_name))
    })
}

pub use lpm_common::{is_safe_node_modules_entry_name, is_valid_hoisted_rel_path};

pub(crate) fn filter_node_modules_entry_name(
    name: String,
    package_name: &str,
    version: &str,
    context: &str,
) -> Option<String> {
    if is_safe_node_modules_entry_name(&name) {
        Some(name)
    } else {
        tracing::warn!("skipping unsafe {context} name {name:?} for {package_name}@{version}");
        None
    }
}

pub(crate) fn ensure_real_dir(path: &Path, label: &str) -> Result<(), LpmError> {
    ensure_real_dir_with_prefix(path, label, "")
}

/// Make sure that a project can use a real `node_modules` directory.
///
/// This function does not create the directory. A missing path is valid.
pub fn validate_project_node_modules(project_dir: &Path) -> Result<(), LpmError> {
    let node_modules = project_dir.join("node_modules");
    match node_modules.symlink_metadata() {
        Ok(metadata) => validate_project_node_modules_metadata(&node_modules, &metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(node_modules_io_error("inspect", &node_modules, error)),
    }
}

/// Create a project `node_modules` directory or make sure that it is real.
pub fn ensure_project_node_modules(project_dir: &Path) -> Result<(), LpmError> {
    ensure_project_node_modules_dir(&project_dir.join("node_modules"))
}

pub(crate) fn ensure_project_node_modules_dir(path: &Path) -> Result<(), LpmError> {
    ensure_project_node_modules_dir_with_status(path).map(|_| ())
}

/// Create `path` or verify it is a real directory, returning `Ok(true)` only
/// when this call freshly created the directory.
pub(crate) fn ensure_project_node_modules_dir_with_status(path: &Path) -> Result<bool, LpmError> {
    match path.symlink_metadata() {
        Ok(metadata) => {
            validate_project_node_modules_metadata(path, &metadata)?;
            Ok(false)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let parent = path.parent().ok_or_else(|| {
                        node_modules_io_error(
                            "create",
                            path,
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "node_modules path has no parent directory",
                            ),
                        )
                    })?;
                    std::fs::create_dir_all(parent).map_err(|error| {
                        node_modules_io_error("create parent directory for", path, error)
                    })?;
                    validate_project_node_modules_creation(path, std::fs::create_dir(path))
                }
                result => validate_project_node_modules_creation(path, result),
            }
        }
        Err(error) => Err(node_modules_io_error("inspect", path, error)),
    }
}

fn validate_project_node_modules_creation(
    path: &Path,
    result: std::io::Result<()>,
) -> Result<bool, LpmError> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = path
                .symlink_metadata()
                .map_err(|error| node_modules_io_error("inspect", path, error))?;
            validate_project_node_modules_metadata(path, &metadata)?;
            Ok(false)
        }
        Err(error) => Err(node_modules_io_error("create", path, error)),
    }
}

fn node_modules_io_error(action: &str, path: &Path, error: std::io::Error) -> LpmError {
    LpmError::Io(std::io::Error::new(
        error.kind(),
        format!(
            "failed to {action} project node_modules at {}: {error}",
            path.display()
        ),
    ))
}

fn validate_project_node_modules_metadata(
    path: &Path,
    metadata: &std::fs::Metadata,
) -> Result<(), LpmError> {
    if is_symlink_or_junction(metadata) {
        return Err(LpmError::ProjectLayout(format!(
            "project node_modules must be a real directory, but {} is a symlink or directory junction",
            path.display()
        )));
    }
    if !metadata.is_dir() {
        return Err(LpmError::ProjectLayout(format!(
            "project node_modules must be a directory, but {} is not a directory",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn validate_real_dir_metadata(
    path: &Path,
    metadata: &std::fs::Metadata,
    label: &str,
    prefix: &str,
) -> Result<(), LpmError> {
    if is_symlink_or_junction(metadata) {
        return Err(LpmError::Store(format!(
            "{prefix}refusing to write {label} through symlinked directory {}",
            path.display()
        )));
    }
    if !metadata.is_dir() {
        return Err(LpmError::Store(format!(
            "{prefix}refusing to write {label} through non-directory {}",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn ensure_real_dir_with_prefix(
    path: &Path,
    label: &str,
    prefix: &str,
) -> Result<(), LpmError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|e| {
        LpmError::Store(format!(
            "{prefix}failed to inspect {label} directory at {}: {e}",
            path.display()
        ))
    })?;
    validate_real_dir_metadata(path, &metadata, label, prefix)
}

pub(crate) fn ensure_child_dir(dir: &Path, label: &str) -> Result<(), LpmError> {
    match dir.symlink_metadata() {
        Ok(metadata) => validate_real_dir_metadata(dir, &metadata, label, ""),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)?;
            ensure_real_dir(dir, label)
        }
        Err(error) => Err(LpmError::Store(format!(
            "failed to inspect {label} directory at {}: {error}",
            dir.display()
        ))),
    }
}

/// System binaries that packages should not shadow without warning.
const SHADOWED_BINARIES: &[&str] = &[
    "node", "npm", "npx", "sh", "bash", "zsh", "fish", "git", "curl", "wget", "sudo", "python",
    "python3", "ruby", "perl", "env", "cat", "ls", "rm", "cp", "mv", "mkdir", "chmod",
];

/// Programs that start the lifecycle-script sandbox. `node_modules/.bin` sits
/// ahead of the system directories on a lifecycle child's PATH, so a package
/// bin with one of these names would stand in for the sandbox anywhere it is
/// looked up by name. Compared case-insensitively for APFS and NTFS.
const SANDBOX_LAUNCHERS: &[&str] = &["sandbox-exec"];

/// Validate a bin entry name. Returns `Ok(())` if the name is acceptable,
/// `Err(reason)` if it must be rejected entirely.
/// Logs a warning (but does not reject) for names that shadow common system binaries.
///
/// Public so user-supplied alias names (`--alias orig=alias`) can
/// reuse the same safety bar — every path on PATH should meet the
/// same sanity check regardless of whether it came from
/// `package.json` or a CLI flag.
pub fn validate_bin_name(name: &str, pkg_name: &str) -> Result<(), String> {
    validate_portable_command_name(name)
        .map_err(|error| format!("bin name \"{name}\" {}", error.reason()))?;

    if SANDBOX_LAUNCHERS
        .iter()
        .any(|launcher| launcher.eq_ignore_ascii_case(name))
    {
        return Err(format!(
            "bin name \"{name}\" is reserved for the lifecycle-script sandbox launcher"
        ));
    }

    // Warn (don't reject) for shadowing common system binaries
    if SHADOWED_BINARIES.contains(&name) {
        tracing::warn!(
            "package \"{pkg_name}\" declares bin \"{name}\" which shadows a common system binary"
        );
    }

    Ok(())
}

/// Validate that a bin script path does not escape its package directory via path traversal.
/// Returns `Ok(canonical_target)` with the validated canonical path, or `Err(reason)`.
///
/// `pub(crate)` so the virtual-store bin-shim emitter enforces the same containment
/// as the v1 hoisted/isolated emitter
/// and a malicious package's bin entry like
/// `"bin": {"x": "../../bin/sh"}` must be skipped, not materialised.
pub(crate) fn validate_bin_target(pkg_dir: &Path, script_path: &str) -> Result<PathBuf, String> {
    // Quick reject: script_path must not contain `..` components
    let joined = pkg_dir.join(script_path);
    for component in joined.components() {
        if component == Component::ParentDir {
            return Err(format!(
                "bin target \"{script_path}\" contains path traversal (\"..\")"
            ));
        }
    }

    // Canonicalize and verify containment (the target file must exist for canonicalize)
    let canonical_target = joined
        .canonicalize()
        .map_err(|e| format!("cannot resolve bin target \"{script_path}\": {e}"))?;
    let canonical_pkg = pkg_dir
        .canonicalize()
        .map_err(|e| format!("cannot resolve package dir: {e}"))?;

    if !canonical_target.starts_with(&canonical_pkg) {
        return Err(format!(
            "bin target \"{}\" resolves outside package directory \"{}\"",
            canonical_target.display(),
            canonical_pkg.display()
        ));
    }

    Ok(canonical_target)
}

/// Validate that `script_path` stays inside `pkg_dir` and exists without
/// requiring a canonicalized return path. On Linux, uses `openat2` with
/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` to verify containment in two
/// syscalls, falling back to `validate_bin_target` when a symlink or older
/// kernel / seccomp policy prevents `openat2`.
pub(crate) fn validate_bin_target_confined(
    pkg_dir: &Path,
    script_path: &str,
) -> Result<(), String> {
    if Path::new(script_path).is_absolute() {
        return Err(format!(
            "bin target \"{script_path}\" must be relative to package directory"
        ));
    }
    let rel_path = Path::new(script_path);
    for component in rel_path.components() {
        if component == Component::ParentDir {
            return Err(format!(
                "bin target \"{script_path}\" contains path traversal (\"..\")"
            ));
        }
    }

    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags, ResolveFlags};
        use rustix::io::Errno;

        if let Ok(dir_fd) = rustix::fs::openat(
            rustix::fs::CWD,
            pkg_dir,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            match rustix::fs::openat2(
                &dir_fd,
                rel_path,
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
            ) {
                Ok(_) => return Ok(()),
                Err(Errno::NOENT | Errno::NOTDIR) => {
                    return Err(format!(
                        "cannot resolve bin target \"{script_path}\": No such file or directory"
                    ));
                }
                Err(
                    Errno::LOOP
                    | Errno::XDEV
                    | Errno::NOSYS
                    | Errno::INVAL
                    | Errno::NOTSUP
                    | Errno::PERM,
                ) => {}
                Err(error) => {
                    return Err(format!(
                        "cannot resolve bin target \"{script_path}\": {}",
                        std::io::Error::from(error)
                    ));
                }
            }
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags};
        use rustix::io::Errno;

        if !script_path.ends_with('/')
            && let Ok(mut dir_fd) = rustix::fs::openat(
                rustix::fs::CWD,
                pkg_dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        {
            let mut components = rel_path
                .components()
                .filter_map(|c| match c {
                    Component::Normal(name) => Some(name),
                    _ => None,
                })
                .peekable();
            while let Some(name) = components.next() {
                if components.peek().is_some() {
                    match rustix::fs::openat(
                        &dir_fd,
                        name,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        Ok(next_fd) => dir_fd = next_fd,
                        Err(Errno::NOENT) => {
                            return Err(format!(
                                "cannot resolve bin target \"{script_path}\": No such file or directory"
                            ));
                        }
                        // On macOS, `openat(O_DIRECTORY | O_NOFOLLOW)` returns `ENOTDIR` for
                        // directory symlinks; fall back to canonical containment validation.
                        Err(_) => break,
                    }
                } else {
                    match rustix::fs::statat(&dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::Symlink => {
                            return Ok(());
                        }
                        Ok(_) => break,
                        Err(Errno::NOENT | Errno::NOTDIR) => {
                            return Err(format!(
                                "cannot resolve bin target \"{script_path}\": No such file or directory"
                            ));
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    }

    validate_bin_target(pkg_dir, script_path).map(|_| ())
}

#[cfg(test)]
mod bin_target_confined_tests {
    use super::{validate_bin_target, validate_bin_target_confined};

    #[test]
    fn confined_bin_validation_accepts_contained_targets_and_rejects_escapes() {
        let root = tempfile::tempdir().unwrap();
        let pkg = root.path().join("pkg");
        std::fs::create_dir_all(pkg.join("bin")).unwrap();
        std::fs::create_dir_all(pkg.join("dist/bin")).unwrap();
        std::fs::write(pkg.join("bin/cli.js"), "#!/usr/bin/env node\n").unwrap();
        std::fs::write(pkg.join("dist/bin/real.js"), "#!/usr/bin/env node\n").unwrap();
        std::fs::write(root.path().join("outside.js"), "console.log('nope')\n").unwrap();

        assert!(validate_bin_target_confined(&pkg, "bin/cli.js").is_ok());
        assert!(validate_bin_target_confined(&pkg, "./bin/cli.js").is_ok());
        assert_eq!(
            validate_bin_target_confined(&pkg, "bin/cli.js/").is_ok(),
            validate_bin_target(&pkg, "bin/cli.js/").is_ok(),
            "trailing-slash behavior must match validate_bin_target"
        );
        assert!(validate_bin_target_confined(&pkg, "bin/missing.js").is_err());
        assert!(validate_bin_target_confined(&pkg, "../outside.js").is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(pkg.join("dist/bin"), pkg.join("linked-bin")).unwrap();
            assert!(
                validate_bin_target_confined(&pkg, "linked-bin/real.js").is_ok(),
                "in-package symlinked directory must remain valid"
            );

            let outside_dir = root.path().join("outside-dir");
            std::fs::create_dir_all(&outside_dir).unwrap();
            std::fs::write(outside_dir.join("escape.js"), "console.log('escape')\n").unwrap();
            std::os::unix::fs::symlink(&outside_dir, pkg.join("escape-dir")).unwrap();
            assert!(
                validate_bin_target_confined(&pkg, "escape-dir/escape.js").is_err(),
                "symlinked directory escaping package root must be rejected"
            );
        }
        assert!(validate_bin_target_confined(&pkg, "/etc/passwd").is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(pkg.join("bin/cli.js"), pkg.join("bin/internal-link.js"))
                .unwrap();
            std::os::unix::fs::symlink(
                root.path().join("outside.js"),
                pkg.join("bin/escape-link.js"),
            )
            .unwrap();
            assert!(validate_bin_target_confined(&pkg, "bin/internal-link.js").is_ok());
            assert!(validate_bin_target_confined(&pkg, "bin/escape-link.js").is_err());
        }
    }
}
