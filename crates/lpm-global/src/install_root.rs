//! Install root completeness markers.
//!
//! A global install commits
//! in three phases. Step 2 (the slow lock-free extract / link / lockfile
//! / bin-targets work) finishes by writing
//! `<install_root>/.lpm-install-ready`. Recovery uses that marker plus
//! a re-validation of bin-target executability to decide between
//! roll-forward and roll-back of an INTENT that lacks a matching COMMIT.
//!
//! ## Why a marker file isn't enough on its own
//!
//! A bare "marker exists" check would be vulnerable to filesystem state
//! that moved between mark-write and recovery — a `.lpm-install-ready`
//! file can outlive the bins it claims, e.g. if a user manually
//! deletes a file inside the install root or if a partial filesystem
//! restore reintroduces the marker without its dependencies. The
//! [`validate_install_root`] helper re-checks each declared command's
//! bin target at recovery time so the marker's claim is corroborated
//! by the actual filesystem.
//!
//! ## What the marker carries
//!
//! Just enough to identify the install: schema version, command names,
//! a UTC timestamp. Deliberately no integrity hash — the audit
//! resolved this in rev 5 of the plan: marker answers "did step 2
//! complete?", not "was step 2 correct?". Content correctness lives
//! in the extractor + content-addressable store layers.

use lpm_common::Timestamp;
use lpm_common::{
    INSTALL_READY_MARKER, LpmError, STATE_FILE_SIZE_CAP_BYTES, as_extended_path,
    read_capped_state_file,
};
use lpm_lockfile::Lockfile;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const MARKER_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReadyMarker {
    pub schema_version: u32,
    /// Command names this install exposed — must match the install
    /// pipeline's manifest entry. Recovery cross-checks each name's
    /// bin target via [`validate_install_root`] before rolling forward.
    pub commands: Vec<String>,
    /// Valid declared commands awaiting lifecycle script approval and rebuild.
    /// Empty once commands are materialized and exposed on PATH.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_commands: Vec<String>,
    /// Requested alias mappings (`alias -> declared_bin`) deferred while the
    /// installation is waiting for lifecycle script approval and rebuild.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending_aliases: BTreeMap<String, String>,
    /// Requested `--replace-bin` command names deferred while the installation
    /// is waiting for lifecycle script approval and rebuild.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_replace: Vec<String>,
    pub written_at: Timestamp,
}

impl InstallReadyMarker {
    pub fn new(commands: Vec<String>) -> Self {
        InstallReadyMarker {
            schema_version: MARKER_SCHEMA_VERSION,
            commands,
            pending_commands: Vec::new(),
            pending_aliases: BTreeMap::new(),
            pending_replace: Vec::new(),
            written_at: Timestamp::now(),
        }
    }

    pub fn new_with_pending(
        commands: Vec<String>,
        pending_commands: Vec<String>,
        pending_aliases: BTreeMap<String, String>,
        pending_replace: Vec<String>,
    ) -> Self {
        InstallReadyMarker {
            schema_version: MARKER_SCHEMA_VERSION,
            commands,
            pending_commands,
            pending_aliases,
            pending_replace,
            written_at: Timestamp::now(),
        }
    }

    pub fn pending_script_review(
        pending_commands: Vec<String>,
        pending_aliases: BTreeMap<String, String>,
        pending_replace: Vec<String>,
    ) -> Self {
        InstallReadyMarker {
            schema_version: MARKER_SCHEMA_VERSION,
            commands: Vec::new(),
            pending_commands,
            pending_aliases,
            pending_replace,
            written_at: Timestamp::now(),
        }
    }

    pub fn is_pending_script_review(&self) -> bool {
        self.commands.is_empty() && !self.pending_commands.is_empty()
    }

    pub fn has_pending_commands(&self) -> bool {
        !self.pending_commands.is_empty()
    }
}

/// Write `marker` into `<install_root>/.lpm-install-ready` atomically.
///
/// The install pipeline calls this **only after** every step-2
/// deliverable is in place: tarballs extracted with integrity verified,
/// node_modules layout linked, `lpm.lock` written, every command in
/// `marker.commands` resolves to an executable file inside the root.
/// A future reader of the marker is entitled to assume those things
/// are true; if any precondition is broken at write time, the marker
/// must NOT be written and recovery will (correctly) classify the
/// install as needing rollback.
pub fn write_marker(install_root: &Path, marker: &InstallReadyMarker) -> Result<(), LpmError> {
    // All global-install fs ops on Windows route
    // through `as_extended_path` so deeply-nested install roots beyond
    // the legacy 260-char ceiling are addressable. No-op on POSIX.
    let parent = as_extended_path(install_root);
    std::fs::create_dir_all(&parent)?;
    let target: PathBuf = as_extended_path(&install_root.join(INSTALL_READY_MARKER));
    let serialized = serde_json::to_vec_pretty(marker)
        .map_err(|e| LpmError::Io(std::io::Error::other(format!("marker serialize: {e}"))))?;
    lpm_common::write_file_atomic_with_options(
        &target,
        &serialized,
        lpm_common::AtomicWriteOptions::new()
            .unix_mode(0o600)
            .sync_file()
            .sync_parent(),
    )?;
    Ok(())
}

/// Read and parse the marker file at `<install_root>/.lpm-install-ready`.
/// Returns `Ok(None)` when the file does not exist (legitimate "step 2
/// did not complete" state); errors only on I/O failure or malformed
/// JSON / future schema version.
pub fn read_marker(install_root: &Path) -> Result<Option<InstallReadyMarker>, LpmError> {
    let path = as_extended_path(&install_root.join(INSTALL_READY_MARKER));
    // Capped read: an oversize marker file is treated the same as
    // missing, matching the recovery semantics of every other capped
    // state reader. A corrupted marker that's bigger than the cap
    // would have errored on the next field anyway.
    let bytes = match read_capped_state_file(&path, STATE_FILE_SIZE_CAP_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(None),
        Err(e) => return Err(LpmError::Io(e)),
    };
    let marker: InstallReadyMarker = serde_json::from_slice(&bytes).map_err(|e| {
        LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("install-ready marker parse error: {e}"),
        ))
    })?;
    if marker.schema_version > MARKER_SCHEMA_VERSION {
        return Err(LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "install-ready marker schema_version {} is newer than this binary supports ({})",
                marker.schema_version, MARKER_SCHEMA_VERSION
            ),
        )));
    }
    Ok(Some(marker))
}

/// Outcome of [`validate_install_root`]. Recovery branches on this:
/// `Ready` → roll forward; everything else → roll back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallRootStatus {
    /// Marker present, every command it declares has an executable
    /// bin target inside the root, lockfile parsable. Safe to roll
    /// forward / commit. Carries the marker's command list — that is
    /// the authoritative "what commands does this install own"
    /// because the install pipeline writes it AFTER linking the bin
    /// shims (the marker contract). Recovery and the install
    /// commit step both consume this list to drive shim emission and
    /// the [packages.<pkg>] row's commands field.
    Ready { commands: Vec<String> },
    /// `<install_root>/.lpm-install-ready` is missing. Step 2 didn't
    /// complete; the install is not bootable.
    MissingMarker,
    /// Marker present but a declared command's bin target is missing.
    /// State on disk has diverged from the marker's claim.
    MissingBinTarget { command: String },
    /// Marker present but a declared command's bin target is not an
    /// executable file (Unix only — checked via mode bits).
    BinTargetNotExecutable { command: String },
    /// `lpm.lock` is missing inside the install root. Step 2 didn't
    /// finish even though something wrote the marker — treat as not
    /// bootable.
    MissingLockfile,
    /// `lpm.lock` exists but does not parse. Almost certainly truncated
    /// or corrupted from a partial write — not safe to roll forward
    /// against.
    LockfileUnparseable,
    /// Marker declared at least one command that the WAL Intent did
    /// not anticipate. Either the install pipeline discovered more
    /// bins than expected (recoverable — accept the marker as truth),
    /// or someone tampered with the marker (refuse to commit). The
    /// caller decides which interpretation applies to its context.
    MarkerCommandMismatch { extra: Vec<String> },
    /// The install root directory itself doesn't exist. Probably means
    /// the user (or a `store gc` pass) deleted it between Intent and
    /// recovery.
    RootMissing,
}

/// Path of a materialized command inside a project's bin directory.
pub fn project_command_path(bin_dir: &Path, command: &str) -> std::path::PathBuf {
    #[cfg(windows)]
    let name = format!("{command}.cmd");
    #[cfg(not(windows))]
    let name = command;
    bin_dir.join(name)
}

/// Recovery / commit-time validation that an install root is bootable.
///
/// `expected_commands` is the *anticipated* command list from the WAL
/// Intent payload (or the install pipeline's pre-resolution). When
/// `Some(list)`, each name must appear in the marker's commands AND
/// resolve to an executable file inside the root. When `None` —
/// typically the install pipeline's "first commit, the install
/// discovered the commands itself" call — the marker is the sole
/// authority and every command it lists must be executable.
///
/// On success, returns `InstallRootStatus::Ready { commands }` where
/// `commands` is the marker's full list. The install commit and the
/// recovery roll-forward both use this list rather than the WAL or
/// pending row's value, making the marker the single source of truth
/// post-step-2.
///
/// **Why we check the bin shim path, not the package's package.json:**
/// the marker was written *after* the linker wrote the `.bin` shim,
/// so the existence of the shim is a stronger guarantee of step-2
/// completion than re-reading `package.json` and chasing `bin`
/// references.
pub fn validate_install_root(
    install_root: &Path,
    expected_commands: Option<&[String]>,
) -> Result<InstallRootStatus, LpmError> {
    let install_root_ext = as_extended_path(install_root);
    if !install_root_ext.is_dir() {
        return Ok(InstallRootStatus::RootMissing);
    }
    let marker = match read_marker(install_root)? {
        Some(m) => m,
        None => return Ok(InstallRootStatus::MissingMarker),
    };

    // Cross-check (only when the caller supplied an expectation): every
    // anticipated command must appear in the marker's list. The marker
    // is allowed to declare *more* commands than expected — that's the
    // common case when the install pipeline didn't pre-resolve and
    // discovered bin entries during extraction. We surface that via
    // the `Ready { commands }` return so the caller can opt to use
    // the broader list.
    if let Some(expected) = expected_commands {
        for cmd in expected {
            if !marker.commands.iter().any(|c| c == cmd) {
                return Ok(InstallRootStatus::MissingBinTarget {
                    command: cmd.clone(),
                });
            }
        }
    }

    let bin_dir = install_root.join("node_modules").join(".bin");
    for cmd in &marker.commands {
        let bin_path = as_extended_path(&project_command_path(&bin_dir, cmd));
        // symlink_metadata so a broken symlink reports MissingBinTarget
        // rather than misleadingly "Ready".
        let meta = match std::fs::symlink_metadata(&bin_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(InstallRootStatus::MissingBinTarget {
                    command: cmd.clone(),
                });
            }
            Err(e) => return Err(LpmError::Io(e)),
        };
        // Dangling symlink — target doesn't exist.
        if meta.is_symlink() && !bin_path.exists() {
            return Ok(InstallRootStatus::MissingBinTarget {
                command: cmd.clone(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Resolve through the symlink to check executability of the
            // actual file.
            let target_meta = std::fs::metadata(&bin_path).map_err(LpmError::Io)?;
            let mode = target_meta.permissions().mode();
            if mode & 0o111 == 0 {
                return Ok(InstallRootStatus::BinTargetNotExecutable {
                    command: cmd.clone(),
                });
            }
        }
    }

    let node_modules_dir = as_extended_path(&install_root.join("node_modules"));
    if let Some(broken_pkg) = find_broken_package_link(&node_modules_dir)? {
        return Ok(InstallRootStatus::MissingBinTarget {
            command: broken_pkg,
        });
    }

    let lockfile = as_extended_path(&install_root.join("lpm.lock"));
    if !lockfile.is_file() {
        return Ok(InstallRootStatus::MissingLockfile);
    }
    // Strict parse through the lockfile crate so the variant name
    // (`LockfileUnparseable`) is honest. An oversize lockfile
    // collapses to "unparseable" rather than buffering before
    // deciding Ready, so a corrupted same-user write can't pin the
    // recovery decision on multi-GB read work.
    let lock_bytes = match read_capped_state_file(&lockfile, STATE_FILE_SIZE_CAP_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(InstallRootStatus::LockfileUnparseable),
        Err(e) => return Err(LpmError::Io(e)),
    };
    let lock_str = match std::str::from_utf8(&lock_bytes) {
        Ok(s) => s,
        Err(_) => return Ok(InstallRootStatus::LockfileUnparseable),
    };
    if Lockfile::from_toml(lock_str).is_err() {
        return Ok(InstallRootStatus::LockfileUnparseable);
    }

    Ok(InstallRootStatus::Ready {
        commands: marker.commands,
    })
}

fn find_broken_package_link(node_modules_dir: &Path) -> Result<Option<String>, LpmError> {
    let entries = match std::fs::read_dir(node_modules_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(LpmError::Io(error)),
    };
    for entry in entries {
        let entry = entry.map_err(LpmError::Io)?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if name_str.starts_with('@') {
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(LpmError::Io(error)),
            };
            if lpm_common::is_symlink_or_junction(&meta) {
                if !path.exists() {
                    return Ok(Some(name_str.to_string()));
                }
                continue;
            }
            if meta.is_dir() {
                let scoped_entries = match std::fs::read_dir(&path) {
                    Ok(entries) => entries,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(LpmError::Io(error)),
                };
                for scoped in scoped_entries {
                    let scoped = scoped.map_err(LpmError::Io)?;
                    let scoped_path = scoped.path();
                    let scoped_meta = match std::fs::symlink_metadata(&scoped_path) {
                        Ok(meta) => meta,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(LpmError::Io(error)),
                    };
                    if lpm_common::is_symlink_or_junction(&scoped_meta) && !scoped_path.exists() {
                        return Ok(Some(format!(
                            "{name_str}/{}",
                            scoped.file_name().to_string_lossy()
                        )));
                    }
                }
            }
            continue;
        }
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(LpmError::Io(error)),
        };
        if lpm_common::is_symlink_or_junction(&meta) && !path.exists() {
            return Ok(Some(name_str.to_string()));
        }
    }
    Ok(None)
}

/// Minimal TOML body that the lockfile crate's strict parser accepts.
/// Used by recovery tests and by every test helper that needs a
/// "valid lockfile is on disk" precondition without exercising the
/// full resolver. Kept at module scope so consumer tests in
/// `recover.rs` and the CLI crate can reuse it.
pub const MINIMAL_VALID_LOCKFILE_TOML: &str = "[metadata]\nlockfile-version = 2\n";

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// Build a "complete" install root: marker + lockfile + .bin shims.
    /// Mirrors what the install pipeline will produce.
    fn make_complete_root(commands: &[&str]) -> TempDir {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        for cmd in commands {
            let target = project_command_path(&bin, cmd);
            std::fs::write(&target, b"#!/bin/sh\necho ok\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        std::fs::write(tmp.path().join("lpm.lock"), MINIMAL_VALID_LOCKFILE_TOML).unwrap();
        let m = InstallReadyMarker::new(commands.iter().map(|c| c.to_string()).collect());
        write_marker(tmp.path(), &m).unwrap();
        tmp
    }

    // ─── Marker tests ──────────────────────────────────────────────

    #[test]
    fn write_then_read_marker_round_trips() {
        let tmp = TempDir::new().unwrap();
        let m = InstallReadyMarker::new(vec!["eslint".into(), "tsc".into()]);
        write_marker(tmp.path(), &m).unwrap();
        let read = read_marker(tmp.path()).unwrap().unwrap();
        assert_eq!(read.schema_version, MARKER_SCHEMA_VERSION);
        assert_eq!(read.commands, vec!["eslint", "tsc"]);
    }

    #[test]
    fn read_marker_returns_none_when_missing() {
        let tmp = TempDir::new().unwrap();
        assert!(read_marker(tmp.path()).unwrap().is_none());
    }

    #[test]
    fn read_marker_rejects_future_schema_version() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(INSTALL_READY_MARKER);
        std::fs::write(
            &path,
            format!(
                r#"{{"schema_version":{},"commands":[],"written_at":"2026-04-15T00:00:00Z"}}"#,
                MARKER_SCHEMA_VERSION + 1
            ),
        )
        .unwrap();
        let err = read_marker(tmp.path()).unwrap_err();
        assert!(format!("{err}").contains("newer than this binary supports"));
    }

    #[test]
    fn write_marker_leaves_no_tempfile_on_success() {
        let tmp = TempDir::new().unwrap();
        let m = InstallReadyMarker::new(vec!["x".into()]);
        write_marker(tmp.path(), &m).unwrap();
        let leaks: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(&format!(".{INSTALL_READY_MARKER}.tmp."))
            })
            .collect();
        assert!(leaks.is_empty(), "tempfile leaked: {leaks:?}");
    }

    /// L9: the marker lists installed commands + package paths.
    /// On shared hosts a default-umask 0o644 file lets other local
    /// uids enumerate what global tools the user has installed.
    /// 0o600 closes the recon channel.
    #[cfg(unix)]
    #[test]
    fn write_marker_creates_file_with_0o600_perms() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let m = InstallReadyMarker::new(vec!["x".into()]);
        write_marker(tmp.path(), &m).unwrap();
        let path = tmp.path().join(INSTALL_READY_MARKER);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0o600, got 0o{mode:o}");
    }

    // ─── validate_install_root tests ──────────────────────────────

    fn one(s: &str) -> Vec<String> {
        vec![s.to_string()]
    }

    #[test]
    fn ready_when_marker_lockfile_and_bin_targets_all_present() {
        let tmp = make_complete_root(&["eslint"]);
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        match status {
            InstallRootStatus::Ready { commands } => {
                assert_eq!(commands, vec!["eslint"]);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn ready_with_no_expected_commands_uses_marker_as_authority() {
        // Install commit path: the install pipeline didn't pre-resolve
        // commands, so it passes None and trusts whatever the marker
        // declares. Marker is the source of truth.
        let tmp = make_complete_root(&["eslint", "tsc"]);
        let status = validate_install_root(tmp.path(), None).unwrap();
        match status {
            InstallRootStatus::Ready { commands } => {
                assert_eq!(commands, vec!["eslint", "tsc"]);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn root_missing_returns_root_missing() {
        let tmp = TempDir::new().unwrap();
        let status =
            validate_install_root(&tmp.path().join("does-not-exist"), Some(&one("eslint")))
                .unwrap();
        assert_eq!(status, InstallRootStatus::RootMissing);
    }

    #[test]
    fn missing_marker_returns_missing_marker() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path()).unwrap();
        std::fs::create_dir_all(tmp.path().join("node_modules").join(".bin")).unwrap();
        std::fs::write(tmp.path().join("lpm.lock"), MINIMAL_VALID_LOCKFILE_TOML).unwrap();
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        assert_eq!(status, InstallRootStatus::MissingMarker);
    }

    #[test]
    fn missing_bin_target_returns_missing_bin_target() {
        let tmp = TempDir::new().unwrap();
        // Marker promises eslint, but the .bin/ shim never got written.
        std::fs::create_dir_all(tmp.path().join("node_modules").join(".bin")).unwrap();
        std::fs::write(tmp.path().join("lpm.lock"), MINIMAL_VALID_LOCKFILE_TOML).unwrap();
        let m = InstallReadyMarker::new(vec!["eslint".into()]);
        write_marker(tmp.path(), &m).unwrap();
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        assert_eq!(
            status,
            InstallRootStatus::MissingBinTarget {
                command: "eslint".into()
            }
        );
    }

    #[test]
    fn marker_commands_must_cover_expected_commands() {
        // WAL says we expect tsc; marker only mentions eslint. Refuse
        // to roll forward — the marker doesn't describe the install
        // we thought we were finishing.
        let tmp = make_complete_root(&["eslint"]);
        let status = validate_install_root(tmp.path(), Some(&one("tsc"))).unwrap();
        assert_eq!(
            status,
            InstallRootStatus::MissingBinTarget {
                command: "tsc".into()
            }
        );
    }

    #[test]
    fn marker_with_extra_commands_is_accepted_and_returned() {
        // Install pipeline pre-resolved `eslint` but the actual package
        // also exposes `eslint-server`. The marker (written from the
        // installed package.json) lists both. Commit accepts both.
        let tmp = make_complete_root(&["eslint", "eslint-server"]);
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        match status {
            InstallRootStatus::Ready { commands } => {
                assert_eq!(commands, vec!["eslint", "eslint-server"]);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn missing_lockfile_returns_missing_lockfile() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        let target = project_command_path(&bin, "eslint");
        std::fs::write(&target, b"#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        write_marker(tmp.path(), &InstallReadyMarker::new(vec!["eslint".into()])).unwrap();
        // Deliberately no lpm.lock.
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        assert_eq!(status, InstallRootStatus::MissingLockfile);
    }

    #[test]
    fn empty_lockfile_returns_lockfile_unparseable() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        let target = project_command_path(&bin, "eslint");
        std::fs::write(&target, b"#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(tmp.path().join("lpm.lock"), b"").unwrap();
        write_marker(tmp.path(), &InstallReadyMarker::new(vec!["eslint".into()])).unwrap();
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        assert_eq!(status, InstallRootStatus::LockfileUnparseable);
    }

    #[test]
    #[cfg(unix)]
    fn non_executable_bin_returns_bin_target_not_executable() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        let target = project_command_path(&bin, "eslint");
        std::fs::write(&target, b"// not executable").unwrap();
        // Mode 0o644 — readable but not executable.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(tmp.path().join("lpm.lock"), MINIMAL_VALID_LOCKFILE_TOML).unwrap();
        write_marker(tmp.path(), &InstallReadyMarker::new(vec!["eslint".into()])).unwrap();
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        assert_eq!(
            status,
            InstallRootStatus::BinTargetNotExecutable {
                command: "eslint".into()
            }
        );
    }

    #[test]
    #[cfg(unix)]
    fn dangling_symlink_returns_missing_bin_target() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink("/does/not/exist", bin.join("eslint")).unwrap();
        std::fs::write(tmp.path().join("lpm.lock"), MINIMAL_VALID_LOCKFILE_TOML).unwrap();
        write_marker(tmp.path(), &InstallReadyMarker::new(vec!["eslint".into()])).unwrap();
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        assert_eq!(
            status,
            InstallRootStatus::MissingBinTarget {
                command: "eslint".into()
            }
        );
    }

    /// `LockfileUnparseable` previously fired only on empty / non-UTF-8
    /// bytes. A lockfile that's valid UTF-8 but not valid TOML (e.g.
    /// a torn write that produced "x") used to pass through and the
    /// caller would commit against a lockfile the lockfile crate can't
    /// parse. Strict-parse closes that hole.
    #[test]
    fn lockfile_that_is_utf8_but_not_valid_toml_returns_lockfile_unparseable() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        let target = project_command_path(&bin, "eslint");
        std::fs::write(&target, b"#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(tmp.path().join("lpm.lock"), b"definitely not toml { ]\n").unwrap();
        write_marker(tmp.path(), &InstallReadyMarker::new(vec!["eslint".into()])).unwrap();
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        assert_eq!(status, InstallRootStatus::LockfileUnparseable);
    }

    /// A future-version lockfile (lockfile-version > supported) is
    /// rejected by `Lockfile::from_toml`. Strict parse must surface
    /// that as `LockfileUnparseable` so recovery rolls back rather
    /// than committing against a lockfile this binary can't read.
    #[test]
    fn lockfile_with_future_version_returns_lockfile_unparseable() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        let target = project_command_path(&bin, "eslint");
        std::fs::write(&target, b"#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(
            tmp.path().join("lpm.lock"),
            "[metadata]\nlockfile-version = 999\n",
        )
        .unwrap();
        write_marker(tmp.path(), &InstallReadyMarker::new(vec!["eslint".into()])).unwrap();
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        assert_eq!(status, InstallRootStatus::LockfileUnparseable);
    }

    /// An over-cap lockfile must collapse to `LockfileUnparseable`
    /// without buffering all the bytes; commands rely on the cap to
    /// stay responsive when a same-user writer drops a huge file at
    /// the lockfile path.
    #[test]
    fn over_cap_lockfile_returns_lockfile_unparseable() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        let target = project_command_path(&bin, "eslint");
        std::fs::write(&target, b"#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let huge = vec![
            b'#';
            (lpm_common::STATE_FILE_SIZE_CAP_BYTES as usize).saturating_add(1024 * 1024)
        ];
        std::fs::write(tmp.path().join("lpm.lock"), &huge).unwrap();
        write_marker(tmp.path(), &InstallReadyMarker::new(vec!["eslint".into()])).unwrap();
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        assert_eq!(status, InstallRootStatus::LockfileUnparseable);
    }

    /// An over-cap marker file collapses to `MissingMarker` for the
    /// same reason — the marker's content shouldn't pin recovery on
    /// multi-GB reads. Validation then refuses to roll forward.
    #[test]
    fn over_cap_marker_returns_missing_marker() {
        let tmp = TempDir::new().unwrap();
        let bin = tmp.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&bin).unwrap();
        let target = project_command_path(&bin, "eslint");
        std::fs::write(&target, b"#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(tmp.path().join("lpm.lock"), MINIMAL_VALID_LOCKFILE_TOML).unwrap();
        let huge = vec![
            b'#';
            (lpm_common::STATE_FILE_SIZE_CAP_BYTES as usize).saturating_add(1024 * 1024)
        ];
        std::fs::write(tmp.path().join(INSTALL_READY_MARKER), &huge).unwrap();
        let status = validate_install_root(tmp.path(), Some(&one("eslint"))).unwrap();
        assert_eq!(status, InstallRootStatus::MissingMarker);
    }

    #[cfg(unix)]
    #[test]
    fn validate_install_root_detects_dangling_package_symlink_in_node_modules() {
        use std::os::unix::fs::symlink;

        let tmp = make_complete_root(&["tool"]);
        symlink(
            "/nonexistent/wiped-store/tool",
            tmp.path().join("node_modules").join("tool"),
        )
        .unwrap();

        let status = validate_install_root(tmp.path(), Some(&["tool".to_string()])).unwrap();
        assert_eq!(
            status,
            InstallRootStatus::MissingBinTarget {
                command: "tool".to_string(),
            }
        );
    }
}
