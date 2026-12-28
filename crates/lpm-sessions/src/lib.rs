//! A read-only view of the running `lpm dev` sessions, shared by
//! `lpm sessions`, its JSON output and the macOS menu.

pub mod cache_check;
#[cfg(target_os = "macos")]
pub mod control;
pub mod crons;
pub mod favicon;
mod label;
#[cfg(target_os = "macos")]
pub mod menu;
pub mod model;
pub mod open;
mod private_dir;
pub mod profile;
pub mod qr;
#[cfg(target_os = "macos")]
pub mod relaunch;
pub mod tunnel;
pub mod update;

pub use label::{BranchLabel, LabelCache, ProjectLabel, sanitize_label, sanitize_path_label};
pub use model::{
    Action, CacheBadge, Discovery, InactiveSessionView, LanAccess, Preview, ReadOnlyReason,
    ServiceView, SessionState, SessionView, Snapshot, Tunnel, UnverifiedReason, ago,
    hydrate_snapshot_from_observation, observe_fast, recompute_titles, snapshot,
    snapshot_and_prune, snapshot_of, snapshot_with_labels,
};

/// Resolves the live `lpm` executable on disk for subprocesses spawned by a
/// long-lived menu bar process.
///
/// Prefers `std::env::current_exe()` canonicalized, falling back to the
/// standalone bundle / bin path under `root` when the running binary was
/// replaced and its previous bundle deleted during an upgrade (e.g. when a
/// menu with active tunnels stayed open across `lpm self-update`).
pub fn resolve_live_executable(
    root: Option<&lpm_common::LpmRoot>,
) -> std::io::Result<std::path::PathBuf> {
    let current = std::env::current_exe();
    if let Ok(ref exe) = current {
        if let Ok(canonical) = std::fs::canonicalize(exe)
            && canonical.is_file()
        {
            return Ok(canonical);
        }
        #[cfg(target_os = "linux")]
        if let Some(stripped) = exe.to_str().and_then(|s| s.strip_suffix(" (deleted)"))
            && let Ok(canonical) = std::fs::canonicalize(stripped)
            && canonical.is_file()
        {
            return Ok(canonical);
        }
    }

    let owned_root = if root.is_none() {
        lpm_common::LpmRoot::from_env().ok()
    } else {
        None
    };
    if let Some(home) = root.or(owned_root.as_ref())
        && let Some(fallback) = fallback_executable_in_home(home.root())
    {
        return Ok(fallback);
    }

    match current {
        Ok(exe) => std::fs::canonicalize(exe),
        Err(error) => Err(error),
    }
}

/// Checks whether `path` is a native `lpm` / `lpm-rs` executable (not a
/// `#!` shell/Node wrapper shim such as pnpm/bun/npm-without-scripts, nor a
/// multiplexer like `volta-shim` that loses argv[0] dispatch when canonicalized).
#[cfg(target_os = "macos")]
pub fn is_native_lpm_binary(path: &std::path::Path) -> bool {
    use std::io::Read as _;

    let name_ok = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| matches!(name, "lpm" | "lpm-rs"));
    if !name_ok {
        return false;
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }
    // 32/64-bit Mach-O or universal (fat) Mach-O headers.
    matches!(
        magic,
        [0xFE, 0xED, 0xFA, 0xCE]
            | [0xCE, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xCF, 0xFA, 0xED, 0xFE]
            | [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
    )
}

/// Checks whether `path` is a regular executable file owned by the current
/// user or root, not group- or world-writable, inside a parent directory owned
/// by the current user or root and not world-writable.
pub fn is_safe_executable_file(path: &std::path::Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        // SAFETY: `geteuid` has no preconditions and returns the effective UID.
        let euid = unsafe { libc::geteuid() };
        let allowed_owner = |uid: u32| uid == euid || uid == 0;
        if !allowed_owner(metadata.uid())
            || metadata.mode() & 0o022 != 0
            || metadata.mode() & 0o111 == 0
        {
            return false;
        }
        if let Some(parent) = path.parent()
            && let Ok(parent_meta) = std::fs::metadata(parent)
            && (!allowed_owner(parent_meta.uid()) || parent_meta.mode() & 0o002 != 0)
        {
            return false;
        }
    }
    true
}

/// Checks standard install paths inside `lpm_home` for a live, owner-controlled
/// executable.
fn fallback_executable_in_home(lpm_home: &std::path::Path) -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let Ok(home_meta) = std::fs::metadata(lpm_home) else {
            return None;
        };
        // SAFETY: `geteuid` has no preconditions and returns the effective UID.
        let euid = unsafe { libc::geteuid() };
        if !home_meta.is_dir() || home_meta.uid() != euid || home_meta.mode() & 0o002 != 0 {
            return None;
        }
    }

    let candidates = [
        #[cfg(target_os = "macos")]
        lpm_home
            .join("libexec")
            .join("LPM CLI.app")
            .join("Contents")
            .join("MacOS")
            .join("lpm-rs"),
        #[cfg(unix)]
        lpm_home.join("bin").join("lpm"),
        #[cfg(windows)]
        lpm_home.join("bin").join("lpm.exe"),
    ];

    for candidate in candidates {
        let Ok(canonical) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        if is_safe_executable_file(&canonical) {
            return Some(canonical);
        }
    }
    None
}

#[cfg(test)]
mod executable_tests {
    use super::*;

    #[test]
    fn fallback_executable_prefers_owner_controlled_binary_and_rejects_writable_or_non_exec() {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(target_os = "macos")]
        let target = temp
            .path()
            .join("libexec")
            .join("LPM CLI.app")
            .join("Contents")
            .join("MacOS")
            .join("lpm-rs");
        #[cfg(all(unix, not(target_os = "macos")))]
        let target = temp.path().join("bin").join("lpm");
        #[cfg(windows)]
        let target = temp.path().join("bin").join("lpm.exe");

        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"#!/bin/sh\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // World-writable binary is rejected.
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert_eq!(fallback_executable_in_home(temp.path()), None);

            // Group-writable binary is rejected (macOS `staff` is shared).
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o775)).unwrap();
            assert_eq!(fallback_executable_in_home(temp.path()), None);

            // Non-executable file is rejected.
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(fallback_executable_in_home(temp.path()), None);

            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let resolved = fallback_executable_in_home(temp.path()).unwrap();
        assert_eq!(resolved, std::fs::canonicalize(&target).unwrap());
    }
}
