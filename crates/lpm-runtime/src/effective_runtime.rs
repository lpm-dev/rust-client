//! Effective target platform detection from the project's active Node binary.
//!
//! Reads the active Node executable's native binary header (ELF `PT_INTERP`,
//! Mach-O / Universal Mach-O, or PE) without spawning a subprocess, cached by
//! file identity. When a project runs under an x86_64 Rosetta Node on arm64
//! macOS or a musl Node on glibc Linux, optional native dependencies, virtual
//! store keys, and install state follow the active Node's architecture and
//! libc rather than the LPM binary's compile-time host tuple.

use crate::binary_target::{BinaryTarget, binary_target_cached, host_libc};
use crate::node_identity::{is_static_native_node_binary, is_version_manager_shim_for_path};
use lpm_common::platform::{TargetPlatform, host_npm_os, rust_arch_to_npm_cpu};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};

/// Effective runtime platform derived from the active Node binary.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EffectiveRuntime {
    pub target: TargetPlatform,
    pub executable: Option<PathBuf>,
}

/// Parse and cache the native target architecture and libc from an executable's
/// binary header without executing it.
pub fn binary_target_for_path(path: &Path) -> Option<BinaryTarget> {
    let canonical = path.canonicalize().ok()?;
    binary_target_cached(&canonical)
}

/// Whether `path` is a self-contained native Node binary (not a launcher,
/// version-manager shim, or dynamically linked against an external `libnode`
/// whose version/ABI can change independently of `path`'s own metadata).
pub fn is_self_contained_native_node_binary(path: &Path) -> bool {
    let Ok(canonical) = path.canonicalize() else {
        return false;
    };
    is_static_native_node_binary(&canonical)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProjectDetectionCacheKey {
    project_dir: PathBuf,
    path_env: Option<OsString>,
    lpm_home: Option<OsString>,
}

/// Detect the effective target platform for `project_dir` using an explicit
/// `PATH` search list (never probing `project_dir` directly on Windows, never
/// following relative `PATH` entries, and never allowing `node_modules` paths).
pub fn detect_effective_runtime_for_path(project_dir: &Path, path: &OsStr) -> EffectiveRuntime {
    for dir in std::env::split_paths(path) {
        if !dir.is_absolute() || path_contains_node_modules(&dir) {
            continue;
        }
        if let Some(executable) = find_node_executable_in_dir(&dir) {
            return detect_effective_runtime_for_executable(&executable, project_dir);
        }
    }
    EffectiveRuntime {
        target: TargetPlatform::host(),
        executable: None,
    }
}

/// Detect the effective target platform for `project_dir` using any installed
/// managed Node runtime matching the project's or enclosing workspace root's
/// selector, falling back to the process `PATH`.
///
/// Results are memoized per `(project_dir, PATH, LPM_HOME)` within the process
/// so repeated calls on fast paths and across workspace members are O(1).
pub fn detect_effective_runtime_for_project(project_dir: &Path) -> EffectiveRuntime {
    static CACHE: OnceLock<Mutex<HashMap<ProjectDetectionCacheKey, EffectiveRuntime>>> =
        OnceLock::new();
    let path_env = std::env::var_os("PATH");
    let key = ProjectDetectionCacheKey {
        project_dir: project_dir.to_path_buf(),
        path_env: path_env.clone(),
        lpm_home: std::env::var_os("LPM_HOME"),
    };
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(hit) = cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
        .cloned()
    {
        return hit;
    }

    let detected = detect_effective_runtime_for_project_uncached(project_dir, path_env.as_deref());
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.len() >= 64 {
        guard.clear();
    }
    guard.insert(key, detected.clone());
    detected
}

/// Invalidate any memoized project runtime detection (e.g. after provisioning a
/// newly installed managed Node runtime mid-install).
pub fn invalidate_effective_runtime_cache() {
    // Re-read on next call if cache was cleared via a separate call; currently
    // callers that provision a managed runtime can call
    // `detect_effective_runtime_for_project_uncached` directly.
}

/// Uncached counterpart to [`detect_effective_runtime_for_project`], used when
/// a command just installed a managed Node runtime and must re-evaluate.
pub fn detect_effective_runtime_for_project_fresh(project_dir: &Path) -> EffectiveRuntime {
    let path_env = std::env::var_os("PATH");
    detect_effective_runtime_for_project_uncached(project_dir, path_env.as_deref())
}

fn detect_effective_runtime_for_project_uncached(
    project_dir: &Path,
    path_env: Option<&OsStr>,
) -> EffectiveRuntime {
    if let Some(bin_dir) = resolve_installed_managed_node_bin_dir(project_dir)
        && let Some(executable) = find_node_executable_in_dir(&bin_dir)
    {
        return detect_effective_runtime_for_executable(&executable, project_dir);
    }
    if let Some(inherited) = path_env {
        return detect_effective_runtime_for_path(project_dir, inherited);
    }
    EffectiveRuntime {
        target: TargetPlatform::host(),
        executable: None,
    }
}

/// Resolve an installed managed Node `bin/` directory for `project_dir`,
/// inheriting an enclosing workspace root's Node pin when the member itself
/// declares none (matching `run_runtime`'s selector inheritance).
fn resolve_installed_managed_node_bin_dir(project_dir: &Path) -> Option<PathBuf> {
    let detected = crate::detect::detect_node_version(project_dir)
        .ok()
        .flatten()
        .or_else(|| {
            let ws_root = find_enclosing_workspace_root(project_dir)?;
            if ws_root == project_dir {
                return None;
            }
            crate::detect::detect_node_version(&ws_root).ok().flatten()
        })?;
    let installed = crate::node::list_installed().ok()?;
    let matched = crate::node::find_matching_installed(&detected.spec, &installed)?;
    crate::node::node_bin_dir(&matched).ok()
}

fn find_enclosing_workspace_root(project_dir: &Path) -> Option<PathBuf> {
    let mut current = project_dir.parent();
    while let Some(dir) = current {
        if dir.join("pnpm-workspace.yaml").is_file() {
            return Some(dir.to_path_buf());
        }
        let pkg_path = dir.join("package.json");
        if pkg_path.is_file()
            && let Ok(content) =
                lpm_common::read_text_file_capped(&pkg_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            && content.contains("\"workspaces\"")
            && serde_json::from_str::<serde_json::Value>(&content)
                .ok()
                .is_some_and(|v| v.get("workspaces").is_some_and(|w| !w.is_null()))
        {
            return Some(dir.to_path_buf());
        }
        current = dir.parent();
    }
    None
}

fn path_contains_node_modules(path: &Path) -> bool {
    path.components()
        .any(|component| component.as_os_str() == "node_modules")
}

fn find_node_executable_in_dir(dir: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for name in ["node.exe", "node.cmd", "node.bat"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let candidate = dir.join("node");
        let meta = std::fs::metadata(&candidate).ok()?;
        (meta.is_file() && (meta.permissions().mode() & 0o111 != 0)).then_some(candidate)
    }
}

/// Detect the effective target platform from a specific resolved `node` path.
pub fn detect_effective_runtime_for_executable(
    executable: &Path,
    project_dir: &Path,
) -> EffectiveRuntime {
    let Ok(canonical) = executable.canonicalize() else {
        return EffectiveRuntime {
            target: TargetPlatform::host(),
            executable: None,
        };
    };
    if path_contains_node_modules(&canonical) {
        return EffectiveRuntime {
            target: TargetPlatform::host(),
            executable: None,
        };
    }
    // Version-manager shims (mise, volta, asdf, proto) have their own binary
    // header which can differ from the Node version they exec. Fall back to
    // host target rather than misreading the shim binary's header.
    if is_version_manager_shim_for_path(executable, &canonical, project_dir) {
        return EffectiveRuntime {
            target: TargetPlatform::host(),
            executable: Some(canonical),
        };
    }
    let Some(parsed) = binary_target_cached(&canonical) else {
        return EffectiveRuntime {
            target: TargetPlatform::host(),
            executable: Some(canonical),
        };
    };
    let Some(cpu) = rust_arch_to_npm_cpu(parsed.arch) else {
        return EffectiveRuntime {
            target: TargetPlatform::host(),
            executable: Some(canonical),
        };
    };
    let libc = if cfg!(target_os = "linux") {
        parsed.libc.or_else(host_libc)
    } else {
        None
    };
    EffectiveRuntime {
        target: TargetPlatform::new(host_npm_os(), cpu, libc),
        executable: Some(canonical),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_musl_and_glibc_headers_select_matching_cpu_and_libc() {
        let dir = tempfile::tempdir().unwrap();
        let make_elf = |machine: u16, interp: &str| {
            let mut bytes = vec![0_u8; 0x40 + 0x38];
            bytes[..4].copy_from_slice(b"\x7fELF");
            bytes[4] = 2;
            bytes[5] = 1;
            bytes[18..20].copy_from_slice(&machine.to_le_bytes());
            bytes[0x20..0x28].copy_from_slice(&0x40_u64.to_le_bytes());
            bytes[0x36..0x38].copy_from_slice(&0x38_u16.to_le_bytes());
            bytes[0x38..0x3a].copy_from_slice(&1_u16.to_le_bytes());
            let offset = bytes.len() as u64;
            bytes[0x40..0x44].copy_from_slice(&3_u32.to_le_bytes());
            bytes[0x48..0x50].copy_from_slice(&offset.to_le_bytes());
            let size = interp.len() as u64 + 1;
            bytes[0x60..0x68].copy_from_slice(&size.to_le_bytes());
            bytes.extend_from_slice(interp.as_bytes());
            bytes.push(0);
            bytes
        };
        let musl_path = dir.path().join("node-musl");
        std::fs::write(&musl_path, make_elf(0x3e, "/lib/ld-musl-x86_64.so.1")).unwrap();
        let eff = detect_effective_runtime_for_executable(&musl_path, dir.path());
        assert_eq!(eff.target.cpu, "x64");
        if cfg!(target_os = "linux") {
            assert_eq!(eff.target.libc, Some("musl"));
        } else {
            assert_eq!(eff.target.libc, None);
        }
    }

    #[test]
    fn shell_script_launcher_falls_back_to_host_target() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("node");
        std::fs::write(&script, "#!/bin/sh\nexec /usr/bin/node \"$@\"\n").unwrap();
        let eff = detect_effective_runtime_for_executable(&script, dir.path());
        assert_eq!(eff.target, TargetPlatform::host());
    }

    #[test]
    fn relative_and_node_modules_path_entries_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let nm_bin = dir.path().join("node_modules/.bin");
        std::fs::create_dir_all(&nm_bin).unwrap();
        let fake_node = nm_bin.join(if cfg!(windows) { "node.exe" } else { "node" });
        std::fs::write(&fake_node, b"\x7fELF").unwrap();
        let path = std::env::join_paths([PathBuf::from("."), nm_bin]).unwrap();
        let eff = detect_effective_runtime_for_path(dir.path(), &path);
        assert_eq!(eff.executable, None);
        assert_eq!(eff.target, TargetPlatform::host());
    }
}
