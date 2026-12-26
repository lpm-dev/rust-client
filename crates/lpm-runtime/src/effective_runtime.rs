//! Effective target platform detection from the project's active Node binary.
//!
//! Reads the active Node executable's native binary header (ELF `PT_INTERP`,
//! Mach-O / Universal Mach-O, or PE) without spawning a subprocess, cached by
//! file identity. When a project runs under an x86_64 Rosetta Node on arm64
//! macOS or a musl Node on glibc Linux, optional native dependencies, virtual
//! store keys, and install state follow the active Node's architecture and
//! libc rather than the LPM binary's compile-time host tuple.

use crate::binary_target::{BinaryTarget, binary_target_cached, host_libc};
use crate::detect::RuntimeKind;
use crate::effective::runtime_executable_in_path;
use crate::node_identity::is_version_manager_shim_for_path;
use lpm_common::platform::{TargetPlatform, host_npm_os, rust_arch_to_npm_cpu};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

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

/// Detect the effective target platform for `project_dir` using an explicit
/// `PATH` search list (managed runtime bin dir + system `PATH`, never
/// project-local `node_modules/.bin`).
pub fn detect_effective_runtime_for_path(project_dir: &Path, path: &OsStr) -> EffectiveRuntime {
    let Some(executable) = runtime_executable_in_path(project_dir, path, RuntimeKind::Node) else {
        return EffectiveRuntime {
            target: TargetPlatform::host(),
            executable: None,
        };
    };
    detect_effective_runtime_for_executable(&executable, project_dir)
}

/// Detect the effective target platform for `project_dir` using any installed
/// managed Node runtime matching the project's selector, falling back to the
/// process `PATH`.
pub fn detect_effective_runtime_for_project(project_dir: &Path) -> EffectiveRuntime {
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(Some(detected)) = crate::detect::detect_node_version(project_dir)
        && let Ok(installed) = crate::node::list_installed()
        && let Some(matched) = crate::node::find_matching_installed(&detected.spec, &installed)
        && let Ok(bin_dir) = crate::node::node_bin_dir(&matched)
    {
        search_dirs.push(bin_dir);
    }
    if let Some(inherited) = std::env::var_os("PATH") {
        let canonical_project = project_dir.canonicalize().ok();
        for dir in std::env::split_paths(&inherited) {
            // Never let a repository-local `node_modules/.bin/node` hijack platform selection.
            if dir
                .components()
                .any(|component| component.as_os_str() == "node_modules")
            {
                continue;
            }
            if let Some(ref project) = canonical_project
                && dir
                    .canonicalize()
                    .ok()
                    .is_some_and(|canon| canon.starts_with(project))
            {
                continue;
            }
            search_dirs.push(dir);
        }
    }
    let Ok(joined) = std::env::join_paths(search_dirs) else {
        return EffectiveRuntime {
            target: TargetPlatform::host(),
            executable: None,
        };
    };
    detect_effective_runtime_for_path(project_dir, &joined)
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
}
