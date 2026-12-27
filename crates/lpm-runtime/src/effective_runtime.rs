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
use std::sync::atomic::{AtomicU64, Ordering};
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
    lpm_root: Option<PathBuf>,
}

static PROJECT_DETECTION_CACHE: OnceLock<
    Mutex<HashMap<ProjectDetectionCacheKey, EffectiveRuntime>>,
> = OnceLock::new();
static PROJECT_DETECTION_GENERATION: AtomicU64 = AtomicU64::new(0);

fn project_detection_cache() -> &'static Mutex<HashMap<ProjectDetectionCacheKey, EffectiveRuntime>>
{
    PROJECT_DETECTION_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn project_detection_cache_key(
    project_dir: &Path,
    path_env: Option<&OsStr>,
) -> ProjectDetectionCacheKey {
    let abs_project_dir =
        std::path::absolute(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    let lpm_root = lpm_common::LpmRoot::from_env()
        .ok()
        .map(|root| root.root().to_path_buf());
    ProjectDetectionCacheKey {
        project_dir: abs_project_dir,
        path_env: path_env.map(OsStr::to_os_string),
        lpm_root,
    }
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
/// Results are memoized per `(project_dir, PATH, LpmRoot)` within the process
/// so repeated calls on fast paths and across workspace members are O(1).
pub fn detect_effective_runtime_for_project(project_dir: &Path) -> EffectiveRuntime {
    detect_effective_runtime_for_project_with_probe(
        project_dir,
        detect_effective_runtime_for_project_uncached,
    )
}

fn detect_effective_runtime_for_project_with_probe(
    project_dir: &Path,
    probe: impl FnOnce(&Path, Option<&OsStr>) -> EffectiveRuntime,
) -> EffectiveRuntime {
    let path_env = std::env::var_os("PATH");
    let key = project_detection_cache_key(project_dir, path_env.as_deref());
    let cache = project_detection_cache();
    let start_gen = {
        let guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(hit) = guard.get(&key).cloned() {
            return hit;
        }
        PROJECT_DETECTION_GENERATION.load(Ordering::Acquire)
    };

    let detected = probe(&key.project_dir, path_env.as_deref());
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if PROJECT_DETECTION_GENERATION.load(Ordering::Acquire) == start_gen {
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert(key, detected.clone());
    }
    detected
}

/// Invalidate any memoized project runtime detection (e.g. after provisioning a
/// newly installed managed Node runtime mid-install).
pub fn invalidate_effective_runtime_cache() {
    crate::binary_target::clear_binary_target_cache();
    let mut guard = project_detection_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    PROJECT_DETECTION_GENERATION.fetch_add(1, Ordering::AcqRel);
    guard.clear();
}

/// Uncached counterpart to [`detect_effective_runtime_for_project`], used when
/// a command just installed a managed Node runtime and must re-evaluate.
/// Also refreshes the memoized entry for `(project_dir, PATH, LpmRoot)`.
pub fn detect_effective_runtime_for_project_fresh(project_dir: &Path) -> EffectiveRuntime {
    crate::binary_target::clear_binary_target_cache();
    let path_env = std::env::var_os("PATH");
    let key = project_detection_cache_key(project_dir, path_env.as_deref());
    let cache = project_detection_cache();
    let start_gen = {
        let _guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
        PROJECT_DETECTION_GENERATION.load(Ordering::Acquire)
    };
    let detected =
        detect_effective_runtime_for_project_uncached(&key.project_dir, path_env.as_deref());
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if PROJECT_DETECTION_GENERATION.load(Ordering::Acquire) == start_gen {
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert(key, detected.clone());
    }
    detected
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
            crate::detect::detect_node_version(&ws_root).ok().flatten()
        })?;
    let installed = crate::node::list_installed().ok()?;
    let matched = crate::find_matching_installed(
        crate::detect::RuntimeKind::Node,
        &detected.spec,
        &installed,
    )?;
    crate::node::node_bin_dir(&matched).ok()
}

fn find_enclosing_workspace_root(project_dir: &Path) -> Option<PathBuf> {
    let abs = std::path::absolute(project_dir).ok()?;
    lpm_workspace::find_workspace_root(&abs)
        .ok()
        .flatten()
        .filter(|root| !lpm_workspace::is_same_directory(root, &abs))
}

fn path_contains_node_modules(path: &Path) -> bool {
    path.components()
        .any(|component| component.as_os_str() == "node_modules")
}

fn is_in_dir_node_modules(canonical_path: &Path, base_dir: &Path) -> bool {
    let Ok(base) = base_dir
        .canonicalize()
        .or_else(|_| std::path::absolute(base_dir))
    else {
        return false;
    };
    canonical_path
        .strip_prefix(&base)
        .is_ok_and(path_contains_node_modules)
}

fn is_in_project_node_modules(canonical_path: &Path, project_dir: &Path) -> bool {
    if !path_contains_node_modules(canonical_path) {
        return false;
    }
    if is_in_dir_node_modules(canonical_path, project_dir) {
        return true;
    }
    find_enclosing_workspace_root(project_dir)
        .is_some_and(|ws_root| is_in_dir_node_modules(canonical_path, &ws_root))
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
    if is_in_project_node_modules(&canonical, project_dir) {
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

    static TEST_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct ScopedTestEnv {
        _lock: std::sync::MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<OsString>)>,
        saved_cwd: Option<PathBuf>,
    }

    impl ScopedTestEnv {
        fn set(vars: &[(&'static str, Option<&OsStr>)]) -> Self {
            let lock = TEST_ENV_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
            let mut saved = Vec::with_capacity(vars.len());
            for &(key, value) in vars {
                saved.push((key, std::env::var_os(key)));
                match value {
                    Some(val) => unsafe { std::env::set_var(key, val) },
                    None => unsafe { std::env::remove_var(key) },
                }
            }
            invalidate_effective_runtime_cache();
            Self {
                _lock: lock,
                saved,
                saved_cwd: None,
            }
        }

        fn set_cwd(&mut self, dir: &Path) {
            if self.saved_cwd.is_none() {
                self.saved_cwd = std::env::current_dir().ok();
            }
            std::env::set_current_dir(dir).unwrap();
        }
    }

    impl Drop for ScopedTestEnv {
        fn drop(&mut self) {
            if let Some(cwd) = self.saved_cwd.take() {
                let _ = std::env::set_current_dir(cwd);
            }
            for (key, value) in self.saved.iter().rev() {
                match value {
                    Some(val) => unsafe { std::env::set_var(key, val) },
                    None => unsafe { std::env::remove_var(key) },
                }
            }
            invalidate_effective_runtime_cache();
        }
    }

    fn write_mach_o_node(bin_dir: &Path, cpu_type: u32) -> PathBuf {
        std::fs::create_dir_all(bin_dir).unwrap();
        let node = bin_dir.join(if cfg!(windows) { "node.exe" } else { "node" });
        let mut bytes = vec![0_u8; 64];
        bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        bytes[4..8].copy_from_slice(&cpu_type.to_le_bytes());
        std::fs::write(&node, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        node
    }

    fn cross_arch_mach_o() -> (&'static str, u32) {
        if TargetPlatform::host().cpu == "arm64" {
            ("x64", 0x0100_0007)
        } else {
            ("arm64", 0x0100_000c)
        }
    }

    fn host_arch_mach_o() -> (&'static str, u32) {
        if TargetPlatform::host().cpu == "arm64" {
            ("arm64", 0x0100_000c)
        } else {
            ("x64", 0x0100_0007)
        }
    }

    #[test]
    fn invalidate_cache_and_fresh_detection_refresh_memoized_project_runtime() {
        let (other_cpu, other_mach_o) = cross_arch_mach_o();
        let (host_cpu, host_mach_o) = host_arch_mach_o();
        let lpm_home = tempfile::tempdir().unwrap();
        let empty_path = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join(".nvmrc"), "22.5.0\n").unwrap();

        let _env = ScopedTestEnv::set(&[
            ("LPM_HOME", Some(lpm_home.path().as_os_str())),
            ("PATH", Some(empty_path.path().as_os_str())),
        ]);

        // Initial detection caches fallback (no managed node installed yet).
        let before = detect_effective_runtime_for_project(project.path());
        assert_eq!(before.executable, None);
        assert_eq!(before.target.cpu, host_cpu);

        // Install a managed cross-arch Node binary on disk.
        let managed_bin = crate::node::node_bin_dir("22.5.0").unwrap();
        write_mach_o_node(&managed_bin, other_mach_o);

        // Cached call still returns the memoized pre-install result until invalidated.
        let stale_hit = detect_effective_runtime_for_project(project.path());
        assert_eq!(stale_hit.executable, None);

        // Invalidation clears the module cache so the next call sees the new binary.
        invalidate_effective_runtime_cache();
        let after_invalidate = detect_effective_runtime_for_project(project.path());
        assert_eq!(after_invalidate.target.cpu, other_cpu);
        assert!(after_invalidate.executable.is_some());

        // Swapping the binary and calling `_fresh` refreshes the cache entry in place.
        write_mach_o_node(&managed_bin, host_mach_o);
        let fresh = detect_effective_runtime_for_project_fresh(project.path());
        assert_eq!(fresh.target.cpu, host_cpu);
        let cached_after_fresh = detect_effective_runtime_for_project(project.path());
        assert_eq!(cached_after_fresh.target.cpu, host_cpu);
    }

    #[test]
    fn in_flight_project_detection_does_not_cache_stale_result_after_invalidation() {
        let (other_cpu, other_mach_o) = cross_arch_mach_o();
        let (host_cpu, _) = host_arch_mach_o();
        let lpm_home = tempfile::tempdir().unwrap();
        let empty_path = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join(".nvmrc"), "22.5.0\n").unwrap();

        let _env = ScopedTestEnv::set(&[
            ("LPM_HOME", Some(lpm_home.path().as_os_str())),
            ("PATH", Some(empty_path.path().as_os_str())),
        ]);

        // Simulate an in-flight detection that started before managed Node
        // provisioning and finishes after `invalidate_effective_runtime_cache`.
        let stale_result =
            detect_effective_runtime_for_project_with_probe(project.path(), |_, _| {
                let managed_bin = crate::node::node_bin_dir("22.5.0").unwrap();
                write_mach_o_node(&managed_bin, other_mach_o);
                invalidate_effective_runtime_cache();
                EffectiveRuntime {
                    target: TargetPlatform::host(),
                    executable: None,
                }
            });
        assert_eq!(stale_result.target.cpu, host_cpu);
        assert_eq!(stale_result.executable, None);

        // Because the invalidation generation advanced while the probe was in
        // flight, the stale result must NOT have been written into the cache.
        let fresh_after = detect_effective_runtime_for_project(project.path());
        assert_eq!(
            fresh_after.target.cpu, other_cpu,
            "stale in-flight detection must not overwrite cache after invalidation"
        );
        assert!(fresh_after.executable.is_some());
    }

    // On Windows, `dirs::home_dir()` queries `SHGetKnownFolderPath(FOLDERID_Profile)`
    // and ignores `USERPROFILE`, so swapping home via env vars is Unix-only.
    #[cfg(unix)]
    #[test]
    fn project_detection_cache_key_distinguishes_home_changes_when_lpm_home_unset() {
        let (other_cpu, other_mach_o) = cross_arch_mach_o();
        let (host_cpu, host_mach_o) = host_arch_mach_o();
        let home_a = tempfile::tempdir().unwrap();
        let home_b = tempfile::tempdir().unwrap();
        let empty_path = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join(".nvmrc"), "22.5.0\n").unwrap();

        let bin_sub = Path::new(".lpm/runtimes/node/22.5.0/bin");
        write_mach_o_node(&home_a.path().join(bin_sub), other_mach_o);
        write_mach_o_node(&home_b.path().join(bin_sub), host_mach_o);

        let _env = ScopedTestEnv::set(&[
            ("LPM_HOME", None),
            ("HOME", Some(home_a.path().as_os_str())),
            ("PATH", Some(empty_path.path().as_os_str())),
        ]);

        let det_a = detect_effective_runtime_for_project(project.path());
        assert_eq!(det_a.target.cpu, other_cpu);

        unsafe { std::env::set_var("HOME", home_b.path()) };
        let det_b = detect_effective_runtime_for_project(project.path());
        assert_eq!(
            det_b.target.cpu, host_cpu,
            "switching HOME must not return stale entry cached under previous HOME"
        );
    }

    #[test]
    fn workspace_member_inherits_root_node_pin_while_non_member_does_not() {
        let (other_cpu, other_mach_o) = cross_arch_mach_o();
        let (host_cpu, _) = host_arch_mach_o();
        let lpm_home = tempfile::tempdir().unwrap();
        let empty_path = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let member = ws.path().join("packages/member");
        let non_member = ws.path().join("examples/demo");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::create_dir_all(&non_member).unwrap();
        std::fs::write(
            ws.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(ws.path().join(".nvmrc"), "22.5.0\n").unwrap();
        std::fs::write(member.join("package.json"), r#"{"name":"@ws/member"}"#).unwrap();
        std::fs::write(non_member.join("package.json"), r#"{"name":"demo"}"#).unwrap();

        let mut env = ScopedTestEnv::set(&[
            ("LPM_HOME", Some(lpm_home.path().as_os_str())),
            ("PATH", Some(empty_path.path().as_os_str())),
        ]);
        let managed_bin = crate::node::node_bin_dir("22.5.0").unwrap();
        write_mach_o_node(&managed_bin, other_mach_o);

        // Declared member inherits workspace root's Node pin (both absolute and relative).
        let member_abs = detect_effective_runtime_for_project(&member);
        assert_eq!(member_abs.target.cpu, other_cpu);

        env.set_cwd(&member);
        let member_rel = detect_effective_runtime_for_project(Path::new("."));
        assert_eq!(
            member_rel.target.cpu, other_cpu,
            "relative member project_dir must be absolutized before resolving enclosing workspace root"
        );

        // Undeclared nested package under `examples/demo` must NOT inherit workspace pin.
        let demo = detect_effective_runtime_for_project(&non_member);
        assert_eq!(demo.executable, None);
        assert_eq!(demo.target.cpu, host_cpu);
    }

    #[test]
    fn channel_selectors_latest_and_lts_resolve_installed_managed_node() {
        let (other_cpu, other_mach_o) = cross_arch_mach_o();
        let lpm_home = tempfile::tempdir().unwrap();
        let empty_path = tempfile::tempdir().unwrap();
        let latest_project = tempfile::tempdir().unwrap();
        let lts_project = tempfile::tempdir().unwrap();
        std::fs::write(latest_project.path().join(".nvmrc"), "latest\n").unwrap();
        std::fs::write(lts_project.path().join(".nvmrc"), "lts/*\n").unwrap();

        let _env = ScopedTestEnv::set(&[
            ("LPM_HOME", Some(lpm_home.path().as_os_str())),
            ("PATH", Some(empty_path.path().as_os_str())),
        ]);
        let managed_bin = crate::node::node_bin_dir("22.14.0").unwrap();
        write_mach_o_node(&managed_bin, other_mach_o);

        let index_cache = crate::node::runtimes_dir()
            .unwrap()
            .join("index-cache.json");
        std::fs::write(
            &index_cache,
            r#"[{"version":"v22.14.0","lts":"Jod","date":"2025-02-01"}]"#,
        )
        .unwrap();

        let latest = detect_effective_runtime_for_project(latest_project.path());
        assert_eq!(
            latest.target.cpu, other_cpu,
            "`latest` selector must resolve installed managed Node"
        );
        let lts = detect_effective_runtime_for_project(lts_project.path());
        assert_eq!(
            lts.target.cpu, other_cpu,
            "`lts/*` channel selector must resolve installed managed Node via cached index"
        );
    }

    #[cfg(unix)]
    #[test]
    fn global_npm_node_under_lib_node_modules_is_accepted_while_project_node_modules_is_rejected() {
        use std::os::unix::fs::symlink;

        let (other_cpu, other_mach_o) = cross_arch_mach_o();
        let project = tempfile::tempdir().unwrap();
        let prefix = tempfile::tempdir().unwrap();

        // Global `npm i -g node` layout: `<prefix>/bin/node -> ../lib/node_modules/node/bin/node`.
        let global_target = write_mach_o_node(
            &prefix.path().join("lib/node_modules/node/bin"),
            other_mach_o,
        );
        let prefix_bin = prefix.path().join("bin");
        std::fs::create_dir_all(&prefix_bin).unwrap();
        let global_link = prefix_bin.join("node");
        symlink(&global_target, &global_link).unwrap();

        let path = std::env::join_paths([&prefix_bin]).unwrap();
        let global_eff = detect_effective_runtime_for_path(project.path(), &path);
        assert_eq!(
            global_eff.target.cpu, other_cpu,
            "global npm Node under <prefix>/lib/node_modules must not be ignored"
        );
        assert!(global_eff.executable.is_some());

        // Project-local `node_modules` target symlinked from outside must still be rejected.
        let local_target =
            write_mach_o_node(&project.path().join("node_modules/node/bin"), other_mach_o);
        let rogue_bin = tempfile::tempdir().unwrap();
        let rogue_link = rogue_bin.path().join("node");
        symlink(&local_target, &rogue_link).unwrap();

        let rogue_eff = detect_effective_runtime_for_executable(&rogue_link, project.path());
        assert_eq!(
            rogue_eff.executable, None,
            "symlink resolving into project's own node_modules must be rejected"
        );
        assert_eq!(rogue_eff.target, TargetPlatform::host());
    }
}
