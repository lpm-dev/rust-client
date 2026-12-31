use lpm_common::LpmError;
use lpm_runner::bin_path::{ManagedRuntimeHint, ManagedRuntimeInventory};
use std::path::{Path, PathBuf};

pub(super) fn boundary(project_dir: &Path) -> Result<PathBuf, LpmError> {
    Ok(lpm_workspace::find_workspace_root(project_dir)
        .map_err(|error| LpmError::Workspace(error.to_string()))?
        .or_else(|| lpm_workspace::find_project_root(project_dir))
        .unwrap_or_else(|| project_dir.to_path_buf()))
}

pub(super) struct InstalledRuntimes {
    root: PathBuf,
    inventory: ManagedRuntimeInventory,
    root_hint: ManagedRuntimeHint,
}

impl InstalledRuntimes {
    pub(super) fn new(root: &Path) -> Result<Self, LpmError> {
        let inventory = ManagedRuntimeInventory::default();
        let root_hint = inventory.resolve_detected(&detected_runtimes(root)?)?;
        Ok(Self {
            root: root.to_path_buf(),
            inventory,
            root_hint,
        })
    }

    pub(super) fn path_for(&self, cwd: &Path) -> Result<String, LpmError> {
        let hint = if cwd == self.root {
            self.root_hint.clone()
        } else {
            let project =
                lpm_workspace::find_project_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
            if project == self.root {
                self.root_hint.clone()
            } else {
                let detected = detected_runtimes(&project)?;
                let kinds = detected
                    .iter()
                    .map(|runtime| runtime.runtime)
                    .collect::<Vec<_>>();
                self.inventory
                    .resolve_detected(&detected)?
                    .inherit_unselected_from(&self.root_hint, &kinds)
            }
        };
        lpm_runner::bin_path::build_path_with_bins_bounded_without_node_gyp(cwd, &self.root, &hint)
    }
}

fn detected_runtimes(
    project: &Path,
) -> Result<Vec<lpm_runtime::detect::DetectedRuntimeVersion>, LpmError> {
    let config = lpm_runner::lpm_json::read_lpm_json(project).map_err(LpmError::Task)?;
    let runtime = |name| {
        config
            .as_ref()
            .and_then(|config| config.runtime.get(name))
            .map(String::as_str)
    };
    lpm_runtime::detect::detect_runtime_versions_with_lpm_json_specs(
        project,
        runtime("node"),
        runtime("bun"),
    )
    .map_err(Into::into)
}

/// Node.js semver range required by Rolldown (`^20.19.0 || >=22.12.0`).
pub(crate) const ROLLDOWN_NODE_RANGE: &str = "^20.19.0 || >=22.12.0";

/// Return whether `program` requires a `node` executable on `PATH` (either the
/// binary itself is `node`, a Unix script with a `node` shebang, a Windows
/// `.cmd`/`.bat` shim invoking `node`, or a `.js`/`.mjs`/`.cjs` file without a
/// non-Node shebang such as `#!/usr/bin/env bun`).
pub(crate) fn executable_requires_node_runtime(program: &Path) -> bool {
    if program
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("node") || name.eq_ignore_ascii_case("node.exe")
        })
    {
        return true;
    }
    let is_js_ext = program
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("js")
                || ext.eq_ignore_ascii_case("cjs")
                || ext.eq_ignore_ascii_case("mjs")
        });
    let Ok(mut file) = std::fs::File::open(program) else {
        return is_js_ext;
    };
    let mut head = [0u8; 512];
    let Ok(n) = std::io::Read::read(&mut file, &mut head) else {
        return is_js_ext;
    };
    let bytes = &head[..n];
    // Decode only the first line (lossily) so multi-byte UTF-8 later in the
    // 512-byte buffer cannot invalidate shebang inspection.
    let first_line_end = bytes
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .unwrap_or(bytes.len());
    let first_line = String::from_utf8_lossy(&bytes[..first_line_end]);
    if let Some(shebang) = first_line.strip_prefix("#!") {
        return shebang.split_whitespace().any(|token| {
            let base = token.rsplit('/').next().unwrap_or(token);
            base == "node"
        });
    }
    if is_js_ext {
        return true;
    }
    if program
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
    {
        let text = String::from_utf8_lossy(bytes);
        let lower = text.to_ascii_lowercase();
        return lower.contains("node.exe") || lower.contains(" node ");
    }
    false
}

/// Find the first executable `node` binary on a `PATH` string.
pub(crate) fn find_node_on_path(path: &str) -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        &["node.exe", "node.cmd", "node.bat", "node"]
    } else {
        &["node"]
    };
    for dir in std::env::split_paths(path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for name in candidates {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// If `node_bin` matches the exact managed Node executable layout inside LPM's
/// runtimes directory (`.../runtimes/node/<semver>/bin/node` on Unix or
/// `.../runtimes/node/<semver>/node.exe` on Windows), extract its version
/// directly without spawning a subprocess.
fn managed_node_version_from_path(node_bin: &Path) -> Option<lpm_semver::Version> {
    let runtimes_dir = lpm_runtime::node::runtimes_dir().ok()?;
    let rel = node_bin.strip_prefix(&runtimes_dir).ok()?;
    let parts: Vec<&str> = rel
        .components()
        .map(|component| component.as_os_str().to_str())
        .collect::<Option<Vec<_>>>()?;
    #[cfg(not(windows))]
    let version_component = match parts.as_slice() {
        ["node", version, "bin", "node"] => *version,
        _ => return None,
    };
    #[cfg(windows)]
    let version_component = match parts.as_slice() {
        ["node", version, exe] if exe.eq_ignore_ascii_case("node.exe") => *version,
        _ => return None,
    };
    let trimmed = version_component
        .trim()
        .strip_prefix('v')
        .unwrap_or(version_component.trim());
    lpm_semver::Version::parse(trimmed).ok()
}

/// Build a persistent [`PathNodeVersionCache`] backed by LPM's recorded Node
/// version fingerprint store so non-managed system `node` binaries do not spawn
/// `node --version` on every command.
pub(crate) fn path_node_version_cache() -> lpm_runtime::effective::PathNodeVersionCache {
    lpm_cli_install::engine_check::path_node_versions()
}

/// Ensure a usable `node` executable is available on `path` (and optionally
/// satisfies a semver range such as [`ROLLDOWN_NODE_RANGE`] for Rolldown).
///
/// Returns `LpmError::Runtime` (`error_code: "runtime"`) with an actionable
/// `lpm use node@22` hint for both human and `--json` modes.
pub(crate) fn ensure_node_available_on_path(
    path: &str,
    node_range: Option<&str>,
    tool_name: &str,
) -> Result<(), LpmError> {
    let mut cache = path_node_version_cache();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    ensure_node_available_on_path_with_cache(&cwd, path, node_range, tool_name, &mut cache)
}

/// Cached variant of [`ensure_node_available_on_path`] that reuses verified
/// Node binary probes across workspace members and probes shims in `cwd`.
pub(crate) fn ensure_node_available_on_path_with_cache(
    cwd: &Path,
    path: &str,
    node_range: Option<&str>,
    tool_name: &str,
    cache: &mut lpm_runtime::effective::PathNodeVersionCache,
) -> Result<(), LpmError> {
    let Some(node_bin) = find_node_on_path(path) else {
        return Err(LpmError::Runtime(format!(
            "`node` is required to run {tool_name}, but no Node.js binary was found on PATH. \
             Install Node via `lpm use node@22` or ensure `node` is on PATH."
        )));
    };
    let Some(range_str) = node_range else {
        return Ok(());
    };
    let Ok(required) = lpm_semver::CompactRange::parse(range_str) else {
        return Ok(());
    };
    let found = if let Some(version) = managed_node_version_from_path(&node_bin) {
        Some(version)
    } else {
        let resolved = cache.resolve(cwd, std::ffi::OsStr::new(path));
        resolved.version().and_then(|raw| {
            lpm_semver::Version::parse(raw.trim().strip_prefix('v').unwrap_or(raw.trim())).ok()
        })
    };
    let Some(found) = found else {
        return Err(LpmError::Runtime(format!(
            "{tool_name} requires Node.js {range_str}, but could not determine the version of `node` at {}. \
             Install Node via `lpm use node@22` or ensure a working Node.js {range_str} binary is on PATH.",
            node_bin.display()
        )));
    };
    if !required.matches(&found) {
        return Err(LpmError::Runtime(format!(
            "{tool_name} requires Node.js {range_str}, but found v{found} at {}. \
             Install Node via `lpm use node@22` or ensure Node.js {range_str} is on PATH.",
            node_bin.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_node_available_on_path_reports_runtime_error_when_missing() {
        let empty = tempfile::tempdir().unwrap();
        let err =
            ensure_node_available_on_path(&empty.path().to_string_lossy(), None, "lpm check (tsc)")
                .unwrap_err();
        assert_eq!(err.error_code(), "runtime");
        let text = err.to_string();
        assert!(text.contains("lpm use node@22"), "missing hint: {text}");
    }

    #[cfg(unix)]
    #[test]
    fn ensure_node_available_on_path_enforces_rolldown_node_range() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let fake_node = dir.path().join("node");

        for rejected in ["v18.20.4", "v20.12.0", "v20.18.0", "v21.7.0", "v22.11.0"] {
            std::fs::write(&fake_node, format!("#!/bin/sh\necho {rejected}\n")).unwrap();
            std::fs::set_permissions(&fake_node, std::fs::Permissions::from_mode(0o755)).unwrap();

            let err = ensure_node_available_on_path(
                &dir.path().to_string_lossy(),
                Some(ROLLDOWN_NODE_RANGE),
                "lpm bundle (Rolldown)",
            )
            .unwrap_err();
            assert_eq!(err.error_code(), "runtime");
            let text = err.to_string();
            assert!(
                text.contains(ROLLDOWN_NODE_RANGE)
                    && text.contains(rejected)
                    && text.contains("lpm use node@22"),
                "unexpected range error for {rejected}: {text}"
            );
        }

        for accepted in ["v20.19.0", "v22.12.0", "v24.0.0"] {
            std::fs::write(&fake_node, format!("#!/bin/sh\necho {accepted}\n")).unwrap();
            ensure_node_available_on_path(
                &dir.path().to_string_lossy(),
                Some(ROLLDOWN_NODE_RANGE),
                "lpm bundle (Rolldown)",
            )
            .unwrap_or_else(|err| panic!("Node {accepted} must satisfy Rolldown range: {err}"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn ensure_node_available_on_path_rejects_broken_node_binary_when_range_required() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let fake_node = dir.path().join("node");
        std::fs::write(&fake_node, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fake_node, std::fs::Permissions::from_mode(0o755)).unwrap();

        let err = ensure_node_available_on_path(
            &dir.path().to_string_lossy(),
            Some(ROLLDOWN_NODE_RANGE),
            "lpm bundle (Rolldown)",
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "runtime");
        let text = err.to_string();
        assert!(
            text.contains("could not determine the version") && text.contains("lpm use node@22"),
            "broken node binary must report runtime error with hint: {text}"
        );
    }

    #[test]
    fn managed_node_version_from_path_matches_only_exact_managed_executable_layout() {
        let runtimes_dir = lpm_runtime::node::runtimes_dir().unwrap();
        #[cfg(not(windows))]
        {
            let v_prefixed = runtimes_dir
                .join("node")
                .join("v22.14.0")
                .join("bin")
                .join("node");
            assert_eq!(
                managed_node_version_from_path(&v_prefixed),
                Some(lpm_semver::Version::new(22, 14, 0))
            );
            let bare = runtimes_dir
                .join("node")
                .join("20.19.0")
                .join("bin")
                .join("node");
            assert_eq!(
                managed_node_version_from_path(&bare),
                Some(lpm_semver::Version::new(20, 19, 0))
            );
            let nested_shim = runtimes_dir
                .join("node")
                .join("22.14.0")
                .join("bin")
                .join("nested")
                .join("node");
            assert_eq!(managed_node_version_from_path(&nested_shim), None);
            let wrong_name = runtimes_dir
                .join("node")
                .join("22.14.0")
                .join("bin")
                .join("npm");
            assert_eq!(managed_node_version_from_path(&wrong_name), None);
        }
        #[cfg(windows)]
        {
            let win_node = runtimes_dir.join("node").join("22.14.0").join("node.exe");
            assert_eq!(
                managed_node_version_from_path(&win_node),
                Some(lpm_semver::Version::new(22, 14, 0))
            );
            let nested_win = runtimes_dir
                .join("node")
                .join("22.14.0")
                .join("bin")
                .join("node.exe");
            assert_eq!(managed_node_version_from_path(&nested_win), None);
        }
        let bun_path = runtimes_dir
            .join("bun")
            .join("1.2.0")
            .join("bin")
            .join("bun");
        assert_eq!(managed_node_version_from_path(&bun_path), None);
    }

    #[test]
    fn executable_requires_node_runtime_honors_non_node_shebang_and_multibyte_utf8() {
        let dir = tempfile::tempdir().unwrap();

        let bun_js = dir.path().join("script.js");
        std::fs::write(&bun_js, "#!/usr/bin/env bun\nconsole.log('hi')\n").unwrap();
        assert!(
            !executable_requires_node_runtime(&bun_js),
            ".js with bun shebang must not require node"
        );

        let plain_js = dir.path().join("plain.js");
        std::fs::write(&plain_js, "console.log('hi')\n").unwrap();
        assert!(executable_requires_node_runtime(&plain_js));

        let utf8_script = dir.path().join("utf8-tool");
        let mut content = Vec::from("#!/usr/bin/env node\n// ");
        content.resize(511, b'a');
        // 3-byte UTF-8 character straddling byte 512 boundary.
        content.extend_from_slice("€".as_bytes());
        std::fs::write(&utf8_script, content).unwrap();
        assert!(
            executable_requires_node_runtime(&utf8_script),
            "multibyte UTF-8 straddling byte 512 must not break shebang detection"
        );
    }
}
