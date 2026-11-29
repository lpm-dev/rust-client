use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use lpm_runtime::detect::RuntimeKind;

use super::tooling::wait_with_timeout;

const RUNTIME_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Precomputed trusted `PATH` and sanitized environment shared across runtime
/// probes in a single `lpm doctor` pass.
pub(super) struct TrustedRuntimeEnv {
    project: PathBuf,
    workspace: Option<PathBuf>,
    trusted_dirs: Vec<PathBuf>,
    trusted_path: OsString,
    sanitized_env: HashMap<OsString, OsString>,
}

impl TrustedRuntimeEnv {
    pub(super) fn new(project_dir: &Path) -> Option<Self> {
        let inherited = std::env::var_os("PATH")?;
        let project = canonical_or_absolute(project_dir)?;
        let workspace = crate::workspace_discovery_cache::active_workspace(project_dir)
            .map(|ws| ws.root.clone())
            .or_else(|| {
                lpm_workspace::find_workspace_root(project_dir)
                    .ok()
                    .flatten()
            })
            .and_then(|root| canonical_or_absolute(&root));

        let mut trusted_dirs = Vec::new();
        let mut seen = HashSet::new();
        for entry in std::env::split_paths(&inherited) {
            if !entry.is_absolute() || contains_node_modules_bin(&entry) {
                continue;
            }
            let resolved = entry.canonicalize().unwrap_or(entry);
            if resolved.starts_with(&project)
                || workspace
                    .as_deref()
                    .is_some_and(|root| resolved.starts_with(root))
            {
                continue;
            }
            if seen.insert(resolved.clone()) {
                trusted_dirs.push(resolved);
            }
        }

        let trusted_path = std::env::join_paths(&trusted_dirs).ok()?;
        let sanitized_env = crate::commands::rebuild::sandbox_env::build_sanitized_env();
        Some(Self {
            project,
            workspace,
            trusted_dirs,
            trusted_path,
            sanitized_env,
        })
    }

    pub(super) fn probe_node(&self, project_dir: &Path) -> Option<String> {
        self.probe_runtime(project_dir, RuntimeKind::Node)
            .map(|version| {
                version
                    .strip_prefix('v')
                    .unwrap_or(&version)
                    .trim()
                    .to_owned()
            })
    }

    pub(super) fn probe_bun(&self, project_dir: &Path) -> Option<String> {
        self.probe_runtime(project_dir, RuntimeKind::Bun)
    }

    fn probe_runtime(&self, project_dir: &Path, runtime: RuntimeKind) -> Option<String> {
        let executable = self.find_runtime_executable(runtime)?;
        let mut command = Command::new(executable);
        command
            .arg("--version")
            .current_dir(project_dir)
            .env_clear()
            .envs(&self.sanitized_env)
            .env("PATH", &self.trusted_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = lpm_sandbox::spawn_tracked_command(&mut command).ok()?;
        let output = wait_with_timeout(child, RUNTIME_PROBE_TIMEOUT).ok()?;

        if output.status.success() {
            let version = std::str::from_utf8(&output.stdout).ok()?.trim();
            (!version.is_empty()).then(|| version.to_string())
        } else {
            None
        }
    }

    fn find_runtime_executable(&self, runtime: RuntimeKind) -> Option<PathBuf> {
        for directory in &self.trusted_dirs {
            for name in runtime_executable_names(runtime) {
                let candidate = directory.join(name);
                if !is_executable_file(&candidate) {
                    continue;
                }
                let Ok(resolved) = candidate.canonicalize() else {
                    continue;
                };
                if resolved.starts_with(&self.project)
                    || self
                        .workspace
                        .as_deref()
                        .is_some_and(|root| resolved.starts_with(root))
                {
                    continue;
                }
                return Some(resolved);
            }
        }
        None
    }
}

#[cfg(all(test, unix))]
pub(super) fn get_system_node_version(project_dir: &Path) -> Option<String> {
    TrustedRuntimeEnv::new(project_dir)?.probe_node(project_dir)
}

pub(super) fn probe_system_version_if_unmanaged(
    managed_version: Option<&str>,
    probe: impl FnOnce() -> Option<String>,
) -> Option<String> {
    managed_version.is_none().then(probe).flatten()
}

#[cfg(windows)]
fn runtime_executable_names(runtime: RuntimeKind) -> [&'static str; 2] {
    match runtime {
        RuntimeKind::Node => ["node.exe", "node.com"],
        RuntimeKind::Bun => ["bun.exe", "bun.com"],
    }
}

#[cfg(not(windows))]
fn runtime_executable_names(runtime: RuntimeKind) -> [&'static str; 1] {
    [runtime.binary_name()]
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    path.metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn contains_node_modules_bin(path: &Path) -> bool {
    let mut previous_was_node_modules = false;
    for component in path.components() {
        let Component::Normal(name) = component else {
            previous_was_node_modules = false;
            continue;
        };
        if previous_was_node_modules && name == ".bin" {
            return true;
        }
        previous_was_node_modules = name == "node_modules";
    }
    false
}

fn canonical_or_absolute(path: &Path) -> Option<PathBuf> {
    if let Ok(canonical) = path.canonicalize() {
        return Some(canonical);
    }
    if path.is_absolute() {
        return Some(path.to_path_buf());
    }
    std::env::current_dir().ok().map(|cwd| cwd.join(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_managed_runtime_skips_the_system_probe() {
        let version = probe_system_version_if_unmanaged(Some("22.1.0"), || {
            panic!("system probe must not run when the managed runtime already matches")
        });

        assert!(version.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn system_runtime_probe_does_not_inherit_ambient_secrets() {
        use std::os::unix::fs::PermissionsExt as _;
        if !crate::test_env::alone_in_a_process(
            "commands::doctor::runtime::tests::system_runtime_probe_does_not_inherit_ambient_secrets",
        ) {
            return;
        }

        let project = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let node = bin.path().join("node");
        std::fs::write(
            &node,
            "#!/bin/sh\nprintf '%s' \"$LPM_DOCTOR_RUNTIME_UNIQUE_SECRET\"\n",
        )
        .unwrap();
        let mut permissions = node.metadata().unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&node, permissions).unwrap();
        // SAFETY: this process runs only this test, on one thread.
        unsafe {
            std::env::set_var("PATH", bin.path());
            std::env::set_var("LPM_DOCTOR_RUNTIME_UNIQUE_SECRET", "must-not-leak");
        }

        let version = get_system_node_version(project.path());

        assert!(
            version.is_none(),
            "runtime probe inherited a secret: {version:?}"
        );
    }
}
