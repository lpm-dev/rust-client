//! Per-phase npm script metadata, independent of environment loading and spawning.

use lpm_common::LpmError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub(crate) const KEYS: [&str; 10] = [
    "npm_lifecycle_event",
    "npm_lifecycle_script",
    "npm_package_name",
    "npm_package_version",
    "npm_package_json",
    "INIT_CWD",
    "npm_execpath",
    "npm_node_execpath",
    "npm_config_user_agent",
    "npm_command",
];

const MANAGED_PREFIXES: [&str; 2] = ["npm_package_config_", "npm_package_bin_"];

pub(crate) fn is_managed_key(key: &std::ffi::OsStr) -> bool {
    if KEYS.iter().any(|managed| managed_key_matches(key, managed)) {
        return true;
    }
    let Some(text) = key.to_str() else {
        return false;
    };
    if cfg!(windows) {
        let lower = text.to_ascii_lowercase();
        MANAGED_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
    } else {
        MANAGED_PREFIXES
            .iter()
            .any(|prefix| text.starts_with(prefix))
    }
}

fn npm_user_agent() -> String {
    let platform = match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "ia32",
        "powerpc64" => "ppc64",
        other => other,
    };
    format!(
        "lpm/{} npm/? node/? {} {}",
        env!("CARGO_PKG_VERSION"),
        platform,
        arch
    )
}

fn npm_command_for_phase(phase: &str) -> &'static str {
    match phase {
        "test" | "pretest" | "posttest" => "test",
        "start" | "prestart" | "poststart" => "start",
        "stop" | "prestop" | "poststop" => "stop",
        "restart" | "prerestart" | "postrestart" => "restart",
        "preinstall" | "install" | "postinstall" | "prepare" | "preprepare" | "postprepare" => {
            "install"
        }
        _ => "run-script",
    }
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

fn resolve_node_execpath(path_env: Option<&std::ffi::OsStr>) -> Option<String> {
    let paths = path_env
        .map(std::ffi::OsStr::to_os_string)
        .or_else(|| std::env::var_os("PATH"))?;
    #[cfg(windows)]
    let names = ["node.exe", "node.cmd", "node"];
    #[cfg(not(windows))]
    let names = ["node"];
    for dir in std::env::split_paths(&paths) {
        for name in names {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn is_valid_env_key_segment(segment: &str) -> bool {
    !segment.is_empty() && !segment.contains('\0') && !segment.contains('=')
}

fn flatten_package_config(
    prefix: &str,
    value: &serde_json::Value,
    out: &mut Vec<(String, String)>,
) {
    match value {
        serde_json::Value::String(s) => out.push((prefix.to_string(), s.clone())),
        serde_json::Value::Number(n) => out.push((prefix.to_string(), n.to_string())),
        serde_json::Value::Bool(b) => out.push((prefix.to_string(), b.to_string())),
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by_key(|(k, _)| *k);
            for (k, v) in entries {
                if !is_valid_env_key_segment(k) {
                    continue;
                }
                flatten_package_config(&format!("{prefix}_{k}"), v, out);
            }
        }
        serde_json::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                flatten_package_config(&format!("{prefix}_{idx}"), item, out);
            }
        }
        serde_json::Value::Null => {}
    }
}

pub struct NpmScriptContext {
    name: String,
    version: String,
    manifest: PathBuf,
    invocation_dir: PathBuf,
    extra_vars: Vec<(String, String)>,
    include_pm_identity: bool,
}

impl NpmScriptContext {
    pub fn new(
        name: Option<&str>,
        version: Option<&str>,
        package_dir: &Path,
        invocation_dir: &Path,
    ) -> Self {
        Self {
            name: name.unwrap_or_default().to_string(),
            version: version.unwrap_or_default().to_string(),
            manifest: if package_dir.is_absolute() {
                package_dir.to_path_buf()
            } else {
                invocation_dir.join(package_dir)
            }
            .join("package.json"),
            invocation_dir: invocation_dir.to_path_buf(),
            extra_vars: Vec::new(),
            include_pm_identity: true,
        }
    }

    /// Omit host- and LPM-version-specific identity variables (`npm_execpath`,
    /// `npm_config_user_agent`) for install lifecycle / native dependency build
    /// scripts so third-party installers and portable build cache keys stay
    /// isolated from the LPM binary path and version.
    pub fn without_pm_identity(mut self) -> Self {
        self.include_pm_identity = false;
        self
    }

    pub fn from_package(
        package: Option<&lpm_workspace::PackageJson>,
        package_dir: &Path,
        invocation_dir: &Path,
    ) -> Self {
        let mut ctx = Self::new(
            package.and_then(|p| p.name.as_deref()),
            package.and_then(|p| p.version.as_deref()),
            package_dir,
            invocation_dir,
        );
        if let Some(pkg) = package {
            let mut config_keys: Vec<_> = pkg.config.iter().collect();
            config_keys.sort_by_key(|(k, _)| *k);
            for (key, value) in config_keys {
                if !is_valid_env_key_segment(key) {
                    continue;
                }
                flatten_package_config(
                    &format!("npm_package_config_{key}"),
                    value,
                    &mut ctx.extra_vars,
                );
            }
            if let Some(bin) = &pkg.bin {
                match bin {
                    lpm_workspace::BinConfig::Single(path) => {
                        if let Some(name) = pkg.name.as_deref().filter(|n| !n.is_empty()) {
                            let bin_name = name.rsplit('/').next().unwrap_or(name);
                            if is_valid_env_key_segment(bin_name) {
                                ctx.extra_vars
                                    .push((format!("npm_package_bin_{bin_name}"), path.clone()));
                            }
                        }
                    }
                    lpm_workspace::BinConfig::Map(map) => {
                        let mut entries: Vec<_> = map.iter().collect();
                        entries.sort_by_key(|(k, _)| *k);
                        for (bin_name, path) in entries {
                            if !is_valid_env_key_segment(bin_name) {
                                continue;
                            }
                            ctx.extra_vars
                                .push((format!("npm_package_bin_{bin_name}"), path.clone()));
                        }
                    }
                }
            }
        }
        ctx
    }

    pub fn load(package_dir: &Path, invocation_dir: &Path) -> Result<Self, LpmError> {
        let package = match lpm_workspace::read_package_json(&package_dir.join("package.json")) {
            Ok(package) => Some(package),
            Err(lpm_workspace::WorkspaceError::NotFound(_)) => None,
            Err(error) => {
                return Err(LpmError::PackageJson(format!(
                    "failed to read package.json: {error}"
                )));
            }
        };
        Ok(Self::from_package(
            package.as_ref(),
            package_dir,
            invocation_dir,
        ))
    }

    pub(crate) fn extra_keys(&self) -> impl Iterator<Item = &str> {
        self.extra_vars.iter().map(|(k, _)| k.as_str())
    }

    pub fn envs(&self, phase: &str, command: &str) -> Vec<(String, String)> {
        self.envs_with_path(phase, command, None)
    }

    fn envs_with_path(
        &self,
        phase: &str,
        command: &str,
        path_env: Option<&std::ffi::OsStr>,
    ) -> Vec<(String, String)> {
        let execpath = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let node_execpath = resolve_node_execpath(path_env).unwrap_or_default();
        let mut out = Vec::with_capacity(KEYS.len() + self.extra_vars.len());
        out.push(("npm_lifecycle_event".to_string(), phase.to_string()));
        out.push(("npm_lifecycle_script".to_string(), command.to_string()));
        out.push(("npm_package_name".to_string(), self.name.clone()));
        out.push(("npm_package_version".to_string(), self.version.clone()));
        out.push((
            "npm_package_json".to_string(),
            self.manifest.to_string_lossy().into_owned(),
        ));
        out.push((
            "INIT_CWD".to_string(),
            self.invocation_dir.to_string_lossy().into_owned(),
        ));
        if self.include_pm_identity && !execpath.is_empty() {
            out.push(("npm_execpath".to_string(), execpath));
        }
        if !node_execpath.is_empty() {
            out.push(("npm_node_execpath".to_string(), node_execpath));
        }
        if self.include_pm_identity {
            out.push(("npm_config_user_agent".to_string(), npm_user_agent()));
        }
        out.push((
            "npm_command".to_string(),
            npm_command_for_phase(phase).to_string(),
        ));
        out.extend(self.extra_vars.iter().cloned());
        out
    }

    /// Replace the npm lifecycle variables in `environment`, whose keys and
    /// values may be `String`s or `OsString`s.
    pub fn apply<K, V>(&self, environment: &mut HashMap<K, V>, phase: &str, command: &str)
    where
        K: From<String> + AsRef<std::ffi::OsStr> + Eq + std::hash::Hash,
        V: From<String> + AsRef<std::ffi::OsStr>,
    {
        self.apply_with_path(environment, phase, command, None);
    }

    pub fn apply_with_path<K, V>(
        &self,
        environment: &mut HashMap<K, V>,
        phase: &str,
        command: &str,
        path_override: Option<&std::ffi::OsStr>,
    ) where
        K: From<String> + AsRef<std::ffi::OsStr> + Eq + std::hash::Hash,
        V: From<String> + AsRef<std::ffi::OsStr>,
    {
        let path_env = path_override
            .map(std::ffi::OsStr::to_os_string)
            .or_else(|| {
                environment
                    .iter()
                    .find(|(k, _)| {
                        if cfg!(windows) {
                            k.as_ref().eq_ignore_ascii_case("PATH")
                        } else {
                            k.as_ref() == "PATH"
                        }
                    })
                    .map(|(_, v)| v.as_ref().to_os_string())
            });
        environment.retain(|key, _| !is_managed_key(key.as_ref()));
        environment.extend(
            self.envs_with_path(phase, command, path_env.as_deref())
                .into_iter()
                .map(|(key, value)| (K::from(key), V::from(value))),
        );
    }

    /// `npm_package_json` as a task-cache key sees it: as a path under
    /// `root`, the workspace root, so that checkouts at other paths share the
    /// key. A manifest outside `root` stays absolute. The script itself still
    /// gets the real path from [`Self::apply`].
    pub fn portable_manifest_path(&self, root: &Path) -> Result<String, LpmError> {
        let root = root.canonicalize()?;
        let manifest = match self.manifest.canonicalize() {
            Ok(manifest) => manifest,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => self
                .manifest
                .parent()
                .unwrap_or(&self.invocation_dir)
                .canonicalize()?
                .join("package.json"),
            Err(error) => return Err(error.into()),
        };
        Ok(portable_cache_path(&manifest, &root))
    }
}

fn portable_cache_path(path: &Path, root: &Path) -> String {
    let Ok(relative) = path.strip_prefix(root) else {
        return path.to_string_lossy().into_owned();
    };
    match relative.to_str() {
        Some(relative) => format!(
            "workspace:{}",
            relative.replace(std::path::MAIN_SEPARATOR, "/")
        ),
        // Two names that differ only in bytes a lossy copy would replace
        // must not share a key.
        None => format!(
            "workspace-bytes:{}",
            hex::encode(relative.as_os_str().as_encoded_bytes())
        ),
    }
}

fn managed_key_matches(key: &std::ffi::OsStr, managed: &str) -> bool {
    if cfg!(windows) {
        key.eq_ignore_ascii_case(managed)
    } else {
        key == managed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_manifest_path_is_relative_to_the_workspace_root() {
        let workspace = tempfile::tempdir().unwrap();
        let member = workspace.path().join("packages/app");
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(member.join("package.json"), "{}").unwrap();
        for invocation_dir in [workspace.path(), member.as_path()] {
            let context = NpmScriptContext::new(Some("app"), None, &member, invocation_dir);
            assert_eq!(
                context.portable_manifest_path(workspace.path()).unwrap(),
                "workspace:packages/app/package.json"
            );
        }
    }

    #[test]
    fn portable_manifest_paths_match_for_checkouts_at_other_paths() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        for checkout in [first.path(), second.path()] {
            std::fs::write(checkout.join("package.json"), "{}").unwrap();
        }
        let path = |checkout: &Path| {
            NpmScriptContext::new(None, None, checkout, checkout)
                .portable_manifest_path(checkout)
                .unwrap()
        };
        assert_eq!(path(first.path()), path(second.path()));
    }

    #[test]
    fn script_still_gets_the_real_paths() {
        let project = tempfile::tempdir().unwrap();
        let context = NpmScriptContext::new(None, None, project.path(), project.path());
        let mut environment = HashMap::<String, String>::new();
        context.apply(&mut environment, "build", "node build.js");
        assert_eq!(
            environment["npm_package_json"],
            project.path().join("package.json").to_string_lossy()
        );
        assert_eq!(environment["INIT_CWD"], project.path().to_string_lossy());
    }

    #[test]
    fn a_missing_manifest_still_has_a_portable_path() {
        let project = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let context = NpmScriptContext::new(None, None, project.path(), elsewhere.path());
        assert_eq!(
            context.portable_manifest_path(project.path()).unwrap(),
            "workspace:package.json"
        );
    }

    #[test]
    fn a_manifest_outside_the_root_stays_absolute() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("package.json"), "{}").unwrap();
        let context = NpmScriptContext::new(None, None, outside.path(), outside.path());
        assert_eq!(
            context.portable_manifest_path(root.path()).unwrap(),
            outside
                .path()
                .canonicalize()
                .unwrap()
                .join("package.json")
                .to_string_lossy()
        );
    }

    #[cfg(unix)]
    #[test]
    fn names_that_differ_only_in_non_utf8_bytes_stay_distinct() {
        use std::os::unix::ffi::OsStringExt;

        let root = Path::new("/workspace");
        let first = root.join(std::ffi::OsString::from_vec(b"member-\xff".to_vec()));
        let second = root.join(std::ffi::OsString::from_vec(b"member-\xfe".to_vec()));
        assert_eq!(first.to_string_lossy(), second.to_string_lossy());
        assert_ne!(
            portable_cache_path(&first, root),
            portable_cache_path(&second, root)
        );
    }

    #[test]
    fn npm_script_context_exports_config_bins_execpath_user_agent_and_clears_stale_values() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("package.json"),
            r#"{
                "name": "demo-app",
                "version": "2.3.4",
                "bin": { "demo": "./bin/demo.js" },
                "config": { "port": 8080, "nested": { "flag": true } }
            }"#,
        )
        .unwrap();
        let context = NpmScriptContext::load(project.path(), project.path()).unwrap();
        let mut environment = HashMap::<String, String>::from([
            (
                "npm_package_config_stale".to_string(),
                "from-parent".to_string(),
            ),
            (
                "npm_package_bin_stale".to_string(),
                "./stale.js".to_string(),
            ),
        ]);
        context.apply(&mut environment, "test", "vitest");
        assert!(!environment.contains_key("npm_package_config_stale"));
        assert!(!environment.contains_key("npm_package_bin_stale"));
        assert_eq!(environment["npm_package_config_port"], "8080");
        assert_eq!(environment["npm_package_config_nested_flag"], "true");
        assert_eq!(environment["npm_package_bin_demo"], "./bin/demo.js");
        assert_eq!(environment["npm_command"], "test");
        assert!(environment["npm_config_user_agent"].starts_with("lpm/"));
        assert!(!environment["npm_execpath"].is_empty());
    }
}
