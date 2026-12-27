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

pub fn is_managed_key(key: &std::ffi::OsStr) -> bool {
    is_managed_key_with_case_policy(key, cfg!(windows))
}

pub(crate) fn is_managed_key_with_case_policy(
    key: &std::ffi::OsStr,
    case_insensitive: bool,
) -> bool {
    if KEYS
        .iter()
        .any(|managed| managed_key_matches_with_case_policy(key, managed, case_insensitive))
    {
        return true;
    }
    let Some(text) = key.to_str() else {
        return false;
    };
    if case_insensitive {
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

pub(crate) fn has_lifecycle_event_with_case_policy(
    envs: &HashMap<String, String>,
    case_insensitive: bool,
) -> bool {
    if case_insensitive {
        envs.keys()
            .any(|key| key.eq_ignore_ascii_case("npm_lifecycle_event"))
    } else {
        envs.contains_key("npm_lifecycle_event")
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

const MAX_EXTRA_VARS: usize = 512;
const MAX_EXTRA_VAR_BYTES: usize = 64 * 1024;
const MAX_CONFIG_DEPTH: usize = 32;

struct ExtraVarBudget {
    remaining_entries: usize,
    remaining_bytes: usize,
}

impl ExtraVarBudget {
    fn new() -> Self {
        Self {
            remaining_entries: MAX_EXTRA_VARS,
            remaining_bytes: MAX_EXTRA_VAR_BYTES,
        }
    }

    fn exhausted(&self) -> bool {
        self.remaining_entries == 0 || self.remaining_bytes == 0
    }

    fn exhaust(&mut self) {
        self.remaining_entries = 0;
        self.remaining_bytes = 0;
    }

    fn can_fit_prefix(&self, prefix_len: usize) -> bool {
        !self.exhausted() && prefix_len <= self.remaining_bytes
    }

    fn push(&mut self, out: &mut Vec<(String, String)>, key: String, value: String) {
        if key.contains('\0') || value.contains('\0') {
            return;
        }
        let bytes = key.len().saturating_add(value.len());
        if self.remaining_entries == 0 || bytes > self.remaining_bytes {
            self.exhaust();
            return;
        }
        self.remaining_entries -= 1;
        self.remaining_bytes -= bytes;
        out.push((key, value));
    }
}

fn is_valid_env_key_segment(segment: &str) -> bool {
    !segment.is_empty() && !segment.contains('\0') && !segment.contains('=')
}

fn flatten_package_config(
    prefix: &str,
    value: &serde_json::Value,
    depth: usize,
    budget: &mut ExtraVarBudget,
    out: &mut Vec<(String, String)>,
) {
    if budget.exhausted() || depth >= MAX_CONFIG_DEPTH {
        return;
    }
    match value {
        serde_json::Value::String(s) => {
            if !s.contains('\0') {
                budget.push(out, prefix.to_string(), s.clone());
            }
        }
        serde_json::Value::Number(n) => {
            budget.push(out, prefix.to_string(), n.to_string());
        }
        serde_json::Value::Bool(b) => {
            budget.push(out, prefix.to_string(), b.to_string());
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by_key(|(k, _)| *k);
            for (k, v) in entries {
                if budget.exhausted() {
                    break;
                }
                if !is_valid_env_key_segment(k) {
                    continue;
                }
                let next_len = prefix.len().saturating_add(1).saturating_add(k.len());
                if !budget.can_fit_prefix(next_len) {
                    budget.exhaust();
                    break;
                }
                flatten_package_config(&format!("{prefix}_{k}"), v, depth + 1, budget, out);
            }
        }
        serde_json::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                if budget.exhausted() {
                    break;
                }
                let idx_str = idx.to_string();
                let next_len = prefix.len().saturating_add(1).saturating_add(idx_str.len());
                if !budget.can_fit_prefix(next_len) {
                    budget.exhaust();
                    break;
                }
                flatten_package_config(
                    &format!("{prefix}_{idx_str}"),
                    item,
                    depth + 1,
                    budget,
                    out,
                );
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
    npm_command_override: Option<&'static str>,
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
            npm_command_override: None,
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

    /// Override `npm_command` (for example `"install"` during install lifecycle
    /// execution) instead of inferring it from the script name.
    pub fn with_npm_command(mut self, command: &'static str) -> Self {
        self.npm_command_override = Some(command);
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
            let mut budget = ExtraVarBudget::new();
            if let Some(bin) = &pkg.bin {
                match bin {
                    lpm_workspace::BinConfig::Single(path) => {
                        if !path.contains('\0')
                            && let Some(name) = pkg.name.as_deref().filter(|n| !n.is_empty())
                        {
                            let bin_name = name.rsplit('/').next().unwrap_or(name);
                            if is_valid_env_key_segment(bin_name) {
                                budget.push(
                                    &mut ctx.extra_vars,
                                    format!("npm_package_bin_{bin_name}"),
                                    path.clone(),
                                );
                            }
                        }
                    }
                    lpm_workspace::BinConfig::Map(map) => {
                        let mut entries: Vec<_> = map.iter().collect();
                        entries.sort_by_key(|(k, _)| *k);
                        for (bin_name, path) in entries {
                            if budget.exhausted() {
                                break;
                            }
                            if !is_valid_env_key_segment(bin_name) || path.contains('\0') {
                                continue;
                            }
                            budget.push(
                                &mut ctx.extra_vars,
                                format!("npm_package_bin_{bin_name}"),
                                path.clone(),
                            );
                        }
                    }
                }
            }
            const CONFIG_PREFIX: &str = "npm_package_config_";
            let mut config_keys: Vec<_> = pkg.config.iter().collect();
            config_keys.sort_by_key(|(k, _)| *k);
            for (key, value) in config_keys {
                if budget.exhausted() {
                    break;
                }
                if !is_valid_env_key_segment(key) {
                    continue;
                }
                let prefix_len = CONFIG_PREFIX.len().saturating_add(key.len());
                if !budget.can_fit_prefix(prefix_len) {
                    budget.exhaust();
                    break;
                }
                flatten_package_config(
                    &format!("{CONFIG_PREFIX}{key}"),
                    value,
                    0,
                    &mut budget,
                    &mut ctx.extra_vars,
                );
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

    pub fn envs_with_path(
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
            self.npm_command_override
                .unwrap_or_else(|| npm_command_for_phase(phase))
                .to_string(),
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

fn managed_key_matches_with_case_policy(
    key: &std::ffi::OsStr,
    managed: &str,
    case_insensitive: bool,
) -> bool {
    if case_insensitive {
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

    #[test]
    fn package_config_expansion_is_bounded_and_filters_nul_bytes_in_config_and_bin() {
        let project = tempfile::tempdir().unwrap();
        let large_key = "k".repeat(8 * 1024);
        let items: Vec<serde_json::Value> = (0..10_000).map(|i| serde_json::json!(i)).collect();
        let manifest = serde_json::json!({
            "name": "bounded-pkg",
            "version": "1.0.0",
            "bin": {
                "good": "./bin/good.js",
                "bad": "./bin/bad\0.js"
            },
            "config": {
                "a_valid": "ok",
                "a_nul": "has\0nul",
                large_key: items
            }
        });
        let pkg: lpm_workspace::PackageJson = serde_json::from_value(manifest).unwrap();
        let context = NpmScriptContext::from_package(Some(&pkg), project.path(), project.path());
        let mut environment = HashMap::<String, String>::new();
        context.apply(&mut environment, "build", "echo ok");

        assert_eq!(
            environment.get("npm_package_bin_good").map(String::as_str),
            Some("./bin/good.js")
        );
        assert!(!environment.contains_key("npm_package_bin_bad"));
        assert_eq!(
            environment
                .get("npm_package_config_a_valid")
                .map(String::as_str),
            Some("ok")
        );
        assert!(!environment.contains_key("npm_package_config_a_nul"));

        let total_extra_bytes: usize = context
            .extra_vars
            .iter()
            .map(|(k, v)| k.len() + v.len())
            .sum();
        assert!(
            context.extra_vars.len() <= MAX_EXTRA_VARS,
            "extra vars count {} must stay within bound {MAX_EXTRA_VARS}",
            context.extra_vars.len()
        );
        assert!(
            total_extra_bytes <= MAX_EXTRA_VAR_BYTES,
            "extra vars bytes {total_extra_bytes} must stay within bound {MAX_EXTRA_VAR_BYTES}"
        );
        assert!(
            context
                .extra_vars
                .iter()
                .all(|(k, v)| !k.contains('\0') && !v.contains('\0'))
        );
    }

    #[test]
    fn explicit_prepare_or_install_script_run_uses_run_script_unless_overridden() {
        let project = tempfile::tempdir().unwrap();
        let default_ctx =
            NpmScriptContext::new(Some("pkg"), Some("1.0.0"), project.path(), project.path());
        for phase in [
            "prepare",
            "preprepare",
            "postprepare",
            "install",
            "preinstall",
            "postinstall",
        ] {
            let envs: HashMap<_, _> = default_ctx.envs(phase, "echo ok").into_iter().collect();
            assert_eq!(
                envs.get("npm_command").map(String::as_str),
                Some("run-script"),
                "explicit `lpm run {phase}` must set npm_command=run-script"
            );
        }

        let install_ctx = default_ctx.with_npm_command("install");
        for phase in ["prepare", "install", "postinstall"] {
            let envs: HashMap<_, _> = install_ctx.envs(phase, "echo ok").into_iter().collect();
            assert_eq!(
                envs.get("npm_command").map(String::as_str),
                Some("install"),
                "install lifecycle caller for `{phase}` must set npm_command=install"
            );
        }
    }
}
