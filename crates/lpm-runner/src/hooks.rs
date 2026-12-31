//! Pre/post script hook detection and execution.
//!
//! npm convention: before running script `X`, check for `preX`.
//! After `X` completes successfully, check for `postX`.
//!
//! If `preX` fails (non-zero exit), abort without running `X` or `postX`.

use std::collections::HashMap;
use std::path::Path;

/// Policy governing automatic `pre<script>` / `post<script>` hook execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookPolicy {
    /// Whether automatic pre/post hooks run at all (`enablePrePostScripts` /
    /// `enable-pre-post-scripts`). Defaults to `true`.
    pub enable_pre_post_scripts: bool,
    /// When `true` (pnpm-configured projects), skip an automatic `preX` or
    /// `postX` hook when the command text of `X` already references that hook
    /// name directly, matching pnpm's behavior.
    pub skip_if_named_in_script: bool,
}

impl Default for HookPolicy {
    fn default() -> Self {
        Self {
            enable_pre_post_scripts: true,
            skip_if_named_in_script: false,
        }
    }
}

impl HookPolicy {
    /// Resolve the effective hook policy for `project_dir` (considering
    /// `NPM_CONFIG_ENABLE_PRE_POST_SCRIPTS`, `package.json`, `.npmrc`,
    /// `pnpm-workspace.yaml`, workspace root config, and user `~/.npmrc`).
    pub fn resolve(project_dir: &Path) -> Self {
        Self::resolve_with_package(project_dir, None)
    }

    /// Resolve the effective hook policy for `project_dir`, reusing an
    /// already-parsed `project_package` when available and reading each config
    /// file at most once.
    pub fn resolve_with_package(
        project_dir: &Path,
        project_package: Option<&lpm_workspace::PackageJson>,
    ) -> Self {
        let env_setting = read_enable_pre_post_from_env();
        if env_setting == Some(false) {
            return Self {
                enable_pre_post_scripts: false,
                skip_if_named_in_script: false,
            };
        }

        let ws_root = lpm_workspace::find_workspace_root(project_dir)
            .ok()
            .flatten()
            .filter(|root| !lpm_workspace::is_same_directory(root, project_dir));

        let project_signals = inspect_dir_hook_signals(project_dir, project_package);
        let root_signals = ws_root
            .as_deref()
            .map(|root| inspect_dir_hook_signals(root, None));

        let enable_pre_post_scripts = env_setting
            .or(project_signals.enable_pre_post)
            .or_else(|| root_signals.as_ref().and_then(|s| s.enable_pre_post))
            .or_else(|| {
                lpm_common::npm_home_dir()
                    .and_then(|home| inspect_npmrc_hook_signals(&home.join(".npmrc")).0)
            })
            .unwrap_or(true);

        let skip_if_named_in_script =
            project_signals.pnpm_configured || root_signals.is_some_and(|s| s.pnpm_configured);

        Self {
            enable_pre_post_scripts,
            skip_if_named_in_script,
        }
    }

    /// Find the pre-hook command for `script_name` under this policy.
    pub fn find_pre_hook<'a>(
        &self,
        scripts: &'a HashMap<String, String>,
        script_name: &str,
    ) -> Option<&'a str> {
        if !self.enable_pre_post_scripts {
            return None;
        }
        let hook_name = pre_hook_name(script_name);
        let cmd = scripts.get(&hook_name)?;
        if self.skip_if_named_in_script
            && scripts
                .get(script_name)
                .is_some_and(|main_cmd| script_mentions_hook(main_cmd, &hook_name))
        {
            return None;
        }
        Some(cmd.as_str())
    }

    /// Find the post-hook command for `script_name` under this policy.
    pub fn find_post_hook<'a>(
        &self,
        scripts: &'a HashMap<String, String>,
        script_name: &str,
    ) -> Option<&'a str> {
        if !self.enable_pre_post_scripts {
            return None;
        }
        let hook_name = post_hook_name(script_name);
        let cmd = scripts.get(&hook_name)?;
        if self.skip_if_named_in_script
            && scripts
                .get(script_name)
                .is_some_and(|main_cmd| script_mentions_hook(main_cmd, &hook_name))
        {
            return None;
        }
        Some(cmd.as_str())
    }
}

/// Fast-path check: returns `true` only when `scripts` defines either
/// `pre<script_name>` or `post<script_name>`. Callers can skip resolving
/// [`HookPolicy`] when this returns `false`.
pub fn has_any_hook(scripts: &HashMap<String, String>, script_name: &str) -> bool {
    find_pre_hook(scripts, script_name).is_some() || find_post_hook(scripts, script_name).is_some()
}

/// Returns `true` when `script_cmd` mentions `hook_name` as a standalone
/// script token (avoiding partial word matches such as `prebuilder` for
/// `prebuild`, while allowing `npm:prebuild`, quoted names, and shell operators).
pub fn script_mentions_hook(script_cmd: &str, hook_name: &str) -> bool {
    if hook_name.is_empty() || script_cmd.len() < hook_name.len() {
        return false;
    }
    let mut offset = 0;
    while let Some(pos) = script_cmd[offset..].find(hook_name) {
        let start = offset + pos;
        let end = start + hook_name.len();
        let before_ok = script_cmd[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_hook_prefix_char(c));
        let after_ok = script_cmd[end..]
            .chars()
            .next()
            .is_none_or(|c| !is_hook_suffix_char(c));
        if before_ok && after_ok {
            return true;
        }
        let step = script_cmd[start..].chars().next().map_or(1, char::len_utf8);
        offset = start + step;
    }
    false
}

fn is_hook_prefix_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

fn is_hook_suffix_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-' || c == ':'
}

fn parse_bool_setting(raw: &str) -> Option<bool> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if trimmed.eq_ignore_ascii_case("true") {
        Some(true)
    } else if trimmed.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn read_enable_pre_post_from_env() -> Option<bool> {
    for (key, value) in std::env::vars_os() {
        if key
            .to_str()
            .is_some_and(|k| k.eq_ignore_ascii_case("NPM_CONFIG_ENABLE_PRE_POST_SCRIPTS"))
            && let Some(parsed) = value.to_str().and_then(parse_bool_setting)
        {
            return Some(parsed);
        }
    }
    None
}

#[derive(Default)]
struct DirHookSignals {
    enable_pre_post: Option<bool>,
    pnpm_configured: bool,
}

/// Inspect `package.json`, `.npmrc`, `pnpm-workspace.yaml`, and `pnpm-lock.yaml`
/// in `dir`, reading each config file at most once.
fn inspect_dir_hook_signals(
    dir: &Path,
    preloaded_package: Option<&lpm_workspace::PackageJson>,
) -> DirHookSignals {
    let mut signals = DirHookSignals::default();

    let (pkg_enable, pkg_pnpm) = inspect_package_json_hook_signals(dir, preloaded_package);
    signals.pnpm_configured |= pkg_pnpm;

    let (npmrc_enable, npmrc_pnpm) = inspect_npmrc_hook_signals(&dir.join(".npmrc"));
    signals.pnpm_configured |= npmrc_pnpm;

    let (yaml_exists, yaml_enable) = inspect_pnpm_workspace_yaml(&dir.join("pnpm-workspace.yaml"));
    if yaml_exists {
        signals.pnpm_configured = true;
    }

    if !signals.pnpm_configured && dir.join("pnpm-lock.yaml").is_file() {
        signals.pnpm_configured = true;
    }

    signals.enable_pre_post = pkg_enable.or(npmrc_enable).or(yaml_enable);
    signals
}

fn inspect_package_json_hook_signals(
    dir: &Path,
    preloaded_package: Option<&lpm_workspace::PackageJson>,
) -> (Option<bool>, bool) {
    if let Some(pkg) = preloaded_package {
        let pm_is_pnpm = pkg.package_manager.as_deref().is_some_and(|pm| {
            let pm_name = pm.split('@').next().unwrap_or(pm).trim();
            pm_name.eq_ignore_ascii_case("pnpm")
        });
        let has_pnpm_section = pkg.pnpm.is_some();
        let pnpm_configured = pm_is_pnpm || has_pnpm_section;
        if pkg.lpm.is_none() && !has_pnpm_section {
            return (None, pnpm_configured);
        }
        let enable = read_enable_pre_post_from_package_json_bytes(dir);
        return (enable, pnpm_configured);
    }

    let path = dir.join("package.json");
    let Ok(content) =
        lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return (None, false);
    };
    let Ok(doc) =
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&content))
    else {
        return (None, false);
    };
    let enable = ["lpm", "pnpm"].into_iter().find_map(|section| {
        doc.get(section)
            .and_then(|obj| obj.get("enablePrePostScripts"))
            .and_then(serde_json::Value::as_bool)
    });
    let has_pnpm_section = doc.get("pnpm").is_some_and(serde_json::Value::is_object);
    let pm_is_pnpm = doc
        .get("packageManager")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|pm| {
            let pm_name = pm.split('@').next().unwrap_or(pm).trim();
            pm_name.eq_ignore_ascii_case("pnpm")
        });
    (enable, has_pnpm_section || pm_is_pnpm)
}

fn read_enable_pre_post_from_package_json_bytes(dir: &Path) -> Option<bool> {
    let path = dir.join("package.json");
    let content =
        lpm_common::read_text_file_capped(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).ok()?;
    let doc: serde_json::Value =
        serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).ok()?;
    ["lpm", "pnpm"].into_iter().find_map(|section| {
        doc.get(section)
            .and_then(|obj| obj.get("enablePrePostScripts"))
            .and_then(serde_json::Value::as_bool)
    })
}

fn inspect_npmrc_hook_signals(path: &Path) -> (Option<bool>, bool) {
    let Ok(content) =
        lpm_common::read_text_file_capped(path, lpm_common::NPMRC_FILE_SIZE_CAP_BYTES)
    else {
        return (None, false);
    };
    let mut warnings = Vec::new();
    let settings = lpm_common::parse_npmrc_ini_settings(
        lpm_common::strip_utf8_bom_str(&content),
        &path.display().to_string(),
        &mut warnings,
    );
    const PNPM_NPMRC_KEYS: &[&str] = &[
        "enable-pre-post-scripts",
        "shamefully-hoist",
        "auto-install-peers",
        "hoist-pattern",
        "public-hoist-pattern",
        "strict-peer-dependencies",
        "node-linker",
        "prefer-workspace-packages",
        "shared-workspace-lockfile",
    ];
    let mut enable = None;
    let mut pnpm_configured = false;
    for setting in settings {
        if PNPM_NPMRC_KEYS
            .iter()
            .any(|key| setting.key.eq_ignore_ascii_case(key))
        {
            pnpm_configured = true;
        }
        if (setting.key.eq_ignore_ascii_case("enable-pre-post-scripts")
            || setting.key.eq_ignore_ascii_case("enablePrePostScripts"))
            && let Some(last) = setting.values.last()
            && let Some(parsed) = parse_bool_setting(last.value.as_ref())
        {
            enable = Some(parsed);
        }
    }
    (enable, pnpm_configured)
}

fn inspect_pnpm_workspace_yaml(path: &Path) -> (bool, Option<bool>) {
    let Ok(content) =
        lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return (false, None);
    };
    let Ok(doc) =
        serde_yaml::from_str::<serde_yaml::Value>(lpm_common::strip_utf8_bom_str(&content))
    else {
        return (true, None);
    };
    let Some(map) = doc.as_mapping() else {
        return (true, None);
    };
    let enable = ["enablePrePostScripts", "enable-pre-post-scripts"]
        .into_iter()
        .find_map(|key| map.get(serde_yaml::Value::String(key.to_owned())))
        .and_then(|val| {
            val.as_bool()
                .or_else(|| val.as_str().and_then(parse_bool_setting))
        });
    (true, enable)
}

/// Check if a pre-hook exists for the given script name.
pub fn pre_hook_name(script_name: &str) -> String {
    format!("pre{script_name}")
}

/// Check if a post-hook exists for the given script name.
pub fn post_hook_name(script_name: &str) -> String {
    format!("post{script_name}")
}

/// Find the pre-hook command for a script, if it exists.
pub fn find_pre_hook<'a>(
    scripts: &'a HashMap<String, String>,
    script_name: &str,
) -> Option<&'a str> {
    let hook_name = pre_hook_name(script_name);
    scripts.get(&hook_name).map(|s| s.as_str())
}

/// Find the post-hook command for a script, if it exists.
pub fn find_post_hook<'a>(
    scripts: &'a HashMap<String, String>,
    script_name: &str,
) -> Option<&'a str> {
    let hook_name = post_hook_name(script_name);
    scripts.get(&hook_name).map(|s| s.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scripts() -> HashMap<String, String> {
        let mut s = HashMap::new();
        s.insert("prebuild".into(), "rm -rf dist".into());
        s.insert("build".into(), "tsup".into());
        s.insert("postbuild".into(), "echo done".into());
        s.insert("test".into(), "vitest run".into());
        s
    }

    #[test]
    fn finds_pre_hook() {
        let s = scripts();
        assert_eq!(find_pre_hook(&s, "build"), Some("rm -rf dist"));
    }

    #[test]
    fn finds_post_hook() {
        let s = scripts();
        assert_eq!(find_post_hook(&s, "build"), Some("echo done"));
    }

    #[test]
    fn no_pre_hook_for_test() {
        let s = scripts();
        assert_eq!(find_pre_hook(&s, "test"), None);
    }

    #[test]
    fn no_post_hook_for_test() {
        let s = scripts();
        assert_eq!(find_post_hook(&s, "test"), None);
    }

    #[test]
    fn hook_names_for_empty_script() {
        // Edge case: empty script name produces "pre" and "post"
        assert_eq!(pre_hook_name(""), "pre");
        assert_eq!(post_hook_name(""), "post");
    }

    #[test]
    fn hook_names_for_nested_pre() {
        // "preprebuild" — hooks on hooks. npm does support this.
        let mut s = HashMap::new();
        s.insert("preprebuild".into(), "echo prep".into());
        s.insert("prebuild".into(), "echo pre".into());
        s.insert("build".into(), "echo build".into());

        // Looking for pre-hook of "prebuild" should find "preprebuild"
        assert_eq!(find_pre_hook(&s, "prebuild"), Some("echo prep"));
        // Looking for pre-hook of "build" should find "prebuild"
        assert_eq!(find_pre_hook(&s, "build"), Some("echo pre"));
    }

    #[test]
    fn hook_lookup_is_case_sensitive() {
        let mut s = HashMap::new();
        s.insert("preBuild".into(), "echo wrong".into());
        s.insert("prebuild".into(), "echo right".into());
        s.insert("build".into(), "echo build".into());

        // Hook names are case-sensitive — "prebuild" not "preBuild"
        assert_eq!(find_pre_hook(&s, "build"), Some("echo right"));
    }

    #[test]
    fn script_mentions_hook_respects_word_boundaries() {
        assert!(script_mentions_hook(
            "pnpm run prebuild && tsc && pnpm run postbuild",
            "prebuild"
        ));
        assert!(script_mentions_hook(
            "pnpm run prebuild && tsc && pnpm run postbuild",
            "postbuild"
        ));
        assert!(script_mentions_hook(
            "run-s npm:prebuild compile",
            "prebuild"
        ));
        assert!(!script_mentions_hook("echo prebuilder", "prebuild"));
        assert!(!script_mentions_hook("pnpm run prebuild:cjs", "prebuild"));
        assert!(script_mentions_hook(
            "pnpm run prebuild:cjs && tsc",
            "prebuild:cjs"
        ));
    }

    #[test]
    fn hook_policy_skips_pre_and_post_named_in_script_only_for_pnpm_configured_projects() {
        let mut s = HashMap::new();
        s.insert("prebuild".into(), "echo pre".into());
        s.insert(
            "build".into(),
            "pnpm run prebuild && echo main && pnpm run postbuild".into(),
        );
        s.insert("postbuild".into(), "echo post".into());

        let standard = HookPolicy {
            enable_pre_post_scripts: true,
            skip_if_named_in_script: false,
        };
        assert_eq!(standard.find_pre_hook(&s, "build"), Some("echo pre"));
        assert_eq!(standard.find_post_hook(&s, "build"), Some("echo post"));

        let pnpm = HookPolicy {
            enable_pre_post_scripts: true,
            skip_if_named_in_script: true,
        };
        assert_eq!(pnpm.find_pre_hook(&s, "build"), None);
        assert_eq!(pnpm.find_post_hook(&s, "build"), None);

        let disabled = HookPolicy {
            enable_pre_post_scripts: false,
            skip_if_named_in_script: false,
        };
        assert_eq!(disabled.find_pre_hook(&s, "build"), None);
        assert_eq!(disabled.find_post_hook(&s, "build"), None);
    }

    #[test]
    fn hook_policy_honors_enable_pre_post_scripts_from_npmrc_and_pnpm_workspace_yaml() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        let default_policy = HookPolicy::resolve(dir.path());
        assert!(default_policy.enable_pre_post_scripts);
        assert!(!default_policy.skip_if_named_in_script);

        std::fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\nenablePrePostScripts: false # disabled\n",
        )
        .unwrap();
        let yaml_policy = HookPolicy::resolve(dir.path());
        assert!(!yaml_policy.enable_pre_post_scripts);
        assert!(yaml_policy.skip_if_named_in_script);

        // .npmrc takes precedence over pnpm-workspace.yaml in the same dir.
        std::fs::write(dir.path().join(".npmrc"), "enable-pre-post-scripts=true\n").unwrap();
        let npmrc_policy = HookPolicy::resolve(dir.path());
        assert!(npmrc_policy.enable_pre_post_scripts);
        assert!(npmrc_policy.skip_if_named_in_script);
    }

    #[test]
    fn hook_policy_parses_quoted_and_flow_yaml_keys() {
        let quoted_dir = tempfile::tempdir().unwrap();
        std::fs::write(quoted_dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(
            quoted_dir.path().join("pnpm-workspace.yaml"),
            "\"enablePrePostScripts\": false\n",
        )
        .unwrap();
        let quoted_policy = HookPolicy::resolve(quoted_dir.path());
        assert!(!quoted_policy.enable_pre_post_scripts);
        assert!(quoted_policy.skip_if_named_in_script);

        let flow_dir = tempfile::tempdir().unwrap();
        std::fs::write(flow_dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(
            flow_dir.path().join("pnpm-workspace.yaml"),
            "{ \"enable-pre-post-scripts\": false }\n",
        )
        .unwrap();
        let flow_policy = HookPolicy::resolve(flow_dir.path());
        assert!(!flow_policy.enable_pre_post_scripts);
        assert!(flow_policy.skip_if_named_in_script);
    }

    #[test]
    fn script_mentions_hook_handles_multibyte_utf8_without_panicking() {
        assert!(!script_mentions_hook("echo xébuildy", "ébuild"));
        assert!(script_mentions_hook("echo xébuildy && ébuild", "ébuild"));
        assert!(!script_mentions_hook(
            "pnpm run prebuildé && echo prebuilder",
            "prebuild"
        ));
        assert!(script_mentions_hook(
            "echo 🚀 && pnpm run prebuild",
            "prebuild"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn hook_policy_resolve_survives_non_utf8_environment_variable() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        const SUB: &str = "LPM_TEST_HOOK_POLICY_NON_UTF8";
        if std::env::var_os(SUB).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "hooks::tests::hook_policy_resolve_survives_non_utf8_environment_variable",
                    "--nocapture",
                ])
                .env(SUB, "1")
                .env(
                    OsStr::from_bytes(b"LPM_NON_UTF8_\xff"),
                    OsStr::from_bytes(b"v\xff"),
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child panicked on non-UTF-8 env:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        let policy = HookPolicy::resolve(dir.path());
        assert!(policy.enable_pre_post_scripts);
    }
}
