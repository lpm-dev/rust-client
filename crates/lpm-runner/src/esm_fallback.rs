//! Preload that lets packages in the global virtual store `import` packages
//! they don't declare, as `NODE_PATH` already lets them `require` those.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

use lpm_common::LpmError;
use lpm_common::child_env::LPM_ESM_FALLBACK_FILENAME;
use lpm_common::paths::LpmRoot;

const SOURCE: &str = include_str!("lpm_esm_fallback.cjs");
const VERSION: &str = "v1";

/// The preload to run for `hidden_dirs`, or `None` when every one belongs to a
/// local virtual store, whose packages already reach it by walking up.
pub(crate) fn preload_for_hidden_dirs(hidden_dirs: &[PathBuf]) -> Option<PathBuf> {
    let any_global = hidden_dirs.iter().any(|hidden| {
        hidden.parent().is_some_and(|store| {
            store.ends_with(lpm_common::modules_yaml::WORKSPACE_GLOBAL_FALLBACK_DIRNAME)
                || store
                    .parent()
                    .and_then(Path::parent)
                    .and_then(lpm_common::modules_yaml::installed_global_layout)
                    .is_some()
        })
    });
    if !any_global {
        return None;
    }
    match LpmRoot::from_env().and_then(|root| install(&root.cache_root())) {
        Ok(preload) => Some(preload),
        Err(error) => {
            tracing::warn!("undeclared ESM imports will not resolve: {error}");
            None
        }
    }
}

fn install(cache_root: &Path) -> Result<PathBuf, LpmError> {
    let dir = cache_root.join("esm-fallback").join(VERSION);
    let preload = dir.join(LPM_ESM_FALLBACK_FILENAME);
    if std::fs::read(&preload).is_ok_and(|existing| existing == SOURCE.as_bytes()) {
        return Ok(preload);
    }
    std::fs::create_dir_all(&dir)?;
    lpm_common::write_file_atomic(&preload, SOURCE)?;
    Ok(preload)
}

/// Append `--require <preload>` to the `NODE_OPTIONS` the child would get,
/// whether `command` sets that variable, removes it, or inherits it.
pub(crate) fn apply_to_command(preload: &Path, command: &mut Command) {
    let is_node_options = |key: &OsStr| {
        if cfg!(windows) {
            key.eq_ignore_ascii_case("NODE_OPTIONS")
        } else {
            key == "NODE_OPTIONS"
        }
    };
    let explicit = command
        .get_envs()
        .find(|(key, _)| is_node_options(key))
        .map(|(_, value)| value.map(OsStr::to_os_string));
    let current = explicit.unwrap_or_else(|| std::env::var_os("NODE_OPTIONS"));
    command.env("NODE_OPTIONS", with_preload(current, preload));
}

fn with_preload(current: Option<OsString>, preload: &Path) -> OsString {
    let mut options = current.unwrap_or_default();
    if !options.is_empty() {
        options.push(" ");
    }
    options.push("--require=");
    options.push(crate::exec::quote_node_options_path(preload));
    options
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hidden_dir(project: &Path) -> PathBuf {
        let hidden = project.join("node_modules/.lpm/node_modules");
        std::fs::create_dir_all(&hidden).unwrap();
        hidden
    }

    #[test]
    fn local_virtual_store_gets_no_preload() {
        let project = tempfile::tempdir().unwrap();
        assert_eq!(preload_for_hidden_dirs(&[hidden_dir(project.path())]), None);
    }

    #[test]
    fn install_replaces_a_modified_preload() {
        let cache = tempfile::tempdir().unwrap();
        let preload = install(cache.path()).unwrap();
        std::fs::write(&preload, "tampered").unwrap();
        assert_eq!(install(cache.path()).unwrap(), preload);
        assert_eq!(std::fs::read_to_string(&preload).unwrap(), SOURCE);
    }

    #[test]
    fn preload_is_appended_to_options_the_command_sets() {
        let mut command = Command::new("node");
        command.env("NODE_OPTIONS", "--max-old-space-size=4096");
        apply_to_command(Path::new("/cache dir/hook.cjs"), &mut command);
        let value = command
            .get_envs()
            .find(|(key, _)| *key == "NODE_OPTIONS")
            .and_then(|(_, value)| value)
            .unwrap();
        assert_eq!(
            value,
            r#"--max-old-space-size=4096 --require="/cache dir/hook.cjs""#
        );
    }

    #[test]
    fn options_the_command_removes_are_not_inherited_back() {
        let mut command = Command::new("node");
        command.env_remove("NODE_OPTIONS");
        apply_to_command(Path::new("/hook.cjs"), &mut command);
        let value = command
            .get_envs()
            .find(|(key, _)| *key == "NODE_OPTIONS")
            .and_then(|(_, value)| value)
            .unwrap();
        assert_eq!(value, r#"--require="/hook.cjs""#);
    }
}
