//! LPM's own `node_modules/.modules.yaml`.
//!
//! Next.js and Vite find a virtual store outside the project only through the
//! `virtualStoreDir` field of pnpm's `node_modules/.modules.yaml`, so LPM
//! writes that file when a project links into the machine-global store. Vite
//! parses it with `JSON.parse`, so it must be JSON.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::bounded_read::read_text_file_capped_nofollow;

/// File name pnpm gives its `node_modules` state.
pub const MODULES_YAML_FILENAME: &str = ".modules.yaml";

const MAX_BYTES: u64 = 64 * 1024;

#[derive(Serialize, Deserialize)]
struct LpmModulesYaml {
    #[serde(rename = "virtualStoreDir")]
    virtual_store_dir: String,
    /// Tells LPM's file from pnpm's, which marks a foreign `node_modules`.
    #[serde(rename = "_lpm_global_virtual_store")]
    lpm_global_virtual_store: bool,
}

/// The folder in a workspace root's `node_modules/.lpm` that holds the hidden
/// fallback its global-store importers share. The root's own virtual store,
/// whose fallback is beside it, never touches this one.
pub const WORKSPACE_GLOBAL_FALLBACK_DIRNAME: &str = ".global-fallback";

/// How a project that links into the global store was last linked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalLayout {
    /// Packages find what they don't declare through a hidden fallback.
    pub has_hidden_fallback: bool,
}

/// [`GlobalLayout`] of the project at `project_dir`, from what its own install
/// recorded. `.modules.yaml` doesn't tell: a workspace root has it for its
/// members too, and it may have been deleted. `None` for a project with a store
/// of its own.
pub fn installed_global_layout(project_dir: &Path) -> Option<GlobalLayout> {
    #[derive(Deserialize)]
    struct Recorded {
        #[serde(default)]
        virtual_store_rel: Option<String>,
        #[serde(default)]
        strict_hoist: bool,
    }
    let record = project_dir.join("node_modules/.lpm/.manifest.json");
    let content =
        read_text_file_capped_nofollow(&record, crate::CONFIG_FILE_SIZE_CAP_BYTES).ok()?;
    // The record lists every package, so it is parsed only when it has to be.
    if !content.contains("\"global:") {
        return None;
    }
    let recorded: Recorded = serde_json::from_str(&content).ok()?;
    recorded
        .virtual_store_rel
        .is_some_and(|store| store.starts_with("global:"))
        .then_some(GlobalLayout {
            has_hidden_fallback: !recorded.strict_hoist,
        })
}

/// Whether the packages of the project at `project_dir` may be in the global
/// store: its record or its `.modules.yaml` says so, and either may be lost. For
/// decisions that must not miss a project; a workspace root whose members alone
/// link there counts too.
pub fn may_link_into_global_store(project_dir: &Path) -> bool {
    installed_global_layout(project_dir).is_some()
        || read_lpm_modules_yaml(&project_dir.join("node_modules")).is_some()
}

/// The store named by `<node_modules>/.modules.yaml` when LPM wrote that file.
pub fn read_lpm_modules_yaml(node_modules: &Path) -> Option<PathBuf> {
    let content =
        read_text_file_capped_nofollow(&node_modules.join(MODULES_YAML_FILENAME), MAX_BYTES)
            .ok()?;
    let parsed: LpmModulesYaml = serde_json::from_str(&content).ok()?;
    parsed
        .lpm_global_virtual_store
        .then(|| PathBuf::from(parsed.virtual_store_dir))
}

/// The spelling of `store` that tools compare module paths with: its real
/// path, without Windows' `\\?\` prefix. `None` when JSON can't hold it.
fn published_store_dir(store: &Path) -> Option<String> {
    let real = store.canonicalize().unwrap_or_else(|_| store.to_path_buf());
    crate::symlink::windows_plain_path(&real)
        .to_str()
        .map(str::to_owned)
}

/// Whether `<node_modules>/.modules.yaml` is LPM's and names `store`. A store
/// whose path is not valid Unicode can't be named, so nothing is missing.
pub fn lpm_modules_yaml_names_store(node_modules: &Path, store: &Path) -> bool {
    published_store_dir(store).is_none_or(|expected| {
        read_lpm_modules_yaml(node_modules).is_some_and(|named| named == Path::new(&expected))
    })
}

/// Point `<node_modules>/.modules.yaml` at `store`, leaving a correct file
/// untouched so a running dev server sees no change.
pub fn write_lpm_modules_yaml(node_modules: &Path, store: &Path) -> io::Result<()> {
    if lpm_modules_yaml_names_store(node_modules, store) {
        return Ok(());
    }
    let Some(virtual_store_dir) = published_store_dir(store) else {
        return Ok(());
    };
    let mut content = serde_json::to_vec_pretty(&LpmModulesYaml {
        virtual_store_dir,
        lpm_global_virtual_store: true,
    })?;
    content.push(b'\n');
    crate::atomic_write::write_file_atomic(&node_modules.join(MODULES_YAML_FILENAME), content)
}

/// Remove `<node_modules>/.modules.yaml` if LPM wrote it, and never pnpm's.
pub fn remove_lpm_modules_yaml(node_modules: &Path) -> io::Result<()> {
    if read_lpm_modules_yaml(node_modules).is_none() {
        return Ok(());
    }
    match std::fs::remove_file(node_modules.join(MODULES_YAML_FILENAME)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_file_is_json_naming_the_real_store_path() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir(&store).unwrap();
        write_lpm_modules_yaml(dir.path(), &store).unwrap();

        let raw = std::fs::read(dir.path().join(MODULES_YAML_FILENAME)).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let named = PathBuf::from(parsed["virtualStoreDir"].as_str().unwrap());
        assert_eq!(
            named,
            crate::symlink::windows_plain_path(&store.canonicalize().unwrap())
        );
        assert!(lpm_modules_yaml_names_store(dir.path(), &store));
        assert!(!lpm_modules_yaml_names_store(
            dir.path(),
            &dir.path().join("other")
        ));
    }

    #[test]
    fn pnpm_file_is_neither_claimed_nor_removed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(MODULES_YAML_FILENAME);
        for content in [
            r#"{"layoutVersion":5,"virtualStoreDir":"/store/links"}"#,
            "layoutVersion: 5\nvirtualStoreDir: .pnpm\n",
        ] {
            std::fs::write(&file, content).unwrap();
            assert_eq!(read_lpm_modules_yaml(dir.path()), None);
            remove_lpm_modules_yaml(dir.path()).unwrap();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), content);
        }
    }

    #[test]
    fn removing_an_absent_or_own_file_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        remove_lpm_modules_yaml(dir.path()).unwrap();
        write_lpm_modules_yaml(dir.path(), dir.path()).unwrap();
        remove_lpm_modules_yaml(dir.path()).unwrap();
        assert!(!dir.path().join(MODULES_YAML_FILENAME).exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_file_is_not_followed_when_read() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        write_lpm_modules_yaml(elsewhere.path(), elsewhere.path()).unwrap();
        std::os::unix::fs::symlink(
            elsewhere.path().join(MODULES_YAML_FILENAME),
            dir.path().join(MODULES_YAML_FILENAME),
        )
        .unwrap();
        assert_eq!(read_lpm_modules_yaml(dir.path()), None);
    }
}
