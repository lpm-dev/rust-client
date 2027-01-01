//! Advice about framework settings an install's layout calls for.

use std::path::Path;

const DETECT_STORE_SETTING: &str = "turbopackDetectGlobalVirtualStore";
const ADDITIONAL_ROOTS_SETTING: &str = "turbopackAdditionalRoots";
const NEXT_CONFIG_FILES: &[&str] = &[
    "next.config.ts",
    "next.config.mts",
    "next.config.mjs",
    "next.config.js",
    "next.config.cjs",
];

/// Warn when `project_dir` uses Next.js from the global virtual store and
/// Turbopack isn't set up to read packages outside the project.
pub(super) fn warn_if_next_cannot_read_global_store(project_dir: &Path) {
    if let Some(hint) = next_global_store_hint(project_dir) {
        crate::install_ui::warn_untrusted(&hint);
    }
}

/// [`warn_if_next_cannot_read_global_store`] for each importer a workspace
/// install linked, naming the one each warning is about.
pub(super) fn warn_if_workspace_next_cannot_read_global_store<'a>(
    workspace_root: &Path,
    importer_dirs: impl Iterator<Item = &'a Path>,
) {
    for dir in importer_dirs {
        if let Some(hint) = next_global_store_hint(dir) {
            let importer = dir
                .strip_prefix(workspace_root)
                .ok()
                .filter(|relative| !relative.as_os_str().is_empty())
                .map_or_else(
                    || ".".to_string(),
                    |relative| relative.display().to_string(),
                );
            crate::install_ui::warn_untrusted(&format!("{importer}: {hint}"));
        }
    }
}

fn next_global_store_hint(project_dir: &Path) -> Option<String> {
    let node_modules = project_dir.join("node_modules");
    // The root's `.modules.yaml` may be there for a member only.
    lpm_linker::v2::ProjectOwnershipManifest::read_from(project_dir)
        .filter(lpm_linker::v2::ProjectOwnershipManifest::is_global_virtual_store)?;
    let manifest = read_json(&project_dir.join("package.json"))?;
    let declares_next = ["dependencies", "devDependencies"].iter().any(|field| {
        manifest
            .get(field)
            .and_then(|deps| deps.get("next"))
            .is_some()
    });
    if !declares_next {
        return None;
    }
    let next = read_json(&node_modules.join("next").join("package.json"))?;
    let version = lpm_semver::Version::parse(next.get("version")?.as_str()?).ok()?;
    if !builds_with_turbopack(&manifest, version.major()) {
        return None;
    }
    if (version.major(), version.minor()) < (16, 5) {
        return Some(format!(
            "Next.js {version} can't build with Turbopack from the global virtual store. Upgrade to Next.js 16.5 or later, or set \"virtualStore\": \"local\" under \"lpm\" in package.json."
        ));
    }
    let configured = NEXT_CONFIG_FILES.iter().any(|name| {
        lpm_common::read_text_file_capped(
            &project_dir.join(name),
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .is_ok_and(|config| {
            config.contains(DETECT_STORE_SETTING) || config.contains(ADDITIONAL_ROOTS_SETTING)
        })
    });
    (!configured).then(|| {
        format!(
            "Next.js needs `experimental: {{ {DETECT_STORE_SETTING}: true }}` in next.config to build from the global virtual store."
        )
    })
}

/// Turbopack is the default from Next.js 16 and opt-in before it.
fn builds_with_turbopack(manifest: &serde_json::Value, next_major: u64) -> bool {
    let scripts: Vec<&str> = manifest
        .get("scripts")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(serde_json::Map::values)
        .filter_map(serde_json::Value::as_str)
        .filter(|script| script.contains("next dev") || script.contains("next build"))
        .collect();
    if next_major >= 16 {
        scripts.is_empty() || scripts.iter().any(|script| !script.contains("--webpack"))
    } else {
        scripts.iter().any(|script| script.contains("--turbo"))
    }
}

fn read_json(path: &Path) -> Option<serde_json::Value> {
    let content =
        lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).ok()?;
    serde_json::from_str(lpm_common::strip_utf8_bom_str(&content)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(version: &str, scripts: &str, global: bool) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let next = dir.path().join("node_modules/next");
        std::fs::create_dir_all(&next).unwrap();
        std::fs::write(
            next.join("package.json"),
            format!(r#"{{"name":"next","version":"{version}"}}"#),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            format!(r#"{{"scripts":{scripts},"dependencies":{{"next":"{version}"}}}}"#),
        )
        .unwrap();
        // A root has the file for its members too, whatever its own store is.
        lpm_common::modules_yaml::write_lpm_modules_yaml(
            &dir.path().join("node_modules"),
            dir.path(),
        )
        .unwrap();
        let virtual_store_rel = if global { "global:v2" } else { "." };
        std::fs::create_dir(dir.path().join("node_modules/.lpm")).unwrap();
        std::fs::write(
            lpm_linker::v2::project_manifest_path(dir.path()),
            serde_json::json!({
                "schema_version": 1,
                "layout": "project-local-v2",
                "linker_mode": "linked",
                "strict_hoist": false,
                "virtual_store_rel": virtual_store_rel,
                "root_entries": ["next"],
                "store_keys": []
            })
            .to_string(),
        )
        .unwrap();
        dir
    }

    fn hint(version: &str, scripts: &str) -> Option<String> {
        next_global_store_hint(project(version, scripts, true).path())
    }

    #[test]
    fn turbopack_project_is_told_the_setting_it_lacks() {
        let text = hint("16.5.3", r#"{"build":"next build"}"#).unwrap();
        assert!(text.contains("experimental: { turbopackDetectGlobalVirtualStore: true }"));
    }

    #[test]
    fn configured_project_gets_no_hint() {
        for setting in [DETECT_STORE_SETTING, ADDITIONAL_ROOTS_SETTING] {
            let dir = project("16.5.3", "{}", true);
            std::fs::write(dir.path().join("next.config.mjs"), setting).unwrap();
            assert_eq!(next_global_store_hint(dir.path()), None);
        }
    }

    #[test]
    fn next_before_16_5_is_told_to_upgrade_or_stay_local() {
        let text = hint("16.4.6", "{}").unwrap();
        assert!(text.contains("16.5") && text.contains("\"virtualStore\": \"local\""));
    }

    #[test]
    fn webpack_builds_get_no_hint() {
        let webpack = r#"{"dev":"next dev --webpack","build":"next build --webpack"}"#;
        assert_eq!(hint("16.5.3", webpack), None);
        assert_eq!(hint("15.1.0", r#"{"build":"next build"}"#), None);
        assert!(hint("15.1.0", r#"{"dev":"next dev --turbopack"}"#).is_some());
    }

    #[test]
    fn local_virtual_store_gets_no_hint() {
        assert_eq!(
            next_global_store_hint(project("16.5.3", "{}", false).path()),
            None
        );
    }
}
