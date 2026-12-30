use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use lpm_common::{BoundedReadError, CONFIG_FILE_SIZE_CAP_BYTES, read_text_file_capped};

use crate::error::WorkspaceError;
use crate::package_json::PackageJson;
use lpm_common::strip_utf8_bom_str;

pub type CatalogReferences = BTreeMap<String, BTreeSet<String>>;

pub fn collect_catalog_references(package_json: &PackageJson, references: &mut CatalogReferences) {
    collect_catalog_references_from_deps(&package_json.dependencies, references);
    collect_catalog_references_from_deps(&package_json.dev_dependencies, references);
    collect_catalog_references_from_deps(&package_json.optional_dependencies, references);
    collect_catalog_references_from_deps(&package_json.peer_dependencies, references);
    collect_catalog_references_from_overrides(&package_json.overrides, references);
    collect_catalog_references_from_overrides(&package_json.resolutions, references);
    let pnpm_overrides = package_json.pnpm_overrides_map();
    if !pnpm_overrides.is_empty() {
        collect_catalog_references_from_overrides(pnpm_overrides, references);
    }
    let mut raw_extensions_list: Vec<&serde_json::Value> = Vec::new();
    if let Some(pnpm_ext) = package_json.pnpm_package_extensions_value() {
        raw_extensions_list.push(pnpm_ext);
    }
    if let Some(lpm) = &package_json.lpm {
        collect_catalog_references_from_overrides(&lpm.overrides, references);
        if let Some(yaml_ext) = lpm.workspace_yaml_package_extensions.as_ref() {
            raw_extensions_list.push(yaml_ext);
        }
        if let Some(lpm_ext) = lpm.package_extensions.as_ref() {
            raw_extensions_list.push(lpm_ext);
        }
    }
    for raw_extensions in raw_extensions_list {
        if let Ok(parsed) =
            crate::package_extensions::parse_package_extensions(Some(raw_extensions))
        {
            for spec in parsed.entries.values() {
                for (package, range) in spec
                    .dependencies
                    .iter()
                    .chain(spec.optional_dependencies.iter())
                    .chain(spec.peer_dependencies.iter())
                {
                    if let Some(catalog_name) = catalog_name_from_reference(range) {
                        references
                            .entry(catalog_name.to_string())
                            .or_default()
                            .insert(package.clone());
                    }
                }
            }
        }
    }
}

fn collect_catalog_references_from_deps(
    deps: &HashMap<String, String>,
    references: &mut CatalogReferences,
) {
    for (package, range) in deps {
        let Some(catalog_name) = catalog_name_from_reference(range) else {
            continue;
        };
        references
            .entry(catalog_name.to_string())
            .or_default()
            .insert(package.clone());
    }
}

fn collect_catalog_references_from_overrides(
    overrides: &HashMap<String, String>,
    references: &mut CatalogReferences,
) {
    for (selector, target) in overrides {
        let Some(catalog_name) = catalog_name_from_reference(target) else {
            continue;
        };
        let Some(package) = override_selector_leaf_name(selector) else {
            continue;
        };
        references
            .entry(catalog_name.to_string())
            .or_default()
            .insert(package.to_string());
    }
}

fn override_selector_leaf_name(selector: &str) -> Option<&str> {
    let segments = lpm_common::split_yarn_resolution_segments(selector);
    let leaf = segments.last()?.trim();
    if leaf.is_empty() {
        return None;
    }

    let scope_offset = usize::from(leaf.starts_with('@'));
    let search = &leaf[scope_offset..];
    let name_end = search
        .find('@')
        .map_or(leaf.len(), |index| scope_offset + index);
    let name = leaf[..name_end].trim();
    if name.is_empty() { None } else { Some(name) }
}

fn catalog_name_from_reference(reference: &str) -> Option<&str> {
    let catalog_name = reference.strip_prefix("catalog:")?;
    if catalog_name.is_empty() {
        Some("default")
    } else {
        Some(catalog_name)
    }
}

/// Prune unreferenced `package.json > catalogs` entries in memory, returning
/// the formatted replacement JSON when any entry was removed.
pub fn prune_unused_package_json_catalogs_str(
    content: &str,
    references: &CatalogReferences,
) -> Result<Option<String>, WorkspaceError> {
    let mut doc: serde_json::Value = serde_json::from_str(strip_utf8_bom_str(content))
        .map_err(|e| WorkspaceError::Parse(format!("failed to parse package manifest: {e}")))?;

    if !prune_json_catalogs(&mut doc, references) {
        return Ok(None);
    }

    let updated = lpm_common::json_edit::format_json_like_original(content, &doc)
        .map_err(|e| WorkspaceError::Parse(format!("failed to serialize package manifest: {e}")))?;
    Ok(Some(updated))
}

/// Prune unreferenced `package.json > catalogs` entries.
pub fn prune_unused_package_json_catalogs(
    path: &Path,
    references: &CatalogReferences,
) -> Result<bool, WorkspaceError> {
    let content = read_text_file_capped(path, CONFIG_FILE_SIZE_CAP_BYTES)
        .map_err(|error| WorkspaceError::Io(error.to_string()))?;
    let Some(updated) =
        prune_unused_package_json_catalogs_str(&content, references).map_err(|err| match err {
            WorkspaceError::Parse(msg) => {
                WorkspaceError::Parse(format!("{msg} ({})", path.display()))
            }
            other => other,
        })?
    else {
        return Ok(false);
    };
    lpm_common::write_file_atomic(path, updated)
        .map_err(|e| WorkspaceError::Io(format!("failed to write {}: {e}", path.display())))?;
    Ok(true)
}

fn prune_json_catalog_map(
    container: &mut serde_json::Map<String, serde_json::Value>,
    references: &CatalogReferences,
) -> bool {
    let mut changed = false;

    if let Some(default_entries) = container
        .get_mut("catalog")
        .and_then(|value| value.as_object_mut())
    {
        let package_names: Vec<String> = default_entries.keys().cloned().collect();
        for package_name in package_names {
            if !catalog_reference_exists(references, "default", &package_name) {
                default_entries.shift_remove(&package_name);
                changed = true;
            }
        }
        if default_entries.is_empty() {
            container.shift_remove("catalog");
            changed = true;
        }
    }

    if let Some(catalogs) = container
        .get_mut("catalogs")
        .and_then(|value| value.as_object_mut())
    {
        let catalog_names: Vec<String> = catalogs.keys().cloned().collect();
        for catalog_name in catalog_names {
            let Some(entries) = catalogs
                .get_mut(&catalog_name)
                .and_then(|value| value.as_object_mut())
            else {
                continue;
            };
            let package_names: Vec<String> = entries.keys().cloned().collect();
            for package_name in package_names {
                if !catalog_reference_exists(references, &catalog_name, &package_name) {
                    entries.shift_remove(&package_name);
                    changed = true;
                }
            }
            if entries.is_empty() {
                catalogs.shift_remove(&catalog_name);
                changed = true;
            }
        }

        if catalogs.is_empty() {
            container.shift_remove("catalogs");
            changed = true;
        }
    }

    changed
}

fn prune_json_catalogs(doc: &mut serde_json::Value, references: &CatalogReferences) -> bool {
    let Some(root) = doc.as_object_mut() else {
        return false;
    };
    let mut changed = prune_json_catalog_map(root, references);
    if let Some(workspaces) = root
        .get_mut("workspaces")
        .and_then(|value| value.as_object_mut())
    {
        changed |= prune_json_catalog_map(workspaces, references);
    }
    changed
}

/// Prune unreferenced `pnpm-workspace.yaml` `catalog`/`catalogs` entries.
pub fn prune_unused_pnpm_workspace_catalogs(
    path: &Path,
    references: &CatalogReferences,
) -> Result<bool, WorkspaceError> {
    let content = match read_text_file_capped(path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => content,
        Err(BoundedReadError::NotFound { .. }) => return Ok(false),
        Err(error) => return Err(WorkspaceError::Io(error.to_string())),
    };
    if content.trim().is_empty() {
        return Ok(false);
    }

    let mut doc: serde_yaml::Value = serde_yaml::from_str(&content).map_err(|e| {
        WorkspaceError::Parse(format!(
            "failed to parse pnpm workspace manifest {}: {e}",
            path.display()
        ))
    })?;

    if !prune_yaml_catalogs(&mut doc, references) {
        return Ok(false);
    }

    let updated = serde_yaml::to_string(&doc).map_err(|e| {
        WorkspaceError::Parse(format!(
            "failed to serialize pnpm workspace manifest {}: {e}",
            path.display()
        ))
    })?;
    lpm_common::write_file_atomic(path, updated)
        .map_err(|e| WorkspaceError::Io(format!("failed to write {}: {e}", path.display())))?;
    Ok(true)
}

fn prune_yaml_catalogs(doc: &mut serde_yaml::Value, references: &CatalogReferences) -> bool {
    let Some(root) = doc.as_mapping_mut() else {
        return false;
    };

    let mut changed = false;
    changed |= prune_yaml_default_catalog(root, references);
    changed |= prune_yaml_named_catalogs(root, references);
    changed
}

fn prune_yaml_default_catalog(
    root: &mut serde_yaml::Mapping,
    references: &CatalogReferences,
) -> bool {
    let key = serde_yaml::Value::String("catalog".to_string());
    let mut remove_catalog = false;
    let mut changed = false;

    if let Some(entries) = root.get_mut(&key).and_then(|value| value.as_mapping_mut()) {
        changed |= prune_yaml_catalog_entries(entries, "default", references);
        remove_catalog = entries.is_empty();
    }

    if remove_catalog {
        root.remove(&key);
        changed = true;
    }

    changed
}

fn prune_yaml_named_catalogs(
    root: &mut serde_yaml::Mapping,
    references: &CatalogReferences,
) -> bool {
    let key = serde_yaml::Value::String("catalogs".to_string());
    let mut remove_catalogs = false;
    let mut changed = false;

    if let Some(catalogs) = root.get_mut(&key).and_then(|value| value.as_mapping_mut()) {
        let catalog_names: Vec<serde_yaml::Value> = catalogs.keys().cloned().collect();
        for catalog_key in catalog_names {
            let Some(catalog_name) = catalog_key.as_str().map(str::to_string) else {
                continue;
            };
            let mut remove_catalog = false;
            if let Some(entries) = catalogs
                .get_mut(&catalog_key)
                .and_then(|value| value.as_mapping_mut())
            {
                changed |= prune_yaml_catalog_entries(entries, &catalog_name, references);
                remove_catalog = entries.is_empty();
            }
            if remove_catalog {
                catalogs.remove(&catalog_key);
                changed = true;
            }
        }
        remove_catalogs = catalogs.is_empty();
    }

    if remove_catalogs {
        root.remove(&key);
        changed = true;
    }

    changed
}

fn prune_yaml_catalog_entries(
    entries: &mut serde_yaml::Mapping,
    catalog_name: &str,
    references: &CatalogReferences,
) -> bool {
    let mut changed = false;
    let package_keys: Vec<serde_yaml::Value> = entries.keys().cloned().collect();
    for package_key in package_keys {
        let Some(package_name) = package_key.as_str() else {
            continue;
        };
        if !catalog_reference_exists(references, catalog_name, package_name) {
            entries.remove(&package_key);
            changed = true;
        }
    }
    changed
}

fn catalog_reference_exists(
    references: &CatalogReferences,
    catalog_name: &str,
    package_name: &str,
) -> bool {
    references
        .get(catalog_name)
        .is_some_and(|packages| packages.contains(package_name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn collect_catalog_references_reads_dependency_fields() {
        let pkg: PackageJson = serde_json::from_str(
            r#"{
                "dependencies": {"react": "catalog:"},
                "devDependencies": {"vitest": "catalog:testing"},
                "optionalDependencies": {"fsevents": "^2.0.0"},
                "peerDependencies": {"typescript": "catalog:tooling"},
                "overrides": {"react-dom": "catalog:"},
                "resolutions": {"vite>esbuild": "catalog:build"},
                "lpm": {
                    "overrides": {
                        "@types/react@^18.0.0": "catalog:types"
                    }
                }
            }"#,
        )
        .unwrap();
        let mut references = CatalogReferences::new();

        collect_catalog_references(&pkg, &mut references);

        assert!(references["default"].contains("react"));
        assert!(references["default"].contains("react-dom"));
        assert!(references["testing"].contains("vitest"));
        assert!(references["tooling"].contains("typescript"));
        assert!(references["build"].contains("esbuild"));
        assert!(references["types"].contains("@types/react"));
        assert!(
            !references
                .values()
                .any(|packages| packages.contains("fsevents"))
        );
    }

    #[test]
    fn prune_unused_package_json_catalogs_removes_unreferenced_entries() {
        let dir = tempfile::tempdir().unwrap();
        let package_json_path = dir.path().join("package.json");
        fs::write(
            &package_json_path,
            r#"{
                "catalogs": {
                    "default": {
                        "react": "^18.0.0",
                        "unused": "^1.0.0"
                    },
                    "testing": {
                        "unused": "^1.0.0"
                    }
                }
            }"#,
        )
        .unwrap();
        let mut references = CatalogReferences::new();
        references
            .entry("default".to_string())
            .or_default()
            .insert("react".to_string());

        let changed = prune_unused_package_json_catalogs(&package_json_path, &references).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&package_json_path).unwrap()).unwrap();

        assert!(changed);
        assert_eq!(doc["catalogs"]["default"]["react"], "^18.0.0");
        assert!(doc["catalogs"]["default"].get("unused").is_none());
        assert!(doc["catalogs"].get("testing").is_none());
    }

    #[test]
    fn prune_unused_package_json_catalogs_handles_bun_workspaces_and_top_level_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let package_json_path = dir.path().join("package.json");
        fs::write(
            &package_json_path,
            r#"{
                "name": "bun-monorepo",
                "workspaces": {
                    "packages": ["packages/*"],
                    "catalog": {
                        "react": "^19.0.0",
                        "unused": "^1.0.0"
                    },
                    "catalogs": {
                        "testing": {
                            "unused-test": "^1.0.0"
                        }
                    }
                },
                "catalog": {
                    "unused-top": "^2.0.0"
                }
            }"#,
        )
        .unwrap();
        let mut references = CatalogReferences::new();
        references
            .entry("default".to_string())
            .or_default()
            .insert("react".to_string());

        let changed = prune_unused_package_json_catalogs(&package_json_path, &references).unwrap();
        let doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&package_json_path).unwrap()).unwrap();

        assert!(changed);
        assert_eq!(doc["workspaces"]["packages"][0], "packages/*");
        assert_eq!(doc["workspaces"]["catalog"]["react"], "^19.0.0");
        assert!(doc["workspaces"]["catalog"].get("unused").is_none());
        assert!(doc["workspaces"].get("catalogs").is_none());
        assert!(doc.get("catalog").is_none());
    }

    #[test]
    fn prune_unused_pnpm_workspace_catalogs_removes_unreferenced_entries() {
        let dir = tempfile::tempdir().unwrap();
        let workspace_path = dir.path().join("pnpm-workspace.yaml");
        fs::write(
            &workspace_path,
            r#"packages:
  - "packages/*"
catalog:
  react: ^18.0.0
  unused: ^1.0.0
catalogs:
  testing:
    vitest: ^1.0.0
    unused: ^1.0.0
"#,
        )
        .unwrap();
        let mut references = CatalogReferences::new();
        references
            .entry("default".to_string())
            .or_default()
            .insert("react".to_string());
        references
            .entry("testing".to_string())
            .or_default()
            .insert("vitest".to_string());

        let changed = prune_unused_pnpm_workspace_catalogs(&workspace_path, &references).unwrap();
        let updated = fs::read_to_string(&workspace_path).unwrap();

        assert!(changed);
        assert!(updated.contains("react"));
        assert!(updated.contains("vitest"));
        assert!(!updated.contains("unused"));
    }

    #[test]
    fn collect_catalog_references_retains_override_targets_with_gt_comparators() {
        let pkg: PackageJson = serde_json::from_str(
            r#"{
                "name": "app",
                "overrides": {
                    "baz>bar@>=1": "catalog:",
                    "qux@>=1.0.0 <2.0.0>@scope/pkg@~>2.0.0": "catalog:ui",
                    "solo@>1.0.0": "catalog:"
                }
            }"#,
        )
        .unwrap();
        let mut references = CatalogReferences::new();
        collect_catalog_references(&pkg, &mut references);

        let default = references.get("default").expect("default catalog refs");
        assert!(default.contains("bar"));
        assert!(default.contains("solo"));
        assert!(!default.contains("=1"));
        let ui = references.get("ui").expect("ui catalog refs");
        assert!(ui.contains("@scope/pkg"));
    }

    #[test]
    fn prune_unused_package_json_catalogs_preserves_surviving_key_order() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_path = dir.path().join("package.json");
        fs::write(
            &pkg_path,
            r#"{
  "name": "ws",
  "catalog": {
    "first": "^1.0.0",
    "second": "^2.0.0",
    "third": "^3.0.0",
    "fourth": "^4.0.0"
  },
  "private": true
}
"#,
        )
        .unwrap();
        let mut references = CatalogReferences::new();
        let default = references.entry("default".to_string()).or_default();
        default.insert("second".to_string());
        default.insert("third".to_string());
        default.insert("fourth".to_string());

        let changed = prune_unused_package_json_catalogs(&pkg_path, &references).unwrap();
        assert!(changed);
        let updated = fs::read_to_string(&pkg_path).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&updated).unwrap();
        let keys: Vec<&str> = doc["catalog"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, vec!["second", "third", "fourth"]);
    }

    #[test]
    fn prune_unused_package_json_catalogs_str_prunes_in_memory_and_returns_none_when_unchanged() {
        let input = r#"{
  "name": "ws",
  "catalog": {
    "used": "^1.0.0",
    "unused": "^2.0.0"
  }
}
"#;
        let mut references = CatalogReferences::new();
        references
            .entry("default".to_string())
            .or_default()
            .insert("used".to_string());

        let pruned = prune_unused_package_json_catalogs_str(input, &references)
            .unwrap()
            .expect("unused entry should be pruned in memory");
        let doc: serde_json::Value = serde_json::from_str(&pruned).unwrap();
        assert_eq!(doc["catalog"]["used"], "^1.0.0");
        assert!(doc["catalog"].get("unused").is_none());

        assert!(
            prune_unused_package_json_catalogs_str(&pruned, &references)
                .unwrap()
                .is_none(),
            "second pass with no unused entries must return Ok(None)"
        );
    }
}
