//! Structural manifest guard ensuring `test-support` features and
//! `lpm-cli-test-support` never leak into normal shipped dependencies or
//! non-test Cargo features.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

const TEST_HELPER_PACKAGE: &str = "lpm-cli-test-support";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("integration crate must be under tests/integration")
        .to_path_buf()
}

fn parse_manifest(path: &Path) -> toml::Value {
    let content = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    toml::from_str(&content)
        .unwrap_or_else(|error| panic!("failed to parse {}: {error}", path.display()))
}

fn normal_dependency_tables(manifest: &toml::Value) -> Vec<(String, &toml::Table)> {
    let mut tables = Vec::new();
    if let Some(dependencies) = manifest.get("dependencies").and_then(toml::Value::as_table) {
        tables.push(("dependencies".to_string(), dependencies));
    }
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for (target, table) in targets {
            if let Some(dependencies) = table.get("dependencies").and_then(toml::Value::as_table) {
                tables.push((format!("target.{target}.dependencies"), dependencies));
            }
        }
    }
    tables
}

fn is_workspace_helper_entry(dep_name: &str, spec: &toml::Value) -> bool {
    if dep_name == TEST_HELPER_PACKAGE {
        return true;
    }
    let Some(dep_table) = spec.as_table() else {
        return false;
    };
    if dep_table.get("package").and_then(toml::Value::as_str) == Some(TEST_HELPER_PACKAGE) {
        return true;
    }
    dep_table
        .get("path")
        .and_then(toml::Value::as_str)
        .is_some_and(|path| {
            Path::new(path).file_name().and_then(|n| n.to_str()) == Some(TEST_HELPER_PACKAGE)
        })
}

fn check_dep_table(
    manifest_label: &str,
    section: &str,
    table: &toml::Table,
    workspace_helper_aliases: &HashSet<String>,
    check_helper_optional: bool,
    local_helper_aliases: &mut HashSet<String>,
) {
    for (dep_name, spec) in table {
        let dep_table = spec.as_table();
        if let Some(features) = dep_table
            .and_then(|t| t.get("features"))
            .and_then(toml::Value::as_array)
        {
            for feature in features.iter().filter_map(toml::Value::as_str) {
                assert!(
                    feature != "test-support" && feature != TEST_HELPER_PACKAGE,
                    "{manifest_label} [{section}] dependency `{dep_name}` must not enable `{feature}`"
                );
            }
        }
        if check_helper_optional {
            let package = dep_table
                .and_then(|t| t.get("package"))
                .and_then(toml::Value::as_str);
            let inherited_alias = dep_table
                .and_then(|t| t.get("workspace"))
                .and_then(toml::Value::as_bool)
                .unwrap_or(false)
                && workspace_helper_aliases.contains(dep_name);
            let is_test_helper = dep_name == TEST_HELPER_PACKAGE
                || package == Some(TEST_HELPER_PACKAGE)
                || inherited_alias
                || dep_table
                    .and_then(|t| t.get("path"))
                    .and_then(toml::Value::as_str)
                    .is_some_and(|path| {
                        Path::new(path).file_name().and_then(|n| n.to_str())
                            == Some(TEST_HELPER_PACKAGE)
                    });
            if is_test_helper {
                let optional = dep_table
                    .and_then(|t| t.get("optional"))
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                assert!(
                    optional,
                    "{manifest_label} [{section}] dependency `{dep_name}` resolves to {TEST_HELPER_PACKAGE} and must set optional = true"
                );
                local_helper_aliases.insert(dep_name.clone());
            }
        }
    }
}

fn enables_test_support_feature(item: &str, helper_aliases: &HashSet<String>) -> bool {
    if item == "test-support"
        || item.ends_with("/test-support")
        || item == TEST_HELPER_PACKAGE
        || item == format!("dep:{TEST_HELPER_PACKAGE}")
        || item.ends_with(&format!("/{TEST_HELPER_PACKAGE}"))
    {
        return true;
    }
    helper_aliases.iter().any(|alias| {
        item == alias
            || item == format!("dep:{alias}")
            || item.starts_with(&format!("{alias}/"))
            || item.starts_with(&format!("{alias}?/"))
    })
}

#[test]
fn shipped_manifests_never_enable_test_support_in_normal_dependencies_or_features() {
    let root = repo_root();
    let root_manifest = parse_manifest(&root.join("Cargo.toml"));
    let mut workspace_helper_aliases = HashSet::new();
    let mut unused_local_aliases = HashSet::new();
    if let Some(workspace_deps) = root_manifest
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        for (dep_name, spec) in workspace_deps {
            if is_workspace_helper_entry(dep_name, spec) {
                workspace_helper_aliases.insert(dep_name.clone());
            }
        }
        check_dep_table(
            "Cargo.toml",
            "workspace.dependencies",
            workspace_deps,
            &workspace_helper_aliases,
            false,
            &mut unused_local_aliases,
        );
    }

    let crates_dir = root.join("crates");
    let mut entries: Vec<_> = std::fs::read_dir(&crates_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();

    for crate_dir in entries {
        let Some(name) = crate_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == TEST_HELPER_PACKAGE {
            continue;
        }
        let manifest_path = crate_dir.join("Cargo.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let label = format!("crates/{name}/Cargo.toml");
        let manifest = parse_manifest(&manifest_path);
        let mut local_helper_aliases = HashSet::new();

        for (section, table) in normal_dependency_tables(&manifest) {
            check_dep_table(
                &label,
                &section,
                table,
                &workspace_helper_aliases,
                true,
                &mut local_helper_aliases,
            );
        }

        let features = manifest.get("features").and_then(toml::Value::as_table);
        if let Some(features) = features {
            for (feature_name, enabled) in features {
                if feature_name == "test-support" {
                    continue;
                }
                for item in enabled
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(toml::Value::as_str)
                {
                    assert!(
                        !enables_test_support_feature(item, &local_helper_aliases),
                        "{label} [features].{feature_name} must not forward `{item}`"
                    );
                }
            }
        }

        // Every optional `lpm-cli-test-support` alias must be wired with
        // `dep:<alias>` inside `[features].test-support` so Cargo does not
        // expose an implicit feature named `<alias>` to downstream crates.
        for alias in &local_helper_aliases {
            let explicit_dep = format!("dep:{alias}");
            let suppressed = features
                .and_then(|f| f.get("test-support"))
                .and_then(toml::Value::as_array)
                .is_some_and(|items| {
                    items
                        .iter()
                        .filter_map(toml::Value::as_str)
                        .any(|item| item == explicit_dep)
                });
            assert!(
                suppressed,
                "{label} [features].test-support must enable `{explicit_dep}` to suppress Cargo's implicit feature for `{alias}`"
            );
        }
    }
}
