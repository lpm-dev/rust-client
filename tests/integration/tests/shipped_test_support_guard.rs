//! Structural manifest guard ensuring `test-support` features and
//! `lpm-cli-test-support` never leak into normal shipped dependencies or
//! non-test Cargo features.

use std::path::{Path, PathBuf};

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

fn check_dep_table(
    manifest_label: &str,
    section: &str,
    table: &toml::Table,
    check_helper_optional: bool,
) {
    for (dep_name, spec) in table {
        let Some(dep_table) = spec.as_table() else {
            assert!(
                !check_helper_optional || dep_name != "lpm-cli-test-support",
                "{manifest_label} [{section}] must not depend on lpm-cli-test-support without optional = true"
            );
            continue;
        };
        if let Some(features) = dep_table.get("features").and_then(toml::Value::as_array) {
            for feature in features.iter().filter_map(toml::Value::as_str) {
                assert_ne!(
                    feature, "test-support",
                    "{manifest_label} [{section}] dependency `{dep_name}` must not enable `test-support`"
                );
            }
        }
        if check_helper_optional {
            let is_test_helper = dep_name == "lpm-cli-test-support"
                || dep_table.get("package").and_then(toml::Value::as_str)
                    == Some("lpm-cli-test-support");
            if is_test_helper {
                let optional = dep_table
                    .get("optional")
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                assert!(
                    optional,
                    "{manifest_label} [{section}] may depend on lpm-cli-test-support only with optional = true"
                );
            }
        }
    }
}

fn enables_test_support_feature(item: &str) -> bool {
    item == "test-support"
        || item.ends_with("/test-support")
        || item == "lpm-cli-test-support"
        || item == "dep:lpm-cli-test-support"
        || item.starts_with("lpm-cli-test-support/")
        || item.starts_with("lpm-cli-test-support?/")
}

#[test]
fn shipped_manifests_never_enable_test_support_in_normal_dependencies_or_features() {
    let root = repo_root();
    let root_manifest = parse_manifest(&root.join("Cargo.toml"));
    if let Some(workspace_deps) = root_manifest
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        check_dep_table(
            "Cargo.toml",
            "workspace.dependencies",
            workspace_deps,
            false,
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
        if name == "lpm-cli-test-support" {
            continue;
        }
        let manifest_path = crate_dir.join("Cargo.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let label = format!("crates/{name}/Cargo.toml");
        let manifest = parse_manifest(&manifest_path);

        for (section, table) in normal_dependency_tables(&manifest) {
            check_dep_table(&label, &section, table, true);
        }

        if let Some(features) = manifest.get("features").and_then(toml::Value::as_table) {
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
                        !enables_test_support_feature(item),
                        "{label} [features].{feature_name} must not forward `{item}`"
                    );
                }
            }
        }
    }
}
