#[path = "../support/mod.rs"]
mod support;

#[path = "../color_policy.rs"]
mod color_policy;
#[path = "../completions.rs"]
mod completions;
#[path = "../config.rs"]
mod config;
#[path = "../coverage_audit.rs"]
mod coverage_audit;
#[path = "../coverage_audit_v2.rs"]
mod coverage_audit_v2;
#[path = "../cross_command_flows.rs"]
mod cross_command_flows;
#[path = "../dependency_skills.rs"]
mod dependency_skills;
#[path = "../doctor_config.rs"]
mod doctor_config;
#[path = "../doctor_fix.rs"]
mod doctor_fix;
#[path = "../doctor_list.rs"]
mod doctor_list;
#[path = "../doctor_modes.rs"]
mod doctor_modes;
#[path = "../doctor_node_modules.rs"]
mod doctor_node_modules;
#[path = "../doctor_sandbox_setup.rs"]
mod doctor_sandbox_setup;
#[path = "../doctor_sigstore.rs"]
mod doctor_sigstore;
#[path = "../global_dependency_skills.rs"]
mod global_dependency_skills;
#[path = "../init.rs"]
mod init;
#[path = "../json_output.rs"]
mod json_output;
#[path = "../schema.rs"]
mod schema;
#[path = "../skills.rs"]
mod skills;
#[path = "../slim_clap_errors.rs"]
mod slim_clap_errors;
#[path = "../support_helpers.rs"]
mod support_helpers;
#[path = "../tidy.rs"]
mod tidy;

mod harness_coverage {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::Path;

    const MACOS_MARKERS: [&str; 3] = [
        r#"target_os = "macos""#,
        r#"target_vendor = "apple""#,
        r#"not(target_os = "linux")"#,
    ];

    fn extract_mounted_modules(harness_src: &str) -> Vec<String> {
        let mut modules = Vec::new();
        for line in harness_src.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix(r#"#[path = "../"#)
                && let Some(stem) = rest.strip_suffix(r#".rs"]"#)
                && !stem.contains('/')
            {
                modules.push(stem.to_string());
            }
        }
        modules
    }

    fn dir_contains_macos_marker(dir: &Path) -> bool {
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if dir_contains_macos_marker(&path) {
                    return true;
                }
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs")
                && let Ok(content) = fs::read_to_string(&path)
                && MACOS_MARKERS.iter().any(|marker| content.contains(marker))
            {
                return true;
            }
        }
        false
    }

    #[test]
    fn every_workflow_test_file_is_registered_once_and_macos_tests_live_in_workflows_macos() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let tests_dir = manifest_dir.join("tests");
        let harnesses_dir = tests_dir.join("harnesses");

        let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml"))
            .expect("read tests/workflows/Cargo.toml");
        assert!(
            cargo_toml.contains("autotests = false"),
            "tests/workflows/Cargo.toml must keep autotests = false so new files cannot silently spawn separate binaries"
        );

        let mut all_test_files = BTreeSet::new();
        for entry in fs::read_dir(&tests_dir).expect("read tests/workflows/tests") {
            let path = entry.expect("dir entry").path();
            if path.is_file()
                && path.extension().and_then(|ext| ext.to_str()) == Some("rs")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                all_test_files.insert(stem.to_string());
            }
        }

        let mut owner_by_module: BTreeMap<String, String> = BTreeMap::new();
        let mut macos_modules = BTreeSet::new();
        for entry in fs::read_dir(&harnesses_dir).expect("read tests/workflows/tests/harnesses") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                continue;
            }
            let harness_name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .expect("valid UTF-8 harness name")
                .to_string();
            let expected_target_entry = format!("name = \"{harness_name}\"");
            assert!(
                cargo_toml.contains(&expected_target_entry),
                "harness {harness_name}.rs must be declared as a [[test]] in tests/workflows/Cargo.toml"
            );

            let src = fs::read_to_string(&path).expect("read harness file");
            for module in extract_mounted_modules(&src) {
                assert!(
                    all_test_files.contains(&module),
                    "harness {harness_name} mounts missing file tests/workflows/tests/{module}.rs"
                );
                if let Some(prev) = owner_by_module.insert(module.clone(), harness_name.clone()) {
                    panic!(
                        "workflow test {module}.rs is mounted in both {prev} and {harness_name}"
                    );
                }
                if harness_name == "workflows_macos" {
                    macos_modules.insert(module);
                }
            }
        }

        let missing: Vec<_> = all_test_files
            .iter()
            .filter(|stem| !owner_by_module.contains_key(*stem))
            .cloned()
            .collect();
        assert!(
            missing.is_empty(),
            "every tests/workflows/tests/*.rs file must be mounted in a harness under tests/workflows/tests/harnesses/: missing {missing:?}"
        );

        let mut macos_dirs = BTreeSet::new();
        for entry in fs::read_dir(&tests_dir).expect("read tests/workflows/tests subdirs") {
            let path = entry.expect("dir entry").path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name == "support" || name == "harnesses" || name == "snapshots" {
                continue;
            }
            if dir_contains_macos_marker(&path) {
                macos_dirs.insert(name.to_string());
            }
        }

        let mut missing_macos = Vec::new();
        for stem in &all_test_files {
            let src = fs::read_to_string(tests_dir.join(format!("{stem}.rs")))
                .expect("read workflow test file");
            let has_direct_marker = MACOS_MARKERS.iter().any(|marker| src.contains(marker));
            let loads_macos_dir = macos_dirs.iter().any(|dir| {
                src.contains(&format!("#[path = \"{dir}/")) || src.contains(&format!("mod {dir};"))
            });
            if (has_direct_marker || loads_macos_dir) && !macos_modules.contains(stem) {
                missing_macos.push(stem.clone());
            }
        }
        assert!(
            missing_macos.is_empty(),
            "workflow tests with macOS markers must be mounted in workflows_macos.rs: {missing_macos:?}"
        );
    }
}
