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

    const MACOS_PRODUCT_TESTS: [&str; 5] = [
        "sandbox_filesystem_denial",
        "sandbox_network_denial",
        "lifecycle_containment",
        "env_folder_links",
        "sessions",
    ];

    fn extract_mounted_modules(harness_name: &str, harness_src: &str) -> Vec<String> {
        let lines: Vec<&str> = harness_src.lines().collect();
        let mut modules = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix(r#"#[path = "../"#)
                && let Some(stem) = rest.strip_suffix(r#".rs"]"#)
                && !stem.contains('/')
            {
                let prev = idx
                    .checked_sub(1)
                    .and_then(|i| lines.get(i))
                    .map(|l| l.trim())
                    .unwrap_or_default();
                assert!(
                    !prev.starts_with("#[cfg"),
                    "harness {harness_name} must not gate `../{stem}.rs` with `{prev}`; put platform gating inside the test module itself"
                );
                let next = lines.get(idx + 1).map(|l| l.trim()).unwrap_or_default();
                let expected_ident = if stem == "use" { "r#use" } else { stem };
                let expected_mod = format!("mod {expected_ident};");
                assert_eq!(
                    next, expected_mod,
                    "harness {harness_name} must unconditionally declare `{expected_mod}` immediately after #[path = \"../{stem}.rs\"], found `{next}`"
                );
                modules.push(stem.to_string());
            }
        }
        modules
    }

    fn has_bare_exact_current_exe_call(src: &str) -> bool {
        if !src.contains("current_exe()") || !src.contains("\"--exact\"") {
            return false;
        }
        let lines: Vec<&str> = src.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if line.contains("\"--exact\"") {
                let compact: String = lines[idx..lines.len().min(idx + 3)]
                    .iter()
                    .flat_map(|l| l.chars())
                    .filter(|c| !c.is_whitespace())
                    .collect();
                if compact.contains("\"--exact\",\"") || compact.contains("\"--exact\").arg(\"") {
                    return true;
                }
            }
        }
        false
    }

    fn mutates_process_env(src: &str) -> bool {
        src.contains("set_var(") || src.contains("remove_var(")
    }

    #[test]
    fn bare_exact_guard_catches_multiline_and_chained_current_exe_invocations() {
        let multiline = r#"
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command.args([
                "--exact",
                "emit_large_output_for_deadline_helper",
                "--nocapture",
            ]);
        "#;
        assert!(has_bare_exact_current_exe_call(multiline));

        let chained = r#"
            std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("helper_fn");
        "#;
        assert!(has_bare_exact_current_exe_call(chained));

        let qualified = r#"
            let helper = exact_test_name("emit_large_output_for_deadline_helper");
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &helper, "--nocapture"]);
        "#;
        assert!(!has_bare_exact_current_exe_call(qualified));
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

    fn parse_declared_tests(cargo_toml: &str) -> BTreeMap<String, String> {
        let value: toml::Value =
            toml::from_str(cargo_toml).expect("parse tests/workflows/Cargo.toml");
        let mut targets = BTreeMap::new();
        let tests = value
            .get("test")
            .and_then(toml::Value::as_array)
            .expect("tests/workflows/Cargo.toml must declare [[test]] entries");
        for entry in tests {
            let name = entry
                .get("name")
                .and_then(toml::Value::as_str)
                .expect("[[test]] must have name")
                .to_string();
            let path = entry
                .get("path")
                .and_then(toml::Value::as_str)
                .expect("[[test]] must have path")
                .to_string();
            let prev = targets.insert(name.clone(), path);
            assert!(
                prev.is_none(),
                "duplicate [[test]] name `{name}` in Cargo.toml"
            );
        }
        targets
    }

    #[test]
    fn every_workflow_test_file_is_registered_once_and_macos_tests_live_in_workflows_macos() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir
            .parent()
            .and_then(Path::parent)
            .expect("tests/workflows lives two levels below repo root");
        let tests_dir = manifest_dir.join("tests");
        let harnesses_dir = tests_dir.join("harnesses");

        let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml"))
            .expect("read tests/workflows/Cargo.toml");
        assert!(
            cargo_toml.contains("autotests = false"),
            "tests/workflows/Cargo.toml must keep autotests = false so new files cannot silently spawn separate binaries"
        );
        let declared_tests = parse_declared_tests(&cargo_toml);

        for entry in fs::read_dir(&tests_dir).expect("read tests/workflows/tests subdirs") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                assert!(
                    !path.join("main.rs").exists(),
                    "tests/workflows/tests/{}/main.rs is ignored under autotests = false; use a top-level .rs file mounted in a harness",
                    path.file_name().unwrap().to_string_lossy()
                );
            }
        }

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

        for (name, rel_path) in &declared_tests {
            if let Some(file) = rel_path.strip_prefix("tests/")
                && !file.contains('/')
                && let Some(stem) = file.strip_suffix(".rs")
            {
                assert!(
                    all_test_files.contains(stem),
                    "standalone [[test]] `{name}` points to missing file tests/workflows/{rel_path}"
                );
                if let Some(prev) = owner_by_module.insert(stem.to_string(), name.clone()) {
                    panic!("workflow test {stem}.rs is registered in both {prev} and {name}");
                }
            }
        }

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
            let expected_path = format!("tests/harnesses/{harness_name}.rs");
            assert_eq!(
                declared_tests.get(&harness_name).map(String::as_str),
                Some(expected_path.as_str()),
                "harness {harness_name}.rs must be declared as a [[test]] in tests/workflows/Cargo.toml with path = \"{expected_path}\""
            );

            let src = fs::read_to_string(&path).expect("read harness file");
            for module in extract_mounted_modules(&harness_name, &src) {
                assert!(
                    all_test_files.contains(&module),
                    "harness {harness_name} mounts missing file tests/workflows/tests/{module}.rs"
                );
                let mod_src = fs::read_to_string(tests_dir.join(format!("{module}.rs")))
                    .expect("read mounted workflow test file");
                assert!(
                    !mutates_process_env(&mod_src),
                    "workflow test {module}.rs mutates process-wide env vars and must be a standalone [[test]] binary instead of sharing harness {harness_name}"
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
            "every tests/workflows/tests/*.rs file must be mounted in a harness under tests/workflows/tests/harnesses/ or declared as a standalone [[test]]: missing {missing:?}"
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
            let is_product = MACOS_PRODUCT_TESTS.contains(&stem.as_str());
            let has_direct_marker = MACOS_MARKERS.iter().any(|marker| src.contains(marker));
            let loads_macos_dir = macos_dirs.iter().any(|dir| {
                src.contains(&format!("#[path = \"{dir}/")) || src.contains(&format!("mod {dir};"))
            });
            if (is_product || has_direct_marker || loads_macos_dir) && !macos_modules.contains(stem)
            {
                missing_macos.push(stem.clone());
            }

            if owner_by_module
                .get(stem)
                .is_some_and(|owner| owner.starts_with("workflows_"))
            {
                assert!(
                    !has_bare_exact_current_exe_call(&src),
                    "{stem}.rs passes a bare string literal after `--exact` to current_exe(); qualify it via module_path!()"
                );
            }
        }
        assert!(
            missing_macos.is_empty(),
            "workflow tests with macOS markers or macOS product coverage must be mounted in workflows_macos.rs: {missing_macos:?}"
        );

        let nextest_toml =
            fs::read_to_string(repo_root.join(".config/nextest.toml")).expect("read nextest.toml");
        for line in nextest_toml.lines() {
            if let Some(rest) = line.split("binary_id(lpm-workflows::").nth(1)
                && let Some(target) = rest.split(')').next()
            {
                assert!(
                    declared_tests.contains_key(target),
                    ".config/nextest.toml references missing lpm-workflows target `{target}`"
                );
                if let Some(mod_rest) = line.split("test(/^").nth(1)
                    && let Some(module) = mod_rest.split("::/").next()
                {
                    assert_eq!(
                        owner_by_module.get(module).map(String::as_str),
                        Some(target),
                        ".config/nextest.toml pairs binary_id(lpm-workflows::{target}) with module `{module}`, which is owned by {:?}",
                        owner_by_module.get(module)
                    );
                }
            }
        }
    }
}
