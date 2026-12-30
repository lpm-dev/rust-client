use super::cache::{build_cache_context, is_task_cached_with_config};
use super::format::{
    TaskResult, format_cache_summary, format_duration, format_failed_task_output_header,
    format_run_failure_detail, format_workspace_member_scripts_header, print_json_summary,
};
use super::parallel::{MAX_CAPTURED_OUTPUT, truncate_output};
use super::task::{is_meta_task, run_task, run_task_captured};
use lpm_common::LpmError;
use lpm_runner::bin_path::ManagedRuntimeHint::Unknown;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[test]
fn run_failure_detail_formats_as_slim_detail_row() {
    assert_eq!(
        console::strip_ansi_codes(&format_run_failure_detail("web", "exit 1")).into_owned(),
        "  ✗ web: exit 1"
    );
}

#[test]
fn run_failure_detail_masks_active_secrets_before_terminal_sanitizing() {
    let patterns =
        lpm_common::secret_mask::PatternSet::build(&[lpm_common::secret_mask::SecretInput::value(
            "API_SECRET",
            "secret\tvalue_for_detail",
        )]);
    let _guard = lpm_common::secret_mask::register_active_patterns(patterns);
    let rendered = format_run_failure_detail(
        "web",
        "API_SECRET: invalid format, got \"secret\tvalue_for_detail\"",
    );
    let plain = console::strip_ansi_codes(&rendered).into_owned();
    assert!(
        plain.contains("[hidden:API_SECRET]"),
        "format_run_failure_detail must mask secrets before sanitizing: {plain:?}"
    );
    assert!(!plain.contains("value_for_detail"));
}

#[test]
fn failed_task_output_header_formats_as_slim_detail_row() {
    let plain = console::strip_ansi_codes(&format_failed_task_output_header("build")).into_owned();

    assert!(
        plain.starts_with("  ── build output "),
        "failed output header must keep the task name in a slim detail row: {plain:?}"
    );
}

#[test]
fn cache_summary_formats_as_slim_detail_row() {
    assert_eq!(
        console::strip_ansi_codes(&format_cache_summary(2, 3)).into_owned(),
        "  Cache: 2 hit, 3 miss"
    );
}

#[test]
fn workspace_member_header_formats_as_slim_detail_row() {
    let scripts = vec!["build".to_string(), "test".to_string()];
    assert_eq!(
        console::strip_ansi_codes(&format_workspace_member_scripts_header(
            "@app/web", &scripts
        ))
        .into_owned(),
        "  [@app/web] build, test"
    );
}

// --- transitive skip propagation ---

#[test]
fn transitive_skip_propagation() {
    // Chain: A depends on B, B depends on C. C fails.
    let mut tasks = std::collections::HashMap::new();
    tasks.insert(
        "A".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["B".into()],
            ..Default::default()
        },
    );
    tasks.insert(
        "B".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["C".into()],
            ..Default::default()
        },
    );
    tasks.insert("C".into(), lpm_runner::lpm_json::TaskConfig::default());

    let mut failed_tasks: HashSet<String> = HashSet::new();
    failed_tasks.insert("C".into());

    // B should be skipped (depends on C which failed)
    assert!(super::parallel::is_blocked_by_a_failure(
        "B",
        &tasks,
        &failed_tasks
    ));

    // After marking B as skipped, add it to failed_tasks (the fix)
    failed_tasks.insert("B".into());

    // A should now also be skipped (depends on B which is in failed_tasks)
    assert!(super::parallel::is_blocked_by_a_failure(
        "A",
        &tasks,
        &failed_tasks
    ));
}

#[test]
fn no_skip_when_deps_ok() {
    let mut tasks = std::collections::HashMap::new();
    tasks.insert(
        "A".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["B".into()],
            ..Default::default()
        },
    );
    tasks.insert("B".into(), lpm_runner::lpm_json::TaskConfig::default());

    let failed_tasks: HashSet<String> = HashSet::new();
    assert!(!super::parallel::is_blocked_by_a_failure(
        "A",
        &tasks,
        &failed_tasks
    ));
}

// Selection logic itself lives in `crate::workspace_select` and is tested there.
// This verifies the run-workspace caller uses the bare-filter migration hint
// on the empty-match branch.

#[test]
fn workspace_target_selection_no_match_path_suggests_glob_migration() {
    // A bare-name filter should receive the same migration hint used by
    // the run_workspace no-match branch.
    let hint = crate::commands::filter::format_no_match_hint(&["pkg".to_string()]);

    assert!(
        hint.is_some(),
        "no-match path must emit a hint for bare names"
    );
    let hint = hint.unwrap();
    assert!(
        hint.contains("match package names exactly"),
        "hint must explain exact matching: {hint}"
    );
    assert!(
        !hint.contains("D2"),
        "hint must not leak internal design note IDs: {hint}"
    );
    assert!(
        hint.contains("\"*pkg*\"") || hint.contains("\"*/pkg\""),
        "hint must suggest at least one glob form"
    );
}

#[test]
fn missing_external_shortcut_suggests_real_commands_and_skips_common_scripts() {
    use clap::CommandFactory as _;
    let cli_cmd = crate::cli::args::Cli::command();
    let subcommands: std::collections::HashSet<&str> = cli_cmd
        .get_subcommands()
        .filter(|s| !s.is_hide_set())
        .flat_map(|s| std::iter::once(s.get_name()).chain(s.get_all_aliases()))
        .collect();

    for npm_cmd in [
        "update", "up", "list", "view", "show", "link", "prune", "x", "adduser",
    ] {
        let suggestion = super::npm_command_suggestion(npm_cmd)
            .unwrap_or_else(|| panic!("expected suggestion for {npm_cmd}"));
        for candidate in suggestion.split("` or `") {
            let first = candidate
                .strip_prefix("lpm ")
                .unwrap_or(candidate)
                .split_whitespace()
                .next()
                .unwrap();
            assert!(
                subcommands.contains(first),
                "suggested command `{candidate}` for `{npm_cmd}` is not a real lpm subcommand"
            );
        }
    }

    assert_eq!(super::npm_command_suggestion("dist-tag"), None);
    assert_eq!(
        super::nearest_cli_subcommand("instal").as_deref(),
        Some("lpm install")
    );
    assert_eq!(
        super::nearest_cli_subcommand("tset").as_deref(),
        Some("lpm test")
    );
    assert_eq!(super::nearest_cli_subcommand("start"), None);
    assert_eq!(super::nearest_cli_subcommand("build"), None);
    assert_eq!(
        super::nearest_cli_subcommand("definitely-not-a-subcommand"),
        None
    );

    let dist = |a: &str, b: &str| {
        let a_chars: Vec<char> = a.chars().collect();
        let b_chars: Vec<char> = b.chars().collect();
        super::damerau_levenshtein_chars(&a_chars, &b_chars)
    };
    assert_eq!(dist("", "abc"), 3);
    assert_eq!(dist("abc", ""), 3);
    assert_eq!(dist("ab", "ba"), 1);
    assert_eq!(dist("tset", "test"), 1);
    assert_eq!(dist("isntall", "install"), 1);
    assert_eq!(dist("audti", "audit"), 1);
    assert_eq!(dist("install", "uninstall"), 2);
}

// --- output truncation ---

#[test]
fn truncate_output_small_passthrough() {
    let small = "hello world\n".repeat(10);
    let result = truncate_output(small.clone());
    assert_eq!(result, small);
}

#[test]
fn truncate_output_large_truncated() {
    // 11 MB of output
    let large = "x".repeat(11 * 1024 * 1024);
    let result = truncate_output(large);
    assert!(result.len() <= MAX_CAPTURED_OUTPUT + 100); // +100 for the message
    assert!(result.contains("[output truncated at 10 MiB]"));
}

#[test]
fn truncate_output_cuts_at_newline() {
    // Create string just over limit with newlines
    let mut s = String::new();
    let line = "a".repeat(1000) + "\n";
    while s.len() < MAX_CAPTURED_OUTPUT + 5000 {
        s.push_str(&line);
    }
    let result = truncate_output(s);
    assert!(result.contains("[output truncated at 10 MiB]"));
    // The truncated content (before "...") should end at a newline boundary
    let before_ellipsis = result.split("...\n").next().unwrap();
    assert!(before_ellipsis.ends_with('\n') || before_ellipsis.ends_with('a'));
}

// --- skipped tasks excluded from sequential estimate ---

#[test]
fn sequential_excludes_skipped() {
    let results = [
        TaskResult {
            name: "build".into(),
            success: true,
            exit_code: None,
            phase: None,
            duration: std::time::Duration::from_secs(5),
            cached: false,
            skipped: false,
            failure_tail: None,
            rerun_command: None,
            rerun_argv: None,
            cache_notice: super::format::TaskCacheNotice::default(),
        },
        TaskResult {
            name: "test".into(),
            success: true,
            exit_code: None,
            phase: None,
            duration: std::time::Duration::from_secs(3),
            cached: false,
            skipped: false,
            failure_tail: None,
            rerun_command: None,
            rerun_argv: None,
            cache_notice: super::format::TaskCacheNotice::default(),
        },
        TaskResult {
            name: "deploy".into(),
            success: false,
            exit_code: None,
            phase: None,
            duration: std::time::Duration::ZERO,
            cached: false,
            skipped: true,
            failure_tail: None,
            rerun_command: None,
            rerun_argv: None,
            cache_notice: super::format::TaskCacheNotice::default(),
        },
    ];

    let sequential_ms: u128 = results
        .iter()
        .filter(|r| !r.skipped)
        .map(|r| r.duration.as_millis())
        .sum();
    assert_eq!(sequential_ms, 8000);

    let ran_count = results.iter().filter(|r| !r.skipped).count();
    assert_eq!(ran_count, 2);
}

// --- Cache context ---

fn write_lpm_json_config(project_dir: &Path, config: &lpm_runner::lpm_json::LpmJsonConfig) {
    let tasks = config
        .tasks
        .iter()
        .map(|(name, task)| {
            (
                name.clone(),
                serde_json::json!({
                    "command": task.command,
                    "dependsOn": task.depends_on,
                    "cache": task.cache,
                    "outputs": task.outputs,
                    "inputs": task.inputs,
                    "env": task.env,
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    std::fs::write(
        project_dir.join("lpm.json"),
        serde_json::to_vec(&serde_json::json!({ "tasks": tasks })).unwrap(),
    )
    .unwrap();
}

#[test]
fn build_cache_context_returns_none_without_lpm_json() {
    let dir = tempfile::tempdir().unwrap();
    // No lpm.json → caching not configured
    let ctx = build_cache_context(
        dir.path(),
        "build",
        None,
        &[],
        &lpm_runner::bin_path::ManagedRuntimeHint::Absent,
        None,
    )
    .unwrap();
    assert!(ctx.is_none(), "should return None without lpm.json");
}

#[test]
fn a_task_s_keyed_reads_name_the_project_its_parsed_config_names_without_reading_lpm_json_again() {
    let home = tempfile::tempdir().unwrap();
    let _env = crate::test_env::ScopedEnv::set([
        ("LPM_HOME", home.path().as_os_str().to_owned()),
        ("LPM_FORCE_FILE_VAULT", std::ffi::OsString::from("1")),
    ]);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts":{"build":"echo hi"}}"#,
    )
    .unwrap();
    let mut config = lpm_runner::lpm_json::LpmJsonConfig {
        tasks: std::collections::HashMap::from([(
            "build".into(),
            lpm_runner::lpm_json::TaskConfig {
                cache: true,
                outputs: vec!["dist/**".into()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    write_lpm_json_config(dir.path(), &config);
    config.vault = Some("named-in-the-parsed-config".into());

    let ctx = build_cache_context(
        dir.path(),
        "build",
        None,
        &[],
        &lpm_runner::bin_path::ManagedRuntimeHint::Absent,
        Some(&config),
    )
    .unwrap()
    .expect("a cached task");

    assert_eq!(
        ctx.keyed_entries,
        lpm_vault::override_marker::Access::keyed(
            "named-in-the-parsed-config",
            "default",
            None,
            None
        )
    );
}

#[test]
fn build_cache_context_returns_none_when_cache_false() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts":{"build":"echo hi"}}"#,
    )
    .unwrap();
    let config = lpm_runner::lpm_json::LpmJsonConfig {
        tasks: {
            let mut m = std::collections::HashMap::new();
            m.insert(
                "build".into(),
                lpm_runner::lpm_json::TaskConfig {
                    cache: false,
                    outputs: vec!["dist/**".into()],
                    ..Default::default()
                },
            );
            m
        },
        ..Default::default()
    };
    write_lpm_json_config(dir.path(), &config);
    let ctx = build_cache_context(
        dir.path(),
        "build",
        None,
        &[],
        &lpm_runner::bin_path::ManagedRuntimeHint::Absent,
        Some(&config),
    )
    .unwrap();
    assert!(ctx.is_none(), "should return None when cache is false");
}

#[test]
fn build_cache_context_returns_none_when_outputs_empty() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts":{"build":"echo hi"}}"#,
    )
    .unwrap();
    let config = lpm_runner::lpm_json::LpmJsonConfig {
        tasks: {
            let mut m = std::collections::HashMap::new();
            m.insert(
                "build".into(),
                lpm_runner::lpm_json::TaskConfig {
                    cache: true,
                    outputs: vec![], // empty outputs
                    ..Default::default()
                },
            );
            m
        },
        ..Default::default()
    };
    write_lpm_json_config(dir.path(), &config);
    let ctx = build_cache_context(
        dir.path(),
        "build",
        None,
        &[],
        &lpm_runner::bin_path::ManagedRuntimeHint::Absent,
        Some(&config),
    )
    .unwrap();
    assert!(ctx.is_none(), "should return None when outputs are empty");
}

#[test]
fn build_cache_context_returns_some_when_properly_configured() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts":{"build":"echo hi"}}"#,
    )
    .unwrap();
    let config = lpm_runner::lpm_json::LpmJsonConfig {
        tasks: {
            let mut m = std::collections::HashMap::new();
            m.insert(
                "build".into(),
                lpm_runner::lpm_json::TaskConfig {
                    cache: true,
                    outputs: vec!["dist/**".into()],
                    ..Default::default()
                },
            );
            m
        },
        ..Default::default()
    };
    write_lpm_json_config(dir.path(), &config);
    let ctx = build_cache_context(
        dir.path(),
        "build",
        None,
        &[],
        &lpm_runner::bin_path::ManagedRuntimeHint::Absent,
        Some(&config),
    )
    .unwrap();
    assert!(ctx.is_some(), "should return Some for valid cache config");
    let ctx = ctx.unwrap();
    assert_eq!(ctx.command, "echo hi");
    assert_eq!(ctx.cache_key.len(), 64, "cache key should be SHA-256 hex");
}

#[test]
fn build_cache_context_changes_with_arguments_and_managed_runtime() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts":{"build":"echo hi"}}"#,
    )
    .unwrap();
    let config = lpm_runner::lpm_json::LpmJsonConfig {
        tasks: std::collections::HashMap::from([(
            "build".into(),
            lpm_runner::lpm_json::TaskConfig {
                cache: true,
                outputs: vec!["dist/**".into()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    write_lpm_json_config(dir.path(), &config);
    let node_20 = lpm_runner::bin_path::ManagedRuntimeHint::Resolved(vec![
        lpm_runner::bin_path::ManagedRuntimeBin {
            runtime: lpm_runtime::detect::RuntimeKind::Node,
            version: "20.19.0".into(),
            bin_dir: dir.path().join("node-20/bin"),
        },
    ]);
    let node_22 = lpm_runner::bin_path::ManagedRuntimeHint::Resolved(vec![
        lpm_runner::bin_path::ManagedRuntimeBin {
            runtime: lpm_runtime::detect::RuntimeKind::Node,
            version: "22.14.0".into(),
            bin_dir: dir.path().join("node-22/bin"),
        },
    ]);

    let node_20_browser = build_cache_context(
        dir.path(),
        "build",
        None,
        &["--target=browser".into()],
        &node_20,
        Some(&config),
    )
    .unwrap()
    .unwrap();
    let node_20_server = build_cache_context(
        dir.path(),
        "build",
        None,
        &["--target=server".into()],
        &node_20,
        Some(&config),
    )
    .unwrap()
    .unwrap();
    let node_22_browser = build_cache_context(
        dir.path(),
        "build",
        None,
        &["--target=browser".into()],
        &node_22,
        Some(&config),
    )
    .unwrap()
    .unwrap();

    assert_ne!(node_20_browser.cache_key, node_20_server.cache_key);
    assert_ne!(node_20_browser.cache_key, node_22_browser.cache_key);
}

#[test]
fn build_cache_context_changes_with_indirect_package_scripts() {
    let dir = tempfile::tempdir().unwrap();
    let config = lpm_runner::lpm_json::LpmJsonConfig {
        tasks: std::collections::HashMap::from([(
            "build".into(),
            lpm_runner::lpm_json::TaskConfig {
                cache: true,
                inputs: vec!["source.txt".into()],
                outputs: vec!["dist/**".into()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    write_lpm_json_config(dir.path(), &config);
    std::fs::write(dir.path().join("source.txt"), "stable").unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts":{"build":"node build.js","helper":"node helper-v1.js"}}"#,
    )
    .unwrap();
    let before = build_cache_context(
        dir.path(),
        "build",
        None,
        &[],
        &lpm_runner::bin_path::ManagedRuntimeHint::Absent,
        Some(&config),
    )
    .unwrap()
    .unwrap();

    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts":{"build":"node build.js","helper":"node helper-v2.js"}}"#,
    )
    .unwrap();
    let after = build_cache_context(
        dir.path(),
        "build",
        None,
        &[],
        &lpm_runner::bin_path::ManagedRuntimeHint::Absent,
        Some(&config),
    )
    .unwrap()
    .unwrap();

    assert_ne!(before.cache_key, after.cache_key);
}

#[test]
fn cache_key_changes_for_every_dependency_resolution_section() {
    let config = lpm_runner::lpm_json::LpmJsonConfig {
        tasks: std::collections::HashMap::from([(
            "build".into(),
            lpm_runner::lpm_json::TaskConfig {
                cache: true,
                inputs: vec!["build.js".into()],
                outputs: vec!["dist/**".into()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    let cases = [
        (
            "devDependencies",
            r#"{"devDependencies":{"compiler":"1"}}"#,
            r#"{"devDependencies":{"compiler":"2"}}"#,
        ),
        (
            "optionalDependencies",
            r#"{"optionalDependencies":{"native":"1"}}"#,
            r#"{"optionalDependencies":{"native":"2"}}"#,
        ),
        (
            "peerDependencies",
            r#"{"peerDependencies":{"runtime":"1"}}"#,
            r#"{"peerDependencies":{"runtime":"2"}}"#,
        ),
        (
            "peerDependenciesMeta",
            r#"{"peerDependenciesMeta":{"runtime":{"optional":false}}}"#,
            r#"{"peerDependenciesMeta":{"runtime":{"optional":true}}}"#,
        ),
        (
            "overrides",
            r#"{"overrides":{"transitive":"1"}}"#,
            r#"{"overrides":{"transitive":"2"}}"#,
        ),
        (
            "resolutions",
            r#"{"resolutions":{"transitive":"1"}}"#,
            r#"{"resolutions":{"transitive":"2"}}"#,
        ),
        (
            "catalogs",
            r#"{"catalogs":{"default":{"shared":"1"}}}"#,
            r#"{"catalogs":{"default":{"shared":"2"}}}"#,
        ),
        (
            "lpm.overrides",
            r#"{"lpm":{"overrides":{"transitive":"1"}}}"#,
            r#"{"lpm":{"overrides":{"transitive":"2"}}}"#,
        ),
    ];

    for (section, before, after) in cases {
        let dir = tempfile::tempdir().unwrap();
        write_lpm_json_config(dir.path(), &config);
        std::fs::write(dir.path().join("build.js"), "build").unwrap();
        let package = |contract: &str| {
            let mut package: serde_json::Value = serde_json::from_str(contract).unwrap();
            package["name"] = serde_json::json!("cache-contract");
            package["scripts"] = serde_json::json!({"build": "echo build"});
            serde_json::to_vec(&package).unwrap()
        };
        std::fs::write(dir.path().join("package.json"), package(before)).unwrap();
        let key_before =
            build_cache_context(dir.path(), "build", None, &[], &Unknown, Some(&config))
                .unwrap()
                .unwrap()
                .cache_key;

        std::fs::write(dir.path().join("package.json"), package(after)).unwrap();
        let key_after =
            build_cache_context(dir.path(), "build", None, &[], &Unknown, Some(&config))
                .unwrap()
                .unwrap()
                .cache_key;

        assert_ne!(
            key_before, key_after,
            "{section} did not affect cache identity"
        );
    }
}

// --- Format helpers ---

#[test]
fn format_duration_milliseconds() {
    assert_eq!(
        format_duration(std::time::Duration::from_millis(42)),
        "42ms"
    );
    assert_eq!(
        format_duration(std::time::Duration::from_millis(999)),
        "999ms"
    );
}

#[test]
fn format_duration_seconds() {
    assert_eq!(
        format_duration(std::time::Duration::from_millis(1500)),
        "1.5s"
    );
    assert_eq!(format_duration(std::time::Duration::from_secs(10)), "10.0s");
}

// --- Meta-task detection ---

/// Read the on-disk `package.json` `scripts` map for a fixture dir, the
/// same way `run_multi` does at runtime. Lets the tests exercise the new
/// `is_meta_task(name, tasks, pkg_scripts)` shape without re-reading inside
/// the helper itself.
fn pkg_scripts_at(dir: &Path) -> Option<HashMap<String, String>> {
    lpm_workspace::read_package_json(&dir.join("package.json"))
        .ok()
        .map(|p| p.scripts)
}

#[test]
fn meta_task_with_deps_no_command_no_script() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts": {"lint": "eslint .", "test": "vitest"}}"#,
    )
    .unwrap();

    let mut tasks = std::collections::HashMap::new();
    // "ci" has dependsOn but no command and no package.json script → meta-task
    tasks.insert(
        "ci".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["lint".into(), "test".into()],
            ..Default::default()
        },
    );

    let scripts = pkg_scripts_at(dir.path());
    assert!(is_meta_task("ci", &tasks, scripts.as_ref()));
}

#[test]
fn meta_task_false_when_has_script() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts": {"ci": "echo ci", "lint": "eslint ."}}"#,
    )
    .unwrap();

    let mut tasks = std::collections::HashMap::new();
    tasks.insert(
        "ci".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["lint".into()],
            ..Default::default()
        },
    );

    let scripts = pkg_scripts_at(dir.path());
    assert!(!is_meta_task("ci", &tasks, scripts.as_ref()));
}

#[test]
fn meta_task_false_when_has_command() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts": {"lint": "eslint ."}}"#,
    )
    .unwrap();

    let mut tasks = std::collections::HashMap::new();
    tasks.insert(
        "ci".into(),
        lpm_runner::lpm_json::TaskConfig {
            command: Some("echo all-done".into()),
            depends_on: vec!["lint".into()],
            ..Default::default()
        },
    );

    let scripts = pkg_scripts_at(dir.path());
    assert!(!is_meta_task("ci", &tasks, scripts.as_ref()));
}

#[test]
fn meta_task_false_when_no_deps() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"scripts": {}}"#).unwrap();

    let tasks = std::collections::HashMap::new();
    let scripts = pkg_scripts_at(dir.path());
    assert!(!is_meta_task("build", &tasks, scripts.as_ref()));
}

// --- is_task_cached_with_config ---

#[test]
fn is_task_cached_with_config_returns_true() {
    let config = lpm_runner::lpm_json::LpmJsonConfig {
        tasks: {
            let mut m = std::collections::HashMap::new();
            m.insert(
                "build".into(),
                lpm_runner::lpm_json::TaskConfig {
                    cache: true,
                    outputs: vec!["dist/**".into()],
                    ..Default::default()
                },
            );
            m
        },
        ..Default::default()
    };
    assert!(is_task_cached_with_config("build", Some(&config)));
}

#[test]
fn is_task_cached_with_config_false_no_outputs() {
    let config = lpm_runner::lpm_json::LpmJsonConfig {
        tasks: {
            let mut m = std::collections::HashMap::new();
            m.insert(
                "lint".into(),
                lpm_runner::lpm_json::TaskConfig {
                    cache: true,
                    outputs: vec![],
                    ..Default::default()
                },
            );
            m
        },
        ..Default::default()
    };
    assert!(!is_task_cached_with_config("lint", Some(&config)));
}

#[test]
fn is_task_cached_with_config_false_no_config() {
    assert!(!is_task_cached_with_config("build", None));
}

// --- run_task resolves lpm.json command ---

#[test]
fn run_task_uses_lpm_json_command() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"scripts": {}}"#).unwrap();

    let mut tasks = std::collections::HashMap::new();
    tasks.insert(
        "codegen".into(),
        lpm_runner::lpm_json::TaskConfig {
            command: Some("echo codegen-ran".into()),
            ..Default::default()
        },
    );

    let result = run_task(dir.path(), "codegen", &[], None, &tasks, &Unknown, None);
    assert!(result.is_ok(), "should run lpm.json command: {result:?}");
}

#[test]
fn run_task_falls_back_to_script() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts": {"build": "echo build-ran"}}"#,
    )
    .unwrap();

    let tasks = std::collections::HashMap::new();
    let result = run_task(dir.path(), "build", &[], None, &tasks, &Unknown, None);
    assert!(result.is_ok(), "should fall back to package.json script");
}

#[test]
fn run_task_errors_for_unknown() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"scripts": {}}"#).unwrap();

    let tasks = std::collections::HashMap::new();
    let result = run_task(dir.path(), "nonexistent", &[], None, &tasks, &Unknown, None);
    assert!(result.is_err());
}

// --- run_task_captured resolves lpm.json command ---

#[test]
fn run_task_captured_uses_lpm_json_command() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"scripts": {}}"#).unwrap();

    let mut tasks = std::collections::HashMap::new();
    tasks.insert(
        "codegen".into(),
        lpm_runner::lpm_json::TaskConfig {
            command: Some("echo captured-codegen".into()),
            ..Default::default()
        },
    );

    let result = run_task_captured(dir.path(), "codegen", &[], None, &tasks, &Unknown);
    assert!(result.is_ok());
    let output = result.unwrap();
    assert!(output.stdout.contains("captured-codegen"));
}

// --- JSON summary ---

#[test]
fn json_summary_format() {
    let results = vec![
        TaskResult {
            name: "lint".into(),
            success: true,
            exit_code: None,
            phase: None,
            duration: std::time::Duration::from_millis(100),
            cached: false,
            skipped: false,
            failure_tail: None,
            rerun_command: None,
            rerun_argv: None,
            cache_notice: super::format::TaskCacheNotice::default(),
        },
        TaskResult {
            name: "test".into(),
            success: false,
            exit_code: None,
            phase: None,
            duration: std::time::Duration::from_millis(200),
            cached: false,
            skipped: false,
            failure_tail: Some("assertion failed".into()),
            rerun_command: Some("lpm run test".into()),
            rerun_argv: Some(vec!["lpm".into(), "run".into(), "test".into()]),
            cache_notice: super::format::TaskCacheNotice::default(),
        },
        TaskResult {
            name: "deploy".into(),
            success: false,
            exit_code: None,
            phase: None,
            duration: std::time::Duration::ZERO,
            cached: false,
            skipped: true,
            failure_tail: None,
            rerun_command: None,
            rerun_argv: None,
            cache_notice: super::format::TaskCacheNotice::default(),
        },
    ];

    // Just verify it doesn't panic — output goes to stdout
    // which is captured by the test harness
    print_json_summary(&results, std::time::Duration::from_millis(300)).unwrap();
}

// --- dependsOn expansion: single script with deps should expand ---

#[test]
fn task_graph_expands_single_script_deps() {
    // "test" depends on "check" — requesting just "test" should include both
    let scripts: std::collections::HashMap<String, String> = [
        ("test".to_string(), "vitest".to_string()),
        ("check".to_string(), "tsc --noEmit".to_string()),
    ]
    .into();

    let mut tasks = std::collections::HashMap::new();
    tasks.insert(
        "test".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["check".into()],
            ..Default::default()
        },
    );

    let levels = lpm_runner::task_graph::task_levels(&scripts, &tasks, &["test".into()]).unwrap();

    // Should be 2 levels: [check], [test]
    assert_eq!(levels.len(), 2, "expected 2 levels, got {levels:?}");
    assert_eq!(levels[0], vec!["check"]);
    assert_eq!(levels[1], vec!["test"]);
}

#[test]
fn single_script_no_deps_single_level() {
    let scripts: std::collections::HashMap<String, String> =
        [("build".to_string(), "vite build".to_string())].into();
    let tasks = std::collections::HashMap::new();

    let levels = lpm_runner::task_graph::task_levels(&scripts, &tasks, &["build".into()]).unwrap();

    assert_eq!(levels.len(), 1);
    assert_eq!(levels[0], vec!["build"]);
}

// --- ScriptWithOutput error preserves output ---

#[test]
fn script_with_output_error_captures_stderr() {
    let err = LpmError::ScriptWithOutput {
        code: 1,
        stdout: "some stdout".into(),
        stderr: "detailed error info".into(),
    };
    assert!(err.to_string().contains("code 1"));
    if let LpmError::ScriptWithOutput { stderr, .. } = &err {
        assert_eq!(stderr, "detailed error info");
    }
}

// --- Remaining nested meta-task dependency resolution ---

#[test]
fn nested_meta_task_deps_expand_correctly() {
    // release → ci (meta-task), ci → [lint, test]
    let scripts: std::collections::HashMap<String, String> = [
        ("lint".to_string(), "eslint .".to_string()),
        ("test".to_string(), "vitest".to_string()),
    ]
    .into();

    let mut tasks = std::collections::HashMap::new();
    tasks.insert(
        "ci".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["lint".into(), "test".into()],
            ..Default::default()
        },
    );
    tasks.insert(
        "release".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["ci".into()],
            ..Default::default()
        },
    );

    let levels =
        lpm_runner::task_graph::task_levels(&scripts, &tasks, &["release".into()]).unwrap();

    // [lint, test], [ci], [release]
    assert_eq!(levels.len(), 3, "got: {levels:?}");
    assert!(levels[0].contains(&"lint".to_string()));
    assert!(levels[0].contains(&"test".to_string()));
    assert_eq!(levels[1], vec!["ci"]);
    assert_eq!(levels[2], vec!["release"]);
}

// --- Remaining sequential failure uses aggregate exit code ---

#[test]
fn sequential_failure_exit_code_is_failure_count() {
    // Verify the run_tasks_sequential path returns failure_count, not the
    // raw script exit code. We can't easily run the async function in a
    // sync test, but we can verify the exit-code logic directly.

    let results = [
        TaskResult {
            name: "lint".into(),
            success: false,
            exit_code: None,
            phase: None,
            duration: std::time::Duration::from_millis(100),
            cached: false,
            skipped: false,
            failure_tail: None,
            rerun_command: None,
            rerun_argv: None,
            cache_notice: super::format::TaskCacheNotice::default(),
        },
        TaskResult {
            name: "test".into(),
            success: false,
            exit_code: None,
            phase: None,
            duration: std::time::Duration::ZERO,
            cached: false,
            skipped: true,
            failure_tail: None,
            rerun_command: None,
            rerun_argv: None,
            cache_notice: super::format::TaskCacheNotice::default(),
        },
    ];

    let failure_count = results.iter().filter(|r| !r.success && !r.skipped).count();
    assert_eq!(failure_count, 1, "only non-skipped failures counted");

    // The function returns LpmError::ExitCode(failure_count as i32)
    let err = LpmError::ExitCode(failure_count as i32);
    if let LpmError::ExitCode(code) = err {
        assert_eq!(
            code, 1,
            "exit code should be failure count, not script exit code"
        );
    }
}

// --- Meta-task execution in sequential path ---

#[test]
fn meta_task_in_expanded_graph_is_noop() {
    // Verify that a meta-task (dependsOn, no command, no script) in a
    // task graph is detected as a meta-task and would succeed as a no-op.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"scripts": {"lint": "eslint .", "test": "vitest"}}"#,
    )
    .unwrap();

    let mut tasks = std::collections::HashMap::new();
    tasks.insert(
        "ci".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["lint".into(), "test".into()],
            ..Default::default()
        },
    );

    let scripts = pkg_scripts_at(dir.path());

    // "ci" should be detected as a meta-task
    assert!(is_meta_task("ci", &tasks, scripts.as_ref()));

    // "lint" should NOT be a meta-task (it has a script)
    assert!(!is_meta_task("lint", &tasks, scripts.as_ref()));

    // Task graph should expand ci → [lint, test], [ci]
    let pkg = lpm_workspace::read_package_json(&dir.path().join("package.json")).unwrap();
    let levels = lpm_runner::task_graph::task_levels(&pkg.scripts, &tasks, &["ci".into()]).unwrap();
    assert_eq!(levels.len(), 2);
    assert_eq!(levels[1], vec!["ci"]);
}

#[test]
fn truncate_output_preserves_unicode_at_the_byte_limit() {
    let mut output = "a".repeat(MAX_CAPTURED_OUTPUT - 1);
    output.push_str("élast");
    let result = truncate_output(output);
    assert!(result.starts_with(&"a".repeat(MAX_CAPTURED_OUTPUT - 1)));
    assert!(result.contains("output truncated"));
}

#[test]
fn parallel_scheduler_preserves_plan_order_and_propagates_transitive_skips() {
    use super::format::TaskOutputPolicy;
    use super::parallel::{TaskStart, run_tasks_parallel};

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"sched-test","version":"1.0.0","scripts":{"a":"exit 1","b":"true","c":"true","d":"true","e":"true"}}"#,
    )
    .unwrap();

    let mut tasks = std::collections::HashMap::new();
    tasks.insert(
        "c".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["a".into()],
            ..Default::default()
        },
    );
    tasks.insert(
        "d".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["c".into()],
            ..Default::default()
        },
    );
    tasks.insert(
        "e".into(),
        lpm_runner::lpm_json::TaskConfig {
            depends_on: vec!["b".into()],
            ..Default::default()
        },
    );

    let levels = vec![
        vec!["a".into(), "b".into()],
        vec!["c".into(), "e".into()],
        vec!["d".into()],
    ];
    let requested = vec!["d".into(), "e".into()];
    let scripts = pkg_scripts_at(dir.path());
    let report = run_tasks_parallel(
        dir.path(),
        None,
        &std::collections::HashMap::new(),
        &levels,
        TaskStart::WhenReady {
            requested: &requested,
        },
        &[],
        None,
        true,
        false,
        true,
        &tasks,
        None,
        TaskOutputPolicy::standalone_unreported(true),
        &Unknown,
        scripts.as_ref(),
        &std::collections::HashSet::new(),
        None,
        None,
        None,
    )
    .unwrap();

    let results = report.results();
    let names: Vec<&str> = results.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["a", "b", "c", "e", "d"]);
    assert!(!results[0].success && !results[0].skipped);
    assert!(results[1].success && !results[1].skipped);
    assert!(!results[2].success && results[2].skipped);
    assert!(results[3].success && !results[3].skipped);
    assert!(!results[4].success && results[4].skipped);
}

#[test]
fn direct_member_run_refuses_inherited_upstream_prerequisite_when_upstream_defines_task() {
    let ws = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ws.path().join("packages/lib")).unwrap();
    std::fs::create_dir_all(ws.path().join("packages/app")).unwrap();
    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("lpm.json"),
        r#"{"tasks":{"build":{"dependsOn":["^build"]}}}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("packages/lib/package.json"),
        r#"{"name":"lib","version":"1.0.0","scripts":{"build":"echo lib"}}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("packages/app/package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"lib":"workspace:*"},"scripts":{"build":"echo app"}}"#,
    )
    .unwrap();

    let err = match super::prepare_single_package_task_plan(
        &ws.path().join("packages/app"),
        &["build".into()],
    ) {
        Ok(_) => {
            panic!("direct member run must refuse when reachable upstream defines inherited ^build")
        }
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(
        msg.contains("^build") && msg.contains("--filter") && msg.contains("lib"),
        "error should name ^build, upstream 'lib', and --filter/--all: {msg}"
    );
}

#[test]
fn direct_member_run_allows_inherited_upstream_prerequisite_when_upstreams_lack_task() {
    let ws = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ws.path().join("packages/tsconfig")).unwrap();
    std::fs::create_dir_all(ws.path().join("packages/app")).unwrap();
    std::fs::write(
        ws.path().join("package.json"),
        r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("lpm.json"),
        r#"{"tasks":{"build":{"dependsOn":["^build"]}}}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("packages/tsconfig/package.json"),
        r#"{"name":"tsconfig","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("packages/app/package.json"),
        r#"{"name":"app","version":"1.0.0","devDependencies":{"tsconfig":"workspace:*"},"scripts":{"build":"echo app"}}"#,
    )
    .unwrap();

    super::prepare_single_package_task_plan(&ws.path().join("packages/app"), &["build".into()])
        .expect(
            "direct member run must succeed when no reachable upstream defines inherited ^build",
        );
}

#[test]
fn root_turbo_and_nx_fanout_scripts_strip_caret_depends_on_while_members_inherit() {
    let ws = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ws.path().join("packages/lib")).unwrap();
    std::fs::create_dir_all(ws.path().join("packages/app")).unwrap();
    std::fs::write(
        ws.path().join("package.json"),
        r#"{
            "name": "ws-root",
            "private": true,
            "workspaces": ["packages/*"],
            "scripts": {
                "build": "turbo run build",
                "typecheck": "pnpm exec turbo typecheck",
                "test": "nx run-many -t test",
                "lint": "pnpm -r lint"
            }
        }"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("lpm.json"),
        r#"{
            "tasks": {
                "build": { "dependsOn": ["^build"], "outputs": ["dist/**"], "cache": true },
                "typecheck": { "dependsOn": ["^build"], "outputs": ["tsconfig.tsbuildinfo"], "cache": true },
                "test": { "dependsOn": ["^build"], "outputs": ["coverage/**"], "cache": true },
                "lint": { "dependsOn": ["^build"], "outputs": ["lint/**"], "cache": true }
            }
        }"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("packages/lib/package.json"),
        r#"{"name":"lib","version":"1.0.0","scripts":{"build":"echo lib"}}"#,
    )
    .unwrap();
    std::fs::write(
        ws.path().join("packages/app/package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"lib":"workspace:*"},"scripts":{"build":"echo app"}}"#,
    )
    .unwrap();

    for script in ["build", "typecheck", "test", "lint"] {
        super::prepare_single_package_task_plan(ws.path(), &[script.into()])
            .unwrap_or_else(|err| panic!("root `{script}` fanout script must plan cleanly: {err}"));
    }

    let root_pkg = lpm_workspace::read_package_json(&ws.path().join("package.json")).unwrap();
    let root_cfg = super::read_effective_lpm_json_for_project(ws.path(), Some(&root_pkg))
        .unwrap()
        .expect("root lpm.json should load");
    for script in ["build", "typecheck", "test", "lint"] {
        let task = root_cfg.tasks.get(script).expect("root task present");
        assert!(
            !task.cache,
            "root fanout task `{script}` must have cache disabled"
        );
        assert!(
            task.outputs.is_empty(),
            "root fanout task `{script}` must have empty outputs"
        );
        assert!(
            task.depends_on.iter().all(|dep| !dep.starts_with('^')),
            "root fanout task `{script}` must strip ^ dependencies"
        );
    }

    // Workspace members must still inherit `^build` and caching from root `lpm.json`.
    let member_pkg =
        lpm_workspace::read_package_json(&ws.path().join("packages/app/package.json")).unwrap();
    let member_cfg = super::read_effective_lpm_json_for_project(
        &ws.path().join("packages/app"),
        Some(&member_pkg),
    )
    .unwrap()
    .expect("member should inherit root lpm.json");
    let member_build = member_cfg.tasks.get("build").expect("inherited build");
    assert!(member_build.cache);
    assert_eq!(member_build.outputs, vec!["dist/**"]);
    assert_eq!(member_build.depends_on, vec!["^build"]);
}

#[test]
fn external_workspace_orchestrator_detector_classifies_common_root_scripts() {
    use crate::commands::verify::script_delegates_to_external_workspace_orchestrator as detects;

    for fanout in [
        "turbo run build",
        "turbo build",
        "npx turbo run typecheck",
        "npx turbo@2 run build",
        "pnpm exec turbo run build",
        "pnpm -w exec turbo run build",
        "pnpm run turbo",
        "pnpm turbo build",
        "yarn turbo run build",
        "yarn run turbo",
        "NODE_ENV=production cross-env CI=true turbo run build",
        "./node_modules/.bin/turbo.cmd run build",
        r".\node_modules\.bin\turbo.cmd run build",
        r#""C:\Program Files\node_modules\.bin\turbo.cmd" run build"#,
        r#"".\node_modules\.bin\turbo.cmd" run build"#,
        "nx run-many -t build",
        "nx affected --target=test",
        "nx build app",
        "pnpm -r build",
        "pnpm --reporter silent -r build",
        "pnpm run --reporter silent -r build",
        "pnpm --filter \"./packages/*\" test",
        "corepack pnpm -r build",
        "yarn workspaces foreach -A run build",
        "npm run build --workspaces",
        "npm exec --workspaces -- node build.js",
        "npm exec build-tool --workspaces",
        "npm exec -w app -- turbo run build",
        "npm test -ws",
        "bun run --filter '*' build",
        "bun turbo run build",
        "dotenv -- turbo run build",
        "lpx turbo run build",
        "lerna run build",
        "lerna exec -- npm test",
        "echo starting && turbo run build",
    ] {
        assert!(detects(fanout), "expected fanout detection for `{fanout}`");
    }

    for non_fanout in [
        "tsc --noEmit",
        "vitest run",
        "node scripts/build.mjs",
        "turbo --version",
        "nx --version",
        "nx graph",
        "pnpm run build",
        "pnpm mocha -r ts-node/register",
        "pnpm exec node -r dotenv/config index.js",
        "pnpm vitest -r ./src",
        "pnpm run local -- --filter=smoke",
        "npm test -- -w 4",
        "npm exec build-tool -- -w 4",
        "yarn build",
        "npm run build",
    ] {
        assert!(
            !detects(non_fanout),
            "did not expect fanout detection for `{non_fanout}`"
        );
    }
}
