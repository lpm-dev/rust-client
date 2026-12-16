use super::*;

#[test]
fn query_rejects_incompatible_count_options() {
    let project = TempProject::empty(r#"{"name":"q","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.path().join("node_modules")).unwrap();
    for args in [
        vec!["query", "--count", "--assert-none"],
        vec!["query", "--count", "--expect", "0"],
        vec!["query", "--count", "#sample"],
        vec!["query", "--count", "--format", "mermaid"],
        vec!["query", "--count", "--format", "count"],
        vec!["query", "#sample", "--assert-none", "--expect", "0"],
    ] {
        let output = lpm(&project).args(&args).output().unwrap();
        assert!(
            !output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn query_rejects_mermaid_with_json() {
    let project = TempProject::empty(r#"{"name":"q","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.path().join("node_modules")).unwrap();
    let output = lpm(&project)
        .args(["--json", "query", "#sample", "--format", "mermaid"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], false);
}

#[test]
fn query_assertion_json_is_standard_envelope_with_failed_success() {
    let project =
        TempProject::empty(r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#);
    seed_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN);
    let output = lpm(&project)
        .args(["--json", "query", "#sample", "--assert-none"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(report, @r###"
    {
      "success": false,
      "selector": "#sample",
      "count": 1,
      "undecided": 0,
      "packages": [
        {
          "name": "sample",
          "version": "1.0.0",
          "path": "node_modules/sample"
        }
      ],
      "expect": "0",
      "error_code": "expectation_failed"
    }
    "###);
}

#[test]
fn query_empty_counts_keep_the_count_schema() {
    let project = TempProject::empty(r#"{"name":"q","version":"1.0.0"}"#);
    std::fs::create_dir_all(project.path().join("node_modules")).unwrap();
    let output = lpm(&project)
        .args(["--json", "query", "--count"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], true);
    assert_eq!(report["total"], 0);
    assert_eq!(report["counts"]["eval"], 0);
}

#[test]
fn query_mermaid_honors_assert_none() {
    let project =
        TempProject::empty(r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#);
    let integrity = integrity_for(b"mermaid-sample");
    seed_v1_lpm_package(&project, "sample", "1.0.0", &integrity, SRC_CLEAN);
    write_lpm_lockfile(&project, &[("sample", "1.0.0", &integrity)]);
    let output = lpm(&project)
        .env("LPM_STORE_VERSION", "v1")
        .args(["query", "#sample", "--format", "mermaid", "--assert-none"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("graph TD"));
}

#[test]
fn query_refuses_missing_source_for_behavioral_and_disk_state_gates() {
    for selector in [":eval", ":scripts", ":built", ":not(:eval)"] {
        let project = TempProject::empty(
            r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#,
        );
        seed_locked_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN, Some("MIT"));
        std::fs::remove_dir_all(project.path().join("node_modules/sample")).unwrap();
        let output = lpm(&project)
            .args(["--json", "query", selector, "--assert-none"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{selector}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(report["error"].is_string(), "{selector}: {report}");
    }
}

#[test]
fn query_refuses_partial_source_for_behavioral_gates() {
    let project =
        TempProject::empty(r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#);
    seed_locked_pkg_with_source(&project, "sample", "1.0.0", "function {", Some("MIT"));
    let output = lpm(&project)
        .args(["--json", "query", ":eval", "--assert-none"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report["error"].is_string());
}

#[test]
fn query_refuses_invalid_script_manifest_for_script_gates() {
    let project =
        TempProject::empty(r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#);
    seed_locked_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN, Some("MIT"));
    project.write_file("node_modules/sample/package.json", "{");
    let output = lpm(&project)
        .args(["--json", "query", ":scripts", "--assert-none"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report["error"].is_string());
}

#[test]
fn query_workspace_root_children_use_standalone_root_dependencies() {
    let project =
        TempProject::empty(r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#);
    seed_locked_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN, Some("MIT"));
    let output = lpm(&project)
        .args(["--json", "query", ":workspace-root > #sample"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], true);
    assert_eq!(report["count"], 1);
    assert_eq!(report["packages"].as_array().unwrap().len(), 1);
}

#[test]
fn query_root_children_include_optional_dependencies_from_nested_directories() {
    let project = TempProject::empty(
        r#"{"name":"q","version":"1.0.0","optionalDependencies":{"sample":"1.0.0"}}"#,
    );
    seed_locked_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN, Some("MIT"));
    std::fs::create_dir_all(project.path().join("src/nested")).unwrap();
    for current in [
        project.path().to_path_buf(),
        project.path().join("src/nested"),
    ] {
        let output = lpm(&project)
            .current_dir(current)
            .args(["--json", "query", ":root > #sample"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["success"], true);
        assert_eq!(report["packages"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn query_exact_versions_accept_semver_build_metadata() {
    let project = TempProject::empty(
        r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0+build.1"}}"#,
    );
    seed_pkg_with_source(&project, "sample", "1.0.0+build.1", SRC_CLEAN);
    let output = lpm(&project)
        .args(["--json", "query", "#sample@1.0.0+build.1"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], true);
    assert_eq!(report["packages"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn query_deprecation_uses_the_configured_registry_without_lpm_disclosure() {
    let project = TempProject::empty(
        r#"{"name":"q","version":"1.0.0","dependencies":{"private-pkg":"1.0.0"}}"#,
    );
    seed_pkg_with_source(&project, "private-pkg", "1.0.0", SRC_CLEAN);
    let lpm_registry = MockRegistry::start().await;
    let private_registry = MockRegistry::start().await;
    project.write_file(".npmrc", &format!("registry={}\n", private_registry.url()));
    let metadata = serde_json::json!({"name":"private-pkg","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"private-pkg","version":"1.0.0","deprecated":"use replacement"}}});
    Mock::given(method("GET"))
        .and(path("/private-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(metadata.clone()))
        .mount(private_registry.server())
        .await;
    let mut stale = metadata;
    stale["versions"]["1.0.0"]
        .as_object_mut()
        .unwrap()
        .remove("deprecated");
    lpm_registry.with_batch_metadata(vec![stale]).await;
    let output = lpm(&project)
        .args(["--registry", &lpm_registry.url(), "--insecure"])
        .args(["query", ":deprecated", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], true, "{report}");
    assert_eq!(report["packages"].as_array().unwrap().len(), 1, "{report}");
    let requests = lpm_registry.server().received_requests().await.unwrap();
    assert!(
        !requests
            .iter()
            .any(|request| String::from_utf8_lossy(&request.body).contains("private-pkg"))
    );
}

#[test]
fn query_direct_children_include_exact_peer_targets() {
    let project = TempProject::empty(
        r#"{"name":"q","version":"1.0.0","dependencies":{"consumer":"1.0.0","peer":"1.0.0"}}"#,
    );
    let source = "registry+https://registry.npmjs.org";
    let consumer_id =
        lpm_common::PackageInstanceId::derive("consumer", "1.0.0", source, "consumer");
    let peer_id = lpm_common::PackageInstanceId::derive("peer", "1.0.0", source, "peer");
    let mut lockfile = lpm_lockfile::Lockfile::new_with_resolver("pubgrub");
    for (name, instance_id) in [("consumer", consumer_id), ("peer", peer_id)] {
        let integrity = integrity_for(name.as_bytes());
        seed_v1_lpm_package(&project, name, "1.0.0", &integrity, SRC_CLEAN);
        let mut package = lpm_lockfile::LockedPackage {
            name: name.into(),
            version: "1.0.0".into(),
            instance_id: Some(instance_id),
            source: Some(source.into()),
            integrity: Some(integrity),
            ..Default::default()
        };
        if name == "consumer" {
            package.peer_targets.insert("peer".into(), peer_id);
            package
                .peer_edges
                .push(lpm_common::PeerEdge::registry("peer", "peer", "1.0.0"));
        }
        lockfile.add_package(package);
        lockfile.root_resolutions.insert(
            name.into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: name.into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
            },
        );
    }
    lockfile.importers.insert(
        ".".into(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([
                ("consumer".into(), "1.0.0".into()),
                ("peer".into(), "1.0.0".into()),
            ]),
            ..Default::default()
        },
    );
    lockfile
        .write_all(&project.path().join("lpm.lock"))
        .unwrap();
    let output = lpm(&project)
        .env("LPM_STORE_VERSION", "v1")
        .args(["query", "#consumer > #peer", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], true, "{report}");
    assert_eq!(report["packages"].as_array().unwrap().len(), 1, "{report}");
}

#[test]
fn query_virtual_root_anchors_do_not_match_dependency_rows() {
    let project =
        TempProject::empty(r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#);
    seed_locked_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN, Some("MIT"));
    std::fs::create_dir_all(project.path().join("src/nested")).unwrap();
    let output = lpm(&project)
        .current_dir(project.path().join("src/nested"))
        .args(["query", ":workspace-root", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], true, "{report}");
    assert_eq!(report["packages"].as_array().unwrap().len(), 0);
}

#[test]
fn query_root_selection_rejects_malformed_manifest_instead_of_passing_a_gate() {
    let project =
        TempProject::empty(r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#);
    seed_locked_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN, Some("MIT"));
    project.write_file("package.json", "{");
    let output = lpm(&project)
        .args(["query", ":root > #sample", "--assert-none", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report["error"].is_string());
}

#[test]
fn query_root_selection_accepts_bom_prefixed_manifest() {
    let project = TempProject::empty(
        "\u{feff}{\"name\":\"q\",\"version\":\"1.0.0\",\"dependencies\":{\"sample\":\"1.0.0\"}}",
    );
    seed_locked_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN, Some("MIT"));
    let output = lpm(&project)
        .args(["query", ":root > #sample", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], true, "{report}");
    assert_eq!(report["packages"].as_array().unwrap().len(), 1);
}

#[test]
fn query_empty_mermaid_is_a_valid_empty_graph() {
    let project = TempProject::empty(r#"{"name":"q","version":"1.0.0"}"#);
    write_lpm_lockfile(&project, &[]);
    let output = lpm(&project)
        .args(["query", "#missing", "--format", "mermaid", "--assert-none"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("graph TD"));
}

#[test]
fn query_root_children_resolve_alias_installation_names() {
    for alias in ["my-lib", "@local/my-lib"] {
        let project = TempProject::empty(&serde_json::json!({"name":"q","version":"1.0.0","dependencies":{alias:"npm:real-lib@1.0.0"}}).to_string());
        project.write_file(
            &format!("node_modules/{alias}/package.json"),
            r#"{"name":"real-lib","version":"1.0.0","license":"MIT"}"#,
        );
        project.write_file(&format!("node_modules/{alias}/index.js"), SRC_CLEAN);
        for selector in [
            "#real-lib",
            ":root > #real-lib",
            ":workspace-root > #real-lib",
        ] {
            let output = lpm(&project)
                .args(["query", selector, "--json"])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{alias} {selector}: {}",
                String::from_utf8_lossy(&output.stdout)
            );
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["success"], true, "{alias} {selector}: {report}");
            assert_eq!(
                report["packages"].as_array().unwrap().len(),
                1,
                "{alias} {selector}: {report}"
            );
        }
    }
}

#[test]
fn query_manifest_gates_reject_missing_or_invalid_manifests() {
    for manifest in [None, Some("{"), Some("null")] {
        let project = TempProject::empty(
            r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#,
        );
        seed_locked_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN, Some("MIT"));
        if let Some(content) = manifest {
            project.write_file("node_modules/sample/package.json", content);
        } else {
            std::fs::remove_file(project.path().join("node_modules/sample/package.json")).unwrap();
        }
        for selector in [":copyleft", ":no-license", ":not(:copyleft)"] {
            let output = lpm(&project)
                .args(["query", selector, "--assert-none", "--json"])
                .output()
                .unwrap();
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                output.status.code(),
                Some(1),
                "{manifest:?} {selector}: {report}"
            );
            assert!(
                report["error"].is_string(),
                "{manifest:?} {selector}: {report}"
            );
        }
    }
}

#[test]
fn query_script_gates_reject_non_object_manifests() {
    for manifest in ["null", "[]"] {
        let project = TempProject::empty(
            r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#,
        );
        seed_locked_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN, Some("MIT"));
        project.write_file("node_modules/sample/package.json", manifest);
        let output = lpm(&project)
            .args(["query", ":scripts", "--assert-none", "--json"])
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(1), "{manifest}: {report}");
        assert!(report["error"].is_string(), "{manifest}: {report}");
    }
}

#[test]
fn query_root_gates_reject_non_object_manifests() {
    let project =
        TempProject::empty(r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#);
    seed_locked_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN, Some("MIT"));
    project.write_file("package.json", "null");
    let output = lpm(&project)
        .args(["query", ":root > #sample", "--assert-none", "--json"])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(report["error"].is_string(), "{report}");
}

#[test]
fn query_member_identity_does_not_require_the_workspace_root_manifest() {
    let project = support::workspace_projection_project();
    project.write_file("package.json", "{");
    let output = lpm(&project)
        .current_dir(project.path().join("packages/app"))
        .args(["query", "#app-only", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], true, "{report}");
    assert_eq!(report["packages"].as_array().unwrap().len(), 1, "{report}");
}

#[test]
fn query_package_relationships_do_not_require_a_project_manifest() {
    let project = TempProject::empty(r#"{"name":"q","version":"1.0.0"}"#);
    seed_pkg_with_source(&project, "parent", "1.0.0", SRC_CLEAN);
    seed_pkg_with_source(&project, "child", "1.0.0", SRC_CLEAN);
    project.write_file(
        "node_modules/parent/package.json",
        r#"{"name":"parent","version":"1.0.0","dependencies":{"child":"1.0.0"}}"#,
    );
    std::fs::remove_file(project.path().join("package.json")).unwrap();
    let output = lpm(&project)
        .args(["query", "#parent > #child", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], true, "{report}");
    assert_eq!(report["packages"].as_array().unwrap().len(), 1, "{report}");
}

fn seed_skill(project: &TempProject, package: &str, skill: &str) {
    project.write_file(
        &format!("node_modules/{package}/skills/{skill}/SKILL.md"),
        &format!("---\nname: {skill}\ndescription: Guidance for {package}.\n---\nUse it.\n"),
    );
}

#[test]
fn query_selects_packages_by_the_skills_they_ship() {
    let project = TempProject::empty(
        r#"{"name":"q","version":"1.0.0","dependencies":{"browser":"1.0.0","plain":"1.0.0"}}"#,
    );
    seed_pkg_with_source(&project, "browser", "1.0.0", SRC_CLEAN);
    seed_pkg_with_source(&project, "plain", "1.0.0", SRC_CLEAN);
    seed_skill(&project, "browser", "browser-core");
    seed_skill(&project, "browser", "browser-qa");
    project.write_file("node_modules/browser/skills/notes.md", "not a skill");
    project.write_file(
        "node_modules/plain/skills/README.md",
        "no skill directories",
    );

    let output = lpm(&project)
        .args(["--json", "query", ":skills"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(report, @r#"
    {
      "success": true,
      "selector": ":skills",
      "count": 1,
      "undecided": 0,
      "packages": [
        {
          "name": "browser",
          "version": "1.0.0",
          "path": "node_modules/browser",
          "skills": [
            "browser-core",
            "browser-qa"
          ]
        }
      ]
    }
    "#);

    lpm(&project)
        .args(["query", "#browser:skill(browser-qa)", "--assert-none"])
        .assert()
        .failure();
    lpm(&project)
        .args(["query", ":skill(missing), #plain:skills", "--assert-none"])
        .assert()
        .success();
}

#[test]
fn query_refuses_malware_selectors_because_it_fetches_no_verdicts() {
    let project =
        TempProject::empty(r#"{"name":"q","version":"1.0.0","dependencies":{"sample":"1.0.0"}}"#);
    seed_pkg_with_source(&project, "sample", "1.0.0", SRC_CLEAN);

    let output = lpm(&project)
        .args(["query", ":skills:not(:malware)"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("`:malware` needs a security verdict"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn json_query_without_a_selector_or_count_is_a_usage_error() {
    let project = TempProject::empty(r#"{"name":"q","version":"1.0.0"}"#);

    let output = lpm(&project).args(["query", "--json"]).output().unwrap();

    assert_eq!(output.status.code(), Some(2));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
    assert_eq!(envelope["kind"], "missing_required_argument", "{envelope}");
}

#[test]
fn json_query_with_an_unparseable_selector_is_a_usage_error() {
    let project = TempProject::empty(r#"{"name":"q","version":"1.0.0"}"#);

    let output = lpm(&project)
        .args(["query", "::::::nonsense", "--json"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
    assert_eq!(envelope["kind"], "value_validation", "{envelope}");
    assert!(
        envelope["error"]
            .as_str()
            .unwrap()
            .contains("Invalid selector"),
        "{envelope}"
    );
}

#[test]
fn query_expect_flag_enforces_comparators_including_on_empty_inventory() {
    let project = TempProject::empty(
        r#"{"name":"q","version":"1.0.0","dependencies":{"eval-pkg":"1.0.0","clean-pkg":"1.0.0"}}"#,
    );
    seed_pkg_with_source(&project, "eval-pkg", "1.0.0", SRC_EVAL);
    seed_pkg_with_source(&project, "clean-pkg", "1.0.0", SRC_CLEAN);

    for (flag, expr, should_pass) in [
        ("--expect", "1", true),
        ("--expect", ">0", true),
        ("--expect", "<=1", true),
        ("--expect-results", ">=1", true),
        ("--expect", "!=0", true),
        ("--expect", "0", false),
        ("--expect", ">1", false),
        ("--expect", "!=1", false),
    ] {
        let output = lpm(&project)
            .args(["query", ":eval", flag, expr])
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            should_pass,
            "{flag} {expr}: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let invalid = lpm(&project)
        .args(["query", ":eval", "--expect", "not-a-number", "--json"])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    let invalid_env: serde_json::Value = serde_json::from_slice(&invalid.stdout).unwrap();
    assert_eq!(invalid_env["error_code"], "usage", "{invalid_env}");

    let empty = TempProject::empty(r#"{"name":"empty","version":"1.0.0"}"#);
    std::fs::create_dir_all(empty.path().join("node_modules")).unwrap();
    let empty_fail = lpm(&empty)
        .args(["query", ":eval", "--expect", ">0", "--json"])
        .output()
        .unwrap();
    assert_eq!(empty_fail.status.code(), Some(1));
    let empty_env: serde_json::Value = serde_json::from_slice(&empty_fail.stdout).unwrap();
    assert_eq!(empty_env["success"], false, "{empty_env}");
    assert_eq!(empty_env["count"], 0, "{empty_env}");
    assert_eq!(empty_env["expect"], ">0", "{empty_env}");
    assert_eq!(empty_env["error_code"], "expectation_failed", "{empty_env}");
}

#[test]
fn query_format_count_emits_integer_and_standard_json_envelope() {
    let project = TempProject::empty(
        r#"{"name":"q","version":"1.0.0","dependencies":{"eval-pkg":"1.0.0","net-pkg":"1.0.0","clean-pkg":"1.0.0"}}"#,
    );
    seed_pkg_with_source(&project, "eval-pkg", "1.0.0", SRC_EVAL);
    seed_pkg_with_source(&project, "net-pkg", "1.0.0", SRC_NETWORK);
    seed_pkg_with_source(&project, "clean-pkg", "1.0.0", SRC_CLEAN);

    let human = lpm(&project)
        .args(["query", ":is(:eval, :network)", "--format", "count"])
        .output()
        .unwrap();
    assert!(human.status.success());
    assert_eq!(String::from_utf8_lossy(&human.stdout).trim(), "2");

    let json = lpm(&project)
        .args([
            "--json",
            "query",
            ":is(:eval, :network)",
            "--format",
            "count",
            "--expect",
            "==2",
        ])
        .output()
        .unwrap();
    assert!(json.status.success());
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    insta::assert_json_snapshot!(report, @r#"
    {
      "success": true,
      "selector": ":is(:eval, :network)",
      "count": 2,
      "undecided": 0,
      "expect": "2"
    }
    "#);
}

#[test]
fn human_name_query_does_not_fail_on_unrelated_package_with_broken_source() {
    let project = TempProject::empty(
        r#"{"name":"q","version":"1.0.0","dependencies":{"good-pkg":"1.0.0","broken-pkg":"1.0.0"}}"#,
    );
    seed_pkg_with_source(&project, "good-pkg", "1.0.0", SRC_CLEAN);
    seed_pkg_with_source(&project, "broken-pkg", "1.0.0", "function {");

    let output = lpm(&project).args(["query", "#good-pkg"]).output().unwrap();
    assert!(
        output.status.success(),
        "name query must not fail due to unrelated broken package\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("good-pkg@1.0.0"), "{stdout}");
}

#[test]
fn query_rejects_excessively_nested_selector_as_usage_error() {
    let project = TempProject::empty(r#"{"name":"q","version":"1.0.0"}"#);
    let deep = format!("{}:eval{}", ":not(".repeat(40), ")".repeat(40));

    let output = lpm(&project)
        .args(["query", &deep, "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error_code"], "usage", "{envelope}");
}

#[tokio::test]
async fn query_verbose_json_uses_snake_case_analysis_envelope() {
    let project =
        TempProject::empty(r#"{"name":"q","version":"1.0.0","dependencies":{"eval-pkg":"1.0.0"}}"#);
    seed_pkg_with_source(&project, "eval-pkg", "1.0.0", SRC_EVAL);
    let mock = MockRegistry::start().await;
    mock.with_osv_querybatch(vec![vec![]]).await;

    let output = lpm(&project)
        .env("LPM_OSV_URL", format!("{}/v1/querybatch", mock.url()))
        .args(["--json", "query", ":eval", "--query-verbose"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    insta::assert_json_snapshot!(report, {
        ".packages[].analysis.analyzed_at" => "<timestamp>",
        ".packages[].analysis.schema_version" => "<schema_version>",
    }, @r#"
    {
      "success": true,
      "selector": ":eval",
      "count": 1,
      "undecided": 0,
      "packages": [
        {
          "name": "eval-pkg",
          "version": "1.0.0",
          "path": "node_modules/eval-pkg",
          "analysis": {
            "schema_version": "<schema_version>",
            "analyzed_at": "<timestamp>",
            "source": {
              "filesystem": false,
              "network": false,
              "child_process": false,
              "environment_vars": false,
              "eval": true,
              "native_bindings": false,
              "crypto": false,
              "shell": false,
              "web_socket": false,
              "dynamic_require": false
            },
            "supply_chain": {
              "obfuscated": false,
              "possible_obfuscation": false,
              "high_entropy_strings": false,
              "minified": false,
              "telemetry": false,
              "url_strings": false,
              "trivial": true,
              "protestware": false
            },
            "manifest": {
              "git_dependency": false,
              "http_dependency": false,
              "wildcard_dependency": false,
              "copyleft_license": false,
              "no_license": true,
              "custom_license": false
            },
            "meta": {
              "files_scanned": 1,
              "unparsed_files": 0,
              "input_incomplete": false,
              "bytes_scanned": 45,
              "evidence": [
                {
                  "rule_id": "eval",
                  "path": "index.js",
                  "reason": "Source pattern indicates a capability; execution is not established.",
                  "file_context": "source",
                  "line": 1,
                  "column": 32,
                  "excerpt": "module.exports = function () { eval('1+1') }\n"
                }
              ],
              "tag_files": {
                "eval": {
                  "files": [
                    "index.js"
                  ],
                  "file_count": 1
                }
              },
              "eval_calls": 1
            }
          },
          "has_scripts": false,
          "is_built": false,
          "is_vulnerable": false
        }
      ]
    }
    "#);
}

#[test]
fn query_from_lockfile_evaluates_scope_attributes_and_supply_chain_without_install() {
    use base64::Engine as _;
    use lpm_lockfile::{
        ImporterSnapshot, LockedPackage, LockedProvenance, LockedRegistrySignature,
        LockedRootResolution, Lockfile, LockfileMetadata, LockfilePatch,
    };
    use std::num::NonZeroU64;

    let integrity_for = |byte: u8| {
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode([byte; 64])
        )
    };
    let prod_integrity = integrity_for(0x11);
    let prod_sha512_hex = hex::encode([0x11u8; 64]);
    let shared1_integrity = integrity_for(0x22);
    let shared2_integrity = integrity_for(0x33);

    let project = TempProject::empty(&format!(
        r#"{{
  "name": "lockfile-query-app",
  "version": "1.0.0",
  "dependencies": {{ "prod-pkg": "^2.0.0" }},
  "devDependencies": {{ "dev-tool": "1.0.0" }},
  "lpm": {{
    "trustedDependencies": {{
      "prod-pkg@2.1.0": {{ "integrity": "{prod_integrity}" }}
    }}
  }}
}}"#
    ));

    let prod_id = lpm_common::PackageInstanceId::derive(
        "prod-pkg",
        "2.1.0",
        "registry+https://registry.npmjs.org",
        "root/prod-pkg",
    );
    let dev_id = lpm_common::PackageInstanceId::derive(
        "dev-tool",
        "1.0.0",
        "git+https://github.com/acme/dev-tool.git#0123456789abcdef0123456789abcdef01234567",
        "root/dev-tool",
    );
    let shared_v1_id = lpm_common::PackageInstanceId::derive(
        "shared-lib",
        "1.0.0",
        "registry+https://registry.npmjs.org",
        "root/shared-lib-1",
    );
    let shared_v2_id = lpm_common::PackageInstanceId::derive(
        "shared-lib",
        "2.0.0",
        "registry+https://npm.internal.example",
        "root/shared-lib-2",
    );

    let mut prod_pkg = LockedPackage {
        instance_id: Some(prod_id),
        name: "prod-pkg".into(),
        version: "2.1.0".into(),
        source: Some("registry+https://registry.npmjs.org".into()),
        integrity: Some(prod_integrity.clone()),
        unpacked_size: NonZeroU64::new(2 * 1024 * 1024),
        registry_signatures: vec![LockedRegistrySignature {
            keyid: Some("SHA256:abc".into()),
            sig: Some("sig-bytes".into()),
        }],
        registry_published_at: Some("2099-01-01T00:00:00Z".into()),
        node_engine: Some(">=18.0.0".into()),
        dependencies: vec!["shared-lib@1.0.0".into()],
        ..Default::default()
    };
    prod_pkg
        .dependency_targets
        .insert("shared-lib".into(), shared_v1_id);
    prod_pkg.peer_edges.push(lpm_common::PeerEdge {
        local_name: "shared-lib-peer".into(),
        target_name: "shared-lib".into(),
        target_version: "2.0.0".into(),
        target_wrapper_id: None,
        optional: false,
    });
    prod_pkg
        .peer_targets
        .insert("shared-lib-peer".into(), shared_v2_id);

    let mut dev_pkg = LockedPackage {
        instance_id: Some(dev_id),
        name: "dev-tool".into(),
        version: "1.0.0".into(),
        source: Some(
            "git+https://github.com/acme/dev-tool.git#0123456789abcdef0123456789abcdef01234567"
                .into(),
        ),
        integrity: Some(integrity_for(0x44)),
        os: vec!["darwin".into()],
        cpu: vec!["arm64".into()],
        dependencies: vec!["shared-lib@2.0.0".into()],
        ..Default::default()
    };
    dev_pkg
        .dependency_targets
        .insert("shared-lib".into(), shared_v2_id);

    let shared_v1 = LockedPackage {
        instance_id: Some(shared_v1_id),
        name: "shared-lib".into(),
        version: "1.0.0".into(),
        source: Some("registry+https://registry.npmjs.org".into()),
        integrity: Some(shared1_integrity),
        ..Default::default()
    };
    let shared_v2 = LockedPackage {
        instance_id: Some(shared_v2_id),
        name: "shared-lib".into(),
        version: "2.0.0".into(),
        source: Some("registry+https://npm.internal.example".into()),
        integrity: Some(shared2_integrity),
        ..Default::default()
    };

    let mut importer = ImporterSnapshot::default();
    importer
        .dependencies
        .insert("prod-pkg".into(), "^2.0.0".into());
    importer
        .dev_dependencies
        .insert("dev-tool".into(), "1.0.0".into());

    let mut lockfile = Lockfile {
        metadata: LockfileMetadata {
            lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
            resolved_with: None,
            auto_isolated_peer_conflicts: false,
        },
        packages: vec![dev_pkg, prod_pkg.clone(), shared_v1, shared_v2],
        ..Default::default()
    };
    lockfile.importers.insert(".".into(), importer);
    lockfile.root_resolutions.insert(
        "prod-pkg".into(),
        LockedRootResolution {
            instance_id: Some(prod_id),
            package: "prod-pkg".into(),
            version: "2.1.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
        },
    );
    lockfile.root_resolutions.insert(
        "dev-tool".into(),
        LockedRootResolution {
            instance_id: Some(dev_id),
            package: "dev-tool".into(),
            version: "1.0.0".into(),
            source: Some(
                "git+https://github.com/acme/dev-tool.git#0123456789abcdef0123456789abcdef01234567"
                    .into(),
            ),
        },
    );
    lockfile.patches.insert(
        "prod-pkg@2.1.0".into(),
        LockfilePatch {
            path: "patches/prod-pkg@2.1.0.patch".into(),
            sha256: format!("sha256-{}", "aa".repeat(32)),
            original_integrity: prod_integrity,
        },
    );
    let prod_prov_snapshot = lpm_common::ProvenanceSnapshot {
        present: true,
        publisher: Some("github:acme/prod".into()),
        ..Default::default()
    };
    let prod_subject_name = lpm_common::npm_package_purl("prod-pkg", "2.1.0");
    let prod_bundle_sha256 = {
        use sha2::{Digest as _, Sha256};
        let mut hasher = Sha256::new();
        let hash_str = |h: &mut Sha256, v: &str| {
            h.update((v.len() as u64).to_be_bytes());
            h.update(v.as_bytes());
        };
        let hash_opt = |h: &mut Sha256, v: Option<&str>| match v {
            Some(s) => {
                h.update([1]);
                hash_str(h, s);
            }
            None => h.update([0]),
        };
        hasher.update(b"lpm-verified-provenance-v1\0");
        hasher.update([u8::from(prod_prov_snapshot.present)]);
        hash_opt(&mut hasher, prod_prov_snapshot.publisher.as_deref());
        hash_opt(&mut hasher, prod_prov_snapshot.workflow_path.as_deref());
        hash_opt(&mut hasher, prod_prov_snapshot.workflow_ref.as_deref());
        hash_opt(
            &mut hasher,
            prod_prov_snapshot.attestation_cert_sha256.as_deref(),
        );
        hash_str(&mut hasher, &prod_subject_name);
        hash_str(&mut hasher, &prod_sha512_hex);
        hasher.update(1_700_000_000u64.to_be_bytes());
        hash_str(&mut hasher, "rekor");
        hasher.update(42i64.to_be_bytes());
        format!("sha256-{}", hex::encode(hasher.finalize()))
    };
    lockfile.provenance.insert(
        prod_pkg.package_key().lockfile_id(),
        LockedProvenance {
            snapshot: prod_prov_snapshot,
            subject_name: prod_subject_name,
            subject_sha512: prod_sha512_hex,
            integrated_time_secs: 1_700_000_000,
            log_id: "rekor".into(),
            log_index: 42,
            bundle_sha256: prod_bundle_sha256,
        },
    );
    lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();

    // No node_modules/ exists at all — --from-lockfile must still succeed.
    assert!(!project.path().join("node_modules").exists());

    let run_query = |selector: &str| -> (Vec<String>, u64) {
        let output = lpm(&project)
            .args(["--json", "query", selector, "--from-lockfile"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "selector `{selector}` failed\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["success"], true, "{report}");
        let undecided = report["undecided"].as_u64().unwrap();
        let mut names: Vec<String> = report["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                format!(
                    "{}@{}",
                    p["name"].as_str().unwrap(),
                    p["version"].as_str().unwrap()
                )
            })
            .collect();
        names.sort();
        (names, undecided)
    };
    let run_names = |selector: &str| -> Vec<String> {
        let (names, undecided) = run_query(selector);
        assert_eq!(undecided, 0, "unexpected undecided for `{selector}`");
        names
    };

    assert_eq!(
        run_names(":prod"),
        vec!["prod-pkg@2.1.0", "shared-lib@1.0.0", "shared-lib@2.0.0"]
    );
    assert_eq!(run_names(":dev"), vec!["dev-tool@1.0.0"]);
    assert_eq!(
        run_names(":direct"),
        vec!["dev-tool@1.0.0", "prod-pkg@2.1.0"]
    );
    assert_eq!(
        run_names(":transitive"),
        vec!["shared-lib@1.0.0", "shared-lib@2.0.0"]
    );
    assert_eq!(run_names(":peer"), vec!["shared-lib@2.0.0"]);
    assert_eq!(
        run_names(r#"[name^="prod"]:semver("^2.0.0")"#),
        vec!["prod-pkg@2.1.0"]
    );
    assert_eq!(run_names(":type(git)"), vec!["dev-tool@1.0.0"]);
    assert_eq!(run_names(":patched"), vec!["prod-pkg@2.1.0"]);
    assert_eq!(
        run_names(r#":provenance("github:acme/*")"#),
        vec!["prod-pkg@2.1.0"]
    );
    assert_eq!(run_names(":signed"), vec!["prod-pkg@2.1.0"]);
    assert_eq!(
        run_names(":integrity"),
        vec![
            "dev-tool@1.0.0",
            "prod-pkg@2.1.0",
            "shared-lib@1.0.0",
            "shared-lib@2.0.0",
        ]
    );
    // Packages lacking unpacked-size or registry-published-at stay undecided (fail-closed).
    assert_eq!(run_query(":size(>1MB)"), (vec!["prod-pkg@2.1.0".into()], 3));
    assert_eq!(run_query(":age(<30d)"), (vec!["prod-pkg@2.1.0".into()], 3));
    assert_eq!(
        run_names(":platform(darwin):platform(arm64)"),
        vec!["dev-tool@1.0.0"]
    );
    assert_eq!(
        run_names(r#":not(:engine(node, "16"))"#),
        vec!["prod-pkg@2.1.0"]
    );
    assert_eq!(
        run_names(":multi-version"),
        vec!["shared-lib@1.0.0", "shared-lib@2.0.0"]
    );
    assert_eq!(
        run_names(":multi-source"),
        vec!["shared-lib@1.0.0", "shared-lib@2.0.0"]
    );
    assert_eq!(run_names(":trusted"), vec!["prod-pkg@2.1.0"]);

    // Human list output also works without installed files.
    let human = lpm(&project)
        .args(["query", ":patched", "--from-lockfile"])
        .output()
        .unwrap();
    assert!(
        human.status.success(),
        "human --from-lockfile failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&human.stdout),
        String::from_utf8_lossy(&human.stderr)
    );
    assert!(String::from_utf8_lossy(&human.stdout).contains("prod-pkg@2.1.0"));

    // Snapshot the --from-lockfile --json envelope.
    let snap_out = lpm(&project)
        .args(["--json", "query", ":patched:provenance", "--from-lockfile"])
        .output()
        .unwrap();
    assert!(snap_out.status.success());
    let report: serde_json::Value = serde_json::from_slice(&snap_out.stdout).unwrap();
    insta::assert_json_snapshot!(report, {
        ".packages[].instance_id" => "<instance_id>",
    }, @r###"
    {
      "success": true,
      "selector": ":patched:provenance",
      "count": 1,
      "undecided": 0,
      "packages": [
        {
          "name": "prod-pkg",
          "version": "2.1.0",
          "instance_id": "<instance_id>",
          "path": "node_modules/prod-pkg"
        }
      ]
    }
    "###);
}

#[test]
fn query_from_lockfile_rejects_disk_and_network_selectors() {
    let project = TempProject::empty(r#"{"name":"q","version":"1.0.0"}"#);
    for selector in [":eval", ":scripts", r#"[license="MIT"]"#, ":vulnerable"] {
        let output = lpm(&project)
            .args(["query", selector, "--from-lockfile"])
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "selector `{selector}` must be rejected with --from-lockfile"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--from-lockfile"),
            "expected --from-lockfile guidance for `{selector}`, got: {stderr}"
        );
    }
}

#[test]
fn query_evaluates_manifest_attributes_script_phases_domain_and_test_only_on_installed_packages() {
    let project = TempProject::empty(
        r#"{
  "name": "manifest-query-app",
  "version": "1.0.0",
  "dependencies": {
    "mit-scripted": "1.0.0",
    "test-only-eval": "1.0.0"
  }
}"#,
    );

    let mit_dir = project.path().join("node_modules/mit-scripted");
    std::fs::create_dir_all(&mit_dir).unwrap();
    std::fs::write(
        mit_dir.join("package.json"),
        r#"{
  "name": "mit-scripted",
  "version": "1.0.0",
  "license": "MIT",
  "private": true,
  "scripts": { "postinstall": "node install.js" }
}"#,
    )
    .unwrap();
    std::fs::write(
        mit_dir.join("index.js"),
        "const endpoint = 'https://api.example.test/v1'; module.exports = endpoint;\n",
    )
    .unwrap();

    let eval_dir = project.path().join("node_modules/test-only-eval");
    std::fs::create_dir_all(eval_dir.join("test")).unwrap();
    std::fs::write(
        eval_dir.join("package.json"),
        r#"{"name":"test-only-eval","version":"1.0.0","license":"Apache-2.0"}"#,
    )
    .unwrap();
    std::fs::write(eval_dir.join("index.js"), "module.exports = 42;\n").unwrap();
    std::fs::write(
        eval_dir.join("test/unit.test.js"),
        "module.exports = function () { return eval('1+1'); };\n",
    )
    .unwrap();

    // Add a rich trustedDependencies entry with the exact computed script_hash for mit-scripted.
    let script_hash = lpm_security::script_hash::compute_script_hash(&mit_dir).unwrap();
    std::fs::write(
        project.path().join("package.json"),
        format!(
            r#"{{
  "name": "manifest-query-app",
  "version": "1.0.0",
  "dependencies": {{
    "mit-scripted": "1.0.0",
    "test-only-eval": "1.0.0"
  }},
  "lpm": {{
    "trustedDependencies": {{
      "mit-scripted@1.0.0": {{ "scriptHash": "{script_hash}" }}
    }}
  }}
}}"#
        ),
    )
    .unwrap();

    let run_names = |selector: &str| -> Vec<String> {
        let output = lpm(&project)
            .args(["--json", "query", selector])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "selector `{selector}` failed\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        report["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_owned())
            .collect()
    };

    assert_eq!(run_names(r#"[license="MIT"]"#), vec!["mit-scripted"]);
    assert_eq!(run_names("[private=true]"), vec!["mit-scripted"]);
    assert_eq!(run_names(":script(postinstall)"), vec!["mit-scripted"]);
    assert_eq!(
        run_names(r#":domain("*.example.test")"#),
        vec!["mit-scripted"]
    );
    assert_eq!(run_names(":test-only(eval)"), vec!["test-only-eval"]);
    assert!(run_names(":eval").is_empty());
    assert_eq!(run_names(":trusted"), vec!["mit-scripted"]);

    // Tamper with the script body so scriptHash no longer matches -> :trusted must become false.
    std::fs::write(
        mit_dir.join("package.json"),
        r#"{
  "name": "mit-scripted",
  "version": "1.0.0",
  "license": "MIT",
  "private": true,
  "scripts": { "postinstall": "node tampered.js" }
}"#,
    )
    .unwrap();
    assert!(run_names(":trusted").is_empty());
}

#[test]
fn query_from_lockfile_refuses_node_modules_fallback_and_omits_unloaded_vulnerabilities() {
    // 1. Directory with node_modules but no lockfile must fail --from-lockfile without probing node_modules.
    let no_lockfile = TempProject::without_package_json();
    let nm_pkg = no_lockfile.path().join("node_modules/orphan");
    std::fs::create_dir_all(&nm_pkg).unwrap();
    std::fs::write(
        no_lockfile.path().join("package.json"),
        r#"{"name":"no-lock","version":"1.0.0","dependencies":{"orphan":"1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        nm_pkg.join("package.json"),
        r#"{"name":"orphan","version":"1.0.0"}"#,
    )
    .unwrap();

    let output = lpm(&no_lockfile)
        .args(["query", "--from-lockfile", "#orphan"])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "--from-lockfile must fail when no lockfile exists even if node_modules/ is present"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lockfile"),
        "expected lockfile-not-found error, got: {stderr}"
    );

    // 2. --from-lockfile --json --query-verbose must omit `is_vulnerable` rather than falsely claiming `false`.
    let project = TempProject::without_package_json();
    let integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    let instance_id = lpm_common::PackageInstanceId::derive(
        "clean-dep",
        "1.0.0",
        "registry+https://registry.npmjs.org",
        "root/clean-dep",
    );
    let mut lockfile = lpm_lockfile::Lockfile {
        metadata: lpm_lockfile::LockfileMetadata {
            lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
            resolved_with: None,
            auto_isolated_peer_conflicts: false,
        },
        packages: vec![lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: "clean-dep".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some(integrity.into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    lockfile.root_resolutions.insert(
        "clean-dep".into(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(instance_id),
            package: "clean-dep".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
        },
    );
    let mut imp = lpm_lockfile::ImporterSnapshot::default();
    imp.dependencies.insert("clean-dep".into(), "1.0.0".into());
    lockfile.importers.insert(".".into(), imp);
    lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"verbose-lock","version":"1.0.0","dependencies":{"clean-dep":"1.0.0"}}"#,
    )
    .unwrap();

    let output = lpm(&project)
        .args([
            "--json",
            "query",
            "--from-lockfile",
            "--query-verbose",
            ":prod",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "verbose --from-lockfile query failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let pkgs = report["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0]["name"], "clean-dep");
    assert!(
        pkgs[0].get("is_vulnerable").is_none(),
        "is_vulnerable must be omitted when OSV lookup did not run, got: {}",
        pkgs[0]
    );
}
