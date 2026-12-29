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
            scoped_peers: false,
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
            original_integrity: Some(prod_integrity),
            applied: Default::default(),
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
            scoped_peers: false,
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

#[test]
fn query_graph_operators_traverse_transitively_and_survive_cycles() {
    let project = TempProject::without_package_json();
    let integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    let id_a = lpm_common::PackageInstanceId::derive(
        "alpha",
        "1.0.0",
        "registry+https://registry.npmjs.org",
        "root/alpha",
    );
    let id_b = lpm_common::PackageInstanceId::derive(
        "beta",
        "1.0.0",
        "registry+https://registry.npmjs.org",
        "root/alpha/beta",
    );
    let id_c = lpm_common::PackageInstanceId::derive(
        "gamma",
        "1.0.0",
        "registry+https://registry.npmjs.org",
        "root/alpha/beta/gamma",
    );

    let mut pkg_a = lpm_lockfile::LockedPackage {
        instance_id: Some(id_a),
        name: "alpha".into(),
        version: "1.0.0".into(),
        source: Some("registry+https://registry.npmjs.org".into()),
        integrity: Some(integrity.into()),
        ..Default::default()
    };
    pkg_a.dependencies.push("beta@1.0.0".into());
    pkg_a.dependency_targets.insert("beta".into(), id_b);

    let mut pkg_b = lpm_lockfile::LockedPackage {
        instance_id: Some(id_b),
        name: "beta".into(),
        version: "1.0.0".into(),
        source: Some("registry+https://registry.npmjs.org".into()),
        integrity: Some(integrity.into()),
        ..Default::default()
    };
    pkg_b.dependencies.push("gamma@1.0.0".into());
    pkg_b.dependency_targets.insert("gamma".into(), id_c);

    // Cycle back from gamma -> beta.
    let mut pkg_c = lpm_lockfile::LockedPackage {
        instance_id: Some(id_c),
        name: "gamma".into(),
        version: "1.0.0".into(),
        source: Some("registry+https://registry.npmjs.org".into()),
        integrity: Some(integrity.into()),
        ..Default::default()
    };
    pkg_c.dependencies.push("beta@1.0.0".into());
    pkg_c.dependency_targets.insert("beta".into(), id_b);

    let mut lockfile = lpm_lockfile::Lockfile {
        metadata: lpm_lockfile::LockfileMetadata {
            lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
            resolved_with: None,
            auto_isolated_peer_conflicts: false,
            scoped_peers: false,
        },
        packages: vec![pkg_a, pkg_b, pkg_c],
        ..Default::default()
    };
    lockfile.root_resolutions.insert(
        "alpha".into(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(id_a),
            package: "alpha".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
        },
    );
    let mut imp = lpm_lockfile::ImporterSnapshot::default();
    imp.dependencies.insert("alpha".into(), "1.0.0".into());
    lockfile.importers.insert(".".into(), imp);
    lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"graph-ops","version":"1.0.0","dependencies":{"alpha":"1.0.0"}}"#,
    )
    .unwrap();

    let run_names = |selector: &str| -> Vec<String> {
        let out = lpm(&project)
            .args(["--json", "query", "--from-lockfile", selector])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "query `{selector}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let mut names: Vec<String> = report["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    };

    assert_eq!(run_names("#alpha >> #gamma"), vec!["gamma"]);
    assert_eq!(run_names(":root >> #gamma"), vec!["gamma"]);
    assert_eq!(run_names(":has(#gamma)"), vec!["beta"]);
    assert_eq!(
        run_names(":depends-on(#gamma)"),
        vec!["alpha", "beta", "gamma"]
    );
}

#[test]
fn query_explain_json_envelope_and_human_output_include_path_predicates_and_tag_files() {
    let project = TempProject::without_package_json();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"explain-demo","version":"1.0.0","dependencies":{"wrapper":"1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("package-lock.json"),
        r#"{
  "name": "explain-demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "explain-demo",
      "version": "1.0.0",
      "dependencies": { "wrapper": "1.0.0" }
    },
    "node_modules/wrapper": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/wrapper/-/wrapper-1.0.0.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
      "dependencies": { "risky": "2.0.0" }
    },
    "node_modules/risky": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/risky/-/risky-2.0.0.tgz",
      "integrity": "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
    }
  }
}"#,
    )
    .unwrap();

    let wrapper_dir = project.path().join("node_modules/wrapper");
    let risky_dir = project.path().join("node_modules/risky");
    std::fs::create_dir_all(&wrapper_dir).unwrap();
    std::fs::create_dir_all(&risky_dir).unwrap();
    std::fs::write(
        wrapper_dir.join("package.json"),
        r#"{"name":"wrapper","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(wrapper_dir.join("index.js"), "module.exports = 1;\n").unwrap();
    std::fs::write(
        risky_dir.join("package.json"),
        r#"{"name":"risky","version":"2.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        risky_dir.join("index.js"),
        "module.exports = function(x) { return eval(x); };\n",
    )
    .unwrap();

    let json_out = lpm(&project)
        .args(["--json", "query", "--explain", ":prod:eval"])
        .output()
        .unwrap();
    assert!(
        json_out.status.success(),
        "json --explain failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&json_out.stdout),
        String::from_utf8_lossy(&json_out.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    insta::assert_json_snapshot!(envelope, @r#"
    {
      "success": true,
      "selector": ":prod:eval",
      "count": 1,
      "undecided": 0,
      "packages": [
        {
          "name": "risky",
          "version": "2.0.0",
          "path": "node_modules/risky",
          "explanation": {
            "path_from_root": [
              "root",
              "wrapper@1.0.0",
              "risky@2.0.0"
            ],
            "matched_predicates": [
              ":prod",
              ":eval"
            ],
            "tag_files": {
              ":eval": {
                "files": [
                  "index.js"
                ],
                "file_count": 1
              }
            }
          }
        }
      ]
    }
    "#);

    let human_out = lpm(&project)
        .args(["query", "--explain", ":prod:eval"])
        .output()
        .unwrap();
    assert!(human_out.status.success());
    let human_stdout = String::from_utf8_lossy(&human_out.stdout);
    assert!(
        human_stdout.contains("root -> wrapper@1.0.0 -> risky@2.0.0"),
        "expected shortest path in human --explain output, got:\n{human_stdout}"
    );
    assert!(
        human_stdout.contains(":prod, :eval"),
        "expected matched predicates in human --explain output, got:\n{human_stdout}"
    );
    assert!(
        human_stdout.contains("index.js"),
        "expected file evidence in human --explain output, got:\n{human_stdout}"
    );

    // Undecided packages under --explain appear in `undecided_packages` with identity fields in JSON mode.
    let undecided_out = lpm(&project)
        .args(["--json", "query", "--explain", ":provenance"])
        .output()
        .unwrap();
    assert!(undecided_out.status.success());
    let undecided_json: serde_json::Value = serde_json::from_slice(&undecided_out.stdout).unwrap();
    insta::assert_json_snapshot!(undecided_json, @r#"
    {
      "success": true,
      "selector": ":provenance",
      "count": 0,
      "undecided": 2,
      "packages": [],
      "undecided_packages": [
        {
          "name": "risky",
          "version": "2.0.0",
          "path": "node_modules/risky",
          "reasons": [
            "lockfile metadata unavailable for ':provenance'"
          ]
        },
        {
          "name": "wrapper",
          "version": "1.0.0",
          "path": "node_modules/wrapper",
          "reasons": [
            "lockfile metadata unavailable for ':provenance'"
          ]
        }
      ]
    }
    "#);
}

#[test]
fn query_against_file_and_git_ref_detects_added_and_changed_packages_and_rejects_flag_refs() {
    let project = TempProject::without_package_json();
    let int_v1_owned = integrity_for(b"baseline-v1");
    let int_v2_owned = integrity_for(b"tampered-v2");
    let int_bumped_v2_owned = integrity_for(b"bumped-v2");
    let int_v1 = int_v1_owned.as_str();
    let int_v2 = int_v2_owned.as_str();
    let int_bumped_v2 = int_bumped_v2_owned.as_str();
    let source = "registry+https://registry.npmjs.org";

    let make_lockfile =
        |mut packages: Vec<lpm_lockfile::LockedPackage>,
         roots: Vec<(&str, lpm_common::PackageInstanceId, &str)>| {
            packages.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
            let mut lf = lpm_lockfile::Lockfile {
                metadata: lpm_lockfile::LockfileMetadata {
                    lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
                    resolved_with: None,
                    auto_isolated_peer_conflicts: false,
                    scoped_peers: false,
                },
                packages,
                ..Default::default()
            };
            let mut imp = lpm_lockfile::ImporterSnapshot::default();
            for (name, id, version) in roots {
                lf.root_resolutions.insert(
                    name.into(),
                    lpm_lockfile::LockedRootResolution {
                        instance_id: Some(id),
                        package: name.into(),
                        version: version.into(),
                        source: Some(source.into()),
                    },
                );
                imp.dependencies.insert(name.into(), version.into());
            }
            lf.importers.insert(".".into(), imp);
            lf
        };

    let stable_id = lpm_common::PackageInstanceId::derive("stable", "1.0.0", source, "root/stable");
    let bumped_v1_id =
        lpm_common::PackageInstanceId::derive("bumped", "1.0.0", source, "root/bumped");
    let bumped_v2_id =
        lpm_common::PackageInstanceId::derive("bumped", "2.0.0", source, "root/bumped");
    let tampered_id =
        lpm_common::PackageInstanceId::derive("tampered", "1.0.0", source, "root/tampered");
    let added_id =
        lpm_common::PackageInstanceId::derive("brand-new", "1.0.0", source, "root/brand-new");

    let baseline_lf = make_lockfile(
        vec![
            lpm_lockfile::LockedPackage {
                instance_id: Some(stable_id),
                name: "stable".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                integrity: Some(int_v1.into()),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(bumped_v1_id),
                name: "bumped".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                integrity: Some(int_v1.into()),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(tampered_id),
                name: "tampered".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                integrity: Some(int_v1.into()),
                ..Default::default()
            },
        ],
        vec![
            ("stable", stable_id, "1.0.0"),
            ("bumped", bumped_v1_id, "1.0.0"),
            ("tampered", tampered_id, "1.0.0"),
        ],
    );

    let current_lf = make_lockfile(
        vec![
            lpm_lockfile::LockedPackage {
                instance_id: Some(stable_id),
                name: "stable".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                integrity: Some(int_v1.into()),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(bumped_v2_id),
                name: "bumped".into(),
                version: "2.0.0".into(),
                source: Some(source.into()),
                integrity: Some(int_bumped_v2.into()),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(tampered_id),
                name: "tampered".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                integrity: Some(int_v2.into()),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(added_id),
                name: "brand-new".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                integrity: Some(int_v1.into()),
                ..Default::default()
            },
        ],
        vec![
            ("stable", stable_id, "1.0.0"),
            ("bumped", bumped_v2_id, "2.0.0"),
            ("tampered", tampered_id, "1.0.0"),
            ("brand-new", added_id, "1.0.0"),
        ],
    );

    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"diff-demo","version":"1.0.0"}"#,
    )
    .unwrap();

    // Commit baseline lpm.lock in a temporary git repository.
    baseline_lf
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();
    baseline_lf
        .write_to_file(&project.path().join("baseline.lock"))
        .unwrap();

    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .current_dir(project.path())
            .env("GIT_AUTHOR_NAME", "LPM Test")
            .env("GIT_AUTHOR_EMAIL", "test@lpm.dev")
            .env("GIT_COMMITTER_NAME", "LPM Test")
            .env("GIT_COMMITTER_EMAIL", "test@lpm.dev")
            .args(args)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&status.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["add", "lpm.lock", "package.json"]);
    git(&["commit", "-q", "-m", "baseline"]);

    // Overwrite lpm.lock with the updated lockfile.
    current_lf
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();

    let run_diff_names = |selector: &str, against: &str| -> Vec<String> {
        let out = lpm(&project)
            .args([
                "--json",
                "query",
                "--from-lockfile",
                "--against",
                against,
                selector,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "query `{selector}` --against `{against}` failed\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let mut names: Vec<String> = report["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    };

    // Both explicit file path and git ref (`HEAD`) produce identical semantic diffs.
    for against in ["baseline.lock", "HEAD"] {
        assert_eq!(run_diff_names(":added", against), vec!["brand-new"]);
        assert_eq!(
            run_diff_names(":changed", against),
            vec!["bumped", "tampered"]
        );
        assert_eq!(run_diff_names(":changed(version)", against), vec!["bumped"]);
        assert_eq!(
            run_diff_names(":changed(integrity)", against),
            vec!["tampered"]
        );
    }

    // Missing --against must fail with a clear error.
    let missing_flag = lpm(&project)
        .args(["query", "--from-lockfile", ":added"])
        .output()
        .unwrap();
    assert!(!missing_flag.status.success());
    assert!(String::from_utf8_lossy(&missing_flag.stderr).contains("--against"));

    // Leading-dash git refs must be rejected before invoking git.
    let bad_ref = lpm(&project)
        .args(["query", "--from-lockfile", "--against=-malicious", ":added"])
        .output()
        .unwrap();
    assert!(!bad_ref.status.success());
    assert!(String::from_utf8_lossy(&bad_ref.stderr).contains("invalid `--against`"));
}

#[test]
fn query_inventory_selectors_classify_overridden_missing_and_platform_skipped_packages() {
    let project = TempProject::without_package_json();
    let source = "registry+https://registry.npmjs.org";
    let integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    let present_id =
        lpm_common::PackageInstanceId::derive("present", "2.0.0", source, "root/present");
    let missing_id =
        lpm_common::PackageInstanceId::derive("absent-pkg", "1.0.0", source, "root/absent-pkg");
    let skipped_id =
        lpm_common::PackageInstanceId::derive("other-os-pkg", "1.0.0", source, "root/other-os-pkg");

    let mut lockfile = lpm_lockfile::Lockfile {
        metadata: lpm_lockfile::LockfileMetadata {
            lockfile_version: lpm_lockfile::LOCKFILE_VERSION,
            resolved_with: None,
            auto_isolated_peer_conflicts: false,
            scoped_peers: false,
        },
        packages: vec![
            lpm_lockfile::LockedPackage {
                instance_id: Some(missing_id),
                name: "absent-pkg".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                integrity: Some(integrity.into()),
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(skipped_id),
                name: "other-os-pkg".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                integrity: Some(integrity.into()),
                optional: true,
                os: vec!["nonexistent-os-xyz".into()],
                ..Default::default()
            },
            lpm_lockfile::LockedPackage {
                instance_id: Some(present_id),
                name: "present".into(),
                version: "2.0.0".into(),
                source: Some(source.into()),
                integrity: Some(integrity.into()),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    for (name, id, ver) in [
        ("present", present_id, "2.0.0"),
        ("absent-pkg", missing_id, "1.0.0"),
        ("other-os-pkg", skipped_id, "1.0.0"),
    ] {
        lockfile.root_resolutions.insert(
            name.into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(id),
                package: name.into(),
                version: ver.into(),
                source: Some(source.into()),
            },
        );
    }
    let mut imp = lpm_lockfile::ImporterSnapshot::default();
    imp.dependencies.insert("present".into(), "^1.0.0".into());
    imp.dependencies.insert("absent-pkg".into(), "1.0.0".into());
    imp.optional_dependencies
        .insert("other-os-pkg".into(), "1.0.0".into());
    imp.lpm_overrides.insert("present".into(), "2.0.0".into());
    lockfile.importers.insert(".".into(), imp);
    lockfile
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"inv-demo","version":"1.0.0","dependencies":{"present":"^1.0.0","absent-pkg":"1.0.0"},"optionalDependencies":{"other-os-pkg":"1.0.0"},"lpm":{"overrides":{"present":"2.0.0"}}}"#,
    )
    .unwrap();

    // Install only `present` on disk so `absent-pkg` is missing and `other-os-pkg` is platform-skipped.
    let present_dir = project.path().join("node_modules/present");
    std::fs::create_dir_all(&present_dir).unwrap();
    std::fs::write(
        present_dir.join("package.json"),
        r#"{"name":"present","version":"2.0.0"}"#,
    )
    .unwrap();

    let run_names = |args: &[&str]| -> Vec<String> {
        let out = lpm(&project).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "args {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let mut names: Vec<String> = report["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    };

    assert_eq!(
        run_names(&["--json", "query", "--from-lockfile", ":overridden"]),
        vec!["present"]
    );
    assert_eq!(
        run_names(&["--json", "query", ":missing"]),
        vec!["absent-pkg"]
    );
    assert_eq!(
        run_names(&["--json", "query", ":platform-skipped"]),
        vec!["other-os-pkg"]
    );

    // `--from-lockfile` must reject `:missing` and `:platform-skipped`.
    for selector in [":missing", ":platform-skipped"] {
        let rejected = lpm(&project)
            .args(["query", "--from-lockfile", selector])
            .output()
            .unwrap();
        assert!(
            !rejected.status.success(),
            "`{selector}` must be rejected with --from-lockfile"
        );
    }
}

#[test]
fn query_mermaid_renders_dependency_graph_for_npm_lockfile_projects() {
    let project = TempProject::without_package_json();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"npm-mermaid","version":"1.0.0","dependencies":{"mid":"1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("package-lock.json"),
        r#"{
  "name": "npm-mermaid",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "npm-mermaid",
      "version": "1.0.0",
      "dependencies": { "mid": "1.0.0" }
    },
    "node_modules/mid": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/mid/-/mid-1.0.0.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
      "dependencies": { "leaf": "2.0.0" }
    },
    "node_modules/leaf": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/leaf/-/leaf-2.0.0.tgz",
      "integrity": "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
    }
  }
}"#,
    )
    .unwrap();

    let out = lpm(&project)
        .args(["query", "--from-lockfile", "#mid", "--format", "mermaid"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "npm mermaid query failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("graph TD\n"), "got:\n{stdout}");
    assert!(stdout.contains("mid@1.0.0"), "got:\n{stdout}");
    assert!(stdout.contains("leaf@2.0.0"), "got:\n{stdout}");
    assert!(
        stdout.contains("-->"),
        "expected dependency edge, got:\n{stdout}"
    );
}

#[test]
fn query_against_workspace_root_union_lockfile_matches_itself_without_false_additions() {
    let project = TempProject::without_package_json();
    let source = "registry+https://registry.npmjs.org";
    let int_root = integrity_for(b"ws-root-dep");
    let int_root_tampered = integrity_for(b"ws-root-dep-tampered");
    let int_member = integrity_for(b"ws-member-dep");
    let root_id =
        lpm_common::PackageInstanceId::derive("root-tool", "1.0.0", source, "root/root-tool");
    let member_id =
        lpm_common::PackageInstanceId::derive("member-lib", "1.0.0", source, "app/member-lib");

    let build_union = |root_integrity: &str| {
        let mut root_standalone = lpm_lockfile::Lockfile::default();
        root_standalone.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        root_standalone.packages.push(lpm_lockfile::LockedPackage {
            instance_id: Some(root_id),
            name: "root-tool".into(),
            version: "1.0.0".into(),
            source: Some(source.into()),
            integrity: Some(root_integrity.into()),
            ..Default::default()
        });
        root_standalone.root_resolutions.insert(
            "root-tool".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(root_id),
                package: "root-tool".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
            },
        );
        let mut root_snap = lpm_lockfile::ImporterSnapshot::default();
        root_snap
            .dependencies
            .insert("root-tool".into(), "1.0.0".into());
        root_standalone.importers.insert(".".into(), root_snap);

        let mut member_standalone = lpm_lockfile::Lockfile::default();
        member_standalone.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        member_standalone
            .packages
            .push(lpm_lockfile::LockedPackage {
                instance_id: Some(member_id),
                name: "member-lib".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
                integrity: Some(int_member.clone()),
                ..Default::default()
            });
        member_standalone.root_resolutions.insert(
            "member-lib".into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(member_id),
                package: "member-lib".into(),
                version: "1.0.0".into(),
                source: Some(source.into()),
            },
        );
        let mut member_snap = lpm_lockfile::ImporterSnapshot::default();
        member_snap
            .dependencies
            .insert("member-lib".into(), "1.0.0".into());
        member_standalone.importers.insert(".".into(), member_snap);

        let mut union = lpm_lockfile::Lockfile::default();
        union.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
        union.absorb_importer(".", root_standalone).unwrap();
        union
            .absorb_importer("packages/app", member_standalone)
            .unwrap();
        union
    };

    let current = build_union(&int_root);
    let tampered = build_union(&int_root_tampered);
    current
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();
    current
        .write_to_file(&project.path().join("baseline.lock"))
        .unwrap();
    tampered
        .write_to_file(&project.path().join("tampered.lock"))
        .unwrap();
    std::fs::create_dir_all(project.path().join("packages/app")).unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"ws-root","private":true,"workspaces":["packages/*"],"dependencies":{"root-tool":"1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("packages/app/package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"member-lib":"1.0.0"}}"#,
    )
    .unwrap();

    for selector in [":added", ":changed", ":changed(integrity)"] {
        let out = lpm(&project)
            .args([
                "--json",
                "query",
                "--from-lockfile",
                "--against",
                "baseline.lock",
                selector,
                "--expect",
                "0",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "workspace-root self-diff `{selector}` failed\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Integrity change on root-tool must be detected against tampered baseline.
    let changed_out = lpm(&project)
        .args([
            "--json",
            "query",
            "--from-lockfile",
            "--against",
            "tampered.lock",
            ":changed(integrity)",
        ])
        .output()
        .unwrap();
    assert!(
        changed_out.status.success(),
        "workspace-root changed(integrity) failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&changed_out.stdout),
        String::from_utf8_lossy(&changed_out.stderr)
    );
    let changed_json: serde_json::Value = serde_json::from_slice(&changed_out.stdout).unwrap();
    let changed_names: Vec<&str> = changed_json["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(changed_names, vec!["root-tool"]);
}

#[test]
fn query_npm_missing_matches_required_absent_packages_and_tolerates_missing_or_scripts_union() {
    let project = TempProject::without_package_json();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"npm-missing","version":"1.0.0","dependencies":{"present":"1.0.0","required-gone":"1.0.0"},"optionalDependencies":{"opt-gone":"1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("package-lock.json"),
        r#"{
  "name": "npm-missing",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "npm-missing",
      "version": "1.0.0",
      "dependencies": { "present": "1.0.0", "required-gone": "1.0.0" },
      "optionalDependencies": { "opt-gone": "1.0.0" }
    },
    "node_modules/present": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/present/-/present-1.0.0.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
    },
    "node_modules/required-gone": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/required-gone/-/required-gone-1.0.0.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
    },
    "node_modules/opt-gone": {
      "version": "1.0.0",
      "optional": true,
      "resolved": "https://registry.npmjs.org/opt-gone/-/opt-gone-1.0.0.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
    }
  }
}"#,
    )
    .unwrap();

    // Only install `present` (with a postinstall script); leave `required-gone` and `opt-gone` absent.
    // Record npm's hidden lockfile with `present` and `required-gone` (omitting `opt-gone`, as npm
    // does for platform-excluded optional dependencies) so `opt-gone` is `NotInstalled` while
    // `required-gone` is `LocalMissing`.
    let present_dir = project.path().join("node_modules/present");
    std::fs::create_dir_all(&present_dir).unwrap();
    std::fs::write(
        present_dir.join("package.json"),
        r#"{"name":"present","version":"1.0.0","scripts":{"postinstall":"echo hi"}}"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("node_modules/.package-lock.json"),
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/present": { "version": "1.0.0" },
    "node_modules/required-gone": { "version": "1.0.0" }
  }
}"#,
    )
    .unwrap();

    let missing_out = lpm(&project)
        .args(["--json", "query", ":missing"])
        .output()
        .unwrap();
    assert!(
        missing_out.status.success(),
        "npm `:missing` query failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&missing_out.stdout),
        String::from_utf8_lossy(&missing_out.stderr)
    );
    let missing_json: serde_json::Value = serde_json::from_slice(&missing_out.stdout).unwrap();
    let names: Vec<&str> = missing_json["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["required-gone"]);

    // Union `:missing,:scripts` must succeed without aborting when opening absent package directories.
    let union_out = lpm(&project)
        .args(["--json", "query", ":missing,:scripts"])
        .output()
        .unwrap();
    assert!(
        union_out.status.success(),
        "`:missing,:scripts` failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&union_out.stdout),
        String::from_utf8_lossy(&union_out.stderr)
    );
    let union_json: serde_json::Value = serde_json::from_slice(&union_out.stdout).unwrap();
    let mut union_names: Vec<&str> = union_json["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    union_names.sort();
    assert_eq!(union_names, vec!["present", "required-gone"]);
}

#[test]
fn query_workspace_member_self_diff_preserves_distinct_same_coordinate_root_instances() {
    let project = TempProject::without_package_json();
    let source = "registry+https://registry.npmjs.org";
    let int_shared = integrity_for(b"shared-pkg");
    let int_peer_a = integrity_for(b"peer-17");
    let int_peer_b = integrity_for(b"peer-18");

    let peer_17_id = lpm_common::PackageInstanceId::derive("peer", "17.0.0", source, "peer-17");
    let peer_18_id = lpm_common::PackageInstanceId::derive("peer", "18.0.0", source, "peer-18");
    let member_shared_id =
        lpm_common::PackageInstanceId::derive("shared", "1.0.0", source, "shared-with-17");
    let root_shared_id =
        lpm_common::PackageInstanceId::derive("shared", "1.0.0", source, "shared-with-18");

    // Workspace root has shared@1.0.0 with peer@18.0.0.
    let mut root_standalone = lpm_lockfile::Lockfile::default();
    root_standalone.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
    let mut root_shared = lpm_lockfile::LockedPackage {
        instance_id: Some(root_shared_id),
        name: "shared".into(),
        version: "1.0.0".into(),
        source: Some(source.into()),
        integrity: Some(int_shared.clone()),
        ..Default::default()
    };
    root_shared
        .dependency_targets
        .insert("peer".into(), peer_18_id);
    root_shared.dependencies.push("peer@18.0.0".into());
    let peer_18 = lpm_lockfile::LockedPackage {
        instance_id: Some(peer_18_id),
        name: "peer".into(),
        version: "18.0.0".into(),
        source: Some(source.into()),
        integrity: Some(int_peer_b),
        ..Default::default()
    };
    root_standalone.packages = vec![peer_18, root_shared];
    root_standalone.root_resolutions.insert(
        "shared".into(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(root_shared_id),
            package: "shared".into(),
            version: "1.0.0".into(),
            source: Some(source.into()),
        },
    );
    let mut root_snap = lpm_lockfile::ImporterSnapshot::default();
    root_snap
        .dependencies
        .insert("shared".into(), "1.0.0".into());
    root_standalone.importers.insert(".".into(), root_snap);

    // Workspace member has shared@1.0.0 with peer@17.0.0 and declares an override for `shared`.
    let mut member_standalone = lpm_lockfile::Lockfile::default();
    member_standalone.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
    let mut member_shared = lpm_lockfile::LockedPackage {
        instance_id: Some(member_shared_id),
        name: "shared".into(),
        version: "1.0.0".into(),
        source: Some(source.into()),
        integrity: Some(int_shared),
        ..Default::default()
    };
    member_shared
        .dependency_targets
        .insert("peer".into(), peer_17_id);
    member_shared.dependencies.push("peer@17.0.0".into());
    let peer_17 = lpm_lockfile::LockedPackage {
        instance_id: Some(peer_17_id),
        name: "peer".into(),
        version: "17.0.0".into(),
        source: Some(source.into()),
        integrity: Some(int_peer_a),
        ..Default::default()
    };
    member_standalone.packages = vec![peer_17, member_shared];
    member_standalone.root_resolutions.insert(
        "shared".into(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(member_shared_id),
            package: "shared".into(),
            version: "1.0.0".into(),
            source: Some(source.into()),
        },
    );
    let mut member_snap = lpm_lockfile::ImporterSnapshot::default();
    member_snap
        .dependencies
        .insert("shared".into(), "1.0.0".into());
    member_snap
        .overrides
        .insert("shared".into(), "1.0.0".into());
    member_standalone.importers.insert(".".into(), member_snap);

    let mut union = lpm_lockfile::Lockfile::default();
    union.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
    union.absorb_importer(".", root_standalone).unwrap();
    union
        .absorb_importer("packages/app", member_standalone)
        .unwrap();
    union
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();
    union
        .write_to_file(&project.path().join("baseline.lock"))
        .unwrap();

    let member_dir = project.path().join("packages/app");
    std::fs::create_dir_all(&member_dir).unwrap();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"ws-root","private":true,"workspaces":["packages/*"],"dependencies":{"shared":"1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        member_dir.join("package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"shared":"1.0.0"},"overrides":{"shared":"1.0.0"}}"#,
    )
    .unwrap();

    // Self-diff from the member directory with `:workspace-root >> :changed(dependencies)`
    // must report zero changes because the baseline retains both distinct instance IDs.
    let diff_out = lpm(&project)
        .current_dir(&member_dir)
        .args([
            "--json",
            "query",
            "--from-lockfile",
            "--against",
            "../../baseline.lock",
            ":workspace-root >> :changed(dependencies)",
            "--expect",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        diff_out.status.success(),
        "workspace-member self-diff failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&diff_out.stdout),
        String::from_utf8_lossy(&diff_out.stderr)
    );

    // Workspace-root-only `shared` instance must use the root's override policy (none),
    // NOT the member's `overrides: { "shared": "1.0.0" }`.
    let override_out = lpm(&project)
        .current_dir(&member_dir)
        .args([
            "--json",
            "query",
            "--from-lockfile",
            ":workspace-root > :overridden",
            "--expect",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        override_out.status.success(),
        "workspace-root `:overridden` leaked member override policy\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&override_out.stdout),
        String::from_utf8_lossy(&override_out.stderr)
    );
}

#[test]
fn query_empty_inventory_rejects_malformed_baseline_and_unused_against_flag() {
    let project = TempProject::without_package_json();
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"empty-app","version":"1.0.0"}"#,
    )
    .unwrap();
    let empty_lock = lpm_lockfile::Lockfile::default();
    empty_lock
        .write_to_file(&project.path().join("lpm.lock"))
        .unwrap();
    std::fs::write(
        project.path().join("malformed.lock"),
        "this is = [not valid toml",
    )
    .unwrap();

    // Malformed baseline must fail even when the current inventory has zero packages.
    let bad_baseline = lpm(&project)
        .args([
            "--json",
            "query",
            "--from-lockfile",
            "--against",
            "malformed.lock",
            ":changed",
            "--expect",
            "0",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_baseline.status.success(),
        "malformed baseline must fail on empty inventory\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&bad_baseline.stdout),
        String::from_utf8_lossy(&bad_baseline.stderr)
    );

    // `--against` without `:added` or `:changed` must be rejected rather than silently ignored.
    let unused_against = lpm(&project)
        .args([
            "--json",
            "query",
            "--from-lockfile",
            "--against",
            "lpm.lock",
            ":prod",
        ])
        .output()
        .unwrap();
    assert!(
        !unused_against.status.success(),
        "`--against` without diff selector must fail\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&unused_against.stdout),
        String::from_utf8_lossy(&unused_against.stderr)
    );
}

fn seed_prod_and_dev_lpm_project(
    project: &TempProject,
    prod: (&str, &str, &str, &str),
    dev: (&str, &str, &str, &str),
) {
    let source = "registry+https://registry.npmjs.org";
    let mut lockfile = lpm_lockfile::Lockfile::default();
    lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
    let mut importer = lpm_lockfile::ImporterSnapshot::default();

    for (is_dev, (name, version, js_src, license)) in [(false, prod), (true, dev)] {
        let dir = project.path().join("node_modules").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            serde_json::json!({
                "name": name,
                "version": version,
                "license": license,
                "main": "index.js",
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(dir.join("index.js"), js_src).unwrap();

        let integrity = integrity_for(format!("{name}@{version}:{js_src}:{license}").as_bytes());
        let instance_id =
            lpm_common::PackageInstanceId::derive(name, version, source, &format!("root/{name}"));
        lockfile.add_package(lpm_lockfile::LockedPackage {
            name: name.into(),
            version: version.into(),
            instance_id: Some(instance_id),
            source: Some(source.into()),
            integrity: Some(integrity),
            ..Default::default()
        });
        lockfile.root_resolutions.insert(
            name.into(),
            lpm_lockfile::LockedRootResolution {
                instance_id: Some(instance_id),
                package: name.into(),
                version: version.into(),
                source: Some(source.into()),
            },
        );
        if is_dev {
            importer
                .dev_dependencies
                .insert(name.into(), version.into());
        } else {
            importer.dependencies.insert(name.into(), version.into());
        }
    }

    lockfile.importers.insert(".".into(), importer);
    lockfile
        .write_all(&project.path().join("lpm.lock"))
        .unwrap();
}

#[test]
fn query_check_evaluates_named_queries_from_package_json_with_json_snapshot() {
    let project = TempProject::empty(
        r#"{
  "name": "named-checks-app",
  "version": "1.0.0",
  "dependencies": { "prod-clean": "1.0.0" },
  "devDependencies": { "dev-eval": "1.0.0" },
  "lpm": {
    "queries": {
      "no-eval-in-prod": ":prod:eval",
      "bounded-packages": {
        "selector": "*",
        "expect": "<=2",
        "fromLockfile": true
      },
      "no-eval-anywhere": {
        "selector": ":eval",
        "expect": "0",
        "message": "No dependency may call eval()"
      }
    }
  }
}"#,
    );
    seed_prod_and_dev_lpm_project(
        &project,
        ("prod-clean", "1.0.0", SRC_CLEAN, "MIT"),
        ("dev-eval", "1.0.0", SRC_EVAL, "MIT"),
    );

    // Running all checks: 2 pass, 1 fails -> exit code 1 + standard JSON envelope.
    let all_out = lpm(&project)
        .args(["--json", "query", "--check"])
        .output()
        .unwrap();
    assert_eq!(
        all_out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&all_out.stdout),
        String::from_utf8_lossy(&all_out.stderr)
    );
    let all_json: serde_json::Value = serde_json::from_slice(&all_out.stdout).unwrap();
    insta::assert_json_snapshot!(all_json, @r###"
    {
      "success": false,
      "passed": 2,
      "failed": 1,
      "checks": [
        {
          "name": "bounded-packages",
          "selector": "*",
          "expect": "<=2",
          "passed": true,
          "count": 2,
          "undecided": 0
        },
        {
          "name": "no-eval-anywhere",
          "selector": ":eval",
          "expect": "0",
          "passed": false,
          "count": 1,
          "undecided": 0,
          "message": "No dependency may call eval()"
        },
        {
          "name": "no-eval-in-prod",
          "selector": ":prod:eval",
          "expect": "0",
          "passed": true,
          "count": 0,
          "undecided": 0
        }
      ],
      "error_code": "check_failed"
    }
    "###);

    // Running a single passing named check succeeds with exit 0.
    let single_out = lpm(&project)
        .args(["--json", "query", "--check", "no-eval-in-prod"])
        .output()
        .unwrap();
    assert!(
        single_out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&single_out.stdout),
        String::from_utf8_lossy(&single_out.stderr)
    );
    let single_json: serde_json::Value = serde_json::from_slice(&single_out.stdout).unwrap();
    insta::assert_json_snapshot!(single_json, @r###"
    {
      "success": true,
      "passed": 1,
      "failed": 0,
      "checks": [
        {
          "name": "no-eval-in-prod",
          "selector": ":prod:eval",
          "expect": "0",
          "passed": true,
          "count": 0,
          "undecided": 0
        }
      ]
    }
    "###);

    // Unknown check name fails cleanly.
    let missing_out = lpm(&project)
        .args(["--json", "query", "--check", "does-not-exist"])
        .output()
        .unwrap();
    assert!(!missing_out.status.success());
}

#[test]
fn doctor_all_surfaces_named_query_checks_while_fast_mode_skips_them() {
    let project = TempProject::empty(
        r#"{
  "name": "doctor-checks-app",
  "version": "1.0.0",
  "dependencies": { "prod-clean": "1.0.0" },
  "devDependencies": { "dev-eval": "1.0.0" },
  "lpm": {
    "queries": {
      "no-eval-anywhere": ":eval"
    }
  }
}"#,
    );
    seed_prod_and_dev_lpm_project(
        &project,
        ("prod-clean", "1.0.0", SRC_CLEAN, "MIT"),
        ("dev-eval", "1.0.0", SRC_EVAL, "MIT"),
    );

    // Fast mode (`lpm doctor --json`) must NOT emit Extended-tier named query checks.
    let fast_out = lpm(&project).args(["doctor", "--json"]).output().unwrap();
    let fast_json: serde_json::Value = serde_json::from_slice(&fast_out.stdout).unwrap();
    let fast_codes: Vec<&str> = fast_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["code"].as_str())
        .collect();
    assert!(
        !fast_codes
            .iter()
            .any(|c| c.starts_with("named_query_checks_")),
        "fast doctor must not leak Extended named_query_checks_*: {fast_codes:?}"
    );

    // Extended mode (`lpm doctor --all --json`) surfaces `named_query_checks_failed`.
    let all_fail = lpm(&project)
        .args(["doctor", "--all", "--json"])
        .output()
        .unwrap();
    assert!(!all_fail.status.success());
    let fail_json: serde_json::Value = serde_json::from_slice(&all_fail.stdout).unwrap();
    let fail_check = fail_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["code"] == "named_query_checks_failed")
        .expect("doctor --all must report named_query_checks_failed");
    assert_eq!(fail_check["passed"], false);
    assert!(
        fail_check["detail"]
            .as_str()
            .unwrap()
            .contains("no-eval-anywhere")
    );

    // Switch rule to `:prod:eval` (passes) -> `named_query_checks_pass`.
    std::fs::write(
        project.path().join("package.json"),
        r#"{
  "name": "doctor-checks-app",
  "version": "1.0.0",
  "dependencies": { "prod-clean": "1.0.0" },
  "devDependencies": { "dev-eval": "1.0.0" },
  "lpm": {
    "queries": {
      "no-eval-in-prod": ":prod:eval"
    }
  }
}"#,
    )
    .unwrap();
    let all_pass = lpm(&project)
        .args(["doctor", "--all", "--json"])
        .output()
        .unwrap();
    let pass_json: serde_json::Value = serde_json::from_slice(&all_pass.stdout).unwrap();
    let pass_check = pass_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["code"] == "named_query_checks_pass")
        .expect("doctor --all must report named_query_checks_pass");
    assert_eq!(pass_check["passed"], true);
}

#[test]
fn cross_command_query_filters_graph_licenses_sbom_and_audit() {
    let project = TempProject::empty(
        r#"{
  "name": "reuse-app",
  "version": "1.0.0",
  "dependencies": { "prod-clean": "1.0.0" },
  "devDependencies": { "dev-gpl": "1.0.0" }
}"#,
    );
    seed_prod_and_dev_lpm_project(
        &project,
        ("prod-clean", "1.0.0", SRC_CLEAN, "MIT"),
        ("dev-gpl", "1.0.0", SRC_EVAL, "GPL-3.0-only"),
    );

    // 1. `lpm graph --query ":prod" --json` keeps `prod-clean` and excludes `dev-gpl`.
    let graph_out = lpm(&project)
        .args(["graph", "--query", ":prod", "--json"])
        .output()
        .unwrap();
    assert!(
        graph_out.status.success(),
        "graph --query failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&graph_out.stdout),
        String::from_utf8_lossy(&graph_out.stderr)
    );
    let graph_json: serde_json::Value = serde_json::from_slice(&graph_out.stdout).unwrap();
    let graph_node_names: Vec<&str> = graph_json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|n| n["name"].as_str())
        .collect();
    assert!(
        graph_node_names.contains(&"prod-clean"),
        "expected prod-clean in graph: {graph_node_names:?}"
    );
    assert!(
        !graph_node_names.contains(&"dev-gpl"),
        "dev-gpl should be excluded from :prod graph: {graph_node_names:?}"
    );

    // 2. `lpm licenses --query ":prod" --fail-on copyleft --json` passes (excludes GPL dev dep),
    //    whereas unfiltered `lpm licenses --fail-on copyleft --json` fails.
    let lic_unfiltered = lpm(&project)
        .args(["licenses", "--fail-on", "copyleft", "--json"])
        .output()
        .unwrap();
    assert!(!lic_unfiltered.status.success());

    let lic_filtered = lpm(&project)
        .args([
            "licenses",
            "--query",
            ":prod",
            "--fail-on",
            "copyleft",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        lic_filtered.status.success(),
        "licenses --query :prod failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&lic_filtered.stdout),
        String::from_utf8_lossy(&lic_filtered.stderr)
    );
    let lic_json: serde_json::Value = serde_json::from_slice(&lic_filtered.stdout).unwrap();
    assert_eq!(lic_json["count"], 1);
    assert_eq!(lic_json["packages"][0]["name"], "prod-clean");

    // 3. `lpm sbom --query ":prod"` emits only `prod-clean`.
    let sbom_out = lpm(&project)
        .args(["sbom", "--query", ":prod"])
        .output()
        .unwrap();
    assert!(
        sbom_out.status.success(),
        "sbom --query failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&sbom_out.stdout),
        String::from_utf8_lossy(&sbom_out.stderr)
    );
    let sbom_json: serde_json::Value = serde_json::from_slice(&sbom_out.stdout).unwrap();
    let sbom_names: Vec<&str> = sbom_json["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert_eq!(sbom_names, vec!["prod-clean"]);

    // 4. `lpm audit --query ":prod" --fail-on behavior --json` audits only `prod-clean`
    //    (and excludes `dev-gpl`'s eval() behavioral finding).
    let audit_out = lpm(&project)
        .args([
            "audit",
            "--query",
            ":prod",
            "--fail-on",
            "behavior",
            "--json",
        ])
        .output()
        .unwrap();
    let audit_json: serde_json::Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit_json["scanned"], 1, "{audit_json}");
    assert_eq!(audit_json["counts"]["critical"], 0, "{audit_json}");
    assert_eq!(audit_json["counts"]["high"], 0, "{audit_json}");
    let audited_names: Vec<&str> = audit_json["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert_eq!(audited_names, vec!["prod-clean"]);

    // 5. `lpm audit --query "#no-such-pkg"` in text mode warns with the selector
    //    instead of printing a generic "No packages found to audit" message.
    let audit_zero = lpm(&project)
        .args(["audit", "--query", "#no-such-pkg"])
        .output()
        .unwrap();
    assert!(audit_zero.status.success());
    let audit_zero_text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&audit_zero.stdout),
        String::from_utf8_lossy(&audit_zero.stderr)
    );
    assert!(
        audit_zero_text.contains("No packages matched selector `#no-such-pkg`"),
        "expected query-specific empty audit warning, got:\n{audit_zero_text}"
    );
}

#[tokio::test]
async fn rebuild_and_approve_scripts_query_intersect_candidates_and_pin_exact_bindings() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    use support::lpm_with_registry;
    use support::mock_registry::MockRegistry;

    fn make_scripted_tgz(name: &str, version: &str) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let pkg = serde_json::json!({
            "name": name,
            "version": version,
            "main": "index.js",
            "scripts": { "postinstall": "tsc" }
        });
        let pkg_bytes = serde_json::to_vec(&pkg).unwrap();
        let mut hdr = tar::Header::new_gnu();
        hdr.set_path("package/package.json").unwrap();
        hdr.set_size(pkg_bytes.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder.append(&hdr, &pkg_bytes[..]).unwrap();

        let idx = b"module.exports = {};";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_path("package/index.js").unwrap();
        hdr.set_size(idx.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder.append(&hdr, &idx[..]).unwrap();

        let raw = builder.into_inner().unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&raw).unwrap();
        gz.finish().unwrap()
    }

    let mock = MockRegistry::start().await;
    let prod_tgz = make_scripted_tgz("prod-script", "1.0.0");
    let dev_tgz = make_scripted_tgz("dev-script", "1.0.0");
    mock.with_package("prod-script", "1.0.0", &prod_tgz).await;
    mock.with_package("dev-script", "1.0.0", &dev_tgz).await;
    mock.with_batch_metadata(vec![
        serde_json::json!({
            "name": "prod-script",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "prod-script",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/tarballs/prod-script/-/prod-script-1.0.0.tgz", mock.url()),
                        "integrity": "sha512-placeholder"
                    },
                    "scripts": { "postinstall": "tsc" },
                    "dependencies": {}
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        }),
        serde_json::json!({
            "name": "dev-script",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "dev-script",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": format!("{}/tarballs/dev-script/-/dev-script-1.0.0.tgz", mock.url()),
                        "integrity": "sha512-placeholder"
                    },
                    "scripts": { "postinstall": "tsc" },
                    "dependencies": {}
                }
            },
            "time": { "1.0.0": "2025-01-01T00:00:00.000Z" }
        }),
    ])
    .await;

    let project = TempProject::empty(
        r#"{
  "name": "script-query-app",
  "version": "1.0.0",
  "dependencies": { "prod-script": "1.0.0" },
  "devDependencies": { "dev-script": "1.0.0" }
}"#,
    );

    let install_out = lpm_with_registry(&project, &mock.url())
        .args(["install"])
        .output()
        .unwrap();
    assert!(
        install_out.status.success(),
        "install failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install_out.stdout),
        String::from_utf8_lossy(&install_out.stderr)
    );

    // 1. `lpm approve-scripts --query ":prod" --list --json` lists only `prod-script`.
    let list_out = lpm_with_registry(&project, &mock.url())
        .args(["approve-scripts", "--query", ":prod", "--list", "--json"])
        .output()
        .unwrap();
    assert!(
        list_out.status.success(),
        "approve-scripts --query --list failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&list_out.stdout),
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["blocked_count"], 1);
    assert_eq!(list_json["blocked"][0]["name"], "prod-script");

    // 2. `--yes --dry-run` previews approving only `prod-script` without modifying package.json.
    let before_pkg = std::fs::read_to_string(project.path().join("package.json")).unwrap();
    let dry_out = lpm_with_registry(&project, &mock.url())
        .args([
            "approve-scripts",
            "--query",
            ":prod",
            "--yes",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        dry_out.status.success(),
        "approve-scripts --query --yes --dry-run failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dry_out.stdout),
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["approved_count"], 1);
    assert_eq!(
        std::fs::read_to_string(project.path().join("package.json")).unwrap(),
        before_pkg
    );

    // 3. `--yes` without a security unlock must stay gated by the security floor.
    let approve_out = lpm_with_registry(&project, &mock.url())
        .args(["approve-scripts", "--query", ":prod", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(!approve_out.status.success());
    let approve_json: serde_json::Value = serde_json::from_slice(&approve_out.stdout).unwrap();
    assert_eq!(approve_json["error_code"], "security_approval_required");

    // 4. `lpm rebuild --query ":prod" --dry-run --json` narrows the untrusted-execution
    //    security-floor gate specifically to `prod-script` (excluding `dev-script`).
    let rebuild_prod = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "--query", ":prod", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(!rebuild_prod.status.success());
    let rebuild_prod_json: serde_json::Value =
        serde_json::from_slice(&rebuild_prod.stdout).unwrap();
    assert_eq!(
        rebuild_prod_json["error_code"],
        "security_approval_required"
    );
    let suggested = rebuild_prod_json["error"]["suggested_command"]
        .as_str()
        .unwrap_or("");
    assert!(
        suggested.contains("--package prod-script") && !suggested.contains("dev-script"),
        "rebuild --query :prod must target only prod-script: {rebuild_prod_json}"
    );

    // 5. `lpm rebuild --query ":dev" --dry-run --json` targets only `dev-script`.
    let rebuild_dev = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "--query", ":dev", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(!rebuild_dev.status.success());
    let dev_json: serde_json::Value = serde_json::from_slice(&rebuild_dev.stdout).unwrap();
    assert_eq!(dev_json["error_code"], "security_approval_required");
    let dev_suggested = dev_json["error"]["suggested_command"]
        .as_str()
        .unwrap_or("");
    assert!(
        dev_suggested.contains("--package dev-script") && !dev_suggested.contains("prod-script"),
        "rebuild --query :dev must target only dev-script: {dev_json}"
    );

    // 6. Zero-match `--query` on approve-scripts and rebuild emits query-specific
    //    messages instead of misleading global "already trusted" / "already built" text.
    let approve_zero = lpm_with_registry(&project, &mock.url())
        .args(["approve-scripts", "--query", "#no-such-pkg", "--list"])
        .output()
        .unwrap();
    assert!(approve_zero.status.success());
    let approve_zero_out = format!(
        "{}\n{}",
        String::from_utf8_lossy(&approve_zero.stdout),
        String::from_utf8_lossy(&approve_zero.stderr)
    );
    assert!(
        approve_zero_out.contains("No blocked packages matched selector `#no-such-pkg`"),
        "expected query-specific empty message, got:\n{approve_zero_out}"
    );
    assert!(
        !approve_zero_out.contains("already trusted"),
        "zero-match query must not claim all packages are already trusted:\n{approve_zero_out}"
    );

    let rebuild_zero = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "--query", "#no-such-pkg", "--dry-run"])
        .output()
        .unwrap();
    assert!(rebuild_zero.status.success());
    let rebuild_zero_out = format!(
        "{}\n{}",
        String::from_utf8_lossy(&rebuild_zero.stdout),
        String::from_utf8_lossy(&rebuild_zero.stderr)
    );
    assert!(
        rebuild_zero_out
            .contains("No packages with lifecycle scripts matched selector `#no-such-pkg`"),
        "expected query-specific rebuild empty message, got:\n{rebuild_zero_out}"
    );
    assert!(
        !rebuild_zero_out.contains("already built"),
        "zero-match query must not claim all packages are already built:\n{rebuild_zero_out}"
    );

    // 7. `lpm rebuild --query ":prod" --dry-run --json` with `lpm.scripts.denyAll: true`
    //    preserves denial (`denied_all: true`) and skips script execution.
    std::fs::write(
        project.path().join("package.json"),
        r#"{
  "name": "script-query-app",
  "version": "1.0.0",
  "dependencies": { "prod-script": "1.0.0" },
  "devDependencies": { "dev-script": "1.0.0" },
  "lpm": { "scripts": { "denyAll": true } }
}"#,
    )
    .unwrap();
    let rebuild_denied = lpm_with_registry(&project, &mock.url())
        .args(["rebuild", "--query", ":prod", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        rebuild_denied.status.success(),
        "rebuild --query with denyAll failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&rebuild_denied.stdout),
        String::from_utf8_lossy(&rebuild_denied.stderr)
    );
    let denied_json: serde_json::Value = serde_json::from_slice(&rebuild_denied.stdout).unwrap();
    assert_eq!(denied_json["denied_all"], true, "{denied_json}");
}

#[test]
fn doctor_all_fails_on_malformed_diff_query_rule_instead_of_skipping_it() {
    let project = TempProject::empty(
        r#"{
  "name": "bad-diff-doctor-app",
  "version": "1.0.0",
  "dependencies": { "clean-pkg": "1.0.0" },
  "lpm": {
    "queries": {
      "broken-diff": {
        "selector": ":added",
        "expect": "not-a-valid-expect"
      }
    }
  }
}"#,
    );
    seed_locked_pkg_with_source(
        &project,
        "clean-pkg",
        "1.0.0",
        "module.exports = 1;\n",
        Some("MIT"),
    );

    let out = lpm(&project)
        .args(["doctor", "--all", "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let checks = json["checks"].as_array().unwrap();
    let failed_check = checks
        .iter()
        .find(|c| c["code"] == "named_query_checks_failed");
    assert!(
        failed_check.is_some(),
        "malformed diff rule must fail in doctor --all, got: {checks:?}"
    );
}

#[test]
fn query_check_runs_from_subdirectory_by_resolving_package_root() {
    let project = TempProject::empty(
        r#"{
  "name": "subdir-check-app",
  "version": "1.0.0",
  "dependencies": { "clean-pkg": "1.0.0" },
  "lpm": {
    "queries": {
      "no-eval": ":eval"
    }
  }
}"#,
    );
    seed_locked_pkg_with_source(
        &project,
        "clean-pkg",
        "1.0.0",
        "module.exports = 1;\n",
        Some("MIT"),
    );
    let subdir = project.path().join("src").join("nested");
    std::fs::create_dir_all(&subdir).unwrap();

    let mut cmd = lpm(&project);
    cmd.current_dir(&subdir);
    let out = cmd.args(["query", "--check", "--json"]).output().unwrap();
    assert!(
        out.status.success(),
        "lpm query --check from subdirectory failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["success"], true);
    assert_eq!(json["passed"], 1);
}

#[test]
fn sbom_query_preserves_transitive_dev_scope_when_parent_is_filtered_out() {
    let project = TempProject::empty(
        r#"{
  "name": "sbom-scope-app",
  "version": "1.0.0",
  "devDependencies": { "dev-parent": "1.0.0" }
}"#,
    );
    let root = project.path();
    let source = "registry+https://registry.npmjs.org";
    let parent_id = lpm_common::PackageInstanceId::derive("dev-parent", "1.0.0", source, "parent");
    let child_id = lpm_common::PackageInstanceId::derive("dev-child", "1.0.0", source, "child");

    let mut lf = lpm_lockfile::Lockfile::default();
    lf.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION;
    lf.root_resolutions.insert(
        "dev-parent".into(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(parent_id),
            package: "dev-parent".into(),
            version: "1.0.0".into(),
            source: Some(source.into()),
        },
    );
    let mut parent = lpm_lockfile::LockedPackage {
        instance_id: Some(parent_id),
        name: "dev-parent".into(),
        version: "1.0.0".into(),
        source: Some(source.into()),
        integrity: Some(integrity_for(b"dev-parent@1.0.0")),
        ..Default::default()
    };
    parent.dependencies.push("dev-child@1.0.0".into());
    parent
        .dependency_targets
        .insert("dev-child".into(), child_id);
    let child = lpm_lockfile::LockedPackage {
        instance_id: Some(child_id),
        name: "dev-child".into(),
        version: "1.0.0".into(),
        source: Some(source.into()),
        integrity: Some(integrity_for(b"dev-child@1.0.0")),
        ..Default::default()
    };
    lf.add_package(parent);
    lf.add_package(child);
    lf.write_all(&root.join("lpm.lock")).unwrap();

    for (name, license) in [("dev-parent", "MIT"), ("dev-child", "MIT")] {
        let dir = root.join("node_modules").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!(r#"{{"name":"{name}","version":"1.0.0","license":"{license}"}}"#),
        )
        .unwrap();
        std::fs::write(dir.join("index.js"), "module.exports = 1;\n").unwrap();
    }

    let out = lpm(&project)
        .args(["sbom", "--query", "#dev-child"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sbom --query #dev-child failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let components = json["components"].as_array().unwrap();
    assert_eq!(components.len(), 1);
    assert_eq!(components[0]["name"], "dev-child");
    assert_eq!(
        components[0]["scope"], "excluded",
        "transitive dev dependency must retain excluded scope when parent is filtered out: {json}"
    );
}

#[test]
fn sbom_query_on_legacy_lockfile_does_not_promote_transitive_version_to_direct_root() {
    let project = TempProject::empty(
        r#"{
  "name": "legacy-sbom-app",
  "version": "1.0.0",
  "dependencies": {
    "foo": "1.0.0",
    "wrapper": "1.0.0"
  }
}"#,
    );
    let root = project.path();
    let source = "registry+https://registry.npmjs.org";

    let mut lf = lpm_lockfile::Lockfile::default();
    lf.metadata.lockfile_version = 4;
    let foo_v1 = lpm_lockfile::LockedPackage {
        name: "foo".into(),
        version: "1.0.0".into(),
        source: Some(source.into()),
        integrity: Some(integrity_for(b"foo@1.0.0")),
        ..Default::default()
    };
    let foo_v2 = lpm_lockfile::LockedPackage {
        name: "foo".into(),
        version: "2.0.0".into(),
        source: Some(source.into()),
        integrity: Some(integrity_for(b"foo@2.0.0")),
        ..Default::default()
    };
    let mut wrapper = lpm_lockfile::LockedPackage {
        name: "wrapper".into(),
        version: "1.0.0".into(),
        source: Some(source.into()),
        integrity: Some(integrity_for(b"wrapper@1.0.0")),
        ..Default::default()
    };
    wrapper.dependencies.push("foo@2.0.0".into());
    lf.add_package(foo_v1);
    lf.add_package(foo_v2);
    lf.add_package(wrapper);
    lf.write_all(&root.join("lpm.lock")).unwrap();

    for (rel, name, version) in [
        ("node_modules/foo", "foo", "1.0.0"),
        ("node_modules/wrapper", "wrapper", "1.0.0"),
        ("node_modules/wrapper/node_modules/foo", "foo", "2.0.0"),
    ] {
        let dir = root.join(rel);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!(r#"{{"name":"{name}","version":"{version}","license":"MIT"}}"#),
        )
        .unwrap();
        std::fs::write(dir.join("index.js"), "module.exports = 1;\n").unwrap();
    }

    let out = lpm(&project)
        .args(["sbom", "--query", "#foo@2.0.0"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sbom --query #foo@2.0.0 failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let root_dep_entry = json["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ref"] == "lpm:root")
        .unwrap();
    assert_eq!(
        root_dep_entry["dependsOn"].as_array().unwrap().len(),
        0,
        "transitive foo@2.0.0 must not be promoted to a direct root dependency: {json}"
    );
}
