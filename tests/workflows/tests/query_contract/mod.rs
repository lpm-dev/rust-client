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
