use super::*;

#[test]
fn workspace_member_identity_is_validated_before_local_linking() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    let member_dir = dir.path().join("packages/app");
    std::fs::create_dir_all(&member_dir).unwrap();
    std::fs::write(
        member_dir.join("package.json"),
        r#"{"name":"../escape","version":"1.0.0"}"#,
    )
    .unwrap();
    let workspace = lpm_workspace::discover_workspace(dir.path())
        .unwrap()
        .unwrap();

    let error = all_workspace_members(Some(&workspace))
        .expect_err("unsafe member identity must be rejected before local linking");

    assert!(error.to_string().contains("invalid package name"));
}

#[test]
fn matching_semver_workspace_dependency_is_extracted_for_local_linking() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    let member_dir = dir.path().join("packages/app");
    std::fs::create_dir_all(&member_dir).unwrap();
    std::fs::write(
        member_dir.join("package.json"),
        r#"{"name":"app","version":"1.0.0"}"#,
    )
    .unwrap();
    let workspace = lpm_workspace::discover_workspace(dir.path())
        .unwrap()
        .unwrap();
    let members = all_workspace_members(Some(&workspace)).unwrap();
    let mut deps = HashMap::from([("app".to_string(), "^1.0.0".to_string())]);

    let extracted = extract_matching_workspace_semver_deps(&mut deps, &members);

    assert!(deps.is_empty());
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].name, "app");
    assert_eq!(extracted[0].version, "1.0.0");
}

#[test]
fn incompatible_semver_workspace_dependency_remains_a_registry_dependency() {
    let member = WorkspaceMemberLink {
        name: "app".to_string(),
        link_name: "app".to_string(),
        version: "1.0.0".to_string(),
        package_dir: PathBuf::from("packages/app"),
        source_dir: PathBuf::from("packages/app"),
        optional: false,
    };
    let mut deps = HashMap::from([("app".to_string(), "^2.0.0".to_string())]);

    let extracted = extract_matching_workspace_semver_deps(&mut deps, &[member]);

    assert!(extracted.is_empty());
    assert_eq!(deps.get("app").map(String::as_str), Some("^2.0.0"));
}

#[test]
fn transitive_workspace_expansion_excludes_consumed_member_dev_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let runtime_dir = dir.path().join("packages/runtime");
    let build_tool_dir = dir.path().join("packages/build-tool");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    std::fs::create_dir_all(&build_tool_dir).unwrap();
    std::fs::write(
        runtime_dir.join("package.json"),
        r#"{
  "name": "@test/runtime",
  "version": "1.0.0",
  "devDependencies": {
    "@test/build-tool": "workspace:*"
  }
}"#,
    )
    .unwrap();
    std::fs::write(
        build_tool_dir.join("package.json"),
        r#"{"name":"@test/build-tool","version":"1.0.0"}"#,
    )
    .unwrap();

    let runtime = WorkspaceMemberLink {
        name: "@test/runtime".to_string(),
        link_name: "@test/runtime".to_string(),
        version: "1.0.0".to_string(),
        package_dir: runtime_dir.clone(),
        source_dir: runtime_dir,
        optional: false,
    };
    let build_tool = WorkspaceMemberLink {
        name: "@test/build-tool".to_string(),
        link_name: "@test/build-tool".to_string(),
        version: "1.0.0".to_string(),
        package_dir: build_tool_dir.clone(),
        source_dir: build_tool_dir,
        optional: false,
    };
    let mut expanded = vec![runtime.clone()];

    expand_workspace_member_deps_with_transitives(&mut expanded, &[runtime, build_tool]).unwrap();

    assert_eq!(
        expanded
            .iter()
            .map(|member| member.name.as_str())
            .collect::<Vec<_>>(),
        vec!["@test/runtime"],
        "consumed workspace member devDependencies must not become transitives",
    );
}

#[test]
fn required_workspace_path_dominates_optional_duplicate() {
    let package_dir = PathBuf::from("packages/shared");
    let optional = WorkspaceMemberLink {
        name: "shared".into(),
        link_name: "shared".into(),
        version: "1.0.0".into(),
        package_dir: package_dir.clone(),
        source_dir: package_dir,
        optional: true,
    };
    let required = WorkspaceMemberLink {
        optional: false,
        ..optional.clone()
    };
    let mut links = vec![optional];

    merge_workspace_member_links(&mut links, [required]);

    assert_eq!(links.len(), 1);
    assert!(!links[0].optional);
}

// ── invariant: install_root must be the member dir, not workspace ──

#[tokio::test]
async fn run_install_filtered_add_mutates_targeted_member_manifest_on_fresh_workspace() {
    // Regression reproduction: filtered install on a workspace whose root
    // package.json has NO dependencies. Previously this silently dropped
    // the install entirely because run_with_options was called with
    // project_dir=workspace_root, which has empty deps and short-circuits.
    //
    // This test asserts the manifest mutation lands at the targeted
    // member, which is the part of the install pipeline we can verify
    // without network. We can't run the actual install pipeline in
    // unit tests (it needs network), but the manifest mutation is the
    // first step of the workflow and is testable in isolation.
    let dir = tempfile::tempdir().unwrap();
    write_workspace_for_install_tests(
        dir.path(),
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );

    // Verify the workspace root package.json has NO dependencies
    // (this is the precondition that triggered the bug).
    let root_pkg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("package.json")).unwrap())
            .unwrap();
    assert!(
        root_pkg.get("dependencies").is_none(),
        "test precondition: workspace root must have no dependencies"
    );

    // Use the install_targets resolver directly — this avoids the
    // network-dependent run_with_options call and verifies the part
    // of the workflow that owns.
    let cwd = dir.path().join("packages").join("core");
    let targets = crate::commands::install_targets::resolve_install_targets(
        &cwd,
        &["@test/app".to_string()],
        &[],
        &[],
        &[],
        false,
        true,
    )
    .unwrap();

    // CRITICAL: install root must be the member dir, not the workspace root
    assert_eq!(targets.member_manifests.len(), 1);
    let install_root =
        crate::commands::install_targets::install_root_for(&targets.member_manifests[0]);
    let expected = dir.path().join("packages").join("app");
    assert_eq!(
        install_root.canonicalize().unwrap(),
        expected.canonicalize().unwrap(),
        "install root for filtered install must be the member dir"
    );
    assert_ne!(
        install_root.canonicalize().unwrap(),
        dir.path().canonicalize().unwrap(),
        "regression: install root must NOT be the workspace root"
    );

    // Now mutate the manifest the way run_install_filtered_add would,
    // and verify the result lands at packages/app. this is
    // the explicit-Exact path, so stage writes the verbatim spec
    // and finalize is a no-op.
    stage_packages_to_manifest(
        &targets.member_manifests[0],
        &["react@18.2.0".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();

    let app_pkg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join("packages/app/package.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(app_pkg["dependencies"]["react"], "18.2.0");

    // Workspace root must remain unchanged
    let root_after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("package.json")).unwrap())
            .unwrap();
    assert!(root_after.get("dependencies").is_none());
}

// ── invariant (workspace:^ resolver bug) — diagnostics + repro ──

/// DIAGNOSTIC: empirically confirm what the resolver sees when a member's
/// `package.json` declares a cross-member dep via `workspace:^`. This is
/// the test that distinguished Hypothesis A (rewrite never runs) from
/// Hypothesis B (rewrite runs and turns `workspace:^` into a concrete
/// range that the resolver then fails to fetch from the registry).
///
/// The previously behavior was Hypothesis B: `resolve_workspace_protocol`
/// rewrote `@test/core@workspace:^` to `@test/core@^1.5.0`, the resolver
/// classified `@test/core` as an npm package (it doesn't start with
/// `@lpm.dev/`), and the lookup 404'd against the npm upstream proxy.
///
/// The post-fix behavior is "extracted before resolution": the workspace
/// member is removed from the resolver's input HashMap entirely, and the
/// install pipeline links it directly from its source dir instead.
#[test]
fn workspace_protocol_dep_is_extracted_before_resolver_sees_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Build a workspace where @test/app depends on @test/core via workspace:^
    // and @test/core has a concrete version (1.5.0). Mirrors the user repro.
    let root_pkg = serde_json::json!({
        "name": "monorepo",
        "private": true,
        "workspaces": ["packages/*"],
    });
    std::fs::write(
        root.join("package.json"),
        serde_json::to_string_pretty(&root_pkg).unwrap(),
    )
    .unwrap();

    let app_dir = root.join("packages").join("app");
    let core_dir = root.join("packages").join("core");
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::create_dir_all(&core_dir).unwrap();

    let app_pkg = serde_json::json!({
        "name": "@test/app",
        "version": "0.1.0",
        "dependencies": { "@test/core": "workspace:^" },
    });
    let core_pkg = serde_json::json!({
        "name": "@test/core",
        "version": "1.5.0",
    });
    std::fs::write(
        app_dir.join("package.json"),
        serde_json::to_string_pretty(&app_pkg).unwrap(),
    )
    .unwrap();
    std::fs::write(
        core_dir.join("package.json"),
        serde_json::to_string_pretty(&core_pkg).unwrap(),
    )
    .unwrap();

    // Reproduce the prefix of run_with_options exactly:
    let pkg = lpm_workspace::read_package_json(&app_dir.join("package.json")).unwrap();
    let mut deps = pkg.dependencies;
    let workspace = lpm_workspace::discover_workspace(&app_dir)
        .unwrap()
        .unwrap();

    // Previously: deps after `resolve_workspace_protocol` would contain
    // `{"@test/core": "^1.5.0"}` and be passed straight to the resolver,
    // which would call `get_npm_package_metadata("@test/core")` and 404.
    // `extract_workspace_protocol_deps` removes the member from
    // `deps` and returns it as a `WorkspaceMemberLink`.
    let extracted = extract_workspace_protocol_deps(&mut deps, &workspace).unwrap();

    // The resolver-input HashMap must NOT contain @test/core anymore.
    assert!(
        !deps.contains_key("@test/core"),
        "@test/core must be stripped from resolver input instead of \
         being resolved from npm"
    );
    assert!(
        deps.is_empty(),
        "the only declared dep was a workspace member, deps must be empty after extraction"
    );

    // The extracted member metadata must point at the on-disk source dir
    // and the version from the member's own package.json.
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].name, "@test/core");
    assert_eq!(extracted[0].version, "1.5.0");
    assert_eq!(
        extracted[0].source_dir.canonicalize().unwrap(),
        core_dir.canonicalize().unwrap(),
    );
}

/// `discover_workspace` must walk up from a member dir to the workspace
/// root so `workspace:^` extraction can run.
#[test]
fn discover_workspace_from_member_dir_finds_workspace_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );

    // Walking up from any member dir must find the workspace root.
    for member in &["packages/app", "packages/core"] {
        let member_dir = root.join(member);
        let ws = lpm_workspace::discover_workspace(&member_dir)
            .expect("discovery must not error")
            .expect("workspace root must be discoverable from member dir");
        assert_eq!(
            ws.root.canonicalize().unwrap(),
            root.canonicalize().unwrap(),
            "discover_workspace from {member} did not find the workspace root"
        );
    }
}

/// Full extraction round-trip on a workspace where two
/// members reference each other AND the install root has a regular
/// registry dep too. The extraction must:
/// 1. Strip the workspace member dep from `deps`
/// 2. Leave the registry dep in `deps`
/// 3. Return exactly one `WorkspaceMemberLink` pointing at the right dir
#[test]
fn extract_workspace_protocol_deps_only_strips_workspace_protocol_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );

    // Manually rewrite @test/core's manifest with a real version,
    // and @test/app's manifest with both a registry dep AND a workspace dep.
    std::fs::write(
        root.join("packages/core/package.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "name": "@test/core",
            "version": "2.3.4",
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        root.join("packages/app/package.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "name": "@test/app",
            "version": "0.0.0",
            "dependencies": {
                "@test/core": "workspace:^",
                "react": "^18.0.0",
            },
        }))
        .unwrap(),
    )
    .unwrap();

    let app_dir = root.join("packages/app");
    let pkg = lpm_workspace::read_package_json(&app_dir.join("package.json")).unwrap();
    let mut deps = pkg.dependencies;
    let workspace = lpm_workspace::discover_workspace(&app_dir)
        .unwrap()
        .unwrap();

    let extracted = extract_workspace_protocol_deps(&mut deps, &workspace).unwrap();

    // Workspace member stripped, registry dep retained.
    assert!(!deps.contains_key("@test/core"));
    assert_eq!(deps.get("react").map(String::as_str), Some("^18.0.0"));
    assert_eq!(deps.len(), 1);

    // Extraction surfaces the member's source dir + version.
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].name, "@test/core");
    assert_eq!(extracted[0].version, "2.3.4");
    assert_eq!(
        extracted[0].source_dir.canonicalize().unwrap(),
        root.join("packages/core").canonicalize().unwrap(),
    );
}

/// `workspace:` form variants are all handled, not just `workspace:^`.
#[test]
fn extract_workspace_protocol_deps_handles_all_workspace_protocol_forms() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/star", "packages/star"),
            ("@test/caret", "packages/caret"),
            ("@test/tilde", "packages/tilde"),
            ("@test/exact", "packages/exact"),
            ("@test/passthrough", "packages/passthrough"),
            ("@test/host", "packages/host"),
        ],
    );
    // Every member needs a concrete version
    for name in ["star", "caret", "tilde", "exact", "passthrough"] {
        std::fs::write(
            root.join(format!("packages/{name}/package.json")),
            serde_json::to_string_pretty(&serde_json::json!({
                "name": format!("@test/{name}"),
                "version": "1.0.0",
            }))
            .unwrap(),
        )
        .unwrap();
    }
    std::fs::write(
        root.join("packages/host/package.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "name": "@test/host",
            "version": "0.0.0",
            "dependencies": {
                "@test/star": "workspace:*",
                "@test/caret": "workspace:^",
                "@test/tilde": "workspace:~",
                "@test/exact": "workspace:1.0.0",
                "@test/passthrough": "workspace:>=1.0.0",
            },
        }))
        .unwrap(),
    )
    .unwrap();

    let host_dir = root.join("packages/host");
    let pkg = lpm_workspace::read_package_json(&host_dir.join("package.json")).unwrap();
    let mut deps = pkg.dependencies;
    let workspace = lpm_workspace::discover_workspace(&host_dir)
        .unwrap()
        .unwrap();

    let extracted = extract_workspace_protocol_deps(&mut deps, &workspace).unwrap();

    assert!(
        deps.is_empty(),
        "all five workspace: deps must be stripped, deps={deps:?}"
    );
    assert_eq!(extracted.len(), 5, "all five forms must be extracted");
    let names: std::collections::HashSet<&str> =
        extracted.iter().map(|m| m.name.as_str()).collect();
    for n in [
        "@test/star",
        "@test/caret",
        "@test/tilde",
        "@test/exact",
        "@test/passthrough",
    ] {
        assert!(names.contains(n), "missing extracted member {n}");
    }
}

#[test]
fn extract_workspace_protocol_deps_rejects_a_nonmatching_explicit_range() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/core", "packages/core"),
            ("@test/app", "packages/app"),
        ],
    );
    std::fs::write(
        root.join("packages/core/package.json"),
        r#"{"name":"@test/core","version":"2.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("packages/app/package.json"),
        r#"{"name":"@test/app","version":"1.0.0","dependencies":{"@test/core":"workspace:^1.0.0"}}"#,
    )
    .unwrap();
    let app_dir = root.join("packages/app");
    let package = lpm_workspace::read_package_json(&app_dir.join("package.json")).unwrap();
    let mut deps = package.dependencies;
    let workspace = lpm_workspace::discover_workspace(&app_dir)
        .unwrap()
        .unwrap();

    let error = extract_workspace_protocol_deps(&mut deps, &workspace)
        .expect_err("a nonmatching explicit workspace range must fail");

    assert!(error.to_string().contains("workspace:^1.0.0"));
    assert!(error.to_string().contains("2.0.0"));
    assert!(deps.contains_key("@test/core"));
}

/// A `workspace:` reference to an unknown member must hard
/// error so users don't silently install nothing. Mirrors the validation
/// `resolve_workspace_protocol` already enforces.
#[test]
fn extract_workspace_protocol_deps_errors_on_unknown_member() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(root, &[("@test/app", "packages/app")]);
    std::fs::write(
        root.join("packages/app/package.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "name": "@test/app",
            "version": "0.0.0",
            "dependencies": { "@test/missing": "workspace:^" },
        }))
        .unwrap(),
    )
    .unwrap();

    let app_dir = root.join("packages/app");
    let pkg = lpm_workspace::read_package_json(&app_dir.join("package.json")).unwrap();
    let mut deps = pkg.dependencies;
    let workspace = lpm_workspace::discover_workspace(&app_dir)
        .unwrap()
        .unwrap();

    let err = extract_workspace_protocol_deps(&mut deps, &workspace).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("@test/missing"),
        "error must name the missing member, got: {msg}"
    );
    assert!(
        msg.contains("not a workspace member") || msg.contains("Available"),
        "error must explain what's wrong, got: {msg}"
    );
}

/// When all declared deps are workspace members, the install pipeline
/// must still link them. The empty-deps short-circuit is gated on
/// "deps empty AND workspace member list empty".
#[test]
fn link_workspace_members_creates_node_modules_symlink_to_member_source_dir() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );
    // Give @test/core a real version
    std::fs::write(
        root.join("packages/core/package.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "name": "@test/core",
            "version": "2.0.0",
        }))
        .unwrap(),
    )
    .unwrap();

    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");

    let members = vec![WorkspaceMemberLink {
        name: "@test/core".to_string(),
        link_name: "@test/core".to_string(),
        version: "2.0.0".to_string(),
        package_dir: core_dir.clone(),
        source_dir: core_dir.clone(),
        optional: false,
    }];

    let linked = link_workspace_members(&app_dir, &members, &Default::default()).unwrap();
    assert_eq!(linked.linked, 1);

    // node_modules/@test/core must exist and resolve back to packages/core
    let link_path = app_dir.join("node_modules").join("@test").join("core");
    assert!(
        link_path.symlink_metadata().is_ok(),
        "expected node_modules/@test/core to exist"
    );
    let resolved = std::fs::canonicalize(&link_path).unwrap();
    assert_eq!(
        resolved,
        core_dir.canonicalize().unwrap(),
        "symlink must resolve to the workspace member's source directory"
    );
}

/// Re-running `link_workspace_members` is idempotent and
/// re-links over a stale symlink. The linker's stale-symlink cleanup
/// pass would otherwise remove our workspace symlinks on every install
/// (they're not in `direct_names`), so the post-link helper has to
/// tolerate "the path already exists from a previous run" gracefully.
#[test]
fn link_workspace_members_is_idempotent_across_repeated_calls() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );

    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");

    let members = vec![WorkspaceMemberLink {
        name: "@test/core".to_string(),
        link_name: "@test/core".to_string(),
        version: "0.0.0".to_string(),
        package_dir: core_dir.clone(),
        source_dir: core_dir.clone(),
        optional: false,
    }];

    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();
    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();
    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();

    let link_path = app_dir.join("node_modules").join("@test").join("core");
    let resolved = std::fs::canonicalize(&link_path).unwrap();
    assert_eq!(resolved, core_dir.canonicalize().unwrap());
}

#[tokio::test]
async fn link_workspace_members_leaves_the_root_to_a_root_target_in_the_same_install() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );
    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");
    let members = vec![WorkspaceMemberLink {
        name: "@test/core".to_string(),
        link_name: "@test/core".to_string(),
        version: "0.0.0".to_string(),
        package_dir: core_dir.clone(),
        source_dir: core_dir.clone(),
        optional: false,
    }];

    let linked = super::super::workspace::as_recursive_target(
        super::super::workspace::RecursiveTarget::new(
            true,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        ),
        async { link_workspace_members(&app_dir, &members, &Default::default()) },
    )
    .await
    .unwrap();

    assert_eq!(linked.linked, 1);
    assert_eq!(
        std::fs::canonicalize(app_dir.join("node_modules/@test/core")).unwrap(),
        core_dir.canonicalize().unwrap(),
    );
    assert!(
        !root.join("node_modules").exists(),
        "the root target links the root's node_modules itself",
    );
}

#[test]
fn link_workspace_members_from_member_also_populates_workspace_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
            ("@test/tokens", "packages/tokens"),
        ],
    );

    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");
    let tokens_dir = root.join("packages/tokens");

    let members = vec![
        WorkspaceMemberLink {
            name: "@test/core".to_string(),
            link_name: "@test/core".to_string(),
            version: "0.0.0".to_string(),
            package_dir: core_dir.clone(),
            source_dir: core_dir.clone(),
            optional: false,
        },
        WorkspaceMemberLink {
            name: "@test/tokens".to_string(),
            link_name: "@test/tokens".to_string(),
            version: "0.0.0".to_string(),
            package_dir: tokens_dir.clone(),
            source_dir: tokens_dir.clone(),
            optional: false,
        },
    ];

    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();

    let root_core_link = root.join("node_modules").join("@test").join("core");
    let root_tokens_link = root.join("node_modules").join("@test").join("tokens");

    assert_eq!(
        std::fs::canonicalize(&root_core_link).unwrap(),
        core_dir.canonicalize().unwrap(),
        "workspace-root node_modules must expose @test/core for realpath-based transitive imports"
    );
    assert_eq!(
        std::fs::canonicalize(&root_tokens_link).unwrap(),
        tokens_dir.canonicalize().unwrap(),
        "workspace-root node_modules must expose @test/tokens for realpath-based transitive imports"
    );
}

#[test]
fn link_workspace_members_never_replaces_a_link_the_root_installed_under_a_declared_name() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );
    let mut root_manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("package.json")).unwrap()).unwrap();
    root_manifest["dependencies"] = serde_json::json!({ "@test/core": "file:./vendor/core" });
    std::fs::write(root.join("package.json"), root_manifest.to_string()).unwrap();
    let vendor_core = root.join("vendor/core");
    std::fs::create_dir_all(&vendor_core).unwrap();
    std::fs::create_dir_all(root.join("node_modules")).unwrap();
    lpm_linker::link_workspace_member(&root.join("node_modules"), "@test/core", &vendor_core)
        .unwrap();

    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");
    let members = vec![WorkspaceMemberLink {
        name: "@test/core".to_string(),
        link_name: "@test/core".to_string(),
        version: "0.0.0".to_string(),
        package_dir: core_dir.clone(),
        source_dir: core_dir.clone(),
        optional: false,
    }];
    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();

    assert_eq!(
        std::fs::canonicalize(app_dir.join("node_modules/@test/core")).unwrap(),
        core_dir.canonicalize().unwrap(),
    );
    assert_eq!(
        std::fs::canonicalize(root.join("node_modules/@test/core")).unwrap(),
        vendor_core.canonicalize().unwrap(),
        "the root's own link stays the root's",
    );
}

#[test]
fn link_workspace_members_links_a_root_declared_name_the_root_has_not_installed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );
    let mut root_manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("package.json")).unwrap()).unwrap();
    root_manifest["dependencies"] = serde_json::json!({ "@test/core": "workspace:*" });
    std::fs::write(root.join("package.json"), root_manifest.to_string()).unwrap();
    std::fs::create_dir_all(root.join(".lpm")).unwrap();
    std::fs::write(root.join(".lpm/install-hash"), "recorded\n").unwrap();

    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");
    let members = vec![WorkspaceMemberLink {
        name: "@test/core".to_string(),
        link_name: "@test/core".to_string(),
        version: "0.0.0".to_string(),
        package_dir: core_dir.clone(),
        source_dir: core_dir.clone(),
        optional: false,
    }];
    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();

    assert_eq!(
        std::fs::canonicalize(root.join("node_modules/@test/core")).unwrap(),
        core_dir.canonicalize().unwrap(),
    );
    assert_eq!(
        std::fs::read_to_string(root.join(".lpm/install-hash")).unwrap(),
        "recorded\n",
        "a fallback link at the root leaves the root's install record alone",
    );
}

#[cfg(unix)]
#[test]
fn link_workspace_members_leaves_a_root_link_that_already_matches_in_place() {
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );
    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");
    let members = [member_link("@test/core", &core_dir)];
    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();
    let root_link = root.join("node_modules/@test/core");
    let first = root_link.symlink_metadata().unwrap().ino();

    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();

    assert_eq!(
        root_link.symlink_metadata().unwrap().ino(),
        first,
        "a root link that already points at the member is not written again",
    );
}

#[test]
fn a_root_link_made_before_a_failed_one_is_still_repaired_when_its_member_changes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
            ("@zzz/late", "packages/late"),
        ],
    );
    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");
    let late_dir = root.join("packages/late");
    std::fs::create_dir_all(root.join("node_modules")).unwrap();
    std::fs::write(root.join("node_modules/@zzz"), "not a scope directory").unwrap();

    let members = [
        member_link("@test/core", &core_dir),
        member_link("@zzz/late", &late_dir),
    ];
    assert!(
        link_workspace_members(&app_dir, &members, &Default::default()).is_err(),
        "the root's @zzz entry is a file, so linking @zzz/late there fails",
    );
    std::fs::remove_file(root.join("node_modules/@zzz")).unwrap();

    let core_dist = core_dir.join("dist");
    std::fs::create_dir_all(&core_dist).unwrap();
    let members = [
        WorkspaceMemberLink {
            source_dir: core_dist.clone(),
            ..member_link("@test/core", &core_dir)
        },
        member_link("@zzz/late", &late_dir),
    ];
    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();

    assert_eq!(
        std::fs::canonicalize(root.join("node_modules/@test/core")).unwrap(),
        core_dist.canonicalize().unwrap(),
        "the root link made before the failure counts as a member install's own",
    );
}

#[test]
fn own_workspace_peer_links_cover_required_workspace_peers_the_project_doesnt_link() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/ui", "packages/ui"),
            ("@test/theme", "packages/theme"),
            ("@test/icons", "packages/icons"),
            ("@test/tokens", "packages/tokens"),
            ("@test/extra", "packages/extra"),
            ("@test/tooling", "packages/tooling"),
            ("@test/both", "packages/both"),
        ],
    );
    let ui_manifest = root.join("packages/ui/package.json");
    std::fs::write(
        &ui_manifest,
        serde_json::json!({
            "name": "@test/ui",
            "version": "0.0.0",
            "dependencies": { "@test/tokens": "workspace:*", "@test/both": "^0.0.0" },
            "devDependencies": { "@test/tooling": "workspace:*" },
            "optionalDependencies": { "@test/both": "^0.0.0" },
            "peerDependencies": {
                "@test/both": "workspace:*",
                "@test/theme": "workspace:*",
                "@test/icons": "^0.0.0",
                "@test/tokens": "workspace:*",
                "@test/tooling": "workspace:*",
                "@test/extra": "workspace:*",
                "@test/gone": "workspace:*",
                "@test/ui": "workspace:*",
                "react": "^19.0.0"
            },
            "peerDependenciesMeta": { "@test/extra": { "optional": true } }
        })
        .to_string(),
    )
    .unwrap();
    let pkg = lpm_workspace::read_package_json(&ui_manifest).unwrap();
    let workspace = lpm_workspace::discover_workspace(&root.join("packages/ui"))
        .unwrap()
        .unwrap();
    let all_members = super::super::workspace::all_workspace_members(Some(&workspace)).unwrap();
    let link_names = |omit_policy| {
        super::super::workspace::own_workspace_peer_links(
            &pkg,
            &workspace,
            &super::super::workspace::members_by_name(&all_members),
            omit_policy,
        )
        .0
        .into_iter()
        .map(|link| link.link_name)
        .collect::<Vec<_>>()
    };

    assert_eq!(
        link_names(InstallOmitPolicy::default()),
        ["@test/extra", "@test/icons", "@test/theme"],
        "peers naming members, by workspace: or a matching range; not a linked \
         dependency, a missing member, the project itself or a registry package",
    );
    assert_eq!(
        link_names(InstallOmitPolicy {
            dev: true,
            optional: false,
        }),
        ["@test/extra", "@test/icons", "@test/theme", "@test/tooling"],
        "a peer also declared as a devDependency is linked as a peer when dev \
         dependencies are left out",
    );
    assert_eq!(
        link_names(InstallOmitPolicy {
            dev: false,
            optional: true,
        }),
        ["@test/both", "@test/extra", "@test/icons", "@test/theme"],
        "with optional dependencies left out, a peer whose optionalDependencies entry \
         overrides its dependencies entry is linked, and an optional peer stays for the \
         install to leave out, so the lockfile doesn't depend on the omit policy",
    );
    assert!(
        super::super::workspace::own_workspace_peer_links(
            &pkg,
            &workspace,
            &super::super::workspace::members_by_name(&all_members),
            InstallOmitPolicy::default(),
        )
        .0
        .iter()
        .all(|link| link.optional == (link.link_name == "@test/extra")),
        "only the peer its manifest marks optional is linked as optional",
    );
}

fn root_record(root: &Path) -> Option<serde_json::Value> {
    std::fs::read_to_string(root.join(".lpm/workspace-root-links.json"))
        .ok()
        .map(|content| serde_json::from_str(&content).unwrap())
}

fn set_root_dependencies(root: &Path, dependencies: serde_json::Value) {
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("package.json")).unwrap()).unwrap();
    manifest["dependencies"] = dependencies;
    std::fs::write(root.join("package.json"), manifest.to_string()).unwrap();
}

#[test]
fn a_root_link_a_member_install_made_is_repaired_under_a_name_the_root_declares() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );
    set_root_dependencies(root, serde_json::json!({ "@test/core": "workspace:*" }));
    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");
    let dist1 = core_dir.join("dist1");
    let dist2 = core_dir.join("dist2");
    std::fs::create_dir_all(&dist1).unwrap();
    std::fs::create_dir_all(&dist2).unwrap();
    let with_source = |source: &Path| WorkspaceMemberLink {
        source_dir: source.to_path_buf(),
        ..member_link("@test/core", &core_dir)
    };

    link_workspace_members(&app_dir, &[with_source(&dist1)], &Default::default()).unwrap();
    link_workspace_members(&app_dir, &[with_source(&dist2)], &Default::default()).unwrap();

    assert_eq!(
        std::fs::canonicalize(root.join("node_modules/@test/core")).unwrap(),
        dist2.canonicalize().unwrap(),
        "the root hasn't installed the name it declares; the member install made the link",
    );
}

#[test]
fn the_roots_own_install_clears_the_record_of_member_links() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );
    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");
    let members = [member_link("@test/core", &core_dir)];
    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();
    assert!(root_record(root).is_some());

    link_workspace_members(root, &[], &Default::default()).unwrap();

    assert!(root_record(root).is_none());
}

#[test]
fn a_root_link_without_a_record_into_its_own_member_is_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );
    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");
    let old_dist = core_dir.join("dist");
    let build = core_dir.join("build");
    std::fs::create_dir_all(&old_dist).unwrap();
    std::fs::create_dir_all(&build).unwrap();
    std::fs::create_dir_all(root.join("node_modules")).unwrap();
    lpm_linker::link_workspace_member(&root.join("node_modules"), "@test/core", &old_dist).unwrap();

    let members = [WorkspaceMemberLink {
        source_dir: build.clone(),
        ..member_link("@test/core", &core_dir)
    }];
    link_workspace_members(&app_dir, &members, &Default::default()).unwrap();

    assert_eq!(
        std::fs::canonicalize(root.join("node_modules/@test/core")).unwrap(),
        build.canonicalize().unwrap(),
        "a link an earlier release made into the member's old output is repointed",
    );
}

#[cfg(unix)]
#[test]
fn a_symlinked_or_unreadable_record_never_vouches_for_a_link_or_is_overwritten() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
            ("@test/vendor", "packages/vendor"),
            ("@test/other", "packages/other"),
        ],
    );
    let app_dir = root.join("packages/app");
    let core_dir = root.join("packages/core");
    let vendor_dir = root.join("packages/vendor");
    std::fs::create_dir_all(root.join("node_modules")).unwrap();
    lpm_linker::link_workspace_member(&root.join("node_modules"), "@test/core", &vendor_dir)
        .unwrap();
    std::fs::create_dir_all(root.join(".lpm")).unwrap();
    let crafted = dir.path().join("crafted.json");
    std::fs::write(&crafted, r#"{"links":{"@test/core":"packages/vendor"}}"#).unwrap();
    std::os::unix::fs::symlink(&crafted, root.join(".lpm/workspace-root-links.json")).unwrap();

    link_workspace_members(
        &app_dir,
        &[member_link("@test/core", &core_dir)],
        &Default::default(),
    )
    .unwrap();
    assert_eq!(
        std::fs::canonicalize(root.join("node_modules/@test/core")).unwrap(),
        vendor_dir.canonicalize().unwrap(),
        "a symlinked record isn't trusted",
    );

    std::fs::remove_file(root.join(".lpm/workspace-root-links.json")).unwrap();
    let record = root.join(".lpm/workspace-root-links.json");
    std::fs::write(&record, r#"{"links":{"@test/kept":"packages/kept"}}"#).unwrap();
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = std::fs::read_to_string(&record).is_err();
    let other_dir = root.join("packages/other");
    link_workspace_members(
        &app_dir,
        &[member_link("@test/other", &other_dir)],
        &Default::default(),
    )
    .unwrap();
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
    if unreadable {
        assert_eq!(
            root_record(root).unwrap(),
            serde_json::json!({ "links": { "@test/kept": "packages/kept" } }),
            "an unreadable record is left as it is",
        );
    }
    assert_eq!(
        std::fs::canonicalize(root.join("node_modules/@test/other")).unwrap(),
        other_dir.canonicalize().unwrap(),
    );
}

#[test]
fn a_project_nested_in_a_member_never_writes_the_roots_node_modules() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );
    let demo_dir = root.join("packages/app/examples/demo");
    std::fs::create_dir_all(&demo_dir).unwrap();
    std::fs::write(
        demo_dir.join("package.json"),
        r#"{"name":"demo","version":"0.0.0"}"#,
    )
    .unwrap();
    let core_dir = root.join("packages/core");

    link_workspace_members(
        &demo_dir,
        &[member_link("@test/core", &core_dir)],
        &Default::default(),
    )
    .unwrap();

    assert!(
        !root.join("node_modules/@test/core").exists(),
        "only a declared member's install holds the root's install lock",
    );
}

#[test]
fn own_workspace_peer_links_report_a_required_peer_in_a_workspace_without_members() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("package.json"),
        serde_json::json!({
            "private": true,
            "workspaces": ["packages/*"],
            "peerDependencies": { "@test/gone": "workspace:*" }
        })
        .to_string(),
    )
    .unwrap();
    let pkg = lpm_workspace::read_package_json(&root.join("package.json")).unwrap();
    let workspace = lpm_workspace::discover_workspace(root).unwrap().unwrap();
    let all_members = super::super::workspace::all_workspace_members(Some(&workspace)).unwrap();
    assert!(all_members.is_empty());

    let (links, warnings) = super::super::workspace::own_workspace_peer_links(
        &pkg,
        &workspace,
        &super::super::workspace::members_by_name(&all_members),
        InstallOmitPolicy::default(),
    );

    assert!(links.is_empty());
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0].contains("not linking peer @test/gone"),
        "{warnings:?}"
    );
}

// ────────────────────────────────────────────────────────────────────
// `lpm install` resolves devDependencies.
// `lpm install -D vitest` must land vitest in the manifest and then
// resolve and link it. These tests pin the merge contract used
// right after `let mut deps = pkg.dependencies.clone();`.
// ────────────────────────────────────────────────────────────────────

/// Reproduces the exact merge step that `run_with_options` performs
/// immediately after cloning `pkg.dependencies`. Kept in sync with the
/// inline loop in `run_with_options` — if the production code moves to
/// a helper, point this test at it.
fn merge_dev_dependencies_into_deps(
    deps: &mut HashMap<String, String>,
    dev_deps: &HashMap<String, String>,
) {
    for (name, range) in dev_deps {
        deps.entry(name.clone()).or_insert_with(|| range.clone());
    }
}

#[test]
fn install_merges_dev_dependencies_into_resolver_input() {
    let mut deps: HashMap<String, String> = [("react".to_string(), "^18.0.0".to_string())].into();
    let dev_deps: HashMap<String, String> = [("vitest".to_string(), "^1.0.0".to_string())].into();

    merge_dev_dependencies_into_deps(&mut deps, &dev_deps);

    assert_eq!(deps.len(), 2);
    assert_eq!(deps.get("react").map(String::as_str), Some("^18.0.0"));
    assert_eq!(deps.get("vitest").map(String::as_str), Some("^1.0.0"));
}

#[test]
fn install_merge_lets_dependencies_win_on_conflict() {
    // If the same name appears in both sections, `dependencies` wins.
    // This mirrors the production-contract intuition: devDeps must not
    // shadow the explicit `dependencies` declaration even if someone
    // accidentally adds a second entry.
    let mut deps: HashMap<String, String> = [("lodash".to_string(), "^4.17.0".to_string())].into();
    let dev_deps: HashMap<String, String> = [("lodash".to_string(), "^3.0.0".to_string())].into();

    merge_dev_dependencies_into_deps(&mut deps, &dev_deps);

    assert_eq!(deps.len(), 1);
    assert_eq!(
        deps.get("lodash").map(String::as_str),
        Some("^4.17.0"),
        "dependencies must win over devDependencies on conflict"
    );
}

#[test]
fn install_merge_is_noop_when_dev_dependencies_empty() {
    let mut deps: HashMap<String, String> = [("react".to_string(), "^18.0.0".to_string())].into();
    let original = deps.clone();
    let dev_deps: HashMap<String, String> = HashMap::new();

    merge_dev_dependencies_into_deps(&mut deps, &dev_deps);

    assert_eq!(deps, original);
}

#[test]
fn install_merge_populates_deps_when_only_dev_dependencies_declared() {
    // `lpm install -D vitest` on a project with no regular deps must
    // still produce a non-empty resolver input — this is the exact
    // case the pre-bug silently no-op'd.
    let mut deps: HashMap<String, String> = HashMap::new();
    let dev_deps: HashMap<String, String> = [("vitest".to_string(), "^1.0.0".to_string())].into();

    merge_dev_dependencies_into_deps(&mut deps, &dev_deps);

    assert_eq!(deps.len(), 1);
    assert_eq!(deps.get("vitest").map(String::as_str), Some("^1.0.0"));
}

#[test]
fn install_merge_mirrors_production_call_site_against_live_manifest() {
    // Parse a representative package.json through the same typed reader
    // the install path uses, then run the merge and assert the result.
    // This catches regressions where `pkg.dev_dependencies` stops being
    // parsed (e.g., serde rename drift) — a higher-layer guard than
    // the three HashMap-level tests above.
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    std::fs::write(
        &pkg_path,
        r#"{
            "name": "proj",
            "dependencies": { "react": "^18.0.0" },
            "devDependencies": { "vitest": "^1.0.0", "tsup": "^8.0.0" }
        }"#,
    )
    .unwrap();

    let pkg = lpm_workspace::read_package_json(&pkg_path).unwrap();
    let mut deps = pkg.dependencies.clone();
    merge_dev_dependencies_into_deps(&mut deps, &pkg.dev_dependencies);

    assert_eq!(
        deps.len(),
        3,
        "react + vitest + tsup must all flow into the resolver input"
    );
    assert!(deps.contains_key("react"));
    assert!(deps.contains_key("vitest"));
    assert!(deps.contains_key("tsup"));
}

// ────────────────────────────────────────────────────────────────────
// (): multi-member confirmation prompt.
//
// The bypass tests pin the CI/script-safe paths, and the PTY-backed
// test below exercises the real interactive "decline → abort" branch
// through `stdin.is_terminal()` + `read_line`.
// ────────────────────────────────────────────────────────────────────

#[test]
fn confirm_multi_member_mutation_with_yes_flag_bypasses_prompt() {
    let _lock = confirm_prompt_test_lock();
    let manifests = vec![
        PathBuf::from("/tmp/workspace/packages/a/package.json"),
        PathBuf::from("/tmp/workspace/packages/b/package.json"),
    ];
    let result = confirm_multi_member_mutation(
        MemberMutation::Add,
        1,
        &manifests,
        /* yes */ true,
        false,
    );
    assert!(
        result.is_ok(),
        "--yes must bypass the prompt and return Ok regardless of stdin state"
    );
}

#[test]
fn confirm_multi_member_mutation_in_json_mode_bypasses_prompt() {
    let _lock = confirm_prompt_test_lock();
    let manifests = vec![
        PathBuf::from("/tmp/workspace/packages/a/package.json"),
        PathBuf::from("/tmp/workspace/packages/b/package.json"),
    ];
    let result = confirm_multi_member_mutation(
        MemberMutation::Remove,
        2,
        &manifests,
        /* yes */ false,
        /* json_output */ true,
    );
    assert!(
        result.is_ok(),
        "JSON mode must bypass the prompt — agents get a single parseable result"
    );
}

#[test]
fn confirm_multi_member_mutation_with_non_tty_stdin_bypasses_prompt() {
    let _lock = confirm_prompt_test_lock();
    // When tests run under `cargo nextest run`, the process's stdin is
    // piped (NOT a TTY). That alone must bypass the prompt. If this
    // test ever hangs, the non-TTY bypass is broken and would also
    // hang real CI invocations of `lpm install --filter "ui-*"`.
    let manifests = vec![
        PathBuf::from("/tmp/workspace/packages/a/package.json"),
        PathBuf::from("/tmp/workspace/packages/b/package.json"),
    ];
    let result = confirm_multi_member_mutation(
        MemberMutation::Add,
        1,
        &manifests,
        /* yes */ false,
        /* json_output */ false,
    );
    assert!(
        result.is_ok(),
        "non-TTY stdin must bypass the prompt so scripted / CI invocations don't hang. \
         If this test hangs or fails, `is_terminal()` on stdin returned true under test \
         harness and the CI bypass is broken."
    );
}

#[test]
fn confirm_multi_member_mutation_accepts_empty_manifest_list() {
    let _lock = confirm_prompt_test_lock();
    // Defensive: callers only invoke this when `multi_member == true`
    // (length ≥ 2), but the helper must still behave sanely on 0-1
    // entries rather than panicking or over-indexing.
    let empty: Vec<PathBuf> = Vec::new();
    let result = confirm_multi_member_mutation(MemberMutation::Add, 0, &empty, true, false);
    assert!(
        result.is_ok(),
        "empty manifest list with --yes must not error"
    );
}

#[cfg(unix)]
#[test]
fn confirm_multi_member_mutation_decline_on_tty_is_a_declined_confirmation() {
    let manifests = vec![
        PathBuf::from("/tmp/workspace/packages/a/package.json"),
        PathBuf::from("/tmp/workspace/packages/b/package.json"),
    ];

    let err = with_tty_stdin_input("n\n", || {
        confirm_multi_member_mutation(
            MemberMutation::Remove,
            2,
            &manifests,
            /* yes */ false,
            /* json_output */ false,
        )
        .unwrap_err()
    });

    match err {
        LpmError::ConfirmationDeclined(message) => {
            assert!(message.contains("aborted by user"));
            assert!(message.contains("no package.json was modified"));
            assert!(message.contains("\"n\""));
        }
        other => panic!("expected a declined confirmation, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn confirm_multi_member_mutation_without_an_answer_on_tty_requires_yes() {
    let manifests = vec![
        PathBuf::from("/tmp/workspace/packages/a/package.json"),
        PathBuf::from("/tmp/workspace/packages/b/package.json"),
    ];

    // Ctrl-D at the start of a line is end of input on a canonical-mode TTY.
    let err = with_tty_stdin_input("\u{4}", || {
        confirm_multi_member_mutation(
            MemberMutation::Add,
            3,
            &manifests,
            /* yes */ false,
            /* json_output */ false,
        )
        .unwrap_err()
    });

    assert_eq!(err.error_code(), "confirmation_required");
    assert_eq!(
        err.to_string(),
        "`lpm install` needs `--yes` to add 3 package(s) across 2 workspace members without asking"
    );
}

fn member_link(name: &str, dir: &Path) -> WorkspaceMemberLink {
    WorkspaceMemberLink {
        name: name.to_string(),
        link_name: name.to_string(),
        version: "1.0.0".to_string(),
        package_dir: dir.to_path_buf(),
        source_dir: dir.to_path_buf(),
        optional: false,
    }
}

#[test]
fn file_link_member_extraction_skips_canonicalization_without_local_path_deps() {
    let members: Vec<WorkspaceMemberLink> = (0..8)
        .map(|index| {
            member_link(
                &format!("member-{index}"),
                Path::new(&format!("/workspace/packages/member-{index}")),
            )
        })
        .collect();
    let mut deps = HashMap::from([
        ("react".to_string(), "^19.0.0".to_string()),
        ("lodash".to_string(), "npm:lodash@4".to_string()),
    ]);
    let mut workspace_member_deps = vec![members[0].clone()];
    let canonicalized = std::cell::Cell::new(0usize);

    pre_extract_file_link_workspace_members_with(
        &mut deps,
        &mut workspace_member_deps,
        &members,
        Path::new("/workspace/packages/member-0"),
        true,
        |path| {
            canonicalized.set(canonicalized.get() + 1);
            Ok(path.to_path_buf())
        },
    );

    assert_eq!(
        canonicalized.get(),
        0,
        "an importer without file:/link: deps must not canonicalize every workspace member",
    );
    assert_eq!(deps.len(), 2);
    assert_eq!(workspace_member_deps.len(), 1);
}

#[test]
fn file_link_member_extraction_links_local_path_deps_that_resolve_to_members() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let foo_dir = root.join("packages/foo");
    let bar_dir = root.join("packages/bar");
    let outside_dir = root.join("vendor/outside");
    for path in [&foo_dir, &bar_dir, &outside_dir] {
        std::fs::create_dir_all(path).unwrap();
    }
    std::fs::write(root.join("vendor/archive.tgz"), b"not a directory").unwrap();
    let members = vec![member_link("foo", &foo_dir), member_link("bar", &bar_dir)];
    let mut deps = HashMap::from([
        ("alias-foo".to_string(), "file:./packages/foo".to_string()),
        (
            "bar".to_string(),
            "link:./packages/../packages/bar".to_string(),
        ),
        ("outside".to_string(), "link:./vendor/outside".to_string()),
        (
            "archive".to_string(),
            "file:./vendor/archive.tgz".to_string(),
        ),
        ("missing".to_string(), "file:./packages/missing".to_string()),
        ("react".to_string(), "^19.0.0".to_string()),
    ]);
    let mut workspace_member_deps = vec![members[1].clone()];

    pre_extract_file_link_workspace_members(
        &mut deps,
        &mut workspace_member_deps,
        &members,
        &root,
        true,
    );

    let mut remaining: Vec<&str> = deps.keys().map(String::as_str).collect();
    remaining.sort_unstable();
    assert_eq!(remaining, vec!["archive", "missing", "outside", "react"]);
    let links: Vec<(&str, &str)> = workspace_member_deps
        .iter()
        .map(|member| (member.link_name.as_str(), member.name.as_str()))
        .collect();
    assert_eq!(
        links,
        vec![("bar", "bar"), ("alias-foo", "foo")],
        "an alias gets its own link and a duplicate of an existing (name, realpath) link is dropped",
    );
}

fn package_json(value: serde_json::Value) -> lpm_workspace::PackageJson {
    serde_json::from_value(value).unwrap()
}

#[test]
fn the_lockfile_records_an_own_peer_only_as_the_exact_member_under_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let project_dir = dir.path().join("packages/app");
    let provider_dir = dir.path().join("packages/provider");
    let peer = member_link("@test/provider", &provider_dir);
    let lockfile_with = |root: lpm_lockfile::LockedRootResolution, ambient: bool| {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile
            .root_resolutions
            .insert("@test/provider".to_string(), root);
        if ambient {
            lockfile.ambient_peer_installs = vec!["@test/provider".to_string()];
        }
        lockfile
    };
    let exact = lpm_lockfile::LockedRootResolution {
        instance_id: None,
        package: "@test/provider".to_string(),
        version: "1.0.0".to_string(),
        source: Some("directory+../provider".to_string()),
    };
    let records = |lockfile: &lpm_lockfile::Lockfile| {
        super::super::workspace::lockfile_records_own_peer(lockfile, &project_dir, &peer)
    };

    assert!(records(&lockfile_with(exact.clone(), false)));
    assert!(
        !records(&lockfile_with(exact.clone(), true)),
        "a dependency's automatic peer"
    );
    assert!(!records(&lpm_lockfile::Lockfile::new()), "no root");
    for (field, root) in [
        (
            "version",
            lpm_lockfile::LockedRootResolution {
                version: "2.0.0".to_string(),
                ..exact.clone()
            },
        ),
        (
            "package",
            lpm_lockfile::LockedRootResolution {
                package: "@test/other".to_string(),
                ..exact.clone()
            },
        ),
        (
            "registry source",
            lpm_lockfile::LockedRootResolution {
                source: Some("registry+https://registry.npmjs.org".to_string()),
                ..exact.clone()
            },
        ),
        (
            "another directory",
            lpm_lockfile::LockedRootResolution {
                source: Some("directory+../elsewhere".to_string()),
                ..exact
            },
        ),
    ] {
        assert!(!records(&lockfile_with(root, false)), "{field}");
    }
}

#[test]
fn a_root_under_a_peer_name_is_stray_unless_the_project_installs_exactly_that_root() {
    let dir = tempfile::tempdir().unwrap();
    let project_dir = dir.path().join("packages/app");
    let provider_dir = dir.path().join("packages/provider");
    let peer = member_link("@test/provider", &provider_dir);
    let unbuilt_projection = WorkspaceMemberLink {
        source_dir: provider_dir.join("dist"),
        ..peer.clone()
    };
    let lockfile = |name: &str, ambient: bool| {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.root_resolutions.insert(
            name.to_string(),
            lpm_lockfile::LockedRootResolution {
                instance_id: None,
                package: "@test/provider".to_string(),
                version: "1.0.0".to_string(),
                source: Some("directory+../provider".to_string()),
            },
        );
        if ambient {
            lockfile.ambient_peer_installs = vec![name.to_string()];
        }
        lockfile
    };
    let manifest = |declared_in: Option<&str>| {
        let mut manifest = serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "peerDependencies": { "@test/provider": "workspace:*" }
        });
        if let Some(field) = declared_in {
            manifest[field] = serde_json::json!({ "@test/provider": "workspace:*" });
        }
        package_json(manifest)
    };
    let stray = |lockfile: &lpm_lockfile::Lockfile,
                 pkg: &lpm_workspace::PackageJson,
                 own_peers: &[WorkspaceMemberLink]| {
        super::super::workspace::stray_peer_root(lockfile, &project_dir, pkg, own_peers)
            .map(|stray| stray.name.to_string())
    };
    let own_peers = std::slice::from_ref(&peer);

    assert_eq!(
        stray(
            &lockfile("@test/provider", false),
            &manifest(None),
            own_peers
        ),
        None
    );
    assert_eq!(
        stray(&lockfile("@test/provider", true), &manifest(None), &[]),
        None,
        "a dependency's automatic peer"
    );
    for field in ["dependencies", "devDependencies", "optionalDependencies"] {
        assert_eq!(
            stray(
                &lockfile("@test/provider", false),
                &manifest(Some(field)),
                &[]
            ),
            None,
            "declared in {field}"
        );
    }
    assert_eq!(
        stray(&lockfile("@test/other", false), &manifest(None), &[]),
        None,
        "not a peer name"
    );
    assert_eq!(
        stray(&lockfile("@test/provider", false), &manifest(None), &[]),
        Some("@test/provider".to_string()),
        "no own peer of that name"
    );
    assert_eq!(
        stray(
            &lockfile("@test/provider", false),
            &manifest(None),
            std::slice::from_ref(&unbuilt_projection)
        ),
        Some("@test/provider".to_string()),
        "a peer whose publish directory isn't built is never installed from its member"
    );
}

#[test]
fn a_peers_dependencies_from_outside_the_workspace_are_found_through_its_workspace_closure() {
    let root = PathBuf::from("/workspace");
    let workspace = |root_dependencies: serde_json::Value,
                     members: &[(&str, &str, serde_json::Value)]| {
        lpm_workspace::Workspace {
            root: root.clone(),
            root_package: package_json(serde_json::json!({
                "name": "monorepo",
                "version": "1.0.0",
                "dependencies": root_dependencies,
            })),
            members: members
                .iter()
                .map(
                    |(name, version, dependencies)| lpm_workspace::WorkspaceMember {
                        path: root.join("packages").join(name),
                        package: package_json(serde_json::json!({
                            "name": name,
                            "version": version,
                            "dependencies": dependencies,
                        })),
                    },
                )
                .collect(),
        }
    };
    let peer = member_link("provider", &root.join("packages/provider"));
    let leaves_dependencies = |provider: serde_json::Value, util: serde_json::Value| {
        super::super::workspace::peer_has_external_dependencies(
            &workspace(
                serde_json::json!({}),
                &[("provider", "1.0.0", provider), ("util", "1.0.0", util)],
            ),
            &peer,
        )
    };
    let none = || serde_json::json!({});

    assert!(!leaves_dependencies(none(), none()));
    assert!(!leaves_dependencies(
        serde_json::json!({ "util": "workspace:*" }),
        none()
    ));
    assert!(
        !leaves_dependencies(serde_json::json!({ "util": "^1.0.0" }), none()),
        "a range the member satisfies"
    );
    assert!(
        leaves_dependencies(
            serde_json::json!({ "util": "workspace:*" }),
            serde_json::json!({ "zz-leaf": "1.0.0" })
        ),
        "through a workspace dependency"
    );
    assert!(
        !leaves_dependencies(
            serde_json::json!({ "util": "workspace:*" }),
            serde_json::json!({ "provider": "workspace:*" })
        ),
        "a cycle ends"
    );
    for spec in [
        "^2.0.0",
        "github:acme/util",
        "file:../../vendor/util",
        "https://example.com/util.tgz",
        "npm:zz-leaf@1.0.0",
    ] {
        assert!(
            leaves_dependencies(serde_json::json!({ "util": spec }), none()),
            "{spec}"
        );
    }

    let root_peer = member_link("monorepo", &root);
    assert!(
        super::super::workspace::peer_has_external_dependencies(
            &workspace(serde_json::json!({ "zz-leaf": "1.0.0" }), &[]),
            &root_peer,
        ),
        "a peer on the workspace root"
    );
}

#[test]
fn a_declared_name_holds_only_against_another_member() {
    let dir = tempfile::tempdir().unwrap();
    let member_dir = |name: &str| dir.path().join("packages").join(name);
    let pkg = package_json(serde_json::json!({
        "name": "app",
        "version": "1.0.0",
        "dependencies": {
            "a": "workspace:*",
            "c": "file:../../vendor/c",
            "e": "file:packages/e",
            "f": "link:packages/f/dist"
        },
        "devDependencies": { "b": "^1.0.0" },
    }));
    let declared = super::super::workspace::DeclaredNames::new(
        dir.path(),
        &pkg,
        &[
            member_link("a", &member_dir("a")),
            member_link("b", &member_dir("b")),
        ],
    );

    assert!(!declared.hold_against(&member_link("a", &member_dir("a"))));
    assert!(!declared.hold_against(&member_link("b", &member_dir("b"))));
    assert!(
        declared.hold_against(&WorkspaceMemberLink {
            link_name: "a".to_string(),
            ..member_link("other", &member_dir("other"))
        }),
        "another member under the declared name"
    );
    assert!(
        declared.hold_against(&member_link("c", &member_dir("c"))),
        "a name declared for a package outside the workspace"
    );
    assert!(!declared.hold_against(&member_link("d", &member_dir("d"))));
    assert!(
        !declared.hold_against(&member_link("e", &member_dir("e"))),
        "a file: declaration of the member's directory"
    );
    assert!(
        !declared.hold_against(&WorkspaceMemberLink {
            source_dir: member_dir("f").join("dist"),
            ..member_link("f", &member_dir("f"))
        }),
        "a link: declaration of the member's publish directory"
    );
}
