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

    let extracted = extract_matching_workspace_semver_deps(
        &mut deps,
        &super::super::workspace::WorkspaceMemberIndex::new(members),
    )
    .unwrap();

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

    let extracted = extract_matching_workspace_semver_deps(
        &mut deps,
        &super::super::workspace::WorkspaceMemberIndex::new(vec![member]),
    )
    .unwrap();

    assert!(extracted.is_empty());
    assert_eq!(deps.get("app").map(String::as_str), Some("^2.0.0"));
}

#[test]
fn ambiguous_duplicate_workspace_member_semver_dep_fails_closed() {
    let first = WorkspaceMemberLink {
        name: "internal-lib".to_string(),
        link_name: "internal-lib".to_string(),
        version: "1.0.0".to_string(),
        package_dir: PathBuf::from("packages/a"),
        source_dir: PathBuf::from("packages/a"),
        optional: false,
    };
    let second = WorkspaceMemberLink {
        name: "internal-lib".to_string(),
        link_name: "internal-lib".to_string(),
        version: "1.0.0".to_string(),
        package_dir: PathBuf::from("packages/b"),
        source_dir: PathBuf::from("packages/b"),
        optional: false,
    };
    let index = super::super::workspace::WorkspaceMemberIndex::new(vec![first, second]);

    let mut matching_deps = HashMap::from([("internal-lib".to_string(), "^1.0.0".to_string())]);
    let err = extract_matching_workspace_semver_deps(&mut matching_deps, &index)
        .expect_err("ambiguous duplicate workspace member must not silently fall back to registry");
    assert!(err.to_string().contains("multiple workspace members"));

    let mut non_matching_deps = HashMap::from([("internal-lib".to_string(), "^2.0.0".to_string())]);
    let extracted = extract_matching_workspace_semver_deps(&mut non_matching_deps, &index).unwrap();
    assert!(extracted.is_empty());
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

#[test]
fn extract_workspace_protocol_deps_leaves_relative_path_workspace_spec_for_path_linking() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("drizzle-kit", "drizzle-kit"),
            ("drizzle-seed", "drizzle-seed"),
        ],
    );
    std::fs::write(
        root.join("drizzle-seed/package.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "name": "drizzle-seed",
            "version": "1.0.0",
            "dependencies": {
                "drizzle-kit": "workspace:../drizzle-kit/dist"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let seed_dir = root.join("drizzle-seed");
    let pkg = lpm_workspace::read_package_json(&seed_dir.join("package.json")).unwrap();
    let mut deps = pkg.dependencies;
    let workspace = lpm_workspace::discover_workspace(&seed_dir)
        .unwrap()
        .unwrap();

    let extracted = extract_workspace_protocol_deps(&mut deps, &workspace)
        .expect("workspace:<relative-path> must not fail semver range validation");
    assert!(extracted.is_empty());
    assert_eq!(
        deps.get("drizzle-kit").map(String::as_str),
        Some("workspace:../drizzle-kit/dist")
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

#[test]
fn a_members_workspace_links_stay_in_its_own_node_modules() {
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

    let linked = link_workspace_members(
        &app_dir,
        &[member_link("@test/core", &core_dir)],
        &Default::default(),
    )
    .unwrap();

    assert_eq!(linked.linked, 1);
    assert_eq!(
        std::fs::canonicalize(app_dir.join("node_modules/@test/core")).unwrap(),
        core_dir.canonicalize().unwrap(),
    );
    assert!(
        !root.join("node_modules").exists(),
        "core's own install provides what its code resolves, so the root's node_modules is left alone",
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
            &root.join("packages/ui"),
            &pkg,
            &workspace,
            &super::super::workspace::WorkspaceMemberIndex::new(all_members.clone()),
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
            &root.join("packages/ui"),
            &pkg,
            &workspace,
            &super::super::workspace::WorkspaceMemberIndex::new(all_members.clone()),
            InstallOmitPolicy::default(),
        )
        .0
        .iter()
        .all(|link| link.optional == (link.link_name == "@test/extra")),
        "only the peer its manifest marks optional is linked as optional",
    );
}

#[test]
fn the_roots_own_install_removes_an_earlier_record_of_member_links() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/core", "packages/core"),
        ],
    );
    let record = root.join(".lpm/workspace-root-links.json");
    std::fs::create_dir_all(record.parent().unwrap()).unwrap();
    std::fs::write(&record, r#"{"links":{"@test/core":"packages/core"}}"#).unwrap();

    link_workspace_members(root, &[], &Default::default()).unwrap();

    assert!(!record.exists());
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
        root,
        &pkg,
        &workspace,
        &super::super::workspace::WorkspaceMemberIndex::new(all_members),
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
        &super::super::workspace::WorkspaceMemberIndex::new(members),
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
        &super::super::workspace::WorkspaceMemberIndex::new(members),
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

#[test]
fn a_member_an_ambient_peer_instance_reaches_counts_with_optional_dependencies_left_out() {
    let dir = tempfile::tempdir().unwrap();
    let write = |relative: &str, contents: &str| {
        let path = dir.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    };
    write(
        "package.json",
        r#"{"name":"ws-root","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"host-pkg":"1.0.0","side-pkg":"1.0.0"}}"#,
    );
    write(
        "packages/member-a/package.json",
        r#"{"name":"peer-pkg","version":"1.0.0"}"#,
    );
    write(
        "packages/other-member/package.json",
        r#"{"name":"other","version":"1.0.0"}"#,
    );
    // A standalone lockfile records the ambient peer installs at its top
    // level. `host-pkg` reaches the ambient `peer-pkg` (the folder of
    // `member-a`, an optional peer of `peer-consumer`); `side-pkg` reaches
    // another, optional `peer-pkg` instance that the root doesn't link, and
    // through it `other-member`.
    let integrity = "sha512-P89FTDdrP04LGOE936XHhRWAWOFZT3NozKKk1byTY3bLEE4RwcJxRXbix144Uk+4osg9f6DONY5kuZnAHaQ3mg==";
    let fingerprint = format!("sha256-{}", "0".repeat(64));
    let id = |digit: char| digit.to_string().repeat(64);
    let source_id = |source: &str| lpm_lockfile::Source::parse(source).unwrap().source_id();
    write(
        "lpm.lock",
        &format!(
            r#"ambient-peer-installs = ["peer-pkg"]

[metadata]
lockfile-version = 14
resolved-with = "greedy-fusion"

[importers."."]
auto-install-peers = true

[importers.".".dependencies]
host-pkg = "1.0.0"
side-pkg = "1.0.0"

[[packages]]
instance-id = "{host}"
name = "host-pkg"
version = "1.0.0"
source = "registry+https://registry.npmjs.org"
integrity = "{integrity}"
dependencies = ["peer-consumer@1.0.0", "peer-pkg@{member_a_source}"]

[packages.dependency-targets]
peer-consumer = "{consumer}"
peer-pkg = "{ambient}"

[[packages]]
instance-id = "{other}"
name = "other"
version = "1.0.0"
source = "directory+packages/other-member"
manifest-fingerprint = "{fingerprint}"

[[packages]]
instance-id = "{consumer}"
name = "peer-consumer"
version = "1.0.0"
source = "registry+https://registry.npmjs.org"
integrity = "{integrity}"

[[packages.peer-edges]]
local-name = "peer-pkg"
target-name = "peer-pkg"
target-version = "1.0.0"
target-wrapper-id = "{member_a_source}"
optional = true

[packages.peer-targets]
peer-pkg = "{ambient}"

[[packages]]
instance-id = "{ambient}"
name = "peer-pkg"
version = "1.0.0"
source = "directory+packages/member-a"
manifest-fingerprint = "{fingerprint}"
optional = true

[[packages]]
instance-id = "{unlinked}"
name = "peer-pkg"
version = "2.0.0"
source = "registry+https://registry.npmjs.org"
integrity = "{integrity}"
dependencies = ["other@{other_member_source}"]
optional = true

[packages.dependency-targets]
other = "{other}"

[[packages]]
instance-id = "{side}"
name = "side-pkg"
version = "1.0.0"
source = "registry+https://registry.npmjs.org"
integrity = "{integrity}"
dependencies = ["peer-pkg@2.0.0"]

[packages.dependency-targets]
peer-pkg = "{unlinked}"

[root-resolutions.host-pkg]
instance-id = "{host}"
package = "host-pkg"
version = "1.0.0"
source = "registry+https://registry.npmjs.org"

[root-resolutions.side-pkg]
instance-id = "{side}"
package = "side-pkg"
version = "1.0.0"
source = "registry+https://registry.npmjs.org"

[root-resolutions.peer-pkg]
instance-id = "{ambient}"
package = "peer-pkg"
version = "1.0.0"
source = "directory+packages/member-a"
"#,
            host = id('1'),
            ambient = id('2'),
            side = id('3'),
            unlinked = id('4'),
            other = id('5'),
            consumer = id('6'),
            member_a_source = source_id("directory+packages/member-a"),
            other_member_source = source_id("directory+packages/other-member"),
        ),
    );
    let lockfile =
        lpm_lockfile::Lockfile::read_shared(&dir.path().join(lpm_lockfile::LOCKFILE_NAME))
            .expect("the lockfile parses");
    assert!(!lockfile.has_workspace_projections());
    let workspace = Arc::new(
        lpm_workspace::discover_workspace(dir.path())
            .unwrap()
            .unwrap(),
    );
    let linked = |omit_policy: InstallOmitPolicy| {
        let mut graph = member_closure::WorkspaceLinkGraph::new(&workspace, omit_policy).unwrap();
        let links = graph.links(0).to_vec();
        links
            .iter()
            .map(|&project| {
                graph
                    .path(project)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect::<Vec<_>>()
    };

    assert_eq!(
        linked(InstallOmitPolicy::default()),
        ["member-a", "other-member"]
    );
    assert_eq!(
        linked(InstallOmitPolicy {
            optional: true,
            ..InstallOmitPolicy::default()
        }),
        ["member-a"],
        "the root links the ambient peer although optional, and not the other instance of its name"
    );
}

fn write_member(root: &Path, dir: &str, manifest: serde_json::Value) {
    std::fs::write(
        root.join(dir).join("package.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

fn member_copy_context(
    root: &Path,
    project: &str,
    requested_v2_mode: bool,
) -> super::super::workspace::WorkspaceInstallContext {
    let project_dir = root.join(project);
    let pkg = lpm_workspace::read_package_json(&project_dir.join("package.json")).unwrap();
    let mut deps = super::super::manifest_install_deps(&pkg);
    super::super::workspace::prepare_workspace_install_context(
        &project_dir,
        &pkg,
        &mut deps,
        requested_v2_mode,
        InstallOmitPolicy::default(),
        true,
    )
    .unwrap()
}

fn sorted_link_names(members: &[WorkspaceMemberLink]) -> Vec<&str> {
    let mut names: Vec<&str> = members
        .iter()
        .map(|member| member.link_name.as_str())
        .collect();
    names.sort_unstable();
    names
}

#[test]
fn a_virtual_store_install_copies_the_members_dependencies_meta_marks_injected() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/lib", "packages/lib"),
            ("@test/core", "packages/core"),
            ("@test/linked", "packages/linked"),
            ("@test/peer", "packages/peer"),
            ("@test/optional-peer", "packages/optional-peer"),
        ],
    );
    write_member(
        root,
        "packages/app",
        serde_json::json!({
            "name": "@test/app",
            "version": "0.0.0",
            "dependencies": {
                "@test/lib": "workspace:*",
                "@test/core": "workspace:*",
                "@test/linked": "link:../linked"
            },
            "peerDependencies": {
                "@test/peer": "workspace:*",
                "@test/optional-peer": "workspace:*"
            },
            "peerDependenciesMeta": { "@test/optional-peer": { "optional": true } },
            "dependenciesMeta": {
                "@test/lib": { "injected": true },
                "@test/linked": { "injected": true },
                "@test/peer": { "injected": true },
                "@test/optional-peer": { "injected": true }
            }
        }),
    );

    let context = member_copy_context(root, "packages/app", true);
    assert_eq!(
        sorted_link_names(&context.direct_workspace_member_deps),
        ["@test/lib", "@test/peer"]
    );
    assert_eq!(
        sorted_link_names(&context.workspace_member_deps),
        ["@test/core", "@test/linked"]
    );
    assert_eq!(
        sorted_link_names(&context.own_workspace_peers.links),
        ["@test/optional-peer"]
    );
    let canonical = |dir: &str| root.join(dir).canonicalize().unwrap();
    assert_eq!(
        context.member_copy_folders.sources,
        [canonical("packages/lib"), canonical("packages/peer")]
    );
    assert!(
        context
            .own_workspace_peers
            .store_names
            .contains("@test/lib")
    );

    let store_v1 = member_copy_context(root, "packages/app", false);
    assert!(store_v1.direct_workspace_member_deps.is_empty());
    assert!(store_v1.member_copy_folders.is_empty());
}

#[test]
fn inject_workspace_packages_copies_what_a_copied_member_depends_on_but_not_its_dev_tools() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write_workspace_for_install_tests(
        root,
        &[
            ("@test/app", "packages/app"),
            ("@test/lib", "packages/lib"),
            ("@test/core", "packages/core"),
            ("@test/tooling", "packages/tooling"),
        ],
    );
    let root_manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("package.json")).unwrap()).unwrap();
    let mut root_manifest = root_manifest;
    root_manifest["lpm"] = serde_json::json!({ "injectWorkspacePackages": true });
    std::fs::write(root.join("package.json"), root_manifest.to_string()).unwrap();
    write_member(
        root,
        "packages/app",
        serde_json::json!({
            "name": "@test/app",
            "version": "0.0.0",
            "dependencies": { "@test/lib": "workspace:*" }
        }),
    );
    write_member(
        root,
        "packages/lib",
        serde_json::json!({
            "name": "@test/lib",
            "version": "0.0.0",
            "dependencies": { "@test/core": "workspace:*", "@test/app": "workspace:*" },
            "devDependencies": { "@test/tooling": "workspace:*" }
        }),
    );

    let context = member_copy_context(root, "packages/app", true);
    let canonical = |dir: &str| root.join(dir).canonicalize().unwrap();
    assert_eq!(
        context.member_copy_folders.sources,
        [canonical("packages/core"), canonical("packages/lib")],
        "the copies reach core but neither app itself nor lib's dev tooling"
    );
}

#[test]
fn a_nested_member_copy_registration_restores_the_outer_one_when_it_ends() {
    let dir = tempfile::tempdir().unwrap();
    let folders = |path: &str| {
        Arc::new(super::super::workspace::CopiedMemberFolders {
            all: HashSet::from([PathBuf::from(path)]),
            sources: vec![PathBuf::from(path)],
        })
    };
    let outer = folders("/outer");
    let _outer = super::super::workspace::MemberCopyRegistration::register(dir.path(), &outer);
    {
        let inner = folders("/inner");
        let _inner = super::super::workspace::MemberCopyRegistration::register(dir.path(), &inner);
        assert_eq!(
            super::super::workspace::member_copy_folders(dir.path()).sources,
            [PathBuf::from("/inner")]
        );
    }
    assert_eq!(
        super::super::workspace::member_copy_folders(dir.path()).sources,
        [PathBuf::from("/outer")]
    );
}

#[test]
fn member_copy_registrations_ending_out_of_order_keep_the_live_one_and_leave_none_behind() {
    let dir = tempfile::tempdir().unwrap();
    let folders = |path: &str| {
        Arc::new(super::super::workspace::CopiedMemberFolders {
            all: HashSet::from([PathBuf::from(path)]),
            sources: vec![PathBuf::from(path)],
        })
    };
    let first =
        super::super::workspace::MemberCopyRegistration::register(dir.path(), &folders("/first"));
    let second =
        super::super::workspace::MemberCopyRegistration::register(dir.path(), &folders("/second"));
    drop(first);
    assert_eq!(
        super::super::workspace::member_copy_folders(dir.path()).sources,
        [PathBuf::from("/second")],
        "the earlier registration ending leaves the live one"
    );
    drop(second);
    assert!(
        super::super::workspace::member_copy_folders(dir.path())
            .sources
            .is_empty(),
        "nothing registered stays behind once both end"
    );
}

#[test]
fn under_the_virtual_store_only_a_member_the_graph_roots_at_the_project_is_linked_there() {
    let project = tempfile::tempdir().unwrap();
    let lib_dir = project.path().join("packages/lib");
    std::fs::create_dir_all(&lib_dir).unwrap();
    std::fs::write(
        lib_dir.join("package.json"),
        r#"{"name":"lib","version":"1.0.0"}"#,
    )
    .unwrap();
    let lib = WorkspaceMemberLink {
        name: "lib".to_string(),
        link_name: "lib".to_string(),
        version: "1.0.0".to_string(),
        package_dir: lib_dir.clone(),
        source_dir: lib_dir,
        optional: false,
    };
    let mut reached = fake_pkg("lib", "1.0.0", false);
    reached.source = "directory+packages/lib".to_string();
    reached.root_link_names = Some(Vec::new());

    let mut linked = Vec::new();
    append_workspace_links_from_local_packages(
        project.path(),
        std::slice::from_ref(&reached),
        &mut linked,
        std::slice::from_ref(&lib),
        &[],
        true,
    );
    assert!(
        linked.is_empty(),
        "a member only a package reaches is linked from that package's entry"
    );

    append_workspace_links_from_local_packages(
        project.path(),
        std::slice::from_ref(&reached),
        &mut linked,
        std::slice::from_ref(&lib),
        &[],
        false,
    );
    assert_eq!(
        linked.len(),
        1,
        "store v1's copies find the members their graph holds at the root"
    );
    linked.clear();

    reached.root_link_names = Some(vec!["lib".to_string()]);
    append_workspace_links_from_local_packages(
        project.path(),
        std::slice::from_ref(&reached),
        &mut linked,
        std::slice::from_ref(&lib),
        &[],
        true,
    );
    assert_eq!(linked.len(), 1);
    assert_eq!(linked[0].link_name, "lib");
}

#[test]
fn linked_copy_warnings_name_one_directory_or_several_and_where_to_install() {
    let one = LinkedFolderCopies {
        links: vec!["tool".to_string()],
        links_with_dependencies: vec![("tool".to_string(), PathBuf::from("/work/vendor/tool"))],
        ..LinkedFolderCopies::default()
    };
    let messages = linked_folder_copy_messages(&one);
    assert!(messages[0].contains("as a copy, which this install links to its directory instead"));
    assert!(messages[1].contains("run `lpm install` in /work/vendor/tool"));

    let several = LinkedFolderCopies {
        members: vec!["a".to_string(), "b".to_string()],
        links_locked_without_manifest: vec!["later".to_string()],
        ..LinkedFolderCopies::default()
    };
    let messages = linked_folder_copy_messages(&several);
    assert!(
        messages[0].contains("as copies, which this install links to their directories instead")
    );
    assert!(
        messages[1].contains("`link:` dependency later from before its folder held a package.json")
    );
}

#[test]
fn a_link_folder_a_project_declares_through_a_catalog_is_declared() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"root","private":true,"workspaces":["packages/*"],
            "catalogs":{"default":{"tool":"link:../../vendor/tool"},
                        "named":{"gen":"link:../../vendor/gen"}}}"#,
    )
    .unwrap();
    let member_dir = root.join("packages/app");
    std::fs::create_dir_all(&member_dir).unwrap();
    std::fs::write(
        member_dir.join("package.json"),
        r#"{"name":"app","version":"1.0.0",
            "dependencies":{"tool":"catalog:"},"devDependencies":{"gen":"catalog:named"}}"#,
    )
    .unwrap();
    for folder in ["vendor/tool", "vendor/gen"] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }

    let declared = declared_link_folders(&member_dir);

    assert_eq!(
        declared,
        HashSet::from([root.join("vendor/tool"), root.join("vendor/gen")])
    );
}

#[test]
fn a_link_folder_a_lone_project_declares_through_its_own_catalog_is_declared() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let project = root.join("app");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"tool":"catalog:"},
            "catalogs":{"default":{"tool":"link:../vendor/tool"}}}"#,
    )
    .unwrap();
    std::fs::create_dir_all(root.join("vendor/tool")).unwrap();

    assert_eq!(
        declared_link_folders(&project),
        HashSet::from([root.join("vendor/tool")])
    );
}
