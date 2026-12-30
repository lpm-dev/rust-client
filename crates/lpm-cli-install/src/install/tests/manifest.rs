use super::*;

#[tokio::test]
async fn lpm_install_preflight_refetches_when_requested_version_is_missing_from_fresh_cache() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let cache_dir = tempfile::tempdir().unwrap();
    let package_name = lpm_common::PackageName::parse("@lpm.dev/acme.swift-logger").unwrap();
    let client = lpm_registry::RegistryClient::new()
        .with_base_url(server.uri())
        .with_cache_dir(Some(cache_dir.path().to_path_buf()));

    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/acme.swift-logger"))
        .respond_with(ResponseTemplate::new(200).set_body_json(make_metadata(&["1.0.0"], "1.0.0")))
        .expect(1)
        .mount(&server)
        .await;
    client.get_package_metadata(&package_name).await.unwrap();

    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/acme.swift-logger"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(make_metadata(&["1.0.0", "1.0.1"], "1.0.1")),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (metadata, resolved_version) =
        resolve_lpm_install_preflight(&client, &package_name, "1.0.1", None)
            .await
            .unwrap();

    assert_eq!(resolved_version, "1.0.1");
    assert!(metadata.versions.contains_key(&resolved_version));
}

#[tokio::test]
async fn lpm_install_preflight_with_before_preserves_publication_unavailable_without_latest_tag() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let cache_dir = tempfile::tempdir().unwrap();
    let package_name = lpm_common::PackageName::parse("@lpm.dev/acme.swift-logger").unwrap();
    let client = lpm_registry::RegistryClient::new()
        .with_base_url(server.uri())
        .with_cache_dir(Some(cache_dir.path().to_path_buf()));

    let mut metadata = make_metadata(&["1.0.0"], "1.0.0");
    metadata.dist_tags.clear();
    metadata.latest_version = None;
    metadata
        .time
        .insert("1.0.0".to_string(), "2025-01-01T00:00:00.000Z".to_string());
    if let Some(version) = metadata.versions.get_mut("1.0.0") {
        version.publication_status = Some("pending_review".to_string());
    }

    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/acme.swift-logger"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&metadata))
        .mount(&server)
        .await;

    let cutoff = lpm_resolver::parse_before_cutoff_nanos("2026-01-01").unwrap();
    let err = resolve_lpm_install_preflight(&client, &package_name, "*", Some(cutoff))
        .await
        .expect_err("package without latest dist-tag must remain unavailable under --before");
    assert!(
        matches!(err, LpmError::PublicationUnavailable(_)),
        "expected PublicationUnavailable, got {err:?}"
    );
}

#[tokio::test]
async fn lpm_install_preflight_with_before_caps_wildcard_at_latest_tag() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let cache_dir = tempfile::tempdir().unwrap();
    let package_name = lpm_common::PackageName::parse("@lpm.dev/acme.swift-logger").unwrap();
    let client = lpm_registry::RegistryClient::new()
        .with_base_url(server.uri())
        .with_cache_dir(Some(cache_dir.path().to_path_buf()));

    let mut metadata = make_metadata(&["1.0.0", "2.0.0"], "1.0.0");
    metadata
        .time
        .insert("1.0.0".to_string(), "2025-01-01T00:00:00.000Z".to_string());
    metadata
        .time
        .insert("2.0.0".to_string(), "2025-06-01T00:00:00.000Z".to_string());

    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/acme.swift-logger"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&metadata))
        .expect(1)
        .mount(&server)
        .await;

    let cutoff = lpm_resolver::parse_before_cutoff_nanos("2026-01-01").unwrap();
    let (_, resolved_version) =
        resolve_lpm_install_preflight(&client, &package_name, "*", Some(cutoff))
            .await
            .unwrap();
    assert_eq!(resolved_version, "1.0.0");
}

#[tokio::test]
async fn lpm_install_preflight_with_before_refetches_stale_cache_on_no_matching_version() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let cache_dir = tempfile::tempdir().unwrap();
    let package_name = lpm_common::PackageName::parse("@lpm.dev/acme.swift-logger").unwrap();
    let client = lpm_registry::RegistryClient::new()
        .with_base_url(server.uri())
        .with_cache_dir(Some(cache_dir.path().to_path_buf()));

    let mut stale = make_metadata(&["1.0.0"], "1.0.0");
    stale
        .time
        .insert("1.0.0".to_string(), "2025-01-01T00:00:00.000Z".to_string());
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/acme.swift-logger"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&stale))
        .expect(1)
        .mount(&server)
        .await;
    client.get_package_metadata(&package_name).await.unwrap();

    server.reset().await;
    let mut fresh = make_metadata(&["1.0.0", "2.0.0"], "2.0.0");
    fresh
        .time
        .insert("1.0.0".to_string(), "2025-01-01T00:00:00.000Z".to_string());
    fresh
        .time
        .insert("2.0.0".to_string(), "2025-06-01T00:00:00.000Z".to_string());
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/acme.swift-logger"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&fresh))
        .expect(1)
        .mount(&server)
        .await;

    let cutoff = lpm_resolver::parse_before_cutoff_nanos("2026-01-01").unwrap();
    let (_, resolved_version) =
        resolve_lpm_install_preflight(&client, &package_name, "^2.0.0", Some(cutoff))
            .await
            .unwrap();
    assert_eq!(resolved_version, "2.0.0");
}

// ── stage_packages_to_manifest behavior ─────────────────────
//
// These tests cover the stage step in isolation (no install pipeline,
// no transaction guard). The contract for stage:
//
// - Explicit Exact/Range/Wildcard/Workspace user input → write
// verbatim, mark `StagedKind::Final`.
// - Bare reinstall of an existing dep with no rewrite-forcing flag →
// do not touch the manifest, mark `StagedKind::Skipped` (no churn).
// - Bare or dist-tag for a new dep, OR existing dep with a flag →
// write `STAGE_PLACEHOLDER` ("*"), mark `StagedKind::Placeholder`.
// The placeholder is replaced by `finalize_packages_in_manifest`
// once the resolver returns the concrete version.
//
// The end-to-end smoke (placeholder → final spec) is exercised by the
// workflow tests in `tests/workflows/tests/install.rs`; these unit
// tests are the per-branch coverage for the stage logic.

#[test]
fn stage_explicit_exact_writes_to_dependencies_when_save_dev_false() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(&pkg_path, &serde_json::json!({"name": "demo"}));

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["react@18.2.0".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();

    let after = read_manifest(&pkg_path);
    assert_eq!(after["dependencies"]["react"], "18.2.0");
    assert!(after.get("devDependencies").is_none());
    assert_eq!(staged.entries.len(), 1);
    assert!(matches!(staged.entries[0].kind, StagedKind::Final));
    assert!(!staged.needs_finalize());
}

#[test]
fn stage_explicit_exact_writes_to_dev_dependencies_when_save_dev_true() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(&pkg_path, &serde_json::json!({"name": "demo"}));

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["vitest@1.0.0".to_string()],
        true,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();

    let after = read_manifest(&pkg_path);
    assert_eq!(after["devDependencies"]["vitest"], "1.0.0");
    assert!(after.get("dependencies").is_none());
    assert!(matches!(staged.entries[0].kind, StagedKind::Final));
}

#[test]
fn stage_preserves_existing_unrelated_entries() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "version": "1.0.0",
            "scripts": {"build": "tsup"},
            "dependencies": {"existing": "1.0.0"},
            "lpm": {"trustedDependencies": ["esbuild"]},
        }),
    );

    // Bare new dep → placeholder.
    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["new-pkg".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();

    let after = read_manifest(&pkg_path);
    assert_eq!(after["name"], "demo");
    assert_eq!(after["version"], "1.0.0");
    assert_eq!(after["scripts"]["build"], "tsup");
    assert_eq!(after["dependencies"]["existing"], "1.0.0");
    // Bare staging → placeholder, not the legacy `*` final write.
    assert_eq!(after["dependencies"]["new-pkg"], STAGE_PLACEHOLDER);
    assert_eq!(after["lpm"]["trustedDependencies"][0], "esbuild");
    assert!(matches!(staged.entries[0].kind, StagedKind::Placeholder));
    assert!(staged.needs_finalize());
}

#[test]
fn stage_handles_mixed_explicit_and_bare_specs() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(&pkg_path, &serde_json::json!({"name": "demo"}));

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &[
            "react@18.2.0".to_string(),
            "lodash@^4.17.0".to_string(),
            "no-version-spec".to_string(),
        ],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();

    let after = read_manifest(&pkg_path);
    // Explicit Exact + Range → preserved verbatim.
    assert_eq!(after["dependencies"]["react"], "18.2.0");
    assert_eq!(after["dependencies"]["lodash"], "^4.17.0");
    // Bare → placeholder (NOT the legacy `*` final write — finalize
    // would replace this with `^<resolved>`).
    assert_eq!(after["dependencies"]["no-version-spec"], STAGE_PLACEHOLDER);

    assert_eq!(staged.entries.len(), 3);
    assert!(matches!(staged.entries[0].kind, StagedKind::Final));
    assert!(matches!(staged.entries[1].kind, StagedKind::Final));
    assert!(matches!(staged.entries[2].kind, StagedKind::Placeholder));
}

#[test]
fn stage_explicit_spec_overwrites_existing_entry_with_same_name() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "dependencies": {"react": "17.0.0"},
        }),
    );

    // Explicit user spec → always rewrites, even when an entry exists.
    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["react@18.2.0".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();

    let after = read_manifest(&pkg_path);
    assert_eq!(after["dependencies"]["react"], "18.2.0");
    assert!(matches!(staged.entries[0].kind, StagedKind::Final));
}

/// row 12 (no churn): bare reinstall of an existing dep, no
/// rewrite-forcing flag → manifest is NOT touched, entry is Skipped.
#[test]
fn stage_bare_reinstall_of_existing_dep_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "dependencies": {"ms": "~2.1.3"},
        }),
    );

    let pre_bytes = std::fs::read(&pkg_path).unwrap();

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["ms".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();

    let post_bytes = std::fs::read(&pkg_path).unwrap();
    // The entry stays exactly as-is.
    assert_eq!(
        post_bytes, pre_bytes,
        "no-churn rule: bare reinstall of an existing dep must not rewrite the manifest"
    );
    let after = read_manifest(&pkg_path);
    assert_eq!(after["dependencies"]["ms"], "~2.1.3");
    assert!(matches!(staged.entries[0].kind, StagedKind::Skipped));
    assert!(!staged.needs_finalize());
}

/// A dist-tag install against an existing dep is NOT a "bare
/// reinstall" — the user typed `@latest`/`@beta`/`@next`, which is
/// explicit input asking for the current value of that tag. Stage must
/// keep the tag literal in the manifest so the resolver honors it, then
/// finalize rewrites the manifest with the resolved version.
///
/// Previously: `lpm install react@latest` on an existing `react: "17.0.0"`
/// entry would hit the Skipped branch and never update the manifest,
/// even though the resolver picked a new version.
#[test]
fn stage_dist_tag_on_existing_dep_writes_tag_literal_not_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "dependencies": {"react": "17.0.0"},
        }),
    );

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["react@latest".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();

    let after = read_manifest(&pkg_path);
    assert_eq!(
        after["dependencies"]["react"], "latest",
        "dist-tag against existing dep must stage the tag literal, not skip — \
         the resolver needs that literal to honor the user's requested tag"
    );
    assert!(
        matches!(staged.entries[0].kind, StagedKind::DistTag),
        "dist-tag intent must produce StagedKind::DistTag, not Skipped; \
         got: {:?}",
        staged.entries[0].kind
    );
}

/// bare reinstall of an existing dep WITH a rewrite-forcing
/// flag → write a placeholder, finalize will replace with the new
/// resolved-version-derived spec. This is the `--exact` opt-in path.
#[test]
fn stage_bare_reinstall_with_exact_flag_writes_placeholder() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "dependencies": {"ms": "~2.1.3"},
        }),
    );

    let flags = crate::save_spec::SaveFlags {
        exact: true,
        ..Default::default()
    };
    let staged = stage_packages_to_manifest(&pkg_path, &["ms".to_string()], false, flags).unwrap();

    let after = read_manifest(&pkg_path);
    // Existing entry was overwritten with the placeholder; finalize
    // would then replace it with the resolved exact version.
    assert_eq!(after["dependencies"]["ms"], STAGE_PLACEHOLDER);
    assert!(matches!(staged.entries[0].kind, StagedKind::Placeholder));
}

#[test]
fn stage_errors_when_manifest_missing() {
    let dir = tempfile::tempdir().unwrap();
    let absent = dir.path().join("does-not-exist").join("package.json");

    let result = stage_packages_to_manifest(
        &absent,
        &["foo".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    );

    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("no package.json"));
}

#[test]
fn stage_errors_on_malformed_input_without_overwriting() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    std::fs::write(&pkg_path, "{not valid json").unwrap();
    let original = std::fs::read_to_string(&pkg_path).unwrap();

    let result = stage_packages_to_manifest(
        &pkg_path,
        &["foo".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    );

    assert!(result.is_err(), "malformed manifest must error");
    // The corrupt file must be left unchanged.
    assert_eq!(std::fs::read_to_string(&pkg_path).unwrap(), original);
}

#[test]
fn stage_writes_atomic_pretty_json_with_trailing_newline() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    std::fs::write(&pkg_path, "{\n  \"name\": \"demo\"\n}\n").unwrap();

    stage_packages_to_manifest(
        &pkg_path,
        &["foo".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();

    let raw = std::fs::read_to_string(&pkg_path).unwrap();
    // Pretty-printed with indentation.
    assert!(raw.contains("  \"dependencies\""));
    // Trailing newline.
    assert!(raw.ends_with('\n'));

    // Empty `{}` has no style and must also write pretty 2-space JSON with trailing newline.
    let empty_pkg = dir.path().join("empty-package.json");
    std::fs::write(&empty_pkg, "{}").unwrap();
    stage_packages_to_manifest(
        &empty_pkg,
        &["foo".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();
    let empty_raw = std::fs::read_to_string(&empty_pkg).unwrap();
    assert!(empty_raw.contains("  \"dependencies\""));
    assert!(empty_raw.ends_with('\n'));
}

// ── finalize_packages_in_manifest behavior ──────────────────

/// Helper: build a `name → Version` map from `(name, version_str)` pairs.
fn make_resolved(pairs: &[(&str, &str)]) -> HashMap<String, lpm_semver::Version> {
    pairs
        .iter()
        .map(|(n, v)| ((*n).to_string(), lpm_semver::Version::parse(v).unwrap()))
        .collect()
}

/// end-to-end (stage → finalize): bare install of a fresh dep
/// gets a placeholder at stage, then `^<resolved>` after finalize.
#[test]
fn finalize_bare_replaces_placeholder_with_caret_resolved() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(&pkg_path, &serde_json::json!({"name": "demo"}));

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["ms".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();
    // Sanity: stage left a placeholder.
    assert_eq!(
        read_manifest(&pkg_path)["dependencies"]["ms"],
        STAGE_PLACEHOLDER
    );

    let resolved = make_resolved(&[("ms", "2.1.3")]);
    finalize_packages_in_manifest(
        &staged,
        &resolved,
        crate::save_spec::SaveFlags::default(),
        crate::save_spec::SaveConfig::default(),
    )
    .unwrap();

    let after = read_manifest(&pkg_path);
    assert_eq!(
        after["dependencies"]["ms"], "^2.1.3",
        "finalize must replace `*` placeholder with `^<resolved>`"
    );
}

#[test]
fn finalize_prefer_catalog_policy_rewrites_matching_dep_to_catalog_reference() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(&pkg_path, &serde_json::json!({"name": "demo"}));

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["is-positive".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();
    let resolved = make_resolved(&[("is-positive", "2.0.0")]);
    let policy = CatalogSavePolicy {
        mode: lpm_workspace::CatalogMode::Prefer,
        catalogs: HashMap::from([(
            "default".to_string(),
            HashMap::from([("is-positive".to_string(), "^2.0.0".to_string())]),
        )]),
        forced_catalog: None,
    };

    finalize_packages_in_manifest_with_catalog_policy(
        &staged,
        &resolved,
        crate::save_spec::SaveFlags::default(),
        crate::save_spec::SaveConfig::default(),
        &policy,
    )
    .unwrap();

    let after = read_manifest(&pkg_path);
    assert_eq!(after["dependencies"]["is-positive"], "catalog:");
}

#[test]
fn collect_direct_versions_keys_by_manifest_slot_for_aliases_and_local_forks() {
    let mut primary = fake_pkg("typescript", "7.1.2", true);
    primary.root_link_names = Some(vec!["typescript".to_string()]);

    let mut aliased_next = fake_pkg("typescript", "7.2.0-dev.20261217.1", true);
    aliased_next.root_link_names = Some(vec!["typescript-next".to_string()]);

    let versions = collect_direct_versions(&[primary, aliased_next]);
    assert_eq!(
        versions
            .get("typescript")
            .map(ToString::to_string)
            .as_deref(),
        Some("7.1.2"),
        "primary slot must keep its own resolved version"
    );
    assert_eq!(
        versions
            .get("typescript-next")
            .map(ToString::to_string)
            .as_deref(),
        Some("7.2.0-dev.20261217.1"),
        "alias slot must be keyed under its manifest slot name"
    );
}

#[test]
fn stage_packages_with_catalog_policy_stages_existing_catalog_range_for_bare_install() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(&pkg_path, &serde_json::json!({"name": "web"}));

    let forced_policy = CatalogSavePolicy {
        mode: lpm_workspace::CatalogMode::Manual,
        catalogs: HashMap::from([(
            "default".to_string(),
            HashMap::from([("react".to_string(), "^18.2.0".to_string())]),
        )]),
        forced_catalog: Some("default".to_string()),
    };
    let prepared =
        vec![crate::save_spec::PreparedPackageSpec::from_registry_spec("react").unwrap()];
    stage_packages_with_catalog_policy(
        &pkg_path,
        &prepared,
        false,
        crate::save_spec::SaveFlags::default(),
        &forced_policy,
        STAGE_PLACEHOLDER,
        InstallOmitPolicy::default(),
    )
    .unwrap();
    let after = read_manifest(&pkg_path);
    assert_eq!(
        after["dependencies"]["react"], "^18.2.0",
        "bare --catalog install must stage the existing catalog range instead of latest"
    );

    // Same for catalogMode: prefer and strict.
    for mode in [
        lpm_workspace::CatalogMode::Strict,
        lpm_workspace::CatalogMode::Prefer,
    ] {
        write_manifest(&pkg_path, &serde_json::json!({"name": "web"}));
        let mode_policy = CatalogSavePolicy {
            mode,
            catalogs: HashMap::from([(
                "default".to_string(),
                HashMap::from([("lodash".to_string(), "4.17.20".to_string())]),
            )]),
            forced_catalog: None,
        };
        let prepared =
            vec![crate::save_spec::PreparedPackageSpec::from_registry_spec("lodash").unwrap()];
        stage_packages_with_catalog_policy(
            &pkg_path,
            &prepared,
            false,
            crate::save_spec::SaveFlags::default(),
            &mode_policy,
            STAGE_PLACEHOLDER,
            InstallOmitPolicy::default(),
        )
        .unwrap();
        let after = read_manifest(&pkg_path);
        assert_eq!(
            after["dependencies"]["lodash"], "4.17.20",
            "bare install under catalogMode {mode:?} must stage the catalog range"
        );
    }
}

#[test]
fn finalize_forced_named_catalog_policy_rewrites_matching_dep_to_named_catalog_reference() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(&pkg_path, &serde_json::json!({"name": "demo"}));

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["is-positive@2.0.0".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();
    let resolved = make_resolved(&[("is-positive", "2.0.0")]);
    let policy = CatalogSavePolicy {
        mode: lpm_workspace::CatalogMode::Manual,
        catalogs: HashMap::from([(
            "testing".to_string(),
            HashMap::from([("is-positive".to_string(), "^2.0.0".to_string())]),
        )]),
        forced_catalog: Some("testing".to_string()),
    };

    finalize_packages_in_manifest_with_catalog_policy(
        &staged,
        &resolved,
        crate::save_spec::SaveFlags::default(),
        crate::save_spec::SaveConfig::default(),
        &policy,
    )
    .unwrap();

    let after = read_manifest(&pkg_path);
    assert_eq!(after["dependencies"]["is-positive"], "catalog:testing");
}

#[test]
fn finalize_strict_catalog_policy_errors_when_resolved_version_mismatches_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(&pkg_path, &serde_json::json!({"name": "demo"}));

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["is-positive@2.0.0".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();
    let resolved = make_resolved(&[("is-positive", "2.0.0")]);
    let policy = CatalogSavePolicy {
        mode: lpm_workspace::CatalogMode::Strict,
        catalogs: HashMap::from([(
            "default".to_string(),
            HashMap::from([("is-positive".to_string(), "^1.0.0".to_string())]),
        )]),
        forced_catalog: None,
    };

    let err = finalize_packages_in_manifest_with_catalog_policy(
        &staged,
        &resolved,
        crate::save_spec::SaveFlags::default(),
        crate::save_spec::SaveConfig::default(),
        &policy,
    )
    .unwrap_err();
    let message = err.to_string();

    assert!(message.contains("catalogMode strict"));
    assert!(message.contains("is-positive@2.0.0"));
    assert!(message.contains("catalog:^1.0.0"));
}

#[test]
fn reconcile_finalized_add_rebuilds_complete_importer_after_catalog_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "dependencies": {
                "used": "catalog:"
            },
            "devDependencies": {
                "dev-only": "^2.0.0"
            },
            "overrides": {
                "used": "catalog:"
            },
            "resolutions": {
                "dev-only": "^2.1.0"
            },
            "catalogs": {
                "default": {
                    "used": "^1.0.0",
                    "unused": "^9.0.0"
                }
            },
            "lpm": {
                "cleanupUnusedCatalogs": true,
                "autoInstallPeers": false,
                "overrides": {
                    "used": "catalog:"
                }
            }
        }),
    );

    let mut lockfile = lpm_lockfile::Lockfile::new();
    let source = "registry+https://registry.npmjs.org";
    let used_instance_id =
        lpm_common::PackageInstanceId::derive("used", "1.0.0", source, "root/used");
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(used_instance_id),
        name: "used".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        "used".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(used_instance_id),
            package: "used".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    lockfile.importers.insert(
        ".".to_string(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([(
                "used".to_string(),
                "catalog:".to_string(),
            )]),
            dev_dependencies: std::collections::BTreeMap::from([(
                "dev-only".to_string(),
                "^2.0.0".to_string(),
            )]),
            lpm_overrides: std::collections::BTreeMap::from([(
                "used".to_string(),
                "^1.0.0".to_string(),
            )]),
            overrides: std::collections::BTreeMap::from([(
                "used".to_string(),
                "^1.0.0".to_string(),
            )]),
            resolutions: std::collections::BTreeMap::from([(
                "dev-only".to_string(),
                "^2.1.0".to_string(),
            )]),
            catalogs: std::collections::BTreeMap::from([(
                "default".to_string(),
                std::collections::BTreeMap::from([
                    ("used".to_string(), "^1.0.0".to_string()),
                    ("unused".to_string(), "^9.0.0".to_string()),
                ]),
            )]),
            auto_install_peers: Some(false),
            ..Default::default()
        },
    );
    let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
    lockfile.write_all(&lockfile_path).unwrap();
    std::fs::create_dir_all(dir.path().join(".lpm")).unwrap();
    std::fs::write(
        dir.path().join(".lpm").join("install-hash"),
        "stale-hash\n0:0\nl:hoisted\ni:source\np:test\na:enabled\ne:none\nn:none\n",
    )
    .unwrap();

    assert!(cleanup_unused_catalogs_after_install(dir.path()).unwrap());
    reconcile_finalized_add_install_state(dir.path()).unwrap();

    let reconciled = lpm_lockfile::Lockfile::read_from_file(&lockfile_path).unwrap();
    assert_eq!(
        reconciled.catalogs,
        std::collections::BTreeMap::from([(
            "default".to_string(),
            std::collections::BTreeMap::from([(
                "used".to_string(),
                lpm_lockfile::CatalogSnapshotEntry {
                    specifier: "^1.0.0".to_string(),
                    version: "1.0.0".to_string(),
                    reference: "catalog:".to_string(),
                },
            )]),
        )])
    );
    let importer = reconciled.importers.get(".").unwrap();
    assert_eq!(
        importer.catalogs,
        std::collections::BTreeMap::from([(
            "default".to_string(),
            std::collections::BTreeMap::from([("used".to_string(), "^1.0.0".to_string(),)]),
        )])
    );
    assert_eq!(
        importer.lpm_overrides,
        std::collections::BTreeMap::from([("used".to_string(), "^1.0.0".to_string())])
    );
    assert_eq!(
        importer.overrides,
        std::collections::BTreeMap::from([("used".to_string(), "^1.0.0".to_string())])
    );
    assert_eq!(importer.auto_install_peers, Some(false));
}

/// Finalize is a no-op when no entries are placeholders.
#[test]
fn finalize_is_noop_when_no_placeholders() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(&pkg_path, &serde_json::json!({"name": "demo"}));

    // Stage explicit-only specs → no deferred finalize entries.
    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["react@18.2.0".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();
    let pre = std::fs::read_to_string(&pkg_path).unwrap();

    finalize_packages_in_manifest(
        &staged,
        &HashMap::new(),
        crate::save_spec::SaveFlags::default(),
        crate::save_spec::SaveConfig::default(),
    )
    .unwrap();

    // Manifest is byte-identical — finalize never opened the file.
    let post = std::fs::read_to_string(&pkg_path).unwrap();
    assert_eq!(pre, post);
}

// ── direct dependency version selection ─────────────────
//
// `collect_direct_versions` avoids a flat name scan over the lockfile,
// which would pick the wrong version (transitive instead of direct) if
// the lockfile ever had multiple entries for the same name. It uses the resolver's
// `is_direct: bool` flag, which is set per `InstallPackage` based on
// membership in the staged manifest's `dependencies` map — so the
// direct/transitive distinction is unambiguous.
//
// These tests build hand-crafted `Vec<InstallPackage>` fixtures that
// include both direct AND transitive entries for the same name, then
// assert that the helper picks ONLY the direct entry. This is the
// load-bearing correctness test for direct dependency version selection.

/// When the same package name has both a direct entry and a transitive
/// entry at different versions, the helper must pick the direct version,
/// regardless of input order.
#[test]
fn collect_direct_versions_picks_direct_over_transitive_same_name() {
    let packages = vec![
        // Transitive `ms@1.5.0` first (e.g., from a legacy-pkg
        // depending on ms@~1.5.0).
        fake_pkg("ms", "1.5.0", false),
        // Direct `ms@2.1.3` second (the user's `lpm install ms`).
        fake_pkg("ms", "2.1.3", true),
        // Unrelated direct dep.
        fake_pkg("legacy-pkg", "1.0.0", true),
    ];

    let map = collect_direct_versions(&packages);

    // The previously flat name scan would have last-write-wins on `ms`,
    // so the result depends on iteration order. Post-fix, only the
    // direct entry is considered, and there's exactly one.
    assert_eq!(
        map.get("ms").map(|v| v.to_string()),
        Some("2.1.3".to_string()),
        "collect_direct_versions must pick the DIRECT ms@2.1.3, \
         not the transitive ms@1.5.0. Got: {:?}",
        map.get("ms").map(|v| v.to_string()),
    );
    assert_eq!(
        map.get("legacy-pkg").map(|v| v.to_string()),
        Some("1.0.0".to_string())
    );
    assert_eq!(
        map.len(),
        2,
        "transitive ms@1.5.0 must NOT appear in the map"
    );
}

/// Reverse the input order: transitive entry comes AFTER the direct
/// entry. The helper still picks the direct one — order-independent.
#[test]
fn collect_direct_versions_picks_direct_regardless_of_input_order() {
    let packages = vec![
        fake_pkg("ms", "2.1.3", true),
        fake_pkg("ms", "1.5.0", false),
    ];
    let map = collect_direct_versions(&packages);
    assert_eq!(
        map.get("ms").map(|v| v.to_string()),
        Some("2.1.3".to_string()),
        "input-order independence: direct entry must be picked even when \
         it appears before the transitive in the input list"
    );
    assert_eq!(map.len(), 1);
}

#[test]
fn strict_integrity_rejects_registry_package_without_integrity() {
    let packages = vec![fake_pkg("legacy-registry-pkg", "1.0.0", true)];
    let err = enforce_registry_integrity_policy(&packages, true, true).unwrap_err();
    assert!(
        err.to_string().contains("legacy-registry-pkg@1.0.0"),
        "error should identify the unverified package, got {err}"
    );
}

#[test]
fn strict_integrity_does_not_apply_to_non_registry_install_packages() {
    let mut package = fake_pkg("local-pkg", "1.0.0", true);
    package.source = "directory+./vendor/local-pkg".to_string();
    enforce_registry_integrity_policy(&[package], true, true).unwrap();
}

#[test]
fn registry_signature_key_match_detects_missing_custom_registry_keys() {
    let signatures = vec![lpm_registry::RegistrySignature {
        keyid: Some("SHA256:npm".to_string()),
        sig: Some("MEUCIQD".to_string()),
    }];
    let custom_keys = vec![lpm_registry::RegistrySigningKey {
        expires: None,
        keyid: "SHA256:custom".to_string(),
        keytype: "ecdsa-sha2-nistp256".to_string(),
        scheme: "ecdsa-sha2-nistp256".to_string(),
        key: String::new(),
    }];
    let npm_keys = vec![lpm_registry::RegistrySigningKey {
        expires: None,
        keyid: "SHA256:npm".to_string(),
        keytype: "ecdsa-sha2-nistp256".to_string(),
        scheme: "ecdsa-sha2-nistp256".to_string(),
        key: String::new(),
    }];

    assert!(
        !crate::registry_signatures::registry_signatures_have_matching_key(
            &signatures,
            &custom_keys
        )
    );
    assert!(
        crate::registry_signatures::registry_signatures_have_matching_key(&signatures, &npm_keys)
    );
}

#[test]
fn parse_bool_env_value_accepts_common_flag_spellings() {
    for value in ["1", "true", "TRUE", " yes ", "on"] {
        assert!(parse_bool_env_value(value, false), "{value:?}");
    }
    for value in ["0", "false", "FALSE", " no ", "off"] {
        assert!(!parse_bool_env_value(value, true), "{value:?}");
    }
    assert!(parse_bool_env_value("maybe", true));
    assert!(!parse_bool_env_value("maybe", false));
}

#[test]
fn parse_positive_usize_or_default_rejects_zero_and_invalid_values() {
    assert_eq!(parse_positive_usize_or_default("8", 3), 8);
    assert_eq!(parse_positive_usize_or_default("0", 3), 3);
    assert_eq!(parse_positive_usize_or_default("not-a-number", 3), 3);
    assert_eq!(
        parse_positive_usize_or_default("1000000", 3),
        512,
        "untrusted environment input must not create unbounded resolver queues and permit pools"
    );
}

#[tokio::test]
async fn registry_signing_keys_for_route_falls_back_to_npm_keys_on_custom_endpoint_error() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let custom_registry = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/-/npm/v1/keys"))
        .respond_with(ResponseTemplate::new(400).set_body_string("custom keys unavailable"))
        .expect(1)
        .mount(&custom_registry)
        .await;

    let npm_registry = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/-/npm/v1/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "keys": [{
                "expires": null,
                "keyid": "SHA256:npm",
                "keytype": "ecdsa-sha2-nistp256",
                "scheme": "ecdsa-sha2-nistp256",
                "key": ""
            }]
        })))
        .expect(1)
        .mount(&npm_registry)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(npm_registry.uri())
            .with_cache_dir(None),
    );
    let route = UpstreamRoute::Custom {
        target: lpm_registry::RegistryTarget {
            base_url: Arc::from(custom_registry.uri()),
            kind: lpm_registry::RegistryKind::NpmCompatible,
        },
        auth: None,
    };
    let signatures = vec![lpm_registry::RegistrySignature {
        keyid: Some("SHA256:npm".to_string()),
        sig: Some("MEUCIQD".to_string()),
    }];

    let keys = crate::registry_signatures::registry_signing_keys_for_route(
        client.as_ref(),
        &route,
        &signatures,
    )
    .await
    .expect("npm keyid match should allow npm key fallback");

    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].keyid, "SHA256:npm");
}

#[tokio::test]
async fn registry_signing_keys_for_route_preserves_custom_error_when_npm_keys_do_not_match() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let custom_registry = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/-/npm/v1/keys"))
        .respond_with(ResponseTemplate::new(400).set_body_string("custom keys unavailable"))
        .expect(1)
        .mount(&custom_registry)
        .await;

    let npm_registry = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/-/npm/v1/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "keys": [{
                "expires": null,
                "keyid": "SHA256:other",
                "keytype": "ecdsa-sha2-nistp256",
                "scheme": "ecdsa-sha2-nistp256",
                "key": ""
            }]
        })))
        .expect(1)
        .mount(&npm_registry)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(npm_registry.uri())
            .with_cache_dir(None),
    );
    let route = UpstreamRoute::Custom {
        target: lpm_registry::RegistryTarget {
            base_url: Arc::from(custom_registry.uri()),
            kind: lpm_registry::RegistryKind::NpmCompatible,
        },
        auth: None,
    };
    let signatures = vec![lpm_registry::RegistrySignature {
        keyid: Some("SHA256:npm".to_string()),
        sig: Some("MEUCIQD".to_string()),
    }];

    let error = crate::registry_signatures::registry_signing_keys_for_route(
        client.as_ref(),
        &route,
        &signatures,
    )
    .await
    .expect_err("non-matching npm keys must not hide the custom registry error");

    assert!(
        matches!(&error, LpmError::RegistryHttp(answer) if answer.status == 400),
        "expected original custom-registry HTTP 400, got {error:?}"
    );
}

/// Transitive-only packages are EXCLUDED from the map entirely.
/// (They're not eligible for finalize anyway, but the map should be
/// minimal so finalize's missing-version error is meaningful.)
#[test]
fn collect_direct_versions_excludes_pure_transitives() {
    let packages = vec![
        fake_pkg("ms", "1.5.0", false),
        fake_pkg("legacy-pkg", "1.0.0", true),
    ];
    let map = collect_direct_versions(&packages);
    assert!(
        !map.contains_key("ms"),
        "transitive-only entry must not appear"
    );
    assert!(map.contains_key("legacy-pkg"));
    assert_eq!(map.len(), 1);
}

/// Empty input → empty map.
#[test]
fn collect_direct_versions_empty_input_returns_empty_map() {
    let map = collect_direct_versions(&[]);
    assert!(map.is_empty());
}

/// All transitives → empty map. Used by finalize to detect
/// "the resolver dropped my staged dep" via the missing-version error.
#[test]
fn collect_direct_versions_all_transitive_returns_empty_map() {
    let packages = vec![
        fake_pkg("ms", "1.5.0", false),
        fake_pkg("debug", "4.3.4", false),
    ];
    let map = collect_direct_versions(&packages);
    assert!(map.is_empty());
}

/// Versions with prerelease tags must parse correctly.
#[test]
fn collect_direct_versions_handles_prerelease_versions() {
    let packages = vec![fake_pkg("react", "19.0.0-rc.1", true)];
    let map = collect_direct_versions(&packages);
    let v = map.get("react").unwrap();
    assert!(v.is_prerelease());
    assert_eq!(v.to_string(), "19.0.0-rc.1");
}

/// Unparseable versions are silently dropped (with a tracing warn).
/// Finalize will then surface a clean missing-version error for the
/// affected name, instead of panicking on a malformed semver.
#[test]
fn collect_direct_versions_drops_unparseable_versions() {
    let packages = vec![
        fake_pkg("react", "18.2.0", true),
        fake_pkg("broken", "not-a-version", true),
    ];
    let map = collect_direct_versions(&packages);
    assert!(map.contains_key("react"));
    assert!(
        !map.contains_key("broken"),
        "unparseable version must be dropped (finalize will surface a clean error)"
    );
}

/// Finalize errors loudly if a deferred entry has no resolved
/// version in the map. Better to surface this than to silently leave
/// a provisional spec in the manifest.
#[test]
fn finalize_errors_when_resolved_version_missing_for_deferred_entry() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(&pkg_path, &serde_json::json!({"name": "demo"}));

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["ms".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();

    // Empty resolved map.
    let result = finalize_packages_in_manifest(
        &staged,
        &HashMap::new(),
        crate::save_spec::SaveFlags::default(),
        crate::save_spec::SaveConfig::default(),
    );
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("ms"));
    assert!(err.contains("provisional spec"));
}

// ── invariant: migration hint on filtered install no-match ──

#[tokio::test]
async fn run_install_filtered_add_no_match_with_fail_flag_includes_exact_match_hint_for_bare_names()
{
    // Filtered install must surface the substring-to-glob migration hint when
    // --fail-if-no-match fires and a filter looks like a bare name.
    let dir = tempfile::tempdir().unwrap();
    write_workspace_for_install_tests(dir.path(), &[("foo", "packages/foo")]);
    let client = lpm_registry::RegistryClient::new();

    let result = run_install_filtered_add(
        &client,
        dir.path(),
        &["react".to_string()],
        false,                // save_dev
        &["app".to_string()], // bare-name filter that matches nothing
        &[],                  // filter_prod
        &[],                  // changed_files_ignore_pattern
        &[],                  // test_pattern
        false,                // workspace_root_flag
        true,                 // fail_if_no_match — required for the error path
        false,                // yes — not exercising the prompt here
        true,                 // json_output
        false,                // allow_new
        false,                // force
        crate::save_spec::SaveFlags::default(),
        None, // catalog_name_override
        None, // script_policy_override
        None, // advisor_override
        None, // min_release_age_override
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(), // drift_ignore_policy
        crate::provenance_fetch::VerifyPolicy::default(),      // verify_policy
        None,                                                  // strict_peer_dependencies_override
        false,                                                 // no_engine_strict
        InstallOmitPolicy::default(),
        false, // strict_sandbox
        false, // no_sandbox
        false, // verbose
        false, // audit_after_install
        false, // timing
        crate::lpm_skills_config::LpmSkillsPreference::Config,
        AddInstallOptions::default(),
    )
    .await;

    assert!(result.is_err(), "fail_if_no_match must error on no match");
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("match package names exactly"),
        "error must explain exact filter matching, got: {err}"
    );
    assert!(
        !err.contains("D2"),
        "error must not expose internal design note IDs, got: {err}"
    );
    assert!(
        err.contains("\"*app*\"") || err.contains("\"*/app\""),
        "error must suggest at least one glob form, got: {err}"
    );
}

#[tokio::test]
async fn run_install_filtered_add_no_match_for_glob_filter_does_not_emit_exact_match_hint() {
    // Negative case: glob filter is already migrated, no hint needed.
    let dir = tempfile::tempdir().unwrap();
    write_workspace_for_install_tests(dir.path(), &[("foo", "packages/foo")]);
    let client = lpm_registry::RegistryClient::new();

    let result = run_install_filtered_add(
        &client,
        dir.path(),
        &["react".to_string()],
        false,
        &["nonexistent-*".to_string()],
        &[],
        &[],
        &[],
        false,
        true,
        false, // yes
        true,
        false,
        false,
        crate::save_spec::SaveFlags::default(),
        None, // catalog_name_override
        None, // script_policy_override
        None, // advisor_override
        None, // min_release_age_override
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(), // drift_ignore_policy
        crate::provenance_fetch::VerifyPolicy::default(),      // verify_policy
        None,                                                  // strict_peer_dependencies_override
        false,                                                 // no_engine_strict
        InstallOmitPolicy::default(),
        false, // strict_sandbox
        false, // no_sandbox
        false, // verbose
        false, // audit_after_install
        false, // timing
        crate::lpm_skills_config::LpmSkillsPreference::Config,
        AddInstallOptions::default(),
    )
    .await;

    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        !err.contains("D2"),
        "glob-only filter must NOT trigger the D2 hint, got: {err}"
    );
}

#[test]
fn bare_reinstall_preserves_optional_dependency_without_mutating_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    let initial = "{\n  \"name\": \"demo\",\n  \"dependencies\": {\n    \"ms\": \"^2.0.0\"\n  },\n  \"optionalDependencies\": {\n    \"ms\": \"^2.1.3\"\n  }\n}\n";
    std::fs::write(&pkg_path, initial).unwrap();

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["ms".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();
    assert_eq!(staged.entries.len(), 1);
    assert_eq!(staged.entries[0].dep_key, "optionalDependencies");
    assert!(matches!(staged.entries[0].kind, StagedKind::Skipped));
    assert_eq!(
        std::fs::read_to_string(&pkg_path).unwrap(),
        initial,
        "bare reinstall must not rewrite or drop the effective optionalDependencies entry"
    );
}

#[test]
fn prod_omit_dev_moves_existing_dev_dependency_into_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "devDependencies": {
                "ms": "^2.1.2"
            }
        }),
    );

    let staged = super::super::manifest::stage_packages_to_manifest_with_omit(
        &pkg_path,
        &["ms".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
        InstallOmitPolicy {
            dev: true,
            optional: false,
        },
    )
    .unwrap();
    assert_eq!(staged.entries.len(), 1);
    assert_eq!(staged.entries[0].dep_key, "dependencies");
    assert!(matches!(staged.entries[0].kind, StagedKind::Skipped));

    let updated: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pkg_path).unwrap()).unwrap();
    assert_eq!(updated["dependencies"]["ms"], "^2.1.2");
    assert!(
        updated.get("devDependencies").is_none(),
        "emptied devDependencies table should be pruned when moving package to dependencies"
    );
}

#[test]
fn staging_rejects_non_object_dependency_section() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "dependencies": ["ms"]
        }),
    );

    let err = stage_packages_to_manifest(
        &pkg_path,
        &["ms@2.1.3".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("must be a JSON object"),
        "expected malformed dependency section error, got: {err}"
    );
}

#[test]
fn save_dev_bare_reinstall_removes_shadowing_dependencies_entry_when_already_in_dev_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "dependencies": { "ms": "^2.0.0" },
            "devDependencies": { "ms": "^1.0.0" }
        }),
    );

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["ms".to_string()],
        true,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();
    assert_eq!(staged.entries[0].dep_key, "devDependencies");
    assert!(matches!(staged.entries[0].kind, StagedKind::Skipped));

    let updated = read_manifest(&pkg_path);
    assert!(
        updated.get("dependencies").is_none(),
        "shadowing dependencies entry must be removed when moving to devDependencies"
    );
    assert_eq!(updated["devDependencies"]["ms"], "^2.0.0");
}

#[test]
fn save_dev_bare_reinstall_removes_shadowing_optional_entry_when_already_in_dev_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "optionalDependencies": { "ms": "^2.1.3" },
            "devDependencies": { "ms": "^2.0.0" }
        }),
    );

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["ms".to_string()],
        true,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();
    assert_eq!(staged.entries[0].dep_key, "devDependencies");
    assert!(matches!(staged.entries[0].kind, StagedKind::Skipped));

    let updated = read_manifest(&pkg_path);
    assert!(
        updated.get("optionalDependencies").is_none(),
        "shadowing optionalDependencies entry must be removed when moving to devDependencies"
    );
    assert_eq!(updated["devDependencies"]["ms"], "^2.1.3");
}

#[test]
fn save_dev_bare_reinstall_preserves_optional_range_over_dependencies_when_moving_to_dev() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "dependencies": { "ms": "^2.0.0" },
            "optionalDependencies": { "ms": "^2.1.3" }
        }),
    );

    let staged = stage_packages_to_manifest(
        &pkg_path,
        &["ms".to_string()],
        true,
        crate::save_spec::SaveFlags::default(),
    )
    .unwrap();
    assert_eq!(staged.entries[0].dep_key, "devDependencies");
    assert!(matches!(staged.entries[0].kind, StagedKind::Skipped));

    let updated = read_manifest(&pkg_path);
    assert!(updated.get("dependencies").is_none());
    assert!(updated.get("optionalDependencies").is_none());
    assert_eq!(
        updated["devDependencies"]["ms"], "^2.1.3",
        "higher-precedence optionalDependencies range must win when deduplicating into devDependencies"
    );
}

#[test]
fn omit_optional_bare_reinstall_removes_shadowing_optional_entry_when_also_in_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    write_manifest(
        &pkg_path,
        &serde_json::json!({
            "name": "demo",
            "dependencies": { "ms": "^2.0.0" },
            "optionalDependencies": { "ms": "^2.1.3" }
        }),
    );

    let staged = super::super::manifest::stage_packages_to_manifest_with_omit(
        &pkg_path,
        &["ms".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
        InstallOmitPolicy {
            dev: false,
            optional: true,
        },
    )
    .unwrap();
    assert_eq!(staged.entries[0].dep_key, "dependencies");
    assert!(matches!(staged.entries[0].kind, StagedKind::Skipped));

    let updated = read_manifest(&pkg_path);
    assert!(
        updated.get("optionalDependencies").is_none(),
        "shadowing optionalDependencies entry must be pruned under --omit=optional"
    );
    assert_eq!(updated["dependencies"]["ms"], "^2.0.0");
}

#[test]
fn omit_optional_bare_reinstall_keeps_optional_only_package_out_of_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    let initial = "{\n  \"name\": \"demo\",\n  \"optionalDependencies\": {\n    \"fsevents\": \"^2.3.3\"\n  }\n}\n";
    std::fs::write(&pkg_path, initial).unwrap();

    let staged = super::super::manifest::stage_packages_to_manifest_with_omit(
        &pkg_path,
        &["fsevents".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
        InstallOmitPolicy {
            dev: false,
            optional: true,
        },
    )
    .unwrap();
    assert_eq!(staged.entries[0].dep_key, "optionalDependencies");
    assert!(matches!(staged.entries[0].kind, StagedKind::Skipped));
    assert_eq!(
        std::fs::read_to_string(&pkg_path).unwrap(),
        initial,
        "optional-only package must not be promoted into required dependencies on bare --omit=optional"
    );
}

#[test]
fn prod_and_omit_optional_bare_reinstall_keeps_optional_only_package_out_of_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    let initial = "{\n  \"name\": \"demo\",\n  \"optionalDependencies\": {\n    \"fsevents\": \"^2.3.3\"\n  }\n}\n";
    std::fs::write(&pkg_path, initial).unwrap();

    let staged = super::super::manifest::stage_packages_to_manifest_with_omit(
        &pkg_path,
        &["fsevents".to_string()],
        false,
        crate::save_spec::SaveFlags::default(),
        InstallOmitPolicy {
            dev: true,
            optional: true,
        },
    )
    .unwrap();
    assert_eq!(staged.entries[0].dep_key, "optionalDependencies");
    assert!(matches!(staged.entries[0].kind, StagedKind::Skipped));
    assert_eq!(
        std::fs::read_to_string(&pkg_path).unwrap(),
        initial,
        "optional-only package must not be promoted into required dependencies on bare --prod --omit=optional"
    );
}

#[test]
fn deferred_manifest_publication_merges_concurrent_disk_edits_and_preserves_user_changes() {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    let initial = "{\n  \"name\": \"demo\",\n  \"version\": \"1.0.0\"\n}\n";
    std::fs::write(&pkg_path, initial).unwrap();

    let prepared =
        vec![crate::save_spec::PreparedPackageSpec::from_registry_spec("lodash").unwrap()];
    let staged = super::super::manifest::stage_packages_in_memory_with_catalog_policy(
        &pkg_path,
        &prepared,
        false,
        crate::save_spec::SaveFlags::default(),
        &CatalogSavePolicy::manual(),
        STAGE_PLACEHOLDER,
        InstallOmitPolicy::default(),
    )
    .unwrap();
    // Staging in memory must not touch package.json on disk.
    assert_eq!(std::fs::read_to_string(&pkg_path).unwrap(), initial);

    // Simulate a concurrent user edit to package.json during resolution.
    let edited = "{\n  \"name\": \"demo\",\n  \"version\": \"2.0.0\"\n}\n";
    std::fs::write(&pkg_path, edited).unwrap();

    let resolved = HashMap::from([(
        "lodash".to_string(),
        lpm_semver::Version::parse("4.17.21").unwrap(),
    )]);
    let changed =
        super::super::manifest::finalize_packages_in_manifest_with_catalog_policy_changed(
            &staged,
            &resolved,
            crate::save_spec::SaveFlags::default(),
            crate::save_spec::SaveConfig::default(),
            &CatalogSavePolicy::manual(),
        )
        .expect("deferred publication must merge non-overlapping concurrent edits");
    assert!(changed);
    let merged: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pkg_path).unwrap()).unwrap();
    assert_eq!(
        merged["version"].as_str(),
        Some("2.0.0"),
        "concurrent user edit must stay intact on disk"
    );
    assert_eq!(
        merged["dependencies"]["lodash"].as_str(),
        Some("^4.17.21"),
        "newly added package must be merged into package.json"
    );
}

#[test]
fn post_fetch_reconciliation_after_dep_move_and_unrelated_scripts_edit_avoids_false_drift_and_rewrites()
 {
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    let initial = "{\n  \"name\": \"move-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"demo\": \"^1.0.0\"\n  }\n}\n";
    std::fs::write(&pkg_path, initial).unwrap();

    let prepared = vec![crate::save_spec::PreparedPackageSpec::from_registry_spec("demo").unwrap()];
    let staged = super::super::manifest::stage_packages_in_memory_with_catalog_policy(
        &pkg_path,
        &prepared,
        true, // move to devDependencies
        crate::save_spec::SaveFlags::default(),
        &CatalogSavePolicy::manual(),
        STAGE_PLACEHOLDER,
        InstallOmitPolicy::default(),
    )
    .unwrap();
    let resolved = std::collections::HashMap::from([(
        "demo".to_string(),
        lpm_semver::Version::parse("1.0.0").unwrap(),
    )]);
    let pre_fetch =
        super::super::manifest::finalize_packages_in_manifest_with_catalog_policy_changed_with_hook(
            &staged,
            &resolved,
            crate::save_spec::SaveFlags::default(),
            crate::save_spec::SaveConfig::default(),
            &CatalogSavePolicy::manual(),
            true,
            |_| {},
            || {},
        )
        .unwrap();
    let written_doc = pre_fetch.written_doc.expect("pre-fetch wrote manifest");
    let written_fp = pre_fetch
        .written_fingerprint
        .expect("pre-fetch recorded fingerprint");

    // Simulate user editing unrelated `scripts` on top of the pre-fetch manifest
    // (where `demo` was already moved out of `dependencies` into `devDependencies`).
    let edited = "{\n  \"name\": \"move-app\",\n  \"version\": \"1.0.0\",\n  \"scripts\": {\n    \"build\": \"tsc\"\n  },\n  \"devDependencies\": {\n    \"demo\": \"^1.0.0\"\n  }\n}\n";
    std::fs::write(&pkg_path, edited).unwrap();
    #[cfg(unix)]
    let pre_ino = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(&pkg_path).unwrap().ino()
    };

    let pre_fetch_state = super::super::manifest::PreFetchWrittenManifest {
        baseline_doc: pre_fetch.baseline_doc,
        written_doc,
        written_fingerprint: written_fp,
    };
    let mut rebased_bytes: Option<Vec<u8>> = None;
    let reconciled = super::super::manifest::reconcile_post_fetch_concurrent_manifest_edit(
        &staged,
        &pre_fetch_state,
        true,
        |bytes| rebased_bytes = Some(bytes.to_vec()),
    )
    .unwrap();

    assert!(
        !reconciled.concurrent_dep_drift,
        "moving demo + unrelated scripts edit must not trigger dependency drift"
    );
    assert!(
        reconciled.warnings.is_empty(),
        "unexpected warnings: {:?}",
        reconciled.warnings
    );
    assert!(
        !reconciled.doc_mutated,
        "already-finalized manifest must not be rewritten on disk"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(
            std::fs::metadata(&pkg_path).unwrap().ino(),
            pre_ino,
            "unchanged merged manifest must not replace package.json inode"
        );
    }
    let baseline: serde_json::Value =
        serde_json::from_slice(&rebased_bytes.expect("rollback baseline must be rebased")).unwrap();
    assert_eq!(baseline["scripts"]["build"].as_str(), Some("tsc"));
    assert_eq!(baseline["dependencies"]["demo"].as_str(), Some("^1.0.0"));
    assert!(baseline.get("devDependencies").is_none());
}

#[test]
fn post_fetch_rollback_baseline_preserves_pre_fetch_user_edit_and_avoids_moved_dep_resurrection() {
    // 1. Two-stage concurrent edit: pre-fetch merge keeps user's concurrent edit
    //    to `a` ("1.5.0") while adding `b` ("^1.0.0"), then a second edit lands
    //    during download. Rollback baseline must preserve `a: "1.5.0"` and only
    //    revert `b`.
    let dir = tempfile::tempdir().unwrap();
    let pkg_path = dir.path().join("package.json");
    let initial = "{\n  \"name\": \"two-stage-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"a\": \"^1.0.0\"\n  }\n}\n";
    std::fs::write(&pkg_path, initial).unwrap();

    let prepared = vec![
        crate::save_spec::PreparedPackageSpec::from_registry_spec("a").unwrap(),
        crate::save_spec::PreparedPackageSpec::from_registry_spec("b").unwrap(),
    ];
    let staged = super::super::manifest::stage_packages_in_memory_with_catalog_policy(
        &pkg_path,
        &prepared,
        false,
        crate::save_spec::SaveFlags::default(),
        &CatalogSavePolicy::manual(),
        STAGE_PLACEHOLDER,
        InstallOmitPolicy::default(),
    )
    .unwrap();

    // User edits `a` to "1.5.0" before pre-fetch finalization runs.
    let edit_before_pre_fetch = "{\n  \"name\": \"two-stage-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"a\": \"1.5.0\"\n  }\n}\n";
    std::fs::write(&pkg_path, edit_before_pre_fetch).unwrap();

    let resolved = std::collections::HashMap::from([
        (
            "a".to_string(),
            lpm_semver::Version::parse("2.0.0").unwrap(),
        ),
        (
            "b".to_string(),
            lpm_semver::Version::parse("1.0.0").unwrap(),
        ),
    ]);
    let mut pre_fetch_rebased: Option<Vec<u8>> = None;
    let pre_fetch =
        super::super::manifest::finalize_packages_in_manifest_with_catalog_policy_changed_with_hook(
            &staged,
            &resolved,
            crate::save_spec::SaveFlags::default(),
            crate::save_spec::SaveConfig::default(),
            &CatalogSavePolicy::manual(),
            true,
            |bytes| pre_fetch_rebased = Some(bytes.to_vec()),
            || {},
        )
        .unwrap();
    assert!(
        pre_fetch_rebased.is_some(),
        "pre-fetch merge must rebase before atomic write"
    );
    let pre_fetch_state = super::super::manifest::PreFetchWrittenManifest {
        baseline_doc: pre_fetch.baseline_doc,
        written_doc: pre_fetch.written_doc.expect("pre-fetch wrote manifest"),
        written_fingerprint: pre_fetch
            .written_fingerprint
            .expect("pre-fetch recorded fingerprint"),
    };

    // Second edit lands during download adding `description` while keeping `a` and `b`.
    let edit_during_fetch = "{\n  \"name\": \"two-stage-app\",\n  \"version\": \"1.0.0\",\n  \"description\": \"v2\",\n  \"dependencies\": {\n    \"a\": \"1.5.0\",\n    \"b\": \"^1.0.0\"\n  }\n}\n";
    std::fs::write(&pkg_path, edit_during_fetch).unwrap();

    let mut post_fetch_rebased: Option<Vec<u8>> = None;
    super::super::manifest::reconcile_post_fetch_concurrent_manifest_edit_on_failure(
        &staged,
        &pre_fetch_state,
        |bytes| post_fetch_rebased = Some(bytes.to_vec()),
    );
    let baseline: serde_json::Value =
        serde_json::from_slice(&post_fetch_rebased.expect("failure reconciliation rebased"))
            .unwrap();
    assert_eq!(baseline["description"].as_str(), Some("v2"));
    assert_eq!(
        baseline["dependencies"]["a"].as_str(),
        Some("1.5.0"),
        "pre-fetch user edit to `a` must not be reverted on rollback: {baseline}"
    );
    assert!(
        baseline["dependencies"].get("b").is_none(),
        "install's added `b` must be reverted in rollback baseline: {baseline}"
    );

    // 2. Moved dep where user edits or deletes the destination section during
    //    download must NOT restore the old section (no duplication or resurrection).
    let move_dir = tempfile::tempdir().unwrap();
    let move_pkg_path = move_dir.path().join("package.json");
    let move_initial = "{\n  \"name\": \"move-guard-app\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": {\n    \"demo\": \"^1.0.0\"\n  }\n}\n";
    std::fs::write(&move_pkg_path, move_initial).unwrap();
    let move_prepared =
        vec![crate::save_spec::PreparedPackageSpec::from_registry_spec("demo").unwrap()];
    let move_staged = super::super::manifest::stage_packages_in_memory_with_catalog_policy(
        &move_pkg_path,
        &move_prepared,
        true,
        crate::save_spec::SaveFlags::default(),
        &CatalogSavePolicy::manual(),
        STAGE_PLACEHOLDER,
        InstallOmitPolicy::default(),
    )
    .unwrap();
    let move_resolved = std::collections::HashMap::from([(
        "demo".to_string(),
        lpm_semver::Version::parse("1.0.0").unwrap(),
    )]);
    let move_pre_fetch =
        super::super::manifest::finalize_packages_in_manifest_with_catalog_policy_changed_with_hook(
            &move_staged,
            &move_resolved,
            crate::save_spec::SaveFlags::default(),
            crate::save_spec::SaveConfig::default(),
            &CatalogSavePolicy::manual(),
            true,
            |_| {},
            || {},
        )
        .unwrap();
    let move_pre_fetch_state = super::super::manifest::PreFetchWrittenManifest {
        baseline_doc: move_pre_fetch.baseline_doc,
        written_doc: move_pre_fetch.written_doc.unwrap(),
        written_fingerprint: move_pre_fetch.written_fingerprint.unwrap(),
    };

    // 2a. User changes devDependencies.demo to "^2.0.0" -> must not duplicate into dependencies.
    std::fs::write(
        &move_pkg_path,
        "{\n  \"name\": \"move-guard-app\",\n  \"version\": \"1.0.0\",\n  \"devDependencies\": {\n    \"demo\": \"^2.0.0\"\n  }\n}\n",
    )
    .unwrap();
    let mut edited_rebased: Option<Vec<u8>> = None;
    super::super::manifest::reconcile_post_fetch_concurrent_manifest_edit_on_failure(
        &move_staged,
        &move_pre_fetch_state,
        |bytes| edited_rebased = Some(bytes.to_vec()),
    );
    let edited_baseline: serde_json::Value =
        serde_json::from_slice(&edited_rebased.expect("edited move rebased")).unwrap();
    assert_eq!(
        edited_baseline["devDependencies"]["demo"].as_str(),
        Some("^2.0.0")
    );
    assert!(
        edited_baseline.get("dependencies").is_none(),
        "must not duplicate demo into dependencies when user edited devDependencies.demo: {edited_baseline}"
    );

    // 2b. User deletes devDependencies.demo -> must not resurrect into dependencies.
    std::fs::write(
        &move_pkg_path,
        "{\n  \"name\": \"move-guard-app\",\n  \"version\": \"1.0.0\"\n}\n",
    )
    .unwrap();
    let mut deleted_rebased: Option<Vec<u8>> = None;
    super::super::manifest::reconcile_post_fetch_concurrent_manifest_edit_on_failure(
        &move_staged,
        &move_pre_fetch_state,
        |bytes| deleted_rebased = Some(bytes.to_vec()),
    );
    let deleted_baseline: serde_json::Value =
        serde_json::from_slice(&deleted_rebased.expect("deleted move rebased")).unwrap();
    assert!(
        deleted_baseline.get("dependencies").is_none()
            && deleted_baseline.get("devDependencies").is_none(),
        "must not resurrect demo into dependencies after user deleted it: {deleted_baseline}"
    );
}

#[tokio::test]
async fn http_404_during_add_leaves_manifest_lockfile_install_hash_and_signing_secret_untouched() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/definitely-missing-404-pkg"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/definitely-missing-404-pkg/latest"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .mount(&server)
        .await;

    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let _env = crate::test_env::ScopedEnv::update([
        ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ("LPM_KEY_STORAGE", Some("file".into())),
    ]);

    let pkg_path = project.path().join("package.json");
    let lock_path = project.path().join(lpm_lockfile::LOCKFILE_NAME);
    let hash_path = project.path().join(".lpm/install-hash");
    let secret_path = home.path().join("security/build-state-secret.hex");
    let legacy_secret_path = home.path().join("build-state-secret.hex");

    let initial_pkg = "{\n  \"name\": \"untouched-404\",\n  \"version\": \"1.0.0\"\n}\n";
    let initial_lock = lpm_lockfile::Lockfile::new().to_toml().unwrap();
    let initial_hash = "pre-existing-install-hash-marker\n";
    std::fs::write(&pkg_path, initial_pkg).unwrap();
    std::fs::write(&lock_path, &initial_lock).unwrap();
    std::fs::write(
        project.path().join(".npmrc"),
        format!("registry={}\n", server.uri()),
    )
    .unwrap();
    std::fs::create_dir_all(hash_path.parent().unwrap()).unwrap();
    std::fs::write(&hash_path, initial_hash).unwrap();
    assert!(!secret_path.exists());
    assert!(!legacy_secret_path.exists());

    let client = lpm_registry::RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    let err = run_add_packages(
        &client,
        project.path(),
        &["definitely-missing-404-pkg".to_string()],
        false, // save_dev
        true,  // json_output
        false, // yes
        false, // allow_new
        false, // force
        crate::save_spec::SaveFlags::default(),
        None, // catalog_name_override
        None, // script_policy_override
        None, // advisor_override
        None, // min_release_age_override
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(),
        crate::provenance_fetch::VerifyPolicy::default(),
        None,  // strict_peer_dependencies_override
        false, // no_engine_strict
        InstallOmitPolicy::default(),
        false, // strict_sandbox
        false, // no_sandbox
        false, // verbose
        false, // audit_after_install
        false, // timing
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        AddInstallOptions::default(),
    )
    .await
    .expect_err("HTTP 404 package add must fail");
    let received = server.received_requests().await.unwrap();
    assert!(
        received
            .iter()
            .any(|req| req.url.path().starts_with("/definitely-missing-404-pkg")),
        "mock registry must have received the 404 metadata request; got error: {err}"
    );
    assert!(
        err.is_not_found()
            || err.to_string().contains("404")
            || err.to_string().contains("not found"),
        "expected 404 not-found error, got: {err}"
    );

    assert_eq!(
        std::fs::read_to_string(&pkg_path).unwrap(),
        initial_pkg,
        "package.json must remain untouched after HTTP 404"
    );
    assert_eq!(
        std::fs::read_to_string(&lock_path).unwrap(),
        initial_lock,
        "lpm.lock must remain untouched after HTTP 404"
    );
    assert_eq!(
        std::fs::read_to_string(&hash_path).unwrap(),
        initial_hash,
        ".lpm/install-hash must remain untouched after HTTP 404"
    );
    assert!(
        !secret_path.exists() && !legacy_secret_path.exists(),
        "security/build-state-secret.hex must not be created before resolution succeeds"
    );
}

#[tokio::test]
async fn concurrent_manifest_edit_during_add_is_preserved_across_transaction_drop() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    struct EditManifestResponder {
        pkg_path: PathBuf,
        edited_content: String,
        body: serde_json::Value,
    }

    impl Respond for EditManifestResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            std::fs::write(&self.pkg_path, &self.edited_content).unwrap();
            ResponseTemplate::new(200).set_body_json(&self.body)
        }
    }

    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let _env = crate::test_env::ScopedEnv::update([
        ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ("LPM_KEY_STORAGE", Some("file".into())),
    ]);

    let pkg_path = project.path().join("package.json");
    let hash_path = project.path().join(".lpm/install-hash");
    let initial_pkg = "{\n  \"name\": \"concurrent-edit-add\",\n  \"version\": \"1.0.0\"\n}\n";
    let concurrent_edit = "{\n  \"name\": \"concurrent-edit-add\", invalid-json-mid-edit\n";
    let initial_hash = "pre-existing-hash-untouched\n";
    std::fs::write(&pkg_path, initial_pkg).unwrap();
    std::fs::create_dir_all(hash_path.parent().unwrap()).unwrap();
    std::fs::write(&hash_path, initial_hash).unwrap();

    let server = MockServer::start().await;
    std::fs::write(
        project.path().join(".npmrc"),
        format!("registry={}\n", server.uri()),
    )
    .unwrap();
    let tarball_url = format!("{}/concurrent-pkg/-/concurrent-pkg-1.0.0.tgz", server.uri());
    let packument = serde_json::json!({
        "name": "concurrent-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "concurrent-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": tarball_url,
                    "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                }
            }
        }
    });
    let latest_doc = packument["versions"]["1.0.0"].clone();
    Mock::given(method("GET"))
        .and(path("/concurrent-pkg"))
        .respond_with(EditManifestResponder {
            pkg_path: pkg_path.clone(),
            edited_content: concurrent_edit.to_string(),
            body: packument,
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/concurrent-pkg/latest"))
        .respond_with(EditManifestResponder {
            pkg_path: pkg_path.clone(),
            edited_content: concurrent_edit.to_string(),
            body: latest_doc,
        })
        .mount(&server)
        .await;

    let client = lpm_registry::RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    let err = run_add_packages(
        &client,
        project.path(),
        &["concurrent-pkg".to_string()],
        false,
        true,
        false,
        false,
        false,
        crate::save_spec::SaveFlags::default(),
        None,
        None,
        None,
        None,
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(),
        crate::provenance_fetch::VerifyPolicy::default(),
        None,
        false,
        InstallOmitPolicy::default(),
        false,
        false,
        false,
        false,
        false,
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        AddInstallOptions::default(),
    )
    .await
    .expect_err("add must refuse to overwrite invalid concurrent package.json edits");
    assert!(
        err.to_string().contains("no longer valid JSON"),
        "expected invalid JSON refusal, got: {err}"
    );
    assert_eq!(
        std::fs::read_to_string(&pkg_path).unwrap(),
        concurrent_edit,
        "ManifestTransaction::Drop must preserve concurrent user edits when manifest was never written"
    );
    assert_eq!(
        std::fs::read_to_string(&hash_path).unwrap(),
        initial_hash,
        ".lpm/install-hash must remain intact when manifest publication is refused"
    );
}

#[tokio::test]
async fn adding_imported_package_succeeds_under_strict_deps_mode() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let _env = crate::test_env::ScopedEnv::update([
        ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ("LPM_KEY_STORAGE", Some("file".into())),
    ]);

    let pkg_path = project.path().join("package.json");
    std::fs::write(
        &pkg_path,
        "{\n  \"name\": \"strict-deps-add\",\n  \"version\": \"1.0.0\",\n  \"lpm\": { \"strictDeps\": \"strict\" }\n}\n",
    )
    .unwrap();
    std::fs::create_dir_all(project.path().join("src")).unwrap();
    std::fs::write(
        project.path().join("src/index.js"),
        "import x from 'strict-added-pkg';\nconsole.log(x);\n",
    )
    .unwrap();

    let server = MockServer::start().await;
    std::fs::write(
        project.path().join(".npmrc"),
        format!("registry={}\n", server.uri()),
    )
    .unwrap();
    let tarball = {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let pkg_bytes = br#"{"name":"strict-added-pkg","version":"1.0.0","main":"index.js"}"#;
            let mut header = tar::Header::new_gnu();
            header.set_path("package/package.json").unwrap();
            header.set_size(pkg_bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, &pkg_bytes[..]).unwrap();
            let idx_bytes = b"module.exports = 42;\n";
            let mut idx_header = tar::Header::new_gnu();
            idx_header.set_path("package/index.js").unwrap();
            idx_header.set_size(idx_bytes.len() as u64);
            idx_header.set_mode(0o644);
            idx_header.set_cksum();
            builder.append(&idx_header, &idx_bytes[..]).unwrap();
            builder.finish().unwrap();
        }
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut enc, &tar_buf).unwrap();
        enc.finish().unwrap()
    };
    let integrity = lpm_common::integrity::Integrity::from_bytes(
        lpm_common::integrity::HashAlgorithm::Sha512,
        &tarball,
    )
    .to_string();
    let tarball_url = format!(
        "{}/strict-added-pkg/-/strict-added-pkg-1.0.0.tgz",
        server.uri()
    );
    let packument = serde_json::json!({
        "name": "strict-added-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "strict-added-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": tarball_url,
                    "integrity": integrity
                }
            }
        }
    });
    Mock::given(method("GET"))
        .and(path("/strict-added-pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&packument))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/strict-added-pkg/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&packument["versions"]["1.0.0"]))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/strict-added-pkg/-/strict-added-pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball))
        .mount(&server)
        .await;

    let client = lpm_registry::RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    run_add_packages(
        &client,
        project.path(),
        &["strict-added-pkg".to_string()],
        false,
        true,
        false,
        false,
        false,
        crate::save_spec::SaveFlags::default(),
        None,
        None,
        None,
        None,
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(),
        crate::provenance_fetch::VerifyPolicy::default(),
        None,
        false,
        InstallOmitPolicy::default(),
        false,
        false,
        false,
        false,
        false,
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        AddInstallOptions::default(),
    )
    .await
    .expect("adding an imported package must succeed under strictDeps: strict");

    let saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&pkg_path).unwrap()).unwrap();
    assert_eq!(saved["dependencies"]["strict-added-pkg"], "^1.0.0");
}

#[tokio::test]
async fn recovery_byte_mismatch_refuses_write_without_arming_transaction_rollback() {
    let project = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(project.path()).unwrap();
    std::fs::create_dir_all(root.join(".lpm")).unwrap();
    let pkg_path = root.join("package.json");
    let original = "{\n  \"name\": \"recovery-race\",\n  \"version\": \"1.0.0\"\n}\n";
    let concurrent_user_edit =
        "{\n  \"name\": \"recovery-race\",\n  \"version\": \"1.0.0\",\n  \"private\": true\n}\n";
    std::fs::write(&pkg_path, original).unwrap();

    let mut tx = crate::manifest_tx::ManifestTransaction::snapshot_install_state(
        &[pkg_path.as_path()],
        &[],
        &[],
    )
    .unwrap();
    let manifest_written = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    tx.defer_restore_until_written(&pkg_path, std::sync::Arc::clone(&manifest_written))
        .unwrap();

    // Simulate a concurrent edit arriving right before `install_recovery`
    // validates the expected bytes.
    std::fs::write(&pkg_path, concurrent_user_edit).unwrap();

    let dir = cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority()).unwrap();
    let write_res = crate::install_recovery::scope(&root, dir, async {
        crate::install_recovery::write_manifest_with_verified_hook(
            &pkg_path,
            original,
            "{\n  \"name\": \"recovery-race\",\n  \"version\": \"1.0.0\",\n  \"dependencies\": { \"foo\": \"^1.0.0\" }\n}\n",
            || manifest_written.store(true, std::sync::atomic::Ordering::Release),
        )
        .map_err(LpmError::Io)
    })
    .await;
    let err =
        write_res.expect_err("install_recovery must reject write when on-disk bytes diverged");
    assert!(
        err.to_string().contains("found later edits"),
        "expected manifest conflict error from byte verification, got: {err}"
    );
    assert!(
        !manifest_written.load(std::sync::atomic::Ordering::Acquire),
        "verified hook must NOT fire when install_recovery rejects a concurrent edit"
    );

    // Dropping the uncommitted transaction must preserve the user's concurrent edit.
    drop(tx);
    assert_eq!(
        std::fs::read_to_string(&pkg_path).unwrap(),
        concurrent_user_edit,
        "ManifestTransaction::Drop must preserve concurrent user edit when recovery rejected publication"
    );
}

#[tokio::test]
async fn cleanup_unused_catalogs_with_tarball_404_restores_manifest_and_allows_subsequent_install()
{
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let _env = crate::test_env::ScopedEnv::update([
        ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ("LPM_KEY_STORAGE", Some("file".into())),
    ]);

    let server = MockServer::start().await;
    std::fs::write(
        project.path().join(".npmrc"),
        format!("registry={}\n", server.uri()),
    )
    .unwrap();

    let make_tarball = |name: &str, version: &str| {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let pkg_bytes = format!(r#"{{"name":"{name}","version":"{version}"}}"#).into_bytes();
            let mut header = tar::Header::new_gnu();
            header.set_path("package/package.json").unwrap();
            header.set_size(pkg_bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, &pkg_bytes[..]).unwrap();
            builder.finish().unwrap();
        }
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut enc, &tar_buf).unwrap();
        enc.finish().unwrap()
    };

    let pa_tgz = make_tarball("pa", "1.0.0");
    let pa_integrity = lpm_common::integrity::Integrity::from_bytes(
        lpm_common::integrity::HashAlgorithm::Sha512,
        &pa_tgz,
    )
    .to_string();
    let pb_integrity = lpm_common::integrity::Integrity::from_bytes(
        lpm_common::integrity::HashAlgorithm::Sha512,
        b"pb-missing-tarball",
    )
    .to_string();

    let pa_packument = serde_json::json!({
        "name": "pa",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "pa",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}/pa/-/pa-1.0.0.tgz", server.uri()),
                    "integrity": pa_integrity
                }
            }
        }
    });
    let pb_packument = serde_json::json!({
        "name": "pb",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "pb",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{}/pb/-/pb-1.0.0.tgz", server.uri()),
                    "integrity": pb_integrity
                }
            }
        }
    });

    Mock::given(method("GET"))
        .and(path("/pa"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&pa_packument))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pa/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&pa_packument["versions"]["1.0.0"]))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pa/-/pa-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(pa_tgz))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pb"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&pb_packument))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pb/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&pb_packument["versions"]["1.0.0"]))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pb/-/pb-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .mount(&server)
        .await;

    let pkg_path = project.path().join("package.json");
    let initial_pkg = r#"{
  "name": "catalog-404-rollback",
  "version": "1.0.0",
  "catalog": {
    "unused-cat": "^1.0.0"
  },
  "dependencies": {
    "pa": "^1.0.0"
  },
  "lpm": {
    "cleanupUnusedCatalogs": true
  }
}
"#;
    std::fs::write(&pkg_path, initial_pkg).unwrap();

    let client = lpm_registry::RegistryClient::new()
        .with_npm_registry_url(server.uri())
        .with_cache_dir(None);

    // 1. Adding `pb@^1.0.0` fails on tarball 404 -> must restore package.json
    //    (including unused-cat), report the real 404 (not "later edits"), and
    //    leave no stale install-recovery directory.
    let err = run_add_packages(
        &client,
        project.path(),
        &["pb@^1.0.0".to_string()],
        false,
        true,
        false,
        false,
        false,
        crate::save_spec::SaveFlags::default(),
        None,
        None,
        None,
        None,
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(),
        crate::provenance_fetch::VerifyPolicy::default(),
        None,
        false,
        InstallOmitPolicy::default(),
        false,
        false,
        false,
        false,
        false,
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        AddInstallOptions::default(),
    )
    .await
    .expect_err("pb tarball 404 must fail");
    let err_msg = err.to_string();
    assert!(
        !err_msg.contains("later edits"),
        "cleanupUnusedCatalogs must not break install recovery with false 'later edits': {err_msg}"
    );
    assert_eq!(
        std::fs::read_to_string(&pkg_path).unwrap(),
        initial_pkg,
        "failed add with cleanupUnusedCatalogs must restore original package.json including unused catalog entry"
    );
    assert!(
        !crate::install_recovery::pending(project.path()),
        "no stale install-recovery directory should remain after clean rollback"
    );

    // 2. Subsequent install of `pa` must succeed cleanly.
    run_add_packages(
        &client,
        project.path(),
        &["pa".to_string()],
        false,
        true,
        false,
        false,
        false,
        crate::save_spec::SaveFlags::default(),
        None,
        None,
        None,
        None,
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(),
        crate::provenance_fetch::VerifyPolicy::default(),
        None,
        false,
        InstallOmitPolicy::default(),
        false,
        false,
        false,
        false,
        false,
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        AddInstallOptions::default(),
    )
    .await
    .expect("subsequent install must succeed cleanly after 404 rollback");

    // 3. Re-seed unused-cat and make `pa` tarball 404 for a no-op add (`pa` already declared):
    //    must preserve unused-cat on failure!
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/pa"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&pa_packument))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pa/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&pa_packument["versions"]["1.0.0"]))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/pa/-/pa-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .mount(&server)
        .await;

    drop(_env);
    let fresh_home = tempfile::tempdir().unwrap();
    let _fresh_env = crate::test_env::ScopedEnv::update([
        (
            "LPM_HOME",
            Some(fresh_home.path().as_os_str().to_os_string()),
        ),
        ("LPM_KEY_STORAGE", Some("file".into())),
    ]);
    std::fs::write(&pkg_path, initial_pkg).unwrap();
    let _ = std::fs::remove_dir_all(project.path().join("node_modules"));
    let _ = std::fs::remove_file(project.path().join(".lpm/install-hash"));
    let _ = std::fs::remove_file(project.path().join(lpm_lockfile::LOCKFILE_NAME));

    let noop_err = run_add_packages(
        &client,
        project.path(),
        &["pa".to_string()],
        false,
        true,
        false,
        false,
        false,
        crate::save_spec::SaveFlags::default(),
        None,
        None,
        None,
        None,
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(),
        crate::provenance_fetch::VerifyPolicy::default(),
        None,
        false,
        InstallOmitPolicy::default(),
        false,
        false,
        false,
        false,
        false,
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        AddInstallOptions::default(),
    )
    .await
    .expect_err("no-op add with missing tarball 404 must fail");
    let _ = noop_err;
    assert_eq!(
        std::fs::read_to_string(&pkg_path).unwrap(),
        initial_pkg,
        "no-op add failing on tarball 404 must preserve unused catalog entry in package.json"
    );
}

#[tokio::test]
async fn new_workspace_member_inherits_sibling_locked_release_age_exemption() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let home = tempfile::tempdir().unwrap();
    let ws = tempfile::tempdir().unwrap();
    let _env = crate::test_env::ScopedEnv::update([
        ("LPM_HOME", Some(home.path().as_os_str().to_os_string())),
        ("LPM_KEY_STORAGE", Some("file".into())),
    ]);

    let server = MockServer::start().await;
    let uri = server.uri();

    let make_tarball = |name: &str, version: &str| {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let pkg_bytes = format!(r#"{{"name":"{name}","version":"{version}"}}"#).into_bytes();
            let mut header = tar::Header::new_gnu();
            header.set_path("package/package.json").unwrap();
            header.set_size(pkg_bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, &pkg_bytes[..]).unwrap();
            builder.finish().unwrap();
        }
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut enc, &tar_buf).unwrap();
        enc.finish().unwrap()
    };

    let recent_tgz = make_tarball("fresh-sibling-dep", "1.0.0");
    let recent_integrity = lpm_common::integrity::Integrity::from_bytes(
        lpm_common::integrity::HashAlgorithm::Sha512,
        &recent_tgz,
    )
    .to_string();
    let now_rfc3339 = lpm_common::Timestamp::now().to_rfc3339();
    let packument = serde_json::json!({
        "name": "fresh-sibling-dep",
        "dist-tags": { "latest": "1.0.0" },
        "time": { "1.0.0": now_rfc3339 },
        "versions": {
            "1.0.0": {
                "name": "fresh-sibling-dep",
                "version": "1.0.0",
                "dist": {
                    "tarball": format!("{uri}/fresh-sibling-dep/-/fresh-sibling-dep-1.0.0.tgz"),
                    "integrity": recent_integrity
                }
            }
        }
    });
    Mock::given(method("GET"))
        .and(path("/fresh-sibling-dep"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&packument))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/fresh-sibling-dep/latest"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&packument["versions"]["1.0.0"]))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/fresh-sibling-dep/-/fresh-sibling-dep-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(recent_tgz))
        .mount(&server)
        .await;

    // Workspace root initially has no cooldown so `packages/a` locks
    // `fresh-sibling-dep@1.0.0`, then we enable `minimumReleaseAge: 86400`
    // before adding new member `packages/b`.
    std::fs::write(ws.path().join(".npmrc"), format!("registry={uri}\n")).unwrap();
    std::fs::write(
        ws.path().join("package.json"),
        r#"{
  "name": "release-age-sibling-ws",
  "version": "1.0.0",
  "private": true,
  "workspaces": ["packages/*"]
}
"#,
    )
    .unwrap();
    let member_a = ws.path().join("packages/a");
    let member_b = ws.path().join("packages/b");
    std::fs::create_dir_all(&member_a).unwrap();
    std::fs::write(
        member_a.join("package.json"),
        r#"{
  "name": "@ws/a",
  "version": "1.0.0",
  "dependencies": { "fresh-sibling-dep": "1.0.0" }
}
"#,
    )
    .unwrap();

    let client = lpm_registry::RegistryClient::new()
        .with_npm_registry_url(uri.clone())
        .with_cache_dir(None);
    let _ = super::super::run_with_options(
        &client,
        &member_a,
        true,
        false,
        FrozenLockfileMode::Never,
        false,
        false,
        false,
        false,
        None,
        None,
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        true,
        false,
        None,
        None,
        None,
        None,
        None,
        None,
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(),
        crate::provenance_fetch::VerifyPolicy::default(),
        InstallOmitPolicy::default(),
        false,
        false,
        false,
        false,
        false,
        &[],
        None,
        None,
    )
    .await
    .expect("initial install in packages/a must lock fresh-sibling-dep");

    // Enable 1-day package-manager cooldown (`min-release-age=1` in `.npmrc`,
    // which exempts locked versions) and create brand-new member `packages/b`
    // (not yet in `lpm.lock`). Installing inside `packages/b` with
    // `allow_new = false` must inherit the sibling's locked release-age
    // exemption and succeed.
    std::fs::write(
        ws.path().join(".npmrc"),
        format!("registry={uri}\nmin-release-age=1\n"),
    )
    .unwrap();
    std::fs::create_dir_all(&member_b).unwrap();
    std::fs::write(
        member_b.join("package.json"),
        r#"{
  "name": "@ws/b",
  "version": "1.0.0",
  "dependencies": { "fresh-sibling-dep": "1.0.0" }
}
"#,
    )
    .unwrap();
    let _ = super::super::run_with_options(
        &client,
        &member_b,
        true,
        false,
        FrozenLockfileMode::Never,
        false,
        false, // allow_new = false -> cooldown is active!
        false,
        false,
        None,
        None,
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        true,
        false,
        None,
        None,
        None,
        None,
        None,
        None,
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(),
        crate::provenance_fetch::VerifyPolicy::default(),
        InstallOmitPolicy::default(),
        false,
        false,
        false,
        false,
        false,
        &[],
        None,
        None,
    )
    .await
    .expect("new workspace member must inherit sibling-locked release-age exemption");

    assert!(
        member_b
            .join("node_modules/fresh-sibling-dep/package.json")
            .is_file(),
        "fresh-sibling-dep@1.0.0 must be installed in new workspace member packages/b"
    );
}

#[tokio::test]
async fn nested_project_under_workspace_member_skips_out_of_scope_catalog_cleanup() {
    let ws = tempfile::tempdir().unwrap();
    let ws_root = std::fs::canonicalize(ws.path()).unwrap();
    let member_a = ws_root.join("packages/a");
    let nested_demo = member_a.join("examples/demo");
    std::fs::create_dir_all(nested_demo.join(".lpm")).unwrap();

    let root_manifest = r#"{
  "name": "outer-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "catalog": {
    "unused-pkg": "^1.0.0"
  },
  "lpm": {
    "cleanupUnusedCatalogs": true
  }
}
"#;
    std::fs::write(ws_root.join("package.json"), root_manifest).unwrap();
    std::fs::write(
        member_a.join("package.json"),
        "{\n  \"name\": \"@ws/a\",\n  \"version\": \"1.0.0\"\n}\n",
    )
    .unwrap();
    std::fs::write(
        nested_demo.join("package.json"),
        "{\n  \"name\": \"nested-demo\",\n  \"version\": \"1.0.0\"\n}\n",
    )
    .unwrap();

    let dir =
        cap_std::fs::Dir::open_ambient_dir(&nested_demo, cap_std::ambient_authority()).unwrap();
    let hook_called = std::sync::atomic::AtomicBool::new(false);
    let cleaned = crate::install_recovery::scope(&nested_demo, dir, async {
        super::super::catalog::cleanup_unused_catalogs_after_install_with_hook(&nested_demo, |_| {
            hook_called.store(true, std::sync::atomic::Ordering::Release);
        })
    })
    .await
    .expect("nested standalone project must skip outer workspace catalog cleanup cleanly");

    assert!(!cleaned);
    assert!(!hook_called.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(
        std::fs::read_to_string(ws_root.join("package.json")).unwrap(),
        root_manifest,
        "outer workspace root manifest must remain untouched"
    );
}

#[tokio::test]
async fn member_noop_add_root_catalog_prune_preserves_member_concurrent_edit_on_rollback() {
    let ws = tempfile::tempdir().unwrap();
    let ws_root = std::fs::canonicalize(ws.path()).unwrap();
    let member_a = ws_root.join("packages/a");
    std::fs::create_dir_all(ws_root.join(".lpm")).unwrap();
    std::fs::create_dir_all(&member_a).unwrap();

    std::fs::write(
        ws_root.join("package.json"),
        r#"{
  "name": "root-ws",
  "private": true,
  "workspaces": ["packages/*"],
  "catalog": {
    "unused-pkg": "^1.0.0"
  },
  "lpm": {
    "cleanupUnusedCatalogs": true
  }
}
"#,
    )
    .unwrap();

    let member_pkg_path = member_a.join("package.json");
    let member_original = "{\n  \"name\": \"@ws/a\",\n  \"version\": \"1.0.0\"\n}\n";
    let member_concurrent_edit = "{\n  \"name\": \"@ws/a\",\n  \"version\": \"1.0.0\",\n  \"description\": \"user edit\"\n}\n";
    std::fs::write(&member_pkg_path, member_original).unwrap();

    let mut tx = crate::manifest_tx::ManifestTransaction::snapshot_install_state(
        &[member_pkg_path.as_path()],
        &[],
        &[],
    )
    .unwrap();
    let member_manifest_written = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let disk_mutated = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    tx.defer_restore_until_written(
        &member_pkg_path,
        std::sync::Arc::clone(&member_manifest_written),
    )
    .unwrap();

    let dir = cap_std::fs::Dir::open_ambient_dir(&ws_root, cap_std::ambient_authority()).unwrap();
    let cleaned = crate::install_recovery::scope(&ws_root, dir, async {
        super::super::catalog::cleanup_unused_catalogs_after_install_with_hook(
            &member_a,
            |written_path| {
                if super::super::catalog::same_manifest_path(written_path, &member_pkg_path) {
                    member_manifest_written.store(true, std::sync::atomic::Ordering::Release);
                }
                disk_mutated.store(true, std::sync::atomic::Ordering::Release);
            },
        )
    })
    .await
    .expect("root catalog cleanup from workspace member should succeed");

    assert!(cleaned, "unused root catalog entry should be pruned");
    assert!(
        disk_mutated.load(std::sync::atomic::Ordering::Acquire),
        "root catalog prune should mark disk_mutated"
    );
    assert!(
        !member_manifest_written.load(std::sync::atomic::Ordering::Acquire),
        "pruning root package.json must NOT arm manifest_written for an untouched member manifest"
    );

    // Concurrent edit to member manifest must survive if a later step fails
    // and drops the uncommitted transaction.
    std::fs::write(&member_pkg_path, member_concurrent_edit).unwrap();
    drop(tx);
    assert_eq!(
        std::fs::read_to_string(&member_pkg_path).unwrap(),
        member_concurrent_edit,
        "rollback after root catalog prune must preserve concurrent edits to untouched member manifest"
    );
    let root_after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(ws_root.join("package.json")).unwrap())
            .unwrap();
    assert!(
        root_after.get("catalog").is_none(),
        "root unused catalog entry should have been removed"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_root_manifest_skips_unused_catalog_cleanup_without_error() {
    let ws = tempfile::tempdir().unwrap();
    let ws_root = std::fs::canonicalize(ws.path()).unwrap();
    std::fs::create_dir_all(ws_root.join(".lpm")).unwrap();

    let target_manifest = ws_root.join("real-package.json");
    let raw = r#"{
  "name": "symlinked-root",
  "private": true,
  "catalog": {
    "unused-pkg": "^1.0.0"
  },
  "lpm": {
    "cleanupUnusedCatalogs": true
  }
}
"#;
    std::fs::write(&target_manifest, raw).unwrap();
    std::os::unix::fs::symlink(&target_manifest, ws_root.join("package.json")).unwrap();

    let dir = cap_std::fs::Dir::open_ambient_dir(&ws_root, cap_std::ambient_authority()).unwrap();
    let cleaned = crate::install_recovery::scope(&ws_root, dir, async {
        super::super::catalog::cleanup_unused_catalogs_after_install_with_hook(&ws_root, |_| {
            panic!("symlinked root manifest should not invoke verified write hook");
        })
    })
    .await
    .expect("symlinked root package.json must skip catalog cleanup without failing");

    assert!(!cleaned);
    assert_eq!(std::fs::read_to_string(&target_manifest).unwrap(), raw);
}
