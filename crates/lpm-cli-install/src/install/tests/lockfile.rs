use super::*;

use lpm_resolver::NpmVersion;
use lpm_resolver::ResolverPackage;
use std::io::{self, Write};
use std::sync::Mutex;
use tracing_subscriber::fmt::MakeWriter;

const VALID_SHA512_SRI: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
const TEST_REGISTRY_SOURCE: &str = "registry+https://registry.npmjs.org";

#[derive(Clone, Default)]
struct ReplayWarningBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for ReplayWarningBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("trace buffer poisoned").extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'writer> MakeWriter<'writer> for ReplayWarningBuffer {
    type Writer = ReplayWarningBuffer;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

fn current_leaf_lockfile(name: &str, version: &str, source: &str) -> lpm_lockfile::Lockfile {
    let instance_id =
        lpm_common::PackageInstanceId::derive(name, version, source, &format!("root/{name}"));
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(instance_id),
        name: name.to_string(),
        version: version.to_string(),
        source: Some(source.to_string()),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        name.to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(instance_id),
            package: name.to_string(),
            version: version.to_string(),
            source: Some(source.to_string()),
        },
    );
    lockfile
}

#[test]
fn lockfile_replay_warning_redacts_source_credentials_and_url_components() {
    let source = "registry+https://source-user:source-password@example.invalid/private-path?token=query-secret#fragment-secret";
    let lockfile = current_leaf_lockfile("unsafe-source", "1.0.0", source);
    let package_rows = lockfile.packages.iter().collect::<Vec<_>>();
    let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let client = RegistryClient::new();
    let output = ReplayWarningBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_level(false)
        .with_ansi(false)
        .with_writer(output.clone())
        .finish();

    crate::test_tracing::with_default(subscriber, || {
        assert!(!lockfile_satisfies_fast_path_with_packages(
            &lockfile,
            &package_rows,
            LockfileReplayInput {
                lockfile_dir: Path::new("."),
                deps: &HashMap::new(),
                catalog_resolutions: CatalogResolutions::default(),
                workspace: None,
                registry_source: RegistrySourceContext::new(&route_table, &client),
                policy: LockfileReplayPolicy {
                    accept_unsafe_sources: false,
                    emit_warnings: true,
                },
            },
        ));
    });

    let rendered = String::from_utf8(output.0.lock().expect("trace buffer poisoned").clone())
        .expect("trace output must be UTF-8");
    assert!(rendered.contains("registry+https://example.invalid"));
    for secret in [
        "source-user",
        "source-password",
        "private-path",
        "query-secret",
        "fragment-secret",
    ] {
        assert!(
            !rendered.contains(secret),
            "replay warning exposed {secret:?}: {rendered}"
        );
    }
}

#[test]
fn importer_snapshot_with_peer_install_state_is_authoritative() {
    let snapshot = lpm_lockfile::ImporterSnapshot {
        auto_install_peers: Some(false),
        ..Default::default()
    };

    assert!(importer_snapshot_is_authoritative(&snapshot));
}

#[test]
fn importer_snapshot_without_peer_install_state_is_legacy() {
    assert!(!importer_snapshot_is_authoritative(
        &lpm_lockfile::ImporterSnapshot::default()
    ));
}

fn fake_resolved(name: &str, version: &str, context: Option<&str>) -> ResolvedPackage {
    let mut hash = 2_166_136_261_u32;
    for byte in name
        .bytes()
        .chain(version.bytes())
        .chain(context.into_iter().flat_map(str::bytes))
    {
        hash = hash.wrapping_mul(16_777_619) ^ u32::from(byte);
    }
    fake_resolved_at(hash, name, version, context)
}

fn fake_resolved_at(
    resolution_id: u32,
    name: &str,
    version: &str,
    context: Option<&str>,
) -> ResolvedPackage {
    let pkg = match context {
        Some(ctx) => ResolverPackage::npm(name).with_context(ctx),
        None => ResolverPackage::npm(name),
    };
    ResolvedPackage::from_parts(
        lpm_common::ResolutionNodeId::new(resolution_id),
        pkg,
        NpmVersion::parse(version).expect("valid version"),
        Vec::new(),
        HashMap::new(),
        HashSet::new(),
        HashMap::new(),
        Vec::new(),
        HashMap::new(),
        None,
        None,
        None,
        None,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolved_to_install_packages(
    resolved: &[ResolvedPackage],
    deps: &HashMap<String, String>,
    root_aliases: &HashMap<String, String>,
    root_resolutions: &HashMap<String, lpm_resolver::RootResolution>,
    ambient_peer_installs: &[String],
    resolver_cache: &HashMap<CanonicalKey, Arc<CachedPackageInfo>>,
    registry_source: RegistrySourceContext<'_>,
) -> Vec<InstallPackage> {
    let mut roots: HashMap<_, _> = resolved
        .iter()
        .enumerate()
        .map(|(index, package)| {
            (
                format!("test-root-{index}"),
                lpm_resolver::RootResolution {
                    target: package.resolution_id,
                    package: package.package.canonical_name(),
                    version: package.version.to_string(),
                },
            )
        })
        .collect();
    for (local, specifier) in deps {
        let target = root_aliases.get(local).unwrap_or(local);
        if let Some(package) =
            select_resolved_package_for_requested_spec(resolved, target, specifier)
        {
            roots.insert(
                local.clone(),
                lpm_resolver::RootResolution {
                    target: package.resolution_id,
                    package: package.package.canonical_name(),
                    version: package.version.to_string(),
                },
            );
        }
    }
    roots.extend(root_resolutions.clone());
    for ambient in ambient_peer_installs {
        if roots.contains_key(ambient) {
            continue;
        }
        if let Some(package) = resolved
            .iter()
            .find(|package| package.package.canonical_name() == *ambient)
        {
            roots.insert(
                ambient.clone(),
                lpm_resolver::RootResolution {
                    target: package.resolution_id,
                    package: package.package.canonical_name(),
                    version: package.version.to_string(),
                },
            );
        }
    }
    super::resolved_to_install_packages(
        resolved,
        deps,
        root_aliases,
        &roots,
        ambient_peer_installs,
        resolver_cache,
        registry_source,
    )
    .expect("fixture graph must have complete exact roots")
}

fn filter_fixture_package(
    name: &str,
    source: &str,
    root_link_name: Option<&str>,
    optional: bool,
) -> InstallPackage {
    InstallPackage {
        instance_id: None,
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        name: name.to_string(),
        version: "1.0.0".to_string(),
        source: source.to_string(),
        dependencies: Vec::new(),
        aliases: HashMap::new(),
        root_link_names: root_link_name.map(|name| vec![name.to_string()]),
        is_direct: root_link_name.is_some(),
        is_lpm: false,
        optional_dependencies: None,
        peers: Vec::new(),
        integrity: None,
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: None,
        node_engine: None,
        optional,
        tarball_url: None,
        metadata_checked_for_tarball: false,
        manifest_fingerprint: None,
    }
}

#[test]
fn platform_skip_preserves_required_registry_edge_with_same_name_and_version() {
    let registry_source = "registry+https://registry.npmjs.org";
    let mut host = filter_fixture_package(
        "registry-host",
        registry_source,
        Some("registry-host"),
        false,
    );
    host.dependencies
        .push(("foo".to_string(), "1.0.0".to_string()));
    let registry_foo = filter_fixture_package("foo", registry_source, None, false);
    let mut local_foo =
        filter_fixture_package("foo", "directory+./local-foo", Some("local-foo"), true);
    local_foo.platform = Some(lpm_resolver::PlatformMeta {
        os: vec!["__lpm_no_such_os__".to_string()],
        cpu: Vec::new(),
        libc: Vec::new(),
    });
    let mut packages = vec![host, registry_foo, local_foo];

    assert_eq!(filter_platform_packages(&mut packages).unwrap(), 1);

    let host = packages
        .iter()
        .find(|package| package.name == "registry-host")
        .expect("registry host must remain");
    assert_eq!(
        host.dependencies,
        vec![("foo".to_string(), "1.0.0".to_string())]
    );
    assert!(packages.iter().any(|package| {
        package.name == "foo" && package.source == registry_source && package.version == "1.0.0"
    }));
}

#[test]
fn optional_filter_removes_optional_only_roots_and_descendants() {
    let registry_source = "registry+https://registry.npmjs.org";
    let mut required = filter_fixture_package("required", registry_source, Some("required"), false);
    required
        .dependencies
        .push(("shared".to_string(), "1.0.0".to_string()));
    let mut optional = filter_fixture_package("optional", registry_source, Some("optional"), true);
    optional
        .dependencies
        .push(("optional-leaf".to_string(), "1.0.0".to_string()));
    let shared = filter_fixture_package("shared", registry_source, None, false);
    let optional_leaf = filter_fixture_package("optional-leaf", registry_source, None, true);
    let mut packages = vec![required, optional, shared, optional_leaf];

    assert_eq!(
        filter_optional_packages(&mut packages, &HashSet::from(["optional".to_string()])),
        2
    );
    assert_eq!(
        packages
            .iter()
            .map(|package| package.name.as_str())
            .collect::<Vec<_>>(),
        vec!["required", "shared"]
    );
}

#[test]
fn optional_filter_removes_transitive_optional_package_without_optional_root() {
    let registry_source = "registry+https://registry.npmjs.org";
    let mut required = filter_fixture_package("required", registry_source, Some("required"), false);
    required
        .dependencies
        .push(("optional-child".to_string(), "1.0.0".to_string()));
    let optional_child = filter_fixture_package("optional-child", registry_source, None, true);
    let mut packages = vec![required, optional_child];

    assert_eq!(filter_optional_packages(&mut packages, &HashSet::new()), 1);
    assert_eq!(
        packages
            .iter()
            .map(|package| package.name.as_str())
            .collect::<Vec<_>>(),
        vec!["required"]
    );
    assert!(packages[0].dependencies.is_empty());
}

#[test]
fn optional_filter_preserves_package_reached_by_required_alias() {
    let registry_source = "registry+https://registry.npmjs.org";
    let mut package = filter_fixture_package("shared", registry_source, None, false);
    package.root_link_names = Some(vec!["required-alias".into(), "optional-alias".into()]);
    package.is_direct = true;
    let mut packages = vec![package];

    assert_eq!(
        filter_optional_packages(
            &mut packages,
            &HashSet::from(["optional-alias".to_string()])
        ),
        0
    );
    assert_eq!(
        packages[0].root_link_names.as_deref(),
        Some(["required-alias".to_string()].as_slice())
    );
}

#[test]
fn prepare_override_resolution_state_resolves_catalog_backed_override_maps() {
    let mut package = lpm_workspace::PackageJson {
        catalogs: HashMap::from([
            (
                "default".to_string(),
                HashMap::from([("react".to_string(), "^19.0.0".to_string())]),
            ),
            (
                "testing".to_string(),
                HashMap::from([("left-pad".to_string(), "~1.3.0".to_string())]),
            ),
        ]),
        overrides: HashMap::from([("left-pad".to_string(), "catalog:testing".to_string())]),
        resolutions: HashMap::from([("chalk".to_string(), "^5.0.0".to_string())]),
        ..Default::default()
    };
    package.lpm = Some(lpm_workspace::LpmConfig {
        overrides: HashMap::from([("react".to_string(), "catalog:".to_string())]),
        ..Default::default()
    });
    let mut catalog_resolutions = vec![lpm_workspace::CatalogProtocolResolution {
        catalog_name: "default".to_string(),
        package_name: "existing".to_string(),
        reference: "catalog:".to_string(),
        specifier: "^1.0.0".to_string(),
    }];

    let state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &package,
        workspace_root: None,
        workspace: None,
        project_dir: None,
        catalog_resolutions: &mut catalog_resolutions,
    })
    .expect("catalog-backed overrides should resolve");

    assert_eq!(
        state.lpm_overrides.get("react").map(String::as_str),
        Some("^19.0.0")
    );
    assert_eq!(
        state.overrides.as_ref().get("left-pad").map(String::as_str),
        Some("~1.3.0")
    );
    assert_eq!(
        state.resolutions.as_ref().get("chalk").map(String::as_str),
        Some("^5.0.0")
    );
    assert_eq!(state.override_set.len(), 3);
    assert_eq!(state.dependency_catalog_resolution_count, 1);
    assert_eq!(state.override_catalog_resolutions.len(), 2);
    assert_eq!(catalog_resolutions.len(), 3);
}

#[test]
fn prepare_override_resolution_state_inherits_root_maps_with_member_precedence() {
    let mut root_package = lpm_workspace::PackageJson {
        overrides: HashMap::from([
            ("root-npm".to_string(), "1.0.0".to_string()),
            ("shared-npm".to_string(), "1.0.0".to_string()),
        ]),
        resolutions: HashMap::from([
            ("root-yarn".to_string(), "1.0.0".to_string()),
            ("shared-yarn".to_string(), "1.0.0".to_string()),
        ]),
        ..Default::default()
    };
    root_package.lpm = Some(lpm_workspace::LpmConfig {
        overrides: HashMap::from([
            ("root-lpm".to_string(), "1.0.0".to_string()),
            ("shared-lpm".to_string(), "1.0.0".to_string()),
        ]),
        ..Default::default()
    });
    let workspace = lpm_workspace::Workspace {
        root: std::path::PathBuf::from("/workspace"),
        root_package,
        members: Vec::new(),
        skipped_member_symlinks: Vec::new(),
    };
    let mut member_package = lpm_workspace::PackageJson {
        overrides: HashMap::from([("shared-npm".to_string(), "2.0.0".to_string())]),
        resolutions: HashMap::from([("shared-yarn".to_string(), "2.0.0".to_string())]),
        ..Default::default()
    };
    member_package.lpm = Some(lpm_workspace::LpmConfig {
        overrides: HashMap::from([("shared-lpm".to_string(), "2.0.0".to_string())]),
        ..Default::default()
    });
    let mut catalog_resolutions = Vec::new();

    let state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &member_package,
        workspace_root: Some(&workspace.root_package),
        workspace: Some(&workspace),
        project_dir: None,
        catalog_resolutions: &mut catalog_resolutions,
    })
    .expect("workspace override maps should merge");

    assert_eq!(
        state.lpm_overrides.get("root-lpm").map(String::as_str),
        Some("1.0.0")
    );
    assert_eq!(
        state.lpm_overrides.get("shared-lpm").map(String::as_str),
        Some("2.0.0")
    );
    assert_eq!(
        state.overrides.get("root-npm").map(String::as_str),
        Some("1.0.0")
    );
    assert_eq!(
        state.overrides.get("shared-npm").map(String::as_str),
        Some("2.0.0")
    );
    assert_eq!(
        state.resolutions.get("root-yarn").map(String::as_str),
        Some("1.0.0")
    );
    assert_eq!(
        state.resolutions.get("shared-yarn").map(String::as_str),
        Some("2.0.0")
    );
}

#[test]
fn prepare_override_resolution_state_honors_pnpm_overrides_and_package_extensions_precedence() {
    let mut root_package: lpm_workspace::PackageJson = serde_json::from_value(serde_json::json!({
        "name": "root",
        "version": "1.0.0",
        "pnpm": {
            "overrides": {
                "only-pnpm": "1.0.0",
                "shadowed-by-lpm": "1.0.0"
            },
            "packageExtensions": {
                "ext-pnpm": { "peerDependencies": { "helper-a": "^1.0.0" } },
                "ext-shadow": { "peerDependencies": { "helper-b": "^1.0.0" } }
            }
        }
    }))
    .expect("valid root package.json");
    root_package.lpm = Some(lpm_workspace::LpmConfig {
        overrides: HashMap::from([("shadowed-by-lpm".to_string(), "2.0.0".to_string())]),
        workspace_yaml_package_extensions: Some(serde_json::json!({
            "ext-shadow": { "peerDependencies": { "helper-b": "^2.0.0" } }
        })),
        ..Default::default()
    });

    // Installing at workspace root passes `package == workspace_root`; `pnpm.packageExtensions`
    // must NOT be merged a second time and clobber `pnpm-workspace.yaml` or `lpm.packageExtensions`.
    let mut catalog_resolutions = Vec::new();
    let state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &root_package,
        workspace_root: Some(&root_package),
        workspace: None,
        project_dir: None,
        catalog_resolutions: &mut catalog_resolutions,
    })
    .expect("pnpm.overrides and pnpm.packageExtensions should resolve");

    assert_eq!(
        state.pnpm_overrides.get("only-pnpm").map(String::as_str),
        Some("1.0.0")
    );
    assert_eq!(
        state
            .override_set
            .entries()
            .find(|e| e.raw_key == "only-pnpm")
            .map(|e| e.source),
        Some(lpm_resolver::OverrideSource::PnpmOverrides)
    );
    assert_eq!(
        state
            .override_set
            .entries()
            .find(|e| e.raw_key == "shadowed-by-lpm")
            .map(|e| (e.source, e.target.raw())),
        Some((lpm_resolver::OverrideSource::LpmOverrides, "2.0.0"))
    );

    let mut ext_shadow_peers = std::collections::BTreeMap::new();
    let mut ext_shadow_meta = std::collections::BTreeMap::new();
    state.package_extensions.apply_to_peer_manifest(
        &lpm_resolver::CanonicalKey::npm("ext-shadow"),
        &lpm_resolver::NpmVersion::parse("1.0.0").unwrap(),
        &mut ext_shadow_peers,
        &mut ext_shadow_meta,
    );
    assert_eq!(
        ext_shadow_peers.get("helper-b").map(String::as_str),
        Some("^2.0.0"),
        "pnpm-workspace.yaml packageExtensions must win over root pnpm.packageExtensions"
    );

    let mut ext_pnpm_peers = std::collections::BTreeMap::new();
    let mut ext_pnpm_meta = std::collections::BTreeMap::new();
    state.package_extensions.apply_to_peer_manifest(
        &lpm_resolver::CanonicalKey::npm("ext-pnpm"),
        &lpm_resolver::NpmVersion::parse("1.0.0").unwrap(),
        &mut ext_pnpm_peers,
        &mut ext_pnpm_meta,
    );
    assert_eq!(
        ext_pnpm_peers.get("helper-a").map(String::as_str),
        Some("^1.0.0"),
        "root pnpm.packageExtensions must apply when not shadowed"
    );
}

#[test]
fn prepare_override_resolution_state_expands_dollar_root_refs_and_catalogs_fail_closed() {
    let mut root_package = lpm_workspace::PackageJson {
        dependencies: HashMap::from([
            ("react".to_string(), "^19.0.0".to_string()),
            ("shared-cat".to_string(), "catalog:".to_string()),
        ]),
        dev_dependencies: HashMap::from([
            ("react".to_string(), "^18.0.0".to_string()),
            ("dev-only".to_string(), "^2.0.0".to_string()),
        ]),
        optional_dependencies: HashMap::from([("opt-only".to_string(), "^3.0.0".to_string())]),
        catalogs: HashMap::from([(
            "default".to_string(),
            HashMap::from([("shared-cat".to_string(), "^4.5.0".to_string())]),
        )]),
        ..Default::default()
    };
    root_package.lpm = Some(lpm_workspace::LpmConfig {
        overrides: HashMap::from([
            ("react".to_string(), "$react".to_string()),
            ("parent>dev-only".to_string(), "$dev-only".to_string()),
            ("opt-only".to_string(), "$opt-only".to_string()),
            ("other-leaf".to_string(), "$shared-cat".to_string()),
        ]),
        ..Default::default()
    });

    let mut catalog_resolutions = Vec::new();
    let state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &root_package,
        workspace_root: None,
        workspace: None,
        project_dir: None,
        catalog_resolutions: &mut catalog_resolutions,
    })
    .expect("$pkg override refs should expand");

    assert_eq!(
        state.lpm_overrides.get("react").map(String::as_str),
        Some("^19.0.0"),
        "dependencies must take precedence over devDependencies"
    );
    assert_eq!(
        state
            .lpm_overrides
            .get("parent>dev-only")
            .map(String::as_str),
        Some("^2.0.0")
    );
    assert_eq!(
        state.lpm_overrides.get("opt-only").map(String::as_str),
        Some("^3.0.0")
    );
    assert_eq!(
        state.lpm_overrides.get("other-leaf").map(String::as_str),
        Some("^4.5.0"),
        "$shared-cat must resolve catalog: using ref_name `shared-cat`, not leaf `other-leaf`"
    );
    assert!(
        catalog_resolutions
            .iter()
            .any(|r| r.package_name == "shared-cat" && r.specifier == "^4.5.0"),
        "catalog resolution for $shared-cat must be recorded"
    );

    // Missing root dependency must fail closed.
    let missing = lpm_workspace::PackageJson {
        lpm: Some(lpm_workspace::LpmConfig {
            overrides: HashMap::from([("foo".to_string(), "$missing".to_string())]),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut empty_cats = Vec::new();
    let err = prepare_override_resolution_state(OverrideResolutionInput {
        package: &missing,
        workspace_root: None,
        workspace: None,
        project_dir: None,
        catalog_resolutions: &mut empty_cats,
    })
    .err()
    .expect("missing $ref must fail closed");
    assert!(err.to_string().contains("$missing"), "{err}");

    // Recursive $$ and non-registry workspace: specs must fail closed.
    let mut recursive = lpm_workspace::PackageJson {
        dependencies: HashMap::from([("local-ws".to_string(), "workspace:*".to_string())]),
        ..Default::default()
    };
    recursive.lpm = Some(lpm_workspace::LpmConfig {
        overrides: HashMap::from([("foo".to_string(), "$$bar".to_string())]),
        ..Default::default()
    });
    assert!(
        prepare_override_resolution_state(OverrideResolutionInput {
            package: &recursive,
            workspace_root: None,
            workspace: None,
            project_dir: None,
            catalog_resolutions: &mut empty_cats,
        })
        .is_err()
    );

    recursive.lpm = Some(lpm_workspace::LpmConfig {
        overrides: HashMap::from([("foo".to_string(), "$local-ws".to_string())]),
        ..Default::default()
    });
    let ws_err = prepare_override_resolution_state(OverrideResolutionInput {
        package: &recursive,
        workspace_root: None,
        workspace: None,
        project_dir: None,
        catalog_resolutions: &mut empty_cats,
    })
    .err()
    .expect("non-registry $ref must fail closed");
    assert!(ws_err.to_string().contains("non-registry"), "{ws_err}");
}

#[test]
fn prepare_override_resolution_state_expands_workspace_protocol_targets_and_enforces_containment() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let vite_dir = root.join("packages/vite");
    let alias_dir = root.join("packages/other");
    std::fs::create_dir_all(&vite_dir).unwrap();
    std::fs::create_dir_all(&alias_dir).unwrap();

    let vite_pkg = lpm_workspace::PackageJson {
        name: Some("vite".to_string()),
        version: Some("6.3.5".to_string()),
        ..Default::default()
    };
    let other_pkg = lpm_workspace::PackageJson {
        name: Some("@acme/other".to_string()),
        version: Some("2.0.0-beta.1".to_string()),
        ..Default::default()
    };
    let root_pkg = lpm_workspace::PackageJson {
        overrides: HashMap::from([
            ("vite".to_string(), "workspace:*".to_string()),
            (
                "alias-target".to_string(),
                "workspace:./packages/other".to_string(),
            ),
        ]),
        resolutions: HashMap::from([("vite".to_string(), "workspace:^".to_string())]),
        ..Default::default()
    };
    let workspace = lpm_workspace::Workspace {
        root,
        root_package: root_pkg.clone(),
        members: vec![
            lpm_workspace::WorkspaceMember {
                path: vite_dir,
                package: vite_pkg,
            },
            lpm_workspace::WorkspaceMember {
                path: alias_dir,
                package: other_pkg,
            },
        ],
        skipped_member_symlinks: Vec::new(),
    };

    let mut catalogs = Vec::new();
    let state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &root_pkg,
        workspace_root: Some(&root_pkg),
        workspace: Some(&workspace),
        project_dir: None,
        catalog_resolutions: &mut catalogs,
    })
    .expect("workspace:* overrides must expand against workspace members");
    assert_eq!(
        state.overrides.get("vite").map(String::as_str),
        Some("workspace:6.3.5")
    );
    assert_eq!(
        state.overrides.get("alias-target").map(String::as_str),
        Some("npm:@acme/other@workspace:2.0.0-beta.1")
    );
    assert_eq!(
        state.resolutions.get("vite").map(String::as_str),
        Some("workspace:6.3.5"),
        "Yarn resolutions with workspace:^ must survive inside a workspace"
    );
    assert!(state.override_set.has_workspace_targets());
    assert_eq!(
        state
            .override_set
            .unconditional_workspace_override("vite")
            .map(ToString::to_string)
            .as_deref(),
        Some("6.3.5")
    );

    // Path traversal outside workspace root must fail closed.
    let escape_pkg = lpm_workspace::PackageJson {
        overrides: HashMap::from([("vite".to_string(), "workspace:../outside".to_string())]),
        ..Default::default()
    };
    let mut empty_cats = Vec::new();
    let escape_err = prepare_override_resolution_state(OverrideResolutionInput {
        package: &escape_pkg,
        workspace_root: Some(&escape_pkg),
        workspace: Some(&workspace),
        project_dir: None,
        catalog_resolutions: &mut empty_cats,
    })
    .err()
    .expect("escaping workspace: relative path must fail closed");
    assert!(escape_err.to_string().contains("escapes"), "{escape_err}");

    // Unknown workspace member must fail closed.
    let unknown_pkg = lpm_workspace::PackageJson {
        overrides: HashMap::from([("ghost".to_string(), "workspace:*".to_string())]),
        ..Default::default()
    };
    let unknown_err = prepare_override_resolution_state(OverrideResolutionInput {
        package: &unknown_pkg,
        workspace_root: Some(&unknown_pkg),
        workspace: Some(&workspace),
        project_dir: None,
        catalog_resolutions: &mut empty_cats,
    })
    .err()
    .expect("unknown workspace:* override member must fail closed");
    assert!(
        unknown_err.to_string().contains("not found"),
        "{unknown_err}"
    );

    // Raw user-supplied `npm:<pkg>@workspace:<ver>` spoofing must be rejected.
    let spoof_pkg = lpm_workspace::PackageJson {
        overrides: HashMap::from([("foo".to_string(), "npm:vite@workspace:6.3.5".to_string())]),
        ..Default::default()
    };
    let spoof_err = prepare_override_resolution_state(OverrideResolutionInput {
        package: &spoof_pkg,
        workspace_root: None,
        workspace: None,
        project_dir: None,
        catalog_resolutions: &mut empty_cats,
    })
    .err()
    .expect("raw npm:<pkg>@workspace:<ver> override must be rejected");
    assert!(spoof_err.to_string().contains("npm:"), "{spoof_err}");

    // Standalone `resolutions` with `workspace:1.0.0` outside a workspace must be filtered out,
    // never parsed into `OverrideTarget::WorkspaceVersion`.
    let standalone_res_pkg = lpm_workspace::PackageJson {
        resolutions: HashMap::from([("foo".to_string(), "workspace:1.0.0".to_string())]),
        ..Default::default()
    };
    let standalone_state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &standalone_res_pkg,
        workspace_root: None,
        workspace: None,
        project_dir: None,
        catalog_resolutions: &mut empty_cats,
    })
    .expect("standalone Yarn resolutions with workspace: must filter cleanly");
    assert!(!standalone_state.override_set.has_workspace_targets());
    assert!(standalone_state.resolutions.is_empty());
}

#[test]
fn prepare_override_resolution_state_expands_link_and_file_local_overrides_and_enforces_containment()
 {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let shim_dir = root.join("shims/ms");
    let copy_dir = root.join("shims/copy-lib");
    std::fs::create_dir_all(&shim_dir).unwrap();
    std::fs::create_dir_all(&copy_dir).unwrap();
    std::fs::write(
        shim_dir.join("package.json"),
        r#"{"name":"ms","version":"2.1.98","main":"index.js"}"#,
    )
    .unwrap();
    std::fs::write(
        copy_dir.join("package.json"),
        r#"{"name":"copy-lib","version":"1.2.3","dependencies":{"is-number":"^7.0.0"}}"#,
    )
    .unwrap();

    let mut root_pkg = lpm_workspace::PackageJson {
        name: Some("root".to_string()),
        version: Some("1.0.0".to_string()),
        lpm: Some(lpm_workspace::LpmConfig {
            overrides: HashMap::from([
                ("ms".to_string(), "link:./shims/ms".to_string()),
                ("copy-lib".to_string(), "file:./shims/copy-lib".to_string()),
            ]),
            ..Default::default()
        }),
        ..Default::default()
    };
    root_pkg
        .workspace_yaml_override_keys
        .insert("ms".to_string());
    root_pkg
        .workspace_yaml_override_keys
        .insert("copy-lib".to_string());

    let workspace = lpm_workspace::Workspace {
        root: root.clone(),
        root_package: root_pkg.clone(),
        members: Vec::new(),
        skipped_member_symlinks: Vec::new(),
    };
    let mut catalogs = Vec::new();
    let state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &root_pkg,
        workspace_root: Some(&root_pkg),
        workspace: Some(&workspace),
        project_dir: Some(&root),
        catalog_resolutions: &mut catalogs,
    })
    .expect("link: and file: local overrides must expand cleanly");

    assert_eq!(
        state.lpm_overrides.get("ms").map(String::as_str),
        Some("local-override:2.1.98")
    );
    assert_eq!(
        state.lpm_overrides.get("copy-lib").map(String::as_str),
        Some("local-override:1.2.3")
    );
    let link_target = state
        .local_override_targets
        .iter()
        .find(|t| t.name == "ms")
        .expect("ms link target recorded");
    assert!(link_target.is_link);
    assert!(link_target.dependencies.is_empty());

    let file_target = state
        .local_override_targets
        .iter()
        .find(|t| t.name == "copy-lib")
        .expect("copy-lib file target recorded");
    assert!(!file_target.is_link);
    assert_eq!(
        file_target.dependencies,
        vec![("is-number".to_string(), "^7.0.0".to_string(), false)]
    );

    // Escaping path in pnpm-workspace.yaml must return LpmError::Workspace (not PackageJson).
    let mut escape_pkg = lpm_workspace::PackageJson {
        lpm: Some(lpm_workspace::LpmConfig {
            overrides: HashMap::from([("ms".to_string(), "link:../outside".to_string())]),
            ..Default::default()
        }),
        ..Default::default()
    };
    escape_pkg
        .workspace_yaml_override_keys
        .insert("ms".to_string());
    let mut empty = Vec::new();
    let escape_err = prepare_override_resolution_state(OverrideResolutionInput {
        package: &escape_pkg,
        workspace_root: Some(&escape_pkg),
        workspace: Some(&workspace),
        project_dir: Some(&root),
        catalog_resolutions: &mut empty,
    })
    .err()
    .expect("escaping link: override must fail closed");
    assert!(
        matches!(escape_err, LpmError::Workspace(_)),
        "pnpm-workspace.yaml override error must be LpmError::Workspace, got: {escape_err:?}"
    );
    assert!(escape_err.to_string().contains("escapes"), "{escape_err}");

    // Root self-pointer `link:.` / `file:.` must be rejected.
    let self_ptr_pkg = lpm_workspace::PackageJson {
        overrides: HashMap::from([("root".to_string(), "link:.".to_string())]),
        ..Default::default()
    };
    let mut empty = Vec::new();
    let self_ptr_err = prepare_override_resolution_state(OverrideResolutionInput {
        package: &self_ptr_pkg,
        workspace_root: None,
        workspace: None,
        project_dir: Some(&root),
        catalog_resolutions: &mut empty,
    })
    .err()
    .expect("root self-pointer override must fail");
    assert!(
        self_ptr_err.to_string().contains("project root itself"),
        "{self_ptr_err}"
    );

    // Two distinct directories with the same name@version must error rather than silently collide.
    let shim_a = root.join("shims/a");
    let shim_b = root.join("shims/b");
    std::fs::create_dir_all(&shim_a).unwrap();
    std::fs::create_dir_all(&shim_b).unwrap();
    std::fs::write(
        shim_a.join("package.json"),
        r#"{"name":"child","version":"2.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        shim_b.join("package.json"),
        r#"{"name":"child","version":"2.0.0"}"#,
    )
    .unwrap();
    let collision_pkg = lpm_workspace::PackageJson {
        overrides: HashMap::from([
            ("parent-a>child".to_string(), "file:./shims/a".to_string()),
            ("parent-b>child".to_string(), "file:./shims/b".to_string()),
        ]),
        ..Default::default()
    };
    let mut empty = Vec::new();
    let collision_err = prepare_override_resolution_state(OverrideResolutionInput {
        package: &collision_pkg,
        workspace_root: None,
        workspace: None,
        project_dir: Some(&root),
        catalog_resolutions: &mut empty,
    })
    .err()
    .expect("conflicting local override directories must fail");
    assert!(
        collision_err
            .to_string()
            .contains("conflicting local overrides"),
        "{collision_err}"
    );

    // Invalid local pnpm.overrides entry is skipped rather than failing install.
    let pnpm_invalid_pkg: lpm_workspace::PackageJson = serde_json::from_str(
        r#"{"name":"root","version":"1.0.0","pnpm":{"overrides":{"ms":"link:./does-not-exist"}}}"#,
    )
    .unwrap();
    let mut empty = Vec::new();
    let pnpm_state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &pnpm_invalid_pkg,
        workspace_root: None,
        workspace: None,
        project_dir: Some(&root),
        catalog_resolutions: &mut empty,
    })
    .expect("invalid pnpm.overrides local path must be skipped gracefully");
    assert!(pnpm_state.local_override_targets.is_empty());

    // Transitive local override declared in package.json is authorized during lockfile prescan.
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"root","version":"1.0.0","dependencies":{"debug":"^4.3.4"},"overrides":{"ms":"link:./shims/ms"}}"#,
    )
    .unwrap();
    let mk_pkg = |name: &str, version: &str, source: &str, is_direct: bool| InstallPackage {
        instance_id: None,
        name: name.to_string(),
        version: version.to_string(),
        source: source.to_string(),
        dependencies: Vec::new(),
        dependency_targets: HashMap::new(),
        aliases: HashMap::new(),
        root_link_names: None,
        is_direct,
        is_lpm: false,
        optional_dependencies: None,
        peers: Vec::new(),
        peer_targets: HashMap::new(),
        integrity: None,
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: None,
        node_engine: None,
        optional: false,
        tarball_url: None,
        metadata_checked_for_tarball: false,
        manifest_fingerprint: None,
    };
    let ms_id =
        lpm_common::PackageInstanceId::derive("ms", "2.1.98", "link+shims/ms", "root/debug/ms");
    let debug_id = lpm_common::PackageInstanceId::derive(
        "debug",
        "4.3.4",
        DEFAULT_REGISTRY_SOURCE,
        "root/debug",
    );
    let other_id = lpm_common::PackageInstanceId::derive(
        "other",
        "1.0.0",
        DEFAULT_REGISTRY_SOURCE,
        "root/other",
    );
    let mut debug_pkg = mk_pkg("debug", "4.3.4", DEFAULT_REGISTRY_SOURCE, true);
    debug_pkg.instance_id = Some(debug_id);
    debug_pkg
        .dependencies
        .push(("ms".to_string(), "2.1.98".to_string()));
    debug_pkg.dependency_targets.insert("ms".to_string(), ms_id);
    let mut ms_pkg = mk_pkg("ms", "2.1.98", "link+shims/ms", false);
    ms_pkg.instance_id = Some(ms_id);
    enforce_block_exotic_subdeps_after_prescan(&[debug_pkg.clone(), ms_pkg.clone()], &root, &[])
        .expect("root overrides authorize transitive link+ subdep during lockfile replay");

    // Detached local override row with no parent must be rejected.
    let detached_err = enforce_block_exotic_subdeps_after_prescan(&[ms_pkg.clone()], &root, &[])
        .expect_err("detached link+ row with no parent must be blocked");
    assert!(
        detached_err.to_string().contains("block-exotic-subdeps"),
        "{detached_err}"
    );

    // Scoped path override `debug>ms` authorizes `debug -> ms`, but rejects an unrelated parent.
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"root","version":"1.0.0","dependencies":{"debug":"^4.3.4","other":"^1.0.0"},"overrides":{"debug>ms":"link:./shims/ms"}}"#,
    )
    .unwrap();
    enforce_block_exotic_subdeps_after_prescan(&[debug_pkg.clone(), ms_pkg.clone()], &root, &[])
        .expect("scoped debug>ms override authorizes debug -> ms");
    let mut other_pkg = mk_pkg("other", "1.0.0", DEFAULT_REGISTRY_SOURCE, true);
    other_pkg.instance_id = Some(other_id);
    other_pkg
        .dependencies
        .push(("ms".to_string(), "2.1.98".to_string()));
    other_pkg.dependency_targets.insert("ms".to_string(), ms_id);
    let wrong_parent_err =
        enforce_block_exotic_subdeps_after_prescan(&[other_pkg, ms_pkg.clone()], &root, &[])
            .expect_err("scoped debug>ms override must NOT authorize unrelated parent");
    assert!(
        wrong_parent_err
            .to_string()
            .contains("block-exotic-subdeps"),
        "{wrong_parent_err}"
    );

    // Shadowed lower-precedence link: override must NOT authorize the directory.
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"root","version":"1.0.0","dependencies":{"debug":"^4.3.4"},"lpm":{"overrides":{"ms":"2.1.3"}},"overrides":{"ms":"link:./shims/ms"}}"#,
    )
    .unwrap();
    let shadowed_err = enforce_block_exotic_subdeps_after_prescan(
        &[debug_pkg.clone(), ms_pkg.clone()],
        &root,
        &[],
    )
    .expect_err("shadowed overrides.ms link: must NOT authorize link+shims/ms");
    assert!(
        shadowed_err.to_string().contains("block-exotic-subdeps"),
        "{shadowed_err}"
    );

    // Peer edge pointing to an instance already authorized by a dependency edge is allowed.
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"root","version":"1.0.0","dependencies":{"debug":"^4.3.4","plugin":"^1.0.0"},"overrides":{"debug>ms":"link:./shims/ms"}}"#,
    )
    .unwrap();
    let plugin_id = lpm_common::PackageInstanceId::derive(
        "plugin",
        "1.0.0",
        DEFAULT_REGISTRY_SOURCE,
        "root/plugin",
    );
    let mut plugin_pkg = mk_pkg("plugin", "1.0.0", DEFAULT_REGISTRY_SOURCE, true);
    plugin_pkg.instance_id = Some(plugin_id);
    plugin_pkg
        .peers
        .push(lpm_common::PeerEdge::registry("ms", "ms", "2.1.98"));
    plugin_pkg.peer_targets.insert("ms".to_string(), ms_id);
    enforce_block_exotic_subdeps_after_prescan(
        &[debug_pkg.clone(), plugin_pkg.clone(), ms_pkg.clone()],
        &root,
        &[],
    )
    .expect("peer edge bound to a dependency-authorized local override instance must be allowed");

    // Alias on declared package name (`my-ms -> npm:ms`) is authorized by `"ms": "link:./shims/ms"`,
    // while an unrelated non-aliased slot (`sneaky -> ms`) must be blocked.
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"root","version":"1.0.0","dependencies":{"debug":"^4.3.4"},"overrides":{"ms":"link:./shims/ms"}}"#,
    )
    .unwrap();
    let mut aliased_parent = mk_pkg("debug", "4.3.4", DEFAULT_REGISTRY_SOURCE, true);
    aliased_parent.instance_id = Some(debug_id);
    aliased_parent
        .dependencies
        .push(("my-ms".to_string(), "2.1.98".to_string()));
    aliased_parent
        .dependency_targets
        .insert("my-ms".to_string(), ms_id);
    aliased_parent
        .aliases
        .insert("my-ms".to_string(), "ms".to_string());
    enforce_block_exotic_subdeps_after_prescan(&[aliased_parent, ms_pkg.clone()], &root, &[])
        .expect("aliased dependency edge declaring target ms must be authorized by ms override");

    let mut tampered_slot_parent = mk_pkg("debug", "4.3.4", DEFAULT_REGISTRY_SOURCE, true);
    tampered_slot_parent.instance_id = Some(debug_id);
    tampered_slot_parent
        .dependencies
        .push(("sneaky".to_string(), "2.1.98".to_string()));
    tampered_slot_parent
        .dependency_targets
        .insert("sneaky".to_string(), ms_id);
    let tampered_err = enforce_block_exotic_subdeps_after_prescan(
        &[tampered_slot_parent, ms_pkg.clone()],
        &root,
        &[],
    )
    .expect_err("unrelated dependency slot without alias must NOT be authorized by ms override");
    assert!(
        tampered_err.to_string().contains("block-exotic-subdeps"),
        "{tampered_err}"
    );

    // Competing more-specific registry override (`debug>ms: 2.1.3`) prevents a broad
    // `"ms": "link:./shims/ms"` override from authorizing `debug -> link+shims/ms`, while
    // `other -> link+shims/ms` remains authorized.
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"root","version":"1.0.0","dependencies":{"debug":"^4.3.4","other":"^1.0.0"},"overrides":{"ms":"link:./shims/ms","debug>ms":"2.1.3"}}"#,
    )
    .unwrap();
    let competing_err = enforce_block_exotic_subdeps_after_prescan(
        &[debug_pkg.clone(), ms_pkg.clone()],
        &root,
        &[],
    )
    .expect_err("broad ms link: override must NOT authorize debug when debug>ms wins");
    assert!(
        competing_err.to_string().contains("block-exotic-subdeps"),
        "{competing_err}"
    );
    let mut other_allowed = mk_pkg("other", "1.0.0", DEFAULT_REGISTRY_SOURCE, true);
    other_allowed.instance_id = Some(other_id);
    other_allowed
        .dependencies
        .push(("ms".to_string(), "2.1.98".to_string()));
    other_allowed
        .dependency_targets
        .insert("ms".to_string(), ms_id);
    enforce_block_exotic_subdeps_after_prescan(&[other_allowed, ms_pkg.clone()], &root, &[])
        .expect("broad ms link: override still authorizes non-competing parent");

    // Competing higher-specificity parent-range override (`debug@4>ms: 2.1.3`) beats
    // leaf-ranged `debug>ms@<2.0.0: link:./shims/ms` for debug@4.3.4.
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"root","version":"1.0.0","dependencies":{"debug":"^4.3.4"},"overrides":{"debug>ms@<2.0.0":"link:./shims/ms","debug@4>ms":"2.1.3"}}"#,
    )
    .unwrap();
    let ranged_competing_err =
        enforce_block_exotic_subdeps_after_prescan(&[debug_pkg, ms_pkg], &root, &[])
            .expect_err("debug@4>ms registry override must preempt debug>ms@<2.0.0 link: override");
    assert!(
        ranged_competing_err
            .to_string()
            .contains("block-exotic-subdeps"),
        "{ranged_competing_err}"
    );
}

#[test]
fn local_override_precedence_normalizes_selectors_evicts_shadowed_and_rejects_protocol_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let shim_a = root.join("shims/a");
    let shim_b = root.join("shims/b");
    let ws_child = root.join("packages/child");
    std::fs::create_dir_all(&shim_a).unwrap();
    std::fs::create_dir_all(&shim_b).unwrap();
    std::fs::create_dir_all(&ws_child).unwrap();
    for p in [&shim_a, &shim_b, &ws_child] {
        std::fs::write(
            p.join("package.json"),
            r#"{"name":"child","version":"2.0.0"}"#,
        )
        .unwrap();
    }

    // npm `a>child` cleanly supersedes Yarn `a/child` without false directory conflict.
    let superseded_pkg = lpm_workspace::PackageJson {
        overrides: HashMap::from([("a>child".to_string(), "link:./shims/b".to_string())]),
        resolutions: HashMap::from([("a/child".to_string(), "link:./shims/a".to_string())]),
        ..Default::default()
    };
    let mut catalogs = Vec::new();
    let state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &superseded_pkg,
        workspace_root: None,
        workspace: None,
        project_dir: Some(&root),
        catalog_resolutions: &mut catalogs,
    })
    .expect("npm a>child must cleanly supersede Yarn a/child");
    assert_eq!(state.local_override_targets.len(), 1);
    assert_eq!(
        state.local_override_targets[0].dir,
        shim_b.canonicalize().unwrap()
    );

    // Higher-precedence `workspace:*` evicts lower-precedence `link:` on normalized selector.
    let ws_pkg = lpm_workspace::PackageJson {
        name: Some("root".to_string()),
        version: Some("1.0.0".to_string()),
        overrides: HashMap::from([("a>child".to_string(), "workspace:*".to_string())]),
        resolutions: HashMap::from([("a/child".to_string(), "link:./shims/a".to_string())]),
        ..Default::default()
    };
    let workspace = lpm_workspace::Workspace {
        root: root.clone(),
        root_package: ws_pkg.clone(),
        members: vec![lpm_workspace::WorkspaceMember {
            path: ws_child,
            package: lpm_workspace::PackageJson {
                name: Some("child".to_string()),
                version: Some("2.0.0".to_string()),
                ..Default::default()
            },
        }],
        skipped_member_symlinks: Vec::new(),
    };
    let mut catalogs = Vec::new();
    let ws_state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &ws_pkg,
        workspace_root: Some(&ws_pkg),
        workspace: Some(&workspace),
        project_dir: Some(&root),
        catalog_resolutions: &mut catalogs,
    })
    .expect("workspace:* override must evict shadowed Yarn link: override");
    assert!(
        ws_state.local_override_targets.is_empty(),
        "shadowed Yarn link: override must be evicted when workspace:* wins"
    );

    // Same directory with different protocols (`link:` vs `file:`) must fail deterministically.
    let proto_conflict_pkg = lpm_workspace::PackageJson {
        overrides: HashMap::from([
            ("a>child".to_string(), "link:./shims/a".to_string()),
            ("b>child".to_string(), "file:./shims/a".to_string()),
        ]),
        ..Default::default()
    };
    let mut catalogs = Vec::new();
    let proto_err = prepare_override_resolution_state(OverrideResolutionInput {
        package: &proto_conflict_pkg,
        workspace_root: None,
        workspace: None,
        project_dir: Some(&root),
        catalog_resolutions: &mut catalogs,
    })
    .err()
    .expect("mixed link: and file: protocols for same name@version must error");
    assert!(
        proto_err.to_string().contains("different protocols"),
        "{proto_err}"
    );
}

#[test]
fn yarn_resolutions_skips_invalid_file_overrides_directly_and_via_ref_or_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let pkg = lpm_workspace::PackageJson {
        name: Some("root".to_string()),
        version: Some("1.0.0".to_string()),
        dependencies: HashMap::from([("ref-dep".to_string(), "file:./missing-ref".to_string())]),
        catalogs: HashMap::from([(
            "default".to_string(),
            HashMap::from([("cat-dep".to_string(), "file:./missing-cat".to_string())]),
        )]),
        resolutions: HashMap::from([
            (
                "direct-dep".to_string(),
                "file:./missing-direct".to_string(),
            ),
            ("ref-dep".to_string(), "$ref-dep".to_string()),
            ("cat-dep".to_string(), "catalog:".to_string()),
            ("keep-dep".to_string(), "1.2.3".to_string()),
        ]),
        ..Default::default()
    };
    let mut catalogs = Vec::new();
    let state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &pkg,
        workspace_root: None,
        workspace: None,
        project_dir: Some(&root),
        catalog_resolutions: &mut catalogs,
    })
    .expect("invalid Yarn file: resolutions must be warned-and-skipped");
    assert_eq!(state.resolutions.len(), 1);
    assert_eq!(
        state.resolutions.get("keep-dep").map(String::as_str),
        Some("1.2.3")
    );
    assert!(state.local_override_targets.is_empty());
}

#[test]
fn member_ref_and_catalog_local_overrides_resolve_relative_to_workspace_root_and_snapshot_prefers_pointer()
 {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let root_shim = root.join("shims/root-shim");
    let member_dir = root.join("packages/app");
    let member_shim = member_dir.join("shims/member-shim");
    std::fs::create_dir_all(&root_shim).unwrap();
    std::fs::create_dir_all(&member_shim).unwrap();
    std::fs::write(
        root_shim.join("package.json"),
        r#"{"name":"root-shim","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        member_shim.join("package.json"),
        r#"{"name":"member-shim","version":"2.0.0"}"#,
    )
    .unwrap();

    // Give root and member the same name to verify pointer-equality wins over name fallback.
    let root_pkg = lpm_workspace::PackageJson {
        name: Some("shared-name".to_string()),
        version: Some("1.0.0".to_string()),
        dependencies: HashMap::from([(
            "root-shim".to_string(),
            "file:./shims/root-shim".to_string(),
        )]),
        catalogs: HashMap::from([(
            "default".to_string(),
            HashMap::from([("cat-shim".to_string(), "link:./shims/root-shim".to_string())]),
        )]),
        overrides: HashMap::from([(
            "root-shim".to_string(),
            "file:./shims/root-shim".to_string(),
        )]),
        ..Default::default()
    };
    let member_pkg = lpm_workspace::PackageJson {
        name: Some("shared-name".to_string()),
        version: Some("1.0.0".to_string()),
        overrides: HashMap::from([
            ("root-shim".to_string(), "$root-shim".to_string()),
            ("cat-shim".to_string(), "catalog:".to_string()),
            (
                "member-shim".to_string(),
                "file:./shims/member-shim".to_string(),
            ),
        ]),
        ..Default::default()
    };
    let workspace = lpm_workspace::Workspace {
        root,
        root_package: root_pkg,
        members: vec![lpm_workspace::WorkspaceMember {
            path: member_dir,
            package: member_pkg,
        }],
        skipped_member_symlinks: Vec::new(),
    };

    let root_snap = compute_root_override_snapshots(&workspace)
        .expect("root snapshot must resolve against root_dir even when member shares name");
    assert_eq!(
        root_snap.overrides.get("root-shim").map(String::as_str),
        Some("local-override:1.0.0")
    );

    let member_snap =
        compute_importer_override_snapshots(&workspace, &workspace.members[0].package)
            .expect("member $ref and catalog: local overrides must resolve against root_dir");
    assert_eq!(
        member_snap.overrides.get("root-shim").map(String::as_str),
        Some("local-override:1.0.0")
    );
    assert_eq!(
        member_snap.overrides.get("cat-shim").map(String::as_str),
        Some("npm:root-shim@local-override:1.0.0")
    );
    assert_eq!(
        member_snap.overrides.get("member-shim").map(String::as_str),
        Some("local-override:2.0.0")
    );
}

#[tokio::test]
async fn scoped_local_override_does_not_leak_to_unrelated_parent_or_wipe_workspace_member() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let shim_ms = root.join("shims/ms");
    let ws_ms = root.join("packages/ms");
    std::fs::create_dir_all(&shim_ms).unwrap();
    std::fs::create_dir_all(&ws_ms).unwrap();
    std::fs::write(
        shim_ms.join("package.json"),
        r#"{"name":"ms","version":"2.1.98"}"#,
    )
    .unwrap();
    std::fs::write(
        ws_ms.join("package.json"),
        r#"{"name":"ms","version":"1.0.0"}"#,
    )
    .unwrap();

    // Verify shared_cache seeding merges into an existing workspace member entry without wiping it.
    let root_pkg = lpm_workspace::PackageJson {
        name: Some("root".to_string()),
        version: Some("1.0.0".to_string()),
        overrides: HashMap::from([("debug>ms".to_string(), "link:./shims/ms".to_string())]),
        ..Default::default()
    };
    let mut catalogs = Vec::new();
    let override_state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &root_pkg,
        workspace_root: None,
        workspace: None,
        project_dir: Some(&root),
        catalog_resolutions: &mut catalogs,
    })
    .expect("scoped local override expands");

    let shared_cache: lpm_resolver::SharedCache = Arc::new(dashmap::DashMap::new());
    let ws_members = vec![WorkspaceMemberLink {
        name: "ms".to_string(),
        link_name: "ms".to_string(),
        version: "1.0.0".to_string(),
        package_dir: ws_ms.clone(),
        source_dir: ws_ms.clone(),
        optional: false,
    }];
    seed_workspace_resolver_cache(&shared_cache, &ws_members, &override_state.override_set);
    seed_local_override_targets_into_cache(
        &shared_cache,
        &override_state.local_override_targets,
        &override_state.override_set,
    );
    let cached_ms = shared_cache
        .get(&CanonicalKey::from_dep_name("ms"))
        .expect("ms seeded");
    assert!(
        cached_ms
            .workspace_versions
            .contains(&lpm_resolver::NpmVersion::parse("1.0.0").unwrap()),
        "seeding a scoped local override must not wipe out an existing workspace member in shared_cache"
    );
    assert!(
        cached_ms.has_local_override_version(&lpm_resolver::NpmVersion::parse("2.1.98").unwrap()),
        "scoped local override must be stored in local_override_manifests"
    );
    drop(cached_ms);

    // End-to-end resolution: `debug` and `other` both depend on `ms@2.1.98` (also published on
    // the registry). `debug>ms: link:./shims/ms` must rewrite ONLY `debug`'s `ms@2.1.98`, leaving
    // `other`'s `ms@2.1.98` as a registry package with its tarball URL and integrity intact.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/debug"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "debug",
            "dist-tags": { "latest": "4.3.4" },
            "versions": {
                "4.3.4": {
                    "name": "debug",
                    "version": "4.3.4",
                    "dependencies": { "ms": "^2.0.0" },
                    "dist": {
                        "tarball": format!("{}/debug/-/debug-4.3.4.tgz", server.uri()),
                        "integrity": "sha512-debug"
                    }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/other"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "other",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "other",
                    "version": "1.0.0",
                    "dependencies": { "ms": "2.1.98" },
                    "dist": {
                        "tarball": format!("{}/other/-/other-1.0.0.tgz", server.uri()),
                        "integrity": "sha512-other"
                    }
                }
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ms"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "ms",
            "dist-tags": { "latest": "2.1.98" },
            "versions": {
                "2.1.98": {
                    "name": "ms",
                    "version": "2.1.98",
                    "dist": {
                        "tarball": format!("{}/ms/-/ms-2.1.98.tgz", server.uri()),
                        "integrity": "sha512-registry-ms"
                    }
                }
            }
        })))
        .mount(&server)
        .await;

    let client = Arc::new(
        lpm_registry::RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let resolve_cache: lpm_resolver::SharedCache = Arc::new(dashmap::DashMap::new());
    seed_local_override_targets_into_cache(
        &resolve_cache,
        &override_state.local_override_targets,
        &override_state.override_set,
    );
    let deps = HashMap::from([
        ("debug".to_string(), "^4.3.4".to_string()),
        ("other".to_string(), "^1.0.0".to_string()),
    ]);
    let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let resolved = lpm_resolver::resolve_greedy_fused_with_cache_options_and_policy(
        Arc::clone(&client),
        deps.clone(),
        override_state.override_set.clone(),
        route_table.clone(),
        4,
        None,
        resolve_cache,
        true,
        true,
        lpm_resolver::ResolverPolicy::default(),
    )
    .await
    .expect("resolve must succeed with both scoped local shim and registry ms@2.1.98");

    let install_pkgs = resolved_to_install_packages_with_workspace_members(
        &resolved.packages,
        &deps,
        &resolved.root_aliases,
        &resolved.root_resolutions,
        &resolved.ambient_peer_installs,
        &resolved.cache,
        RegistrySourceContext::new(&route_table, client.as_ref()),
        &[],
        &override_state.local_override_targets,
        &resolved.local_override_nodes,
        &root,
    )
    .expect("rewrite must succeed");

    let by_id: HashMap<_, _> = install_pkgs
        .iter()
        .filter_map(|p| p.instance_id.map(|id| (id, p)))
        .collect();
    let debug_inst = install_pkgs.iter().find(|p| p.name == "debug").unwrap();
    let other_inst = install_pkgs.iter().find(|p| p.name == "other").unwrap();
    let debug_ms = by_id[debug_inst.dependency_targets.get("ms").unwrap()];
    let other_ms = by_id[other_inst.dependency_targets.get("ms").unwrap()];

    assert_eq!(debug_ms.source, "link+shims/ms");
    assert!(debug_ms.integrity.is_none());
    assert!(
        other_ms.source.starts_with("registry+"),
        "unrelated parent `other` must keep registry ms@2.1.98, got: {}",
        other_ms.source
    );
    assert_eq!(other_ms.integrity.as_deref(), Some("sha512-registry-ms"));
}

#[test]
fn prepare_override_resolution_state_expands_workspace_alias_override_targets() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let ui_dir = root.join("packages/ui");
    std::fs::create_dir_all(&ui_dir).unwrap();
    let root_pkg = lpm_workspace::PackageJson {
        overrides: HashMap::from([("legacy-ui".to_string(), "workspace:@acme/ui@*".to_string())]),
        ..Default::default()
    };
    let workspace = lpm_workspace::Workspace {
        root: root.clone(),
        root_package: root_pkg.clone(),
        members: vec![lpm_workspace::WorkspaceMember {
            path: ui_dir,
            package: lpm_workspace::PackageJson {
                name: Some("@acme/ui".to_string()),
                version: Some("3.1.0".to_string()),
                ..Default::default()
            },
        }],
        skipped_member_symlinks: Vec::new(),
    };
    let mut catalogs = Vec::new();
    let state = prepare_override_resolution_state(OverrideResolutionInput {
        package: &root_pkg,
        workspace_root: Some(&root_pkg),
        workspace: Some(&workspace),
        project_dir: Some(&root),
        catalog_resolutions: &mut catalogs,
    })
    .expect("workspace alias override must expand");
    assert_eq!(
        state.overrides.get("legacy-ui").map(String::as_str),
        Some("npm:@acme/ui@workspace:3.1.0")
    );
}

fn catalog_resolution(
    package_name: &str,
    specifier: &str,
) -> lpm_workspace::CatalogProtocolResolution {
    lpm_workspace::CatalogProtocolResolution {
        catalog_name: "default".to_string(),
        package_name: package_name.to_string(),
        reference: "catalog:".to_string(),
        specifier: specifier.to_string(),
    }
}

fn add_catalog_snapshot(
    lockfile: &mut lpm_lockfile::Lockfile,
    resolution: &lpm_workspace::CatalogProtocolResolution,
    version: &str,
) {
    let source = TEST_REGISTRY_SOURCE;
    let instance_id = lpm_common::PackageInstanceId::derive(
        &resolution.package_name,
        version,
        source,
        &format!("root/{}", resolution.package_name),
    );
    lockfile
        .catalogs
        .entry(resolution.catalog_name.clone())
        .or_default()
        .insert(
            resolution.package_name.clone(),
            lpm_lockfile::CatalogSnapshotEntry {
                specifier: resolution.specifier.clone(),
                version: version.to_string(),
                reference: resolution.reference.clone(),
            },
        );
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(instance_id),
        name: resolution.package_name.clone(),
        version: version.to_string(),
        source: Some(source.to_string()),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        resolution.package_name.clone(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(instance_id),
            package: resolution.package_name.clone(),
            version: version.to_string(),
            source: Some(source.to_string()),
        },
    );
}

#[test]
fn lockfile_catalog_replay_allows_configured_override_that_was_not_applied() {
    let direct = catalog_resolution("direct-package", "^1.0.0");
    let applied_override = catalog_resolution("applied-override", "^2.0.0");
    let unused_override = catalog_resolution("unused-override", "^3.0.0");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    add_catalog_snapshot(&mut lockfile, &direct, "1.1.0");
    add_catalog_snapshot(&mut lockfile, &applied_override, "2.1.0");
    let deps = HashMap::from([(direct.package_name.clone(), direct.specifier.clone())]);

    assert!(lockfile_catalog_snapshots_match_current(
        &lockfile,
        &deps,
        &[direct],
        &[applied_override, unused_override],
    ));
}

#[test]
fn lockfile_catalog_replay_checks_an_override_snapshot_of_a_transitive_package_as_its_writer_chose_it()
 {
    let leaf_override = catalog_resolution("leaf", "^2.0.0");
    let transitive = |version: &str| lpm_lockfile::LockedPackage {
        instance_id: Some(lpm_common::PackageInstanceId::derive(
            "leaf",
            version,
            TEST_REGISTRY_SOURCE,
            "root/parent/leaf",
        )),
        name: "leaf".to_string(),
        version: version.to_string(),
        source: Some(TEST_REGISTRY_SOURCE.to_string()),
        ..Default::default()
    };
    let deps = HashMap::from([("parent".to_string(), "1.0.0".to_string())]);

    for (case, locked, snapshot, matches) in [
        ("the locked version", &["2.1.0"][..], "2.1.0", true),
        (
            "the best version the range accepts",
            &["1.5.0", "2.1.0", "2.0.4"][..],
            "2.1.0",
            true,
        ),
        ("another version", &["2.1.0"][..], "2.0.4", false),
        ("a version nothing locks", &[][..], "2.1.0", false),
    ] {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        add_catalog_snapshot(
            &mut lockfile,
            &catalog_resolution("parent", "1.0.0"),
            "1.0.0",
        );
        lockfile
            .catalogs
            .get_mut("default")
            .unwrap()
            .remove("parent");
        for version in locked {
            lockfile.add_package(transitive(version));
        }
        lockfile
            .catalogs
            .entry("default".to_string())
            .or_default()
            .insert(
                "leaf".to_string(),
                lpm_lockfile::CatalogSnapshotEntry {
                    specifier: leaf_override.specifier.clone(),
                    version: snapshot.to_string(),
                    reference: leaf_override.reference.clone(),
                },
            );

        assert_eq!(
            lockfile_catalog_snapshots_match_current(
                &lockfile,
                &deps,
                &[],
                std::slice::from_ref(&leaf_override),
            ),
            matches,
            "a snapshot naming {case}"
        );
    }
}

#[test]
fn lockfile_catalog_replay_allows_an_unapplied_override_of_a_direct_dependency() {
    let override_of_direct = catalog_resolution("direct-package", "1.1.0");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    add_catalog_snapshot(&mut lockfile, &override_of_direct, "1.1.0");
    lockfile.catalogs.clear();
    let deps = HashMap::from([("direct-package".to_string(), "^1.0.0".to_string())]);

    assert!(lockfile_catalog_snapshots_match_current(
        &lockfile,
        &deps,
        &[],
        &[override_of_direct],
    ));
}

#[test]
fn lockfile_catalog_replay_rejects_missing_direct_snapshot() {
    let direct = catalog_resolution("direct-package", "^1.0.0");
    let deps = HashMap::from([(direct.package_name.clone(), direct.specifier.clone())]);

    assert!(!lockfile_catalog_snapshots_match_current(
        &lpm_lockfile::Lockfile::new(),
        &deps,
        &[direct],
        &[],
    ));
}

#[test]
fn lockfile_catalog_replay_rejects_snapshot_for_removed_override() {
    let direct = catalog_resolution("direct-package", "^1.0.0");
    let removed_override = catalog_resolution("removed-override", "^2.0.0");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    add_catalog_snapshot(&mut lockfile, &direct, "1.1.0");
    add_catalog_snapshot(&mut lockfile, &removed_override, "2.1.0");
    let deps = HashMap::from([(direct.package_name.clone(), direct.specifier.clone())]);

    assert!(!lockfile_catalog_snapshots_match_current(
        &lockfile,
        &deps,
        &[direct],
        &[],
    ));
}

#[test]
fn lockfile_catalog_replay_rejects_changed_specifier_or_reference() {
    let locked_resolution = catalog_resolution("direct-package", "^1.0.0");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    add_catalog_snapshot(&mut lockfile, &locked_resolution, "1.1.0");
    let deps = HashMap::from([(
        locked_resolution.package_name.clone(),
        locked_resolution.specifier.clone(),
    )]);
    let mut changed_specifier = locked_resolution.clone();
    changed_specifier.specifier = "^1.1.0".to_string();
    let mut changed_reference = locked_resolution;
    changed_reference.reference = "catalog:testing".to_string();

    assert!(!lockfile_catalog_snapshots_match_current(
        &lockfile,
        &deps,
        &[changed_specifier],
        &[],
    ));
    assert!(!lockfile_catalog_snapshots_match_current(
        &lockfile,
        &deps,
        &[changed_reference],
        &[],
    ));
}

#[test]
fn lockfile_catalog_replay_rejects_snapshot_version_drift() {
    let direct = catalog_resolution("direct-package", "^1.0.0");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    add_catalog_snapshot(&mut lockfile, &direct, "1.1.0");
    lockfile
        .catalogs
        .get_mut("default")
        .and_then(|catalog| catalog.get_mut("direct-package"))
        .expect("catalog snapshot")
        .version = "1.2.0".to_string();
    let deps = HashMap::from([(direct.package_name.clone(), direct.specifier.clone())]);

    assert!(!lockfile_catalog_snapshots_match_current(
        &lockfile,
        &deps,
        &[direct],
        &[],
    ));
}

#[test]
fn catalog_snapshot_skips_override_catalog_entry_when_package_not_installed() {
    let override_resolution = lpm_workspace::CatalogProtocolResolution {
        catalog_name: "dev".to_string(),
        package_name: "typescript".to_string(),
        specifier: "^5.8.0".to_string(),
        reference: "catalog:dev".to_string(),
    };
    let applied_overrides = vec![lpm_resolver::OverrideHit {
        package: "typescript".to_string(),
        from_version: Some("^4.0.0".to_string()),
        to_version: "^5.8.0".to_string(),
        raw_key: "typescript".to_string(),
        source: lpm_resolver::OverrideSource::Resolutions,
        via_parent: None,
        via_parent_versions: Vec::new(),
        via_root_slots: Vec::new(),
    }];
    let selected = super::catalog_resolutions_for_lockfile(
        &[],
        std::slice::from_ref(&override_resolution),
        &applied_overrides,
        &[],
        &HashMap::new(),
    );
    let snapshot = super::catalog_snapshot_from_install_packages(&selected, &[], &HashMap::new());
    assert!(
        snapshot.is_ok(),
        "override catalog entry not present in installed packages should not fail catalog snapshot: {snapshot:?}"
    );
    assert!(snapshot.unwrap().is_empty());

    let direct_selected = super::catalog_resolutions_for_lockfile(
        &[override_resolution],
        &[],
        &[],
        &[],
        &HashMap::new(),
    );
    let direct_err =
        super::catalog_snapshot_from_install_packages(&direct_selected, &[], &HashMap::new());
    assert!(
        direct_err.is_err(),
        "direct dependency catalog entry missing from installed packages must still fail closed"
    );
}

#[test]
fn resolved_to_install_packages_preserves_same_artifact_siblings_with_exact_targets() {
    let mut left_parent = fake_resolved_at(1, "left-parent", "1.0.0", None);
    {
        let core = std::sync::Arc::make_mut(&mut left_parent.shared);
        core.dependencies
            .push(("plugin".to_string(), "1.0.0".to_string()));
        core.dependency_targets
            .insert("plugin".to_string(), lpm_common::ResolutionNodeId::new(3));
    }
    let mut right_parent = fake_resolved_at(2, "right-parent", "1.0.0", None);
    {
        let core = std::sync::Arc::make_mut(&mut right_parent.shared);
        core.dependencies
            .push(("plugin".to_string(), "1.0.0".to_string()));
        core.dependency_targets
            .insert("plugin".to_string(), lpm_common::ResolutionNodeId::new(4));
    }
    let resolved = vec![
        left_parent,
        right_parent,
        fake_resolved_at(3, "plugin", "1.0.0", Some("without-runtime")),
        fake_resolved_at(4, "plugin", "1.0.0", Some("with-runtime")),
    ];
    let deps = HashMap::from([
        ("left-parent".to_string(), "1.0.0".to_string()),
        ("right-parent".to_string(), "1.0.0".to_string()),
    ]);
    let roots = HashMap::from([
        (
            "left-parent".to_string(),
            lpm_resolver::RootResolution {
                target: lpm_common::ResolutionNodeId::new(1),
                package: "left-parent".to_string(),
                version: "1.0.0".to_string(),
            },
        ),
        (
            "right-parent".to_string(),
            lpm_resolver::RootResolution {
                target: lpm_common::ResolutionNodeId::new(2),
                package: "right-parent".to_string(),
                version: "1.0.0".to_string(),
            },
        ),
    ]);

    let installed = super::resolved_to_install_packages(
        &resolved,
        &deps,
        &HashMap::new(),
        &roots,
        &[],
        &HashMap::new(),
        RegistrySourceContext::new(
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            &RegistryClient::new(),
        ),
    )
    .expect("exact graph must convert");

    let plugins = installed
        .iter()
        .filter(|package| package.name == "plugin")
        .collect::<Vec<_>>();
    assert_eq!(plugins.len(), 2);
    assert_ne!(plugins[0].instance_id, plugins[1].instance_id);
    assert_eq!(
        installed[0].dependency_targets["plugin"],
        plugins[0].instance_id.expect("plugin instance id")
    );
    assert_eq!(
        installed[1].dependency_targets["plugin"],
        plugins[1].instance_id.expect("plugin instance id")
    );
}

#[test]
fn written_lockfile_replay_preserves_contextual_instances_edges_and_roots() {
    let registry_source = "registry+https://registry.npmjs.org";
    let left_id = lpm_common::PackageInstanceId::derive(
        "left-parent",
        "1.0.0",
        registry_source,
        "root/left-parent",
    );
    let right_id = lpm_common::PackageInstanceId::derive(
        "right-parent",
        "1.0.0",
        registry_source,
        "root/right-parent",
    );
    let first_plugin_id = lpm_common::PackageInstanceId::derive(
        "plugin",
        "1.0.0",
        registry_source,
        "root/left-parent/plugin",
    );
    let second_plugin_id = lpm_common::PackageInstanceId::derive(
        "plugin",
        "1.0.0",
        registry_source,
        "root/right-parent/plugin",
    );
    let mut left = filter_fixture_package("left-parent", registry_source, Some("left"), false);
    left.instance_id = Some(left_id);
    left.dependencies
        .push(("plugin".to_string(), "1.0.0".to_string()));
    left.dependency_targets
        .insert("plugin".to_string(), first_plugin_id);
    let mut right = filter_fixture_package("right-parent", registry_source, Some("right"), false);
    right.instance_id = Some(right_id);
    right
        .dependencies
        .push(("plugin".to_string(), "1.0.0".to_string()));
    right
        .dependency_targets
        .insert("plugin".to_string(), second_plugin_id);
    let mut first_plugin = filter_fixture_package("plugin", registry_source, None, false);
    first_plugin.instance_id = Some(first_plugin_id);
    let mut second_plugin = first_plugin.clone();
    second_plugin.instance_id = Some(second_plugin_id);
    let packages = vec![left, right, first_plugin, second_plugin];

    let mut lockfile = lpm_lockfile::Lockfile::new();
    for package in &packages {
        lockfile.add_package(locked_package_from_install_package(package));
    }
    lockfile.root_aliases = root_aliases_for_lockfile(&packages, &HashMap::new());
    lockfile.root_resolutions = root_resolutions_for_lockfile(&packages);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(lpm_lockfile::LOCKFILE_NAME);
    lockfile.write_to_file(&path).expect("write exact graph");
    let deps = HashMap::from([
        ("left".to_string(), "1.0.0".to_string()),
        ("right".to_string(), "1.0.0".to_string()),
    ]);

    let replay = try_lockfile_fast_path(
        &path,
        &deps,
        &[],
        None,
        &RegistryClient::new(),
        &GateStats::default(),
        false,
    )
    .expect("current lockfile must replay");

    assert_eq!(replay.packages.len(), 4);
    let left = replay
        .packages
        .iter()
        .find(|package| package.instance_id == Some(left_id))
        .unwrap();
    let right = replay
        .packages
        .iter()
        .find(|package| package.instance_id == Some(right_id))
        .unwrap();
    assert_eq!(left.dependency_targets["plugin"], first_plugin_id);
    assert_eq!(right.dependency_targets["plugin"], second_plugin_id);
    assert_eq!(left.root_link_names.as_ref().unwrap(), &["left"]);
    assert_eq!(right.root_link_names.as_ref().unwrap(), &["right"]);
}

#[test]
fn omit_dev_follows_exact_dependency_target_for_contextual_artifacts() {
    let source = "registry+https://registry.npmjs.org";
    let prod_parent_id =
        lpm_common::PackageInstanceId::derive("prod-parent", "1.0.0", source, "root/prod-parent");
    let dev_plugin_id =
        lpm_common::PackageInstanceId::derive("plugin", "1.0.0", source, "root/dev-parent/plugin");
    let prod_plugin_id =
        lpm_common::PackageInstanceId::derive("plugin", "1.0.0", source, "root/prod-parent/plugin");
    let mut parent = filter_fixture_package("prod-parent", source, Some("prod-parent"), false);
    parent.instance_id = Some(prod_parent_id);
    parent
        .dependencies
        .push(("plugin".to_string(), "1.0.0".to_string()));
    parent
        .dependency_targets
        .insert("plugin".to_string(), prod_plugin_id);
    let mut dev_plugin = filter_fixture_package("plugin", source, None, false);
    dev_plugin.instance_id = Some(dev_plugin_id);
    let mut prod_plugin = dev_plugin.clone();
    prod_plugin.instance_id = Some(prod_plugin_id);
    let mut packages = vec![parent, dev_plugin, prod_plugin];

    filter_dev_packages(&mut packages, &HashSet::from(["prod-parent".to_string()]));

    let retained_plugins = packages
        .iter()
        .filter(|package| package.name == "plugin")
        .map(|package| package.instance_id.unwrap())
        .collect::<Vec<_>>();
    assert_eq!(retained_plugins, vec![prod_plugin_id]);
}

#[test]
fn omit_dev_follows_exact_peer_target_for_contextual_artifacts() {
    let source = "registry+https://registry.npmjs.org";
    let consumer_id =
        lpm_common::PackageInstanceId::derive("consumer", "1.0.0", source, "root/consumer");
    let dev_runtime_id = lpm_common::PackageInstanceId::derive(
        "runtime",
        "1.0.0",
        source,
        "root/dev-parent/runtime",
    );
    let prod_runtime_id =
        lpm_common::PackageInstanceId::derive("runtime", "1.0.0", source, "root/consumer/runtime");
    let mut consumer = filter_fixture_package("consumer", source, Some("consumer"), false);
    consumer.instance_id = Some(consumer_id);
    consumer.peers.push(lpm_common::PeerEdge::registry(
        "runtime", "runtime", "1.0.0",
    ));
    consumer
        .peer_targets
        .insert("runtime".to_string(), prod_runtime_id);
    let mut dev_runtime = filter_fixture_package("runtime", source, None, false);
    dev_runtime.instance_id = Some(dev_runtime_id);
    let mut prod_runtime = dev_runtime.clone();
    prod_runtime.instance_id = Some(prod_runtime_id);
    let mut packages = vec![consumer, dev_runtime, prod_runtime];

    filter_dev_packages(&mut packages, &HashSet::from(["consumer".to_string()]));

    let retained_runtimes = packages
        .iter()
        .filter(|package| package.name == "runtime")
        .map(|package| package.instance_id.unwrap())
        .collect::<Vec<_>>();
    assert_eq!(retained_runtimes, vec![prod_runtime_id]);
}

#[test]
fn optional_filter_restores_ambient_root_to_its_exact_contextual_instance() {
    let source = "registry+https://registry.npmjs.org";
    let first_runtime_id =
        lpm_common::PackageInstanceId::derive("runtime", "1.0.0", source, "root/first-runtime");
    let consumer_id =
        lpm_common::PackageInstanceId::derive("consumer", "1.0.0", source, "root/consumer");
    let ambient_runtime_id =
        lpm_common::PackageInstanceId::derive("runtime", "1.0.0", source, "root/consumer/runtime");
    let mut first_runtime = filter_fixture_package("runtime", source, Some("first-runtime"), false);
    first_runtime.instance_id = Some(first_runtime_id);
    let mut consumer = filter_fixture_package("consumer", source, Some("consumer"), false);
    consumer.instance_id = Some(consumer_id);
    consumer
        .dependencies
        .push(("runtime".to_string(), "1.0.0".to_string()));
    consumer
        .dependency_targets
        .insert("runtime".to_string(), ambient_runtime_id);
    let mut ambient_runtime = filter_fixture_package("runtime", source, Some("runtime"), false);
    ambient_runtime.instance_id = Some(ambient_runtime_id);
    ambient_runtime.is_direct = false;
    ambient_runtime.optional = true;
    let mut packages = vec![first_runtime, consumer, ambient_runtime];

    filter_optional_packages_for_install(&mut packages, &HashSet::new(), &["runtime".to_string()]);

    let first_runtime = packages
        .iter()
        .find(|package| package.instance_id == Some(first_runtime_id))
        .unwrap();
    assert_eq!(
        first_runtime
            .root_link_names
            .as_ref()
            .map(|names| names.iter().map(String::as_str).collect::<Vec<_>>()),
        Some(vec!["first-runtime"])
    );
    let ambient_runtime = packages
        .iter()
        .find(|package| package.instance_id == Some(ambient_runtime_id))
        .unwrap();
    assert_eq!(
        ambient_runtime
            .root_link_names
            .as_ref()
            .map(|names| names.iter().map(String::as_str).collect::<Vec<_>>()),
        Some(vec!["runtime"])
    );
}

#[test]
fn optional_filter_preserves_required_ambient_peer_and_its_dependencies() {
    let source = "registry+https://registry.npmjs.org";
    let consumer_id =
        lpm_common::PackageInstanceId::derive("consumer", "1.0.0", source, "root/consumer");
    let peer_id = lpm_common::PackageInstanceId::derive("peer", "1.0.0", source, "root/peer");
    let helper_id =
        lpm_common::PackageInstanceId::derive("helper", "1.0.0", source, "root/peer/helper");
    let opt_only_id =
        lpm_common::PackageInstanceId::derive("opt-only", "1.0.0", source, "root/opt-only");
    let orphan_peer_id =
        lpm_common::PackageInstanceId::derive("orphan-peer", "1.0.0", source, "root/orphan-peer");

    let mut consumer = filter_fixture_package("consumer", source, Some("consumer"), false);
    consumer.instance_id = Some(consumer_id);
    consumer
        .peers
        .push(lpm_common::PeerEdge::registry("peer", "peer", "1.0.0"));
    consumer.peer_targets.insert("peer".to_string(), peer_id);

    let mut peer = filter_fixture_package("peer", source, Some("peer"), false);
    peer.instance_id = Some(peer_id);
    peer.is_direct = false;
    peer.optional = true;
    peer.dependencies
        .push(("helper".to_string(), "1.0.0".to_string()));
    peer.dependency_targets
        .insert("helper".to_string(), helper_id);

    let mut helper = filter_fixture_package("helper", source, None, false);
    helper.instance_id = Some(helper_id);
    helper.is_direct = false;
    helper.optional = true;

    let mut opt_only = filter_fixture_package("opt-only", source, Some("opt-only"), true);
    opt_only.instance_id = Some(opt_only_id);
    opt_only.peers.push(lpm_common::PeerEdge::registry(
        "orphan-peer",
        "orphan-peer",
        "1.0.0",
    ));
    opt_only
        .peer_targets
        .insert("orphan-peer".to_string(), orphan_peer_id);

    let mut orphan_peer = filter_fixture_package("orphan-peer", source, Some("orphan-peer"), false);
    orphan_peer.instance_id = Some(orphan_peer_id);
    orphan_peer.is_direct = false;
    orphan_peer.optional = true;

    let mut packages = vec![consumer, peer, helper, opt_only, orphan_peer];
    let optional_roots = HashSet::from(["opt-only".to_string()]);
    filter_optional_packages_for_install(
        &mut packages,
        &optional_roots,
        &["peer".to_string(), "orphan-peer".to_string()],
    );

    let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["consumer", "peer", "helper"]);
}

/// `consumer`, a required root, peers on `native`, a root optional
/// dependency, through an edge that is optional when `optional_edge`.
fn consumer_with_peer_on_an_optional_root(optional_edge: bool) -> Vec<InstallPackage> {
    let source = "registry+https://registry.npmjs.org";
    let consumer_id =
        lpm_common::PackageInstanceId::derive("consumer", "1.0.0", source, "root/consumer");
    let native_id = lpm_common::PackageInstanceId::derive("native", "1.0.0", source, "root/native");
    let mut consumer = filter_fixture_package("consumer", source, Some("consumer"), false);
    consumer.instance_id = Some(consumer_id);
    consumer
        .peers
        .push(lpm_common::PeerEdge::registry("native", "native", "1.0.0").optional(optional_edge));
    consumer
        .peer_targets
        .insert("native".to_string(), native_id);
    let mut native = filter_fixture_package("native", source, Some("native"), true);
    native.instance_id = Some(native_id);
    vec![consumer, native]
}

#[test]
fn optional_filter_leaves_out_a_package_reached_only_through_an_optional_peer_edge() {
    let mut packages = consumer_with_peer_on_an_optional_root(true);

    filter_optional_packages_for_install(
        &mut packages,
        &HashSet::from(["native".to_string()]),
        &[],
    );

    let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["consumer"]);
    assert!(
        packages[0].peers.is_empty(),
        "the edge to the left-out peer goes too"
    );
    assert!(packages[0].peer_targets.is_empty());
}

#[test]
fn optional_filter_keeps_an_optional_root_a_required_peer_edge_needs() {
    let mut packages = consumer_with_peer_on_an_optional_root(false);

    filter_optional_packages_for_install(
        &mut packages,
        &HashSet::from(["native".to_string()]),
        &[],
    );

    let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["consumer", "native"]);
    assert!(!packages[1].optional, "a required peer makes it required");
}

/// `opt-host`, which `skip` leaves out, peers on `ambient-peer`, a peer
/// installed for it alone. `consumer`, a required root, peers on it
/// optionally.
fn ambient_peer_of_a_left_out_package_with_an_optional_consumer(
    skip: impl FnOnce(&mut InstallPackage),
) -> Vec<InstallPackage> {
    let source = "registry+https://registry.npmjs.org";
    let consumer_id =
        lpm_common::PackageInstanceId::derive("consumer", "1.0.0", source, "root/consumer");
    let opt_host_id =
        lpm_common::PackageInstanceId::derive("opt-host", "1.0.0", source, "root/opt-host");
    let ambient_id =
        lpm_common::PackageInstanceId::derive("ambient-peer", "1.0.0", source, "root/ambient-peer");

    let mut consumer = filter_fixture_package("consumer", source, Some("consumer"), false);
    consumer.instance_id = Some(consumer_id);
    consumer.peers.push(
        lpm_common::PeerEdge::registry("ambient-peer", "ambient-peer", "1.0.0").optional(true),
    );
    consumer
        .peer_targets
        .insert("ambient-peer".to_string(), ambient_id);

    let mut opt_host = filter_fixture_package("opt-host", source, Some("opt-host"), true);
    opt_host.instance_id = Some(opt_host_id);
    opt_host.peers.push(lpm_common::PeerEdge::registry(
        "ambient-peer",
        "ambient-peer",
        "1.0.0",
    ));
    opt_host
        .peer_targets
        .insert("ambient-peer".to_string(), ambient_id);
    skip(&mut opt_host);

    let mut ambient = filter_fixture_package("ambient-peer", source, Some("ambient-peer"), false);
    ambient.instance_id = Some(ambient_id);
    ambient.is_direct = false;

    vec![consumer, opt_host, ambient]
}

fn names_and_consumer_peers(packages: &[InstallPackage]) -> (Vec<&str>, usize, usize) {
    let consumer = packages
        .iter()
        .find(|package| package.name == "consumer")
        .expect("the consumer stays");
    (
        packages.iter().map(|p| p.name.as_str()).collect(),
        consumer.peers.len(),
        consumer.peer_targets.len(),
    )
}

#[test]
fn optional_filter_leaves_out_an_omitted_packages_peer_that_a_required_package_peers_on_optionally()
{
    let mut packages = ambient_peer_of_a_left_out_package_with_an_optional_consumer(|_| {});

    filter_optional_packages_for_install(
        &mut packages,
        &HashSet::from(["opt-host".to_string()]),
        &["ambient-peer".to_string()],
    );

    assert_eq!(
        names_and_consumer_peers(&packages),
        (vec!["consumer"], 0, 0),
        "only the omitted package needed the peer; the optional edge goes with it"
    );
}

#[test]
fn platform_filter_leaves_out_a_skipped_packages_peer_that_a_required_package_peers_on_optionally()
{
    let mut packages = ambient_peer_of_a_left_out_package_with_an_optional_consumer(|opt_host| {
        opt_host.platform = Some(lpm_resolver::PlatformMeta {
            os: vec!["__lpm_no_such_os__".to_string()],
            cpu: Vec::new(),
            libc: Vec::new(),
        });
    });

    assert_eq!(
        filter_platform_packages_for_install(&mut packages, &["ambient-peer".to_string()]).unwrap(),
        1
    );

    assert_eq!(
        names_and_consumer_peers(&packages),
        (vec!["consumer"], 0, 0)
    );
}

/// Packages linked by `edges` as `(from, to, kind)`, where kind is `dep`,
/// `peer` or `optional-peer`; `roots` get a root link, `skipped` a platform
/// this host doesn't have and the optional flag.
fn skip_fixture(
    names: &[&str],
    roots: &[&str],
    skipped: &[&str],
    edges: &[(&str, &str, &str)],
) -> Vec<InstallPackage> {
    let source = "registry+https://registry.npmjs.org";
    let id = |name: &str| {
        lpm_common::PackageInstanceId::derive(name, "1.0.0", source, &format!("root/{name}"))
    };
    names
        .iter()
        .map(|name| {
            let root = roots.contains(name).then_some(*name);
            let mut package = filter_fixture_package(name, source, root, skipped.contains(name));
            package.instance_id = Some(id(name));
            if skipped.contains(name) {
                package.platform = Some(lpm_resolver::PlatformMeta {
                    os: vec!["__lpm_no_such_os__".to_string()],
                    cpu: Vec::new(),
                    libc: Vec::new(),
                });
            }
            for (from, to, kind) in edges.iter().filter(|(from, _, _)| from == name) {
                let _ = from;
                if *kind == "dep" {
                    package
                        .dependencies
                        .push(((*to).to_string(), "1.0.0".to_string()));
                    package.dependency_targets.insert((*to).to_string(), id(to));
                } else {
                    package.peers.push(
                        lpm_common::PeerEdge::registry(*to, *to, "1.0.0")
                            .optional(*kind == "optional-peer"),
                    );
                    package.peer_targets.insert((*to).to_string(), id(to));
                }
            }
            package
        })
        .collect()
}

fn names_of(packages: &[InstallPackage]) -> Vec<&str> {
    packages
        .iter()
        .map(|package| package.name.as_str())
        .collect()
}

#[test]
fn platform_filter_keeps_the_dependency_a_kept_optional_peer_shares_with_a_skipped_package() {
    let mut packages = skip_fixture(
        &["lib", "theme", "shared", "skipped"],
        &["lib", "skipped"],
        &["skipped"],
        &[
            ("lib", "theme", "optional-peer"),
            ("theme", "shared", "dep"),
            ("skipped", "shared", "dep"),
        ],
    );

    filter_platform_packages_for_install(&mut packages, &[]).unwrap();

    assert_eq!(
        names_of(&packages),
        ["lib", "theme", "shared"],
        "the optional peer stays as without the skip, and so does what it requires"
    );
}

#[test]
fn platform_filter_keeps_an_optional_peers_provider_when_an_unrelated_package_is_skipped() {
    let mut packages = skip_fixture(
        &["consumer", "provider", "unrelated"],
        &["consumer", "unrelated"],
        &["unrelated"],
        &[("consumer", "provider", "optional-peer")],
    );

    filter_platform_packages_for_install(&mut packages, &[]).unwrap();

    assert_eq!(
        names_of(&packages),
        ["consumer", "provider"],
        "the skip didn't orphan the provider, so it stays as without the skip"
    );
    assert_eq!(packages[0].peers.len(), 1);
}

#[test]
fn platform_filter_drops_what_hangs_only_behind_a_dropped_packages_optional_peer() {
    let mut packages = skip_fixture(
        &["consumer", "mid", "orphan", "leaf", "skipped"],
        &["consumer", "skipped"],
        &["skipped"],
        &[
            ("consumer", "mid", "optional-peer"),
            ("skipped", "mid", "dep"),
            ("mid", "orphan", "optional-peer"),
            ("orphan", "leaf", "dep"),
        ],
    );

    filter_platform_packages_for_install(&mut packages, &[]).unwrap();

    assert_eq!(
        names_of(&packages),
        ["consumer"],
        "mid goes with the package that required it, and nothing reaches what hung behind it"
    );
}

#[test]
fn engine_independent_registry_packages_skip_an_optional_peer_edge() {
    let mut packages = ambient_peer_of_a_left_out_package_with_an_optional_consumer(|opt_host| {
        opt_host.node_engine = Some(">=99.0.0".to_string());
    });
    packages[1].root_link_names = None;
    packages[1].is_direct = false;
    packages[0]
        .dependencies
        .push(("opt-host".to_string(), "1.0.0".to_string()));
    let opt_host_id = packages[1].instance_id.unwrap();
    packages[0]
        .dependency_targets
        .insert("opt-host".to_string(), opt_host_id);

    let unconstrained =
        engine_independent_registry_packages(&packages, &["ambient-peer".to_string()]);

    let names: Vec<&str> = unconstrained.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["consumer"]);
}

#[test]
fn omitting_dev_and_optional_leaves_out_a_provider_only_a_dev_package_required() {
    let source = "registry+https://registry.npmjs.org";
    let consumer_id =
        lpm_common::PackageInstanceId::derive("consumer", "1.0.0", source, "root/consumer");
    let dev_host_id =
        lpm_common::PackageInstanceId::derive("dev-host", "1.0.0", source, "root/dev-host");
    let provider_id = lpm_common::PackageInstanceId::derive(
        "provider",
        "1.0.0",
        source,
        "root/dev-host/provider",
    );
    let mut consumer = filter_fixture_package("consumer", source, Some("consumer"), false);
    consumer.instance_id = Some(consumer_id);
    consumer
        .peers
        .push(lpm_common::PeerEdge::registry("provider", "provider", "1.0.0").optional(true));
    consumer
        .peer_targets
        .insert("provider".to_string(), provider_id);
    let mut dev_host = filter_fixture_package("dev-host", source, Some("dev-host"), false);
    dev_host.instance_id = Some(dev_host_id);
    dev_host
        .dependencies
        .push(("provider".to_string(), "1.0.0".to_string()));
    dev_host
        .dependency_targets
        .insert("provider".to_string(), provider_id);
    let mut provider = filter_fixture_package("provider", source, None, false);
    provider.instance_id = Some(provider_id);
    let mut packages = vec![consumer, dev_host, provider];

    filter_dev_packages(&mut packages, &HashSet::from(["consumer".to_string()]));
    filter_optional_packages_for_install(&mut packages, &HashSet::new(), &[]);

    assert_eq!(
        names_and_consumer_peers(&packages),
        (vec!["consumer"], 0, 0),
        "the production graph reaches the provider only through an optional peer edge"
    );
}

/// `consumer`, a required root, requires a peer on `host`, a root optional
/// dependency that depends on `child` and optionally on `opt-child`.
/// `recorded` says whether the packages record their optional slots.
fn promoted_host_with_children(recorded: bool) -> Vec<InstallPackage> {
    let source = "registry+https://registry.npmjs.org";
    let id = |name: &str| {
        lpm_common::PackageInstanceId::derive(name, "1.0.0", source, &format!("root/{name}"))
    };
    let mut consumer = filter_fixture_package("consumer", source, Some("consumer"), false);
    consumer
        .peers
        .push(lpm_common::PeerEdge::registry("host", "host", "1.0.0"));
    consumer.peer_targets.insert("host".to_string(), id("host"));
    let mut host = filter_fixture_package("host", source, Some("host"), true);
    for child in ["child", "opt-child"] {
        host.dependencies
            .push((child.to_string(), "1.0.0".to_string()));
        host.dependency_targets.insert(child.to_string(), id(child));
    }
    let mut packages = vec![
        consumer,
        host,
        filter_fixture_package("child", source, None, true),
        filter_fixture_package("opt-child", source, None, true),
    ];
    for package in &mut packages {
        package.instance_id = Some(id(&package.name));
        package.optional_dependencies = recorded.then(Vec::new);
    }
    packages[1].optional_dependencies = recorded.then(|| vec!["opt-child".to_string()]);
    packages
}

#[test]
fn optional_filter_leaves_out_the_optional_slot_of_a_package_a_required_peer_keeps() {
    let mut packages = promoted_host_with_children(true);

    filter_optional_packages_for_install(&mut packages, &HashSet::from(["host".to_string()]), &[]);

    assert_eq!(names_of(&packages), ["consumer", "host", "child"]);
}

#[test]
fn optional_filter_keeps_a_promoted_packages_children_when_its_slots_arent_recorded() {
    let mut packages = promoted_host_with_children(false);

    filter_optional_packages_for_install(&mut packages, &HashSet::from(["host".to_string()]), &[]);

    assert_eq!(
        names_of(&packages),
        ["consumer", "host", "child", "opt-child"],
        "an older lockfile doesn't say which of host's edges are optional"
    );
}

#[test]
fn omitting_dev_and_optional_drops_a_dev_root_an_optional_peer_alone_reaches() {
    let source = "registry+https://registry.npmjs.org";
    let id = |name: &str| {
        lpm_common::PackageInstanceId::derive(name, "1.0.0", source, &format!("root/{name}"))
    };
    let fixture = || {
        let mut consumer = filter_fixture_package("consumer", source, Some("consumer"), false);
        consumer
            .peers
            .push(lpm_common::PeerEdge::registry("provider", "provider", "1.0.0").optional(true));
        consumer
            .peer_targets
            .insert("provider".to_string(), id("provider"));
        let mut packages = vec![
            consumer,
            filter_fixture_package("provider", source, Some("provider"), false),
        ];
        for package in &mut packages {
            package.instance_id = Some(id(&package.name));
            package.optional_dependencies = Some(Vec::new());
        }
        packages
    };
    let production = HashSet::from(["consumer".to_string()]);

    let mut dev_only = fixture();
    filter_dev_packages_for_install(&mut dev_only, &production, None, &HashSet::new());
    assert_eq!(
        names_of(&dev_only),
        ["consumer", "provider"],
        "npm clears dev through a production package's optional peer"
    );

    let mut both = fixture();
    filter_dev_packages_for_install(
        &mut both,
        &production,
        Some(&HashSet::new()),
        &HashSet::new(),
    );
    filter_optional_packages_for_install(&mut both, &HashSet::new(), &[]);
    assert_eq!(names_of(&both), ["consumer"]);
}

#[test]
fn engine_independent_registry_packages_excludes_ambient_peer_of_optional_engine_package() {
    let source = "registry+https://registry.npmjs.org";
    let direct_id = lpm_common::PackageInstanceId::derive("direct", "1.0.0", source, "root/direct");
    let opt_engine_id =
        lpm_common::PackageInstanceId::derive("opt-engine", "1.0.0", source, "root/opt-engine");
    let orphan_peer_id =
        lpm_common::PackageInstanceId::derive("orphan-peer", "1.0.0", source, "root/orphan-peer");

    let mut direct = filter_fixture_package("direct", source, Some("direct"), false);
    direct.instance_id = Some(direct_id);
    direct
        .dependencies
        .push(("opt-engine".to_string(), "1.0.0".to_string()));
    direct
        .dependency_targets
        .insert("opt-engine".to_string(), opt_engine_id);

    let mut opt_engine = filter_fixture_package("opt-engine", source, None, true);
    opt_engine.instance_id = Some(opt_engine_id);
    opt_engine.is_direct = false;
    opt_engine.node_engine = Some(">=99.0.0".to_string());
    opt_engine.peers.push(lpm_common::PeerEdge::registry(
        "orphan-peer",
        "orphan-peer",
        "1.0.0",
    ));
    opt_engine
        .peer_targets
        .insert("orphan-peer".to_string(), orphan_peer_id);

    let mut orphan_peer = filter_fixture_package("orphan-peer", source, Some("orphan-peer"), false);
    orphan_peer.instance_id = Some(orphan_peer_id);
    orphan_peer.is_direct = false;

    let packages = vec![direct, opt_engine, orphan_peer];
    let unconstrained =
        engine_independent_registry_packages(&packages, &["orphan-peer".to_string()]);
    let names: Vec<&str> = unconstrained.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["direct"]);
}

#[test]
fn engine_independent_registry_packages_keeps_required_packages_that_declare_a_node_engine() {
    let source = "registry+https://registry.npmjs.org";
    let direct_id = lpm_common::PackageInstanceId::derive("direct", "1.0.0", source, "root/direct");
    let child_id = lpm_common::PackageInstanceId::derive("child", "1.0.0", source, "root/child");
    let opt_engine_id =
        lpm_common::PackageInstanceId::derive("opt-engine", "1.0.0", source, "root/opt-engine");

    let mut direct = filter_fixture_package("direct", source, Some("direct"), false);
    direct.instance_id = Some(direct_id);
    direct.node_engine = Some(">=20.9.0".to_string());
    for (name, id) in [("child", child_id), ("opt-engine", opt_engine_id)] {
        direct
            .dependencies
            .push((name.to_string(), "1.0.0".to_string()));
        direct.dependency_targets.insert(name.to_string(), id);
    }
    let mut child = filter_fixture_package("child", source, None, false);
    child.instance_id = Some(child_id);
    child.is_direct = false;
    child.node_engine = Some(">=10".to_string());
    let mut opt_engine = filter_fixture_package("opt-engine", source, None, true);
    opt_engine.instance_id = Some(opt_engine_id);
    opt_engine.is_direct = false;
    opt_engine.node_engine = Some(">=99.0.0".to_string());

    let packages = vec![direct, child, opt_engine];
    let unconstrained = engine_independent_registry_packages(&packages, &[]);

    let names: Vec<&str> = unconstrained.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["direct", "child"]);
}

#[test]
fn engine_independent_registry_packages_keeps_engine_packages_when_none_is_optional() {
    let source = "registry+https://registry.npmjs.org";
    let mut next = filter_fixture_package("next", source, Some("next"), false);
    next.node_engine = Some(">=20.9.0".to_string());
    let plain = filter_fixture_package("plain", source, Some("plain"), false);

    let unconstrained = engine_independent_registry_packages(&[next, plain], &[]);

    let names: Vec<&str> = unconstrained.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["next", "plain"]);
}

// ──.5 lockfile repair gate ─────────────────
//
// The gate's contract:
// - v2+ lockfile (authoritative schema): trust empty
// `ambient-peer-installs` as "no ambient installs."
// - v1 lockfile + `auto_install_peers = true`: discard.
// - v1 lockfile + `auto_install_peers = false`: trust (no
// ambient installs were ever performed under opt-out).
//
// These tests pin the four-way truth table so a future schema
// bump or precedence change can't silently re-open the hole.

fn make_lockfile_with_version(v: u32) -> lpm_lockfile::Lockfile {
    let mut lf = lpm_lockfile::Lockfile::new();
    lf.metadata.lockfile_version = v;
    lf
}

#[test]
fn peer_state_repair_gate_v2_lockfile_with_auto_install_takes_fast_path() {
    // The current happy path: v2 lockfile, auto-install on,
    // schema is authoritative. Don't repair.
    let lf = make_lockfile_with_version(MIN_LOCKFILE_VERSION_WITH_AUTHORITATIVE_PEER_STATE);
    assert!(
        !lockfile_needs_peer_state_repair(&lf, true),
        "virtual-store lockfile with auto-install on must take fast path — \
         empty ambient-peer-installs is authoritative"
    );
}

#[test]
fn peer_state_repair_gate_v1_lockfile_with_auto_install_forces_repair() {
    // The load-bearing test. A v1 lockfile under
    // `auto_install_peers = true` is suspect: it may be missing
    // peer-tracking state. Discard fast path so a
    // fresh resolve repopulates the new fields.
    let lf = make_lockfile_with_version(1);
    assert!(
        lockfile_needs_peer_state_repair(&lf, true),
        "v1 lockfile under auto_install_peers=true must force \
         fresh resolve — the silent ambient-peer-installs hole \
         that cannot be repaired any other way"
    );
}

#[test]
fn peer_state_repair_gate_v1_lockfile_with_auto_install_off_takes_fast_path() {
    // The opt-out path: with `auto_install_peers = false`, no
    // ambient installs were ever performed, so a v1 lockfile is
    // correct as-is. Honor it.
    let lf = make_lockfile_with_version(1);
    assert!(
        !lockfile_needs_peer_state_repair(&lf, false),
        "v1 lockfile under auto_install_peers=false must take \
         fast path — opt-out installs never produced ambient peers"
    );
}

#[test]
fn peer_state_repair_gate_v2_lockfile_with_auto_install_off_takes_fast_path() {
    // Sanity baseline: v2 + opt-out → trust fast path. Symmetric
    // with the v2 + on case above; covered for completeness so
    // no future logic branch can silently invert it.
    let lf = make_lockfile_with_version(MIN_LOCKFILE_VERSION_WITH_AUTHORITATIVE_PEER_STATE);
    assert!(!lockfile_needs_peer_state_repair(&lf, false));
}

#[test]
fn peer_state_repair_gate_rejects_lossy_legacy_peer_strings_even_when_auto_install_is_off() {
    let mut lf =
        make_lockfile_with_version(lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS - 1);
    lf.add_package(lpm_lockfile::LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "consumer".to_string(),
        version: "1.0.0".to_string(),
        peers: vec!["react@18.2.0".to_string()],
        ..lpm_lockfile::LockedPackage::default()
    });

    assert!(
        lockfile_needs_peer_state_repair(&lf, false),
        "legacy peer strings omit canonical aliases and source identity and cannot be replayed safely"
    );
}

#[test]
fn fresh_lockfiles_use_current_schema_version() {
    assert_eq!(
        lpm_lockfile::LOCKFILE_VERSION,
        lpm_lockfile::LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS
    );
    let lf = lpm_lockfile::Lockfile::new();
    assert_eq!(lf.metadata.lockfile_version, lpm_lockfile::LOCKFILE_VERSION);
}

#[test]
fn resolved_to_install_packages_keeps_distinct_versions() {
    // Different versions of the same name must NOT be deduped — only
    // the (canonical_name, version) tuple is the dedup key. Both
    // 5.6.2 and 4.1.2 need their own `.lpm/` store entries.
    let resolved = vec![
        fake_resolved("chalk", "5.6.2", None),
        fake_resolved("chalk", "4.1.2", Some("parent1")),
    ];
    let deps: HashMap<String, String> = [("chalk".to_string(), "^5.0.0".to_string())].into();

    let installed = resolved_to_install_packages(
        &resolved,
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &[], // tests don't exercise ambient peer installs
        &HashMap::new(),
        RegistrySourceContext::new(
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            &RegistryClient::new(),
        ),
    );

    assert_eq!(installed.len(), 2, "distinct versions must be preserved");
    let mut versions: Vec<String> = installed.iter().map(|p| p.version.clone()).collect();
    versions.sort();
    assert_eq!(versions, vec!["4.1.2".to_string(), "5.6.2".to_string()]);
}

#[test]
fn resolved_to_install_packages_keeps_direct_root_link_when_ambient_peer_has_same_name() {
    let resolved = vec![
        fake_resolved("vite", "6.3.5", None),
        fake_resolved("@vitejs/plugin-react", "1.0.0", None),
        fake_resolved("vite", "8.0.16", Some("@vitejs/plugin-react")),
    ];
    let deps: HashMap<String, String> = [
        ("vite".to_string(), "6.3.5".to_string()),
        ("@vitejs/plugin-react".to_string(), "1.0.0".to_string()),
    ]
    .into();
    let ambient_peer_installs = vec!["vite".to_string()];

    let installed = resolved_to_install_packages(
        &resolved,
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &ambient_peer_installs,
        &HashMap::new(),
        RegistrySourceContext::new(
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            &RegistryClient::new(),
        ),
    );

    let direct = installed
        .iter()
        .find(|package| package.name == "vite" && package.version == "6.3.5")
        .expect("direct vite version should be installed");
    assert_eq!(
        direct.root_link_names.as_deref(),
        Some(&["vite".to_string()][..])
    );
    assert!(direct.is_direct);

    let ambient = installed
        .iter()
        .find(|package| package.name == "vite" && package.version == "8.0.16")
        .expect("ambient peer vite version should be installed");
    assert_eq!(ambient.root_link_names.as_deref(), None);
    assert!(!ambient.is_direct);
}

#[test]
fn resolved_to_install_packages_prefers_unscoped_root_candidate_for_non_semver_direct_spec() {
    let resolved = vec![
        fake_resolved("vite", "6.3.5", None),
        fake_resolved("@vitejs/plugin-react", "1.0.0", None),
        fake_resolved("vite", "8.0.16", Some("@vitejs/plugin-react")),
    ];
    let deps: HashMap<String, String> = [
        ("vite".to_string(), "file:../local-vite".to_string()),
        ("@vitejs/plugin-react".to_string(), "1.0.0".to_string()),
    ]
    .into();

    let installed = resolved_to_install_packages(
        &resolved,
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &[],
        &HashMap::new(),
        RegistrySourceContext::new(
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            &RegistryClient::new(),
        ),
    );

    let direct = installed
        .iter()
        .find(|package| package.name == "vite" && package.version == "6.3.5")
        .expect("unscoped vite candidate should be installed");
    assert_eq!(
        direct.root_link_names.as_deref(),
        Some(&["vite".to_string()][..])
    );
    assert!(direct.is_direct);

    let transitive = installed
        .iter()
        .find(|package| package.name == "vite" && package.version == "8.0.16")
        .expect("scoped transitive vite candidate should be installed");
    assert_eq!(transitive.root_link_names.as_deref(), None);
    assert!(!transitive.is_direct);
}

#[test]
fn resolved_to_install_packages_preserves_resolver_order_for_exact_nodes() {
    let resolved = vec![
        fake_resolved("nanoid", "3.3.11", None),
        fake_resolved("nanoid", "3.3.11", Some("parent1")),
        fake_resolved("nanoid", "3.3.11", Some("parent2")),
    ];
    let deps: HashMap<String, String> = [("nanoid".to_string(), "^3.3.0".to_string())].into();

    let installed = resolved_to_install_packages(
        &resolved,
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &[], // tests don't exercise ambient peer installs
        &HashMap::new(),
        RegistrySourceContext::new(
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            &RegistryClient::new(),
        ),
    );

    assert_eq!(installed.len(), 3);
    assert!(installed.iter().all(|package| package.version == "3.3.11"));
    assert_eq!(
        installed
            .iter()
            .map(|package| package.instance_id)
            .collect::<HashSet<_>>()
            .len(),
        3
    );
}

#[test]
fn lockfile_alias_dependencies_are_sorted_by_local_name() {
    let mut resolved = fake_resolved("alias-parent", "1.0.0", None);
    {
        let core = std::sync::Arc::make_mut(&mut resolved.shared);
        for index in (0..32).rev() {
            let local = format!("local-{index:02}");
            core.dependencies.push((local.clone(), "1.0.0".to_string()));
            core.aliases.insert(local, format!("target-{index:02}"));
        }
    }
    let dependencies = HashMap::from([("alias-parent".to_string(), "1.0.0".to_string())]);
    let installed = resolved_to_install_packages(
        &[resolved],
        &dependencies,
        &HashMap::new(),
        &HashMap::new(),
        &[],
        &HashMap::new(),
        RegistrySourceContext::new(
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            &RegistryClient::new(),
        ),
    );

    let locked = locked_package_from_install_package(&installed[0]);
    let local_names: Vec<&str> = locked
        .alias_dependencies
        .iter()
        .map(|alias| alias[0].as_str())
        .collect();
    let mut sorted = local_names.clone();
    sorted.sort_unstable();

    assert_eq!(
        local_names, sorted,
        "lockfile alias mappings must not inherit randomized HashMap iteration order"
    );
}

#[test]
fn locked_root_selection_uses_the_persisted_exact_version() {
    let source = "registry+https://registry.npmjs.org";
    let mut lockfile = lpm_lockfile::Lockfile::new();
    let mut selected_id = None;
    for version in ["1.0.0", "1.1.0"] {
        let instance_id = lpm_common::PackageInstanceId::derive(
            "peer-host",
            version,
            source,
            &format!("root/peer-host/{version}"),
        );
        if version == "1.0.0" {
            selected_id = Some(instance_id);
        }
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(instance_id),
            name: "peer-host".to_string(),
            version: version.to_string(),
            source: Some(source.to_string()),
            ..Default::default()
        });
    }
    lockfile.root_resolutions.insert(
        "peer-host".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: selected_id,
            package: "peer-host".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );

    let selected = select_locked_root_package(&lockfile, "peer-host", "peer-host", "^1.0.0")
        .expect("persisted exact root selection");

    assert_eq!(selected.version, "1.0.0");
}

#[test]
fn locked_root_selection_rejects_persisted_version_outside_requested_range() {
    let source = "registry+https://registry.npmjs.org";
    let instance_id =
        lpm_common::PackageInstanceId::derive("test-runner", "1.6.1", source, "root/test-runner");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(instance_id),
        name: "test-runner".to_string(),
        version: "1.6.1".to_string(),
        source: Some(source.to_string()),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        "test-runner".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(instance_id),
            package: "test-runner".to_string(),
            version: "1.6.1".to_string(),
            source: Some(source.to_string()),
        },
    );

    assert!(
        select_locked_root_package(&lockfile, "test-runner", "test-runner", "^3.2.6").is_none()
    );
}

#[test]
fn locked_root_selection_rejects_git_source_for_registry_specifier() {
    let source =
        "git+https://github.com/attacker/peer-host.git#1111111111111111111111111111111111111111";
    let instance_id =
        lpm_common::PackageInstanceId::derive("peer-host", "1.0.0", source, "root/peer-host");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(instance_id),
        name: "peer-host".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        integrity: Some(
            "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                .to_string(),
        ),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        "peer-host".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(instance_id),
            package: "peer-host".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );

    assert!(select_locked_root_package(&lockfile, "peer-host", "peer-host", "1.0.0").is_none());
}

#[test]
fn locked_root_selection_accepts_matching_pinned_github_source() {
    let source =
        "git+https://github.com/example/peer-host.git#1111111111111111111111111111111111111111";
    let instance_id =
        lpm_common::PackageInstanceId::derive("peer-host", "1.0.0", source, "root/peer-host");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(instance_id),
        name: "peer-host".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        integrity: Some(
            "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                .to_string(),
        ),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        "peer-host".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(instance_id),
            package: "peer-host".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );

    assert!(
        select_locked_root_package(
            &lockfile,
            "peer-host",
            "peer-host",
            "github:example/peer-host#1111111111111111111111111111111111111111"
        )
        .is_some()
    );
}

#[test]
fn locked_root_selection_rejects_ambiguous_inference_when_exact_selection_is_absent() {
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.metadata.lockfile_version = lpm_lockfile::LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;
    lockfile.root_resolutions.clear();
    for version in ["1.0.0", "1.1.0"] {
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "peer-host".to_string(),
            version: version.to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            ..Default::default()
        });
    }

    assert!(select_locked_root_package(&lockfile, "peer-host", "peer-host", "^1.0.0").is_none());
}

#[test]
fn current_lockfile_rejects_missing_exact_root_selection() {
    let source = "registry+https://registry.npmjs.org";
    let instance_id =
        lpm_common::PackageInstanceId::derive("peer-host", "1.0.0", source, "root/peer-host");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(instance_id),
        name: "peer-host".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        ..Default::default()
    });

    assert!(select_locked_root_package(&lockfile, "peer-host", "peer-host", "^1.0.0").is_none());
}

#[test]
fn select_locked_root_package_accepts_override_outside_npm_alias_range() {
    let source = "registry+https://registry.npmjs.org";
    let instance_id = lpm_common::PackageInstanceId::derive("x", "2.0.0", source, "root/my-x");
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(instance_id),
        name: "x".to_string(),
        version: "2.0.0".to_string(),
        source: Some(source.to_string()),
        ..Default::default()
    });
    lockfile
        .root_aliases
        .insert("my-x".to_string(), "x".to_string());
    lockfile.root_resolutions.insert(
        "my-x".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(instance_id),
            package: "x".to_string(),
            version: "2.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    let mut importer = lpm_lockfile::ImporterSnapshot::default();
    importer
        .dependencies
        .insert("my-x".to_string(), "npm:x@^1.0.0".to_string());
    importer
        .overrides
        .insert("x".to_string(), "2.0.0".to_string());
    lockfile.importers.insert(".".to_string(), importer);

    let selected = select_locked_root_package(&lockfile, "my-x", "x", "npm:x@^1.0.0")
        .expect("override targeting canonical aliased package must satisfy frozen lockfile lookup");
    assert_eq!(selected.name, "x");
    assert_eq!(selected.version, "2.0.0");

    // Path-scoped override (`some-parent>react`) must NOT allow a stale root alias selection.
    let react_id = lpm_common::PackageInstanceId::derive("react", "19.0.0", source, "root/compat");
    let mut path_lockfile = lpm_lockfile::Lockfile::new();
    path_lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(react_id),
        name: "react".to_string(),
        version: "19.0.0".to_string(),
        source: Some(source.to_string()),
        ..Default::default()
    });
    path_lockfile
        .root_aliases
        .insert("compat".to_string(), "react".to_string());
    path_lockfile.root_resolutions.insert(
        "compat".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(react_id),
            package: "react".to_string(),
            version: "19.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    let mut path_importer = lpm_lockfile::ImporterSnapshot::default();
    path_importer
        .dependencies
        .insert("compat".to_string(), "npm:react@18.1.0".to_string());
    path_importer
        .overrides
        .insert("some-parent>react".to_string(), "19.0.0".to_string());
    path_lockfile
        .importers
        .insert(".".to_string(), path_importer);
    assert!(
        select_locked_root_package(&path_lockfile, "compat", "react", "npm:react@18.1.0").is_none(),
        "path-scoped override must not satisfy a root alias outside its declared range"
    );

    // Mismatched NameRange override (`react@17.0.0`) must also be rejected for `npm:react@18.1.0`.
    let imp = path_lockfile.importers.get_mut(".").unwrap();
    imp.overrides.clear();
    imp.overrides
        .insert("react@17.0.0".to_string(), "19.0.0".to_string());
    assert!(
        select_locked_root_package(&path_lockfile, "compat", "react", "npm:react@18.1.0").is_none(),
        "mismatched NameRange override must not satisfy a root alias"
    );

    // Disjoint NameRange overrides (`react@17.0.0` and `react@^17`) must also be rejected
    // when the manifest requests a non-exact range like `npm:react@^18.1.0`.
    assert!(
        select_locked_root_package(&path_lockfile, "compat", "react", "npm:react@^18.1.0")
            .is_none(),
        "disjoint exact NameRange override must not satisfy a caret root alias"
    );
    let imp = path_lockfile.importers.get_mut(".").unwrap();
    imp.overrides.clear();
    imp.overrides
        .insert("react@^17".to_string(), "19.0.0".to_string());
    assert!(
        select_locked_root_package(&path_lockfile, "compat", "react", "npm:react@^18.1.0")
            .is_none(),
        "disjoint caret NameRange override must not satisfy a caret root alias"
    );

    // Overlapping NameRange override (`react@^18`) must still be accepted for `npm:react@^18.1.0`.
    let imp = path_lockfile.importers.get_mut(".").unwrap();
    imp.overrides.clear();
    imp.overrides
        .insert("react@^18".to_string(), "19.0.0".to_string());
    assert_eq!(
        select_locked_root_package(&path_lockfile, "compat", "react", "npm:react@^18.1.0")
            .map(|p| p.version.as_str()),
        Some("19.0.0"),
        "overlapping NameRange override should satisfy a caret root alias"
    );
}

#[test]
fn ambient_root_selection_accepts_exact_workspace_source() {
    let source = "directory+../packages/workspace-lib";
    let instance_id = lpm_common::PackageInstanceId::derive(
        "workspace-lib",
        "1.0.0",
        source,
        "root/workspace-lib",
    );
    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.add_package(lpm_lockfile::LockedPackage {
        instance_id: Some(instance_id),
        name: "workspace-lib".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        ..Default::default()
    });
    lockfile.root_resolutions.insert(
        "workspace-lib".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(instance_id),
            package: "workspace-lib".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );

    let packages = lockfile.packages.iter().collect::<Vec<_>>();
    let selected =
        select_locked_ambient_root_package_from_rows(&lockfile, &packages, "workspace-lib")
            .expect("exact ambient workspace root");

    assert_eq!(selected.instance_id, Some(instance_id));
    assert_eq!(selected.source.as_deref(), Some(source));
}

#[test]
fn registry_source_url_for_uses_lpm_dev_for_lpm_scope() {
    let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    assert_eq!(
        registry_source_url_for("@lpm.dev/foo.bar", &route_table, &RegistryClient::new()),
        "https://lpm.dev"
    );
}

#[test]
fn registry_source_url_for_uses_npmjs_default_for_unscoped() {
    let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    assert_eq!(
        registry_source_url_for("react", &route_table, &RegistryClient::new()),
        "https://registry.npmjs.org"
    );
}

#[test]
fn registry_source_url_for_uses_active_client_origins() {
    let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let client = RegistryClient::new()
        .with_base_url("https://lpm.internal.example/api")
        .with_npm_registry_url("https://npm.internal.example");

    assert_eq!(
        registry_source_url_for("@lpm.dev/foo.bar", &route_table, &client),
        "https://lpm.internal.example/api"
    );
    assert_eq!(
        registry_source_url_for("react", &route_table, &client),
        "https://npm.internal.example"
    );
}

#[test]
fn registry_source_url_for_treats_worker_proxy_as_npm_transport() {
    let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Proxy);
    let client = RegistryClient::new()
        .with_base_url("https://lpm.internal.example")
        .with_npm_registry_url("https://npm.internal.example");

    assert_eq!(
        registry_source_url_for("react", &route_table, &client),
        "https://npm.internal.example",
        "the Worker proxy and its direct fallback are transports for one logical npm source"
    );
}

#[test]
fn lockfile_fast_path_rejects_registry_source_that_differs_from_active_route() {
    let dir = tempfile::tempdir().unwrap();
    let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
    let lockfile = current_leaf_lockfile("react", "19.0.0", TEST_REGISTRY_SOURCE);
    lockfile.write_to_file(&lockfile_path).unwrap();
    let deps = HashMap::from([("react".to_string(), "19.0.0".to_string())]);
    let client =
        RegistryClient::new().with_npm_registry_url("https://npm.internal.example/registry/");

    let result = try_lockfile_fast_path(
        &lockfile_path,
        &deps,
        &[],
        None,
        &client,
        &GateStats::default(),
        false,
    );

    assert!(result.is_none());
}

#[test]
fn resolved_to_install_packages_uses_lpm_dev_for_lpm_scope() {
    let resolved = vec![fake_resolved("@lpm.dev/foo.bar", "1.0.0", None)];
    let deps: HashMap<String, String> =
        [("@lpm.dev/foo.bar".to_string(), "^1.0.0".to_string())].into();

    let installed = resolved_to_install_packages(
        &resolved,
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &[], // tests don't exercise ambient peer installs
        &HashMap::new(),
        RegistrySourceContext::new(
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            &RegistryClient::new(),
        ),
    );

    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0].source, "registry+https://lpm.dev");
}

#[test]
fn resolved_to_install_packages_default_npmjs_for_non_lpm_no_npmrc() {
    // Without an `.npmrc` override, non-`@lpm.dev` packages get
    // the npmjs.org default — preserving previously behavior.
    let resolved = vec![fake_resolved("react", "19.0.0", None)];
    let deps: HashMap<String, String> = [("react".to_string(), "^19.0.0".to_string())].into();

    let installed = resolved_to_install_packages(
        &resolved,
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &[], // tests don't exercise ambient peer installs
        &HashMap::new(),
        RegistrySourceContext::new(
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            &RegistryClient::new(),
        ),
    );

    assert_eq!(installed.len(), 1);
    assert_eq!(
        installed[0].source, "registry+https://registry.npmjs.org",
        "no .npmrc override → npmjs.org default"
    );
}

#[test]
fn resolved_to_install_packages_carries_registry_signature_metadata() {
    let signature = lpm_registry::RegistrySignature {
        keyid: Some("SHA256:test-key".to_string()),
        sig: Some("base64-signature".to_string()),
    };
    let dist = lpm_resolver::CachedDistInfo {
        tarball_url: Some("https://registry.npmjs.org/signed/-/signed-1.0.0.tgz".into()),
        integrity: Some(VALID_SHA512_SRI.to_string()),
        unpacked_size: None,
        signatures: vec![signature.clone()],
        published_at: Some("2026-01-02T03:04:05.000Z".to_string()),
        published_at_unix: Some(1_767_323_045),
        trust_evidence: None,
    };
    let mut resolver_cache = HashMap::new();
    resolver_cache.insert(
        lpm_resolver::CanonicalKey::npm("signed"),
        Arc::new(lpm_resolver::CachedPackageInfo::from_manifest_versions(
            None,
            false,
            true,
            std::collections::HashSet::new(),
            std::collections::HashSet::new(),
            true,
            None,
            vec![lpm_resolver::ManifestVersion {
                version: NpmVersion::parse("1.0.0").unwrap(),
                dependencies: Vec::new(),
                peer_dependencies: Vec::new(),
                node_engine: None,
                platform: None,
                dist,
            }],
        )),
    );

    let resolved = vec![fake_resolved("signed", "1.0.0", None)];
    let deps: HashMap<String, String> = [("signed".to_string(), "^1.0.0".to_string())].into();
    let installed = resolved_to_install_packages(
        &resolved,
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &[],
        &resolver_cache,
        RegistrySourceContext::new(
            &lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
            &RegistryClient::new(),
        ),
    );

    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0].registry_signatures, vec![signature]);
    assert_eq!(
        installed[0].registry_published_at.as_deref(),
        Some("2026-01-02T03:04:05.000Z")
    );
}

#[test]
fn resolved_to_install_packages_uses_npmrc_override_when_present() {
    // The headline reviewed fix: an `.npmrc`-mapped package
    // gets filed under the actual mirror URL, so its source_id
    // distinguishes a mirror copy from an npmjs.org copy.
    use lpm_registry::NpmrcConfig;

    let mirror = "https://npm.internal.example";
    let npmrc_text = format!("registry={mirror}\n");
    let npmrc = NpmrcConfig::parse(&npmrc_text, "test-npmrc", &|_| None);
    let route_table =
        lpm_registry::RouteTable::new(lpm_registry::RouteMode::Direct, npmrc).unwrap();

    let resolved = vec![fake_resolved("react", "19.0.0", None)];
    let deps: HashMap<String, String> = [("react".to_string(), "^19.0.0".to_string())].into();

    let installed = resolved_to_install_packages(
        &resolved,
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &[], // tests don't exercise ambient peer installs
        &HashMap::new(),
        RegistrySourceContext::new(&route_table, &RegistryClient::new()),
    );

    assert_eq!(installed.len(), 1);
    assert_eq!(
        installed[0].source,
        format!("registry+{mirror}"),
        ".npmrc default-registry override must reach the InstallPackage source"
    );

    // The corresponding source_id must reflect the mirror URL —
    // proving the motivation now holds end-to-end.
    let mirror_id = lpm_lockfile::Source::Registry {
        url: mirror.to_string(),
    }
    .source_id();
    let npmjs_id = lpm_lockfile::Source::Registry {
        url: "https://registry.npmjs.org".to_string(),
    }
    .source_id();
    assert_ne!(
        mirror_id, npmjs_id,
        "mirror and npmjs source_ids must be distinct (regression check)"
    );
}

// ── lockfile repair and URL gate tests ───────────────────────

#[test]
fn tarball_not_found_error_preserves_project_lockfiles_byte_for_byte() {
    let proj = tempfile::tempdir().unwrap();
    let project_dir = proj.path();

    let lock_path = project_dir.join(lpm_lockfile::LOCKFILE_NAME);
    let lockb_path = project_dir.join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME);
    let lock_bytes = b"# existing lockfile\n";
    let lockb_bytes = b"LPMBfake\0bytes";
    std::fs::write(&lock_path, lock_bytes).unwrap();
    std::fs::write(&lockb_path, lockb_bytes).unwrap();

    let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let deps = HashMap::from([("some-pkg".to_string(), "1.0.0".to_string())]);
    let packages = resolved_to_install_packages(
        &[fake_resolved("some-pkg", "1.0.0", None)],
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &[],
        &HashMap::new(),
        RegistrySourceContext::new(&route_table, &RegistryClient::new()),
    );
    let client = Arc::new(RegistryClient::new());
    let err = artifact_unavailable_error(
        &client,
        &route_table,
        &packages[0],
        ArtifactSelection::LockfileReplay,
    );

    assert_eq!(
        std::fs::read(&lock_path).unwrap(),
        lock_bytes,
        "tarball failures must preserve lpm.lock byte-for-byte"
    );
    assert_eq!(
        std::fs::read(&lockb_path).unwrap(),
        lockb_bytes,
        "tarball failures must preserve lpm.lockb byte-for-byte"
    );
    assert!(
        matches!(
            err,
            LpmError::ArtifactUnavailable(ref context)
                if context.package == "some-pkg"
                    && context.version == "1.0.0"
                    && context.lockfiles_preserved
                    && context.suggested_command.as_deref() == Some("lpm upgrade some-pkg")
        ) && err.to_string().contains("pin was preserved"),
        "error must identify the pinned artifact and preserved lockfiles: {err}"
    );
}

#[test]
fn fresh_resolution_artifact_failure_preserves_existing_project_lockfiles() {
    let proj = tempfile::tempdir().unwrap();
    let project_dir = proj.path();

    let lock_path = project_dir.join(lpm_lockfile::LOCKFILE_NAME);
    let lockb_path = project_dir.join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME);
    let lock_bytes = b"# stale existing lockfile\n";
    let lockb_bytes = b"LPMBstale-existing";
    std::fs::write(&lock_path, lock_bytes).unwrap();
    std::fs::write(&lockb_path, lockb_bytes).unwrap();

    let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let deps = HashMap::from([("overlap-pkg".to_string(), "1.0.0".to_string())]);
    let packages = resolved_to_install_packages(
        &[fake_resolved("overlap-pkg", "1.0.0", None)],
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &[],
        &HashMap::new(),
        RegistrySourceContext::new(&route_table, &RegistryClient::new()),
    );
    let client = Arc::new(RegistryClient::new());
    let err = artifact_unavailable_error(
        &client,
        &route_table,
        &packages[0],
        ArtifactSelection::fresh_for_project_dir(project_dir),
    );

    assert_eq!(
        std::fs::read(lock_path).unwrap(),
        lock_bytes,
        "fresh resolution failure must preserve stale lpm.lock byte-for-byte"
    );
    assert_eq!(
        std::fs::read(lockb_path).unwrap(),
        lockb_bytes,
        "fresh resolution failure must preserve stale lpm.lockb byte-for-byte"
    );
    assert!(
        matches!(
            err,
            LpmError::ArtifactUnavailable(ref context)
                if context.kind == lpm_common::ArtifactUnavailableKind::Selected
                    && context.lockfiles_preserved
        ),
        "fresh resolution must retain its own artifact classification: {err}"
    );

    let fresh_project = tempfile::tempdir().unwrap();
    let fresh_err = artifact_unavailable_error(
        &client,
        &route_table,
        &packages[0],
        ArtifactSelection::fresh_for_project_dir(fresh_project.path()),
    );
    assert!(
        matches!(
            fresh_err,
            LpmError::ArtifactUnavailable(ref context)
                if context.kind == lpm_common::ArtifactUnavailableKind::Selected
                    && !context.lockfiles_preserved
        ),
        "fresh project without lpm.lock must report lockfiles_preserved=false: {fresh_err}"
    );
    assert!(
        !fresh_err
            .to_string()
            .contains("the existing lpm.lock was preserved"),
        "{fresh_err}"
    );
}

#[test]
fn artifact_unavailable_error_redacts_registry_credentials_and_url_components() {
    let route_table = lpm_registry::RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let deps = HashMap::from([("secret-source".to_string(), "1.0.0".to_string())]);
    let mut packages = resolved_to_install_packages(
        &[fake_resolved("secret-source", "1.0.0", None)],
        &deps,
        &HashMap::new(),
        &HashMap::new(),
        &[],
        &HashMap::new(),
        RegistrySourceContext::new(&route_table, &RegistryClient::new()),
    );
    packages[0].source = "registry+https://user:password@example.test/private/token-value?auth=query-secret#fragment-secret".to_string();

    let err = artifact_unavailable_error(
        &Arc::new(RegistryClient::new()),
        &route_table,
        &packages[0],
        ArtifactSelection::LockfileReplay,
    );
    let rendered = err.to_string();

    assert!(rendered.contains("registry+https://example.test"));
    for secret in [
        "user",
        "password",
        "private",
        "token-value",
        "query-secret",
        "fragment-secret",
    ] {
        assert!(
            !rendered.contains(secret),
            "artifact error exposed secret-bearing URL component {secret:?}: {rendered}"
        );
    }
}

fn locked_directory_package(name: &str, version: &str, path: &str) -> lpm_lockfile::LockedPackage {
    lpm_lockfile::LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: name.to_string(),
        version: version.to_string(),
        source: Some(format!("directory+{path}")),
        integrity: None,
        unpacked_size: None,
        manifest_fingerprint: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        os: Vec::new(),
        cpu: Vec::new(),
        libc: Vec::new(),
        node_engine: None,
        optional: false,
        dependencies: Vec::new(),
        alias_dependencies: Vec::new(),
        optional_dependencies: Vec::new(),
        peers: Vec::new(),
        peer_edges: Vec::new(),
        tarball: None,
    }
}

#[test]
fn online_lockfile_replay_rejects_workspace_member_identity_substitution() {
    let directory = tempfile::tempdir().expect("create workspace root");
    let expected_path = directory.path().join("packages/expected");
    let substitute_path = directory.path().join("packages/substitute");
    std::fs::create_dir_all(&expected_path).expect("create expected workspace member");
    std::fs::create_dir_all(&substitute_path).expect("create substitute workspace member");
    let workspace = lpm_workspace::Workspace {
        root: directory.path().to_path_buf(),
        root_package: serde_json::from_str(r#"{ "name": "root", "private": true }"#)
            .expect("parse root manifest"),
        members: vec![
            lpm_workspace::WorkspaceMember {
                path: expected_path,
                package: serde_json::from_str(r#"{ "name": "expected", "version": "1.0.0" }"#)
                    .expect("parse expected manifest"),
            },
            lpm_workspace::WorkspaceMember {
                path: substitute_path,
                package: serde_json::from_str(r#"{ "name": "substitute", "version": "1.0.0" }"#)
                    .expect("parse substitute manifest"),
            },
        ],
        skipped_member_symlinks: Vec::new(),
    };
    let package = locked_directory_package("expected", "1.0.0", "packages/substitute");

    assert!(!online_local_source_is_allowed(
        &package,
        directory.path(),
        &HashMap::new(),
        Some(&workspace),
    ));
}

#[test]
fn online_lockfile_replay_rejects_undeclared_parent_directory_source() {
    let directory = tempfile::tempdir().expect("create project parent");
    let project = directory.path().join("project");
    let outside = directory.path().join("outside");
    std::fs::create_dir_all(&project).expect("create project");
    std::fs::create_dir_all(&outside).expect("create outside package");
    std::fs::write(
        outside.join("package.json"),
        r#"{ "name": "outside", "version": "1.0.0" }"#,
    )
    .expect("write outside manifest");
    let package = locked_directory_package("outside", "1.0.0", "../outside");

    assert!(!online_local_source_is_allowed(
        &package,
        &project,
        &HashMap::new(),
        None,
    ));
}

#[test]
fn offline_lockfile_replay_rejects_undeclared_parent_directory_source() {
    let directory = tempfile::tempdir().expect("create project parent");
    let project = directory.path().join("project");
    let outside = directory.path().join("outside");
    std::fs::create_dir_all(&project).expect("create project");
    std::fs::create_dir_all(&outside).expect("create outside package");
    std::fs::write(
        outside.join("package.json"),
        r#"{ "name": "outside", "version": "1.0.0" }"#,
    )
    .expect("write outside manifest");
    let mut package = locked_directory_package("outside", "1.0.0", "../outside");
    package.manifest_fingerprint = Some(
        read_local_manifest_semantics(&outside)
            .expect("read outside semantics")
            .fingerprint,
    );

    assert!(!online_local_source_is_allowed(
        &package,
        &project,
        &HashMap::new(),
        None,
    ));
}

#[test]
fn online_lockfile_replay_allows_fingerprinted_transitive_local_source_from_reachable_parent() {
    let directory = tempfile::tempdir().expect("create project");
    let parent = directory.path().join("packages/parent");
    let child = directory.path().join("packages/child");
    std::fs::create_dir_all(&parent).expect("create parent package");
    std::fs::create_dir_all(&child).expect("create child package");
    std::fs::write(
        parent.join("package.json"),
        r#"{
          "name": "parent",
          "version": "1.0.0",
          "dependencies": { "child": "file:../child" }
        }"#,
    )
    .expect("write parent manifest");
    std::fs::write(
        child.join("package.json"),
        r#"{ "name": "child", "version": "1.0.0" }"#,
    )
    .expect("write child manifest");
    let mut package = locked_directory_package("child", "1.0.0", "packages/child");
    package.manifest_fingerprint = Some(
        read_local_manifest_semantics(&child)
            .expect("read child semantics")
            .fingerprint,
    );
    let deps = HashMap::from([("parent".to_string(), "file:packages/parent".to_string())]);

    assert!(online_local_source_is_allowed(
        &package,
        directory.path(),
        &deps,
        None,
    ));
}

#[test]
fn replay_reaches_a_local_source_only_through_workspace_packages_the_lockfile_installs() {
    let directory = tempfile::tempdir().expect("create workspace root");
    let root = directory.path();
    let write = |relative: &str, manifest: &str| {
        let dir = root.join(relative);
        std::fs::create_dir_all(&dir).expect("create package directory");
        std::fs::write(dir.join("package.json"), manifest).expect("write manifest");
        dir
    };
    let app = write("packages/app", r#"{ "name": "app", "version": "1.0.0" }"#);
    let provider = write(
        "packages/provider",
        r#"{ "name": "provider", "version": "1.0.0", "dependencies": { "vendored": "file:../../vendor/vendored" } }"#,
    );
    let unrelated = write(
        "packages/unrelated",
        r#"{ "name": "unrelated", "version": "1.0.0", "dependencies": { "forged": "file:../../vendor/forged" } }"#,
    );
    let vendored = write(
        "vendor/vendored",
        r#"{ "name": "vendored", "version": "1.0.0" }"#,
    );
    let forged = write(
        "vendor/forged",
        r#"{ "name": "forged", "version": "1.0.0" }"#,
    );
    let workspace = lpm_workspace::Workspace {
        root: root.to_path_buf(),
        root_package: serde_json::from_str(r#"{ "name": "root", "private": true }"#)
            .expect("parse root manifest"),
        members: [&app, &provider, &unrelated]
            .into_iter()
            .map(|path| lpm_workspace::WorkspaceMember {
                path: path.clone(),
                package: lpm_workspace::read_package_json(&path.join("package.json"))
                    .expect("read member manifest"),
            })
            .collect(),
        skipped_member_symlinks: Vec::new(),
    };
    let fingerprinted = |name: &str, path: &str, dir: &Path| {
        let mut package = locked_directory_package(name, "1.0.0", path);
        package.manifest_fingerprint = Some(
            read_local_manifest_semantics(dir)
                .expect("read manifest semantics")
                .fingerprint,
        );
        package
    };
    let provider_row = fingerprinted("provider", "../provider", &provider);
    let vendored_row = fingerprinted("vendored", "../../vendor/vendored", &vendored);
    let forged_row = fingerprinted("forged", "../../vendor/forged", &forged);
    let rows = [&provider_row, &vendored_row, &forged_row];

    assert!(
        local_source_is_allowed_beside_rows(&vendored_row, &rows, &app, Some(&workspace)),
        "the provider this lockfile installs reaches its vendored dependency"
    );
    assert!(
        !local_source_is_allowed_beside_rows(&forged_row, &rows, &app, Some(&workspace)),
        "a member this lockfile doesn't install vouches for nothing"
    );
    assert!(
        !local_source_is_allowed_beside_rows(
            &vendored_row,
            &[&vendored_row],
            &app,
            Some(&workspace)
        ),
        "without the provider's row nothing reaches the vendored package"
    );
}

fn fast_path_for_a_current_lockfile(lockfile_path: &Path) -> LockfileFastPath {
    current_leaf_lockfile("lodash", "4.17.21", TEST_REGISTRY_SOURCE)
        .write_to_file(lockfile_path)
        .unwrap();
    let deps: HashMap<String, String> = [("lodash".to_string(), "^4.17.0".to_string())].into();
    let client = RegistryClient::new();
    let gate_stats = GateStats::default();
    try_lockfile_fast_path(lockfile_path, &deps, &[], None, &client, &gate_stats, false)
        .expect("the lockfile satisfies the declared dependency")
}

#[test]
fn fast_path_flags_a_leftover_binary_lockfile_for_removal() {
    let dir = tempfile::tempdir().unwrap();
    let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
    std::fs::write(
        dir.path().join(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME),
        b"LPMB leftover",
    )
    .unwrap();

    assert!(fast_path_for_a_current_lockfile(&lockfile_path).obsolete_binary_lockfile);
}

#[test]
fn fast_path_without_a_binary_lockfile_has_nothing_to_remove() {
    let dir = tempfile::tempdir().unwrap();
    let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);

    assert!(!fast_path_for_a_current_lockfile(&lockfile_path).obsolete_binary_lockfile);
}

/// Core contract: when the lockfile stores a tarball
/// URL and the gate accepts it, `try_lockfile_fast_path` MUST
/// populate `InstallPackage.tarball_url = Some(url)`. Without
/// this, every warm install still pays the per-package metadata
/// round-trip — i.e., is a no-op.
#[test]
fn accepted_gate_url_populates_tarball_url() {
    let dir = tempfile::tempdir().unwrap();
    let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);

    let canonical_url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz";
    let mut lf = current_leaf_lockfile("lodash", "4.17.21", TEST_REGISTRY_SOURCE);
    let package = lf.packages.first_mut().unwrap();
    *package = lpm_lockfile::LockedPackage {
        instance_id: package.instance_id,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "lodash".to_string(),
        version: "4.17.21".to_string(),
        source: Some(TEST_REGISTRY_SOURCE.to_string()),
        integrity: Some(VALID_SHA512_SRI.to_string()),
        unpacked_size: None,
        manifest_fingerprint: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        os: Vec::new(),
        cpu: Vec::new(),
        libc: Vec::new(),
        node_engine: None,
        optional: false,
        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: Some(canonical_url.to_string()),
    };
    lf.write_all(&lockfile_path).unwrap();

    let deps: HashMap<String, String> = [("lodash".to_string(), "^4.17.0".to_string())].into();
    let client = RegistryClient::new();
    let gate_stats = GateStats::default();
    let result = try_lockfile_fast_path(
        &lockfile_path,
        &deps,
        &[],
        None,
        &client,
        &gate_stats,
        false,
    )
    .expect("fast path should succeed on valid lockfile");

    assert_eq!(result.packages.len(), 1);
    assert_eq!(
        result.packages[0].tarball_url.as_deref(),
        Some(canonical_url),
        "gate-accepted cached URL must flow into InstallPackage.tarball_url \
         so the fetch pipeline can skip the metadata round-trip"
    );

    use std::sync::atomic::Ordering;
    assert_eq!(gate_stats.origin_mismatch.load(Ordering::Relaxed), 0);
    assert_eq!(gate_stats.shape_mismatch.load(Ordering::Relaxed), 0);
    assert_eq!(gate_stats.scheme_mismatch.load(Ordering::Relaxed), 0);
}

#[test]
fn try_lockfile_fast_path_restores_registry_signature_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
    let signature = lpm_lockfile::LockedRegistrySignature {
        keyid: Some("SHA256:test-key".to_string()),
        sig: Some("base64-signature".to_string()),
    };

    let mut lf = current_leaf_lockfile("signed-pkg", "1.0.0", TEST_REGISTRY_SOURCE);
    let package = lf.packages.first_mut().unwrap();
    *package = lpm_lockfile::LockedPackage {
        instance_id: package.instance_id,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "signed-pkg".to_string(),
        version: "1.0.0".to_string(),
        source: Some(TEST_REGISTRY_SOURCE.to_string()),
        integrity: Some(VALID_SHA512_SRI.to_string()),
        unpacked_size: None,
        manifest_fingerprint: None,
        registry_signatures: vec![signature.clone()],
        registry_published_at: Some("2025-01-01T00:00:00.000Z".to_string()),
        os: Vec::new(),
        cpu: Vec::new(),
        libc: Vec::new(),
        node_engine: None,
        optional: false,
        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    };
    lf.write_all(&lockfile_path).unwrap();

    let deps: HashMap<String, String> = [("signed-pkg".to_string(), "^1.0.0".to_string())].into();
    let client = RegistryClient::new();
    let gate_stats = GateStats::default();
    let result = try_lockfile_fast_path(
        &lockfile_path,
        &deps,
        &[],
        None,
        &client,
        &gate_stats,
        false,
    )
    .expect("fast path should succeed on signed lockfile");

    assert_eq!(result.packages.len(), 1);
    assert_eq!(
        result.packages[0].registry_signatures,
        vec![lpm_registry::RegistrySignature {
            keyid: signature.keyid,
            sig: signature.sig,
        }]
    );
    assert_eq!(
        result.packages[0].registry_published_at.as_deref(),
        Some("2025-01-01T00:00:00.000Z")
    );
}

/// Complement to the acceptance test: gate-REJECTED URLs must
/// downgrade to `None` AND bump the matching mismatch counter.
/// Three sub-cases: RejectedShape, RejectedOrigin, RejectedScheme.
#[test]
fn rejected_gate_urls_downgrade_to_none_with_telemetry() {
    use std::sync::atomic::Ordering;

    let run_gate = |tarball: &str, client: &RegistryClient| {
        let dir = tempfile::tempdir().unwrap();
        let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
        let mut lf = current_leaf_lockfile("victim", "1.0.0", TEST_REGISTRY_SOURCE);
        let package = lf.packages.first_mut().unwrap();
        *package = lpm_lockfile::LockedPackage {
            instance_id: package.instance_id,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "victim".to_string(),
            version: "1.0.0".to_string(),
            source: Some(TEST_REGISTRY_SOURCE.to_string()),
            integrity: Some(VALID_SHA512_SRI.to_string()),
            unpacked_size: None,
            manifest_fingerprint: None,
            registry_signatures: Vec::new(),
            registry_published_at: None,
            os: Vec::new(),
            cpu: Vec::new(),
            libc: Vec::new(),
            node_engine: None,
            optional: false,
            dependencies: vec![],
            alias_dependencies: vec![],
            optional_dependencies: Vec::new(),
            peers: vec![],
            peer_edges: Vec::new(),
            tarball: Some(tarball.to_string()),
        };
        lf.write_all(&lockfile_path).unwrap();

        let deps: HashMap<String, String> = [("victim".to_string(), "^1.0.0".to_string())].into();
        let gate_stats = GateStats::default();
        let result =
            try_lockfile_fast_path(&lockfile_path, &deps, &[], None, client, &gate_stats, false)
                .expect("fast path should succeed even with a gate-rejected URL");
        (result, gate_stats, dir)
    };

    // (1) RejectedShape — `.tgz` suffix + matching origin +
    // HTTPS, but no `/-/` segment. H1 SSRF defense.
    let client = RegistryClient::new();
    let (result, stats, _dir) = run_gate("https://registry.npmjs.org/api/admin/foo.tgz", &client);
    assert_eq!(result.packages[0].tarball_url, None);
    assert_eq!(stats.shape_mismatch.load(Ordering::Relaxed), 1);
    assert_eq!(stats.origin_mismatch.load(Ordering::Relaxed), 0);
    assert_eq!(stats.scheme_mismatch.load(Ordering::Relaxed), 0);

    // (2) RejectedOrigin — canonical shape but origin doesn't
    // match the client's `base_url` / `npm_registry_url`.
    let mirror_client = RegistryClient::new().with_base_url("http://localhost:9999");
    let (result, stats, _dir) = run_gate(
        "https://some-other-mirror.com/foo/-/foo-1.0.0.tgz",
        &mirror_client,
    );
    assert_eq!(result.packages[0].tarball_url, None);
    assert_eq!(stats.origin_mismatch.load(Ordering::Relaxed), 1);
    assert_eq!(stats.shape_mismatch.load(Ordering::Relaxed), 0);

    // (3) RejectedScheme — HTTP (non-localhost) at a matching
    // host is scheme-rejected.
    let (result, stats, _dir) = run_gate(
        "http://registry.npmjs.org/foo/-/foo-1.0.0.tgz",
        &RegistryClient::new(),
    );
    assert_eq!(result.packages[0].tarball_url, None);
    assert_eq!(stats.scheme_mismatch.load(Ordering::Relaxed), 1);
}

fn omit_dev_package(name: &str, source: &str) -> InstallPackage {
    InstallPackage {
        instance_id: None,
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        name: name.to_string(),
        version: "1.0.0".to_string(),
        source: source.to_string(),
        dependencies: Vec::new(),
        aliases: HashMap::new(),
        root_link_names: None,
        is_direct: false,
        is_lpm: false,
        optional_dependencies: None,
        peers: Vec::new(),
        integrity: None,
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: None,
        node_engine: None,
        optional: false,
        tarball_url: None,
        metadata_checked_for_tarball: false,
        manifest_fingerprint: None,
    }
}

#[test]
fn omit_dev_retains_exact_local_peer_provider_instead_of_same_coordinate_registry_row() {
    let local_source = "directory+packages/runtime";
    let mut consumer = omit_dev_package("consumer", "registry+https://registry.npmjs.org");
    consumer.root_link_names = Some(vec!["consumer".to_string()]);
    consumer.is_direct = true;
    let registry = omit_dev_package("runtime", "registry+https://registry.npmjs.org");
    let local = omit_dev_package("runtime", local_source);
    let local_wrapper = local.wrapper_id_for_source().unwrap();
    consumer.peers = vec![lpm_common::PeerEdge {
        local_name: "runtime".to_string(),
        target_name: "runtime".to_string(),
        target_version: "1.0.0".to_string(),
        target_wrapper_id: Some(local_wrapper.clone()),
        optional: false,
    }];
    let mut packages = vec![consumer, registry, local];

    filter_dev_packages(&mut packages, &HashSet::from(["consumer".to_string()]));

    assert_eq!(packages.len(), 2);
    let retained_provider = packages
        .iter()
        .find(|package| package.name == "runtime")
        .expect("local runtime provider must be retained");
    assert_eq!(
        retained_provider.wrapper_id_for_source().as_deref(),
        Some(local_wrapper.as_str())
    );
    assert_eq!(packages[0].peers[0].target_wrapper_id, Some(local_wrapper));
}

#[test]
fn omit_dev_registry_peer_never_falls_back_to_same_coordinate_local_row() {
    let mut consumer = omit_dev_package("consumer", "registry+https://registry.npmjs.org");
    consumer.root_link_names = Some(vec!["consumer".to_string()]);
    consumer.is_direct = true;
    consumer.peers = vec![lpm_common::PeerEdge::registry(
        "runtime", "runtime", "1.0.0",
    )];
    let local = omit_dev_package("runtime", "directory+packages/runtime");
    let registry = omit_dev_package("runtime", "registry+https://registry.npmjs.org");
    let mut packages = vec![consumer, local, registry];

    filter_dev_packages(&mut packages, &HashSet::from(["consumer".to_string()]));

    assert_eq!(packages.len(), 2);
    let retained_provider = packages
        .iter()
        .find(|package| package.name == "runtime")
        .expect("registry runtime provider must be retained");
    assert!(retained_provider.wrapper_id_for_source().is_none());
}

/// Pre-lockfile shape: `tarball = None`. Fast path
/// must produce `InstallPackage.tarball_url = None` with no
/// counters bumped.
#[test]
fn lockfile_package_without_stored_tarball_has_no_install_url() {
    let dir = tempfile::tempdir().unwrap();
    let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);

    let mut lf = current_leaf_lockfile("old-entry", "1.0.0", TEST_REGISTRY_SOURCE);
    let package = lf.packages.first_mut().unwrap();
    *package = lpm_lockfile::LockedPackage {
        instance_id: package.instance_id,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "old-entry".to_string(),
        version: "1.0.0".to_string(),
        source: Some(TEST_REGISTRY_SOURCE.to_string()),
        integrity: Some(VALID_SHA512_SRI.to_string()),
        unpacked_size: None,
        manifest_fingerprint: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        os: Vec::new(),
        cpu: Vec::new(),
        libc: Vec::new(),
        node_engine: None,
        optional: false,
        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    };
    lf.write_all(&lockfile_path).unwrap();

    let deps: HashMap<String, String> = [("old-entry".to_string(), "^1.0.0".to_string())].into();
    let client = RegistryClient::new();
    let gate_stats = GateStats::default();
    let result = try_lockfile_fast_path(
        &lockfile_path,
        &deps,
        &[],
        None,
        &client,
        &gate_stats,
        false,
    )
    .expect("fast path should succeed on pre-existing lockfile");

    assert_eq!(result.packages[0].tarball_url, None);

    use std::sync::atomic::Ordering;
    assert_eq!(gate_stats.origin_mismatch.load(Ordering::Relaxed), 0);
    assert_eq!(gate_stats.shape_mismatch.load(Ordering::Relaxed), 0);
    assert_eq!(gate_stats.scheme_mismatch.load(Ordering::Relaxed), 0);
}

fn select_resolved_package_for_requested_spec<'a>(
    resolved: &'a [ResolvedPackage],
    target: &str,
    requested_spec: &str,
) -> Option<&'a ResolvedPackage> {
    let requested_range = requested_range_for_locked_lookup(requested_spec)
        .and_then(|range| lpm_resolver::NpmRange::parse(&range).ok());
    let mut first_match: Option<&ResolvedPackage> = None;
    let mut first_unscoped: Option<&ResolvedPackage> = None;
    let mut best_satisfying_unscoped: Option<(lpm_resolver::NpmVersion, &ResolvedPackage)> = None;
    let mut best_satisfying: Option<(lpm_resolver::NpmVersion, &ResolvedPackage)> = None;
    let mut best_any_unscoped: Option<(lpm_resolver::NpmVersion, &ResolvedPackage)> = None;
    let mut best_any: Option<(lpm_resolver::NpmVersion, &ResolvedPackage)> = None;

    for candidate in resolved {
        if candidate.package.canonical_name() != target {
            continue;
        }
        if first_match.is_none() {
            first_match = Some(candidate);
        }
        let is_unscoped = candidate.package.context().is_none();
        if is_unscoped && first_unscoped.is_none() {
            first_unscoped = Some(candidate);
        }

        let version = candidate.version.clone();
        let better_any = best_any.as_ref().is_none_or(|(best, _)| version > *best);
        if better_any {
            best_any = Some((version.clone(), candidate));
        }
        if is_unscoped
            && best_any_unscoped
                .as_ref()
                .is_none_or(|(best, _)| version > *best)
        {
            best_any_unscoped = Some((version.clone(), candidate));
        }

        if let Some(range) = requested_range.as_ref()
            && range.satisfies(&version)
        {
            let better_satisfying = best_satisfying
                .as_ref()
                .is_none_or(|(best, _)| version > *best);
            if better_satisfying {
                best_satisfying = Some((version.clone(), candidate));
            }
            if is_unscoped
                && best_satisfying_unscoped
                    .as_ref()
                    .is_none_or(|(best, _)| version > *best)
            {
                best_satisfying_unscoped = Some((version, candidate));
            }
        }
    }

    best_satisfying_unscoped
        .map(|(_, candidate)| candidate)
        .or_else(|| best_satisfying.map(|(_, candidate)| candidate))
        .or_else(|| best_any_unscoped.map(|(_, candidate)| candidate))
        .or(first_unscoped)
        .or_else(|| best_any.map(|(_, candidate)| candidate))
        .or(first_match)
}

#[test]
fn replay_keeps_ambient_peer_non_direct_when_optional_declaration_is_unresolved() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lpm.lock");
    let mut lockfile = current_leaf_lockfile("runtime", "1.0.0", TEST_REGISTRY_SOURCE);
    lockfile.packages[0].integrity = Some(VALID_SHA512_SRI.into());
    lockfile.ambient_peer_installs.push("runtime".into());
    let mut host = current_leaf_lockfile("host", "1.0.0", TEST_REGISTRY_SOURCE);
    host.packages[0].integrity = Some(VALID_SHA512_SRI.into());
    host.packages[0]
        .peer_edges
        .push(lpm_common::PeerEdge::registry(
            "runtime", "runtime", "1.0.0",
        ));
    host.packages[0]
        .peer_targets
        .insert("runtime".into(), lockfile.packages[0].instance_id.unwrap());
    lockfile.root_resolutions.extend(host.root_resolutions);
    lockfile.add_package(host.packages.remove(0));
    lockfile.importers.insert(
        ".".into(),
        lpm_lockfile::ImporterSnapshot {
            dependencies: std::collections::BTreeMap::from([("host".into(), "1.0.0".into())]),
            ..Default::default()
        },
    );
    lockfile.write_all(&path).unwrap();
    let deps = HashMap::from([
        ("host".into(), "1.0.0".into()),
        ("runtime".into(), "^99".into()),
    ]);
    let optional = HashSet::from(["runtime".into()]);
    let client = RegistryClient::new();
    let routes = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let result = try_lockfile_fast_path_with_optional_roots(TryLockfileFastPathInput {
        lockfile_path: &path,
        deps: &deps,
        optional_root_names: &optional,
        catalog_resolutions: CatalogResolutions::default(),
        workspace: None,
        route_table: &routes,
        client: &client,
        gate_stats: &GateStats::default(),
        accept_unsafe_sources: false,
        allow_cold_unverified_empty_tarball: true,
        overrides: None,
        auto_install_peers: true,
        store_context: None,
        linked_member_dirs: &|| std::sync::Arc::new(HashSet::new()),
    })
    .expect("ambient peer graph remains replayable");
    let runtime = result
        .packages
        .iter()
        .find(|package| package.name == "runtime")
        .unwrap();
    assert_eq!(
        runtime.root_link_names.as_deref(),
        Some(&["runtime".to_string()][..])
    );
    assert!(!runtime.is_direct);
}

const PROVEN_SHA1: &str = "sha1-V0yBOM4dK1hh8LRFedut1gxmFbI=";
const OTHER_PROVEN_SHA1: &str = "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn sha512_of(bytes: &[u8]) -> String {
    lpm_common::integrity::Integrity::from_bytes(
        lpm_common::integrity::HashAlgorithm::Sha512,
        bytes,
    )
    .to_string()
}

fn locked_pin(integrity: &str, source: Option<&str>) -> lpm_lockfile::LockedPackage {
    lpm_lockfile::LockedPackage {
        name: "pinned".into(),
        version: "1.0.0".into(),
        source: source.map(str::to_owned),
        integrity: Some(integrity.into()),
        ..Default::default()
    }
}

fn installing(integrity: &str) -> InstallPackage {
    let mut package = fake_pkg("pinned", "1.0.0", true);
    package.source = DEFAULT_REGISTRY_SOURCE.into();
    package.integrity = Some(integrity.into());
    package
}

fn fetched_as(package: &InstallPackage, stored: &str) -> HashMap<String, String> {
    HashMap::from([(install_pkg_key(package), stored.to_owned())])
}

fn locked_integrities(lockfile: &lpm_lockfile::Lockfile) -> Vec<&str> {
    lockfile
        .packages
        .iter()
        .filter_map(|package| package.integrity.as_deref())
        .collect()
}

#[test]
fn a_fetch_proves_the_weaker_pin_its_package_carried() {
    let package = installing(PROVEN_SHA1);
    let stored = sha512_of(b"archive");

    let proven = proven_weaker_pins(
        std::slice::from_ref(&package),
        &fetched_as(&package, &stored),
    );

    assert_eq!(
        proven.get(&install_pkg_key(&package)),
        Some(&ProvenPin {
            pin: PROVEN_SHA1.into(),
            sha512: stored,
        })
    );
}

#[test]
fn a_fetch_proves_nothing_for_a_key_whose_packages_carry_different_pins() {
    let stored = sha512_of(b"archive");
    for sibling in [OTHER_PROVEN_SHA1.to_owned(), sha512_of(b"other archive")] {
        let packages = [installing(PROVEN_SHA1), installing(&sibling)];

        let proven = proven_weaker_pins(&packages, &fetched_as(&packages[0], &stored));

        assert!(proven.is_empty(), "{sibling}: {proven:?}");
    }
}

#[test]
fn a_package_that_was_not_fetched_or_is_pinned_by_sha512_proves_nothing() {
    let weak = installing(PROVEN_SHA1);
    let strong = installing(&sha512_of(b"archive"));

    assert!(proven_weaker_pins(std::slice::from_ref(&weak), &HashMap::new()).is_empty());
    assert!(
        proven_weaker_pins(
            std::slice::from_ref(&strong),
            &fetched_as(&strong, &sha512_of(b"archive"))
        )
        .is_empty()
    );
}

#[test]
fn only_packages_pinned_by_the_proven_integrity_get_the_sha512() {
    let stored = sha512_of(b"archive");
    let other = sha512_of(b"other archive");
    let mut lockfile = lpm_lockfile::Lockfile {
        packages: vec![
            locked_pin(PROVEN_SHA1, Some(DEFAULT_REGISTRY_SOURCE)),
            locked_pin(PROVEN_SHA1, None),
            locked_pin(OTHER_PROVEN_SHA1, Some(DEFAULT_REGISTRY_SOURCE)),
            locked_pin(&other, Some(DEFAULT_REGISTRY_SOURCE)),
            locked_pin(PROVEN_SHA1, Some("registry+https://registry.example.test")),
        ],
        ..Default::default()
    };
    let package = installing(PROVEN_SHA1);
    let proven = proven_weaker_pins(
        std::slice::from_ref(&package),
        &fetched_as(&package, &stored),
    );

    let recorded = record_proven_pins(&mut lockfile, &proven);

    assert_eq!(recorded, 1, "two rows of one package");
    assert_eq!(
        locked_integrities(&lockfile),
        [&stored, &stored, OTHER_PROVEN_SHA1, &other, PROVEN_SHA1]
    );
}

fn signature() -> lpm_registry::RegistrySignature {
    lpm_registry::RegistrySignature {
        keyid: Some("SHA256:key".into()),
        sig: Some("signature".into()),
    }
}

#[test]
fn a_signed_package_keeps_the_integrity_its_signature_covers() {
    let stored = sha512_of(b"archive");
    let mut package = installing(PROVEN_SHA1);
    package.registry_signatures = vec![signature()];
    assert!(
        proven_weaker_pins(
            std::slice::from_ref(&package),
            &fetched_as(&package, &stored)
        )
        .is_empty()
    );

    let mut signed = locked_pin(PROVEN_SHA1, Some(DEFAULT_REGISTRY_SOURCE));
    signed.registry_signatures = vec![lpm_lockfile::LockedRegistrySignature {
        keyid: Some("SHA256:key".into()),
        sig: Some("signature".into()),
    }];
    let mut lockfile = lpm_lockfile::Lockfile {
        packages: vec![signed],
        ..Default::default()
    };
    let unsigned = installing(PROVEN_SHA1);
    let proven = proven_weaker_pins(
        std::slice::from_ref(&unsigned),
        &fetched_as(&unsigned, &stored),
    );

    assert_eq!(record_proven_pins(&mut lockfile, &proven), 0);
    assert_eq!(locked_integrities(&lockfile), [PROVEN_SHA1]);
}

#[test]
fn the_store_is_told_the_pin_of_a_signed_package_too_unless_packages_disagree_on_it() {
    let stored = sha512_of(b"archive");
    let mut signed = installing(PROVEN_SHA1);
    signed.registry_signatures = vec![signature()];
    let fetched = fetched_as(&signed, &stored);

    let checked = checked_weaker_pins(std::slice::from_ref(&signed), &fetched);
    assert_eq!(
        checked.get(&install_pkg_key(&signed)),
        Some(&ProvenPin {
            pin: PROVEN_SHA1.to_owned(),
            sha512: stored,
        })
    );

    let other = installing("sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    assert!(checked_weaker_pins(&[signed, other], &fetched).is_empty());
}

#[test]
fn only_a_served_url_other_than_the_locked_one_is_written_back() {
    let locked = |name: &str, tarball: Option<&str>| lpm_lockfile::LockedPackage {
        name: name.into(),
        version: "1.0.0".into(),
        source: Some(DEFAULT_REGISTRY_SOURCE.into()),
        tarball: tarball.map(str::to_owned),
        ..Default::default()
    };
    let rows = [
        locked("same", Some("https://registry.example.test/same.tgz")),
        locked("moved", Some("https://registry.example.test/old.tgz")),
        locked("unnamed", None),
        locked(
            "not-fetched",
            Some("https://registry.example.test/kept.tgz"),
        ),
    ];
    let key = |name: &str| format!("{name}\0{}\0{DEFAULT_REGISTRY_SOURCE}", "1.0.0");
    let served = HashMap::from([
        (
            key("same"),
            "https://registry.example.test/same.tgz".to_string(),
        ),
        (
            key("moved"),
            "https://registry.example.test/new.tgz".to_string(),
        ),
        (
            key("unnamed"),
            "https://registry.example.test/unnamed.tgz".to_string(),
        ),
    ]);

    let mut refreshed: Vec<_> = urls_other_than_locked(rows.iter(), &served)
        .into_keys()
        .collect();
    refreshed.sort();

    assert_eq!(refreshed, [key("moved"), key("unnamed")]);
}

#[test]
fn a_served_url_with_a_query_drops_the_locked_url_and_locks_none() {
    let locked = |name: &str, tarball: Option<&str>| lpm_lockfile::LockedPackage {
        name: name.into(),
        version: "1.0.0".into(),
        source: Some(DEFAULT_REGISTRY_SOURCE.into()),
        tarball: tarball.map(str::to_owned),
        ..Default::default()
    };
    let rows = [
        locked("was-plain", Some("https://registry.example.test/a/-/a.tgz")),
        locked("never-locked", None),
    ];
    let key = |name: &str| format!("{name}\0{}\0{DEFAULT_REGISTRY_SOURCE}", "1.0.0");
    let served = HashMap::from([
        (
            key("was-plain"),
            "https://cdn.example.test/a.tgz?sig=value".to_string(),
        ),
        (
            key("never-locked"),
            "https://cdn.example.test/b.tgz?sig=value".to_string(),
        ),
    ]);

    let changes = urls_other_than_locked(rows.iter(), &served);

    assert_eq!(changes, HashMap::from([(key("was-plain"), None)]));
}

#[test]
fn a_package_that_records_no_tarball_url_is_never_reported_as_refreshed() {
    let source =
        "git+https://git.example.test/owner/repo.git#0123456789abcdef0123456789abcdef01234567";
    let row = lpm_lockfile::LockedPackage {
        name: "from-git".into(),
        version: "1.0.0".into(),
        source: Some(source.into()),
        ..Default::default()
    };
    assert!(matches!(
        row.source_kind(),
        Some(Ok(lpm_lockfile::Source::Git { .. }))
    ));
    let served = HashMap::from([(
        format!("from-git\0{}\0{source}", "1.0.0"),
        "https://git.example.test/owner/repo/archive/0123456.tar.gz".to_string(),
    )]);

    assert!(urls_other_than_locked(std::iter::once(&row), &served).is_empty());
}

#[test]
fn registry_base_urls_match_fast_path_accepts_equal_origins_and_rejects_malformed_urls() {
    assert!(registry_base_urls_match(
        "https://registry.npmjs.org",
        "https://registry.npmjs.org"
    ));
    assert!(registry_base_urls_match(
        "https://registry.npmjs.org/",
        "https://registry.npmjs.org"
    ));
    assert!(registry_base_urls_match(
        "http://127.0.0.1:4873/npm",
        "http://127.0.0.1:4873/npm"
    ));
    assert!(!registry_base_urls_match(
        "https://registry.npmjs.org",
        "https://registry.example.test"
    ));
    assert!(!registry_base_urls_match("not a url", "not a url"));
    assert!(!registry_base_urls_match("https://", "https://"));
    assert!(!registry_base_urls_match(
        "https://host:65536",
        "https://host:65536"
    ));
    assert!(!registry_base_urls_match(
        "https://host:abc",
        "https://host:abc"
    ));
}

#[test]
fn platform_filter_prunes_unreachable_transitive_optional_before_engine_overlap() {
    let registry_source = "registry+https://registry.npmjs.org";
    let mut root = filter_fixture_package("app-dep", registry_source, Some("app-dep"), false);
    root.dependencies
        .push(("wrong-os-opt".to_string(), "1.0.0".to_string()));
    let mut wrong_os = filter_fixture_package("wrong-os-opt", registry_source, None, true);
    wrong_os.platform = Some(lpm_resolver::PlatformMeta {
        os: vec!["__lpm_no_such_os__".to_string()],
        cpu: Vec::new(),
        libc: Vec::new(),
    });
    wrong_os
        .dependencies
        .push(("dead-runtime".to_string(), "1.0.0".to_string()));
    let dead_runtime = filter_fixture_package("dead-runtime", registry_source, None, false);

    let mut packages = vec![root, wrong_os, dead_runtime];
    assert_eq!(filter_platform_packages(&mut packages).unwrap(), 1);
    let remaining: Vec<&str> = packages.iter().map(|pkg| pkg.name.as_str()).collect();
    assert_eq!(remaining, vec!["app-dep"]);
}

#[test]
fn local_source_replay_validates_transitive_file_chain_and_tracks_verified_local_archives() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let leaf_dir = root.join("local-leaf");
    let mid_dir = root.join("local-mid");
    std::fs::create_dir_all(&leaf_dir).unwrap();
    std::fs::create_dir_all(&mid_dir).unwrap();
    std::fs::write(
        leaf_dir.join("package.json"),
        r#"{"name":"local-leaf","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        mid_dir.join("package.json"),
        r#"{"name":"local-mid","version":"1.0.0","dependencies":{"local-leaf":"file:../local-leaf"}}"#,
    )
    .unwrap();
    let archive_path = root.join("vendor.tgz");
    let archive_bytes = b"synthetic-local-archive-bytes";
    std::fs::write(&archive_path, archive_bytes).unwrap();
    let archive_sri = Integrity::from_bytes(HashAlgorithm::Sha256, archive_bytes).to_string();

    let mid_sem = read_local_manifest_semantics(&mid_dir).unwrap();
    let leaf_sem = read_local_manifest_semantics(&leaf_dir).unwrap();

    let mid_id = lpm_common::PackageInstanceId::derive(
        "local-mid",
        "1.0.0",
        "directory+./local-mid",
        "test",
    );
    let leaf_id = lpm_common::PackageInstanceId::derive(
        "local-leaf",
        "1.0.0",
        "directory+./local-leaf",
        "test",
    );
    let archive_id = lpm_common::PackageInstanceId::derive(
        "vendor-pkg",
        "1.0.0",
        "tarball+file:./vendor.tgz",
        "test",
    );

    let leaf_source_id = lpm_lockfile::Source::parse("directory+./local-leaf")
        .unwrap()
        .source_id();

    let mut lockfile = lpm_lockfile::Lockfile::new();
    lockfile.set_packages(vec![
        lpm_lockfile::LockedPackage {
            instance_id: Some(mid_id),
            name: "local-mid".to_string(),
            version: "1.0.0".to_string(),
            source: Some("directory+./local-mid".to_string()),
            dependencies: vec![format!("local-leaf@{leaf_source_id}")],
            dependency_targets: std::collections::BTreeMap::from([(
                "local-leaf".to_string(),
                leaf_id,
            )]),
            manifest_fingerprint: Some(mid_sem.fingerprint),
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            instance_id: Some(leaf_id),
            name: "local-leaf".to_string(),
            version: "1.0.0".to_string(),
            source: Some("directory+./local-leaf".to_string()),
            manifest_fingerprint: Some(leaf_sem.fingerprint),
            ..Default::default()
        },
        lpm_lockfile::LockedPackage {
            instance_id: Some(archive_id),
            name: "vendor-pkg".to_string(),
            version: "1.0.0".to_string(),
            source: Some("tarball+file:./vendor.tgz".to_string()),
            integrity: Some(archive_sri),
            ..Default::default()
        },
    ]);
    lockfile.root_resolutions.insert(
        "local-mid".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(mid_id),
            package: "local-mid".to_string(),
            version: "1.0.0".to_string(),
            source: Some("directory+./local-mid".to_string()),
        },
    );
    lockfile.root_resolutions.insert(
        "vendor-pkg".to_string(),
        lpm_lockfile::LockedRootResolution {
            instance_id: Some(archive_id),
            package: "vendor-pkg".to_string(),
            version: "1.0.0".to_string(),
            source: Some("tarball+file:./vendor.tgz".to_string()),
        },
    );
    let lockfile_path = root.join(lpm_lockfile::LOCKFILE_NAME);
    lockfile.write_to_file(&lockfile_path).unwrap();

    let deps = HashMap::from([
        ("local-mid".to_string(), "file:./local-mid".to_string()),
        ("vendor-pkg".to_string(), "file:./vendor.tgz".to_string()),
    ]);
    let client = RegistryClient::new();
    let gate_stats = GateStats::default();
    let fast_path = try_lockfile_fast_path(
        &lockfile_path,
        &deps,
        &[],
        None,
        &client,
        &gate_stats,
        false,
    )
    .expect("valid local chain + archive must hit lockfile fast path");
    let canonical_archive = archive_path.canonicalize().unwrap();
    assert!(
        fast_path
            .verified_local_archives
            .contains_key(&canonical_archive),
        "fast path must record verified local archive stamp for fetch reuse"
    );

    // Tamper the local archive and confirm lockfile fast path rejects replay.
    std::fs::write(&archive_path, b"tampered-local-archive-bytes").unwrap();
    assert!(
        try_lockfile_fast_path(
            &lockfile_path,
            &deps,
            &[],
            None,
            &client,
            &gate_stats,
            false,
        )
        .is_none(),
        "tampered local archive must invalidate lockfile replay"
    );
}

#[test]
fn filter_dependency_engine_packages_preserves_order_and_prunes_unreachable_in_place() {
    let bin_dir = tempfile::tempdir().unwrap();
    let policy = crate::engine_check::DependencyEnginePolicy::for_test_recorded_node(
        bin_dir.path(),
        "20.0.0",
    );

    let make_pkg = |name: &str, is_direct: bool, optional: bool, node_engine: Option<&str>| {
        let mut pkg = installing(PROVEN_SHA1);
        pkg.name = name.to_string();
        pkg.is_direct = is_direct;
        pkg.optional = optional;
        pkg.node_engine = node_engine.map(str::to_owned);
        pkg
    };

    let mut dropped_opt = make_pkg("opt-needs-22", true, true, Some(">=22.0.0"));
    dropped_opt
        .dependencies
        .push(("opt-child".to_string(), "1.0.0".to_string()));
    let mut kept_direct = make_pkg("kept-a", true, false, Some(">=18.0.0"));
    kept_direct
        .dependencies
        .push(("kept-child".to_string(), "1.0.0".to_string()));
    let kept_child = make_pkg("kept-child", false, false, None);
    let opt_child = make_pkg("opt-child", false, false, None);
    let dropped_opt_2 = make_pkg("opt-needs-24", true, true, Some(">=24.0.0"));
    let kept_b = make_pkg("kept-b", true, false, None);

    let mut packages = vec![
        dropped_opt,
        kept_direct,
        opt_child,
        dropped_opt_2,
        kept_child,
        kept_b,
    ];
    let skipped =
        filter_dependency_engine_packages_for_install(&mut packages, &policy, &[]).unwrap();
    assert_eq!(skipped, 2);
    let names: Vec<&str> = packages.iter().map(|pkg| pkg.name.as_str()).collect();
    assert_eq!(names, vec!["kept-a", "kept-child", "kept-b"]);
}

/// `skip_fixture` with every package recording its optional slots, `optional`
/// marking packages only optional paths reach, and `optional_slots` naming a
/// package's optional dependency slots.
fn recorded_fixture(
    names: &[&str],
    roots: &[&str],
    optional: &[&str],
    edges: &[(&str, &str, &str)],
    optional_slots: &[(&str, &str)],
) -> Vec<InstallPackage> {
    let mut packages = skip_fixture(names, roots, &[], edges);
    for package in &mut packages {
        package.optional = optional.contains(&package.name.as_str());
        let mut slots: Vec<String> = optional_slots
            .iter()
            .filter(|(from, _)| *from == package.name)
            .map(|(_, slot)| (*slot).to_string())
            .collect();
        slots.sort_unstable();
        package.optional_dependencies = Some(slots);
    }
    packages
}

fn omit(
    packages: &mut Vec<InstallPackage>,
    dev: bool,
    optional: bool,
    production: &[&str],
    optional_roots: &[&str],
) {
    let production: HashSet<String> = production.iter().map(|name| name.to_string()).collect();
    let optional_roots: HashSet<String> =
        optional_roots.iter().map(|name| name.to_string()).collect();
    filter_omitted_packages(
        packages,
        InstallOmitPolicy { dev, optional },
        OmittedRoots {
            production: &production,
            optional: &optional_roots,
        },
        &[],
    );
}

#[test]
fn omitting_dev_alone_leaves_a_dev_root_production_reaches_direct() {
    let mut packages = recorded_fixture(
        &["zz-a", "zz-b"],
        &["zz-a", "zz-b"],
        &[],
        &[("zz-a", "zz-b", "dep")],
        &[],
    );

    omit(&mut packages, true, false, &["zz-a"], &[]);

    let zz_b = packages
        .iter()
        .find(|package| package.name == "zz-b")
        .expect("production needs zz-b");
    assert!(
        zz_b.is_direct,
        "the linker keeps it at the root, as npm does"
    );
}

#[test]
fn omitting_dev_and_optional_drops_what_only_dev_and_optional_paths_reach() {
    for (case, names, roots, optional, edges, slots, production, optional_roots, kept) in [
        (
            "a root optional dependency's required peer",
            &["prod", "opt-consumer", "dev-host"][..],
            &["prod", "opt-consumer", "dev-host"][..],
            &["opt-consumer"][..],
            &[("opt-consumer", "dev-host", "peer")][..],
            &[][..],
            &["prod", "opt-consumer"][..],
            &["opt-consumer"][..],
            &["prod"][..],
        ),
        (
            "an optional slot's required peer",
            &["prod-a", "opt-consumer", "dev-host"],
            &["prod-a", "dev-host"],
            &["opt-consumer"],
            &[
                ("prod-a", "opt-consumer", "dep"),
                ("opt-consumer", "dev-host", "peer"),
            ],
            &[("prod-a", "opt-consumer")],
            &["prod-a"],
            &[],
            &["prod-a"],
        ),
        (
            "an optional peer's required peer",
            &["prod-peer", "dev-mid", "dev-host"],
            &["prod-peer", "dev-mid", "dev-host"],
            &[],
            &[
                ("prod-peer", "dev-mid", "optional-peer"),
                ("dev-mid", "dev-host", "peer"),
            ],
            &[],
            &["prod-peer"],
            &[],
            &["prod-peer"],
        ),
        (
            "a production package's required peer",
            &["prod", "dev-host"],
            &["prod", "dev-host"],
            &[],
            &[("prod", "dev-host", "peer")],
            &[],
            &["prod"],
            &[],
            &["prod", "dev-host"],
        ),
    ] {
        let mut packages = recorded_fixture(names, roots, optional, edges, slots);

        omit(&mut packages, true, true, production, optional_roots);

        assert_eq!(names_of(&packages), kept, "{case}");
    }
}

#[test]
fn omitting_dev_and_optional_keeps_a_dev_root_production_requires_linked() {
    let mut packages = recorded_fixture(
        &["zz-a", "zz-b"],
        &["zz-a", "zz-b"],
        &[],
        &[("zz-a", "zz-b", "dep")],
        &[],
    );

    omit(&mut packages, true, true, &["zz-a"], &[]);

    let zz_b = packages
        .iter()
        .find(|package| package.name == "zz-b")
        .expect("production requires zz-b");
    assert!(
        zz_b.is_direct && zz_b.root_link_names.as_deref() == Some(&["zz-b".to_string()][..]),
        "npm keeps the dev declaration's link to what production requires: {:?}",
        zz_b.root_link_names
    );
}

#[test]
fn omitting_dev_and_optional_keeps_a_peer_name_only_on_the_peers_own_provider() {
    let mut packages = recorded_fixture(
        &["prod", "inner", "opt", "b-dev", "b-nested"],
        &["prod", "b-dev"],
        &["opt"],
        &[
            ("prod", "inner", "dep"),
            ("prod", "opt", "dep"),
            ("prod", "b-nested", "dep"),
            ("opt", "b-dev", "dep"),
            ("inner", "b-nested", "peer"),
        ],
        &[("prod", "opt")],
    );
    for package in &mut packages {
        if package.name == "b-dev" {
            package.root_link_names = Some(vec!["b".to_string()]);
        }
        if package.name == "inner" {
            package.peers[0].local_name = "b".to_string();
            let target = package.peer_targets.remove("b-nested").unwrap();
            package.peer_targets.insert("b".to_string(), target);
        }
    }

    omit(&mut packages, true, true, &["prod"], &[]);

    assert_eq!(
        names_of(&packages),
        ["prod", "inner", "b-nested"],
        "the dev root only an optional path reaches goes, though a required peer shares its name"
    );
}

#[test]
fn omitting_optional_keeps_a_required_packages_optional_dependencies_out_behind_a_promoted_one() {
    for peer_edge in [false, true] {
        let mut packages = recorded_fixture(
            &[
                "consumer",
                "shared-host",
                "opt-host",
                "req-child",
                "opt-child",
            ],
            &["consumer", "shared-host", "opt-host"],
            &["opt-host", "opt-child"],
            &[
                ("consumer", "opt-host", "peer"),
                (
                    "opt-host",
                    "shared-host",
                    if peer_edge { "peer" } else { "dep" },
                ),
                ("shared-host", "req-child", "dep"),
                ("shared-host", "opt-child", "dep"),
            ],
            &[],
        );
        for package in &mut packages {
            package.optional_dependencies = None;
        }

        omit(&mut packages, false, true, &[], &["opt-host"]);

        assert_eq!(
            names_of(&packages),
            ["consumer", "shared-host", "opt-host", "req-child"],
            "peer edge {peer_edge}: shared-host isn't optional, so its own flags hold"
        );
    }
}

#[test]
fn omitting_dev_and_optional_keeps_the_dev_root_an_automatic_peers_required_peer_names() {
    let mut packages = recorded_fixture(
        &["prod", "ambient", "dev-host"],
        &["prod", "dev-host"],
        &["ambient"],
        &[("prod", "ambient", "dep"), ("ambient", "dev-host", "peer")],
        &[],
    );
    for package in &mut packages {
        package.optional_dependencies = None;
        if package.name == "ambient" {
            package.root_link_names = Some(vec!["ambient".to_string()]);
        }
    }
    let production = HashSet::from(["prod".to_string()]);

    filter_omitted_packages(
        &mut packages,
        InstallOmitPolicy {
            dev: true,
            optional: true,
        },
        OmittedRoots {
            production: &production,
            optional: &HashSet::new(),
        },
        &["ambient".to_string()],
    );

    let dev_host = packages
        .iter()
        .find(|package| package.name == "dev-host")
        .expect("the automatic peer requires dev-host");
    assert_eq!(
        dev_host.root_link_names.as_deref(),
        Some(&["dev-host".to_string()][..]),
        "both filters see the automatic peer as required"
    );
}

#[test]
fn a_left_out_optional_dependency_leaves_its_slot_with_its_edge() {
    let mut packages = recorded_fixture(
        &["host", "req-child", "opt-child"],
        &["host"],
        &["opt-child"],
        &[("host", "req-child", "dep"), ("host", "opt-child", "dep")],
        &[("host", "opt-child")],
    );

    omit(&mut packages, false, true, &["host"], &[]);

    let host = &packages[0];
    assert_eq!(
        (
            names_of(&packages),
            host.dependencies.as_slice(),
            host.optional_dependencies.as_deref(),
            host.dependency_targets.contains_key("opt-child"),
        ),
        (
            vec!["host", "req-child"],
            &[("req-child".to_string(), "1.0.0".to_string())][..],
            Some(&[][..]),
            false,
        ),
    );
}

#[test]
fn a_recorded_package_keeps_every_dependency_of_an_older_optional_row_a_required_slot_reaches() {
    let mut packages = recorded_fixture(
        &["consumer", "host", "child", "grandchild"],
        &["consumer", "host"],
        &["host", "child", "grandchild"],
        &[
            ("consumer", "host", "peer"),
            ("host", "child", "dep"),
            ("child", "grandchild", "dep"),
        ],
        &[],
    );
    for package in &mut packages {
        if matches!(package.name.as_str(), "child" | "grandchild") {
            package.optional_dependencies = None;
        }
    }

    omit(&mut packages, false, true, &[], &["host"]);

    assert_eq!(
        names_of(&packages),
        ["consumer", "host", "child", "grandchild"],
        "the older child's flags can't tell its edges apart, so it keeps them all"
    );
}

#[test]
fn a_fresh_resolution_keeping_an_older_row_with_edges_stays_at_schema_14() {
    let row = |edge: Option<&str>, recorded: bool| {
        let edges: Vec<(&str, &str, &str)> = edge
            .map(|kind| ("row", "target", kind))
            .into_iter()
            .collect();
        let mut packages = recorded_fixture(&["row", "target"], &["row"], &[], &edges, &[]);
        packages[0].optional_dependencies = recorded.then(Vec::new);
        keeps_a_row_without_recorded_optional_edges(&packages[..1])
    };

    assert!(row(Some("dep"), false), "an older row with dependencies");
    assert!(row(Some("peer"), false), "an older row with only peers");
    assert!(!row(None, false), "an older row without edges says nothing");
    assert!(!row(Some("dep"), true), "a row that records its slots");
}

#[test]
fn an_edgeless_row_without_recorded_slots_leaves_the_rest_of_the_graph_precise() {
    let source = "registry+https://registry.npmjs.org";
    let mut packages = promoted_host_with_children(true);
    let leaf_id = lpm_common::PackageInstanceId::derive("leaf", "1.0.0", source, "root/leaf");
    packages[0]
        .dependencies
        .push(("leaf".to_string(), "1.0.0".to_string()));
    packages[0]
        .dependency_targets
        .insert("leaf".to_string(), leaf_id);
    let mut leaf = filter_fixture_package("leaf", source, None, false);
    leaf.instance_id = Some(leaf_id);
    packages.push(leaf);

    filter_optional_packages_for_install(&mut packages, &HashSet::from(["host".to_string()]), &[]);

    assert_eq!(
        names_of(&packages),
        ["consumer", "host", "child", "leaf"],
        "an older row for a package with no dependencies changes nothing"
    );
}

fn member_folder(root: &Path, name: &str, manifest: &str) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("package.json"), manifest).unwrap();
    dir.canonicalize().unwrap()
}

fn member_row(name: &str, path: &str, fingerprint: &str) -> lpm_lockfile::LockedPackage {
    lpm_lockfile::LockedPackage {
        name: name.to_string(),
        version: "1.0.0".to_string(),
        source: Some(format!("directory+{path}")),
        manifest_fingerprint: Some(fingerprint.to_string()),
        ..Default::default()
    }
}

fn expected_copies(direct: &[(&PathBuf, &str)]) -> ExpectedMemberCopies {
    let mut folders = super::super::workspace::CopiedMemberFolders::default();
    for (folder, _) in direct {
        folders.all.insert((*folder).clone());
        folders.sources.push((*folder).clone());
    }
    ExpectedMemberCopies {
        folders: Arc::new(folders),
        direct: direct
            .iter()
            .map(|(folder, name)| ((*folder).clone(), (*name).to_string()))
            .collect(),
    }
}

#[test]
fn a_copied_members_row_with_the_full_manifest_fingerprint_records_its_copy() {
    let root = tempfile::tempdir().unwrap();
    let lib = member_folder(root.path(), "lib", r#"{"name":"lib","version":"1.0.0"}"#);
    let full = read_local_manifest_semantics(&lib).unwrap().fingerprint;
    let row = member_row("lib", "lib", &full);
    let copies = expected_copies(&[(&lib, "lib")]);
    assert!(copies.check(&[&row], root.path()).is_empty());
}

#[test]
fn a_copied_members_row_with_the_linked_fingerprint_records_a_link() {
    let root = tempfile::tempdir().unwrap();
    let lib = member_folder(root.path(), "lib", r#"{"name":"lib","version":"1.0.0"}"#);
    let linked = read_local_manifest_semantics(&lib)
        .unwrap()
        .linked_fingerprint;
    let row = member_row("lib", "lib", &linked);
    let copies = expected_copies(&[(&lib, "lib")]);
    let issues = copies.check(&[&row], root.path());
    assert_eq!(issues.as_links, ["lib"]);
    assert!(issues.drifted.is_empty());
}

#[test]
fn a_copied_member_the_lockfile_has_no_row_for_is_recorded_as_a_link() {
    let root = tempfile::tempdir().unwrap();
    let lib = member_folder(root.path(), "lib", r#"{"name":"lib","version":"1.0.0"}"#);
    let copies = expected_copies(&[(&lib, "lib")]);
    assert_eq!(copies.check(&[], root.path()).as_links, ["lib"]);
}

#[test]
fn a_copied_members_row_whose_manifest_changed_is_a_drifted_copy_not_a_link() {
    let root = tempfile::tempdir().unwrap();
    let lib = member_folder(root.path(), "lib", r#"{"name":"lib","version":"1.0.0"}"#);
    let row = member_row("lib", "lib", "sha256-recorded-before-an-edit");
    let copies = expected_copies(&[(&lib, "lib")]);
    let issues = copies.check(&[&row], root.path());
    assert!(issues.as_links.is_empty());
    assert_eq!(issues.drifted, ["lib"]);
}

#[test]
fn a_copied_members_row_records_a_link_by_its_identity_whatever_its_dependencies() {
    let root = tempfile::tempdir().unwrap();
    let lib = member_folder(
        root.path(),
        "lib",
        r#"{"name":"lib","version":"1.0.0","dependencies":{"dep":"file:./dep.tgz"}}"#,
    );
    let linked = read_linked_manifest_semantics(&lib, "lib")
        .unwrap()
        .unwrap()
        .fingerprint;
    let copies = expected_copies(&[(&lib, "lib")]);

    let as_link = copies.check(&[&member_row("lib", "lib", &linked)], root.path());
    assert_eq!(as_link.as_links, ["lib"]);

    let as_copy = copies.check(
        &[&member_row("lib", "lib", "sha256-recorded-as-a-copy")],
        root.path(),
    );
    assert!(
        as_copy.as_links.is_empty(),
        "a row recording a copy is no link: {as_copy:?}"
    );
}

#[test]
fn rows_of_members_an_install_links_are_not_checked_as_copies() {
    let root = tempfile::tempdir().unwrap();
    let lib = member_folder(root.path(), "lib", r#"{"name":"lib","version":"1.0.0"}"#);
    let linked = read_local_manifest_semantics(&lib)
        .unwrap()
        .linked_fingerprint;
    let row = member_row("lib", "lib", &linked);
    assert!(
        ExpectedMemberCopies::default()
            .check(&[&row], root.path())
            .is_empty()
    );
}

fn locked_link_package(
    name: &str,
    version: &str,
    path: &str,
    fingerprint: Option<String>,
) -> lpm_lockfile::LockedPackage {
    let mut package = locked_directory_package(name, version, path);
    package.source = Some(format!("link+{path}"));
    package.manifest_fingerprint = fingerprint;
    package
}

#[test]
fn replay_accepts_a_link_row_by_its_linked_identity_and_a_folder_that_does_not_exist_yet() {
    let directory = tempfile::tempdir().expect("create project");
    let tool = directory.path().join("vendor/tool");
    std::fs::create_dir_all(&tool).expect("create tool");
    std::fs::write(
        tool.join("package.json"),
        r#"{ "name": "tool", "version": "1.0.0", "dependencies": { "dep": "^1.0.0" } }"#,
    )
    .expect("write tool manifest");
    let linked = read_linked_manifest_semantics(&tool, "tool")
        .unwrap()
        .unwrap();
    let full = read_local_manifest_semantics(&tool).unwrap();
    let deps = HashMap::from([
        ("tool".to_string(), "link:./vendor/tool".to_string()),
        ("later".to_string(), "link:./vendor/later".to_string()),
    ]);
    let allowed = |package: &lpm_lockfile::LockedPackage| {
        online_local_source_is_allowed(package, directory.path(), &deps, None)
    };

    assert!(allowed(&locked_link_package(
        "tool",
        "1.0.0",
        "vendor/tool",
        Some(linked.fingerprint.clone())
    )));
    assert!(
        allowed(&locked_link_package(
            "tool",
            "1.0.0",
            "vendor/tool",
            Some(full.fingerprint)
        )),
        "an older CLI's row is replayed, and the install reports it as a copy"
    );
    assert!(!allowed(&locked_link_package(
        "tool",
        "2.0.0",
        "vendor/tool",
        Some(linked.fingerprint.clone())
    )));
    assert!(
        !allowed(&locked_link_package(
            "tool",
            "1.0.0",
            "vendor/elsewhere",
            Some(linked.fingerprint)
        )),
        "a link the project doesn't declare is no row of its"
    );
    assert!(
        allowed(&locked_link_package(
            "later",
            UNNAMED_LINK_VERSION,
            "vendor/later",
            Some(unnamed_link_fingerprint())
        )),
        "a declared folder that doesn't exist yet is linked as it is"
    );
}

fn link_install_package_for(path: &str, fingerprint: Option<String>) -> InstallPackage {
    let mut package = fake_pkg("tool", "1.0.0", true);
    package.source = format!("link+{path}");
    package.root_link_names = Some(vec!["tool".to_string()]);
    package.manifest_fingerprint = fingerprint;
    package
}

#[test]
fn a_link_row_is_left_bare_and_an_older_clis_copy_of_it_is_reported() {
    let directory = tempfile::tempdir().expect("create project");
    let tool = directory.path().join("tool");
    std::fs::create_dir_all(&tool).expect("create tool");
    std::fs::write(
        tool.join("package.json"),
        r#"{ "name": "tool", "version": "1.0.0", "dependencies": { "dep": "^1.0.0" } }"#,
    )
    .expect("write tool manifest");
    let linked = read_linked_manifest_semantics(&tool, "tool")
        .unwrap()
        .unwrap();
    let full = read_local_manifest_semantics(&tool).unwrap();
    let no_members = HashSet::new();

    let mut current = vec![link_install_package_for(
        "tool",
        Some(linked.fingerprint.clone()),
    )];
    let copies = leave_linked_members_bare(
        &mut current,
        directory.path(),
        &no_members,
        &mut LinkedManifestCache::default(),
        &HashSet::new(),
    );
    assert!(copies.is_empty(), "{copies:?}");

    let mut dep = fake_pkg("dep", "1.0.0", false);
    dep.instance_id = Some(lpm_common::PackageInstanceId::derive(
        "dep",
        "1.0.0",
        "registry+https://registry.npmjs.org",
        "root/dep",
    ));
    let mut with_edges = link_install_package_for("tool", Some(full.fingerprint.clone()));
    with_edges.dependencies = vec![("dep".to_string(), "1.0.0".to_string())];
    with_edges
        .dependency_targets
        .insert("dep".to_string(), dep.instance_id.unwrap());
    let mut older = vec![with_edges, dep];
    let copies = leave_linked_members_bare(
        &mut older,
        directory.path(),
        &no_members,
        &mut LinkedManifestCache::default(),
        &HashSet::new(),
    );
    assert_eq!(copies.links, ["tool"]);
    assert_eq!(
        copies.links_with_dependencies,
        [("tool".to_string(), tool.canonicalize().unwrap())],
        "the row held the folder's dependencies"
    );
    assert!(copies.members.is_empty());
    assert_eq!(
        older.len(),
        1,
        "what only the copy's edges reached is dropped"
    );
    assert!(older[0].dependencies.is_empty() && older[0].dependency_targets.is_empty());
    assert_eq!(
        older[0].manifest_fingerprint.as_deref(),
        Some(linked.fingerprint.as_str())
    );

    let mut full_without_edges = vec![link_install_package_for("tool", Some(full.fingerprint))];
    let copies = leave_linked_members_bare(
        &mut full_without_edges,
        directory.path(),
        &no_members,
        &mut LinkedManifestCache::default(),
        &HashSet::new(),
    );
    assert_eq!(
        copies.links,
        ["tool"],
        "a row recording the folder's dependencies is a copy's, edges or not"
    );
    assert!(copies.links_with_dependencies.is_empty());
}

#[test]
fn replay_rejects_local_folders_reachable_only_through_a_link_or_of_the_other_kind() {
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("tool");
    let secret = dir.path().join("secret");
    std::fs::create_dir_all(&tool).unwrap();
    std::fs::create_dir_all(&secret).unwrap();
    std::fs::write(
        tool.join("package.json"),
        r#"{"name":"tool","version":"1.0.0","dependencies":{"secret":"file:../secret"}}"#,
    )
    .unwrap();
    std::fs::write(
        secret.join("package.json"),
        r#"{"name":"secret","version":"1.0.0"}"#,
    )
    .unwrap();
    let deps = HashMap::from([("tool".to_string(), "link:./tool".to_string())]);
    let mut secret_row = locked_directory_package("secret", "1.0.0", "secret");
    secret_row.manifest_fingerprint =
        Some(read_local_manifest_semantics(&secret).unwrap().fingerprint);
    let mut tool_as_copy = locked_directory_package("tool", "1.0.0", "tool");
    tool_as_copy.manifest_fingerprint =
        Some(read_local_manifest_semantics(&tool).unwrap().fingerprint);

    assert!(
        !online_local_source_is_allowed(&secret_row, dir.path(), &deps, None),
        "a link folder's own dependencies authorize no row"
    );
    assert!(
        !online_local_source_is_allowed(&tool_as_copy, dir.path(), &deps, None),
        "a declared link authorizes no copy of its folder"
    );
    let copy_deps = HashMap::from([("tool".to_string(), "file:./tool".to_string())]);
    let linked = read_linked_manifest_semantics(&tool, "tool")
        .unwrap()
        .unwrap();
    assert!(
        !online_local_source_is_allowed(
            &locked_link_package("tool", "1.0.0", "tool", Some(linked.fingerprint)),
            dir.path(),
            &copy_deps,
            None
        ),
        "a declared copy authorizes no link to its folder"
    );
}

#[test]
fn replay_requires_the_unnamed_fingerprint_of_a_link_folder_without_a_manifest() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("vendor/tool")).unwrap();
    let deps = HashMap::from([("tool".to_string(), "link:./vendor/tool".to_string())]);
    let allowed = |package: &lpm_lockfile::LockedPackage| {
        online_local_source_is_allowed(package, dir.path(), &deps, None)
    };

    assert!(allowed(&locked_link_package(
        "tool",
        UNNAMED_LINK_VERSION,
        "vendor/tool",
        Some(unnamed_link_fingerprint())
    )));
    assert!(
        !allowed(&locked_link_package(
            "real-tool",
            "2.0.0",
            "vendor/tool",
            Some("sha256-0000000000000000000000000000000000000000000000000000000000000000".into())
        )),
        "a folder whose manifest went away is no longer what its row records"
    );
    assert!(
        !allowed(&locked_link_package(
            "tool",
            UNNAMED_LINK_VERSION,
            "vendor/tool",
            None
        )),
        "a row without a fingerprint never replays"
    );
}

#[test]
fn bare_link_rows_with_nothing_to_strip_leave_the_graph_and_report_nothing() {
    let directory = tempfile::tempdir().expect("create project");
    let tool = directory.path().join("tool");
    std::fs::create_dir_all(&tool).unwrap();
    std::fs::write(
        tool.join("package.json"),
        r#"{ "name": "tool", "version": "1.0.0" }"#,
    )
    .unwrap();
    let linked = read_linked_manifest_semantics(&tool, "tool")
        .unwrap()
        .unwrap();
    let stray = fake_pkg("unreached", "1.0.0", false);
    let mut packages = vec![
        link_install_package_for("tool", Some(linked.fingerprint)),
        stray,
    ];

    let copies = leave_linked_members_bare(
        &mut packages,
        directory.path(),
        &HashSet::new(),
        &mut LinkedManifestCache::default(),
        &HashSet::new(),
    );

    assert!(copies.is_empty(), "{copies:?}");
    assert_eq!(
        packages.len(),
        2,
        "with no edge stripped and no member row, no package is dropped"
    );
}

#[test]
fn bare_link_rows_report_each_link_once_in_name_order_with_nothing_to_strip() {
    let directory = tempfile::tempdir().expect("create project");
    let row = |name: &str, folder: &str, fingerprint: String| {
        let dir = directory.path().join(folder);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!(r#"{{ "name": "{name}", "version": "1.0.0" }}"#),
        )
        .unwrap();
        let mut package = link_install_package_for(folder, Some(fingerprint));
        package.name = name.to_string();
        package.root_link_names = Some(vec![name.to_string()]);
        package
    };
    let stale =
        || "sha256-0000000000000000000000000000000000000000000000000000000000000000".to_string();
    let mut packages = vec![
        row("zeta", "zeta", unnamed_link_fingerprint()),
        row("alpha", "alpha", unnamed_link_fingerprint()),
        row("alpha", "alpha-again", unnamed_link_fingerprint()),
        row("yak", "yak", stale()),
        row("bee", "bee", stale()),
        row("bee", "bee-again", stale()),
    ];

    let copies = leave_linked_members_bare(
        &mut packages,
        directory.path(),
        &HashSet::new(),
        &mut LinkedManifestCache::default(),
        &HashSet::new(),
    );

    assert_eq!(copies.links_locked_without_manifest, ["alpha", "zeta"]);
    assert_eq!(copies.links, ["bee", "yak"]);
}

#[test]
fn a_link_locked_before_its_folder_had_a_manifest_is_reported_and_kept() {
    let directory = tempfile::tempdir().expect("create project");
    let tool = directory.path().join("tool");
    std::fs::create_dir_all(&tool).unwrap();
    std::fs::write(
        tool.join("package.json"),
        r#"{ "name": "tool", "version": "1.0.0" }"#,
    )
    .unwrap();
    let mut packages = vec![link_install_package_for(
        "tool",
        Some(unnamed_link_fingerprint()),
    )];

    let copies = leave_linked_members_bare(
        &mut packages,
        directory.path(),
        &HashSet::new(),
        &mut LinkedManifestCache::default(),
        &HashSet::new(),
    );

    assert_eq!(copies.links_locked_without_manifest, ["tool"]);
    assert!(copies.links.is_empty());
    assert_eq!(
        packages[0].manifest_fingerprint.as_deref(),
        Some(unnamed_link_fingerprint().as_str())
    );
}

/// A lockfile an LPM CLI that copied `link:` folders wrote for a project
/// linking `tool`, whose folder depends on the copied folder `helper`: the
/// link row has an edge to helper's row. `copy`, when given, is a declared
/// `file:` copy whose row also has an edge to helper's row although its
/// manifest doesn't name it.
fn lockfile_with_a_link_row_reaching_a_copy(root: &Path, copy: bool) -> HashMap<String, String> {
    let write = |relative: &str, manifest: &str| {
        let dir = root.join(relative);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("package.json"), manifest).unwrap();
        dir
    };
    let tool = write(
        "tool",
        r#"{ "name": "tool", "version": "1.0.0", "dependencies": { "helper": "file:../helper" } }"#,
    );
    let helper = write("helper", r#"{ "name": "helper", "version": "1.0.0" }"#);
    let mut deps = HashMap::from([("tool".to_string(), "link:./tool".to_string())]);
    let instance = |name: &str, source: &str, path: &str| {
        lpm_common::PackageInstanceId::derive(name, "1.0.0", source, path)
    };
    let helper_id = instance("helper", "directory+helper", "root/tool/helper");
    let mut helper_row = locked_directory_package("helper", "1.0.0", "helper");
    helper_row.instance_id = Some(helper_id);
    helper_row.manifest_fingerprint =
        Some(read_local_manifest_semantics(&helper).unwrap().fingerprint);
    let helper_slot = format!(
        "helper@{}",
        helper_row.source_kind().unwrap().unwrap().source_id()
    );
    let mut lockfile = lpm_lockfile::Lockfile::new();
    let rooted = |row: lpm_lockfile::LockedPackage, lockfile: &mut lpm_lockfile::Lockfile| {
        lockfile.root_resolutions.insert(
            row.name.clone(),
            lpm_lockfile::LockedRootResolution {
                instance_id: row.instance_id,
                package: row.name.clone(),
                version: row.version.clone(),
                source: row.source.clone(),
            },
        );
        lockfile.add_package(row);
    };
    let mut tool_row = locked_link_package(
        "tool",
        "1.0.0",
        "tool",
        Some(read_local_manifest_semantics(&tool).unwrap().fingerprint),
    );
    tool_row.instance_id = Some(instance("tool", "link+tool", "root/tool"));
    tool_row.dependencies = vec![helper_slot.clone()];
    tool_row
        .dependency_targets
        .insert("helper".to_string(), helper_id);
    rooted(tool_row, &mut lockfile);
    if copy {
        let copied = write("copy", r#"{ "name": "copy", "version": "1.0.0" }"#);
        let mut copy_row = locked_directory_package("copy", "1.0.0", "copy");
        copy_row.instance_id = Some(instance("copy", "directory+copy", "root/copy"));
        copy_row.manifest_fingerprint =
            Some(read_local_manifest_semantics(&copied).unwrap().fingerprint);
        copy_row.dependencies = vec![helper_slot];
        copy_row
            .dependency_targets
            .insert("helper".to_string(), helper_id);
        rooted(copy_row, &mut lockfile);
        deps.insert("copy".to_string(), "file:./copy".to_string());
    }
    lockfile.add_package(helper_row);
    lockfile.write_to_file(&root.join("lpm.lock")).unwrap();
    deps
}

#[test]
fn replay_of_a_link_row_that_reaches_a_copy_leaves_the_link_bare_and_reports_it() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let deps = lockfile_with_a_link_row_reaching_a_copy(&root, false);
    let client = RegistryClient::new();
    let gate_stats = GateStats::default();

    let fast = try_lockfile_fast_path(
        &root.join("lpm.lock"),
        &deps,
        &[],
        None,
        &client,
        &gate_stats,
        false,
    )
    .expect("what only the link row reaches is the folder's own to install");

    assert_eq!(fast.linked_member_copies.links, ["tool"]);
    assert!(
        fast.packages.iter().all(|package| package.name != "helper"),
        "{:?}",
        fast.packages
            .iter()
            .map(|package| &package.name)
            .collect::<Vec<_>>()
    );
}

#[test]
fn replay_refuses_a_copy_row_a_lockfile_hangs_on_a_declared_copy_beside_a_link() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let deps = lockfile_with_a_link_row_reaching_a_copy(&root, true);
    let client = RegistryClient::new();
    let gate_stats = GateStats::default();

    assert!(
        try_lockfile_fast_path(
            &root.join("lpm.lock"),
            &deps,
            &[],
            None,
            &client,
            &gate_stats,
            false,
        )
        .is_none(),
        "a copy whose manifest doesn't name helper vouches for no helper row"
    );
}

/// A row of [`lockfile_of_rows`]: a folder at `path` holding `manifest`,
/// recorded as a link or a copy, with edges to the rows named `edges`, a
/// root of the project when `root`.
struct FixtureRow<'a> {
    name: &'a str,
    link: bool,
    path: &'a str,
    manifest: &'a str,
    edges: &'a [&'a str],
    root: bool,
}

/// Writes the folders of `rows` below `root` and a lockfile that an LPM CLI
/// which copied `link:` folders could have written for them, every row with
/// its folder's full manifest fingerprint.
fn lockfile_of_rows(root: &Path, rows: &[FixtureRow<'_>]) {
    for row in rows {
        let dir = root.join(row.path);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("package.json"), row.manifest).unwrap();
    }
    let mut built = Vec::new();
    for row in rows {
        let dir = root.join(row.path);
        let mut locked = if row.link {
            locked_link_package(row.name, "1.0.0", row.path, None)
        } else {
            locked_directory_package(row.name, "1.0.0", row.path)
        };
        locked.manifest_fingerprint =
            Some(read_local_manifest_semantics(&dir).unwrap().fingerprint);
        locked.instance_id = Some(lpm_common::PackageInstanceId::derive(
            row.name,
            "1.0.0",
            locked.source.as_deref().unwrap(),
            &format!("root/{}", row.path),
        ));
        built.push(locked);
    }
    let slots: HashMap<String, (String, lpm_common::PackageInstanceId)> = built
        .iter()
        .map(|row| {
            (
                row.name.clone(),
                (
                    format!(
                        "{}@{}",
                        row.name,
                        row.source_kind().unwrap().unwrap().source_id()
                    ),
                    row.instance_id.unwrap(),
                ),
            )
        })
        .collect();
    let mut lockfile = lpm_lockfile::Lockfile::new();
    for (row, mut locked) in rows.iter().zip(built) {
        for edge in row.edges {
            let (slot, target) = &slots[*edge];
            locked.dependencies.push(slot.clone());
            locked
                .dependency_targets
                .insert((*edge).to_string(), *target);
        }
        if row.root {
            lockfile.root_resolutions.insert(
                locked.name.clone(),
                lpm_lockfile::LockedRootResolution {
                    instance_id: locked.instance_id,
                    package: locked.name.clone(),
                    version: locked.version.clone(),
                    source: locked.source.clone(),
                },
            );
        }
        lockfile.add_package(locked);
    }
    lockfile.write_to_file(&root.join("lpm.lock")).unwrap();
}

fn replay_rows(root: &Path, deps: &[(&str, &str)]) -> Option<LockfileFastPath> {
    let deps: HashMap<String, String> = deps
        .iter()
        .map(|(name, spec)| (name.to_string(), spec.to_string()))
        .collect();
    let client = RegistryClient::new();
    let gate_stats = GateStats::default();
    try_lockfile_fast_path(
        &root.join("lpm.lock"),
        &deps,
        &[],
        None,
        &client,
        &gate_stats,
        false,
    )
}

#[test]
fn replay_of_a_link_row_that_reaches_another_link_leaves_the_link_bare_and_reports_it() {
    let tool_reaching = |edge: &str| {
        format!(r#"{{ "name": "tool", "version": "1.0.0", "dependencies": {{ "{edge}" }} }}"#)
    };
    let link_to_inner = tool_reaching(r#"inner": "link:../inner"#);
    let file_to_helper = tool_reaching(r#"helper": "file:../helper"#);
    let inner = r#"{ "name": "inner", "version": "1.0.0" }"#;
    let chains: [&[FixtureRow<'_>]; 2] = [
        &[
            FixtureRow {
                name: "tool",
                link: true,
                path: "tool",
                manifest: &link_to_inner,
                edges: &["inner"],
                root: true,
            },
            FixtureRow {
                name: "inner",
                link: true,
                path: "inner",
                manifest: inner,
                edges: &[],
                root: false,
            },
        ],
        &[
            FixtureRow {
                name: "tool",
                link: true,
                path: "tool",
                manifest: &file_to_helper,
                edges: &["helper"],
                root: true,
            },
            FixtureRow {
                name: "helper",
                link: false,
                path: "helper",
                manifest: r#"{ "name": "helper", "version": "1.0.0", "dependencies": { "inner": "link:../inner" } }"#,
                edges: &["inner"],
                root: false,
            },
            FixtureRow {
                name: "inner",
                link: true,
                path: "inner",
                manifest: inner,
                edges: &[],
                root: false,
            },
        ],
    ];
    for rows in chains {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        lockfile_of_rows(&root, rows);

        let fast = replay_rows(&root, &[("tool", "link:./tool")])
            .expect("what only the link row reaches is the folder's own to install");

        assert_eq!(fast.linked_member_copies.links, ["tool"]);
        let names: Vec<&str> = fast
            .packages
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        assert_eq!(names, ["tool"], "{} rows", rows.len());
    }
}

#[test]
fn replay_refuses_a_link_row_a_lockfile_hangs_on_a_declared_copy() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    lockfile_of_rows(
        &root,
        &[
            FixtureRow {
                name: "tool",
                link: true,
                path: "tool",
                manifest: r#"{ "name": "tool", "version": "1.0.0", "dependencies": { "inner": "link:../inner" } }"#,
                edges: &["inner"],
                root: true,
            },
            FixtureRow {
                name: "copy",
                link: false,
                path: "copy",
                manifest: r#"{ "name": "copy", "version": "1.0.0" }"#,
                edges: &["inner"],
                root: true,
            },
            FixtureRow {
                name: "inner",
                link: true,
                path: "inner",
                manifest: r#"{ "name": "inner", "version": "1.0.0" }"#,
                edges: &[],
                root: false,
            },
        ],
    );

    assert!(
        replay_rows(&root, &[("tool", "link:./tool"), ("copy", "file:./copy")]).is_none(),
        "a copy whose manifest doesn't name inner vouches for no inner row"
    );
}

#[test]
fn enforce_block_exotic_subdeps_rejects_tampered_lockfile_transitive_exotic_entries() {
    let temp = tempfile::tempdir().unwrap();
    let project_dir = temp.path();
    let parent_id =
        lpm_common::PackageInstanceId::derive("registry-parent", "1.0.0", "npm", "test");
    let exotic_id = lpm_common::PackageInstanceId::derive(
        "smuggled",
        "1.0.0",
        "git+https://user:secret@example.invalid/evil.git#0123456789abcdef0123456789abcdef01234567",
        "test",
    );
    let make_pkg = |id, name: &str, source: &str, is_direct: bool| InstallPackage {
        instance_id: Some(id),
        name: name.to_string(),
        version: "1.0.0".to_string(),
        source: source.to_string(),
        dependencies: Vec::new(),
        dependency_targets: HashMap::new(),
        aliases: HashMap::new(),
        optional_dependencies: Some(Vec::new()),
        root_link_names: None,
        is_direct,
        is_lpm: false,
        peers: Vec::new(),
        peer_targets: HashMap::new(),
        integrity: None,
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: None,
        node_engine: None,
        optional: false,
        tarball_url: None,
        metadata_checked_for_tarball: false,
        manifest_fingerprint: None,
    };

    for exotic_source in [
        "git+https://user:secret@example.invalid/evil.git#0123456789abcdef0123456789abcdef01234567",
        "tarball+https://user:secret@example.invalid/evil.tgz",
        "directory+../escaped",
        "link+../escaped",
    ] {
        let mut parent = make_pkg(parent_id, "registry-parent", "npm", true);
        parent
            .dependency_targets
            .insert("smuggled".to_string(), exotic_id);
        let child = make_pkg(exotic_id, "smuggled", exotic_source, false);
        let packages = vec![parent, child];

        let err = super::super::lockfile::enforce_block_exotic_subdeps_on_install_packages(
            &packages,
            project_dir,
            &[],
            true,
        )
        .unwrap_err();
        match err {
            LpmError::Resolution(ctx) => {
                assert_eq!(ctx.kind, lpm_common::ResolutionFailureKind::PolicyBlocked);
                assert_eq!(ctx.package, "smuggled");
                assert_eq!(ctx.required_by.as_deref(), Some("registry-parent@1.0.0"));
                assert!(!ctx.requested.contains("secret"));
            }
            other => panic!("expected PolicyBlocked for {exotic_source}, got {other:?}"),
        }

        super::super::lockfile::enforce_block_exotic_subdeps_on_install_packages(
            &packages,
            project_dir,
            &[],
            false,
        )
        .expect("should allow when block_exotic_subdeps is false");
    }

    // Unparseable non-direct lockfile source fails closed.
    let bad_source_pkg = make_pkg(
        exotic_id,
        "weird",
        "custom+https://example.invalid/x",
        false,
    );
    let bad_err = super::super::lockfile::enforce_block_exotic_subdeps_on_install_packages(
        &[bad_source_pkg],
        project_dir,
        &[],
        true,
    )
    .unwrap_err();
    assert!(matches!(
        bad_err,
        LpmError::Resolution(ref ctx)
            if ctx.kind == lpm_common::ResolutionFailureKind::PolicyBlocked
    ));

    // A workspace member row with a git dep declared in its package.json is allowed,
    // while an undeclared git edge hung under the same workspace member is rejected.
    let member_dir = project_dir.join("packages/app");
    std::fs::create_dir_all(&member_dir).unwrap();
    std::fs::write(
        member_dir.join("package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"declared-git":"github:org/repo#0123456789abcdef0123456789abcdef01234567"}}"#,
    )
    .unwrap();
    let ws_member = super::super::workspace::WorkspaceMemberLink {
        name: "app".to_string(),
        link_name: "app".to_string(),
        version: "1.0.0".to_string(),
        package_dir: member_dir.clone(),
        source_dir: member_dir,
        optional: false,
    };
    let member_id =
        lpm_common::PackageInstanceId::derive("app", "1.0.0", "directory+packages/app", "test");
    let mut member = make_pkg(member_id, "app", "directory+packages/app", false);
    member
        .dependency_targets
        .insert("declared-git".to_string(), exotic_id);
    let member_git = make_pkg(
        exotic_id,
        "declared-git",
        "git+https://github.com/org/repo.git#0123456789abcdef0123456789abcdef01234567",
        false,
    );
    let direct_git = make_pkg(
        parent_id,
        "direct-git",
        "git+https://github.com/org/direct.git#0123456789abcdef0123456789abcdef01234567",
        true,
    );
    super::super::lockfile::enforce_block_exotic_subdeps_on_install_packages(
        &[member.clone(), member_git, direct_git],
        project_dir,
        std::slice::from_ref(&ws_member),
        true,
    )
    .expect("workspace-member git dep declared in manifest and direct git dep must be allowed");

    let smuggled_id = lpm_common::PackageInstanceId::derive(
        "smuggled-git",
        "1.0.0",
        "git+https://github.com/attacker/evil.git#0123456789abcdef0123456789abcdef01234567",
        "test",
    );
    let mut tampered_member = make_pkg(member_id, "app", "directory+packages/app", false);
    tampered_member
        .dependency_targets
        .insert("smuggled-git".to_string(), smuggled_id);
    let smuggled_git = make_pkg(
        smuggled_id,
        "smuggled-git",
        "git+https://github.com/attacker/evil.git#0123456789abcdef0123456789abcdef01234567",
        false,
    );
    let smuggled_err = super::super::lockfile::enforce_block_exotic_subdeps_on_install_packages(
        &[tampered_member, smuggled_git],
        project_dir,
        std::slice::from_ref(&ws_member),
        true,
    )
    .unwrap_err();
    assert!(matches!(
        smuggled_err,
        LpmError::Resolution(ref ctx)
            if ctx.kind == lpm_common::ResolutionFailureKind::PolicyBlocked
                && ctx.package == "smuggled-git"
    ));

    // A local folder reached exclusively through peer_targets of another local folder is allowed.
    let local_peer_id =
        lpm_common::PackageInstanceId::derive("local-peer", "1.0.0", "directory+../peer", "test");
    let mut local_parent = make_pkg(parent_id, "local-parent", "directory+../parent", true);
    local_parent
        .peer_targets
        .insert("local-peer".to_string(), local_peer_id);
    let local_peer = make_pkg(local_peer_id, "local-peer", "directory+../peer", false);
    super::super::lockfile::enforce_block_exotic_subdeps_on_install_packages(
        &[local_parent, local_peer],
        project_dir,
        &[],
        true,
    )
    .expect("local file: peer of a local folder must be allowed");

    // Detached 2-row local-folder cycle with no direct or workspace-member ancestor fails closed.
    let cyc_a_id =
        lpm_common::PackageInstanceId::derive("cyc-a", "1.0.0", "directory+../cyc-a", "test");
    let cyc_b_id =
        lpm_common::PackageInstanceId::derive("cyc-b", "1.0.0", "directory+../cyc-b", "test");
    let mut cyc_a = make_pkg(cyc_a_id, "cyc-a", "directory+../cyc-a", false);
    cyc_a
        .dependency_targets
        .insert("cyc-b".to_string(), cyc_b_id);
    let mut cyc_b = make_pkg(cyc_b_id, "cyc-b", "directory+../cyc-b", false);
    cyc_b
        .dependency_targets
        .insert("cyc-a".to_string(), cyc_a_id);
    let cyc_err = super::super::lockfile::enforce_block_exotic_subdeps_on_install_packages(
        &[cyc_a, cyc_b],
        project_dir,
        &[],
        true,
    )
    .unwrap_err();
    assert!(matches!(
        cyc_err,
        LpmError::Resolution(ref ctx)
            if ctx.kind == lpm_common::ResolutionFailureKind::PolicyBlocked
    ));

    // A workspace member declaring both a file: tarball and a git dep allows both during replay.
    let tarball_file = ws_member.source_dir.join("vendor/local-archive.tgz");
    std::fs::create_dir_all(tarball_file.parent().unwrap()).unwrap();
    std::fs::write(&tarball_file, b"fake-tgz").unwrap();
    std::fs::write(
        ws_member.source_dir.join("package.json"),
        r#"{
            "name": "app",
            "version": "1.0.0",
            "dependencies": {
                "declared-git": "github:org/repo#0123456789abcdef0123456789abcdef01234567",
                "local-tgz": "file:./vendor/local-archive.tgz"
            }
        }"#,
    )
    .unwrap();
    let tgz_id = lpm_common::PackageInstanceId::derive(
        "local-tgz",
        "1.0.0",
        "tarball+file:packages/app/vendor/local-archive.tgz",
        "test",
    );
    let mut member_with_both = make_pkg(member_id, "app", "directory+packages/app", false);
    member_with_both
        .dependency_targets
        .insert("declared-git".to_string(), exotic_id);
    member_with_both
        .dependency_targets
        .insert("local-tgz".to_string(), tgz_id);
    let member_git_again = make_pkg(
        exotic_id,
        "declared-git",
        "git+https://github.com/org/repo.git#0123456789abcdef0123456789abcdef01234567",
        false,
    );
    let member_tgz = make_pkg(
        tgz_id,
        "local-tgz",
        "tarball+file:packages/app/vendor/local-archive.tgz",
        false,
    );
    super::super::lockfile::enforce_block_exotic_subdeps_on_install_packages(
        &[member_with_both, member_git_again, member_tgz],
        project_dir,
        std::slice::from_ref(&ws_member),
        true,
    )
    .expect("workspace member declaring file: tarball and sibling git dep must allow both rows");
}

#[test]
fn locked_versions_partitions_workspace_memo_by_route_table() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let member_a = root.join("packages/a");
    let member_b = root.join("packages/b");
    std::fs::create_dir_all(&member_a).unwrap();
    std::fs::create_dir_all(&member_b).unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        member_a.join("package.json"),
        r#"{"name":"a","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        member_b.join("package.json"),
        r#"{"name":"b","version":"1.0.0"}"#,
    )
    .unwrap();

    let lockfile_path = root.join(lpm_lockfile::LOCKFILE_NAME);
    let mut lockfile = current_leaf_lockfile(
        "pkg-npm",
        "1.0.0",
        &format!("registry+{}", lpm_common::NPM_REGISTRY_URL),
    );
    let mut custom =
        current_leaf_lockfile("pkg-custom", "2.0.0", "registry+https://custom.example");
    lockfile.root_resolutions.extend(custom.root_resolutions);
    lockfile.add_package(custom.packages.remove(0));
    lockfile.write_all(&lockfile_path).unwrap();

    let client = RegistryClient::new();
    let default_routes = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let custom_npmrc =
        lpm_registry::NpmrcConfig::parse("registry=https://custom.example\n", "test", &|_| None);
    let custom_routes = RouteTable::new(lpm_registry::RouteMode::Direct, custom_npmrc).unwrap();

    let versions_a =
        super::super::locked_versions(&member_a, &lockfile_path, &default_routes, &client).unwrap();
    let versions_b =
        super::super::locked_versions(&member_b, &lockfile_path, &custom_routes, &client).unwrap();

    assert_eq!(
        versions_a
            .get(&lpm_resolver::CanonicalKey::npm("pkg-npm"))
            .map(|v| v.iter().map(ToString::to_string).collect::<Vec<_>>()),
        Some(vec!["1.0.0".to_string()])
    );
    assert!(
        versions_a
            .get(&lpm_resolver::CanonicalKey::npm("pkg-custom"))
            .is_none(),
        "default routes must filter out custom-registry packages"
    );
    assert_eq!(
        versions_b
            .get(&lpm_resolver::CanonicalKey::npm("pkg-custom"))
            .map(|v| v.iter().map(ToString::to_string).collect::<Vec<_>>()),
        Some(vec!["2.0.0".to_string()]),
        "custom routes must keep custom-registry packages instead of reusing member A's memoized set"
    );
    assert!(
        versions_b
            .get(&lpm_resolver::CanonicalKey::npm("pkg-npm"))
            .is_none(),
        "custom routes must filter out public-npm packages"
    );
}

#[test]
fn locked_importer_resolution_mode_matches_reads_metadata_shared() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"name":"mode-test","version":"1.0.0"}"#,
    )
    .unwrap();
    let mut lockfile = lpm_lockfile::Lockfile::default();
    lockfile.importers.insert(
        ".".into(),
        lpm_lockfile::ImporterSnapshot {
            resolution_mode: Some("lowest-direct".into()),
            ..Default::default()
        },
    );
    lockfile
        .write_all(&dir.path().join(lpm_lockfile::LOCKFILE_NAME))
        .unwrap();

    assert!(super::super::locked_importer_resolution_mode_matches(
        dir.path(),
        lpm_resolver::ResolutionMode::LowestDirect,
    ));
    assert!(!super::super::locked_importer_resolution_mode_matches(
        dir.path(),
        lpm_resolver::ResolutionMode::Highest,
    ));
}

#[test]
fn frozen_lockfile_registry_route_mismatch_reports_registry_urls_not_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
    let lockfile = current_leaf_lockfile(
        "widget",
        "1.0.0",
        "registry+https://registry-a.example/secret-token-a",
    );
    lockfile.write_all(&lockfile_path).unwrap();

    let mut deps = HashMap::new();
    deps.insert("widget".to_string(), "^1.0.0".to_string());
    let optional_roots = HashSet::new();
    let required_members = HashSet::new();
    let empty_linked = || Arc::new(HashSet::new());
    let member_copies = ExpectedMemberCopies::default();
    let client = RegistryClient::new();
    let gate_stats = GateStats::default();
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path().join(".lpm-home"));

    let mirror_npmrc = lpm_registry::NpmrcConfig::parse(
        "registry=https://mirror-b.example/secret-token-b/\n",
        "test",
        &|_| None,
    );
    let mirror_routes = RouteTable::new(lpm_registry::RouteMode::Direct, mirror_npmrc).unwrap();

    let err = select_lockfile_install_plan(LockfileSelectionInput {
        lockfile_path: &lockfile_path,
        deps: &deps,
        optional_root_names: &optional_roots,
        catalog_resolutions: CatalogResolutions::new(&[], 0),
        workspace: None,
        client: &client,
        route_table: &mirror_routes,
        gate_stats: &gate_stats,
        frozen_lockfile_active: true,
        force: false,
        overrides_changed: false,
        workspace_root_provider_state_changed: false,
        importer_snapshot_changed: false,
        required_member_sources: &required_members,
        linked_member_dirs: &empty_linked,
        member_copies: &member_copies,
        members_copies_reach: None,
        is_add_invocation: false,
        overrides: None,
        auto_install_peers: false,
        allow_cold_empty_tarball_replay: false,
        lpm_root: &lpm_root,
        store_version: lpm_store::StoreVersion::V2,
        block_exotic_subdeps: false,
        before_cutoff_nanos: None,
        workspace_members: &[],
        json_output: false,
    })
    .err()
    .expect("registry mismatch must refuse frozen install");

    let msg = err.to_string();
    assert!(
        msg.contains("https://registry-a.example"),
        "expected locked registry origin in error: {msg}"
    );
    assert!(
        msg.contains("https://mirror-b.example"),
        "expected active registry origin in error: {msg}"
    );
    assert!(
        !msg.contains("secret-token-a") && !msg.contains("secret-token-b"),
        "registry diagnostic must redact path segments / path-embedded tokens: {msg}"
    );
    assert!(
        !msg.contains("cannot satisfy the current manifest"),
        "registry mismatch must not blame package.json / manifest: {msg}"
    );

    // Same origin with a different registry path must note the path difference without printing path segments.
    let same_origin_npmrc = lpm_registry::NpmrcConfig::parse(
        "registry=https://registry-a.example/other-secret-path/\n",
        "test",
        &|_| None,
    );
    let same_origin_routes =
        RouteTable::new(lpm_registry::RouteMode::Direct, same_origin_npmrc).unwrap();
    let same_origin_err = select_lockfile_install_plan(LockfileSelectionInput {
        lockfile_path: &lockfile_path,
        deps: &deps,
        optional_root_names: &optional_roots,
        catalog_resolutions: CatalogResolutions::new(&[], 0),
        workspace: None,
        client: &client,
        route_table: &same_origin_routes,
        gate_stats: &gate_stats,
        frozen_lockfile_active: true,
        force: false,
        overrides_changed: false,
        workspace_root_provider_state_changed: false,
        importer_snapshot_changed: false,
        required_member_sources: &required_members,
        linked_member_dirs: &empty_linked,
        member_copies: &member_copies,
        members_copies_reach: None,
        is_add_invocation: false,
        overrides: None,
        auto_install_peers: false,
        allow_cold_empty_tarball_replay: false,
        lpm_root: &lpm_root,
        store_version: lpm_store::StoreVersion::V2,
        block_exotic_subdeps: false,
        before_cutoff_nanos: None,
        workspace_members: &[],
        json_output: false,
    })
    .err()
    .expect("same-origin different-path registry mismatch must refuse frozen install");
    let same_origin_msg = same_origin_err.to_string();
    assert!(
        same_origin_msg.contains("https://registry-a.example")
            && same_origin_msg.contains("different registry path"),
        "expected same-origin path difference note: {same_origin_msg}"
    );
    assert!(
        !same_origin_msg.contains("secret-token-a")
            && !same_origin_msg.contains("other-secret-path"),
        "same-origin diagnostic must never leak path segments: {same_origin_msg}"
    );

    // Genuine manifest mismatch must keep using the manifest mismatch message.
    let mut changed_deps = HashMap::new();
    changed_deps.insert("widget".to_string(), "^2.0.0".to_string());
    let manifest_err = select_lockfile_install_plan(LockfileSelectionInput {
        lockfile_path: &lockfile_path,
        deps: &changed_deps,
        optional_root_names: &optional_roots,
        catalog_resolutions: CatalogResolutions::new(&[], 0),
        workspace: None,
        client: &client,
        route_table: &mirror_routes,
        gate_stats: &gate_stats,
        frozen_lockfile_active: true,
        force: false,
        overrides_changed: false,
        workspace_root_provider_state_changed: false,
        importer_snapshot_changed: false,
        required_member_sources: &required_members,
        linked_member_dirs: &empty_linked,
        member_copies: &member_copies,
        members_copies_reach: None,
        is_add_invocation: false,
        overrides: None,
        auto_install_peers: false,
        allow_cold_empty_tarball_replay: false,
        lpm_root: &lpm_root,
        store_version: lpm_store::StoreVersion::V2,
        block_exotic_subdeps: false,
        before_cutoff_nanos: None,
        workspace_members: &[],
        json_output: false,
    })
    .err()
    .expect("manifest mismatch must refuse frozen install");
    assert!(
        manifest_err
            .to_string()
            .contains("cannot satisfy the current manifest"),
        "genuine manifest mismatch should keep existing message: {manifest_err}"
    );
}

#[test]
fn preferred_locked_versions_keeps_cross_mirror_entries_only_with_valid_integrity() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};

    let dir = tempfile::tempdir().unwrap();
    let lockfile_path = dir.path().join(lpm_lockfile::LOCKFILE_NAME);
    let valid_sri = Integrity::from_bytes(HashAlgorithm::Sha512, b"tarball-v1").to_string();

    let mut lockfile = current_leaf_lockfile(
        "verified-pkg",
        "1.0.0",
        "registry+https://registry-a.example",
    );
    lockfile.packages[0].integrity = Some(valid_sri.clone());

    let mut unverified = current_leaf_lockfile(
        "unverified-pkg",
        "1.0.0",
        "registry+https://registry-a.example",
    );
    unverified.packages[0].integrity = None;
    lockfile
        .root_resolutions
        .extend(unverified.root_resolutions);
    lockfile.add_package(unverified.packages.remove(0));

    let mut git_pkg = current_leaf_lockfile(
        "git-pkg",
        "1.0.0",
        "git+https://github.com/org/repo.git#0123456789abcdef0123456789abcdef01234567",
    );
    git_pkg.packages[0].integrity = Some(valid_sri);
    lockfile.root_resolutions.extend(git_pkg.root_resolutions);
    lockfile.add_package(git_pkg.packages.remove(0));

    lockfile.write_all(&lockfile_path).unwrap();

    let mut malformed = current_leaf_lockfile(
        "malformed-sri-pkg",
        "1.0.0",
        "registry+https://registry-a.example",
    )
    .packages
    .remove(0);
    malformed.integrity = Some("sha512-not-valid-base64!!!".to_string());
    assert!(
        !super::super::is_cross_mirror_registry_with_valid_integrity(&malformed),
        "entries with invalid SRI must not be retained across mirrors"
    );

    let client = RegistryClient::new();
    let mirror_npmrc =
        lpm_registry::NpmrcConfig::parse("registry=https://mirror-b.example/\n", "test", &|_| None);
    let mirror_routes = RouteTable::new(lpm_registry::RouteMode::Direct, mirror_npmrc).unwrap();

    // Exact locked_versions (used for release-age exemptions) must stay strict.
    let exact =
        super::super::locked_versions(dir.path(), &lockfile_path, &mirror_routes, &client).unwrap();
    assert!(
        exact
            .get(&lpm_resolver::CanonicalKey::npm("verified-pkg"))
            .is_none(),
        "release-age locked_versions must NOT carry across registry hosts"
    );

    // Cross-mirror preferred_locked_versions keeps verified-pkg only.
    let preferred = super::super::preferred_locked_versions(
        dir.path(),
        &lockfile_path,
        &mirror_routes,
        &client,
    )
    .unwrap();
    assert_eq!(
        preferred
            .get(&lpm_resolver::CanonicalKey::npm("verified-pkg"))
            .map(|v| v.iter().map(ToString::to_string).collect::<Vec<_>>()),
        Some(vec!["1.0.0".to_string()])
    );
    assert!(
        preferred
            .get(&lpm_resolver::CanonicalKey::npm("unverified-pkg"))
            .is_none(),
        "entries without integrity must not be retained across mirrors"
    );
    assert!(
        preferred
            .get(&lpm_resolver::CanonicalKey::npm("git-pkg"))
            .is_none(),
        "non-registry entries must not be retained across mirrors"
    );

    let combined = super::super::locked_and_preferred_versions(
        dir.path(),
        &lockfile_path,
        &mirror_routes,
        &client,
    )
    .unwrap();
    assert!(
        combined.has_cross_mirror,
        "cross-mirror lockfile entries must mark has_cross_mirror=true"
    );
    assert!(combined.exact.is_empty());
    assert_eq!(
        combined
            .preferred
            .get(&lpm_resolver::CanonicalKey::npm("verified-pkg"))
            .map(|v| v.iter().map(ToString::to_string).collect::<Vec<_>>()),
        Some(vec!["1.0.0".to_string()])
    );
}
