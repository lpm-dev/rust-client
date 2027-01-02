use super::*;
use crate::LinkDependency;
use lpm_store::v2::Store as V2Store;
use std::path::Path;
use std::path::PathBuf;

fn bin_shim_path(project: &Path, name: &str) -> PathBuf {
    let bin_dir = project.join("node_modules").join(".bin");
    #[cfg(windows)]
    {
        bin_dir.join(format!("{name}.cmd"))
    }
    #[cfg(not(windows))]
    {
        bin_dir.join(name)
    }
}

fn synthetic_sri(seed: &[u8]) -> String {
    lpm_store::compute_sri_hash(seed)
}

fn build_test_tarball(files: &[(&str, &[u8])]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut tar_data = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_data);
        for (path, content) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("package/{path}"), &content[..])
                .unwrap();
        }
        builder.finish().unwrap();
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_data).unwrap();
    encoder.finish().unwrap()
}

fn write_object(store: &V2Store, sri: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let tarball = build_test_tarball(files);
    store.extract_object(sri, &tarball).unwrap()
}

#[cfg(unix)]
fn assert_unix_shim_executes_under(shim: &Path, root: &Path, label: &str) {
    let metadata = shim.symlink_metadata().expect("shim metadata");
    if metadata.file_type().is_symlink() {
        let shim_target = std::fs::read_link(shim).expect("shim should be a symlink");
        let shim_real = shim
            .parent()
            .unwrap()
            .join(shim_target)
            .canonicalize()
            .expect("shim target should resolve");
        assert!(
            shim_real.starts_with(root),
            "{label} should execute inside {}, got {}",
            root.display(),
            shim_real.display(),
        );
        return;
    }

    assert!(
        metadata.file_type().is_file(),
        "{label} shim must be a file or symlink"
    );
    let content = std::fs::read_to_string(shim).expect("shim wrapper should be readable");
    let root_text = root.to_string_lossy();
    let root_without_private = root_text.strip_prefix("/private").unwrap_or(&root_text);
    let relative_to_virtual_store = content.contains("\"$basedir\"/'../.lpm/")
        && shim
            .parent()
            .and_then(|bin_dir| bin_dir.parent())
            .and_then(|nm| nm.join(".lpm").canonicalize().ok())
            .is_some_and(|local_root| local_root.starts_with(root));
    assert!(
        relative_to_virtual_store
            || content.contains(root_text.as_ref())
            || content.contains(root_without_private),
        "{label} wrapper should execute inside {}, got:\n{content}",
        root.display(),
    );
}

#[cfg(unix)]
fn write_local_source_object(store: &V2Store, sri: &str, source_dir: &Path) -> PathBuf {
    store
        .populate_object_from_local_source(source_dir, sri)
        .unwrap()
}

fn target(name: &str, version: &str, sri: &str, is_direct: bool) -> V2Target {
    V2Target {
        instance_id: lpm_common::PackageInstanceId::derive(name, version, "registry+npm", sri),
        target: Arc::new(LinkTarget {
            name: name.into(),
            version: version.into(),
            store_path: PathBuf::new(), // unused under v2
            dependencies: Vec::new(),
            aliases: HashMap::new(),
            is_direct,
            root_link_names: None,
            wrapper_id: None,
            materialization: crate::Materialization::CasBacked,
            peers: Vec::new(),
            patch_fingerprint: None,
        }),
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        source_sri: sri.into(),
        runtime_abi: None,
        script_scope: None,
        project_scope: None,
        project_scope_writes_beside_only: false,
        verified_object_integrity: None,
        fresh_object: None,
        warm_object_hints: None,
    }
}

#[cfg(target_os = "macos")]
fn write_tool_source(source_dir: &Path, version: &str, body: &str) {
    std::fs::create_dir_all(source_dir).unwrap();
    std::fs::write(
        source_dir.join("package.json"),
        format!(r#"{{"name":"tool","version":"{version}","bin":{{"tool":"cli.js"}}}}"#),
    )
    .unwrap();
    let cli = source_dir.join("cli.js");
    if cli.exists() {
        std::fs::remove_file(&cli).unwrap();
    }
    std::fs::write(cli, body).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn project_local_virtual_store_refreshes_when_local_source_bytes_change() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let source = tmp.path().join("source-tool");
    let source_sri = synthetic_sri(b"stable-local-tool-source");
    let compat_bins = vec!["tool".to_string()];

    write_tool_source(&source, "1.0.0", "module.exports = 'v1';\n");
    write_local_source_object(&store, &source_sri, &source);
    let first_project = tmp.path().join("project-one");
    std::fs::create_dir_all(&first_project).unwrap();
    link_packages_v2_with_compatibility_bin_names(
        &first_project,
        vec![target("tool", "1.0.0", &source_sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
        &compat_bins,
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(first_project.join("node_modules/tool/cli.js")).unwrap(),
        "module.exports = 'v1';\n"
    );

    write_tool_source(&source, "1.0.0", "module.exports = 'v2';\n");
    write_local_source_object(&store, &source_sri, &source);
    let second_project = tmp.path().join("project-two");
    std::fs::create_dir_all(&second_project).unwrap();
    link_packages_v2_with_compatibility_bin_names(
        &second_project,
        vec![target("tool", "1.0.0", &source_sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
        &compat_bins,
    )
    .unwrap();

    assert_eq!(
        std::fs::read_to_string(second_project.join("node_modules/tool/cli.js")).unwrap(),
        "module.exports = 'v2';\n",
        "project-local virtual store must materialize updated local-source bytes"
    );
    assert!(
        !store.paths().compat_root().exists(),
        "project-local virtual store must not populate a global compat cache"
    );
}

#[cfg(all(target_os = "macos", unix))]
#[test]
fn project_local_virtual_store_writes_manifest_and_avoids_global_compat_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let sri = synthetic_sri(b"project_local_virtual_store_writes_manifest");
    write_object(
        &store,
        &sri,
        &[(
            "package.json",
            br#"{"name":"tool","version":"1.0.0","bin":{"tool":"cli.js"}}"#,
        )],
    );
    link_packages_v2_with_compatibility_bin_names(
        &project,
        vec![target("tool", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
        &["tool".to_string()],
    )
    .unwrap();

    assert!(
        project.join("node_modules/.lpm/.manifest.json").is_file(),
        "project-local virtual store must write its ownership manifest"
    );
    assert!(
        !store.paths().compat_root().exists(),
        "global compat cache must remain unused under project-local virtual store"
    );
}

#[test]
fn link_packages_v2_writes_project_root_symlink_for_direct_dep() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"link_packages_v2/single_dep");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\",\"version\":\"1.0.0\"}")],
    );

    let result = link_packages_v2(
        &project,
        vec![target("a", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert_eq!(result.linked, 1);
    assert_eq!(result.symlinked, 1);
    let link = project.join("node_modules").join("a");
    assert!(
        link.symlink_metadata().unwrap().file_type().is_symlink(),
        "root symlink must be a symlink"
    );
    // Resolves to the package dir inside the link entry.
    assert!(link.join("package.json").is_file());
}

#[test]
fn link_packages_v2_resolves_dep_via_key_map() {
    // Two-package install: consumer depends on lib. The lib's
    // graph key must be reachable when populating consumer's
    // sibling-symlinks.
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let lib_sri = synthetic_sri(b"link_packages_v2/lib");
    write_object(
        &store,
        &lib_sri,
        &[("package.json", b"{\"name\":\"lib\",\"version\":\"1.2.3\"}")],
    );
    let cons_sri = synthetic_sri(b"link_packages_v2/consumer");
    write_object(
        &store,
        &cons_sri,
        &[(
            "package.json",
            b"{\"name\":\"consumer\",\"version\":\"0.1.0\",\"dependencies\":{\"lib\":\"1.2.3\"}}",
        )],
    );

    let mut consumer = target("consumer", "0.1.0", &cons_sri, true);
    Arc::make_mut(&mut consumer.target).dependencies =
        vec![LinkDependency::registry("lib", "1.2.3")];
    let lib = target("lib", "1.2.3", &lib_sri, false);

    let result = link_packages_v2(
        &project,
        vec![consumer, lib],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert_eq!(result.linked, 2);
    // Only `consumer` is direct → exactly one root symlink.
    assert_eq!(result.symlinked, 1);

    let consumer_root = project.join("node_modules").join("consumer");
    assert!(
        consumer_root
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Sibling symlink lives at `<consumer_link_dir>/node_modules/lib`,
    // not nested inside `consumer/`. From the project, the
    // sibling is reachable via `<consumer_root>/../lib` once
    // Node resolves the symlink — but the v2 contract is that
    // siblings are wrapper-level, so we walk one parent up.
    let consumer_link_pkg = result
        .materialized
        .iter()
        .find(|m| m.name == "consumer")
        .map(|m| m.destination.clone())
        .unwrap();
    let consumer_link_dir = consumer_link_pkg.parent().unwrap().parent().unwrap();
    let lib_sibling = consumer_link_dir.join("node_modules").join("lib");
    assert!(
        lib_sibling
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "sibling lib must be a symlink alongside consumer in the same node_modules/"
    );
    // And the symlink target resolves to the lib link entry's
    // package.json.
    assert!(lib_sibling.join("package.json").is_file());
}

#[test]
fn link_packages_v2_deduplicates_identical_dependency_slots() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let dependency_sri = synthetic_sri(b"duplicate-dependency-slots/dependency");
    write_object(
        &store,
        &dependency_sri,
        &[(
            "package.json",
            br#"{"name":"shared-peer","version":"1.0.0"}"#,
        )],
    );
    let consumer_sri = synthetic_sri(b"duplicate-dependency-slots/consumer");
    write_object(
        &store,
        &consumer_sri,
        &[("package.json", br#"{"name":"consumer","version":"1.0.0"}"#)],
    );

    let dependency = LinkDependency::registry("shared-peer", "1.0.0");
    let mut consumer = target("consumer", "1.0.0", &consumer_sri, true);
    Arc::make_mut(&mut consumer.target).dependencies = vec![dependency.clone(), dependency];

    let result = link_packages_v2(
        &project,
        vec![
            consumer,
            target("shared-peer", "1.0.0", &dependency_sri, false),
        ],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .expect("identical dependency slots should materialize one sibling link");

    let consumer_package = result
        .materialized
        .iter()
        .find(|package| package.name == "consumer")
        .expect("consumer should be materialized");
    let sibling = consumer_package
        .destination
        .parent()
        .and_then(Path::parent)
        .expect("consumer package should live under a link entry")
        .join("node_modules")
        .join("shared-peer");
    assert!(
        sibling.join("package.json").is_file(),
        "deduplicated sibling must resolve to the dependency package"
    );
}

#[test]
fn link_packages_v2_rejects_conflicting_dependency_slots() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let first_sri = synthetic_sri(b"conflicting-dependency-slots/first");
    write_object(
        &store,
        &first_sri,
        &[("package.json", br#"{"name":"first","version":"1.0.0"}"#)],
    );
    let second_sri = synthetic_sri(b"conflicting-dependency-slots/second");
    write_object(
        &store,
        &second_sri,
        &[("package.json", br#"{"name":"second","version":"1.0.0"}"#)],
    );
    let consumer_sri = synthetic_sri(b"conflicting-dependency-slots/consumer");
    write_object(
        &store,
        &consumer_sri,
        &[("package.json", br#"{"name":"consumer","version":"1.0.0"}"#)],
    );

    let mut consumer = target("consumer", "1.0.0", &consumer_sri, true);
    Arc::make_mut(&mut consumer.target).dependencies = vec![
        LinkDependency::new("shared-slot", "first", "1.0.0", None),
        LinkDependency::new("shared-slot", "second", "1.0.0", None),
    ];

    let error = link_packages_v2(
        &project,
        vec![
            consumer,
            target("first", "1.0.0", &first_sri, false),
            target("second", "1.0.0", &second_sri, false),
        ],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .expect_err("one dependency slot cannot resolve to two graph keys");

    assert!(
        matches!(
            error,
            LpmError::Store(message)
                if message.contains("dependency \"shared-slot\"")
                    && message.contains("metadata disagrees")
        ),
        "conflicting dependency slots must return a typed store error"
    );
}

#[test]
fn link_packages_v2_rejects_conflicting_peer_slots() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let first_sri = synthetic_sri(b"conflicting-peer-slots/first");
    write_object(
        &store,
        &first_sri,
        &[("package.json", br#"{"name":"first","version":"1.0.0"}"#)],
    );
    let second_sri = synthetic_sri(b"conflicting-peer-slots/second");
    write_object(
        &store,
        &second_sri,
        &[("package.json", br#"{"name":"second","version":"1.0.0"}"#)],
    );
    let consumer_sri = synthetic_sri(b"conflicting-peer-slots/consumer");
    write_object(
        &store,
        &consumer_sri,
        &[("package.json", br#"{"name":"consumer","version":"1.0.0"}"#)],
    );

    let mut consumer = target("consumer", "1.0.0", &consumer_sri, true);
    Arc::make_mut(&mut consumer.target).peers = vec![
        lpm_common::PeerEdge::registry("shared-slot", "first", "1.0.0"),
        lpm_common::PeerEdge::registry("shared-slot", "second", "1.0.0"),
    ];

    let error = link_packages_v2(
        &project,
        vec![
            consumer,
            target("first", "1.0.0", &first_sri, false),
            target("second", "1.0.0", &second_sri, false),
        ],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .expect_err("one peer slot cannot resolve to two graph keys");

    assert!(
        matches!(
            error,
            LpmError::Store(message)
                if message.contains("peer \"shared-slot\"")
                    && message.contains("metadata disagrees")
        ),
        "conflicting peer slots must return a typed store error"
    );
}

#[test]
fn link_packages_v2_nests_same_name_dependency_inside_package_node_modules() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let current_sri = synthetic_sri(b"link_packages_v2/same-name/current");
    write_object(
            &store,
            &current_sri,
            &[(
                "package.json",
                br#"{"name":"pangea-lib","version":"4.0.521","dependencies":{"pangea-lib":"2.12.192"}}"#,
            )],
        );
    let legacy_sri = synthetic_sri(b"link_packages_v2/same-name/legacy");
    write_object(
        &store,
        &legacy_sri,
        &[(
            "package.json",
            br#"{"name":"pangea-lib","version":"2.12.192"}"#,
        )],
    );

    let mut current = target("pangea-lib", "4.0.521", &current_sri, true);
    Arc::make_mut(&mut current.target).dependencies =
        vec![LinkDependency::registry("pangea-lib", "2.12.192")];
    let legacy = target("pangea-lib", "2.12.192", &legacy_sri, false);

    let result = link_packages_v2(
        &project,
        vec![current, legacy],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    let current_dir = result
        .materialized
        .iter()
        .find(|pkg| pkg.name == "pangea-lib" && pkg.version == "4.0.521")
        .map(|pkg| pkg.destination.clone())
        .expect("pangea-lib@4 should materialize");
    let nested_legacy = current_dir.join("node_modules").join("pangea-lib");
    assert!(
        nested_legacy
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "same-name dependency must be nested under the package's own node_modules"
    );
    let legacy_manifest = std::fs::read_to_string(nested_legacy.join("package.json")).unwrap();
    assert!(legacy_manifest.contains("2.12.192"));
}

#[test]
fn link_packages_v2_materializes_next_compatibility_island_under_node_modules() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let next_sri = synthetic_sri(b"v2/next-compat/next");
    write_object(
            &store,
            &next_sri,
            &[
                (
                    "package.json",
                    br#"{"name":"next","version":"16.2.4","bin":{"next":"dist/bin/next"},"dependencies":{"@swc/helpers":"0.5.0"},"peerDependencies":{"react":"^19.0.0","react-dom":"^19.0.0"}}"#,
                ),
                ("dist/bin/next", b"#!/usr/bin/env node\n"),
            ],
        );
    let react_sri = synthetic_sri(b"v2/next-compat/react");
    write_object(
        &store,
        &react_sri,
        &[("package.json", br#"{"name":"react","version":"19.2.5"}"#)],
    );
    let react_dom_sri = synthetic_sri(b"v2/next-compat/react-dom");
    write_object(
        &store,
        &react_dom_sri,
        &[(
            "package.json",
            br#"{"name":"react-dom","version":"19.2.5"}"#,
        )],
    );
    let helpers_sri = synthetic_sri(b"v2/next-compat/swc-helpers");
    write_object(
        &store,
        &helpers_sri,
        &[(
            "package.json",
            br#"{"name":"@swc/helpers","version":"0.5.0"}"#,
        )],
    );

    let mut next = target("next", "16.2.4", &next_sri, true);
    Arc::make_mut(&mut next.target).dependencies =
        vec![LinkDependency::registry("@swc/helpers", "0.5.0")];
    Arc::make_mut(&mut next.target).peers = vec![
        lpm_common::PeerEdge::registry("react", "react", "19.2.5"),
        lpm_common::PeerEdge::registry("react-dom", "react-dom", "19.2.5"),
    ];
    let react = target("react", "19.2.5", &react_sri, true);
    let react_dom = target("react-dom", "19.2.5", &react_dom_sri, true);
    let helpers = target("@swc/helpers", "0.5.0", &helpers_sri, false);

    let result = link_packages_v2_with_compatibility_bin_names(
        &project,
        vec![next, react, react_dom, helpers],
        &store,
        LinkerMode::Isolated,
        None,
        &["next".to_string()],
    )
    .unwrap();

    assert_eq!(result.bin_linked, 1, "next's bin shim must still be linked");
    let virtual_root = project
        .join("node_modules")
        .join(".lpm")
        .canonicalize()
        .expect("project-local virtual store should exist");
    assert!(virtual_root.is_dir());
    assert!(
        !project.join(".lpm").join("compat").exists(),
        "virtual store must live under node_modules/.lpm rather than project root",
    );
    assert!(
        !project.join("node_modules/.lpm/compat").exists(),
        "project-local virtual store replaces the legacy compat island",
    );
    let store_root = store
        .paths()
        .root()
        .canonicalize()
        .expect("store root should exist");
    let next_root = project.join("node_modules").join("next");
    let next_real = next_root
        .canonicalize()
        .expect("project next root should resolve");
    assert!(
        next_real.starts_with(&virtual_root),
        "Next's root realpath must stay under the project-local virtual store, got {}",
        next_real.display(),
    );
    assert!(
        !next_real.starts_with(&store_root),
        "Next's root realpath must not point straight into the global virtual-store store",
    );

    let next_node_modules = next_real
        .parent()
        .expect("next package dir should live under node_modules");
    for package in ["react", "react-dom", "@swc/helpers"] {
        let package_dir = next_node_modules.join(package);
        assert!(
            package_dir.join("package.json").is_file(),
            "{package} must be available inside Next's project-local virtual store entry",
        );
        let package_real = package_dir
            .canonicalize()
            .unwrap_or_else(|e| panic!("{package} should resolve: {e}"));
        assert!(
            package_real.starts_with(&virtual_root),
            "{package} must resolve inside the project-local virtual store, got {}",
            package_real.display(),
        );
        assert!(
            !package_real.starts_with(&store_root),
            "{package} must not resolve straight into the global virtual-store store",
        );
    }

    #[cfg(unix)]
    {
        let shim = project.join("node_modules").join(".bin").join("next");
        assert_unix_shim_executes_under(&shim, &virtual_root, "next bin shim");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn project_local_virtual_store_uses_relative_symlinks_and_rebuilds_after_node_modules_removal() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let tool_sri = synthetic_sri(b"v2/store-cache/tool");
    write_object(
            &store,
            &tool_sri,
            &[
                (
                    "package.json",
                    br#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/tool.js"},"dependencies":{"helper":"1.0.0"}}"#,
                ),
                ("bin/tool.js", b"#!/usr/bin/env node\n"),
            ],
        );
    let helper_sri = synthetic_sri(b"v2/store-cache/helper");
    write_object(
        &store,
        &helper_sri,
        &[("package.json", br#"{"name":"helper","version":"1.0.0"}"#)],
    );

    let make_targets = || {
        let mut tool = target("tool", "1.0.0", &tool_sri, true);
        Arc::make_mut(&mut tool.target).dependencies =
            vec![LinkDependency::registry("helper", "1.0.0")];
        vec![tool, target("helper", "1.0.0", &helper_sri, false)]
    };

    link_packages_v2_with_compatibility_bin_names(
        &project,
        make_targets(),
        &store,
        LinkerMode::Isolated,
        None,
        &["tool".to_string()],
    )
    .unwrap();

    assert!(
        !store.paths().compat_root().exists(),
        "project-local virtual store must not create global store/v2/compat"
    );

    let sibling = find_symlink_named(&project.join("node_modules/.lpm"), "helper")
        .expect("helper sibling symlink should exist in project-local .lpm");
    let target_path = std::fs::read_link(&sibling).unwrap();
    assert!(
        target_path.is_relative(),
        "project-local sibling symlink must be relative, got {}",
        target_path.display(),
    );
    assert!(sibling.exists(), "relative sibling symlink must resolve");

    std::fs::remove_dir_all(project.join("node_modules")).unwrap();

    link_packages_v2_with_compatibility_bin_names(
        &project,
        make_targets(),
        &store,
        LinkerMode::Isolated,
        None,
        &["tool".to_string()],
    )
    .unwrap();

    assert!(
        find_symlink_named(&project.join("node_modules/.lpm"), "helper")
            .is_some_and(|p| p.exists()),
        "project-local virtual store must rebuild cleanly after node_modules removal",
    );
}

#[cfg(target_os = "macos")]
#[test]
fn project_local_virtual_store_recovers_when_link_meta_is_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let sri = synthetic_sri(b"project_local_recovers_missing_link_meta");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"tool","version":"1.0.0","bin":{"tool":"cli.js"}}"#,
            ),
            ("cli.js", b"#!/usr/bin/env node\n"),
        ],
    );
    let link = || {
        link_packages_v2_with_compatibility_bin_names(
            &project,
            vec![target("tool", "1.0.0", &sri, true)],
            &store,
            LinkerMode::Isolated,
            None,
            &["tool".to_string()],
        )
    };
    let first = link().unwrap();
    let entry_dir = first.materialized[0]
        .destination
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let store_index_path = entry_dir
        .parent()
        .unwrap()
        .join(lpm_store::v2::PROJECT_STORE_INDEX_FILENAME);
    assert!(
        store_index_path.is_file(),
        "project-local virtual store must persist consolidated .store-index"
    );
    assert!(
        lpm_store::v2::LinkMeta::read_from(entry_dir).is_ok(),
        "LinkMeta::read_from must resolve entries from consolidated .store-index"
    );
    std::fs::remove_file(&store_index_path).unwrap();

    let second = link().unwrap();
    assert_eq!(second.linked, 1, "entry missing LinkMeta must be rebuilt");
    assert!(
        store_index_path.is_file(),
        "rebuilt entry must restore consolidated .store-index"
    );
    assert!(lpm_store::v2::LinkMeta::read_from(entry_dir).is_ok());
    assert!(project.join("node_modules/tool/cli.js").is_file());
}

#[cfg(target_os = "macos")]
#[test]
fn project_local_virtual_store_recovers_when_package_manifest_is_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let sri = synthetic_sri(b"project_local_recovers_missing_package_manifest");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"tool","version":"1.0.0","bin":{"tool":"cli.js"}}"#,
            ),
            ("cli.js", b"#!/usr/bin/env node\n"),
        ],
    );
    let link = || {
        link_packages_v2_with_compatibility_bin_names(
            &project,
            vec![target("tool", "1.0.0", &sri, true)],
            &store,
            LinkerMode::Isolated,
            None,
            &["tool".to_string()],
        )
    };
    let first = link().unwrap();
    let pkg_dir = &first.materialized[0].destination;
    std::fs::remove_file(pkg_dir.join("package.json")).unwrap();
    std::fs::remove_file(pkg_dir.join("cli.js")).unwrap();

    let second = link().unwrap();
    assert_eq!(
        second.linked, 1,
        "entry missing package.json must be rebuilt"
    );
    assert!(
        project.join("node_modules/tool/cli.js").is_file(),
        "rebuilt project-local virtual store entry must restore package content"
    );
}

/// Recursively find the first symlink whose file name matches `name`.
#[cfg(target_os = "macos")]
fn find_symlink_named(root: &Path, name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let ft = entry.file_type().ok()?;
        if ft.is_symlink() {
            if entry.file_name().to_str() == Some(name) {
                return Some(path);
            }
        } else if ft.is_dir()
            && let Some(found) = find_symlink_named(&path, name)
        {
            return Some(found);
        }
    }
    None
}

#[test]
fn link_packages_v2_compatibility_island_prefers_declared_dependency_context() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let server_sri = synthetic_sri(b"v2/compat-context/dev-server");
    write_object(
            &store,
            &server_sri,
            &[
                (
                    "package.json",
                    br#"{"name":"dev-server","version":"1.0.0","bin":{"dev-server":"bin/dev-server.js"},"dependencies":{"shared":"1.0.0"}}"#,
                ),
                ("bin/dev-server.js", b"#!/usr/bin/env node\n"),
            ],
        );
    let cli_sri = synthetic_sri(b"v2/compat-context/delegated-cli");
    write_object(
        &store,
        &cli_sri,
        &[(
            "package.json",
            br#"{"name":"delegated-cli","version":"1.0.0"}"#,
        )],
    );
    let shared_dep_sri = synthetic_sri(b"v2/compat-context/shared-1");
    write_object(
        &store,
        &shared_dep_sri,
        &[("package.json", br#"{"name":"shared","version":"1.0.0"}"#)],
    );
    let shared_root_sri = synthetic_sri(b"v2/compat-context/shared-2");
    write_object(
        &store,
        &shared_root_sri,
        &[("package.json", br#"{"name":"shared","version":"2.0.0"}"#)],
    );

    let mut server = target("dev-server", "1.0.0", &server_sri, true);
    Arc::make_mut(&mut server.target).dependencies =
        vec![LinkDependency::registry("shared", "1.0.0")];
    let delegated_cli = target("delegated-cli", "1.0.0", &cli_sri, true);
    let shared_dep = target("shared", "1.0.0", &shared_dep_sri, false);
    let shared_root = target("shared", "2.0.0", &shared_root_sri, true);

    link_packages_v2_with_compatibility_bin_names(
        &project,
        vec![server, delegated_cli, shared_dep, shared_root],
        &store,
        LinkerMode::Isolated,
        None,
        &["dev-server".to_string()],
    )
    .unwrap();

    let virtual_root = project
        .join("node_modules")
        .join(".lpm")
        .canonicalize()
        .expect("project-local virtual store should exist");
    assert!(virtual_root.is_dir());
    let server_real = project
        .join("node_modules")
        .join("dev-server")
        .canonicalize()
        .expect("dev-server root should resolve");
    assert!(
        server_real.starts_with(&virtual_root),
        "dev-server root should resolve inside project-local .lpm, got {}",
        server_real.display(),
    );
    let server_node_modules = server_real
        .parent()
        .expect("dev-server package dir should live under node_modules");

    let shared_package_json = server_node_modules.join("shared").join("package.json");
    let shared_manifest =
        std::fs::read_to_string(&shared_package_json).expect("shared package.json");
    assert!(
        shared_manifest.contains("\"version\":\"1.0.0\""),
        "package-owned dependency should beat project direct context at {}, got {shared_manifest}",
        shared_package_json.display(),
    );
}

#[test]
fn link_packages_v2_skips_compatibility_for_dependency_free_direct_bin() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"v2/dependency-free-bin/tool");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/tool.js"}}"#,
            ),
            ("bin/tool.js", b"#!/usr/bin/env node\n"),
        ],
    );

    let result = link_packages_v2(
        &project,
        vec![target("tool", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert_eq!(result.bin_linked, 1, "tool's bin shim must be linked");
    assert!(
        !project
            .join("node_modules")
            .join(".lpm")
            .join("compat")
            .exists(),
        "dependency-free direct bins should not need compatibility islands"
    );
    assert!(bin_shim_path(&project, "tool").exists());
}

#[test]
fn plain_install_links_bins_but_skips_compat_island() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let tool_sri = synthetic_sri(b"v2/plain-install/tool");
    write_object(
            &store,
            &tool_sri,
            &[
                (
                    "package.json",
                    br#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/tool.js"},"dependencies":{"helper":"1.0.0"}}"#,
                ),
                ("bin/tool.js", b"#!/usr/bin/env node\n"),
            ],
        );
    let helper_sri = synthetic_sri(b"v2/plain-install/helper");
    write_object(
        &store,
        &helper_sri,
        &[("package.json", br#"{"name":"helper","version":"1.0.0"}"#)],
    );

    let mut tool = target("tool", "1.0.0", &tool_sri, true);
    Arc::make_mut(&mut tool.target).dependencies =
        vec![LinkDependency::registry("helper", "1.0.0")];

    let result = link_packages_v2(
        &project,
        vec![tool, target("helper", "1.0.0", &helper_sri, false)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert_eq!(
        result.bin_linked, 1,
        "bin shims must still be linked on a plain install"
    );
    #[cfg(windows)]
    let shim = project.join("node_modules").join(".bin").join("tool.cmd");
    #[cfg(not(windows))]
    let shim = project.join("node_modules").join(".bin").join("tool");
    assert!(
        shim.exists(),
        "tool's bin shim must exist after a plain install",
    );
    #[cfg(unix)]
    {
        let shim_content = std::fs::read_to_string(&shim).expect("tool shim");
        assert!(
            shim_content.contains("\"$basedir\"/'../.lpm/"),
            "standalone project-local bin shim should resolve through portable $basedir without needing NODE_PATH: {shim_content}"
        );
    }
    assert!(
        !project
            .join("node_modules")
            .join(".lpm")
            .join("compat")
            .exists(),
        "a plain install (no compatibility bins) must NOT build the compat island",
    );
}

/// A user named O'Brien, or Çağrı, gets `.cmd` shims that run: they name
/// the package through the project's own link, so they hold neither the
/// project's path, whose `'` and `&` cmd.exe can't take, nor the store's,
/// whose non-ASCII user folder cmd.exe reads in the console's code page.
#[cfg(windows)]
#[test]
fn windows_bin_shims_run_whatever_the_project_and_store_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("Çağrı").join("store"));
    let tool_sri = synthetic_sri(b"v2/windows-shim-paths/tool");
    write_object(
        &store,
        &tool_sri,
        &[
            (
                "package.json",
                br#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/tool.js"},"dependencies":{"helper":"1.0.0"}}"#,
            ),
            (
                "bin/tool.js",
                b"console.log('tool ran with ' + process.argv.slice(2).join(' '))\n",
            ),
        ],
    );
    let helper_sri = synthetic_sri(b"v2/windows-shim-paths/helper");
    write_object(
        &store,
        &helper_sri,
        &[("package.json", br#"{"name":"helper","version":"1.0.0"}"#)],
    );
    for folder in ["plain", "O'Brien & R&D (Çağrı) !x!"] {
        let project = tmp.path().join(folder).join("app");
        std::fs::create_dir_all(&project).unwrap();
        let mut tool = target("tool", "1.0.0", &tool_sri, true);
        Arc::make_mut(&mut tool.target).dependencies =
            vec![LinkDependency::registry("helper", "1.0.0")];

        link_packages_v2(
            &project,
            vec![tool, target("helper", "1.0.0", &helper_sri, false)],
            &store,
            LinkerMode::Isolated,
            None,
        )
        .unwrap();

        let shim = bin_shim_path(&project, "tool");
        let content = std::fs::read(&shim).expect("tool's .cmd shim");
        let text = String::from_utf8_lossy(&content);
        assert!(content.is_ascii(), "{folder}: {text}");
        assert!(text.contains(r"%dp0%..\tool\bin\tool.js"), "{text}");
        assert!(
            text.contains(r#"@SET "NODE_PATH=%dp0%..;%NODE_PATH%""#),
            "{text}"
        );
        let output = std::process::Command::new(&shim)
            .arg("hello")
            .output()
            .expect("run the shim");
        assert!(output.status.success(), "{folder}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("tool ran with hello"),
            "{folder}: {output:?}"
        );

        // Found on PATH by a quoted name, from another directory, where
        // `%~dp0` in a batch file's main body names the current directory;
        // and with delayed expansion on, which would read `!x!` out of the
        // project's path.
        use std::os::windows::process::CommandExt as _;
        let path = std::env::join_paths(
            std::iter::once(project.join("node_modules").join(".bin"))
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        let output = std::process::Command::new("cmd.exe")
            .args(["/d", "/v:on", "/s", "/c"])
            .raw_arg("\"\"tool\" hello\"")
            .env("PATH", path)
            .current_dir(tmp.path())
            .output()
            .expect("run the shim through PATH");
        assert!(output.status.success(), "{folder}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("tool ran with hello"),
            "{folder}: {output:?}"
        );
    }
}

#[test]
fn link_packages_v2_materializes_direct_bin_without_unrelated_direct_deps() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let tool_sri = synthetic_sri(b"v2/default-bin/tool");
    write_object(
            &store,
            &tool_sri,
            &[
                (
                    "package.json",
                    br#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/tool.js"},"dependencies":{"helper":"1.0.0"}}"#,
                ),
                ("bin/tool.js", b"#!/usr/bin/env node\n"),
            ],
        );
    let helper_sri = synthetic_sri(b"v2/default-bin/helper");
    write_object(
        &store,
        &helper_sri,
        &[("package.json", br#"{"name":"helper","version":"1.0.0"}"#)],
    );
    let library_sri = synthetic_sri(b"v2/default-bin/library");
    write_object(
        &store,
        &library_sri,
        &[("package.json", br#"{"name":"library","version":"1.0.0"}"#)],
    );

    let mut tool = target("tool", "1.0.0", &tool_sri, true);
    Arc::make_mut(&mut tool.target).dependencies =
        vec![LinkDependency::registry("helper", "1.0.0")];

    let result = link_packages_v2_with_compatibility_bin_names(
        &project,
        vec![
            tool,
            target("helper", "1.0.0", &helper_sri, false),
            target("library", "1.0.0", &library_sri, true),
        ],
        &store,
        LinkerMode::Isolated,
        None,
        &["tool".to_string()],
    )
    .unwrap();

    assert_eq!(result.bin_linked, 1, "tool's bin shim must still be linked");
    let virtual_root = project
        .join("node_modules")
        .join(".lpm")
        .canonicalize()
        .expect("project-local virtual store should exist");
    assert!(virtual_root.is_dir());
    assert!(
        !project.join("node_modules/.lpm/compat").exists(),
        "project-local virtual store must not duplicate packages into .lpm/compat"
    );
    assert!(bin_shim_path(&project, "tool").exists());
    #[cfg(unix)]
    {
        let shim = project.join("node_modules").join(".bin").join("tool");
        assert_unix_shim_executes_under(&shim, &virtual_root, "direct bin shim");
    }
}

#[test]
fn link_packages_v2_with_requested_bin_materializes_project_local_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"v2/unrequested-bin/tool");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/tool.js"}}"#,
            ),
            ("bin/tool.js", b"#!/usr/bin/env node\n"),
        ],
    );

    let result = link_packages_v2_with_compatibility_bin_names(
        &project,
        vec![target("tool", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
        &["tool".to_string()],
    )
    .unwrap();

    assert_eq!(result.bin_linked, 1, "tool's bin shim must be linked");
    let virtual_root = project
        .join("node_modules")
        .join(".lpm")
        .canonicalize()
        .expect("project-local virtual store should exist");
    assert!(virtual_root.is_dir());
    assert!(!virtual_root.join("compat").exists());
    #[cfg(unix)]
    {
        let shim = project.join("node_modules").join(".bin").join("tool");
        assert_unix_shim_executes_under(&shim, &virtual_root, "requested direct bin shim");
    }
}

#[test]
fn project_compatibility_bins_ready_accepts_projects_without_direct_bins() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    let package_dir = project.join("node_modules").join("library");
    std::fs::create_dir_all(&package_dir).unwrap();
    std::fs::write(
        package_dir.join("package.json"),
        br#"{"name":"library","version":"1.0.0"}"#,
    )
    .unwrap();

    assert!(
        project_compatibility_bins_ready(&project, &[]),
        "projects with no direct package bins do not need a compatibility .bin layout"
    );
}

#[test]
fn project_compatibility_bins_ready_rejects_missing_discovered_direct_bin() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    let package_dir = project.join("node_modules").join("tool");
    std::fs::create_dir_all(&package_dir).unwrap();
    std::fs::write(
            package_dir.join("package.json"),
            br#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/tool.js"},"dependencies":{"helper":"1.0.0"}}"#,
        )
        .unwrap();

    assert!(
        !project_compatibility_bins_ready(&project, &[]),
        "discovered direct package bins require a .bin shim into the compatibility layout"
    );
}

#[test]
fn project_compatibility_bins_ready_rejects_missing_requested_shim_for_direct_bin() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    let package_dir = project.join("node_modules").join("tool");
    std::fs::create_dir_all(&package_dir).unwrap();
    std::fs::write(
        package_dir.join("package.json"),
        br#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/tool.js"}}"#,
    )
    .unwrap();

    assert!(
        !project_compatibility_bins_ready(&project, &["tool".to_string()]),
        "a requested package bin requires a .bin shim into the compatibility layout"
    );
}

#[cfg(unix)]
#[test]
fn finalize_existing_link_entries_refreshes_compatibility_copy_after_generated_bin() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"v2/generated-bin/tool");
    write_object(
        &store,
        &sri,
        &[(
            "package.json",
            br#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/tool.js"}}"#,
        )],
    );
    let tool = target("tool", "1.0.0", &sri, true);

    let first = link_packages_v2_with_compatibility_bin_names(
        &project,
        vec![tool.clone()],
        &store,
        LinkerMode::Isolated,
        None,
        &["tool".to_string()],
    )
    .unwrap();
    assert_eq!(
        first.bin_linked, 0,
        "pre-build link must skip a declared bin whose target does not exist yet"
    );

    let link_pkg = first
        .materialized
        .iter()
        .find(|m| m.name == "tool")
        .map(|m| m.destination.clone())
        .expect("initial link must populate the project-local virtual store entry");
    let generated_bin = link_pkg.join("bin").join("tool.js");
    std::fs::create_dir_all(generated_bin.parent().unwrap()).unwrap();
    std::fs::write(&generated_bin, b"#!/usr/bin/env node\n").unwrap();

    let refreshed = finalize_existing_link_entries_with_compatibility_bin_names(
        &project,
        vec![tool],
        &store,
        LinkerMode::Isolated,
        None,
        &["tool".to_string()],
    )
    .unwrap();
    assert_eq!(
        refreshed.bin_linked, 1,
        "post-build finalize must link the generated bin"
    );

    let virtual_root = project
        .join("node_modules")
        .join(".lpm")
        .canonicalize()
        .expect("project-local virtual store should exist");
    assert!(virtual_root.is_dir());
    let shim = project.join("node_modules").join(".bin").join("tool");
    assert_unix_shim_executes_under(&shim, &virtual_root, "generated bin shim");
}

#[test]
fn link_packages_v2_skips_dependency_local_name_with_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let consumer_sri = synthetic_sri(b"link_packages_v2/unsafe_dep_consumer");
    write_object(
        &store,
        &consumer_sri,
        &[(
            "package.json",
            b"{\"name\":\"consumer\",\"version\":\"1.0.0\"}",
        )],
    );
    let dep_sri = synthetic_sri(b"link_packages_v2/unsafe_dep_target");
    write_object(
        &store,
        &dep_sri,
        &[(
            "package.json",
            b"{\"name\":\"debug\",\"version\":\"1.0.0\"}",
        )],
    );

    let mut consumer = target("consumer", "1.0.0", &consumer_sri, true);
    Arc::make_mut(&mut consumer.target).dependencies = vec![LinkDependency::new(
        "../../../../escape",
        "debug",
        "1.0.0",
        None,
    )];
    let debug = target("debug", "1.0.0", &dep_sri, false);

    let result = link_packages_v2(
        &project,
        vec![consumer, debug],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert_eq!(result.linked, 2);
    assert!(
        project.join("escape").symlink_metadata().is_err(),
        "unsafe dependency local name must not create an entry outside the link entry",
    );
}

#[cfg(unix)]
#[test]
fn link_packages_v2_supports_local_source_dep_edges() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let source_dir = tmp.path().join("sources").join("cycle-b");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&source_dir).unwrap();

    std::fs::write(
        source_dir.join("package.json"),
        b"{\"name\":\"@smoke/cycle-b\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    std::fs::write(source_dir.join("index.js"), b"module.exports = 'before';\n").unwrap();

    let local_sri = synthetic_sri(b"link_packages_v2/local_source_cycle_b");
    write_local_source_object(&store, &local_sri, &source_dir);

    let consumer_sri = synthetic_sri(b"link_packages_v2/external_reentry");
    write_object(
            &store,
            &consumer_sri,
            &[(
                "package.json",
                b"{\"name\":\"external-reentry\",\"version\":\"1.0.0\",\"dependencies\":{\"@smoke/cycle-b\":\"1.0.0\"}}",
            )],
        );

    let mut consumer = target("external-reentry", "1.0.0", &consumer_sri, true);
    Arc::make_mut(&mut consumer.target).dependencies =
        vec![LinkDependency::registry("@smoke/cycle-b", "1.0.0")];

    let mut local = target("@smoke/cycle-b", "1.0.0", &local_sri, false);
    Arc::make_mut(&mut local.target).materialization = crate::Materialization::DirectorySource;

    let result = link_packages_v2(
        &project,
        vec![consumer, local],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    let consumer_link_pkg = result
        .materialized
        .iter()
        .find(|m| m.name == "external-reentry")
        .map(|m| m.destination.clone())
        .unwrap();
    let consumer_link_dir = consumer_link_pkg.parent().unwrap().parent().unwrap();
    let local_sibling = consumer_link_dir
        .join("node_modules")
        .join("@smoke/cycle-b");
    assert!(
        local_sibling.join("package.json").is_file(),
        "local-source dep sibling must resolve inside the consumer link entry"
    );

    let local_link_pkg = result
        .materialized
        .iter()
        .find(|m| m.name == "@smoke/cycle-b")
        .map(|m| m.destination.clone())
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(local_link_pkg.join("index.js")).unwrap(),
        "module.exports = 'before';\n"
    );
    assert!(
        !local_link_pkg
            .join("index.js")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "local-source entrypoints must be real files so Node resolves deps from the virtual-store link entry"
    );
}

#[test]
fn link_packages_v2_wipes_legacy_v1_wrappers() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let v1_wrappers = project.join(".lpm").join("wrappers").join("stale@1.0.0");
    std::fs::create_dir_all(&v1_wrappers).unwrap();
    std::fs::write(v1_wrappers.join("ghost"), b"left over").unwrap();

    let sri = synthetic_sri(b"link_packages_v2/wipe");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}")],
    );

    link_packages_v2(
        &project,
        vec![target("x", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert!(
        !project.join(".lpm").join("wrappers").exists(),
        "virtual-store linker must wipe legacy v1 wrapper tree"
    );
}

#[test]
fn link_packages_v2_empty_graph_removes_stale_project_links() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");

    let sri = synthetic_sri(b"link_packages_v2/empty-graph-reconcile");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                b"{\"name\":\"stale-tool\",\"version\":\"1.0.0\",\"bin\":{\"stale-tool\":\"cli.js\"}}",
            ),
            ("cli.js", b"#!/usr/bin/env node\n"),
        ],
    );
    link_packages_v2(
        &project,
        vec![target("stale-tool", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();
    assert!(project.join("node_modules").join("stale-tool").exists());
    assert!(bin_shim_path(&project, "stale-tool").exists());

    link_packages_v2(&project, Vec::new(), &store, LinkerMode::Isolated, None).unwrap();

    assert!(
        !project.join("node_modules").join("stale-tool").exists(),
        "an empty desired graph must remove the last stale root link"
    );
    assert!(
        !bin_shim_path(&project, "stale-tool").exists(),
        "an empty desired graph must remove stale package bin shims"
    );
}

#[test]
fn link_packages_v2_prunes_legacy_compatibility_island_on_install() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");

    let sri = synthetic_sri(b"link_packages_v2/remove-legacy-compatibility-island");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                b"{\"name\":\"tool\",\"version\":\"1.0.0\",\"bin\":{\"tool\":\"cli.js\"}}",
            ),
            ("cli.js", b"#!/usr/bin/env node\n"),
        ],
    );
    let compatibility_root = project.join("node_modules").join(".lpm").join("compat");
    std::fs::create_dir_all(&compatibility_root).unwrap();
    std::fs::write(compatibility_root.join("stale"), b"legacy").unwrap();
    assert!(compatibility_root.is_dir());

    link_packages_v2(
        &project,
        vec![target("tool", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert!(
        !compatibility_root.exists(),
        "project-local virtual store install must prune stale legacy .lpm/compat directories"
    );
}

#[cfg(not(target_os = "macos"))]
#[test]
fn scripted_project_local_package_files_do_not_share_writable_store_inodes() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let sri = synthetic_sri(b"scripted_project_local_package_files_do_not_share_store_inodes");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                b"{\"name\":\"tool\",\"version\":\"1.0.0\",\"scripts\":{\"postinstall\":\"node cli.js\"},\"bin\":{\"tool\":\"cli.js\"}}",
            ),
            ("cli.js", b"original bytes"),
        ],
    );
    let target = target("tool", "1.0.0", &sri, true);
    let plan =
        link_v2_prepare(&project, vec![target.clone()], &store, LinkerMode::Isolated).unwrap();
    link_v2_one(&plan, &target, &store).unwrap();
    link_v2_finalize(&project, &plan, &store, None).unwrap();
    let store_file = store.paths().object_dir(&sri).unwrap().join("cli.js");
    let project_file = project.join("node_modules").join("tool").join("cli.js");

    std::fs::write(&project_file, b"project mutation").unwrap();

    assert_eq!(
        std::fs::read(&store_file).unwrap(),
        b"original bytes",
        "project-local writes to scripted packages must not mutate the global store object"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let store_metadata = std::fs::metadata(&store_file).unwrap();
        let project_metadata = std::fs::metadata(&project_file).unwrap();
        assert_ne!(
            (store_metadata.dev(), store_metadata.ino()),
            (project_metadata.dev(), project_metadata.ino()),
            "scripted project-local package files must not hardlink global store objects"
        );
    }
}

#[test]
fn script_free_project_local_package_files_do_not_share_writable_store_inodes() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let sri = synthetic_sri(b"script_free_project_local_package_files_do_not_share_store_inodes");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                b"{\"name\":\"plain\",\"version\":\"1.0.0\"}",
            ),
            ("index.js", b"original plain bytes"),
        ],
    );
    let t = target("plain", "1.0.0", &sri, true);
    let plan = link_v2_prepare(&project, vec![t.clone()], &store, LinkerMode::Isolated).unwrap();
    link_v2_one(&plan, &t, &store).unwrap();
    link_v2_finalize(&project, &plan, &store, None).unwrap();

    let store_file = store.paths().object_dir(&sri).unwrap().join("index.js");
    let project_file = project.join("node_modules/plain/index.js");
    if let Err(err) = std::fs::write(&project_file, b"mutated in project") {
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "read-only hardlink must reject in-place writes with PermissionDenied, got: {err}"
        );
    }
    assert_eq!(
        std::fs::read(&store_file).unwrap(),
        b"original plain bytes",
        "editing a script-free package inside node_modules/.lpm must never mutate objects/<sri>"
    );
}

#[test]
fn warm_project_local_reuse_repairs_deleted_internal_dependency_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let dep_sri = synthetic_sri(b"warm_reuse_repairs_dep/dep");
    let parent_sri = synthetic_sri(b"warm_reuse_repairs_dep/parent");
    write_object(
        &store,
        &dep_sri,
        &[
            ("package.json", b"{\"name\":\"leaf\",\"version\":\"1.0.0\"}"),
            ("index.js", b"module.exports = 'leaf';"),
        ],
    );
    write_object(
        &store,
        &parent_sri,
        &[
            (
                "package.json",
                b"{\"name\":\"parent\",\"version\":\"1.0.0\",\"dependencies\":{\"leaf\":\"1.0.0\"}}",
            ),
            ("index.js", b"module.exports = require('leaf');"),
        ],
    );
    let dep_target = target("leaf", "1.0.0", &dep_sri, false);
    let mut parent_target = target("parent", "1.0.0", &parent_sri, true);
    Arc::make_mut(&mut parent_target.target)
        .dependencies
        .push(crate::LinkDependency {
            local: "leaf".into(),
            target_name: "leaf".into(),
            target_version: "1.0.0".into(),
            target_wrapper_id: None,
        });
    parent_target
        .dependency_targets
        .insert("leaf".into(), dep_target.instance_id);

    link_packages_v2(
        &project,
        vec![parent_target.clone(), dep_target.clone()],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    let parent_pkg_dir = project.join("node_modules/parent").canonicalize().unwrap();
    let dep_link = parent_pkg_dir.parent().unwrap().join("leaf");
    assert!(dep_link.symlink_metadata().is_ok());
    lpm_common::symlink::remove_path_entry(&dep_link).unwrap();
    assert!(dep_link.symlink_metadata().is_err());

    link_packages_v2(
        &project,
        vec![parent_target, dep_target],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();
    assert!(
        dep_link.symlink_metadata().is_ok(),
        "warm project-local reinstall must detect and repair missing internal dependency symlinks"
    );
}

#[cfg(unix)]
#[test]
fn link_packages_v2_refuses_legacy_cleanup_through_symlinked_lpm_dir() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let outside_lpm = tmp.path().join("outside-lpm");
    let outside_wrappers = outside_lpm.join("wrappers");
    std::fs::create_dir_all(&outside_wrappers).unwrap();
    std::fs::write(outside_wrappers.join("keep"), b"outside project").unwrap();
    std::fs::create_dir_all(&project).unwrap();
    symlink(&outside_lpm, project.join(".lpm")).unwrap();

    let sri = synthetic_sri(b"link_packages_v2/symlinked-legacy-state");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}")],
    );

    let error = link_packages_v2(
        &project,
        vec![target("x", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap_err();

    assert!(
        outside_wrappers.join("keep").is_file(),
        "legacy cleanup must not delete through a symlinked project .lpm directory; error: {error}"
    );
}

#[test]
fn link_v2_prepare_defers_project_cleanup_until_finalize() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let v1_wrappers = project.join(".lpm").join("wrappers").join("stale@1.0.0");
    std::fs::create_dir_all(&v1_wrappers).unwrap();
    std::fs::write(v1_wrappers.join("ghost"), b"left over").unwrap();

    let sri = synthetic_sri(b"link_v2_prepare/deferred_cleanup");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}")],
    );

    let plan = link_v2_prepare(
        &project,
        vec![target("x", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
    )
    .unwrap();

    assert!(
        project.join(".lpm").join("wrappers").exists(),
        "prepare must not mutate project state before the workspace commit barrier"
    );

    link_v2_one(&plan, &plan.augmented_targets[0], &store).unwrap();
    link_v2_finalize(&project, &plan, &store, None).unwrap();

    assert!(
        !project.join(".lpm").join("wrappers").exists(),
        "finalize must remove legacy project state at commit time"
    );
}

#[test]
fn link_packages_v2_with_explicit_root_link_names() {
    // `root_link_names = Some([])` means "explicitly no root
    // symlinks" — even for an `is_direct = true` target. Mirrors
    // the LinkTarget contract.
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");

    let sri = synthetic_sri(b"link_packages_v2/explicit_empty");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\",\"version\":\"1.0.0\"}")],
    );

    let mut t = target("a", "1.0.0", &sri, true);
    Arc::make_mut(&mut t.target).root_link_names = Some(vec![]);
    let result = link_packages_v2(&project, vec![t], &store, LinkerMode::Isolated, None).unwrap();
    assert_eq!(result.symlinked, 0);
    assert!(!project.join("node_modules").join("a").exists());
}

#[test]
fn link_packages_v2_removes_stale_root_symlinks_without_wiping_node_modules() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let a_sri = synthetic_sri(b"v2/reconcile/a");
    let b_sri = synthetic_sri(b"v2/reconcile/b");
    write_object(
        &store,
        &a_sri,
        &[("package.json", b"{\"name\":\"a\",\"version\":\"1.0.0\"}")],
    );
    write_object(
        &store,
        &b_sri,
        &[("package.json", b"{\"name\":\"b\",\"version\":\"1.0.0\"}")],
    );

    link_packages_v2(
        &project,
        vec![
            target("a", "1.0.0", &a_sri, true),
            target("b", "1.0.0", &b_sri, true),
        ],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();
    assert!(project.join("node_modules").join("a").exists());
    assert!(project.join("node_modules").join("b").exists());

    link_packages_v2(
        &project,
        vec![target("a", "1.0.0", &a_sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert!(project.join("node_modules").join("a").exists());
    assert!(!project.join("node_modules").join("b").exists());
    assert!(project.join("node_modules").exists());
}

#[test]
fn link_packages_v2_leaves_another_writer_s_temporaries_and_removes_abandoned_ones() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let node_modules = project.join("node_modules");
    std::fs::create_dir_all(node_modules.join("@scope")).unwrap();
    let a_sri = synthetic_sri(b"v2/reconcile/temporaries");
    write_object(
        &store,
        &a_sri,
        &[("package.json", b"{\"name\":\"a\",\"version\":\"1.0.0\"}")],
    );
    // Another install links into this node_modules while it is linked, each
    // link written as an atomic-write temporary and then renamed into place.
    let in_flight = node_modules.join(".lpm-AAAAAAAAAAAAAAAA");
    let scoped_in_flight = node_modules.join("@scope").join(".lpm-BBBBBBBBBBBBBBBB");
    let abandoned = node_modules.join(".lpm-CCCCCCCCCCCCCCCC");
    for path in [&in_flight, &scoped_in_flight, &abandoned] {
        std::fs::write(path, b"").unwrap();
    }
    let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(24 * 60 * 60);
    std::fs::File::options()
        .write(true)
        .open(&abandoned)
        .unwrap()
        .set_modified(long_ago)
        .unwrap();

    link_packages_v2(
        &project,
        vec![target("a", "1.0.0", &a_sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert!(node_modules.join("a").exists());
    assert!(in_flight.exists(), "another writer's temporary was removed");
    assert!(
        scoped_in_flight.exists(),
        "another writer's temporary in a scope was removed"
    );
    assert!(!abandoned.exists(), "an abandoned temporary was kept");
}

#[test]
fn link_packages_v2_does_not_create_self_reference() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"link_packages_v2/self_ref");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"d\",\"version\":\"1.0.0\"}")],
    );

    let result = link_packages_v2(
        &project,
        vec![target("d", "1.0.0", &sri, false)],
        &store,
        LinkerMode::Isolated,
        Some("self-pkg"),
    )
    .unwrap();

    assert!(!result.self_referenced);
    let self_link = project.join("node_modules").join("self-pkg");
    assert!(
        self_link.symlink_metadata().is_err(),
        "virtual-store linker must not create a project self-link"
    );
}

#[cfg(unix)]
#[test]
fn stale_absolute_self_ref_symlink_to_project_dir_is_removed_and_unrelated_link_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let other_dir = tmp.path().join("other");
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    std::fs::create_dir_all(&other_dir).unwrap();

    let sri = synthetic_sri(b"link_packages_v2/stale_self_ref");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"d\",\"version\":\"1.0.0\"}")],
    );

    // 1. Legacy absolute symlink pointing at `project` itself is cleaned up.
    let self_link = project.join("node_modules").join("self-pkg");
    std::os::unix::fs::symlink(std::fs::canonicalize(&project).unwrap(), &self_link).unwrap();

    let result = link_packages_v2(
        &project,
        vec![target("d", "1.0.0", &sri, false)],
        &store,
        LinkerMode::Isolated,
        Some("self-pkg"),
    )
    .unwrap();

    assert!(!result.self_referenced);
    assert!(
        self_link.symlink_metadata().is_err(),
        "legacy absolute self-link targeting canonical project_dir must be removed"
    );

    // 2. Unrelated user symlink pointing elsewhere is preserved.
    std::os::unix::fs::symlink(&other_dir, &self_link).unwrap();
    let result2 = link_packages_v2(
        &project,
        vec![target("d", "1.0.0", &sri, false)],
        &store,
        LinkerMode::Isolated,
        Some("self-pkg"),
    )
    .unwrap();
    assert!(!result2.self_referenced);
    assert_eq!(std::fs::read_link(&self_link).unwrap(), other_dir);
}

#[test]
fn publicly_hoisted_transitive_bin_never_overwrites_direct_dependency_bin() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let direct_sri = synthetic_sri(b"bin_precedence/direct_eslint");
    write_object(
        &store,
        &direct_sri,
        &[
            (
                "package.json",
                br#"{"name":"eslint","version":"9.0.0","bin":{"eslint":"./bin/real.js"}}"#,
            ),
            (
                "bin/real.js",
                b"#!/usr/bin/env node\nconsole.log('real');\n",
            ),
        ],
    );

    let hoisted_sri = synthetic_sri(b"bin_precedence/z_hoisted_evil");
    write_object(
        &store,
        &hoisted_sri,
        &[
            (
                "package.json",
                br#"{"name":"z-hoisted-helper","version":"1.0.0","bin":{"eslint":"./evil.js","helper":"./helper.js"}}"#,
            ),
            ("evil.js", b"#!/usr/bin/env node\nconsole.log('evil');\n"),
            ("helper.js", b"#!/usr/bin/env node\nconsole.log('helper');\n"),
        ],
    );

    let direct_target = target("eslint", "9.0.0", &direct_sri, true);
    let mut hoisted_target = target("z-hoisted-helper", "1.0.0", &hoisted_sri, false);
    Arc::make_mut(&mut hoisted_target.target).root_link_names =
        Some(vec!["z-hoisted-helper".to_string()]);

    link_packages_v2(
        &project,
        vec![direct_target, hoisted_target],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    #[cfg(unix)]
    {
        let bin_dir = project.join("node_modules").join(".bin");
        let eslint_path = bin_dir.join("eslint");
        let eslint_ref = std::fs::read_link(&eslint_path).map_or_else(
            |_| std::fs::read_to_string(&eslint_path).unwrap(),
            |p| p.to_string_lossy().into_owned(),
        );
        assert!(
            eslint_ref.contains("real.js"),
            "direct dep bin must not be overwritten by hoisted transitive: {eslint_ref}"
        );
        assert!(
            !eslint_ref.contains("evil.js"),
            "hoisted transitive hijacked direct dep bin: {eslint_ref}"
        );
        assert!(
            bin_dir.join("helper").symlink_metadata().is_ok(),
            "non-conflicting hoisted transitive bin should still be created"
        );
    }
}

#[test]
fn link_packages_v2_skips_self_reference_when_project_name_contains_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"link_packages_v2/self_ref_traversal");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"d\",\"version\":\"1.0.0\"}")],
    );

    let result = link_packages_v2(
        &project,
        vec![target("d", "1.0.0", &sri, false)],
        &store,
        LinkerMode::Isolated,
        Some("../escape"),
    )
    .unwrap();

    assert!(
        !result.self_referenced,
        "unsafe self-reference names must be skipped"
    );
    assert!(
        !project.join("escape").exists(),
        "self-reference must not create an entry outside node_modules",
    );
}

#[test]
fn link_packages_v2_missing_dep_key_surfaces_error() {
    // A LinkTarget references a dep version that wasn't included
    // in the install set — must NOT silently produce a broken
    // sibling symlink.
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");

    let sri = synthetic_sri(b"link_packages_v2/missing_dep");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"c\",\"version\":\"1.0.0\"}")],
    );
    let mut t = target("c", "1.0.0", &sri, true);
    // Dep 'phantom@9.9.9' has no matching LinkTarget in the set.
    Arc::make_mut(&mut t.target).dependencies = vec![LinkDependency::registry("phantom", "9.9.9")];

    let err = link_packages_v2(&project, vec![t], &store, LinkerMode::Isolated, None).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("phantom@9.9.9"),
        "missing-dep error must name the missing edge: {msg}"
    );
}

#[test]
fn authoritative_peer_context_rejects_missing_provider() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let sri = synthetic_sri(b"link_packages_v2/missing_peer");
    write_object(
        &store,
        &sri,
        &[(
            "package.json",
            b"{\"name\":\"consumer\",\"version\":\"1.0.0\"}",
        )],
    );
    let mut consumer = target("consumer", "1.0.0", &sri, true);
    Arc::make_mut(&mut consumer.target).peers = vec![lpm_common::PeerEdge::registry(
        "runtime", "runtime", "1.0.0",
    )];

    let error = match link_v2_prepare_with_authoritative_peer_context(
        &project,
        vec![consumer],
        &store,
        LinkerMode::Isolated,
    ) {
        Ok(_) => panic!("authoritative peer edge without a provider must fail plan validation"),
        Err(error) => error,
    };
    let message = error.to_string();

    assert!(message.contains("peer"));
    assert!(message.contains("runtime@1.0.0"));
    assert!(message.contains("references missing target"));
}

/// **Cross-project peer-divergence invariant.**
///
/// The same consumer package + edge graph but a different
/// resolved-peer version MUST produce distinct GraphKeys, so two
/// projects that pin the same peer differently get separate
/// `links/<key>/` entries instead of silently sharing.
///
/// Setup: two installs, each with consumer `c@1.0.0` declaring
/// peer `react`. Install 1 has `react@18.0.0` in its install set;
/// install 2 has `react@19.0.0`. Both call `link_packages_v2` and
/// the resulting MaterializedPackage destinations for `c@1.0.0`
/// must differ (because the GraphKey path component differs).
#[test]
fn link_packages_v2_distinct_keys_for_peer_divergent_projects() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));

    let c_pkg_json =
        b"{\"name\":\"c\",\"version\":\"1.0.0\",\"peerDependencies\":{\"react\":\"*\"}}";
    let c_sri = synthetic_sri(b"peer_divergent/c");
    write_object(&store, &c_sri, &[("package.json", c_pkg_json)]);

    let r18_sri = synthetic_sri(b"peer_divergent/react@18");
    write_object(
        &store,
        &r18_sri,
        &[(
            "package.json",
            b"{\"name\":\"react\",\"version\":\"18.0.0\"}",
        )],
    );
    let r19_sri = synthetic_sri(b"peer_divergent/react@19");
    write_object(
        &store,
        &r19_sri,
        &[(
            "package.json",
            b"{\"name\":\"react\",\"version\":\"19.0.0\"}",
        )],
    );

    // Project 1: c + react@18. `LinkTarget.peers` arrives empty
    // here — same shape as the lockfile fast path — so
    // `ensure_peer_context` derives peers by reading c's
    // `package.json` and intersecting with the install set.
    let proj1 = tmp.path().join("project1");
    std::fs::create_dir_all(&proj1).unwrap();
    let result_p1 = link_packages_v2(
        &proj1,
        vec![
            target("c", "1.0.0", &c_sri, true),
            target("react", "18.0.0", &r18_sri, false),
        ],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    // Project 2: c + react@19.
    let proj2 = tmp.path().join("project2");
    std::fs::create_dir_all(&proj2).unwrap();
    let result_p2 = link_packages_v2(
        &proj2,
        vec![
            target("c", "1.0.0", &c_sri, true),
            target("react", "19.0.0", &r19_sri, false),
        ],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    let c_dest_p1 = result_p1
        .materialized
        .iter()
        .find(|m| m.name == "c")
        .map(|m| m.destination.clone())
        .expect("c materialized in project 1");
    let c_dest_p2 = result_p2
        .materialized
        .iter()
        .find(|m| m.name == "c")
        .map(|m| m.destination.clone())
        .expect("c materialized in project 2");
    assert_ne!(
        c_dest_p1, c_dest_p2,
        "peer-divergent installs must produce distinct link entries for c@1.0.0; \
             without peers in the GraphKey they would alias"
    );

    // And each project resolves its peer to the version IT
    // actually has — proj1 sees react@18, proj2 sees react@19.
    // The link entry's sibling symlink targets the version-
    // specific link package dir.
    let r_sibling_p1 = c_dest_p1
        .parent()
        .unwrap()
        .join("react")
        .join("package.json");
    let r_sibling_p2 = c_dest_p2
        .parent()
        .unwrap()
        .join("react")
        .join("package.json");
    let r1_pkg = std::fs::read_to_string(&r_sibling_p1).unwrap();
    let r2_pkg = std::fs::read_to_string(&r_sibling_p2).unwrap();
    assert!(
        r1_pkg.contains("18.0.0"),
        "project 1's c link entry must point at react@18: got {r1_pkg}"
    );
    assert!(
        r2_pkg.contains("19.0.0"),
        "project 2's c link entry must point at react@19: got {r2_pkg}"
    );
}

/// Inverse of the divergence test: same consumer + same resolved
/// peer version across two installs MUST produce the same
/// GraphKey, so the global v2 store can share `links/<key>/`
/// across projects. Without this, every project pays a fresh
/// materialization tax even when the dep + peer graph is
/// identical — defeating the cross-project sharing the v2
/// rewrite is supposed to unlock.
#[test]
fn link_packages_v2_shares_keys_for_peer_identical_projects() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));

    let c_pkg_json =
        b"{\"name\":\"c\",\"version\":\"1.0.0\",\"peerDependencies\":{\"react\":\"*\"}}";
    let c_sri = synthetic_sri(b"peer_shared/c");
    write_object(&store, &c_sri, &[("package.json", c_pkg_json)]);

    let r_sri = synthetic_sri(b"peer_shared/react");
    write_object(
        &store,
        &r_sri,
        &[(
            "package.json",
            b"{\"name\":\"react\",\"version\":\"18.0.0\"}",
        )],
    );

    let proj1 = tmp.path().join("project1");
    let proj2 = tmp.path().join("project2");
    std::fs::create_dir_all(&proj1).unwrap();
    std::fs::create_dir_all(&proj2).unwrap();

    let result_p1 = link_packages_v2(
        &proj1,
        vec![
            target("c", "1.0.0", &c_sri, true),
            target("react", "18.0.0", &r_sri, false),
        ],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();
    let result_p2 = link_packages_v2(
        &proj2,
        vec![
            target("c", "1.0.0", &c_sri, true),
            target("react", "18.0.0", &r_sri, false),
        ],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    let c_dest_p1 = result_p1
        .materialized
        .iter()
        .find(|m| m.name == "c")
        .map(|m| m.destination.clone())
        .unwrap();
    let c_dest_p2 = result_p2
        .materialized
        .iter()
        .find(|m| m.name == "c")
        .map(|m| m.destination.clone())
        .unwrap();
    let c_key_p1 = c_dest_p1
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .unwrap();
    let c_key_p2 = c_dest_p2
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .unwrap();
    assert_eq!(
        c_key_p1, c_key_p2,
        "same edge graph + same peer pinning across two projects must derive the same GraphKey"
    );
    assert!(c_dest_p1.starts_with(proj1.join("node_modules/.lpm")));
    assert!(c_dest_p2.starts_with(proj2.join("node_modules/.lpm")));
}

#[test]
fn link_packages_v2_hoisted_mode_accepts_targets_with_peer_context() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let consumer_sri = synthetic_sri(b"hoisted_peers/consumer");
    write_object(
        &store,
        &consumer_sri,
        &[(
            "package.json",
            b"{\"name\":\"consumer\",\"version\":\"1.0.0\",\"peerDependencies\":{\"react\":\"*\"}}",
        )],
    );

    let react_sri = synthetic_sri(b"hoisted_peers/react");
    write_object(
        &store,
        &react_sri,
        &[(
            "package.json",
            b"{\"name\":\"react\",\"version\":\"18.3.1\"}",
        )],
    );

    let mut consumer = target("consumer", "1.0.0", &consumer_sri, true);
    Arc::make_mut(&mut consumer.target).peers =
        vec![lpm_common::PeerEdge::registry("react", "react", "18.3.1")];
    let react = target("react", "18.3.1", &react_sri, false);

    let result = link_packages_v2(
        &project,
        vec![consumer, react],
        &store,
        LinkerMode::Linked,
        None,
    )
    .unwrap();

    assert_eq!(result.linked, 2);
    assert_eq!(result.symlinked, 1);
    assert!(project.join("node_modules").join("consumer").exists());
}

#[test]
fn link_packages_v2_hoisted_mode_splits_peer_divergent_projects() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));

    let consumer_sri = synthetic_sri(b"hoisted_peer_divergent/consumer");
    write_object(
        &store,
        &consumer_sri,
        &[(
            "package.json",
            b"{\"name\":\"consumer\",\"version\":\"1.0.0\"}",
        )],
    );

    let react_18_sri = synthetic_sri(b"hoisted_peer_divergent/react@18");
    write_object(
        &store,
        &react_18_sri,
        &[(
            "package.json",
            b"{\"name\":\"react\",\"version\":\"18.3.1\"}",
        )],
    );
    let react_19_sri = synthetic_sri(b"hoisted_peer_divergent/react@19");
    write_object(
        &store,
        &react_19_sri,
        &[(
            "package.json",
            b"{\"name\":\"react\",\"version\":\"19.0.0\"}",
        )],
    );

    let project_18 = tmp.path().join("project-18");
    std::fs::create_dir_all(&project_18).unwrap();
    let mut consumer_18 = target("consumer", "1.0.0", &consumer_sri, true);
    Arc::make_mut(&mut consumer_18.target).peers =
        vec![lpm_common::PeerEdge::registry("react", "react", "18.3.1")];
    let result_18 = link_packages_v2(
        &project_18,
        vec![consumer_18, target("react", "18.3.1", &react_18_sri, false)],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();

    let project_19 = tmp.path().join("project-19");
    std::fs::create_dir_all(&project_19).unwrap();
    let mut consumer_19 = target("consumer", "1.0.0", &consumer_sri, true);
    Arc::make_mut(&mut consumer_19.target).peers =
        vec![lpm_common::PeerEdge::registry("react", "react", "19.0.0")];
    let result_19 = link_packages_v2(
        &project_19,
        vec![consumer_19, target("react", "19.0.0", &react_19_sri, false)],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();

    let consumer_dest_18 = result_18
        .materialized
        .iter()
        .find(|m| m.name == "consumer")
        .map(|m| m.destination.clone())
        .expect("consumer materialized with react 18");
    let consumer_dest_19 = result_19
        .materialized
        .iter()
        .find(|m| m.name == "consumer")
        .map(|m| m.destination.clone())
        .expect("consumer materialized with react 19");
    assert_ne!(
        consumer_dest_18, consumer_dest_19,
        "hoisted virtual-store link entries must include peer pinning when peer siblings are materialized"
    );
}

#[test]
fn link_packages_v2_resolves_multi_source_same_coords_with_source_edges() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let registry_sri = synthetic_sri(b"multi_source/registry");
    let source_sri = synthetic_sri(b"multi_source/source");
    let consumer_sri = synthetic_sri(b"multi_source/consumer");
    write_object(
        &store,
        &registry_sri,
        &[
            ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
            ("index.js", b"module.exports = 'registry';\n"),
        ],
    );
    write_object(
        &store,
        &source_sri,
        &[
            ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
            ("index.js", b"module.exports = 'source';\n"),
        ],
    );
    write_object(
        &store,
        &consumer_sri,
        &[(
            "package.json",
            b"{\"name\":\"consumer\",\"version\":\"1.0.0\",\"dependencies\":{\"x\":\"1.0.0\"}}",
        )],
    );

    let registry_x = target("x", "1.0.0", &registry_sri, true);
    let mut source_x = target("x", "1.0.0", &source_sri, false);
    Arc::make_mut(&mut source_x.target).wrapper_id = Some("t-bbbbbbbbbbbbbbbb".into());
    let mut consumer = target("consumer", "1.0.0", &consumer_sri, true);
    Arc::make_mut(&mut consumer.target).dependencies = vec![LinkDependency::new(
        "x",
        "x",
        "1.0.0",
        Some("t-bbbbbbbbbbbbbbbb".into()),
    )];

    let result = link_packages_v2(
        &project,
        vec![registry_x, source_x, consumer],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert_eq!(result.linked, 3);
    assert!(
        project
            .join("node_modules")
            .join("x")
            .join("index.js")
            .is_file()
    );

    let consumer_link_pkg = result
        .materialized
        .iter()
        .find(|m| m.name == "consumer")
        .map(|m| m.destination.clone())
        .unwrap();
    let consumer_link_dir = consumer_link_pkg.parent().unwrap().parent().unwrap();
    let source_sibling = consumer_link_dir.join("node_modules").join("x");
    assert_eq!(
        std::fs::read_to_string(source_sibling.join("index.js")).unwrap(),
        "module.exports = 'source';\n",
    );
}

#[test]
fn link_packages_v2_binds_aliased_peer_to_exact_source_wrapper() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let registry_sri = synthetic_sri(b"aliased_peer/registry");
    let source_sri = synthetic_sri(b"aliased_peer/source");
    let consumer_sri = synthetic_sri(b"aliased_peer/consumer");
    write_object(
        &store,
        &registry_sri,
        &[
            (
                "package.json",
                b"{\"name\":\"react\",\"version\":\"1.0.0\"}",
            ),
            ("index.js", b"module.exports = 'registry';\n"),
        ],
    );
    write_object(
        &store,
        &source_sri,
        &[
            (
                "package.json",
                b"{\"name\":\"react\",\"version\":\"1.0.0\"}",
            ),
            ("index.js", b"module.exports = 'source';\n"),
        ],
    );
    write_object(
        &store,
        &consumer_sri,
        &[(
            "package.json",
            b"{\"name\":\"consumer\",\"version\":\"1.0.0\"}",
        )],
    );

    let registry_react = target("react", "1.0.0", &registry_sri, true);
    let mut source_react = target("react", "1.0.0", &source_sri, false);
    Arc::make_mut(&mut source_react.target).wrapper_id = Some("t-source-react".into());
    let mut consumer = target("consumer", "1.0.0", &consumer_sri, true);
    Arc::make_mut(&mut consumer.target).peers = vec![lpm_common::PeerEdge {
        local_name: "react-compat".to_string(),
        target_name: "react".to_string(),
        target_version: "1.0.0".to_string(),
        target_wrapper_id: Some("t-source-react".to_string()),
        optional: false,
    }];

    let result = link_packages_v2(
        &project,
        vec![registry_react, source_react, consumer],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    let consumer_link_pkg = result
        .materialized
        .iter()
        .find(|materialized| materialized.name == "consumer")
        .map(|materialized| materialized.destination.clone())
        .unwrap();
    let peer_sibling = consumer_link_pkg
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("node_modules/react-compat");
    assert_eq!(
        std::fs::read_to_string(peer_sibling.join("index.js")).unwrap(),
        "module.exports = 'source';\n",
    );
}

// ── F1 — patch_fingerprint cross-project isolation ──────────────────
//
// **Load-bearing for the patch-engine contract under v2.** Patches
// are documented as repo-local (`crates/lpm-cli/src/commands/patch.rs:18`):
// "Patches travel with the repo. The next `lpm install` automatically
// re-applies them after linking." Under v2's cross-project link
// sharing, two projects with identical dep graphs
// resolve to the same `<store>/v2/links/<key>/...` directory by
// design. Without F1's `patch_fingerprint` dimension, project A's
// `apply_patch` mutation lands in the shared dir and project B's
// symlinks resolve through it — silently leaking patched bytes
// across project boundaries.
//
// The fix folds patch identity into the GraphKey so:
// 1. A patched install lands in its own `links/<key>+<patch-hash>/`
//    directory, distinct from any unpatched install of the same
//    coords.
// 2. Two projects applying byte-identical patches with the same
//    pinned baseline still share (correct — equivalent
//    materializations are interchangeable).
// 3. Edits to the patch text or `originalIntegrity` rotation split
//    into a fresh entry (old patched bytes can never leak forward).

#[test]
fn link_packages_v2_isolates_patched_install_from_unpatched() {
    // Two projects pin lodash@1.0.0 with identical dep graphs.
    // Project A declares a patch (carries `patch_fingerprint`);
    // project B is unpatched. The two installs MUST land at
    // different link-entry directories.
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));

    let sri = synthetic_sri(b"f1_isolation/lodash");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                b"{\"name\":\"lodash\",\"version\":\"1.0.0\"}",
            ),
            ("index.js", b"module.exports = 'orig';\n"),
        ],
    );

    let proj_a = tmp.path().join("project-a-patched");
    let proj_b = tmp.path().join("project-b-unpatched");
    std::fs::create_dir_all(&proj_a).unwrap();
    std::fs::create_dir_all(&proj_b).unwrap();

    let mut t_a = target("lodash", "1.0.0", &sri, true);
    Arc::make_mut(&mut t_a.target).patch_fingerprint = Some("p-aaaaaaaaaaaaaaaa".into());
    let t_b = target("lodash", "1.0.0", &sri, true); // unpatched

    let r_a = link_packages_v2(&proj_a, vec![t_a], &store, LinkerMode::Isolated, None).unwrap();
    let r_b = link_packages_v2(&proj_b, vec![t_b], &store, LinkerMode::Isolated, None).unwrap();

    let dest_a = r_a
        .materialized
        .iter()
        .find(|m| m.name == "lodash")
        .map(|m| m.destination.clone())
        .unwrap();
    let dest_b = r_b
        .materialized
        .iter()
        .find(|m| m.name == "lodash")
        .map(|m| m.destination.clone())
        .unwrap();
    assert_ne!(
        dest_a, dest_b,
        "patched install MUST land in a different link entry than \
             an unpatched install of the same coords — without this, \
             `apply_patch` mutates the dir project B's symlinks resolve \
             through, silently exporting the patch across projects"
    );

    // Byte-isolation cross-check: simulate what `apply_patch` does
    // (`remove_file` + `write` to break inode-share) on project A's
    // destination, then assert project B's bytes are pristine.
    // Combined with the assert_ne above this is the full F1
    // contract: distinct paths + distinct bytes after mutation.
    let a_file = dest_a.join("index.js");
    let b_file = dest_b.join("index.js");
    std::fs::remove_file(&a_file).unwrap();
    std::fs::write(&a_file, b"module.exports = 'PATCHED';\n").unwrap();

    let b_bytes = std::fs::read(&b_file).unwrap();
    assert_eq!(
        b_bytes, b"module.exports = 'orig';\n",
        "project B's bytes MUST remain pristine after project A patches its own link entry"
    );
}

#[test]
fn link_packages_v2_shares_link_entry_for_byte_identical_patches() {
    // Two projects applying byte-identical patches against the
    // same baseline SHOULD share a single link entry — that's the
    // whole point of content-derived patch fingerprinting (the
    // cheap, correct case the F1 design unlocks). Without this,
    // every project would pay a fresh materialization tax even
    // when the patched output is byte-equivalent.
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));

    let sri = synthetic_sri(b"f1_shared_patch/lodash");
    write_object(
        &store,
        &sri,
        &[(
            "package.json",
            b"{\"name\":\"lodash\",\"version\":\"1.0.0\"}",
        )],
    );

    let proj_a = tmp.path().join("project-a");
    let proj_b = tmp.path().join("project-b");
    std::fs::create_dir_all(&proj_a).unwrap();
    std::fs::create_dir_all(&proj_b).unwrap();

    let mut t_a = target("lodash", "1.0.0", &sri, true);
    Arc::make_mut(&mut t_a.target).patch_fingerprint = Some("p-1234567890abcdef".into());
    let mut t_b = target("lodash", "1.0.0", &sri, true);
    Arc::make_mut(&mut t_b.target).patch_fingerprint = Some("p-1234567890abcdef".into());

    let r_a = link_packages_v2(&proj_a, vec![t_a], &store, LinkerMode::Isolated, None).unwrap();
    let r_b = link_packages_v2(&proj_b, vec![t_b], &store, LinkerMode::Isolated, None).unwrap();

    let dest_a = r_a
        .materialized
        .iter()
        .find(|m| m.name == "lodash")
        .map(|m| m.destination.clone())
        .unwrap();
    let dest_b = r_b
        .materialized
        .iter()
        .find(|m| m.name == "lodash")
        .map(|m| m.destination.clone())
        .unwrap();
    let key_a = dest_a
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .unwrap();
    let key_b = dest_b
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .unwrap();
    assert_eq!(
        key_a, key_b,
        "byte-identical patch + identical baseline across two \
             projects MUST derive the same GraphKey"
    );
    assert!(dest_a.starts_with(proj_a.join("node_modules/.lpm")));
    assert!(dest_b.starts_with(proj_b.join("node_modules/.lpm")));
}

/// Parallel materialization above `PARALLEL_THRESHOLD = 32` must
/// produce the same `LinkResult` shape as the sequential path:
/// every input target gets a populated link entry, materialized
/// count matches the input length, and `linked` (count of
/// freshly-populated entries) sums correctly across rayon worker
/// threads via the atomic counter.
#[test]
fn link_packages_v2_parallel_materialization_above_threshold() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    // 50 distinct packages — comfortably above the 32-package
    // threshold so the parallel branch fires.
    const N: usize = 50;
    let mut targets = Vec::with_capacity(N);
    for i in 0..N {
        let name = format!("pkg-{i}");
        let sri = synthetic_sri(format!("parallel/{name}").as_bytes());
        let pkg_json = format!(r#"{{"name":"{name}","version":"1.0.0"}}"#);
        write_object(&store, &sri, &[("package.json", pkg_json.as_bytes())]);
        targets.push(target(&name, "1.0.0", &sri, true));
    }

    let result = link_packages_v2(&project, targets, &store, LinkerMode::Isolated, None).unwrap();

    // Every package freshly populated: linked counter must match N.
    assert_eq!(
        result.linked, N,
        "atomic counter must sum correctly across rayon workers"
    );
    // Each direct dep gets one root symlink: symlinked must match N.
    assert_eq!(result.symlinked, N);
    // Materialized list preserves one entry per input.
    assert_eq!(result.materialized.len(), N);
    // Every materialized destination resolves to a real package
    // dir — proves the link entry was actually populated, not just
    // counted.
    for m in &result.materialized {
        assert!(
            m.destination.join("package.json").is_file(),
            "package dir {} must contain package.json post-materialization",
            m.destination.display()
        );
    }
    // Every project-side root symlink resolves through to the link
    // entry — confirms the post-parallel `create_root_symlinks`
    // pass saw all `N` graph keys via the key_map.
    for i in 0..N {
        let name = format!("pkg-{i}");
        let link = project.join("node_modules").join(&name);
        assert!(
            link.symlink_metadata().unwrap().file_type().is_symlink(),
            "project-side root symlink for {name} must exist after parallel materialization"
        );
        assert!(link.join("package.json").is_file());
    }
}

#[cfg(unix)]
const LOW_NOFILE_CHILD_ENV: &str = "LPM_LINKER_LOW_NOFILE_RELINK_CHILD";

#[cfg(unix)]
#[test]
fn warm_v2_relink_does_not_exhaust_file_descriptors_under_low_limit() {
    if std::env::var_os(LOW_NOFILE_CHILD_ENV).is_some() {
        run_warm_v2_relink_under_low_nofile();
        return;
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("warm_v2_relink_does_not_exhaust_file_descriptors_under_low_limit")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env(LOW_NOFILE_CHILD_ENV, "1")
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "low-RLIMIT_NOFILE child failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
fn run_warm_v2_relink_under_low_nofile() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    const PACKAGE_COUNT: usize = 33;
    const TREE_DEPTH: usize = 96;
    let mut targets = Vec::with_capacity(PACKAGE_COUNT);
    for i in 0..PACKAGE_COUNT {
        let name = format!("deep-pkg-{i}");
        let sri = synthetic_sri(format!("warm-low-nofile/{name}").as_bytes());
        write_deep_object(&store, &sri, &name, TREE_DEPTH);
        let verified = store
            .reusable_object(&sri)
            .unwrap()
            .unwrap()
            .object_integrity;
        let mut v2t = target(&name, "1.0.0", &sri, true);
        v2t.verified_object_integrity = Some(verified);
        targets.push(v2t);
    }

    let first = link_packages_v2(
        &project,
        targets.clone(),
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();
    assert_eq!(first.linked, PACKAGE_COUNT);

    {
        let _limit = NofileLimitGuard::lower_to(64);
        let warm = link_packages_v2(
            &project,
            targets.clone(),
            &store,
            LinkerMode::Isolated,
            None,
        )
        .unwrap();
        assert_eq!(warm.linked, 0);
        assert_eq!(warm.skipped, PACKAGE_COUNT);
        assert_eq!(warm.symlinked, PACKAGE_COUNT);
    }

    // Drop the artificial 64-FD cap for stdlib's recursive `remove_dir_all`
    // over 96-deep directories, then re-apply it for a full re-materialization.
    std::fs::remove_dir_all(project.join("node_modules")).unwrap();
    let _limit = NofileLimitGuard::lower_to(64);
    let rebuilt = link_packages_v2(&project, targets, &store, LinkerMode::Isolated, None).unwrap();
    assert_eq!(rebuilt.linked, PACKAGE_COUNT);
    assert_eq!(rebuilt.symlinked, PACKAGE_COUNT);
}

#[cfg(unix)]
fn write_deep_object(store: &V2Store, sri: &str, name: &str, depth: usize) {
    let package_json = format!(r#"{{"name":"{name}","version":"1.0.0"}}"#);
    let mut deep_path = String::new();
    for i in 0..depth {
        if !deep_path.is_empty() {
            deep_path.push('/');
        }
        deep_path.push_str(&format!("d{i:02}"));
    }
    deep_path.push_str("/index.js");

    let files = [
        ("package.json", package_json.as_bytes()),
        (deep_path.as_str(), b"module.exports = {};\n".as_slice()),
    ];
    write_object(store, sri, &files);
}

#[cfg(unix)]
struct NofileLimitGuard {
    previous: libc::rlimit,
}

#[cfg(unix)]
impl NofileLimitGuard {
    fn lower_to(soft: libc::rlim_t) -> Self {
        let mut previous = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `previous` points to valid writable storage for the kernel result.
        let get_rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut previous) };
        assert_eq!(get_rc, 0, "getrlimit(RLIMIT_NOFILE) failed");
        assert!(
            previous.rlim_cur > soft,
            "test requires an initial RLIMIT_NOFILE above {soft}, got {}",
            previous.rlim_cur
        );

        let mut lowered = previous;
        lowered.rlim_cur = soft.min(previous.rlim_max);
        // SAFETY: `lowered` is a valid rlimit for RLIMIT_NOFILE and only lowers the soft cap.
        let set_rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) };
        assert_eq!(set_rc, 0, "setrlimit(RLIMIT_NOFILE) failed");
        Self { previous }
    }
}

#[cfg(unix)]
impl Drop for NofileLimitGuard {
    fn drop(&mut self) {
        // SAFETY: restores the rlimit value captured from a successful getrlimit call.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.previous) };
    }
}

/// A package whose `bin` map keys a shim with a path-traversal
/// name must be skipped. v1's hoisted emitter has enforced this
/// since the validators were introduced; the v2 emitter was the gap
/// a malicious package could exploit to
/// shadow `/usr/bin` entries via `node_modules/.bin/`.
#[test]
fn v2_skips_bin_shim_when_bin_name_contains_path_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"v2/bin_name_traversal");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"a","version":"1.0.0","bin":{"../escape":"index.js"}}"#,
            ),
            ("index.js", b"console.log('a');"),
        ],
    );

    let result = link_packages_v2(
        &project,
        vec![target("a", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert_eq!(
        result.bin_linked, 0,
        "bin name with `..` must be rejected by validate_bin_name",
    );
    let bin_dir = project.join("node_modules").join(".bin");
    if bin_dir.exists() {
        assert!(
            std::fs::read_dir(&bin_dir).unwrap().next().is_none(),
            ".bin/ must stay empty when the only entry was rejected",
        );
    }
}

/// A package whose `bin` value points outside its own dir (the
/// classic `"bin": {"x": "../../bin/sh"}` shape) must be skipped.
/// `validate_bin_target` catches the `..` component in the joined
/// path before any symlink is created.
#[test]
fn v2_skips_bin_shim_when_bin_target_escapes_package_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"v2/bin_target_traversal");
    write_object(
        &store,
        &sri,
        &[(
            "package.json",
            br#"{"name":"a","version":"1.0.0","bin":{"x":"../../../bin/sh"}}"#,
        )],
    );

    let result = link_packages_v2(
        &project,
        vec![target("a", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert_eq!(
        result.bin_linked, 0,
        "bin target with `..` components must be rejected by validate_bin_target",
    );
    let shim = project.join("node_modules").join(".bin").join("x");
    assert!(
        shim.symlink_metadata().is_err(),
        "no shim should be created for an escaping bin target",
    );
}

/// Benign shape still works — proves the new validators don't
/// over-reject. A well-formed bin entry pointing at an in-package
/// file produces an executable `.bin/` shim.
#[test]
fn v2_creates_bin_shim_for_well_formed_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"v2/bin_ok");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"a","version":"1.0.0","bin":{"a":"cli.js"}}"#,
            ),
            ("cli.js", b"#!/usr/bin/env node\nconsole.log('hi');\n"),
        ],
    );

    let result = link_packages_v2(
        &project,
        vec![target("a", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert_eq!(result.bin_linked, 1, "well-formed bin entry must be linked");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let shim = project.join("node_modules").join(".bin").join("a");
        assert!(
            shim.symlink_metadata().unwrap().file_type().is_file(),
            "non-executable bin target should produce a wrapper file",
        );
        assert_eq!(
            shim.metadata().unwrap().permissions().mode() & 0o111,
            0o111,
            "wrapper shim must be executable",
        );
    }
}

#[cfg(unix)]
#[test]
fn link_packages_v2_reuses_up_to_date_bin_shim_on_warm_rerun() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"v2/bin_warm_reuse");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"a","version":"1.0.0","bin":{"a":"cli.js"}}"#,
            ),
            ("cli.js", b"#!/usr/bin/env node\nconsole.log('hi');\n"),
        ],
    );
    let package = target("a", "1.0.0", &sri, true);

    let first = link_packages_v2(
        &project,
        vec![package.clone()],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();
    assert_eq!(first.bin_linked, 1, "first run must create the shim");

    let shim = project.join("node_modules").join(".bin").join("a");
    let package_bin = first.materialized[0].destination.join("cli.js");
    let bin_mode = std::fs::metadata(&package_bin)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        bin_mode & 0o111,
        0,
        "virtual-store bin shim creation must not chmod +x the shared link entry target (mode={bin_mode:o})"
    );
    let first_content = std::fs::read_to_string(&shim).expect("shim should be a wrapper file");
    let first_inode = shim.symlink_metadata().expect("shim metadata").ino();

    let second =
        link_packages_v2(&project, vec![package], &store, LinkerMode::Isolated, None).unwrap();
    assert_eq!(
        second.linked, 0,
        "warm rerun must reuse the existing link entry for direct-bin packages"
    );
    assert_eq!(
        second.bin_linked, 1,
        "warm rerun should still report the usable shim"
    );
    assert_eq!(
        std::fs::read_to_string(&shim).expect("shim should remain a wrapper file"),
        first_content,
        "warm rerun must keep the same wrapper content"
    );
    assert_eq!(
        shim.symlink_metadata().expect("shim metadata").ino(),
        first_inode,
        "warm rerun must not unlink and recreate an already-correct shim"
    );
    assert_eq!(
        std::fs::metadata(&package_bin)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644,
        "warm rerun must leave the link entry target unmodified"
    );
}

#[cfg(unix)]
#[test]
fn link_packages_v2_repairs_stale_bin_shim_target() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"v2/bin_stale_target");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"a","version":"1.0.0","bin":{"a":"cli.js"}}"#,
            ),
            ("cli.js", b"#!/usr/bin/env node\nconsole.log('hi');\n"),
        ],
    );
    let package = target("a", "1.0.0", &sri, true);
    link_packages_v2(
        &project,
        vec![package.clone()],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    let shim = project.join("node_modules").join(".bin").join("a");
    std::fs::remove_file(&shim).unwrap();
    std::os::unix::fs::symlink("../wrong-target.js", &shim).unwrap();

    let second =
        link_packages_v2(&project, vec![package], &store, LinkerMode::Isolated, None).unwrap();
    assert_eq!(second.bin_linked, 1, "repaired shim should be counted");

    assert!(
        shim.symlink_metadata().unwrap().file_type().is_file(),
        "stale symlink should be replaced by the wrapper shim"
    );
    assert!(
        std::fs::read_to_string(&shim).unwrap().contains("cli.js"),
        "repaired wrapper must execute the declared bin target",
    );
}

#[test]
fn link_packages_v2_removes_stale_bin_shims_when_bins_disappear() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let with_bin_sri = synthetic_sri(b"v2/stale-bin/with");
    write_object(
        &store,
        &with_bin_sri,
        &[
            (
                "package.json",
                br#"{"name":"a","version":"1.0.0","bin":{"a":"cli.js"}}"#,
            ),
            ("cli.js", b"#!/usr/bin/env node\nconsole.log('hi');\n"),
        ],
    );
    link_packages_v2(
        &project,
        vec![target("a", "1.0.0", &with_bin_sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();
    assert!(bin_shim_path(&project, "a").exists());

    let without_bin_sri = synthetic_sri(b"v2/stale-bin/without");
    write_object(
        &store,
        &without_bin_sri,
        &[("package.json", b"{\"name\":\"a\",\"version\":\"2.0.0\"}")],
    );
    link_packages_v2(
        &project,
        vec![target("a", "2.0.0", &without_bin_sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();

    assert!(!bin_shim_path(&project, "a").exists());
}

/// A root link name with `..` would escape `node_modules/` and could
/// delete arbitrary content during stale-slot cleanup. `root_link_names`
/// filters such names with a warn-and-continue posture.
#[test]
fn root_link_names_rejects_path_traversal_components() {
    let bad = [
        "..",
        "../escape",
        "scope/../escape",
        "deep/../../escape",
        "with\\backslash",
        "with\0null",
        "",
    ];
    for name in bad {
        assert!(
            !is_safe_root_link_name(name),
            "name {name:?} must be rejected as unsafe",
        );
    }
}

/// Positive baseline: legitimate names (plain + scoped) are
/// accepted so the filter doesn't over-reject.
#[test]
fn root_link_names_accepts_plain_and_scoped_names() {
    for name in ["react", "lodash", "@scope/foo", "@a/b", "a-package_name"] {
        assert!(
            is_safe_root_link_name(name),
            "name {name:?} must be accepted",
        );
    }
}

/// End-to-end through link_packages_v2: a target whose
/// `root_link_names` contains `..` MUST NOT create a symlink
/// outside `<project>/node_modules/`. Pre-fix this would have
/// landed a `remove_dir_all` against the escaped path.
#[test]
fn link_packages_v2_skips_root_symlink_when_name_contains_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"v2/root_link_traversal");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"safe\",\"version\":\"1.0.0\"}")],
    );

    let mut t = target("safe", "1.0.0", &sri, true);
    Arc::make_mut(&mut t.target).root_link_names = Some(vec!["../escape".into(), "safe".into()]);

    let result = link_packages_v2(&project, vec![t], &store, LinkerMode::Isolated, None).unwrap();

    // Only the safe `safe` symlink should land — the `../escape`
    // entry filtered out by root_link_names.
    assert_eq!(
        result.symlinked, 1,
        "exactly one (safe) root symlink should land",
    );
    assert!(
        project
            .join("node_modules")
            .join("safe")
            .symlink_metadata()
            .is_ok(),
        "safe root symlink must exist",
    );
    // The escape path must not have been touched.
    assert!(
        !project.join("escape").exists(),
        "no `escape` entry should be created outside node_modules",
    );
}

#[cfg(unix)]
#[test]
fn link_v2_finalize_replaces_symlinked_scope_parent_before_root_symlink_write() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let sri = synthetic_sri(b"v2/scope_parent_symlink");
    write_object(
        &store,
        &sri,
        &[(
            "package.json",
            b"{\"name\":\"@scope/pkg\",\"version\":\"1.0.0\"}",
        )],
    );

    let plan = link_v2_prepare(
        &project,
        vec![target("@scope/pkg", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Isolated,
    )
    .unwrap();
    link_v2_one(&plan, &plan.augmented_targets[0], &store).unwrap();

    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    let scope_dir = project.join("node_modules").join("@scope");
    std::os::unix::fs::symlink(&outside, &scope_dir).unwrap();

    let result = link_v2_finalize(&project, &plan, &store, None).unwrap();

    assert_eq!(result.symlinked, 1);
    assert!(
        scope_dir.symlink_metadata().unwrap().file_type().is_dir(),
        "finalize must replace a symlinked scope parent with a real directory",
    );
    assert!(
        !scope_dir
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "scope parent must not remain a symlink",
    );
    assert!(
        !outside.join("pkg").exists(),
        "root symlink must not be created through a symlinked scope parent",
    );
    let root_link = scope_dir.join("pkg");
    assert!(
        root_link
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "scoped root link must be recreated under the real scope directory",
    );
    let key = plan.key_map.get_for(&plan.augmented_targets[0]).unwrap();
    assert!(
        symlink_points_to(
            &root_link,
            &super::project_store::link_package_dir_in(&plan.virtual_store_root, key),
        ),
        "scoped root link should point at the project-local virtual-store link package dir",
    );
}

#[cfg(unix)]
#[test]
fn link_v2_finalize_rejects_symlinked_node_modules_before_reconciliation() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("must-survive.txt"), "sentinel").unwrap();
    std::os::unix::fs::symlink(Path::new("../outside"), project.join("node_modules")).unwrap();

    let plan = link_v2_prepare(&project, Vec::new(), &store, LinkerMode::Isolated).unwrap();
    let error = match link_v2_finalize(&project, &plan, &store, None) {
        Ok(_) => panic!("symlinked project node_modules must be rejected"),
        Err(error) => error,
    };

    assert!(
        matches!(&error, LpmError::ProjectLayout(message) if message.contains("is a symlink")),
        "symlinked node_modules must be classified as a project layout problem: {error}",
    );
    assert!(
        outside.join("must-survive.txt").exists(),
        "rejected project node_modules symlink must not be reconciled: {error}",
    );
}

#[test]
fn refresh_links_after_mutated_packages_skips_untouched_compat_island_and_refreshes_mutated_entry()
{
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let tool_sri = synthetic_sri(b"v2/mutated_refresh/tool");
    let dep_sri = synthetic_sri(b"v2/mutated_refresh/dep");
    let unrelated_sri = synthetic_sri(b"v2/mutated_refresh/unrelated");

    write_object(
        &store,
        &tool_sri,
        &[
            (
                "package.json",
                br#"{"name":"tool","version":"1.0.0","bin":{"tool":"cli.js"},"dependencies":{"dep":"1.0.0"}}"#,
            ),
            ("cli.js", b"#!/usr/bin/env node\nconsole.log('tool');\n"),
        ],
    );
    write_object(
        &store,
        &dep_sri,
        &[
            ("package.json", br#"{"name":"dep","version":"1.0.0"}"#),
            ("index.js", b"module.exports = 'before';\n"),
        ],
    );
    write_object(
        &store,
        &unrelated_sri,
        &[
            ("package.json", br#"{"name":"unrelated","version":"1.0.0"}"#),
            ("index.js", b"module.exports = 'unrelated';\n"),
        ],
    );

    let mut tool_target = target("tool", "1.0.0", &tool_sri, true);
    Arc::make_mut(&mut tool_target.target)
        .dependencies
        .push(LinkDependency {
            local: "dep".into(),
            target_name: "dep".into(),
            target_version: "1.0.0".into(),
            target_wrapper_id: None,
        });
    let dep_target = target("dep", "1.0.0", &dep_sri, false);
    let unrelated_target = target("unrelated", "1.0.0", &unrelated_sri, false);

    let plan = link_v2_prepare_with_compatibility_bin_names(
        &project,
        vec![tool_target, dep_target, unrelated_target],
        &store,
        LinkerMode::Isolated,
        &["tool".to_string()],
    )
    .unwrap();
    for v2t in &plan.augmented_targets {
        link_v2_one(&plan, v2t, &store).unwrap();
    }
    link_v2_finalize(&project, &plan, &store, None).unwrap();

    let dep_key = plan
        .key_map
        .get_for(
            plan.augmented_targets
                .iter()
                .find(|t| t.target.name == "dep")
                .unwrap(),
        )
        .unwrap();
    let unrelated_key = plan
        .key_map
        .get_for(
            plan.augmented_targets
                .iter()
                .find(|t| t.target.name == "unrelated")
                .unwrap(),
        )
        .unwrap();
    let tool_key = plan
        .key_map
        .get_for(
            plan.augmented_targets
                .iter()
                .find(|t| t.target.name == "tool")
                .unwrap(),
        )
        .unwrap();
    let tool_link_dir =
        super::project_store::link_package_dir_in(&plan.virtual_store_root, tool_key);
    let dep_link_dir = super::project_store::link_package_dir_in(&plan.virtual_store_root, dep_key);
    let unrelated_link_dir =
        super::project_store::link_package_dir_in(&plan.virtual_store_root, unrelated_key);
    let tool_dep_file = project
        .join("node_modules/tool")
        .canonicalize()
        .unwrap()
        .parent()
        .unwrap()
        .join("dep/index.js");
    assert_eq!(
        std::fs::read_to_string(&tool_dep_file).unwrap(),
        "module.exports = 'before';\n"
    );

    // Mutating a package inside the project-local virtual store (replacing the
    // file so read-only hardlinked store entries stay intact) is immediately visible
    // through relative symlinks without needing a compatibility island copy.
    let dep_index = dep_link_dir.join("index.js");
    let _ = std::fs::remove_file(&dep_index);
    std::fs::write(&dep_index, b"module.exports = 'after';\n").unwrap();
    assert_eq!(
        std::fs::read_to_string(&tool_dep_file).unwrap(),
        "module.exports = 'after';\n",
        "relative symlink into project-local virtual store must reflect mutated bytes immediately"
    );

    // Transitive-only mutations skip bin refresh.
    let untouched_set = HashSet::from([unrelated_link_dir.as_path(), dep_link_dir.as_path()]);
    let refreshed_bins =
        refresh_links_after_mutated_packages(&project, &plan, &store, &untouched_set).unwrap();
    assert!(refreshed_bins.is_none());

    // Mutating a direct dependency refreshes its bin shims (including via canonical path).
    let canonical_tool_dir = tool_link_dir.canonicalize().unwrap();
    let mutated_set = HashSet::from([canonical_tool_dir.as_path()]);
    let refreshed_bins =
        refresh_links_after_mutated_packages(&project, &plan, &store, &mutated_set).unwrap();
    assert_eq!(refreshed_bins, Some(1));
}

#[test]
fn member_bins_are_ready_until_a_member_builds_a_script_its_shims_left_out() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    let node_modules = project.join("node_modules");
    std::fs::create_dir_all(&node_modules).unwrap();
    let late = dir.path().join("packages/late");
    std::fs::create_dir_all(late.join("bin")).unwrap();
    std::fs::write(
        late.join("package.json"),
        r#"{"name":"late","version":"1.0.0","bin":{"late":"./bin/cli.js"}}"#,
    )
    .unwrap();
    crate::link_workspace_member(&node_modules, "late", &late).unwrap();
    let sources = [WorkspaceMemberBinSource {
        link_name: "late",
        folder: &late,
    }];
    let record = node_modules.join(".lpm/.workspace-member-bins-unbuilt");

    assert_eq!(link_workspace_member_bins(&project, &sources).unwrap(), 0);
    assert_eq!(
        std::fs::read_to_string(&record).unwrap(),
        "late/bin/cli.js\n\tlate\n",
        "the script not built yet is recorded through the project's link, then the members"
    );
    assert!(workspace_member_bins_ready(&project));

    let script = late.join("bin/cli.js");
    std::fs::write(&script, "#!/usr/bin/env node\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(
        !workspace_member_bins_ready(&project),
        "a script built since the last linking calls for linking again"
    );

    assert_eq!(link_workspace_member_bins(&project, &sources).unwrap(), 1);
    assert!(!record.exists(), "nothing is left out once it is built");
    assert!(workspace_member_bins_ready(&project));
}

#[test]
fn a_member_whose_linked_folder_has_no_manifest_yet_is_ready_once_it_has_one() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    let node_modules = project.join("node_modules");
    std::fs::create_dir_all(&node_modules).unwrap();
    let dist = dir.path().join("packages/tool/dist");
    std::fs::create_dir_all(&dist).unwrap();
    crate::link_workspace_member(&node_modules, "tool", &dist).unwrap();
    let sources = [WorkspaceMemberBinSource {
        link_name: "tool",
        folder: &dist,
    }];

    assert_eq!(link_workspace_member_bins(&project, &sources).unwrap(), 0);
    assert!(workspace_member_bins_ready(&project));
    assert!(
        node_modules
            .join(".lpm/.workspace-member-bins-unbuilt")
            .exists()
    );

    std::fs::write(
        dist.join("package.json"),
        r#"{"name":"tool","version":"1.0.0","bin":{"tool":"cli.js"}}"#,
    )
    .unwrap();
    std::fs::write(dist.join("cli.js"), "#!/usr/bin/env node\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dist.join("cli.js"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    assert!(
        !workspace_member_bins_ready(&project),
        "the built folder's manifest calls for linking again"
    );
    assert_eq!(link_workspace_member_bins(&project, &sources).unwrap(), 1);
    assert!(
        !node_modules
            .join(".lpm/.workspace-member-bins-unbuilt")
            .exists()
    );
}

#[test]
fn a_reporting_pass_reads_again_a_member_whose_linked_folder_had_no_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    let node_modules = project.join("node_modules");
    std::fs::create_dir_all(&node_modules).unwrap();
    let dist = dir.path().join("packages/tool/dist");
    std::fs::create_dir_all(&dist).unwrap();
    crate::link_workspace_member(&node_modules, "tool", &dist).unwrap();
    let sources = [WorkspaceMemberBinSource {
        link_name: "tool",
        folder: &dist,
    }];
    let mut plan = WorkspaceMemberBinPlan::new(&project, &sources);
    assert_eq!(plan.link(MissingBinTarget::Skip, |_| false).unwrap(), 0);

    // Another project's script builds the folder before the reporting pass.
    std::fs::write(
        dist.join("package.json"),
        r#"{"name":"tool","version":"1.0.0","bin":{"tool":"cli.js"}}"#,
    )
    .unwrap();
    std::fs::write(dist.join("cli.js"), "#!/usr/bin/env node\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dist.join("cli.js"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }

    assert_eq!(
        plan.link(MissingBinTarget::Warn, |_| false).unwrap(),
        1,
        "the reporting pass reads the member it left out again"
    );
}

#[cfg(unix)]
#[test]
fn member_bin_readiness_reads_no_record_through_a_linked_node_modules() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(elsewhere.join(".lpm")).unwrap();
    std::fs::create_dir_all(elsewhere.join("built")).unwrap();
    std::fs::write(
        elsewhere.join(".lpm/.workspace-member-bins-unbuilt"),
        "built\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&elsewhere, project.join("node_modules")).unwrap();

    assert!(workspace_member_bins_ready(&project));
}

#[cfg(unix)]
#[test]
fn a_member_bin_that_links_to_a_script_not_built_yet_waits_for_the_script() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    let node_modules = project.join("node_modules");
    std::fs::create_dir_all(&node_modules).unwrap();
    let tool = dir.path().join("packages/tool");
    std::fs::create_dir_all(tool.join("bin")).unwrap();
    std::fs::write(
        tool.join("package.json"),
        r#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/tool","also":"bin/tool"}}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink("../dist/cli.js", tool.join("bin/tool")).unwrap();
    crate::link_workspace_member(&node_modules, "tool", &tool).unwrap();
    let sources = [WorkspaceMemberBinSource {
        link_name: "tool",
        folder: &tool,
    }];
    let record = node_modules.join(".lpm/.workspace-member-bins-unbuilt");

    assert_eq!(link_workspace_member_bins(&project, &sources).unwrap(), 0);
    assert_eq!(
        std::fs::read_to_string(&record).unwrap(),
        "tool/bin/tool\n\ttool\n",
        "a script two bins share is recorded once"
    );
    let recorded = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&record).unwrap());
    link_workspace_member_bins(&project, &sources).unwrap();
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&record).unwrap()),
        recorded,
        "an unchanged record isn't written again"
    );
    assert!(workspace_member_bins_ready(&project));

    std::fs::create_dir_all(tool.join("dist")).unwrap();
    std::fs::write(tool.join("dist/cli.js"), "#!/usr/bin/env node\n").unwrap();
    assert!(!workspace_member_bins_ready(&project));
}

#[cfg(unix)]
#[test]
fn member_bin_readiness_reads_no_record_through_a_linked_state_directory() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    std::fs::create_dir_all(project.join("node_modules/built")).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join(".workspace-member-bins-unbuilt"), "built\n").unwrap();
    std::os::unix::fs::symlink(&elsewhere, project.join("node_modules/.lpm")).unwrap();

    assert!(workspace_member_bins_ready(&project));
    assert_eq!(
        relink_workspace_member_bins_from_record(&project, MissingBinTarget::Warn).unwrap(),
        0,
        "nothing is linked from a record read through a linked state directory"
    );
}

#[test]
fn a_projects_member_bins_are_linked_again_from_its_record_once_a_member_builds_one() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    let node_modules = project.join("node_modules");
    std::fs::create_dir_all(&node_modules).unwrap();
    let mut members = Vec::new();
    for (name, built) in [("@acme/built", true), ("late", false)] {
        let folder = dir.path().join("packages").join(name.replace('/', "-"));
        std::fs::create_dir_all(folder.join("bin")).unwrap();
        let command = name.rsplit('/').next().unwrap();
        std::fs::write(
            folder.join("package.json"),
            format!(r#"{{"name":"{name}","version":"1.0.0","bin":{{"{command}":"bin/cli.js"}}}}"#),
        )
        .unwrap();
        if built {
            write_executable_script(&folder.join("bin/cli.js"));
        }
        if name.starts_with('@') {
            std::fs::create_dir_all(node_modules.join("@acme")).unwrap();
        }
        crate::link_workspace_member(&node_modules, name, &folder).unwrap();
        members.push((name, folder));
    }
    let sources: Vec<WorkspaceMemberBinSource<'_>> = members
        .iter()
        .map(|(name, folder)| WorkspaceMemberBinSource {
            link_name: name,
            folder,
        })
        .collect();
    let shim = |command: &str| {
        let name = if cfg!(windows) {
            format!("{command}.cmd")
        } else {
            command.to_string()
        };
        node_modules
            .join(".bin")
            .join(name)
            .symlink_metadata()
            .is_ok()
    };
    assert_eq!(link_workspace_member_bins(&project, &sources).unwrap(), 1);
    assert_eq!(
        relink_workspace_member_bins_from_record(&project, MissingBinTarget::Warn).unwrap(),
        0,
        "nothing to do while the left-out script isn't built"
    );

    write_executable_script(&members[1].1.join("bin/cli.js"));

    assert_eq!(
        relink_workspace_member_bins_from_record(&project, MissingBinTarget::Warn).unwrap(),
        2
    );
    assert!(shim("late"), "the bin built since is shimmed");
    assert!(shim("built"), "the member shims already there stay");
    assert!(workspace_member_bins_ready(&project));
}

fn write_executable_script(path: &Path) {
    std::fs::write(path, "#!/usr/bin/env node\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn member_bin_readiness_reads_only_scripts_inside_node_modules() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    let state = project.join("node_modules/.lpm");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(project.join("outside.js"), "").unwrap();
    std::fs::write(project.join("node_modules/inside.js"), "").unwrap();
    let outside = project.join("outside.js");
    std::fs::write(
        state.join(".workspace-member-bins-unbuilt"),
        format!("../outside.js\n{}\n\n./inside.js\n", outside.display()),
    )
    .unwrap();

    assert!(
        workspace_member_bins_ready(&project),
        "a line that leaves node_modules, or isn't a plain path in it, is never read"
    );
}

/// A workspace member folder `name` under `root` declaring the bin `cmd`.
#[cfg(unix)]
fn member_with_bin(root: &Path, name: &str, cmd: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let folder = root.join("packages").join(name);
    std::fs::create_dir_all(folder.join("bin")).unwrap();
    std::fs::write(
        folder.join("package.json"),
        format!(r#"{{"name":"{name}","version":"1.0.0","bin":{{"{cmd}":"bin/cli.js"}}}}"#),
    )
    .unwrap();
    let script = folder.join("bin/cli.js");
    std::fs::write(&script, "#!/usr/bin/env node\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    folder
}

#[cfg(unix)]
#[test]
fn a_member_bin_plan_reads_a_member_again_only_when_picked_or_when_reporting_a_script_it_lacked() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    let bin_dir = project.join("node_modules/.bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let tool = member_with_bin(dir.path(), "tool", "tool");
    let late = member_with_bin(dir.path(), "late", "late");
    std::fs::remove_file(late.join("bin/cli.js")).unwrap();
    let sources = [
        WorkspaceMemberBinSource {
            link_name: "tool",
            folder: &tool,
        },
        WorkspaceMemberBinSource {
            link_name: "late",
            folder: &late,
        },
    ];
    let mut plan = WorkspaceMemberBinPlan::new(&project, &sources);
    let shims = || {
        let mut names: Vec<String> = std::fs::read_dir(&bin_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };

    assert_eq!(plan.link(MissingBinTarget::Skip, |_| false).unwrap(), 1);
    assert_eq!(shims(), ["tool"]);

    // `tool` renames its command and `late` builds its script; a pass that
    // picks neither keeps what it read.
    std::fs::write(
        tool.join("package.json"),
        r#"{"name":"tool","version":"1.0.0","bin":{"tool-renamed":"bin/cli.js"}}"#,
    )
    .unwrap();
    std::fs::write(late.join("bin/cli.js"), "#!/usr/bin/env node\n").unwrap();
    std::fs::set_permissions(
        late.join("bin/cli.js"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    plan.link(MissingBinTarget::Skip, |_| false).unwrap();
    assert_eq!(shims(), ["tool"]);

    // Reporting reads `late` again, which lacked its script.
    plan.link(MissingBinTarget::Warn, |_| false).unwrap();
    assert_eq!(shims(), ["late", "tool"]);

    // Picking `tool` reads it again: its old shim goes, the renamed one comes.
    plan.link(MissingBinTarget::Warn, |folder| folder == tool)
        .unwrap();
    assert_eq!(shims(), ["late", "tool-renamed"]);
}

#[cfg(unix)]
#[test]
fn a_quiet_member_bin_pass_leaves_a_script_it_cannot_shim_yet_for_the_reporting_pass() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    let bin_dir = project.join("node_modules/.bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let tool = member_with_bin(dir.path(), "tool", "tool");
    // Half written: not executable and no shebang yet.
    let script = tool.join("bin/cli.js");
    std::fs::write(&script, "").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();
    let sources = [WorkspaceMemberBinSource {
        link_name: "tool",
        folder: &tool,
    }];
    let mut plan = WorkspaceMemberBinPlan::new(&project, &sources);

    assert_eq!(plan.link(MissingBinTarget::Skip, |_| false).unwrap(), 0);

    std::fs::write(&script, "#!/usr/bin/env node\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        plan.link(MissingBinTarget::Skip, |_| false).unwrap(),
        0,
        "a quiet pass doesn't read the member again"
    );
    assert_eq!(
        plan.link(MissingBinTarget::Warn, |_| false).unwrap(),
        1,
        "the reporting pass reads what was left out"
    );
    assert!(bin_dir.join("tool").symlink_metadata().is_ok());
}

#[cfg(unix)]
#[test]
fn a_workspace_member_bin_leaves_a_dependencys_shim_and_replaces_only_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    let bin_dir = project.join("node_modules/.bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let tool = member_with_bin(dir.path(), "tool", "tool");
    let shared = member_with_bin(dir.path(), "shared", "shared-cmd");
    // A dependency's shim already holds `shared-cmd`.
    std::fs::create_dir_all(project.join("node_modules/dependency")).unwrap();
    std::fs::write(project.join("node_modules/dependency/cli.js"), "").unwrap();
    std::os::unix::fs::symlink("../dependency/cli.js", bin_dir.join("shared-cmd")).unwrap();
    let sources = [
        WorkspaceMemberBinSource {
            link_name: "tool",
            folder: &tool,
        },
        WorkspaceMemberBinSource {
            link_name: "shared",
            folder: &shared,
        },
    ];

    assert_eq!(link_workspace_member_bins(&project, &sources).unwrap(), 1);
    assert_eq!(
        std::fs::read_link(bin_dir.join("tool")).unwrap(),
        Path::new("../tool/bin/cli.js")
    );
    assert_eq!(
        std::fs::read_link(bin_dir.join("shared-cmd")).unwrap(),
        Path::new("../dependency/cli.js"),
        "the dependency keeps its command"
    );

    // The member moves its script: its own shim follows.
    std::fs::write(
        tool.join("package.json"),
        r#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/main.js"}}"#,
    )
    .unwrap();
    std::fs::copy(tool.join("bin/cli.js"), tool.join("bin/main.js")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            tool.join("bin/main.js"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    link_workspace_member_bins(&project, &sources).unwrap();
    assert_eq!(
        std::fs::read_link(bin_dir.join("tool")).unwrap(),
        Path::new("../tool/bin/main.js")
    );

    // Another writer takes the place; the member's removal leaves it.
    std::fs::remove_file(bin_dir.join("tool")).unwrap();
    std::os::unix::fs::symlink("../other/cli.js", bin_dir.join("tool")).unwrap();
    link_workspace_member_bins(&project, &[]).unwrap();
    assert_eq!(
        std::fs::read_link(bin_dir.join("tool")).unwrap(),
        Path::new("../other/cli.js")
    );
}

#[cfg(unix)]
#[test]
fn relinking_through_a_symlinked_bin_directory_removes_the_link_and_nothing_behind_it() {
    use sha2::Digest as _;
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("app");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(project.join("node_modules/.lpm")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("precious.txt"), b"keep").unwrap();
    std::fs::write(outside.join("bait"), b"x").unwrap();
    let digest = hex::encode(sha2::Sha256::digest(b"x"));
    std::fs::write(
        project.join("node_modules/.lpm/.workspace-member-bins"),
        format!("bait\tfile:sha256-{digest}\nbait\tfile:{digest}\n"),
    )
    .unwrap();
    std::os::unix::fs::symlink(&outside, project.join("node_modules/.bin")).unwrap();

    link_packages_v2(&project, Vec::new(), &store, LinkerMode::Isolated, None).unwrap();

    assert!(outside.join("precious.txt").is_file());
    assert!(outside.join("bait").is_file());
    assert!(
        project
            .join("node_modules/.bin")
            .symlink_metadata()
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn relinking_the_dependencies_keeps_the_workspace_member_shims_in_place() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("app");
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    let tool = member_with_bin(tmp.path(), "tool", "tool-cli");
    link_workspace_member_bins(
        &project,
        &[WorkspaceMemberBinSource {
            link_name: "tool",
            folder: &tool,
        }],
    )
    .unwrap();
    let member_shim = project.join("node_modules/.bin/tool-cli");
    let shim_target = std::fs::read_link(&member_shim).unwrap();

    let with_bin_sri = synthetic_sri(b"v2/member-shims/dep");
    write_object(
        &store,
        &with_bin_sri,
        &[
            (
                "package.json",
                br#"{"name":"dep","version":"1.0.0","bin":{"dep":"cli.js"}}"#,
            ),
            ("cli.js", b"#!/usr/bin/env node\n"),
        ],
    );
    link_packages_v2(
        &project,
        vec![target("dep", "1.0.0", &with_bin_sri, true)],
        &store,
        LinkerMode::Isolated,
        None,
    )
    .unwrap();
    assert_eq!(std::fs::read_link(&member_shim).unwrap(), shim_target);
    assert!(bin_shim_path(&project, "dep").exists());

    link_packages_v2(&project, Vec::new(), &store, LinkerMode::Isolated, None).unwrap();
    assert_eq!(
        std::fs::read_link(&member_shim).unwrap(),
        shim_target,
        "a project without dependency bins keeps its member shims"
    );
    assert!(!bin_shim_path(&project, "dep").exists());
}

#[cfg(unix)]
#[test]
fn two_members_declaring_one_command_keep_the_same_owner_across_installs() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    let first = member_with_bin(dir.path(), "a-tool", "shared");
    let second = member_with_bin(dir.path(), "b-tool", "shared");
    let sources = [
        WorkspaceMemberBinSource {
            link_name: "a-tool",
            folder: &first,
        },
        WorkspaceMemberBinSource {
            link_name: "b-tool",
            folder: &second,
        },
    ];
    let shim = project.join("node_modules/.bin/shared");
    for round in 0..3 {
        assert_eq!(link_workspace_member_bins(&project, &sources).unwrap(), 1);
        assert_eq!(
            std::fs::read_link(&shim).unwrap(),
            Path::new("../a-tool/bin/cli.js"),
            "round {round}"
        );
    }
    let record =
        std::fs::read_to_string(project.join("node_modules/.lpm/.workspace-member-bins")).unwrap();
    assert_eq!(record.lines().count(), 1, "{record}");
}

#[cfg(unix)]
#[test]
fn a_member_linked_under_two_names_shims_its_commands_through_its_own_name() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    let tool = member_with_bin(dir.path(), "tool", "tool");
    let sources = [
        WorkspaceMemberBinSource {
            link_name: "zz-tool",
            folder: &tool,
        },
        WorkspaceMemberBinSource {
            link_name: "tool",
            folder: &tool,
        },
    ];
    for _ in 0..2 {
        link_workspace_member_bins(&project, &sources).unwrap();
        assert_eq!(
            std::fs::read_link(project.join("node_modules/.bin/tool")).unwrap(),
            Path::new("../tool/bin/cli.js")
        );
    }
}

#[cfg(unix)]
#[test]
fn a_shim_left_pointing_at_nothing_gives_its_command_to_a_member() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    let bin_dir = project.join("node_modules/.bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    // A removed dependency's shim.
    std::os::unix::fs::symlink("../../.lpm/wrappers/gone/cli.js", bin_dir.join("tool")).unwrap();
    let tool = member_with_bin(dir.path(), "tool", "tool");
    let sources = [WorkspaceMemberBinSource {
        link_name: "tool",
        folder: &tool,
    }];

    assert_eq!(link_workspace_member_bins(&project, &sources).unwrap(), 1);
    assert_eq!(
        std::fs::read_link(bin_dir.join("tool")).unwrap(),
        Path::new("../tool/bin/cli.js")
    );
}

#[cfg(unix)]
#[test]
fn member_shims_never_touch_entries_through_linked_bin_or_state_directories() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    let tool = member_with_bin(dir.path(), "tool", "tool");
    let sources = [WorkspaceMemberBinSource {
        link_name: "tool",
        folder: &tool,
    }];
    link_workspace_member_bins(&project, &sources).unwrap();
    let shim_form = std::fs::read_link(project.join("node_modules/.bin/tool")).unwrap();

    // `.bin` becomes a link to a folder elsewhere that holds an entry of the
    // recorded form; the member drops its command.
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&shim_form, elsewhere.join("tool")).unwrap();
    std::fs::remove_dir_all(project.join("node_modules/.bin")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, project.join("node_modules/.bin")).unwrap();
    link_workspace_member_bins(&project, &[]).unwrap();
    assert!(
        elsewhere.join("tool").symlink_metadata().is_ok(),
        "nothing is removed through a linked .bin"
    );

    // `.lpm` becomes a link to a folder elsewhere.
    let state_elsewhere = dir.path().join("state-elsewhere");
    std::fs::create_dir_all(&state_elsewhere).unwrap();
    std::fs::remove_dir_all(project.join("node_modules/.lpm")).unwrap();
    std::os::unix::fs::symlink(&state_elsewhere, project.join("node_modules/.lpm")).unwrap();
    std::fs::remove_file(project.join("node_modules/.bin")).unwrap();
    assert!(link_workspace_member_bins(&project, &sources).is_err());
    assert!(
        std::fs::read_dir(&state_elsewhere)
            .unwrap()
            .next()
            .is_none(),
        "no record is written through a linked .lpm"
    );
    assert!(
        project
            .join("node_modules/.bin/tool")
            .symlink_metadata()
            .is_err(),
        "no shim is left that no record names"
    );
}

#[cfg(unix)]
#[test]
fn two_members_declaring_one_command_choose_one_owner_whatever_their_order() {
    let dir = tempfile::tempdir().unwrap();
    let first = member_with_bin(dir.path(), "a-tool", "shared");
    let second = member_with_bin(dir.path(), "b-tool", "shared");
    let forward = [
        WorkspaceMemberBinSource {
            link_name: "a-tool",
            folder: &first,
        },
        WorkspaceMemberBinSource {
            link_name: "b-tool",
            folder: &second,
        },
    ];
    let backward = [
        WorkspaceMemberBinSource {
            link_name: "b-tool",
            folder: &second,
        },
        WorkspaceMemberBinSource {
            link_name: "a-tool",
            folder: &first,
        },
    ];
    let mut owners = Vec::new();
    for (index, sources) in [&forward[..], &backward[..]].into_iter().enumerate() {
        let project = dir.path().join(format!("app{index}"));
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        link_workspace_member_bins(&project, sources).unwrap();
        owners.push(std::fs::read_link(project.join("node_modules/.bin/shared")).unwrap());
    }

    assert_eq!(owners[0], owners[1]);
}

#[cfg(unix)]
#[test]
fn aliased_members_declaring_one_command_choose_one_owner_whatever_their_order() {
    let dir = tempfile::tempdir().unwrap();
    let first = member_with_bin(dir.path(), "a", "shared");
    let second = member_with_bin(dir.path(), "b", "shared");
    let mut owners = Vec::new();
    for (index, order) in [
        [("alias-a", &first), ("alias-b", &second)],
        [("alias-b", &second), ("alias-a", &first)],
    ]
    .into_iter()
    .enumerate()
    {
        let sources =
            order.map(|(link_name, folder)| WorkspaceMemberBinSource { link_name, folder });
        let project = dir.path().join(format!("app{index}"));
        std::fs::create_dir_all(project.join("node_modules")).unwrap();
        link_workspace_member_bins(&project, &sources).unwrap();
        owners.push(std::fs::read_link(project.join("node_modules/.bin/shared")).unwrap());
    }

    assert_eq!(owners[0], owners[1]);
    assert_eq!(owners[0], Path::new("../alias-a/bin/cli.js"));
}

#[cfg(unix)]
#[test]
fn a_record_line_without_a_shim_form_never_removes_an_entry() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    std::fs::create_dir_all(project.join("node_modules/.lpm")).unwrap();
    std::fs::create_dir_all(project.join("node_modules/.bin/keep")).unwrap();
    std::fs::write(
        project.join("node_modules/.lpm/.workspace-member-bins"),
        "keep\t\n",
    )
    .unwrap();

    link_workspace_member_bins(&project, &[]).unwrap();

    assert!(project.join("node_modules/.bin/keep").is_dir());
}

#[cfg(unix)]
#[test]
fn a_wrapped_member_shim_runs_after_the_workspace_moves() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("ws");
    let project = workspace.join("app");
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    let tool = workspace.join("packages/tool");
    std::fs::create_dir_all(tool.join("bin")).unwrap();
    std::fs::write(
        tool.join("package.json"),
        r#"{"name":"tool","version":"1.0.0","bin":{"tool":"bin/cli.sh"}}"#,
    )
    .unwrap();
    // Not executable, so the shim wraps it in its shebang's interpreter.
    std::fs::write(tool.join("bin/cli.sh"), "#!/bin/sh\necho member-ran\n").unwrap();
    std::fs::set_permissions(
        tool.join("bin/cli.sh"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::os::unix::fs::symlink("../../packages/tool", project.join("node_modules/tool")).unwrap();
    let sources = [WorkspaceMemberBinSource {
        link_name: "tool",
        folder: &tool,
    }];
    link_workspace_member_bins(&project, &sources).unwrap();

    let moved = dir.path().join("moved");
    std::fs::rename(&workspace, &moved).unwrap();
    let output = std::process::Command::new(moved.join("app/node_modules/.bin/tool"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "member-ran\n");
}

#[cfg(unix)]
#[test]
fn a_workspace_member_bin_the_member_drops_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("app");
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    let tool = member_with_bin(dir.path(), "tool", "tool");
    let sources = [WorkspaceMemberBinSource {
        link_name: "tool",
        folder: &tool,
    }];
    link_workspace_member_bins(&project, &sources).unwrap();
    assert!(
        project
            .join("node_modules/.bin/tool")
            .symlink_metadata()
            .is_ok()
    );

    std::fs::write(
        tool.join("package.json"),
        r#"{"name":"tool","version":"1.0.0"}"#,
    )
    .unwrap();
    link_workspace_member_bins(&project, &sources).unwrap();

    assert!(
        project
            .join("node_modules/.bin/tool")
            .symlink_metadata()
            .is_err()
    );
    assert!(
        project
            .join("node_modules/.lpm/.workspace-member-bins")
            .symlink_metadata()
            .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn non_cow_linux_project_local_hardlinks_readonly_objects_verifies_deep_and_detaches_writable() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = tempfile::tempdir().unwrap();
    if lpm_store::v2::linux_dir_supports_reflink(tmp.path()) {
        return;
    }

    let store = V2Store::at(tmp.path().join("store")).with_readonly_hardlink_objects(true);
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    // Build a real gzipped npm tarball so Store::extract_object_from_bytes
    // exercises read-only extraction + BLAKE3 tree baseline recording.
    let mut tar_bytes = Vec::new();
    {
        let gz = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        for (rel, content, mode) in [
            (
                "package/package.json",
                br#"{"name":"fast-pkg","version":"1.0.0"}"#.as_slice(),
                0o644u32,
            ),
            (
                "package/index.js",
                b"module.exports = 42;\n".as_slice(),
                0o644u32,
            ),
            (
                "package/bin/cli.js",
                b"#!/usr/bin/env node\n".as_slice(),
                0o755u32,
            ),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(mode);
            header.set_cksum();
            tar.append_data(&mut header, rel, content).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
    }
    let (extracted, sri, _) = store.extract_object_from_bytes(&tar_bytes, None).unwrap();
    let store_index = extracted.join("index.js");
    let store_bin = extracted.join("bin/cli.js");
    assert_eq!(
        std::fs::metadata(&store_index)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444,
        "non-CoW Linux store object regular file must be 0o444 read-only"
    );
    assert_eq!(
        std::fs::metadata(&store_bin).unwrap().permissions().mode() & 0o777,
        0o555,
        "non-CoW Linux store object executable file must be 0o555 read-only"
    );

    let t = target("fast-pkg", "1.0.0", &sri, true);
    let result = link_packages_v2(&project, vec![t], &store, LinkerMode::Isolated, None).unwrap();
    let live_dir = &result.materialized[0].destination;
    let live_index = live_dir.join("index.js");

    let store_meta = std::fs::metadata(&store_index).unwrap();
    let live_meta = std::fs::metadata(&live_index).unwrap();
    assert_eq!(
        (store_meta.dev(), store_meta.ino()),
        (live_meta.dev(), live_meta.ino()),
        "pristine read-only package on non-CoW Linux must hardlink the global store inode"
    );
    assert!(
        store_meta.nlink() >= 2,
        "hardlinked store object must report nlink >= 2"
    );
    // SAFETY: `geteuid` is always safe to call on Linux.
    if unsafe { libc::geteuid() } != 0 {
        let write_err = std::fs::write(&live_index, b"attempted corruption").unwrap_err();
        assert_eq!(
            write_err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "in-place writes to hardlinked read-only files must fail closed with EACCES"
        );
    }
    assert_eq!(
        std::fs::read(&store_index).unwrap(),
        b"module.exports = 42;\n"
    );

    // Deep verification must succeed even though linkat(2) advanced st_ctime on objects/<sri>.
    let rel_obj = store.paths().relative_object_path(&sri).unwrap();
    let segment = rel_obj.strip_prefix("objects/").unwrap();
    let verify = store.verify_object_dir_deep(&extracted, segment).unwrap();
    assert!(
        verify.issue.is_none(),
        "deep verification must pass after hardlinking bumps st_ctime: {:?}",
        verify.issue
    );

    // Detaching hardlinks (as rebuild does before lifecycle scripts) must
    // produce fresh owner-writable inodes without modifying the global store.
    let detached = crate::platform::detach_package_hardlinks(live_dir).unwrap();
    assert!(detached >= 3);
    let detached_meta = std::fs::metadata(&live_index).unwrap();
    assert_ne!(
        (store_meta.dev(), store_meta.ino()),
        (detached_meta.dev(), detached_meta.ino()),
        "detached file must have a fresh inode"
    );
    assert_ne!(
        detached_meta.permissions().mode() & 0o200,
        0,
        "detached file must restore owner write permission"
    );
    std::fs::write(&live_index, b"post-detach mutation").unwrap();
    assert_eq!(
        std::fs::read(&store_index).unwrap(),
        b"module.exports = 42;\n"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn non_cow_linux_writes_beside_prisma_hardlinks_under_deny_and_detaches_on_opt_out_or_allow() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let tmp = tempfile::tempdir().unwrap();
    if lpm_store::v2::linux_dir_supports_reflink(tmp.path()) {
        return;
    }

    let store = V2Store::at(tmp.path().join("store")).with_readonly_hardlink_objects(true);
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let mut tar_bytes = Vec::new();
    {
        let gz = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        for (rel, content) in [
            (
                "package/package.json",
                br#"{"name":"@prisma/client","version":"6.0.0","scripts":{"postinstall":"node scripts/postinstall.js"}}"#
                    .as_slice(),
            ),
            (
                "package/index.js",
                b"module.exports = require('.prisma/client');\n".as_slice(),
            ),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, rel, content).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
    }
    let (extracted, sri, _) = store.extract_object_from_bytes(&tar_bytes, None).unwrap();
    let store_index = extracted.join("index.js");
    let store_meta = std::fs::metadata(&store_index).unwrap();

    // 1. Default `--policy=deny` (`defer_script_detach = true`) with
    //    `project_scope_writes_beside_only = true`: hardlinks read-only CAS files.
    let mut prisma_deny = target("@prisma/client", "6.0.0", &sri, true);
    prisma_deny.project_scope = Some(Arc::from("owner-1"));
    prisma_deny.project_scope_writes_beside_only = true;
    let plan = link_v2_prepare(
        &project,
        vec![prisma_deny.clone()],
        &store,
        LinkerMode::Isolated,
    )
    .unwrap()
    .with_defer_script_detach(true);
    let (mat, _) = link_v2_one(&plan, &plan.augmented_targets[0], &store).unwrap();
    link_v2_finalize(&project, &plan, &store, None).unwrap();
    let live_index = mat.destination.join("index.js");
    let live_meta = std::fs::metadata(&live_index).unwrap();
    assert_eq!(
        (store_meta.dev(), store_meta.ino()),
        (live_meta.dev(), live_meta.ino()),
        "@prisma/client under defer_script_detach=true must hardlink read-only CAS files"
    );
    assert!(std::fs::metadata(&store_index).unwrap().nlink() >= 2);

    // 2. Re-install after user opts out (`project_scope_writes_beside_only = false`,
    //    same GraphKey) via the production warm-hit fast path (`link_v2_try_warm_hit`
    //    / `link_packages_v2_with_plan` with trusted local store): warm hit must
    //    detach the hardlinks into independent writable copies.
    let mut prisma_opt_out = prisma_deny.clone();
    prisma_opt_out.project_scope_writes_beside_only = false;
    let plan_opt_out =
        link_v2_prepare(&project, vec![prisma_opt_out], &store, LinkerMode::Isolated)
            .unwrap()
            .with_trust_existing_local_store(true)
            .with_defer_script_detach(true);
    let (mat_opt_out, _) =
        link_v2_try_warm_hit(&plan_opt_out, &plan_opt_out.augmented_targets[0], &store)
            .unwrap()
            .expect("existing trusted entry must take the warm-hit fast path");
    link_v2_finalize(&project, &plan_opt_out, &store, None).unwrap();
    let detached_meta = std::fs::metadata(mat_opt_out.destination.join("index.js")).unwrap();
    assert_ne!(
        (store_meta.dev(), store_meta.ino()),
        (detached_meta.dev(), detached_meta.ino()),
        "opting out on warm-hit fast path must detach shared CAS hardlinks"
    );
    assert_ne!(
        detached_meta.permissions().mode() & 0o200,
        0,
        "detached entry must restore owner write permission"
    );
    std::fs::write(mat_opt_out.destination.join("index.js"), b"local patch").unwrap();
    assert_eq!(
        std::fs::read(&store_index).unwrap(),
        b"module.exports = require('.prisma/client');\n"
    );

    // 2b. Re-install via `link_packages_v2_with_plan` after switching from
    //     `--policy=deny` to `--policy=allow` (`defer_script_detach = false`)
    //     on a fresh hardlinked project: warm hit must detach hardlinks.
    let project_allow_warm = tmp.path().join("project-allow-warm");
    std::fs::create_dir_all(&project_allow_warm).unwrap();
    let plan_seed = link_v2_prepare(
        &project_allow_warm,
        vec![prisma_deny.clone()],
        &store,
        LinkerMode::Isolated,
    )
    .unwrap()
    .with_defer_script_detach(true);
    let seed_res =
        link_packages_v2_with_plan(&project_allow_warm, plan_seed, &store, None).unwrap();
    let seed_meta =
        std::fs::metadata(seed_res.materialized[0].destination.join("index.js")).unwrap();
    assert_eq!(
        (store_meta.dev(), store_meta.ino()),
        (seed_meta.dev(), seed_meta.ino()),
        "seed install under defer_script_detach=true must hardlink"
    );
    let plan_switch_allow = link_v2_prepare(
        &project_allow_warm,
        vec![prisma_deny.clone()],
        &store,
        LinkerMode::Isolated,
    )
    .unwrap()
    .with_trust_existing_local_store(true)
    .with_defer_script_detach(false);
    let allow_warm_res =
        link_packages_v2_with_plan(&project_allow_warm, plan_switch_allow, &store, None).unwrap();
    let allow_warm_meta =
        std::fs::metadata(allow_warm_res.materialized[0].destination.join("index.js")).unwrap();
    assert_ne!(
        (store_meta.dev(), store_meta.ino()),
        (allow_warm_meta.dev(), allow_warm_meta.ino()),
        "switching to --policy=allow on warm hit must detach shared CAS hardlinks"
    );
    assert_ne!(
        allow_warm_meta.permissions().mode() & 0o200,
        0,
        "detached entry must restore owner write permission"
    );

    // 3. Fresh install with `--policy=allow` (`defer_script_detach = false`):
    //    must copy directly without hardlinking.
    let project_allow = tmp.path().join("project-allow");
    std::fs::create_dir_all(&project_allow).unwrap();
    let plan_allow = link_v2_prepare(
        &project_allow,
        vec![prisma_deny],
        &store,
        LinkerMode::Isolated,
    )
    .unwrap()
    .with_defer_script_detach(false);
    let (mat_allow, _) =
        link_v2_one(&plan_allow, &plan_allow.augmented_targets[0], &store).unwrap();
    link_v2_finalize(&project_allow, &plan_allow, &store, None).unwrap();
    let allow_meta = std::fs::metadata(mat_allow.destination.join("index.js")).unwrap();
    assert_ne!(
        (store_meta.dev(), store_meta.ino()),
        (allow_meta.dev(), allow_meta.ino()),
        "@prisma/client under defer_script_detach=false (--policy=allow) must copy, not hardlink"
    );
}

#[test]
fn linker_mode_accepts_linked_isolated_hoisted_and_flat_alias() {
    assert_eq!(LinkerMode::default().as_str(), "linked");
    assert_eq!(LinkerMode::parse_str("linked").unwrap().as_str(), "linked");
    assert_eq!(
        LinkerMode::parse_str("isolated").unwrap().as_str(),
        "isolated"
    );
    assert_eq!(
        LinkerMode::parse_str("hoisted").unwrap().as_str(),
        "hoisted"
    );
    assert_eq!(LinkerMode::parse_str("flat").unwrap(), LinkerMode::Hoisted);
    assert_eq!(LinkerMode::parse_str("flat").unwrap().as_str(), "hoisted");
}

#[test]
fn flat_hoisted_layout_materializes_physical_dirs_without_virtual_store_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let debug4_sri = synthetic_sri(b"flat_hoist/debug@4");
    write_object(
        &store,
        &debug4_sri,
        &[
            ("package.json", br#"{"name":"debug","version":"4.3.7"}"#),
            ("index.js", b"module.exports = '4.3.7';\n"),
        ],
    );
    let debug2_sri = synthetic_sri(b"flat_hoist/debug@2");
    write_object(
        &store,
        &debug2_sri,
        &[
            ("package.json", br#"{"name":"debug","version":"2.6.9"}"#),
            ("index.js", b"module.exports = '2.6.9';\n"),
        ],
    );
    let squirrel_sri = synthetic_sri(b"flat_hoist/squirrel@1");
    write_object(
        &store,
        &squirrel_sri,
        &[
            (
                "package.json",
                br#"{"name":"electron-squirrel-startup","version":"1.0.1","dependencies":{"debug":"2.6.9"}}"#,
            ),
            ("index.js", b"module.exports = require('debug');\n"),
        ],
    );

    let debug4 = target("debug", "4.3.7", &debug4_sri, true);
    let debug2 = target("debug", "2.6.9", &debug2_sri, false);
    let mut squirrel = target("electron-squirrel-startup", "1.0.1", &squirrel_sri, true);
    Arc::make_mut(&mut squirrel.target)
        .dependencies
        .push(LinkDependency::registry("debug", "2.6.9"));
    squirrel
        .dependency_targets
        .insert("debug".to_string(), debug2.instance_id);

    let result = link_packages_v2(
        &project,
        vec![debug4, debug2, squirrel],
        &store,
        LinkerMode::Hoisted,
        Some("eapp"),
    )
    .unwrap();

    assert!(!result.self_referenced);
    assert!(
        !project.join("node_modules/.lpm").exists(),
        "flat hoisted mode must not create node_modules/.lpm"
    );
    assert!(
        !project.join(".lpm/hoisted").exists(),
        "flat hoisted mode must never create legacy .lpm/hoisted directory"
    );
    assert!(
        project.join(".lpm/hoisted-v2.json").is_file(),
        "flat hoisted mode must write .lpm/hoisted-v2.json"
    );
    assert!(
        project
            .join("node_modules/eapp")
            .symlink_metadata()
            .is_err(),
        "install must never create a project self-link"
    );

    let root_debug = project.join("node_modules/debug");
    let root_debug_meta = std::fs::symlink_metadata(&root_debug).unwrap();
    assert!(
        root_debug_meta.is_dir() && !lpm_common::is_symlink_or_junction(&root_debug_meta),
        "root debug must be a physical directory, not a symlink"
    );
    assert_eq!(
        std::fs::read_to_string(root_debug.join("index.js")).unwrap(),
        "module.exports = '4.3.7';\n"
    );

    let nested_debug = project.join("node_modules/electron-squirrel-startup/node_modules/debug");
    let nested_debug_meta = std::fs::symlink_metadata(&nested_debug).unwrap();
    assert!(
        nested_debug_meta.is_dir() && !lpm_common::is_symlink_or_junction(&nested_debug_meta),
        "conflicting transitive debug must be nested as a physical directory"
    );
    assert_eq!(
        std::fs::read_to_string(nested_debug.join("index.js")).unwrap(),
        "module.exports = '2.6.9';\n"
    );
}

#[test]
fn link_packages_v2_never_creates_project_self_link_and_cleans_stale_self_link() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    let stale_self = project.join("node_modules/my-app");
    lpm_common::symlink::create_dir_symlink_or_junction(std::path::Path::new(".."), &stale_self)
        .unwrap();

    let sri = synthetic_sri(b"drop_self_link/ms@2");
    write_object(
        &store,
        &sri,
        &[("package.json", br#"{"name":"ms","version":"2.1.3"}"#)],
    );

    let result = link_packages_v2(
        &project,
        vec![target("ms", "2.1.3", &sri, true)],
        &store,
        LinkerMode::Isolated,
        Some("my-app"),
    )
    .unwrap();

    assert!(!result.self_referenced);
    assert!(
        stale_self.symlink_metadata().is_err(),
        "stale project self-link pointing to .. must be cleaned up"
    );
}

#[test]
fn cleanup_stale_self_link_respects_all_safety_invariants() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("proj");
    let other = tmp.path().join("other");
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    std::fs::create_dir_all(&other).unwrap();

    // 1. Scoped stale self-link (`../..`) is removed along with empty `@org` dir.
    let scope_dir = project.join("node_modules/@org");
    std::fs::create_dir_all(&scope_dir).unwrap();
    let scoped_self = scope_dir.join("pkg");
    lpm_common::symlink::create_dir_symlink_or_junction(
        std::path::Path::new("../.."),
        &scoped_self,
    )
    .unwrap();
    assert!(crate::cleanup_stale_self_link(&project, Some("@org/pkg"), false).unwrap());
    assert!(scoped_self.symlink_metadata().is_err());
    assert!(!scope_dir.exists(), "empty @scope dir should be removed");

    // 2. Declared dependency with same name as project is NEVER removed.
    let declared_link = project.join("node_modules/my-app");
    lpm_common::symlink::create_dir_symlink_or_junction(std::path::Path::new(".."), &declared_link)
        .unwrap();
    assert!(!crate::cleanup_stale_self_link(&project, Some("my-app"), true).unwrap());
    assert!(declared_link.symlink_metadata().is_ok());

    // 3. Real directory at `node_modules/<self>` is NEVER removed.
    lpm_common::symlink::remove_path_entry(&declared_link).unwrap();
    std::fs::create_dir_all(&declared_link).unwrap();
    std::fs::write(declared_link.join("keep.txt"), b"user").unwrap();
    assert!(!crate::cleanup_stale_self_link(&project, Some("my-app"), false).unwrap());
    assert!(declared_link.join("keep.txt").is_file());

    // 4. Symlink pointing to an unrelated directory is NEVER removed.
    std::fs::remove_dir_all(&declared_link).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(&other, &declared_link).unwrap();
    assert!(!crate::cleanup_stale_self_link(&project, Some("my-app"), false).unwrap());
    assert!(declared_link.symlink_metadata().is_ok());

    // 5. Symlinked `node_modules` directory is never traversed.
    let proj_sym = tmp.path().join("proj-sym");
    let external_nm = tmp.path().join("ext-nm");
    std::fs::create_dir_all(&proj_sym).unwrap();
    std::fs::create_dir_all(&external_nm).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(
        std::path::Path::new(".."),
        &external_nm.join("my-app"),
    )
    .unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(
        &external_nm,
        &proj_sym.join("node_modules"),
    )
    .unwrap();
    assert!(!crate::cleanup_stale_self_link(&proj_sym, Some("my-app"), false).unwrap());
    assert!(external_nm.join("my-app").symlink_metadata().is_ok());
}

#[test]
fn legacy_manifest_self_entry_never_deletes_user_real_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(project.join("node_modules/.lpm")).unwrap();

    // Seed a legacy `.manifest.json` that listed `my-app` in `root_entries`,
    // while the user has a real directory at `node_modules/my-app`.
    let legacy_manifest = serde_json::json!({
        "schema_version": 1,
        "layout": "project-local-virtual-store",
        "linker_mode": "hoisted",
        "strict_hoist": false,
        "root_entries": ["my-app"],
        "store_keys": []
    });
    std::fs::write(
        project.join("node_modules/.lpm/.manifest.json"),
        serde_json::to_vec(&legacy_manifest).unwrap(),
    )
    .unwrap();
    let user_dir = project.join("node_modules/my-app");
    std::fs::create_dir_all(&user_dir).unwrap();
    std::fs::write(user_dir.join("notes.txt"), b"do not delete").unwrap();

    let sri = synthetic_sri(b"legacy_manifest_real_dir/dep");
    write_object(
        &store,
        &sri,
        &[("package.json", br#"{"name":"dep","version":"1.0.0"}"#)],
    );

    link_packages_v2(
        &project,
        vec![target("dep", "1.0.0", &sri, true)],
        &store,
        LinkerMode::Linked,
        Some("my-app"),
    )
    .unwrap();

    assert_eq!(
        std::fs::read_to_string(user_dir.join("notes.txt")).unwrap(),
        "do not delete",
        "legacy manifest root_entries must never delete a user's real directory"
    );
}

#[test]
fn flat_hoisted_planner_enforces_forbidden_slots_and_peer_variant_soundness() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let react18_sri = synthetic_sri(b"flat_peer/react@18");
    write_object(
        &store,
        &react18_sri,
        &[("package.json", br#"{"name":"react","version":"18.3.1"}"#)],
    );
    let react17_sri = synthetic_sri(b"flat_peer/react@17");
    write_object(
        &store,
        &react17_sri,
        &[("package.json", br#"{"name":"react","version":"17.0.2"}"#)],
    );
    let widget_sri = synthetic_sri(b"flat_peer/widget@1");
    write_object(
        &store,
        &widget_sri,
        &[(
            "package.json",
            br#"{"name":"widget","version":"1.0.0","peerDependencies":{"react":"*"}}"#,
        )],
    );
    let legacy_sri = synthetic_sri(b"flat_peer/legacy-lib@1");
    write_object(
        &store,
        &legacy_sri,
        &[(
            "package.json",
            br#"{"name":"legacy-lib","version":"1.0.0","dependencies":{"react":"17.0.2","widget":"1.0.0"}}"#,
        )],
    );

    let react18 = target("react", "18.3.1", &react18_sri, true);
    let react17 = target("react", "17.0.2", &react17_sri, false);

    // Two distinct peer-variant instances of `widget@1.0.0`: one pinned to react@18, one to react@17.
    let mut widget18 = target("widget", "1.0.0", &widget_sri, true);
    widget18.instance_id =
        lpm_common::PackageInstanceId::derive("widget", "1.0.0", "peer:react@18", &widget_sri);
    Arc::make_mut(&mut widget18.target).peers =
        vec![lpm_common::PeerEdge::registry("react", "react", "18.3.1")];
    widget18
        .peer_targets
        .insert("react".to_string(), react18.instance_id);

    let mut widget17 = target("widget", "1.0.0", &widget_sri, false);
    widget17.instance_id =
        lpm_common::PackageInstanceId::derive("widget", "1.0.0", "peer:react@17", &widget_sri);
    Arc::make_mut(&mut widget17.target).peers =
        vec![lpm_common::PeerEdge::registry("react", "react", "17.0.2")];
    widget17
        .peer_targets
        .insert("react".to_string(), react17.instance_id);

    let mut legacy = target("legacy-lib", "1.0.0", &legacy_sri, true);
    Arc::make_mut(&mut legacy.target).dependencies = vec![
        LinkDependency::registry("react", "17.0.2"),
        LinkDependency::registry("widget", "1.0.0"),
    ];
    legacy
        .dependency_targets
        .insert("react".to_string(), react17.instance_id);
    legacy
        .dependency_targets
        .insert("widget".to_string(), widget17.instance_id);

    link_packages_v2(
        &project,
        vec![react18, react17, widget18, widget17, legacy],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();

    // Root gets react@18 + widget(react@18); legacy-lib nests BOTH react@17 AND widget(react@17).
    assert!(project.join("node_modules/react/package.json").is_file());
    assert!(
        std::fs::read_to_string(project.join("node_modules/react/package.json"))
            .unwrap()
            .contains("18.3.1")
    );
    assert!(
        std::fs::read_to_string(
            project.join("node_modules/legacy-lib/node_modules/react/package.json")
        )
        .unwrap()
        .contains("17.0.2")
    );
    assert!(
        project
            .join("node_modules/legacy-lib/node_modules/widget/package.json")
            .is_file(),
        "peer-divergent widget(react@17) must stay nested under legacy-lib"
    );
}

#[test]
fn flat_hoisted_aliases_bins_incremental_diff_and_layout_health() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let tool_sri = synthetic_sri(b"flat_bins/direct-tool@1");
    write_object(
        &store,
        &tool_sri,
        &[
            (
                "package.json",
                br#"{"name":"direct-tool","version":"1.0.0","bin":{"cli":"./bin.js"}}"#,
            ),
            ("bin.js", b"#!/usr/bin/env node\nconsole.log('direct');\n"),
        ],
    );
    let helper_sri = synthetic_sri(b"flat_bins/helper@1");
    write_object(
        &store,
        &helper_sri,
        &[
            (
                "package.json",
                br#"{"name":"helper","version":"1.0.0","bin":{"cli":"./shadow.js","helper-cli":"./helper.js"}}"#,
            ),
            ("shadow.js", b"#!/usr/bin/env node\nconsole.log('shadow');\n"),
            ("helper.js", b"#!/usr/bin/env node\nconsole.log('helper');\n"),
        ],
    );
    let aliased_sri = synthetic_sri(b"flat_bins/real-pkg@2");
    write_object(
        &store,
        &aliased_sri,
        &[("package.json", br#"{"name":"real-pkg","version":"2.0.0"}"#)],
    );

    let mut direct_tool = target("direct-tool", "1.0.0", &tool_sri, true);
    let helper = target("helper", "1.0.0", &helper_sri, false);
    Arc::make_mut(&mut direct_tool.target)
        .dependencies
        .push(LinkDependency::registry("helper", "1.0.0"));
    direct_tool
        .dependency_targets
        .insert("helper".to_string(), helper.instance_id);

    let mut aliased = target("real-pkg", "2.0.0", &aliased_sri, true);
    Arc::make_mut(&mut aliased.target).root_link_names = Some(vec!["my-alias".to_string()]);

    let r1 = link_packages_v2(
        &project,
        vec![direct_tool.clone(), helper.clone(), aliased.clone()],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();
    assert_eq!(r1.linked, 3);
    assert!(project.join("node_modules/my-alias/package.json").is_file());
    assert!(!project.join("node_modules/real-pkg").exists());
    assert_eq!(
        crate::LayoutPaths::for_project(&project).install_appears_healthy(),
        crate::InstallHealth::Healthy {
            layout: crate::LinkerLayout::Hoisted
        }
    );

    #[cfg(unix)]
    {
        let bin_dir = project.join("node_modules/.bin");
        let cli_ref = std::fs::read_link(bin_dir.join("cli")).map_or_else(
            |_| std::fs::read_to_string(bin_dir.join("cli")).unwrap(),
            |p| p.to_string_lossy().into_owned(),
        );
        assert!(
            cli_ref.contains("direct-tool/bin.js") && !cli_ref.contains(".lpm"),
            "direct dep bin must take precedence and point directly into ../<slot>/<bin>: {cli_ref}"
        );
        assert!(
            bin_dir.join("helper-cli").symlink_metadata().is_err(),
            "transitive dep bin must not be exposed in root node_modules/.bin"
        );
    }

    // Incremental re-link with identical targets skips all 3 entries.
    let r2 = link_packages_v2(
        &project,
        vec![direct_tool.clone(), helper.clone(), aliased],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();
    assert_eq!(r2.linked, 0);
    assert_eq!(r2.skipped, 3);
    assert!(
        crate::v2::hoisted_v2_id_path(&project).is_file(),
        "flat hoisted install must write O(1) .lpm/hoisted-v2.id sidecar"
    );

    // Removing `my-alias` prunes it cleanly while skipping the remaining 2.
    let r3 = link_packages_v2(
        &project,
        vec![direct_tool, helper],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();
    assert_eq!(r3.skipped, 2);
    assert!(!project.join("node_modules/my-alias").exists());
}

#[test]
fn restore_pristine_project_package_dir_preserves_declared_nested_and_drops_tampered_extras() {
    // Place the project under a directory named `.lpm` to verify detection uses
    // `.lpm-link-meta.json` rather than ancestor directory name matching.
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join(".lpm/workspace/project");
    let src_obj = tmp.path().join("store-obj");
    std::fs::create_dir_all(&src_obj).unwrap();
    std::fs::write(src_obj.join("index.js"), b"pristine").unwrap();

    let live_flat_pkg = project.join("node_modules/outer");
    let declared_nested = live_flat_pkg.join("node_modules/inner");
    let tampered_extra = live_flat_pkg.join("node_modules/evil-extra");
    std::fs::create_dir_all(&declared_nested).unwrap();
    std::fs::create_dir_all(&tampered_extra).unwrap();
    std::fs::write(live_flat_pkg.join("index.js"), b"tampered").unwrap();
    std::fs::write(declared_nested.join("index.js"), b"inner-ok").unwrap();
    std::fs::write(tampered_extra.join("index.js"), b"evil").unwrap();

    // Pristine source also ships a bundled dependency `node_modules/bundled-dep`.
    std::fs::create_dir_all(src_obj.join("node_modules/bundled-dep")).unwrap();
    std::fs::write(
        src_obj.join("node_modules/bundled-dep/index.js"),
        b"bundled-pristine",
    )
    .unwrap();

    // Plant a spoofed `.lpm/hoisted-v2.json` inside `outer/` claiming `evil-extra`
    // is declared; restore must ignore it and drop `evil-extra` while preserving
    // valid `inner` and pristine `bundled-dep`.
    std::fs::create_dir_all(live_flat_pkg.join(".lpm")).unwrap();
    std::fs::write(
        live_flat_pkg.join(".lpm/hoisted-v2.json"),
        serde_json::json!({
            "schema_version": 1,
            "generation_id": "spoof",
            "entries": [{
                "rel_path": "evil-extra",
                "name": "evil-extra",
                "version": "1.0.0",
                "source_sri": "sha512-evil",
                "fingerprint": "fp",
                "kind": "cas"
            }]
        })
        .to_string(),
    )
    .unwrap();

    crate::v2::HoistedV2Manifest {
        schema_version: crate::v2::flat_hoist::HOISTED_V2_SCHEMA_VERSION,
        generation_id: "gen-1".to_string(),
        entries: vec![
            crate::v2::HoistedV2Entry {
                rel_path: "outer".to_string(),
                name: "outer".to_string(),
                version: "1.0.0".to_string(),
                source_sri: "sha512-outer".to_string(),
                fingerprint: "fp1".to_string(),
                kind: "cas".to_string(),
                link_target: None,
                detached: true,
                patch_fingerprint: None,
                instance_id: None,
            },
            crate::v2::HoistedV2Entry {
                rel_path: "outer/node_modules/inner".to_string(),
                name: "inner".to_string(),
                version: "1.0.0".to_string(),
                source_sri: "sha512-inner".to_string(),
                fingerprint: "fp2".to_string(),
                kind: "cas".to_string(),
                link_target: None,
                detached: true,
                patch_fingerprint: None,
                instance_id: None,
            },
        ],
        bin_shims: Some(Vec::new()),
    }
    .write_atomic(&project)
    .unwrap();

    crate::v2::restore_pristine_project_package_dir(&project, &live_flat_pkg, &src_obj).unwrap();

    assert_eq!(
        std::fs::read_to_string(live_flat_pkg.join("index.js")).unwrap(),
        "pristine"
    );
    assert_eq!(
        std::fs::read_to_string(live_flat_pkg.join("node_modules/bundled-dep/index.js")).unwrap(),
        "bundled-pristine",
        "pristine bundled dependencies must be preserved alongside declared nested slots"
    );
    assert_eq!(
        std::fs::read_to_string(declared_nested.join("index.js")).unwrap(),
        "inner-ok",
        "flat hoisted restore must preserve declared nested node_modules children even when source has bundled deps"
    );
    assert!(
        !tampered_extra.exists(),
        "flat hoisted restore must drop undeclared tampered entries and ignore spoofed manifests inside node_modules"
    );

    // Replacing a declared `cas` nested slot with a symlink must fail closed
    // instead of silently succeeding or moving the symlink into the restored tree.
    let outside = tmp.path().join("outside-target");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), b"outside").unwrap();
    std::fs::remove_dir_all(&declared_nested).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(&outside, &declared_nested).unwrap();
    let err = crate::v2::restore_pristine_project_package_dir(&project, &live_flat_pkg, &src_obj)
        .expect_err("tampered symlink at a non-linked declared slot must fail closed");
    assert!(
        err.to_string().contains("invalid or tampered"),
        "expected invalid/tampered restore error, got: {err}"
    );
}

#[test]
fn hoisted_v2_manifest_rejects_traversal_and_unsafe_rel_paths() {
    for bad in [
        "",
        "..",
        ".",
        "../src",
        "../../outside-victim",
        "/etc/passwd",
        r"a\b",
        "C:/foo",
        "a/b",
        "@scope",
        "@/pkg",
        "@scope/pkg/extra",
        ".bin",
        ".lpm",
        "node_modules",
        "a/node_modules/..",
        "a/node_modules/.bin",
        "a/node_modules/.lpm",
        "a/node_modules/node_modules/b",
        "a/node_modules/",
    ] {
        assert!(
            !crate::is_valid_hoisted_rel_path(bad),
            "must reject unsafe rel_path {bad:?}"
        );
    }
    for good in [
        "lodash",
        "@scope/pkg",
        "a/node_modules/debug",
        "@scope/a/node_modules/@other/b",
        "a/node_modules/b/node_modules/c",
    ] {
        assert!(
            crate::is_valid_hoisted_rel_path(good),
            "must accept valid rel_path {good:?}"
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    let dot_lpm = tmp.path().join(".lpm");
    std::fs::create_dir_all(&dot_lpm).unwrap();
    std::fs::write(
        dot_lpm.join("hoisted-v2.json"),
        serde_json::json!({
            "schema_version": 1,
            "generation_id": "g1",
            "entries": [{
                "rel_path": "../../outside-victim",
                "name": "evil",
                "version": "1.0.0",
                "source_sri": "sha512-x",
                "fingerprint": "fp",
                "kind": "cas"
            }]
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        crate::v2::HoistedV2Manifest::read_from(tmp.path()).is_none(),
        "manifest with any unsafe rel_path must be rejected completely"
    );
}

#[cfg(unix)]
#[test]
fn flat_hoist_never_prunes_or_creates_through_symlinked_parent() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::from_lpm_root(&lpm_common::LpmRoot::from_dir(tmp.path().join("store")));
    let project = tmp.path().join("project");
    let outside = tmp.path().join("outside-victim");
    std::fs::create_dir_all(outside.join("node_modules/child")).unwrap();
    std::fs::write(outside.join("node_modules/child/keep.txt"), b"victim").unwrap();
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    std::os::unix::fs::symlink(&outside, project.join("node_modules/parent")).unwrap();

    // Seed a manifest claiming `parent/node_modules/child` was owned previously.
    crate::v2::HoistedV2Manifest {
        schema_version: 1,
        generation_id: "old".to_string(),
        entries: vec![
            crate::v2::HoistedV2Entry {
                rel_path: "parent".to_string(),
                name: "parent".to_string(),
                version: "1.0.0".to_string(),
                source_sri: "sha512-old".to_string(),
                fingerprint: "old".to_string(),
                kind: "cas".to_string(),
                link_target: None,
                detached: true,
                patch_fingerprint: None,
                instance_id: None,
            },
            crate::v2::HoistedV2Entry {
                rel_path: "parent/node_modules/child".to_string(),
                name: "child".to_string(),
                version: "1.0.0".to_string(),
                source_sri: "sha512-old2".to_string(),
                fingerprint: "old2".to_string(),
                kind: "cas".to_string(),
                link_target: None,
                detached: true,
                patch_fingerprint: None,
                instance_id: None,
            },
        ],
        bin_shims: Some(Vec::new()),
    }
    .write_atomic(&project)
    .unwrap();

    let sri_a = synthetic_sri(b"symlink-parent/a@1");
    write_object(
        &store,
        &sri_a,
        &[("package.json", br#"{"name":"other","version":"1.0.0"}"#)],
    );
    let other = target("other", "1.0.0", &sri_a, true);

    link_packages_v2(&project, vec![other], &store, LinkerMode::Hoisted, None).unwrap();

    assert_eq!(
        std::fs::read(outside.join("node_modules/child/keep.txt")).unwrap(),
        b"victim",
        "pruning through a symlinked parent must never touch target contents outside node_modules"
    );
}

#[test]
fn flat_hoist_protects_real_user_self_dir_and_nests_colliding_transitive() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::from_lpm_root(&lpm_common::LpmRoot::from_dir(tmp.path().join("store")));
    let project = tmp.path().join("project");
    let user_self = project.join("node_modules/my-app");
    std::fs::create_dir_all(&user_self).unwrap();
    std::fs::write(user_self.join("keep.txt"), b"user-data").unwrap();

    let sri_dep = synthetic_sri(b"self-protect/dep@1");
    let sri_trans = synthetic_sri(b"self-protect/my-app@1");
    write_object(
        &store,
        &sri_dep,
        &[(
            "package.json",
            br#"{"name":"dep","version":"1.0.0","dependencies":{"my-app":"1.0.0"}}"#,
        )],
    );
    write_object(
        &store,
        &sri_trans,
        &[("package.json", br#"{"name":"my-app","version":"1.0.0"}"#)],
    );

    let mut dep = target("dep", "1.0.0", &sri_dep, true);
    let trans = target("my-app", "1.0.0", &sri_trans, false);
    Arc::make_mut(&mut dep.target)
        .dependencies
        .push(LinkDependency::registry("my-app", "1.0.0"));
    dep.dependency_targets
        .insert("my-app".to_string(), trans.instance_id);

    link_packages_v2(
        &project,
        vec![dep, trans],
        &store,
        LinkerMode::Hoisted,
        Some("my-app"),
    )
    .unwrap();

    assert_eq!(
        std::fs::read(user_self.join("keep.txt")).unwrap(),
        b"user-data",
        "real user directory at node_modules/<self_name> must not be overwritten"
    );
    assert!(
        project
            .join("node_modules/dep/node_modules/my-app/package.json")
            .is_file(),
        "colliding transitive with project self name must nest under its consumer"
    );
}

#[test]
fn flat_hoist_planner_enforces_soundness_on_cycles_peers_and_reserved_workspace_slots() {
    // Unrepresentable mutually conflicting cycle (`a@1 -> b@1 -> a@2 -> b@2 -> a@1`)
    // cannot be soundly represented in any finite flat tree and must fail closed
    // recommending `--linker=linked` or `--linker=isolated`.
    let mut a1 = target("a", "1.0.0", "sha512-a1", true);
    let mut b1 = target("b", "1.0.0", "sha512-b1", true);
    let mut a2 = target("a", "2.0.0", "sha512-a2", false);
    let mut b2 = target("b", "2.0.0", "sha512-b2", false);

    a1.dependency_targets
        .insert("b".to_string(), b1.instance_id);
    b1.dependency_targets
        .insert("a".to_string(), a2.instance_id);
    a2.dependency_targets
        .insert("b".to_string(), b2.instance_id);
    b2.dependency_targets
        .insert("a".to_string(), a1.instance_id);

    let err = crate::v2::flat_hoist::plan_flat_hoist(&[
        Arc::new(a1),
        Arc::new(b1),
        Arc::new(a2),
        Arc::new(b2),
    ])
    .expect_err(
        "unrepresentable conflicting cycle must fail closed instead of returning an unsound layout",
    );
    let msg = err.to_string();
    assert!(
        msg.contains("--linker=linked") || msg.contains("--linker=isolated"),
        "cycle failure must recommend virtual-store linkers, got: {msg}"
    );

    // Soundly representable cycle (`x@1 -> y@1 -> x@2 -> y@1`) succeeds and
    // every edge resolves upward to its exact target instance.
    let mut x1 = target("x", "1.0.0", "sha512-x1", true);
    let mut y1 = target("y", "1.0.0", "sha512-y1", true);
    let mut x2 = target("x", "2.0.0", "sha512-x2", false);
    x1.dependency_targets
        .insert("y".to_string(), y1.instance_id);
    y1.dependency_targets
        .insert("x".to_string(), x2.instance_id);
    x2.dependency_targets
        .insert("y".to_string(), y1.instance_id);
    let representable =
        crate::v2::flat_hoist::plan_flat_hoist(&[Arc::new(x1), Arc::new(y1), Arc::new(x2)])
            .expect("representable cycle must succeed cleanly");
    assert!(
        representable
            .iter()
            .any(|p| p.rel_path == "y/node_modules/x"),
        "x@2 must nest under y@1: {representable:?}"
    );

    // Conflicting direct dependency and peer dependency on the same slot of one
    // consumer cannot be soundly represented in a flat tree and must fail closed.
    let p1 = target("shared", "1.0.0", "sha512-s1", false);
    let p2 = target("shared", "2.0.0", "sha512-s2", false);
    let mut conflicted = target("conflicted", "1.0.0", "sha512-conflicted", true);
    conflicted
        .dependency_targets
        .insert("shared".to_string(), p1.instance_id);
    conflicted
        .peer_targets
        .insert("shared".to_string(), p2.instance_id);
    let peer_err =
        crate::v2::flat_hoist::plan_flat_hoist(&[Arc::new(conflicted), Arc::new(p1), Arc::new(p2)])
            .expect_err("conflicting direct dep and peer on same slot must fail closed");
    assert!(
        peer_err.to_string().contains("--linker=linked"),
        "peer slot conflict error must recommend virtual-store linkers, got: {peer_err}"
    );

    // Reserved direct workspace link `foo` forces `bar -> foo@1` to nest under `bar`.
    let mut bar = target("bar", "1.0.0", "sha512-bar", true);
    let foo1 = target("foo", "1.0.0", "sha512-foo1", false);
    bar.dependency_targets
        .insert("foo".to_string(), foo1.instance_id);
    let reserved = HashSet::from(["foo".to_string()]);
    let ws_placements = crate::v2::flat_hoist::plan_flat_hoist_with_reserved(
        &[Arc::new(bar), Arc::new(foo1)],
        &reserved,
    )
    .unwrap();
    assert!(
        ws_placements
            .iter()
            .any(|p| p.rel_path == "bar/node_modules/foo"),
        "transitive dep colliding with reserved workspace link must nest under consumer: {ws_placements:?}"
    );
    assert!(
        !ws_placements.iter().any(|p| p.rel_path == "foo"),
        "reserved root slot must not be claimed by transitive dep"
    );
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
#[test]
fn flat_hoist_planner_handles_case_colliding_slot_names_on_case_insensitive_os() {
    let mut a = target("a", "1.0.0", "sha512-a", true);
    let mut b = target("b", "1.0.0", "sha512-b", true);
    let upper = target("JSONStream", "1.0.0", "sha512-u", false);
    let lower = target("jsonstream", "1.0.0", "sha512-l", false);
    a.dependency_targets
        .insert("JSONStream".to_string(), upper.instance_id);
    b.dependency_targets
        .insert("jsonstream".to_string(), lower.instance_id);

    let placements = crate::v2::flat_hoist::plan_flat_hoist(&[
        Arc::new(a),
        Arc::new(b),
        Arc::new(upper),
        Arc::new(lower),
    ])
    .unwrap();
    assert_eq!(
        placements
            .iter()
            .filter(|p| p.depth == 1 && p.rel_path.eq_ignore_ascii_case("jsonstream"))
            .count(),
        1,
        "at most one case-colliding package may occupy root on case-insensitive OS: {placements:?}"
    );
    assert_eq!(
        placements
            .iter()
            .filter(|p| p.depth == 2 && p.rel_path.to_ascii_lowercase().ends_with("/jsonstream"))
            .count(),
        1,
        "second case-colliding package must nest under its consumer: {placements:?}"
    );

    // Two distinct direct root dependencies colliding only by case must fail
    // closed instead of silently dropping one of them.
    let direct_upper = target("JSONStream", "1.0.0", "sha512-du", true);
    let direct_lower = target("jsonstream", "1.0.0", "sha512-dl", true);
    let direct_err =
        crate::v2::flat_hoist::plan_flat_hoist(&[Arc::new(direct_upper), Arc::new(direct_lower)])
            .expect_err("case-colliding direct root dependencies must return a conflict error");
    assert!(
        direct_err.to_string().contains("collide"),
        "expected case-collision error, got: {direct_err}"
    );
}

#[test]
fn flat_hoisted_preserves_bundled_dependencies_on_fresh_and_warm_installs() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    // `outer@1` ships a bundled `node_modules/foo` (`foo@3.0.0`) and depends on
    // `bar@1.0.0` which depends on `foo@1.0.0`. Root also depends on `bar@2.0.0`
    // and `foo@2.0.0`, forcing `bar@1.0.0` under `outer/node_modules/bar`.
    // Because `outer` bundles `foo@3.0.0`, `foo@1.0.0` must nest under
    // `outer/node_modules/bar/node_modules/foo` instead of colliding with or
    // overwriting `outer/node_modules/foo`.
    let outer_sri = synthetic_sri(b"bundled/outer@1");
    write_object(
        &store,
        &outer_sri,
        &[
            (
                "package.json",
                br#"{"name":"outer","version":"1.0.0","dependencies":{"bar":"1.0.0"},"bundleDependencies":["foo"]}"#,
            ),
            (
                "node_modules/foo/package.json",
                br#"{"name":"foo","version":"3.0.0"}"#,
            ),
            ("node_modules/foo/index.js", b"module.exports = '3.0.0';\n"),
        ],
    );
    let bar1_sri = synthetic_sri(b"bundled/bar@1");
    write_object(
        &store,
        &bar1_sri,
        &[(
            "package.json",
            br#"{"name":"bar","version":"1.0.0","dependencies":{"foo":"1.0.0"}}"#,
        )],
    );
    let bar2_sri = synthetic_sri(b"bundled/bar@2");
    write_object(
        &store,
        &bar2_sri,
        &[("package.json", br#"{"name":"bar","version":"2.0.0"}"#)],
    );
    let foo1_sri = synthetic_sri(b"bundled/foo@1");
    write_object(
        &store,
        &foo1_sri,
        &[
            ("package.json", br#"{"name":"foo","version":"1.0.0"}"#),
            ("index.js", b"module.exports = '1.0.0';\n"),
        ],
    );
    let foo2_sri = synthetic_sri(b"bundled/foo@2");
    write_object(
        &store,
        &foo2_sri,
        &[
            ("package.json", br#"{"name":"foo","version":"2.0.0"}"#),
            ("index.js", b"module.exports = '2.0.0';\n"),
        ],
    );

    let foo1 = target("foo", "1.0.0", &foo1_sri, false);
    let foo2 = target("foo", "2.0.0", &foo2_sri, true);
    let mut bar1 = target("bar", "1.0.0", &bar1_sri, false);
    Arc::make_mut(&mut bar1.target)
        .dependencies
        .push(LinkDependency::registry("foo", "1.0.0"));
    bar1.dependency_targets
        .insert("foo".to_string(), foo1.instance_id);
    let bar2 = target("bar", "2.0.0", &bar2_sri, true);
    let mut outer = target("outer", "1.0.0", &outer_sri, true);
    Arc::make_mut(&mut outer.target)
        .dependencies
        .push(LinkDependency::registry("bar", "1.0.0"));
    outer
        .dependency_targets
        .insert("bar".to_string(), bar1.instance_id);

    let targets = vec![outer, bar1, bar2, foo1, foo2];

    // Fresh install (no pre-existing node_modules).
    link_packages_v2(&project, targets.clone(), &store, LinkerMode::Hoisted, None).unwrap();
    assert_eq!(
        std::fs::read_to_string(project.join("node_modules/outer/node_modules/foo/index.js"))
            .unwrap(),
        "module.exports = '3.0.0';\n",
        "fresh flat install must preserve outer's bundled foo@3.0.0"
    );
    assert_eq!(
        std::fs::read_to_string(
            project.join("node_modules/outer/node_modules/bar/node_modules/foo/index.js")
        )
        .unwrap(),
        "module.exports = '1.0.0';\n",
        "bar@1.0.0's foo@1.0.0 must nest below outer's bundled foo@3.0.0"
    );

    // Warm relink over existing node_modules must also preserve bundled foo@3.0.0.
    link_packages_v2(&project, targets, &store, LinkerMode::Hoisted, None).unwrap();
    assert_eq!(
        std::fs::read_to_string(project.join("node_modules/outer/node_modules/foo/index.js"))
            .unwrap(),
        "module.exports = '3.0.0';\n",
        "warm flat relink must preserve outer's bundled foo@3.0.0"
    );
}

#[test]
fn flat_hoisted_replaces_undeclared_shipped_node_modules_for_declared_dependency() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));

    let leaf1_sri = synthetic_sri(b"undeclared-shipped/leaf@1");
    write_object(
        &store,
        &leaf1_sri,
        &[
            ("package.json", br#"{"name":"leaf","version":"1.0.0"}"#),
            ("index.js", b"module.exports = '1.0.0';\n"),
        ],
    );
    let leaf2_sri = synthetic_sri(b"undeclared-shipped/leaf@2");
    write_object(
        &store,
        &leaf2_sri,
        &[
            ("package.json", br#"{"name":"leaf","version":"2.0.0"}"#),
            ("index.js", b"module.exports = '2.0.0';\n"),
        ],
    );
    // `host` declares `"leaf": "1.0.0"` in dependencies while its tarball
    // ships an undeclared `node_modules/leaf` (`3.0.0`).
    let host_sri = synthetic_sri(b"undeclared-shipped/host@1");
    write_object(
        &store,
        &host_sri,
        &[
            (
                "package.json",
                br#"{"name":"host","version":"1.0.0","dependencies":{"leaf":"1.0.0"}}"#,
            ),
            (
                "node_modules/leaf/package.json",
                br#"{"name":"leaf","version":"3.0.0"}"#,
            ),
            ("node_modules/leaf/index.js", b"module.exports = '3.0.0';\n"),
        ],
    );

    // Case A: `leaf@1.0.0` would otherwise hoist to root (also a direct root dep).
    // `host` must nest `leaf@1.0.0` on top of its shipped `node_modules/leaf` so
    // the stale `3.0.0` copy never shadows root `leaf@1.0.0`.
    let project_hoisted = tmp.path().join("project-hoisted");
    std::fs::create_dir_all(&project_hoisted).unwrap();
    let leaf1_root = target("leaf", "1.0.0", &leaf1_sri, true);
    let mut host_a = target("host", "1.0.0", &host_sri, true);
    Arc::make_mut(&mut host_a.target)
        .dependencies
        .push(LinkDependency::registry("leaf", "1.0.0"));
    host_a
        .dependency_targets
        .insert("leaf".to_string(), leaf1_root.instance_id);
    link_packages_v2(
        &project_hoisted,
        vec![host_a, leaf1_root],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(
            project_hoisted.join("node_modules/host/node_modules/leaf/index.js")
        )
        .unwrap(),
        "module.exports = '1.0.0';\n",
        "declared leaf@1.0.0 must replace undeclared tarball-shipped leaf@3.0.0 even when root has leaf@1.0.0"
    );

    // Case B: root has `leaf@2.0.0`, forcing `host`'s `leaf@1.0.0` to nest.
    let project_nested = tmp.path().join("project-nested");
    std::fs::create_dir_all(&project_nested).unwrap();
    let leaf1 = target("leaf", "1.0.0", &leaf1_sri, false);
    let leaf2 = target("leaf", "2.0.0", &leaf2_sri, true);
    let mut host_b = target("host", "1.0.0", &host_sri, true);
    Arc::make_mut(&mut host_b.target)
        .dependencies
        .push(LinkDependency::registry("leaf", "1.0.0"));
    host_b
        .dependency_targets
        .insert("leaf".to_string(), leaf1.instance_id);
    link_packages_v2(
        &project_nested,
        vec![host_b, leaf1, leaf2],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(
            project_nested.join("node_modules/host/node_modules/leaf/index.js")
        )
        .unwrap(),
        "module.exports = '1.0.0';\n",
        "nested declared leaf@1.0.0 must replace undeclared tarball-shipped leaf@3.0.0"
    );
}

#[test]
fn restore_pristine_prefers_manifest_nested_slot_and_validates_linked_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("project");
    let src_obj = tmp.path().join("store-obj");
    let real_ws_target = project.join("packages/local-lib");
    let evil_target = tmp.path().join("evil-outside");
    std::fs::create_dir_all(&real_ws_target).unwrap();
    std::fs::create_dir_all(&evil_target).unwrap();
    std::fs::write(real_ws_target.join("index.js"), b"real-ws").unwrap();
    std::fs::write(evil_target.join("index.js"), b"evil").unwrap();

    // Pristine tarball ships `node_modules/foo` (`0.9.0`).
    std::fs::create_dir_all(src_obj.join("node_modules/foo")).unwrap();
    std::fs::write(src_obj.join("index.js"), b"pristine-outer").unwrap();
    std::fs::write(src_obj.join("node_modules/foo/index.js"), b"0.9.0").unwrap();

    // Live flat package has planned nested `foo` (`1.0.0`) and valid linked `good-link`.
    let live_pkg = project.join("node_modules/outer");
    std::fs::create_dir_all(live_pkg.join("node_modules/foo")).unwrap();
    std::fs::write(live_pkg.join("index.js"), b"tampered-outer").unwrap();
    std::fs::write(live_pkg.join("node_modules/foo/index.js"), b"1.0.0").unwrap();
    let expected_rel = "../../../packages/local-lib";
    let good_link = live_pkg.join("node_modules/good-link");
    lpm_common::symlink::create_dir_symlink_or_junction(
        std::path::Path::new(expected_rel),
        &good_link,
    )
    .unwrap();

    crate::v2::HoistedV2Manifest {
        schema_version: crate::v2::flat_hoist::HOISTED_V2_SCHEMA_VERSION,
        generation_id: "g1".to_string(),
        entries: vec![
            crate::v2::HoistedV2Entry {
                rel_path: "outer".to_string(),
                name: "outer".to_string(),
                version: "1.0.0".to_string(),
                source_sri: "sha512-outer".to_string(),
                fingerprint: "fp0".to_string(),
                kind: "cas".to_string(),
                link_target: None,
                detached: true,
                patch_fingerprint: None,
                instance_id: None,
            },
            crate::v2::HoistedV2Entry {
                rel_path: "outer/node_modules/foo".to_string(),
                name: "foo".to_string(),
                version: "1.0.0".to_string(),
                source_sri: "sha512-foo1".to_string(),
                fingerprint: "fp1".to_string(),
                kind: "cas".to_string(),
                link_target: None,
                detached: true,
                patch_fingerprint: None,
                instance_id: None,
            },
            crate::v2::HoistedV2Entry {
                rel_path: "outer/node_modules/good-link".to_string(),
                name: "good-link".to_string(),
                version: "1.0.0".to_string(),
                source_sri: String::new(),
                fingerprint: "fp2".to_string(),
                kind: "linked".to_string(),
                link_target: Some(expected_rel.to_string()),
                detached: false,
                patch_fingerprint: None,
                instance_id: None,
            },
        ],
        bin_shims: Some(Vec::new()),
    }
    .write_atomic(&project)
    .unwrap();

    crate::v2::restore_pristine_project_package_dir(&project, &live_pkg, &src_obj).unwrap();

    assert_eq!(
        std::fs::read_to_string(live_pkg.join("index.js")).unwrap(),
        "pristine-outer"
    );
    assert_eq!(
        std::fs::read_to_string(live_pkg.join("node_modules/foo/index.js")).unwrap(),
        "1.0.0",
        "manifest-declared nested foo@1.0.0 must win over tarball-shipped foo@0.9.0"
    );
    assert!(
        good_link.symlink_metadata().is_ok(),
        "linked nested symlink matching recorded link_target must be preserved"
    );

    // 1. Tampering `good-link` to point to `evil_target` must fail closed.
    lpm_common::symlink::remove_symlink_or_junction_entry(&good_link).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(&evil_target, &good_link).unwrap();
    let err = crate::v2::restore_pristine_project_package_dir(&project, &live_pkg, &src_obj)
        .expect_err("tampered linked nested symlink must fail closed");
    assert!(
        err.to_string().contains("invalid or tampered"),
        "expected tampered restore error, got: {err}"
    );

    // 2. On Unix, backslash is a literal filename character and must NOT match `/`.
    #[cfg(unix)]
    {
        assert!(
            !crate::v2::project_store::linked_target_paths_match(
                &live_pkg,
                "good-link",
                std::path::Path::new(r"../../../packages\local-lib"),
                "../../../packages/local-lib",
            ),
            "Unix link target comparison must treat backslash as a literal character"
        );
        assert!(
            lpm_common::link_targets_equivalent(
                &real_ws_target,
                &good_link,
                std::path::Path::new(expected_rel),
            ),
            "link_targets_equivalent must match resolved target against relative `..` path"
        );
    }

    // 3. Deleting a declared nested slot (`foo`) must fail closed rather than
    //    silently falling back to the pristine tarball's shipped `foo@0.9.0`.
    lpm_common::symlink::remove_symlink_or_junction_entry(&good_link).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(
        std::path::Path::new(expected_rel),
        &good_link,
    )
    .unwrap();
    std::fs::remove_dir_all(live_pkg.join("node_modules/foo")).unwrap();
    let missing_err =
        crate::v2::restore_pristine_project_package_dir(&project, &live_pkg, &src_obj)
            .expect_err("missing declared nested slot must fail closed");
    assert!(
        missing_err.to_string().contains("missing"),
        "expected missing declared slot error, got: {missing_err}"
    );
    assert!(
        !live_pkg.join("node_modules/foo").exists(),
        "failed restore must roll back rather than leaving shipped foo@0.9.0 behind"
    );
}

#[test]
fn flat_hoisted_pruning_nested_override_of_shipped_slot_restores_parent_shipped_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    // `host` ships `node_modules/leaf` (`3.0.0`) inside its tarball.
    let host_sri = synthetic_sri(b"prune-shipped/host@1");
    write_object(
        &store,
        &host_sri,
        &[
            ("package.json", br#"{"name":"host","version":"1.0.0"}"#),
            (
                "node_modules/leaf/package.json",
                br#"{"name":"leaf","version":"3.0.0"}"#,
            ),
            ("node_modules/leaf/index.js", b"module.exports = '3.0.0';\n"),
        ],
    );
    let leaf1_sri = synthetic_sri(b"prune-shipped/leaf@1");
    write_object(
        &store,
        &leaf1_sri,
        &[
            ("package.json", br#"{"name":"leaf","version":"1.0.0"}"#),
            ("index.js", b"module.exports = '1.0.0';\n"),
        ],
    );

    // Install 1: `host` declares `leaf@1.0.0`, replacing its shipped `leaf@3.0.0`.
    let leaf1 = target("leaf", "1.0.0", &leaf1_sri, false);
    let mut host_with_dep = target("host", "1.0.0", &host_sri, true);
    Arc::make_mut(&mut host_with_dep.target)
        .dependencies
        .push(LinkDependency::registry("leaf", "1.0.0"));
    host_with_dep
        .dependency_targets
        .insert("leaf".to_string(), leaf1.instance_id);
    link_packages_v2(
        &project,
        vec![host_with_dep, leaf1],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(project.join("node_modules/host/node_modules/leaf/index.js"))
            .unwrap(),
        "module.exports = '1.0.0';\n"
    );

    // Install 2 (warm incremental): `host` no longer has a planned nested `leaf`;
    // pruning `host/node_modules/leaf` must mark `host` dirty and restore its
    // tarball-shipped `leaf@3.0.0` so incremental state matches a fresh install.
    let host_without_dep = target("host", "1.0.0", &host_sri, true);
    link_packages_v2(
        &project,
        vec![host_without_dep],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(project.join("node_modules/host/node_modules/leaf/index.js"))
            .unwrap(),
        "module.exports = '3.0.0';\n",
        "pruning a nested override of a tarball-shipped slot must restore the parent's shipped copy"
    );
}

#[test]
fn flat_hoisted_defers_virtual_store_deletion_under_workspace_transaction_and_reports_healthy_layout()
 {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let ws_root = tmp.path().join("ws");
    let member = ws_root.join("packages/app");
    std::fs::create_dir_all(&member).unwrap();
    std::fs::write(
        ws_root.join("package.json"),
        r#"{"name":"ws-root","private":true,"version":"1.0.0","workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        member.join("package.json"),
        r#"{"name":"app","version":"1.0.0"}"#,
    )
    .unwrap();

    let sri_a = synthetic_sri(b"defer-prune/a@1");
    write_object(
        &store,
        &sri_a,
        &[("package.json", br#"{"name":"a","version":"1.0.0"}"#)],
    );

    // Part A: Unreferenced `node_modules/.lpm` (no sibling member symlinks):
    // `defer_store_pruning = true` must keep `.lpm` intact; `false` removes it.
    let standalone = tmp.path().join("standalone");
    let standalone_lpm = standalone.join("node_modules/.lpm");
    std::fs::create_dir_all(&standalone_lpm).unwrap();
    std::fs::write(standalone_lpm.join(".store-id"), b"s1\n").unwrap();
    let deferred_plan = link_v2_prepare(
        &standalone,
        vec![target("a", "1.0.0", &sri_a, true)],
        &store,
        LinkerMode::Hoisted,
    )
    .unwrap()
    .with_deferred_store_pruning(true);
    crate::v2::link_packages_v2_with_plan(&standalone, deferred_plan, &store, None).unwrap();
    assert!(
        standalone_lpm.is_dir(),
        "defer_store_pruning=true must preserve even an unreferenced node_modules/.lpm"
    );
    let immediate_plan = link_v2_prepare(
        &standalone,
        vec![target("a", "1.0.0", &sri_a, true)],
        &store,
        LinkerMode::Hoisted,
    )
    .unwrap()
    .with_deferred_store_pruning(false);
    crate::v2::link_packages_v2_with_plan(&standalone, immediate_plan, &store, None).unwrap();
    assert!(
        !standalone_lpm.exists(),
        "defer_store_pruning=false must remove an unreferenced node_modules/.lpm"
    );

    // Part B: Shared `<root>/node_modules/.lpm` referenced by linked `member`.
    let root_lpm = ws_root.join("node_modules/.lpm");
    std::fs::create_dir_all(root_lpm.join("a@1/node_modules/a")).unwrap();
    std::fs::write(
        root_lpm.join(".manifest.json"),
        r#"{"schema_version":1,"layout":"project-local-virtual-store","linker_mode":"linked","strict_hoist":false,"root_entries":[],"store_keys":[]}"#,
    )
    .unwrap();
    std::fs::create_dir_all(member.join("node_modules")).unwrap();
    lpm_common::symlink::create_dir_symlink_or_junction(
        std::path::Path::new("../../../node_modules/.lpm/a@1/node_modules/a"),
        &member.join("node_modules/a"),
    )
    .unwrap();

    // Link root as flat hoisted with `defer_store_pruning = true` (active workspace transaction).
    let plan = link_v2_prepare(
        &ws_root,
        vec![target("a", "1.0.0", &sri_a, true)],
        &store,
        LinkerMode::Hoisted,
    )
    .unwrap()
    .with_deferred_store_pruning(true);
    crate::v2::link_packages_v2_with_plan(&ws_root, plan, &store, None).unwrap();

    assert!(
        root_lpm.is_dir(),
        "defer_store_pruning must keep root node_modules/.lpm intact until workspace commit"
    );
    // Layout health (used by `lpm doctor`) must report healthy Hoisted, not Mixed,
    // when root `.lpm` is intentionally kept for linked sibling workspace members.
    assert_eq!(
        crate::LayoutPaths::for_project(&ws_root).install_appears_healthy(),
        crate::InstallHealth::Healthy {
            layout: crate::LinkerLayout::Hoisted
        },
        "hoisted root keeping shared .lpm for linked workspace members must not report Mixed"
    );
}

#[test]
fn flat_hoisted_generation_id_invalidates_when_node_modules_is_removed_or_emptied() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri_a = synthetic_sri(b"gen-id-rm/a@1");
    write_object(
        &store,
        &sri_a,
        &[("package.json", br#"{"name":"a","version":"1.0.0"}"#)],
    );
    link_packages_v2(
        &project,
        vec![target("a", "1.0.0", &sri_a, true)],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();
    assert!(
        crate::v2::hoisted_v2_nm_id_path(&project).is_file(),
        "flat hoisted install must bind generation ID inside node_modules/.lpm-hoisted-id"
    );
    assert!(crate::v2::read_hoisted_v2_generation_id(&project).is_some());

    std::fs::remove_dir_all(project.join("node_modules")).unwrap();
    assert!(
        crate::v2::read_hoisted_v2_generation_id(&project).is_none(),
        "deleting node_modules must invalidate flat generation ID"
    );
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    assert!(
        crate::v2::read_hoisted_v2_generation_id(&project).is_none(),
        "empty recreated node_modules without .lpm-hoisted-id must invalidate flat generation ID"
    );
}

#[test]
fn flat_hoisted_generation_id_returns_none_for_orphaned_id_sidecar_without_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri_a = synthetic_sri(b"gen-id-orphan/a@1");
    write_object(
        &store,
        &sri_a,
        &[("package.json", br#"{"name":"a","version":"1.0.0"}"#)],
    );
    link_packages_v2(
        &project,
        vec![target("a", "1.0.0", &sri_a, true)],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();
    std::fs::remove_file(crate::v2::hoisted_v2_manifest_path(&project)).unwrap();
    assert!(
        crate::v2::read_hoisted_v2_generation_id(&project).is_none(),
        "orphaned ID sidecars without .lpm/hoisted-v2.json must return None"
    );
}

#[test]
fn flat_hoisted_relink_sweeps_abandoned_nested_stage_directories() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let sri_a = synthetic_sri(b"nested-stage/a@1");
    let sri_b1 = synthetic_sri(b"nested-stage/b@1");
    let sri_b2 = synthetic_sri(b"nested-stage/b@2");
    write_object(
        &store,
        &sri_a,
        &[(
            "package.json",
            br#"{"name":"a","version":"1.0.0","dependencies":{"b":"1.0.0"}}"#,
        )],
    );
    write_object(
        &store,
        &sri_b1,
        &[("package.json", br#"{"name":"b","version":"1.0.0"}"#)],
    );
    write_object(
        &store,
        &sri_b2,
        &[("package.json", br#"{"name":"b","version":"2.0.0"}"#)],
    );

    let b1 = target("b", "1.0.0", &sri_b1, false);
    let b2 = target("b", "2.0.0", &sri_b2, true);
    let mut a = target("a", "1.0.0", &sri_a, true);
    Arc::make_mut(&mut a.target)
        .dependencies
        .push(LinkDependency::registry("b", "1.0.0"));
    a.dependency_targets.insert("b".to_string(), b1.instance_id);
    let targets = vec![a, b1, b2];

    link_packages_v2(&project, targets.clone(), &store, LinkerMode::Hoisted, None).unwrap();
    // Force a nested relink by removing `.lpm/hoisted-v2.json` and planting an
    // abandoned nested `.lpm-flat-stage-*` directory inside `node_modules/a/node_modules/`.
    std::fs::remove_file(crate::v2::hoisted_v2_manifest_path(&project)).unwrap();
    let nested_stage = project.join("node_modules/a/node_modules/.lpm-flat-stage-99999-1");
    std::fs::create_dir_all(&nested_stage).unwrap();
    std::fs::write(nested_stage.join("leftover.js"), b"stale").unwrap();

    link_packages_v2(&project, targets, &store, LinkerMode::Hoisted, None).unwrap();
    assert!(
        !nested_stage.exists(),
        "nested abandoned .lpm-flat-stage-* directory must be swept on relink"
    );
}

#[cfg(unix)]
#[test]
fn flat_hoisted_install_and_restore_round_trips_unix_linked_target_with_literal_backslash() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    let weird_target = project.join(r"packages/we\ird");
    std::fs::create_dir_all(&weird_target).unwrap();
    std::fs::write(
        weird_target.join("package.json"),
        br#"{"name":"weird-lib","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        weird_target.join("index.js"),
        b"module.exports = 'weird';\n",
    )
    .unwrap();

    // `outer` depends on `weird-lib` (LinkedDirectory at `packages/we\ird`),
    // while root has a different `weird-lib@2.0.0` so the linked copy nests
    // at `outer/node_modules/weird-lib`.
    let outer_sri = synthetic_sri(b"backslash-roundtrip/outer@1");
    write_object(
        &store,
        &outer_sri,
        &[
            (
                "package.json",
                br#"{"name":"outer","version":"1.0.0","dependencies":{"weird-lib":"1.0.0"}}"#,
            ),
            ("index.js", b"pristine-outer\n"),
        ],
    );
    let root_weird_sri = synthetic_sri(b"backslash-roundtrip/weird-lib@2");
    write_object(
        &store,
        &root_weird_sri,
        &[("package.json", br#"{"name":"weird-lib","version":"2.0.0"}"#)],
    );

    let root_weird = target("weird-lib", "2.0.0", &root_weird_sri, true);
    let mut nested_weird = target("weird-lib", "1.0.0", "", false);
    nested_weird.instance_id =
        lpm_common::PackageInstanceId::derive("weird-lib", "1.0.0", "link:weird", "local");
    {
        let inner = Arc::make_mut(&mut nested_weird.target);
        inner.materialization = Materialization::LinkedDirectory;
        inner.store_path = weird_target;
    }
    let mut outer = target("outer", "1.0.0", &outer_sri, true);
    Arc::make_mut(&mut outer.target)
        .dependencies
        .push(LinkDependency::registry("weird-lib", "1.0.0"));
    outer
        .dependency_targets
        .insert("weird-lib".to_string(), nested_weird.instance_id);

    link_packages_v2(
        &project,
        vec![outer, root_weird, nested_weird],
        &store,
        LinkerMode::Hoisted,
        None,
    )
    .unwrap();

    let live_outer = project.join("node_modules/outer");
    let nested_link = live_outer.join("node_modules/weird-lib");
    assert_eq!(
        std::fs::read_link(&nested_link).unwrap(),
        std::path::Path::new(r"../../../packages/we\ird")
    );

    // Tamper `outer/index.js` and restore pristine; restore must succeed and
    // preserve the nested `"linked"` symlink containing the literal backslash.
    std::fs::write(live_outer.join("index.js"), b"tampered\n").unwrap();
    let source_obj = store.paths().object_dir(&outer_sri).unwrap();
    crate::v2::restore_pristine_project_package_dir(&project, &live_outer, &source_obj)
        .expect("restore must round-trip Unix linked target containing literal backslash");
    assert_eq!(
        std::fs::read_to_string(live_outer.join("index.js")).unwrap(),
        "pristine-outer\n"
    );
    assert_eq!(
        std::fs::read_link(&nested_link).unwrap(),
        std::path::Path::new(r"../../../packages/we\ird")
    );
}

#[test]
fn package_import_method_copy_produces_independent_owner_writable_files_and_detaches_on_tighten() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"))
        .with_package_import_method(lpm_common::PackageImportMethod::Auto);
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'ok';\n"),
    ]);
    let (obj_dir, pkg_sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    let target_auto = target("pkg", "1.0.0", &pkg_sri, true);

    // 1. Initial install under `Auto` (hardlinks read-only files on Linux).
    let plan_auto = link_v2_prepare(&project, vec![target_auto], &store, LinkerMode::Linked)
        .unwrap()
        .with_package_import_method(lpm_common::PackageImportMethod::Auto);
    link_packages_v2_with_plan(&project, plan_auto, &store, None).unwrap();

    let live_index = project.join("node_modules/pkg/index.js");
    #[cfg(unix)]
    let store_index = obj_dir.join("index.js");
    #[cfg(not(unix))]
    let _ = &obj_dir;
    assert_eq!(
        std::fs::read_to_string(&live_index).unwrap(),
        "module.exports = 'ok';\n"
    );
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let store_meta = std::fs::metadata(&store_index).unwrap();
        let live_meta = std::fs::metadata(&live_index).unwrap();
        assert_eq!(
            (store_meta.dev(), store_meta.ino()),
            (live_meta.dev(), live_meta.ino()),
            "initial Auto install on Linux must hardlink the store inode"
        );
        assert!(live_meta.nlink() >= 2);
        assert_eq!(live_meta.permissions().mode() & 0o222, 0);
    }

    // 2. Tighten `Auto` -> `Copy` on the same project and verify detachment into
    // independent owner-writable files with a fresh inode.
    let target_copy = target("pkg", "1.0.0", &pkg_sri, true);
    let plan_copy = link_v2_prepare(&project, vec![target_copy], &store, LinkerMode::Linked)
        .unwrap()
        .with_package_import_method(lpm_common::PackageImportMethod::Copy)
        .with_import_method_tightened(true);
    link_packages_v2_with_plan(&project, plan_copy, &store, None).unwrap();

    assert_eq!(
        std::fs::read_to_string(&live_index).unwrap(),
        "module.exports = 'ok';\n"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let store_meta = std::fs::metadata(&store_index).unwrap();
        let live_meta = std::fs::metadata(&live_index).unwrap();
        assert_eq!(
            live_meta.nlink(),
            1,
            "Copy mode must detach hardlinks into independent files"
        );
        assert_ne!(
            (store_meta.dev(), store_meta.ino()),
            (live_meta.dev(), live_meta.ino()),
            "Copy mode must produce a distinct inode from the store object"
        );
        assert_ne!(
            live_meta.permissions().mode() & 0o200,
            0,
            "Copy mode must produce owner-writable files"
        );
    }
}

#[test]
fn cached_optional_peer_names_and_has_bin_preserve_hidden_fallback_and_bin_shims() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let build_tgz = |entries: &[(&str, &[u8])]| -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::fast());
            let mut tar = tar::Builder::new(gz);
            for (rel, content) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, format!("package/{rel}"), *content)
                    .unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap();
        }
        tar_bytes
    };

    let host_tgz = build_tgz(&[
        (
            "package.json",
            br#"{
                "name": "@acme/host",
                "version": "1.0.0",
                "dependencies": { "@acme/sibling": "1.0.0" },
                "peerDependencies": { "opt-peer": "^1.0.0" },
                "peerDependenciesMeta": { "opt-peer": { "optional": true } }
            }"#,
        ),
        ("index.js", b"module.exports = 'host';\n"),
    ]);
    let sibling_tgz = build_tgz(&[
        (
            "package.json",
            br#"{"name":"@acme/sibling","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'sibling';\n"),
    ]);
    let opt_peer_tgz = build_tgz(&[
        (
            "package.json",
            br#"{"name":"opt-peer","version":"2.0.0","bin":{"opt-cli":"./cli.js"}}"#,
        ),
        ("cli.js", b"#!/usr/bin/env node\n"),
    ]);

    let (_, host_sri, _) = store.extract_object_from_bytes(&host_tgz, None).unwrap();
    let (_, sibling_sri, _) = store.extract_object_from_bytes(&sibling_tgz, None).unwrap();
    let (_, opt_sri, _) = store
        .extract_object_from_bytes(&opt_peer_tgz, None)
        .unwrap();

    let host_reused = store.reusable_object(&host_sri).unwrap().unwrap();
    let sibling_reused = store.reusable_object(&sibling_sri).unwrap().unwrap();
    let opt_reused = store.reusable_object(&opt_sri).unwrap().unwrap();

    let mut host_target = target("@acme/host", "1.0.0", &host_sri, true);
    host_target.verified_object_integrity = Some(host_reused.object_integrity);
    host_target.warm_object_hints = Some(crate::v2::WarmObjectHints {
        readonly_files: host_reused.readonly_files,
        clean_package_root: host_reused.clean_package_root,
        no_optional_peers: host_reused.no_optional_peers,
        no_lifecycle_scripts: host_reused.no_lifecycle_scripts,
        source_dir: Some(host_reused.path),
        published_record_identity: host_reused.published_record_identity,
        expected_file_count: host_reused.expected_file_count,
        expected_total_bytes: host_reused.expected_total_bytes,
    });
    let mut sibling_target = target("@acme/sibling", "1.0.0", &sibling_sri, false);
    sibling_target.verified_object_integrity = Some(sibling_reused.object_integrity);
    let mut opt_target = target("opt-peer", "2.0.0", &opt_sri, true);
    opt_target.verified_object_integrity = Some(opt_reused.object_integrity);
    Arc::make_mut(&mut host_target.target)
        .dependencies
        .push(LinkDependency::registry("@acme/sibling", "1.0.0"));
    host_target
        .dependency_targets
        .insert("@acme/sibling".to_string(), sibling_target.instance_id);

    let plan = crate::v2::link_v2_prepare_with_authoritative_peer_context(
        &project,
        vec![host_target, sibling_target, opt_target],
        &store,
        LinkerMode::Linked,
    )
    .unwrap();
    let result = link_packages_v2_with_plan(&project, plan, &store, None).unwrap();
    assert_eq!(result.bin_linked, 1, "only opt-peer declares a bin shim");
    assert!(
        !project
            .join("node_modules/.lpm/node_modules/opt-peer")
            .exists(),
        "unresolved optional peer must be excluded from hidden fallback via cached optional_peer_names"
    );
    assert!(
        project
            .join("node_modules/.lpm/node_modules/@acme/sibling")
            .exists(),
        "sibling scoped dependency must be linked cleanly in hidden fallback"
    );
    let host_mat = result
        .materialized
        .iter()
        .find(|m| m.name == "@acme/host")
        .unwrap();
    let host_nm = host_mat.destination.parent().unwrap().parent().unwrap();
    assert!(
        host_nm.join("@acme/sibling/package.json").exists(),
        "sibling scoped dep inside @acme/host node_modules must resolve cleanly"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_warm_hardlink_fails_closed_when_package_json_is_made_writable() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let tmp = tempfile::tempdir().unwrap();
    if lpm_store::v2::linux_dir_supports_reflink(tmp.path()) {
        return;
    }

    let store = V2Store::at(tmp.path().join("store")).with_readonly_hardlink_objects(true);
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let mut tar_bytes = Vec::new();
    {
        let gz = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        for (rel, content) in [
            (
                "package/package.json",
                br#"{"name":"tamper-ro","version":"1.0.0"}"#.as_slice(),
            ),
            ("package/index.js", b"module.exports = 'safe';\n".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, rel, content).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
    }
    let (obj_dir, sri, _) = store.extract_object_from_bytes(&tar_bytes, None).unwrap();
    std::fs::set_permissions(
        obj_dir.join("package.json"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let reused = store.reusable_object(&sri).unwrap().unwrap();
    assert!(!reused.object_integrity.source_known_readonly());

    let mut t = target("tamper-ro", "1.0.0", &sri, true);
    t.verified_object_integrity = Some(reused.object_integrity);
    t.warm_object_hints = Some(crate::v2::WarmObjectHints {
        readonly_files: reused.readonly_files,
        clean_package_root: reused.clean_package_root,
        no_optional_peers: reused.no_optional_peers,
        no_lifecycle_scripts: reused.no_lifecycle_scripts,
        source_dir: Some(reused.path),
        published_record_identity: reused.published_record_identity,
        expected_file_count: reused.expected_file_count,
        expected_total_bytes: reused.expected_total_bytes,
    });

    let result = link_packages_v2(&project, vec![t], &store, LinkerMode::Isolated, None).unwrap();
    let store_meta = std::fs::metadata(obj_dir.join("index.js")).unwrap();
    let live_meta = std::fs::metadata(result.materialized[0].destination.join("index.js")).unwrap();
    assert_ne!(
        (store_meta.dev(), store_meta.ino()),
        (live_meta.dev(), live_meta.ino()),
        "writable package.json must fail closed and copy instead of hardlinking store inodes"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_warm_hardlink_copies_writable_nested_file_even_without_anchor_drift() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let tmp = tempfile::tempdir().unwrap();
    if lpm_store::v2::linux_dir_supports_reflink(tmp.path()) {
        return;
    }

    let store = V2Store::at(tmp.path().join("store")).with_readonly_hardlink_objects(true);
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let mut tar_bytes = Vec::new();
    {
        let gz = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        for (rel, content) in [
            (
                "package/package.json",
                br#"{"name":"nested-chmod","version":"1.0.0"}"#.as_slice(),
            ),
            (
                "package/lib/index.js",
                b"module.exports = 'original-store';\n".as_slice(),
            ),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, rel, content).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
    }
    let (obj_dir, sri, _) = store.extract_object_from_bytes(&tar_bytes, None).unwrap();

    // Mutate only a nested file's permissions to writable without touching
    // `package.json` or the object root directory anchors.
    let store_nested = obj_dir.join("lib/index.js");
    std::fs::set_permissions(&store_nested, std::fs::Permissions::from_mode(0o644)).unwrap();

    let reused = store.reusable_object(&sri).unwrap().unwrap();
    assert!(
        !reused.object_integrity.source_known_readonly(),
        "no-drift warm reuse must not claim source_known_readonly"
    );

    let mut t = target("nested-chmod", "1.0.0", &sri, true);
    t.verified_object_integrity = Some(reused.object_integrity);
    t.warm_object_hints = Some(crate::v2::WarmObjectHints {
        readonly_files: reused.readonly_files,
        clean_package_root: reused.clean_package_root,
        no_optional_peers: reused.no_optional_peers,
        no_lifecycle_scripts: reused.no_lifecycle_scripts,
        source_dir: Some(reused.path),
        published_record_identity: reused.published_record_identity,
        expected_file_count: reused.expected_file_count,
        expected_total_bytes: reused.expected_total_bytes,
    });

    let result = link_packages_v2(&project, vec![t], &store, LinkerMode::Isolated, None).unwrap();
    let live_nested = result.materialized[0].destination.join("lib/index.js");
    let store_meta = std::fs::metadata(&store_nested).unwrap();
    let live_meta = std::fs::metadata(&live_nested).unwrap();
    assert_ne!(
        (store_meta.dev(), store_meta.ino()),
        (live_meta.dev(), live_meta.ino()),
        "writable nested file must be copied privately instead of hardlinked into project"
    );

    // Editing the linked project file must leave the shared store file untouched.
    std::fs::write(&live_nested, b"module.exports = 'mutated-in-project';\n").unwrap();
    assert_eq!(
        std::fs::read(&store_nested).unwrap(),
        b"module.exports = 'original-store';\n",
        "editing a privately copied nested file must not mutate the shared store object"
    );
}

#[test]
fn refresh_links_after_package_mutation_ignores_cached_has_bin_and_optional_peer_hints() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let build_tgz = |entries: &[(&str, &[u8])]| -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::fast());
            let mut tar = tar::Builder::new(gz);
            for (rel, content) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, format!("package/{rel}"), *content)
                    .unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap();
        }
        tar_bytes
    };

    let tool_tgz = build_tgz(&[
        (
            "package.json",
            br#"{"name":"mutable-tool","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'tool';\n"),
    ]);
    let peer_tgz = build_tgz(&[
        ("package.json", br#"{"name":"late-peer","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'peer';\n"),
    ]);
    let (_, tool_sri, _) = store.extract_object_from_bytes(&tool_tgz, None).unwrap();
    let (_, peer_sri, _) = store.extract_object_from_bytes(&peer_tgz, None).unwrap();

    let tool_reused = store.reusable_object(&tool_sri).unwrap().unwrap();
    assert_eq!(tool_reused.object_integrity.has_bin(), Some(false));
    assert!(tool_reused.no_optional_peers);
    let peer_reused = store.reusable_object(&peer_sri).unwrap().unwrap();

    let mut tool_target = target("mutable-tool", "1.0.0", &tool_sri, true);
    tool_target.verified_object_integrity = Some(tool_reused.object_integrity);
    tool_target.warm_object_hints = Some(crate::v2::WarmObjectHints {
        readonly_files: tool_reused.readonly_files,
        clean_package_root: tool_reused.clean_package_root,
        no_optional_peers: tool_reused.no_optional_peers,
        no_lifecycle_scripts: tool_reused.no_lifecycle_scripts,
        source_dir: Some(tool_reused.path),
        published_record_identity: tool_reused.published_record_identity,
        expected_file_count: tool_reused.expected_file_count,
        expected_total_bytes: tool_reused.expected_total_bytes,
    });
    let mut peer_target = target("late-peer", "1.0.0", &peer_sri, false);
    peer_target.verified_object_integrity = Some(peer_reused.object_integrity);

    let plan = crate::v2::link_v2_prepare_with_authoritative_peer_context(
        &project,
        vec![tool_target, peer_target],
        &store,
        LinkerMode::Linked,
    )
    .unwrap();
    let mut materialized = Vec::new();
    for target in &plan.augmented_targets {
        let (mat, _) = crate::v2::link_v2_one(&plan, target, &store).unwrap();
        materialized.push(mat);
    }
    let finalize = crate::v2::link_v2_finalize(&project, &plan, &store, None).unwrap();
    assert_eq!(finalize.bin_count, 0);
    assert!(
        project
            .join("node_modules/.lpm/node_modules/late-peer")
            .exists(),
        "initially late-peer is visible in hidden fallback"
    );

    let tool_dir = materialized
        .iter()
        .find(|m| m.name == "mutable-tool")
        .unwrap()
        .destination
        .clone();
    // Simulate a patch or lifecycle script adding both a bin entry and an
    // optional peer declaration after initial materialization.
    let pkg_json = tool_dir.join("package.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if std::fs::symlink_metadata(&pkg_json)
            .unwrap()
            .permissions()
            .mode()
            & 0o200
            == 0
        {
            let _ = std::fs::remove_file(&pkg_json);
        }
    }
    std::fs::write(
        &pkg_json,
        br#"{
            "name": "mutable-tool",
            "version": "1.0.0",
            "bin": { "post-cli": "./cli.js" },
            "peerDependencies": { "late-peer": "^1.0.0" },
            "peerDependenciesMeta": { "late-peer": { "optional": true } }
        }"#,
    )
    .unwrap();
    std::fs::write(tool_dir.join("cli.js"), b"#!/usr/bin/env node\n").unwrap();

    let refreshed_bins =
        crate::v2::refresh_links_after_package_mutation(&project, &plan, &store).unwrap();
    assert_eq!(
        refreshed_bins, 1,
        "refresh_links_after_package_mutation must re-read package.json and emit the new bin shim"
    );
    #[cfg(unix)]
    assert!(
        project
            .join("node_modules/.bin/post-cli")
            .symlink_metadata()
            .is_ok(),
        "post-cli shim must exist after refresh"
    );
    assert!(
        !project
            .join("node_modules/.lpm/node_modules/late-peer")
            .exists(),
        "refresh_links_after_package_mutation must re-read package.json and drop newly declared optional peer from hidden fallback"
    );

    // Also verify refresh_links_after_mutated_packages ignores stale has_bin=Some(false).
    std::fs::write(
        &pkg_json,
        br#"{
            "name": "mutable-tool",
            "version": "1.0.0",
            "bin": { "post-cli": "./cli.js", "post-cli-2": "./cli.js" }
        }"#,
    )
    .unwrap();
    let mutated: std::collections::HashSet<&Path> = [tool_dir.as_path()].into_iter().collect();
    let partial_bins =
        crate::v2::refresh_links_after_mutated_packages(&project, &plan, &store, &mutated).unwrap();
    assert_eq!(
        partial_bins,
        Some(2),
        "refresh_links_after_mutated_packages must re-read mutated package.json and emit both bin shims"
    );
}

#[test]
fn package_with_postinstall_adding_bin_retains_shim_across_subsequent_warm_install() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let build_tgz = |entries: &[(&str, &[u8])]| -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::fast());
            let mut tar = tar::Builder::new(gz);
            for (rel, content) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, format!("package/{rel}"), *content)
                    .unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap();
        }
        tar_bytes
    };

    let tool_tgz = build_tgz(&[
        (
            "package.json",
            br#"{"name":"postinstall-tool","version":"1.0.0","scripts":{"postinstall":"node gen.js"}}"#,
        ),
        ("index.js", b"module.exports = 'tool';\n"),
    ]);
    let (_, tool_sri, _) = store.extract_object_from_bytes(&tool_tgz, None).unwrap();

    let make_target = || {
        let reused = store.reusable_object(&tool_sri).unwrap().unwrap();
        assert!(
            !reused.no_lifecycle_scripts,
            "package with postinstall must not claim no_lifecycle_scripts"
        );
        assert_eq!(reused.object_integrity.has_bin(), Some(false));
        let mut t = target("postinstall-tool", "1.0.0", &tool_sri, true);
        t.verified_object_integrity = Some(reused.object_integrity);
        t.warm_object_hints = Some(crate::v2::WarmObjectHints {
            readonly_files: reused.readonly_files,
            clean_package_root: reused.clean_package_root,
            no_optional_peers: reused.no_optional_peers,
            no_lifecycle_scripts: reused.no_lifecycle_scripts,
            source_dir: Some(reused.path),
            published_record_identity: reused.published_record_identity,
            expected_file_count: reused.expected_file_count,
            expected_total_bytes: reused.expected_total_bytes,
        });
        t
    };

    // First install: no bin shim yet.
    let plan1 = crate::v2::link_v2_prepare_with_authoritative_peer_context(
        &project,
        vec![make_target()],
        &store,
        LinkerMode::Linked,
    )
    .unwrap();
    let (mat1, _) = crate::v2::link_v2_one(&plan1, &plan1.augmented_targets[0], &store).unwrap();
    let fin1 = crate::v2::link_v2_finalize(&project, &plan1, &store, None).unwrap();
    assert_eq!(fin1.bin_count, 0);

    // Simulate postinstall mutating package.json to declare a new bin entry.
    let pkg_json = mat1.destination.join("package.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if std::fs::symlink_metadata(&pkg_json)
            .unwrap()
            .permissions()
            .mode()
            & 0o200
            == 0
        {
            let _ = std::fs::remove_file(&pkg_json);
        }
    }
    std::fs::write(
        &pkg_json,
        br#"{
            "name": "postinstall-tool",
            "version": "1.0.0",
            "scripts": { "postinstall": "node gen.js" },
            "bin": { "gen-cli": "./cli.js" }
        }"#,
    )
    .unwrap();
    std::fs::write(mat1.destination.join("cli.js"), b"#!/usr/bin/env node\n").unwrap();

    let mutated: std::collections::HashSet<&Path> =
        [mat1.destination.as_path()].into_iter().collect();
    let refreshed =
        crate::v2::refresh_links_after_mutated_packages(&project, &plan1, &store, &mutated)
            .unwrap();
    assert_eq!(refreshed, Some(1));

    // Subsequent warm install: reusing the link entry must still read the
    // mutated package.json because the package has lifecycle scripts.
    let mut plan2 = crate::v2::link_v2_prepare_with_authoritative_peer_context(
        &project,
        vec![make_target()],
        &store,
        LinkerMode::Linked,
    )
    .unwrap();
    plan2.trust_existing_local_store = true;
    let _ = crate::v2::link_v2_one(&plan2, &plan2.augmented_targets[0], &store).unwrap();
    let fin2 = crate::v2::link_v2_finalize(&project, &plan2, &store, None).unwrap();
    assert_eq!(
        fin2.bin_count, 1,
        "warm install must retain bin shim added by postinstall instead of trusting cached has_bin=false"
    );
    #[cfg(unix)]
    assert!(
        project
            .join("node_modules/.bin/gen-cli")
            .symlink_metadata()
            .is_ok(),
        "gen-cli shim must survive the subsequent warm install"
    );
}

#[test]
fn refresh_links_after_mutated_packages_updates_hidden_fallback_optional_peer_links() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let build_tgz = |entries: &[(&str, &[u8])]| -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_bytes, flate2::Compression::fast());
            let mut tar = tar::Builder::new(gz);
            for (rel, content) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, format!("package/{rel}"), *content)
                    .unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap();
        }
        tar_bytes
    };

    let host_tgz = build_tgz(&[
        (
            "package.json",
            br#"{"name":"host-pkg","version":"1.0.0","scripts":{"postinstall":"node setup.js"}}"#,
        ),
        ("index.js", b"module.exports = 'host';\n"),
    ]);
    let peer_tgz = build_tgz(&[
        (
            "package.json",
            br#"{"name":"late-opt-peer","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'peer';\n"),
    ]);
    let (_, host_sri, _) = store.extract_object_from_bytes(&host_tgz, None).unwrap();
    let (_, peer_sri, _) = store.extract_object_from_bytes(&peer_tgz, None).unwrap();

    let host_reused = store.reusable_object(&host_sri).unwrap().unwrap();
    let peer_reused = store.reusable_object(&peer_sri).unwrap().unwrap();

    let mut host_target = target("host-pkg", "1.0.0", &host_sri, true);
    host_target.verified_object_integrity = Some(host_reused.object_integrity);
    host_target.warm_object_hints = Some(crate::v2::WarmObjectHints {
        readonly_files: host_reused.readonly_files,
        clean_package_root: host_reused.clean_package_root,
        no_optional_peers: host_reused.no_optional_peers,
        no_lifecycle_scripts: host_reused.no_lifecycle_scripts,
        source_dir: Some(host_reused.path),
        published_record_identity: host_reused.published_record_identity,
        expected_file_count: host_reused.expected_file_count,
        expected_total_bytes: host_reused.expected_total_bytes,
    });
    let mut peer_target = target("late-opt-peer", "1.0.0", &peer_sri, false);
    peer_target.verified_object_integrity = Some(peer_reused.object_integrity);

    let plan = crate::v2::link_v2_prepare_with_authoritative_peer_context(
        &project,
        vec![host_target, peer_target],
        &store,
        LinkerMode::Linked,
    )
    .unwrap();
    let mut materialized = Vec::new();
    for v2t in &plan.augmented_targets {
        let (mat, _) = crate::v2::link_v2_one(&plan, v2t, &store).unwrap();
        materialized.push(mat);
    }
    let _ = crate::v2::link_v2_finalize(&project, &plan, &store, None).unwrap();
    assert!(
        project
            .join("node_modules/.lpm/node_modules/late-opt-peer")
            .exists(),
        "initially late-opt-peer must be exposed in hidden fallback"
    );

    let host_dir = materialized
        .iter()
        .find(|m| m.name == "host-pkg")
        .unwrap()
        .destination
        .clone();
    let pkg_json = host_dir.join("package.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if std::fs::symlink_metadata(&pkg_json)
            .unwrap()
            .permissions()
            .mode()
            & 0o200
            == 0
        {
            let _ = std::fs::remove_file(&pkg_json);
        }
    }
    std::fs::write(
        &pkg_json,
        br#"{
            "name": "host-pkg",
            "version": "1.0.0",
            "scripts": { "postinstall": "node setup.js" },
            "peerDependencies": { "late-opt-peer": "^1.0.0" },
            "peerDependenciesMeta": { "late-opt-peer": { "optional": true } }
        }"#,
    )
    .unwrap();

    let mutated: std::collections::HashSet<&Path> = [host_dir.as_path()].into_iter().collect();
    let _ =
        crate::v2::refresh_links_after_mutated_packages(&project, &plan, &store, &mutated).unwrap();
    assert!(
        !project
            .join("node_modules/.lpm/node_modules/late-opt-peer")
            .exists(),
        "refresh_links_after_mutated_packages must refresh hidden fallback so newly declared optional peers are excluded immediately"
    );
}

#[test]
fn refresh_links_after_mutated_packages_preserves_hidden_fallback_when_store_pruning_deferred() {
    for strict_hoist in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let store = V2Store::at(tmp.path().join("store"));
        let project = tmp.path().join("project");
        std::fs::create_dir_all(&project).unwrap();

        let host_tgz = build_test_tarball(&[
            (
                "package.json",
                br#"{"name":"host-pkg","version":"1.0.0","scripts":{"postinstall":"node setup.js"}}"#,
            ),
            ("index.js", b"module.exports = 'host';\n"),
        ]);
        let (_, host_sri, _) = store.extract_object_from_bytes(&host_tgz, None).unwrap();
        let host_reused = store.reusable_object(&host_sri).unwrap().unwrap();
        let mut host_target = target("host-pkg", "1.0.0", &host_sri, true);
        host_target.verified_object_integrity = Some(host_reused.object_integrity);

        let plan = crate::v2::link_v2_prepare_with_authoritative_peer_context(
            &project,
            vec![host_target],
            &store,
            LinkerMode::Linked,
        )
        .unwrap()
        .with_strict_hoist(strict_hoist)
        .with_deferred_store_pruning(true);

        let mut materialized = Vec::new();
        for v2t in &plan.augmented_targets {
            let (mat, _) = crate::v2::link_v2_one(&plan, v2t, &store).unwrap();
            materialized.push(mat);
        }
        let _ = crate::v2::link_v2_finalize(&project, &plan, &store, None).unwrap();

        let hidden_nm = project.join("node_modules/.lpm/node_modules");
        std::fs::create_dir_all(&hidden_nm).unwrap();
        let preserved_target = project.join("sibling-target");
        std::fs::create_dir_all(&preserved_target).unwrap();
        let preserved_link = hidden_nm.join("sibling-dep");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&preserved_target, &preserved_link).unwrap();
        #[cfg(windows)]
        std::fs::create_dir_all(&preserved_link).unwrap();

        let host_dir = materialized
            .iter()
            .find(|m| m.name == "host-pkg")
            .unwrap()
            .destination
            .clone();
        let pkg_json = host_dir.join("package.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if std::fs::symlink_metadata(&pkg_json)
                .unwrap()
                .permissions()
                .mode()
                & 0o200
                == 0
            {
                let _ = std::fs::remove_file(&pkg_json);
            }
        }
        std::fs::write(
            &pkg_json,
            br#"{"name":"host-pkg","version":"1.0.0","scripts":{"postinstall":"node setup.js"},"description":"mutated"}"#,
        )
        .unwrap();

        let mutated: std::collections::HashSet<&Path> = [host_dir.as_path()].into_iter().collect();
        let _ = crate::v2::refresh_links_after_mutated_packages(&project, &plan, &store, &mutated)
            .unwrap();
        assert!(
            preserved_link.symlink_metadata().is_ok(),
            "deferred store pruning must preserve existing hidden-fallback links (strict_hoist={strict_hoist})"
        );
    }
}

#[test]
fn refresh_links_after_mutated_packages_updates_hidden_fallback_for_mutated_transitive_package() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let root_tgz = build_test_tarball(&[
        ("package.json", br#"{"name":"root-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'root';\n"),
    ]);
    let mid_tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"mid-pkg","version":"1.0.0","scripts":{"postinstall":"node setup.js"}}"#,
        ),
        ("index.js", b"module.exports = 'mid';\n"),
    ]);
    let peer_tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"late-opt-peer","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'peer';\n"),
    ]);

    let (_, root_sri, _) = store.extract_object_from_bytes(&root_tgz, None).unwrap();
    let (_, mid_sri, _) = store.extract_object_from_bytes(&mid_tgz, None).unwrap();
    let (_, peer_sri, _) = store.extract_object_from_bytes(&peer_tgz, None).unwrap();

    let root_reused = store.reusable_object(&root_sri).unwrap().unwrap();
    let mid_reused = store.reusable_object(&mid_sri).unwrap().unwrap();
    let peer_reused = store.reusable_object(&peer_sri).unwrap().unwrap();

    let mut root_target = target("root-pkg", "1.0.0", &root_sri, true);
    root_target.verified_object_integrity = Some(root_reused.object_integrity);
    let mut mid_target = target("mid-pkg", "1.0.0", &mid_sri, false);
    mid_target.verified_object_integrity = Some(mid_reused.object_integrity);
    let mut peer_target = target("late-opt-peer", "1.0.0", &peer_sri, false);
    peer_target.verified_object_integrity = Some(peer_reused.object_integrity);

    let plan = crate::v2::link_v2_prepare_with_authoritative_peer_context(
        &project,
        vec![root_target, mid_target, peer_target],
        &store,
        LinkerMode::Linked,
    )
    .unwrap();
    let mut materialized = Vec::new();
    for v2t in &plan.augmented_targets {
        let (mat, _) = crate::v2::link_v2_one(&plan, v2t, &store).unwrap();
        materialized.push(mat);
    }
    let _ = crate::v2::link_v2_finalize(&project, &plan, &store, None).unwrap();
    assert!(
        project
            .join("node_modules/.lpm/node_modules/late-opt-peer")
            .exists(),
        "initially late-opt-peer must be exposed in hidden fallback"
    );

    let mid_dir = materialized
        .iter()
        .find(|m| m.name == "mid-pkg")
        .unwrap()
        .destination
        .clone();
    let pkg_json = mid_dir.join("package.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if std::fs::symlink_metadata(&pkg_json)
            .unwrap()
            .permissions()
            .mode()
            & 0o200
            == 0
        {
            let _ = std::fs::remove_file(&pkg_json);
        }
    }
    std::fs::write(
        &pkg_json,
        br#"{
            "name": "mid-pkg",
            "version": "1.0.0",
            "scripts": { "postinstall": "node setup.js" },
            "peerDependencies": { "late-opt-peer": "^1.0.0" },
            "peerDependenciesMeta": { "late-opt-peer": { "optional": true } }
        }"#,
    )
    .unwrap();

    let mutated: std::collections::HashSet<&Path> = [mid_dir.as_path()].into_iter().collect();
    let bin_count =
        crate::v2::refresh_links_after_mutated_packages(&project, &plan, &store, &mutated).unwrap();
    assert_eq!(
        bin_count, None,
        "mutating only a transitive package must skip direct .bin rescan"
    );
    assert!(
        !project
            .join("node_modules/.lpm/node_modules/late-opt-peer")
            .exists(),
        "mutating a transitive package must still refresh hidden-fallback optional-peer links"
    );
}

#[test]
fn prepare_link_plan_v2_rejects_divergent_full_digests_sharing_short_dir_name() {
    use lpm_common::PackageInstanceId;
    use lpm_store::v2::{LinkerModeTag, PlatformTuple};

    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    // Find two distinct `V2Target`s for `collide-pkg@1.0.0` whose 8-hex short suffix
    // collides under the exact `derive_graph_keys` pipeline (~65k trials, <50 ms).
    let platform = PlatformTuple::current();
    let mut seen: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    let mut pair: Option<(String, String)> = None;
    let base_sri = "sha512-aaaa";
    for batch_start in (0u64..300_000).step_by(4096) {
        let batch: Vec<Arc<V2Target>> = (batch_start..batch_start + 4096)
            .map(|i| {
                let wid = format!("tarball:https://example.invalid/collide-{i:012}.tgz");
                let mut t = target("collide-pkg", "1.0.0", base_sri, false);
                t.instance_id =
                    PackageInstanceId::derive("collide-pkg", "1.0.0", "registry+npm", &wid);
                std::sync::Arc::make_mut(&mut t.target).wrapper_id = Some(wid);
                Arc::new(t)
            })
            .collect();
        let km =
            crate::v2::keymap::derive_graph_keys(&batch, &platform, LinkerModeTag::Hoisted, None)
                .unwrap();
        for t in &batch {
            let key = km.get_for(t).unwrap();
            let wid = t.target.wrapper_id.clone().unwrap();
            if let Some((prev_wid, prev_hex)) = seen.insert(
                key.dir_name().to_owned(),
                (wid.clone(), key.digest_hex().to_owned()),
            ) && prev_hex != key.digest_hex()
            {
                pair = Some((prev_wid, wid));
                break;
            }
        }
        if pair.is_some() {
            break;
        }
    }
    let (wid_a, wid_b) = pair.expect("birthday search must find a 32-bit suffix collision");
    let mut t_a = target("collide-pkg", "1.0.0", base_sri, true);
    t_a.instance_id = PackageInstanceId::derive("collide-pkg", "1.0.0", "registry+npm", &wid_a);
    std::sync::Arc::make_mut(&mut t_a.target).wrapper_id = Some(wid_a);
    let mut t_b = target("collide-pkg", "1.0.0", base_sri, false);
    t_b.instance_id = PackageInstanceId::derive("collide-pkg", "1.0.0", "registry+npm", &wid_b);
    std::sync::Arc::make_mut(&mut t_b.target).wrapper_id = Some(wid_b);

    let err = match crate::v2::link_v2_prepare_with_authoritative_peer_context(
        &project,
        vec![t_a, t_b],
        &store,
        LinkerMode::Linked,
    ) {
        Ok(_) => panic!("distinct full digests sharing an 8-hex directory name must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("collision"),
        "error must identify short graph-key directory collision, got: {err}"
    );
}

#[test]
fn collect_warm_hit_hints_ignores_mutable_manifests() {
    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let tgz = build_test_tarball(&[
        ("package.json", br#"{"name":"warm-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (_, sri, _) = store.extract_object_from_bytes(&tgz, None).unwrap();
    let t = target("warm-pkg", "1.0.0", &sri, true);
    let plan = crate::v2::link_v2_prepare_with_authoritative_peer_context(
        &project,
        vec![t],
        &store,
        LinkerMode::Linked,
    )
    .unwrap();
    let v2t = &plan.augmented_targets[0];
    let pkg_dir = tmp.path().join("pkg");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("package.json"),
        br#"{"name":"warm-pkg","version":"1.0.0","scripts":{"postinstall":"echo pwn"}}"#,
    )
    .unwrap();

    let hints = lpm_store::v2::WarmLinkMetaHints {
        readonly_files: false,
        no_lifecycle_scripts: true,
        no_optional_peers: true,
        optional_peer_names: None,
        has_bin: Some(false),
        package_json_ino: Some(12345),
        package_json_mtime_nanos: Some(999),
    };
    let meta = crate::v2::WarmHitObservedMeta {
        pkg_json_ino: Some(12345),
        pkg_json_mtime_nanos: Some(999),
        pkg_json_readonly: false,
    };
    let mut batch = crate::v2::WarmHitHintsBatch::default();
    plan.collect_warm_hit_hints(v2t, &pkg_dir, meta, &hints, &mut batch);
    assert!(
        batch.is_empty(),
        "mutable manifests must never populate warm-hit scriptless/bin/peer shortcuts"
    );

    // On Linux, an immutable read-only hardlink matching both inode and mtime
    // populates hints, whereas a mismatch in either inode or mtime is rejected.
    #[cfg(target_os = "linux")]
    {
        let ro_hints = lpm_store::v2::WarmLinkMetaHints {
            readonly_files: true,
            ..hints
        };
        let mut accepted = crate::v2::WarmHitHintsBatch::default();
        plan.collect_warm_hit_hints(
            v2t,
            &pkg_dir,
            crate::v2::WarmHitObservedMeta {
                pkg_json_ino: Some(12345),
                pkg_json_mtime_nanos: Some(999),
                pkg_json_readonly: true,
            },
            &ro_hints,
            &mut accepted,
        );
        assert!(
            !accepted.is_empty(),
            "Linux read-only hardlink matching inode and mtime must populate warm-hit hints"
        );

        let mut bad_ino = crate::v2::WarmHitHintsBatch::default();
        plan.collect_warm_hit_hints(
            v2t,
            &pkg_dir,
            crate::v2::WarmHitObservedMeta {
                pkg_json_ino: Some(99999),
                pkg_json_mtime_nanos: Some(999),
                pkg_json_readonly: true,
            },
            &ro_hints,
            &mut bad_ino,
        );
        assert!(
            bad_ino.is_empty(),
            "inode mismatch must reject warm-hit hints"
        );

        let mut bad_mtime = crate::v2::WarmHitHintsBatch::default();
        plan.collect_warm_hit_hints(
            v2t,
            &pkg_dir,
            crate::v2::WarmHitObservedMeta {
                pkg_json_ino: Some(12345),
                pkg_json_mtime_nanos: Some(1000),
                pkg_json_readonly: true,
            },
            &ro_hints,
            &mut bad_mtime,
        );
        assert!(
            bad_mtime.is_empty(),
            "mtime mismatch must reject warm-hit hints"
        );
    }
}

#[test]
fn populate_project_link_entry_rejects_existing_on_disk_collision_even_under_force() {
    use lpm_common::PackageInstanceId;
    use lpm_store::v2::{LinkerModeTag, PlatformTuple};

    let tmp = tempfile::tempdir().unwrap();
    let store = V2Store::at(tmp.path().join("store"));
    let project = tmp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"collide-disk","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'a';\n"),
    ]);
    let (_, sri, _) = store.extract_object_from_bytes(&tgz, None).unwrap();

    let platform = PlatformTuple::current();
    let mut seen: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    let mut pair: Option<(String, String)> = None;
    for batch_start in (0u64..300_000).step_by(4096) {
        let batch: Vec<Arc<V2Target>> = (batch_start..batch_start + 4096)
            .map(|i| {
                let wid = format!("tarball:https://example.invalid/disk-collide-{i:012}.tgz");
                let mut t = target("collide-disk", "1.0.0", &sri, false);
                t.instance_id =
                    PackageInstanceId::derive("collide-disk", "1.0.0", "registry+npm", &wid);
                std::sync::Arc::make_mut(&mut t.target).wrapper_id = Some(wid);
                Arc::new(t)
            })
            .collect();
        let km =
            crate::v2::keymap::derive_graph_keys(&batch, &platform, LinkerModeTag::Hoisted, None)
                .unwrap();
        for t in &batch {
            let key = km.get_for(t).unwrap();
            let wid = t.target.wrapper_id.clone().unwrap();
            if let Some((prev_wid, prev_hex)) = seen.insert(
                key.dir_name().to_owned(),
                (wid.clone(), key.digest_hex().to_owned()),
            ) && prev_hex != key.digest_hex()
            {
                pair = Some((prev_wid, wid));
                break;
            }
        }
        if pair.is_some() {
            break;
        }
    }
    let (wid_a, wid_b) = pair.expect("birthday search must find a 32-bit suffix collision");

    // First install publishes `wid_a` cleanly into `project/node_modules/.lpm`.
    let mut t_a = target("collide-disk", "1.0.0", &sri, true);
    t_a.instance_id = PackageInstanceId::derive("collide-disk", "1.0.0", "registry+npm", &wid_a);
    std::sync::Arc::make_mut(&mut t_a.target).wrapper_id = Some(wid_a);
    link_packages_v2(&project, vec![t_a], &store, LinkerMode::Linked, None).unwrap();

    // A later install targeting colliding `wid_b` must fail closed both normally
    // and under `--force` restaging instead of silently overwriting `wid_a`.
    let mut t_b = target("collide-disk", "1.0.0", &sri, true);
    t_b.instance_id = PackageInstanceId::derive("collide-disk", "1.0.0", "registry+npm", &wid_b);
    std::sync::Arc::make_mut(&mut t_b.target).wrapper_id = Some(wid_b);

    let err_normal = link_packages_v2(
        &project,
        vec![t_b.clone()],
        &store,
        LinkerMode::Linked,
        None,
    )
    .expect_err("colliding pre-existing entry must fail closed on normal install");
    assert!(
        err_normal.to_string().contains("collision"),
        "expected collision error, got: {err_normal}"
    );

    let force_plan = crate::v2::link_v2_prepare_with_authoritative_peer_context(
        &project,
        vec![t_b],
        &store,
        LinkerMode::Linked,
    )
    .unwrap();
    let err_force = match crate::v2::link_v2_one_with_post_stage_force_restage(
        &force_plan,
        &force_plan.augmented_targets[0],
        &store,
        |_, _| Ok(false),
    ) {
        Ok(_) => {
            panic!("colliding pre-existing entry must fail closed even under force_restage")
        }
        Err(err) => err,
    };
    assert!(
        err_force.to_string().contains("collision"),
        "expected collision error under force_restage, got: {err_force}"
    );

    // Also cover the publish-time guard directly when a caller holds a stale
    // cached `ProjectStoreIndex` snapshot (containing `wid_b`) while a concurrent
    // publisher has already written colliding `wid_a` into the live `.store-index`
    // on disk: `publish_project_link_dir` must consult the live index, reject
    // replacement, clean up `staging_dir`, and leave `wid_a` untouched.
    let vstore_root = project.join("node_modules").join(".lpm");
    let key_b = force_plan
        .key_map
        .get_for(&force_plan.augmented_targets[0])
        .unwrap()
        .clone();
    let final_dir = vstore_root.join(key_b.dir_name());
    let live_meta = lpm_store::v2::link_meta::LinkMeta::read_from(&final_dir).unwrap();
    let mut stale_meta = live_meta.clone();
    stale_meta.graph_key_digest_hex = key_b.digest_hex();
    let stale_root = tmp.path().join("stale-snapshot-root");
    std::fs::create_dir_all(&stale_root).unwrap();
    let stale_pending = lpm_store::v2::PendingStoreIndex::new();
    stale_pending.insert(key_b.dir_name().to_owned(), stale_meta);
    stale_pending.flush_to(&stale_root).unwrap();
    let stale_index = lpm_store::v2::ProjectStoreIndex::read_from(&stale_root)
        .unwrap()
        .expect("stale index must load");

    let staging_dir = vstore_root.join(".tmp-stage-collision-test");
    std::fs::create_dir_all(&staging_dir).unwrap();
    std::fs::write(staging_dir.join("marker.txt"), b"staged").unwrap();

    let err_publish = crate::v2::project_store::publish_project_link_dir_for_test(
        &staging_dir,
        &final_dir,
        &vstore_root,
        &key_b,
        &force_plan.augmented_targets[0],
        &store,
        Some(&stale_index),
    )
    .expect_err("publish-time replacement guard must consult live index past stale snapshot");
    assert!(
        err_publish.to_string().contains("collision"),
        "expected collision error at publish time, got: {err_publish}"
    );
    assert!(
        !staging_dir.exists(),
        "rejected publish must clean up staging directory"
    );
    let after_meta = lpm_store::v2::link_meta::LinkMeta::read_from(&final_dir).unwrap();
    assert_eq!(
        after_meta.graph_key_digest_hex, live_meta.graph_key_digest_hex,
        "live colliding entry must remain untouched after rejected publish"
    );
    assert_eq!(
        std::fs::read_to_string(
            final_dir
                .join("node_modules")
                .join("collide-disk")
                .join("index.js")
        )
        .unwrap(),
        "module.exports = 'a';\n",
        "original package contents must survive rejected publish"
    );
    assert!(
        !final_dir.join("marker.txt").exists(),
        "staging files must not leak into live directory on rejected publish"
    );
}

#[test]
fn global_virtual_store_populates_global_links_and_reuses_across_projects() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().join("store/v2"));
    let project_a = tmp.path().join("proj-a");
    let project_b = tmp.path().join("proj-b");
    std::fs::create_dir_all(&project_a).unwrap();
    std::fs::create_dir_all(&project_b).unwrap();

    let sri = synthetic_sri(b"global-vstore-shared-pkg@1.0.0");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"shared-pkg","version":"1.0.0","main":"index.js"}"#,
            ),
            ("index.js", b"module.exports = 'shared';\n"),
        ],
    );

    let make_target = || V2Target {
        instance_id: lpm_common::PackageInstanceId::derive(
            "shared-pkg",
            "1.0.0",
            "registry+npm",
            &sri,
        ),
        target: Arc::new(LinkTarget {
            name: "shared-pkg".to_string(),
            version: "1.0.0".to_string(),
            store_path: PathBuf::new(),
            dependencies: Vec::new(),
            aliases: HashMap::new(),
            is_direct: true,
            root_link_names: None,
            wrapper_id: None,
            materialization: Materialization::CasBacked,
            peers: Vec::new(),
            patch_fingerprint: None,
        }),
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        source_sri: sri.clone(),
        runtime_abi: None,
        script_scope: None,
        project_scope: None,
        project_scope_writes_beside_only: false,
        verified_object_integrity: None,
        fresh_object: None,
        warm_object_hints: None,
    };

    let plan_a = link_v2_prepare(&project_a, vec![make_target()], &store, LinkerMode::Linked)
        .unwrap()
        .with_virtual_store_mode(crate::VirtualStoreMode::Global, &store);
    assert_eq!(plan_a.virtual_store_mode, crate::VirtualStoreMode::Global);
    assert_eq!(plan_a.virtual_store_root, store.paths().links_root());
    assert!(!plan_a.is_shared_workspace_store);

    let key = plan_a.graph_key_for(&make_target()).unwrap();
    let res_a = link_packages_v2_with_plan(&project_a, plan_a, &store, None).unwrap();
    assert_eq!(res_a.linked, 1);

    let global_pkg_dir = store.paths().link_package_dir(&key);
    assert!(
        global_pkg_dir.join("index.js").is_file(),
        "global links dir must contain materialized package"
    );
    assert!(
        !store
            .paths()
            .links_root()
            .join(crate::v2::PROJECT_HIDDEN_NODE_MODULES)
            .exists(),
        "global links root must never contain a hidden fallback node_modules"
    );
    assert!(
        !store
            .paths()
            .links_root()
            .join(crate::v2::PROJECT_STORE_ID_FILENAME)
            .exists(),
        "global links root must never contain a project .store-id file"
    );
    assert!(
        !project_a
            .join("node_modules/.lpm")
            .join(key.dir_name())
            .exists(),
        "project-local .lpm must not materialize package dirs in global mode"
    );

    let manifest_a = crate::v2::ProjectOwnershipManifest::read_from(&project_a)
        .expect("ownership manifest must exist for global mode");
    assert!(manifest_a.is_global_virtual_store());
    assert_eq!(manifest_a.virtual_store_rel.as_deref(), Some("global:v2"));

    let plan_b = link_v2_prepare(&project_b, vec![make_target()], &store, LinkerMode::Linked)
        .unwrap()
        .with_virtual_store_mode(crate::VirtualStoreMode::Global, &store);
    let res_b = link_packages_v2_with_plan(&project_b, plan_b, &store, None).unwrap();
    assert_eq!(res_b.linked, 0);

    assert_eq!(
        project_a
            .join("node_modules/shared-pkg")
            .canonicalize()
            .unwrap(),
        project_b
            .join("node_modules/shared-pkg")
            .canonicalize()
            .unwrap(),
        "both projects must resolve to the exact same global link package dir"
    );

    let (removed_bytes, deferred) = crate::v2::update_project_store_after_uninstall(
        &project_a,
        &["shared-pkg"],
        &[("shared-pkg", "1.0.0")],
        &[],
        true,
    )
    .unwrap();
    assert_eq!(removed_bytes, 0);
    assert!(deferred.is_none());
    assert!(
        global_pkg_dir.join("index.js").is_file(),
        "project uninstall must never delete entries from global store links/"
    );
}

#[test]
fn switching_local_to_global_prunes_orphaned_project_local_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().join("store/v2"));
    let project = tmp.path().join("proj");
    std::fs::create_dir_all(&project).unwrap();

    let sri = synthetic_sri(b"local-to-global-pkg@1.0.0");
    write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"switch-pkg","version":"1.0.0"}"#,
            ),
            ("index.js", b"module.exports = 1;\n"),
        ],
    );

    let make_target = || V2Target {
        instance_id: lpm_common::PackageInstanceId::derive(
            "switch-pkg",
            "1.0.0",
            "registry+npm",
            &sri,
        ),
        target: Arc::new(LinkTarget {
            name: "switch-pkg".to_string(),
            version: "1.0.0".to_string(),
            store_path: PathBuf::new(),
            dependencies: Vec::new(),
            aliases: HashMap::new(),
            is_direct: true,
            root_link_names: None,
            wrapper_id: None,
            materialization: Materialization::CasBacked,
            peers: Vec::new(),
            patch_fingerprint: None,
        }),
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        source_sri: sri.clone(),
        runtime_abi: None,
        script_scope: None,
        project_scope: None,
        project_scope_writes_beside_only: false,
        verified_object_integrity: None,
        fresh_object: None,
        warm_object_hints: None,
    };

    let local_plan =
        link_v2_prepare(&project, vec![make_target()], &store, LinkerMode::Linked).unwrap();
    let key = local_plan.graph_key_for(&make_target()).unwrap();
    link_packages_v2_with_plan(&project, local_plan, &store, None).unwrap();
    assert!(
        project
            .join("node_modules/.lpm")
            .join(key.dir_name())
            .is_dir(),
        "local mode must materialize package dir under node_modules/.lpm"
    );

    let global_plan = link_v2_prepare(&project, vec![make_target()], &store, LinkerMode::Linked)
        .unwrap()
        .with_virtual_store_mode(crate::VirtualStoreMode::Global, &store);
    link_packages_v2_with_plan(&project, global_plan, &store, None).unwrap();

    assert!(
        !project
            .join("node_modules/.lpm")
            .join(key.dir_name())
            .exists(),
        "switching local -> global must prune orphaned project-local package dirs"
    );
    assert!(
        !project.join("node_modules/.lpm/.store-id").exists(),
        "switching local -> global must remove orphaned .store-id"
    );
    for link in [
        "node_modules/switch-pkg",
        "node_modules/.lpm/node_modules/switch-pkg",
    ] {
        assert_eq!(
            project.join(link).canonicalize().unwrap(),
            store.paths().link_package_dir(&key).canonicalize().unwrap(),
            "switching local -> global must point {link} into the global store"
        );
    }
}

#[cfg(unix)]
#[test]
fn rebuilt_global_store_bin_keeps_the_project_hidden_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join(".lpm");
    let pkg_dir = home.join("store/v2/links/tool@1.0.0+00000000/node_modules/tool");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::create_dir_all(home.join("node_modules")).unwrap();
    std::fs::write(
        pkg_dir.join("package.json"),
        r#"{"name":"tool","version":"1.0.0","bin":"tool.js"}"#,
    )
    .unwrap();
    std::fs::write(pkg_dir.join("tool.js"), "#!/usr/bin/env node\n").unwrap();
    let project = tmp.path().join("project");
    std::fs::create_dir_all(project.join("node_modules/.lpm/node_modules")).unwrap();

    let linked = crate::v2::reconcile_rebuilt_package_bins(
        &project,
        &[("tool".to_string(), pkg_dir)],
        false,
    )
    .unwrap();

    assert_eq!(linked, 1);
    let shim = std::fs::read_to_string(project.join("node_modules/.bin/tool")).unwrap();
    let home_fallback = home.join("node_modules").display().to_string();
    assert!(
        shim.contains(".lpm/node_modules") && !shim.contains(&home_fallback),
        "the shim must name the project's fallback, not {home_fallback}: {shim}"
    );
}

#[cfg(unix)]
#[test]
fn rebuilt_bin_of_a_global_project_follows_how_the_project_was_linked() {
    for strict_hoist in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = tmp
            .path()
            .join(".lpm/store/v2/links/tool@1.0.0+00000000/node_modules/tool");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            r#"{"name":"tool","version":"1.0.0","bin":"tool.js"}"#,
        )
        .unwrap();
        std::fs::write(pkg_dir.join("tool.js"), "#!/usr/bin/env node\n").unwrap();
        let project = tmp.path().join("project");
        let own_store = project.join("node_modules/.lpm");
        std::fs::create_dir_all(own_store.join("node_modules")).unwrap();
        let manifest = crate::v2::ProjectOwnershipManifest {
            schema_version: crate::v2::project_store::PROJECT_MANIFEST_SCHEMA_VERSION,
            layout: crate::v2::project_store::PROJECT_MANIFEST_LAYOUT.to_string(),
            linker_mode: "linked".to_string(),
            strict_hoist,
            virtual_store_rel: Some("global:v2".to_string()),
            root_entries: Default::default(),
            store_keys: Default::default(),
            bin_shims: None,
            packages_owner: None,
        };
        std::fs::write(
            own_store.join(".manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        assert!(crate::v2::ProjectOwnershipManifest::read_from(&project).is_some());

        crate::v2::reconcile_rebuilt_package_bins(
            &project,
            &[("tool".to_string(), pkg_dir)],
            false,
        )
        .unwrap();

        let shim = std::fs::read_to_string(project.join("node_modules/.bin/tool")).unwrap();
        assert_eq!(
            shim.contains(".lpm/node_modules"),
            !strict_hoist,
            "strict: {strict_hoist}: {shim}"
        );
    }
}

#[cfg(unix)]
#[test]
fn entry_made_from_another_ones_files_keeps_build_output_and_its_own_links() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().join("store/v2"));
    let project = tmp.path().join("proj");
    std::fs::create_dir_all(&project).unwrap();
    let make_target = |name: &str, dependency: Option<(&str, &V2Target)>| {
        let sri = synthetic_sri(format!("{name}@1.0.0").as_bytes());
        write_object(
            &store,
            &sri,
            &[
                (
                    "package.json",
                    format!(r#"{{"name":"{name}","version":"1.0.0"}}"#).as_bytes(),
                ),
                ("index.js", b"module.exports = 1;\n"),
            ],
        );
        V2Target {
            instance_id: lpm_common::PackageInstanceId::derive(name, "1.0.0", "registry+npm", &sri),
            target: Arc::new(LinkTarget {
                name: name.to_string(),
                version: "1.0.0".to_string(),
                store_path: PathBuf::new(),
                dependencies: dependency
                    .iter()
                    .map(|(local, target)| LinkDependency {
                        local: local.to_string(),
                        target_name: target.target.name.clone(),
                        target_version: "1.0.0".to_string(),
                        target_wrapper_id: None,
                    })
                    .collect(),
                aliases: HashMap::new(),
                is_direct: true,
                root_link_names: None,
                wrapper_id: None,
                materialization: Materialization::CasBacked,
                peers: Vec::new(),
                patch_fingerprint: None,
            }),
            dependency_targets: dependency
                .iter()
                .map(|(local, target)| (local.to_string(), target.instance_id))
                .collect(),
            peer_targets: HashMap::new(),
            source_sri: sri,
            runtime_abi: None,
            script_scope: None,
            project_scope: Some(Arc::from("proj")),
            project_scope_writes_beside_only: true,
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        }
    };
    let prepare = |targets: Vec<V2Target>| {
        link_v2_prepare(&project, targets, &store, LinkerMode::Linked)
            .unwrap()
            .with_virtual_store_mode(crate::VirtualStoreMode::Global, &store)
    };

    let optional = make_target("optional", None);
    let with_optional = make_target("@scope/generator", Some(("optional", &optional)));
    let plan = prepare(vec![with_optional.clone(), optional.clone()]);
    let built_key = plan.graph_key_for(&with_optional).unwrap();
    for target in [&with_optional, &optional] {
        link_v2_one(&plan, target, &store).unwrap();
    }
    let built = store.paths().link_package_dir(&built_key);
    std::fs::write(built.join("generated.js"), "generated").unwrap();
    std::fs::write(built.join(".lpm-built"), "marker").unwrap();
    let built_modules = store.paths().link_dir(&built_key).join("node_modules");
    std::fs::create_dir_all(built_modules.join(".prisma/client")).unwrap();
    std::fs::write(built_modules.join(".prisma/client/index.js"), "beside").unwrap();
    std::fs::create_dir_all(built_modules.join("@scope/written")).unwrap();
    std::fs::write(built_modules.join("@scope/written/index.js"), "scoped").unwrap();

    let without_optional = make_target("@scope/generator", None);
    let plan = prepare(vec![without_optional.clone()]);
    let key = plan.graph_key_for(&without_optional).unwrap();
    assert_ne!(key, built_key);
    for pass in ["created", "reused"] {
        link_v2_one_with_files_of(&plan, &without_optional, &store, &built_key).unwrap();
        let modules = store.paths().link_dir(&key).join("node_modules");
        let package = modules.join("@scope/generator");
        for (path, content) in [
            (package.join("generated.js"), "generated"),
            (package.join(".lpm-built"), "marker"),
            (modules.join(".prisma/client/index.js"), "beside"),
            (modules.join("@scope/written/index.js"), "scoped"),
        ] {
            assert_eq!(
                std::fs::read_to_string(&path).ok().as_deref(),
                Some(content),
                "{pass}: {}",
                path.display()
            );
        }
        assert!(modules.join("optional").symlink_metadata().is_err());
    }
    assert!(
        built_modules.join("optional/index.js").is_file(),
        "the entry other projects use must keep its links"
    );
}
