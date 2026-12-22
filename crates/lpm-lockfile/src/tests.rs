use super::*;
use std::collections::{BTreeMap, BTreeSet};

const VALID_SHA512_SRI: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
const VALID_SHA512_SRI_ALT: &str = "sha512-AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ==";
const VALID_SHA256_SRI: &str = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn legacy_lockfile() -> Lockfile {
    let mut lockfile = Lockfile::new();
    lockfile.metadata.lockfile_version = LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;
    lockfile
}

fn sample_lockfile() -> Lockfile {
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "@lpm.dev/neo.highlight".to_string(),
        version: "1.1.1".to_string(),
        source: Some("registry+https://lpm.dev".to_string()),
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

        dependencies: vec!["react@999.999.999".to_string()],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "999.999.999".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });
    lf
}

#[test]
fn serialize_roundtrip() {
    let lf = sample_lockfile();
    let toml_str = lf.to_toml().unwrap();
    let parsed = Lockfile::from_toml(&toml_str).unwrap();
    assert_eq!(lf, parsed);
}

#[test]
fn add_package_preserves_same_artifact_rows_with_distinct_instance_ids() {
    let mut lockfile = Lockfile::new();
    let without_peer = LockedPackage {
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "plugin".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        instance_id: Some(lpm_common::PackageInstanceId::derive(
            "plugin",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/without-peer",
        )),
        ..LockedPackage::default()
    };
    let with_peer = LockedPackage {
        instance_id: Some(lpm_common::PackageInstanceId::derive(
            "plugin",
            "1.0.0",
            "registry+https://registry.npmjs.org",
            "root/with-peer",
        )),
        peer_edges: vec![lpm_common::PeerEdge::registry(
            "runtime", "runtime", "1.0.0",
        )],
        ..without_peer.clone()
    };

    lockfile.add_package(without_peer);
    lockfile.add_package(with_peer);

    assert_eq!(lockfile.packages.len(), 2);
}

fn instance_id(path: &str) -> lpm_common::PackageInstanceId {
    lpm_common::PackageInstanceId::derive(
        "fixture",
        "1.0.0",
        "registry+https://registry.npmjs.org",
        path,
    )
}

fn exact_lockfile_with_orphan() -> Lockfile {
    let root_id = instance_id("root/reachable");
    let orphan_id = instance_id("root/orphan");
    let source = "registry+https://registry.npmjs.org";
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(orphan_id),
        name: "orphan".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: Some(root_id),
        name: "reachable".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        ..LockedPackage::default()
    });
    lockfile.root_resolutions.insert(
        "reachable".to_string(),
        LockedRootResolution {
            instance_id: Some(root_id),
            package: "reachable".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    lockfile
}

#[test]
fn current_schema_round_trips_exact_instance_graph() {
    let parent_id = instance_id("root/parent");
    let child_id = instance_id("root/parent/child");
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(parent_id),
        name: "parent".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        dependencies: vec!["child@1.0.0".to_string()],
        dependency_targets: BTreeMap::from([("child".to_string(), child_id)]),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: Some(child_id),
        name: "child".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    lockfile.root_resolutions.insert(
        "parent".to_string(),
        LockedRootResolution {
            instance_id: Some(parent_id),
            package: "parent".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
        },
    );

    let toml = lockfile.to_toml().expect("serialize exact instance graph");
    let parsed = Lockfile::from_toml(&toml).expect("parse exact instance graph");

    assert_eq!(parsed, lockfile);
}

#[test]
fn current_schema_rejects_package_unreachable_from_every_exact_root() {
    let lockfile = exact_lockfile_with_orphan();
    let malformed = toml::to_string_pretty(&lockfile).expect("serialize malformed fixture");

    let write_error = lockfile
        .to_toml()
        .expect_err("writer must reject an unreachable package instance");
    let read_error = Lockfile::from_toml(&malformed)
        .expect_err("reader must reject an unreachable package instance");

    assert!(
        write_error
            .to_string()
            .contains("unreachable from every exact root")
    );
    assert!(
        read_error
            .to_string()
            .contains("unreachable from every exact root")
    );
}

fn exact_lockfile_with_ambient_peer(peer_is_reachable: bool) -> Lockfile {
    let consumer_id = instance_id("root/consumer");
    let peer_id = instance_id("root/consumer/peer-host");
    let source = "registry+https://registry.npmjs.org";
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(consumer_id),
        name: "consumer".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        peer_edges: if peer_is_reachable {
            vec![lpm_common::PeerEdge::registry(
                "peer-host",
                "peer-host",
                "1.0.0",
            )]
        } else {
            Vec::new()
        },
        peer_targets: if peer_is_reachable {
            BTreeMap::from([("peer-host".to_string(), peer_id)])
        } else {
            BTreeMap::new()
        },
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: Some(peer_id),
        name: "peer-host".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        ..LockedPackage::default()
    });
    lockfile.root_resolutions.insert(
        "consumer".to_string(),
        LockedRootResolution {
            instance_id: Some(consumer_id),
            package: "consumer".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    lockfile.root_resolutions.insert(
        "peer-host".to_string(),
        LockedRootResolution {
            instance_id: Some(peer_id),
            package: "peer-host".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    lockfile.ambient_peer_installs = vec!["peer-host".to_string()];
    lockfile.importers.insert(
        ".".to_string(),
        ImporterSnapshot {
            dependencies: BTreeMap::from([("consumer".to_string(), "1.0.0".to_string())]),
            auto_install_peers: Some(true),
            ..ImporterSnapshot::default()
        },
    );
    lockfile
}

#[test]
fn current_schema_rejects_ambient_root_unreachable_from_declared_dependencies() {
    let lockfile = exact_lockfile_with_ambient_peer(false);
    let malformed = toml::to_string_pretty(&lockfile).expect("serialize malformed fixture");

    let write_error = lockfile
        .to_toml()
        .expect_err("writer must reject a forged ambient root");
    let read_error =
        Lockfile::from_toml(&malformed).expect_err("reader must reject a forged ambient root");

    assert!(write_error.to_string().contains("ambient peer root"));
    assert!(read_error.to_string().contains("ambient peer root"));
}

#[test]
fn current_workspace_schema_rejects_ambient_root_unreachable_from_declared_dependencies() {
    let mut union = Lockfile::new();
    union
        .absorb_importer("packages/app", exact_lockfile_with_ambient_peer(false))
        .expect("build malformed workspace union fixture");

    let error = union
        .to_toml()
        .expect_err("writer must reject a forged workspace ambient root");

    assert!(error.to_string().contains("ambient peer root"));
}

#[test]
fn an_ambient_root_must_be_a_peer_not_only_a_dependency_of_what_the_manifest_reaches() {
    let mut lockfile = exact_lockfile_with_ambient_peer(false);
    let peer_id = lockfile.root_resolutions["peer-host"].instance_id.unwrap();
    let consumer = lockfile
        .packages
        .iter_mut()
        .find(|package| package.name == "consumer")
        .expect("the consumer is locked");
    consumer.dependencies.push("peer-host@1.0.0".to_string());
    consumer
        .dependency_targets
        .insert("peer-host".to_string(), peer_id);
    let raw = toml::to_string_pretty(&lockfile).expect("serialize the fixture");

    for error in [
        lockfile.to_toml().expect_err("the writer rejects it"),
        Lockfile::from_toml(&raw).expect_err("the reader rejects it"),
    ] {
        assert!(
            error.to_string().contains("is no peer of a package"),
            "{error}"
        );
    }
}

#[test]
fn current_schema_accepts_ambient_root_reachable_through_a_peer_edge() {
    let lockfile = exact_lockfile_with_ambient_peer(true);

    let encoded = lockfile.to_toml().expect("serialize exact peer graph");
    let decoded = Lockfile::from_toml(&encoded).expect("parse exact peer graph");

    assert_eq!(decoded, lockfile);
}

fn lockfile_with_an_optional_peer_edge() -> Lockfile {
    let mut lockfile = exact_lockfile_with_ambient_peer(true);
    let consumer = lockfile
        .packages
        .iter_mut()
        .find(|package| package.name == "consumer")
        .expect("fixture has the consumer");
    consumer.peer_edges[0].optional = true;
    lockfile
}

fn consumer_peer_edges(lockfile: &Lockfile) -> &[lpm_common::PeerEdge] {
    &lockfile
        .packages
        .iter()
        .find(|package| package.name == "consumer")
        .expect("lockfile has the consumer")
        .peer_edges
}

#[test]
fn an_optional_peer_edge_round_trips_through_the_fast_reader() {
    let lockfile = lockfile_with_an_optional_peer_edge();

    let encoded = lockfile.to_toml().expect("serialize an optional peer edge");
    let decoded = crate::toml_reader::try_parse_lockfile_fast(&encoded)
        .expect("the fast reader parses an optional peer edge without the serde fallback");

    assert!(consumer_peer_edges(&decoded)[0].optional, "{encoded}");
    assert_eq!(decoded, Lockfile::from_toml(&encoded).unwrap());
    assert_eq!(
        consumer_peer_edges(&decoded),
        consumer_peer_edges(&lockfile)
    );
}

#[test]
fn a_required_peer_edge_is_written_without_an_optional_key() {
    let encoded = exact_lockfile_with_ambient_peer(true)
        .to_toml()
        .expect("serialize a required peer edge");
    let edge = encoded
        .split("[[packages.peer-edges]]")
        .nth(1)
        .expect("the consumer's peer edge is written");
    let edge = edge.split("\n\n").next().unwrap_or(edge);
    assert!(!edge.contains("optional"), "{encoded}");
    assert!(
        !consumer_peer_edges(&Lockfile::from_toml(&encoded).unwrap())[0].optional,
        "a peer edge without the key is required"
    );
}

#[test]
fn the_workspace_package_id_covers_peer_edge_optionality_from_version_14() {
    let required = exact_lockfile_with_ambient_peer(true);
    let optional = lockfile_with_an_optional_peer_edge();
    let consumer = |lockfile: &Lockfile| {
        lockfile
            .packages
            .iter()
            .find(|package| package.name == "consumer")
            .cloned()
            .expect("fixture has the consumer")
    };
    let (required, optional) = (consumer(&required), consumer(&optional));

    for version in [
        LOCKFILE_VERSION,
        LOCKFILE_VERSION_FLAGGING_OPTIONAL_PEER_EDGES,
    ] {
        assert_ne!(
            crate::model::workspace_package_id_for_version(&required, version),
            crate::model::workspace_package_id_for_version(&optional, version),
            "version {version}"
        );
    }
    assert_eq!(
        crate::model::workspace_package_id_for_version(
            &optional,
            LOCKFILE_VERSION_WITH_RANGE_PATCHES
        ),
        crate::model::workspace_package_id_for_version(&optional, 14),
        "an optional edge has one sha256 address from version 14 through version 16"
    );
    assert_eq!(
        crate::model::workspace_package_id_for_version(
            &required,
            LOCKFILE_VERSION_WITH_RANGE_PATCHES
        ),
        crate::model::workspace_package_id_for_version(&required, 14),
        "a required edge keeps its sha256 address through version 16"
    );
    assert!(
        crate::model::workspace_package_id_for_version(&optional, LOCKFILE_VERSION)
            .starts_with(&format!("{}@{}#", optional.name, optional.version)),
        "version 17 uses readable <name>@<version>#<32-hex> addresses"
    );
}

#[test]
fn the_current_lockfile_version_records_optional_peer_edges() {
    assert_eq!(LOCKFILE_VERSION, 17);
    const {
        assert!(LOCKFILE_VERSION >= LOCKFILE_VERSION_WITH_OPTIONAL_PEER_EDGES);
    }
    assert_eq!(
        LOCKFILE_VERSION,
        LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS
    );
}

#[test]
fn range_patch_metadata_validates_schema_invariants_and_v15_upgrades_to_current() {
    let mut lf = lockfile_with_an_optional_peer_edge();
    lf.metadata.lockfile_version = LOCKFILE_VERSION_WITH_OPTIONAL_PEER_EDGES;
    assert_eq!(
        lf.upgradable_version(),
        LOCKFILE_VERSION,
        "v15 lockfile with peer edges must upgrade to current version, never downgrade to v14"
    );

    let mut range_lf = Lockfile::new();
    range_lf.patches.insert(
        "lodash@^4.0.0".to_string(),
        LockfilePatch {
            path: "patches/lodash-range.patch".to_string(),
            sha256: "sha256-abc".to_string(),
            original_integrity: None,
            applied: BTreeMap::from([(
                "4.17.21".to_string(),
                LockfilePatchApplied {
                    original_integrity: "sha512-orig".to_string(),
                },
            )]),
        },
    );
    range_lf.metadata.lockfile_version = LOCKFILE_VERSION_WITH_STRUCTURED_PEERS - 1;
    let err = range_lf
        .to_toml()
        .expect_err("range patch metadata must be rejected before v12");
    assert!(err.to_string().contains("range-patch metadata"), "{err}");

    range_lf.metadata.lockfile_version = LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;
    let encoded_v12 = range_lf
        .to_toml()
        .expect("v12 migrated lockfile encodes range patch metadata");
    let decoded_v12 = Lockfile::from_toml(&encoded_v12).expect("v12 decodes range patch metadata");
    assert_eq!(decoded_v12, range_lf);

    lf.patches = range_lf.patches.clone();
    lf.metadata.lockfile_version = LOCKFILE_VERSION_WITH_RANGE_PATCHES;
    let encoded = lf.to_toml().expect("v16 encodes range patch metadata");
    let decoded = Lockfile::from_toml(&encoded).expect("v16 decodes range patch metadata");
    assert_eq!(decoded, lf);

    let mut both_fields = lf.clone();
    both_fields
        .patches
        .get_mut("lodash@^4.0.0")
        .unwrap()
        .original_integrity = Some("sha512-both".to_string());
    let err = both_fields
        .to_toml()
        .expect_err("cannot combine original-integrity and applied");
    assert!(
        err.to_string()
            .contains("cannot set both 'original-integrity' and 'applied'"),
        "{err}"
    );

    let mut range_with_orig = lf;
    let patch = range_with_orig.patches.get_mut("lodash@^4.0.0").unwrap();
    patch.applied.clear();
    patch.original_integrity = Some("sha512-wrong".to_string());
    let err = range_with_orig
        .to_toml()
        .expect_err("range key must not set original-integrity");
    assert!(
        err.to_string()
            .contains("must not set 'original-integrity'"),
        "{err}"
    );

    let mut exact_missing_orig = Lockfile::new();
    exact_missing_orig.patches.insert(
        "lodash@4.17.21".to_string(),
        LockfilePatch {
            path: "patches/lodash@4.17.21.patch".to_string(),
            sha256: "sha256-abc".to_string(),
            original_integrity: None,
            applied: BTreeMap::new(),
        },
    );
    let err = exact_missing_orig
        .to_toml()
        .expect_err("exact key requires original-integrity");
    assert!(
        err.to_string().contains("requires 'original-integrity'"),
        "{err}"
    );
}

fn at_version(mut lockfile: Lockfile, lockfile_version: u32) -> Lockfile {
    lockfile.metadata.lockfile_version = lockfile_version;
    lockfile
}

fn without_peer_edges(mut lockfile: Lockfile) -> Lockfile {
    lockfile.ambient_peer_installs.clear();
    lockfile.root_resolutions.remove("peer-host");
    for package in &mut lockfile.packages {
        package.peer_edges.clear();
        package.peer_targets.clear();
    }
    lockfile
        .packages
        .retain(|package| package.name != "peer-host");
    lockfile
}

fn workspace_union(lockfile_version: u32, importers: Vec<(&str, Lockfile)>) -> ValidatedLockfile {
    let mut union = Lockfile::new();
    for (importer, standalone) in importers {
        union
            .absorb_importer(importer, at_version(standalone, lockfile_version))
            .expect("absorb importer");
    }
    assert_eq!(union.metadata.lockfile_version, lockfile_version);
    ValidatedLockfile::from_toml(&union.to_toml().expect("serialize workspace union"))
        .expect("workspace union validates")
}

/// Writes `union` and reads it back, so every row must match the content
/// address of the version it is written at.
fn rewritten_union(union: &Lockfile) -> ValidatedLockfile {
    let encoded = union
        .to_toml()
        .unwrap_or_else(|error| panic!("version {}: {error}", union.metadata.lockfile_version));
    ValidatedLockfile::from_toml(&encoded).unwrap_or_else(|error| {
        panic!(
            "version {} reads back: {error}\n{encoded}",
            union.metadata.lockfile_version
        )
    })
}

fn projected_consumer_edges(
    union: &ValidatedLockfile,
    importer: &str,
) -> Vec<lpm_common::PeerEdge> {
    consumer_peer_edges(
        &union
            .project_importer(importer)
            .expect("project the importer"),
    )
    .to_vec()
}

#[test]
fn a_lockfile_before_version_14_cannot_mark_a_peer_edge_optional() {
    let write_error = at_version(lockfile_with_an_optional_peer_edge(), 13)
        .to_toml()
        .expect_err("a version 13 writer has no optional peer edges");
    let current = lockfile_with_an_optional_peer_edge().to_toml().unwrap();
    let older = current.replacen(
        &format!("lockfile-version = {LOCKFILE_VERSION}"),
        "lockfile-version = 13",
        1,
    );
    assert_ne!(older, current, "the fixture names its version");
    let read_error = Lockfile::from_toml(&older).expect_err("a version 13 file has none either");

    for error in [write_error, read_error] {
        assert!(error.to_string().contains("optional peer edge"), "{error}");
    }
}

#[test]
fn a_version_14_lockfile_keeps_the_optional_peer_edges_it_flags() {
    let lockfile = at_version(lockfile_with_an_optional_peer_edge(), 14);

    let decoded = Lockfile::from_toml(&lockfile.to_toml().expect("a version 14 writer flags it"))
        .expect("a version 14 reader takes it");

    assert_eq!(decoded.metadata.lockfile_version, 14);
    assert!(consumer_peer_edges(&decoded)[0].optional);
}

#[test]
fn a_union_with_an_optional_peer_edge_stays_valid_through_every_schema_change() {
    let union = workspace_union(
        LOCKFILE_VERSION,
        vec![("packages/app", lockfile_with_an_optional_peer_edge())],
    );
    assert!(projected_consumer_edges(&union, "packages/app")[0].optional);

    for older in [
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES,
    ] {
        let mut changed = union.as_lockfile().clone();
        changed
            .set_lockfile_version(older)
            .expect("move the union to an older schema");
        let downgraded = rewritten_union(&changed);
        assert_eq!(downgraded.as_lockfile().metadata.lockfile_version, older);
        assert_eq!(
            projected_consumer_edges(&downgraded, "packages/app")[0].optional,
            older >= LOCKFILE_VERSION_FLAGGING_OPTIONAL_PEER_EDGES,
            "version {older}"
        );

        let mut upgraded_v16 = downgraded.as_lockfile().clone();
        upgraded_v16
            .set_lockfile_version(LOCKFILE_VERSION_WITH_RANGE_PATCHES)
            .expect("move the union to version 16");
        let upgraded_v16 = rewritten_union(&upgraded_v16);
        assert_eq!(
            upgraded_v16.as_lockfile().metadata.lockfile_version,
            LOCKFILE_VERSION_WITH_RANGE_PATCHES
        );
        assert_eq!(
            upgraded_v16
                .as_lockfile()
                .workspace_packages
                .keys()
                .collect::<Vec<_>>(),
            downgraded
                .as_lockfile()
                .workspace_packages
                .keys()
                .collect::<Vec<_>>(),
            "rows without an optional edge keep their sha256 addresses through version 16"
        );

        let mut upgraded = downgraded.as_lockfile().clone();
        upgraded
            .set_lockfile_version(LOCKFILE_VERSION)
            .expect("move the union back to the current schema");
        let upgraded = rewritten_union(&upgraded);
        assert_eq!(
            upgraded.as_lockfile().metadata.lockfile_version,
            LOCKFILE_VERSION
        );
        assert!(
            upgraded
                .as_lockfile()
                .workspace_packages
                .keys()
                .all(|key| key.contains('@') && key.contains('#')),
            "version 17 readdresses rows to readable content-addressed keys"
        );
    }
}

#[test]
fn moving_a_union_from_13_to_16_without_optional_edges_computes_no_address() {
    let mut union = workspace_union(
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        vec![("packages/app", exact_lockfile_with_ambient_peer(true))],
    )
    .as_lockfile()
    .clone();
    let addresses: Vec<String> = union.workspace_packages.keys().cloned().collect();

    crate::model::reset_workspace_package_id_call_count();
    for version in [
        LOCKFILE_VERSION_WITH_RANGE_PATCHES,
        LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES,
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
    ] {
        union.set_lockfile_version(version).unwrap();
    }

    assert_eq!(crate::model::workspace_package_id_call_count(), 0);
    assert_eq!(
        union.workspace_packages.keys().cloned().collect::<Vec<_>>(),
        addresses
    );
    rewritten_union(&union);
}

#[test]
fn moving_a_union_with_an_optional_edge_below_14_readdresses_its_rows() {
    let mut union = workspace_union(
        LOCKFILE_VERSION_WITH_RANGE_PATCHES,
        vec![("packages/app", lockfile_with_an_optional_peer_edge())],
    )
    .as_lockfile()
    .clone();

    crate::model::reset_workspace_package_id_call_count();
    union
        .set_lockfile_version(LOCKFILE_VERSION_WITH_VERIFIED_LIBC)
        .unwrap();
    assert_eq!(
        crate::model::workspace_package_id_call_count(),
        0,
        "version 14 keeps the flag, so no address moves"
    );
    rewritten_union(&union);

    crate::model::reset_workspace_package_id_call_count();
    union
        .set_lockfile_version(LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES)
        .unwrap();
    assert_eq!(
        crate::model::workspace_package_id_call_count(),
        union.workspace_packages.len()
    );
    rewritten_union(&union);
}

#[test]
fn absorbing_an_older_importer_without_optional_edges_addresses_only_its_rows() {
    let mut union = workspace_union(
        LOCKFILE_VERSION_WITH_RANGE_PATCHES,
        vec![("packages/one", exact_lockfile_with_ambient_peer(true))],
    )
    .as_lockfile()
    .clone();
    let older = at_version(
        without_peer_edges(exact_lockfile_with_ambient_peer(true)),
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
    );
    let incoming = older.packages.len();

    crate::model::reset_workspace_package_id_call_count();
    union.absorb_importer("packages/two", older).unwrap();

    assert_eq!(
        union.metadata.lockfile_version,
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC
    );
    assert_eq!(
        crate::model::workspace_package_id_call_count(),
        incoming,
        "the union's own rows keep their addresses"
    );
    rewritten_union(&union);
}

#[test]
fn a_version_14_union_absorbs_a_current_importer_with_its_optional_peer_edges() {
    let mut union = workspace_union(
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        vec![("packages/one", exact_lockfile_with_ambient_peer(true))],
    )
    .as_lockfile()
    .clone();

    union
        .absorb_importer("packages/two", lockfile_with_an_optional_peer_edge())
        .expect("the current importer's rows join the version 14 union");

    assert_eq!(
        union.metadata.lockfile_version,
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC
    );
    assert_eq!(
        union.workspace_packages.len(),
        3,
        "the importers share the peer, and each keeps its own consumer"
    );
    let union = rewritten_union(&union);
    assert!(!projected_consumer_edges(&union, "packages/one")[0].optional);
    assert!(projected_consumer_edges(&union, "packages/two")[0].optional);
}

#[test]
fn the_upgradable_version_waits_for_peer_edges_an_older_lockfile_left_unflagged() {
    let with_edges = exact_lockfile_with_ambient_peer(true);
    let without_edges = without_peer_edges(exact_lockfile_with_ambient_peer(true));
    without_edges
        .to_toml()
        .expect("the fixture without peer edges is valid");

    for older in [
        LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES,
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
    ] {
        assert_eq!(
            at_version(with_edges.clone(), older).upgradable_version(),
            LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
            "version {older} with peer edges"
        );
        assert_eq!(
            at_version(without_edges.clone(), older).upgradable_version(),
            LOCKFILE_VERSION,
            "version {older} without peer edges"
        );
    }
    assert_eq!(with_edges.upgradable_version(), LOCKFILE_VERSION);
    assert_eq!(
        at_version(with_edges, LOCKFILE_VERSION_WITH_STRUCTURED_PEERS).upgradable_version(),
        LOCKFILE_VERSION_WITH_STRUCTURED_PEERS,
        "rows without instances need a fresh resolution"
    );
}

/// `host`, a root, depends on `child` through an edge that is optional when
/// `optional_edge`.
fn lockfile_with_a_dependency_edge(optional_edge: bool) -> Lockfile {
    let host_id = instance_id("root/host");
    let child_id = instance_id("root/host/child");
    let source = "registry+https://registry.npmjs.org";
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(host_id),
        name: "host".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        dependencies: vec!["child@1.0.0".to_string()],
        dependency_targets: BTreeMap::from([("child".to_string(), child_id)]),
        optional_dependencies: if optional_edge {
            vec!["child".to_string()]
        } else {
            Vec::new()
        },
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: Some(child_id),
        name: "child".to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        optional: optional_edge,
        ..LockedPackage::default()
    });
    lockfile.root_resolutions.insert(
        "host".to_string(),
        LockedRootResolution {
            instance_id: Some(host_id),
            package: "host".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    lockfile.importers.insert(
        ".".to_string(),
        ImporterSnapshot {
            dependencies: BTreeMap::from([("host".to_string(), "1.0.0".to_string())]),
            ..ImporterSnapshot::default()
        },
    );
    lockfile
}

fn host_row(lockfile: &Lockfile) -> &LockedPackage {
    lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
        .find(|package| package.name == "host")
        .expect("the host is locked")
}

#[test]
fn an_optional_dependency_edge_round_trips_through_the_fast_reader() {
    let lockfile = lockfile_with_a_dependency_edge(true);

    let encoded = lockfile
        .to_toml()
        .expect("serialize an optional dependency edge");
    let decoded = crate::toml_reader::try_parse_lockfile_fast(&encoded)
        .expect("the fast reader parses optional dependency edges without the serde fallback");

    assert!(
        encoded.contains("optional-dependencies = [\"child\"]"),
        "{encoded}"
    );
    assert_eq!(host_row(&decoded).optional_dependencies, ["child"]);
    assert_eq!(decoded, Lockfile::from_toml(&encoded).unwrap());
    assert!(
        !lockfile_with_a_dependency_edge(false)
            .to_toml()
            .unwrap()
            .contains("optional-dependencies"),
        "a row without optional edges writes no key"
    );
}

#[test]
fn a_lockfile_records_optional_dependency_edges_only_from_version_14_and_only_for_its_slots() {
    let older = at_version(lockfile_with_a_dependency_edge(true), 13);
    let write_error = older
        .to_toml()
        .expect_err("a version 13 writer records no optional dependency edges");
    let current = lockfile_with_a_dependency_edge(true).to_toml().unwrap();
    let read_error = Lockfile::from_toml(&current.replacen(
        &format!("lockfile-version = {LOCKFILE_VERSION}"),
        "lockfile-version = 13",
        1,
    ))
    .expect_err("a version 13 file records none either");
    for error in [write_error, read_error] {
        assert!(error.to_string().contains("optional dependency"), "{error}");
    }
    let at_14 = at_version(lockfile_with_a_dependency_edge(true), 14);
    let decoded = Lockfile::from_toml(&at_14.to_toml().expect("a version 14 writer keeps them"))
        .expect("a version 14 reader takes them");
    assert_eq!(host_row(&decoded).optional_dependencies, ["child"]);

    let host_index = |lockfile: &Lockfile| {
        lockfile
            .packages
            .iter()
            .position(|package| package.name == "host")
            .expect("the host is locked")
    };
    for (case, slots) in [
        ("an unknown slot", vec!["missing"]),
        ("a repeated slot", vec!["child", "child"]),
    ] {
        let mut malformed = lockfile_with_a_dependency_edge(true);
        let host = host_index(&malformed);
        malformed.packages[host].optional_dependencies =
            slots.iter().map(|slot| slot.to_string()).collect();
        let raw = toml::to_string_pretty(&malformed).expect("serialize the malformed fixture");
        malformed.to_toml().expect_err(case);
        Lockfile::from_toml(&raw).expect_err(case);
    }
}

#[test]
fn optional_dependency_slots_must_be_listed_in_order() {
    let mut lockfile = lockfile_with_a_dependency_edge(true);
    let another_id = instance_id("root/host/another");
    lockfile.add_package(LockedPackage {
        instance_id: Some(another_id),
        name: "another".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        optional: true,
        ..LockedPackage::default()
    });
    let host = lockfile
        .packages
        .iter()
        .position(|package| package.name == "host")
        .expect("the host is locked");
    lockfile.packages[host]
        .dependencies
        .push("another@1.0.0".to_string());
    lockfile.packages[host]
        .dependency_targets
        .insert("another".to_string(), another_id);
    lockfile.packages[host].optional_dependencies =
        vec!["another".to_string(), "child".to_string()];
    lockfile
        .to_toml()
        .expect("the same slots in order validate");

    lockfile.packages[host].optional_dependencies.reverse();
    let raw = toml::to_string_pretty(&lockfile).expect("serialize the reversed slots");
    let error = lockfile
        .to_toml()
        .expect_err("slots out of order don't validate");
    Lockfile::from_toml(&raw).expect_err("nor do they read");

    assert!(error.to_string().contains("optional"), "{error}");
}

#[test]
fn the_workspace_package_id_covers_optional_dependency_edges_from_version_14() {
    let required = host_row(&lockfile_with_a_dependency_edge(false)).clone();
    let mut optional = host_row(&lockfile_with_a_dependency_edge(true)).clone();
    optional.optional = false;

    for version in [LOCKFILE_VERSION, LOCKFILE_VERSION_WITH_VERIFIED_LIBC] {
        assert_ne!(
            crate::model::workspace_package_id_for_version(&required, version),
            crate::model::workspace_package_id_for_version(&optional, version),
            "version {version}"
        );
    }
    assert_eq!(
        crate::model::workspace_package_id_for_version(
            &optional,
            LOCKFILE_VERSION_WITH_RANGE_PATCHES
        ),
        crate::model::workspace_package_id_for_version(&optional, 14),
        "a row has one sha256 address from version 14 through version 16"
    );
    assert_eq!(
        crate::model::workspace_package_id_for_version(
            &required,
            LOCKFILE_VERSION_WITH_RANGE_PATCHES
        ),
        crate::model::workspace_package_id_for_version(&required, 14),
        "a row without optional dependency edges keeps its version 14 address through version 16"
    );
    assert!(
        crate::model::workspace_package_id_for_version(&optional, LOCKFILE_VERSION)
            .starts_with(&format!("{}@{}#", optional.name, optional.version)),
        "version 17 uses readable <name>@<version>#<32-hex> addresses"
    );
}

#[test]
fn moving_a_lockfile_below_version_14_drops_its_optional_dependency_edges() {
    let union = workspace_union(
        LOCKFILE_VERSION,
        vec![("packages/app", lockfile_with_a_dependency_edge(true))],
    );
    let mut older = union.as_lockfile().clone();
    older
        .set_lockfile_version(LOCKFILE_VERSION_WITH_VERIFIED_LIBC)
        .expect("move the union to schema 14");
    let at_14 = rewritten_union(&older);
    assert_eq!(
        host_row(at_14.as_lockfile()).optional_dependencies,
        ["child"]
    );

    older
        .set_lockfile_version(LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES)
        .expect("move the union to schema 13");
    let at_13 = rewritten_union(&older);
    assert!(
        host_row(at_13.as_lockfile())
            .optional_dependencies
            .is_empty()
    );
}

#[test]
fn the_upgradable_version_waits_for_dependency_edges_an_older_lockfile_left_unflagged() {
    for older in [
        LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES,
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
    ] {
        assert_eq!(
            at_version(lockfile_with_a_dependency_edge(false), older).upgradable_version(),
            LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
            "version {older}: any dependency edge may be an optional one"
        );
    }
}

#[test]
fn upgrading_an_older_union_whose_importers_are_all_replaced_records_optional_peer_edges() {
    let union = workspace_union(
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        vec![("packages/one", exact_lockfile_with_ambient_peer(true))],
    );
    let retained = BTreeSet::from(["packages/one".to_string()]);
    let replacements = BTreeMap::from([(
        "packages/one".to_string(),
        lockfile_with_an_optional_peer_edge(),
    )]);

    let updated = union
        .upgrade_workspace_importers(&retained, replacements)
        .expect("upgrade the union");

    assert_eq!(updated.metadata.lockfile_version, LOCKFILE_VERSION);
    assert!(projected_consumer_edges(&rewritten_union(&updated), "packages/one")[0].optional);
}

#[test]
fn upgrading_an_older_union_keeps_its_version_while_a_retained_importer_has_peer_edges() {
    let union = workspace_union(
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        vec![
            ("packages/one", exact_lockfile_with_ambient_peer(true)),
            ("packages/two", exact_lockfile_with_ambient_peer(true)),
        ],
    );
    let retained: BTreeSet<String> = union.as_lockfile().importers.keys().cloned().collect();
    let replacements = BTreeMap::from([(
        "packages/two".to_string(),
        lockfile_with_an_optional_peer_edge(),
    )]);

    let updated = union
        .upgrade_workspace_importers(&retained, replacements)
        .expect("upgrade the union");

    assert_eq!(
        updated.metadata.lockfile_version, LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        "packages/one's peer edges were never flagged"
    );
    let updated = rewritten_union(&updated);
    assert!(
        projected_consumer_edges(&updated, "packages/two")[0].optional,
        "the replaced importer keeps the edges it flags"
    );
}

#[test]
fn upgrading_an_older_union_records_optional_peer_edges_when_retained_importers_have_none() {
    let union = workspace_union(
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        vec![
            (
                "packages/one",
                without_peer_edges(exact_lockfile_with_ambient_peer(true)),
            ),
            ("packages/two", exact_lockfile_with_ambient_peer(true)),
        ],
    );
    let retained: BTreeSet<String> = union.as_lockfile().importers.keys().cloned().collect();
    let replacements = BTreeMap::from([(
        "packages/two".to_string(),
        lockfile_with_an_optional_peer_edge(),
    )]);

    let updated = union
        .upgrade_workspace_importers(&retained, replacements)
        .expect("upgrade the union");

    assert_eq!(updated.metadata.lockfile_version, LOCKFILE_VERSION);
    assert!(projected_consumer_edges(&rewritten_union(&updated), "packages/two")[0].optional);
}

#[test]
fn updating_an_older_union_without_upgrading_keeps_its_version() {
    let union = workspace_union(
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC,
        vec![("packages/one", exact_lockfile_with_ambient_peer(true))],
    );
    let retained = BTreeSet::from(["packages/one".to_string()]);
    let replay = BTreeMap::from([(
        "packages/one".to_string(),
        at_version(exact_lockfile_with_ambient_peer(true), 14),
    )]);
    assert_eq!(
        union
            .update_workspace_importers(&retained, replay)
            .expect("update the union"),
        *union.as_lockfile(),
        "a frozen install compares the same rows"
    );

    let resolved = BTreeMap::from([(
        "packages/one".to_string(),
        lockfile_with_an_optional_peer_edge(),
    )]);
    let updated = union
        .update_workspace_importers(&retained, resolved)
        .expect("update the union");
    assert_eq!(
        updated.metadata.lockfile_version,
        LOCKFILE_VERSION_WITH_VERIFIED_LIBC
    );
    assert_ne!(
        updated,
        *union.as_lockfile(),
        "rows resolved again keep the edges they flag, so a frozen install sees the change"
    );
}

#[test]
fn current_workspace_schema_rejects_importer_package_unreachable_from_every_exact_root() {
    let mut union = Lockfile::new();
    union
        .absorb_importer("packages/app", exact_lockfile_with_orphan())
        .expect("build malformed workspace union fixture");

    let error = union
        .to_toml()
        .expect_err("writer must reject an unreachable importer package instance");

    assert!(
        error
            .to_string()
            .contains("package \"orphan\" in workspace importer \"packages/app\" is unreachable from every exact root")
    );
}

/// A project with a dependency and a peer on `provider`, which no dependency
/// declares, whose root resolution names `package` from `source`, with that
/// row's own dependency.
fn lockfile_with_a_peer_root(package: &str, source: &str) -> Lockfile {
    let registry = "registry+https://registry.npmjs.org";
    let consumer_id = instance_id("root/consumer");
    let provider_id = instance_id("root/provider");
    let leaf_id = instance_id("root/provider/leaf");
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(consumer_id),
        name: "consumer".to_string(),
        version: "1.0.0".to_string(),
        source: Some(registry.to_string()),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: Some(provider_id),
        name: package.to_string(),
        version: "1.0.0".to_string(),
        source: Some(source.to_string()),
        integrity: (source.starts_with("tarball+") || source.starts_with("git+"))
            .then(|| VALID_SHA512_SRI.to_string()),
        manifest_fingerprint: source
            .starts_with("directory+")
            .then(|| format!("sha256-{}", "ab".repeat(32))),
        dependencies: vec!["leaf@1.0.0".to_string()],
        dependency_targets: BTreeMap::from([("leaf".to_string(), leaf_id)]),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: Some(leaf_id),
        name: "leaf".to_string(),
        version: "1.0.0".to_string(),
        source: Some(registry.to_string()),
        ..LockedPackage::default()
    });
    lockfile.root_resolutions.insert(
        "consumer".to_string(),
        LockedRootResolution {
            instance_id: Some(consumer_id),
            package: "consumer".to_string(),
            version: "1.0.0".to_string(),
            source: Some(registry.to_string()),
        },
    );
    lockfile.root_resolutions.insert(
        "provider".to_string(),
        LockedRootResolution {
            instance_id: Some(provider_id),
            package: package.to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
        },
    );
    lockfile.importers.insert(
        ".".to_string(),
        ImporterSnapshot {
            dependencies: BTreeMap::from([("consumer".to_string(), "1.0.0".to_string())]),
            peer_dependencies: BTreeMap::from([("provider".to_string(), "^1.0.0".to_string())]),
            auto_install_peers: Some(true),
            ..ImporterSnapshot::default()
        },
    );
    lockfile
}

#[test]
fn an_importers_own_workspace_peer_is_a_root_its_closure_validates_from() {
    let lockfile = lockfile_with_a_peer_root("provider", "directory+../provider");

    let encoded = lockfile.to_toml().expect("serialize an own workspace peer");
    assert_eq!(Lockfile::from_toml(&encoded).unwrap(), lockfile);

    let mut union = Lockfile::new();
    union
        .absorb_importer("packages/app", lockfile)
        .expect("absorb the importer");
    union
        .to_toml()
        .expect("a workspace importer's own peer validates too");
}

#[test]
fn a_peer_named_root_makes_only_the_workspace_member_of_that_name_reachable() {
    for (package, source) in [
        ("evil", "registry+https://registry.npmjs.org"),
        ("provider", "registry+https://registry.npmjs.org"),
        ("provider", "tarball+https://example.com/provider.tgz"),
        (
            "provider",
            "git+https://github.com/acme/provider.git#779219540f66cecaa159da32b3b8936697ba10a7",
        ),
        ("evil", "directory+../evil"),
    ] {
        let lockfile = lockfile_with_a_peer_root(package, source);
        let raw = toml::to_string_pretty(&lockfile).expect("serialize the forged fixture");

        let write_error = lockfile
            .to_toml()
            .expect_err("the writer must reject a forged peer root");
        let read_error =
            Lockfile::from_toml(&raw).expect_err("the reader must reject a forged peer root");
        let mut union = Lockfile::new();
        union
            .absorb_importer("packages/app", lockfile)
            .expect("absorb the forged importer");
        let union_error = union
            .to_toml()
            .expect_err("a workspace union must reject a forged peer root");

        for error in [write_error, read_error, union_error] {
            assert!(
                error
                    .to_string()
                    .contains("is unreachable from every exact root"),
                "{package} from {source}: {error}"
            );
        }
    }
}

#[test]
fn current_schema_rejects_dangling_dependency_instance_target() {
    let parent_id = instance_id("root/parent");
    let missing_id = instance_id("missing");
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(parent_id),
        name: "parent".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        dependencies: vec!["child@1.0.0".to_string()],
        dependency_targets: BTreeMap::from([("child".to_string(), missing_id)]),
        ..LockedPackage::default()
    });

    let error = lockfile
        .to_toml()
        .expect_err("dangling instance target must fail");

    assert!(error.to_string().contains("references missing instance"));
}

#[test]
fn current_schema_rejects_dependency_metadata_that_disagrees_with_target() {
    let parent_id = instance_id("root/parent");
    let child_id = instance_id("root/parent/child");
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(parent_id),
        name: "parent".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        dependencies: vec!["child@2.0.0".to_string()],
        dependency_targets: BTreeMap::from([("child".to_string(), child_id)]),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: Some(child_id),
        name: "child".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });

    let error = lockfile
        .to_toml()
        .expect_err("denormalized target metadata must fail");

    assert!(error.to_string().contains("metadata disagrees"));
}

#[test]
fn current_schema_accepts_exact_source_dependency_identity() {
    let parent_id = instance_id("root/parent");
    let child_id = instance_id("root/parent/child");
    let child_source = Source::Directory {
        path: "packages/child".to_string(),
    };
    let child_source_id = child_source.source_id();
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(parent_id),
        name: "parent".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        dependencies: vec![format!("child@{child_source_id}")],
        dependency_targets: BTreeMap::from([("child".to_string(), child_id)]),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: Some(child_id),
        name: "child".to_string(),
        version: "1.0.0".to_string(),
        source: Some(child_source.to_string()),
        unpacked_size: None,
        manifest_fingerprint: Some(format!("sha256-{}", "a".repeat(64))),
        ..LockedPackage::default()
    });
    lockfile.root_resolutions.insert(
        "parent".to_string(),
        LockedRootResolution {
            instance_id: Some(parent_id),
            package: "parent".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
        },
    );

    let encoded = lockfile
        .to_toml()
        .expect("source-backed dependency identity must serialize");
    let decoded =
        Lockfile::from_toml(&encoded).expect("source-backed dependency identity must deserialize");

    assert_eq!(decoded, lockfile);
}

#[test]
fn current_schema_rejects_package_without_instance_id() {
    let mut lockfile = Lockfile::new();
    lockfile.packages.push(LockedPackage {
        name: "package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });

    let error = lockfile
        .to_toml()
        .expect_err("current package rows must carry exact instance IDs");

    assert!(error.to_string().contains("missing instance-id"));
}

#[test]
fn legacy_schema_rejects_root_instance_id() {
    let mut lockfile = legacy_lockfile();
    lockfile.root_resolutions.insert(
        "package".to_string(),
        LockedRootResolution {
            instance_id: Some(instance_id("root/package")),
            package: "package".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
        },
    );

    let error = lockfile
        .to_toml()
        .expect_err("legacy lockfiles must reject v13-only root metadata");

    assert!(error.to_string().contains("root resolution"));
    assert!(error.to_string().contains("instance-id"));
}

#[test]
fn current_schema_rejects_malformed_package_source() {
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(instance_id("root/package")),
        name: "package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("unsupported+attacker-controlled".to_string()),
        ..LockedPackage::default()
    });

    let error = lockfile
        .to_toml()
        .expect_err("malformed package sources must fail at the lockfile boundary");

    assert!(error.to_string().contains("invalid source"));
}

#[test]
fn current_schema_rejects_duplicate_instance_id() {
    let duplicate_id = instance_id("duplicate");
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(duplicate_id),
        name: "alpha".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: Some(duplicate_id),
        name: "beta".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });

    let error = lockfile
        .to_toml()
        .expect_err("instance IDs must identify exactly one graph row");

    assert!(error.to_string().contains("duplicate package instance-id"));
}

#[test]
fn current_schema_rejects_dangling_peer_instance_target() {
    let consumer_id = instance_id("root/consumer");
    let runtime_id = instance_id("root/consumer/runtime");
    let missing_id = instance_id("missing");
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(consumer_id),
        name: "consumer".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        peer_edges: vec![lpm_common::PeerEdge::registry(
            "runtime", "runtime", "1.0.0",
        )],
        peer_targets: BTreeMap::from([("runtime".to_string(), missing_id)]),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: Some(runtime_id),
        name: "runtime".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });

    let error = lockfile
        .to_toml()
        .expect_err("dangling peer instance target must fail");

    assert!(error.to_string().contains("references missing instance"));
}

#[test]
fn current_schema_rejects_root_metadata_that_disagrees_with_target() {
    let package_id = instance_id("root/package");
    let mut lockfile = Lockfile::new();
    lockfile.add_package(LockedPackage {
        instance_id: Some(package_id),
        name: "package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    lockfile.root_resolutions.insert(
        "package".to_string(),
        LockedRootResolution {
            instance_id: Some(package_id),
            package: "package".to_string(),
            version: "2.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
        },
    );

    let error = lockfile
        .to_toml()
        .expect_err("root metadata must agree with its exact target");

    assert!(error.to_string().contains("metadata disagrees"));
}

#[test]
fn toml_preserves_same_artifact_rows_with_distinct_instance_ids() {
    let first_id = instance_id("root/first/plugin");
    let second_id = instance_id("root/second/plugin");
    let mut lockfile = Lockfile::new();
    for instance_id in [first_id, second_id] {
        lockfile.add_package(LockedPackage {
            instance_id: Some(instance_id),
            name: "plugin".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            ..LockedPackage::default()
        });
    }
    for (local_name, instance_id) in [("first", first_id), ("second", second_id)] {
        lockfile.root_resolutions.insert(
            local_name.to_string(),
            LockedRootResolution {
                instance_id: Some(instance_id),
                package: "plugin".to_string(),
                version: "1.0.0".to_string(),
                source: Some("registry+https://registry.npmjs.org".to_string()),
            },
        );
    }

    let encoded = lockfile
        .to_toml()
        .expect("serialize duplicate artifact rows");
    let decoded = Lockfile::from_toml(&encoded).expect("parse duplicate artifact rows");
    let decoded_ids = decoded
        .packages
        .iter()
        .map(|package| package.instance_id.expect("validated instance ID"))
        .collect::<BTreeSet<_>>();

    assert_eq!(decoded_ids, BTreeSet::from([first_id, second_id]));
}

#[test]
fn workspace_projection_rejects_dependency_target_slot_without_edge() {
    let parent_id = instance_id("root/parent");
    let child_id = instance_id("root/parent/child");
    let mut standalone = Lockfile::new();
    standalone.add_package(LockedPackage {
        instance_id: Some(parent_id),
        name: "parent".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        dependency_targets: BTreeMap::from([("child".to_string(), child_id)]),
        ..LockedPackage::default()
    });
    standalone.add_package(LockedPackage {
        instance_id: Some(child_id),
        name: "child".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    let mut union = Lockfile::new();
    union
        .absorb_importer("packages/app", standalone)
        .expect("absorb malformed in-memory importer");

    let error = union
        .project_importer("packages/app")
        .expect_err("dependency target without an edge must fail without panicking");

    assert!(error.to_string().contains("dependency-target slots"));
}

#[test]
fn workspace_projection_rejects_peer_edge_without_target_slot() {
    let parent_id = instance_id("root/parent");
    let peer_id = instance_id("root/parent/runtime");
    let mut standalone = Lockfile::new();
    standalone.add_package(LockedPackage {
        instance_id: Some(parent_id),
        name: "parent".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        peer_edges: vec![lpm_common::PeerEdge::registry(
            "runtime", "runtime", "1.0.0",
        )],
        ..LockedPackage::default()
    });
    standalone.add_package(LockedPackage {
        instance_id: Some(peer_id),
        name: "runtime".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    let mut union = Lockfile::new();
    union
        .absorb_importer("packages/app", standalone)
        .expect("absorb malformed in-memory importer");

    let error = union
        .project_importer("packages/app")
        .expect_err("peer edge without a target must fail without panicking");

    assert!(error.to_string().contains("peer-target slots"));
}

#[test]
fn workspace_union_rejects_dependency_target_outside_importer_projection() {
    let parent_id = instance_id("packages/app/parent");
    let child_id = instance_id("packages/app/parent/child");
    let mut app = Lockfile::new();
    app.add_package(LockedPackage {
        instance_id: Some(parent_id),
        name: "parent".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        dependencies: vec!["child@1.0.0".to_string()],
        dependency_targets: BTreeMap::from([("child".to_string(), child_id)]),
        ..LockedPackage::default()
    });
    app.add_package(LockedPackage {
        instance_id: Some(child_id),
        name: "child".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    let other_id = instance_id("packages/other/package");
    let mut other = Lockfile::new();
    other.add_package(LockedPackage {
        instance_id: Some(other_id),
        name: "other".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    let mut union = Lockfile::new();
    union
        .absorb_importer("packages/app", app)
        .expect("absorb app importer");
    union
        .absorb_importer("packages/other", other)
        .expect("absorb other importer");
    let child_address = union.importers["packages/app"]
        .locked_packages
        .iter()
        .find(|id| union.workspace_packages[*id].instance_id == Some(child_id))
        .cloned()
        .expect("child package address");
    union
        .importers
        .get_mut("packages/app")
        .expect("app importer")
        .locked_packages
        .retain(|id| id != &child_address);

    let error = union
        .to_toml()
        .expect_err("dependency target outside the importer projection must fail");

    assert!(error.to_string().contains("references missing instance"));
    assert!(error.to_string().contains("packages/app"));
}

fn lockfile_with_verified_provenance() -> (Lockfile, PackageKey, LockedProvenance) {
    let mut lockfile = legacy_lockfile();
    let package = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "axios".to_string(),
        version: "1.14.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        integrity: Some(
            "sha512-3Y8yrqLSwjuzpXuZ0oIYZ/XGgLwUIBU3uLvbcpb0pidD9ctpShJd43KSlEEkVQg6DS0G9NKyzOvBfUtDKEyHvQ=="
                .to_string(),
        ),
        ..LockedPackage::default()
    };
    let key = package.package_key();
    lockfile.add_package(package);
    let evidence = LockedProvenance {
        snapshot: lpm_common::ProvenanceSnapshot {
            present: true,
            publisher: Some("github:axios/axios".to_string()),
            workflow_path: Some(".github/workflows/publish.yml".to_string()),
            workflow_ref: Some("refs/tags/v1.14.0".to_string()),
            attestation_cert_sha256: Some("sha256-leaf".to_string()),
        },
        subject_name: "pkg:npm/axios@1.14.0".to_string(),
        subject_sha512: "dd8f32aea2d2c23bb3a57b99d2821867f5c680bc14201537b8bbdb7296f4a62743f5cb694a125de3729294412455083a0d2d06f4d2b2ccebc17d4b43284c87bd".to_string(),
        integrated_time_secs: 1_700_000_000,
        log_id: "rekor-log".to_string(),
        log_index: 42,
        bundle_sha256: format!("sha256-{}", "ab".repeat(32)),
    };
    lockfile.set_verified_provenance(&key, evidence.clone());
    (lockfile, key, evidence)
}

#[test]
fn verified_provenance_round_trips_through_toml() {
    let (lockfile, key, evidence) = lockfile_with_verified_provenance();

    let toml = lockfile.to_toml().expect("serialize provenance evidence");
    let from_toml = Lockfile::from_toml(&toml).expect("parse provenance evidence");
    assert_eq!(from_toml.verified_provenance(&key), Some(&evidence));
}

#[test]
fn from_toml_rejects_orphan_provenance_entry() {
    let (lockfile, key, _) = lockfile_with_verified_provenance();
    let toml = lockfile
        .to_toml()
        .expect("serialize valid provenance evidence")
        .replace(&key.lockfile_id(), "orphan@9.9.9#r-deadbeefdeadbeef");

    let error = Lockfile::from_toml(&toml).expect_err("orphan evidence must be rejected");
    assert!(
        error
            .to_string()
            .contains("does not match any locked package"),
        "unexpected error: {error}"
    );
}

#[test]
fn from_toml_rejects_empty_required_provenance_field() {
    let (lockfile, _, _) = lockfile_with_verified_provenance();
    let toml = lockfile
        .to_toml()
        .expect("serialize valid provenance evidence")
        .replace(
            "subject-name = \"pkg:npm/axios@1.14.0\"",
            "subject-name = \"\"",
        );

    let error = Lockfile::from_toml(&toml).expect_err("empty subject must be rejected");
    assert!(
        error.to_string().contains("empty required subject-name"),
        "unexpected error: {error}"
    );
}

#[test]
fn from_toml_rejects_negative_provenance_log_index() {
    let (lockfile, _, _) = lockfile_with_verified_provenance();
    let toml = lockfile
        .to_toml()
        .expect("serialize valid provenance evidence")
        .replace("log-index = 42", "log-index = -1");

    let error = Lockfile::from_toml(&toml).expect_err("negative log index must be rejected");
    assert!(
        error.to_string().contains("invalid log-index"),
        "unexpected error: {error}"
    );
}

#[test]
fn from_toml_rejects_provenance_bound_to_wrong_tarball_digest() {
    let (lockfile, _, _) = lockfile_with_verified_provenance();
    let toml = lockfile
        .to_toml()
        .expect("serialize valid provenance evidence")
        .replace(
            "dd8f32aea2d2c23bb3a57b99d2821867f5c680bc14201537b8bbdb7296f4a62743f5cb694a125de3729294412455083a0d2d06f4d2b2ccebc17d4b43284c87bd",
            &"00".repeat(64),
        );

    let error = Lockfile::from_toml(&toml).expect_err("mismatched digest must be rejected");
    assert!(
        error
            .to_string()
            .contains("subject-sha512 does not match the locked package integrity"),
        "unexpected error: {error}"
    );
}

#[test]
fn dependency_node_engine_round_trips_through_toml() {
    let mut lf = sample_lockfile();
    lf.packages[0].node_engine = Some(">=22 <23".to_string());

    let toml = lf.to_toml().expect("serialize dependency Node engine");
    let parsed = Lockfile::from_toml(&toml).expect("parse dependency Node engine");

    assert_eq!(parsed.packages[0].node_engine.as_deref(), Some(">=22 <23"));
}

#[test]
fn dependency_node_engine_metadata_requires_toml_fallback() {
    let mut lf = sample_lockfile();
    lf.packages[0].node_engine = Some(">=22".to_string());
}

#[test]
fn toml_output_is_readable() {
    let lf = sample_lockfile();
    let toml_str = lf.to_toml().unwrap();

    assert!(toml_str.contains("[metadata]"));
    assert!(toml_str.contains(&format!(
        "lockfile-version = {}",
        LOCKFILE_VERSION_WITH_STRUCTURED_PEERS
    )));
    assert!(toml_str.contains("[[packages]]"));
    assert!(toml_str.contains("@lpm.dev/neo.highlight"));
    assert!(toml_str.contains("react"));
}

#[test]
fn importer_snapshots_round_trip_dependency_sections() {
    let mut lf = legacy_lockfile();
    let importer = ImporterSnapshot {
        dependencies: BTreeMap::from([("react".to_string(), "^19.0.0".to_string())]),
        dev_dependencies: BTreeMap::from([("vitest".to_string(), "^4.0.0".to_string())]),
        optional_dependencies: BTreeMap::from([("fsevents".to_string(), "^2.3.3".to_string())]),
        peer_dependencies: BTreeMap::from([("typescript".to_string(), ">=5".to_string())]),
        workspace_root_peer_providers_fingerprint: Some("sha256-workspace-root".to_string()),
        ..ImporterSnapshot::default()
    };
    lf.importers.insert(".".to_string(), importer.clone());

    let toml = lf.to_toml().expect("serialize importer snapshot");
    assert!(
        toml.contains("[importers.\".\".dependencies]")
            && toml.contains("[importers.\".\".dev-dependencies]")
            && toml.contains("[importers.\".\".optional-dependencies]")
            && toml.contains("[importers.\".\".peer-dependencies]")
            && toml.contains("workspace-root-peer-providers-fingerprint"),
        "lockfile must serialize importer dependency sections, got:\n{toml}"
    );

    let parsed = Lockfile::from_toml(&toml).expect("parse importer snapshot");
    assert_eq!(parsed.importers.get(".").unwrap(), &importer);
}

#[test]
fn patch_records_round_trip_through_toml() {
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "lodash".to_string(),
        version: "4.17.21".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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
    });

    lf.patches.insert(
        "lodash@4.17.21".to_string(),
        LockfilePatch {
            path: "patches/lodash@4.17.21.patch".to_string(),
            sha256: "sha256-0123456789abcdef".to_string(),
            original_integrity: Some("sha512-original".to_string()),
            applied: BTreeMap::new(),
        },
    );
    let toml = lf.to_toml().expect("serialize patch records");
    assert!(
        toml.contains("[patches.\"lodash@4.17.21\"]")
            && toml.contains("path = \"patches/lodash@4.17.21.patch\"")
            && toml.contains("sha256 = \"sha256-0123456789abcdef\"")
            && toml.contains("original-integrity = \"sha512-original\""),
        "lockfile must serialize patch evidence, got:\n{toml}"
    );
    let parsed = Lockfile::from_toml(&toml).expect("parse patch records");
    assert_eq!(parsed.patches, lf.patches);
}

/// Every default `lpm install` writes a lockfile produced by
/// greedy-fusion — the field was previously hardcoded to "pubgrub".
/// The constructor must round-trip the resolver name
/// the dispatch site picked, AND the bare `Lockfile::new()` default
/// must agree with the install default so test/library callers
/// don't quietly retag a fresh lockfile as pubgrub.
#[test]
fn new_with_resolver_records_resolver_name() {
    for name in ["greedy-fusion", "greedy", "pubgrub"] {
        let lf = Lockfile::new_with_resolver(name);
        assert_eq!(
            lf.metadata.resolved_with.as_deref(),
            Some(name),
            "Lockfile::new_with_resolver must round-trip the resolver name verbatim",
        );
    }

    let default = Lockfile::new();
    assert_eq!(
        default.metadata.resolved_with.as_deref(),
        Some(DEFAULT_RESOLVED_WITH),
    );
    assert_eq!(DEFAULT_RESOLVED_WITH, "greedy-fusion");
}

#[test]
fn auto_isolated_peer_conflicts_metadata_round_trips_when_true() {
    let mut lf = legacy_lockfile();
    lf.metadata.auto_isolated_peer_conflicts = true;

    let toml = lf.to_toml().unwrap();
    assert!(
        toml.contains("auto-isolated-peer-conflicts = true"),
        "true auto-isolated metadata must serialize: {toml}"
    );

    let parsed = Lockfile::from_toml(&toml).unwrap();
    assert!(parsed.metadata.auto_isolated_peer_conflicts);
}

#[test]
fn auto_isolated_peer_conflicts_metadata_defaults_false_and_is_skipped() {
    let lf = legacy_lockfile();

    let toml = lf.to_toml().unwrap();
    assert!(
        !toml.contains("auto-isolated-peer-conflicts"),
        "false auto-isolated metadata must stay out of ordinary lockfiles: {toml}"
    );

    let parsed = Lockfile::from_toml(
        r#"
[metadata]
lockfile-version = 2
resolved-with = "greedy-fusion"
"#,
    )
    .unwrap();
    assert!(!parsed.metadata.auto_isolated_peer_conflicts);
}

#[test]
fn catalog_snapshots_roundtrip_when_present() {
    let mut lf = legacy_lockfile();
    lf.catalogs.insert(
        "default".to_string(),
        BTreeMap::from([(
            "react".to_string(),
            CatalogSnapshotEntry {
                specifier: "^18.2.0".to_string(),
                version: "18.3.1".to_string(),
                reference: "catalog:".to_string(),
            },
        )]),
    );

    let toml = lf.to_toml().unwrap();
    assert!(
        toml.contains("[catalogs.default.react]"),
        "catalog snapshot must serialize as a top-level catalogs table: {toml}"
    );

    let parsed = Lockfile::from_toml(&toml).unwrap();
    assert_eq!(parsed.catalogs, lf.catalogs);
}

#[test]
fn catalog_snapshots_are_additive_and_skipped_when_empty() {
    let lf = legacy_lockfile();

    let toml = lf.to_toml().unwrap();
    assert!(
        !toml.contains("[catalogs"),
        "ordinary lockfiles should not serialize an empty catalog snapshot: {toml}"
    );

    let parsed = Lockfile::from_toml(
        r#"
[metadata]
lockfile-version = 2
resolved-with = "greedy-fusion"
"#,
    )
    .unwrap();
    assert!(parsed.catalogs.is_empty());
}

#[test]
fn packages_sorted_by_name() {
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "zlib".to_string(),
        version: "1.0.0".to_string(),
        source: None,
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "alpha".to_string(),
        version: "2.0.0".to_string(),
        source: None,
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });

    assert_eq!(lf.packages[0].name, "alpha");
    assert_eq!(lf.packages[1].name, "zlib");
}

#[test]
fn find_package_by_name() {
    let lf = sample_lockfile();
    let pkg = lf.find_package("react").unwrap();
    assert_eq!(pkg.version, "999.999.999");
    assert!(lf.find_package("nonexistent").is_none());
}

#[test]
fn a_tarball_url_with_a_query_or_fragment_is_not_a_recordable_hint() {
    assert!(crate::is_recordable_tarball_hint(
        "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
    ));
    for url in [
        "https://cdn.example/lodash/-/lodash-4.17.21.tgz?sig=value",
        "https://cdn.example/lodash/-/lodash-4.17.21.tgz?",
        "https://cdn.example/lodash/-/lodash-4.17.21.tgz#value",
        "https://user:secret@cdn.example/lodash/-/lodash-4.17.21.tgz",
        "https://token@cdn.example/lodash/-/lodash-4.17.21.tgz",
    ] {
        assert!(!crate::is_recordable_tarball_hint(url), "{url}");
    }
}

#[test]
fn tarball_roundtrips_when_present() {
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "lodash".to_string(),
        version: "4.17.21".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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
        tarball: Some("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz".to_string()),
    });

    let toml_str = lf.to_toml().unwrap();
    // Serialized form must include the new field when populated.
    assert!(
        toml_str.contains("tarball = \"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz\""),
        "expected tarball field in serialized TOML, got:\n{toml_str}"
    );

    let parsed = Lockfile::from_toml(&toml_str).unwrap();
    assert_eq!(lf, parsed);
    assert_eq!(
        parsed.packages[0].tarball.as_deref(),
        Some("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
    );
}

#[test]
fn unpacked_size_roundtrips_without_changing_package_identity() {
    let mut lockfile = legacy_lockfile();
    let mut package = sample_lockfile().packages.remove(0);
    let identity_without_hint =
        crate::model::workspace_package_id_for_test(&package, lockfile.metadata.lockfile_version);
    package.unpacked_size = std::num::NonZeroU64::new(184_624_992);
    let identity_with_hint =
        crate::model::workspace_package_id_for_test(&package, lockfile.metadata.lockfile_version);
    lockfile.add_package(package);

    let encoded = lockfile.to_toml().unwrap();
    assert!(encoded.contains("unpacked-size = 184624992"));
    let decoded = Lockfile::from_toml(&encoded).unwrap();
    assert_eq!(decoded, lockfile);
    assert_eq!(identity_with_hint, identity_without_hint);
}

#[test]
fn tarball_absent_keeps_old_lockfiles_byte_identical() {
    // `#[serde(skip_serializing_if = "Option::is_none")]` must
    // keep lockfiles byte-stable when no package has a tarball
    // URL — existing projects must be unaffected until they
    // re-run `lpm install`.
    let lf = sample_lockfile();
    let toml_str = lf.to_toml().unwrap();
    assert!(
        !toml_str.contains("tarball"),
        "lockfile with no tarball URLs must not emit a `tarball` field, got:\n{toml_str}"
    );

    let parsed = Lockfile::from_toml(&toml_str).unwrap();
    assert_eq!(lf, parsed);
    for pkg in &parsed.packages {
        assert_eq!(pkg.tarball, None);
    }
}

#[test]
fn tarball_mixed_population_roundtrips() {
    // Real-world rollout window: some entries have a tarball URL,
    // others don't. Per-package `None` must be preserved; `Some`
    // must round-trip with its value.
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "express".to_string(),
        version: "4.22.1".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None, // old entry, not yet re-resolved
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "lodash".to_string(),
        version: "4.17.21".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: Some("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz".to_string()),
    });

    let toml_str = lf.to_toml().unwrap();
    let parsed = Lockfile::from_toml(&toml_str).unwrap();
    assert_eq!(lf, parsed);

    let express = parsed.find_package("express").unwrap();
    assert_eq!(express.tarball, None);
    let lodash = parsed.find_package("lodash").unwrap();
    assert_eq!(
        lodash.tarball.as_deref(),
        Some("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
    );
}

#[test]
fn registry_signature_metadata_roundtrips_as_human_readable_toml() {
    let toml = r#"
[metadata]
lockfile-version = 3
resolved-with = "greedy-fusion"

[[packages]]
name = "signed-pkg"
version = "1.0.0"
source = "registry+https://registry.npmjs.org"
integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
registry-published-at = "2025-01-01T00:00:00.000Z"
dependencies = []

[[packages.registry-signatures]]
keyid = "SHA256:abc123"
sig = "MEUCIQDregistrySignature"
"#;

    let lf = Lockfile::from_toml(toml).unwrap();
    let package = &lf.packages[0];
    assert_eq!(
        package.registry_published_at.as_deref(),
        Some("2025-01-01T00:00:00.000Z")
    );
    assert_eq!(package.registry_signatures.len(), 1);
    assert_eq!(
        package.registry_signatures[0].keyid.as_deref(),
        Some("SHA256:abc123")
    );
    assert_eq!(
        package.registry_signatures[0].sig.as_deref(),
        Some("MEUCIQDregistrySignature")
    );

    let serialized = lf.to_toml().unwrap();

    assert!(
        serialized.contains("registry-published-at = \"2025-01-01T00:00:00.000Z\""),
        "registry publish timestamp must survive a lockfile roundtrip:\n{serialized}"
    );
    assert!(
        serialized.contains("[[packages.registry-signatures]]"),
        "registry signatures must remain nested under the package entry:\n{serialized}"
    );
    assert!(
        serialized.contains("keyid = \"SHA256:abc123\"")
            && serialized.contains("sig = \"MEUCIQDregistrySignature\""),
        "registry signature key id and payload must survive a lockfile roundtrip:\n{serialized}"
    );
}

#[test]
fn from_toml_rejects_empty_optional_strings() {
    for (field, snippet) in [
        ("tarball", "tarball = \"\""),
        ("source", "source = \"\""),
        ("integrity", "integrity = \"\""),
    ] {
        let toml_str = format!(
            r#"
[metadata]
lockfile-version = 1

[[packages]]
name = "bad-pkg"
version = "1.0.0"
{snippet}
"#
        );
        let err = Lockfile::from_toml(&toml_str).expect_err(&format!(
            "empty {field} must be rejected at TOML parse time"
        ));
        let msg = err.to_string();
        assert!(
            msg.contains(field) && msg.contains("empty") && msg.contains("bad-pkg"),
            "error for {field} should name field and package, got: {msg}"
        );
    }
}

#[test]
fn old_lockfile_without_tarball_field_parses() {
    // Forward-compat: old lockfiles without a tarball field must
    // parse cleanly (tarball = None).
    let toml_str = r#"
[metadata]
lockfile-version = 1
resolved-with = "pubgrub"

[[packages]]
name = "react"
version = "18.2.0"
source = "registry+https://registry.npmjs.org"
integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
dependencies = []
"#;
    let parsed = Lockfile::from_toml(toml_str).unwrap();
    assert_eq!(parsed.packages.len(), 1);
    assert_eq!(parsed.packages[0].tarball, None);
}

#[test]
fn reject_future_lockfile_version() {
    let toml_str = r#"
[metadata]
lockfile-version = 999

[[packages]]
name = "foo"
version = "1.0.0"
"#;
    let result = Lockfile::from_toml(toml_str);
    assert!(result.is_err());
}

#[test]
fn write_and_read_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lpm.lock");

    let lf = sample_lockfile();
    lf.write_to_file(&path).unwrap();

    assert!(path.exists());

    let read_back = Lockfile::read_from_file(&path).unwrap();
    assert_eq!(lf, read_back);
}

#[test]
fn authoritative_toml_reader_accepts_exact_limit_and_rejects_one_byte_over() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(LOCKFILE_NAME);
    let mut exact = sample_lockfile().to_toml().unwrap();
    exact.push('\n');
    exact.push('#');
    exact.extend(std::iter::repeat_n(
        ' ',
        TOML_LOCKFILE_SIZE_CAP_BYTES as usize - exact.len(),
    ));
    assert_eq!(exact.len() as u64, TOML_LOCKFILE_SIZE_CAP_BYTES);
    std::fs::write(&path, exact).unwrap();

    Lockfile::read_from_file(&path).expect("exactly-at-limit lockfile must load");
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(TOML_LOCKFILE_SIZE_CAP_BYTES + 1)
        .unwrap();
    let error = Lockfile::read_from_file(&path).expect_err("over-limit lockfile must fail");
    assert!(error.to_string().contains("exceeds"));
}

#[test]
fn a_lockfile_that_cannot_be_read_keeps_the_io_kind_and_path_through_every_reader() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(LOCKFILE_NAME);
    std::fs::create_dir(&path).unwrap();
    let read_failure = lpm_common::read_text_file_capped(&path, TOML_LOCKFILE_SIZE_CAP_BYTES)
        .expect_err("a directory is not a readable lockfile");
    assert_ne!(read_failure.kind(), std::io::ErrorKind::Other);

    for (reader, result) in [
        ("read_from_file", Lockfile::read_from_file(&path).err()),
        ("read_shared", Lockfile::read_shared(&path).err()),
        (
            "read_for_project",
            Lockfile::read_for_project(directory.path()).err(),
        ),
        (
            "locate_for_project",
            Lockfile::locate_for_project(directory.path()).err(),
        ),
    ] {
        let error = result.unwrap_or_else(|| panic!("{reader} must fail"));
        assert!(
            matches!(
                &error,
                LockfileError::Read { path: failed, kind, .. }
                    if failed == &path && *kind == read_failure.kind()
            ),
            "{reader}: {error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!("IO error: {read_failure}"),
            "{reader} keeps the message"
        );
    }
}

#[test]
fn write_to_file_refuses_content_over_limit_without_replacing_destination() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(LOCKFILE_NAME);
    std::fs::write(&path, b"original").unwrap();
    let mut lockfile = legacy_lockfile();
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "oversized".to_string(),
        version: "1.0.0".to_string(),
        tarball: Some(format!(
            "https://registry.npmjs.org/oversized/-/oversized-{}.tgz",
            "a".repeat(TOML_LOCKFILE_SIZE_CAP_BYTES as usize)
        )),
        ..Default::default()
    });

    let error = lockfile
        .write_to_file(&path)
        .expect_err("writer must not create a lockfile its reader rejects");

    assert!(error.to_string().contains("exceeds"));
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
}

#[test]
fn write_to_file_leaves_no_temporary_file_after_success() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lpm.lock");

    let lf = sample_lockfile();
    lf.write_to_file(&path).unwrap();

    assert!(path.exists());
    assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".lpm-")
    }));
}

#[cfg(unix)]
#[test]
fn write_to_file_does_not_follow_preplanted_temp_symlink() {
    use std::os::unix::fs::symlink;

    let project = tempfile::tempdir().unwrap();
    let external = tempfile::tempdir().unwrap();
    let path = project.path().join("lpm.lock");
    let tmp_path = path.with_extension("lock.tmp");
    let sentinel = external.path().join("sentinel");
    let original = b"external sentinel";
    std::fs::write(&sentinel, original).unwrap();
    symlink(&sentinel, &tmp_path).unwrap();

    sample_lockfile().write_to_file(&path).unwrap();

    assert_eq!(std::fs::read(&sentinel).unwrap(), original);
}

#[test]
fn write_to_file_cleans_temporary_file_when_replacement_fails() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lpm.lock");
    let lf = sample_lockfile();

    std::fs::create_dir(&path).unwrap();

    let result = lf.write_to_file(&path);

    assert!(result.is_err(), "replacement of a directory should fail");
    assert!(
        std::fs::read_dir(dir.path()).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".lpm-")),
        "failed write should clean its temporary file"
    );
}

#[test]
fn safe_source_https_lpm() {
    assert!(is_safe_source("registry+https://lpm.dev"));
}

#[test]
fn safe_source_https_npm() {
    assert!(is_safe_source("registry+https://registry.npmjs.org"));
}

#[test]
fn safe_source_https_custom_registry() {
    assert!(is_safe_source("registry+https://custom-registry.corp.com"));
}

#[test]
fn unsafe_source_http() {
    assert!(!is_safe_source("registry+http://evil.com"));
}

#[test]
fn safe_source_localhost() {
    assert!(is_safe_source("registry+http://localhost:3000"));
}

#[test]
fn safe_source_loopback() {
    assert!(is_safe_source("registry+http://127.0.0.1:3000"));
}

#[test]
fn safe_source_rejects_http_hosts_with_localhost_prefixes() {
    for source in [
        "registry+http://localhost.evil.com:3000",
        "registry+http://127.0.0.1.evil.com:3000",
    ] {
        assert!(!is_safe_source(source), "accepted unsafe source {source:?}");
    }
}

#[test]
fn safe_source_rejects_registry_urls_with_credentials() {
    assert!(!is_safe_source(
        "registry+https://user:secret@registry.example.com"
    ));
}

#[test]
fn unsafe_source_ftp() {
    assert!(!is_safe_source("ftp://evil.com/packages"));
}

#[test]
fn unsafe_source_file() {
    assert!(!is_safe_source("file:///etc/passwd"));
}

#[test]
fn safe_source_accepts_commit_pinned_public_github_repository() {
    assert!(is_safe_source(
        "git+https://github.com/rhashimoto/wa-sqlite.git#779219540f66cecaa159da32b3b8936697ba10a7"
    ));
}

#[test]
fn safe_source_rejects_github_repository_without_commit() {
    assert!(!is_safe_source(
        "git+https://github.com/rhashimoto/wa-sqlite.git"
    ));
}

#[test]
fn safe_source_rejects_github_repository_with_credentials() {
    assert!(!is_safe_source(
        "git+https://user:secret@github.com/rhashimoto/wa-sqlite.git#779219540f66cecaa159da32b3b8936697ba10a7"
    ));
}

#[test]
fn to_toml_rejects_git_source_without_archive_integrity() {
    let mut lockfile = legacy_lockfile();
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "wa-sqlite".to_string(),
        version: "1.0.9".to_string(),
        source: Some(
            "git+https://github.com/rhashimoto/wa-sqlite.git#779219540f66cecaa159da32b3b8936697ba10a7"
                .to_string(),
        ),
        ..Default::default()
    });

    let error = lockfile
        .to_toml()
        .expect_err("Git source without integrity must not serialize");
    assert!(error.to_string().contains("missing integrity"));
}

#[test]
fn tarball_source_requires_integrity_at_every_lockfile_boundary() {
    let mut lockfile = legacy_lockfile();
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "archive-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("tarball+https://example.com/archive-package.tgz".to_string()),
        ..Default::default()
    });
    let raw = toml::to_string_pretty(&lockfile).expect("serialize crafted lockfile");

    let read_error = Lockfile::from_toml(&raw).expect_err("TOML reader must reject missing SRI");
    assert!(read_error.to_string().contains("missing integrity"));
    let write_error = lockfile
        .to_toml()
        .expect_err("TOML writer must reject missing SRI");
    assert!(write_error.to_string().contains("missing integrity"));
}

#[test]
fn directory_and_link_sources_reject_integrity_at_every_lockfile_boundary() {
    for source in ["directory+./package", "link+./package"] {
        let mut lockfile = legacy_lockfile();
        lockfile.add_package(LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "local-package".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            integrity: Some(VALID_SHA512_SRI.to_string()),
            ..Default::default()
        });
        let raw = toml::to_string_pretty(&lockfile).expect("serialize crafted lockfile");

        let read_error =
            Lockfile::from_toml(&raw).expect_err("TOML reader must reject unexpected SRI");
        assert!(read_error.to_string().contains("must not have integrity"));
        let write_error = lockfile
            .to_toml()
            .expect_err("TOML writer must reject unexpected SRI");
        assert!(write_error.to_string().contains("must not have integrity"));
    }
}

#[test]
fn current_schema_local_sources_require_valid_manifest_fingerprints() {
    for source in ["directory+./package", "link+./package"] {
        let mut missing = legacy_lockfile();
        missing.add_package(LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "local-package".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source.to_string()),
            ..Default::default()
        });
        let missing_raw = toml::to_string_pretty(&missing).expect("serialize crafted lockfile");
        assert!(Lockfile::from_toml(&missing_raw).is_err());
        assert!(missing.to_toml().is_err());

        let mut malformed = missing.clone();
        malformed.packages[0].manifest_fingerprint = Some("sha256-not-hex".to_string());
        let malformed_raw = toml::to_string_pretty(&malformed).expect("serialize crafted lockfile");
        assert!(Lockfile::from_toml(&malformed_raw).is_err());
        assert!(malformed.to_toml().is_err());

        let mut valid = missing;
        valid.packages[0].manifest_fingerprint = Some(format!("sha256-{}", "ab".repeat(32)));
        let encoded = valid
            .to_toml()
            .expect("serialize fingerprinted local source");
        assert_eq!(Lockfile::from_toml(&encoded).unwrap(), valid);
    }
}

#[test]
fn version_ten_local_sources_remain_readable_without_fingerprints() {
    let mut lockfile = legacy_lockfile();
    lockfile.metadata.lockfile_version = LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS;
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "local-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("directory+./package".to_string()),
        ..Default::default()
    });

    let encoded = lockfile.to_toml().expect("serialize v10 local source");
    assert_eq!(Lockfile::from_toml(&encoded).unwrap(), lockfile);
}

#[test]
fn fingerprints_are_rejected_before_version_eleven_and_on_non_local_sources() {
    let fingerprint = Some(format!("sha256-{}", "ab".repeat(32)));
    let mut legacy = legacy_lockfile();
    legacy.metadata.lockfile_version = LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS;
    legacy.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "local-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("directory+./package".to_string()),
        unpacked_size: None,
        manifest_fingerprint: fingerprint.clone(),
        ..Default::default()
    });
    assert!(legacy.to_toml().is_err());

    let mut registry = legacy_lockfile();
    registry.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "registry-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        unpacked_size: None,
        manifest_fingerprint: fingerprint,
        ..Default::default()
    });
    assert!(registry.to_toml().is_err());
}

#[test]
fn from_toml_rejects_git_source_with_symbolic_ref() {
    let toml = r#"
[metadata]
lockfile-version = 9

[[packages]]
name = "wa-sqlite"
version = "1.0.9"
source = "git+https://github.com/rhashimoto/wa-sqlite.git#main"
integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
"#;

    let error =
        Lockfile::from_toml(toml).expect_err("Git lockfile source must contain an exact commit");
    assert!(error.to_string().contains("pinned public GitHub"));
}

#[test]
fn from_toml_rejects_git_source_before_git_schema_version() {
    let toml = r#"
[metadata]
lockfile-version = 8

[[packages]]
name = "wa-sqlite"
version = "1.0.9"
source = "git+https://github.com/rhashimoto/wa-sqlite.git#779219540f66cecaa159da32b3b8936697ba10a7"
integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
"#;

    let error = Lockfile::from_toml(toml)
        .expect_err("Git lockfile source must require the Git-aware schema version");
    assert!(error.to_string().contains("lockfile version 9"));
}

#[test]
fn package_key_distinguishes_two_commits_of_same_github_package() {
    let package_at = |commit: &str| LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "example".to_string(),
        version: "1.0.0".to_string(),
        source: Some(format!("git+https://github.com/owner/example.git#{commit}")),
        integrity: Some(VALID_SHA512_SRI.to_string()),
        ..Default::default()
    };

    let first = package_at("1111111111111111111111111111111111111111").package_key();
    let second = package_at("2222222222222222222222222222222222222222").package_key();
    assert_ne!(first, second);
}

/// npm-alias metadata round-trips through the TOML serializer.
/// Both `root-aliases` (top-level) and per-package
/// `alias-dependencies` must survive `to_toml` → `from_toml` with
/// byte-identical shape, so warm installs reconstruct the original
/// `node_modules/<local>/` layout.
#[test]
fn toml_roundtrips_npm_alias_metadata() {
    let mut lf = legacy_lockfile();
    lf.root_aliases
        .insert("strip-ansi-cjs".to_string(), "strip-ansi".to_string());
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "strip-ansi".to_string(),
        version: "6.0.1".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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

        dependencies: vec!["ansi-regex@5.0.1".to_string()],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "parent-with-alias-dep".to_string(),
        version: "1.0.0".to_string(),
        source: None,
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

        dependencies: vec!["strip-ansi-cjs@6.0.1".to_string()],
        alias_dependencies: vec![["strip-ansi-cjs".to_string(), "strip-ansi".to_string()]],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });

    let toml = lf.to_toml().expect("TOML serialize must succeed");
    assert!(
        toml.contains("[root-aliases]"),
        "root-aliases must surface as a top-level TOML table"
    );
    assert!(
        toml.contains("alias-dependencies"),
        "per-package alias-dependencies must appear for packages with aliased deps"
    );

    let parsed = Lockfile::from_toml(&toml).expect("TOML parse must succeed");
    assert_eq!(
        parsed, lf,
        "round-trip must preserve every alias field byte-for-byte"
    );
}

#[test]
fn toml_roundtrips_exact_root_resolutions() {
    let mut lockfile = legacy_lockfile();
    lockfile.root_resolutions.insert(
        "peer-host".to_string(),
        LockedRootResolution {
            instance_id: None,
            package: "peer-host".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
        },
    );

    let toml = lockfile.to_toml().expect("serialize exact root selection");
    let parsed = Lockfile::from_toml(&toml).expect("parse exact root selection");

    assert_eq!(parsed.root_resolutions, lockfile.root_resolutions);
}

#[test]
fn empty_deps_not_serialized() {
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "foo".to_string(),
        version: "1.0.0".to_string(),
        source: None,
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });
    let toml_str = lf.to_toml().unwrap();
    // "dependencies" key should not appear when empty
    assert!(!toml_str.contains("dependencies"));
}

#[test]
fn read_fast_ignores_a_leftover_binary_lockfile() {
    let dir = tempfile::tempdir().unwrap();
    let toml_path = dir.path().join("lpm.lock");
    let binary_path = dir.path().join("lpm.lockb");

    let mut toml_lockfile = legacy_lockfile();
    toml_lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "reviewed".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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
        tarball: Some("https://registry.npmjs.org/reviewed/-/reviewed-1.0.0.tgz".to_string()),
    });
    toml_lockfile.write_to_file(&toml_path).unwrap();

    std::fs::write(&binary_path, b"LPMB poisoned binary lockfile bytes").unwrap();

    let result = Lockfile::read_fast(&toml_path).unwrap();
    assert_eq!(result, toml_lockfile);
}

#[test]
fn read_fast_works_with_only_toml() {
    let dir = tempfile::tempdir().unwrap();
    let toml_path = dir.path().join("lpm.lock");

    let lf = sample_lockfile();
    lf.write_to_file(&toml_path).unwrap();

    // No binary file exists
    let binary_path = dir.path().join("lpm.lockb");
    assert!(!binary_path.exists());

    let result = Lockfile::read_fast(&toml_path).unwrap();
    assert_eq!(result, lf);
}

// ── source_kind() typed accessor ─────────────────────────────────────────

fn pkg_with_source(name: &str, source: Option<&str>) -> LockedPackage {
    LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: name.to_string(),
        version: "1.0.0".to_string(),
        source: source.map(|s| s.to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    }
}

#[test]
fn source_kind_none_when_source_absent() {
    let pkg = pkg_with_source("foo", None);
    assert!(pkg.source_kind().is_none());
}

#[test]
fn source_kind_parses_existing_registry_format() {
    let pkg = pkg_with_source("react", Some("registry+https://registry.npmjs.org"));
    match pkg.source_kind() {
        Some(Ok(Source::Registry { url })) => assert_eq!(url, "https://registry.npmjs.org"),
        other => panic!("expected Registry, got {other:?}"),
    }
}

#[test]
fn source_kind_parses_lpm_registry_format() {
    let pkg = pkg_with_source("@lpm.dev/foo", Some("registry+https://lpm.dev"));
    match pkg.source_kind() {
        Some(Ok(Source::Registry { url })) => assert_eq!(url, "https://lpm.dev"),
        other => panic!("expected Registry, got {other:?}"),
    }
}

#[test]
fn source_kind_parses_tarball_url() {
    let pkg = pkg_with_source("foo", Some("tarball+https://example.com/foo-1.tgz"));
    match pkg.source_kind() {
        Some(Ok(Source::Tarball { url })) => {
            assert_eq!(url, "https://example.com/foo-1.tgz");
        }
        other => panic!("expected Tarball, got {other:?}"),
    }
}

#[test]
fn source_kind_parses_directory() {
    let pkg = pkg_with_source("foo", Some("directory+../packages/foo"));
    match pkg.source_kind() {
        Some(Ok(Source::Directory { path })) => assert_eq!(path, "../packages/foo"),
        other => panic!("expected Directory, got {other:?}"),
    }
}

#[test]
fn source_kind_parses_link() {
    let pkg = pkg_with_source("foo", Some("link+../packages/foo"));
    match pkg.source_kind() {
        Some(Ok(Source::Link { path })) => assert_eq!(path, "../packages/foo"),
        other => panic!("expected Link, got {other:?}"),
    }
}

#[test]
fn source_kind_parses_git() {
    let pkg = pkg_with_source("foo", Some("git+https://github.com/foo/bar.git"));
    match pkg.source_kind() {
        Some(Ok(Source::Git { url })) => {
            assert_eq!(url, "git+https://github.com/foo/bar.git");
        }
        other => panic!("expected Git, got {other:?}"),
    }
}

#[test]
fn source_kind_returns_err_for_unknown_kind() {
    let pkg = pkg_with_source("foo", Some("nonsense+whatever"));
    assert!(matches!(
        pkg.source_kind(),
        Some(Err(SourceParseError::UnknownKind))
    ));
}

// ── tarball field-hint disjointness ──────────────────────────────────────

fn pkg_with_source_and_tarball(source: Option<&str>, tarball: Option<&str>) -> LockedPackage {
    let integrity = source
        .is_some_and(|source| source.starts_with("tarball+") || source.starts_with("git+"))
        .then(|| VALID_SHA512_SRI.to_string());
    let manifest_fingerprint = source
        .is_some_and(|source| source.starts_with("directory+") || source.starts_with("link+"))
        .then(|| format!("sha256-{}", "ab".repeat(32)));
    LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "foo".to_string(),
        version: "1.0.0".to_string(),
        source: source.map(|s| s.to_string()),
        integrity,
        unpacked_size: None,
        manifest_fingerprint,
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
        tarball: tarball.map(|s| s.to_string()),
    }
}

#[test]
fn tarball_hint_consistent_when_no_source() {
    // No source set → trivially consistent (source-less packages
    // are workspace members or tombstones; the hint, if present,
    // is harmless legacy data).
    let pkg = pkg_with_source_and_tarball(None, Some("https://e.com/foo.tgz"));
    assert!(pkg.tarball_field_hint_is_consistent());
}

#[test]
fn tarball_hint_consistent_when_no_hint() {
    let pkg = pkg_with_source_and_tarball(Some("tarball+https://e.com/foo.tgz"), None);
    assert!(pkg.tarball_field_hint_is_consistent());
}

#[test]
fn tarball_hint_consistent_when_registry_source() {
    // Registry + dist-URL hint is the intended shape.
    let pkg = pkg_with_source_and_tarball(
        Some("registry+https://registry.npmjs.org"),
        Some("https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"),
    );
    assert!(pkg.tarball_field_hint_is_consistent());
}

#[test]
fn tarball_hint_inconsistent_when_paired_with_tarball_source() {
    // The conflation case to guard against: `Source::Tarball`'s
    // URL is identity; a sibling `tarball` hint slot is ill-formed.
    let pkg = pkg_with_source_and_tarball(
        Some("tarball+https://e.com/foo.tgz"),
        Some("https://e.com/foo.tgz"),
    );
    assert!(
        !pkg.tarball_field_hint_is_consistent(),
        "Source::Tarball + tarball field-hint must be flagged inconsistent"
    );
}

#[test]
fn tarball_hint_inconsistent_when_paired_with_git_source() {
    let pkg = pkg_with_source_and_tarball(
        Some("git+https://github.com/foo/bar.git"),
        Some("https://e.com/foo.tgz"),
    );
    assert!(!pkg.tarball_field_hint_is_consistent());
}

#[test]
fn tarball_hint_inconsistent_when_paired_with_directory_source() {
    let pkg = pkg_with_source_and_tarball(
        Some("directory+../packages/foo"),
        Some("https://e.com/foo.tgz"),
    );
    assert!(!pkg.tarball_field_hint_is_consistent());
}

#[test]
fn tarball_hint_inconsistent_when_paired_with_link_source() {
    let pkg =
        pkg_with_source_and_tarball(Some("link+../packages/foo"), Some("https://e.com/foo.tgz"));
    assert!(!pkg.tarball_field_hint_is_consistent());
}

#[test]
fn tarball_hint_consistent_when_source_unparseable() {
    // Malformed source → not our problem here; some other validator
    // will flag the source. We don't double-flag.
    let pkg = pkg_with_source_and_tarball(Some("garbage"), Some("https://e.com/foo.tgz"));
    assert!(pkg.tarball_field_hint_is_consistent());
}

#[test]
fn tarball_field_hint_round_trips_through_toml_with_registry() {
    // The full-shape TOML round-trip with both source AND tarball
    // hint set must survive serialization unchanged.
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("registry+https://registry.npmjs.org"),
        Some("https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"),
    ));
    let toml = lf.to_toml().expect("serialize");
    let parsed = Lockfile::from_toml(&toml).expect("parse");
    assert_eq!(parsed, lf);
    assert!(parsed.packages[0].tarball_field_hint_is_consistent());
}

#[test]
fn tarball_source_round_trips_through_toml_without_hint() {
    // A `Source::Tarball` package must NOT carry a tarball hint
    // through the round-trip — the parser preserves the shape we
    // wrote (no hint), and the consistency check stays green.
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("tarball+https://e.com/foo-1.0.0.tgz"),
        None,
    ));
    let toml = lf.to_toml().expect("serialize");
    let parsed = Lockfile::from_toml(&toml).expect("parse");
    assert_eq!(parsed, lf);
    assert!(parsed.packages[0].tarball_field_hint_is_consistent());
    assert!(parsed.packages[0].tarball.is_none());
    match parsed.packages[0].source_kind() {
        Some(Ok(Source::Tarball { .. })) => {}
        other => panic!("expected Tarball source, got {other:?}"),
    }
}

// ── Non-registry source round-trip coverage ───────────────────────────────

#[test]
fn directory_source_round_trips_through_toml() {
    // `Source::Directory { path }` — file: directory dep.
    // Wire-format `directory+<rel-path>` survives serialize +
    // parse; disjointness invariant holds (no tarball hint).
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("directory+./packages/foo"),
        None,
    ));
    let toml = lf.to_toml().expect("serialize");
    let parsed = Lockfile::from_toml(&toml).expect("parse");
    assert_eq!(parsed, lf);
    assert!(parsed.packages[0].tarball_field_hint_is_consistent());
    assert!(parsed.packages[0].tarball.is_none());
    match parsed.packages[0].source_kind() {
        Some(Ok(Source::Directory { path })) => {
            assert_eq!(path, "./packages/foo");
        }
        other => panic!("expected Directory source, got {other:?}"),
    }
}

#[test]
fn link_source_round_trips_through_toml() {
    // `Source::Link { path }` — link: dep. Same shape as
    // Directory but with `link+` wire prefix.
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("link+../shared/util"),
        None,
    ));
    let toml = lf.to_toml().expect("serialize");
    let parsed = Lockfile::from_toml(&toml).expect("parse");
    assert_eq!(parsed, lf);
    assert!(parsed.packages[0].tarball_field_hint_is_consistent());
    match parsed.packages[0].source_kind() {
        Some(Ok(Source::Link { path })) => {
            assert_eq!(path, "../shared/util");
        }
        other => panic!("expected Link source, got {other:?}"),
    }
}

#[test]
fn tarball_local_source_round_trips_through_toml_with_sha256_integrity() {
    // `Source::Tarball { url: "file:..." }` — local-file tarball.
    // The wire format reuses `tarball+` for both remote and local;
    // the URL prefix is what disambiguates downstream. Integrity is sha256 (computed
    // from the bytes at install time), distinct from the sha512
    // SRI typically used for remote registry tarballs.
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "local-bundle".to_string(),
        version: "1.0.0".to_string(),
        source: Some("tarball+file:./vendor/local-bundle-1.0.0.tgz".to_string()),
        integrity: Some(VALID_SHA256_SRI.to_string()),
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
    });
    let toml = lf.to_toml().expect("serialize");
    let parsed = Lockfile::from_toml(&toml).expect("parse");
    assert_eq!(parsed, lf);
    // tarball field-hint stays None for non-Registry sources.
    assert!(parsed.packages[0].tarball.is_none());
    assert!(parsed.packages[0].tarball_field_hint_is_consistent());
    // Integrity preserved exactly.
    assert_eq!(
        parsed.packages[0].integrity.as_deref(),
        Some(VALID_SHA256_SRI),
    );
    // The URL retains the file: prefix — this is what install.rs's
    // `store_path_source_aware` route discrimination depends on.
    match parsed.packages[0].source_kind() {
        Some(Ok(Source::Tarball { url })) => {
            assert!(
                url.starts_with("file:"),
                "local-tarball URL must keep file: prefix, got {url:?}",
            );
        }
        other => panic!("expected Tarball source, got {other:?}"),
    }
}

#[test]
fn directory_link_sources_share_lockfile_with_registry_packages() {
    // Mixed-source lockfile: registry + tarball (remote) + tarball
    // (local) + directory + link, all in one graph. Round-trip
    // preserves every package's source identity. Exercises the
    // identity model end-to-end at the lockfile layer.
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "lodash".to_string(),
        version: "4.17.21".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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
        tarball: Some("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz".to_string()),
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "remote-fork".to_string(),
        version: "1.0.0".to_string(),
        source: Some("tarball+https://e.com/remote-fork.tgz".to_string()),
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
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "local-tarball".to_string(),
        version: "1.0.0".to_string(),
        source: Some("tarball+file:./vendor/local-tarball.tgz".to_string()),
        integrity: Some(VALID_SHA256_SRI.to_string()),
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
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "local-dir".to_string(),
        version: "0.1.0".to_string(),
        source: Some("directory+./packages/local-dir".to_string()),
        integrity: None,
        unpacked_size: None,
        manifest_fingerprint: Some(format!("sha256-{}", "ab".repeat(32))),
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
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "linked".to_string(),
        version: "0.1.0".to_string(),
        source: Some("link+../shared/linked".to_string()),
        integrity: None,
        unpacked_size: None,
        manifest_fingerprint: Some(format!("sha256-{}", "cd".repeat(32))),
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
    });

    let toml = lf.to_toml().expect("serialize");
    let parsed = Lockfile::from_toml(&toml).expect("parse");
    assert_eq!(parsed.packages.len(), 5);
    // Every package's source variant survives the round-trip.
    for pkg in &parsed.packages {
        assert!(
            pkg.source_kind().as_ref().is_some_and(|r| r.is_ok()),
            "source must parse for {}: got {:?}",
            pkg.name,
            pkg.source_kind(),
        );
        // Disjointness invariant holds across all sources.
        assert!(
            pkg.tarball_field_hint_is_consistent(),
            "tarball-hint disjointness violation for {}: {:?}",
            pkg.name,
            pkg,
        );
    }
    assert_eq!(parsed, lf);
}

#[test]
fn from_toml_rejects_directory_source_with_tarball_hint() {
    // directory+ source + tarball field-hint is a hard reject at
    // lockfile-load time. The hint is registry-specific (dist-URL
    // cache); for non-Registry sources, conflation could let
    // `lpm update` silently swap the dep.
    let toml = lockfile_with_bad_pair(
        "foo",
        "directory+./packages/foo",
        "https://anywhere.com/foo.tgz",
    );
    match Lockfile::from_toml(&toml) {
        Err(LockfileError::InvalidTarballHint { package }) => {
            assert_eq!(package, "foo");
        }
        other => panic!("expected InvalidTarballHint, got {other:?}"),
    }
}

#[test]
fn from_toml_rejects_link_source_with_tarball_hint() {
    let toml = lockfile_with_bad_pair(
        "linked",
        "link+./packages/linked",
        "https://anywhere.com/linked.tgz",
    );
    match Lockfile::from_toml(&toml) {
        Err(LockfileError::InvalidTarballHint { package }) => {
            assert_eq!(package, "linked");
        }
        other => panic!("expected InvalidTarballHint, got {other:?}"),
    }
}

// ── Lockfile-load hard reject ─────────────────────────────────────────────

/// Hand-craft a conflated lockfile TOML string. We can't go
/// through `to_toml` anymore — the writer guard refuses to
/// serialize this shape.
/// Tests that exercise the *reader* gate must produce the bytes
/// directly, simulating a corrupt or hand-edited `lpm.lock`.
fn lockfile_with_bad_pair(name: &str, source: &str, tarball: &str) -> String {
    format!(
        "[metadata]\n\
             lockfile-version = 9\n\
             resolved-with = \"pubgrub\"\n\
             \n\
             [[packages]]\n\
             name = \"{name}\"\n\
             version = \"1.0.0\"\n\
             source = \"{source}\"\n\
             tarball = \"{tarball}\"\n"
    )
}

#[test]
fn from_toml_rejects_tarball_source_with_hint_conflation() {
    let toml = lockfile_with_bad_pair(
        "foo",
        "tarball+https://e.com/foo-1.0.0.tgz",
        "https://e.com/foo-1.0.0.tgz",
    );
    match Lockfile::from_toml(&toml) {
        Err(LockfileError::InvalidTarballHint { package }) => {
            assert_eq!(package, "foo");
        }
        other => panic!("expected InvalidTarballHint, got {other:?}"),
    }
}

#[test]
fn from_toml_rejects_git_source_with_hint_conflation() {
    let toml = lockfile_with_bad_pair(
        "foo",
        "git+https://github.com/foo/bar.git",
        "https://e.com/foo.tgz",
    );
    match Lockfile::from_toml(&toml) {
        Err(LockfileError::InvalidTarballHint { package }) => {
            assert_eq!(package, "foo");
        }
        other => panic!("expected InvalidTarballHint, got {other:?}"),
    }
}

#[test]
fn from_toml_rejects_directory_source_with_hint_conflation() {
    let toml = lockfile_with_bad_pair("foo", "directory+../packages/foo", "https://e.com/foo.tgz");
    assert!(matches!(
        Lockfile::from_toml(&toml),
        Err(LockfileError::InvalidTarballHint { .. })
    ));
}

#[test]
fn from_toml_rejects_link_source_with_hint_conflation() {
    let toml = lockfile_with_bad_pair("foo", "link+../packages/foo", "https://e.com/foo.tgz");
    assert!(matches!(
        Lockfile::from_toml(&toml),
        Err(LockfileError::InvalidTarballHint { .. })
    ));
}

#[test]
fn from_toml_accepts_registry_source_with_hint() {
    // The intended shape — registry source plus dist-URL hint —
    // must still parse cleanly through the gate.
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("registry+https://registry.npmjs.org"),
        Some("https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"),
    ));
    let toml = lf.to_toml().expect("serialize");
    Lockfile::from_toml(&toml).expect("registry+hint must parse cleanly post-gate");
}

#[test]
fn from_toml_rejects_lpm_scope_pointed_at_non_lpm_origin() {
    let toml = "[metadata]\n\
             lockfile-version = 1\n\
             \n\
             [[packages]]\n\
             name = \"@lpm.dev/alice.utils\"\n\
             version = \"1.0.0\"\n\
             source = \"registry+https://registry.npmjs.org\"\n";
    match Lockfile::from_toml(toml) {
        Err(LockfileError::InvalidScopeOrigin {
            package,
            source_identity,
        }) => {
            assert_eq!(package, "@lpm.dev/alice.utils");
            assert_eq!(source_identity, "registry+https://registry.npmjs.org");
        }
        other => panic!("expected InvalidScopeOrigin, got {other:?}"),
    }
}

#[test]
fn scope_origin_error_redacts_credentials_and_url_components() {
    let toml = "[metadata]\n\
             lockfile-version = 1\n\
             \n\
             [[packages]]\n\
             name = \"@lpm.dev/alice.utils\"\n\
             version = \"1.0.0\"\n\
             source = \"registry+https://source-user:source-password@example.invalid/private-path?token=query-secret#fragment-secret\"\n";
    let error = Lockfile::from_toml(toml).expect_err("off-origin source must be rejected");
    let rendered = error.to_string();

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
            "scope-origin error exposed {secret:?}: {rendered}"
        );
    }
}

#[test]
fn malformed_source_error_does_not_echo_the_raw_source() {
    let raw_source = "https://source-user:source-password@example.invalid/private-path?token=query-secret#fragment-secret";
    let toml = format!(
        "[metadata]\nlockfile-version = 1\n\n[[packages]]\nname = \"ordinary-package\"\nversion = \"1.0.0\"\nsource = {raw_source:?}\n"
    );
    let error = Lockfile::from_toml(&toml).expect_err("malformed source must be rejected");
    let rendered = error.to_string();

    assert!(rendered.contains("unknown source kind"));
    for secret in [
        "source-user",
        "source-password",
        "example.invalid",
        "private-path",
        "query-secret",
        "fragment-secret",
    ] {
        assert!(
            !rendered.contains(secret),
            "malformed-source error exposed {secret:?}: {rendered}"
        );
    }
}

#[test]
fn malformed_toml_error_does_not_echo_source_credentials() {
    let toml = "[metadata]\n\
                lockfile-version = 13\n\
                \n\
                [[packages]]\n\
                name = \"ordinary-package\"\n\
                version = \"1.0.0\"\n\
                source = \"registry+https://source-user:source-password@example.invalid/private-path?token=query-secret#fragment-secret\n";
    let rendered = Lockfile::from_toml(toml)
        .expect_err("malformed TOML must be rejected")
        .to_string();

    for secret in [
        "source-user",
        "source-password",
        "example.invalid",
        "private-path",
        "query-secret",
        "fragment-secret",
    ] {
        assert!(
            !rendered.contains(secret),
            "TOML parser error exposed {secret:?}: {rendered}"
        );
    }
}

#[test]
fn from_toml_rejects_lpm_scope_at_lookalike_origin() {
    let toml = "[metadata]\n\
             lockfile-version = 1\n\
             \n\
             [[packages]]\n\
             name = \"@lpm.dev/alice.utils\"\n\
             version = \"1.0.0\"\n\
             source = \"registry+https://lpm.dev.evil.com\"\n";
    match Lockfile::from_toml(toml) {
        Err(LockfileError::InvalidScopeOrigin { .. }) => {}
        other => panic!("expected InvalidScopeOrigin, got {other:?}"),
    }
}

#[test]
fn from_toml_accepts_lpm_scope_at_lpm_origin() {
    let toml = "[metadata]\n\
             lockfile-version = 1\n\
             \n\
             [[packages]]\n\
             name = \"@lpm.dev/alice.utils\"\n\
             version = \"1.0.0\"\n\
             source = \"registry+https://lpm.dev\"\n";
    Lockfile::from_toml(toml).expect("https://lpm.dev must pass");
}

#[test]
fn from_toml_accepts_lpm_scope_at_localhost_for_dev() {
    let toml = "[metadata]\n\
             lockfile-version = 1\n\
             \n\
             [[packages]]\n\
             name = \"@lpm.dev/alice.utils\"\n\
             version = \"1.0.0\"\n\
             source = \"registry+http://localhost:3000\"\n";
    Lockfile::from_toml(toml).expect("localhost dev origin must pass");
}

#[test]
fn from_toml_accepts_non_lpm_scope_at_any_origin() {
    let toml = "[metadata]\n\
             lockfile-version = 1\n\
             \n\
             [[packages]]\n\
             name = \"react\"\n\
             version = \"19.0.0\"\n\
             source = \"registry+https://registry.npmjs.org\"\n";
    Lockfile::from_toml(toml).expect("non-LPM-scope package must pass");
}

#[test]
fn validate_loaded_package_rejects_a_scope_origin_mismatch() {
    let bad = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "@lpm.dev/alice.utils".into(),
        version: "1.0.0".into(),
        source: Some("registry+https://registry.npmjs.org".into()),
        integrity: Some(VALID_SHA512_SRI.into()),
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
    match Lockfile::validate_loaded_package(&bad) {
        Err(LockfileError::InvalidScopeOrigin {
            package,
            source_identity,
        }) => {
            assert_eq!(package, "@lpm.dev/alice.utils");
            assert_eq!(source_identity, "registry+https://registry.npmjs.org");
        }
        other => panic!("expected InvalidScopeOrigin, got {other:?}"),
    }
}

#[test]
fn from_toml_rejects_package_name_that_escapes_install_roots() {
    let mut lockfile = sample_lockfile();
    lockfile.packages[0].name = "../escape".to_string();
    let raw = toml::to_string_pretty(&lockfile).expect("serialize crafted lockfile");

    assert!(matches!(
        Lockfile::from_toml(&raw),
        Err(LockfileError::InvalidPackageField { field: "name", .. })
    ));
}

#[test]
fn from_toml_rejects_package_version_that_is_not_a_single_version() {
    let mut lockfile = sample_lockfile();
    lockfile.packages[0].version = "../1.0.0".to_string();
    let raw = toml::to_string_pretty(&lockfile).expect("serialize crafted lockfile");

    assert!(matches!(
        Lockfile::from_toml(&raw),
        Err(LockfileError::InvalidPackageField {
            field: "version",
            ..
        })
    ));
}

#[test]
fn lockfile_boundaries_reject_malformed_dependency_edges() {
    let cases = [
        ("missing separator", vec!["child".to_string()]),
        ("empty local name", vec!["@1.0.0".to_string()]),
        ("empty version", vec!["child@".to_string()]),
        ("unsafe local name", vec!["../child@1.0.0".to_string()]),
        ("non-exact version", vec!["child@^1.0.0".to_string()]),
        (
            "duplicate local slot",
            vec!["child@1.0.0".to_string(), "child@2.0.0".to_string()],
        ),
    ];

    for (case, dependencies) in cases {
        let mut lockfile = sample_lockfile();
        lockfile.packages[0].dependencies = dependencies;
        let raw = toml::to_string_pretty(&lockfile).expect("serialize crafted lockfile");

        let read_error = Lockfile::from_toml(&raw)
            .expect_err("malformed dependency edge must fail at the read boundary");
        assert!(
            read_error.to_string().contains("dependency"),
            "case {case:?} returned {read_error}"
        );

        let write_error = lockfile
            .to_toml()
            .expect_err("malformed dependency edge must fail at the write boundary");
        assert!(
            write_error.to_string().contains("dependency"),
            "case {case:?} returned {write_error}"
        );
    }
}

#[test]
fn lockfile_boundaries_reject_malformed_alias_edges() {
    let cases = [
        (
            "missing dependency slot",
            vec![["alias".to_string(), "react".to_string()]],
        ),
        (
            "duplicate alias slot",
            vec![
                ["react".to_string(), "target-one".to_string()],
                ["react".to_string(), "target-two".to_string()],
            ],
        ),
        (
            "unsafe alias local name",
            vec![["../react".to_string(), "react".to_string()]],
        ),
        (
            "unsafe alias target name",
            vec![["react".to_string(), "../target".to_string()]],
        ),
    ];

    for (case, aliases) in cases {
        let mut lockfile = sample_lockfile();
        lockfile.packages[0].alias_dependencies = aliases;
        let raw = toml::to_string_pretty(&lockfile).expect("serialize crafted lockfile");

        let read_error = Lockfile::from_toml(&raw)
            .expect_err("malformed alias edge must fail at the read boundary");
        assert!(
            read_error.to_string().contains("alias"),
            "case {case:?} returned {read_error}"
        );

        let write_error = lockfile
            .to_toml()
            .expect_err("malformed alias edge must fail at the write boundary");
        assert!(
            write_error.to_string().contains("alias"),
            "case {case:?} returned {write_error}"
        );
    }
}

#[test]
fn from_toml_rejects_standalone_packages_out_of_identity_order() {
    let mut lockfile = legacy_lockfile();
    lockfile.packages = vec![
        LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "zlib".to_string(),
            version: "1.0.0".to_string(),
            ..LockedPackage::default()
        },
        LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "alpha".to_string(),
            version: "1.0.0".to_string(),
            ..LockedPackage::default()
        },
    ];
    let raw = toml::to_string_pretty(&lockfile).expect("serialize crafted lockfile");

    let error = Lockfile::from_toml(&raw)
        .expect_err("out-of-order standalone package rows must fail validation");

    assert!(error.to_string().contains("package identity order"));
}

#[test]
fn from_toml_rejects_duplicate_standalone_package_identity() {
    let first = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "duplicate".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    };
    let mut second = first.clone();
    second.dependencies = vec!["child@1.0.0".to_string()];
    let mut lockfile = legacy_lockfile();
    lockfile.packages = vec![first, second];
    let raw = toml::to_string_pretty(&lockfile).expect("serialize crafted lockfile");

    let error = Lockfile::from_toml(&raw)
        .expect_err("duplicate standalone package identities must fail validation");

    assert!(error.to_string().contains("duplicate package identity"));
}

#[test]
fn writers_reject_unsafe_package_identity() {
    let mut lockfile = sample_lockfile();
    lockfile.packages[0].name = "C:\\escape".to_string();

    assert!(matches!(
        lockfile.to_toml(),
        Err(LockfileError::InvalidPackageField { field: "name", .. })
    ));
}

#[test]
fn lockfile_boundaries_reject_malformed_integrity() {
    let mut lockfile = sample_lockfile();
    lockfile.packages[0].integrity = Some("sha512-not-base64!".to_string());
    let raw = toml::to_string_pretty(&lockfile).expect("serialize crafted lockfile");

    assert!(matches!(
        Lockfile::from_toml(&raw),
        Err(LockfileError::InvalidPackageField {
            field: "integrity",
            ..
        })
    ));
    assert!(matches!(
        lockfile.to_toml(),
        Err(LockfileError::InvalidPackageField {
            field: "integrity",
            ..
        })
    ));
}

#[test]
fn from_toml_accepts_existing_lockfile_without_hint() {
    // Backward-compat: old lockfiles without a tarball hint must
    // still parse cleanly.
    let lf = sample_lockfile();
    let toml = lf.to_toml().expect("serialize");
    let parsed = Lockfile::from_toml(&toml).expect("legacy lockfile must still parse");
    assert_eq!(parsed, lf);
}

#[test]
fn from_toml_gate_runs_per_package_and_names_first_offender() {
    // Two-package hand-crafted lockfile (writer guard prevents
    // round-tripping bad shapes; we simulate corruption directly):
    // first package is the legitimate shape (Registry + hint),
    // second has the conflation. Gate must fire on the second and
    // name it correctly — not silently skip after seeing a valid
    // first.
    let toml = "[metadata]\n\
             lockfile-version = 1\n\
             resolved-with = \"pubgrub\"\n\
             \n\
             [[packages]]\n\
             name = \"good-pkg\"\n\
             version = \"1.0.0\"\n\
             source = \"registry+https://registry.npmjs.org\"\n\
             tarball = \"https://registry.npmjs.org/good-pkg/-/good-pkg-1.0.0.tgz\"\n\
             \n\
             [[packages]]\n\
             name = \"bad-pkg\"\n\
             version = \"1.0.0\"\n\
             source = \"tarball+https://e.com/bad.tgz\"\n\
             tarball = \"https://e.com/bad.tgz\"\n";
    match Lockfile::from_toml(toml) {
        Err(LockfileError::InvalidTarballHint { package }) => {
            assert_eq!(package, "bad-pkg", "gate should name the offender");
        }
        other => panic!("expected InvalidTarballHint, got {other:?}"),
    }
}

// ── Writer guard ─────────────────────────────────────────────────────────

#[test]
fn to_toml_rejects_tarball_source_with_hint_conflation() {
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("tarball+https://e.com/foo.tgz"),
        Some("https://e.com/foo.tgz"),
    ));
    match lf.to_toml() {
        Err(LockfileError::InvalidTarballHint { package }) => {
            assert_eq!(package, "foo");
        }
        other => panic!("expected InvalidTarballHint, got {other:?}"),
    }
}

#[test]
fn to_toml_rejects_git_source_with_hint_conflation() {
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("git+https://github.com/foo/bar.git"),
        Some("https://e.com/foo.tgz"),
    ));
    assert!(matches!(
        lf.to_toml(),
        Err(LockfileError::InvalidTarballHint { .. })
    ));
}

#[test]
fn to_toml_rejects_directory_source_with_hint_conflation() {
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("directory+../packages/foo"),
        Some("https://e.com/foo.tgz"),
    ));
    assert!(matches!(
        lf.to_toml(),
        Err(LockfileError::InvalidTarballHint { .. })
    ));
}

#[test]
fn to_toml_rejects_link_source_with_hint_conflation() {
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("link+../packages/foo"),
        Some("https://e.com/foo.tgz"),
    ));
    assert!(matches!(
        lf.to_toml(),
        Err(LockfileError::InvalidTarballHint { .. })
    ));
}

#[test]
fn to_toml_accepts_registry_source_with_hint() {
    // Registry + dist-URL hint must continue to serialize cleanly
    // through the guard.
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("registry+https://registry.npmjs.org"),
        Some("https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"),
    ));
    lf.to_toml().expect("registry+hint must serialize cleanly");
}

#[test]
fn to_toml_accepts_tarball_source_without_hint() {
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("tarball+https://e.com/foo.tgz"),
        None,
    ));
    lf.to_toml()
        .expect("tarball source without hint must serialize cleanly");
}

#[test]
fn to_toml_writer_guard_runs_per_package_and_names_first_offender() {
    // Two-package case mirroring the reader-side test: first OK,
    // second conflated. Writer guard must surface the second.
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "good-pkg".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: Some("https://registry.npmjs.org/good-pkg/-/good-pkg-1.0.0.tgz".to_string()),
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "bad-pkg".to_string(),
        version: "1.0.0".to_string(),
        source: Some("git+https://github.com/foo/bar.git".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: Some("https://e.com/bad.tgz".to_string()),
    });
    match lf.to_toml() {
        Err(LockfileError::InvalidTarballHint { package }) => {
            assert_eq!(package, "bad-pkg", "writer guard should name the offender");
        }
        other => panic!("expected InvalidTarballHint, got {other:?}"),
    }
}

#[test]
fn writer_guard_prevents_serialization_of_conflated_shape() {
    // Defense-in-depth: the writer guard means a conflated
    // Lockfile in memory can never be persisted, so the
    // reader-side gate is genuinely the last line of defense
    // against external corruption (hand-edits, CI tampering),
    // not a fallback for our own writer.
    let mut lf = legacy_lockfile();
    lf.add_package(pkg_with_source_and_tarball(
        Some("tarball+https://e.com/foo.tgz"),
        Some("https://e.com/foo.tgz"),
    ));
    // to_toml fails.
    assert!(lf.to_toml().is_err());
    // write_to_file (which calls to_toml) also fails — and must
    // not leak partial state.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lpm.lock");
    let result = lf.write_to_file(&path);
    assert!(
        result.is_err(),
        "write_to_file must fail on conflated shape"
    );
    assert!(
        !path.exists(),
        "no lockfile must be written when guard fires"
    );
}

// ── Cross-source identity (PackageKey) ───────────────────────────────────

#[test]
fn package_key_distinguishes_cross_source_same_name_version() {
    // Registry react@19.0.0 and Tarball react@19.0.0 must
    // produce distinct PackageKeys — that
    // collision case being structurally prevented.
    let reg = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "19.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    };
    let tar = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "19.0.0".to_string(),
        source: Some("tarball+https://e.com/forks-of-react.tgz".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    };

    let reg_key = reg.package_key();
    let tar_key = tar.package_key();
    assert_eq!(reg_key.name, "react");
    assert_eq!(reg_key.version, "19.0.0");
    assert_eq!(tar_key.name, "react");
    assert_eq!(tar_key.version, "19.0.0");
    assert_ne!(reg_key.source_id, tar_key.source_id);
    assert_ne!(reg_key, tar_key);
}

#[test]
fn package_key_uses_unknown_sentinel_when_source_missing() {
    let pkg = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "foo".to_string(),
        version: "1.0.0".to_string(),
        source: None,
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    };
    assert_eq!(pkg.package_key().source_id, PackageKey::UNKNOWN_SOURCE_ID);
}

#[test]
fn add_package_sorts_cross_source_collisions_by_triple() {
    // Two packages with same (name, version) but different sources
    // must coexist in the Vec, sorted deterministically by the
    // (name, version, source_id) triple. A name-only sort would have either dropped one or
    // returned ambiguous ordering on insert.
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "19.0.0".to_string(),
        source: Some("tarball+https://e.com/forks-of-react.tgz".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "19.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });

    // Both packages preserved.
    assert_eq!(lf.packages.len(), 2);
    // Sort order: registry's source_id starts with "npm-",
    // tarball's with "t-" — "npm-" < "t-" in ASCII order, so
    // registry first.
    assert!(
        lf.packages[0]
            .source
            .as_deref()
            .unwrap()
            .starts_with("registry+")
    );
    assert!(
        lf.packages[1]
            .source
            .as_deref()
            .unwrap()
            .starts_with("tarball+")
    );
}

#[test]
fn find_package_by_key_disambiguates_cross_source_collisions() {
    let mut lf = legacy_lockfile();
    let registry_pkg = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "19.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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
    let tarball_pkg = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "19.0.0".to_string(),
        source: Some("tarball+https://e.com/forks-of-react.tgz".to_string()),
        integrity: Some(VALID_SHA512_SRI_ALT.to_string()),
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
    let reg_key = registry_pkg.package_key();
    let tar_key = tarball_pkg.package_key();
    lf.add_package(registry_pkg);
    lf.add_package(tarball_pkg);

    // find_package_by_key returns the EXACT match, never the
    // wrong sibling under collision.
    let by_reg = lf
        .find_package_by_key(&reg_key)
        .expect("registry must be findable");
    assert!(
        by_reg.source.as_deref().unwrap().starts_with("registry+"),
        "find_package_by_key(registry-key) must return the registry pkg, not the tarball one"
    );
    assert_eq!(by_reg.integrity.as_deref(), Some(VALID_SHA512_SRI));

    let by_tar = lf
        .find_package_by_key(&tar_key)
        .expect("tarball must be findable");
    assert!(by_tar.source.as_deref().unwrap().starts_with("tarball+"));
    assert_eq!(by_tar.integrity.as_deref(), Some(VALID_SHA512_SRI_ALT));
}

// ── Peers + ambient_peer_installs round-trip ──────────────────
//
// The lockfile schema has two peer-related fields:
//   - `Lockfile.ambient_peer_installs` (canonical names of
//     auto-installed peers from the resolver).
//   - `LockedPackage.peers` (per-package peer pinning: each
//     entry is `<peer_name>@<version>`).
//
// Both are LOAD-BEARING for warm-install correctness: the v2
// store hashes peers + root-link names into its graph-key
// identity. Lockfile fast paths that drop these fields would
// produce a different graph key than the cold install, breaking
// peer-divergent link-entry isolation.
//
// These tests pin: (1) round-trip preservation through TOML
// serialization, (2) backward-compat with old lockfiles that
// have neither field.

#[test]
fn ambient_peer_installs_round_trip_through_toml() {
    // Cold-resolve writes a lockfile with two ambient peer
    // installs. Round-trip through TOML must preserve them in
    // alphabetical order.
    let mut lf = legacy_lockfile();
    lf.ambient_peer_installs = vec!["react".to_string(), "@types/react".to_string()];
    // Sort here mirrors the resolver's drain-tail dedup+sort; the
    // ordering invariant is part of the contract so tests pin both
    // serialize and deserialize sides agree.
    lf.ambient_peer_installs.sort();

    let toml = lf.to_toml().expect("serialize must succeed");
    // Field present in serialized form.
    assert!(
        toml.contains("ambient-peer-installs"),
        "non-empty ambient_peer_installs must serialize: {toml}"
    );

    let restored = Lockfile::from_toml(&toml).expect("parse must succeed");
    assert_eq!(
        restored.ambient_peer_installs, lf.ambient_peer_installs,
        "ambient_peer_installs must round-trip exactly"
    );
}

#[test]
fn ambient_peer_installs_empty_skipped_in_serialization() {
    // Backward-compat: a lockfile with NO ambient peers must
    // serialize WITHOUT the `ambient-peer-installs` field, keeping
    // older lockfiles byte-identical.
    let lf = legacy_lockfile();
    assert!(lf.ambient_peer_installs.is_empty());

    let toml = lf.to_toml().expect("serialize must succeed");
    assert!(
        !toml.contains("ambient-peer-installs"),
        "empty ambient_peer_installs must be skipped from serialization: {toml}"
    );
}

#[test]
fn locked_package_peers_round_trip_through_toml() {
    // A package with two peer pins survives TOML round-trip.
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "18.2.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "redux".to_string(),
        version: "5.0.1".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react-redux".to_string(),
        version: "9.2.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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

        dependencies: vec!["use-sync-external-store@1.6.0".to_string()],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: Vec::new(),
        peer_edges: vec![
            lpm_common::PeerEdge::registry("react-compat", "react", "18.2.0"),
            lpm_common::PeerEdge::registry("redux", "redux", "5.0.1"),
        ],
        tarball: None,
    });

    let toml = lf.to_toml().expect("serialize must succeed");
    assert!(
        toml.contains("[[packages.peer-edges]]"),
        "non-empty peers must serialize: {toml}"
    );

    let restored = Lockfile::from_toml(&toml).expect("parse must succeed");
    let pkg = restored.find_package("react-redux").unwrap();
    assert_eq!(
        pkg.peer_edges,
        vec![
            lpm_common::PeerEdge::registry("react-compat", "react", "18.2.0"),
            lpm_common::PeerEdge::registry("redux", "redux", "5.0.1"),
        ],
        "per-package peers must round-trip exactly — load-bearing for v2 \
             graph-key reproducibility on warm installs"
    );
}

#[test]
fn locked_package_peers_empty_skipped_in_serialization() {
    // Backward-compat: a package WITHOUT peers must serialize
    // WITHOUT the `peers = [...]` line, keeping older lockfiles
    // byte-identical.
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "lodash".to_string(),
        version: "4.17.21".to_string(),
        source: None,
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });

    let toml = lf.to_toml().expect("serialize must succeed");
    assert!(
        !toml.contains("peers ="),
        "empty peers must be skipped from serialization: {toml}"
    );
}

#[test]
fn legacy_lockfile_without_peer_fields_parses_with_empty_defaults() {
    // A lockfile without `ambient-peer-installs` or `peers` fields
    // must parse cleanly — serde defaults populate both as empty
    // Vec.
    let legacy_peerless_toml = r#"
[metadata]
lockfile-version = 1
resolved-with = "greedy-fusion"

[[packages]]
name = "react"
version = "18.2.0"
source = "registry+https://registry.npmjs.org"
integrity = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
dependencies = []
"#;
    let lf = Lockfile::from_toml(legacy_peerless_toml).expect("legacy lockfile must parse");
    assert!(lf.ambient_peer_installs.is_empty());
    assert_eq!(lf.packages.len(), 1);
    assert!(lf.packages[0].peers.is_empty());
}

#[test]
fn legacy_lockfile_peer_strings_remain_readable() {
    let legacy = r#"
[metadata]
lockfile-version = 11
resolved-with = "greedy-fusion"

[[packages]]
name = "consumer"
version = "1.0.0"
source = "registry+https://registry.npmjs.org"
dependencies = []
peers = ["react@18.2.0"]

[[packages]]
name = "react"
version = "18.2.0"
source = "registry+https://registry.npmjs.org"
dependencies = []
"#;
    let lockfile = Lockfile::from_toml(legacy).expect("v11 peers must remain readable");
    let consumer = lockfile
        .packages
        .iter()
        .find(|package| package.name == "consumer")
        .unwrap();
    assert_eq!(consumer.peers, vec!["react@18.2.0"]);
}

#[test]
fn structured_peer_rejects_source_mismatched_target() {
    let mut lockfile = legacy_lockfile();
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "18.2.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "consumer".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        peer_edges: vec![lpm_common::PeerEdge {
            local_name: "react".to_string(),
            target_name: "react".to_string(),
            target_version: "18.2.0".to_string(),
            target_wrapper_id: Some("f-attacker".to_string()),
            optional: false,
        }],
        ..LockedPackage::default()
    });
    assert!(lockfile.to_toml().is_err());
}

#[test]
fn structured_peer_rejects_duplicate_local_slots() {
    let mut lockfile = legacy_lockfile();
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "18.2.0".to_string(),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "consumer".to_string(),
        version: "1.0.0".to_string(),
        peer_edges: vec![
            lpm_common::PeerEdge::registry("react-compat", "react", "18.2.0"),
            lpm_common::PeerEdge::registry("react-compat", "react", "18.2.0"),
        ],
        ..LockedPackage::default()
    });

    let error = lockfile.to_toml().unwrap_err().to_string();
    assert!(error.contains("duplicate peer slot"), "{error}");
}

#[test]
fn structured_peer_rejects_dependency_slot_collision() {
    let mut lockfile = legacy_lockfile();
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "18.2.0".to_string(),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "consumer".to_string(),
        version: "1.0.0".to_string(),
        dependencies: vec!["react-compat@18.2.0".to_string()],
        peer_edges: vec![lpm_common::PeerEdge::registry(
            "react-compat",
            "react",
            "18.2.0",
        )],
        ..LockedPackage::default()
    });

    let error = lockfile.to_toml().unwrap_err().to_string();
    assert!(error.contains("both dependency and peer"), "{error}");
}

#[test]
fn structured_peer_rejects_malformed_identity() {
    let mut lockfile = legacy_lockfile();
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "consumer".to_string(),
        version: "1.0.0".to_string(),
        peer_edges: vec![lpm_common::PeerEdge {
            local_name: "../react".to_string(),
            target_name: "react".to_string(),
            target_version: "18.2.0".to_string(),
            target_wrapper_id: None,
            optional: false,
        }],
        ..LockedPackage::default()
    });

    let error = lockfile.to_toml().unwrap_err().to_string();
    assert!(error.contains("invalid peer local name"), "{error}");
}

#[test]
fn current_schema_rejects_legacy_peer_strings() {
    let mut lockfile = legacy_lockfile();
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "consumer".to_string(),
        version: "1.0.0".to_string(),
        peers: vec!["react@18.2.0".to_string()],
        ..LockedPackage::default()
    });

    let error = lockfile.to_toml().unwrap_err().to_string();
    assert!(error.contains("legacy peer metadata"), "{error}");
}

#[test]
fn legacy_schema_rejects_structured_peer_edges() {
    let mut lockfile = legacy_lockfile();
    lockfile.metadata.lockfile_version = LOCKFILE_VERSION_WITH_STRUCTURED_PEERS - 1;
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "consumer".to_string(),
        version: "1.0.0".to_string(),
        peer_edges: vec![lpm_common::PeerEdge::registry("react", "react", "18.2.0")],
        ..LockedPackage::default()
    });

    let error = lockfile.to_toml().unwrap_err().to_string();
    assert!(error.contains("structured peer metadata before"), "{error}");
}

#[test]
fn legacy_find_package_returns_some_match_under_collision() {
    // Documents the pre-existing name-only behavior: returns
    // *some* match but doesn't disambiguate. Callers that need
    // disambiguation must use find_package_by_key.
    let mut lf = legacy_lockfile();
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "19.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });
    lf.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "react".to_string(),
        version: "19.0.0".to_string(),
        source: Some("tarball+https://e.com/forks-of-react.tgz".to_string()),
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

        dependencies: vec![],
        alias_dependencies: vec![],
        optional_dependencies: Vec::new(),
        peers: vec![],
        peer_edges: Vec::new(),
        tarball: None,
    });
    // Returns *some* react entry. Don't depend on which one.
    let found = lf.find_package("react");
    assert!(found.is_some());
}

fn importer_lockfile(package_name: &str, peer_version: &str) -> Lockfile {
    let mut lockfile = legacy_lockfile();
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "runtime".to_string(),
        version: peer_version.to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    lockfile.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: package_name.to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        peers: Vec::new(),
        peer_edges: vec![lpm_common::PeerEdge::registry(
            "runtime",
            "runtime",
            peer_version,
        )],
        ..LockedPackage::default()
    });
    lockfile.root_resolutions.insert(
        package_name.to_string(),
        LockedRootResolution {
            instance_id: None,
            package: package_name.to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
        },
    );
    lockfile
        .importers
        .insert(".".to_string(), ImporterSnapshot::default());
    lockfile
}

#[test]
fn workspace_union_round_trips_distinct_importer_peer_contexts() {
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/one", importer_lockfile("plugin", "1.0.0"))
        .unwrap();
    union
        .absorb_importer("packages/two", importer_lockfile("plugin", "2.0.0"))
        .unwrap();

    assert_eq!(union.workspace_packages.len(), 4);
    let encoded = union.to_toml().expect("serialize workspace union");
    let decoded = Lockfile::from_toml(&encoded).expect("parse workspace union");
    assert_eq!(decoded, union);
    assert_eq!(
        decoded
            .project_importer("packages/one")
            .unwrap()
            .packages
            .iter()
            .find(|package| package.name == "plugin")
            .unwrap()
            .peer_edges,
        [lpm_common::PeerEdge::registry(
            "runtime", "runtime", "1.0.0"
        )]
    );
    assert_eq!(
        decoded
            .project_importer("packages/two")
            .unwrap()
            .packages
            .iter()
            .find(|package| package.name == "plugin")
            .unwrap()
            .peer_edges,
        [lpm_common::PeerEdge::registry(
            "runtime", "runtime", "2.0.0"
        )]
    );
}

#[test]
fn workspace_union_rejects_peer_target_outside_importer_projection() {
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/a", importer_lockfile("consumer", "1.0.0"))
        .unwrap();
    union
        .absorb_importer("packages/b", importer_lockfile("other", "1.0.0"))
        .unwrap();
    let runtime_id = union.importers["packages/a"]
        .locked_packages
        .iter()
        .find(|id| union.workspace_packages[*id].name == "runtime")
        .cloned()
        .expect("runtime package id");
    union
        .importers
        .get_mut("packages/a")
        .unwrap()
        .locked_packages
        .retain(|id| id != &runtime_id);
    let raw = toml::to_string_pretty(&union).expect("serialize crafted workspace union");

    let load_error = crate::ValidatedLockfile::from_toml(&raw)
        .expect_err("peer provider outside importer projection must fail validation");
    assert!(load_error.to_string().contains("peer"));
    assert!(load_error.to_string().contains("packages/a"));
    assert!(load_error.to_string().contains("runtime@1.0.0"));

    let projection_error = union
        .project_importer("packages/a")
        .expect_err("direct projection must defensively reject an open peer graph");
    assert!(projection_error.to_string().contains("peer"));
}

#[test]
fn absorbing_v11_peer_importer_into_v12_union_requires_fresh_resolution() {
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/current", importer_lockfile("current", "2.0.0"))
        .unwrap();
    let before = union.clone();
    let mut legacy = importer_lockfile("legacy-plugin", "1.0.0");
    legacy.metadata.lockfile_version = LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS;
    let plugin = legacy
        .packages
        .iter_mut()
        .find(|package| package.name == "legacy-plugin")
        .unwrap();
    plugin.peer_edges.clear();
    plugin.peers = vec!["runtime@1.0.0".to_string()];

    let error = union
        .absorb_importer("packages/legacy", legacy)
        .expect_err("legacy peer identities cannot be promoted to structured peers");

    assert!(error.to_string().contains("fresh resolution"));
    assert_eq!(union, before, "failed absorption must be transactional");
}

#[test]
fn failed_absorption_after_legacy_downgrade_leaves_union_unchanged() {
    let mut current = legacy_lockfile();
    current.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "local-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("directory+../local-package".to_string()),
        unpacked_size: None,
        manifest_fingerprint: Some(format!("sha256-{}", "ab".repeat(32))),
        ..LockedPackage::default()
    });
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/current", current)
        .expect("absorb current importer");
    let before = union.clone();

    let package = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "duplicate".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    };
    let mut conflicting = package.clone();
    conflicting.optional = true;
    let mut legacy = legacy_lockfile();
    legacy.metadata.lockfile_version = LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS;
    legacy.packages = vec![package, conflicting];

    let error = union
        .absorb_importer("packages/legacy", legacy)
        .expect_err("ambiguous legacy importer must fail");

    assert!(error.to_string().contains("ambiguous package identity"));
    assert_eq!(union, before, "failed absorption must be transactional");
}

#[test]
fn validated_workspace_projection_does_not_recompute_loaded_package_addresses() {
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/app", importer_lockfile("app-dep", "1.0.0"))
        .unwrap();
    // Text no other test parses: the process-wide parse cache answers a text
    // parsed before, counting no load.
    let encoded = format!(
        "{}\n# validated_workspace_projection_does_not_recompute_loaded_package_addresses\n",
        union.to_toml().expect("serialize workspace union")
    );
    crate::model::reset_workspace_package_id_call_count();
    let validated =
        crate::ValidatedLockfile::from_toml(&encoded).expect("validate workspace union");
    let load_calls = crate::model::workspace_package_id_call_count();

    validated
        .project_importer("packages/app")
        .expect("first trusted projection");
    validated
        .project_importer("packages/app")
        .expect("second trusted projection");

    assert_eq!(
        (load_calls, crate::model::workspace_package_id_call_count()),
        (2, 2)
    );
}

#[test]
fn validated_workspace_projection_reuses_loaded_package_order() {
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/app", importer_lockfile("app-dep", "1.0.0"))
        .unwrap();
    let encoded = union.to_toml().expect("serialize workspace union");
    let validated =
        crate::ValidatedLockfile::from_toml(&encoded).expect("validate workspace union");
    crate::model::reset_package_key_call_count();

    validated
        .project_importer("packages/app")
        .expect("trusted projection");

    assert_eq!(crate::model::package_key_call_count(), 0);
}

#[test]
fn validated_workspace_metadata_projection_borrows_union_package_rows() {
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/app", importer_lockfile("app-dep", "1.0.0"))
        .unwrap();
    let encoded = union.to_toml().expect("serialize workspace union");
    let validated =
        crate::ValidatedLockfile::from_toml(&encoded).expect("validate workspace union");

    let metadata = validated
        .project_importer_metadata("packages/app")
        .expect("project importer metadata");
    let packages = validated
        .importer_packages("packages/app")
        .expect("borrow importer packages");

    assert!(metadata.packages.is_empty());
    assert_eq!(packages[0].name, "app-dep");
}

#[test]
fn workspace_union_stores_importer_packages_in_package_identity_order() {
    let mut standalone = legacy_lockfile();
    standalone.packages = vec![
        LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "zlib".to_string(),
            version: "1.0.0".to_string(),
            ..LockedPackage::default()
        },
        LockedPackage {
            instance_id: None,
            dependency_targets: std::collections::BTreeMap::new(),
            peer_targets: std::collections::BTreeMap::new(),
            name: "alpha".to_string(),
            version: "2.0.0".to_string(),
            ..LockedPackage::default()
        },
    ];
    let mut union = legacy_lockfile();

    union
        .absorb_importer("packages/app", standalone)
        .expect("absorb unsorted standalone lockfile");

    let package_names = union.importers["packages/app"]
        .locked_packages
        .iter()
        .map(|id| union.workspace_packages[id].name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(package_names, ["alpha", "zlib"]);
}

#[test]
fn validated_workspace_lockfile_rejects_importer_package_ids_out_of_identity_order() {
    let mut standalone = legacy_lockfile();
    standalone.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "alpha".to_string(),
        version: "1.0.0".to_string(),
        ..LockedPackage::default()
    });
    standalone.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "zlib".to_string(),
        version: "1.0.0".to_string(),
        ..LockedPackage::default()
    });
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/app", standalone)
        .expect("build workspace union");
    union
        .importers
        .get_mut("packages/app")
        .expect("workspace importer")
        .locked_packages
        .reverse();
    let malformed = toml::to_string_pretty(&union).expect("serialize malformed fixture");

    let error = crate::ValidatedLockfile::from_toml(&malformed)
        .expect_err("out-of-order importer projection must fail validation");

    assert!(error.to_string().contains("package identity order"));
}

#[test]
fn validated_workspace_lockfile_rejects_tampered_package_address_at_load() {
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/app", importer_lockfile("app-dep", "1.0.0"))
        .unwrap();
    union
        .workspace_packages
        .values_mut()
        .next()
        .expect("workspace package")
        .version = "2.0.0".to_string();
    let tampered = toml::to_string_pretty(&union).expect("serialize malformed fixture");

    assert!(crate::ValidatedLockfile::from_toml(&tampered).is_err());
}

#[test]
fn workspace_package_address_includes_every_serialized_package_field() {
    let base = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "package".to_string(),
        version: "1.0.0".to_string(),
        ..LockedPackage::default()
    };
    let mut variants = Vec::with_capacity(17);
    variants.push(base.clone());
    let mut package = base.clone();
    package.name = "renamed".to_string();
    variants.push(package);
    let mut package = base.clone();
    package.version = "2.0.0".to_string();
    variants.push(package);
    let mut package = base.clone();
    package.source = Some("registry+https://registry.npmjs.org".to_string());
    variants.push(package);
    let mut package = base.clone();
    package.integrity = Some("sha512-value".to_string());
    variants.push(package);
    let mut package = base.clone();
    package.manifest_fingerprint = Some(format!("sha256-{}", "ab".repeat(32)));
    variants.push(package);
    let mut package = base.clone();
    package.registry_signatures = vec![LockedRegistrySignature {
        keyid: Some("key".to_string()),
        sig: Some("signature".to_string()),
    }];
    variants.push(package);
    let mut package = base.clone();
    package.registry_published_at = Some("2026-01-01T00:00:00Z".to_string());
    variants.push(package);
    let mut package = base.clone();
    package.os = vec!["darwin".to_string()];
    variants.push(package);
    let mut package = base.clone();
    package.cpu = vec!["arm64".to_string()];
    variants.push(package);
    let mut package = base.clone();
    package.libc = vec!["glibc".to_string()];
    variants.push(package);
    let mut package = base.clone();
    package.node_engine = Some(">=22".to_string());
    variants.push(package);
    let mut package = base.clone();
    package.optional = true;
    variants.push(package);
    let mut package = base.clone();
    package.dependencies = vec!["dependency@1.0.0".to_string()];
    variants.push(package);
    let mut package = base.clone();
    package.alias_dependencies = vec![["alias".to_string(), "target".to_string()]];
    variants.push(package);
    let mut package = base.clone();
    package.peers = vec!["peer@1.0.0".to_string()];
    variants.push(package);
    let mut package = base;
    package.tarball = Some("https://registry.npmjs.org/package/-/package-1.0.0.tgz".to_string());
    variants.push(package);

    let addresses = variants
        .iter()
        .map(|package| crate::model::workspace_package_id_for_test(package, LOCKFILE_VERSION))
        .collect::<BTreeSet<_>>();
    assert_eq!(addresses.len(), variants.len());
}

#[test]
fn workspace_package_address_has_stable_encoding_for_optional_edges() {
    let row = |optional_slot: bool, optional_peer: bool| LockedPackage {
        instance_id: Some(instance_id("root/host")),
        name: "host".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        dependencies: vec!["child@1.0.0".to_string()],
        dependency_targets: std::collections::BTreeMap::from([(
            "child".to_string(),
            instance_id("root/host/child"),
        )]),
        optional_dependencies: if optional_slot {
            vec!["child".to_string()]
        } else {
            Vec::new()
        },
        peer_edges: vec![
            lpm_common::PeerEdge::registry("react", "react", "19.0.0").optional(optional_peer),
        ],
        peer_targets: std::collections::BTreeMap::from([(
            "react".to_string(),
            instance_id("root/react"),
        )]),
        ..LockedPackage::default()
    };
    let address = |package: &LockedPackage, version: u32| {
        crate::model::workspace_package_id_for_test(package, version)
    };

    let mut addresses = Vec::new();
    for (optional_slot, optional_peer) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let package = row(optional_slot, optional_peer);
        assert_eq!(
            address(&package, 14),
            address(&package, 15),
            "a row keeps its address from 14 to 15"
        );
        addresses.push(address(&package, 15));
    }
    assert_eq!(
        address(&row(false, false), 13),
        addresses[0],
        "a row without optional edges keeps its schema 13 address"
    );
    assert_eq!(
        addresses,
        [
            "sha256:9eb8d3ed44dfafb8ad0ff0a8f0f073ef1cbd755e71137b8cd664646428a40a61",
            "sha256:9471295ce36747c07595cf9f6723e4a2fb5ca6b4640b09e90987578bb9eeb53d",
            "sha256:679097242de1adbcb12e4e7954ae9a0478b2c530c649ea1120aea08656e5889f",
            "sha256:c06ffa8fca01c3222477c63afebf8c86dd85595a57f112a1589fd9725fe34012",
        ],
        "no optional edge, an optional slot, an optional peer edge, both"
    );
}

#[test]
fn workspace_package_address_v10_has_stable_encoding() {
    let package = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "@scope/package".to_string(),
        version: "1.2.3".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        integrity: Some("sha512-integrity".to_string()),
        unpacked_size: None,
        manifest_fingerprint: None,
        registry_signatures: vec![LockedRegistrySignature {
            keyid: Some("SHA256:key".to_string()),
            sig: Some("signature".to_string()),
        }],
        registry_published_at: Some("2026-08-03T12:34:56Z".to_string()),
        os: vec!["darwin".to_string(), "linux".to_string()],
        cpu: vec!["arm64".to_string()],
        libc: vec!["glibc".to_string()],
        node_engine: Some(">=22".to_string()),
        optional: true,
        dependencies: vec![
            "@scope/dependency@2.0.0".to_string(),
            "plain@3.0.0".to_string(),
        ],
        alias_dependencies: vec![["alias".to_string(), "target@4.0.0".to_string()]],
        optional_dependencies: Vec::new(),
        peers: vec!["react@19.0.0".to_string()],
        peer_edges: Vec::new(),
        tarball: Some("https://registry.npmjs.org/@scope/package/-/package-1.2.3.tgz".to_string()),
    };

    assert_eq!(
        crate::model::workspace_package_id_for_test(
            &package,
            LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS,
        ),
        "sha256:8a75a99e5a0df0b37450d5ffbbb5c332e96874ee1d56f2a2dcdeeef759706bd8"
    );
}

#[test]
fn workspace_package_address_v11_has_stable_encoding() {
    let package = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "local-package".to_string(),
        version: "1.2.3".to_string(),
        source: Some("directory+packages/local-package".to_string()),
        unpacked_size: None,
        manifest_fingerprint: Some(format!("sha256-{}", "ab".repeat(32))),
        dependencies: vec!["dependency@2.0.0".to_string()],
        ..LockedPackage::default()
    };

    assert_eq!(
        crate::model::workspace_package_id_for_test(
            &package,
            LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS,
        ),
        "sha256:efb494e2cabbe144970480499253c4d281e074fdc98c574e07f4df92e3907d5c"
    );
}

#[test]
fn workspace_union_serialization_is_independent_of_importer_insertion_order() {
    let mut forward = legacy_lockfile();
    forward
        .absorb_importer("packages/a", importer_lockfile("a", "1.0.0"))
        .unwrap();
    forward
        .absorb_importer("packages/b", importer_lockfile("b", "2.0.0"))
        .unwrap();

    let mut reverse = legacy_lockfile();
    reverse
        .absorb_importer("packages/b", importer_lockfile("b", "2.0.0"))
        .unwrap();
    reverse
        .absorb_importer("packages/a", importer_lockfile("a", "1.0.0"))
        .unwrap();

    assert_eq!(forward.to_toml().unwrap(), reverse.to_toml().unwrap());
}

#[test]
fn replacing_one_v10_importer_preserves_union_until_untouched_local_rows_are_fingerprinted() {
    let local = LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "local-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("directory+../local-package".to_string()),
        ..LockedPackage::default()
    };
    let local_id = crate::model::workspace_package_id_for_test(
        &local,
        LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS,
    );
    let mut union = legacy_lockfile();
    union.metadata.lockfile_version = LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS;
    union.workspace_packages.insert(local_id.clone(), local);
    union.importers.insert(
        "packages/b".to_string(),
        ImporterSnapshot {
            locked_packages: vec![local_id],
            ..ImporterSnapshot::default()
        },
    );
    let mut replacement = legacy_lockfile();
    replacement.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "registry-package".to_string(),
        version: "2.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });

    union
        .replace_importer("packages/a", replacement)
        .expect("replace one importer");

    assert_eq!(
        union.metadata.lockfile_version,
        LOCKFILE_VERSION_WITH_WORKSPACE_PROJECTIONS,
    );
    let encoded = union
        .to_toml()
        .expect("untouched v10 local rows must not make a partial update fail");
    assert_eq!(Lockfile::from_toml(&encoded).unwrap(), union);
    assert!(union.project_importer("packages/b").is_ok());
}

#[test]
fn replacing_importer_with_structured_peers_leaves_legacy_peer_union_unchanged() {
    let mut legacy = importer_lockfile("legacy-plugin", "1.0.0");
    legacy.metadata.lockfile_version = LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS;
    let plugin = legacy
        .packages
        .iter_mut()
        .find(|package| package.name == "legacy-plugin")
        .unwrap();
    plugin.peer_edges.clear();
    plugin.peers = vec!["runtime@1.0.0".to_string()];

    let mut replaceable = legacy_lockfile();
    replaceable.metadata.lockfile_version = LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS;
    replaceable.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "old-package".to_string(),
        version: "1.0.0".to_string(),
        ..LockedPackage::default()
    });

    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/legacy", legacy)
        .expect("absorb legacy peer importer");
    union
        .absorb_importer("packages/replaceable", replaceable)
        .expect("absorb replaceable importer");
    let before = union.clone();

    let error = union
        .replace_importer(
            "packages/replaceable",
            importer_lockfile("current-plugin", "2.0.0"),
        )
        .expect_err("structured peers cannot be mixed with legacy peer rows");

    assert!(error.to_string().contains("fresh resolution"));
    assert_eq!(union, before, "failed replacement must be transactional");
}

#[test]
fn absorbing_v11_importer_remaps_v12_package_addresses_without_peer_edges() {
    let mut current = legacy_lockfile();
    current.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "current-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    let mut legacy = legacy_lockfile();
    legacy.metadata.lockfile_version = LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS;
    legacy.add_package(LockedPackage {
        instance_id: None,
        dependency_targets: std::collections::BTreeMap::new(),
        peer_targets: std::collections::BTreeMap::new(),
        name: "legacy-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/current", current)
        .expect("absorb current importer");

    union
        .absorb_importer("packages/legacy", legacy)
        .expect("absorb peer-free legacy importer");

    let encoded = union
        .to_toml()
        .expect("version downgrade must preserve valid package addresses");
    assert_eq!(Lockfile::from_toml(&encoded).unwrap(), union);
}

#[test]
fn absorbing_v12_importer_downgrades_v13_instance_metadata() {
    let mut current = Lockfile::new();
    current.add_package(LockedPackage {
        instance_id: Some(instance_id("current-package")),
        name: "current-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });

    let mut legacy = legacy_lockfile();
    legacy.add_package(LockedPackage {
        name: "legacy-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });

    let mut union = Lockfile::new();
    union
        .absorb_importer("packages/current", current)
        .expect("absorb current importer");
    union
        .absorb_importer("packages/legacy", legacy)
        .expect("absorb peer-free v12 importer");

    let encoded = union
        .to_toml()
        .expect("schema downgrade must remove v13-only instance metadata");
    assert_eq!(Lockfile::from_toml(&encoded).unwrap(), union);
}

#[test]
fn absorbing_contextual_v13_importer_into_v12_union_fails_without_mutation() {
    let mut legacy = legacy_lockfile();
    legacy.add_package(LockedPackage {
        name: "legacy-package".to_string(),
        version: "1.0.0".to_string(),
        source: Some("registry+https://registry.npmjs.org".to_string()),
        ..LockedPackage::default()
    });
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/legacy", legacy)
        .expect("absorb v12 importer");
    let before = union.clone();

    let mut contextual = Lockfile::new();
    for path in ["root/left", "root/right"] {
        contextual.add_package(LockedPackage {
            instance_id: Some(instance_id(path)),
            name: "plugin".to_string(),
            version: "1.0.0".to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            ..LockedPackage::default()
        });
    }

    let error = union
        .absorb_importer("packages/contextual", contextual)
        .expect_err("v12 cannot represent distinct contextual package instances");

    assert!(error.to_string().contains("ambiguous package identity"));
    assert_eq!(union, before, "failed absorption must be transactional");
}

#[test]
fn workspace_union_rejects_missing_duplicate_and_unreachable_package_ids() {
    let mut missing = legacy_lockfile();
    missing
        .absorb_importer("packages/a", importer_lockfile("a", "1.0.0"))
        .unwrap();
    missing
        .importers
        .get_mut("packages/a")
        .unwrap()
        .locked_packages[0] = format!("sha256:{}", "00".repeat(32));
    assert!(missing.to_toml().is_err(), "missing package id must fail");

    let mut duplicate = legacy_lockfile();
    duplicate
        .absorb_importer("packages/a", importer_lockfile("a", "1.0.0"))
        .unwrap();
    let id = duplicate.importers["packages/a"].locked_packages[0].clone();
    duplicate
        .importers
        .get_mut("packages/a")
        .unwrap()
        .locked_packages
        .push(id);
    assert!(
        duplicate.to_toml().is_err(),
        "duplicate package id must fail"
    );

    let mut unreachable = legacy_lockfile();
    unreachable
        .absorb_importer("packages/a", importer_lockfile("a", "1.0.0"))
        .unwrap();
    unreachable
        .importers
        .get_mut("packages/a")
        .unwrap()
        .locked_packages
        .clear();
    assert!(
        unreachable.to_toml().is_err(),
        "unreachable package row must fail"
    );
}

#[test]
fn workspace_union_rejects_parent_traversal_importer_paths() {
    let error = legacy_lockfile()
        .absorb_importer("../outside", importer_lockfile("a", "1.0.0"))
        .expect_err("parent traversal importer must fail");
    assert!(
        error
            .to_string()
            .contains("invalid workspace importer path")
    );
}

#[test]
fn read_for_project_returns_the_nearest_workspace_importer_projection() {
    let directory = tempfile::tempdir().unwrap();
    let member = directory.path().join("packages/app");
    std::fs::create_dir_all(&member).unwrap();
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/app", importer_lockfile("app-dep", "1.0.0"))
        .unwrap();
    union
        .write_to_file(&directory.path().join(LOCKFILE_NAME))
        .unwrap();

    let projected = Lockfile::read_for_project(&member).unwrap();
    assert_eq!(projected.importer, "packages/app");
    assert_eq!(projected.path, directory.path().join(LOCKFILE_NAME));
    assert_eq!(projected.lockfile.packages[0].name, "app-dep");
    assert_eq!(
        projected.content,
        std::fs::read_to_string(directory.path().join(LOCKFILE_NAME)).unwrap()
    );
    let view_only = Lockfile::read_project_view(&member).unwrap();
    assert_eq!(view_only, projected.lockfile);
    let metadata = Lockfile::read_project_metadata_view(&member).unwrap();
    assert!(metadata.packages.is_empty(), "no package rows");
    assert_eq!(
        metadata.root_resolutions,
        projected.lockfile.root_resolutions
    );
    assert_eq!(metadata.importers, projected.lockfile.importers);
}

#[test]
fn a_standalone_projects_metadata_view_has_its_roots_but_no_rows() {
    let directory = tempfile::tempdir().unwrap();
    let lockfile = exact_lockfile_with_ambient_peer(true);
    lockfile
        .write_to_file(&directory.path().join(LOCKFILE_NAME))
        .unwrap();

    let metadata = Lockfile::read_project_metadata_view(directory.path()).unwrap();

    assert!(metadata.packages.is_empty());
    assert_eq!(metadata.root_resolutions, lockfile.root_resolutions);
    assert_eq!(
        metadata.ambient_peer_installs,
        lockfile.ambient_peer_installs
    );
    assert_eq!(metadata.importers, lockfile.importers);
}

#[test]
fn read_for_project_represents_an_unlisted_workspace_root_as_an_empty_projection() {
    let directory = tempfile::tempdir().unwrap();
    let member = directory.path().join("packages/app");
    std::fs::create_dir_all(&member).unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{"name":"root","version":"1.0.0","workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        member.join("package.json"),
        r#"{"name":"app","version":"1.0.0"}"#,
    )
    .unwrap();
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/app", importer_lockfile("app-dep", "1.0.0"))
        .unwrap();
    union
        .write_to_file(&directory.path().join(LOCKFILE_NAME))
        .unwrap();

    let member_view = Lockfile::read_for_project(&member).unwrap();
    let workspace_root = member_view.workspace_root.unwrap();
    assert_eq!(workspace_root.root, directory.path());
    assert!(workspace_root.lockfile.packages.is_empty());

    let root_view = Lockfile::read_for_project(directory.path()).unwrap();
    assert_eq!(root_view.importer, ".");
    assert!(root_view.lockfile.packages.is_empty());
}

#[test]
fn read_for_project_preserves_a_standalone_lockfile_without_importer_rows() {
    let directory = tempfile::tempdir().unwrap();
    let mut lockfile = legacy_lockfile();
    lockfile.add_package(LockedPackage {
        name: "standalone-dependency".to_string(),
        version: "1.0.0".to_string(),
        ..LockedPackage::default()
    });
    lockfile
        .write_to_file(&directory.path().join(LOCKFILE_NAME))
        .unwrap();

    let project_view = Lockfile::read_for_project(directory.path()).unwrap();

    assert_eq!(project_view.lockfile.packages, lockfile.packages);
}

#[test]
fn read_for_project_anchors_nested_directories_at_the_nearest_manifest() {
    let directory = tempfile::tempdir().unwrap();
    let member = directory.path().join("packages/app");
    let nested = member.join("src/components");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(
        member.join("package.json"),
        r#"{"name":"app","version":"1.0.0"}"#,
    )
    .unwrap();
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/app", importer_lockfile("app-dep", "1.0.0"))
        .unwrap();
    union
        .write_to_file(&directory.path().join(LOCKFILE_NAME))
        .unwrap();

    let projected = Lockfile::read_for_project(&nested).unwrap();
    assert_eq!(projected.importer, "packages/app");
    assert_eq!(projected.lockfile.packages[0].name, "app-dep");
}

#[test]
fn read_for_project_prefers_the_authoritative_workspace_projection_over_a_legacy_member_lockfile() {
    let directory = tempfile::tempdir().unwrap();
    let member = directory.path().join("packages/app");
    std::fs::create_dir_all(&member).unwrap();
    std::fs::write(
        member.join("package.json"),
        r#"{"name":"app","version":"1.0.0"}"#,
    )
    .unwrap();
    importer_lockfile("legacy-dep", "1.0.0")
        .write_to_file(&member.join(LOCKFILE_NAME))
        .unwrap();

    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/app", importer_lockfile("root-dep", "2.0.0"))
        .unwrap();
    union
        .write_to_file(&directory.path().join(LOCKFILE_NAME))
        .unwrap();

    let projected = Lockfile::read_for_project(&member).unwrap();
    assert_eq!(projected.path, directory.path().join(LOCKFILE_NAME));
    assert_eq!(projected.importer, "packages/app");
    assert_eq!(projected.lockfile.packages[0].name, "root-dep");
}

#[test]
fn write_for_project_replaces_only_the_member_projection_and_prunes_old_rows() {
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("packages/first");
    let second = directory.path().join("packages/second");
    std::fs::create_dir_all(&first).unwrap();
    std::fs::create_dir_all(&second).unwrap();
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/first", importer_lockfile("old", "1.0.0"))
        .unwrap();
    union
        .absorb_importer("packages/second", importer_lockfile("kept", "1.0.0"))
        .unwrap();
    union
        .write_to_file(&directory.path().join(LOCKFILE_NAME))
        .unwrap();

    Lockfile::write_for_project(&first, importer_lockfile("new", "2.0.0")).unwrap();
    let owner = Lockfile::read_from_file(&directory.path().join(LOCKFILE_NAME)).unwrap();
    assert_eq!(
        owner.project_importer("packages/first").unwrap().packages[0].name,
        "new"
    );
    assert_eq!(
        owner.project_importer("packages/second").unwrap().packages[0].name,
        "kept"
    );
    assert!(
        owner
            .workspace_packages
            .values()
            .all(|package| package.name != "old")
    );
}

#[test]
fn ambient_peer_can_share_a_skipped_optional_name_without_becoming_a_reachability_root() {
    let mut valid = exact_lockfile_with_ambient_peer(true);
    valid
        .importers
        .get_mut(".")
        .unwrap()
        .optional_dependencies
        .insert("peer-host".into(), "^99".into());
    let encoded = valid
        .to_toml()
        .expect("a reachable peer can coexist with an unresolved optional declaration");
    assert_eq!(Lockfile::from_toml(&encoded).unwrap(), valid);

    let mut invalid = exact_lockfile_with_ambient_peer(false);
    invalid
        .importers
        .get_mut(".")
        .unwrap()
        .optional_dependencies
        .insert("peer-host".into(), "^99".into());
    assert!(
        invalid.to_toml().is_err(),
        "optional declaration cannot make an otherwise unreachable peer valid"
    );
}

#[test]
fn current_lockfile_write_reports_obstructed_binary_cleanup() {
    let directory = tempfile::tempdir().unwrap();
    let toml_path = directory.path().join(LOCKFILE_NAME);
    let binary_path = toml_path.with_extension("lockb");
    std::fs::create_dir(&binary_path).unwrap();
    std::fs::write(binary_path.join("retain"), b"unrelated contents").unwrap();
    let result = Lockfile::new().write_all(&toml_path);
    assert!(
        result.is_err(),
        "failed binary cleanup must not report success"
    );
    assert_eq!(
        std::fs::read(binary_path.join("retain")).unwrap(),
        b"unrelated contents"
    );
}

#[test]
#[cfg(unix)]
fn current_lockfile_write_removes_a_dangling_binary_symlink() {
    let directory = tempfile::tempdir().unwrap();
    let toml_path = directory.path().join(LOCKFILE_NAME);
    let binary_path = toml_path.with_extension("lockb");
    std::os::unix::fs::symlink("absent-target", &binary_path).unwrap();
    Lockfile::new().write_all(&toml_path).unwrap();
    assert!(std::fs::symlink_metadata(&binary_path).is_err());
}

#[test]
fn write_all_removes_a_leftover_binary_lockfile_and_writes_none() {
    let directory = tempfile::tempdir().unwrap();
    let toml_path = directory.path().join(LOCKFILE_NAME);
    let binary_path = directory.path().join(crate::OBSOLETE_BINARY_LOCKFILE_NAME);
    std::fs::write(&binary_path, b"LPMB leftover").unwrap();

    legacy_lockfile().write_all(&toml_path).unwrap();

    assert!(toml_path.exists());
    assert!(std::fs::symlink_metadata(&binary_path).is_err());
}

#[test]
fn project_discovery_prefers_a_local_lockfile_without_a_manifest() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{"name":"parent","version":"1.0.0"}"#,
    )
    .unwrap();
    importer_lockfile("parent-dep", "1.0.0")
        .write_to_file(&directory.path().join(LOCKFILE_NAME))
        .unwrap();
    let export = directory.path().join("export");
    std::fs::create_dir(&export).unwrap();
    importer_lockfile("export-dep", "2.0.0")
        .write_to_file(&export.join(LOCKFILE_NAME))
        .unwrap();
    let selected = Lockfile::read_for_project(&export).unwrap();
    assert_eq!(selected.path, export.join(LOCKFILE_NAME));
    assert_eq!(selected.lockfile.packages[0].name, "export-dep");
}

#[test]
fn project_discovery_ignores_an_unrelated_malformed_ancestor_lockfile() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{"name":"parent","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(directory.path().join(LOCKFILE_NAME), "invalid = [").unwrap();
    let child = directory.path().join("standalone");
    std::fs::create_dir(&child).unwrap();
    std::fs::write(
        child.join("package.json"),
        r#"{"name":"child","version":"1.0.0"}"#,
    )
    .unwrap();
    importer_lockfile("child-dep", "2.0.0")
        .write_to_file(&child.join(LOCKFILE_NAME))
        .unwrap();
    assert_eq!(
        Lockfile::read_for_project(&child)
            .unwrap()
            .lockfile
            .packages[0]
            .name,
        "child-dep"
    );
    assert_eq!(
        Lockfile::read_full_for_project(&child).unwrap().packages[0].name,
        "child-dep"
    );
}

#[test]
fn project_discovery_rejects_a_malformed_owning_workspace_lockfile() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{"name":"root","version":"1.0.0","workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(directory.path().join(LOCKFILE_NAME), "invalid = [").unwrap();
    let child = directory.path().join("packages/app");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::write(
        child.join("package.json"),
        r#"{"name":"app","version":"1.0.0"}"#,
    )
    .unwrap();
    importer_lockfile("legacy-dep", "2.0.0")
        .write_to_file(&child.join(LOCKFILE_NAME))
        .unwrap();
    assert!(Lockfile::read_for_project(&child).is_err());
    assert!(Lockfile::read_full_for_project(&child).is_err());
}

#[test]
fn nested_workspace_keeps_its_owning_outer_lockfile_authority() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{"name":"root","workspaces":["packages/*"]}"#,
    )
    .unwrap();
    let child = directory.path().join("packages/app");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::write(
        child.join("package.json"),
        r#"{"name":"app","workspaces":["nested/*"]}"#,
    )
    .unwrap();
    importer_lockfile("legacy-dep", "1.0.0")
        .write_to_file(&child.join(LOCKFILE_NAME))
        .unwrap();
    let outer_path = directory.path().join(LOCKFILE_NAME);
    let mut union = legacy_lockfile();
    union
        .absorb_importer("packages/app", importer_lockfile("outer-dep", "2.0.0"))
        .unwrap();
    union.write_to_file(&outer_path).unwrap();
    assert_eq!(Lockfile::read_for_project(&child).unwrap().path, outer_path);

    std::fs::write(&outer_path, "invalid = [").unwrap();
    assert!(Lockfile::read_for_project(&child).is_err());
    assert!(Lockfile::read_full_for_project(&child).is_err());
}

#[test]
fn exported_lockfile_ignores_a_malformed_unrelated_workspace_lockfile() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{"name":"root","workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(directory.path().join(LOCKFILE_NAME), "invalid = [").unwrap();
    let export = directory.path().join("export");
    std::fs::create_dir(&export).unwrap();
    importer_lockfile("export-dep", "2.0.0")
        .write_to_file(&export.join(LOCKFILE_NAME))
        .unwrap();
    let selected = Lockfile::read_for_project(&export).unwrap();
    assert_eq!(selected.path, export.join(LOCKFILE_NAME));
    assert_eq!(selected.lockfile.packages[0].name, "export-dep");
}

#[test]
fn manifest_free_export_matching_workspace_globs_remains_standalone() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package.json"),
        r#"{"name":"root","workspaces":["packages/*"]}"#,
    )
    .unwrap();
    std::fs::write(directory.path().join(LOCKFILE_NAME), "invalid = [").unwrap();
    let export = directory.path().join("packages/export");
    std::fs::create_dir_all(&export).unwrap();
    importer_lockfile("export-dep", "2.0.0")
        .write_to_file(&export.join(LOCKFILE_NAME))
        .unwrap();
    assert_eq!(
        Lockfile::read_for_project(&export).unwrap().path,
        export.join(LOCKFILE_NAME)
    );
}

fn registry_importer(lockfile_version: u32, packages: &[(&str, &str)]) -> Lockfile {
    let mut lockfile = legacy_lockfile();
    lockfile.metadata.lockfile_version = lockfile_version;
    for (name, version) in packages {
        lockfile.add_package(LockedPackage {
            instance_id: (lockfile_version >= LOCKFILE_VERSION_WITH_PACKAGE_INSTANCES)
                .then(|| instance_id(name)),
            name: (*name).to_string(),
            version: (*version).to_string(),
            source: Some("registry+https://registry.npmjs.org".to_string()),
            ..LockedPackage::default()
        });
    }
    lockfile
}

// Instance-addressed (v13) unions need exact root resolutions to validate;
// the batch logic is version-independent, so the tests use v12 rows.
const CURRENT_UNION_VERSION: u32 = LOCKFILE_VERSION_WITH_STRUCTURED_PEERS;

fn shared_row_union() -> Lockfile {
    let mut union = legacy_lockfile();
    for (importer, own) in [
        ("packages/a", "a-only"),
        ("packages/b", "b-only"),
        ("packages/c", "c-only"),
        ("packages/d", "d-only"),
    ] {
        union
            .absorb_importer(
                importer,
                registry_importer(
                    CURRENT_UNION_VERSION,
                    &[("shared", "1.0.0"), (own, "1.0.0")],
                ),
            )
            .expect("absorb importer");
    }
    union
}

fn replace_importers_one_prune_at_a_time(
    mut union: Lockfile,
    retained: &BTreeSet<String>,
    replacements: BTreeMap<String, Lockfile>,
) -> Lockfile {
    let prune = |union: &mut Lockfile| {
        let referenced: std::collections::HashSet<String> = union
            .importers
            .values()
            .flat_map(|snapshot| snapshot.locked_packages.iter().cloned())
            .collect();
        union
            .workspace_packages
            .retain(|id, _| referenced.contains(id));
    };
    union
        .importers
        .retain(|importer, _| retained.contains(importer));
    prune(&mut union);
    for (importer, replacement) in replacements {
        union.importers.remove(&importer);
        prune(&mut union);
        union
            .absorb_importer(&importer, replacement)
            .expect("absorb replacement");
    }
    union
}

#[test]
fn workspace_importer_batch_prunes_shared_rows_only_after_their_last_reference() {
    let union = shared_row_union();
    let validated = crate::ValidatedLockfile::from_toml(&union.to_toml().unwrap()).unwrap();
    let retained: BTreeSet<String> = ["packages/a", "packages/b", "packages/c"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let replacements = BTreeMap::from([
        (
            "packages/a".to_string(),
            registry_importer(CURRENT_UNION_VERSION, &[("a-only", "2.0.0")]),
        ),
        (
            "packages/b".to_string(),
            registry_importer(
                CURRENT_UNION_VERSION,
                &[("shared", "2.0.0"), ("b-only", "1.0.0")],
            ),
        ),
        (
            "packages/e".to_string(),
            registry_importer(CURRENT_UNION_VERSION, &[("shared", "1.0.0")]),
        ),
    ]);

    let updated = validated
        .update_workspace_importers(&retained, replacements.clone())
        .expect("batch replacement");

    assert_eq!(
        updated,
        replace_importers_one_prune_at_a_time(union, &retained, replacements),
    );
    let mut rows: Vec<String> = updated
        .workspace_packages
        .values()
        .map(|package| format!("{}@{}", package.name, package.version))
        .collect();
    rows.sort_unstable();
    assert_eq!(
        rows,
        vec![
            "a-only@2.0.0",
            "b-only@1.0.0",
            "c-only@1.0.0",
            "shared@1.0.0",
            "shared@2.0.0",
        ],
        "shared@1.0.0 survives through packages/c and packages/e; d-only leaves with packages/d",
    );
}

#[test]
fn workspace_importer_batch_readdresses_rows_after_a_schema_downgrade() {
    let union = shared_row_union();
    let validated = crate::ValidatedLockfile::from_toml(&union.to_toml().unwrap()).unwrap();
    let retained: BTreeSet<String> = union.importers.keys().cloned().collect();
    let replacements = BTreeMap::from([
        (
            "packages/a".to_string(),
            registry_importer(
                CURRENT_UNION_VERSION,
                &[("shared", "1.0.0"), ("a-next", "1.0.0")],
            ),
        ),
        (
            "packages/b".to_string(),
            registry_importer(
                LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS,
                &[("b-only", "1.0.0")],
            ),
        ),
        (
            "packages/c".to_string(),
            registry_importer(CURRENT_UNION_VERSION, &[("c-next", "1.0.0")]),
        ),
    ]);

    let updated = validated
        .update_workspace_importers(&retained, replacements.clone())
        .expect("batch replacement across a schema downgrade");

    assert_eq!(
        updated.metadata.lockfile_version,
        LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS,
    );
    assert_eq!(
        updated,
        replace_importers_one_prune_at_a_time(union, &retained, replacements),
    );
    let encoded = updated.to_toml().expect("readdressed union serializes");
    crate::ValidatedLockfile::from_toml(&encoded).expect("readdressed union validates");
}

#[test]
fn workspace_importer_batch_counts_references_once() {
    let mut union = legacy_lockfile();
    let importers: Vec<String> = (0..32).map(|index| format!("packages/m{index}")).collect();
    for importer in &importers {
        union
            .absorb_importer(
                importer,
                registry_importer(CURRENT_UNION_VERSION, &[("shared", "1.0.0")]),
            )
            .expect("absorb importer");
    }
    let validated = crate::ValidatedLockfile::from_toml(&union.to_toml().unwrap()).unwrap();
    let retained: BTreeSet<String> = importers.iter().cloned().collect();
    let replacements: BTreeMap<String, Lockfile> = importers
        .iter()
        .map(|importer| {
            (
                importer.clone(),
                registry_importer(CURRENT_UNION_VERSION, &[("shared", "2.0.0")]),
            )
        })
        .collect();
    let counts_before = crate::model::WORKSPACE_REFERENCE_COUNTS.with(std::cell::Cell::get);
    let scans_before = crate::model::UNION_PEER_SCHEMA_SCANS.with(std::cell::Cell::get);

    let updated = validated
        .update_workspace_importers(&retained, replacements)
        .expect("batch replacement");

    assert_eq!(
        crate::model::WORKSPACE_REFERENCE_COUNTS.with(std::cell::Cell::get) - counts_before,
        1,
        "a batch must not rescan every importer after each replacement",
    );
    assert_eq!(
        crate::model::UNION_PEER_SCHEMA_SCANS.with(std::cell::Cell::get) - scans_before,
        2,
        "a batch checks the union's peer schemas once, not once per replacement",
    );
    assert_eq!(updated.workspace_packages.len(), 1);
}

#[test]
fn workspace_importer_batch_refuses_an_older_importer_after_one_brought_structured_peers() {
    let union = shared_row_union();
    let validated = crate::ValidatedLockfile::from_toml(&union.to_toml().unwrap()).unwrap();
    let retained: BTreeSet<String> = union.importers.keys().cloned().collect();
    let replacements = BTreeMap::from([
        (
            "packages/a".to_string(),
            importer_lockfile("structured-plugin", "1.0.0"),
        ),
        (
            "packages/b".to_string(),
            registry_importer(
                LOCKFILE_VERSION_WITH_LOCAL_MANIFEST_FINGERPRINTS,
                &[("b-only", "1.0.0")],
            ),
        ),
    ]);

    let error = validated
        .update_workspace_importers(&retained, replacements)
        .expect_err("a pre-structured importer can't join rows another replacement brought");

    assert!(error.to_string().contains("fresh resolution"), "{error}");
}

#[test]
fn project_importer_to_toml_matches_materialized_projection_serialization() {
    let source = "registry+https://registry.npmjs.org";
    let sha512_hex = "dd8f32aea2d2c23bb3a57b99d2821867f5c680bc14201537b8bbdb7296f4a62743f5cb694a125de3729294412455083a0d2d06f4d2b2ccebc17d4b43284c87bd";
    let sri = "sha512-3Y8yrqLSwjuzpXuZ0oIYZ/XGgLwUIBU3uLvbcpb0pidD9ctpShJd43KSlEEkVQg6DS0G9NKyzOvBfUtDKEyHvQ==";
    let mut union = Lockfile::new();

    for (importer, pkg_name, pkg_version) in [
        (".", "root-dep", "1.0.0"),
        ("packages/app", "app-dep", "2.3.4"),
    ] {
        let mut standalone = Lockfile::new();
        standalone.metadata.auto_isolated_peer_conflicts = importer == "packages/app";
        let instance_id = lpm_common::PackageInstanceId::derive(
            pkg_name,
            pkg_version,
            source,
            &format!("{importer}/{pkg_name}"),
        );
        let package = LockedPackage {
            instance_id: Some(instance_id),
            name: pkg_name.to_string(),
            version: pkg_version.to_string(),
            source: Some(source.to_string()),
            integrity: Some(sri.to_string()),
            ..LockedPackage::default()
        };
        let package_key = package.package_key();
        standalone.add_package(package);
        standalone.root_resolutions.insert(
            pkg_name.to_string(),
            LockedRootResolution {
                instance_id: Some(instance_id),
                package: pkg_name.to_string(),
                version: pkg_version.to_string(),
                source: Some(source.to_string()),
            },
        );
        let mut snapshot = ImporterSnapshot::default();
        snapshot
            .dependencies
            .insert(pkg_name.to_string(), format!("^{pkg_version}"));
        if importer == "packages/app" {
            let peer_id = lpm_common::PackageInstanceId::derive(
                "ambient-peer",
                "1.0.0",
                source,
                "packages/app/ambient-peer",
            );
            standalone.packages[0]
                .peer_edges
                .push(lpm_common::PeerEdge::registry(
                    "ambient-peer",
                    "ambient-peer",
                    "1.0.0",
                ));
            standalone.packages[0]
                .peer_targets
                .insert("ambient-peer".to_string(), peer_id);
            standalone.add_package(LockedPackage {
                instance_id: Some(peer_id),
                name: "ambient-peer".to_string(),
                version: "1.0.0".to_string(),
                source: Some(source.to_string()),
                integrity: Some(sri.to_string()),
                ..LockedPackage::default()
            });
            standalone.root_resolutions.insert(
                "ambient-peer".to_string(),
                LockedRootResolution {
                    instance_id: Some(peer_id),
                    package: "ambient-peer".to_string(),
                    version: "1.0.0".to_string(),
                    source: Some(source.to_string()),
                },
            );
            standalone
                .root_aliases
                .insert("aliased-app".to_string(), pkg_name.to_string());
            standalone
                .ambient_peer_installs
                .push("ambient-peer".to_string());
            standalone.patches.insert(
                format!("{pkg_name}@{pkg_version}"),
                LockfilePatch {
                    path: "patches/app-dep.patch".to_string(),
                    sha256: format!("sha256-{}", "12".repeat(32)),
                    original_integrity: Some(sri.to_string()),
                    applied: BTreeMap::new(),
                },
            );
            standalone.catalogs.insert(
                "default".to_string(),
                BTreeMap::from([(
                    pkg_name.to_string(),
                    CatalogSnapshotEntry {
                        specifier: "^2.0.0".to_string(),
                        version: pkg_version.to_string(),
                        reference: "catalog:".to_string(),
                    },
                )]),
            );
            standalone.set_verified_provenance(
                &package_key,
                LockedProvenance {
                    snapshot: lpm_common::ProvenanceSnapshot {
                        present: true,
                        publisher: Some("github:example/app-dep".to_string()),
                        workflow_path: Some(".github/workflows/publish.yml".to_string()),
                        workflow_ref: Some("refs/tags/v2.3.4".to_string()),
                        attestation_cert_sha256: Some("sha256-leaf".to_string()),
                    },
                    subject_name: format!("pkg:npm/{pkg_name}@{pkg_version}"),
                    subject_sha512: sha512_hex.to_string(),
                    integrated_time_secs: 1_700_000_000,
                    log_id: "rekor-log".to_string(),
                    log_index: 42,
                    bundle_sha256: format!("sha256-{}", "ab".repeat(32)),
                },
            );
        }
        standalone.importers.insert(".".to_string(), snapshot);
        union
            .absorb_importer(importer, standalone)
            .expect("absorb rich importer");
    }

    let validated = crate::ValidatedLockfile::from_toml(&union.to_toml().unwrap()).unwrap();
    for importer in [".", "packages/app"] {
        let borrowed_toml = validated
            .project_importer_to_toml(importer)
            .expect("borrowed projection serialization");
        let materialized_toml = validated
            .project_importer(importer)
            .expect("materialized projection")
            .to_toml()
            .expect("materialized serialization");
        assert_eq!(borrowed_toml, materialized_toml, "importer {importer}");
    }
}

#[test]
fn set_packages_matches_repeated_add_package_including_last_write_wins() {
    use std::num::NonZeroU64;

    let source_a = "registry+https://registry.npmjs.org";
    let source_b = "tarball+https://example.com/foo-1.0.0.tgz";
    let id_1 = lpm_common::PackageInstanceId::derive("alpha", "1.0.0", source_a, "1");
    let id_2 = lpm_common::PackageInstanceId::derive("alpha", "1.0.0", source_a, "2");
    let rows = vec![
        LockedPackage {
            instance_id: Some(id_1),
            name: "zeta".to_string(),
            version: "2.0.0".to_string(),
            source: Some(source_a.to_string()),
            unpacked_size: NonZeroU64::new(10),
            ..LockedPackage::default()
        },
        LockedPackage {
            instance_id: Some(id_1),
            name: "alpha".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source_a.to_string()),
            unpacked_size: NonZeroU64::new(100),
            ..LockedPackage::default()
        },
        LockedPackage {
            instance_id: Some(id_2),
            name: "alpha".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source_a.to_string()),
            unpacked_size: NonZeroU64::new(200),
            ..LockedPackage::default()
        },
        LockedPackage {
            instance_id: None,
            name: "alpha".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source_b.to_string()),
            integrity: Some("sha512-abc".to_string()),
            unpacked_size: NonZeroU64::new(300),
            ..LockedPackage::default()
        },
        LockedPackage {
            instance_id: Some(id_1),
            name: "alpha".to_string(),
            version: "1.0.0".to_string(),
            source: Some(source_a.to_string()),
            unpacked_size: NonZeroU64::new(999),
            ..LockedPackage::default()
        },
    ];

    let mut incremental = Lockfile::new();
    for row in rows.clone() {
        incremental.add_package(row);
    }

    let mut bulk = Lockfile::new();
    bulk.set_packages(rows);

    assert_eq!(bulk.packages, incremental.packages);
    assert_eq!(bulk.packages.len(), 4);
    assert_eq!(bulk.packages[0].unpacked_size, NonZeroU64::new(999));
}

#[test]
fn header_version_matches_what_a_full_parse_reads() {
    let text = sample_lockfile().to_toml().unwrap();
    let parsed = Lockfile::from_toml(&text).unwrap();

    assert_eq!(
        lockfile_version_from_header(&text),
        Some(parsed.metadata.lockfile_version)
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(LOCKFILE_NAME);
    std::fs::write(&path, &text).unwrap();
    assert_eq!(
        read_lockfile_version_from_header(&path),
        Some(parsed.metadata.lockfile_version)
    );
}

#[test]
fn header_version_is_unknown_unless_metadata_leads() {
    assert_eq!(
        lockfile_version_from_header("[metadata]\nlockfile-version = 13\n"),
        Some(13)
    );
    assert_eq!(
        lockfile_version_from_header("\u{feff}# lpm\n[metadata]\nlockfile-version=14\n"),
        Some(14)
    );
    assert_eq!(
        lockfile_version_from_header(
            "[[packages]]\nname = \"a\"\n[metadata]\nlockfile-version = 14\n"
        ),
        None
    );
    assert_eq!(
        lockfile_version_from_header("[metadata]\n[root]\nlockfile-version = 14\n"),
        None
    );
    assert_eq!(lockfile_version_from_header(""), None);
    assert_eq!(
        lockfile_version_from_header(
            "[metadata]\nresolved-with = \"\"\"\nlockfile-version = 14\n\"\"\"\nlockfile-version = 13\n"
        ),
        None,
        "a version line inside a multi-line string is not the version"
    );
    assert_eq!(
        lockfile_version_from_header(
            "[metadata]\nnote = {\nlockfile-version = 14\n}\nlockfile-version = 13\n"
        ),
        None,
        "a version line inside an inline table is not the version"
    );
}

#[test]
fn a_workspace_lockfile_recognizes_its_own_projection_of_an_importer() {
    let mut union = Lockfile::new();
    union
        .absorb_importer("packages/app", exact_lockfile_with_ambient_peer(true))
        .expect("absorb app");
    union
        .absorb_importer("packages/other", exact_lockfile_with_ambient_peer(true))
        .expect("absorb other");
    let validated = ValidatedLockfile::from_toml(&union.to_toml().unwrap()).unwrap();
    let projection = validated.project_importer("packages/app").unwrap();

    assert!(validated.projects_importer_as("packages/app", &projection));

    let mut changed_row = projection.clone();
    changed_row.packages[0].version = "9.9.9".to_string();
    assert!(!validated.projects_importer_as("packages/app", &changed_row));

    let mut changed_metadata = projection;
    changed_metadata.metadata.auto_isolated_peer_conflicts = true;
    assert!(!validated.projects_importer_as("packages/app", &changed_metadata));
}

#[test]
fn a_standalone_lockfile_never_counts_as_its_own_workspace_projection() {
    let standalone = exact_lockfile_with_ambient_peer(true);
    let validated = ValidatedLockfile::from_toml(&standalone.to_toml().unwrap()).unwrap();

    assert!(
        !validated.projects_importer_as(".", validated.as_lockfile()),
        "a rebuilt union wouldn't keep a standalone layout as it is"
    );
}

#[test]
fn mutating_one_validated_lockfile_leaves_a_later_read_of_the_same_text_unchanged() {
    let text = exact_lockfile_with_ambient_peer(true).to_toml().unwrap();
    let original = Lockfile::from_toml(&text).unwrap();
    let mut first = ValidatedLockfile::from_toml(&text).unwrap();
    first
        .absorb_importer(
            "packages/extra",
            ValidatedLockfile::from_toml(&text).unwrap(),
        )
        .expect("absorb an importer into the first read");

    let second = ValidatedLockfile::from_toml(&text).unwrap();

    assert_ne!(first.as_lockfile(), &original);
    assert_eq!(
        second.as_lockfile(),
        &original,
        "a read shares the parsed lockfile, so a mutation must copy it first"
    );
}

#[test]
fn lockfile_boundaries_reject_version_components_above_max_safe_integer() {
    let base = sample_lockfile();
    let valid_toml = base.to_toml().unwrap();

    // 14-digit component is well below node_semver::MAX_SAFE_INTEGER and accepted.
    let mut boundary_ok = base.clone();
    boundary_ok.packages[0].version = "99999999999999.0.0".to_string();
    let boundary_toml = boundary_ok
        .to_toml()
        .expect("14-digit semver component must serialize");
    Lockfile::from_toml(&boundary_toml).expect("14-digit semver component must parse");

    let mut base_with_edge = base.clone();
    base_with_edge.packages[0].dependencies = vec!["child@1.0.0".to_string()];
    let valid_edge_toml = base_with_edge.to_toml().unwrap();

    for bad_version in [
        "999999999999999.0.0",
        "9007199254740992.0.0",
        "1.2.9999999999999999999",
    ] {
        let mut bad_pkg = base.clone();
        bad_pkg.packages[0].version = bad_version.to_string();
        let write_err = bad_pkg
            .to_toml()
            .expect_err("to_toml must reject oversized package version");
        assert!(
            write_err.to_string().contains("MAX_SAFE_INTEGER"),
            "unexpected to_toml error for {bad_version}: {write_err}"
        );

        let bad_toml = valid_toml.replacen(
            "version = \"1.1.1\"",
            &format!("version = \"{bad_version}\""),
            1,
        );
        let read_err = Lockfile::from_toml(&bad_toml)
            .expect_err("from_toml must reject oversized package version");
        assert!(
            read_err.to_string().contains("MAX_SAFE_INTEGER"),
            "unexpected from_toml error for {bad_version}: {read_err}"
        );

        let mut bad_edge = base.clone();
        bad_edge.packages[0].dependencies = vec![format!("child@{bad_version}")];
        let edge_write_err = bad_edge
            .to_toml()
            .expect_err("to_toml must reject oversized dependency-edge version");
        assert!(
            edge_write_err.to_string().contains("MAX_SAFE_INTEGER"),
            "unexpected edge to_toml error for {bad_version}: {edge_write_err}"
        );

        let bad_edge_toml =
            valid_edge_toml.replacen("child@1.0.0", &format!("child@{bad_version}"), 1);
        let edge_read_err = Lockfile::from_toml(&bad_edge_toml)
            .expect_err("from_toml must reject oversized dependency-edge version");
        assert!(
            edge_read_err.to_string().contains("MAX_SAFE_INTEGER"),
            "unexpected edge from_toml error for {bad_version}: {edge_read_err}"
        );
    }
}

fn v17_standalone_pkg(name: &str, version: &str) -> Lockfile {
    let mut lf = Lockfile::new();
    let source = "registry+https://registry.npmjs.org".to_string();
    let instance_id =
        lpm_common::PackageInstanceId::derive(name, version, &source, &format!("root/{name}"));
    lf.add_package(LockedPackage {
        instance_id: Some(instance_id),
        name: name.to_string(),
        version: version.to_string(),
        source: Some(source.clone()),
        integrity: Some(format!("sha512-{}==", "A".repeat(86))),
        ..Default::default()
    });
    lf.root_resolutions.insert(
        name.to_string(),
        LockedRootResolution {
            instance_id: Some(instance_id),
            package: name.to_string(),
            version: version.to_string(),
            source: Some(source),
        },
    );
    lf.importers.insert(
        ".".to_string(),
        ImporterSnapshot {
            dependencies: BTreeMap::from([(name.to_string(), format!("^{version}"))]),
            ..Default::default()
        },
    );
    lf
}

#[test]
fn v17_workspace_union_uses_readable_ids_multiline_locked_packages_and_hoisted_root_providers() {
    let mut app_a = v17_standalone_pkg("alpha", "1.0.0");
    app_a
        .importers
        .get_mut(".")
        .unwrap()
        .workspace_root_peer_providers_fingerprint = Some("sha256-root-providers-v1".to_string());
    let mut app_b = v17_standalone_pkg("zulu", "2.0.0");
    app_b
        .importers
        .get_mut(".")
        .unwrap()
        .workspace_root_peer_providers_fingerprint = Some("sha256-root-providers-v1".to_string());

    let mut union = Lockfile::new();
    union.absorb_importer("packages/a", app_a.clone()).unwrap();
    union.absorb_importer("packages/b", app_b.clone()).unwrap();

    assert_eq!(
        union.workspace_root_peer_providers_fingerprint.as_deref(),
        Some("sha256-root-providers-v1")
    );
    assert!(union.importers["packages/a"].uses_workspace_root_peer_providers);
    assert!(
        union.importers["packages/a"]
            .workspace_root_peer_providers_fingerprint
            .is_none()
    );
    assert!(union.importers["packages/b"].uses_workspace_root_peer_providers);

    let keys: Vec<&String> = union.workspace_packages.keys().collect();
    assert_eq!(keys.len(), 2);
    assert!(keys[0].starts_with("alpha@1.0.0#"), "got {keys:?}");
    assert!(keys[1].starts_with("zulu@2.0.0#"), "got {keys:?}");
    for key in &keys {
        assert_eq!(key.split('#').nth(1).unwrap().len(), 32, "key={key}");
    }

    let toml_text = union.to_toml().unwrap();
    assert!(
        toml_text
            .contains("workspace-root-peer-providers-fingerprint = \"sha256-root-providers-v1\""),
        "{toml_text}"
    );
    assert!(
        toml_text.contains("uses-workspace-root-peer-providers = true"),
        "{toml_text}"
    );
    assert!(
        toml_text.contains(&format!("locked-packages = [\n    \"{}\",\n]", keys[0])),
        "expected multiline locked-packages in:\n{toml_text}"
    );

    let parsed = crate::ValidatedLockfile::from_toml(&toml_text).unwrap();
    crate::verify_frozen_fixed_point_for_layout(parsed.as_lockfile(), Some(true)).unwrap();
    assert!(parsed.projects_importer_as("packages/a", &app_a));
    assert!(parsed.projects_importer_as("packages/b", &app_b));

    let projected_a = parsed.project_importer("packages/a").unwrap();
    assert_eq!(
        projected_a.importers["."]
            .workspace_root_peer_providers_fingerprint
            .as_deref(),
        Some("sha256-root-providers-v1")
    );
    assert!(!projected_a.importers["."].uses_workspace_root_peer_providers);

    let projected_toml = parsed.project_importer_to_toml("packages/a").unwrap();
    let reparsed_projected = Lockfile::from_toml(&projected_toml).unwrap();
    assert_eq!(
        reparsed_projected.importers["."]
            .workspace_root_peer_providers_fingerprint
            .as_deref(),
        Some("sha256-root-providers-v1")
    );
    assert!(
        reparsed_projected
            .workspace_root_peer_providers_fingerprint
            .is_none()
    );

    // Downgrading v17 -> v16 expands hoisted root providers back inline and restores sha256: keys.
    let mut downgraded = parsed.as_lockfile().clone();
    downgraded
        .set_lockfile_version(LOCKFILE_VERSION_WITH_RANGE_PATCHES)
        .unwrap();
    assert!(
        downgraded
            .workspace_root_peer_providers_fingerprint
            .is_none()
    );
    assert!(!downgraded.importers["packages/a"].uses_workspace_root_peer_providers);
    assert_eq!(
        downgraded.importers["packages/a"]
            .workspace_root_peer_providers_fingerprint
            .as_deref(),
        Some("sha256-root-providers-v1")
    );
    assert!(
        downgraded
            .workspace_packages
            .keys()
            .all(|k| k.starts_with("sha256:") && k.len() == 71)
    );
    let downgraded_toml = downgraded.to_toml().unwrap();
    let reparsed_v16 = crate::ValidatedLockfile::from_toml(&downgraded_toml).unwrap();
    assert_eq!(
        reparsed_v16.as_lockfile().metadata.lockfile_version,
        LOCKFILE_VERSION_WITH_RANGE_PATCHES
    );

    // Upgrading v16 -> v17 re-hoists root providers and switches to readable keys.
    let mut upgraded = reparsed_v16.as_lockfile().clone();
    upgraded.upgrade_version().unwrap();
    assert_eq!(upgraded.metadata.lockfile_version, LOCKFILE_VERSION);
    assert_eq!(
        upgraded
            .workspace_root_peer_providers_fingerprint
            .as_deref(),
        Some("sha256-root-providers-v1")
    );
    assert!(upgraded.importers["packages/a"].uses_workspace_root_peer_providers);
    assert_eq!(upgraded.to_toml().unwrap(), toml_text);
}

#[test]
fn v17_rejects_invalid_hoisted_root_peer_provider_shapes() {
    let mut app_a = v17_standalone_pkg("alpha", "1.0.0");
    app_a
        .importers
        .get_mut(".")
        .unwrap()
        .workspace_root_peer_providers_fingerprint = Some("sha256-root".to_string());
    let mut union = Lockfile::new();
    union.absorb_importer("packages/a", app_a).unwrap();

    // Missing top-level fingerprint when importer sets uses-workspace-root-peer-providers = true.
    let mut missing_top = union.clone();
    missing_top.workspace_root_peer_providers_fingerprint = None;
    let err = Lockfile::validate_deserialized(missing_top).unwrap_err();
    assert!(
        err.to_string()
            .contains("without top-level workspace-root-peer-providers-fingerprint"),
        "{err}"
    );

    // Both inline fingerprint and uses-workspace-root-peer-providers = true.
    let mut both = union.clone();
    both.importers
        .get_mut("packages/a")
        .unwrap()
        .workspace_root_peer_providers_fingerprint = Some("sha256-inline".to_string());
    let err = Lockfile::validate_deserialized(both).unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot set both inline workspace-root-peer-providers-fingerprint"),
        "{err}"
    );

    // Unreferenced top-level fingerprint.
    let mut dangling = union.clone();
    dangling
        .importers
        .get_mut("packages/a")
        .unwrap()
        .uses_workspace_root_peer_providers = false;
    let err = Lockfile::validate_deserialized(dangling).unwrap_err();
    assert!(err.to_string().contains("unreferenced"), "{err}");

    // Standalone lockfile with top-level workspace-root-peer-providers-fingerprint.
    let mut standalone = v17_standalone_pkg("alpha", "1.0.0");
    standalone.workspace_root_peer_providers_fingerprint = Some("sha256-root".to_string());
    let err = Lockfile::validate_deserialized(standalone).unwrap_err();
    assert!(
        err.to_string().contains("only valid in workspace union"),
        "{err}"
    );
}
