use super::super::super::*;
use super::super::graph::{PackageDraft, select_or_reuse_node};
use super::super::{PackageIdentity, ResolveRequest};

pub(super) fn fake_package(name: &str, version: &str, deps: &[(&str, &str)]) -> InstallPackage {
    InstallPackage {
        instance_id: None,
        dependency_targets: HashMap::new(),
        peer_targets: HashMap::new(),
        name: name.to_string(),
        version: version.to_string(),
        source: "registry+https://registry.npmjs.org".to_string(),
        dependencies: deps
            .iter()
            .map(|(name, version)| (name.to_string(), version.to_string()))
            .collect(),
        aliases: HashMap::new(),
        root_link_names: None,
        is_direct: false,
        is_lpm: false,
        optional_dependencies: None,
        peers: Vec::new(),
        integrity: Some(format!("sha512-{name}-{version}")),
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: None,
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: None,
        node_engine: None,
        optional: false,
        tarball_url: Some(format!(
            "https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
        )),
        metadata_checked_for_tarball: true,
        manifest_fingerprint: None,
    }
}

pub(super) fn empty_info_value() -> lpm_resolver::CachedPackageInfo {
    let mut info = lpm_resolver::CachedPackageInfo::empty();
    info.platform_metadata_complete = true;
    info
}

pub(super) fn empty_info() -> Arc<lpm_resolver::CachedPackageInfo> {
    Arc::new(empty_info_value())
}

pub(super) fn fake_draft(name: &str, version: &str, deps: &[(&str, &str)]) -> PackageDraft {
    PackageDraft {
        package: fake_package(name, version, deps),
        info: empty_info(),
    }
}

pub(super) fn resolve_request_for_test(
    name: &str,
    range: &str,
    parent: Option<PackageIdentity>,
    root: bool,
    direct: bool,
) -> ResolveRequest {
    let depth = if root { 0 } else { 1 };
    let root_ancestor = parent
        .as_ref()
        .map_or_else(|| name.to_string(), |(name, _)| name.clone());
    ResolveRequest {
        local_name: name.to_string(),
        target_name: name.to_string(),
        range: range.to_string(),
        parent,
        root_ancestor,
        depth,
        optional: false,
        root,
        direct,
    }
}

pub(super) fn info_with_versions(versions: &[&str]) -> lpm_resolver::CachedPackageInfo {
    let manifests = versions
        .iter()
        .map(|version| lpm_resolver::ManifestVersion {
            version: lpm_resolver::NpmVersion::parse(version).expect("test version should parse"),
            dependencies: Vec::new(),
            peer_dependencies: Vec::new(),
            node_engine: None,
            platform: None,
            dist: lpm_resolver::CachedDistInfo::default(),
        })
        .collect();
    info_from_manifests(manifests)
}

pub(super) fn info_with_dependencies(
    version: &str,
    dependencies: &[(&str, &str, bool)],
) -> lpm_resolver::CachedPackageInfo {
    info_from_manifests(vec![lpm_resolver::ManifestVersion {
        version: lpm_resolver::NpmVersion::parse(version).expect("test version should parse"),
        dependencies: dependencies
            .iter()
            .map(|(name, range, optional)| lpm_resolver::ManifestDependency {
                name: (*name).to_owned(),
                range: (*range).to_owned(),
                alias: None,
                optional: *optional,
                bundled: false,
            })
            .collect(),
        peer_dependencies: Vec::new(),
        node_engine: None,
        platform: None,
        dist: lpm_resolver::CachedDistInfo::default(),
    }])
}

pub(super) fn info_with_peers(
    version: &str,
    peers: &[(&str, &str)],
) -> lpm_resolver::CachedPackageInfo {
    info_from_manifests(vec![lpm_resolver::ManifestVersion {
        version: lpm_resolver::NpmVersion::parse(version).expect("test version should parse"),
        dependencies: Vec::new(),
        peer_dependencies: peers
            .iter()
            .map(|(name, range)| lpm_resolver::ManifestPeerDependency {
                name: (*name).to_owned(),
                range: (*range).to_owned(),
                alias: None,
                optional: false,
            })
            .collect(),
        node_engine: None,
        platform: None,
        dist: lpm_resolver::CachedDistInfo::default(),
    }])
}

fn info_from_manifests(
    manifests: Vec<lpm_resolver::ManifestVersion>,
) -> lpm_resolver::CachedPackageInfo {
    lpm_resolver::CachedPackageInfo::from_manifest_versions(
        None,
        false,
        true,
        HashSet::new(),
        HashSet::new(),
        true,
        None,
        manifests,
    )
}

pub(super) fn override_set(key: &str, target: &str) -> OverrideSet {
    let lpm = HashMap::from([(key.to_string(), target.to_string())]);
    OverrideSet::parse(&lpm, &HashMap::new(), &HashMap::new()).expect("test override should parse")
}

pub(super) fn package_set_for_completion_order(
    requests: Vec<ResolveRequest>,
    info: Arc<lpm_resolver::CachedPackageInfo>,
) -> Vec<InstallPackage> {
    let mut packages = HashMap::new();
    for request in requests {
        let node = select_or_reuse_node(
            request,
            Arc::clone(&info),
            &mut packages,
            &OverrideSet::empty(),
            &lpm_resolver::ResolverPolicy::default(),
        )
        .unwrap()
        .unwrap();
        if node.reused_existing {
            continue;
        }
        packages.insert(
            (node.request.target_name.clone(), node.version.clone()),
            fake_draft(&node.request.target_name, &node.version, &[]),
        );
    }
    let mut packages: Vec<_> = packages.into_values().map(|draft| draft.package).collect();
    packages.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    packages
}
